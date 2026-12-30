"""A source that could not be fetched must not be reported as healthy.

OTX answered 403 on both endpoints and was published as healthy with zero
pulses, under steps_failed=0 (issue #37). The network is faked at the HTTP
transport; everything above it is the real code.
"""

import json
import sys

import httpx
import pytest

from test_lifecycle_and_review import store  # noqa: F401

from backend.collectors import harvest, iocs, ransom  # noqa: F401  (loads every collector)

OTX_KEY = "otx-secret-key-0123456789"


def internet(monkeypatch, handler):
    """Answer every collector's HTTP request with handler(request)."""

    async def client():
        return httpx.AsyncClient(transport=httpx.MockTransport(handler))

    for name, module in list(sys.modules.items()):
        if name.startswith("backend.collectors") and hasattr(module, "_client"):
            monkeypatch.setattr(module, "_client", client)
    monkeypatch.setattr(iocs, "OTX_API_KEY", OTX_KEY)


async def health(store, source_id):
    rows = await store.get_source_health()
    return next(r for r in rows if r["source_id"] == source_id)


@pytest.mark.asyncio
async def test_otx_refused_on_both_endpoints_is_degraded(store, monkeypatch):
    await store.init_db()
    internet(monkeypatch, lambda request: httpx.Response(403))

    await iocs.collect_otx_pulses()

    otx = await health(store, "otx_pulse")
    assert otx["status"] == "degraded"
    assert "403" in otx["last_error"]
    assert OTX_KEY not in otx["last_error"]


@pytest.mark.asyncio
async def test_otx_with_nothing_new_is_healthy(store, monkeypatch):
    await store.init_db()
    internet(monkeypatch, lambda request: httpx.Response(200, json={"results": []}))

    await iocs.collect_otx_pulses()

    assert (await health(store, "otx_pulse"))["status"] == "healthy"


# --- dual-source trackers -----------------------------------------------------

@pytest.mark.asyncio
@pytest.mark.parametrize("down", ["ransomlook", "ransomware.live"])
async def test_a_tracker_that_cannot_be_fetched_degrades_the_dual_check(
    store, monkeypatch, down
):
    await store.init_db()

    def handler(request):
        if down in request.url.host:
            return httpx.Response(503)
        return httpx.Response(200, json=[])

    internet(monkeypatch, handler)

    await ransom.dual_source_ransom_trackers()

    dual = await health(store, "ransom_dual_verify")
    assert dual["status"] == "degraded"
    assert "503" in dual["last_error"]


@pytest.mark.asyncio
async def test_the_dual_check_is_healthy_when_a_live_backup_answers(store, monkeypatch):
    """Ransomware.live's API being down is fine while its data dump serves."""
    await store.init_db()

    def handler(request):
        if request.url.host == "api.ransomware.live":
            return httpx.Response(503)
        return httpx.Response(200, json=[])

    internet(monkeypatch, handler)

    await ransom.dual_source_ransom_trackers()

    assert (await health(store, "ransom_dual_verify"))["status"] == "healthy"


# --- harvest metrics ----------------------------------------------------------

RSS = (
    '<?xml version="1.0"?><rss version="2.0"><channel><title>t</title><item>'
    "<title>Advisory about CVE-2026-0001 ransomware</title>"
    "<link>https://example.com/a</link><description>ransomware</description>"
    "</item></channel></rss>"
)


def bad_day(request):
    """OTX refuses the key, only Google News answers, everything else is down."""
    if request.url.host == "otx.alienvault.com":
        return httpx.Response(403)
    if request.url.host == "news.google.com":
        return httpx.Response(200, text=RSS)
    return httpx.Response(404)


async def harvest_metrics(store, monkeypatch, handler=bad_day):
    await store.init_db()
    internet(monkeypatch, handler)
    return (await harvest.run_full_harvest())["metrics"]


def failed_steps(metrics):
    return {f["step"]: f["error"] for f in metrics["failed"]}


@pytest.mark.asyncio
async def test_harvest_counts_sources_the_collectors_gave_up_on(store, monkeypatch):
    """Collectors swallow their errors and return 0, which looked like success."""
    metrics = await harvest_metrics(store, monkeypatch)
    failed = failed_steps(metrics)

    assert "403" in failed["otx"]
    assert {"cisa_kev", "abusech", "hibp", "ransom_dual"} <= set(failed)
    assert not {"otx", "cisa_kev"} & set(metrics["ok_steps"])
    assert metrics["steps_failed"] == len(
        [s for s in failed if "." not in s]
    )
    assert metrics["steps_ok"] + metrics["steps_failed"] == metrics["steps_total"]


@pytest.mark.asyncio
async def test_a_dead_feed_is_a_nested_failure(store, monkeypatch):
    metrics = await harvest_metrics(store, monkeypatch)

    assert "404" in failed_steps(metrics)["intel_feeds.unit42_rss"]
    assert metrics["nested_feed_failures"] >= 1


@pytest.mark.asyncio
async def test_feeds_served_by_a_backup_are_listed(store, monkeypatch):
    metrics = await harvest_metrics(store, monkeypatch)

    assert {"dragos_ot_rss", "twcert_news_rss", "twcert_tvn_rss"} <= set(
        metrics["fallback_sources"]
    )
    assert metrics["fallback_feeds"] == len(metrics["fallback_sources"])
    assert (await health(store, "dragos_ot_rss"))["status"] == "healthy"


@pytest.mark.asyncio
async def test_the_cisa_ics_csv_mirror_counts_as_a_backup(store, monkeypatch):
    def handler(request):
        if request.url.host == "api.github.com":
            name = "CISA_ICS_ADV_2026_12_29.csv"
            return httpx.Response(
                200, json=[{"name": name, "download_url": f"https://example.com/{name}"}]
            )
        if request.url.host == "example.com":
            return httpx.Response(
                200,
                text=(
                    "ICS-CERT_Number,ICS-CERT_Advisory_Title,Original_Release_Date\n"
                    "ICSA-26-001-01,Example PLC,12/29/2026\n"
                ),
            )
        return httpx.Response(404)

    metrics = await harvest_metrics(store, monkeypatch, handler)

    assert "cisa_ics_rss" in metrics["fallback_sources"]
    assert "cisa_ics" not in failed_steps(metrics)


@pytest.mark.asyncio
async def test_published_kpis_list_the_backup_fed_sources(store, monkeypatch, tmp_path):
    from scripts import export_static

    await store.init_db()
    internet(monkeypatch, bad_day)
    monkeypatch.setattr(export_static, "OUT_DIR", tmp_path)

    await export_static.export()

    last = json.loads((tmp_path / "kpis.json").read_text(encoding="utf-8"))["last_harvest"]
    assert last["steps_failed"] >= 1
    assert "dragos_ot_rss" in last["fallback_sources"]
    assert last["fallback_feeds"] == len(last["fallback_sources"])
    assert OTX_KEY not in "".join(p.read_text(encoding="utf-8") for p in tmp_path.glob("*.json"))
