"""A victim is Taiwanese by its name, website or country, never by its blurb.

Leak sites pad descriptions with the victim's customers and rivals. "Amkor
Technology" of Tempe, Arizona was put on the Taiwan board as P0 because its
description mentions TSMC.
"""

import json

import pytest

from test_lifecycle_and_review import row, store  # noqa: F401

from backend.collectors import ransom
from backend.collectors.ransom import _upsert_ransom_victim_item

AMKOR_BLURB = (
    "amkor.com Amkor Technology (NASDAQ: AMKR) of Tempe, Arizona is an "
    "outsourced packaging and test provider whose Arizona campus serves TSMC."
)


async def card(store, iid):
    return next(i for i in await store.query_intel(limit=50) if i["id"] == iid)


async def amkor():
    return await _upsert_ransom_victim_item(
        source_id="ransom-dual",
        source_name="Ransomware.live + RansomLook",
        victim="Amkor Technology",
        group="thegentlemen",
        country="US",
        description=AMKOR_BLURB,
        discovered="2026-12-29",
        dual_verified=True,
    )


@pytest.mark.asyncio
async def test_a_description_naming_tsmc_does_not_make_the_victim_taiwanese(store):
    await store.init_db()
    item = await card(store, await amkor())

    assert item["is_tw_industry"] is False
    assert item["tw_entities"] == []
    assert item["priority"] != "P0"
    assert "台灣" not in item["title"]


@pytest.mark.asyncio
async def test_the_next_startup_does_not_bring_the_flag_back(store):
    """init_db() re-scores cached rows, and their summary holds the blurb."""
    await store.init_db()
    iid = await amkor()

    await store.init_db()

    item = await card(store, iid)
    assert item["is_tw_industry"] is False
    assert item["priority"] != "P0"


@pytest.mark.asyncio
async def test_a_card_stored_under_the_old_rule_leaves_the_taiwan_board(store):
    """The cached database already holds Amkor as a Taiwan P0."""
    await store.init_db()
    await store.upsert_intel(
        row(
            iid="amkor-old",
            title="🇹🇼 台灣電子／半導體｜🔐 勒索受駭｜Amkor Technology — claimed by thegentlemen",
            title_en="🇹🇼 TW Electronics/Semi｜🔐 Ransom victim｜Amkor Technology — claimed by thegentlemen",
            summary=AMKOR_BLURB,
            layer_id="L6",
            priority="P0",
            verification="credible",
            is_ransomware=1,
            is_tw_industry=1,
            tw_entities_json=json.dumps([{"key": "tsmc", "matched": "tsmc"}]),
            tags_json=json.dumps(["ransomware", "leak-site", "tw-industry"]),
            raw_json=json.dumps(
                {"victim": "Amkor Technology", "website": "", "country": "US"}
            ),
        )
    )

    await store.init_db()

    item = await card(store, "amkor-old")
    assert item["is_tw_industry"] is False
    assert item["priority"] != "P0"
    assert item["title"].startswith("🔐 勒索受駭｜Amkor")
    assert item["title_en"].startswith("🔐 Ransom victim｜Amkor")


# --- dual-source collection ---------------------------------------------------

def feeds(monkeypatch, live_rows, look_rows):
    """Serve both trackers' recent lists in place of the network."""

    class Response:
        status_code = 200
        headers = {"content-type": "application/json"}

        def __init__(self, payload):
            self.payload = payload

        def json(self):
            return self.payload

    class Client:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def get(self, url, **_):
            return Response(look_rows if "ransomlook" in url else live_rows)

    async def client():
        return Client()

    monkeypatch.setattr(ransom, "_client", client)


def live_row(victim, group="thegentlemen", day="2026-12-29", **kw):
    return {"victim": victim, "group": group, "discovered": day, **kw}


def look_row(victim, group="the gentlemen", day="2026-12-28"):
    return {"post_title": victim, "group_name": group, "discovered": day}


async def singles(live, look):
    """The cards the two single-tracker collectors leave behind."""
    for source_id, name, victim, group, day in (
        ("ransomlive", "Ransomware.live", live["victim"], live["group"], live["discovered"]),
        ("ransomlook", "RansomLook", look["post_title"], look["group_name"], look["discovered"]),
    ):
        await _upsert_ransom_victim_item(
            source_id=source_id,
            source_name=name,
            victim=victim,
            group=group,
            discovered=day,
        )


async def open_cards(store):
    items = await store.query_intel(limit=50)
    return sorted(
        (i["source_name"], i["title"].split("｜")[-1])
        for i in items
        if i["status"] == "open"
    )


@pytest.mark.asyncio
async def test_both_trackers_listing_tsmc_make_one_card(store, monkeypatch):
    await store.init_db()
    live = live_row("TSMC", country="TW", domain="tsmc.com")
    look = look_row("TSMC")
    await singles(live, look)
    feeds(monkeypatch, [live], [look])

    assert await ransom.dual_source_ransom_trackers() == 1

    assert await open_cards(store) == [
        ("Ransomware.live + RansomLook", "TSMC — claimed by thegentlemen")
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "look",
    [look_row("TSMC", group="lockbit3"), look_row("TSMC", day="2026-09-01")],
    ids=["another-group", "months-apart"],
)
async def test_an_identical_name_still_needs_group_and_date(store, monkeypatch, look):
    await store.init_db()
    feeds(monkeypatch, [live_row("TSMC", country="TW")], [look])

    assert await ransom.dual_source_ransom_trackers() == 0


@pytest.mark.asyncio
async def test_a_short_name_does_not_retire_a_longer_one(store, monkeypatch):
    """'ABC' is a substring of 'ABC Logistics', which is someone else."""
    await store.init_db()
    await _upsert_ransom_victim_item(
        source_id="ransomlive",
        source_name="Ransomware.live",
        victim="ABC Logistics",
        group="thegentlemen",
        discovered="2026-12-29",
    )
    feeds(monkeypatch, [live_row("ABC")], [look_row("ABC")])

    assert await ransom.dual_source_ransom_trackers() == 1

    assert ("Ransomware.live", "ABC Logistics — claimed by thegentlemen") in (
        await open_cards(store)
    )


# --- website and country ------------------------------------------------------

@pytest.mark.asyncio
async def test_a_taiwan_country_field_is_enough(store, monkeypatch):
    """SPIL is on no watchlist alias; the tracker's country says Taiwan."""
    await store.init_db()
    name = "Siliconware Precision Industries"
    feeds(monkeypatch, [live_row(name, country="TW")], [look_row(name)])
    await ransom.dual_source_ransom_trackers()

    await store.init_db()

    item = (await store.query_intel(q="Siliconware"))[0]
    assert item["is_tw_industry"] is True
    assert item["priority"] == "P0"


@pytest.mark.asyncio
@pytest.mark.parametrize("collector", ["dual_source_ransom_trackers", "collect_ransomware_live"])
async def test_the_live_api_domain_counts_as_the_website(store, monkeypatch, collector):
    """API v2 sends `domain`, not `website`."""
    await store.init_db()
    live = live_row("Hsinchu Fab Services", country="US", domain="tsmc.com")
    feeds(monkeypatch, [live], [look_row("Hsinchu Fab Services")])

    await getattr(ransom, collector)()

    item = (await store.query_intel(q="Hsinchu Fab"))[0]
    assert [e["key"] for e in item["tw_entities"]] == ["tsmc"]
