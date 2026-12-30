"""Corroboration granted by the old title matching is taken back.

Cards no harvest re-ingests keep what was stored, so aggregation has to
re-check them against the victim, group and date rule.
"""

from test_leak_site_corroboration import LIVE, LOOK, card, days_ago, listing
from test_lifecycle_and_review import store  # noqa: F401

from backend.aggregate import aggregate_cross_source_events
from backend.collectors.ransom import _upsert_ransom_victim_item


async def corroborate_the_old_way(store, item_id, own, other):
    """What the previous aggregation stored after linking two similar titles."""
    await store.apply_aggregation(
        item_id,
        sources=[own, other],
        priority="P0",
        verification="credible",
        admiralty="B2",
        rationale_zh="P0；跨來源佐證",
        rationale_en="P0; cross-source corroboration",
        corroborated_by=[other],
    )


async def test_false_corroboration_is_retracted(store):
    await store.init_db()
    asus = await listing(LIVE, "ASUS")
    await listing(LOOK, "Acer")
    await corroborate_the_old_way(store, asus, "Ransomware.live", "RansomLook")

    await aggregate_cross_source_events()

    item = await card(store, asus)
    assert (item["verification"], item["priority"], item["admiralty"]) == ("unverified", "P3", "C3")
    assert item["sources"] == ["Ransomware.live"]
    assert item["evidence_count"] == 1
    assert item["corroborated_by"] == []
    assert item["title"].startswith("[未核實 Unverified] ")
    assert item["title_en"].startswith("[Unverified] ")


async def test_cards_older_than_the_aggregation_window_are_rechecked(store):
    await store.init_db()
    asus = await listing(LIVE, "ASUS", age=40)
    await listing(LOOK, "Acer", age=40)
    await corroborate_the_old_way(store, asus, "Ransomware.live", "RansomLook")

    await aggregate_cross_source_events()

    assert (await card(store, asus))["verification"] == "unverified"


async def test_matching_listings_keep_their_corroboration(store):
    await store.init_db()
    first = await listing(LIVE, "Wistron", age=40)
    await listing(LOOK, "Wistron", age=38)
    await corroborate_the_old_way(store, first, "Ransomware.live", "RansomLook")

    await aggregate_cross_source_events()

    assert (await card(store, first))["verification"] == "credible"


async def test_dual_source_cards_are_left_alone(store):
    await store.init_db()
    dual = await _upsert_ransom_victim_item(
        source_id="ransom-dual",
        source_name="Ransomware.live + RansomLook",
        victim="Wistron",
        group="qilin",
        discovered=days_ago(1),
        extra_sources=["RansomLook (domain=wistron.com)"],
        dual_verified=True,
    )
    await corroborate_the_old_way(store, dual, "Ransomware.live + RansomLook", "RansomLook")

    await aggregate_cross_source_events()

    assert (await card(store, dual))["verification"] == "credible"
