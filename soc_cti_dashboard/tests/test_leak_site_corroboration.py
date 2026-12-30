"""Leak-site cards corroborate only on the same victim, group and date.

Every tracker card shares the same title boilerplate (badge, 勒索受駭,
"claimed by <group>"), so headline similarity linked unrelated victims of one
gang and lifted a single-source Taiwan listing to P0.
"""

from datetime import datetime, timedelta

import pytest

from test_lifecycle_and_review import store  # noqa: F401

from backend.aggregate import aggregate_cross_source_events
from backend.collectors.ransom import _upsert_ransom_victim_item
from backend.config import TZ_TAIPEI

LIVE = ("ransomware-live", "Ransomware.live", "https://www.ransomware.live/x")
LOOK = ("ransomlook", "RansomLook", "https://www.ransomlook.io/y")


def days_ago(n):
    return (datetime.now(TZ_TAIPEI) - timedelta(days=n)).strftime("%Y-%m-%d")


async def listing(tracker, victim, group="qilin", age=1, website=""):
    source_id, source_name, url = tracker
    return await _upsert_ransom_victim_item(
        source_id=source_id,
        source_name=source_name,
        victim=victim,
        group=group,
        website=website,
        discovered=days_ago(age),
        url=url,
    )


async def card(store, item_id):
    return next(i for i in await store.query_intel(limit=50) if i["id"] == item_id)


async def test_unrelated_victims_of_one_group_do_not_corroborate(store):
    await store.init_db()
    asus = await listing(LIVE, "ASUS")
    await listing(LOOK, "Acer")

    await aggregate_cross_source_events()

    item = await card(store, asus)
    assert item["verification"] == "unverified"
    assert item["priority"] == "P3"


async def test_same_victim_group_and_date_corroborate(store):
    await store.init_db()
    first = await listing(LIVE, "Wistron Corporation", age=3)
    await listing(LOOK, "Wistron", age=1)

    await aggregate_cross_source_events()

    item = await card(store, first)
    assert item["verification"] == "credible"
    assert item["priority"] == "P0"


@pytest.mark.parametrize("other", [{"group": "akira"}, {"age": 10}])
async def test_same_victim_needs_the_same_group_and_date(store, other):
    await store.init_db()
    first = await listing(LIVE, "Wistron", website="wistron.com")
    await listing(LOOK, "Wistron", website="wistron.com", **other)

    await aggregate_cross_source_events()

    assert (await card(store, first))["verification"] == "unverified"


async def test_shared_website_identifies_a_short_victim_name(store):
    await store.init_db()
    first = await listing(LIVE, "ASUS", website="https://www.asus.com/tw")
    await listing(LOOK, "ASUSTeK Computer", website="asus.com")

    await aggregate_cross_source_events()

    assert (await card(store, first))["verification"] == "credible"
