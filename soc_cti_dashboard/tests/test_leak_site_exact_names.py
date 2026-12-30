"""An identical victim name needs no minimum length.

The dual-source spec ignores names under 5 characters in fuzzy matching. Two
trackers naming the very same victim are not a fuzzy match, and demoting them
(HBN / team13) was wrong.
"""

import pytest
from test_leak_site_corroboration import LIVE, LOOK, card, listing
from test_leak_site_retraction import corroborate_the_old_way
from test_lifecycle_and_review import store  # noqa: F401

from backend.aggregate import aggregate_cross_source_events


async def test_identical_short_names_keep_their_corroboration(store):
    await store.init_db()
    first = await listing(LIVE, "HBN", group="team13")
    await listing(LOOK, "HBN", group="team13")
    await corroborate_the_old_way(store, first, "Ransomware.live", "RansomLook")

    await aggregate_cross_source_events()

    assert (await card(store, first))["verification"] == "credible"


async def store_as_demoted(store, item_id, own):
    """What the retraction stored on a card it took corroboration from."""
    await store.apply_aggregation(
        item_id,
        sources=[own],
        priority="P3",
        verification="unverified",
        admiralty="C3",
        rationale_zh="P3；撤銷跨來源佐證",
        rationale_en="P3; corroboration retracted",
        corroborated_by=[],
    )


async def test_a_wrongly_demoted_old_card_is_corroborated_again(store):
    await store.init_db()
    first = await listing(LIVE, "HBN", group="team13", age=40)
    await listing(LOOK, "HBN", group="team13", age=40)
    await store_as_demoted(store, first, "Ransomware.live")

    await aggregate_cross_source_events()

    item = await card(store, first)
    assert (item["verification"], item["admiralty"]) == ("credible", "B2")
    assert item["sources"] == ["Ransomware.live", "RansomLook"]
    assert item["corroborated_by"] == ["RansomLook"]
    assert not item["title"].startswith("[未核實")


@pytest.mark.parametrize(
    "victim, other",
    [
        # Both erase to "" in the fuzzy rule's normalisation.
        ("신영", {"victim": "굿닥"}),
        ("법무법인 A", {"victim": "병원 A"}),
        ("HBN", {"victim": "HBM"}),
        ("HBN", {"victim": "HBN", "group": "akira"}),
        ("HBN", {"victim": "HBN", "age": 60}),
    ],
)
async def test_a_demoted_card_stays_down_without_a_real_match(store, victim, other):
    await store.init_db()
    first = await listing(LIVE, victim, group="team13", age=40)
    await listing(LOOK, **{"group": "team13", "age": 40, **other})
    await store_as_demoted(store, first, "Ransomware.live")

    await aggregate_cross_source_events()

    assert (await card(store, first))["verification"] == "unverified"


async def test_identical_non_latin_names_corroborate(store):
    await store.init_db()
    first = await listing(LIVE, "신영", group="exfs", age=40)
    await listing(LOOK, "신영", group="exfs", age=40)
    await store_as_demoted(store, first, "Ransomware.live")

    await aggregate_cross_source_events()

    assert (await card(store, first))["verification"] == "credible"
