"""Cross-source event aggregation (2.5).

Every collector wrote its items with ``source_count=1``, because each one only
knows about its own feed. The "multi-source credible" and "≥2 independent
sources" rules therefore almost never fired outside the two purpose-built
dual-source passes: five outlets reporting one breach stayed five separate
single-source P3s.

This pass runs after ingestion and looks across the whole recent window. It
deliberately does **not** merge records — analysts want to open each outlet's
article — it records that an item is corroborated, then re-derives verification
and priority from the corrected evidence count.

Corroboration requires all of:

* a shared event key — the same CVE, or titles similar enough by token overlap;
* a genuinely different source name; and
* a different link domain, so two Google News mirrors of one article (or a feed
  and its own fallback mirror) cannot corroborate each other.

Leak-site cards are the exception to the event key: their titles are mostly
boilerplate, so they need the same victim, group and date instead.
"""

from __future__ import annotations

import base64
import json
import re
import unicodedata
from collections import defaultdict
from difflib import SequenceMatcher
from typing import Any, Iterable
from urllib.parse import parse_qs, unquote, urlparse

from .collectors.ransom import (
    _CJK_LEGAL_SUFFIX_RE,
    _LEGAL_SUFFIXES,
    DEFAULT_DAY_GAP,
    GROUP_SIM_THRESHOLD,
    NAME_SIM_THRESHOLD,
    _group_key,
    _ransom_match,
    _similarity,
    _victim_day,
    _victim_domain,
    _victim_name_key,
)
from .database import apply_aggregation, items_for_aggregation, leak_site_items
from .ops import explain_priority
from .priority import assign_priority, assign_verification

# Similarity required between two titles before they count as the same event.
TITLE_JACCARD_MIN = 0.55
# Candidate pairs must share at least this many distinctive tokens.
BLOCKING_MIN_SHARED = 2
MIN_TOKENS = 4

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
_CJK_RE = re.compile(r"[㐀-鿿]")

# Classification prefixes and source badges the UI adds to titles; they would
# otherwise make unrelated items look similar.
_TITLE_NOISE = re.compile(
    r"^(?:[🇹🇼💰🪟🔐📰🔬📚🚨🏥🛡️⚙️🌑]+\s*)+|"
    r"^\[(?:KEV|即時\s*LIVE|LIVE|未核實)\]\s*|"
    r"(?:金融相關|微軟相關|勒索受害|勒索受駭)｜",
)

_STOPWORDS = frozenset(
    """
    the a an and or of for to in on at by with from into over after new news
    report reports reported say says said via amid as is are was were be been
    this that these those its it their his her they them we you your our
    security cyber cybersecurity attack attacks hack hacked hacker hackers
    vulnerability vulnerabilities flaw flaws bug bugs issue issues update
    updates patch patched fix fixes fixed release released advisory advisories
    warns warning warned alert alerts data
    """.split()
)


def _clean_title(title: str) -> str:
    t = _TITLE_NOISE.sub(" ", title or "")
    t = re.sub(r"https?://\S+", " ", t)
    return t


def title_tokens(title: str) -> set[str]:
    """Distinctive tokens of a headline.

    Generic security vocabulary is dropped — otherwise every advisory looks
    like every other advisory. CJK headlines have no spaces, so they are cut
    into bigrams instead.
    """
    text = _clean_title(title).lower()
    tokens = {t for t in re.findall(r"[a-z0-9][a-z0-9\-.]{3,}", text) if t not in _STOPWORDS}
    cjk = "".join(_CJK_RE.findall(text))
    tokens |= {cjk[i : i + 2] for i in range(len(cjk) - 1)}
    return tokens


def event_cves(item: dict[str, Any]) -> set[str]:
    found = set()
    if item.get("cve_id"):
        found.add(str(item["cve_id"]).upper())
    for field in ("title", "title_en", "summary"):
        found.update(m.upper() for m in _CVE_RE.findall(str(item.get(field) or "")))
    return found


def _registrable_host(host: str) -> str:
    s = (host or "").strip().lower().strip(".")
    s = re.sub(r"^www\d?\.", "", s)
    return s


def _is_gnews_host(host: str) -> bool:
    h = _registrable_host(host)
    return h == "news.google.com" or h.startswith("news.google.")


def _publisher_from_gnews(url: str) -> str:
    """Recover the publisher host from a Google News article/search URL.

    Item links are usually ``news.google.com/rss/articles/<base64>`` with the
    original URL embedded in the token; some feeds put it in ``?url=``. If we
    cannot unwrap, the caller keeps the google host so two opaque GNews items
    collapse to one domain rather than counting as two outlets.
    """
    parsed = urlparse(url or "")
    qs = parse_qs(parsed.query)
    for key in ("url", "u"):
        for raw in qs.get(key) or []:
            raw = unquote(raw)
            if raw.startswith("http"):
                host = _registrable_host(urlparse(raw).hostname or "")
                if host and "google." not in host:
                    return host
    m = re.search(r"/articles/([^/?]+)", parsed.path or "")
    if not m:
        return ""
    token = m.group(1)
    pad = "=" * ((4 - len(token) % 4) % 4)
    blob = b""
    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            blob = decoder(token + pad)
            break
        except Exception:
            continue
    if not blob:
        return ""
    text = blob.decode("utf-8", "replace") + "\n" + blob.decode("latin-1", "replace")
    for found in re.findall(r"https?://[^\s\x00-\x1f\"'<>\\]+", text):
        host = _registrable_host(urlparse(found).hostname or "")
        if host and "google." not in host:
            return host
    for run in re.findall(rb"[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/[^\x00-\x1f]*)?", blob):
        s = run.decode("ascii", "ignore")
        host = _registrable_host(s.split("/")[0])
        if host and "google." not in host and "." in host:
            return host
    return ""


def link_domain(url: str) -> str:
    s = (url or "").strip()
    host = ""
    if s:
        parsed = urlparse(s if "://" in s else f"https://{s}")
        host = _registrable_host(parsed.hostname or "")
        if not host:
            host = _registrable_host(re.sub(r"^[a-z]+://", "", s.lower()).split("/")[0])
    if _is_gnews_host(host):
        return _publisher_from_gnews(s) or "news.google.com"
    return host


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


_FAMILY_NOISE = re.compile(
    r"\b(ics|ot|google news|gnews|rss|indirect|dw|live|csv mirror|advisories)\b",
    re.I,
)


def _source_family(name: str) -> str:
    """Publisher stem: 'The Hacker News ICS' and 'The Hacker News' are one outlet."""
    s = _FAMILY_NOISE.sub(" ", name or "")
    s = re.sub(r"[^a-z0-9\u4e00-\u9fff]+", " ", s.lower())
    return re.sub(r"\s+", " ", s).strip()


def _same_publisher_family(a: str, b: str) -> bool:
    fa, fb = _source_family(a), _source_family(b)
    if not fa or not fb:
        return False
    if fa == fb:
        return True
    shorter, longer = (fa, fb) if len(fa) <= len(fb) else (fb, fa)
    return len(shorter) >= 8 and shorter in longer


def _listing(item: dict[str, Any]) -> dict[str, Any]:
    """The victim, group and date behind a leak-site card."""
    try:
        raw = json.loads(item.get("raw_json") or "{}")
    except json.JSONDecodeError:
        raw = {}
    return {
        "victim": raw.get("victim"),
        "group": raw.get("group"),
        "discovered": item.get("date_added"),
        "published": item.get("published_at"),
        "domain": _victim_domain(str(raw.get("website") or "")),
    }


def _exact_name(value: str) -> str:
    """A victim name for equality only: case, punctuation and legal form dropped.

    Unlike _victim_name_key() it keeps every script. That one erases Korean or
    Cyrillic, which would make unrelated victims "identical".
    """
    text = unicodedata.normalize("NFKC", value or "").casefold()
    words = "".join(
        c if unicodedata.category(c)[0] in "LMN" else " " for c in text
    ).split()
    name = "".join(w for w in words if w not in _LEGAL_SUFFIXES)
    return _CJK_LEGAL_SUFFIX_RE.sub("", name)


def _same_listing(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """Same victim, group and date, by the dual-source spec in collectors/ransom.

    _ransom_match() is not given the website: a shared domain would pass it on
    its own. A shared domain or an identical name only settles the victim here,
    so group and date are still checked.
    """
    x, y = _listing(a), _listing(b)
    name = _exact_name(str(x["victim"] or ""))
    identical = bool(name) and name == _exact_name(str(y["victim"] or ""))
    if identical or (x["domain"] and x["domain"] == y["domain"]):
        # Long enough to clear the fuzzy rule's minimum length.
        x["victim"] = y["victim"] = "same-victim"
    x.pop("domain")
    y.pop("domain")
    return _ransom_match(x, y) is not None


def _independent(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """Two items corroborate only if they are really separate reports."""
    if a.get("id") == b.get("id"):
        return False
    sa = (a.get("source_name") or "").strip().lower()
    sb = (b.get("source_name") or "").strip().lower()
    if not sa or not sb or sa == sb:
        return False
    if _same_publisher_family(a.get("source_name") or "", b.get("source_name") or ""):
        return False
    da, db_ = link_domain(a.get("url") or ""), link_domain(b.get("url") or "")
    if da and db_ and da == db_:
        return False
    if "leak-site" in (a.get("tags") or []) or "leak-site" in (b.get("tags") or []):
        return _same_listing(a, b)
    return True


def find_corroborations(items: list[dict[str, Any]]) -> dict[str, set[str]]:
    """Map item id → set of ids that independently report the same event."""
    by_cve: dict[str, list[dict]] = defaultdict(list)
    by_token: dict[str, list[dict]] = defaultdict(list)
    tokens: dict[str, set[str]] = {}

    for item in items:
        iid = item.get("id")
        if not iid:
            continue
        for cve in event_cves(item):
            by_cve[cve].append(item)
        tok = title_tokens(
            f"{item.get('title') or ''} {item.get('title_en') or ''}"
        )
        tokens[iid] = tok
        if len(tok) >= MIN_TOKENS:
            for t in tok:
                by_token[t].append(item)

    linked: dict[str, set[str]] = defaultdict(set)

    # Same CVE — the strongest and cheapest signal.
    for group in by_cve.values():
        if len(group) < 2:
            continue
        for a in group:
            for b in group:
                if _independent(a, b):
                    linked[a["id"]].add(b["id"])

    # Similar headlines, blocked on shared distinctive tokens.
    for item in items:
        iid = item.get("id")
        if not iid or len(tokens.get(iid, ())) < MIN_TOKENS:
            continue
        shared_counts: dict[str, int] = defaultdict(int)
        for t in tokens[iid]:
            for other in by_token.get(t, ()):
                oid = other.get("id")
                if oid and oid != iid:
                    shared_counts[oid] += 1
        for oid, shared in shared_counts.items():
            if shared < BLOCKING_MIN_SHARED or oid in linked[iid]:
                continue
            other = next((x for x in items if x.get("id") == oid), None)
            if other is None or not _independent(item, other):
                continue
            if _jaccard(tokens[iid], tokens[oid]) >= TITLE_JACCARD_MIN:
                linked[iid].add(oid)

    return {k: v for k, v in linked.items() if v}


def _source_names(items: Iterable[dict[str, Any]]) -> list[str]:
    seen: list[str] = []
    for it in items:
        name = (it.get("source_name") or "").strip()
        if name and name not in seen:
            seen.append(name)
    return seen


class _LeakSiteIndex:
    """Leak-site cards by group and day, to find a card's partners.

    The table only grows and demoted cards are looked at on every run, so the
    full _independent() check is kept for pairs that could pass it: compatible
    group, dates within DEFAULT_DAY_GAP, and a name or domain that could match.
    """

    def __init__(self, cards: list[dict[str, Any]]) -> None:
        self.keys: dict[str, tuple] = {}
        self.by_group_day: dict[tuple, list[dict]] = defaultdict(list)
        self.groups: set[str] = set()
        self._compatible: dict[str, list[str]] = {}
        for card in cards:
            listing = _listing(card)
            day = _victim_day(
                str(listing["discovered"] or ""), str(listing["published"] or "")
            )
            group = _group_key(str(listing["group"] or ""))
            if not day or not group:
                continue
            victim = str(listing["victim"] or "")
            self.keys[card["id"]] = (
                group, day, _exact_name(victim), listing["domain"], _victim_name_key(victim),
            )
            self.by_group_day[group, day.toordinal()].append(card)
            self.groups.add(group)

    def partners(self, card: dict[str, Any]):
        """Cards that independently report the same listing."""
        if card["id"] not in self.keys:
            return
        group, day, exact, domain, name = self.keys[card["id"]]
        if group not in self._compatible:
            self._compatible[group] = [
                g for g in self.groups
                if g == group or _similarity(group, g) >= GROUP_SIM_THRESHOLD
            ]
        today = day.toordinal()
        for g in self._compatible[group]:
            for d in range(today - DEFAULT_DAY_GAP, today + DEFAULT_DAY_GAP + 1):
                for other in self.by_group_day.get((g, d), ()):
                    _, _, o_exact, o_domain, o_name = self.keys[other["id"]]
                    could_match = (
                        (exact and exact == o_exact)
                        or (domain and domain == o_domain)
                        # quick_ratio() is never below the ratio() the rule uses.
                        or (
                            name and o_name
                            and SequenceMatcher(None, name, o_name).quick_ratio()
                            >= NAME_SIM_THRESHOLD
                        )
                    )
                    if could_match and _independent(card, other):
                        yield other


async def _recheck_leak_site_cards() -> tuple[int, list[tuple[dict, list[dict]]]]:
    """Apply today's rule to what earlier runs stored, however old.

    Returns how many cards lost their corroboration, and the demoted cards that
    qualify after all, each with its partners. Dual-source cards come from
    collectors/ransom, not from this pass.
    """
    cards = await leak_site_items()
    index = _LeakSiteIndex(cards)
    retracted = 0
    restorable = []
    for card in cards:
        # A list means this pass stored it: empty once retracted.
        corroborated_by = card.get("corroborated_by")
        if corroborated_by is None or "dual-source" in card["tags"]:
            continue
        if not corroborated_by:
            partners = list(index.partners(card))
            if partners:
                restorable.append((card, partners))
            continue
        if next(index.partners(card), None):
            continue
        await apply_aggregation(
            card["id"],
            sources=[card.get("source_name")],
            priority="P3",
            verification="unverified",
            admiralty="C3",
            rationale_zh="P3；撤銷跨來源佐證：沒有受害者、集團與日期相符的另一來源，列入複核",
            rationale_en="P3; corroboration retracted: no other source matches victim, group and date; queued for review",
            corroborated_by=[],
        )
        retracted += 1
    return retracted, restorable


async def aggregate_cross_source_events(
    *, window_days: int = 14, limit: int = 1200
) -> dict[str, Any]:
    """Re-score recent items that turn out to be independently corroborated."""
    items = await items_for_aggregation(days=window_days, limit=limit)
    by_id = {i["id"]: i for i in items if i.get("id")}
    linked = find_corroborations(items)

    retracted, restorable = await _recheck_leak_site_cards()
    # Demoted cards that qualify go through the same upgrade as fresh ones.
    for card, partners in restorable:
        by_id[card["id"]] = card
        for partner in partners:
            by_id.setdefault(partner["id"], partner)
            linked.setdefault(card["id"], set()).add(partner["id"])
    upgraded = 0
    priority_changes: dict[str, int] = defaultdict(int)

    for iid, partners in linked.items():
        item = by_id.get(iid)
        if not item:
            continue
        partner_items = [by_id[p] for p in partners if p in by_id]
        if not partner_items:
            continue

        sources = _source_names([item, *partner_items])
        source_count = len(sources)
        if source_count < 2:
            continue

        layer_id = item.get("layer_id") or "L6"
        in_kev = "kev" in (item.get("source_name") or "").lower()
        is_darkweb = "darkweb-indirect" in (item.get("tags") or [])

        verification, admiralty = assign_verification(
            in_kev=in_kev,
            layer_id=layer_id,
            source_count=source_count,
            is_darkweb_indirect=is_darkweb,
        )
        priority = assign_priority(
            in_kev=in_kev,
            known_ransomware_campaign=bool(item.get("known_ransomware_campaign")),
            is_ransomware=bool(item.get("is_ransomware")),
            is_tw_industry=bool(item.get("is_tw_industry")),
            epss=item.get("epss"),
            source_count=source_count,
            layer_id=layer_id,
            # Corroboration is exactly the condition that lifts the single-source
            # review hold, so force_p3_review is not re-applied here.
            verification=verification,
        )

        old_priority = item.get("priority")
        old_verification = item.get("verification")
        if (
            priority == old_priority
            and verification == old_verification
            and len(item.get("sources") or []) == source_count
        ):
            continue

        rz, re_ = explain_priority(
            priority=priority,
            in_kev=in_kev,
            is_ransomware=bool(item.get("is_ransomware")),
            is_tw_industry=bool(item.get("is_tw_industry")),
            epss=item.get("epss"),
            source_count=source_count,
            dual_verified=source_count >= 2,
            verification=verification,
        )
        others = ", ".join(s for s in sources if s != item.get("source_name"))
        rz = f"{rz}；跨來源佐證：{source_count} 個獨立來源（{others}）"
        re_ = f"{re_}; cross-source corroboration: {source_count} independent sources ({others})"

        await apply_aggregation(
            iid,
            sources=sources,
            priority=priority,
            verification=verification,
            admiralty=admiralty,
            rationale_zh=rz,
            rationale_en=re_,
            corroborated_by=[s for s in sources if s != item.get("source_name")],
        )
        upgraded += 1
        if priority != old_priority:
            priority_changes[f"{old_priority}->{priority}"] += 1

    return {
        "ok": True,
        "window_days": window_days,
        "examined": len(items),
        "clustered": len(linked),
        "rescored": upgraded,
        "retracted": retracted,
        "priority_changes": dict(priority_changes),
    }
