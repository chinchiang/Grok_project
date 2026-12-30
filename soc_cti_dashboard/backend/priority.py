"""
P0–P3 exclusive priority assignment (first match wins, no mixing).

  P0  KEV + known ransomware campaign
      OR TW electronics/semi watchlist + ransomware AND verification in (confirmed, credible)
      OR TW industry + KEV
  P1  In CISA KEV and not already P0  (never mixed into P2/P3)
  P2  Not KEV; EPSS >= threshold (config) OR multi-source credible
  P3  Everything else, AND single-source unverified OSINT/dark-web
      (force_p3_review=True) — never elevate to P0/P1 on keyword alone

Important:
  Unverified single-source X / leak-site / dual-track news MUST pass
  force_p3_review=True so Acer+ransomware-style watchlist hits stay P3
  until dual-sourced. Priority is not proof; verification is separate.

  TW + ransomware alone is NOT P0 unless verification is confirmed/credible
  (aligns with README: 已核實／多源 且台灣電子／半導體 + 勒索).

Verification:
  confirmed / credible / unverified + Admiralty hint
"""

from __future__ import annotations

import re
from typing import Any

from .config import (
    EPSS_P2_THRESHOLD,
    FINANCE_WATCHLIST,
    FINANCE_WORD_PATTERNS,
    MICROSOFT_WATCHLIST,
    RANSOMWARE_KEYWORDS,
    SOURCE_CLASS_MEDIA,
    SOURCE_CLASS_OFFICIAL_GOV,
    SOURCE_CLASS_RESEARCH,
    SOURCE_CLASS_VENDOR_PSIRT,
    TW_ELECTRONICS_WATCHLIST,
)

# R3-1: source-reliability classes allowed to be "credible" on a single source.
# Trade press / community / OSINT must be corroborated (>= 2 independent sources)
# before they can satisfy the TW+ransomware P0 gate in assign_priority().
SINGLE_SOURCE_CREDIBLE_CLASSES = frozenset(
    {SOURCE_CLASS_OFFICIAL_GOV, SOURCE_CLASS_VENDOR_PSIRT, SOURCE_CLASS_RESEARCH}
)


def text_blob(*parts: str | None) -> str:
    return " ".join(p for p in parts if p).lower()


_CJK_RE = re.compile(r"[㐀-鿿豈-﫿]")

# Market context required before a bare Taiwan ticker counts as a company hit.
_TICKER_CONTEXT = (
    r"twse|tpex|tse|otc|taiex|"
    r"台股|臺股|股票代號|股票代碼|股號|代號|代碼|上市|上櫃|股價|台證|臺證"
)

_alias_re_cache: dict[str, re.Pattern[str]] = {}

# CJK names that also occur across the seam of ordinary words.
_CJK_GUARDS = {
    "矽品": r"(?<!晶)矽品(?![質牌項])",  # 多晶矽品質 is about silicon quality
}


def _alias_regex(alias: str) -> re.Pattern[str]:
    """Compile an alias into a false-positive-resistant matcher (2.2).

    Three modes, chosen by the alias itself:

    * numeric  — a Taiwan ticker. A bare 4-digit run matches CVE ids, dates and
      byte counts far more often than a listed company, so a ticker only counts
      next to market context ("TWSE 2330", "2330.TW", "(2330)"). When the
      company name is present the name alias already matches, so this costs
      almost no recall.
    * CJK      — substring. Word boundaries are meaningless between Han
      characters, and CJK company names are distinctive enough on their own.
    * ASCII    — boundary-anchored, so "acer" no longer fires on "tracer",
      "umc" on "documcenter", or "gigabyte" on the "hundreds of gigabytes of
      your files" boilerplate every leak-site post carries. Aliases are
      stripped first, which also retires the trailing-space hack ("msi ",
      "rdp ") and lets those match at a comma or full stop as well.

    Two suffixes let an alias opt out of the strict tail boundary, because
    inflection rules cannot be inferred — "threat actors" must match while
    "gigabytes" must not:

    * ``storm-`` (trailing hyphen) — prefix match, for enumerated actor names
      such as ``storm-1175``.
    * ``threat actor*`` (trailing asterisk) — allow a short inflection tail,
      for phrases that are routinely pluralised.
    """
    cached = _alias_re_cache.get(alias)
    if cached is not None:
        return cached

    a = alias.strip()
    if a.isdigit():
        esc = re.escape(a)
        pattern = re.compile(
            rf"(?:{_TICKER_CONTEXT})[^0-9a-z]{{0,8}}{esc}(?![0-9])"
            rf"|(?<![0-9]){esc}\s*\.\s*tw(?![a-z])"
            rf"|[（(]\s*{esc}\s*[）)]",
            re.I,
        )
    elif _CJK_RE.search(a):
        pattern = re.compile(_CJK_GUARDS.get(a, re.escape(a)))
    elif a.endswith("-"):
        pattern = re.compile(rf"(?<![0-9a-z]){re.escape(a)}", re.I)
    elif a.endswith("*"):
        pattern = re.compile(
            rf"(?<![0-9a-z]){re.escape(a[:-1])}[a-z]{{0,3}}(?![0-9a-z])", re.I
        )
    else:
        pattern = re.compile(rf"(?<![0-9a-z]){re.escape(a)}(?![0-9a-z])", re.I)

    _alias_re_cache[alias] = pattern
    return pattern


def _match_watchlist(text: str, watchlist: list[dict[str, Any]]) -> list[dict[str, str]]:
    hits: list[dict[str, str]] = []
    for ent in watchlist:
        for alias in ent["aliases"]:
            if _alias_regex(alias).search(text):
                hits.append(
                    {
                        "key": ent["key"],
                        "matched": alias.strip(),
                        "tier": ent.get("tier", ""),
                    }
                )
                break
    return hits


def match_tw_entities(text: str) -> list[dict[str, str]]:
    return _match_watchlist(text, TW_ELECTRONICS_WATCHLIST)


def _scrub_finance_false_positives(text: str) -> str:
    """Strip CISA-style critical-infrastructure sector laundry lists.

    ICS advisories often enumerate sectors like
    ``…; Healthcare and Public Health; Financial Services; Government…``
    which must not flag every ICS advisory as finance intel.
    """
    t = text
    # Semicolon / slash separated "Financial Services" in multi-sector lists
    t = re.sub(r"(?<=[;/|])\s*Financial Services\b", " ", t, flags=re.I)
    t = re.sub(r"\bFinancial Services\s*(?=[;/|])", " ", t, flags=re.I)
    t = re.sub(
        r"\b(?:Commercial Facilities|Communications|Critical Manufacturing|"
        r"Dams|Defense Industrial Base|Emergency Services|Energy|"
        r"Financial Services|Food and Agriculture|Government Facilities|"
        r"Healthcare and Public Health|Information Technology|"
        r"Nuclear Reactors|Transportation Systems|Water and Wastewater)\b",
        " ",
        t,
        flags=re.I,
    )
    # 中文關鍵基礎設施領域列舉中的「金融服務」
    t = re.sub(r"關鍵基礎設施領域[：:][^\n]{0,200}", " ", t)
    t = re.sub(r"金融服務[；;、,/]", " ", t)
    return t


def match_finance_entities(text: str) -> list[dict[str, str]]:
    cleaned = _scrub_finance_false_positives(text)
    # Drop leak-dump boilerplate that is not a finance-sector victim signal
    cleaned = re.sub(
        r"\bfinancial\s+(documents?|data|information|records?|files?|"
        r"reporting|accounting|planning|statements?)\b",
        " ",
        cleaned,
        flags=re.I,
    )
    hits = _match_watchlist(cleaned, FINANCE_WATCHLIST)
    seen = {h["key"] for h in hits}
    low = cleaned.lower()
    for pat, key, tier in FINANCE_WORD_PATTERNS:
        m = re.search(pat, low, flags=re.I)
        if not m:
            continue
        if key in seen:
            continue
        hits.append({"key": key, "matched": m.group(0), "tier": tier})
        seen.add(key)
    return hits


def match_microsoft_entities(
    text: str, vendor: str = "", product: str = ""
) -> list[dict[str, str]]:
    v = (vendor or "").strip().lower()
    p = (product or "").strip().lower()
    is_ms_vendor = v in ("microsoft", "microsoft corporation") or v.startswith(
        "microsoft "
    )

    if is_ms_vendor:
        blob = text_blob(text, vendor, product)
        hits = _match_watchlist(blob, MICROSOFT_WATCHLIST)
        if not any(h["key"] == "microsoft" for h in hits):
            hits.append(
                {
                    "key": "microsoft",
                    "matched": vendor or "Microsoft",
                    "tier": "vendor",
                }
            )
        return hits

    if v:
        short = text_blob(product, (text or "")[:220])
        hits = _match_watchlist(short, MICROSOFT_WATCHLIST)
        weak_aliases = {"microsoft", "microsoft edge", "微軟"}
        strong_keys = {
            "exchange",
            "azure",
            "m365",
            "identity",
            "windows",
            "security_stack",
            "server_apps",
            "threat_intel",
        }
        filtered: list[dict[str, str]] = []
        for h in hits:
            matched = (h.get("matched") or "").lower()
            if matched in weak_aliases or h.get("key") == "microsoft":
                continue
            if h.get("key") in strong_keys:
                filtered.append(h)
        return filtered

    hits = _match_watchlist(text_blob(text, product), MICROSOFT_WATCHLIST)
    if p and not hits:
        ms_product = re.search(
            r"\b(exchange|sharepoint|azure|windows server|sql server|active directory|office 365|microsoft 365|entra)\b",
            p,
        )
        if ms_product:
            hits.append(
                {
                    "key": "server_apps",
                    "matched": ms_product.group(0),
                    "tier": "product",
                }
            )
    return hits


def is_ransomware_text(text: str) -> bool:
    """Whole-word / CJK-substring match — 'ransom' must not fire on 'RansomLook'."""
    t = text or ""
    low = t.lower()
    for k in RANSOMWARE_KEYWORDS:
        kl = k.lower()
        if _CJK_RE.search(k):
            if kl in low:
                return True
        elif re.search(rf"(?<![0-9a-z]){re.escape(kl)}(?![0-9a-z])", low):
            return True
    return False


def assign_priority(
    *,
    in_kev: bool,
    known_ransomware_campaign: bool,
    is_ransomware: bool,
    is_tw_industry: bool,
    epss: float | None,
    source_count: int,
    layer_id: str,
    force_p3_review: bool = False,
    verification: str = "unverified",
) -> str:
    """Return exactly one of P0|P1|P2|P3 — exclusive, first match wins.

    verification is required for the TW+ransomware P0 path so that
    unverified / single-source OSINT cannot auto-elevate to "immediate action".
    """
    # Spec: single-source unverified OSINT/dark-web → P3 review queue only
    if force_p3_review:
        return "P3"

    # P0 first
    if in_kev and known_ransomware_campaign:
        return "P0"
    # TW + ransomware → P0 only when already confirmed/credible (README alignment)
    if is_tw_industry and is_ransomware and verification in ("confirmed", "credible"):
        return "P0"
    if is_tw_industry and in_kev:
        return "P0"

    # P1: pure KEV without P0 elevation — never mixed into P2
    if in_kev:
        return "P1"

    # P2: predictive / multi-source
    if epss is not None and epss >= EPSS_P2_THRESHOLD:
        return "P2"
    if source_count >= 2 and layer_id in ("L2", "L3", "L6", "L7", "T2", "T3", "T6", "T7"):
        return "P2"
    if is_ransomware and source_count >= 2:
        return "P2"

    return "P3"


def assign_verification(
    *,
    in_kev: bool,
    layer_id: str,
    source_count: int,
    is_darkweb_indirect: bool,
    source_class: str = SOURCE_CLASS_MEDIA,
) -> tuple[str, str]:
    """Return (verification, admiralty) — reliability and credibility kept separate.

    source_class is the Admiralty *source reliability* axis. Layers mix
    authorities with trade press, so the layer alone cannot justify
    single-source credibility (L1 is not automatically confirmed unless
    in_kev). Only SINGLE_SOURCE_CREDIBLE_CLASSES may be credible on one
    source. Media/OSINT need >= 2 independent sources, which keeps a lone
    news article that merely mentions a watchlist name + "ransomware" out
    of the P0 gate.
    """
    if in_kev:
        return "confirmed", "A1"

    if is_darkweb_indirect:
        if source_count >= 2:
            return "credible", "B2"
        return "unverified", "C3"

    if source_count >= 2:
        return "credible", "B2"
    # Reliability is the source class, not the layer: L1 mixes KEV-grade
    # catalogs with CISA News / NSA Google News, and research feeds also
    # live on L6. Official / PSIRT / first-party research may be credible
    # on one report; media / community / OSINT may not.
    if source_class in SINGLE_SOURCE_CREDIBLE_CLASSES:
        return "credible", "B2"
    return "unverified", "C3"


def enrich_flags(
    title: str, summary: str, vendor: str = "", product: str = ""
) -> dict[str, Any]:
    # Ignore UI classification prefixes so re-tagging is not self-reinforcing
    title_clean = re.sub(
        r"^(?:💰\s*金融相關｜|🪟\s*微軟相關｜|🇹🇼\s*)+",
        "",
        title or "",
    )
    blob = text_blob(title_clean, summary, vendor, product)
    tw = match_tw_entities(blob)
    finance = match_finance_entities(blob)
    ms = match_microsoft_entities(blob, vendor=vendor, product=product)
    ransomware = is_ransomware_text(blob)
    return {
        "is_ransomware": ransomware,
        "is_tw_industry": len(tw) > 0,
        "tw_entities": tw,
        "is_finance": len(finance) > 0,
        "finance_entities": finance,
        "is_microsoft": len(ms) > 0,
        "ms_entities": ms,
    }
