"""STIX 2.1 export helpers for Metis TI Platform.

Convert IOC search results and AI cases to STIX 2.1 Bundles
for interoperability with MISP, OpenCTI, ThreatConnect, etc.

An IOC becomes an Indicator whose type says only what Metis actually knows: "unknown"
unless the caller passes a verdict. Looking an IOC up is not evidence that it is
malicious, and a TIP that ingests these bundles would otherwise fill with false positives.
"""
import ipaddress
import json
import logging
import re
import time
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

try:
    from stix2 import (
        Bundle, ExternalReference, Identity, Indicator, Note, Sighting,
        TLP_AMBER, TLP_GREEN, TLP_RED, TLP_WHITE,
    )
    _STIX2_AVAILABLE = True
except ImportError:
    _STIX2_AVAILABLE = False

logger = logging.getLogger(__name__)

# Số lần "đã thấy" của một IOC: nhận danh sách giá trị, trả {giá trị: {count, first_seen, last_seen}} chỉ cho IOC có số liệu.
SightingsLookup = Callable[[Sequence[str]], Mapping[str, Mapping[str, Any]]]
_MAX_SIGHTING_COUNT = 999_999_999  # trần `count` của STIX 2.1

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_METIS_IDENTITY_ID = "identity--4a2a0da3-6a81-4e1f-9db9-b66fc23e1e3b"
# Fixed timestamps keep the identity identical across exports; otherwise a TIP sees a new version every time.
_IDENTITY_TS = "2025-01-01T00:00:00.000Z"

# STIX 2.1 indicator-type vocabulary, keyed by the verdict names Metis uses.
_VERDICT_TO_TYPE = {
    "malicious": "malicious-activity",
    "suspicious": "anomalous-activity",
    "benign": "benign",
    "unknown": "unknown",
}

_HASH_TYPES = {32: ("md5", "MD5"), 40: ("sha1", "'SHA-1'"), 64: ("sha256", "'SHA-256'"), 128: ("sha512", "'SHA-512'")}
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$", re.I)
_URL_RE = re.compile(r"^(?:https?|ftp)://\S+$", re.I)
_MAX_URL_LEN = 2048


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _metis_identity():
    return Identity(
        id=_METIS_IDENTITY_ID,
        created=_IDENTITY_TS,
        modified=_IDENTITY_TS,
        name="Metis TI Platform",
        identity_class="system",
        description="Metis Threat Intelligence Platform",
    )


def _stix_escape(value: str) -> str:
    """Escape a value for a STIX pattern string literal: the backslash first, then the quote."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _classify(ioc: str) -> Optional[Tuple[str, str, str]]:
    """(canonical value, type label, STIX pattern) for a supported IOC, or None."""
    ioc = (ioc or "").strip()
    if not ioc or "%" in ioc:
        return None
    try:
        addr = ipaddress.ip_address(ioc)
    except ValueError:
        addr = None
    if addr is not None:
        kind = "ipv4-addr" if addr.version == 4 else "ipv6-addr"
        value = str(addr)
        return value, kind, f"[{kind}:value = '{value}']"
    if len(ioc) in _HASH_TYPES and re.fullmatch(r"[0-9a-fA-F]+", ioc):
        label, prop = _HASH_TYPES[len(ioc)]
        value = ioc.lower()
        return value, label, f"[file:hashes.{prop} = '{value}']"
    if len(ioc) <= _MAX_URL_LEN and _URL_RE.match(ioc):
        return ioc, "url", f"[url:value = '{_stix_escape(ioc)}']"
    if _DOMAIN_RE.match(ioc):
        value = ioc.lower()
        return value, "domain-name", f"[domain-name:value = '{value}']"
    return None


def _tlp_marking(tlp: Optional[str]):
    """stix2 marking-definition for a TLP level name, or None for "no marking"."""
    name = (tlp or "").strip().lower()
    if not name:
        return None
    markings = {"white": TLP_WHITE, "clear": TLP_WHITE, "green": TLP_GREEN, "amber": TLP_AMBER, "red": TLP_RED}
    if name not in markings:
        raise ValueError(f"Unknown TLP level {tlp!r}: use white, green, amber or red.")
    return markings[name]


def _entry(item: Any) -> Dict[str, Any]:
    """Normalise one indicator: a plain string or {value, verdict, confidence, description}."""
    verdict = confidence = description = None
    if isinstance(item, dict):
        raw = item.get("value") or item.get("ioc") or item.get("indicator")
        verdict, confidence, description = item.get("verdict"), item.get("confidence"), item.get("description")
    else:
        raw = item
    verdict = str(verdict or "unknown").strip().lower()
    try:
        confidence = None if confidence in (None, "") else max(0, min(100, int(confidence)))
    except (TypeError, ValueError):
        confidence = None
    return {
        "value": str(raw or "").strip(),
        "verdict": verdict if verdict in _VERDICT_TO_TYPE else "unknown",
        "confidence": confidence,
        "description": str(description or "").strip()[:500],
    }


def _build_indicators(
    items: Iterable[Any],
    default_description: str,
    marking=None,
    external_references: Optional[list] = None,
) -> Tuple[list, List[str]]:
    """Indicators for the supported IOCs in `items`, plus the values that had to be skipped."""
    indicators: list = []
    skipped: List[str] = []
    seen = set()
    valid_from = _now()
    for item in items:
        entry = _entry(item)
        classified = _classify(entry["value"])
        if classified is None:
            if entry["value"]:
                skipped.append(entry["value"][:200])
            continue
        value, label, pattern = classified
        if pattern in seen:
            continue
        seen.add(pattern)
        props: Dict[str, Any] = {
            "created_by_ref": _METIS_IDENTITY_ID,
            "name": value,
            "description": entry["description"] or default_description,
            "pattern": pattern,
            "pattern_type": "stix",
            "valid_from": valid_from,
            "indicator_types": [_VERDICT_TO_TYPE[entry["verdict"]]],
            "labels": [label],
        }
        if entry["confidence"] is not None:
            props["confidence"] = entry["confidence"]
        if marking is not None:
            props["object_marking_refs"] = [marking.id]
        if external_references:
            props["external_references"] = external_references
        try:
            indicators.append(Indicator(**props))
        except Exception:
            # One malformed IOC must not sink the whole export.
            skipped.append(entry["value"][:200])
    return indicators, skipped


def _build_sightings(indicators: list, lookup: Optional[SightingsLookup], marking=None) -> list:
    """Một đối tượng `sighting` tóm tắt (summary=true) cho mỗi indicator mà `lookup` có số liệu.

    Chỉ số lần và mốc đầu/cuối được xuất; người ghi nhận và ghi chú ở lại trong Metis. Dữ liệu này là phần của
    tổ chức (cho biết IOC đã chạm tới mạng nội bộ) nên người gọi phải chủ động bật, mặc định không có `lookup`.
    """
    if lookup is None or not indicators:
        return []
    found = lookup([indicator.name for indicator in indicators]) or {}
    sightings: list = []
    for indicator in indicators:
        data = found.get(indicator.name)
        if not data:
            continue
        try:
            count = min(int(data["count"]), _MAX_SIGHTING_COUNT)
        except (KeyError, TypeError, ValueError):
            continue
        first_seen, last_seen = data.get("first_seen"), data.get("last_seen")
        if count < 1 or not first_seen or not last_seen:  # thiếu một mốc là dữ liệu hỏng: không xuất sighting nửa vời
            continue
        props: Dict[str, Any] = {
            "created_by_ref": _METIS_IDENTITY_ID,
            "sighting_of_ref": indicator.id,
            "where_sighted_refs": [_METIS_IDENTITY_ID],
            "first_seen": first_seen,
            "last_seen": last_seen,
            "count": count,
            "summary": True,
            "description": f"Recorded {count} time(s) by Metis analysts as seen in the monitored environment.",
        }
        if marking is not None:
            props["object_marking_refs"] = [marking.id]
        try:
            sightings.append(Sighting(**props))
        except Exception:
            # Một dòng số liệu hỏng không được làm hỏng cả gói xuất.
            logger.warning("STIX: bỏ qua sighting của %s vì dữ liệu không hợp lệ", indicator.name, exc_info=True)
    return sightings


def _make_bundle(objects: list, marking=None, skipped: Optional[List[str]] = None) -> Dict:
    members = [_metis_identity()] + ([marking] if marking is not None else []) + list(objects)
    extra = {"x_metis_skipped": skipped} if skipped else {}
    return json.loads(Bundle(*members, allow_custom=True, **extra).serialize())


# ---------------------------------------------------------------------------
# Main export functions
# ---------------------------------------------------------------------------

def iocs_to_stix_bundle(
    indicators: List[Any],
    source_name: str = "Metis TI Platform",
    tlp: Optional[str] = None,
    sightings_lookup: Optional[SightingsLookup] = None,
) -> Dict:
    """Chuyển danh sách IOC thành STIX 2.1 Bundle JSON.

    Mỗi phần tử là chuỗi IOC (type "unknown") hoặc dict {value, verdict, confidence, description}
    với verdict là malicious / suspicious / benign / unknown. IOC không hợp lệ bị bỏ qua và được
    liệt kê trong thuộc tính tùy biến `x_metis_skipped` của bundle. `tlp` là white/green/amber/red
    hoặc rỗng (không gắn marking); giá trị khác gây ValueError. Có `sightings_lookup` thì mỗi indicator đã được
    ghi nhận "đã thấy trong mạng" kèm một đối tượng `sighting` tóm tắt.
    """
    if not _STIX2_AVAILABLE:
        return {"error": "stix2 library not installed. Run: pip install stix2"}
    marking = _tlp_marking(tlp)
    objects, skipped = _build_indicators(indicators, f"IOC extracted from {source_name}", marking)
    objects = objects + _build_sightings(objects, sightings_lookup, marking)
    return _make_bundle(objects, marking, skipped)


def results_to_stix_bundle(
    query: str,
    results: Dict[str, Any],
    provider_names: Optional[List[str]] = None,
    verdict: str = "unknown",
    confidence: Optional[int] = None,
    tlp: Optional[str] = None,
) -> Dict:
    """Chuyển kết quả IOC lookup thành STIX 2.1 Bundle."""
    if not _STIX2_AVAILABLE:
        return {"error": "stix2 library not installed. Run: pip install stix2"}
    marking = _tlp_marking(tlp)
    ext_refs = [
        ExternalReference(source_name=name, description=f"Source: {name}")
        for name in (provider_names or [])[:10]
    ]
    objects, _ = _build_indicators(
        [{"value": query, "verdict": verdict, "confidence": confidence}],
        f"IOC lookup result for {query}",
        marking,
        ext_refs or None,
    )
    if not objects:
        return {"error": f"Cannot determine STIX pattern for query: {query}"}
    return _make_bundle(objects, marking)


def case_to_stix_bundle(
    case: Dict[str, Any],
    evidence: Optional[List[Dict]] = None,
    tlp: Optional[str] = None,
    sightings_lookup: Optional[SightingsLookup] = None,
) -> Dict:
    """Chuyển AI case + evidence thành STIX 2.1 Bundle.

    IOC nêu trong case không có verdict nên được xuất với type "unknown".
    """
    if not _STIX2_AVAILABLE:
        return {"error": "stix2 library not installed. Run: pip install stix2"}
    marking = _tlp_marking(tlp)
    evidence = evidence or []

    # Collect IOCs from evidence
    ioc_set = set()
    for ev in evidence:
        for ioc in (ev.get("iocs") or []):
            if ioc:
                ioc_set.add(str(ioc).strip())

    # Also scan case title/content for obvious IOC patterns
    for field in ("title", "summary", "description", "content"):
        text = str(case.get(field) or "")
        for token in re.split(r"[\s,;|\"'`]+", text):
            token = token.strip(".,;!?[](){}\"'`<>")
            if token and _classify(token):
                ioc_set.add(token)

    indicators, skipped = _build_indicators(sorted(ioc_set), "IOC mentioned in a Metis AI case", marking)
    objects: list = list(indicators) + _build_sightings(indicators, sightings_lookup, marking)

    # Note for case metadata
    case_title = str(case.get("title") or case.get("name") or "AI Case")
    case_content = str(case.get("summary") or case.get("description") or "")
    if case_title or case_content:
        note_props: Dict[str, Any] = {
            "created_by_ref": _METIS_IDENTITY_ID,
            "abstract": case_title[:256],
            "content": case_content[:4000] or case_title,
            "object_refs": [i.id for i in indicators] or [_METIS_IDENTITY_ID],
        }
        if marking is not None:
            note_props["object_marking_refs"] = [marking.id]
        objects.append(Note(**note_props))

    return _make_bundle(objects, marking, skipped)
