"""STIX 2.1 export helpers for Metis TI Platform.

Convert IOC search results and AI cases to STIX 2.1 Bundles
for interoperability with MISP, OpenCTI, ThreatConnect, etc.
"""
import json
import re
import time
from typing import Any, Dict, List, Optional

try:
    import stix2
    from stix2 import (
        Bundle, Identity, Indicator, Malware, ThreatActor,
        Relationship, ExternalReference, Note,
    )
    _STIX2_AVAILABLE = True
except ImportError:
    _STIX2_AVAILABLE = False

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_METIS_IDENTITY_ID = "identity--4a2a0da3-6a81-4e1f-9db9-b66fc23e1e3b"


def _metis_identity() -> Dict:
    if not _STIX2_AVAILABLE:
        return {}
    return json.loads(Identity(
        id=_METIS_IDENTITY_ID,
        name="Metis TI Platform",
        identity_class="system",
        description="Metis Threat Intelligence Platform",
    ).serialize())


def _ioc_to_pattern(ioc: str) -> Optional[str]:
    """Chuyển IOC string thành STIX pattern."""
    ioc = (ioc or "").strip()
    if not ioc:
        return None
    # IPv4
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ioc):
        return f"[ipv4-addr:value = '{ioc}']"
    # IPv6
    if ":" in ioc and re.match(r"^[0-9a-fA-F:]+$", ioc):
        return f"[ipv6-addr:value = '{ioc}']"
    # MD5
    if re.match(r"^[0-9a-fA-F]{32}$", ioc):
        return f"[file:hashes.MD5 = '{ioc}']"
    # SHA-1
    if re.match(r"^[0-9a-fA-F]{40}$", ioc):
        return f"[file:hashes.'SHA-1' = '{ioc}']"
    # SHA-256
    if re.match(r"^[0-9a-fA-F]{64}$", ioc):
        return f"[file:hashes.'SHA-256' = '{ioc}']"
    # URL
    if ioc.startswith(("http://", "https://", "ftp://")):
        safe = ioc.replace("'", "\\'")
        return f"[url:value = '{safe}']"
    # Domain
    if re.match(r"^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$", ioc):
        return f"[domain-name:value = '{ioc}']"
    return None


def _ioc_type(ioc: str) -> str:
    ioc = (ioc or "").strip()
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ioc):
        return "ipv4-addr"
    if ":" in ioc and re.match(r"^[0-9a-fA-F:]+$", ioc):
        return "ipv6-addr"
    if re.match(r"^[0-9a-fA-F]{32}$", ioc):
        return "md5"
    if re.match(r"^[0-9a-fA-F]{40}$", ioc):
        return "sha1"
    if re.match(r"^[0-9a-fA-F]{64}$", ioc):
        return "sha256"
    if ioc.startswith(("http://", "https://")):
        return "url"
    return "domain-name"


# ---------------------------------------------------------------------------
# Main export functions
# ---------------------------------------------------------------------------

def iocs_to_stix_bundle(
    indicators: List[str],
    source_name: str = "Metis TI Platform",
    tlp_white: bool = True,
) -> Dict:
    """Chuyển danh sách IOC strings thành STIX 2.1 Bundle JSON."""
    if not _STIX2_AVAILABLE:
        return {"error": "stix2 library not installed. Run: pip install stix2"}

    objects = [_metis_identity()]
    seen = set()

    for ioc in indicators:
        ioc = (ioc or "").strip()
        if not ioc or ioc in seen:
            continue
        seen.add(ioc)

        pattern = _ioc_to_pattern(ioc)
        if not pattern:
            continue

        ioc_t = _ioc_type(ioc)
        indicator = Indicator(
            created_by_ref=_METIS_IDENTITY_ID,
            name=ioc,
            description=f"IOC extracted from {source_name}",
            pattern=pattern,
            pattern_type="stix",
            valid_from=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            indicator_types=["malicious-activity"],
            labels=[ioc_t],
        )
        objects.append(json.loads(indicator.serialize()))

    bundle = Bundle(*objects, allow_custom=True)
    return json.loads(bundle.serialize())


def results_to_stix_bundle(
    query: str,
    results: Dict[str, Any],
    provider_names: Optional[List[str]] = None,
) -> Dict:
    """Chuyển kết quả IOC lookup thành STIX 2.1 Bundle."""
    if not _STIX2_AVAILABLE:
        return {"error": "stix2 library not installed. Run: pip install stix2"}

    objects = [_metis_identity()]
    pattern = _ioc_to_pattern(query)
    if not pattern:
        return {"error": f"Cannot determine STIX pattern for query: {query}"}

    ioc_t = _ioc_type(query)
    ext_refs = []
    if provider_names:
        for name in provider_names[:10]:
            ext_refs.append(ExternalReference(source_name=name, description=f"Source: {name}"))

    indicator = Indicator(
        created_by_ref=_METIS_IDENTITY_ID,
        name=query,
        description=f"IOC lookup result for {query}",
        pattern=pattern,
        pattern_type="stix",
        valid_from=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        indicator_types=["malicious-activity"],
        labels=[ioc_t],
        external_references=ext_refs or None,
    )
    objects.append(json.loads(indicator.serialize()))

    bundle = Bundle(*objects, allow_custom=True)
    return json.loads(bundle.serialize())


def case_to_stix_bundle(
    case: Dict[str, Any],
    evidence: Optional[List[Dict]] = None,
) -> Dict:
    """Chuyển AI case + evidence thành STIX 2.1 Bundle."""
    if not _STIX2_AVAILABLE:
        return {"error": "stix2 library not installed. Run: pip install stix2"}

    objects = [_metis_identity()]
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
            if token and _ioc_to_pattern(token):
                ioc_set.add(token)

    indicator_ids = []
    for ioc in sorted(ioc_set):
        pattern = _ioc_to_pattern(ioc)
        if not pattern:
            continue
        ioc_t = _ioc_type(ioc)
        indicator = Indicator(
            created_by_ref=_METIS_IDENTITY_ID,
            name=ioc,
            pattern=pattern,
            pattern_type="stix",
            valid_from=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            indicator_types=["malicious-activity"],
            labels=[ioc_t],
        )
        obj = json.loads(indicator.serialize())
        objects.append(obj)
        indicator_ids.append(obj["id"])

    # Note for case metadata
    case_title = str(case.get("title") or case.get("name") or "AI Case")
    case_content = str(case.get("summary") or case.get("description") or "")
    if case_title or case_content:
        note = Note(
            created_by_ref=_METIS_IDENTITY_ID,
            abstract=case_title[:256],
            content=case_content[:4000] or case_title,
            object_refs=indicator_ids if indicator_ids else [_METIS_IDENTITY_ID],
        )
        objects.append(json.loads(note.serialize()))

    bundle = Bundle(*objects, allow_custom=True)
    return json.loads(bundle.serialize())
