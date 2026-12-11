"""TAXII 2.1 client for Metis TI Platform.

Pull STIX objects from public TAXII servers:
- MITRE ATT&CK (cti-taxii.mitre.org)
- CISA KEV (via TAXII endpoint when available)
- User-configured custom servers
"""
import json
import logging
import os
import time
from typing import Any, Dict, List, Optional

logger = logging.getLogger("metis.taxii")

# ---------------------------------------------------------------------------
# Public TAXII server registry
# ---------------------------------------------------------------------------

PUBLIC_TAXII_SERVERS: Dict[str, Dict] = {
    "mitre-attack": {
        "url": "https://cti-taxii.mitre.org/taxii/",
        "api_root": "https://cti-taxii.mitre.org/stix/",
        "label": "MITRE ATT&CK",
        "collections": {
            "enterprise-attack": "95ecc380-afe9-11e4-9b6c-751b66dd541e",
            "mobile-attack":     "2f669986-b40b-4423-b720-4396ca6a462b",
            "ics-attack":        "02c3ef24-9cd4-48f3-a99f-b74ce24f1d34",
        },
        "auth": None,
        "note": "MITRE ATT&CK STIX/TAXII feed — no auth required",
    },
}

# ---------------------------------------------------------------------------
# User-configured servers (in-memory, persisted in DB via main.py)
# ---------------------------------------------------------------------------

_custom_servers: Dict[str, Dict] = {}


def add_custom_server(server_id: str, url: str, label: str = "",
                      api_root: str = "", auth_header: str = "",
                      auth_token: str = "") -> None:
    _custom_servers[server_id] = {
        "url": url,
        "api_root": api_root or url,
        "label": label or server_id,
        "auth_header": auth_header,
        "auth_token": auth_token,
    }


def list_servers() -> List[Dict]:
    out = []
    for sid, cfg in PUBLIC_TAXII_SERVERS.items():
        out.append({
            "id": sid, "label": cfg.get("label", sid),
            "url": cfg["url"], "public": True,
            "collections": list(cfg.get("collections", {}).keys()),
            "note": cfg.get("note", ""),
        })
    for sid, cfg in _custom_servers.items():
        out.append({
            "id": sid, "label": cfg.get("label", sid),
            "url": cfg["url"], "public": False,
        })
    return out


# ---------------------------------------------------------------------------
# Poll helpers
# ---------------------------------------------------------------------------

def _get_auth(cfg: Dict) -> Optional[Any]:
    """Trả về auth object hoặc None."""
    header = cfg.get("auth_header", "")
    token = cfg.get("auth_token", "")
    if header and token:
        from requests.auth import AuthBase

        class _HeaderAuth(AuthBase):
            def __call__(self, r):
                r.headers[header] = token
                return r
        return _HeaderAuth()
    return None


def poll_collection(
    server_id: str,
    collection_name: str,
    limit: int = 100,
    added_after: Optional[str] = None,
) -> Dict[str, Any]:
    """Poll STIX objects từ một TAXII 2.1 collection.

    Returns dict với keys: objects, more, total, error.
    """
    cfg = PUBLIC_TAXII_SERVERS.get(server_id) or _custom_servers.get(server_id)
    if not cfg:
        return {"error": f"Unknown TAXII server: {server_id}"}

    try:
        from taxii2client.v21 import Server, Collection
    except ImportError:
        try:
            from taxii2client import Server, Collection
        except ImportError:
            return {"error": "taxii2-client library not installed. Run: pip install taxii2-client"}

    try:
        auth = _get_auth(cfg)
        server = Server(cfg["url"], auth=auth, verify=True)

        # Find the collection
        collection_obj = None
        for api_root in server.api_roots:
            for coll in api_root.collections:
                if coll.id == collection_name or coll.title == collection_name:
                    collection_obj = coll
                    break
            if collection_obj:
                break

        # Try known collection ID mapping
        if not collection_obj and collection_name in cfg.get("collections", {}):
            coll_id = cfg["collections"][collection_name]
            api_root_url = cfg.get("api_root", cfg["url"])
            from taxii2client.v21 import Collection as C21
            collection_obj = C21(f"{api_root_url.rstrip('/')}/collections/{coll_id}/",
                                  auth=auth, verify=True)

        if not collection_obj:
            return {"error": f"Collection '{collection_name}' not found on server '{server_id}'"}

        kwargs: Dict[str, Any] = {}
        if added_after:
            kwargs["added_after"] = added_after
        envelope = collection_obj.get_objects(**kwargs)
        objects = envelope.get("objects", []) if isinstance(envelope, dict) else []
        objects = objects[:limit]

        return {
            "server": server_id,
            "collection": collection_name,
            "objects": objects,
            "count": len(objects),
            "more": envelope.get("more", False) if isinstance(envelope, dict) else False,
        }
    except Exception as exc:
        logger.warning("TAXII poll failed (%s/%s): %s", server_id, collection_name, exc)
        return {"error": str(exc), "server": server_id, "collection": collection_name}


def get_attack_techniques(limit: int = 200) -> Dict[str, Any]:
    """Lấy MITRE ATT&CK Enterprise techniques (attack-pattern objects)."""
    result = poll_collection("mitre-attack", "enterprise-attack", limit=limit)
    if "error" in result:
        return result
    techniques = [
        obj for obj in result.get("objects", [])
        if obj.get("type") == "attack-pattern"
    ]
    return {
        "source": "MITRE ATT&CK",
        "collection": "enterprise-attack",
        "techniques": techniques,
        "count": len(techniques),
    }


def get_attack_malware(limit: int = 200) -> Dict[str, Any]:
    """Lấy MITRE ATT&CK malware objects."""
    result = poll_collection("mitre-attack", "enterprise-attack", limit=limit)
    if "error" in result:
        return result
    malware = [
        obj for obj in result.get("objects", [])
        if obj.get("type") == "malware"
    ]
    return {
        "source": "MITRE ATT&CK",
        "collection": "enterprise-attack",
        "malware": malware,
        "count": len(malware),
    }
