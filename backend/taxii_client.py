"""TAXII 2.1 client cho Metis.

Đọc đối tượng STIX từ máy chủ TAXII 2.1:
- MITRE ATT&CK (attack-taxii.mitre.org): Enterprise, Mobile, ICS.
- Máy chủ do quản trị viên thêm; cấu hình lưu ở backend/data/taxii_servers.json,
  token xác thực được mã hóa AES-GCM bằng khóa của auth_service (không lưu rõ).

Máy chủ cũ cti-taxii.mitre.org (TAXII 2.0) đã ngừng hoạt động nên không còn được dùng.

Ở server mode, URL của máy chủ tùy chỉnh là địa chỉ máy chủ Metis sẽ tự gọi tới (kèm token), nên được kiểm như URL MISP/feed/webhook
(net_safety): chỉ địa chỉ công cộng, kiểm cả lúc thêm lẫn lúc đọc và chốt ở mức kết nối (chống DNS rebinding). Máy chủ nội bộ cho mọi người dùng
thì quản trị viên đặt METIS_ALLOW_PRIVATE_URLS=1; máy trạm không bị giới hạn.
"""
import json
import logging
import os
import re
import tempfile
import threading
from typing import Any, Dict, Iterable, List, Optional

import net_safety

logger = logging.getLogger("metis.taxii")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
STORE_PATH = os.path.join(DATA_DIR, "taxii_servers.json")

MAX_OBJECTS = 500          # trần số đối tượng mỗi lần đọc
MAX_ROOTS_SCANNED = 5      # máy chủ tùy chỉnh: số API root tối đa được duyệt để tìm collection

# ---------------------------------------------------------------------------
# Máy chủ công cộng
# ---------------------------------------------------------------------------

PUBLIC_TAXII_SERVERS: Dict[str, Dict] = {
    "mitre-attack": {
        "url": "https://attack-taxii.mitre.org/taxii2/",
        "api_root": "https://attack-taxii.mitre.org/api/v21/",
        "label": "MITRE ATT&CK",
        "collections": {
            "enterprise-attack": "x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019",
            "mobile-attack": "x-mitre-collection--dac0d2d7-8653-445c-9bff-82f934c1e858",
            "ics-attack": "x-mitre-collection--90c00720-636b-4485-b342-8751d232bf09",
        },
        "auth": None,
        "note": "MITRE ATT&CK STIX 2.1 qua TAXII 2.1 — không cần xác thực",
    },
}

# ---------------------------------------------------------------------------
# Máy chủ do người dùng cấu hình (lưu bền, token mã hóa)
# ---------------------------------------------------------------------------

_SERVER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_TYPE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_URL_CREDENTIALS_RE = re.compile(r"(https?://)[^/@\s]+@")

_lock = threading.RLock()
_custom_servers: Dict[str, Dict[str, Any]] = {}
_loaded = False


def _scrub(text: Any) -> str:
    """Bỏ user:pass@ khỏi URL trong thông báo lỗi trước khi trả về hay ghi log."""
    return _URL_CREDENTIALS_RE.sub(r"\1***@", str(text))


def _encrypt_secret(value: str) -> Dict[str, str]:
    import auth_service as auth_mod  # nạp muộn: auth_service tạo khóa bí mật khi được import lần đầu
    enc, nonce = auth_mod._encrypt_key(value)
    return {"enc": enc, "nonce": nonce}


def _decrypt_secret(blob: Dict[str, str]) -> str:
    import auth_service as auth_mod
    return auth_mod._decrypt_key(blob["enc"], blob["nonce"])


def _load_custom_servers() -> None:
    """Đọc backend/data/taxii_servers.json một lần."""
    global _loaded
    with _lock:
        if _loaded:
            return
        _loaded = True
        try:
            with open(STORE_PATH, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
        except FileNotFoundError:
            return
        except (OSError, ValueError) as exc:
            logger.warning("Không đọc được %s: %s", os.path.basename(STORE_PATH), exc)
            return
        servers = raw.get("servers") if isinstance(raw, dict) else None
        if not isinstance(servers, dict):
            return
        for sid, entry in servers.items():
            if not isinstance(entry, dict) or not _SERVER_ID_RE.match(str(sid)) or not entry.get("url"):
                continue
            cfg = {
                "url": str(entry["url"]), "api_root": str(entry.get("api_root") or ""),
                "label": str(entry.get("label") or sid),
                "auth_header": str(entry.get("auth_header") or ""), "auth_token": "",
            }
            blob = entry.get("auth_token_enc")
            if isinstance(blob, dict):
                try:
                    cfg["auth_token"] = _decrypt_secret(blob)
                except Exception:
                    logger.warning("Không giải mã được token của máy chủ TAXII '%s' "
                                   "(khóa bí mật đã đổi?). Hãy thêm lại máy chủ.", sid)
            _custom_servers[str(sid)] = cfg


def _save_custom_servers() -> None:
    """Ghi nguyên tử, quyền 0600; token luôn ở dạng mã hóa."""
    payload: Dict[str, Any] = {"servers": {}}
    for sid, cfg in _custom_servers.items():
        entry = {k: cfg.get(k, "") for k in ("url", "api_root", "label", "auth_header")}
        if cfg.get("auth_token"):
            entry["auth_token_enc"] = _encrypt_secret(cfg["auth_token"])
        payload["servers"][sid] = entry
    os.makedirs(DATA_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".taxii_servers.", suffix=".tmp", dir=os.path.dirname(STORE_PATH))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, STORE_PATH)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _url_problem(url: str) -> Optional[str]:
    """Lý do URL của máy chủ TAXII tùy chỉnh không được phép (None khi được); chỉ có tác dụng ở server mode. Lý do không chứa URL."""
    if not url or not net_safety.restrict_user_urls():
        return None
    return net_safety.check_public_http_url(url, proxy_aware=True)


def add_custom_server(server_id: str, url: str, label: str = "",
                      api_root: str = "", auth_header: str = "",
                      auth_token: str = "") -> None:
    """Thêm hoặc cập nhật máy chủ TAXII 2.1 tùy chỉnh và lưu bền.

    ValueError khi tham số không hợp lệ hoặc không lưu được token một cách an toàn.
    """
    sid = (server_id or "").strip().lower()
    if not _SERVER_ID_RE.match(sid):
        raise ValueError("server_id chỉ gồm chữ thường, số, '-' hoặc '_' (tối đa 64 ký tự).")
    if sid in PUBLIC_TAXII_SERVERS:
        raise ValueError(f"'{sid}' là máy chủ công cộng có sẵn, hãy chọn tên khác.")
    url = (url or "").strip()
    api_root = (api_root or "").strip()
    if not url:
        raise ValueError("URL của máy chủ TAXII là bắt buộc.")
    for value in (url, api_root):
        if value and not value.startswith(("http://", "https://")):
            raise ValueError("URL phải bắt đầu bằng http:// hoặc https://")
    for value in (url, api_root):
        problem = _url_problem(value)
        if problem:
            raise ValueError(f"URL máy chủ TAXII không được phép ở server mode ({problem}). "
                             "Cần máy chủ TAXII trong mạng nội bộ thì quản trị viên đặt METIS_ALLOW_PRIVATE_URLS=1 trên máy chủ Metis.")
    token = (auth_token or "").strip()
    header = (auth_header or "").strip() or ("Authorization" if token else "")
    if header and not re.match(r"^[A-Za-z0-9-]{1,64}$", header):
        raise ValueError("Tên header xác thực không hợp lệ.")
    cfg = {"url": url, "api_root": api_root, "label": (label or "").strip() or sid,
           "auth_header": header, "auth_token": token}
    with _lock:
        _load_custom_servers()
        previous = _custom_servers.get(sid)
        _custom_servers[sid] = cfg
        try:
            _save_custom_servers()
        except Exception as exc:
            if previous is None:
                _custom_servers.pop(sid, None)
            else:
                _custom_servers[sid] = previous
            raise ValueError(f"Không lưu được cấu hình máy chủ TAXII: {_scrub(exc)}") from exc


def remove_custom_server(server_id: str) -> bool:
    sid = (server_id or "").strip().lower()
    with _lock:
        _load_custom_servers()
        if sid not in _custom_servers:
            return False
        previous = _custom_servers.pop(sid)
        try:
            _save_custom_servers()
        except Exception:
            _custom_servers[sid] = previous
            raise
        return True


def list_servers() -> List[Dict]:
    """Danh sách máy chủ; không bao giờ trả về token."""
    out = []
    for sid, cfg in PUBLIC_TAXII_SERVERS.items():
        out.append({
            "id": sid, "label": cfg.get("label", sid),
            "url": cfg["url"], "public": True, "has_auth": False,
            "collections": list(cfg.get("collections", {}).keys()),
            "note": cfg.get("note", ""),
        })
    with _lock:
        _load_custom_servers()
        for sid, cfg in _custom_servers.items():
            out.append({
                "id": sid, "label": cfg.get("label", sid),
                "url": _scrub(cfg["url"]), "public": False,
                "has_auth": bool(cfg.get("auth_token")),
            })
    return out


def _server_config(server_id: str) -> Optional[Dict]:
    if server_id in PUBLIC_TAXII_SERVERS:
        return PUBLIC_TAXII_SERVERS[server_id]
    with _lock:
        _load_custom_servers()
        return _custom_servers.get(server_id)


# ---------------------------------------------------------------------------
# Đọc dữ liệu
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


def _open_collection(cfg: Dict, collection: str, auth: Any) -> Any:
    """Trả về taxii2client.v21.Collection; LookupError nếu không tìm thấy."""
    from taxii2client.v21 import ApiRoot, Collection, Server

    known = cfg.get("collections") or {}
    api_root = (cfg.get("api_root") or "").strip()
    if collection in known:
        # Biết sẵn ID collection: đi thẳng, không duyệt các API root
        root = (api_root or cfg["url"]).rstrip("/")
        return Collection(f"{root}/collections/{known[collection]}/", auth=auth, verify=True)

    if api_root and api_root.rstrip("/") != cfg["url"].rstrip("/"):
        roots: Iterable[Any] = [ApiRoot(api_root, auth=auth, verify=True)]
    else:
        server = Server(cfg["url"], auth=auth, verify=True)
        default = server.default
        # Root mặc định trước; máy chủ như ATT&CK liệt kê hàng chục root theo phiên bản
        roots = ([default] if default is not None else []) + [r for r in server.api_roots if r is not default]
    for root in list(roots)[:MAX_ROOTS_SCANNED]:
        for coll in root.collections:
            if collection in (coll.id, coll.title):
                return coll
    raise LookupError(collection)


def poll_collection(
    server_id: str,
    collection_name: str,
    limit: int = 100,
    added_after: Optional[str] = None,
    types: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """Đọc đối tượng STIX từ một collection TAXII 2.1 (có phân trang).

    types lọc theo loại STIX (ví dụ ["attack-pattern"]) ngay trên máy chủ.
    Trả về dict có objects, count, more; hoặc {"error": ...}.
    """
    cfg = _server_config(server_id)
    if not cfg:
        return {"error": f"Unknown TAXII server: {server_id}"}

    try:
        limit = max(1, min(int(limit), MAX_OBJECTS))
    except (TypeError, ValueError):
        limit = 100
    type_list = [str(t).strip().lower() for t in (types or []) if str(t).strip()]
    if any(not _TYPE_RE.match(t) for t in type_list):
        return {"error": "Loại đối tượng STIX không hợp lệ.", "server": server_id, "collection": collection_name}

    try:
        from taxii2client.v21 import as_pages
    except ImportError:
        return {"error": "taxii2-client library not installed. Run: pip install taxii2-client"}

    # Máy chủ công cộng có sẵn là hằng số đáng tin; máy chủ tùy chỉnh có thể đã được lưu từ máy trạm hay bản cũ, nên kiểm lại lúc đọc.
    restricted = server_id not in PUBLIC_TAXII_SERVERS and net_safety.restrict_user_urls()
    for value in (cfg.get("url"), cfg.get("api_root")):
        problem = _url_problem(value) if restricted else None
        if problem:
            return {"error": f"Máy chủ TAXII không được phép ở server mode ({problem}).",
                    "server": server_id, "collection": collection_name}

    try:
        # Địa chỉ đã kiểm ở trên, nhưng tên miền có thể đổi đáp án sang địa chỉ nội bộ lúc kết nối (DNS rebinding) hay khi máy chủ chuyển hướng:
        # chính lệnh kết nối cũng chỉ được tới địa chỉ công cộng.
        with net_safety.connection_guard(str(cfg.get("url") or ""), active=restricted):
            auth = _get_auth(cfg)
            coll = _open_collection(cfg, collection_name, auth)
            filters: Dict[str, Any] = {}
            if added_after:
                filters["added_after"] = added_after
            if type_list:
                filters["type"] = type_list

            objects: List[Dict[str, Any]] = []
            more = False
            for page in as_pages(coll.get_objects, per_request=limit, **filters):
                page = page if isinstance(page, dict) else {}
                objects.extend(o for o in (page.get("objects") or []) if isinstance(o, dict))
                more = bool(page.get("more"))
                if len(objects) >= limit:
                    break
        more = more or len(objects) > limit
        objects = objects[:limit]
        return {
            "server": server_id,
            "collection": collection_name,
            "objects": objects,
            "count": len(objects),
            "more": more,
        }
    except LookupError:
        return {"error": f"Collection '{collection_name}' not found on server '{server_id}'",
                "server": server_id, "collection": collection_name}
    except Exception as exc:
        message = _scrub(exc)
        logger.warning("TAXII poll failed (%s/%s): %s", server_id, collection_name, message)
        return {"error": message, "server": server_id, "collection": collection_name}


# ---------------------------------------------------------------------------
# MITRE ATT&CK
# ---------------------------------------------------------------------------

def _attack_id(obj: Dict[str, Any]) -> str:
    for ref in obj.get("external_references") or []:
        if isinstance(ref, dict) and str(ref.get("source_name", "")).startswith("mitre-") and ref.get("external_id"):
            return str(ref["external_id"])
    return ""


def summarize_technique(obj: Dict[str, Any]) -> Dict[str, Any]:
    """Các trường gọn của một attack-pattern, đủ để dựng ma trận ATT&CK mà không kéo mô tả dài."""
    return {
        "id": obj.get("id", ""),
        "attack_id": _attack_id(obj),
        "name": obj.get("name", ""),
        "tactics": [p.get("phase_name", "") for p in obj.get("kill_chain_phases") or []
                    if isinstance(p, dict) and p.get("phase_name")],
        "platforms": list(obj.get("x_mitre_platforms") or []),
        "is_subtechnique": bool(obj.get("x_mitre_is_subtechnique")),
    }


def _active(obj: Dict[str, Any]) -> bool:
    return not (obj.get("revoked") or obj.get("x_mitre_deprecated"))


def _attack_objects(stix_type: str, domain: str, limit: int, include_inactive: bool):
    result = poll_collection("mitre-attack", domain, limit=limit, types=[stix_type])
    if "error" in result:
        return result, []
    objs = [o for o in result.get("objects", [])
            if o.get("type") == stix_type and (include_inactive or _active(o))]
    return result, objs


def get_attack_techniques(limit: int = 200, domain: str = "enterprise-attack",
                          include_inactive: bool = False) -> Dict[str, Any]:
    """Lấy các attack-pattern của MITRE ATT&CK. Mặc định bỏ kỹ thuật đã thu hồi hoặc lỗi thời."""
    result, techniques = _attack_objects("attack-pattern", domain, limit, include_inactive)
    if "error" in result:
        return result
    return {
        "source": "MITRE ATT&CK",
        "collection": domain,
        "techniques": techniques,
        "summary": [summarize_technique(t) for t in techniques],
        "count": len(techniques),
        "more": result.get("more", False),
    }


def get_attack_malware(limit: int = 200, domain: str = "enterprise-attack",
                       include_inactive: bool = False) -> Dict[str, Any]:
    """Lấy các đối tượng malware của MITRE ATT&CK."""
    result, malware = _attack_objects("malware", domain, limit, include_inactive)
    if "error" in result:
        return result
    return {
        "source": "MITRE ATT&CK",
        "collection": domain,
        "malware": malware,
        "count": len(malware),
        "more": result.get("more", False),
    }
