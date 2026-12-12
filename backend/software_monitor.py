"""Theo dõi phần mềm - giám sát CVE/ATTT theo danh sách tài sản phần mềm."""
import base64
import csv
import io
import ipaddress
import json
import logging
import os
import re
import socket
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import requests

logger = logging.getLogger("metis.software_watch")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
DB_PATH = os.path.join(DATA_DIR, "software_watch.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS sw_assets (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    system_name      TEXT NOT NULL DEFAULT '',
    environment      TEXT NOT NULL DEFAULT '',
    software_name    TEXT NOT NULL DEFAULT '',
    vendor           TEXT NOT NULL DEFAULT '',
    version          TEXT NOT NULL DEFAULT '',
    cve_search_term  TEXT DEFAULT '',
    enabled          INTEGER NOT NULL DEFAULT 1,
    notes            TEXT DEFAULT '',
    created_at       TEXT NOT NULL DEFAULT '',
    updated_at       TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS sw_alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id    INTEGER NOT NULL,
    cve_id      TEXT NOT NULL DEFAULT '',
    title       TEXT DEFAULT '',
    severity    TEXT DEFAULT '',
    epss        REAL DEFAULT 0.0,
    is_kev      INTEGER DEFAULT 0,
    poc_count   INTEGER DEFAULT 0,
    published   TEXT DEFAULT '',
    source      TEXT DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'new',
    created_at  TEXT NOT NULL DEFAULT '',
    UNIQUE(asset_id, cve_id)
);
CREATE INDEX IF NOT EXISTS idx_sw_alerts_asset ON sw_alerts(asset_id);
CREATE INDEX IF NOT EXISTS idx_sw_alerts_status ON sw_alerts(status);
CREATE INDEX IF NOT EXISTS idx_sw_alerts_cve ON sw_alerts(cve_id);
CREATE INDEX IF NOT EXISTS idx_sw_alerts_severity ON sw_alerts(severity);
CREATE INDEX IF NOT EXISTS idx_sw_alerts_asset_status ON sw_alerts(asset_id, status);
CREATE INDEX IF NOT EXISTS idx_sw_alerts_sort ON sw_alerts(is_kev DESC, epss DESC, created_at DESC);
CREATE TABLE IF NOT EXISTS sw_libraries (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    system_name     TEXT NOT NULL DEFAULT '',
    library_name    TEXT NOT NULL DEFAULT '',
    stack           TEXT NOT NULL DEFAULT '',
    min_version     TEXT DEFAULT '',
    current_version TEXT DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'APPROVED',
    notes           TEXT DEFAULT '',
    created_at      TEXT NOT NULL DEFAULT '',
    updated_at      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_sw_libs_system ON sw_libraries(system_name);
CREATE INDEX IF NOT EXISTS idx_sw_libs_status ON sw_libraries(status);
CREATE INDEX IF NOT EXISTS idx_sw_assets_name   ON sw_assets(software_name);
CREATE INDEX IF NOT EXISTS idx_sw_assets_system ON sw_assets(system_name);
CREATE INDEX IF NOT EXISTS idx_sw_assets_vendor ON sw_assets(vendor);
CREATE INDEX IF NOT EXISTS idx_sw_assets_env    ON sw_assets(environment);
CREATE TABLE IF NOT EXISTS sw_settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS sw_version_cache (
    cve_id      TEXT PRIMARY KEY,
    affected_v  TEXT DEFAULT '',
    fixed_v     TEXT DEFAULT '',
    fetched_at  TEXT DEFAULT ''
);
"""

CSV_COLUMNS = [
    "Hệ thống thông tin thành phần",
    "Môi trường",
    "Tên phần mềm",
    "Hãng cung cấp",
    "Phiên bản prod",
]
CSV_COLUMNS_EN = [
    "System Name",
    "Environment",
    "Software Name",
    "Vendor",
    "Version",
]


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _connect() -> sqlite3.Connection:
    os.makedirs(DATA_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def init_db():
    conn = _connect()
    try:
        conn.executescript(SCHEMA)
        for col_def in [
            "ALTER TABLE sw_assets ADD COLUMN cve_search_term TEXT DEFAULT ''",
            "ALTER TABLE sw_assets ADD COLUMN latest_version TEXT DEFAULT ''",
            "ALTER TABLE sw_assets ADD COLUMN version_checked_at TEXT DEFAULT ''",
            "ALTER TABLE sw_alerts ADD COLUMN affected_versions TEXT DEFAULT ''",
            "ALTER TABLE sw_alerts ADD COLUMN fixed_version TEXT DEFAULT ''",
            "ALTER TABLE sw_alerts ADD COLUMN sources_json TEXT DEFAULT '[]'",
            "ALTER TABLE sw_alerts ADD COLUMN kev_due_date TEXT DEFAULT ''",
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_sw_lib_unique ON sw_libraries(system_name, library_name)",
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_sw_assets_unique ON sw_assets(system_name, software_name, vendor)",
        ]:
            try:
                conn.execute(col_def)
                conn.commit()
            except Exception:
                pass
    finally:
        conn.close()
    _start_auto_scan_once()


_auto_scan_started = False
_auto_scan_lock = threading.Lock()

_summary_cache: Dict = {"data": None, "ts": 0.0}
_SUMMARY_TTL = 60  # giây


def invalidate_summary_cache() -> None:
    _summary_cache["ts"] = 0.0


_AUTO_SCAN_POLL_SECONDS = 60


def _auto_scan_due(last_run: float, now: float) -> bool:
    """True khi quét tự động đang bật và đã qua đủ chu kỳ kể từ lần chạy trước.

    Cài đặt được đọc lại mỗi lần hỏi nên tắt quét hoặc đổi chu kỳ có hiệu lực ngay, không cần khởi động lại.
    """
    try:
        if get_setting("auto_scan_enabled", "1") != "1":
            return False
        hours = max(1.0, min(float(get_setting("auto_scan_interval_hours", "24")), 168.0))  # 1h–7d
    except Exception:
        hours = 24.0
    return now - last_run >= hours * 3600


def _auto_scan_loop(clock=time.time, sleep=time.sleep):
    """Background thread: tự quét lại tất cả assets theo cài đặt (bật/tắt và chu kỳ).

    `clock` và `sleep` chỉ để test thay thế; luồng nền dùng đồng hồ thật.
    """
    last_run = clock()  # lần quét đầu tiên đến hạn sau một chu kỳ kể từ lúc khởi động
    while True:
        sleep(_AUTO_SCAN_POLL_SECONDS)
        if not _auto_scan_due(last_run, clock()):
            continue
        last_run = clock()
        try:
            scan_all()
        except Exception:
            logger.exception("Quét tự động thất bại")


def _start_auto_scan_once():
    global _auto_scan_started
    with _auto_scan_lock:
        if not _auto_scan_started:
            _auto_scan_started = True
            t = threading.Thread(target=_auto_scan_loop, daemon=True)
            t.start()


# ── Settings & Webhook ────────────────────────────────────────────────────────

_settings_cache: dict = {}
_SETTINGS_CACHE_TTL = 30  # giây


def get_setting(key: str, default: str = "") -> str:
    now = time.time()
    if key in _settings_cache and now - _settings_cache[key]["ts"] < _SETTINGS_CACHE_TTL:
        return _settings_cache[key]["val"]
    init_db()
    conn = _connect()
    try:
        row = conn.execute("SELECT value FROM sw_settings WHERE key=?", (key,)).fetchone()
        result = row[0] if row else default
        _settings_cache[key] = {"val": result, "ts": now}
        return result
    finally:
        conn.close()


def save_setting(key: str, value: str) -> None:
    init_db()
    conn = _connect()
    try:
        conn.execute("INSERT OR REPLACE INTO sw_settings (key, value) VALUES (?,?)", (key, value))
        conn.commit()
        _settings_cache.pop(key, None)  # invalidate cache
    finally:
        conn.close()


def _is_public_address(ip) -> bool:
    """True khi `ip` là địa chỉ công cộng, định tuyến được (không loopback, riêng tư, link-local, multicast)."""
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:  # ::ffff:127.0.0.1 phải bị xử lý như 127.0.0.1
        ip = mapped
    if ip.version == 6 and ip.sixtofour is not None and not _is_public_address(ip.sixtofour):
        return False
    return bool(ip.is_global) and not ip.is_multicast


def _validate_webhook_url(url: str) -> bool:
    """Webhook URL phải là http(s) và mọi địa chỉ nó phân giải ra phải là địa chỉ công cộng (chống SSRF).

    Rủi ro còn lại đã biết: tên miền được phân giải lại lúc gửi, nên DNS rebinding do chủ tên miền
    điều khiển chưa bị chặn hoàn toàn. Việc gửi không theo chuyển hướng (xem post_webhook).
    """
    if not url or not url.startswith(("http://", "https://")):
        return False
    from urllib.parse import urlparse
    try:
        parsed = urlparse(url)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return False
    if not host:
        return False
    try:
        infos = socket.getaddrinfo(host, port or (443 if parsed.scheme == "https" else 80),
                                   type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        return False
    if not infos:
        return False
    for info in infos:
        try:
            ip = ipaddress.ip_address(str(info[4][0]).split("%", 1)[0])
        except ValueError:
            return False
        if not _is_public_address(ip):
            return False
    return True


def _csv_sanitize(val: str) -> str:
    """Ngăn chặn CSV formula injection khi mở trong Excel/Google Sheets."""
    if val and val[0] in ("=", "+", "-", "@", "|", "%", "\r", "\n", "\t"):
        return "'" + val
    return val


WEBHOOK_FORMATS = ("generic", "slack", "teams", "discord", "ntfy")
_SEVERITY_COLOR = {"CRITICAL": "#ff0000", "HIGH": "#ff6600", "MEDIUM": "#ffcc00", "LOW": "#36a64f"}
_TEAMS_TONE = {"CRITICAL": "Attention", "HIGH": "Attention", "MEDIUM": "Warning", "LOW": "Good"}
_NTFY_PRIORITY = {"CRITICAL": "urgent", "HIGH": "high", "MEDIUM": "default", "LOW": "low"}
_NTFY_TAGS = {"CRITICAL": "rotating_light", "HIGH": "rotating_light", "MEDIUM": "warning"}


def _clip(text: Any, limit: int) -> str:
    text = str(text)
    return text if len(text) <= limit else text[:max(0, limit - 1)] + "\u2026"


def _header_value(value: Any) -> str:
    """Giá trị header HTTP: bỏ xuống dòng; ký tự ngoài ASCII (emoji, tiếng Việt) mã hóa RFC 2047 để ntfy giải mã."""
    text = re.sub(r"[\r\n]+", " ", str(value)).strip()
    if text.isascii():
        return text
    return "=?UTF-8?B?" + base64.b64encode(text.encode("utf-8")).decode("ascii") + "?="


def _detect_webhook_format(url: str, configured: str = "") -> str:
    """Định dạng chọn trong cài đặt; để "generic" thì đoán theo tên máy chủ của URL."""
    fmt = (configured or "").strip().lower()
    if fmt in WEBHOOK_FORMATS and fmt != "generic":
        return fmt
    from urllib.parse import urlparse
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
    except ValueError:
        return "generic"
    if host == "hooks.slack.com":
        return "slack"
    if host in ("discord.com", "discordapp.com") and parsed.path.startswith("/api/webhooks/"):
        return "discord"
    if host in ("outlook.office.com", "outlook.office365.com") or host.endswith(
            (".webhook.office.com", ".logic.azure.com", ".api.powerplatform.com")):
        return "teams"
    if host == "ntfy.sh" or host.endswith(".ntfy.sh"):
        return "ntfy"
    return "generic"


def _build_webhook_payload(title: str, message: str, severity: str,
                           extra: dict, url: str, fmt: Optional[str] = None) -> tuple:
    """Trả về (body, headers) theo định dạng của đích.

    body là dict (gửi dạng JSON) hoặc str (văn bản thuần, dùng cho ntfy).
    """
    kind = _detect_webhook_format(url, fmt if fmt is not None else get_setting("webhook_format", "generic"))
    sev = (severity or "").upper()
    color = _SEVERITY_COLOR.get(sev, "#808080")
    cve_url = str(extra.get("url") or "")
    facts = [(str(k), str(v)) for k, v in extra.items() if k != "url" and v]
    json_headers = {"Content-Type": "application/json"}

    if kind == "slack":
        blocks = [
            {"type": "header", "text": {"type": "plain_text", "text": _clip(title, 150)}},
            {"type": "section", "text": {"type": "mrkdwn", "text": _clip(message, 3000)}},
        ]
        if cve_url:
            blocks.append({"type": "section", "text": {
                "type": "mrkdwn", "text": f"<{cve_url}|Xem chi tiết trên NVD>"}})
        body = {"text": title,
                "attachments": [{"color": color, "blocks": blocks,
                                 "footer": "Metis Software Watch", "ts": int(time.time())}]}
        return body, json_headers

    if kind == "teams":
        # Adaptive Card trong phong bì "message": chạy với Teams Workflows (Power Automate)
        # lẫn webhook Office 365 cũ, không còn dùng MessageCard.
        card: Dict[str, Any] = {
            "type": "AdaptiveCard",
            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
            "version": "1.4",
            "body": [
                {"type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium",
                 "wrap": True, "color": _TEAMS_TONE.get(sev, "Default")},
                {"type": "TextBlock", "text": message, "wrap": True},
            ],
        }
        if facts:
            card["body"].append({"type": "FactSet", "facts": [{"title": k, "value": v} for k, v in facts]})
        if cve_url:
            card["actions"] = [{"type": "Action.OpenUrl", "title": "Xem NVD", "url": cve_url}]
        body = {"type": "message", "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": None, "content": card}]}
        return body, json_headers

    if kind == "discord":
        embed: Dict[str, Any] = {
            "title": _clip(title, 256),
            "description": _clip(message, 4000),
            "color": int(color.lstrip("#"), 16),
            "fields": [{"name": _clip(k.replace("_", " ").title(), 256),
                        "value": _clip(v, 1024), "inline": True} for k, v in facts[:25]],
            "footer": {"text": "Metis Software Watch"},
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        if cve_url:
            embed["url"] = cve_url
        return {"embeds": [embed]}, json_headers

    if kind == "ntfy":
        headers = {
            "Content-Type": "text/plain; charset=utf-8",
            "Title": title,
            "Priority": _NTFY_PRIORITY.get(sev, "default"),
            "Tags": _NTFY_TAGS.get(sev, "information_source"),
        }
        if cve_url:
            headers["Click"] = cve_url
        return message, headers

    return {"title": title, "message": message, **extra}, json_headers


def build_test_webhook(url: str, fmt: Optional[str] = None) -> tuple:
    """Payload thử, đúng định dạng của đích (để Slack/Teams/Discord không từ chối)."""
    chosen = fmt.strip().lower() if isinstance(fmt, str) and fmt.strip().lower() in WEBHOOK_FORMATS else None
    return _build_webhook_payload(
        "\u2705 Metis: webhook hoạt động", "Kết nối webhook thành công từ Metis.",
        "LOW", {"test": True}, url, chosen)


class WebhookError(Exception):
    """Gửi webhook thất bại. `retryable` cho biết thử lại có ích không (lỗi mạng, 5xx)."""

    def __init__(self, message: str, retryable: bool = True):
        super().__init__(message)
        self.retryable = retryable


class WebhookRejected(WebhookError):
    """URL không được phép gửi (không phải http(s) công cộng)."""

    def __init__(self, message: str):
        super().__init__(message, retryable=False)


def post_webhook(url: str, body: Any, headers: Optional[Dict[str, str]] = None,
                 timeout: float = 5.0) -> int:
    """POST tới webhook, trả về mã HTTP 2xx.

    - Kiểm tra lại URL ngay trước khi gửi.
    - Không theo chuyển hướng: một URL công cộng không thể đẩy yêu cầu sang địa chỉ nội bộ.
    - Thông báo lỗi không chứa URL, vì đường dẫn webhook thường là bí mật.
    """
    if not _validate_webhook_url(url):
        raise WebhookRejected("URL webhook không được phép (không phải http/https công cộng hoặc trỏ vào mạng nội bộ).")
    hdrs = {str(k): _header_value(v) for k, v in (headers or {}).items()}
    if isinstance(body, (dict, list)):
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    else:
        data = str(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "text/plain; charset=utf-8")
    hdrs.setdefault("User-Agent", "Metis-SoftwareWatch/1.0")
    try:
        with requests.post(url, data=data, headers=hdrs, timeout=timeout, allow_redirects=False) as resp:
            status = resp.status_code
    except requests.RequestException as exc:
        raise WebhookError(f"Không gửi được webhook ({exc.__class__.__name__}).") from exc
    if 300 <= status < 400:
        raise WebhookError(
            f"Webhook trả về chuyển hướng HTTP {status}; Metis không theo dõi chuyển hướng, hãy dùng URL cuối cùng.",
            retryable=False)
    if status >= 400:
        raise WebhookError(f"Webhook trả về HTTP {status}.", retryable=status >= 500)
    return status


def _send_with_retry(url: str, body: Any, headers: Dict[str, str], label: str,
                     attempts: int = 2, delay: float = 2.0, sleep=time.sleep) -> bool:
    """Gửi webhook, thử lại khi lỗi tạm thời. Không ném lỗi; trả về True khi gửi được."""
    for attempt in range(1, attempts + 1):
        try:
            status = post_webhook(url, body, headers)
            logger.info("Webhook %s đã gửi (HTTP %s)", label, status)
            return True
        except WebhookError as exc:
            logger.warning("Webhook %s thất bại (lần %d/%d): %s", label, attempt, attempts, exc)
            if not exc.retryable or attempt == attempts:
                return False
            sleep(delay)
    return False


def _dispatch_webhook(url: str, body: Any, headers: Dict[str, str], label: str) -> None:
    threading.Thread(target=_send_with_retry, args=(url, body, headers, label),
                     daemon=True, name="metis-webhook").start()


def notify_webhook(cve_id: str, software_name: str, environment: str, severity: str,
                   is_kev: bool, epss: float, fixed_version: str = "") -> None:
    url = get_setting("webhook_url", "")
    if not url or get_setting("webhook_enabled", "1") != "1":
        return
    title = f"\U0001f534 CVE Mới: {cve_id}"
    message = (
        f"{severity} • {software_name} ({environment}) • EPSS: {epss*100:.0f}%"
        f"{' • KEV' if is_kev else ''}"
        f"{(' • Fix: ' + fixed_version) if fixed_version else ''}"
    )
    extra = {
        "cve": cve_id, "software": software_name, "environment": environment,
        "severity": severity, "is_kev": is_kev, "epss": epss,
        "fixed_version": fixed_version,
        "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
    }
    body, headers = _build_webhook_payload(title, message, severity, extra, url)
    _dispatch_webhook(url, body, headers, cve_id)


def notify_kev_deadline_webhook(cve_id: str, software_name: str, environment: str,
                                kev_due_date: str, days_left: int) -> None:
    """Gửi webhook cảnh báo KEV deadline sắp đến (< 7 ngày)."""
    url = get_setting("webhook_url", "")
    if not url or get_setting("webhook_enabled", "1") != "1":
        return
    urgency = "hôm nay" if days_left <= 0 else f"còn {days_left} ngày"
    title = f"⚠ KEV Deadline: {cve_id}"
    message = f"CVE {cve_id} • {software_name} ({environment}) • KEV deadline {urgency} ({kev_due_date})"
    extra = {
        "cve": cve_id, "software": software_name, "environment": environment,
        "kev_due_date": kev_due_date, "days_left": days_left,
        "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
    }
    body, headers = _build_webhook_payload(title, message, "CRITICAL", extra, url)
    _dispatch_webhook(url, body, headers, f"{cve_id}/kev-deadline")


# ── Assets ────────────────────────────────────────────────────────────────────

def get_assets(search: str = "", environment: str = "") -> List[Dict]:
    init_db()
    conn = _connect()
    try:
        where_parts = ["1=1"]
        params: list = []
        if search:
            where_parts.append("(a.software_name LIKE ? OR a.system_name LIKE ? OR a.vendor LIKE ? OR a.environment LIKE ?)")
            like = f"%{search}%"
            params += [like, like, like, like]
        if environment:
            where_parts.append("a.environment LIKE ?")
            params.append(f"%{environment}%")
        where = " AND ".join(where_parts)
        rows = conn.execute(
            f"SELECT a.*, "
            "(SELECT COUNT(*) FROM sw_alerts al WHERE al.asset_id=a.id AND al.status='new') as new_alerts,"
            "(SELECT COUNT(*) FROM sw_alerts al WHERE al.asset_id=a.id) as total_alerts,"
            "(SELECT al.severity FROM sw_alerts al WHERE al.asset_id=a.id AND al.status='new' ORDER BY CASE al.severity WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 4 ELSE 5 END LIMIT 1) as top_severity,"
            "(SELECT MAX(al.is_kev) FROM sw_alerts al WHERE al.asset_id=a.id AND al.status='new') as has_kev,"
            "(SELECT CAST(MIN(al.kev_due_date) AS TEXT) FROM sw_alerts al WHERE al.asset_id=a.id AND al.status='new' AND al.is_kev=1 AND al.kev_due_date!='') as nearest_kev_due,"
            "(SELECT CAST(ROUND(MIN(CAST((julianday(al.kev_due_date) - julianday('now')) AS REAL))) AS INTEGER) FROM sw_alerts al WHERE al.asset_id=a.id AND al.status='new' AND al.is_kev=1 AND al.kev_due_date!='') as kev_days_left,"
            "(SELECT CAST(ROUND(SUM(CASE al.severity WHEN 'CRITICAL' THEN al.epss*3 WHEN 'HIGH' THEN al.epss*2 WHEN 'MEDIUM' THEN al.epss ELSE al.epss*0.3 END * CASE WHEN al.is_kev=1 THEN 1.5 ELSE 1.0 END)*10) AS INTEGER) FROM sw_alerts al WHERE al.asset_id=a.id AND al.status='new') as risk_score "
            f"FROM sw_assets a WHERE {where} ORDER BY a.system_name, a.software_name",
            params
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def add_asset(system_name: str, environment: str, software_name: str,
              vendor: str, version: str, notes: str = "", cve_search_term: str = "") -> Dict:
    init_db()
    conn = _connect()
    try:
        now = _now()
        cur = conn.execute(
            "INSERT INTO sw_assets (system_name, environment, software_name, vendor, version, "
            "cve_search_term, notes, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (system_name.strip(), environment.strip(), software_name.strip(),
             vendor.strip(), version.strip(), cve_search_term.strip(), notes.strip(), now, now)
        )
        conn.commit()
        return {"ok": True, "id": cur.lastrowid}
    finally:
        conn.close()


def update_asset(asset_id: int, **kwargs) -> Dict:
    init_db()
    conn = _connect()
    allowed = {"system_name", "environment", "software_name", "vendor", "version",
               "cve_search_term", "notes", "enabled"}
    fields = {k: v for k, v in kwargs.items() if k in allowed}
    if not fields:
        return {"ok": False, "reason": "Không có trường nào để cập nhật"}
    fields["updated_at"] = _now()
    sql = "UPDATE sw_assets SET " + ", ".join(f"{k}=?" for k in fields) + " WHERE id=?"
    try:
        cur = conn.execute(sql, list(fields.values()) + [asset_id])
        conn.commit()
        return {"ok": cur.rowcount > 0}
    finally:
        conn.close()


def delete_asset(asset_id: int) -> Dict:
    init_db()
    conn = _connect()
    try:
        conn.execute("DELETE FROM sw_alerts WHERE asset_id=?", (asset_id,))
        cur = conn.execute("DELETE FROM sw_assets WHERE id=?", (asset_id,))
        conn.commit()
        invalidate_summary_cache()
        return {"ok": cur.rowcount > 0}
    finally:
        conn.close()


def import_csv(csv_text: str, replace: bool = False, full_reset: bool = False) -> Dict:
    """Import danh sách phần mềm từ CSV (hỗ trợ cả tiếng Việt và tiếng Anh)."""
    init_db()
    csv_text = csv_text.lstrip('﻿').strip()
    reader = csv.DictReader(io.StringIO(csv_text))
    headers = [h.strip() for h in (reader.fieldnames or [])]

    # Map cột theo tiếng Việt hoặc tiếng Anh
    col_map = {}
    vi_map = {
        "hệ thống thông tin thành phần": "system_name",
        "môi trường": "environment",
        "tên phần mềm": "software_name",
        "hãng cung cấp": "vendor",
        "phiên bản prod": "version",
        "phiên bản": "version",
        "phiên bản mới nhất": "latest_version",
        "tên tra cứu cve": "cve_search_term",
        "tên cvê": "cve_search_term",
        "ghi chú": "notes",
        "kích hoạt": "enabled",
    }
    en_map = {
        "system name": "system_name",
        "environment": "environment",
        "software name": "software_name",
        "vendor": "vendor",
        "version": "version",
        "prod version": "version",
        "latest version": "latest_version",
        "cve search term": "cve_search_term",
        "search term": "cve_search_term",
        "notes": "notes",
        "enabled": "enabled",
    }
    for h in headers:
        norm = h.lower().strip()
        if norm in vi_map:
            col_map[h] = vi_map[norm]
        elif norm in en_map:
            col_map[h] = en_map[norm]

    if "software_name" not in col_map.values():
        return {"ok": False, "reason": "Không tìm thấy cột 'Tên phần mềm' hoặc 'Software Name'"}

    conn = _connect()
    try:
        if replace:
            if full_reset:
                conn.execute("DELETE FROM sw_alerts")
            conn.execute("DELETE FROM sw_assets")

        # Pre-fetch toàn bộ keys hiện có trong DB (1 query thay vì N queries trong loop)
        existing_db_keys: set = set()
        for r in conn.execute("SELECT system_name, software_name, vendor FROM sw_assets").fetchall():
            existing_db_keys.add((r[0], r[1], r[2]))

        added = skipped = 0
        errors = []
        seen_keys: set = set()
        now = _now()
        for row in reader:
            mapped: Dict[str, str] = {}
            for orig_col, field in col_map.items():
                mapped[field] = str(row.get(orig_col) or "").strip()

            sw = mapped.get("software_name", "").strip()
            if not sw:
                skipped += 1
                continue

            vendor = mapped.get("vendor", "")
            version = mapped.get("version", "")
            system_name = mapped.get("system_name", "")

            # Detect in-batch duplicates (cùng system_name + software_name + vendor)
            key = (system_name, sw, vendor)
            if key in seen_keys:
                errors.append(f"Trùng lặp trong file: {sw} ({vendor}) / {system_name}")
                skipped += 1
                continue
            seen_keys.add(key)

            # Bỏ qua dòng trùng với DB (dùng pre-fetched set thay vì SELECT per row)
            if key in existing_db_keys and not replace:
                skipped += 1
                continue

            raw_enabled = str(mapped.get("enabled", "1")).strip()
            enabled_val = 1 if raw_enabled not in ("0", "false", "no", "không") else 0
            conn.execute(
                "INSERT INTO sw_assets (system_name, environment, software_name, vendor, version, "
                "latest_version, cve_search_term, notes, enabled, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (system_name, mapped.get("environment", ""),
                 sw, vendor, version, mapped.get("latest_version", ""),
                 mapped.get("cve_search_term", ""), mapped.get("notes", ""), enabled_val, now, now)
            )
            added += 1

        conn.commit()
        result: Dict = {"ok": True, "added": added, "skipped": skipped}
        if errors:
            result["errors"] = errors
        return result
    except Exception as exc:
        logger.error(f"CSV import error: {exc}")
        return {"ok": False, "reason": str(exc)}
    finally:
        conn.close()


def preview_import_csv(csv_text: str) -> Dict:
    """Dry-run parse CSV assets — không insert DB, chỉ kiểm tra và trả về summary."""
    init_db()
    csv_text = csv_text.lstrip('﻿').strip()
    reader = csv.DictReader(io.StringIO(csv_text))
    headers = [h.strip() for h in (reader.fieldnames or [])]

    col_map = {}
    vi_map = {
        "hệ thống thông tin thành phần": "system_name",
        "môi trường": "environment",
        "tên phần mềm": "software_name",
        "hãng cung cấp": "vendor",
        "phiên bản prod": "version",
        "phiên bản": "version",
        "phiên bản mới nhất": "latest_version",
        "tên tra cứu cve": "cve_search_term",
        "tên cvê": "cve_search_term",
        "ghi chú": "notes",
    }
    en_map = {
        "system name": "system_name",
        "environment": "environment",
        "software name": "software_name",
        "vendor": "vendor",
        "version": "version",
        "prod version": "version",
        "latest version": "latest_version",
        "cve search term": "cve_search_term",
        "search term": "cve_search_term",
        "notes": "notes",
    }
    for h in headers:
        norm = h.lower().strip()
        if norm in vi_map:
            col_map[h] = vi_map[norm]
        elif norm in en_map:
            col_map[h] = en_map[norm]

    if "software_name" not in col_map.values():
        return {"ok": False, "reason": "Không tìm thấy cột 'Tên phần mềm' hoặc 'Software Name'"}

    conn = _connect()
    try:
        valid_rows = 0
        invalid_rows = 0
        new_assets = 0
        existing_assets = 0
        errors: List[Dict] = []
        row_num = 1

        for row in reader:
            row_num += 1
            mapped: Dict[str, str] = {}
            for orig_col, field in col_map.items():
                mapped[field] = str(row.get(orig_col) or "").strip()

            sw = mapped.get("software_name", "").strip()
            if not sw:
                invalid_rows += 1
                errors.append({"row": row_num, "reason": "Thiếu Tên phần mềm"})
                continue

            valid_rows += 1
            vendor = mapped.get("vendor", "")
            version = mapped.get("version", "")
            existing = conn.execute(
                "SELECT id FROM sw_assets WHERE software_name=? AND vendor=? AND version=?",
                (sw, vendor, version)
            ).fetchone()
            if existing:
                existing_assets += 1
            else:
                new_assets += 1

        return {
            "ok": True,
            "valid_rows": valid_rows,
            "invalid_rows": invalid_rows,
            "new_assets": new_assets,
            "existing_assets": existing_assets,
            "errors": errors[:20],
        }
    except Exception as exc:
        return {"ok": False, "reason": str(exc)}
    finally:
        conn.close()


def export_csv() -> str:
    """Xuất danh sách phần mềm ra CSV."""
    init_db()
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT system_name, environment, software_name, vendor, version, "
            "latest_version, cve_search_term, enabled, notes FROM sw_assets ORDER BY system_name, software_name"
            " LIMIT 10000"
        ).fetchall()
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(CSV_COLUMNS + ["Phiên bản mới nhất", "Trạng thái phiên bản", "Tên tra cứu CVE", "Kích hoạt", "Ghi chú"])
        for r in rows:
            cur_v = r["version"] or ""
            lat_v = r["latest_version"] or ""
            if not cur_v:
                ver_status = "CHƯA XÁC ĐỊNH"
            elif lat_v and cur_v != lat_v:
                ver_status = "CẦN NÂNG CẤP"
            elif lat_v and cur_v == lat_v:
                ver_status = "ÁP DỤNG"
            else:
                ver_status = "CHƯA XÁC ĐỊNH"
            writer.writerow([
                _csv_sanitize(r["system_name"]), _csv_sanitize(r["environment"]),
                _csv_sanitize(r["software_name"]), _csv_sanitize(r["vendor"] or ""),
                _csv_sanitize(cur_v), _csv_sanitize(lat_v),
                ver_status, _csv_sanitize(r["cve_search_term"] or ""),
                "1" if r["enabled"] else "0", _csv_sanitize(r["notes"] or ""),
            ])
        return out.getvalue()
    finally:
        conn.close()


# ── Alerts ────────────────────────────────────────────────────────────────────

def get_alerts(asset_id: Optional[int] = None, status: str = "",
               severity: str = "", cve_id: str = "",
               is_kev: Optional[bool] = None, search: str = "",
               page: int = 1, per_page: int = 100) -> Dict:
    init_db()
    conn = _connect()
    try:
        clauses = []
        params: list = []
        if asset_id is not None:
            clauses.append("al.asset_id=?")
            params.append(asset_id)
        if status:
            clauses.append("al.status=?")
            params.append(status)
        if severity:
            clauses.append("al.severity=?")
            params.append(severity.upper())
        if cve_id:
            clauses.append("al.cve_id=?")
            params.append(cve_id.upper())
        if is_kev is not None:
            clauses.append("al.is_kev=?")
            params.append(1 if is_kev else 0)
        if search:
            clauses.append("(al.cve_id LIKE ? OR al.title LIKE ? OR a.software_name LIKE ?)")
            like = f"%{search}%"
            params += [like, like, like]
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        per_page = max(10, min(per_page, 500))
        page = max(1, page)
        offset = (page - 1) * per_page
        total = conn.execute(
            f"SELECT COUNT(*) FROM sw_alerts al JOIN sw_assets a ON a.id=al.asset_id {where}",
            params
        ).fetchone()[0]
        rows = conn.execute(
            f"SELECT al.*, a.software_name, a.vendor, a.version as asset_version, "
            f"a.system_name, a.environment "
            f"FROM sw_alerts al JOIN sw_assets a ON a.id=al.asset_id "
            f"{where} ORDER BY al.is_kev DESC, al.epss DESC, al.created_at DESC LIMIT ? OFFSET ?",
            params + [per_page, offset]
        ).fetchall()
        return {"alerts": [dict(r) for r in rows], "total": total, "page": page, "per_page": per_page}
    finally:
        conn.close()


def get_alert_detail(alert_id: int) -> Optional[Dict]:
    init_db()
    conn = _connect()
    try:
        row = conn.execute(
            "SELECT al.*, a.software_name, a.vendor, a.version as asset_version, "
            "a.system_name, a.environment "
            "FROM sw_alerts al JOIN sw_assets a ON a.id=al.asset_id "
            "WHERE al.id=?", (alert_id,)
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def ack_alert(alert_id: int) -> Dict:
    init_db()
    conn = _connect()
    try:
        cur = conn.execute("UPDATE sw_alerts SET status='acknowledged' WHERE id=?", (alert_id,))
        conn.commit()
        return {"ok": cur.rowcount > 0}
    finally:
        conn.close()


def ack_all_alerts(asset_id: Optional[int] = None) -> Dict:
    init_db()
    conn = _connect()
    try:
        if asset_id is not None:
            cur = conn.execute(
                "UPDATE sw_alerts SET status='acknowledged' WHERE asset_id=? AND status='new'",
                (asset_id,)
            )
        else:
            cur = conn.execute("UPDATE sw_alerts SET status='acknowledged' WHERE status='new'")
        conn.commit()
        invalidate_summary_cache()
        return {"ok": True, "updated": cur.rowcount}
    finally:
        conn.close()


def delete_alert(alert_id: int) -> Dict:
    init_db()
    conn = _connect()
    try:
        cur = conn.execute("DELETE FROM sw_alerts WHERE id=?", (alert_id,))
        conn.commit()
        invalidate_summary_cache()
        return {"ok": cur.rowcount > 0}
    finally:
        conn.close()


# ── CVE Scanning ──────────────────────────────────────────────────────────────

def _normalize_name(name: str) -> str:
    """Chuẩn hóa tên để so sánh: bỏ version, parens, lowercase."""
    name = re.sub(r'\(.*?\)', '', name)
    name = re.sub(r'v?\d+[\.\d]*\+?$', '', name)
    return name.strip().lower()


def _name_tokens(name: str) -> List[str]:
    tokens = re.split(r'[\s/\-_]+', _normalize_name(name))
    return [t for t in tokens if len(t) >= 2]


def _matches_software(entry: Dict, sw_name: str, vendor: str) -> bool:
    """Kiểm tra CVE entry có liên quan đến phần mềm/vendor không."""
    sw_tokens = _name_tokens(sw_name)
    vendor_tokens = _name_tokens(vendor) if vendor else []

    # Collect text từ CVE entry
    text_parts = [
        entry.get("cve", ""),
        str(entry.get("title") or ""),
        str(entry.get("desc") or ""),
        str(entry.get("kev_vulnerability_name") or ""),
    ]
    for f in ["vendor", "product"]:
        v = entry.get(f)
        if isinstance(v, list):
            text_parts.extend(v)
        elif v:
            text_parts.append(str(v))

    text = " ".join(text_parts).lower()

    # Cần ít nhất 1 token của software_name match
    sw_match = sum(1 for t in sw_tokens if t in text)
    if sw_match == 0:
        return False

    # Nếu software name dài ≥ 2 tokens → cần match ít nhất 2
    if len(sw_tokens) >= 2 and sw_match < 2:
        # Fallback: check vendor match
        if vendor_tokens:
            vendor_match = sum(1 for t in vendor_tokens if t in text)
            if vendor_match == 0:
                return False
        else:
            return False

    return True


def _build_sources(cve_id: str, entry: dict, is_kev: bool) -> list:
    """Extract links đa nguồn từ pocindex entry."""
    sources = [{"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}", "type": "primary"}]
    if is_kev:
        sources.append({"name": "CISA KEV",
                        "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                        "type": "advisory"})
    for url in (entry.get("poc") or []):
        if isinstance(url, str) and "github.com" in url:
            sources.append({"name": "GitHub PoC", "url": url, "type": "poc"})
            break
    for url in (entry.get("edb") or []):
        if isinstance(url, str):
            full = url if url.startswith("http") else f"https://www.exploit-db.com/exploits/{url}"
            sources.append({"name": "ExploitDB", "url": full, "type": "exploit"})
            break
    for url in (entry.get("nuclei") or []):
        if isinstance(url, str):
            sources.append({"name": "Nuclei", "url": url, "type": "template"})
            break
    for url in (entry.get("msf") or []):
        if isinstance(url, str):
            sources.append({"name": "Metasploit", "url": url, "type": "exploit"})
            break
    for url in (entry.get("vulhub") or []):
        if isinstance(url, str):
            sources.append({"name": "VulHub", "url": url, "type": "poc"})
            break
    try:
        import pocindex_mod as _pm
        advisories = (_pm.state.get("metadata") or {}).get(cve_id.upper(), {}).get("advisories") or []
        if isinstance(advisories, str):
            advisories = [advisories]
        for adv in advisories:
            if isinstance(adv, str) and "github.com/advisories" in adv:
                sources.append({"name": "GitHub Advisory", "url": adv, "type": "advisory"})
                break
    except Exception:
        pass
    return sources[:20]


def _fetch_osv_version_info(cve_id: str) -> Dict:
    """Fetch affected/fixed versions từ OSV.dev. Cache 7 ngày."""
    cve_up = cve_id.upper()
    conn = _connect()
    try:
        cached = conn.execute(
            "SELECT affected_v, fixed_v, fetched_at FROM sw_version_cache WHERE cve_id=?",
            (cve_up,)
        ).fetchone()
        if cached:
            try:
                fetched = datetime.fromisoformat(cached["fetched_at"].replace("Z", "+00:00"))
                # TTL: 7 ngày nếu có data, 1 ngày nếu empty (tránh spam API khi CVE không có fix version)
                ttl_days = 7 if (cached["fixed_v"] or cached["affected_v"]) else 1
                if (datetime.now(timezone.utc) - fetched).days < ttl_days:
                    return {"affected_versions": cached["affected_v"] or "", "fixed_version": cached["fixed_v"] or ""}
            except Exception:
                pass
    finally:
        conn.close()

    result: Dict = {"affected_versions": "", "fixed_version": ""}
    try:
        url = f"https://api.osv.dev/v1/vulns/{cve_up}"
        req = urllib.request.Request(url, headers={"User-Agent": "Metis-SoftwareWatch/1.0"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))

        fixed_versions: List[str] = []
        introduced_versions: List[str] = []
        for affected in (data.get("affected") or []):
            for rng in (affected.get("ranges") or []):
                for event in (rng.get("events") or []):
                    if "fixed" in event:
                        v = str(event["fixed"]).strip()
                        if v and v not in fixed_versions:
                            fixed_versions.append(v)
                    if "introduced" in event:
                        intro = str(event["introduced"]).strip()
                        if intro and intro != "0" and intro not in introduced_versions:
                            introduced_versions.append(intro)

        if fixed_versions:
            best_fixed = max(fixed_versions, key=_version_tuple)
            result["fixed_version"] = best_fixed
            if introduced_versions:
                result["affected_versions"] = f">= {introduced_versions[0]}, < {best_fixed}"
            else:
                result["affected_versions"] = f"< {best_fixed}"
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            logger.debug(f"OSV.dev HTTP {exc.code} for {cve_up}")
    except Exception as exc:
        logger.debug(f"OSV.dev fetch {cve_up}: {exc}")

    # Luôn lưu cache (kể cả kết quả rỗng) để tránh spam API
    # Empty result có TTL ngắn hơn (1 ngày) — xem logic cache check ở trên
    conn = _connect()
    try:
        conn.execute(
            "INSERT OR REPLACE INTO sw_version_cache (cve_id, affected_v, fixed_v, fetched_at) "
            "VALUES (?, ?, ?, ?)",
            (cve_up, result["affected_versions"], result["fixed_version"], _now())
        )
        conn.commit()
    except Exception:
        pass
    finally:
        conn.close()

    return result


def _version_tuple(v: str) -> tuple:
    parts = re.findall(r'\d+', v.split("-")[0].split("+")[0])
    return tuple(int(p) for p in parts[:5]) if parts else (0,)


def _version_affected(asset_version: str, affected_range: str) -> bool:
    """True nếu asset_version nằm trong affected_range; fallback True nếu không parse được."""
    if not affected_range or not asset_version:
        return True
    try:
        av = _version_tuple(asset_version)
        for part in affected_range.split(","):
            part = part.strip()
            if part.startswith(">="):
                if av < _version_tuple(part[2:].strip()):
                    return False
            elif part.startswith(">"):
                if av <= _version_tuple(part[1:].strip()):
                    return False
            elif part.startswith("<="):
                if av > _version_tuple(part[2:].strip()):
                    return False
            elif part.startswith("<"):
                if av >= _version_tuple(part[1:].strip()):
                    return False
            elif part.startswith("="):
                if av != _version_tuple(part[1:].strip()):
                    return False
        return True
    except Exception:
        return True


def scan_asset(asset_id: int) -> Dict:
    """Quét CVE cho 1 asset, lưu alert nếu tìm thấy mới."""
    try:
        import pocindex_mod
    except ImportError:
        return {"ok": False, "reason": "pocindex_mod không khả dụng"}

    init_db()
    conn = _connect()
    try:
        row = conn.execute("SELECT * FROM sw_assets WHERE id=?", (asset_id,)).fetchone()
        if not row:
            return {"ok": False, "reason": "Asset không tồn tại"}
        asset = dict(row)
    finally:
        conn.close()

    sw_name = asset["software_name"]
    vendor = asset["vendor"]
    cve_search_term = (asset.get("cve_search_term") or "").strip()

    # Tạo query tìm kiếm
    query_parts = []
    if cve_search_term:
        # Dùng tên tra cứu CVE do user nhập nếu có (ưu tiên hơn tên hiển thị)
        query_parts.append(cve_search_term)
    elif sw_name:
        # Lấy phần chính của tên (bỏ "(K8s)" dạng alias và phần trong ngoặc)
        clean = re.sub(r'\([^)]+\)', '', sw_name).strip()
        query_parts.append(clean)
    if vendor and not cve_search_term:
        # Lấy tên đầu tiên (trước dấu /)
        v = vendor.split("/")[0].strip()
        if v and v.lower() not in ["inc", "ltd", "corp", "foundation", "project"]:
            query_parts.append(v)

    found = 0
    all_entries = []

    for q in query_parts[:2]:  # Tối đa 2 query
        result = pocindex_mod.search_poc(q, limit=100)
        for e in result.get("results") or []:
            if _matches_software(e, sw_name, vendor):
                all_entries.append(e)

    # Dedup by CVE
    seen_cves = set()
    deduped = []
    for e in all_entries:
        cve = str(e.get("cve") or "").upper()
        if cve and cve not in seen_cves:
            seen_cves.add(cve)
            deduped.append(e)

    asset_version = asset.get("version", "").strip()
    latest_fix_versions: List[str] = []

    _epss_threshold = float(get_setting("webhook_epss_threshold", "0.5"))

    # Fetch OSV song song cho tất cả CVE (tránh N+1 sequential HTTP calls)
    cve_ids = [str(e.get("cve") or "").upper() for e in deduped if e.get("cve")]
    if cve_ids:
        with ThreadPoolExecutor(max_workers=8) as ex:
            osv_cache = dict(zip(cve_ids, ex.map(_fetch_osv_version_info, cve_ids)))
    else:
        osv_cache = {}

    conn = _connect()
    try:
        now = _now()
        for e in deduped:
            cve = str(e.get("cve") or "").upper()
            if not cve:
                continue

            epss_meta = (pocindex_mod.state.get("epss") or {}).get(cve) or []
            epss = float(epss_meta[0]) if epss_meta else 0.0
            kev_data = pocindex_mod.state.get("kev") or {}
            kev_entry = kev_data.get(cve, {})
            is_kev = 1 if kev_entry else 0
            kev_due_date = kev_entry.get("due_date", "") if isinstance(kev_entry, dict) else ""
            severity = str(e.get("severity") or "")
            title = str(e.get("title") or e.get("kev_vulnerability_name") or cve)
            poc_count = len(e.get("_allLinks") or [])
            published = str(e.get("kev_date_added") or e.get("published") or "")

            # Dùng kết quả OSV đã fetch song song ở trên
            osv = osv_cache.get(cve) or _fetch_osv_version_info(cve)
            affected_versions = osv.get("affected_versions", "")
            fixed_version = osv.get("fixed_version", "")

            # Chỉ filter version khi asset CÓ version VÀ OSV có affected range
            if asset_version and affected_versions:
                if not _version_affected(asset_version, affected_versions):
                    continue  # CVE không ảnh hưởng phiên bản đang dùng

            sources = _build_sources(cve, e, bool(is_kev))
            sources_json = json.dumps(sources, ensure_ascii=False)

            if fixed_version:
                latest_fix_versions.append(fixed_version)

            try:
                conn.execute(
                    "INSERT OR IGNORE INTO sw_alerts "
                    "(asset_id, cve_id, title, severity, epss, is_kev, poc_count, published, source, "
                    "affected_versions, fixed_version, sources_json, kev_due_date, status, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?)",
                    (asset_id, cve, title, severity, epss, is_kev, poc_count, published, "pocindex/kev",
                     affected_versions, fixed_version, sources_json, kev_due_date, now)
                )
                new_row = conn.execute("SELECT changes()").fetchone()[0] > 0
                if new_row:
                    found += 1
                    if severity in ("CRITICAL", "HIGH") and (is_kev or epss >= _epss_threshold):
                        try:
                            notify_webhook(cve, sw_name, asset.get("environment", ""),
                                           severity, bool(is_kev), epss, fixed_version)
                        except Exception:
                            pass
                else:
                    # Luôn refresh EPSS/severity/poc_count/is_kev/title/kev_due_date (thay đổi hàng ngày)
                    conn.execute(
                        """UPDATE sw_alerts SET epss=?, severity=?, poc_count=?, is_kev=?, title=?, kev_due_date=?
                           WHERE asset_id=? AND cve_id=?""",
                        (epss, severity, poc_count, is_kev, title, kev_due_date, asset_id, cve)
                    )
                    # Upsert: refresh fixed_version và sources khi có data tốt hơn
                    has_better_sources = len(sources) > 1
                    if fixed_version or has_better_sources:
                        conn.execute(
                            """UPDATE sw_alerts SET fixed_version=?, sources_json=?, affected_versions=?
                               WHERE asset_id=? AND cve_id=? AND (
                                   (fixed_version='' AND ?)
                                   OR ((sources_json='[]' OR sources_json LIKE '[{"name": "NVD"%') AND ?)
                               )""",
                            (fixed_version, sources_json, affected_versions,
                             asset_id, cve, bool(fixed_version), has_better_sources)
                        )
            except sqlite3.IntegrityError:
                pass

        conn.commit()

        if latest_fix_versions:
            try:
                latest = max(latest_fix_versions, key=_version_tuple)
            except Exception:
                latest = latest_fix_versions[-1]
            conn.execute(
                "UPDATE sw_assets SET latest_version=?, version_checked_at=? WHERE id=?",
                (latest, _now(), asset_id)
            )
            conn.commit()

        # FEAT-3: Thông báo webhook cho KEV deadline sắp đến (< 7 ngày)
        try:
            kev_deadline_rows = conn.execute(
                """SELECT cve_id, kev_due_date,
                   CAST(ROUND(julianday(kev_due_date) - julianday('now')) AS INTEGER) AS days_left
                   FROM sw_alerts
                   WHERE asset_id=? AND is_kev=1 AND status='new' AND kev_due_date!=''
                   AND CAST(ROUND(julianday(kev_due_date) - julianday('now')) AS INTEGER) <= 7""",
                (asset_id,)
            ).fetchall()
            for kr in kev_deadline_rows:
                try:
                    notify_kev_deadline_webhook(
                        kr["cve_id"], sw_name, asset.get("environment", ""),
                        kr["kev_due_date"], kr["days_left"]
                    )
                except Exception:
                    pass
        except Exception:
            pass
    finally:
        conn.close()

    return {"ok": True, "asset_id": asset_id, "new_alerts": found, "total_matched": len(deduped)}


def scan_all() -> Dict:
    """Quét tất cả assets đang enabled."""
    init_db()
    conn = _connect()
    try:
        assets = conn.execute("SELECT id FROM sw_assets WHERE enabled=1").fetchall()
    finally:
        conn.close()

    total_new = 0
    errors = []
    for a in assets:
        try:
            res = scan_asset(a["id"])
            total_new += res.get("new_alerts", 0)
        except Exception as exc:
            errors.append({"asset_id": a["id"], "error": str(exc)})

    invalidate_summary_cache()
    return {
        "ok": True,
        "scanned": len(assets),
        "new_alerts": total_new,
        "errors": errors,
    }


def export_alerts_csv(asset_id: Optional[int] = None, status: str = "",
                      severity: str = "", environment: str = "",
                      asset_ids: str = "") -> str:
    """Xuất cảnh báo CVE ra CSV."""
    init_db()
    conn = _connect()
    try:
        clauses = []
        params: list = []
        if asset_id is not None:
            clauses.append("al.asset_id=?")
            params.append(asset_id)
        if asset_ids:
            id_list = [i.strip() for i in asset_ids.split(",") if i.strip().isdigit()]
            if id_list:
                clauses.append(f"al.asset_id IN ({','.join(['?']*len(id_list))})")
                params.extend(id_list)
        if status:
            clauses.append("al.status=?")
            params.append(status)
        if severity:
            clauses.append("al.severity=?")
            params.append(severity.upper())
        if environment:
            clauses.append("a.environment=?")
            params.append(environment)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        _EXPORT_ROW_LIMIT = 10000
        rows = conn.execute(
            f"SELECT al.*, a.software_name, a.vendor, a.version as asset_version, "
            f"a.system_name, a.environment "
            f"FROM sw_alerts al JOIN sw_assets a ON a.id=al.asset_id "
            f"{where} ORDER BY a.software_name, al.is_kev DESC, al.epss DESC, al.created_at DESC"
            f" LIMIT {_EXPORT_ROW_LIMIT + 1}",
            params
        ).fetchall()
        truncated = len(rows) > _EXPORT_ROW_LIMIT
        rows = rows[:_EXPORT_ROW_LIMIT]
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow([
            "Phần mềm", "Hãng cung cấp", "Phiên bản hiện tại", "Phiên bản vá", "Hệ thống", "Môi trường",
            "CVE", "Tiêu đề", "Mức độ", "EPSS (%)", "Trong KEV",
            "Số PoC", "Ngày phát hiện", "Trạng thái",
            "Link NVD", "Link GitHub PoC", "Link ExploitDB", "Link Nuclei", "Link Metasploit", "Link VulHub",
            "Phiên bản bị ảnh hưởng", "Ngày deadline KEV"
        ])
        for r in rows:
            epss_pct = f"{float(r['epss'] or 0) * 100:.1f}%" if r['epss'] else "0.0%"
            sources: list = []
            try:
                sources = json.loads(r["sources_json"] or "[]")
            except Exception:
                pass

            def _src_link(name_prefix: str) -> str:
                for s in sources:
                    if str(s.get("name", "")).startswith(name_prefix):
                        return s.get("url", "")
                return ""

            writer.writerow([
                _csv_sanitize(r["software_name"]), _csv_sanitize(r["vendor"] or ""),
                _csv_sanitize(r["asset_version"] or ""), _csv_sanitize(r["fixed_version"] or ""),
                _csv_sanitize(r["system_name"]), _csv_sanitize(r["environment"]),
                r["cve_id"], _csv_sanitize(r["title"] or ""), r["severity"] or "",
                epss_pct, "Có" if r["is_kev"] else "Không",
                r["poc_count"] or 0, r["published"] or "",
                "Mới" if r["status"] == "new" else "Đã xem",
                _src_link("NVD") or (f"https://nvd.nist.gov/vuln/detail/{r['cve_id']}" if r["cve_id"] else ""),
                _src_link("GitHub PoC"),
                _src_link("ExploitDB"),
                _src_link("Nuclei"),
                _src_link("Metasploit"),
                _src_link("VulHub"),
                r["affected_versions"] or "",
                r["kev_due_date"] or "",
            ])
        if truncated:
            writer.writerow(["# Chú ý: Chỉ xuất 10.000 dòng đầu tiên"] + [""] * 21)
        return out.getvalue()
    finally:
        conn.close()


# ── Libraries ─────────────────────────────────────────────────────────────────

def get_libraries(search: str = "", system_name: str = "",
                  status: str = "", page: int = 1, per_page: int = 200) -> List[Dict]:
    init_db()
    conn = _connect()
    try:
        clauses = []
        params: list = []
        if search:
            clauses.append("(library_name LIKE ? OR system_name LIKE ? OR stack LIKE ? OR notes LIKE ?)")
            like = f"%{search}%"
            params += [like, like, like, like]
        if system_name:
            clauses.append("system_name=?")
            params.append(system_name)
        if status:
            clauses.append("status=?")
            params.append(status.upper())
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params += [per_page, (page - 1) * per_page]
        rows = conn.execute(
            f"SELECT * FROM sw_libraries {where} ORDER BY system_name, library_name LIMIT ? OFFSET ?",
            params
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def add_library(system_name: str, library_name: str, stack: str = "",
                min_version: str = "", current_version: str = "",
                status: str = "APPROVED", notes: str = "") -> Dict:
    init_db()
    conn = _connect()
    try:
        now = _now()
        cur = conn.execute(
            "INSERT INTO sw_libraries (system_name, library_name, stack, min_version, "
            "current_version, status, notes, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (system_name.strip(), library_name.strip(), stack.strip(),
             min_version.strip(), current_version.strip(),
             status.upper().strip() or "APPROVED", notes.strip(), now, now)
        )
        conn.commit()
        return {"ok": True, "id": cur.lastrowid}
    finally:
        conn.close()


def update_library(lib_id: int, **kwargs) -> Dict:
    init_db()
    conn = _connect()
    allowed = {"system_name", "library_name", "stack", "min_version",
               "current_version", "status", "notes"}
    fields = {k: v for k, v in kwargs.items() if k in allowed and v is not None}
    if "status" in fields:
        fields["status"] = str(fields["status"]).upper()
    if not fields:
        return {"ok": False, "reason": "Không có trường nào để cập nhật"}
    fields["updated_at"] = _now()
    sql = "UPDATE sw_libraries SET " + ", ".join(f"{k}=?" for k in fields) + " WHERE id=?"
    try:
        cur = conn.execute(sql, list(fields.values()) + [lib_id])
        conn.commit()
        return {"ok": cur.rowcount > 0}
    finally:
        conn.close()


def delete_library(lib_id: int) -> Dict:
    init_db()
    conn = _connect()
    try:
        cur = conn.execute("DELETE FROM sw_libraries WHERE id=?", (lib_id,))
        conn.commit()
        return {"ok": cur.rowcount > 0}
    finally:
        conn.close()


def import_libraries_csv(csv_text: str) -> Dict:
    """Import danh sách thư viện từ CSV."""
    init_db()
    csv_text = csv_text.lstrip('﻿').strip()
    reader = csv.DictReader(io.StringIO(csv_text))
    headers = [h.strip() for h in (reader.fieldnames or [])]

    col_map = {}
    vi_map = {
        "thư viện / package": "library_name",
        "thư viện/package": "library_name",
        "thư viện": "library_name",
        "package": "library_name",
        "hệ thống": "system_name",
        "hệ thống thông tin thành phần": "system_name",
        "stack": "stack",
        "version được phép (tối thiểu)": "min_version",
        "version tối thiểu": "min_version",
        "phiên bản tối thiểu": "min_version",
        "phiên bản hiện tại": "current_version",
        "version hiện tại": "current_version",
        "trạng thái": "status",
        "ghi chú": "notes",
    }
    en_map = {
        "library": "library_name",
        "library name": "library_name",
        "package name": "library_name",
        "system name": "system_name",
        "system": "system_name",
        "stack": "stack",
        "min version": "min_version",
        "minimum version": "min_version",
        "current version": "current_version",
        "status": "status",
        "notes": "notes",
    }
    for h in headers:
        norm = h.lower().strip()
        if norm in vi_map:
            col_map[h] = vi_map[norm]
        elif norm in en_map:
            col_map[h] = en_map[norm]

    if "library_name" not in col_map.values():
        return {"ok": False, "reason": "Không tìm thấy cột 'Thư viện / Package' hoặc 'Library Name'"}

    conn = _connect()
    try:
        added = skipped = 0
        now = _now()
        for row in reader:
            mapped: Dict[str, str] = {}
            for orig_col, field in col_map.items():
                mapped[field] = str(row.get(orig_col) or "").strip()

            lib = mapped.get("library_name", "").strip()
            if not lib:
                skipped += 1
                continue

            existing = conn.execute(
                "SELECT id FROM sw_libraries WHERE library_name=? AND system_name=?",
                (lib, mapped.get("system_name", ""))
            ).fetchone()
            if existing:
                skipped += 1
                continue

            st = (mapped.get("status") or "APPROVED").upper()
            if st not in ("APPROVED", "REVIEW", "BLOCKED"):
                st = "APPROVED"

            conn.execute(
                "INSERT INTO sw_libraries (system_name, library_name, stack, min_version, "
                "current_version, status, notes, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (mapped.get("system_name", ""), lib,
                 mapped.get("stack", ""), mapped.get("min_version", ""),
                 mapped.get("current_version", ""), st,
                 mapped.get("notes", ""), now, now)
            )
            added += 1

        conn.commit()
        return {"ok": True, "added": added, "skipped": skipped}
    except Exception as exc:
        logger.error(f"Libraries CSV import error: {exc}")
        return {"ok": False, "reason": str(exc)}
    finally:
        conn.close()


def export_libraries_csv() -> str:
    """Xuất danh sách thư viện ra CSV."""
    init_db()
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT system_name, library_name, stack, min_version, current_version, status, notes "
            "FROM sw_libraries ORDER BY system_name, library_name"
        ).fetchall()
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow([
            "Hệ thống", "Thư viện / Package", "Stack",
            "Version tối thiểu", "Phiên bản hiện tại", "Trạng thái", "Ghi chú"
        ])
        for r in rows:
            writer.writerow([
                _csv_sanitize(r["system_name"]), _csv_sanitize(r["library_name"]), _csv_sanitize(r["stack"] or ""),
                _csv_sanitize(r["min_version"] or ""), _csv_sanitize(r["current_version"] or ""),
                _csv_sanitize(r["status"]), _csv_sanitize(r["notes"] or "")
            ])
        return out.getvalue()
    finally:
        conn.close()


def get_summary() -> Dict:
    """Thống kê tổng quan với in-process cache 60 giây."""
    now = time.time()
    if _summary_cache["data"] and now - _summary_cache["ts"] < _SUMMARY_TTL:
        return _summary_cache["data"]
    init_db()
    conn = _connect()
    try:
        row = conn.execute("""
            SELECT
                (SELECT COUNT(*) FROM sw_assets WHERE enabled=1) AS total_assets,
                SUM(CASE WHEN status='new' THEN 1 ELSE 0 END) AS new_alerts,
                SUM(CASE WHEN status='new' AND is_kev=1 THEN 1 ELSE 0 END) AS kev_alerts,
                SUM(CASE WHEN status='new' AND severity IN ('CRITICAL','HIGH') THEN 1 ELSE 0 END) AS critical_alerts,
                SUM(CASE WHEN status='new' AND is_kev=1 AND kev_due_date!='' AND
                    CAST((julianday(kev_due_date) - julianday('now')) AS INTEGER) <= 7 THEN 1 ELSE 0 END) AS kev_deadline_count
            FROM sw_alerts
        """).fetchone()
        result = {
            "total_assets": row["total_assets"] or 0,
            "new_alerts": row["new_alerts"] or 0,
            "kev_alerts": row["kev_alerts"] or 0,
            "critical_alerts": row["critical_alerts"] or 0,
            "kev_deadline_count": row["kev_deadline_count"] or 0,
        }
        _summary_cache["data"] = result
        _summary_cache["ts"] = time.time()
        return result
    finally:
        conn.close()


# ── SBOM Import ───────────────────────────────────────────────────────────────

def _purl_to_cve_term(name: str, version: str, purl: str) -> str:
    """Tạo CVE search term từ package URL hoặc tên component."""
    if purl:
        # purl format: pkg:type/namespace/name@version
        try:
            path = purl.split("pkg:", 1)[-1].split("@")[0]
            parts = path.split("/")
            pkg_name = parts[-1] if parts else name
            return f"{pkg_name} {version}".strip()
        except Exception:
            pass
    return f"{name} {version}".strip()


_SBOM_SKIPPED_TYPES = {"file", "data"}  # tệp/dữ liệu đơn lẻ, không phải phần mềm có CVE
_SBOM_MAX_COMPONENTS = 50000


def _iter_sbom_components(components: list):
    """Duyệt `components` của CycloneDX, kể cả thành phần lồng nhau (components[].components[]), không đệ quy."""
    stack = list(reversed(components))
    seen = 0
    while stack and seen < _SBOM_MAX_COMPONENTS:
        comp = stack.pop()
        seen += 1
        yield comp
        if isinstance(comp, dict) and isinstance(comp.get("components"), list):
            stack.extend(reversed(comp["components"]))


def import_sbom_cyclonedx(sbom_data: dict, environment: str = "production",
                          system_name: str = "") -> dict:
    """Parse CycloneDX JSON SBOM → tạo sw_assets.

    Hỗ trợ CycloneDX 1.4+ (mảng `components`, kể cả thành phần lồng nhau). Tên hệ thống lấy từ tham số
    `system_name`, nếu trống thì từ `metadata.component.name`, cuối cùng là "SBOM Import". Thành phần đã có
    cùng (hệ thống, tên, hãng) — khóa duy nhất của bảng — được bỏ qua và đếm vào `duplicates`, nên nhập lại
    cùng một file không tạo bản sao.
    """
    if not isinstance(sbom_data, dict):
        return {"ok": False, "error": "SBOM không hợp lệ: cần một đối tượng JSON"}
    bom_format = sbom_data.get("bomFormat")
    if bom_format is not None and str(bom_format).strip().lower() != "cyclonedx":
        return {"ok": False, "error": f"Chỉ hỗ trợ CycloneDX JSON (file này khai báo bomFormat={str(bom_format)[:40]!r})"}
    if bom_format is None and "components" not in sbom_data:
        return {"ok": False, "error": "Không phải SBOM CycloneDX: thiếu bomFormat và components"}
    components = sbom_data.get("components") or []
    if not isinstance(components, list):
        return {"ok": False, "error": "SBOM không hợp lệ: 'components' phải là một danh sách"}

    metadata = sbom_data.get("metadata")
    meta_component = metadata.get("component") if isinstance(metadata, dict) else None
    meta_name = str(meta_component.get("name") or "").strip() if isinstance(meta_component, dict) else ""
    system_name = ((system_name or "").strip() or meta_name or "SBOM Import")[:200]
    environment = (environment or "").strip()[:64] or "production"

    init_db()
    conn = _connect()
    created = skipped = duplicates = total = 0
    errors: list = []
    try:
        existing = {(r[0], r[1], r[2]) for r in
                    conn.execute("SELECT system_name, software_name, vendor FROM sw_assets")}
        now = _now()
        for comp in _iter_sbom_components(components):
            total += 1
            if not isinstance(comp, dict):
                skipped += 1
                continue
            comp_type = str(comp.get("type") or "library").strip().lower()
            name = str(comp.get("name") or "").strip()[:255]
            version = str(comp.get("version") or "").strip()[:100]
            if comp_type in _SBOM_SKIPPED_TYPES or not name or not version:
                skipped += 1
                continue
            vendor = str(comp.get("publisher") or comp.get("group") or "").strip()[:255]
            purl = str(comp.get("purl") or "").strip()[:500]
            key = (system_name, name, vendor)
            if key in existing:
                duplicates += 1
                continue
            existing.add(key)
            notes = f"type:{comp_type}" + (f" purl:{purl}" if purl else "")
            try:
                conn.execute(
                    "INSERT INTO sw_assets (system_name, environment, software_name, vendor, version, "
                    "cve_search_term, notes, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (system_name, environment, name, vendor, version,
                     _purl_to_cve_term(name, version, purl), notes, now, now),
                )
                created += 1
            except Exception as exc:  # một thành phần lỗi không làm hỏng cả file
                skipped += 1
                errors.append({"name": name, "version": version, "error": str(exc)[:200]})
        conn.commit()
    except Exception as exc:
        conn.rollback()
        logger.error("SBOM import error: %s", exc)
        return {"ok": False, "error": "Không nhập được SBOM do lỗi cơ sở dữ liệu"}
    finally:
        conn.close()
    if created:
        invalidate_summary_cache()
    return {
        "ok": True,
        "system_name": system_name,
        "created": created,
        "skipped": skipped,
        "duplicates": duplicates,
        "total": total,
        "truncated": total >= _SBOM_MAX_COMPONENTS,
        "errors": errors[:20],
    }
