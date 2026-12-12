"""Nhật ký kiểm toán dùng chung (server mode): ai làm gì, từ địa chỉ nào, khi nào, kết quả ra sao.

Ghi:
  - đăng nhập thành công, thất bại và bị chặn vì thử sai quá nhiều lần;
  - mọi thay đổi (POST/PUT/PATCH/DELETE) trừ các tra cứu chỉ-đọc (xem LOOKUP_RULES): quản trị người dùng, khóa API, cài đặt, nguồn feed,
    xuất dữ liệu, tác vụ AI...;
  - mọi yêu cầu API bị từ chối (401, 403, 429): dò tìm quyền hạn, đoán mật khẩu;
  - vài thao tác ĐỌC nhạy cảm: lấy khóa API đã giải mã, danh sách người dùng, chính nhật ký này (xem SENSITIVE_READS).

Không ghi: nội dung yêu cầu và trả lời (có thể chứa khóa API, mật khẩu, IOC nhạy cảm), chuỗi truy vấn (có thể chứa token), tra cứu IOC (khối
lượng lớn, không đổi gì). Đăng nhập thất bại chỉ lưu tên khi tài khoản có thật; tên lạ chỉ lưu một mã HMAC ngắn (người dùng hay gõ nhầm mật
khẩu vào ô tên đăng nhập, nên tên thô không được vào nhật ký) đủ để nhận ra cùng một tên bị thử lặp lại.

DB riêng backend/data/audit.db. Không có route nào sửa hoặc xóa bản ghi. Giữ tối đa METIS_AUDIT_MAX_ROWS dòng (mặc định 200000) và
METIS_AUDIT_RETENTION_DAYS ngày (mặc định 365, 0 là không xóa theo tuổi); dòng cũ nhất bị xóa trước. METIS_AUDIT=0 tắt hẳn.
Chỉ ghi ở server mode: máy trạm chỉ có một người dùng cục bộ.

Ghi nhật ký không bao giờ làm hỏng yêu cầu: mọi lỗi ở đây chỉ được log lại.
"""
import hashlib
import hmac
import json
import logging
import os
import re
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
DB_PATH = os.path.join(DATA_DIR, "audit.db")

DEFAULT_MAX_ROWS = 200_000
_MIN_ROWS = 1000           # trần tối thiểu: chặn cấu hình lỡ tay làm nhật ký gần như trống (test hạ xuống)
DEFAULT_RETENTION_DAYS = 365
PRUNE_EVERY = 500           # số lần ghi giữa hai lần dọn
LIST_LIMIT_MAX = 500
_MAX_FIELD = 128            # tên người dùng, vai trò, địa chỉ, mã người dùng
_MAX_PATH = 300
_MAX_ACTION = 120
_MAX_DETAIL = 1000

_clock = time.time          # test thay bằng đồng hồ giả

CATEGORIES = ("auth", "change", "read", "denied")

# ── Cái gì được ghi ──────────────────────────────────────────────────────────────────────────────────────────

# Tra cứu chỉ-đọc dùng POST (IOC nằm trong thân yêu cầu): khối lượng lớn và không đổi gì, nên không ghi. Quy tắc được xét theo thứ tự, khớp đầu
# tiên thắng: (tiền tố đường dẫn, có ghi không). Mặc định MỌI POST khác được ghi, nên route mới thêm vào mà quên khai ở đây vẫn được ghi (thừa
# còn hơn bỏ sót); tests/test_audit_log.py giữ cho danh sách này khớp với route thật và giữ các route nhạy cảm luôn được ghi.
LOOKUP_RULES = (
    ("/api/ransomware-monitor/watchlist/", True),    # thêm/xóa danh sách theo dõi là thay đổi
    ("/api/ransomware-monitor/", False),
    ("/api/x-monitor/accounts", True),               # quản lý tài khoản theo dõi
    ("/api/x-monitor/refresh", True),
    ("/api/x-monitor/", False),
    ("/api/ioc/sightings/summary", False),
    ("/api/ioc/triage", False),
    ("/api/ioc/sightings", True),
    ("/api/warninglist/check", False),
    ("/api/query/", False),
    ("/api/rwlive/", False),
    ("/api/orkl/", False),
    ("/api/osv/", False),
    ("/api/tweetfeed/", False),
    ("/api/criminalip/", False),
    ("/api/breach-watcher/", False),
    ("/api/todays-intelligence", False),
    ("/api/abuseipdb-reports", False),
    ("/api/archive-lazy", False),
    ("/api/cb-more", False),
    ("/api/censys-lazy", False),
    ("/api/dnsdumpster-", False),
    ("/api/driftnet-lazy", False),
    ("/api/feodotracker", False),
    ("/api/github-lazy", False),
    ("/api/ha-report", False),
    ("/api/malshare-", False),
    ("/api/malware-news-topic", False),
    ("/api/otx-pulse-indicators", False),
    ("/api/pulsedive-lazy", False),
    ("/api/ransomlook-", False),
    ("/api/shodan-lazy", False),
    ("/api/silentpush-lazy", False),
    ("/api/threatfox-ioc-detail", False),
    ("/api/triage-", False),
    ("/api/twitter-lazy", False),
    ("/api/urlscan-", False),
    ("/api/validin-", False),
    ("/api/vt-relation", False),
)

# Đọc nhạy cảm: lộ bí mật hoặc danh sách tài khoản, hoặc là chính nhật ký.
SENSITIVE_READS = ("/api/user/api-keys/bulk-decrypt", "/api/admin/")


def classify(method: str, path: str, status: int) -> Optional[str]:
    """Loại sự kiện cần ghi cho một yêu cầu đã xử lý xong ("denied", "change", "read"), hoặc None nếu không ghi."""
    if not path.startswith("/api/"):
        return None
    method = (method or "").upper()
    if method in ("OPTIONS", "HEAD"):
        return None
    if status in (401, 403, 429):
        return "denied"
    if method == "GET":
        return "read" if path.startswith(SENSITIVE_READS) else None
    if method == "POST":
        for prefix, audited in LOOKUP_RULES:
            if path.startswith(prefix):
                return "change" if audited else None
        return "change"
    return "change"             # PUT, PATCH, DELETE


def enabled() -> bool:
    if os.environ.get("METIS_AUDIT", "").strip().lower() in ("0", "false", "no", "off"):
        return False
    return os.environ.get("METIS_SERVER_MODE", "").strip().lower() in ("1", "true", "yes")


# ── Kết nối và schema ────────────────────────────────────────────────────────────────────────────────────────

_init_lock = threading.Lock()
_ready_for: Optional[str] = None    # đường dẫn DB đã khởi tạo (test đổi DB_PATH nên phải nhớ theo đường dẫn)
_since_prune = 0


def _env_int(name: str, default: int, minimum: int) -> int:
    try:
        value = int(os.environ.get(name, "").strip())
    except (TypeError, ValueError):
        return default
    return max(minimum, value)


def connect() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    return conn


def init_db() -> None:
    global _ready_for
    conn = connect()
    try:
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id        INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts        REAL NOT NULL,
                    category  TEXT NOT NULL,
                    action    TEXT NOT NULL,
                    method    TEXT NOT NULL DEFAULT '',
                    path      TEXT NOT NULL DEFAULT '',
                    status    INTEGER NOT NULL DEFAULT 0,
                    user_id   TEXT NOT NULL DEFAULT '',
                    username  TEXT NOT NULL DEFAULT '',
                    role      TEXT NOT NULL DEFAULT '',
                    ip        TEXT NOT NULL DEFAULT '',
                    detail    TEXT NOT NULL DEFAULT ''
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(ts)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_events(username, ts)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_events(action, ts)")
            _prune_locked(conn)
    finally:
        conn.close()
    _ready_for = DB_PATH


def _ensure_ready() -> None:
    if _ready_for == DB_PATH:
        return
    with _init_lock:
        if _ready_for != DB_PATH:
            init_db()


def _prune_locked(conn: sqlite3.Connection) -> None:
    """Xóa dòng quá tuổi rồi dòng cũ nhất vượt trần số dòng. Gọi trong một giao dịch đang mở."""
    days = _env_int("METIS_AUDIT_RETENTION_DAYS", DEFAULT_RETENTION_DAYS, 0)
    if days:
        conn.execute("DELETE FROM audit_events WHERE ts < ?", (_clock() - days * 86400,))
    max_rows = _env_int("METIS_AUDIT_MAX_ROWS", DEFAULT_MAX_ROWS, _MIN_ROWS)
    conn.execute(
        "DELETE FROM audit_events WHERE id <= (SELECT id FROM audit_events ORDER BY id DESC LIMIT 1 OFFSET ?)",
        (max_rows,),
    )


# ── Ghi ──────────────────────────────────────────────────────────────────────────────────────────────────────

def _clip(value: Any, limit: int) -> str:
    text = "" if value is None else str(value)
    # Ký tự điều khiển (xuống dòng giả dòng nhật ký, mã thoát) không được vào cột.
    text = "".join(ch if ch.isprintable() else " " for ch in text)
    return text if len(text) <= limit else text[:limit]


def _detail_text(detail: Any) -> str:
    if detail in (None, "", {}):
        return ""
    if isinstance(detail, str):
        return _clip(detail, _MAX_DETAIL)
    try:
        text = json.dumps(detail, ensure_ascii=False, sort_keys=True, default=str)
    except (TypeError, ValueError):
        text = str(detail)
    return text if len(text) <= _MAX_DETAIL else text[:_MAX_DETAIL]


_ID_SEGMENT = re.compile(
    r"^(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{16,}|\d+)$"
)


def template_path(path: str) -> str:
    """Đường dẫn với mã (UUID, số, chuỗi hex dài) thay bằng {id}, để các lần gọi cùng một route gom về một tên hành động."""
    return "/".join("{id}" if _ID_SEGMENT.match(segment) else segment for segment in path.split("/"))


def record(action: str, category: str, *, method: str = "", path: str = "", status: int = 0,
           user: Optional[Dict[str, Any]] = None, username: str = "", ip: str = "", detail: Any = None) -> None:
    """Ghi một sự kiện. Không bao giờ ném lỗi ra ngoài: nhật ký hỏng không được làm hỏng yêu cầu."""
    global _since_prune
    try:
        _ensure_ready()
        user = user or {}
        row = (
            _clock(), category if category in CATEGORIES else "change", _clip(action, _MAX_ACTION), _clip(method, 16),
            _clip(path, _MAX_PATH), int(status or 0), _clip(user.get("id"), _MAX_FIELD),
            _clip(user.get("username") or username, _MAX_FIELD), _clip(user.get("role"), _MAX_FIELD), _clip(ip, _MAX_FIELD),
            _detail_text(detail),
        )
        conn = connect()
        try:
            with conn:
                conn.execute(
                    "INSERT INTO audit_events (ts, category, action, method, path, status, user_id, username, role, ip, detail) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", row)
                _since_prune += 1
                if _since_prune >= PRUNE_EVERY:
                    _since_prune = 0
                    _prune_locked(conn)
        finally:
            conn.close()
    except Exception:  # xem docstring: nhật ký hỏng không được làm hỏng yêu cầu
        logger.warning("Không ghi được nhật ký kiểm toán", exc_info=True)


def name_fingerprint(name: str) -> str:
    """Mã HMAC ngắn của một tên đăng nhập không tồn tại: nhận ra cùng một tên bị thử lặp lại mà không lưu tên (có thể là mật khẩu gõ nhầm)."""
    try:
        import auth_service
        key = auth_service._get_or_create_secret_key()
    except Exception:
        key = b"metis-audit"
    return hmac.new(key, (name or "").strip().lower().encode("utf-8"), hashlib.sha256).hexdigest()[:12]


def annotate(request, **fields: Any) -> None:
    """Để route bổ sung thông tin cho sự kiện của chính yêu cầu này (action, user, username, detail); middleware sẽ ghi sau khi có kết quả.

    `detail` là dict thì gộp với phần đã có. Không làm gì khi không bật nhật ký.
    """
    state = request.state
    note = getattr(state, "audit_note", None)
    if not isinstance(note, dict):
        note = {}
    for key, value in fields.items():
        if value is None:
            continue
        if key == "detail" and isinstance(value, dict) and isinstance(note.get("detail"), dict):
            note["detail"] = {**note["detail"], **value}
        else:
            note[key] = value
    state.audit_note = note


def after_request(scope: Dict[str, Any], status: int) -> None:
    """Gọi sau khi yêu cầu xử lý xong: quyết định có ghi không và ghi."""
    method = scope.get("method", "")
    path = scope.get("path", "")
    category = classify(method, path, status)
    if category is None:
        return
    state = scope.get("state") or {}
    note = state.get("audit_note") if isinstance(state, dict) else None
    note = note if isinstance(note, dict) else {}
    user = note.get("user") or (state.get("metis_user") if isinstance(state, dict) else None) or {}
    client = scope.get("client")
    ip = client[0] if client else ""
    action = note.get("action") or f"{method} {template_path(path)}"
    if str(action).startswith("auth."):
        category = "auth" if category != "denied" else "denied"
    record(action, category, method=method, path=path, status=status, user=user, username=note.get("username", ""),
           ip=ip, detail=note.get("detail"))


class AuditMiddleware:
    """Middleware ASGI thuần (không BaseHTTPMiddleware: không đụng vào luồng dữ liệu của yêu cầu và trả lời)."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or not scope.get("path", "").startswith("/api/") or not enabled():
            await self.app(scope, receive, send)
            return
        status = [500]

        async def send_wrapper(message):
            if message.get("type") == "http.response.start":
                status[0] = int(message.get("status", 500))
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            try:
                after_request(scope, status[0])
            except Exception:
                logger.warning("Không xử lý được nhật ký kiểm toán", exc_info=True)


# ── Đọc ──────────────────────────────────────────────────────────────────────────────────────────────────────

def _like_prefix(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def list_events(limit: int = 100, offset: int = 0, username: str = "", action: str = "", category: str = "",
                status: Optional[int] = None, ip: str = "", since: Optional[float] = None,
                until: Optional[float] = None) -> Dict[str, Any]:
    """Các sự kiện mới nhất trước, có lọc và phân trang. `action` và `username` khớp theo tiền tố."""
    _ensure_ready()
    limit = max(1, min(int(limit or 100), LIST_LIMIT_MAX))
    offset = max(0, int(offset or 0))
    where: List[str] = []
    params: List[Any] = []
    if username:
        where.append("username LIKE ? ESCAPE '\\'")
        params.append(_like_prefix(username.strip()))
    if action:
        where.append("action LIKE ? ESCAPE '\\'")
        params.append(_like_prefix(action.strip()))
    if category:
        where.append("category = ?")
        params.append(category.strip())
    if status is not None:
        where.append("status = ?")
        params.append(int(status))
    if ip:
        where.append("ip = ?")
        params.append(ip.strip())
    if since is not None:
        where.append("ts >= ?")
        params.append(float(since))
    if until is not None:
        where.append("ts <= ?")
        params.append(float(until))
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    conn = connect()
    try:
        total = conn.execute(f"SELECT COUNT(*) FROM audit_events{clause}", params).fetchone()[0]  # mệnh đề ghép từ hằng; mọi giá trị đi qua tham số
        rows = conn.execute(
            f"SELECT id, ts, category, action, method, path, status, user_id, username, role, ip, detail "
            f"FROM audit_events{clause} ORDER BY id DESC LIMIT ? OFFSET ?", [*params, limit, offset]).fetchall()
    finally:
        conn.close()
    items = []
    for row in rows:
        item = dict(row)
        try:
            item["detail"] = json.loads(item["detail"]) if item["detail"] else None
        except ValueError:
            pass    # chuỗi thường (hoặc JSON bị cắt): trả nguyên
        items.append(item)
    return {
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset,
        "retention": {
            "max_rows": _env_int("METIS_AUDIT_MAX_ROWS", DEFAULT_MAX_ROWS, _MIN_ROWS),
            "days": _env_int("METIS_AUDIT_RETENTION_DAYS", DEFAULT_RETENTION_DAYS, 0),
        },
    }
