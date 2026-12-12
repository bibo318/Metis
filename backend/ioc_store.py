"""Sighting: "đã thấy trong mạng của chúng ta" cho một IOC.

Metis chỉ hỏi các nguồn bên ngoài; điều nó không tự biết là IOC đó có xuất hiện trong chính hệ thống của tổ chức
hay không. Phân tích viên ghi nhận thủ công (từ log, EDR, mail gateway...), mỗi lần là một dòng kèm người ghi, thời
điểm và ghi chú tùy chọn. Số lần cùng mốc đầu/cuối hiện ở banner kết quả để người sau khỏi hỏi lại, và (khi người
dùng chọn) đi theo gói STIX dưới dạng đối tượng `sighting`.

Sighting là tín hiệu "IOC này liên quan tới chúng ta", không phải bằng chứng độc hại nên không tham gia điểm verdict.

DB riêng (backend/data/ioc_store.db, đã nằm trong .gitignore) để không đụng schema của users.db. Mỗi lần ghi nằm trong
một giao dịch BEGIN IMMEDIATE nên việc kiểm tra trùng/trần và việc chèn không bị chen ngang bởi request khác.
"""
import contextlib
import ipaddress
import logging
import os
import re
import sqlite3
import threading
import time
import unicodedata
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

logger = logging.getLogger(__name__)

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
DB_PATH = os.path.join(DATA_DIR, "ioc_store.db")

MAX_VALUE_LENGTH = 2048     # khớp giới hạn URL của STIX export
MAX_NOTE_LENGTH = 500
MAX_PER_VALUE = 500         # trần số lần ghi nhận cho một IOC: chặn script/lỗi lặp làm phình DB
MAX_ID_LENGTH = 128         # mã và tên người dùng dài hơn bị cắt để cột không phình theo đầu vào
MAX_VALUES_PER_SUMMARY = 200
RECENT_LIMIT = 5            # số lần gần nhất kèm trong bản tóm tắt
LIST_LIMIT_MAX = 200
DEDUP_WINDOW_SECONDS = 30   # cùng người, cùng IOC, cùng ghi chú trong khoảng này là bấm đúp/thử lại, không tính thêm
_SQL_CHUNK = 400            # số tham số mỗi câu IN (...), thấp hơn xa giới hạn 999 của SQLite cũ

# Tên kiểu mà API trả; trùng với loại IOC của frontend (classifyIocInput).
TYPES = ("ip", "domain", "hash", "url")

_clock = time.time  # test thay bằng đồng hồ giả


class SightingError(Exception):
    """Lỗi nghiệp vụ; route ánh xạ từng lớp con sang mã HTTP."""


class InvalidSighting(SightingError, ValueError):
    """IOC không được hỗ trợ hoặc ghi chú không hợp lệ."""


class LimitReached(SightingError):
    """IOC đã đạt trần số lần ghi nhận."""


class NotFound(SightingError):
    """Không có bản ghi với id này."""


class NotAllowed(SightingError):
    """Người gọi không có quyền xóa bản ghi này."""


# ── Chuẩn hóa IOC ────────────────────────────────────────────────────────────────────────────────────────────

_HASH_LENGTHS = frozenset({32, 40, 56, 64, 96, 128})
_HEX_RE = re.compile(r"[0-9a-fA-F]+")
# Cùng quy tắc tên miền/URL với stix_export để khóa sighting và indicator STIX luôn khớp nhau
# (test_ioc_store giữ bất biến này).
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$", re.I)
_URL_RE = re.compile(r"^(?P<scheme>https?|ftp)://(?P<authority>[^/?#\s]+)(?P<rest>\S*)$", re.I)


def _has_invisible(text: str) -> bool:
    """Ký tự điều khiển hoặc định dạng (gồm cả đảo chiều chữ U+202E): không bao giờ là một phần của IOC."""
    return any(unicodedata.category(ch) in ("Cc", "Cf") for ch in text)


def normalize(raw: Any) -> Optional[Tuple[str, str]]:
    """(giá trị chuẩn hóa, loại ip|domain|hash|url) hoặc None nếu không phải IOC mà kho này lưu.

    IP về dạng chuẩn của `ipaddress`; hash và tên miền về chữ thường (tên miền bỏ dấu chấm cuối); URL chỉ hạ chữ
    thường phần scheme và host. Idempotent: normalize(normalize(x)[0]) == normalize(x).
    """
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text or len(text) > MAX_VALUE_LENGTH or _has_invisible(text):
        return None
    candidate = text[1:-1] if text.startswith("[") and text.endswith("]") else text
    if "%" not in candidate:  # ipaddress nhận cả zone id (fe80::1%eth0): đó không phải IOC
        try:
            return str(ipaddress.ip_address(candidate)), "ip"
        except ValueError:
            pass
    if len(text) in _HASH_LENGTHS and _HEX_RE.fullmatch(text):
        return text.lower(), "hash"
    url = _URL_RE.match(text)
    if url:
        return f"{url.group('scheme').lower()}://{url.group('authority').lower()}{url.group('rest')}", "url"
    host = text.lower().rstrip(".")
    if _DOMAIN_RE.match(host):
        return host, "domain"
    return None


def _clean_note(note: Any) -> str:
    """Ghi chú một dòng: khoảng trắng gộp lại, ký tự điều khiển/định dạng bỏ đi."""
    text = "" if note is None else str(note)
    kept = []
    for ch in text:
        if ch.isspace():
            kept.append(" ")
        elif unicodedata.category(ch) not in ("Cc", "Cf"):
            kept.append(ch)
    cleaned = " ".join("".join(kept).split())
    if len(cleaned) > MAX_NOTE_LENGTH:
        raise InvalidSighting(f"Ghi chú tối đa {MAX_NOTE_LENGTH} ký tự.")
    return cleaned


# ── Kết nối và schema ────────────────────────────────────────────────────────────────────────────────────────

_init_lock = threading.Lock()
_ready_for: Optional[str] = None  # đường dẫn DB đã khởi tạo (test đổi DB_PATH nên phải nhớ theo đường dẫn)


def connect() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    return conn


def init_db() -> None:
    conn = connect()
    try:
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ioc_sightings (
                    id        INTEGER PRIMARY KEY AUTOINCREMENT,
                    value     TEXT NOT NULL,
                    type      TEXT NOT NULL,
                    user_id   TEXT NOT NULL,
                    username  TEXT NOT NULL,
                    note      TEXT NOT NULL DEFAULT '',
                    seen_at   TEXT NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ioc_sightings_value ON ioc_sightings(value, seen_at, id)")
    finally:
        conn.close()


def _ensure_ready() -> None:
    global _ready_for
    if _ready_for == DB_PATH:
        return
    with _init_lock:
        if _ready_for != DB_PATH:
            init_db()
            _ready_for = DB_PATH


@contextlib.contextmanager
def _session(write: bool = False) -> Iterator[sqlite3.Connection]:
    """Một giao dịch: đọc thì BEGIN (ảnh chụp nhất quán), ghi thì BEGIN IMMEDIATE (giữ khóa ghi từ đầu)."""
    _ensure_ready()
    conn = connect()
    try:
        conn.isolation_level = None  # tự quản lý giao dịch
        conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        try:
            yield conn
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        else:
            conn.execute("COMMIT")
    finally:
        conn.close()


def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def _uid(value: Any) -> str:
    """Mã người dùng như được lưu và so sánh: cắt ở một chỗ duy nhất để ghi, "mine" và quyền xóa luôn khớp nhau."""
    return str(value)[:MAX_ID_LENGTH]


def _chunks(items: List[str], size: Optional[int] = None) -> Iterator[List[str]]:
    size = size or _SQL_CHUNK   # đọc lúc gọi để test thu nhỏ được lô
    for start in range(0, len(items), size):
        yield items[start:start + size]


def _public(row: sqlite3.Row, viewer_id: Optional[str]) -> Dict[str, Any]:
    """Một lần ghi nhận như API trả ra: không lộ user_id, chỉ cho biết có phải của người đang xem không."""
    return {
        "id": row["id"],
        "username": row["username"],
        "note": row["note"],
        "seen_at": row["seen_at"],
        "mine": viewer_id is not None and row["user_id"] == _uid(viewer_id),
    }


def _aggregate(conn: sqlite3.Connection, canonical: List[str]) -> Dict[str, sqlite3.Row]:
    stats: Dict[str, sqlite3.Row] = {}
    for part in _chunks(canonical):
        marks = ",".join("?" * len(part))
        for row in conn.execute(
            f"SELECT value, COUNT(*) AS n, MIN(seen_at) AS first_seen, MAX(seen_at) AS last_seen "
            f"FROM ioc_sightings WHERE value IN ({marks}) GROUP BY value", part
        ):
            stats[row["value"]] = row
    return stats


def _parse_all(values: Iterable[Any]) -> Dict[str, Tuple[str, str]]:
    """{chuỗi người gọi gửi lên: (chuẩn hóa, loại)} chỉ cho giá trị là IOC hợp lệ."""
    wanted: Dict[str, Tuple[str, str]] = {}
    for raw in values:
        if isinstance(raw, str) and raw not in wanted:
            parsed = normalize(raw)
            if parsed is not None:
                wanted[raw] = parsed
    return wanted


# ── Thao tác ─────────────────────────────────────────────────────────────────────────────────────────────────

def record(value: Any, user_id: Any, username: Any, note: Any = "") -> Tuple[Dict[str, Any], bool]:
    """Ghi nhận một lần thấy IOC. Trả (bản ghi, đã tạo mới?).

    Cùng người ghi cùng IOC và cùng ghi chú trong DEDUP_WINDOW_SECONDS trả lại bản ghi vừa có (created=False):
    bấm đúp hoặc thử lại sau lỗi mạng không làm tăng số đếm. Vượt MAX_PER_VALUE thì LimitReached.
    """
    parsed = normalize(value)
    if parsed is None:
        raise InvalidSighting("Giá trị này không phải IOC được hỗ trợ (IP, tên miền, URL hoặc hash).")
    canonical, kind = parsed
    text = _clean_note(note)
    uid = _uid(user_id)
    name = (str(username).strip() or uid)[:MAX_ID_LENGTH]
    now = _clock()
    with _session(write=True) as conn:
        cutoff = _iso(now - DEDUP_WINDOW_SECONDS)
        twin = conn.execute(
            "SELECT * FROM ioc_sightings WHERE value = ? AND user_id = ? AND note = ? AND seen_at >= ? "
            "ORDER BY id DESC LIMIT 1",
            (canonical, uid, text, cutoff),
        ).fetchone()
        if twin is not None:
            return _public(twin, uid), False
        total = conn.execute("SELECT COUNT(*) FROM ioc_sightings WHERE value = ?", (canonical,)).fetchone()[0]
        if total >= MAX_PER_VALUE:
            raise LimitReached(
                f"IOC này đã có {total} lần ghi nhận (tối đa {MAX_PER_VALUE}); xóa bớt bản ghi cũ trước khi thêm.")
        cursor = conn.execute(
            "INSERT INTO ioc_sightings (value, type, user_id, username, note, seen_at) VALUES (?, ?, ?, ?, ?, ?)",
            (canonical, kind, uid, name, text, _iso(now)),
        )
        row = conn.execute("SELECT * FROM ioc_sightings WHERE id = ?", (cursor.lastrowid,)).fetchone()
        return _public(row, uid), True


def summarize(values: Iterable[Any], viewer_id: Any = None) -> Dict[str, Dict[str, Any]]:
    """{chuỗi gửi lên: {value, type, count, first_seen, last_seen, recent[]}} cho từng IOC hợp lệ.

    Giá trị không phải IOC hỗ trợ thì vắng mặt; IOC hợp lệ chưa từng ghi nhận có count 0 (người dùng vẫn ghi nhận
    được). Khóa theo đúng chuỗi người gọi gửi lên, giống /api/warninglist/check.
    """
    wanted = _parse_all(values)
    if not wanted:
        return {}
    viewer = None if viewer_id is None else str(viewer_id)
    canonical = sorted({canon for canon, _ in wanted.values()})
    with _session() as conn:
        stats = _aggregate(conn, canonical)
        recent: Dict[str, List[Dict[str, Any]]] = {}
        for canon in canonical:
            if canon in stats:
                rows = conn.execute(
                    "SELECT * FROM ioc_sightings WHERE value = ? ORDER BY seen_at DESC, id DESC LIMIT ?",
                    (canon, RECENT_LIMIT),
                ).fetchall()
                recent[canon] = [_public(r, viewer) for r in rows]
    out: Dict[str, Dict[str, Any]] = {}
    for raw, (canon, kind) in wanted.items():
        row = stats.get(canon)
        out[raw] = {
            "value": canon,
            "type": kind,
            "count": row["n"] if row else 0,
            "first_seen": row["first_seen"] if row else None,
            "last_seen": row["last_seen"] if row else None,
            "recent": [dict(item) for item in recent.get(canon, [])],
        }
    return out


def totals(values: Iterable[Any]) -> Dict[str, Dict[str, Any]]:
    """{chuỗi gửi lên: {count, first_seen, last_seen}} chỉ cho IOC đã có ít nhất một lần ghi nhận (dùng cho STIX)."""
    wanted = _parse_all(values)
    if not wanted:
        return {}
    with _session() as conn:
        stats = _aggregate(conn, sorted({canon for canon, _ in wanted.values()}))
    return {
        raw: {"count": stats[canon]["n"], "first_seen": stats[canon]["first_seen"], "last_seen": stats[canon]["last_seen"]}
        for raw, (canon, _) in wanted.items() if canon in stats
    }


def list_for(value: Any, limit: int = 50, viewer_id: Any = None) -> Dict[str, Any]:
    """Các lần ghi nhận của một IOC, mới nhất trước: {value, type, count, sightings[]}."""
    parsed = normalize(value)
    if parsed is None:
        raise InvalidSighting("Giá trị này không phải IOC được hỗ trợ (IP, tên miền, URL hoặc hash).")
    canonical, kind = parsed
    limit = max(1, min(int(limit), LIST_LIMIT_MAX))
    viewer = None if viewer_id is None else str(viewer_id)
    with _session() as conn:
        count = conn.execute("SELECT COUNT(*) FROM ioc_sightings WHERE value = ?", (canonical,)).fetchone()[0]
        rows = conn.execute(
            "SELECT * FROM ioc_sightings WHERE value = ? ORDER BY seen_at DESC, id DESC LIMIT ?", (canonical, limit)
        ).fetchall()
    return {"value": canonical, "type": kind, "count": count, "sightings": [_public(r, viewer) for r in rows]}


def delete(sighting_id: int, user_id: Any, is_admin: bool = False) -> str:
    """Xóa một lần ghi nhận (hoàn tác bấm nhầm); trả giá trị chuẩn hóa của IOC. Chỉ người ghi hoặc quản trị viên."""
    with _session(write=True) as conn:
        row = conn.execute("SELECT id, value, user_id FROM ioc_sightings WHERE id = ?", (sighting_id,)).fetchone()
        if row is None:
            raise NotFound("Không tìm thấy bản ghi này (có thể đã bị xóa).")
        if not is_admin and row["user_id"] != _uid(user_id):
            raise NotAllowed("Chỉ người đã ghi nhận hoặc quản trị viên mới được xóa bản ghi này.")
        conn.execute("DELETE FROM ioc_sightings WHERE id = ?", (sighting_id,))
        return row["value"]
