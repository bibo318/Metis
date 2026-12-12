"""Nạp file `.env` ở thư mục gốc dự án vào `os.environ` khi khởi động.

Trước đây chỉ phần Telegram đọc `.env` (và chỉ khi được gọi), nên các biến như
`METIS_SERVER_MODE` hay `CRIMINALIP_API_KEY` ghi trong `.env` không có tác dụng:
máy chủ vẫn chạy ở chế độ workstation (không cần đăng nhập) dù người vận hành
nghĩ rằng đã bật chế độ máy chủ.

Quy tắc:
- Biến đã có trong môi trường tiến trình luôn thắng (giống `python-dotenv`).
- Dòng rỗng (`KEY=`) bị bỏ qua để sao chép nguyên `.env.example` không đặt biến
  thành chuỗi rỗng.
- Đặt `METIS_SKIP_DOTENV=1` để bỏ qua hoàn toàn (dùng khi chạy test).
- Không bao giờ ghi giá trị biến vào log.
"""
from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import Dict, MutableMapping, Optional, Union

logger = logging.getLogger("metis.env")

_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_INLINE_COMMENT_RE = re.compile(r"\s#")
_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}
_TRUTHY = {"1", "true", "yes"}


def default_env_path() -> Path:
    """`.env` nằm ở thư mục gốc dự án (cha của thư mục backend)."""
    return Path(__file__).resolve().parent.parent / ".env"


def _read_double_quoted(rest: str) -> Optional[str]:
    """Đọc phần sau dấu nháy kép mở đến dấu nháy đóng; None nếu thiếu dấu đóng."""
    out = []
    i = 0
    while i < len(rest):
        ch = rest[i]
        if ch == "\\" and i + 1 < len(rest):
            nxt = rest[i + 1]
            out.append(_ESCAPES.get(nxt, "\\" + nxt))
            i += 2
            continue
        if ch == '"':
            return "".join(out)
        out.append(ch)
        i += 1
    return None


def parse_env_text(text: str) -> Dict[str, str]:
    """Phân tích nội dung `.env` thành dict (không đụng tới `os.environ`)."""
    values: Dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        key, sep, rest = line.partition("=")
        key = key.strip()
        if not sep or not _KEY_RE.match(key):
            continue
        rest = rest.strip()
        if rest.startswith('"'):
            value = _read_double_quoted(rest[1:])
            if value is None:
                value = rest[1:]
        elif rest.startswith("'"):
            end = rest.find("'", 1)
            value = rest[1:end] if end != -1 else rest[1:]
        else:
            match = _INLINE_COMMENT_RE.search(rest)
            value = (rest[:match.start()] if match else rest).strip()
        values[key] = value
    return values


def load_env_file(
    path: Union[str, Path, None] = None,
    environ: Optional[MutableMapping[str, str]] = None,
) -> int:
    """Nạp `.env` vào `environ` (mặc định `os.environ`); trả về số biến đã đặt."""
    if (os.environ.get("METIS_SKIP_DOTENV") or "").strip().lower() in _TRUTHY:
        return 0
    target = Path(path) if path else default_env_path()
    try:
        text = target.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        return 0
    except (OSError, UnicodeDecodeError) as exc:
        logger.warning("Không đọc được %s: %s", target.name, exc)
        return 0

    env = os.environ if environ is None else environ
    loaded = 0
    for key, value in parse_env_text(text).items():
        if value == "" or key in env:
            continue
        env[key] = value
        loaded += 1
    if loaded:
        logger.info("Đã nạp %d biến môi trường từ %s", loaded, target.name)
    return loaded
