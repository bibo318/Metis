"""Làm sạch khóa/mật khẩu khỏi văn bản sắp trả về trình duyệt hoặc ghi nhật ký.

Ngoại lệ của requests/urllib3 ghi cả đường dẫn kèm chuỗi truy vấn của URL đã gọi ("... Max retries exceeded with url: /api.php?api_key=KHÓA&...").
Provider nhận khóa qua chuỗi truy vấn (ThreatBook, Pulsedive, MalShare, FOFA, Shodan) vì vậy sẽ lộ khóa nếu thông điệp đó đi nguyên về giao diện: khóa đặt
bằng biến môi trường là khóa của tổ chức, mọi người dùng đăng nhập đều đọc được.
"""
import re
import urllib.parse
from typing import Any

_PLACEHOLDER = "<redacted>"
# Tên tham số mang thông tin xác thực, đứng ngay sau ? & hoặc ;. Giá trị chạy tới ký tự phân tách kế tiếp (không nuốt dấu "<" của chính nhãn thay thế).
_CREDENTIAL_PARAM_RE = re.compile(
    r"(?i)([?&;](?:api[_-]?key|apikey|key|token|access[_-]?token|auth(?:orization)?|secret|password|passwd|pwd|signature|sig)=)[^&;\s'\"<>)\]]+"
)


def scrub(text: Any, *secrets: Any) -> str:
    """Trả về `text` (chuỗi hoặc ngoại lệ) với mọi giá trị trong `secrets` (cả dạng mã hóa phần trăm) và mọi tham số xác thực trong URL bị thay bằng <redacted>."""
    out = "" if text is None else str(text)
    for secret in secrets:
        secret = str(secret or "").strip()
        if not secret:
            continue
        for variant in {secret, urllib.parse.quote(secret, safe=""), urllib.parse.quote_plus(secret)}:
            if variant:
                out = out.replace(variant, _PLACEHOLDER)
    return _CREDENTIAL_PARAM_RE.sub(r"\1" + _PLACEHOLDER, out)
