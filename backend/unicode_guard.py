"""Chặn lỗi 500 do surrogate lẻ (nửa cặp UTF-16) trong JSON.

JSON cho phép viết một nửa cặp surrogate dưới dạng `\\ud800`, và `json.loads` của Python chấp nhận nó, nhưng chuỗi nhận được
không mã hóa được thành UTF-8. Mọi nơi phía sau đó đều hỏng: SQLite từ chối ghi, và bộ dựng phản hồi JSON của Starlette nổ khi
lời báo lỗi (422/400) phản chiếu lại đầu vào, nên máy chủ trả 500 cho hơn một nửa số route ghi. Trình duyệt cũng tự sinh ra nó:
`JSON.stringify` xuất `\\ud83d` khi chuỗi bị cắt giữa một biểu tượng cảm xúc, ví dụ `text.slice(0, 200)`.

Hai lớp bảo vệ, cả hai chạy một lần ở rìa ứng dụng nên route thêm sau này tự được che:

* `JsonSurrogateMiddleware` đổi mỗi surrogate lẻ trong thân JSON của yêu cầu thành U+FFFD (đúng cách trình duyệt xử lý UTF-8 hỏng),
  cặp hợp lệ giữ nguyên. Dạng `\\ud800` và `\\ufffd` cùng dài 6 byte nên Content-Length không đổi.
* `install_safe_json_response()` cho `JSONResponse` một đường lui: dữ liệu đến từ nguồn ngoài (ví dụ tên tệp có surrogate lẻ
  trên VirusTotal, vốn hợp lệ trên NTFS) được ghi thành escape `\\udXXX` thay vì làm route trả 500.

Chỉ xử lý JSON mã hóa UTF-8, là bảng mã duy nhất RFC 8259 cho phép khi trao đổi giữa các hệ thống.
"""
import functools
import json
import re
from typing import Optional

REPLACEMENT = b"\\ufffd"

# Escape \uD800..\uDFFF (nửa cao D800-DBFF hoặc nửa thấp DC00-DFFF). Chỉ tìm các ứng viên này rồi xét riêng từng cái: quét cả văn bản
# bằng regex có hàm gọi lại cho mọi escape thì chậm gấp ~25 lần trên thân vài MB nhiều "\n" và "\"" (bộ phân tích chạy ngay trong
# vòng lặp sự kiện), còn cách này chỉ tốn công theo số ứng viên.
_SURROGATE_ESCAPE = re.compile(rb"\\u[dD][89a-fA-F][0-9a-fA-F]{2}")
_LOW_SURROGATE_ESCAPE = re.compile(rb"\\u[dD][c-fC-F][0-9a-fA-F]{2}")
_HIGH_THIRD_DIGITS = b"89abAB"  # chữ số thứ ba của nửa cao (D8xx-DBxx)
_BACKSLASH = 0x5C

# Thân lớn hơn mức này được chuyển nguyên vẹn, không làm sạch: không giữ hai bản trong bộ nhớ.
DEFAULT_MAX_BYTES = 16 * 1024 * 1024
_BODILESS_METHODS = frozenset(("GET", "HEAD", "OPTIONS"))


def _backslash_is_escaped(body: bytes, index: int) -> bool:
    """Dấu gạch chéo ngược ở `index` là nửa sau của một cặp dấu gạch chéo ngược (đã bị thoát) thì không mở đầu escape nào.

    Đếm các dấu liền trước nó: số lẻ nghĩa là nó đã bị thoát. Mỗi dấu chỉ bị đếm tối đa một lần cho cả văn bản.
    """
    run = 0
    while index - run - 1 >= 0 and body[index - run - 1] == _BACKSLASH:
        run += 1
    return run % 2 == 1


def sanitize_json_bytes(body: bytes) -> bytes:
    """Đổi mọi escape surrogate lẻ (`\\ud800`...`\\udfff` không thành cặp) trong văn bản JSON thành `\\ufffd`.

    Không phân tích cú pháp nên văn bản JSON hỏng vẫn đi qua để FastAPI báo lỗi như thường lệ. Cùng độ dài với đầu vào;
    không có gì để đổi thì trả đúng đối tượng đầu vào.
    """
    if b"\\ud" not in body and b"\\uD" not in body:
        return body
    pieces = []
    copied_up_to = 0
    paired_low_at = -1  # nửa thấp đã đi cùng nửa cao liền trước nó
    for match in _SURROGATE_ESCAPE.finditer(body):
        at = match.start()
        if at == paired_low_at or _backslash_is_escaped(body, at):
            continue
        if body[at + 3] in _HIGH_THIRD_DIGITS and _LOW_SURROGATE_ESCAPE.match(body, at + 6):
            paired_low_at = at + 6  # cặp hợp lệ: giữ nguyên cả hai nửa
            continue
        pieces.append(body[copied_up_to:at])
        pieces.append(REPLACEMENT)
        copied_up_to = at + 6
    if not pieces:
        return body
    pieces.append(body[copied_up_to:])
    return b"".join(pieces)


def _is_json_request(scope) -> bool:
    """Cùng quy tắc với FastAPI: thân được đọc như JSON khi không có Content-Type, hoặc là application/json, application/*+json."""
    if scope.get("type") != "http" or str(scope.get("method", "")).upper() in _BODILESS_METHODS:
        return False
    for name, value in scope.get("headers", ()):
        if name == b"content-type":
            content_type = value.decode("latin-1").split(";", 1)[0].strip().lower()
            break
    else:
        return True
    if not content_type:
        return True
    return content_type == "application/json" or (content_type.startswith("application/") and content_type.endswith("+json"))


def _declared_length(scope) -> Optional[int]:
    for name, value in scope.get("headers", ()):
        if name == b"content-length":
            try:
                return int(value)
            except ValueError:
                return None
    return None


class JsonSurrogateMiddleware:
    """Middleware ASGI thuần: đọc trọn thân JSON, làm sạch surrogate lẻ rồi phát lại cho ứng dụng như thể máy khách đã gửi thế."""

    def __init__(self, app, max_bytes: int = DEFAULT_MAX_BYTES):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if not _is_json_request(scope):
            await self.app(scope, receive, send)
            return
        declared = _declared_length(scope)
        if declared is not None and declared > self.max_bytes:
            await self.app(scope, receive, send)
            return

        pending = []  # các thông điệp đã đọc từ máy khách, chờ chuyển cho ứng dụng
        total = 0
        complete = False
        while True:
            message = await receive()
            pending.append(message)
            if message["type"] != "http.request":
                break  # máy khách ngắt kết nối giữa chừng: chuyển nguyên cho ứng dụng tự xử lý
            total += len(message.get("body", b""))
            if not message.get("more_body", False):
                complete = True
                break
            if total > self.max_bytes:
                break  # thân vượt giới hạn dù không khai Content-Length: phát lại nguyên vẹn rồi đọc tiếp từ máy khách
        if complete:
            body = b"".join(m.get("body", b"") for m in pending)
            pending = [{"type": "http.request", "body": sanitize_json_bytes(body), "more_body": False}]

        async def replay():
            if pending:
                return pending.pop(0)
            return await receive()  # sau thân, Starlette gọi lại receive() để phát hiện máy khách ngắt kết nối

        await self.app(scope, replay, send)


def install_safe_json_response() -> None:
    """Cho `JSONResponse.render` một đường lui khi gặp surrogate lẻ: ghi thành escape `\\udXXX` (JSON hợp lệ) thay vì nổ.

    Chỉ chạy đường lui khi bản gốc ném UnicodeEncodeError nên đầu ra bình thường (kể cả chữ Việt) không đổi một byte.
    Gọi nhiều lần chỉ bọc một lần.
    """
    from starlette.responses import JSONResponse

    original = JSONResponse.render
    if getattr(original, "_metis_safe_render", False):
        return

    @functools.wraps(original)
    def render(self, content):
        try:
            return original(self, content)
        except UnicodeEncodeError:
            return json.dumps(content, ensure_ascii=True, allow_nan=False, indent=None, separators=(",", ":")).encode("utf-8")

    render._metis_safe_render = True
    JSONResponse.render = render
