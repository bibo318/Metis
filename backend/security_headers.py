"""Header bảo mật mặc định cho mọi phản hồi HTTP.

Giao diện chính (trang `/` và tệp tĩnh) trước đây không có header bảo mật nào: trình duyệt tự đoán kiểu nội dung, gửi địa chỉ máy chủ Metis
trong Referer tới CDN phông chữ/biểu tượng, và trang có thể bị nhúng vào khung (iframe) của trang lạ. Middleware này đặt các giá trị mặc định
ở rìa ứng dụng nên route thêm sau này tự được che. Nó KHÔNG ghi đè header mà route đã tự đặt (CSP riêng của báo cáo AI và của tệp Binary Lab,
Cache-Control của các route có bộ nhớ đệm có chủ đích).

* mọi phản hồi: `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`;
* phản hồi `/api/...`: `Cache-Control: no-store` (khóa API, phiên, báo cáo không nằm lại trong bộ nhớ đệm của trình duyệt hay proxy);
* phản hồi HTML: `X-Frame-Options: SAMEORIGIN`, `Permissions-Policy` đóng camera/micro/vị trí/thanh toán/USB, và một CSP chỉ có các chỉ thị an toàn
  (`frame-ancestors`, `base-uri`, `object-src`, `form-action`). Cố ý KHÔNG có `script-src`/`default-src`: giao diện dùng thuộc tính `onclick` và kiểu
  nội tuyến, nên CSP chặn script sẽ làm hỏng nó.

`METIS_FRAME_ANCESTORS` (các nguồn gốc cách nhau bằng dấu cách hoặc dấu phẩy) cho phép trang khác nhúng giao diện, ví dụ cổng SOC. Khi đặt, CSP
`frame-ancestors` liệt kê chúng và không gửi `X-Frame-Options` (header đó không diễn đạt được nhiều nguồn gốc).
"""
import logging
import os
import re
from typing import Iterable, List, Optional, Tuple

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

logger = logging.getLogger("metis.security_headers")

PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
# Nguồn gốc hợp lệ cho frame-ancestors: http(s)://host[:cổng], host có thể bắt đầu bằng "*." (ký tự đại diện của một nhãn con).
_ORIGIN = re.compile(r"^https?://(?:\*\.)?[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::\d{1,5})?$")


def parse_frame_ancestors(raw: Optional[str]) -> List[str]:
    """Tách `METIS_FRAME_ANCESTORS`; bỏ mục không phải nguồn gốc http(s) (chống chèn thêm chỉ thị CSP bằng dấu chấm phẩy hay dấu nháy)."""
    origins: List[str] = []
    for token in re.split(r"[\s,]+", raw or ""):
        if not token:
            continue
        if _ORIGIN.match(token):
            if token not in origins:
                origins.append(token)
        else:
            logger.warning("METIS_FRAME_ANCESTORS: bỏ qua mục không hợp lệ %r", token[:80])
    return origins


def frame_ancestors_from_env() -> List[str]:
    return parse_frame_ancestors(os.environ.get("METIS_FRAME_ANCESTORS", ""))


def html_csp(frame_ancestors: Iterable[str] = ()) -> str:
    sources = " ".join(["'self'", *frame_ancestors])
    return f"frame-ancestors {sources}; base-uri 'self'; object-src 'none'; form-action 'self'"


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp, frame_ancestors: Iterable[str] = ()) -> None:
        self.app = app
        self.frame_ancestors: Tuple[str, ...] = tuple(frame_ancestors)
        self._csp = html_csp(self.frame_ancestors)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "") or ""
        is_api = path == "/api" or path.startswith("/api/")

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(raw=message.setdefault("headers", []))
                headers.setdefault("X-Content-Type-Options", "nosniff")
                headers.setdefault("Referrer-Policy", "no-referrer")
                if is_api:
                    headers.setdefault("Cache-Control", "no-store")
                if headers.get("content-type", "").partition(";")[0].strip().lower() == "text/html":
                    headers.setdefault("Content-Security-Policy", self._csp)
                    headers.setdefault("Permissions-Policy", PERMISSIONS_POLICY)
                    if not self.frame_ancestors:
                        headers.setdefault("X-Frame-Options", "SAMEORIGIN")
            await send(message)

        await self.app(scope, receive, send_with_headers)
