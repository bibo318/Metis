"""Chống SSRF cho URL do người dùng cung cấp mà máy chủ sẽ tự gọi tới (webhook, MISP, feed CTI).

Ở server mode nhiều người dùng dùng chung một máy chủ: một người dùng đặc quyền thấp không được dùng nó để gọi vào mạng nội bộ hay dịch vụ
metadata của nhà cung cấp đám mây (169.254.169.254). Máy trạm (một người dùng cục bộ là admin) không bị giới hạn, và URL do quản trị viên
đặt qua biến môi trường (ví dụ MISP_URL) luôn đáng tin. Quản trị viên cần feed hoặc MISP trong mạng nội bộ cho mọi người dùng thì đặt
METIS_ALLOW_PRIVATE_URLS=1.

Rủi ro còn lại đã biết: tên miền được phân giải lại lúc kết nối, nên DNS rebinding do chủ tên miền điều khiển chưa bị chặn hoàn toàn (chưa
ghim địa chỉ đã kiểm vào kết nối). Khi yêu cầu đi qua proxy thì chính proxy phân giải và kết nối, nên chỉ kiểm được địa chỉ IP viết thẳng.
"""
import ipaddress
import os
import socket
import urllib.request
from typing import Optional
from urllib.parse import urlparse


class UnsafeURL(Exception):
    """URL không được phép gọi tới (không phải http(s), hoặc trỏ vào địa chỉ nội bộ)."""


def is_public_address(ip) -> bool:
    """True khi `ip` là địa chỉ công cộng, định tuyến được (không loopback, riêng tư, link-local, multicast)."""
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:  # ::ffff:127.0.0.1 phải bị xử lý như 127.0.0.1
        ip = mapped
    if ip.version == 6 and ip.sixtofour is not None and not is_public_address(ip.sixtofour):
        return False
    return bool(ip.is_global) and not ip.is_multicast


def _truthy(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes")


def server_mode() -> bool:
    return _truthy("METIS_SERVER_MODE")


def private_urls_allowed() -> bool:
    return _truthy("METIS_ALLOW_PRIVATE_URLS")


def restrict_user_urls() -> bool:
    """True khi URL do người dùng cung cấp phải trỏ tới địa chỉ công cộng: server mode mà quản trị viên chưa cho phép mạng nội bộ."""
    return server_mode() and not private_urls_allowed()


def _literal_ip(host: str):
    """Địa chỉ IP viết thẳng trong URL, kể cả dạng số cũ ("2130706433", "0x7f.1") mà bộ phân giải của hệ điều hành vẫn hiểu."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    try:
        return ipaddress.IPv4Address(socket.inet_aton(host))
    except (OSError, ValueError, UnicodeError):
        return None


def _through_proxy(url: str) -> bool:
    """True khi yêu cầu tới `url` sẽ đi qua proxy (biến môi trường hoặc cấu hình hệ thống) thay vì kết nối thẳng."""
    parsed = urlparse(url)
    if parsed.scheme not in urllib.request.getproxies():
        return False
    try:
        return not urllib.request.proxy_bypass(parsed.hostname or "")
    except Exception:
        return True


def check_public_http_url(url: str, proxy_aware: bool = False) -> Optional[str]:
    """None khi URL là http(s) và mọi địa chỉ nó phân giải ra đều công cộng; ngược lại trả về lý do (không chứa URL).

    `proxy_aware`: yêu cầu đi qua proxy thì không phân giải ở đây (proxy làm việc đó, và máy chủ có thể không phân giải được tên ngoài),
    chỉ từ chối địa chỉ IP nội bộ viết thẳng. Webhook giữ chế độ nghiêm ngặt (luôn phân giải).
    """
    if not url or not url.startswith(("http://", "https://")):
        return "URL must start with http:// or https://"
    try:
        parsed = urlparse(url)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return "URL is malformed"
    if not host:
        return "URL has no host name"
    literal = _literal_ip(host)
    if proxy_aware and _through_proxy(url):
        if literal is not None and not is_public_address(literal):
            return "it points to an internal address"
        return None
    try:
        infos = socket.getaddrinfo(host, port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        return "the host name does not resolve"
    if not infos:
        return "the host name does not resolve"
    for info in infos:
        try:
            ip = ipaddress.ip_address(str(info[4][0]).split("%", 1)[0])
        except ValueError:
            return "it resolves to an unusable address"
        if not is_public_address(ip):
            return "it points to an internal address"
    return None


def validate_public_http_url(url: str) -> bool:
    """Webhook: http(s) và mọi địa chỉ phân giải ra phải công cộng (chống SSRF)."""
    return check_public_http_url(url) is None


class _PublicRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Mỗi lần chuyển hướng cũng phải tới địa chỉ công cộng: một URL công cộng không được đẩy yêu cầu sang địa chỉ nội bộ."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        problem = check_public_http_url(newurl, proxy_aware=True)
        if problem:
            raise UnsafeURL(f"redirect refused: {problem}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _require_http_scheme(req) -> None:
    """urllib còn mở được file://, ftp:// và data: nên chỉ http(s) được đi tiếp, ở mọi chế độ.

    Một liên kết feed hay bài viết độc hại (thẻ <link href="file:///...">) mà không bị chặn ở đây sẽ khiến máy chủ đọc tệp cục bộ,
    kể cả trên máy trạm. Dùng chính cách urllib tách scheme (bỏ khoảng trắng và <URL:...>, không phân biệt hoa thường) để không bị lách.
    """
    try:
        scheme = req.type if isinstance(req, urllib.request.Request) else urllib.request.Request(str(req)).type
    except ValueError:
        scheme = ""
    if scheme not in ("http", "https"):
        raise UnsafeURL("URL must start with http:// or https://")


def urlopen_untrusted(req, timeout: float = 15):
    """urllib.request.urlopen cho URL không đáng tin cậy (feed và bài viết CTI do người dùng thêm hoặc do feed liệt kê).

    Mọi chế độ: chỉ nhận http(s). Ở server mode (chưa cho phép mạng nội bộ) còn từ chối địa chỉ nội bộ, kể cả sau chuyển hướng,
    bằng UnsafeURL. Máy trạm vẫn gọi được địa chỉ nội bộ như trước.
    """
    _require_http_scheme(req)
    if not restrict_user_urls():
        return urllib.request.urlopen(req, timeout=timeout)
    url = req.full_url if isinstance(req, urllib.request.Request) else str(req)
    problem = check_public_http_url(url, proxy_aware=True)
    if problem:
        raise UnsafeURL(f"URL not allowed in server mode: {problem}")
    # Dựng mới mỗi lần để theo cấu hình proxy hiện tại.
    return urllib.request.build_opener(_PublicRedirectHandler).open(req, timeout=timeout)
