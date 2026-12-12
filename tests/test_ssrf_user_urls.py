"""SSRF: URL do người dùng cung cấp (misp_url, feed CTI) không được đưa máy chủ vào mạng nội bộ ở server mode.

Kẻ tấn công là người dùng đã đăng nhập nhưng đặc quyền thấp:
  - misp_url nằm trong yêu cầu tra cứu của MỌI vai trò (kể cả viewer): máy chủ sẽ gọi tới đó, kèm khóa MISP của tổ chức nếu người dùng không tự đưa khóa;
  - feed CTI (analyst) được máy chủ tải về, rồi tải tiếp từng bài viết mà feed liệt kê và lưu nội dung cho mọi người đọc.
Máy trạm (một người dùng cục bộ là admin) không đổi hành vi. URL do quản trị viên đặt qua biến môi trường (MISP_URL) luôn đáng tin.
"""
import http.server
import socket
import threading
from urllib.parse import urlsplit

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

import cti_collect  # noqa: E402
import misp_query  # noqa: E402
import net_safety  # noqa: E402

PUBLIC_IP = "93.184.216.34"
REAL_GETADDRINFO = socket.getaddrinfo
PROXY_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy")
MISP_VARS = ("MISP_URL", "MANTIS_MISP_URL", "IOCINTEL_MISP_URL", "MISP_API_KEY", "MISP_AUTH_KEY", "MANTIS_MISP_KEY",
             "MANTIS_MISP_API_KEY", "IOCINTEL_MISP_KEY", "IOCINTEL_MISP_API_KEY", "MISP_VERIFY_SSL", "MANTIS_MISP_VERIFY_SSL",
             "IOCINTEL_MISP_VERIFY_SSL", "METIS_ALLOW_PRIVATE_URLS", "METIS_SERVER_MODE")
INTERNAL_URLS = [
    "http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:8080/", "http://localhost:6379/", "http://[::1]/",
    "http://10.0.0.5/misp", "http://192.168.1.10/", "http://0.0.0.0/", "http://2130706433/", "http://[::ffff:127.0.0.1]/",
    "http://internal.example.test/",            # tên phân giải ra địa chỉ riêng (xem resolve() ở các bài dùng nó)
]


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    """Không proxy, không cấu hình MISP của máy phát triển, không bộ nhớ đệm cũ: mỗi bài tự đặt thứ nó cần."""
    for name in PROXY_VARS + MISP_VARS:
        monkeypatch.delenv(name, raising=False)
    misp_query._MISP_LIVE_CACHE.clear()
    yield
    misp_query._MISP_LIVE_CACHE.clear()


def resolve(monkeypatch, mapping):
    """Phân giải tên theo `mapping` ({tên: [địa chỉ]}); địa chỉ viết thẳng (IP) vẫn do hệ điều hành xử lý; tên lạ không phân giải được."""
    def fake(host, port=None, *args, **kwargs):
        if host in mapping:
            return [(socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, port or 0)) for a in mapping[host]]
        return REAL_GETADDRINFO(host, port, *args, **kwargs)
    monkeypatch.setattr(socket, "getaddrinfo", fake)


def server_mode(monkeypatch):
    monkeypatch.setenv("METIS_SERVER_MODE", "1")


# ── MISP ────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.fixture
def misp_calls(monkeypatch):
    """Ghi lại mọi yêu cầu HTTP tới MISP; trả về kết quả rỗng hợp lệ."""
    calls = []

    class Response:
        text = '{"response": {"Attribute": []}}'

        def raise_for_status(self):
            return None

        def json(self):
            return {"response": {"Attribute": []}}

    def fake(method, url, **kwargs):
        calls.append({"method": method, "url": url, **kwargs})
        return Response()

    monkeypatch.setattr(misp_query.requests, "request", fake)
    return calls


def lookup(url="", key="", value="203.0.113.9"):
    return misp_query.query_misp_ioc(value, "ip", misp_url=url, misp_key=key)


@pytest.mark.parametrize("url", INTERNAL_URLS + ["file:///etc/passwd", "gopher://127.0.0.1:25/", "ftp://example.org/"])
def test_server_mode_refuses_custom_misp_urls_that_reach_internal_networks(monkeypatch, misp_calls, url):
    server_mode(monkeypatch)
    resolve(monkeypatch, {"localhost": ["127.0.0.1"], "internal.example.test": ["10.9.8.7"]})
    out = lookup(url, key="user-key")
    assert out.get("configured") is False and out.get("error"), out
    assert misp_calls == [], "không được gửi bất kỳ yêu cầu nào"


def test_a_hostname_with_any_internal_address_is_refused(monkeypatch, misp_calls):
    server_mode(monkeypatch)
    resolve(monkeypatch, {"mixed.example.org": [PUBLIC_IP, "10.0.0.5"]})
    assert lookup("https://mixed.example.org", key="user-key").get("configured") is False
    assert misp_calls == []


def test_server_mode_allows_a_public_custom_url_with_the_users_own_key_and_never_follows_redirects(monkeypatch, misp_calls):
    server_mode(monkeypatch)
    resolve(monkeypatch, {"misp.example.org": [PUBLIC_IP]})
    out = lookup("https://misp.example.org/", key="user-key")
    assert out.get("configured") is True and not out.get("error"), out
    assert misp_calls and all(c["url"].startswith("https://misp.example.org/") for c in misp_calls)
    assert all(c["headers"]["Authorization"] == "user-key" for c in misp_calls)
    assert all(c.get("allow_redirects") is False for c in misp_calls)


def test_the_servers_misp_key_is_never_sent_to_a_url_the_user_chose(monkeypatch, misp_calls):
    """Người dùng chọn địa chỉ nhưng không đưa khóa: không được dùng khóa của tổ chức cho địa chỉ đó."""
    server_mode(monkeypatch)
    monkeypatch.setenv("MISP_URL", "https://misp.corp.example")
    monkeypatch.setenv("MISP_API_KEY", "ORG-SECRET")
    resolve(monkeypatch, {"evil.example.org": [PUBLIC_IP], "misp.corp.example": [PUBLIC_IP]})
    out = lookup("https://evil.example.org", key="")
    assert out.get("configured") is False and "key" in out["error"].lower(), out
    assert misp_calls == []
    assert "ORG-SECRET" not in str(out)


def test_the_servers_own_misp_is_trusted_even_on_an_internal_address(monkeypatch, misp_calls):
    server_mode(monkeypatch)
    monkeypatch.setenv("MISP_URL", "https://misp.corp.local")
    monkeypatch.setenv("MISP_API_KEY", "ORG-SECRET")
    resolve(monkeypatch, {"misp.corp.local": ["10.1.2.3"]})
    assert lookup().get("configured") is True
    assert misp_calls and all(c["headers"]["Authorization"] == "ORG-SECRET" for c in misp_calls)
    misp_calls.clear()
    misp_query._MISP_LIVE_CACHE.clear()
    # Người dùng gõ lại đúng địa chỉ của máy chủ (khác dấu "/" cuối hoặc hoa thường tên miền) vẫn là địa chỉ của máy chủ.
    assert lookup("https://MISP.corp.local/").get("configured") is True
    assert misp_calls and all(c["headers"]["Authorization"] == "ORG-SECRET" for c in misp_calls)


def test_workstation_mode_keeps_its_behaviour(monkeypatch, misp_calls):
    """Một người dùng cục bộ là admin: MISP nội bộ và khóa lấy từ biến môi trường vẫn dùng được như trước."""
    monkeypatch.setenv("MISP_API_KEY", "LOCAL-KEY")
    out = lookup("http://10.0.0.5:8080", key="")
    assert out.get("configured") is True, out
    assert misp_calls and all(c["url"].startswith("http://10.0.0.5:8080/") for c in misp_calls)
    assert all(c["headers"]["Authorization"] == "LOCAL-KEY" for c in misp_calls)


def test_the_operator_can_allow_internal_urls(monkeypatch, misp_calls):
    server_mode(monkeypatch)
    monkeypatch.setenv("METIS_ALLOW_PRIVATE_URLS", "1")
    assert lookup("http://10.0.0.5:8080", key="user-key").get("configured") is True
    assert misp_calls and all(c["headers"]["Authorization"] == "user-key" for c in misp_calls)


def test_cached_misp_results_never_cross_between_api_keys(monkeypatch, misp_calls):
    """Khóa khác nhau có quyền khác nhau: kết quả đã lưu đệm của người này không được trả cho người kia."""
    server_mode(monkeypatch)
    monkeypatch.setenv("MISP_URL", "https://misp.corp.example")
    resolve(monkeypatch, {"misp.corp.example": [PUBLIC_IP]})
    lookup(key="key-alice")
    after_alice = len(misp_calls)
    assert after_alice > 0
    lookup(key="key-alice")
    assert len(misp_calls) == after_alice, "cùng khóa: dùng lại bộ nhớ đệm"
    lookup(key="key-bob")
    assert len(misp_calls) > after_alice, "khóa khác: phải hỏi lại MISP"
    assert {c["headers"]["Authorization"] for c in misp_calls} == {"key-alice", "key-bob"}


# ── Tải feed và bài viết CTI ────────────────────────────────────────────────────────────────────────────────

@pytest.fixture
def loopback():
    """Máy chủ HTTP thật trên 127.0.0.1: ghi lại các đường dẫn bị gọi tới."""
    hits = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            route = urlsplit(self.path).path   # qua proxy, dòng yêu cầu là URL tuyệt đối (GET http://host/đường-dẫn)
            if route.startswith("/redirect"):
                self.send_response(302)
                self.send_header("Location", self.server.redirect_to)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if route.startswith("/discover"):
                body = b'<html><head><link rel="alternate" type="application/rss+xml" href="http://169.254.169.254/feed.xml"></head></html>'
            else:
                body = b"<html><body>" + b"internal secret text " * 20 + b"</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            hits.append(f"POST {self.path}")
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            return None

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.redirect_to = ""
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server, hits
    server.shutdown()
    server.server_close()


def test_server_mode_does_not_fetch_feed_articles_from_internal_addresses(monkeypatch, loopback):
    server, hits = loopback
    server_mode(monkeypatch)
    html, final = cti_collect.fetch_article(f"http://127.0.0.1:{server.server_port}/secret")
    assert html is None
    assert hits == [], "máy chủ nội bộ không được nhận yêu cầu nào"


def test_server_mode_does_not_fetch_feeds_from_internal_addresses(monkeypatch, loopback):
    server, hits = loopback
    server_mode(monkeypatch)
    with pytest.raises(net_safety.UnsafeURL):
        cti_collect.fetch_feed_with_discovery(f"http://127.0.0.1:{server.server_port}/feed")
    assert hits == []


def test_workstation_mode_still_fetches_local_pages(monkeypatch, loopback):
    server, hits = loopback
    html, final = cti_collect.fetch_article(f"http://127.0.0.1:{server.server_port}/page")
    assert html and "internal secret text" in html
    assert hits == ["/page"]


def test_the_operator_can_allow_internal_feeds(monkeypatch, loopback):
    server, hits = loopback
    server_mode(monkeypatch)
    monkeypatch.setenv("METIS_ALLOW_PRIVATE_URLS", "1")
    html, _final = cti_collect.fetch_article(f"http://127.0.0.1:{server.server_port}/page")
    assert html and hits == ["/page"]


@pytest.fixture
def loopback_counts_as_public(monkeypatch):
    """Cho riêng 127.0.0.1 là "công cộng" để chặng đầu tới được máy chủ thử; mọi địa chỉ nội bộ khác vẫn bị chặn."""
    real = net_safety.is_public_address
    monkeypatch.setattr(net_safety, "is_public_address", lambda ip: str(ip) == "127.0.0.1" or real(ip))


def test_a_redirect_to_an_internal_address_is_refused_before_any_connection(monkeypatch, loopback, loopback_counts_as_public):
    server, hits = loopback
    server_mode(monkeypatch)
    server.redirect_to = "http://169.254.169.254/latest/meta-data/iam/security-credentials/"
    with pytest.raises(net_safety.UnsafeURL):
        net_safety.urlopen_untrusted(f"http://127.0.0.1:{server.server_port}/redirect")
    assert hits == ["/redirect"], "chỉ chặng đầu được gọi; địa chỉ metadata không được chạm tới"


def test_a_redirect_to_a_public_address_is_still_followed(monkeypatch, loopback, loopback_counts_as_public):
    server, hits = loopback
    server_mode(monkeypatch)
    server.redirect_to = f"http://127.0.0.1:{server.server_port}/page"
    with net_safety.urlopen_untrusted(f"http://127.0.0.1:{server.server_port}/redirect") as resp:
        assert b"internal secret text" in resp.read()
    assert hits == ["/redirect", "/page"]


def test_feed_autodiscovery_cannot_lead_to_an_internal_address(monkeypatch, loopback, loopback_counts_as_public):
    """Trang HTML của feed khai một liên kết feed tới địa chỉ metadata: bị chặn trước khi gọi."""
    server, hits = loopback
    server_mode(monkeypatch)
    with pytest.raises(net_safety.UnsafeURL):
        cti_collect.fetch_feed_with_discovery(f"http://127.0.0.1:{server.server_port}/discover")
    assert hits == ["/discover"]


# ── net_safety ─────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("env,expected", [
    ({}, False),
    ({"METIS_SERVER_MODE": "1"}, True),
    ({"METIS_SERVER_MODE": "true"}, True),
    ({"METIS_SERVER_MODE": "0"}, False),
    ({"METIS_SERVER_MODE": "1", "METIS_ALLOW_PRIVATE_URLS": "1"}, False),
    ({"METIS_ALLOW_PRIVATE_URLS": "1"}, False),
    ({"METIS_SERVER_MODE": "1", "METIS_ALLOW_PRIVATE_URLS": "0"}, True),
])
def test_user_urls_are_only_restricted_in_server_mode_unless_the_operator_opts_out(monkeypatch, env, expected):
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    assert net_safety.restrict_user_urls() is expected


def test_the_webhook_validator_is_the_shared_one():
    import software_monitor as sw
    assert sw._is_public_address is net_safety.is_public_address


@pytest.mark.parametrize("url", ["", "ftp://example.org/x", "file:///etc/passwd", "https://", "//example.org/x", "https://example.org:99999/x"])
def test_malformed_or_non_http_urls_get_a_reason(monkeypatch, url):
    resolve(monkeypatch, {"example.org": [PUBLIC_IP]})
    assert net_safety.check_public_http_url(url)


def test_a_reason_never_contains_the_url(monkeypatch):
    """Đường dẫn webhook thường là bí mật: lý do bị từ chối không được lặp lại URL."""
    resolve(monkeypatch, {"hooks.example.org": ["10.0.0.5"]})
    secret = "https://hooks.example.org/services/T000/B000/SECRETTOKEN"
    reason = net_safety.check_public_http_url(secret)
    assert reason and "SECRETTOKEN" not in reason and "hooks.example.org" not in reason


def test_a_proxy_resolves_names_itself_but_literal_internal_addresses_are_still_refused(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.corp:3128")
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.corp:3128")
    # Tên ngoài mà máy chủ không phân giải được vẫn đi được qua proxy.
    assert net_safety.check_public_http_url("https://blog.example.org/feed", proxy_aware=True) is None
    # Nhưng chế độ nghiêm ngặt (webhook) vẫn tự phân giải.
    assert net_safety.check_public_http_url("https://blog.example.org/feed")
    for url in ("http://169.254.169.254/", "http://127.0.0.1:8080/", "http://[::1]/", "http://2130706433/", "http://0x7f.1/"):
        assert net_safety.check_public_http_url(url, proxy_aware=True), url


def test_hosts_that_bypass_the_proxy_are_resolved_and_checked_directly(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.corp:3128")
    monkeypatch.setenv("NO_PROXY", "internal.example.test")
    resolve(monkeypatch, {"internal.example.test": ["10.9.8.7"]})
    assert net_safety.check_public_http_url("http://internal.example.test/feed", proxy_aware=True)


def test_untrusted_urlopen_is_plain_urlopen_outside_server_mode(monkeypatch):
    seen = []
    monkeypatch.setattr(net_safety.urllib.request, "urlopen", lambda req, timeout=None: seen.append((req, timeout)) or "response")
    assert net_safety.urlopen_untrusted("http://10.0.0.5/x", timeout=7) == "response"
    assert seen == [("http://10.0.0.5/x", 7)]


# ── Scheme lạ và khám phá feed của miền được duyệt ─────────────────────────────────────────────────────────

NON_HTTP_URLS = ["file:///etc/hostname", "FILE:///etc/hostname", "  file:///etc/hostname  ", "ftp://127.0.0.1/feed.xml",
                 "data:text/plain;base64,aGk=", "gopher://127.0.0.1:25/_x", "jar:file:///tmp/x.jar!/y", "//example.org/feed", "feed.xml"]


@pytest.fixture
def opened(monkeypatch):
    """Ghi lại mọi lần urllib mở một URL (chưa kết nối thật): dùng để chắc rằng URL bị từ chối không chạm tới urllib."""
    calls = []
    monkeypatch.setattr(net_safety.urllib.request, "urlopen", lambda req, timeout=None, **kw: calls.append(req) or "response")
    monkeypatch.setattr(net_safety.urllib.request, "build_opener", lambda *handlers: pytest.fail("không được dựng bộ mở URL cho URL bị từ chối"))
    return calls


@pytest.mark.parametrize("in_server_mode", [False, True], ids=["workstation", "server"])
@pytest.mark.parametrize("url", NON_HTTP_URLS)
def test_untrusted_urlopen_only_speaks_http_in_every_mode(monkeypatch, opened, in_server_mode, url):
    """urllib còn mở được file://, ftp:// và data:. Một liên kết feed độc hại không được đọc tệp cục bộ, kể cả trên máy trạm."""
    if in_server_mode:
        server_mode(monkeypatch)
    with pytest.raises(net_safety.UnsafeURL):
        net_safety.urlopen_untrusted(url)
    with pytest.raises(net_safety.UnsafeURL):
        net_safety.urlopen_untrusted(net_safety.urllib.request.Request("file:///etc/hostname"))
    assert opened == []


@pytest.mark.parametrize("url", ["http://10.0.0.5/x", "https://example.org/x", "HTTP://EXAMPLE.org/x"])
def test_untrusted_urlopen_still_opens_http_urls_on_the_workstation(monkeypatch, opened, url):
    assert net_safety.urlopen_untrusted(url, timeout=3) == "response"
    assert opened == [url]


@pytest.mark.parametrize("in_server_mode", [False, True], ids=["workstation", "server"])
@pytest.mark.parametrize("url", NON_HTTP_URLS)
def test_feed_discovery_never_opens_other_schemes(monkeypatch, opened, in_server_mode, url):
    """Trang của miền được duyệt khai <link href="file:///..."> thì không được mở tệp đó để dò xem có phải feed hay không."""
    import cti_feeds
    if in_server_mode:
        server_mode(monkeypatch)
    assert cti_feeds._try_feed_url(url) is None
    # URL không có scheme thì urllib.request.Request đã tự từ chối bằng ValueError, trước cả khi tới bộ lọc.
    with pytest.raises((net_safety.UnsafeURL, ValueError)):
        cti_feeds._http_get(url, 5)
    assert opened == []


def test_feed_discovery_cannot_reach_internal_addresses_in_server_mode(monkeypatch, loopback):
    """Cùng đường đi với cti_collect nhưng của khâu dò feed theo miền: liên kết trỏ vào mạng nội bộ không được gọi tới."""
    import cti_feeds
    server, hits = loopback
    server_mode(monkeypatch)
    url = f"http://127.0.0.1:{server.server_port}/page"
    assert cti_feeds._try_feed_url(url) is None
    with pytest.raises(net_safety.UnsafeURL):
        cti_feeds._http_get(url, 5)
    assert hits == [], "máy chủ nội bộ không được nhận yêu cầu nào"


def test_feed_discovery_keeps_working_on_the_workstation(monkeypatch, loopback):
    import cti_feeds
    server, hits = loopback
    body, _ctype = cti_feeds._http_get(f"http://127.0.0.1:{server.server_port}/page", 5)
    assert b"internal secret text" in body
    assert hits == ["/page"]


# ── DNS rebinding: địa chỉ phải được kiểm đúng lúc kết nối ─────────────────────────────────────────────────

REBIND_HOST = "rebind.example"


@pytest.fixture
def rebinding_dns(monkeypatch):
    """Tên `rebind.example` trả địa chỉ công cộng ở lần phân giải đầu (bước kiểm tra) rồi 127.0.0.1 ở mọi lần sau (lúc kết nối thật):
    kẻ chủ tên miền đặt TTL bằng 0 để đổi đáp án giữa hai lần hỏi. Kiểm tra một lần rồi tin thì lọt, nên địa chỉ phải được kiểm lại ở chính
    lần kết nối."""
    answers = {"count": 0}

    def fake(host, port=None, *args, **kwargs):
        if host == REBIND_HOST:
            answers["count"] += 1
            address = PUBLIC_IP if answers["count"] == 1 else "127.0.0.1"
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port or 0))]
        return REAL_GETADDRINFO(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    return answers


def test_a_feed_host_that_rebinds_to_loopback_after_the_check_is_never_connected(monkeypatch, loopback, rebinding_dns):
    server, hits = loopback
    server_mode(monkeypatch)
    with pytest.raises(net_safety.UnsafeURL):
        net_safety.urlopen_untrusted(f"http://{REBIND_HOST}:{server.server_port}/secret")
    assert rebinding_dns["count"] >= 2, "bài phải đi qua lần phân giải thứ hai (lúc kết nối) thì mới mô phỏng đúng rebinding"
    assert hits == [], "máy chủ nội bộ không được nhận yêu cầu nào"


def test_an_article_host_that_rebinds_is_not_fetched(monkeypatch, loopback, rebinding_dns):
    server, hits = loopback
    server_mode(monkeypatch)
    html, _final = cti_collect.fetch_article(f"http://{REBIND_HOST}:{server.server_port}/secret")
    assert html is None
    assert rebinding_dns["count"] >= 2
    assert hits == []


def test_feed_discovery_on_a_host_that_rebinds_reaches_nothing(monkeypatch, loopback, rebinding_dns):
    import cti_feeds
    server, hits = loopback
    server_mode(monkeypatch)
    assert cti_feeds._try_feed_url(f"http://{REBIND_HOST}:{server.server_port}/page") is None
    assert hits == []


def test_a_redirect_to_a_host_that_rebinds_is_refused_at_connect_time(monkeypatch, loopback, loopback_counts_as_public):
    """Chặng đầu hợp lệ (đã cho 127.0.0.1 là công cộng để tới được máy chủ thử), chặng chuyển hướng tới tên đổi đáp án sang địa chỉ nội bộ
    thật sự (10.0.0.5, không được cho là công cộng): chặng sau cũng phải bị chặn lúc kết nối."""
    server, hits = loopback
    server_mode(monkeypatch)
    calls = {"count": 0}

    def fake(host, port=None, *args, **kwargs):
        if host == REBIND_HOST:
            calls["count"] += 1
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC_IP if calls["count"] == 1 else "10.0.0.5", port or 0))]
        return REAL_GETADDRINFO(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    server.redirect_to = f"http://{REBIND_HOST}:{server.server_port}/second"
    with pytest.raises(net_safety.UnsafeURL):
        net_safety.urlopen_untrusted(f"http://127.0.0.1:{server.server_port}/redirect")
    assert calls["count"] >= 2
    assert hits == ["/redirect"]


def test_a_webhook_host_that_rebinds_to_loopback_after_the_check_is_never_connected(monkeypatch, loopback, rebinding_dns):
    import software_monitor as sw
    server, hits = loopback
    # Webhook chỉ gửi tới địa chỉ công cộng ở mọi chế độ, kể cả máy trạm.
    with pytest.raises(sw.WebhookRejected):
        sw.post_webhook(f"http://{REBIND_HOST}:{server.server_port}/hook", {"title": "x"})
    assert rebinding_dns["count"] >= 2
    assert hits == []


def test_a_custom_misp_host_that_rebinds_to_loopback_after_the_check_is_never_connected(monkeypatch, loopback, rebinding_dns):
    server, hits = loopback
    server_mode(monkeypatch)
    with pytest.raises(ValueError, match="not allowed in server mode"):
        misp_query._misp_request("POST", f"http://{REBIND_HOST}:{server.server_port}", "attributes/restSearch", "key-alice", True, json={})
    assert rebinding_dns["count"] >= 2
    assert hits == []


def test_requests_through_a_proxy_are_not_blocked_by_the_connection_guard(monkeypatch, loopback):
    """Qua proxy thì địa chỉ kết nối là của proxy (do quản trị viên chọn, thường nằm trong mạng nội bộ), không phải của đích."""
    server, hits = loopback
    server_mode(monkeypatch)
    monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{server.server_port}")
    with net_safety.urlopen_untrusted("http://feeds.example.org/rss.xml") as resp:
        assert resp.status == 200
    assert hits == ["http://feeds.example.org/rss.xml"]


def test_a_redirect_that_leaves_the_proxy_is_guarded_again(monkeypatch, loopback, rebinding_dns):
    """Chặng đầu đi qua proxy (chốt tắt), rồi chuyển hướng tới máy được bỏ qua proxy (NO_PROXY) và đổi đáp án DNS: chặng sau phải được chốt lại,
    nếu không chốt cứ tắt từ chặng đầu thì rebinding lọt ở đúng chặng này."""
    server, hits = loopback
    server_mode(monkeypatch)
    monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setenv("NO_PROXY", REBIND_HOST)
    server.redirect_to = f"http://{REBIND_HOST}:{server.server_port}/secret"
    with pytest.raises(net_safety.UnsafeURL):
        net_safety.urlopen_untrusted("http://feeds.example.org/redirect")
    assert rebinding_dns["count"] >= 2
    assert hits == ["http://feeds.example.org/redirect"], "chặng sau tới máy chủ nội bộ không được phép xảy ra"


def test_connection_guard_follows_its_flag_and_the_proxy_setting(monkeypatch, loopback):
    server, _hits = loopback
    target = ("127.0.0.1", server.server_port)
    with net_safety.connection_guard("http://example.org/", active=False):
        socket.create_connection(target, timeout=3).close()
    with net_safety.connection_guard("http://example.org/"):
        with pytest.raises(net_safety.UnsafeURL):
            socket.create_connection(target, timeout=3)
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.corp:3128")
    with net_safety.connection_guard("http://example.org/"):      # qua proxy thì địa chỉ kết nối là của proxy: chốt tắt
        socket.create_connection(target, timeout=3).close()


def test_the_servers_own_misp_on_an_internal_address_is_not_guarded(monkeypatch, loopback):
    """MISP do quản trị viên đặt (MISP_URL) đáng tin kể cả ở mạng nội bộ: chốt kết nối chỉ áp cho địa chỉ do người dùng chọn."""
    server, hits = loopback
    server_mode(monkeypatch)
    base = f"http://127.0.0.1:{server.server_port}"
    monkeypatch.setenv("MISP_URL", base)
    assert misp_query._misp_request("POST", base, "attributes/restSearch", "server-key", True, json={}) == {}
    assert hits == ["POST /attributes/restSearch"]


def test_the_connection_guard_is_scoped_to_its_block(loopback):
    server, _hits = loopback
    target = ("127.0.0.1", server.server_port)
    with net_safety.public_connections_only():
        with pytest.raises(net_safety.UnsafeURL):
            socket.create_connection(target, timeout=3)
    # Ra khỏi khối (kể cả khi bên trong ném lỗi) là kết nối lại bình thường.
    socket.create_connection(target, timeout=3).close()
    # Khối lồng nhau tắt chốt (đường proxy) rồi chốt bật lại ở khối ngoài.
    with net_safety.public_connections_only():
        with net_safety.public_connections_only(False):
            socket.create_connection(target, timeout=3).close()
        with pytest.raises(net_safety.UnsafeURL):
            socket.create_connection(target, timeout=3)


class _FakeSocket:
    closed = False

    def close(self):
        self.closed = True


@pytest.mark.parametrize("address", [
    ("127.0.0.1", 80), ("::1", 80, 0, 0), ("10.0.0.5", 443), ("169.254.169.254", 80), ("::ffff:127.0.0.1", 80, 0, 0),
    ("2130706433", 80), ("0x7f.1", 80), ("localhost", 80), ("", 80), ("fe80::1%eth0", 80, 0, 2), "/var/run/docker.sock",
])
def test_the_connection_guard_refuses_every_non_public_target(address):
    """Chỉ chấp nhận địa chỉ IP công cộng; tên máy, đường dẫn UNIX socket và dạng số cũ trỏ vào địa chỉ nội bộ đều bị từ chối, và socket được đóng."""
    sock = _FakeSocket()
    with net_safety.public_connections_only():
        with pytest.raises(net_safety.UnsafeURL):
            net_safety._audit_connect("socket.connect", (sock, address))
    assert sock.closed


@pytest.mark.parametrize("address", [(PUBLIC_IP, 443), ("2606:2800:220:1:248:1893:25c8:1946", 443, 0, 0)])
def test_the_connection_guard_lets_public_targets_through(address):
    sock = _FakeSocket()
    with net_safety.public_connections_only():
        net_safety._audit_connect("socket.connect", (sock, address))
    assert not sock.closed


def test_the_connection_guard_ignores_everything_outside_its_block_and_other_events():
    sock = _FakeSocket()
    net_safety._audit_connect("socket.connect", (sock, ("127.0.0.1", 80)))          # ngoài khối: không chặn
    with net_safety.public_connections_only():
        net_safety._audit_connect("socket.bind", (sock, ("127.0.0.1", 80)))         # sự kiện khác: không chặn
        net_safety._audit_connect("open", ("/etc/hostname", "r", 0))
    assert not sock.closed


# ── Route quản lý nguồn CTI (analyst) ──────────────────────────────────────────────────────────────────────

@pytest.fixture
def analyst(client, monkeypatch):
    import main
    monkeypatch.setattr(main.auth_mod, "verify_session_token", lambda token: {"id": "u1", "username": "alice", "role": "analyst"} if token == "t" else None)
    return {"Authorization": "Bearer t"}


@pytest.fixture
def cti_writes(monkeypatch):
    """Thay các hàm ghi CSDL CTI; ghi lại những gì được ghi."""
    import main
    writes = []
    db = main.cti_db_mod

    class FakeConn:
        def execute(self, *a, **k):
            return self

        def fetchone(self):
            return None

        def close(self):
            return None

    monkeypatch.setattr(db, "connect", lambda *a, **k: FakeConn())
    monkeypatch.setattr(db, "source_id_for", lambda url, host: "src-1")
    monkeypatch.setattr(db, "upsert_source", lambda row, **k: writes.append(("add", row["feed_url"])))
    monkeypatch.setattr(db, "set_source_feed", lambda sid, url: writes.append(("feed", url)) or True)
    monkeypatch.setattr(db, "edit_source_details", lambda sid, name=None, category=None, feed_url=None: writes.append(("edit", feed_url)) or True)
    return writes


def cti_calls(client, headers, url):
    return [
        client.post("/api/cti/sources", headers=headers, json={"name": "x", "feed_url": url}),
        client.post("/api/cti/sources/src-1/feed", headers=headers, json={"feed_url": url}),
        client.post("/api/cti/sources/src-1/edit", headers=headers, json={"feed_url": url}),
    ]


@pytest.mark.parametrize("url", INTERNAL_URLS)
def test_server_mode_rejects_internal_feed_urls_on_every_cti_source_route(client, analyst, cti_writes, monkeypatch, url):
    server_mode(monkeypatch)
    resolve(monkeypatch, {"localhost": ["127.0.0.1"], "internal.example.test": ["10.9.8.7"]})
    assert [r.status_code for r in cti_calls(client, analyst, url)] == [400, 400, 400]
    assert cti_writes == []


def test_server_mode_accepts_public_feed_urls(client, analyst, cti_writes, monkeypatch):
    server_mode(monkeypatch)
    resolve(monkeypatch, {"blog.example.org": [PUBLIC_IP]})
    assert [r.status_code for r in cti_calls(client, analyst, "https://blog.example.org/feed.xml")] == [200, 200, 200]
    assert cti_writes == [("add", "https://blog.example.org/feed.xml"), ("feed", "https://blog.example.org/feed.xml"), ("edit", "https://blog.example.org/feed.xml")]


def test_workstation_mode_accepts_any_feed_url(client, analyst, cti_writes):
    assert [r.status_code for r in cti_calls(client, analyst, "http://10.0.0.5/feed.xml")] == [200, 200, 200]
    assert len(cti_writes) == 3


def test_an_edit_without_a_feed_url_is_not_blocked(client, analyst, cti_writes, monkeypatch):
    server_mode(monkeypatch)
    assert client.post("/api/cti/sources/src-1/edit", headers=analyst, json={"name": "Tên mới"}).status_code == 200
    assert cti_writes == [("edit", None)]


# ── Máy chủ TAXII 2.1 tùy chỉnh (admin thêm, analyst đọc) ───────────────────────────────────────────────────

@pytest.fixture
def taxii_store(monkeypatch, tmp_path):
    """Kho máy chủ TAXII riêng cho từng bài; token "mã hóa" giả để không cần khóa của auth_service."""
    import base64

    import taxii_client as tc
    monkeypatch.setattr(tc, "STORE_PATH", str(tmp_path / "taxii_servers.json"))
    monkeypatch.setattr(tc, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(tc, "_custom_servers", {})
    monkeypatch.setattr(tc, "_loaded", False)
    monkeypatch.setattr(tc, "_encrypt_secret", lambda v: {"enc": base64.b64encode(v[::-1].encode()).decode(), "nonce": "n"})
    monkeypatch.setattr(tc, "_decrypt_secret", lambda blob: base64.b64decode(blob["enc"]).decode()[::-1])
    return tc


def custom_taxii_servers(tc):
    return [s["id"] for s in tc.list_servers() if not s["public"]]


@pytest.mark.parametrize("url", INTERNAL_URLS)
def test_server_mode_refuses_taxii_servers_that_reach_internal_networks(monkeypatch, taxii_store, url):
    server_mode(monkeypatch)
    resolve(monkeypatch, {"localhost": ["127.0.0.1"], "internal.example.test": ["10.9.8.7"]})
    with pytest.raises(ValueError, match="server mode"):
        taxii_store.add_custom_server("evil", url, auth_token="secret-token")
    assert custom_taxii_servers(taxii_store) == []


def test_a_taxii_api_root_on_an_internal_address_is_refused_too(monkeypatch, taxii_store):
    """URL công cộng nhưng api_root nội bộ: máy chủ vẫn sẽ gọi tới api_root, nên cũng phải được kiểm."""
    server_mode(monkeypatch)
    resolve(monkeypatch, {"taxii.example.org": [PUBLIC_IP]})
    with pytest.raises(ValueError, match="server mode"):
        taxii_store.add_custom_server("evil", "https://taxii.example.org/taxii2/", api_root="http://169.254.169.254/latest/")
    assert custom_taxii_servers(taxii_store) == []


def test_the_taxii_refusal_never_echoes_the_url_or_the_token(monkeypatch, taxii_store):
    server_mode(monkeypatch)
    with pytest.raises(ValueError) as caught:
        taxii_store.add_custom_server("evil", "http://user:hunter2@10.0.0.5/taxii2/", auth_token="secret-token")
    assert "hunter2" not in str(caught.value) and "secret-token" not in str(caught.value) and "10.0.0.5" not in str(caught.value)


def test_server_mode_accepts_a_public_taxii_server(monkeypatch, taxii_store):
    server_mode(monkeypatch)
    resolve(monkeypatch, {"taxii.example.org": [PUBLIC_IP]})
    taxii_store.add_custom_server("corp", "https://taxii.example.org/taxii2/", auth_token="secret-token")
    assert custom_taxii_servers(taxii_store) == ["corp"]


def test_workstation_mode_and_the_operator_opt_out_still_allow_an_internal_taxii_server(monkeypatch, taxii_store):
    taxii_store.add_custom_server("lan", "http://10.0.0.5:8080/taxii2/")                 # máy trạm: không giới hạn
    server_mode(monkeypatch)
    monkeypatch.setenv("METIS_ALLOW_PRIVATE_URLS", "1")                                  # quản trị viên cho phép mạng nội bộ
    taxii_store.add_custom_server("lan2", "http://192.168.1.10/taxii2/")
    assert custom_taxii_servers(taxii_store) == ["lan", "lan2"]


def test_polling_a_stored_internal_taxii_server_is_refused_in_server_mode(monkeypatch, taxii_store):
    """Máy chủ lưu từ máy trạm (hay bản cũ chưa có chốt) rồi chuyển sang server mode: kiểm lại lúc đọc, không kết nối gì."""
    pytest.importorskip("taxii2client")
    taxii_store.add_custom_server("lan", "http://10.0.0.5:8080/taxii2/", auth_token="secret-token")
    server_mode(monkeypatch)

    def never(*_a, **_k):
        raise AssertionError("không được mở kết nối tới máy chủ nội bộ")

    monkeypatch.setattr(taxii_store, "_open_collection", never)
    result = taxii_store.poll_collection("lan", "any")
    assert "server mode" in result.get("error", ""), result
    assert "secret-token" not in str(result) and "10.0.0.5" not in str(result)


def test_a_taxii_host_that_rebinds_to_loopback_after_the_check_is_never_connected(monkeypatch, taxii_store, loopback, rebinding_dns):
    pytest.importorskip("taxii2client")
    server, hits = loopback
    taxii_store.add_custom_server("rebind", f"http://{REBIND_HOST}:{server.server_port}/taxii2/")     # máy trạm: chưa có kiểm tra nào
    server_mode(monkeypatch)
    result = taxii_store.poll_collection("rebind", "any")
    assert "error" in result, result
    assert rebinding_dns["count"] >= 2, "bài phải đi qua lần phân giải thứ hai (lúc kết nối) thì mới mô phỏng đúng rebinding"
    assert hits == [], "máy chủ nội bộ không được nhận yêu cầu nào"


def test_the_built_in_public_taxii_server_is_not_restricted(monkeypatch, taxii_store):
    """MITRE ATT&CK là hằng số đáng tin: không bị kiểm địa chỉ (kể cả khi máy chủ không phân giải được tên ngoài)."""
    pytest.importorskip("taxii2client")
    server_mode(monkeypatch)

    def no_dns(*_a, **_k):
        raise socket.gaierror("no dns in this test")

    monkeypatch.setattr(socket, "getaddrinfo", no_dns)

    def reached(*_a, **_k):
        raise RuntimeError("reached the taxii client")

    monkeypatch.setattr(taxii_store, "_open_collection", reached)
    assert taxii_store.poll_collection("mitre-attack", "enterprise-attack").get("error") == "reached the taxii client"


@pytest.fixture
def admin(client, monkeypatch):
    import main
    monkeypatch.setattr(main.auth_mod, "verify_session_token", lambda token: {"id": "u9", "username": "root", "role": "admin"} if token == "t" else None)
    return {"Authorization": "Bearer t"}


@pytest.mark.parametrize("url", ["http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:8080/", "http://10.0.0.5/taxii2/"])
def test_the_taxii_server_route_rejects_internal_urls_in_server_mode(client, admin, taxii_store, monkeypatch, url):
    server_mode(monkeypatch)
    answer = client.post("/api/taxii/servers", headers=admin, json={"server_id": "evil", "url": url, "auth_token": "secret-token"})
    assert answer.status_code == 400, answer.text
    assert "server mode" in answer.text and "secret-token" not in answer.text
    assert custom_taxii_servers(taxii_store) == []


def test_the_taxii_server_route_still_adds_internal_servers_on_the_workstation(client, admin, taxii_store):
    answer = client.post("/api/taxii/servers", headers=admin, json={"server_id": "lan", "url": "http://10.0.0.5/taxii2/"})
    assert answer.status_code == 200, answer.text
    assert custom_taxii_servers(taxii_store) == ["lan"]
