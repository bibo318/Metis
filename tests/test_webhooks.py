"""Gửi webhook của Software Watch: chống SSRF, đúng định dạng từng đích, không lộ URL, thử lại hợp lý."""
import base64
import http.server
import ipaddress
import socket
import threading
from pathlib import Path

import pytest
import requests

import software_monitor as sw

ROOT = Path(__file__).resolve().parent.parent
SLACK = "https://hooks.slack.com/services/T000/B000/SECRETTOKEN"
EXTRA = {"cve": "CVE-2025-0001", "software": "nginx", "environment": "prod", "severity": "HIGH",
         "is_kev": True, "epss": 0.91, "fixed_version": "", "url": "https://nvd.nist.gov/vuln/detail/CVE-2025-0001"}


# --- địa chỉ công cộng / SSRF --------------------------------------------------------------
@pytest.mark.parametrize("addr", ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111", "::ffff:8.8.8.8"])
def test_public_addresses_are_allowed(addr):
    assert sw._is_public_address(ipaddress.ip_address(addr))


@pytest.mark.parametrize("addr", [
    "127.0.0.1", "10.1.2.3", "172.16.0.9", "192.168.1.1", "169.254.169.254", "0.0.0.0",
    "100.64.0.1",          # CGNAT / mạng chia sẻ của nhà cung cấp
    "224.0.0.1",           # multicast
    "240.0.0.1", "255.255.255.255",
    "::1", "::", "fe80::1", "fc00::1", "fd00:ec2::254", "ff02::1",
    "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254",
    "2002:7f00:1::",       # 6to4 nhúng 127.0.0.1
])
def test_internal_addresses_are_rejected(addr):
    assert not sw._is_public_address(ipaddress.ip_address(addr))


def _resolves_to(monkeypatch, *addresses):
    def fake(host, port, *args, **kwargs):
        return [(socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, port or 0)) for a in addresses]
    monkeypatch.setattr(sw.socket, "getaddrinfo", fake)


def test_url_resolving_to_a_public_address_is_valid(monkeypatch):
    _resolves_to(monkeypatch, "8.8.8.8")
    assert sw._validate_webhook_url("https://hooks.example.org/x")


@pytest.mark.parametrize("addresses", [("127.0.0.1",), ("8.8.8.8", "10.0.0.5"), ("::ffff:127.0.0.1",), ("fe80::1%eth0",)])
def test_url_with_any_internal_address_is_invalid(monkeypatch, addresses):
    _resolves_to(monkeypatch, *addresses)
    assert not sw._validate_webhook_url("https://hooks.example.org/x")


@pytest.mark.parametrize("url", ["", "ftp://example.org/x", "file:///etc/passwd", "https://", "//example.org/x",
                                 "https://example.org:99999/x", "javascript:alert(1)"])
def test_malformed_or_non_http_urls_are_invalid(monkeypatch, url):
    _resolves_to(monkeypatch, "8.8.8.8")
    assert not sw._validate_webhook_url(url)


def test_unresolvable_host_is_invalid(monkeypatch):
    def boom(*a, **k):
        raise socket.gaierror("khong phan giai duoc")
    monkeypatch.setattr(sw.socket, "getaddrinfo", boom)
    assert not sw._validate_webhook_url("https://khong-ton-tai.example/x")


def test_empty_resolution_is_invalid(monkeypatch):
    monkeypatch.setattr(sw.socket, "getaddrinfo", lambda *a, **k: [])
    assert not sw._validate_webhook_url("https://example.org/x")


def test_numeric_host_encodings_are_checked_by_resolution(monkeypatch):
    # http://2130706433/ và http://0x7f.1/ đều là 127.0.0.1: libc phân giải, ta chặn theo kết quả
    _resolves_to(monkeypatch, "127.0.0.1")
    assert not sw._validate_webhook_url("http://2130706433/")
    assert not sw._validate_webhook_url("http://0x7f.1/")


# --- nhận dạng định dạng đích -------------------------------------------------------------
@pytest.mark.parametrize("url, expected", [
    ("https://hooks.slack.com/services/a/b/c", "slack"),
    ("https://discord.com/api/webhooks/1/abc", "discord"),
    ("https://discordapp.com/api/webhooks/1/abc", "discord"),
    ("https://contoso.webhook.office.com/webhookb2/x", "teams"),
    ("https://outlook.office.com/webhook/x", "teams"),
    ("https://prod-12.westus.logic.azure.com:443/workflows/x", "teams"),
    ("https://abc.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/x", "teams"),
    ("https://ntfy.sh/metis-alerts", "ntfy"),
    ("https://alerts.example.org/hook", "generic"),
    ("https://hooks.slack.com.evil.example/x", "generic"),
    ("https://evil.example/hooks.slack.com", "generic"),
    ("https://evil.example/api/webhooks/1", "generic"),
    ("https://notntfy.sh/x", "generic"),
])
def test_format_is_detected_from_the_host(url, expected):
    assert sw._detect_webhook_format(url, "generic") == expected


def test_a_configured_format_overrides_detection():
    assert sw._detect_webhook_format("https://alerts.example.org/hook", "slack") == "slack"
    assert sw._detect_webhook_format("https://hooks.slack.com/services/x", "teams") == "teams"
    assert sw._detect_webhook_format("https://alerts.example.org/hook", "khong-biet") == "generic"
    assert sw._detect_webhook_format("https://alerts.example.org/hook", "NTFY") == "ntfy"


# --- nội dung từng định dạng --------------------------------------------------------------
def _build(fmt, url="https://alerts.example.org/hook", severity="HIGH", extra=None):
    return sw._build_webhook_payload("Tiêu đề", "Nội dung", severity, dict(EXTRA if extra is None else extra), url, fmt)


def test_generic_payload_carries_every_field():
    body, headers = _build("generic")
    assert body["title"] == "Tiêu đề" and body["message"] == "Nội dung"
    assert body["cve"] == "CVE-2025-0001" and body["epss"] == 0.91
    assert headers == {"Content-Type": "application/json"}


def test_slack_payload_has_fallback_text_blocks_and_link():
    body, _ = _build("slack", SLACK)
    assert body["text"] == "Tiêu đề"
    attachment = body["attachments"][0]
    assert attachment["color"] == "#ff6600"
    kinds = [b["type"] for b in attachment["blocks"]]
    assert kinds == ["header", "section", "section"]
    assert "nvd.nist.gov/vuln/detail/CVE-2025-0001" in attachment["blocks"][-1]["text"]["text"]


def test_teams_payload_is_an_adaptive_card_in_a_message_envelope():
    body, headers = _build("teams", "https://contoso.webhook.office.com/webhookb2/x", severity="CRITICAL")
    assert body["type"] == "message"
    att = body["attachments"][0]
    assert att["contentType"] == "application/vnd.microsoft.card.adaptive"
    card = att["content"]
    assert card["type"] == "AdaptiveCard" and card["version"] == "1.4"
    assert card["body"][0]["color"] == "Attention"
    facts = {f["title"]: f["value"] for f in next(b for b in card["body"] if b["type"] == "FactSet")["facts"]}
    assert facts["cve"] == "CVE-2025-0001" and "url" not in facts
    assert card["actions"][0]["url"].endswith("CVE-2025-0001")
    assert "@type" not in body  # không còn MessageCard cũ
    assert headers["Content-Type"] == "application/json"


def test_teams_card_without_link_or_facts_is_still_valid():
    body, _ = _build("teams", extra={"url": ""})
    card = body["attachments"][0]["content"]
    assert "actions" not in card
    assert all(b["type"] == "TextBlock" for b in card["body"])


def test_discord_payload_limits_fields_and_omits_empty_url():
    long_extra = {f"campo_{i}": "x" * 2000 for i in range(40)}
    body, _ = _build("discord", extra=long_extra)
    embed = body["embeds"][0]
    assert len(embed["fields"]) == 25 and all(len(f["value"]) <= 1024 for f in embed["fields"])
    assert "url" not in embed  # extra không có "url" -> không gửi null
    body, _ = _build("discord")
    assert body["embeds"][0]["url"].endswith("CVE-2025-0001")
    assert body["embeds"][0]["color"] == int("ff6600", 16)


def test_ntfy_payload_is_plain_text_with_headers():
    body, headers = _build("ntfy", "https://ntfy.sh/metis", severity="CRITICAL")
    assert body == "Nội dung"
    assert headers["Priority"] == "urgent" and headers["Tags"] == "rotating_light"
    assert headers["Click"].endswith("CVE-2025-0001")
    assert headers["Content-Type"].startswith("text/plain")
    body, headers = _build("ntfy", "https://ntfy.sh/metis", severity="MEDIUM")
    assert headers["Priority"] == "default" and headers["Tags"] == "warning"


def test_auto_detection_applies_when_the_setting_is_generic():
    body, _ = _build("generic", SLACK)
    assert "attachments" in body


def test_unknown_severity_gets_neutral_styling():
    body, _ = _build("slack", SLACK, severity="")
    assert body["attachments"][0]["color"] == "#808080"


# --- tiêu đề HTTP -------------------------------------------------------------------------
def test_ascii_header_values_are_untouched():
    assert sw._header_value("Priority: high") == "Priority: high"


def test_non_ascii_header_values_use_rfc2047_and_round_trip():
    value = "\U0001f534 CVE Mới: CVE-2025-0001"
    encoded = sw._header_value(value)
    assert encoded.isascii() and encoded.startswith("=?UTF-8?B?") and encoded.endswith("?=")
    assert base64.b64decode(encoded[len("=?UTF-8?B?"):-2]).decode("utf-8") == value


def test_header_values_cannot_inject_new_headers():
    cleaned = sw._header_value("a\r\nX-Evil: 1")
    assert "\r" not in cleaned and "\n" not in cleaned


# --- gửi ---------------------------------------------------------------------------------
class FakeResponse:
    def __init__(self, status=200):
        self.status_code = status

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.fixture()
def posted(monkeypatch):
    """Giả requests.post và coi mọi URL là hợp lệ; trả về danh sách lần gọi."""
    calls = []
    state = {"status": 200, "raises": None}

    def fake_post(url, **kwargs):
        calls.append({"url": url, **kwargs})
        if state["raises"]:
            raise state["raises"]
        return FakeResponse(state["status"])

    monkeypatch.setattr(sw.requests, "post", fake_post)
    monkeypatch.setattr(sw, "_validate_webhook_url", lambda url: True)
    return calls, state


def test_post_sends_json_without_following_redirects(posted):
    calls, _ = posted
    assert sw.post_webhook(SLACK, {"a": 1}, {"Content-Type": "application/json"}) == 200
    call = calls[0]
    assert call["allow_redirects"] is False and call["timeout"] == 5.0
    assert call["data"] == b'{"a": 1}'
    assert call["headers"]["Content-Type"] == "application/json"
    assert call["headers"]["User-Agent"].startswith("Metis")


def test_post_sends_text_and_encodes_the_title_header(posted):
    calls, _ = posted
    sw.post_webhook("https://ntfy.sh/metis", "Nội dung", {"Title": "\U0001f534 CVE Mới", "Priority": "high"})
    headers = calls[0]["headers"]
    assert calls[0]["data"] == "Nội dung".encode("utf-8")
    assert headers["Content-Type"].startswith("text/plain")
    for value in headers.values():  # requests mã hóa header bằng latin-1: không được ném UnicodeEncodeError
        value.encode("latin-1")
    assert headers["Title"].startswith("=?UTF-8?B?")


def test_a_rejected_url_is_never_posted(posted, monkeypatch):
    calls, _ = posted
    monkeypatch.setattr(sw, "_validate_webhook_url", lambda url: False)
    with pytest.raises(sw.WebhookRejected) as info:
        sw.post_webhook("http://127.0.0.1:8080/hook", {})
    assert not info.value.retryable and calls == []


@pytest.mark.parametrize("status, retryable", [(301, False), (302, False), (307, False), (400, False),
                                               (404, False), (429, False), (500, True), (503, True)])
def test_http_failures_report_whether_a_retry_helps(posted, status, retryable):
    _, state = posted
    state["status"] = status
    with pytest.raises(sw.WebhookError) as info:
        sw.post_webhook(SLACK, {})
    assert info.value.retryable is retryable
    assert "SECRETTOKEN" not in str(info.value) and "hooks.slack.com" not in str(info.value)


def test_redirect_message_explains_why_it_is_not_followed(posted):
    _, state = posted
    state["status"] = 302
    with pytest.raises(sw.WebhookError, match="chuyển hướng"):
        sw.post_webhook(SLACK, {})


def test_network_errors_are_retryable_and_do_not_leak_the_url(posted):
    _, state = posted
    state["raises"] = requests.ConnectionError(f"HTTPSConnectionPool(host='hooks.slack.com'): url: /services/T000/B000/SECRETTOKEN")
    with pytest.raises(sw.WebhookError) as info:
        sw.post_webhook(SLACK, {})
    assert info.value.retryable
    assert "SECRETTOKEN" not in str(info.value) and "ConnectionError" in str(info.value)


def test_retry_recovers_from_a_temporary_failure(posted, monkeypatch):
    calls, state = posted
    sleeps = []
    results = iter([503, 200])

    def fake_post(url, **kwargs):
        calls.append({"url": url, **kwargs})
        return FakeResponse(next(results))

    monkeypatch.setattr(sw.requests, "post", fake_post)
    assert sw._send_with_retry(SLACK, {}, {}, "CVE-1", sleep=sleeps.append) is True
    assert len(calls) == 2 and sleeps == [2.0]


def test_retry_gives_up_quickly_on_permanent_errors(posted):
    calls, state = posted
    state["status"] = 404
    sleeps = []
    assert sw._send_with_retry(SLACK, {}, {}, "CVE-1", sleep=sleeps.append) is False
    assert len(calls) == 1 and sleeps == []


def test_retry_stops_after_the_last_attempt(posted):
    calls, state = posted
    state["status"] = 500
    sleeps = []
    assert sw._send_with_retry(SLACK, {}, {}, "CVE-1", attempts=3, sleep=sleeps.append) is False
    assert len(calls) == 3 and len(sleeps) == 2


# --- gửi thật qua socket cục bộ (không giả requests) -------------------------------------------
@pytest.fixture()
def local_servers(monkeypatch):
    """Máy chủ HTTP trên 127.0.0.1 ghi lại mọi POST. Tắt kiểm tra SSRF và proxy cho riêng test này: bước kiểm URL được bỏ qua và riêng
    127.0.0.1 được coi là công cộng để chốt chặn lúc kết nối (net_safety.public_connections_only) cho phép tới máy chủ thử."""
    monkeypatch.setattr(sw, "_validate_webhook_url", lambda url: True)
    real_is_public = sw.net_safety.is_public_address
    monkeypatch.setattr(sw.net_safety, "is_public_address", lambda ip: str(ip) == "127.0.0.1" or real_is_public(ip))
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.setenv(name, "127.0.0.1,localhost")
    started = []

    def start(redirect_to=None):
        hits = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                hits.append({"path": self.path, "headers": dict(self.headers), "body": self.rfile.read(length)})
                if redirect_to:
                    self.send_response(302)
                    self.send_header("Location", redirect_to)
                else:
                    self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        started.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}", hits

    yield start
    for server in started:
        server.shutdown()
        server.server_close()


def test_a_real_post_delivers_json_and_an_encoded_title(local_servers):
    base, hits = local_servers()
    assert sw.post_webhook(base + "/hook", {"title": "t", "n": 1}, {"X-Test": "1"}) == 204
    assert sw.post_webhook(base + "/ntfy", "Nội dung", {"Title": "\U0001f534 CVE Mới", "Priority": "urgent"}) == 204
    first, second = hits
    assert first["body"] == b'{"title": "t", "n": 1}' and first["headers"]["Content-Type"] == "application/json"
    assert second["body"].decode("utf-8") == "Nội dung"
    title = second["headers"]["Title"]
    assert title.startswith("=?UTF-8?B?")
    assert base64.b64decode(title[len("=?UTF-8?B?"):-2]).decode("utf-8") == "\U0001f534 CVE Mới"


def test_a_redirect_is_not_followed_to_another_server(local_servers):
    target, target_hits = local_servers()
    base, hits = local_servers(redirect_to=target + "/internal")
    with pytest.raises(sw.WebhookError, match="chuyển hướng") as info:
        sw.post_webhook(base + "/hook", {"a": 1})
    assert not info.value.retryable
    assert len(hits) == 1 and target_hits == []


# --- tin thử và thông báo thật ---------------------------------------------------------------
def test_test_message_matches_the_destination_format():
    body, _ = sw.build_test_webhook(SLACK)
    assert "attachments" in body  # Slack từ chối payload chung kiểu {"title","message"}
    body, headers = sw.build_test_webhook("https://ntfy.sh/metis")
    assert isinstance(body, str) and headers["Title"]
    body, _ = sw.build_test_webhook("https://alerts.example.org/hook", "teams")
    assert body["type"] == "message"
    body, _ = sw.build_test_webhook("https://alerts.example.org/hook", "khong-biet")
    assert body["title"] and body["test"] is True


@pytest.fixture()
def dispatched(monkeypatch):
    sent = []
    settings = {"webhook_url": SLACK, "webhook_enabled": "1", "webhook_format": "generic"}
    monkeypatch.setattr(sw, "get_setting", lambda key, default="": settings.get(key, default))
    monkeypatch.setattr(sw, "_dispatch_webhook", lambda url, body, headers, label: sent.append((url, body, headers, label)))
    # kiểm tra URL (DNS) chỉ được làm khi gửi, trong luồng nền, không làm chậm vòng quét
    monkeypatch.setattr(sw, "_validate_webhook_url", lambda url: (_ for _ in ()).throw(AssertionError("không được kiểm tra DNS ở đây")))
    return sent, settings


def test_new_cve_notification_is_dispatched(dispatched):
    sent, _ = dispatched
    sw.notify_webhook("CVE-2025-0001", "nginx", "prod", "HIGH", True, 0.91, "1.2.3")
    (url, body, headers, label), = sent
    assert url == SLACK and label == "CVE-2025-0001"
    text = body["attachments"][0]["blocks"][1]["text"]["text"]
    assert "HIGH" in text and "nginx" in text and "EPSS: 91%" in text and "KEV" in text and "Fix: 1.2.3" in text


def test_kev_deadline_notification_is_dispatched(dispatched):
    sent, settings = dispatched
    settings["webhook_format"] = "ntfy"
    sw.notify_kev_deadline_webhook("CVE-2025-0001", "nginx", "prod", "2025-12-01", 0)
    (url, body, headers, label), = sent
    assert label == "CVE-2025-0001/kev-deadline"
    assert "hôm nay" in body and headers["Priority"] == "urgent"


def test_notifications_are_skipped_when_disabled_or_unset(dispatched):
    sent, settings = dispatched
    settings["webhook_enabled"] = "0"
    sw.notify_webhook("CVE-2025-0001", "nginx", "prod", "HIGH", False, 0.5)
    sw.notify_kev_deadline_webhook("CVE-2025-0001", "nginx", "prod", "2025-12-01", 3)
    settings.update(webhook_enabled="1", webhook_url="")
    sw.notify_webhook("CVE-2025-0001", "nginx", "prod", "HIGH", False, 0.5)
    assert sent == []


# --- không để lọt cấu hình riêng của môi trường phát triển -----------------------------------
def test_no_sandbox_specific_paths_in_the_backend():
    offenders = [p.name for p in (ROOT / "backend").glob("*.py")
                 if "/root/.ccr" in p.read_text(encoding="utf-8", errors="replace")]
    assert not offenders, f"Đường dẫn của môi trường sandbox còn trong: {offenders}"


# --- API ---------------------------------------------------------------------------------------
def test_test_webhook_route_sends_the_destination_format(client, monkeypatch):
    import main
    seen = {}

    def fake_post(url, body, headers=None, timeout=5.0):
        seen.update(url=url, body=body, headers=headers)
        return 204

    monkeypatch.setattr(main.sw_mod, "post_webhook", fake_post)
    monkeypatch.delenv("METIS_SERVER_MODE", raising=False)
    resp = client.post("/api/software-watch/settings/test-webhook", json={"url": SLACK})
    assert resp.status_code == 200 and resp.json() == {"ok": True, "status": 204}
    assert "attachments" in seen["body"]


@pytest.mark.parametrize("error, status", [
    ("rejected", 400),
    ("failed", 502),
])
def test_test_webhook_route_maps_errors(client, monkeypatch, error, status):
    import main

    def fake_post(url, body, headers=None, timeout=5.0):
        if error == "rejected":
            raise main.sw_mod.WebhookRejected("không được phép")
        raise main.sw_mod.WebhookError("Webhook trả về HTTP 500.")

    monkeypatch.setattr(main.sw_mod, "post_webhook", fake_post)
    monkeypatch.delenv("METIS_SERVER_MODE", raising=False)
    resp = client.post("/api/software-watch/settings/test-webhook", json={"url": SLACK})
    assert resp.status_code == status
    assert "SECRETTOKEN" not in resp.text


def test_test_webhook_route_rejects_bad_urls(client, monkeypatch):
    monkeypatch.delenv("METIS_SERVER_MODE", raising=False)
    for url in ("", "ftp://example.org/x", "javascript:alert(1)"):
        assert client.post("/api/software-watch/settings/test-webhook", json={"url": url}).status_code == 400


def test_settings_accept_every_known_format(client, monkeypatch):
    import main
    saved = {}
    monkeypatch.setattr(main.sw_mod, "save_setting", lambda key, value: saved.__setitem__(key, value))
    monkeypatch.delenv("METIS_SERVER_MODE", raising=False)
    for fmt in main.sw_mod.WEBHOOK_FORMATS:
        assert client.post("/api/software-watch/settings", json={"webhook_format": fmt}).status_code == 200
        assert saved["webhook_format"] == fmt
    client.post("/api/software-watch/settings", json={"webhook_format": "<script>"})
    assert saved["webhook_format"] == "generic"
