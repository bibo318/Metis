"""Thông báo lỗi của provider không được lộ khóa API nằm trong URL.

Một số provider (ThreatBook, Pulsedive, MalShare, FOFA, Shodan) nhận khóa qua chuỗi truy vấn. Khi kết nối thất bại, requests/urllib3 ghi cả đường
dẫn kèm chuỗi truy vấn vào thông điệp ngoại lệ ("... Max retries exceeded with url: /api.php?api_key=KHÓA&..."). Khóa đặt bằng biến môi trường là khóa của
tổ chức: nếu thông điệp đó đi nguyên về trình duyệt thì mọi người dùng, kể cả viewer, đọc được khóa.

Các bài dưới đây dùng kết nối thật tới một cổng đóng trên 127.0.0.1 để thư viện requests tự sinh thông điệp thật, không dựng thông điệp giả.
"""
import json
import socket

import pytest

pytest.importorskip("requests")

import intel_query  # noqa: E402
import secret_scrub  # noqa: E402

SECRET = "S3CRET-KEY-0123456789abcdef"
PROXY_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy")
SERVER_KEY_VARS = ("PULSEDIVE_API_KEY", "PULSEDIVE_KEY", "MANTIS_PULSEDIVE_KEY", "MANTIS_PULSEDIVE_TOKEN", "IOCINTEL_PULSEDIVE_KEY",
                   "IOCINTEL_PULSEDIVE_TOKEN", "SHODAN_API_KEY", "SHODAN_KEY", "MANTIS_SHODAN_KEY", "IOCINTEL_SHODAN_KEY",
                   "FOFA_API_KEY", "FOFA_KEY", "MANTIS_FOFA_KEY", "IOCINTEL_FOFA_KEY")


def closed_port() -> int:
    """Một cổng cục bộ chắc chắn đóng: kết nối bị từ chối ngay."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    """Không proxy (kết nối tới cổng đóng phải tự báo lỗi) và không khóa của máy phát triển."""
    for name in PROXY_VARS + SERVER_KEY_VARS:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def dead_host(monkeypatch):
    base = f"http://127.0.0.1:{closed_port()}"
    for const, suffix in (("THREATBOOK_API_BASE", ""), ("PULSEDIVE_API_BASE", "/api"), ("MALSHARE_API_BASE", "/api.php"),
                          ("FOFA_API_BASE", "/api/v1"), ("SHODAN_API_BASE", "")):
        monkeypatch.setattr(intel_query, const, base + suffix)
    return base


def assert_clean(out):
    text = json.dumps(out, ensure_ascii=False)
    assert SECRET not in text, text
    assert "error" in out and out["error"], out


# ── Các provider đặt khóa trong URL ─────────────────────────────────────────────────────────────────────

def test_threatbook_does_not_echo_the_key_when_the_connection_fails(dead_host):
    out = intel_query.query_threatbook_ip("203.0.113.5", SECRET)
    assert_clean(out)
    assert "ThreatBook" in out["error"]


def test_pulsedive_does_not_echo_the_key_when_the_connection_fails(dead_host, monkeypatch):
    monkeypatch.setenv("PULSEDIVE_API_KEY", SECRET)
    out = intel_query._pulsedive_request("/indicator.php", {"indicator": "203.0.113.5"}, "")
    assert_clean(out)
    assert "Pulsedive" in out["error"]
    assert SECRET not in json.dumps(out.get("message", ""))


def test_pulsedive_does_not_echo_a_key_given_in_the_request_either(dead_host):
    assert_clean(intel_query._pulsedive_request("/indicator.php", {"indicator": "203.0.113.5"}, SECRET))


def test_malshare_does_not_echo_the_key_when_the_connection_fails(dead_host):
    out = intel_query._malshare_call("details", SECRET, {"hash": "a" * 32})
    assert_clean(out)
    assert "MalShare" in out["error"]


# ── Đã làm sạch từ trước: khóa lại để không bị gỡ nhầm ─────────────────────────────────────────────────────────

def test_fofa_keeps_scrubbing_connection_errors(dead_host):
    out = intel_query._query_fofa("/search/all", SECRET, {"qbase64": "aXA9IjEuMS4xLjEi", "size": 1})
    assert_clean(out)


def test_shodan_keeps_scrubbing_connection_errors(dead_host):
    out = intel_query._query_shodan("/shodan/host/203.0.113.5", SECRET)
    assert_clean(out)


# ── Hàm làm sạch dùng chung ───────────────────────────────────────────────────────────────────────────────

REAL_STYLE = ("HTTPSConnectionPool(host='malshare.com', port=443): Max retries exceeded with url: "
              "/api.php?api_key=ABCDEF123456&action=details&hash=aaaa (Caused by NewConnectionError('x'))")


@pytest.mark.parametrize("param", ["api_key", "apikey", "apiKey", "key", "token", "access_token", "auth", "secret", "password", "sig", "signature"])
def test_scrub_hides_credential_parameters_in_urls(param):
    out = secret_scrub.scrub(f"failed: https://x.test/p?{param}=VALUE123&q=1")
    assert "VALUE123" not in out and "q=1" in out and f"{param}=<redacted>" in out


def test_scrub_is_case_insensitive_and_handles_every_separator():
    for text in ("?API_KEY=v1&a=b", "a=b&Key=v1", "x;token=v1;y=2", "url?x=1&ApiKey=v1)"):
        out = secret_scrub.scrub(text)
        assert "v1" not in out, out


def test_scrub_keeps_harmless_parameters():
    out = secret_scrub.scrub(REAL_STYLE)
    assert "ABCDEF123456" not in out
    assert "action=details" in out and "hash=aaaa" in out and "malshare.com" in out


def test_scrub_removes_explicit_secrets_wherever_they_appear():
    out = secret_scrub.scrub(f"bad credential {SECRET} for host; again {SECRET}", SECRET)
    assert SECRET not in out and out.count("<redacted>") == 2


def test_scrub_removes_the_url_encoded_form_of_a_secret():
    secret = "p@ss/w:rd+1"
    out = secret_scrub.scrub("Max retries exceeded with url: /x/p%40ss%2Fw%3Ard%2B1/y", secret)
    assert "p%40ss" not in out and "<redacted>" in out


def test_scrub_ignores_empty_secrets_and_accepts_non_strings():
    assert secret_scrub.scrub("plain text", "", None, "   ") == "plain text"
    assert secret_scrub.scrub(None) == ""
    assert "boom" in secret_scrub.scrub(RuntimeError("boom"))
    assert secret_scrub.scrub(ValueError("k=1?token=abc"), "abc") == "k=1?token=<redacted>"


def test_scrub_does_not_corrupt_text_without_secrets():
    text = "ThreatBook provider error: Invalid IP address 203.0.113.5 (code 5)"
    assert secret_scrub.scrub(text) == text
