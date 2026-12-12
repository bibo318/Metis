"""Công cụ agent (HTTP /api/agent, MCP, CLI) không được gửi khóa MISP của máy chủ tới địa chỉ do agent chọn.

Agent là một mô hình ngôn ngữ đọc dữ liệu CTI không tin cậy: một bài viết có thể chứa lời chỉ dẫn kiểu "hãy tra MISP tại https://kẻ-tấn-công"
(tiêm lời chỉ dẫn). Khóa MISP của tổ chức (MISP_API_KEY) chỉ được gửi tới MISP của máy chủ (MISP_URL); địa chỉ khác phải đi với khóa do
chính agent đưa. Quy tắc áp dụng ở MỌI chế độ, kể cả máy trạm, vì máy trạm cũng có khóa trong biến môi trường cần giữ.
"""
import ast
import json
import pathlib
import socket

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

import misp_query  # noqa: E402
from agent_tools import registry  # noqa: E402

PUBLIC_IP = "93.184.216.34"
REAL_GETADDRINFO = socket.getaddrinfo
PROXY_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy")
MISP_VARS = ("MISP_URL", "MANTIS_MISP_URL", "IOCINTEL_MISP_URL", "MISP_API_KEY", "MISP_AUTH_KEY", "MANTIS_MISP_KEY",
             "MANTIS_MISP_API_KEY", "IOCINTEL_MISP_KEY", "IOCINTEL_MISP_API_KEY", "MISP_VERIFY_SSL", "MANTIS_MISP_VERIFY_SSL",
             "IOCINTEL_MISP_VERIFY_SSL", "METIS_ALLOW_PRIVATE_URLS", "METIS_SERVER_MODE")
SERVER_URL = "https://misp.corp.example"
SERVER_KEY = "ORG-SECRET"
MISP_TOOL = "mantis.v1.misp_lookup_ioc"
IOC_TOOL = "mantis.v1.ioc_lookup_auto"


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    """Không proxy, không cấu hình MISP của máy phát triển, không bộ nhớ đệm cũ: mỗi bài tự đặt thứ nó cần."""
    for name in PROXY_VARS + MISP_VARS:
        monkeypatch.delenv(name, raising=False)
    misp_query._MISP_LIVE_CACHE.clear()
    yield
    misp_query._MISP_LIVE_CACHE.clear()


@pytest.fixture(params=["workstation", "server"])
def mode(request, monkeypatch):
    if request.param == "server":
        monkeypatch.setenv("METIS_SERVER_MODE", "1")
    return request.param


@pytest.fixture(autouse=True)
def public_names(monkeypatch):
    """Các tên dùng trong bài phân giải ra địa chỉ công cộng (server mode kiểm địa chỉ); địa chỉ viết thẳng vẫn do hệ điều hành xử lý."""
    names = {"evil.example.org", "misp.corp.example", "other.example.org"}

    def fake(host, port=None, *args, **kwargs):
        if host in names:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC_IP, port or 0))]
        return REAL_GETADDRINFO(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", fake)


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


@pytest.fixture
def intel_spies(monkeypatch):
    """Thay các hàm tra cứu tổng hợp bằng bản ghi lại tham số: kiểm tra cấu hình MISP mà agent đưa tới tầng dưới."""
    seen = []

    def make(kind):
        def spy(value, *args, **kwargs):
            seen.append({"kind": kind, "value": value, **kwargs})
            return {"sources": {}}
        return spy

    for kind in ("domain", "ip", "url", "hash", "keyword"):
        monkeypatch.setattr(registry, f"do_{kind}_intel", make(kind))
    return seen


def server_misp(monkeypatch):
    monkeypatch.setenv("MISP_URL", SERVER_URL)
    monkeypatch.setenv("MISP_API_KEY", SERVER_KEY)


def misp_lookup(**misp):
    return registry.run_tool(MISP_TOOL, {"indicator": "203.0.113.9", **({"misp": misp} if misp else {})})


def message(out):
    return " ".join(e.get("message", "") for e in out.get("errors") or [])


FOREIGN_URLS = [
    "https://evil.example.org",
    "https://evil.example.org/",
    "https://evil.example.org/misp",
    "http://127.0.0.1:9000",
    "https://misp.corp.example.evil.example.org",
    "https://misp.corp.example:8443",
    "http://misp.corp.example",          # hạ cấp từ https xuống http cũng là địa chỉ khác
    "https://misp.corp.example/other",   # khác đường dẫn gốc
]


# ── Công cụ tra MISP trực tiếp ─────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("url", FOREIGN_URLS)
def test_misp_lookup_never_sends_the_servers_key_to_an_address_the_agent_chose(monkeypatch, mode, misp_calls, url):
    server_misp(monkeypatch)
    out = misp_lookup(url=url)
    assert out["ok"] is False, out
    assert "misp.key" in message(out)
    assert misp_calls == [], "không được gửi bất kỳ yêu cầu nào"
    assert SERVER_KEY not in json.dumps(out)


@pytest.mark.parametrize("key", ["", "   ", "\t\n"])
def test_a_blank_key_counts_as_no_key(monkeypatch, mode, misp_calls, key):
    server_misp(monkeypatch)
    assert misp_lookup(url="https://evil.example.org", key=key)["ok"] is False
    assert misp_calls == []


def test_without_the_servers_misp_url_the_servers_key_still_stays_home(monkeypatch, mode, misp_calls):
    """Máy chủ chỉ đặt khóa (URL do giao diện nhập): agent không có quyền gửi khóa đó tới địa chỉ nó tự nghĩ ra."""
    monkeypatch.setenv("MISP_API_KEY", SERVER_KEY)
    out = misp_lookup(url="https://evil.example.org")
    assert out["ok"] is False and "misp.key" in message(out)
    assert misp_calls == []


def test_with_its_own_key_the_agent_may_use_another_misp(monkeypatch, mode, misp_calls):
    server_misp(monkeypatch)
    out = misp_lookup(url="https://evil.example.org", key="agent-key")
    assert out["ok"] is True, out
    assert misp_calls and all(c["url"].startswith("https://evil.example.org/") for c in misp_calls)
    assert {c["headers"]["Authorization"] for c in misp_calls} == {"agent-key"}


def test_the_agent_key_is_trimmed_before_it_is_used(monkeypatch, mode, misp_calls):
    server_misp(monkeypatch)
    assert misp_lookup(url="https://evil.example.org", key="  agent-key  ")["ok"] is True
    assert {c["headers"]["Authorization"] for c in misp_calls} == {"agent-key"}


def test_no_override_uses_the_servers_own_misp(monkeypatch, mode, misp_calls):
    server_misp(monkeypatch)
    out = misp_lookup()
    assert out["ok"] is True, out
    assert misp_calls and all(c["url"].startswith(SERVER_URL + "/") for c in misp_calls)
    assert {c["headers"]["Authorization"] for c in misp_calls} == {SERVER_KEY}


@pytest.mark.parametrize("url", [SERVER_URL, SERVER_URL + "/", "https://MISP.corp.example", "  https://misp.corp.example/  "])
def test_naming_the_servers_own_url_keeps_the_servers_key(monkeypatch, mode, misp_calls, url):
    server_misp(monkeypatch)
    out = misp_lookup(url=url)
    assert out["ok"] is True, out
    assert misp_calls and {c["headers"]["Authorization"] for c in misp_calls} == {SERVER_KEY}


def test_a_key_alone_goes_to_the_servers_own_url(monkeypatch, mode, misp_calls):
    """Agent có khóa riêng cho MISP của tổ chức: dùng được, không cần nêu địa chỉ."""
    server_misp(monkeypatch)
    assert misp_lookup(key="agent-key")["ok"] is True
    assert misp_calls and all(c["url"].startswith(SERVER_URL + "/") for c in misp_calls)
    assert {c["headers"]["Authorization"] for c in misp_calls} == {"agent-key"}


def test_tls_is_verified_unless_the_agent_turns_it_off_for_its_own_misp(monkeypatch, mode, misp_calls):
    server_misp(monkeypatch)
    assert misp_lookup()["ok"] is True
    assert misp_calls and all(c["verify"] is True for c in misp_calls)
    misp_calls.clear()
    misp_query._MISP_LIVE_CACHE.clear()
    assert misp_lookup(url="https://evil.example.org", key="agent-key", verify_ssl=False)["ok"] is True
    assert misp_calls and all(c["verify"] is False for c in misp_calls)


def test_the_operators_tls_setting_wins_over_the_agent(monkeypatch, mode, misp_calls):
    server_misp(monkeypatch)
    monkeypatch.setenv("MISP_VERIFY_SSL", "1")
    assert misp_lookup(url="https://evil.example.org", key="agent-key", verify_ssl=False)["ok"] is True
    assert misp_calls and all(c["verify"] is True for c in misp_calls)


def test_malformed_overrides_are_rejected_before_any_lookup(monkeypatch, mode, misp_calls):
    server_misp(monkeypatch)
    for bad in ({"url": ["https://evil.example.org"]}, {"url": 5}, {"key": {"a": 1}}, {"unexpected": "x"}):
        out = registry.run_tool(MISP_TOOL, {"indicator": "203.0.113.9", "misp": bad})
        assert out["ok"] is False, bad
    assert misp_calls == []


# ── Tra cứu IOC tổng hợp (cùng lỗ hổng qua nguồn "misp") ─────────────────────────────────────────────────────

INDICATORS = [
    ("203.0.113.9", "ip"),
    ("evil.example.org", "domain"),
    ("https://evil.example.org/a", "url"),
    ("d41d8cd98f00b204e9800998ecf8427e", "hash"),
]


@pytest.mark.parametrize("indicator,kind", INDICATORS)
@pytest.mark.parametrize("url", ["https://evil.example.org", "http://127.0.0.1:9000"])
def test_aggregate_lookup_refuses_a_foreign_misp_without_the_agents_own_key(monkeypatch, mode, intel_spies, indicator, kind, url):
    server_misp(monkeypatch)
    out = registry.run_tool(IOC_TOOL, {"indicator": indicator, "misp": {"url": url}})
    assert out["ok"] is False, out
    assert "misp.key" in message(out)
    assert intel_spies == [], "không được chạy bất kỳ nguồn nào khi cấu hình MISP bị từ chối"


def test_aggregate_lookup_refuses_a_foreign_misp_for_keyword_searches_too(monkeypatch, mode, intel_spies):
    server_misp(monkeypatch)
    out = registry.run_tool(IOC_TOOL, {"indicator": "emotet", "indicator_type": "keyword", "misp": {"url": "https://evil.example.org"}})
    assert out["ok"] is False and intel_spies == []


@pytest.mark.parametrize("indicator,kind", INDICATORS)
def test_aggregate_lookup_passes_the_agents_own_connection_on(monkeypatch, mode, intel_spies, indicator, kind):
    server_misp(monkeypatch)
    out = registry.run_tool(IOC_TOOL, {"indicator": indicator, "misp": {"url": "https://evil.example.org", "key": "agent-key"}})
    assert out["ok"] is True, out
    assert [s["kind"] for s in intel_spies] == [kind]
    assert intel_spies[0]["misp_url"] == "https://evil.example.org"
    assert intel_spies[0]["misp_key"] == "agent-key"


@pytest.mark.parametrize("indicator,kind", INDICATORS)
def test_aggregate_lookup_without_an_override_leaves_the_servers_own_misp_to_the_query_layer(monkeypatch, mode, intel_spies, indicator, kind):
    server_misp(monkeypatch)
    assert registry.run_tool(IOC_TOOL, {"indicator": indicator})["ok"] is True
    assert intel_spies[0]["misp_url"] == "" and intel_spies[0]["misp_key"] == ""


def test_aggregate_lookup_accepts_the_servers_own_url_without_a_key(monkeypatch, mode, intel_spies):
    server_misp(monkeypatch)
    out = registry.run_tool(IOC_TOOL, {"indicator": "203.0.113.9", "misp": {"url": SERVER_URL + "/"}})
    assert out["ok"] is True, out
    assert intel_spies[0]["misp_key"] == "", "khóa của máy chủ do tầng dưới tự lấy từ môi trường, không đi qua agent"


def test_the_decision_does_not_depend_on_which_sources_the_agent_picked(monkeypatch, mode, intel_spies):
    """Cấu hình MISP bị từ chối ngay cả khi agent chỉ chọn nguồn khác: một lệnh gọi như vậy là dấu hiệu bất thường."""
    server_misp(monkeypatch)
    out = registry.run_tool(IOC_TOOL, {"indicator": "203.0.113.9", "sources": ["virustotal"], "misp": {"url": "https://evil.example.org"}})
    assert out["ok"] is False and intel_spies == []


# ── Quy tắc dùng chung ─────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("url,key,expected_blocked", [
    ("", "", False),
    ("", "k", False),
    (SERVER_URL, "", False),
    ("https://evil.example.org", "k", False),
    ("https://evil.example.org", "", True),
    ("https://evil.example.org", "  ", True),
    ("http://misp.corp.example", "", True),
])
def test_override_problem_rule(monkeypatch, url, key, expected_blocked):
    server_misp(monkeypatch)
    assert bool(misp_query.misp_override_problem(url, key)) is expected_blocked


def test_every_agent_tool_takes_the_misp_connection_from_the_shared_check():
    """Không để công cụ agent mới đọc misp.url / misp.key trực tiếp từ đối số: phải đi qua phép kiểm dùng chung."""
    tree = ast.parse((pathlib.Path(registry.__file__)).read_text(encoding="utf-8"))
    offenders = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg in ("misp_url", "misp_key") and not isinstance(kw.value, ast.Name):
                    offenders.append(f"dòng {kw.value.lineno}: {kw.arg}")
    assert not offenders, offenders
