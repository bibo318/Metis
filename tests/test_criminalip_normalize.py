"""Criminal IP: chuẩn hóa phản hồi API về một dạng ổn định cho giao diện và cho verdict.

Dữ liệu mẫu mô phỏng cấu trúc đã đối chiếu với mã nguồn tích hợp chính thức của Criminal IP
(CIP-NSE-Script, CIP-FDS, CriminalIP-Tenable-Import-Asset) và tài liệu ThreatQ.
"""
import pytest

import intel_query as iq

CIP_ENVS = ("CRIMINAL_IP_API_KEY", "CRIMINALIP_API_KEY", "MANTIS_CRIMINALIP_KEY")


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    for name in CIP_ENVS:
        monkeypatch.delenv(name, raising=False)
    iq._CIP_CACHE.clear()
    yield
    iq._CIP_CACHE.clear()


class _Resp:
    def __init__(self, status=200, payload=None):
        self.status_code = status
        self._payload = payload

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


def _route(monkeypatch, handler):
    """Thay requests.get; trả về danh sách (url, params, headers) đã gọi."""
    calls = []

    def fake_get(url, params=None, headers=None, timeout=None, **kwargs):
        calls.append((url, dict(params or {}), dict(headers or {})))
        return handler(url, params)

    monkeypatch.setattr(iq.requests, "get", fake_get)
    return calls


# --- mẫu theo /v1/ip/data?full=true: cờ nằm ở `tags`, điểm là số nguyên 1-5 ---------
IP_DATA = {
    "status": 200,
    "ip": "198.51.100.7",
    "tags": {"is_vpn": False, "is_cloud": False, "is_tor": True, "is_proxy": False, "is_hosting": True,
             "is_mobile": False, "is_darkweb": False, "is_scanner": True, "is_snort": False},
    "score": {"inbound": 4, "outbound": 2},
    "whois": {"count": 1, "data": [{"as_name": "EXAMPLE-AS", "as_no": 64500, "city": "Amsterdam",
                                    "org_name": "Example Hosting BV", "org_country_code": "nl"}]},
    "port": {"count": 3, "data": [
        {"app_name": "nginx", "app_version": "1.18", "open_port_no": 443, "protocol": "https", "socket": "tcp",
         "is_vulnerability": True, "confirmed_time": "2026-11-02 08:00:00"},
        {"app_name": "OpenSSH", "app_version": "8.9", "open_port_no": 22, "protocol": "ssh", "socket": "tcp",
         "is_vulnerability": False, "confirmed_time": "2026-11-01 10:00:00"},
        {"app_name": "x", "open_port_no": "oops", "socket": "tcp"},
    ]},
    "vulnerability": {"count": 2, "data": [
        {"cve_id": "CVE-2023-0001", "cvssv3_score": 9.8, "app_name": "nginx"},
        {"cve_id": "cve-2023-0001", "cvssv3_score": 9.8, "app_name": "nginx"},
    ]},
    "ids": {"count": 1, "data": [{"classification": "Attempted Information Leak"}]},
    "ip_category": {"count": 2, "data": [{"type": "malware"}, {"type": "Malware"}]},
}

# --- mẫu theo /v1/asset/ip/report?full=true: cờ nằm ở `issues`, điểm là nhãn chuỗi ---
IP_REPORT = {
    "status": 200,
    "ip": "203.0.113.50",
    "issues": {"is_vpn": True, "is_cloud": True, "is_proxy": False},
    "score": {"inbound": "Critical", "outbound": "Safe"},
    "whois": {"count": 1, "data": [{"as_name": "DOC-NET", "as_no": 64501, "city": [], "org_country_code": []}]},
    "port": {"count": 0, "data": []},
}


def test_level_accepts_numbers_and_labels():
    assert [iq._cip_level(n) for n in (1, 2, 3, 4, 5)] == ["Safe", "Low", "Moderate", "Dangerous", "Critical"]
    assert iq._cip_level(3.0) == "Moderate"
    assert iq._cip_level("4") == "Dangerous"
    assert iq._cip_level(" critical ") == "Critical"
    for junk in (0, 6, -1, 2.5, True, None, "", "high", [], {}):
        assert iq._cip_level(junk) == ""


def test_ip_data_shape_is_normalised():
    out = iq._cip_normalize_ip("198.51.100.7", IP_DATA)
    assert out["risk_level"] == "Dangerous"
    assert (out["risk_level_inbound"], out["risk_level_outbound"]) == ("Dangerous", "Low")
    assert (out["inbound_score"], out["outbound_score"]) == (4, 2)
    assert out["issues"] == ["Tor", "Scanner", "Hosting"]
    assert out["flags"]["is_tor"] is True and out["flags"]["is_vpn"] is False
    assert out["country"] == "NL" and out["city"] == "Amsterdam"
    assert out["organization"] == "Example Hosting BV"
    assert (out["as_name"], out["as_number"]) == ("EXAMPLE-AS", 64500)
    assert out["categories"] == ["malware"]
    assert out["ids_alerts"] == ["Attempted Information Leak"] and out["ids_count"] == 1
    # cổng sắp tăng dần, bỏ dòng có số cổng hỏng, giữ nguyên tổng do API báo
    assert [p["port"] for p in out["open_ports"]["items"]] == [22, 443]
    assert out["open_ports"]["count"] == 3
    assert out["open_ports"]["items"][1]["service"] == "nginx"
    assert out["open_ports"]["items"][1]["transport"] == "tcp"
    assert out["open_ports"]["items"][1]["vulnerable"] is True
    # CVE trùng nhau (khác hoa/thường) chỉ tính một lần
    assert out["vulnerability"]["count"] == 1
    assert out["vulnerability"]["items"] == [{"cve_id": "CVE-2023-0001", "cvss": 9.8, "service": "nginx"}]


def test_asset_report_shape_with_label_scores_and_empty_list_quirk():
    out = iq._cip_normalize_ip("203.0.113.50", IP_REPORT)
    assert out["risk_level"] == "Critical"
    assert (out["risk_level_inbound"], out["risk_level_outbound"]) == ("Critical", "Safe")
    assert out["issues"] == ["VPN", "Cloud"]
    # API đôi khi gửi [] thay cho chuỗi rỗng
    assert out["country"] == "" and out["city"] == ""
    assert out["as_number"] == 64501
    assert out["open_ports"] == {"count": 0, "items": []}


def test_outbound_only_risk_drives_headline():
    out = iq._cip_normalize_ip("203.0.113.9", {"score": {"inbound": 1, "outbound": 5}})
    assert out["risk_level"] == "Critical"
    assert out["risk_level_inbound"] == "Safe"


def test_no_score_means_no_level_not_zero():
    out = iq._cip_normalize_ip("203.0.113.9", {"status": 200, "ip": "203.0.113.9"})
    assert out["risk_level"] == ""
    assert out["inbound_score"] is None and out["outbound_score"] is None
    assert "risk_score" not in out


# --- truy vấn qua requests.get đã giả lập -------------------------------------------
def test_ip_query_sends_key_and_full_flag_and_caches(monkeypatch):
    calls = _route(monkeypatch, lambda url, params: _Resp(200, IP_DATA))
    first = iq.query_criminalip_ip("198.51.100.7", "my-key")
    second = iq.query_criminalip_ip("198.51.100.7", "my-key")
    assert first["risk_level"] == "Dangerous" and second is first
    assert first["found"] is True
    assert len(calls) == 1
    url, params, headers = calls[0]
    assert url == "https://api.criminalip.io/v1/ip/data"
    assert params == {"ip": "198.51.100.7", "full": "true"}
    assert headers == {"x-api-key": "my-key"}


def test_ip_query_falls_back_to_asset_report_on_404(monkeypatch):
    def handler(url, params):
        return _Resp(404) if url.endswith("/ip/data") else _Resp(200, IP_REPORT)

    calls = _route(monkeypatch, handler)
    out = iq.query_criminalip_ip("203.0.113.50", "k")
    assert out["risk_level"] == "Critical" and out["found"] is True
    assert [c[0].rsplit("/v1", 1)[1] for c in calls] == ["/ip/data", "/asset/ip/report"]


def test_ip_query_when_every_endpoint_is_missing(monkeypatch):
    _route(monkeypatch, lambda url, params: _Resp(404))
    out = iq.query_criminalip_ip("203.0.113.50", "k")
    assert "error" in out and "404" in out["error"]


@pytest.mark.parametrize("response, expected", [
    (_Resp(401), "Invalid API key"),
    (_Resp(403), "quota exceeded"),
    (_Resp(200, {"status": 401, "message": "invalid api key"}), "Invalid API key"),
    (_Resp(200, {"status": 400, "message": "limit exceeded"}), "quota exceeded"),
    (_Resp(200, {"status": 400, "message": "unable to call api at the same time"}), "simultaneous"),
    (_Resp(200, {"status": 400, "message": "Invalid IP Address."}), "invalid IP"),
    (_Resp(200, {"status": 500}), "API status 500"),
    (_Resp(200, ["not", "a", "dict"]), "unexpected response"),
    (_Resp(200, None), "not valid JSON"),
    (_Resp(503), "HTTP 503"),
])
def test_ip_query_error_mapping(monkeypatch, response, expected):
    _route(monkeypatch, lambda url, params: response)
    out = iq.query_criminalip_ip("203.0.113.9", "k")
    assert set(out) == {"error"}
    assert expected.lower() in out["error"].lower()


def test_key_specific_errors_are_not_cached(monkeypatch):
    """Khóa sai/hết hạn mức của người này không được làm hỏng kết quả của người khác."""
    state = {"good": False}

    def handler(url, params):
        return _Resp(200, IP_DATA) if state["good"] else _Resp(401)

    calls = _route(monkeypatch, handler)
    assert "error" in iq.query_criminalip_ip("198.51.100.7", "bad")
    state["good"] = True
    assert iq.query_criminalip_ip("198.51.100.7", "good")["risk_level"] == "Dangerous"
    assert len(calls) == 2


def test_network_failure_is_reported_without_url(monkeypatch):
    def boom(*args, **kwargs):
        raise ConnectionError("secret-host.internal refused")

    monkeypatch.setattr(iq.requests, "get", boom)
    out = iq.query_criminalip_ip("203.0.113.9", "k")
    assert out == {"error": "Criminal IP: request failed (ConnectionError)."}


def test_empty_report_is_cached_briefly(monkeypatch):
    _route(monkeypatch, lambda url, params: _Resp(200, {"status": 200, "ip": "203.0.113.9"}))
    out = iq.query_criminalip_ip("203.0.113.9", "k")
    assert out["risk_level"] == ""
    assert out["found"] is False  # báo cáo rỗng không được tính là "có kết quả" ở AI case
    _, _, ttl = iq._CIP_CACHE["cip:ip:203.0.113.9"]
    assert ttl == iq._CIP_TTL["miss"] < iq._CIP_TTL["hit"]


def test_missing_key_and_blank_target():
    assert "API key required" in iq.query_criminalip_ip("203.0.113.9", "")["error"]
    assert "IP address required" in iq.query_criminalip_ip("  ", "k")["error"]
    assert "API key required" in iq.query_criminalip_domain("example.com", "")["error"]


def test_server_key_is_used_when_request_has_none(monkeypatch):
    monkeypatch.setenv("CRIMINALIP_API_KEY", "server-key")
    calls = _route(monkeypatch, lambda url, params: _Resp(200, IP_DATA))
    assert iq.query_criminalip_ip("198.51.100.7", "")["risk_level"] == "Dangerous"
    assert calls[0][2] == {"x-api-key": "server-key"}


# --- domain: /v1/domain/reports ------------------------------------------------------
DOMAIN_REPORTS = {
    "status": 200,
    "message": "api success",
    "data": {"count": 3, "reports": [
        {"connected_ip_cnt": 2, "country_code": ["US", ""], "issue": ["phishing_record", ""], "jarm": "x",
         "reg_dtime": "2026-10-01 12:00:00", "scan_id": "old", "score": "Dangerous",
         "technologies": [{"logo_url": "u", "tech_name": "nginx"}], "title": "Login", "url": "http://bad.example/login"},
        {"connected_ip_cnt": 5, "country_code": ["us", "DE"], "issue": [], "jarm": "y",
         "reg_dtime": "2026-11-20 09:00:00", "scan_id": "new", "score": "Safe",
         "technologies": [], "title": "Home", "url": "http://bad.example/"},
        "garbage",
    ]},
}


def test_domain_reports_are_normalised(monkeypatch):
    calls = _route(monkeypatch, lambda url, params: _Resp(200, DOMAIN_REPORTS))
    out = iq.query_criminalip_domain("Bad.Example", "k")
    url, params, headers = calls[0]
    assert url == "https://api.criminalip.io/v1/domain/reports"
    assert params == {"query": "bad.example", "offset": 0}
    assert headers == {"x-api-key": "k"}
    assert out["domain"] == "bad.example"
    assert out["report_count"] == 3 and out["found"] is True
    # một lần quét sạch mới hơn không được che lần quét nguy hiểm trước đó
    assert out["risk_level"] == "Dangerous"
    assert [r["scan_id"] for r in out["reports"]] == ["new", "old"]
    assert out["issues"] == ["phishing_record"]
    assert out["countries"] == ["US", "DE"]
    assert out["technologies"] == ["nginx"]
    assert out["connected_ip_count"] == 5
    assert out["reports"][1]["risk_level"] == "Dangerous"


def test_domain_with_no_reports_is_a_miss_not_an_error(monkeypatch):
    _route(monkeypatch, lambda url, params: _Resp(200, {"status": 200, "message": "api success",
                                                         "data": {"count": 0, "reports": []}}))
    out = iq.query_criminalip_domain("fresh.example", "k")
    assert "error" not in out
    assert out["report_count"] == 0 and out["risk_level"] == "" and out["reports"] == []
    assert out["found"] is False
    _, _, ttl = iq._CIP_CACHE["cip:domain:fresh.example"]
    assert ttl == iq._CIP_TTL["miss"]


def test_cache_is_bounded(monkeypatch):
    monkeypatch.setattr(iq, "_CIP_CACHE_MAX", 3)
    for i in range(10):
        iq._cip_cache_set(f"k{i}", i, 600)
        assert len(iq._CIP_CACHE) <= 3
    iq._cip_cache_set("never", 1, 0)
    assert "never" not in iq._CIP_CACHE
