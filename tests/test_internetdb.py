"""Shodan InternetDB: nguồn phơi bày dịch vụ (cổng mở, phần mềm, thẻ, CVE) không cần khóa cho tra cứu IP.

Dạng JSON dưới đây lấy từ câu trả lời thật của internetdb.shodan.io (đã rút gọn danh sách CVE): HTTP 404 {"detail": "No information available"} khi
không có thông tin; `cpes` có chuỗi mã hóa phần trăm ("joomla%21"); `vulns` suy ra từ phiên bản phần mềm và có thể có số CVE tới 6 chữ số; một IP riêng
(10.0.0.1) vẫn nhận được dữ liệu của MỘT máy khác trên Internet nên mã không bao giờ gửi địa chỉ không công khai đi.
"""
import pytest

import intel_query as iq

GOOGLE_DNS = {"cpes": [], "hostnames": ["dns.google", "stg.c360.cepheid.com"], "ip": "8.8.8.8", "ports": [53, 443], "tags": ["pqc"], "vulns": []}
CLOUDFLARE_V6 = {"cpes": ["cpe:/a:cloudflare:cloudflare"], "hostnames": ["one.one.one.one", "ping.icomera.com"], "ip": "2606:4700:4700::1111",
                 "ports": [53, 80, 443, 2082, 2083, 2086, 2087, 8080, 8443, 8880], "tags": ["pqc", "cdn"], "vulns": []}
MAIL_SERVER = {
    "cpes": ["cpe:/a:joomla:joomla", "cpe:/a:joomla:joomla%21", "cpe:/a:f5:nginx:1.30.6", "cpe:/a:exim:exim:4.100.1", "cpe:/a:openbsd:openssh:8.0",
             "cpe:/a:php:php:8.4.27"],
    "hostnames": ["ispconfigws.worldskate.org", "www.ceramicheborghi.it", "ceramicheborghi.it"],
    "ip": "178.32.243.162", "ports": [465, 21, 22, 25, 80, 110, 143, 443], "tags": ["starttls", "self-signed"],
    "vulns": ["CVE-2026-106552", "CVE-2025-32728", "CVE-2007-3205", "CVE-2021-41617", "CVE-2023-48795", "CVE-2020-14145"],
}
PRIVATE_ANSWER = {"cpes": [], "hostnames": [], "ip": "10.0.0.1", "ports": [161, 500, 1701, 4500], "tags": ["vpn"], "vulns": []}
NOT_FOUND = {"detail": "No information available"}


class Resp:
    def __init__(self, status=200, payload=None, bad_json=False):
        self.status_code = status
        self._payload = payload
        self._bad_json = bad_json

    def json(self):
        if self._bad_json:
            raise ValueError("not json")
        return self._payload


@pytest.fixture(autouse=True)
def clean_cache():
    iq.B3_CACHE.clear()
    yield
    iq.B3_CACHE.clear()


@pytest.fixture(autouse=True)
def empty_vulnerability_data(monkeypatch):
    """Mặc định chưa nạp KEV/EPSS: mỗi bài tự đặt dữ liệu khi cần, không phụ thuộc vào tệp pocindex của máy chạy test."""
    import pocindex_mod
    monkeypatch.setitem(pocindex_mod.state, "kev", {})
    monkeypatch.setitem(pocindex_mod.state, "epss", {})


@pytest.fixture
def http(monkeypatch):
    """Ghi lại mọi yêu cầu HTTP; mỗi bài đặt `http.reply` (một Resp hoặc một hàm trả Resp/ném lỗi)."""
    state = {"calls": [], "reply": Resp(200, GOOGLE_DNS)}

    def fake_get(url, **kwargs):
        state["calls"].append({"url": url, **kwargs})
        reply = state["reply"]
        if isinstance(reply, Exception):
            raise reply
        return reply

    monkeypatch.setattr(iq.requests, "get", fake_get)

    class Handle:
        calls = state["calls"]

        @property
        def reply(self):
            return state["reply"]

        @reply.setter
        def reply(self, value):
            state["reply"] = value

    return Handle()


# ── Chuẩn hóa kết quả ───────────────────────────────────────────────────────────────────────────────────────

def test_a_host_is_normalized(http):
    out = iq.query_internetdb_ip("8.8.8.8")
    assert out["found"] is True and out["source"] == "Shodan InternetDB" and out["ip"] == "8.8.8.8"
    assert out["ports"] == [53, 443] and out["ports_total"] == 2
    assert out["tags"] == ["pqc"] and out["cpes"] == [] and out["vulns"] == [] and out["vulns_total"] == 0
    assert out["hostnames"] == ["dns.google", "stg.c360.cepheid.com"]     # nguyên văn: có cả tên miền không liên quan, giao diện mới là nơi cảnh báo
    assert out["service_url"] == "https://internetdb.shodan.io/" and out["host_url"] == "https://www.shodan.io/host/8.8.8.8"
    assert http.calls[0]["url"] == "https://internetdb.shodan.io/8.8.8.8"
    assert http.calls[0]["timeout"] == 15 and http.calls[0]["headers"]["User-Agent"].startswith("Metis-")


def test_an_ipv6_address_is_looked_up_as_written_in_canonical_form(http):
    http.reply = Resp(200, CLOUDFLARE_V6)
    out = iq.query_internetdb_ip("2606:4700:4700:0:0:0:0:1111")
    assert http.calls[0]["url"] == "https://internetdb.shodan.io/2606:4700:4700::1111"
    assert out["found"] is True and out["tags"] == ["cdn", "pqc"] and out["ports_total"] == 10
    assert out["host_url"] == "https://www.shodan.io/host/2606:4700:4700::1111"


def test_ports_and_tags_come_back_sorted_whatever_order_shodan_used(http):
    http.reply = Resp(200, MAIL_SERVER)
    out = iq.query_internetdb_ip("178.32.243.162")
    assert out["ports"] == [21, 22, 25, 80, 110, 143, 443, 465]
    assert out["tags"] == ["self-signed", "starttls"]


def test_percent_encoded_cpes_are_decoded_and_near_duplicates_dropped(http):
    http.reply = Resp(200, MAIL_SERVER)
    cpes = iq.query_internetdb_ip("178.32.243.162")["cpes"]
    assert {"part": "a", "vendor": "f5", "product": "nginx", "version": "1.30.6"} in cpes
    assert {"part": "a", "vendor": "openbsd", "product": "openssh", "version": "8.0"} in cpes
    assert sum(1 for c in cpes if c["vendor"] == "joomla") == 1, "joomla và joomla%21 là cùng một sản phẩm"
    assert len(cpes) == 5


def test_a_cpe_without_a_version_or_with_an_encoded_colon_still_parses():
    rows = iq._internetdb_cpes(["cpe:/o:linux:linux_kernel", "cpe:/a:vendor:prod:1%3A2.3"])
    assert rows[0] == {"part": "o", "vendor": "linux", "product": "linux_kernel", "version": ""}
    assert rows[1]["version"] == "1:2.3"          # giải mã SAU khi tách trường, nên dấu hai chấm mã hóa không làm lệch cột


def test_control_characters_and_overlong_text_in_a_cpe_are_cleaned():
    rows = iq._internetdb_cpes(["cpe:/a:ven%00dor:pro%0Ad%1Bduct:1.0%0D%0A%09x", f"cpe:/a:{'v' * 200}:{'p' * 200}:{'1' * 200}"])
    assert rows[0] == {"part": "a", "vendor": "ven dor", "product": "pro d duct", "version": "1.0 x"}
    assert (len(rows[1]["vendor"]), len(rows[1]["product"]), len(rows[1]["version"])) == (60, 60, 40)


def test_cve_numbers_of_any_realistic_length_are_kept_and_junk_is_dropped():
    out = iq._internetdb_vulns(["CVE-2026-106552", "!CVE-2017-15906", "cve-2020-1234", "CVE-2020-1234", "CVE-1-2", "CVE-2020-12", "junk", 5, None, "CVE-2020-1234; DROP"])
    assert out == ["CVE-2026-106552", "CVE-2017-15906", "CVE-2020-1234"]


def test_hostile_or_odd_fields_never_break_the_result(http):
    http.reply = Resp(200, {"ports": ["443", 80, 80, -1, 0, 70000, True, 1.5, "x", None], "cpes": [5, None, "junk", "cpe:/a::"],
                            "hostnames": ["Dns.Google.", "bad host", "a/b", "<script>", "x" * 300], "tags": ["VPN", "bad tag", 7, "x" * 80, "tor", "tor"],
                            "vulns": 7, "extra": {"anything": 1}})
    out = iq.query_internetdb_ip("8.8.8.8")
    assert out["found"] is True
    assert out["ports"] == [80, 443]
    assert out["cpes"] == [] and out["hostnames"] == ["dns.google"] and out["tags"] == ["tor", "vpn"] and out["vulns"] == []


@pytest.mark.parametrize("field", ["ports", "cpes", "hostnames", "tags", "vulns"])
@pytest.mark.parametrize("value", [None, "text", 5, {"a": 1}])
def test_a_field_of_the_wrong_type_is_treated_as_empty(http, field, value):
    http.reply = Resp(200, {**GOOGLE_DNS, field: value})
    out = iq.query_internetdb_ip("8.8.8.8")
    assert out["found"] is True and out[field] == []


def test_long_lists_are_bounded_but_the_totals_stay_honest(http):
    http.reply = Resp(200, {"ports": list(range(1, 501)), "cpes": [f"cpe:/a:v{i}:p{i}:1" for i in range(100)],
                            "hostnames": [f"h{i}.example.com" for i in range(100)], "tags": [f"tag{i}" for i in range(50)],
                            "vulns": [f"CVE-2020-{1000 + i}" for i in range(400)]})
    out = iq.query_internetdb_ip("8.8.8.8")
    assert len(out["ports"]) == 200 and out["ports_total"] == 500
    assert len(out["cpes"]) == 60 and out["cpes_total"] == 100
    assert len(out["hostnames"]) == 50 and out["hostnames_total"] == 100
    assert len(out["tags"]) == 30
    assert len(out["vulns"]) == 300 and out["vulns_total"] == 400


# ── Không có thông tin, địa chỉ không công khai, giá trị sai ─────────────────────────────────────────────────

def test_no_information_is_found_false_and_says_it_is_not_a_verdict(http):
    http.reply = Resp(404, NOT_FOUND)
    out = iq.query_internetdb_ip("93.184.216.34")
    assert out["found"] is False and "skipped" not in out
    assert "does not make it safe" in out["message"]
    assert out["ip"] == "93.184.216.34" and out["service_url"] == "https://internetdb.shodan.io/"


@pytest.mark.parametrize("value", ["10.0.0.1", "192.168.1.5", "172.16.0.9", "127.0.0.1", "169.254.1.1", "100.64.0.1", "224.0.0.1", "0.0.0.0", "240.0.0.1",
                                   "::1", "fe80::1", "fc00::1", "ff02::1", "::"])
def test_private_loopback_and_reserved_addresses_are_never_sent(http, value):
    http.reply = Resp(200, PRIVATE_ANSWER)          # dù Shodan có trả dữ liệu của một máy khác cho địa chỉ này, mã không được hỏi
    out = iq.query_internetdb_ip(value)
    assert out["found"] is False and out["skipped"] is True and "never sent" in out["message"]
    assert http.calls == []


@pytest.mark.parametrize("value", ["", "   ", "notanip", "a.b.c.d", "999.1.1.1", "1.1.1", None, 12345])
def test_invalid_values_never_reach_the_network(http, value):
    out = iq.query_internetdb_ip(value)
    assert out == {"error": "Shodan InternetDB: a valid IP address is required."}
    assert http.calls == []


@pytest.mark.parametrize("value,expected", [
    ("1.1.1.1/../../x", "1.1.1.1"), ("http://1.1.1.1:8080/path?x=1#y", "1.1.1.1"), (" 8.8.8.8 ", "8.8.8.8"),
    ("[2606:4700:4700::1111]", "2606:4700:4700::1111"), ("8.8.8.8@evil.example", "evil.example"),
])
def test_the_request_url_only_ever_contains_the_normalized_address(http, value, expected):
    iq.query_internetdb_ip(value)
    urls = [c["url"] for c in http.calls]
    assert urls in ([f"https://internetdb.shodan.io/{expected}"], []), urls          # [] khi giá trị không phải IP sau khi chuẩn hóa
    assert all(u.count("/") == 3 for u in urls), "không có đường dẫn nào ngoài địa chỉ IP"


# ── Lỗi: rõ ràng, không lộ URL, không lưu đệm ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize("status,needle", [(400, "invalid request"), (403, "access denied"), (429, "rate limited"), (500, "provider error"), (503, "provider error")])
def test_http_errors_become_clear_error_dicts(http, status, needle):
    http.reply = Resp(status, {"detail": "x"})
    out = iq.query_internetdb_ip("8.8.8.8")
    assert needle in out["error"] and out["error"].startswith("Shodan InternetDB")
    assert out.get("rate_limited") is (True if status == 429 else None)


def test_errors_are_not_cached_so_a_retry_asks_again(http):
    http.reply = Resp(503)
    assert "error" in iq.query_internetdb_ip("8.8.8.8")
    http.reply = Resp(200, GOOGLE_DNS)
    assert iq.query_internetdb_ip("8.8.8.8")["found"] is True
    assert len(http.calls) == 2


def test_timeouts_and_network_failures_are_errors_without_the_url(http):
    http.reply = iq.requests.exceptions.Timeout("slow")
    assert iq.query_internetdb_ip("8.8.8.8") == {"error": "Shodan InternetDB: timed out"}
    http.reply = iq.requests.exceptions.ConnectionError("https://internetdb.shodan.io/8.8.4.4 refused")
    assert iq.query_internetdb_ip("8.8.4.4") == {"error": "Shodan InternetDB: request failed (ConnectionError)"}


@pytest.mark.parametrize("reply", [Resp(200, bad_json=True), Resp(200, ["a list"]), Resp(200, "a string"), Resp(200, None)])
def test_malformed_answers_are_errors(http, reply):
    http.reply = reply
    assert "error" in iq.query_internetdb_ip("8.8.8.8")


# ── Bộ nhớ đệm ──────────────────────────────────────────────────────────────────────────────────────────────

def test_hits_and_misses_are_cached(http):
    first = iq.query_internetdb_ip("8.8.8.8")
    second = iq.query_internetdb_ip(" 8.8.8.8 ")
    assert first == second and len(http.calls) == 1
    http.reply = Resp(404, NOT_FOUND)
    iq.query_internetdb_ip("93.184.216.34")
    iq.query_internetdb_ip("93.184.216.34")
    assert len(http.calls) == 2


def test_a_miss_is_remembered_for_less_time_than_a_hit(monkeypatch, http):
    clock = {"now": 1_000_000.0}
    monkeypatch.setattr(iq.time, "time", lambda: clock["now"])
    http.reply = Resp(404, NOT_FOUND)
    iq.query_internetdb_ip("93.184.216.34")
    clock["now"] += iq.B3_TTL["miss"] + 1
    iq.query_internetdb_ip("93.184.216.34")                    # hết hạn: hỏi lại
    assert len(http.calls) == 2


def test_a_hit_is_kept_for_a_day_and_asked_again_after_that(monkeypatch, http):
    clock = {"now": 1_000_000.0}
    monkeypatch.setattr(iq.time, "time", lambda: clock["now"])
    iq.query_internetdb_ip("8.8.8.8")
    clock["now"] += iq.B3_TTL["short"] + 1                      # quá một giờ vẫn còn trong bộ nhớ đệm
    iq.query_internetdb_ip("8.8.8.8")
    assert len(http.calls) == 1
    clock["now"] += iq.B3_TTL["long"]                           # quá hạn một ngày: hỏi lại (Shodan chỉ cập nhật mỗi tuần một lần)
    iq.query_internetdb_ip("8.8.8.8")
    assert len(http.calls) == 2
    assert iq.B3_TTL["long"] == 86400 and iq.B3_TTL["miss"] == 1800    # docs/ioc-lookup.md nói "một ngày" và "30 phút"


# ── Đối chiếu CVE với KEV và EPSS cục bộ ───────────────────────────────────────────────────────────────────

def _vuln_data(monkeypatch, kev, epss):
    import pocindex_mod
    monkeypatch.setitem(pocindex_mod.state, "kev", kev)
    monkeypatch.setitem(pocindex_mod.state, "epss", epss)


def test_vulns_are_ranked_kev_first_then_epss_then_newest_and_unscored_last(monkeypatch):
    _vuln_data(monkeypatch,
               {"CVE-2019-0001": {"known_ransomware_campaign_use": "Known"}, "CVE-2020-0002": {"known_ransomware_campaign_use": ""}},
               {"CVE-2019-0001": [0.01, 0.5], "CVE-2020-0002": [0.9, 0.99], "CVE-2024-6387": [0.99506, 0.99],
                "CVE-2023-0001": [0.5, 0.9], "CVE-2022-0001": [0.5, 0.9]})
    rows, kev_count, loaded = iq._internetdb_rank_vulns(["CVE-2023-0001", "CVE-2024-6387", "CVE-2019-0001", "CVE-2020-0002", "CVE-2022-0001", "CVE-2025-9999"])
    assert [r["id"] for r in rows] == ["CVE-2020-0002", "CVE-2019-0001", "CVE-2024-6387", "CVE-2023-0001", "CVE-2022-0001", "CVE-2025-9999"]
    assert kev_count == 2 and loaded is True
    by_id = {r["id"]: r for r in rows}
    assert by_id["CVE-2019-0001"]["ransomware"] is True and by_id["CVE-2020-0002"]["ransomware"] is False
    assert by_id["CVE-2025-9999"] == {"id": "CVE-2025-9999", "kev": False, "ransomware": False, "epss": None}
    assert by_id["CVE-2024-6387"]["epss"] == 0.99506 and by_id["CVE-2024-6387"]["kev"] is False


def test_without_the_kev_catalog_the_card_can_say_it_was_not_checked(monkeypatch):
    _vuln_data(monkeypatch, {}, {"CVE-2024-6387": [0.99506, 0.99]})
    rows, kev_count, loaded = iq._internetdb_rank_vulns(["CVE-2023-0001", "CVE-2024-6387"])
    assert loaded is False and kev_count == 0 and rows[0]["id"] == "CVE-2024-6387"


@pytest.mark.parametrize("pair", [None, [], ["x"], [True], [1.5, 0.2], [-0.1, 0.2], "0.5", 0.5, {"a": 1}])
def test_unreadable_epss_values_become_none(monkeypatch, pair):
    _vuln_data(monkeypatch, {}, {"CVE-2024-0001": pair})
    rows, _, _ = iq._internetdb_rank_vulns(["CVE-2024-0001"])
    assert rows[0]["epss"] is None


def test_a_broken_vulnerability_module_does_not_break_the_lookup(monkeypatch, http):
    import pocindex_mod
    monkeypatch.setattr(pocindex_mod, "state", None)             # state.get(...) sẽ ném AttributeError
    http.reply = Resp(200, MAIL_SERVER)
    out = iq.query_internetdb_ip("178.32.243.162")
    assert out["found"] is True and out["vulns_total"] == 6 and out["kev_catalog_loaded"] is False
    assert all(r["kev"] is False and r["epss"] is None for r in out["vulns"])


def test_the_lookup_returns_ranked_vulns_with_kev_counts(monkeypatch, http):
    # Bản ghi KEV rỗng vẫn tính là thuộc danh mục; CVE không có điểm EPSS xếp theo độ mới.
    _vuln_data(monkeypatch, {"CVE-2007-3205": {}}, {"CVE-2023-48795": [0.93547, 0.99], "CVE-2020-14145": [0.2, 0.8]})
    http.reply = Resp(200, MAIL_SERVER)
    out = iq.query_internetdb_ip("178.32.243.162")
    assert out["vulns_total"] == 6 and out["kev_count"] == 1 and out["kev_catalog_loaded"] is True
    assert [v["id"] for v in out["vulns"]] == ["CVE-2007-3205", "CVE-2023-48795", "CVE-2020-14145", "CVE-2026-106552", "CVE-2025-32728", "CVE-2021-41617"]
    assert out["vulns"][0]["kev"] is True and out["vulns"][1]["kev"] is False


def test_kev_flags_are_applied_at_read_time_not_frozen_in_the_cache(monkeypatch, http):
    http.reply = Resp(200, MAIL_SERVER)
    before = iq.query_internetdb_ip("178.32.243.162")
    assert before["kev_count"] == 0 and before["kev_catalog_loaded"] is False
    _vuln_data(monkeypatch, {"CVE-2021-41617": {"known_ransomware_campaign_use": "Known"}}, {})
    after = iq.query_internetdb_ip("178.32.243.162")
    assert len(http.calls) == 1, "lần hai phải lấy từ bộ nhớ đệm"
    assert after["kev_count"] == 1 and after["vulns"][0]["id"] == "CVE-2021-41617" and after["vulns"][0]["ransomware"] is True
    stored = iq.B3_CACHE["internetdb:178.32.243.162"][0]
    assert all(isinstance(v, str) for v in stored["vulns"]), "bản trong bộ nhớ đệm không được bị ghi đè bằng bản đã đối chiếu"


# ── Nối vào luồng tra cứu chính ─────────────────────────────────────────────────────────────────────────────

def _fake(label):
    def inner(*args, **kwargs):
        return {"source": label, "args": list(args)}
    return inner


def test_ip_lookup_runs_internetdb(monkeypatch):
    monkeypatch.setattr(iq, "query_internetdb_ip", _fake("Shodan InternetDB"))
    res = iq.do_ip_intel("8.8.8.8", sources=["internetdb"])
    assert res["internetdb"]["args"] == ["8.8.8.8"]
    assert res["sources_queried"] == ["internetdb"]


def test_internetdb_is_only_asked_when_selected(monkeypatch):
    monkeypatch.setattr(iq, "query_internetdb_ip", _fake("Shodan InternetDB"))
    monkeypatch.setattr(iq, "query_feodotracker_ip", _fake("Feodo Tracker"))
    res = iq.do_ip_intel("8.8.8.8", sources=["feodotracker"])
    assert "internetdb" not in res and "feodotracker" in res


def test_internetdb_is_registered_as_a_keyless_ip_only_source():
    meta = iq.SOURCE_CAPABILITIES["internetdb"]
    assert meta["label"] == "Shodan InternetDB" and meta["key"] is None and meta["passive_only"] is True
    assert meta["requires_api_key"] is False and meta["ip"] is True
    assert not any(meta[t] for t in ("hash", "domain", "url", "keyword", "infra"))
    assert "internetdb" in iq.ALLOWED_SOURCES["ip"]
    for kind in ("hash", "domain", "url", "keyword", "infra"):
        assert "internetdb" not in iq.ALLOWED_SOURCES[kind]


def test_the_source_metadata_endpoint_lists_it(client):
    sources = client.get("/api/meta/sources").json()
    flat = sources if isinstance(sources, list) else [s for group in sources.values() for s in (group if isinstance(group, list) else [])]
    entry = next((s for s in flat if isinstance(s, dict) and s.get("id") == "internetdb"), None)
    assert entry is not None, "nguồn mới phải có trong /api/meta/sources để giao diện hiện ô chọn"
    assert entry["label"] == "Shodan InternetDB"


def test_the_main_ip_route_returns_the_normalized_card_data(client, http):
    http.reply = Resp(200, MAIL_SERVER)
    answer = client.post("/api/query/ip", json={"indicator": "178.32.243.162", "sources": ["internetdb"]})
    assert answer.status_code == 200, answer.text
    card = answer.json()["internetdb"]
    assert card["found"] is True and card["ports_total"] == 8 and card["vulns_total"] == 6
    assert answer.json()["sources_queried"] == ["internetdb"]


def test_the_main_ip_route_never_sends_a_private_address(client, http):
    answer = client.post("/api/query/ip", json={"indicator": "10.0.0.1", "sources": ["internetdb"]})
    assert answer.status_code == 200, answer.text
    assert answer.json()["internetdb"]["skipped"] is True
    assert http.calls == []
