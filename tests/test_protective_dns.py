"""Protective DNS: tên miền có bị bộ giải DNS lọc mã độc của Cloudflare (security.cloudflare-dns.com, tức 1.1.1.2) chặn không. Không cần khóa.

Dạng dữ liệu lấy từ câu trả lời thật (xem chú thích đầu khối nguồn trong intel_query.py): với tên miền thử nghiệm công khai của Cloudflare
(malware.testcategory.com) bộ giải có lọc trả Status 0, một địa chỉ 0.0.0.0 và Comment ["EDE(16): Censored"], còn bộ giải không lọc trả hai địa chỉ thật;
tên miền bình thường (example.com) cho kết quả giống hệt ở cả hai. Các bài dưới đây dựng hai bộ giải giả (`Resolver`) trả đúng những dạng đó nên không gọi mạng.
"""
import json

import pytest
import requests

import intel_query as iq

SOURCE = "Protective DNS"
A, CNAME, AAAA = 1, 5, 28
NO_ANSWER = {"resolver": "Cloudflare", "status": 0, "answers": [], "comment": [], "ad": False}
CF_TEST_DOMAIN = "malware.testcategory.com"
REAL_A, REAL_B = "104.18.4.35", "104.18.5.35"


def reply(*addresses, status=0, comment=(), resolver="Cloudflare", qtype=A):
    """Một câu trả lời `_doh_query` đã chuẩn hóa (giống hệt dạng nó trả ra)."""
    return {"resolver": resolver, "status": status, "answers": [{"type": qtype, "ttl": 60, "data": a} for a in addresses], "comment": list(comment), "ad": False}


def blocked_reply(*, comment=("EDE(16): Censored",), data="0.0.0.0"):
    return reply(data, comment=comment, resolver="Cloudflare Security")


class Resolver:
    """Hai bộ giải giả: có lọc (`endpoints` là PROTECTIVE_DNS_ENDPOINTS) và không lọc (PROTECTIVE_DNS_PLAIN_ENDPOINTS); chưa khai báo thì là NODATA."""

    def __init__(self):
        self.filtered = {}
        self.plain = {}
        self.calls = []

    def query(self, name, qtype, **kwargs):
        endpoints = kwargs.get("endpoints")
        self.calls.append((name, qtype, endpoints, kwargs))
        table = self.filtered if endpoints == iq.PROTECTIVE_DNS_ENDPOINTS else self.plain
        answer = table.get(name, NO_ANSWER)
        if isinstance(answer, Exception):
            raise answer
        return answer

    def both(self, name, filtered, plain):
        self.filtered[name] = filtered
        self.plain[name] = plain
        return self

    @property
    def lanes(self):
        """(bộ giải có lọc hỏi bao nhiêu lần, bộ giải không lọc hỏi bao nhiêu lần)."""
        return (sum(1 for c in self.calls if c[2] == iq.PROTECTIVE_DNS_ENDPOINTS), sum(1 for c in self.calls if c[2] == iq.PROTECTIVE_DNS_PLAIN_ENDPOINTS))


@pytest.fixture(autouse=True)
def clean_cache():
    iq.B3_CACHE.clear()
    yield
    iq.B3_CACHE.clear()


@pytest.fixture
def resolver(monkeypatch):
    r = Resolver()
    monkeypatch.setattr(iq, "_doh_query", r.query)
    return r


# ── Kết luận "bị chặn" ──────────────────────────────────────────────────────────────────────────────────────

def test_the_cloudflare_test_domain_is_blocked_with_the_extended_dns_error_as_basis(resolver):
    resolver.both(CF_TEST_DOMAIN, blocked_reply(), reply(REAL_B, REAL_A))
    out = iq.query_protective_dns(CF_TEST_DOMAIN)
    assert out["source"] == SOURCE and out["domain"] == CF_TEST_DOMAIN
    assert out["found"] is True and out["blocked"] is True and out["verdict"] == "blocked"
    assert out["basis"] == "extended_dns_error" and out["resolver_note"] == "EDE(16): Censored"
    assert out["status"] == "NOERROR" and out["answers"] == ["0.0.0.0"] and out["resolver"] == iq.PROTECTIVE_DNS_RESOLVER
    assert out["unfiltered"] == {"resolver": "Cloudflare", "state": "resolves", "addresses": [REAL_A, REAL_B]}, "địa chỉ thật của bộ giải không lọc, đã sắp xếp"
    assert "0.0.0.0" in out["message"] and "EDE(16): Censored" in out["message"]
    assert "error" not in out and "skipped" not in out
    json.dumps(out)


def test_a_null_address_is_blocked_when_the_unfiltered_resolver_returns_real_addresses(resolver):
    # Không có Extended DNS Error (ví dụ bộ giải đổi cách báo) nhưng hai bộ giải bất đồng: lọc ra 0.0.0.0, không lọc ra địa chỉ thật.
    resolver.both("bad.example.net", reply("0.0.0.0", resolver="Cloudflare Security"), reply("203.0.113.9"))
    out = iq.query_protective_dns("bad.example.net")
    assert out["verdict"] == "blocked" and out["found"] is True and out["blocked"] is True
    assert out["basis"] == "null_address" and out["resolver_note"] == ""
    assert "unfiltered resolver returns real addresses" in out["message"]


def test_the_block_marker_alone_is_enough_when_the_unfiltered_resolver_is_down(resolver):
    resolver.both("bad.example.net", blocked_reply(), {"error": "Cloudflare timed out; Google HTTP 500"})
    out = iq.query_protective_dns("bad.example.net")
    assert out["verdict"] == "blocked" and out["basis"] == "extended_dns_error"
    assert out["unfiltered"] == {"resolver": "", "state": "unavailable", "addresses": []}
    # thiếu một nửa bằng chứng nên chỉ giữ ngắn hạn thay vì mười phút
    (value, _, ttl), = iq.B3_CACHE.values()
    assert ttl == iq.B3_TTL["transient"] and value is out


@pytest.mark.parametrize("comment", [
    ["EDE(15): Blocked"], ["EDE(16): Censored"], ["EDE(17): Filtered"], ["blocked"], ["Censored by policy"], ["x", "EDE(16): Censored"],
    ["EDE(15)"], ["EDE(16)"], ["EDE(17)"],  # chỉ nhãn số, không kèm chữ: dạng chữ không cứu được
])
def test_every_block_marker_form_counts(resolver, comment):
    resolver.both("bad.example.net", blocked_reply(comment=comment), {"error": "down"})
    out = iq.query_protective_dns("bad.example.net")
    assert out["verdict"] == "blocked" and out["basis"] == "extended_dns_error", comment
    assert out["resolver_note"] == " ".join(comment)


@pytest.mark.parametrize("comment", [
    [], ["EDE(18): Prohibited"], ["EDE(0): Other Error"], ["EDE(160)"], ["EDE(15"], ["unblocked"], ["unfiltered"], ["uncensored"], ["EDE(1x): Other"],
])
def test_other_comments_are_not_a_block_marker(resolver, comment):
    # Chỉ 0.0.0.0 mà không có dấu hiệu nào và không có xác nhận từ bộ giải không lọc: chưa đủ để kết tội.
    resolver.both("parked.example.net", blocked_reply(comment=comment), {"error": "down"})
    out = iq.query_protective_dns("parked.example.net")
    assert out["verdict"] == "inconclusive" and out["found"] is False and out["blocked"] is False, comment
    assert out["basis"] == "" and out["resolver_note"] == ""


def test_the_note_is_bounded(resolver):
    resolver.both("bad.example.net", blocked_reply(comment=["EDE(16): " + "x" * 500]), {"error": "down"})
    out = iq.query_protective_dns("bad.example.net")
    assert out["verdict"] == "blocked" and len(out["resolver_note"]) <= 200 and len(out["message"]) < 600


# ── Kết luận "không chắc" và "không bị chặn" ────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("plain", [
    reply("0.0.0.0"), NO_ANSWER, reply(status=3), {"error": "Cloudflare timed out"}, reply("0.0.0.0", "0.0.0.0"),
])
def test_a_lone_null_address_without_any_other_sign_is_inconclusive(resolver, plain):
    # Chủ tên miền cũng hay tự đặt 0.0.0.0 để đỗ tên: chỉ 0.0.0.0 không phải bằng chứng bị chặn.
    resolver.both("parked.example.net", reply("0.0.0.0", resolver="Cloudflare Security"), plain)
    out = iq.query_protective_dns("parked.example.net")
    assert out["verdict"] == "inconclusive" and out["found"] is False and out["blocked"] is False
    assert out["basis"] == "" and out["resolver_note"] == "" and out["answers"] == ["0.0.0.0"]
    assert "parked or sinkholed" in out["message"]


def test_the_unfiltered_state_distinguishes_what_the_plain_resolver_said(resolver):
    states = {}
    for name, plain in {"a.example.net": reply(REAL_A), "b.example.net": reply(status=3), "c.example.net": NO_ANSWER,
                        "d.example.net": reply("0.0.0.0"), "e.example.net": {"error": "x"}}.items():
        resolver.both(name, reply(REAL_B), plain)
        states[name] = iq.query_protective_dns(name)["unfiltered"]["state"]
    assert states == {"a.example.net": "resolves", "b.example.net": "nxdomain", "c.example.net": "no_address", "d.example.net": "null_address", "e.example.net": "unavailable"}


def test_a_normal_domain_is_not_blocked(resolver):
    resolver.both("example.com", reply("93.184.216.34", "8.8.8.8"), reply("8.8.8.8", "93.184.216.34"))
    out = iq.query_protective_dns("example.com")
    assert out["found"] is False and out["blocked"] is False and out["verdict"] == "not_blocked"
    assert out["basis"] == "" and out["resolver_note"] == "" and out["status"] == "NOERROR"
    assert out["answers"] == ["8.8.8.8", "93.184.216.34"], "đã loại trùng và sắp xếp theo số"
    assert out["unfiltered"]["state"] == "resolves"
    assert "not proof the domain is safe" in out["message"], "không bị chặn không được đọc thành an toàn"
    json.dumps(out)


def test_a_name_that_does_not_exist_is_not_blocked_and_says_so(resolver):
    resolver.both("gone.example.net", reply(status=3), reply(status=3))
    out = iq.query_protective_dns("gone.example.net")
    assert out["verdict"] == "not_blocked" and out["found"] is False and out["status"] == "NXDOMAIN" and out["answers"] == []
    assert out["unfiltered"]["state"] == "nxdomain" and "NXDOMAIN" in out["message"]


def test_an_nxdomain_marked_as_blocked_is_still_not_blocked(resolver):
    # Tên không tồn tại thì không có gì để chặn, dù bộ giải có gắn nhãn thế nào.
    resolver.both("gone.example.net", reply("0.0.0.0", status=3, comment=["EDE(16): Censored"]), reply(status=3))
    out = iq.query_protective_dns("gone.example.net")
    assert out["verdict"] == "not_blocked" and out["found"] is False and out["status"] == "NXDOMAIN"


@pytest.mark.parametrize("filtered", [
    reply("0.0.0.0", "203.0.113.7", comment=["EDE(16): Censored"]),  # lẫn địa chỉ thật: không phải hố đen
    reply(comment=["EDE(16): Censored"]),  # không có bản ghi A nào
    reply("example.net.", comment=["EDE(16): Censored"], qtype=CNAME),  # chỉ có bí danh
    reply("::", comment=["EDE(16): Censored"], qtype=AAAA),  # IPv6 không phải câu trả lời cho bản ghi A
    reply("not-an-ip", "999.1.1.1", "", comment=["EDE(16): Censored"]),  # dữ liệu hỏng
])
def test_only_an_all_zero_answer_is_a_sinkhole(resolver, filtered):
    resolver.both("odd.example.net", filtered, reply(REAL_A))
    out = iq.query_protective_dns("odd.example.net")
    assert out["verdict"] == "not_blocked" and out["found"] is False and out["blocked"] is False


def test_malformed_answers_are_ignored_without_failing(resolver):
    weird = {"resolver": "Cloudflare Security", "status": 0, "comment": ["EDE(16): Censored"], "ad": False,
             "answers": ["0.0.0.0", None, 5, {"type": "1", "data": "0.0.0.0"}, {"type": 1}, {"type": 1, "data": 7}, {"type": 1, "data": " 0.0.0.0 "}]}
    resolver.both("weird.example.net", weird, reply(REAL_A))
    out = iq.query_protective_dns("weird.example.net")
    assert out["verdict"] == "blocked" and out["answers"] == ["0.0.0.0"]


def test_long_answers_are_cut_and_sorted_numerically(resolver):
    addresses = [f"10.0.0.{n}" for n in range(25, 0, -1)]
    resolver.both("many.example.net", reply(*addresses), reply(*addresses, "0.0.0.0"))
    out = iq.query_protective_dns("many.example.net")
    assert out["answers"] == [f"10.0.0.{n}" for n in range(1, 11)], "10.0.0.2 phải đứng trước 10.0.0.10"
    assert out["unfiltered"]["addresses"] == out["answers"] and "0.0.0.0" not in out["unfiltered"]["addresses"]


# ── Lỗi: bộ giải có lọc không trả lời thì không có kết luận ─────────────────────────────────────────────────

def test_when_the_malware_blocking_resolver_does_not_answer_the_result_is_an_error_and_is_not_cached(resolver):
    resolver.both("example.com", {"error": "Cloudflare Security timed out"}, reply(REAL_A))
    out = iq.query_protective_dns("example.com")
    assert out == {"error": "Protective DNS: the malware-blocking resolver did not answer (Cloudflare Security timed out)."}
    assert iq.B3_CACHE == {}
    iq.query_protective_dns("example.com")
    assert resolver.lanes == (2, 2), "lỗi không được nhớ: lần sau hỏi lại"


@pytest.mark.parametrize("filtered", [{}, None, "bad", 5, {"status": 2, "answers": [], "comment": []}, {"status": None}, {"error": ""}])
def test_an_unusable_answer_from_the_filtering_resolver_is_an_error(resolver, filtered):
    resolver.filtered["example.com"] = filtered
    out = iq.query_protective_dns("example.com")
    assert list(out) == ["error"] and out["error"].startswith("Protective DNS: the malware-blocking resolver did not answer (")


def test_the_detail_in_the_error_is_bounded(resolver):
    resolver.filtered["example.com"] = {"error": "x" * 1000}
    assert len(iq.query_protective_dns("example.com")["error"]) < 300


def test_a_lookup_that_raises_is_an_error_without_leaking_its_message(resolver):
    resolver.filtered["example.com"] = RuntimeError("secret proxy 10.0.0.9:3128 credentials")
    out = iq.query_protective_dns("example.com")
    assert out == {"error": "Protective DNS: the malware-blocking resolver did not answer (request failed (RuntimeError))."}
    assert "secret" not in json.dumps(out)


def test_a_failure_of_the_unfiltered_resolver_never_hides_a_marked_block(resolver):
    resolver.filtered["bad.example.net"] = blocked_reply()
    resolver.plain["bad.example.net"] = RuntimeError("secret proxy 10.0.0.9:3128 credentials")
    out = iq.query_protective_dns("bad.example.net")
    assert out["verdict"] == "blocked" and out["unfiltered"]["state"] == "unavailable"
    assert "secret" not in json.dumps(out)


# ── Phép thử gồm đúng hai câu hỏi ───────────────────────────────────────────────────────────────────────────

def test_each_lookup_asks_one_filtered_and_one_unfiltered_question_with_small_limits(resolver):
    resolver.both("example.com", reply(REAL_A), reply(REAL_A))
    iq.query_protective_dns("example.com")
    assert resolver.lanes == (1, 1) and len(resolver.calls) == 2
    for name, qtype, endpoints, kwargs in resolver.calls:
        assert (name, qtype) == ("example.com", "A")
        assert kwargs["max_data"] == 64 and kwargs["max_answers"] == 20
    assert iq.PROTECTIVE_DNS_ENDPOINTS == (("Cloudflare Security", "https://security.cloudflare-dns.com/dns-query"),), "một điểm cuối duy nhất, không dự phòng sang bộ giải không lọc"
    assert iq.PROTECTIVE_DNS_PLAIN_ENDPOINTS == (("Cloudflare", "https://cloudflare-dns.com/dns-query"),), "bộ giải không lọc cũng chỉ là Cloudflare: tên miền không đi tới nhà cung cấp thứ hai"
    assert {call[2] for call in resolver.calls} == {iq.PROTECTIVE_DNS_ENDPOINTS, iq.PROTECTIVE_DNS_PLAIN_ENDPOINTS}


# ── Chuẩn hóa tên và những giá trị không được gửi đi ────────────────────────────────────────────────────────

@pytest.mark.parametrize("given, asked", [
    ("EXAMPLE.com.", "example.com"), ("  Example.COM  ", "example.com"), ("*.example.com", "example.com"), ("www.example.com", "www.example.com"),
])
def test_names_are_normalized_before_asking(resolver, given, asked):
    resolver.both(asked, reply(REAL_A), reply(REAL_A))
    out = iq.query_protective_dns(given)
    assert out["domain"] == asked and {call[0] for call in resolver.calls} == {asked}


@pytest.mark.parametrize("value", ["", None, 5, "1.2.3.4", "localhost", "a b.com", "https://example.com", "exa mple.com", "-bad.com", "bad-.com", "a..com",
                                   "example.c", "example.123", "é.com", "x" * 64 + ".com", "[::1]"])
def test_values_that_are_not_domain_names_are_not_asked(resolver, value):
    out = iq.query_protective_dns(value)
    assert out["found"] is False and out["blocked"] is False and out["reason"] == "not_a_domain" and out["source"] == SOURCE
    assert "error" not in out and "skipped" not in out and "verdict" not in out
    assert resolver.calls == []
    json.dumps(out)


@pytest.mark.parametrize("value", ["printer.local", "host.corp", "x.internal", "a.b.lan", "svc.onion", "router.home", "x.test", "x.example", "x.invalid", "1.0.0.127.in-addr.arpa"])
def test_internal_and_reserved_names_never_leave_the_machine(resolver, value):
    out = iq.query_protective_dns(value)
    assert out["found"] is False and out["blocked"] is False and out["skipped"] is True and out["reason"] == "internal_name"
    assert "error" not in out and "verdict" not in out
    assert resolver.calls == []


# ── Bộ nhớ đệm ──────────────────────────────────────────────────────────────────────────────────────────────

def test_a_complete_answer_is_cached_for_ten_minutes_under_the_normalized_name(resolver):
    resolver.both("example.com", reply(REAL_A), reply(REAL_A))
    first = iq.query_protective_dns("example.com")
    second = iq.query_protective_dns("EXAMPLE.COM.")
    assert first == second and len(resolver.calls) == 2
    (value, _, ttl), = iq.B3_CACHE.values()
    assert ttl == iq.PROTECTIVE_DNS_CACHE_TTL == 600 and value is first
    assert list(iq.B3_CACHE) == ["protective-dns:example.com"]


def test_a_blocked_answer_and_an_nxdomain_are_cached_too(resolver):
    resolver.both(CF_TEST_DOMAIN, blocked_reply(), reply(REAL_A))
    resolver.both("gone.example.net", reply(status=3), reply(status=3))
    for name in (CF_TEST_DOMAIN, "gone.example.net"):
        iq.query_protective_dns(name)
        iq.query_protective_dns(name)
    assert resolver.lanes == (2, 2)


def test_the_skipped_and_not_a_domain_answers_are_not_cached(resolver):
    iq.query_protective_dns("printer.local")
    iq.query_protective_dns("1.2.3.4")
    assert iq.B3_CACHE == {}


# ── _doh_query: danh sách điểm cuối cố định ─────────────────────────────────────────────────────────────────

class Resp:
    def __init__(self, payload, status=200):
        self.status_code = status
        self._payload = payload

    def json(self):
        return self._payload


@pytest.fixture
def wire(monkeypatch):
    """Thay requests.get: trả theo địa chỉ và ghi lại mọi lần gọi (địa chỉ, tham số)."""
    state = {"by_url": {}, "calls": []}

    def get(url, **kwargs):
        state["calls"].append((url, kwargs.get("params")))
        answer = state["by_url"].get(url)
        if isinstance(answer, Exception):
            raise answer
        return answer if answer is not None else Resp({}, status=404)
    monkeypatch.setattr(iq.requests, "get", get)
    return state


SECURITY_URL = "https://security.cloudflare-dns.com/dns-query"
PLAIN_URL = "https://cloudflare-dns.com/dns-query"
GOOGLE_URL = "https://dns.google/resolve"


def test_doh_query_uses_only_the_endpoints_it_is_given(wire):
    wire["by_url"][SECURITY_URL] = Resp({"Status": 0, "Answer": [{"type": 1, "data": "0.0.0.0"}], "Comment": ["EDE(16): Censored"]})
    out = iq._doh_query("malware.testcategory.com", "A", endpoints=iq.PROTECTIVE_DNS_ENDPOINTS)
    assert out == {"resolver": "Cloudflare Security", "status": 0, "answers": [{"type": 1, "ttl": None, "data": "0.0.0.0"}], "comment": ["EDE(16): Censored"], "ad": False}
    assert wire["calls"] == [(SECURITY_URL, {"name": "malware.testcategory.com", "type": "A"})]


def test_doh_query_does_not_fall_back_to_other_resolvers_when_given_one_endpoint(wire):
    wire["by_url"][SECURITY_URL] = Resp({}, status=500)
    wire["by_url"][PLAIN_URL] = Resp({"Status": 0, "Answer": [{"type": 1, "data": REAL_A}]})
    out = iq._doh_query("example.com", "A", endpoints=iq.PROTECTIVE_DNS_ENDPOINTS)
    assert out == {"error": "Cloudflare Security HTTP 500"}
    assert [url for url, _ in wire["calls"]] == [SECURITY_URL], "dự phòng sang bộ giải không lọc sẽ biến lỗi thành kết quả 'không bị chặn' sai"


def test_doh_query_defaults_to_the_unfiltered_resolvers_in_order(wire):
    wire["by_url"][PLAIN_URL] = Resp({}, status=503)
    wire["by_url"][GOOGLE_URL] = Resp({"Status": 0, "Answer": [{"type": 1, "TTL": 5, "data": REAL_A}], "Comment": "Some note"})
    out = iq._doh_query("example.com", "A")
    assert out["resolver"] == "Google" and out["answers"][0]["data"] == REAL_A and out["comment"] == ["Some note"]
    assert [url for url, _ in wire["calls"]] == [PLAIN_URL, GOOGLE_URL]


def test_doh_query_with_no_endpoints_asks_nothing(wire):
    assert iq._doh_query("example.com", "A", endpoints=()) == {"error": "no resolver answered"}
    assert wire["calls"] == []


@pytest.mark.parametrize("failure", [requests.exceptions.Timeout("slow"), requests.exceptions.ConnectionError("down"), RuntimeError("boom")])
def test_the_whole_lookup_survives_network_errors_on_both_lanes(wire, failure):
    wire["by_url"][SECURITY_URL] = failure
    wire["by_url"][PLAIN_URL] = failure
    wire["by_url"][GOOGLE_URL] = failure
    out = iq.query_protective_dns("example.com")
    assert list(out) == ["error"] and "did not answer" in out["error"]
    assert "boom" not in out["error"] and "slow" not in out["error"] and "down" not in out["error"], "chỉ tên lớp lỗi, không kèm nội dung"


def test_an_end_to_end_lookup_over_the_wire_shapes_of_the_real_resolvers(wire):
    # Đúng dạng JSON đã quan sát: tên thử nghiệm bị chặn ở bộ giải có lọc, còn bộ giải không lọc trả hai địa chỉ thật.
    wire["by_url"][SECURITY_URL] = Resp({"Status": 0, "TC": False, "RD": True, "RA": True, "AD": False, "CD": False,
                                         "Question": [{"name": CF_TEST_DOMAIN, "type": 1}],
                                         "Answer": [{"name": CF_TEST_DOMAIN, "type": 1, "TTL": 60, "data": "0.0.0.0"}],
                                         "Comment": ["EDE(16): Censored"]})
    wire["by_url"][PLAIN_URL] = Resp({"Status": 0, "Answer": [{"name": CF_TEST_DOMAIN, "type": 1, "TTL": 300, "data": REAL_A}, {"name": CF_TEST_DOMAIN, "type": 1, "TTL": 300, "data": REAL_B}]})
    out = iq.query_protective_dns(CF_TEST_DOMAIN)
    assert out["verdict"] == "blocked" and out["basis"] == "extended_dns_error" and out["unfiltered"]["addresses"] == [REAL_A, REAL_B]
    assert sorted(url for url, _ in wire["calls"]) == sorted([SECURITY_URL, PLAIN_URL])
    assert all(params == {"name": CF_TEST_DOMAIN, "type": "A"} for _, params in wire["calls"])


def test_the_unfiltered_lane_never_falls_back_to_google(wire):
    # Tên miền chỉ được gửi tới Cloudflare: bộ giải không lọc hỏng thì không hỏi Google mà ghi nhận "không hỏi được".
    wire["by_url"][SECURITY_URL] = Resp({"Status": 0, "Answer": [{"type": 1, "data": "0.0.0.0"}], "Comment": ["EDE(16): Censored"]})
    wire["by_url"][PLAIN_URL] = Resp({}, status=503)
    wire["by_url"][GOOGLE_URL] = Resp({"Status": 0, "Answer": [{"type": 1, "data": REAL_A}]})
    out = iq.query_protective_dns(CF_TEST_DOMAIN)
    assert out["verdict"] == "blocked" and out["unfiltered"] == {"resolver": "", "state": "unavailable", "addresses": []}
    assert sorted(url for url, _ in wire["calls"]) == sorted([SECURITY_URL, PLAIN_URL])


def test_a_security_resolver_failure_over_the_wire_is_an_error_not_a_clean_bill(wire):
    wire["by_url"][SECURITY_URL] = Resp({}, status=500)
    wire["by_url"][PLAIN_URL] = Resp({"Status": 0, "Answer": [{"type": 1, "data": REAL_A}]})
    out = iq.query_protective_dns("example.com")
    assert out == {"error": "Protective DNS: the malware-blocking resolver did not answer (Cloudflare Security HTTP 500)."}


# ── Đấu nối vào luồng tra cứu chính ─────────────────────────────────────────────────────────────────────────

def test_protective_dns_is_a_keyless_passive_domain_only_source():
    meta = iq.SOURCE_CAPABILITIES["protective_dns"]
    assert meta["key"] is None and meta["requires_api_key"] is False and meta["optional_api_key"] is False
    assert meta["passive_only"] is True and meta["submission"] is False and meta["category"] == "threat_intelligence"
    assert meta["label"] == "Protective DNS (malware-blocking resolver)" and meta["domain"] is True
    assert not any(meta[t] for t in ("hash", "ip", "url", "keyword", "infra", "threat_actor"))
    assert "protective_dns" in iq.ALLOWED_SOURCES["domain"]
    for kind in ("hash", "ip", "url", "keyword", "infra"):
        assert "protective_dns" not in iq.ALLOWED_SOURCES.get(kind, set())


def test_domain_lookup_runs_it_when_selected_and_not_otherwise(monkeypatch):
    seen = []
    monkeypatch.setattr(iq, "query_protective_dns", lambda domain: seen.append(domain) or {"source": SOURCE, "found": False})
    out = iq.do_domain_intel("WWW.Example.COM.", sources=["protective_dns"])
    assert seen == ["www.example.com"] and out["protective_dns"]["source"] == SOURCE and out["sources_queried"] == ["protective_dns"]
    monkeypatch.setattr(iq, "query_protective_dns", lambda *a, **k: pytest.fail("không được hỏi khi không chọn"))
    monkeypatch.setattr(iq, "query_crtsh", lambda d: {"source": "crt.sh"})
    assert "protective_dns" not in iq.do_domain_intel("example.com", sources=["crtsh"])


@pytest.mark.parametrize("lookup, args", [("do_ip_intel", ("8.8.8.8",)), ("do_url_intel", ("http://example.com/a",)), ("do_hash_intel", ("d" * 32,))])
def test_other_lookups_never_run_it(monkeypatch, lookup, args):
    monkeypatch.setattr(iq, "query_protective_dns", lambda *a, **k: pytest.fail("chỉ dành cho tên miền"))
    assert "protective_dns" not in getattr(iq, lookup)(*args, sources=["protective_dns"])


def test_the_whole_domain_path_returns_a_json_safe_answer(resolver):
    resolver.both(CF_TEST_DOMAIN, blocked_reply(), reply(REAL_A, REAL_B))
    res = iq.do_domain_intel(CF_TEST_DOMAIN, sources=["protective_dns"])
    assert res["protective_dns"]["blocked"] is True and res["sources_queried"] == ["protective_dns"]
    json.dumps(res)
