"""Mnemonic Passive DNS: lịch sử phân giải tên miền ↔ IP (không cần khóa) cho tra cứu tên miền và IP.

Dạng JSON dưới đây lấy từ câu trả lời thật của api.mnemonic.no/pdns/v3/<tên hoặc IP>?rrClass=in (đã rút gọn số dòng): thời gian là mili giây Unix;
`firstSeenTimestamp`/`lastSeenTimestamp` bằng 0 và nhãn "a" cho mọi dòng khi máy chủ trả bản lưu đệm rút gọn của một tập lớn (lần gọi thứ hai trở đi cùng bộ tham số);
`count` dừng ở 1000 và `limit` tối đa 1000; thứ tự dòng không theo thời gian; dòng PTR có `query` là tên ngược (146.84.166.185.in-addr.arpa); không có bản ghi là
HTTP 200 + count 0 + thông điệp INFO `object.not.found` (không phải 404); tham số lạ bị bỏ qua lặng lẽ.
Mọi mốc thời gian dùng ở đây thuộc năm 2024 trở về trước để bài test không phụ thuộc đồng hồ máy chạy (mã từ chối mốc ở tương lai).
"""
import json
import random
import time

import pytest
import requests

import intel_query as iq

SOURCE = "Mnemonic Passive DNS"


def row(query, answer, rrtype, times, first, last, updated, flags=("partialResult",), rrclass="in", created=None):
    return {"createdTimestamp": first + 8000 if created is None else created, "lastUpdatedTimestamp": updated, "times": times, "tlp": "white", "query": query, "answer": answer,
            "minTtl": 300, "maxTtl": 300, "customer": None, "flags": list(flags), "lastSeenTimestamp": last, "firstSeenTimestamp": first,
            "rrclass": rrclass, "rrtype": rrtype}


def payload(rows, count=None):
    return {"responseCode": 200, "limit": len(rows), "offset": 0, "count": len(rows) if count is None else count, "metaData": {}, "messages": [],
            "data": rows, "size": len(rows)}


PLATELET = row("platelet.rxrx.io", "93.184.216.34", "a", 37, first=1605713171264, last=1730044611413, updated=1730110849096)          # 2024-10-27T15:56:51Z
IMAGE_API = row("image-explorer-api.rxrx.io", "93.184.216.34", "a", 16, first=1678216411608, last=1730021204369, updated=1730110979208)  # 2024-10-27T09:26:44Z
CATALYST = row("catalyst-auth.rxrx.io", "93.184.216.34", "a", 41, first=1590089869189, last=1729963180241, updated=1729988383535)      # 2024-10-26T17:19:40Z
BING_CNAME = row("bing.trafficmanager.net", "example.com", "cname", 550, first=1719329358458, last=1719408865103, updated=1719418389564, flags=())
# Bản lưu đệm rút gọn thật của API (example.com: lần gọi thứ hai trở đi cùng bộ tham số): mọi dòng mang nhãn "a", ngày thấy bằng 0, còn mốc tạo và cập nhật. Các mốc đã dời về 2024
# trở về trước để không phụ thuộc đồng hồ.
DEGRADED = [row("example.com", "104.20.23.154", "a", 22488, first=0, last=0, updated=1730110000000, created=1700000000000),
            row("example.com", "2606:4700:10::ac42:93f3", "a", 1258, first=0, last=0, updated=1730109000000, created=1700000100000),
            row("130.251.184.91.in-addr.arpa", "example.com", "a", 2, first=0, last=0, updated=1730108000000, created=1690000000000),
            row("62ad.com", "example.com", "a", 4, first=0, last=0, updated=1730107000000, created=1680000000000),
            row("host.example.org", "10.1.2.3", "aaaa", 1, first=0, last=0, updated=1730106000000, created=1670000000000)]
PTR_ROW = row("146.84.166.185.in-addr.arpa", "example.com", "ptr", 50, first=1703805203603, last=1712189167181, updated=1712232861091, flags=())
UNSEEN = row("111001.xyz", "8.8.8.8", "a", 41, first=0, last=0, updated=1730115650648)  # IP đông: chưa tổng hợp lần thấy đầu và cuối
NOT_FOUND = {"responseCode": 200, "limit": 0, "offset": 0, "count": 0, "metaData": {},
             "messages": [{"message": None, "messageTemplate": "object.not.found", "type": "INFO", "field": None, "parameter": None, "timestamp": 1730000000000}],
             "data": [], "size": 0}


class Resp:
    def __init__(self, status=200, body=None, bad_json=False):
        self.status_code = status
        self._body = body
        self._bad_json = bad_json

    def json(self):
        if self._bad_json:
            raise ValueError("not json")
        return self._body


@pytest.fixture(autouse=True)
def clean_cache():
    iq.B3_CACHE.clear()
    yield
    iq.B3_CACHE.clear()


@pytest.fixture
def http(monkeypatch):
    """Ghi lại mọi yêu cầu HTTP; mỗi bài đặt `http.reply` (một Resp, một ngoại lệ sẽ bị ném, hoặc danh sách các thứ đó trả lần lượt)."""
    state = {"calls": [], "reply": Resp(200, payload([PLATELET]))}

    def fake_get(url, **kwargs):
        state["calls"].append({"url": url, **kwargs})
        reply = state["reply"]
        if isinstance(reply, list):  # nhiều phản hồi lần lượt; phản hồi cuối được giữ cho mọi lần gọi sau
            reply = reply.pop(0) if len(reply) > 1 else reply[0]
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


# ── Chuẩn hóa kết quả ───────────────────────────────────────────────────────

def test_an_ip_lookup_lists_the_names_that_resolved_to_it_newest_first(http):
    http.reply = Resp(200, payload([CATALYST, PLATELET, IMAGE_API], count=1000))  # thứ tự của API là tùy ý
    out = iq.query_mnemonic_pdns("93.184.216.34", "ip")
    assert out["found"] is True and out["source"] == SOURCE and out["kind"] == "ip" and out["indicator"] == "93.184.216.34"
    assert [r["query"] for r in out["records"]] == ["platelet.rxrx.io", "image-explorer-api.rxrx.io", "catalyst-auth.rxrx.io"]
    assert out["records"][0] == {"query": "platelet.rxrx.io", "type": "A", "answer": "93.184.216.34", "count": 37,
                                 "first_seen": "2020-11-18T15:26:11Z", "last_seen": "2024-10-27T15:56:51Z"}
    assert out["types"] == {"A": 3}
    assert out["first_seen"] == "2020-05-21T19:37:49Z" and out["last_seen"] == "2024-10-27T15:56:51Z"
    assert out["total"] == 1000 and out["total_capped"] is True and out["truncated"] is True     # 3 dòng trong số từ 1000 trở lên
    assert out["service_url"] == "https://api.mnemonic.no/pdns/v3/93.184.216.34?aggregate=true&rrClass=in&limit=100"


def test_the_request_is_a_plain_get_with_a_bounded_page_and_a_polite_agent(http):
    iq.query_mnemonic_pdns("93.184.216.34", "ip")
    call = http.calls[0]
    assert call["url"] == "https://api.mnemonic.no/pdns/v3/93.184.216.34"
    low, high = iq.MNEMONIC_PDNS_PAGE
    assert set(call["params"]) == {"limit", "aggregate", "rrClass"} and call["params"]["aggregate"] == "true" and call["params"]["rrClass"] == "in"
    assert low <= call["params"]["limit"] <= high and type(call["params"]["limit"]) is int
    assert call["headers"]["Accept"] == "application/json" and call["headers"]["User-Agent"].startswith("Metis-")
    assert call["timeout"] == (5, 20)
    assert call["allow_redirects"] is False, "máy chủ cố định: không đi theo chuyển hướng tới nơi khác"
    assert len(http.calls) == 1


def test_a_domain_lookup_keeps_the_rows_that_point_at_the_name_and_reads_ptr_names_as_ips(http):
    http.reply = Resp(200, payload([PTR_ROW, BING_CNAME]))
    out = iq.query_mnemonic_pdns("example.com", "domain")
    assert out["kind"] == "domain" and out["indicator"] == "example.com"
    assert [(r["type"], r["query"], r["answer"]) for r in out["records"]] == [("CNAME", "bing.trafficmanager.net", "example.com"),
                                                                              ("PTR", "185.166.84.146", "example.com")]
    assert out["types"] == {"CNAME": 1, "PTR": 1} and out["total"] == 2 and out["truncated"] is False and out["total_capped"] is False


def test_rows_without_first_and_last_seen_keep_blank_dates_and_sort_by_last_update(http):
    http.reply = Resp(200, payload([CATALYST, UNSEEN]))
    out = iq.query_mnemonic_pdns("8.8.8.8", "ip")
    assert [r["query"] for r in out["records"]] == ["111001.xyz", "catalyst-auth.rxrx.io"]   # cập nhật 2024-10-28 mới hơn lần thấy 2024-10-26
    assert out["records"][0]["first_seen"] == "" and out["records"][0]["last_seen"] == ""
    assert out["last_seen"] == "2024-10-26T17:19:40Z", "dòng chưa có ngày không được kéo lệch ngày tổng hợp"


def test_rows_the_degraded_mode_labels_a_get_the_type_their_data_proves(http):
    http.reply = Resp(200, payload(DEGRADED, count=997))
    out = iq.query_mnemonic_pdns("example.com", "domain")
    assert [(r["type"], r["query"], r["answer"]) for r in out["records"]] == [
        ("A", "example.com", "104.20.23.154"), ("AAAA", "example.com", "2606:4700:10::ac42:93f3"), ("PTR", "91.184.251.130", "example.com"),
        ("?", "62ad.com", "example.com"), ("A", "host.example.org", "10.1.2.3")]
    assert out["types"] == {"A": 2, "?": 1, "AAAA": 1, "PTR": 1}
    assert out["degraded"] is True, "không dòng nào có ngày thấy: đây là bản rút gọn"


@pytest.mark.parametrize("rtype,query,answer,expected", [
    ("a", "x.com", "1.2.3.4", "a"), ("a", "x.com", "2606:4700::1111", "aaaa"), ("aaaa", "x.com", "1.2.3.4", "a"), ("aaaa", "x.com", "2606:4700::1111", "aaaa"),
    ("a", "4.3.2.1.in-addr.arpa", "host.example.org", "ptr"), ("aaaa", "x.ip6.arpa", "host.example.org", "ptr"), ("a", "62ad.com", "example.com", "?"),
    ("a", "x.com", "not an ip", "?"), ("cname", "a.com", "b.com", "cname"), ("ns", "a.com", "ns1.a.com", "ns"), ("txt", "a.com", "v=spf1 -all", "txt"),
    ("mx", "a.com", "10 mail.a.com", "mx"), ("ptr", "4.3.2.1.in-addr.arpa", "h.com", "ptr"), ("soa", "a.com", "ns1.a.com", "soa")])
def test_the_record_type_is_checked_against_the_answer(rtype, query, answer, expected):
    assert iq._mnpdns_type(rtype, query, answer) == expected


def test_ptr_names_are_turned_back_into_addresses():
    nibbles = ".".join(reversed("26064700470000000000000000001111"))
    assert iq._mnpdns_ptr_ip("130.251.184.91.in-addr.arpa") == "91.184.251.130"
    assert iq._mnpdns_ptr_ip(f"{nibbles}.ip6.arpa") == "2606:4700:4700::1111"
    for odd in ("251.184.91.in-addr.arpa", "1.130.251.184.91.in-addr.arpa", "x.251.184.91.in-addr.arpa", "091.251.184.91.in-addr.arpa", "999.1.1.1.in-addr.arpa",
                "0.0.ip6.arpa", f"g{nibbles[1:]}.ip6.arpa", "example.com", "", "in-addr.arpa", ".in-addr.arpa"):
        assert iq._mnpdns_ptr_ip(odd) == "", odd


def test_a_ptr_row_with_an_odd_reverse_name_keeps_the_name_as_given(http):
    http.reply = Resp(200, payload([row("weird.in-addr.arpa", "host.example.org", "ptr", 1, first=1703805203603, last=1712189167181, updated=1712232861091)]))
    assert iq.query_mnemonic_pdns("host.example.org", "domain")["records"][0]["query"] == "weird.in-addr.arpa"


def test_timestamps_are_milliseconds_and_nonsense_is_blank():
    assert iq._mnpdns_iso(1730044611413) == "2024-10-27T15:56:51Z"
    assert iq._mnpdns_iso(1730044611413.0) == "2024-10-27T15:56:51Z"
    assert iq._mnpdns_iso(473385600000) == "1985-01-01T00:00:00Z"
    tomorrow_plus = (time.time() + 3 * 86400) * 1000
    for bad in (0, -5, True, False, None, "1730044611413", [], {}, float("nan"), float("inf"), 473385599999, tomorrow_plus, 10 ** 30):
        assert iq._mnpdns_iso(bad) == "", bad


def test_the_counts_are_never_negative_or_fake(http):
    rows = [row(f"h{i}.example.org", "9.9.9.9", "a", t, first=1600000000000, last=1700000000000 + i, updated=1700000000000 + i)
            for i, t in enumerate([-3, 10 ** 13, True, "7", None, 2.5, 12])]
    http.reply = Resp(200, payload(rows))
    out = iq.query_mnemonic_pdns("9.9.9.9", "ip")
    assert sorted(r["count"] for r in out["records"]) == [0, 0, 0, 0, 0, 0, 12]


# ── Bản rút gọn của máy chủ: thử lại với cỡ trang khác, ngày ước lượng ──────────────────────

def full_page(rows=None):
    return Resp(200, payload(rows or [PLATELET, IMAGE_API, CATALYST], count=997))


def reduced_page():
    return Resp(200, payload(DEGRADED, count=997))


def limits(http):
    return [c["params"]["limit"] for c in http.calls]


@pytest.fixture
def first_sizes(monkeypatch):
    """Chọn cỡ trang theo thứ tự thay vì ngẫu nhiên, để bài test biết chính xác mỗi lần gọi dùng cỡ nào."""
    monkeypatch.setattr(iq.random, "choice", lambda options: options[0])


def test_a_full_page_is_taken_at_once(http):
    http.reply = full_page()
    out = iq.query_mnemonic_pdns("93.184.216.34", "ip")
    assert out["found"] is True and out["degraded"] is False and len(http.calls) == 1


def test_a_reduced_page_is_asked_again_with_another_page_size_and_the_full_one_wins(http, first_sizes):
    http.reply = [reduced_page(), full_page()]
    out = iq.query_mnemonic_pdns("example.com", "domain")
    assert limits(http) == [800, 801], "lần thử lại phải dùng cỡ trang khác để không trúng lại bản lưu đệm rút gọn"
    assert out["found"] is True and out["degraded"] is False
    assert [r["query"] for r in out["records"]] == ["platelet.rxrx.io", "image-explorer-api.rxrx.io", "catalyst-auth.rxrx.io"]
    assert out["records"][0]["first_seen"] == "2020-11-18T15:26:11Z" and out["records"][0]["last_seen"] == "2024-10-27T15:56:51Z", "ngày thật, không phải ước lượng"
    assert iq.B3_CACHE["mnpdns:domain:example.com"][2] == iq.B3_TTL["hit"]


def test_a_second_reduced_page_still_gets_a_third_try(http, first_sizes):
    http.reply = [reduced_page(), reduced_page(), full_page()]
    out = iq.query_mnemonic_pdns("example.com", "domain")
    assert limits(http) == [800, 801, 802] and out["degraded"] is False and out["records"][0]["query"] == "platelet.rxrx.io"


def test_three_reduced_pages_in_a_row_end_with_an_approximate_but_usable_answer(http, first_sizes):
    http.reply = reduced_page()
    out = iq.query_mnemonic_pdns("example.com", "domain")
    assert iq.MNEMONIC_PDNS_ATTEMPTS == 3 and limits(http) == [800, 801, 802], "đúng ba lần, mỗi lần một cỡ trang khác"
    assert out["found"] is True and out["degraded"] is True and "error" not in out
    assert [(r["type"], r["first_seen"], r["last_seen"]) for r in out["records"]] == [
        ("A", "2023-11-14T22:13:20Z", "2024-10-28T10:06:40Z"), ("AAAA", "2023-11-14T22:15:00Z", "2024-10-28T09:50:00Z"),
        ("PTR", "2023-07-22T04:26:40Z", "2024-10-28T09:33:20Z"), ("?", "2023-03-28T10:40:00Z", "2024-10-28T09:16:40Z"),
        ("A", "2022-12-02T16:53:20Z", "2024-10-28T09:00:00Z")], "ngày ước lượng lấy từ lúc tạo và lần cập nhật cuối của bản ghi"
    assert out["first_seen"] == "2022-12-02T16:53:20Z" and out["last_seen"] == "2024-10-28T10:06:40Z"
    assert out["total"] == 997 and out["sampled"] is True and out["truncated"] is True


def test_a_reduced_answer_is_kept_only_briefly_so_the_next_lookup_can_get_the_full_one(http, first_sizes):
    http.reply = reduced_page()
    first = iq.query_mnemonic_pdns("example.com", "domain")
    assert iq.B3_CACHE["mnpdns:domain:example.com"][2] == iq.B3_TTL["transient"] < iq.B3_TTL["hit"]
    assert iq.query_mnemonic_pdns("example.com", "domain") == first and len(http.calls) == 3, "trong thời gian giữ, tra lại không gọi thêm"
    iq.B3_CACHE.clear()
    http.reply = full_page()
    again = iq.query_mnemonic_pdns("example.com", "domain")
    assert again["degraded"] is False and len(http.calls) == 4


@pytest.mark.parametrize("failure", [requests.exceptions.Timeout("slow"), requests.exceptions.ConnectionError("boom"), RuntimeError("anything"),
                                      Resp(500, None), Resp(429, None), Resp(404, None), Resp(200, bad_json=True), Resp(200, ["a"]),
                                      Resp(200, {"responseCode": 500, "data": []}), Resp(200, {"responseCode": 200, "count": 5, "data": "x"})])
def test_a_retry_that_fails_keeps_the_reduced_page_instead_of_an_error(http, first_sizes, failure):
    http.reply = [reduced_page(), failure]
    out = iq.query_mnemonic_pdns("example.com", "domain")
    assert out["found"] is True and out["degraded"] is True and "error" not in out and len(out["records"]) == 5
    assert len(http.calls) == 2, "lần thử lại hỏng thì dừng, không gọi tiếp"


def test_a_first_request_that_fails_is_an_error_and_is_not_asked_again(http, first_sizes):
    http.reply = Resp(500, None)
    assert "provider error" in iq.query_mnemonic_pdns("example.com", "domain")["error"]
    assert len(http.calls) == 1
    http.reply = requests.exceptions.Timeout("slow")
    assert iq.query_mnemonic_pdns("example.com", "domain") == {"error": f"{SOURCE}: timed out"} and len(http.calls) == 2


def test_dates_are_estimated_only_when_the_whole_page_is_reduced(http):
    no_dates = row("nodates.example.org", "9.9.9.9", "a", 1, first=0, last=0, updated=1700000000000, created=1600000000000)
    http.reply = Resp(200, payload([PLATELET, no_dates]))
    out = iq.query_mnemonic_pdns("9.9.9.9", "ip")
    assert out["degraded"] is False and len(http.calls) == 1, "chỉ một dòng thiếu ngày thì chưa phải bản rút gọn"
    missing = next(r for r in out["records"] if r["query"] == "nodates.example.org")
    assert missing["first_seen"] == "" and missing["last_seen"] == "", "dòng thiếu ngày giữa các dòng đủ ngày không bị điền bằng ước lượng"


def test_an_empty_or_unusable_page_is_not_retried(http):
    http.reply = Resp(200, NOT_FOUND)
    assert iq.query_mnemonic_pdns("brand-new.example.net", "domain")["found"] is False and len(http.calls) == 1
    http.reply = Resp(200, {"responseCode": 200, "count": 3, "data": [5, None, "x"]})
    assert "unexpected response" in iq.query_mnemonic_pdns("junk.example.net", "domain")["error"] and len(http.calls) == 2


def test_estimated_dates_fill_only_what_is_missing_and_never_replace_real_ones():
    item = row("a.example.org", "1.2.3.4", "a", 1, first=1600000000000, last=0, updated=1730000000000, created=1500000000000)
    exact = iq._mnpdns_record(item)
    assert exact["first_seen"] == "2020-09-13T12:26:40Z" and exact["last_seen"] == "", "mặc định không bao giờ tự đoán ngày"
    estimated = iq._mnpdns_record(item, approx=True)
    assert estimated["first_seen"] == "2020-09-13T12:26:40Z", "ngày thật không bị thay bằng lúc tạo"
    assert estimated["last_seen"] == "2024-10-27T03:33:20Z", "chỉ ngày còn trống mới lấy ước lượng (lần cập nhật cuối)"
    bare = iq._mnpdns_record(row("b.example.org", "1.2.3.4", "a", 1, first=0, last=0, updated=1730000000000, created=1500000000000), approx=True)
    assert bare["first_seen"] == "2017-07-14T02:40:00Z" and bare["last_seen"] == "2024-10-27T03:33:20Z", "đầu = lúc tạo, cuối = lần cập nhật cuối"
    nothing = iq._mnpdns_record(row("c.example.org", "1.2.3.4", "a", 1, first=0, last=0, updated=0, created=0), approx=True)
    assert nothing["first_seen"] == "" and nothing["last_seen"] == "", "không có gì để ước lượng thì để trống, không bịa"


@pytest.mark.parametrize("rows,expected", [
    ([], False), (None, False), ("x", False), ({"a": 1}, False), ([5, None, "x"], False),                               # không có dòng dùng được
    ([PLATELET], False), (DEGRADED, True), ([DEGRADED[0]], True), ([PLATELET] + DEGRADED, False),
    ([row("a.example.org", "1.2.3.4", "a", 1, first=0, last=1700000000000, updated=1700000000000)], False),             # chỉ có lần thấy cuối
    ([row("a.example.org", "1.2.3.4", "a", 1, first=1600000000000, last=0, updated=1700000000000)], False),             # chỉ có lần thấy đầu
    ([row("a.example.org", "1.2.3.4", "a", 1, first=1600000000000, last=1700000000000, updated=1700000000000, rrclass="ch")], False),  # dòng loại bỏ không tính
    (DEGRADED + [{"query": "", "answer": "1.1.1.1", "rrtype": "a"}], True)])
def test_a_reduced_page_is_one_where_no_usable_row_has_a_seen_date(rows, expected):
    assert iq._mnpdns_reduced(rows) is expected


def test_the_page_size_comes_from_the_allowed_range_and_skips_the_sizes_already_used(monkeypatch):
    low, high = iq.MNEMONIC_PDNS_PAGE
    assert 500 <= low <= high <= 1000 and high - low >= 100, "API công khai chỉ cho tới 1000 dòng; trang phải đủ lớn để sắp theo lần thấy cuối có nghĩa và đủ chỗ để mỗi lần thử một cỡ khác"
    offered = []
    monkeypatch.setattr(iq.random, "choice", lambda options: offered.append(list(options)) or options[-1])
    assert iq._mnpdns_page_size(set()) == high and offered[0] == list(range(low, high + 1))
    assert iq._mnpdns_page_size({high, high - 1}) == high - 2 and offered[1] == list(range(low, high - 1))


def test_every_page_size_in_real_requests_is_inside_the_range_and_new_within_a_lookup(http):
    low, high = iq.MNEMONIC_PDNS_PAGE
    for host in ("a.example.org", "b.example.org", "c.example.org", "d.example.org"):
        http.reply = reduced_page()
        iq.query_mnemonic_pdns(host, "domain")
    sizes = limits(http)
    assert len(sizes) == 12 and all(low <= n <= high for n in sizes)
    assert all(len(set(sizes[i:i + 3])) == 3 for i in range(0, 12, 3))


@pytest.mark.parametrize("rows,count,sampled", [(3, None, False), (3, 3, False), (3, 4, True), (3, 997, True), (3, 1000, True), (999, 999, False), (1000, 1000, True)])
def test_an_answer_is_a_sample_when_the_page_does_not_cover_what_the_api_counts(http, rows, count, sampled):
    items = [row(f"h{i}.example.org", "9.9.9.9", "a", 1, first=1600000000000, last=1700000000000 + i, updated=1700000000000 + i) for i in range(rows)]
    http.reply = Resp(200, payload(items, count=count))
    assert iq.query_mnemonic_pdns("9.9.9.9", "ip")["sampled"] is sampled


# ── Không có bản ghi, bộ nhớ đệm ─────────────────────────────────────────────

def test_no_records_is_a_cached_not_found_and_not_an_error(http):
    http.reply = Resp(200, NOT_FOUND)
    out = iq.query_mnemonic_pdns("brand-new-domain.example.net", "domain")
    assert out["found"] is False and out["total"] == 0 and out["records"] == [] and "error" not in out
    assert "does not make it new or safe" in out["message"]
    assert iq.query_mnemonic_pdns("brand-new-domain.example.net", "domain") == out and len(http.calls) == 1
    assert iq.B3_CACHE["mnpdns:domain:brand-new-domain.example.net"][2] == iq.B3_TTL["miss"]


def test_a_found_answer_is_cached_for_hours_and_per_kind(http):
    first = iq.query_mnemonic_pdns("93.184.216.34", "ip")
    assert iq.query_mnemonic_pdns("93.184.216.34", "ip") == first and len(http.calls) == 1
    assert iq.B3_CACHE["mnpdns:ip:93.184.216.34"][2] == iq.B3_TTL["hit"]
    iq.query_mnemonic_pdns("example.com", "domain")
    assert len(http.calls) == 2, "tên miền và IP không dùng chung khóa nhớ đệm"


# ── Đầu vào: chỉ gửi đi thứ có thể là tên miền công cộng hoặc IP công khai ──────────────

@pytest.mark.parametrize("raw,sent", [("Example.COM.", "example.com"), ("*.example.com", "example.com"), ("  www.example.co.uk ", "www.example.co.uk"),
                                      ("xn--bcher-kva.de", "xn--bcher-kva.de")])
def test_a_domain_is_cleaned_before_it_is_asked(http, raw, sent):
    out = iq.query_mnemonic_pdns(raw, "domain")
    assert http.calls[0]["url"] == f"https://api.mnemonic.no/pdns/v3/{sent}" and out["indicator"] == sent


@pytest.mark.parametrize("value", ["1.2.3.4", "localhost", "single", "", "   ", "bad_name.com", "exa mple.com", "http://example.com", "example..com", "-a.com",
                                   "a" * 64 + ".com", "example.123", "a.b/c.com", None, 123])
def test_values_that_are_not_domain_names_are_not_sent(http, value):
    out = iq.query_mnemonic_pdns(value, "domain")
    assert out["found"] is False and out["reason"] == "not_a_domain" and "error" not in out and "service_url" not in out
    assert http.calls == []


def test_a_value_that_is_not_a_domain_is_echoed_back_cleaned_and_short(http):
    assert iq.query_mnemonic_pdns("  single ", "domain")["indicator"] == "single"
    hostile = iq.query_mnemonic_pdns("sing\x00le\x1b[31m", "domain")
    assert hostile["reason"] == "not_a_domain" and hostile["indicator"] == "sing le [31m"
    assert len(iq.query_mnemonic_pdns("a" * 300, "domain")["indicator"]) == 253
    assert iq.query_mnemonic_pdns(None, "domain")["indicator"] == "" and http.calls == []


@pytest.mark.parametrize("name", ["printer.local", "intranet.corp", "host.internal", "nas.lan", "router.home", "x.test", "foo.example", "abcdefghij.onion",
                                  "1.0.0.127.in-addr.arpa", "a.b.localhost", "SERVER.Corp."])
def test_reserved_and_internal_names_never_leave_the_machine(http, name):
    out = iq.query_mnemonic_pdns(name, "domain")
    assert out["found"] is False and out["skipped"] is True and out["reason"] == "internal_name"
    assert http.calls == []


def test_an_ipv6_address_is_sent_in_canonical_form_with_colons_unescaped(http):
    http.reply = Resp(200, payload([row("one.one.one.one", "2606:4700:4700::1111", "aaaa", 45482, first=1534809758479, last=1730000000000, updated=1730000000000)]))
    out = iq.query_mnemonic_pdns("2606:4700:4700:0:0:0:0:1111", "ip")
    assert http.calls[0]["url"] == "https://api.mnemonic.no/pdns/v3/2606:4700:4700::1111"
    assert out["indicator"] == "2606:4700:4700::1111" and out["records"][0]["type"] == "AAAA"
    assert out["service_url"].startswith("https://api.mnemonic.no/pdns/v3/2606:4700:4700::1111?")


@pytest.mark.parametrize("address", ["10.0.0.1", "192.168.1.5", "172.16.0.9", "127.0.0.1", "169.254.1.1", "0.0.0.0", "224.0.0.1", "240.0.0.1", "100.64.0.1",
                                     "::1", "fe80::1", "fd00::1", "ff02::1"])
def test_non_public_addresses_are_never_sent(http, address):
    out = iq.query_mnemonic_pdns(address, "ip")
    assert out["found"] is False and out["skipped"] is True and "never sent to Mnemonic" in out["message"] and "error" not in out
    assert http.calls == []


@pytest.mark.parametrize("value", ["999.1.1.1", "example.com", "", "1.2.3", "not an ip", None, 7])
def test_an_invalid_address_is_an_error_and_is_not_sent(http, value):
    out = iq.query_mnemonic_pdns(value, "ip")
    assert out == {"error": f"{SOURCE}: a valid IP address is required."} and http.calls == []


@pytest.mark.parametrize("kind", ["url", "hash", "", None, "IP", "Domain"])
def test_only_two_kinds_are_supported(http, kind):
    out = iq.query_mnemonic_pdns("example.com", kind)
    assert "error" in out and "only domain names and IP addresses" in out["error"] and http.calls == []


# ── Lỗi dịch vụ ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("status,needle,limited", [(429, "rate limited", True), (500, "provider error", False), (503, "provider error", False),
                                                    (403, "access denied", False), (400, "invalid request", False), (404, "not found (404)", False),
                                                    (301, "unexpected status (301)", False), (302, "unexpected status (302)", False)])
def test_http_errors_are_reported_and_not_cached(http, status, needle, limited):
    http.reply = Resp(status, None)
    out = iq.query_mnemonic_pdns("example.com", "domain")
    assert out["error"].startswith(f"{SOURCE}:") and needle in out["error"] and bool(out.get("rate_limited")) is limited
    iq.query_mnemonic_pdns("example.com", "domain")
    assert len(http.calls) == 2, "một lỗi tạm thời không được nhớ"


def test_timeouts_and_connection_failures_are_errors_that_do_not_echo_exception_text(http):
    http.reply = requests.exceptions.Timeout("slow https://api.mnemonic.no/secret")
    assert iq.query_mnemonic_pdns("example.com", "domain") == {"error": f"{SOURCE}: timed out"}
    http.reply = requests.exceptions.ConnectionError("boom https://api.mnemonic.no/secret?token=abc")
    assert iq.query_mnemonic_pdns("example.com", "domain") == {"error": f"{SOURCE}: request failed (ConnectionError)"}
    http.reply = RuntimeError("anything")
    assert iq.query_mnemonic_pdns("example.com", "domain") == {"error": f"{SOURCE}: request failed (RuntimeError)"}


@pytest.mark.parametrize("reply,needle", [
    (Resp(200, bad_json=True), "malformed response"),
    (Resp(200, ["a"]), "unexpected response shape"),
    (Resp(200, "text"), "unexpected response shape"),
    (Resp(200, None), "unexpected response shape"),
    (Resp(200, {"responseCode": 200, "count": 1, "data": {"a": 1}}), "unexpected response shape"),
    (Resp(200, {"responseCode": 500, "data": []}), "provider error"),
    (Resp(200, {"responseCode": 429}), "rate limited"),
    (Resp(200, {}), "unexpected response"),                                                      # {} không phải câu trả lời "không có bản ghi"
    (Resp(200, {"count": 0, "data": []}), "unexpected response"),                                # thiếu responseCode
    (Resp(200, {"responseCode": 200, "data": []}), "unexpected response"),                       # thiếu count
    (Resp(200, {"responseCode": 200, "count": 0, "data": ["x"]}), "unexpected response"),
    (Resp(200, {"responseCode": 200, "count": 7, "data": []}), "unexpected response"),           # báo có bản ghi mà không gửi dòng nào
    (Resp(200, {"responseCode": 200, "count": 3, "data": [1, None, "x", {"query": "a.com"}]}), "unexpected response"),
    (Resp(200, {"responseCode": 200, "count": "0", "data": []}), "unexpected response"),
    (Resp(200, {"responseCode": 200, "count": True, "data": []}), "unexpected response"),
])
def test_a_reply_that_is_not_a_clean_answer_is_an_error_never_a_silent_not_found(http, reply, needle):
    http.reply = reply
    out = iq.query_mnemonic_pdns("example.com", "domain")
    assert needle in out.get("error", ""), out
    iq.query_mnemonic_pdns("example.com", "domain")
    assert len(http.calls) == 2


# ── Dữ liệu lạ hoặc thù địch ───────────────────────────────────────────────────

def test_malformed_rows_are_skipped_but_good_rows_are_kept(http):
    bad_rows = [5, None, "x", [], {}, {"query": "", "answer": "1.1.1.1", "rrtype": "a"}, {"query": "a.com", "answer": "", "rrtype": "a"},
                {"query": "a.com", "answer": 5, "rrtype": "a"}, {"query": ["a.com"], "answer": "1.1.1.1", "rrtype": "a"},
                {"query": "a.com", "answer": "1.1.1.1", "rrtype": "A B"}, {"query": "a.com", "answer": "1.1.1.1", "rrtype": None},
                {"query": "a.com", "answer": "1.1.1.1", "rrtype": "x" * 13}, {"query": "a.com", "answer": "1.1.1.1", "rrtype": "a", "rrclass": "ch"},
                {"query": "a.com", "answer": "1.1.1.1", "rrtype": "a", "rrclass": 1}]
    upper = {"query": "B.com", "answer": "2.2.2.2", "rrtype": "A", "rrclass": "IN", "times": "7"}
    http.reply = Resp(200, payload(bad_rows + [CATALYST, upper], count=40))
    out = iq.query_mnemonic_pdns("93.184.216.34", "ip")
    assert sorted(r["query"] for r in out["records"]) == ["b.com", "catalyst-auth.rxrx.io"]
    assert out["total"] == 40 and out["truncated"] is True
    b = next(r for r in out["records"] if r["query"] == "b.com")
    assert b == {"query": "b.com", "type": "A", "answer": "2.2.2.2", "count": 0, "first_seen": "", "last_seen": ""}


def test_hostile_text_is_cleaned_and_shortened_but_names_are_never_trusted(http):
    ctrl = chr(0) + chr(27) + "[31m" + chr(13) + chr(10) + chr(0x85)
    http.reply = Resp(200, payload([
        row("evil<img src=x onerror=alert(1)>.example.org", "1.2.3.4" + ctrl, "a", 1, first=1600000000000, last=1700000001000, updated=1700000001000),
        row("x" * 400 + ".com", "A" * 500 + ".COM", "cname", 1, first=1600000000000, last=1700000002000, updated=1700000002000),
        row("T.Example.Org", "v=spf1  include:_SPF.Example.org\r\n~all", "txt", 1, first=1600000000000, last=1700000003000, updated=1700000003000),
    ]))
    out = iq.query_mnemonic_pdns("example.org", "domain")
    by_type = {r["type"]: r for r in out["records"]}
    hostile = by_type["?"]     # câu trả lời sau khi làm sạch không còn là một địa chỉ IP, nên không thể là bản ghi A
    assert hostile["query"] == "evil<img src=x onerror=alert(1)>.example.org", "giữ nguyên để hiển thị; thoát HTML là việc của giao diện"
    assert hostile["answer"] == "1.2.3.4 [31m"
    assert len(by_type["CNAME"]["query"]) == 253 and len(by_type["CNAME"]["answer"]) == 300 and by_type["CNAME"]["answer"] == "a" * 300
    assert by_type["TXT"]["query"] == "t.example.org" and by_type["TXT"]["answer"] == "v=spf1 include:_SPF.Example.org ~all", "TXT giữ hoa thường của câu trả lời"
    for rec in out["records"]:
        for field in ("query", "answer"):
            assert not any(ord(c) < 32 or 0x7F <= ord(c) <= 0x9F for c in rec[field]), (field, rec)


def test_duplicate_rows_are_merged(http):
    a = row("a.example.org", "5.6.7.8", "a", 3, first=1700000000000, last=1710000000000, updated=1710000000000)
    b = row("A.EXAMPLE.ORG", "5.6.7.8", "A", 4, first=1690000000000, last=1705000000000, updated=1720000000000)
    c = row("a.example.org", "5.6.7.9", "a", 1, first=1700000000000, last=1700000000000, updated=1700000000000)
    http.reply = Resp(200, payload([a, b, c]))
    out = iq.query_mnemonic_pdns("5.6.7.8", "ip")
    assert len(out["records"]) == 2
    merged = next(r for r in out["records"] if r["answer"] == "5.6.7.8")
    assert merged["count"] == 7 and merged["first_seen"] == "2023-07-22T04:26:40Z" and merged["last_seen"] == "2024-03-09T16:00:00Z"
    assert out["types"] == {"A": 2}


def test_rows_last_seen_at_the_same_moment_are_ordered_by_how_often_they_were_seen(http):
    same = dict(first=1700000000000, last=1710000000000, updated=1710000000000)
    http.reply = Resp(200, payload([row("rare.example.org", "9.9.9.9", "a", 2, **same), row("busy.example.org", "9.9.9.9", "a", 900, **same),
                                    row("some.example.org", "9.9.9.9", "a", 30, **same)]))
    out = iq.query_mnemonic_pdns("9.9.9.9", "ip")
    assert [r["query"] for r in out["records"]] == ["busy.example.org", "some.example.org", "rare.example.org"]


def test_rows_are_ordered_by_the_last_sighting_not_by_the_last_update(http):
    seen_later = row("seen-later.example.org", "9.9.9.9", "a", 1, first=1600000000000, last=1710000000000, updated=1710000001000)        # thấy 2024-03-09
    updated_later = row("updated-later.example.org", "9.9.9.9", "a", 1, first=1600000000000, last=1700000000000, updated=1720000000000)  # thấy 2023-11-14, cập nhật 2024-07-03
    http.reply = Resp(200, payload([updated_later, seen_later]))
    out = iq.query_mnemonic_pdns("9.9.9.9", "ip")
    assert [r["query"] for r in out["records"]] == ["seen-later.example.org", "updated-later.example.org"]


@pytest.mark.parametrize("newest_first", [True, False])
def test_a_merged_row_is_sorted_by_its_newest_sighting_whichever_copy_came_first(http, newest_first):
    newer = row("dup.example.org", "5.6.7.8", "a", 1, first=1600000000000, last=1710000000000, updated=1710000000000)   # 2024-03-09
    older = row("dup.example.org", "5.6.7.8", "a", 1, first=1600000000000, last=1650000000000, updated=1650000000000)   # 2022-04-15
    middle = row("middle.example.org", "5.6.7.8", "a", 1, first=1600000000000, last=1680000000000, updated=1680000000000)  # 2023-03-28
    http.reply = Resp(200, payload([newer, older, middle] if newest_first else [older, newer, middle]))
    out = iq.query_mnemonic_pdns("5.6.7.8", "ip")
    assert [r["query"] for r in out["records"]] == ["dup.example.org", "middle.example.org"]
    assert out["records"][0]["count"] == 2 and out["records"][0]["last_seen"] == "2024-03-09T16:00:00Z"


def test_the_type_summary_keeps_at_most_twelve_kinds_and_the_commonest_first(http):
    rows = [row(f"h{i:02d}.example.org", "ns1.example.org", f"t{i:02d}", 1, first=1600000000000, last=1700000000000 + i, updated=1700000000000 + i) for i in range(15)]
    rows += [row("extra.example.org", "ns1.example.org", "t14", 1, first=1600000000000, last=1700000000000, updated=1700000000000)]
    http.reply = Resp(200, payload(rows))
    out = iq.query_mnemonic_pdns("example.org", "domain")
    assert len(out["records"]) == 16
    assert list(out["types"]) == ["T14"] + [f"T{i:02d}" for i in range(11)] and out["types"]["T14"] == 2


@pytest.mark.parametrize("bad_count", [True, False])
def test_a_boolean_count_is_not_a_number(http, bad_count):
    body = payload([PLATELET])
    body["count"] = bad_count
    http.reply = Resp(200, body)
    out = iq.query_mnemonic_pdns("93.184.216.34", "ip")
    assert out["found"] is True and out["total"] == 1 and type(out["total"]) is int and out["total_capped"] is False


def test_only_the_newest_hundred_rows_are_kept_whatever_order_the_api_used(http):
    rows = [row(f"host{i:03d}.example.org", "9.9.9.9", "a", 1, first=1600000000000, last=1700000000000 + i * 60000, updated=1700000000000 + i * 60000)
            for i in range(150)]
    random.Random(7).shuffle(rows)
    http.reply = Resp(200, payload(rows))
    out = iq.query_mnemonic_pdns("9.9.9.9", "ip")
    names = [r["query"] for r in out["records"]]
    assert len(names) == 100 and names[0] == "host149.example.org" and names[-1] == "host050.example.org"
    assert names == sorted(names, reverse=True)
    assert out["total"] == 150 and out["truncated"] is True and out["total_capped"] is False
    assert out["types"] == {"A": 150}, "tổng hợp loại tính trên cả trang đã lấy, không chỉ phần hiển thị"


def test_the_total_is_what_the_api_says_but_never_below_the_rows_we_hold(http):
    rows = [row(f"host{i}.example.org", "9.9.9.9", "a", 1, first=1600000000000, last=1700000000000 + i, updated=1700000000000 + i) for i in range(5)]
    http.reply = Resp(200, payload(rows, count=3))
    assert iq.query_mnemonic_pdns("9.9.9.9", "ip")["total"] == 5
    iq.B3_CACHE.clear()
    http.reply = Resp(200, payload(rows, count=997))
    out = iq.query_mnemonic_pdns("9.9.9.9", "ip")
    assert out["total"] == 997 and out["total_capped"] is False and out["truncated"] is True
    iq.B3_CACHE.clear()
    http.reply = Resp(200, payload(rows, count=1000))
    assert iq.query_mnemonic_pdns("9.9.9.9", "ip")["total_capped"] is True


def test_a_complete_small_answer_is_not_marked_truncated(http):
    out = iq.query_mnemonic_pdns("93.184.216.34", "ip")
    assert out["total"] == 1 and out["truncated"] is False and len(out["records"]) == 1


def test_the_stored_answer_has_no_private_sort_key(http):
    out = iq.query_mnemonic_pdns("93.184.216.34", "ip")
    assert all(set(r) == {"query", "type", "answer", "count", "first_seen", "last_seen"} for r in out["records"])


# ── Đấu nối vào luồng tra cứu chính ──────────────────────────────────────────────────

def test_mnemonic_pdns_is_a_keyless_passive_domain_and_ip_source():
    meta = iq.SOURCE_CAPABILITIES["mnemonic_pdns"]
    assert meta["label"] == SOURCE and meta["key"] is None and meta["passive_only"] is True and meta["submission"] is False
    assert meta["requires_api_key"] is False and meta["optional_api_key"] is False and meta["category"] == "dns_infrastructure"
    assert meta["domain"] is True and meta["ip"] is True
    assert not any(meta[t] for t in ("hash", "url", "keyword", "infra", "threat_actor"))
    assert "mnemonic_pdns" in iq.ALLOWED_SOURCES["domain"] and "mnemonic_pdns" in iq.ALLOWED_SOURCES["ip"]
    for kind in ("hash", "url", "keyword", "infra"):
        assert "mnemonic_pdns" not in iq.ALLOWED_SOURCES.get(kind, set())


def test_domain_and_ip_lookups_run_it_when_it_is_selected(monkeypatch):
    seen = []
    monkeypatch.setattr(iq, "query_mnemonic_pdns", lambda value, kind: seen.append((value, kind)) or {"source": SOURCE, "kind": kind, "found": False})
    domain = iq.do_domain_intel("WWW.Example.COM.", sources=["mnemonic_pdns"])
    ip = iq.do_ip_intel("8.8.8.8", sources=["mnemonic_pdns"])
    assert seen == [("www.example.com", "domain"), ("8.8.8.8", "ip")]
    assert domain["mnemonic_pdns"]["kind"] == "domain" and ip["mnemonic_pdns"]["kind"] == "ip"
    assert domain["sources_queried"] == ["mnemonic_pdns"] and ip["sources_queried"] == ["mnemonic_pdns"]


def test_it_is_only_asked_when_selected(monkeypatch):
    monkeypatch.setattr(iq, "query_mnemonic_pdns", lambda *a, **k: pytest.fail("không được hỏi khi không chọn"))
    monkeypatch.setattr(iq, "query_crtsh", lambda d: {"source": "crt.sh"})
    monkeypatch.setattr(iq, "query_feodotracker_ip", lambda ip: {"source": "Feodo Tracker"})
    assert "mnemonic_pdns" not in iq.do_domain_intel("example.com", sources=["crtsh"])
    assert "mnemonic_pdns" not in iq.do_ip_intel("8.8.8.8", sources=["feodotracker"])


@pytest.mark.parametrize("lookup,args", [("do_url_intel", ("http://example.com/a",)), ("do_hash_intel", ("d" * 32,))])
def test_other_lookups_never_run_it(monkeypatch, lookup, args):
    monkeypatch.setattr(iq, "query_mnemonic_pdns", lambda *a, **k: pytest.fail("chỉ dành cho tên miền và IP"))
    assert "mnemonic_pdns" not in getattr(iq, lookup)(*args, sources=["mnemonic_pdns"])


def test_the_real_lookup_path_returns_a_json_safe_answer(http):
    res = iq.do_ip_intel("93.184.216.34", sources=["mnemonic_pdns"])
    assert res["mnemonic_pdns"]["found"] is True and res["sources_queried"] == ["mnemonic_pdns"]
    json.dumps(res)


def test_the_source_metadata_endpoint_lists_it(client):
    sources = client.get("/api/meta/sources").json()
    flat = sources if isinstance(sources, list) else [s for group in sources.values() for s in (group if isinstance(group, list) else [])]
    entry = next((s for s in flat if isinstance(s, dict) and s.get("id") == "mnemonic_pdns"), None)
    assert entry is not None, "nguồn mới phải có trong /api/meta/sources để giao diện hiện ô chọn"
    assert entry["label"] == SOURCE
