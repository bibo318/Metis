"""Team Cymru MHR: hash MD5/SHA-1 đã được các CSDL chống virus báo là mã độc, hỏi qua DNS TXT bằng DNS-over-HTTPS, không cần khóa.

Dạng JSON dưới đây lấy từ câu trả lời thật: Cloudflare bọc nội dung TXT trong dấu nháy (`"\\"1797018267 100\\""`) còn Google trả nguyên văn; hash chưa từng thấy là
Status 3 (NXDOMAIN); SHA-256 (64 ký tự) vượt giới hạn 63 ký tự của một nhãn DNS nên dịch vụ trả HTTP 400. Trên dữ liệu thật MD5 của tệp rỗng có bản ghi 91%
(từ 2015) còn SHA-1 của nó thì không, nên mã chỉ báo lại tỷ lệ phát hiện và không tự kết luận.
"""
import pytest
import requests

import intel_query as iq

EICAR_MD5 = "44d88612fea8a8f36de82e1278abb02f"
EICAR_SHA1 = "3395856ce81f2b7382dee72602f798b642f14140"
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
ZONE = "malware.hash.cymru.com"
SEEN_TS = 1797018267                      # 2026-12-11T19:44:27Z
SEEN_ISO = "2026-12-11T19:44:27Z"


class Resp:
    def __init__(self, status=200, payload=None, bad_json=False):
        self.status_code = status
        self._payload = payload
        self._bad_json = bad_json

    def json(self):
        if self._bad_json:
            raise ValueError("not json")
        return self._payload


def txt_answer(name, data, quoted=True):
    return {"name": name, "type": 16, "TTL": 86400, "data": f'"{data}"' if quoted else data}


def cloudflare(name, data):
    """Câu trả lời của cloudflare-dns.com: TXT nằm trong dấu nháy."""
    return Resp(200, {"Status": 0, "TC": False, "RD": True, "RA": True, "AD": False, "CD": False, "Question": [{"name": name, "type": 16}],
                      "Answer": [txt_answer(name, data)]})


def google(name, data):
    """Câu trả lời của dns.google: TXT nguyên văn, kèm Comment dạng chuỗi."""
    return Resp(200, {"Status": 0, "TC": False, "RD": True, "RA": True, "AD": False, "CD": False, "Question": [{"name": name + ".", "type": 16}],
                      "Answer": [txt_answer(name + ".", data, quoted=False)], "Comment": "Response from 216.31.2.231."})


NXDOMAIN = Resp(200, {"Status": 3, "TC": False, "RD": True, "RA": True, "AD": False, "CD": False,
                      "Authority": [{"name": "hash.cymru.com.", "type": 6, "TTL": 900, "data": "ns1.hash.cymru.com. webmaster.cymru.com. 1616095030 1800 900 86400 900"}],
                      "Comment": "Response from 216.31.2.230."})


def name_of(value):
    return f"{value}.{ZONE}"


@pytest.fixture(autouse=True)
def clean_cache():
    iq.B3_CACHE.clear()
    yield
    iq.B3_CACHE.clear()


@pytest.fixture
def http(monkeypatch):
    """Ghi lại mọi yêu cầu HTTP. `http.replies` là danh sách trả lời lần lượt (phần tử cuối lặp lại); mỗi phần tử là Resp hoặc một Exception để ném."""
    state = {"calls": [], "replies": [cloudflare(name_of(EICAR_MD5), f"{SEEN_TS} 100")]}

    def fake_get(url, **kwargs):
        state["calls"].append({"url": url, **kwargs})
        replies = state["replies"]
        reply = replies.pop(0) if len(replies) > 1 else replies[0]
        if isinstance(reply, Exception):
            raise reply
        return reply

    monkeypatch.setattr(iq.requests, "get", fake_get)

    class Handle:
        calls = state["calls"]

        @property
        def replies(self):
            return state["replies"]

        @replies.setter
        def replies(self, value):
            state["replies"] = list(value)

    return Handle()


# ── Chuẩn hóa kết quả ───────────────────────────────────────────────────────────────────────────────────────

def test_a_detected_hash_is_normalized_and_asked_in_the_expected_way(http):
    out = iq.query_cymru_mhr(EICAR_MD5)
    assert out == {
        "source": "Team Cymru MHR", "hash": EICAR_MD5, "hash_type": "md5", "service_url": "https://team-cymru.com/community-services/mhr/",
        "found": True, "detection_percent": 100, "last_seen": SEEN_ISO, "resolver": "Cloudflare",
    }
    call = http.calls[0]
    assert call["url"] == "https://cloudflare-dns.com/dns-query"
    assert call["params"] == {"name": name_of(EICAR_MD5), "type": "TXT"}
    assert call["headers"]["Accept"] == "application/dns-json", "cloudflare-dns.com trả 400 khi Accept có nhiều giá trị"
    assert call["headers"]["User-Agent"].startswith("Metis-")
    assert call["timeout"] == (5, 10)
    assert len(http.calls) == 1


def test_sha1_is_supported_and_input_is_normalized(http):
    http.replies = [cloudflare(name_of(EICAR_SHA1), f"{SEEN_TS} 97")]
    out = iq.query_cymru_mhr(f"  {EICAR_SHA1.upper()}\n")
    assert out["hash"] == EICAR_SHA1 and out["hash_type"] == "sha1" and out["detection_percent"] == 97
    assert http.calls[0]["params"]["name"] == name_of(EICAR_SHA1), "tên DNS luôn là chữ thường"


@pytest.mark.parametrize("txt", [
    f"{SEEN_TS} 100", f"  {SEEN_TS}   100  ", f"{SEEN_TS}\t100", '"%d 100"' % SEEN_TS, '"17970182" "67 100"', ' "%d 100" ' % SEEN_TS,
])
def test_txt_variants_are_read(http, txt):
    http.replies = [Resp(200, {"Status": 0, "Answer": [{"name": "x", "type": 16, "TTL": 1, "data": txt}]})]
    out = iq.query_cymru_mhr(EICAR_MD5)
    assert out["found"] is True and out["detection_percent"] == 100 and out["last_seen"] == SEEN_ISO, txt


@pytest.mark.parametrize("txt", [
    "", "garbage", str(SEEN_TS), f"{SEEN_TS} 101", f"{SEEN_TS} -5", f"{SEEN_TS} 10.5", f"abc {SEEN_TS}", f"{SEEN_TS} 100 extra", '"1797018267" "100"',
    f"{'9' * 13} 50", "٣ ٤", "١٧٩٧٠١٨٢٦٧ ١٠٠", "１７９７０１８２６７ １００", f"{SEEN_TS}\n100", f"{SEEN_TS}\u00a0100",
])
def test_unreadable_records_are_errors_and_are_not_cached(http, txt):
    http.replies = [Resp(200, {"Status": 0, "Answer": [{"name": "x", "type": 16, "TTL": 1, "data": txt}]})]
    out = iq.query_cymru_mhr(EICAR_MD5)
    assert out == {"error": "Team Cymru MHR: unexpected response"}, txt
    iq.query_cymru_mhr(EICAR_MD5)
    assert len(http.calls) == 2, "lỗi không bao giờ được nhớ"


def test_zero_detection_is_a_real_record(http):
    http.replies = [cloudflare(name_of(EICAR_MD5), f"{SEEN_TS} 0")]
    out = iq.query_cymru_mhr(EICAR_MD5)
    assert out["found"] is True and out["detection_percent"] == 0


def test_only_the_first_txt_record_counts_and_other_types_are_ignored(http):
    http.replies = [Resp(200, {"Status": 0, "Answer": [
        {"name": "x", "type": 1, "TTL": 1, "data": "127.0.0.2"},
        {"name": "x", "type": 16, "TTL": 1, "data": f"{SEEN_TS} 42"},
        {"name": "x", "type": 16, "TTL": 1, "data": f"{SEEN_TS} 99"},
    ]})]
    assert iq.query_cymru_mhr(EICAR_MD5)["detection_percent"] == 42


@pytest.mark.parametrize("ts, expected", [
    (946684800, "2000-01-01T00:00:00Z"), (946684799, ""), (0, ""), (1, ""), (SEEN_TS, SEEN_ISO),
    (999_999_999_999, ""),
])
def test_last_seen_is_only_shown_for_a_plausible_time(monkeypatch, http, ts, expected):
    monkeypatch.setattr(iq.time, "time", lambda: 1_800_000_000.0)
    http.replies = [cloudflare(name_of(EICAR_MD5), f"{ts} 50")]
    out = iq.query_cymru_mhr(EICAR_MD5)
    assert out["found"] is True and out["detection_percent"] == 50 and out["last_seen"] == expected, ts


def test_a_time_a_day_or_more_in_the_future_is_dropped(monkeypatch, http):
    monkeypatch.setattr(iq.time, "time", lambda: 1_800_000_000.0)
    http.replies = [cloudflare(name_of(EICAR_MD5), "1800086400 50")]            # đúng một ngày sau: vẫn nhận (lệch đồng hồ)
    assert iq.query_cymru_mhr(EICAR_MD5)["last_seen"] != ""
    iq.B3_CACHE.clear()
    http.replies = [cloudflare(name_of(EICAR_MD5), "1800086401 50")]
    assert iq.query_cymru_mhr(EICAR_MD5)["last_seen"] == ""


# ── Hash chưa từng thấy ─────────────────────────────────────────────────────────────────────────────────────

def test_a_hash_that_was_never_seen_is_found_false_and_says_it_is_not_proof_of_safety(http):
    unknown = "0123456789abcdef0123456789abcdef"
    http.replies = [NXDOMAIN]
    out = iq.query_cymru_mhr(unknown)
    assert out["found"] is False and out["hash"] == unknown and out["hash_type"] == "md5" and out["resolver"] == "Cloudflare"
    assert "does not make the file safe" in out["message"]
    assert "detection_percent" not in out and "error" not in out


@pytest.mark.parametrize("payload", [
    {"Status": 0},                                                                                        # NOERROR nhưng không có bản ghi nào
    {"Status": 0, "Answer": []},
    {"Status": 0, "Answer": [{"name": "x", "type": 1, "TTL": 5, "data": "1.2.3.4"}]},                    # chỉ có bản ghi A
    {"Status": 0, "Answer": "không phải danh sách"},
    {"Status": 0, "Answer": [None, 5, "x", {"type": "16", "data": "1 2"}, {"type": 16}]},
])
def test_an_answer_without_a_txt_record_is_an_error_not_a_miss(http, payload):
    http.replies = [Resp(200, payload)]
    assert iq.query_cymru_mhr(EICAR_MD5) == {"error": "Team Cymru MHR: unexpected response"}
    iq.query_cymru_mhr(EICAR_MD5)
    assert len(http.calls) == 2, "không được nhớ một câu trả lời bất thường như thể hash không có"


# ── Đầu vào không hợp lệ: không bao giờ chạm tới mạng ─────────────────────────────────────────────────────────

@pytest.mark.parametrize("value", [
    EICAR_SHA256, "a" * 128, "a" * 96, "g" * 32, "a" * 31, "a" * 33, "a" * 39, "a" * 41, "", "   ", None, 12345, b"a" * 32, ["a" * 32],
    "a" * 31 + ".", "a" * 16 + " " + "a" * 15, "a" * 30 + "\n\n", "../" + "a" * 29, "a" * 32 + ".evil.example",
])
def test_unsupported_or_malformed_hashes_are_rejected_without_any_request(http, value):
    out = iq.query_cymru_mhr(value)
    assert "error" in out and "only MD5 and SHA-1" in out["error"], value
    assert http.calls == []


def test_the_name_asked_is_always_the_hash_plus_the_fixed_zone(http):
    for value in (EICAR_MD5, EICAR_SHA1, "0" * 32):
        iq.B3_CACHE.clear()
        iq.query_cymru_mhr(value)
    assert [c["params"]["name"] for c in http.calls] == [name_of(EICAR_MD5), name_of(EICAR_SHA1), name_of("0" * 32)]
    assert {c["url"] for c in http.calls} == {"https://cloudflare-dns.com/dns-query"}


# ── Điểm cuối DNS-over-HTTPS: cố định, có dự phòng ──────────────────────────────────────────────────────────

def test_the_resolvers_are_fixed_https_endpoints():
    assert iq.DOH_ENDPOINTS == (("Cloudflare", "https://cloudflare-dns.com/dns-query"), ("Google", "https://dns.google/resolve"))


@pytest.mark.parametrize("failure", [
    requests.exceptions.Timeout("x"), requests.exceptions.ConnectionError("x"), RuntimeError("x"),
    Resp(500, {}), Resp(429, {}), Resp(400, {}), Resp(200, None, bad_json=True), Resp(200, ["không phải dict"]), Resp(200, {}),
    Resp(200, {"Status": 2}), Resp(200, {"Status": 5}), Resp(200, {"Status": True}), Resp(200, {"Status": False}), Resp(200, {"Status": "0"}), Resp(200, {"Status": None}), Resp(200, {"Status": 0.0}),
])
def test_a_failing_resolver_falls_back_to_the_next_one(http, failure):
    http.replies = [failure, google(name_of(EICAR_MD5), f"{SEEN_TS} 88")]
    out = iq.query_cymru_mhr(EICAR_MD5)
    assert out["found"] is True and out["detection_percent"] == 88 and out["resolver"] == "Google"
    assert [c["url"] for c in http.calls] == ["https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"]


def test_an_nxdomain_from_the_first_resolver_is_final(http):
    http.replies = [NXDOMAIN]
    assert iq.query_cymru_mhr("0123456789abcdef0123456789abcdef")["found"] is False
    assert len(http.calls) == 1, "NXDOMAIN là một câu trả lời, không phải lỗi: không hỏi tiếp điểm cuối khác"


def test_when_every_resolver_fails_the_error_names_each_and_never_the_hash(http):
    http.replies = [requests.exceptions.Timeout("slow"), Resp(500, {})]
    out = iq.query_cymru_mhr(EICAR_MD5)
    assert out == {"error": "Team Cymru MHR: DNS lookup failed (Cloudflare timed out; Google HTTP 500)"}
    assert EICAR_MD5 not in out["error"]
    http.replies = [RuntimeError("secret detail"), Resp(200, None, bad_json=True)]
    out = iq.query_cymru_mhr(EICAR_MD5)
    assert out == {"error": "Team Cymru MHR: DNS lookup failed (Cloudflare request failed (RuntimeError); Google malformed response)"}
    assert "secret detail" not in out["error"], "chỉ tên lớp lỗi, không lộ nội dung (có thể chứa tên máy chủ hay cấu hình proxy)"


def test_errors_are_never_cached(http):
    http.replies = [Resp(500, {}), Resp(500, {}), cloudflare(name_of(EICAR_MD5), f"{SEEN_TS} 100")]
    assert "error" in iq.query_cymru_mhr(EICAR_MD5)
    assert iq.query_cymru_mhr(EICAR_MD5)["found"] is True, "lần sau hỏi lại và có kết quả"
    assert len(http.calls) == 3


def test_doh_query_keeps_only_well_formed_answers_and_comments(http):
    http.replies = [Resp(200, {"Status": 0, "Answer": [
        {"name": "a", "type": 16, "TTL": 60, "data": "x" * 900}, {"name": "b", "type": 1, "TTL": "60", "data": "1.2.3.4"}, {"type": 16, "data": 5}, None, "x",
        {"type": True, "data": "y"},
    ], "Comment": ["EDE(16): Censored", "", 7, "  b  "]})]
    out = iq._doh_query("example.com", "A")
    assert out["resolver"] == "Cloudflare" and out["status"] == 0
    assert [(a["type"], a["ttl"], len(a["data"])) for a in out["answers"]] == [(16, 60, 512), (1, None, 7)]
    assert out["comment"] == ["EDE(16): Censored", "b"]
    http.replies = [Resp(200, {"Status": 0, "Answer": [], "Comment": "Response from 216.31.2.231."})]
    assert iq._doh_query("example.com", "A")["comment"] == ["Response from 216.31.2.231."]
    http.replies = [Resp(200, {"Status": 0, "Answer": [{"type": 16, "TTL": 1, "data": "x"}] * 50})]
    assert len(iq._doh_query("example.com", "TXT")["answers"]) == 20, "tối đa 20 bản ghi"
    http.replies = [Resp(200, {"Status": 0, "Answer": [], "Comment": [f"ghi chú {i}" for i in range(8)] + ["z" * 300]})]
    notes = iq._doh_query("example.com", "A")["comment"]
    assert notes == [f"ghi chú {i}" for i in range(5)], "tối đa 5 ghi chú"
    http.replies = [Resp(200, {"Status": 0, "Answer": [], "Comment": ["z" * 300]})]
    assert iq._doh_query("example.com", "A")["comment"] == ["z" * 200], "mỗi ghi chú tối đa 200 ký tự"


@pytest.mark.parametrize("data, expected", [
    ('"1797018267 100"', "1797018267 100"), ("1797018267 100", "1797018267 100"), ('  "a" "b"  ', "ab"), ('""', ""), ("", ""), (None, ""), (5, ""), (["x"], ""),
])
def test_txt_content_is_unwrapped(data, expected):
    assert iq._doh_txt(data) == expected


# ── Bộ nhớ đệm ──────────────────────────────────────────────────────────────────────────────────────────────

def test_hits_and_misses_are_cached(http):
    first = iq.query_cymru_mhr(EICAR_MD5)
    second = iq.query_cymru_mhr(EICAR_MD5.upper())
    assert first == second and len(http.calls) == 1
    http.replies = [NXDOMAIN]
    iq.query_cymru_mhr("0123456789abcdef0123456789abcdef")
    iq.query_cymru_mhr("0123456789abcdef0123456789abcdef")
    assert len(http.calls) == 2


def test_a_hit_is_kept_for_six_hours_and_a_miss_for_thirty_minutes(monkeypatch, http):
    clock = {"now": 1_800_000_000.0}
    monkeypatch.setattr(iq.time, "time", lambda: clock["now"])
    iq.query_cymru_mhr(EICAR_MD5)
    clock["now"] += iq.B3_TTL["hit"] - 1
    iq.query_cymru_mhr(EICAR_MD5)
    assert len(http.calls) == 1
    clock["now"] += 2                                                  # quá 6 giờ: tỷ lệ phát hiện có thể đã tăng, hỏi lại
    iq.query_cymru_mhr(EICAR_MD5)
    assert len(http.calls) == 2
    http.replies = [NXDOMAIN]
    unknown = "0123456789abcdef0123456789abcdef"
    iq.query_cymru_mhr(unknown)
    clock["now"] += iq.B3_TTL["miss"] - 1
    iq.query_cymru_mhr(unknown)
    assert len(http.calls) == 3
    clock["now"] += 2                                                  # mẫu mới thường chưa có ngay: sau 30 phút hỏi lại
    iq.query_cymru_mhr(unknown)
    assert len(http.calls) == 4
    assert iq.B3_TTL["hit"] == 21600 and iq.B3_TTL["miss"] == 1800     # docs/ioc-lookup.md nói "6 giờ" và "30 phút"


# ── Nối vào luồng tra cứu chính ─────────────────────────────────────────────────────────────────────────────

def _fake(label):
    def inner(*args, **kwargs):
        return {"source": label, "args": list(args)}
    return inner


@pytest.mark.parametrize("value, kind", [(EICAR_MD5, "md5"), (EICAR_SHA1, "sha1")])
def test_hash_lookup_runs_mhr_for_md5_and_sha1(monkeypatch, value, kind):
    monkeypatch.setattr(iq, "query_cymru_mhr", _fake("Team Cymru MHR"))
    res = iq.do_hash_intel(value, sources=["cymru_mhr"])
    assert res["cymru_mhr"]["args"] == [value] and res["hash_algorithm"] == kind
    assert res["sources_queried"] == ["cymru_mhr"]


@pytest.mark.parametrize("value", [EICAR_SHA256, "a" * 128, "a" * 96])
def test_mhr_is_silently_skipped_for_other_algorithms(monkeypatch, value):
    monkeypatch.setattr(iq, "query_cymru_mhr", _fake("Team Cymru MHR"))
    res = iq.do_hash_intel(value, sources=["cymru_mhr"])
    assert "cymru_mhr" not in res, "SHA-256 dài hơn một nhãn DNS: bỏ qua thay vì hiện một thẻ lỗi"


def test_mhr_is_only_asked_when_selected(monkeypatch):
    monkeypatch.setattr(iq, "query_cymru_mhr", _fake("Team Cymru MHR"))
    monkeypatch.setattr(iq, "query_circl_hashlookup", _fake("CIRCL hashlookup"))
    res = iq.do_hash_intel(EICAR_MD5, sources=["circl_hashlookup"])
    assert "cymru_mhr" not in res and "circl_hashlookup" in res


def test_mhr_is_registered_as_a_keyless_hash_only_source():
    meta = iq.SOURCE_CAPABILITIES["cymru_mhr"]
    assert meta["label"] == "Team Cymru MHR" and meta["key"] is None and meta["passive_only"] is True
    assert meta["requires_api_key"] is False and meta["hash"] is True and meta["category"] == "malware"
    assert not any(meta[t] for t in ("ip", "domain", "url", "keyword", "infra"))
    assert "cymru_mhr" in iq.ALLOWED_SOURCES["hash"]
    for kind in ("ip", "domain", "url", "keyword", "infra"):
        assert "cymru_mhr" not in iq.ALLOWED_SOURCES[kind]


def test_the_source_metadata_endpoint_lists_it_for_hashes_only(client):
    sources = client.get("/api/meta/sources").json()
    assert any(s.get("id") == "cymru_mhr" and s.get("label") == "Team Cymru MHR" for s in sources["hash"]), "giao diện cần mục này để hiện ô chọn"
    for kind in ("ip", "domain", "url", "keyword", "infra"):
        assert all(s.get("id") != "cymru_mhr" for s in sources[kind]), kind


def test_the_main_hash_route_returns_the_normalized_card_data(client, http):
    answer = client.post("/api/query/hash", json={"indicator": EICAR_MD5.upper(), "sources": ["cymru_mhr"]})
    assert answer.status_code == 200, answer.text
    body = answer.json()
    assert body["cymru_mhr"]["found"] is True and body["cymru_mhr"]["detection_percent"] == 100 and body["cymru_mhr"]["hash"] == EICAR_MD5
    assert body["sources_queried"] == ["cymru_mhr"]


def test_the_main_hash_route_does_not_query_mhr_for_sha256(client, http):
    answer = client.post("/api/query/hash", json={"indicator": EICAR_SHA256, "sources": ["cymru_mhr"]})
    assert answer.status_code == 200, answer.text
    assert "cymru_mhr" not in answer.json()
    assert http.calls == []
