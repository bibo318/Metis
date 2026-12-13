"""RansomLook.io telemetry torrent: IP từng xuất hiện trong swarm của các torrent rò rỉ dữ liệu do nhóm ransomware đăng. Không cần khóa.

Dạng JSON dưới đây lấy từ câu trả lời thật của www.ransomlook.io (2026-12-13, đã rút gọn danh sách torrent):
  - GET /api/torrent/ip/<ip> trả 200 {ip, enrichment: {asn, asn_org, country, ptr, fetched_at}, seen_count, seed_count, torrents: [{name, infohash, groups, is_seeder,
    last_peers_count, last_scan}]}; khi chưa thấy IP thì trả 404 KÈM thân JSON cùng dạng với `torrents` rỗng (đó là "không có dữ liệu", không phải lỗi);
  - GET /api/torrent/ip/<ip>/timeline?days=30 trả 200 {days, ip, series: [{day, seen, seed}]}, kể cả với IP lạ (toàn số 0).
Hàm cũ của dự án không hề được gọi, nuốt mọi lỗi thành "không có dữ liệu" và đọc các khóa `torrent`/`timeline` không có trong API thật.
"""
import json
import os

import pytest

import ai_case_service as ai_case
import intel_query as iq

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IP = "31.200.249.244"


def tor(i, group="akira", seeder=False, peers=0, scan="2026-12-13T02:45:35Z", name=None):
    return {"groups": [group], "infohash": f"{i:040x}", "is_seeder": seeder, "last_peers_count": peers, "last_scan": scan,
            "name": name if name is not None else f"victim{i}.com"}


TORRENTS = [
    tor(1, "akira", False, 0, "2026-12-13T02:45:35Z", "wrightmw"),
    tor(2, "n0n", True, 1, "2026-12-13T02:45:35Z", "xinos-leak.zip"),
    tor(3, "akira", True, 0, "2026-12-13T02:45:35Z", "vectorengineering.net"),
    tor(4, "clop", False, 3, "2026-12-06T02:25:34Z", "old.example"),
]
HIT = {
    "enrichment": {"_schema": 2, "asn": "216158", "asn_org": "TeleportMedia-AS - Teleport Rus LLC", "country": "RU", "fetched_at": "2026-12-09T22:07:01Z", "ip": IP, "ptr": None},
    "ip": IP, "seed_count": 651, "seen_count": 2516, "torrents": TORRENTS,
}
TIMELINE = {"days": 30, "ip": IP, "series": [{"day": "2026-11-13", "seen": 18, "seed": 3}, {"day": "2026-11-14", "seen": 26, "seed": 2}, {"day": "2026-12-13", "seen": 1, "seed": 1}]}
NOT_SEEN = {"ip": "8.8.8.8", "enrichment": {}, "torrents": [], "seen_count": 0, "seed_count": 0}


class Resp:
    def __init__(self, status=200, payload=None, json_error=None):
        self.status_code = status
        self._payload = payload
        self._json_error = json_error

    def json(self):
        if self._json_error is not None:
            raise self._json_error
        return self._payload


@pytest.fixture(autouse=True)
def clean_cache():
    iq.B3_CACHE.clear()
    yield
    iq.B3_CACHE.clear()


@pytest.fixture
def http(monkeypatch):
    """Ghi lại mọi yêu cầu HTTP. `http.main` là câu trả lời cho /api/torrent/ip/<ip>, `http.timeline` cho .../timeline (một Resp hoặc một ngoại lệ để ném)."""
    state = {"calls": [], "main": Resp(200, HIT), "timeline": Resp(200, TIMELINE)}

    def fake_get(url, **kwargs):
        state["calls"].append({"url": url, **kwargs})
        reply = state["timeline" if url.endswith("/timeline") else "main"]
        if isinstance(reply, BaseException):
            raise reply
        return reply

    monkeypatch.setattr(iq.requests, "get", fake_get)

    class Handle:
        calls = state["calls"]

        main = property(lambda self: state["main"], lambda self, v: state.__setitem__("main", v))
        timeline = property(lambda self: state["timeline"], lambda self, v: state.__setitem__("timeline", v))

        def urls(self):
            return [c["url"] for c in state["calls"]]

    return Handle()


def ttl_of(ip=IP):
    return iq.B3_CACHE[f"ransomlook_ip:{ip}"][2]


# ── Chuẩn hóa một IP có dữ liệu ─────────────────────────────────────────────────

def test_an_ip_seen_in_swarms_is_normalized(http):
    out = iq.query_ransomlook_ip(IP)
    assert out["found"] is True and out["source"] == "RansomLook.io" and out["ip"] == IP
    assert out["service_url"] == f"https://www.ransomlook.io/api/torrent/ip/{IP}"
    assert (out["seen_count"], out["seed_count"]) == (2516, 651)
    assert (out["torrent_total"], out["seeding_torrents"], out["group_total"]) == (4, 2, 3)
    assert out["sampled"] is False
    assert out["latest_scan"] == "2026-12-13T02:45:35Z"
    assert (out["asn"], out["asn_org"], out["country"], out["ptr"]) == ("216158", "TeleportMedia-AS - Teleport Rus LLC", "RU", "")
    assert out["timeline_failed"] is False
    assert out["timeline"] == [{"day": "2026-11-13", "seen": 18, "seed": 3}, {"day": "2026-11-14", "seen": 26, "seed": 2}, {"day": "2026-12-13", "seen": 1, "seed": 1}]
    assert "torrent" not in out, "khóa của hàm cũ (không có trong API thật) không được quay lại"


def test_groups_put_the_ones_the_ip_seeds_first(http):
    """Seeder là vai trò mang nghĩa, nên nhóm có seeder xếp trước, rồi tới nhiều torrent hơn, rồi theo tên."""
    out = iq.query_ransomlook_ip(IP)
    assert [(g["group"], g["torrents"], g["seeding"], g["last_scan"]) for g in out["groups"]] == [
        ("akira", 2, 1, "2026-12-13T02:45:35Z"), ("n0n", 1, 1, "2026-12-13T02:45:35Z"), ("clop", 1, 0, "2026-12-06T02:25:34Z")]


def test_torrents_list_seeders_first_then_the_newest_scan(http):
    out = iq.query_ransomlook_ip(IP)
    assert [t["name"] for t in out["torrents"]] == ["xinos-leak.zip", "vectorengineering.net", "wrightmw", "old.example"]
    first = out["torrents"][0]
    assert first == {"name": "xinos-leak.zip", "infohash": f"{2:040x}", "groups": ["n0n"], "seeder": True, "peers": 1, "last_scan": "2026-12-13T02:45:35Z"}


def test_the_requests_are_plain_reads_of_the_fixed_host(http):
    iq.query_ransomlook_ip(IP)
    assert http.urls() == [f"https://www.ransomlook.io/api/torrent/ip/{IP}", f"https://www.ransomlook.io/api/torrent/ip/{IP}/timeline"]
    main, timeline = http.calls
    assert main["timeout"] == (5, 20) and main["allow_redirects"] is False and main["headers"]["User-Agent"].startswith("Metis-")
    assert timeline["params"] == {"days": 30} and timeline["timeout"] == (5, 15) and timeline["allow_redirects"] is False


def test_an_ipv6_address_is_looked_up_in_canonical_form(http):
    http.main = Resp(404, {**NOT_SEEN, "ip": "2606:4700:4700::1111"})
    out = iq.query_ransomlook_ip("2606:4700:4700:0:0:0:0:1111")
    assert out["found"] is False and out["ip"] == "2606:4700:4700::1111"
    assert http.urls() == ["https://www.ransomlook.io/api/torrent/ip/2606:4700:4700::1111"]


# ── Chưa thấy IP không phải lỗi ─────────────────────────────────────────────────

def test_an_ip_that_was_not_seen_is_not_found_and_not_an_error(http):
    http.main = Resp(404, NOT_SEEN)
    out = iq.query_ransomlook_ip("8.8.8.8")
    assert out["found"] is False and "error" not in out and "skipped" not in out
    assert "does not make the IP safe" in out["message"]
    assert http.urls() == ["https://www.ransomlook.io/api/torrent/ip/8.8.8.8"], "IP lạ không cần hỏi biểu đồ (API trả toàn số 0)"
    assert ttl_of("8.8.8.8") == iq.B3_TTL["miss"]


def test_a_200_without_torrents_or_sightings_is_also_not_found(http):
    http.main = Resp(200, NOT_SEEN)
    assert iq.query_ransomlook_ip("8.8.8.8")["found"] is False
    assert len(http.calls) == 1
    assert ttl_of("8.8.8.8") == iq.B3_TTL["miss"], "kết quả 'chưa thấy' chỉ giữ ngắn để IP vừa bị quét sớm được thấy lại"


def test_sightings_without_a_torrent_list_still_count_as_found(http):
    http.main = Resp(200, {**HIT, "torrents": []})
    out = iq.query_ransomlook_ip(IP)
    assert out["found"] is True and out["seen_count"] == 2516 and out["torrents"] == [] and out["groups"] == [] and out["torrent_total"] == 0


def test_a_404_that_is_not_the_empty_api_shape_is_an_error(http):
    """Trang HTML 404 (tuyến bị gỡ) hay thân lạ không được đọc thành "chưa thấy IP": thẻ phải báo lỗi, và chữ không được khớp mẫu "not found/404" mà giao diện coi là rỗng."""
    for reply in (Resp(404, None, ValueError("html")), Resp(404, {"message": "Not Found"}), Resp(404, ["x"]), Resp(404, {**NOT_SEEN, "torrents": [{"name": "a"}]})):
        http.main = reply
        out = iq.query_ransomlook_ip(IP)
        assert set(out) == {"error"}, out
        assert "404" not in out["error"] and "not found" not in out["error"].lower()
        iq.B3_CACHE.clear()


# ── Lỗi thật là lỗi ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("status,needle", [(400, "invalid request (400)"), (401, "access denied (401)"), (403, "access denied (403)"), (429, "rate limited (429)"),
                                           (500, "provider error (500)"), (502, "provider error (502)"), (503, "provider error (503)"), (504, "timed out (504)"),
                                           (302, "unexpected status (302)")])
def test_http_failures_are_errors_not_empty_results(http, status, needle):
    http.main = Resp(status, {"error": "x"})
    out = iq.query_ransomlook_ip(IP)
    assert out["error"] == f"RansomLook.io: {needle}" and "found" not in out
    assert len(http.calls) == 1 and f"ransomlook_ip:{IP}" not in iq.B3_CACHE, "lỗi không được lưu đệm"


def test_a_rate_limit_is_flagged_so_the_ui_shows_a_quota_warning(http):
    http.main = Resp(429, {})
    assert iq.query_ransomlook_ip(IP).get("rate_limited") is True


@pytest.mark.parametrize("exc,message", [(iq.requests.exceptions.Timeout(), "RansomLook.io: timed out"),
                                         (iq.requests.exceptions.ConnectionError("dns"), "RansomLook.io: request failed (ConnectionError)"),
                                         (RuntimeError("boom"), "RansomLook.io: request failed (RuntimeError)")])
def test_network_failures_are_errors(http, exc, message):
    http.main = exc
    assert iq.query_ransomlook_ip(IP) == {"error": message}


@pytest.mark.parametrize("reply", [Resp(200, None, ValueError("not json")), Resp(200, None, RecursionError()), Resp(200, ["torrents"]), Resp(200, "text"), Resp(200, {"ip": IP}),
                                   Resp(200, {"torrents": {"a": 1}}), Resp(200, {"torrents": "x"})])
def test_a_200_with_the_wrong_shape_is_an_error(http, reply):
    http.main = reply
    assert iq.query_ransomlook_ip(IP) == {"error": "RansomLook.io: unexpected response shape"}
    assert len(http.calls) == 1


def test_an_error_message_never_contains_the_response_body(http):
    http.main = Resp(500, {"error": "secret-token-123 internal traceback"})
    assert "secret-token-123" not in json.dumps(iq.query_ransomlook_ip(IP))


# ── IP không công khai và đầu vào sai ───────────────────────────────────────────

@pytest.mark.parametrize("ip", ["10.0.0.1", "192.168.1.1", "127.0.0.1", "169.254.1.1", "0.0.0.0", "::1", "fe80::1", "fd00::1", "224.0.0.1", "100.64.0.1"])
def test_non_public_addresses_are_never_sent(http, ip):
    out = iq.query_ransomlook_ip(ip)
    assert out["found"] is False and out["skipped"] is True and "never sent to RansomLook.io" in out["message"]
    assert http.calls == []


@pytest.mark.parametrize("value", ["", "not-an-ip", "999.1.1.1", "1.2.3", "example.com", None, 5, ["8.8.8.8"]])
def test_a_value_that_is_not_an_ip_is_an_error_and_sends_nothing(http, value):
    assert iq.query_ransomlook_ip(value) == {"error": "RansomLook.io: a valid IP address is required."}
    assert http.calls == []


# ── Biểu đồ 30 ngày là phần phụ ─────────────────────────────────────────────────

@pytest.mark.parametrize("reply", [Resp(500, {}), Resp(404, {}), Resp(200, None, ValueError("x")), Resp(200, None, RecursionError()), Resp(200, {"series": "x"}), Resp(200, ["x"]),
                                   Resp(500, TIMELINE), Resp(404, TIMELINE), Resp(429, TIMELINE), Resp(302, TIMELINE),
                                   iq.requests.exceptions.Timeout(), iq.requests.exceptions.ConnectionError(), RuntimeError("boom")])
def test_a_failing_timeline_keeps_the_rest_of_the_answer(http, reply):
    http.timeline = reply
    out = iq.query_ransomlook_ip(IP)
    assert out["found"] is True and out["torrent_total"] == 4
    assert out["timeline"] == [] and out["timeline_failed"] is True
    assert ttl_of() == iq.B3_TTL["transient"], "thiếu biểu đồ thì chỉ giữ rất ngắn để lần sau thử lại"


def test_a_good_answer_is_kept_for_an_hour(http):
    iq.query_ransomlook_ip(IP)
    assert ttl_of() == iq.B3_TTL["short"] == 3600


def test_a_second_lookup_comes_from_the_cache(http):
    first = iq.query_ransomlook_ip(IP)
    assert iq.query_ransomlook_ip(IP) == first
    assert len(http.calls) == 2, "một lần tra (hai yêu cầu: dữ liệu và biểu đồ), lần sau không gọi lại"


def test_the_timeline_keeps_valid_days_only_oldest_first(http):
    series = [{"day": "2026-12-02", "seen": 4, "seed": 0}, {"day": "2026-12-01", "seen": 9, "seed": 2}, {"day": "2026-12-01", "seen": 7, "seed": 1},
              {"day": "12/03/2026", "seen": 1, "seed": 0}, {"day": "2026-12-04", "seen": -1, "seed": 0}, {"day": "2026-12-05", "seen": True, "seed": 0},
              {"day": "2026-12-06", "seen": 1.5, "seed": 0}, {"day": "2026-12-07", "seen": 1}, {"day": 20261208, "seen": 1, "seed": 0}, "2026-12-09", None,
              {"day": "٢٠٢٦-١٢-١٠", "seen": 1, "seed": 0}]
    http.timeline = Resp(200, {"series": series})
    assert iq.query_ransomlook_ip(IP)["timeline"] == [{"day": "2026-12-01", "seen": 7, "seed": 1}, {"day": "2026-12-02", "seen": 4, "seed": 0}]


def test_the_timeline_input_is_bounded(http):
    """336 dòng hợp lệ (12 tháng x 28 ngày) vào, chỉ 120 dòng đầu được đọc: đủ rộng cho 30 ngày, đủ hẹp để dữ liệu lạ không phình thẻ."""
    http.timeline = Resp(200, {"series": [{"day": f"2026-{m:02d}-{d:02d}", "seen": 1, "seed": 0} for m in range(1, 13) for d in range(1, 29)]})
    days = iq.query_ransomlook_ip(IP)["timeline"]
    assert len(days) == 120 and days[0]["day"] == "2026-01-01" and days[-1]["day"] == "2026-05-08"


def test_a_full_30_day_series_is_kept_whole(http):
    """API thật trả 31 điểm cho days=30 (hôm nay cộng 30 ngày trước): không điểm nào được rơi."""
    series = [{"day": f"2026-11-{d:02d}", "seen": d, "seed": d % 3} for d in range(13, 31)] + [{"day": f"2026-12-{d:02d}", "seen": d, "seed": 0} for d in range(1, 14)]
    assert len(series) == 31
    http.timeline = Resp(200, {"days": 30, "ip": IP, "series": series})
    out = iq.query_ransomlook_ip(IP)
    assert [d["day"] for d in out["timeline"]] == [row["day"] for row in series] and out["timeline_failed"] is False


# ── Dữ liệu của bên thứ ba là chuỗi không tin cậy ───────────────────────────────

def test_texts_are_cleaned_and_bounded(http):
    rlo, zwsp = chr(0x202e), chr(0x200b)
    hostile = {**HIT, "enrichment": {"asn": "AS216158", "asn_org": f"Org{rlo}\x00\n  Name " + "x" * 200, "country": "ru", "ptr": f"host{zwsp}.example.net"},
               "torrents": [tor(1, name=f"vict{rlo}im\x07\tname" + "y" * 200, group=f"gr\x1boup{zwsp}" + "z" * 100)]}
    http.main = Resp(200, hostile)
    out = iq.query_ransomlook_ip(IP)
    assert out["asn"] == "216158" and out["country"] == "RU"
    assert out["asn_org"].startswith("Org Name x") and len(out["asn_org"]) == 80
    assert out["ptr"] == "host .example.net"
    t = out["torrents"][0]
    assert t["name"].startswith("vict im nameyyy") and len(t["name"]) == 80
    assert t["groups"][0].startswith("gr oup z") and len(t["groups"][0]) == 60
    for text in (out["asn_org"], out["ptr"], t["name"], t["groups"][0], out["groups"][0]["group"]):
        assert all(ord(c) >= 32 and ord(c) not in (0x7f, 0x202e, 0x200b) for c in text), repr(text)


def test_a_ptr_is_cut_at_the_longest_hostname(http):
    http.main = Resp(200, {**HIT, "enrichment": {"asn": "1", "ptr": "a" * 400}})
    assert iq.query_ransomlook_ip(IP)["ptr"] == "a" * 253


def test_ids_asns_and_countries_must_have_the_expected_shape(http):
    hostile = {**HIT, "enrichment": {"asn": "<script>1</script>", "asn_org": 5, "country": "RUS", "ptr": ["x"]},
               "torrents": [{**tor(1), "infohash": "not-a-hash"}, {**tor(2), "infohash": "A" * 40}, {**tor(3), "infohash": "b" * 64}, {**tor(4), "infohash": "c" * 41}]}
    http.main = Resp(200, hostile)
    out = iq.query_ransomlook_ip(IP)
    assert (out["asn"], out["asn_org"], out["country"], out["ptr"]) == ("", "", "", "")
    by_name = {t["name"]: t["infohash"] for t in out["torrents"]}
    assert by_name == {"victim1.com": "", "victim2.com": "a" * 40, "victim3.com": "b" * 64, "victim4.com": ""}, "infohash hợp lệ (SHA-1 hoặc SHA-256) viết thường, còn lại bị bỏ"


@pytest.mark.parametrize("asn,expected", [("216158", "216158"), ("AS216158", "216158"), ("as15169", "15169"), (216158, "216158"), ("AS", ""), ("12345678901", ""), (True, ""), (None, ""), ("1 2", "")])
def test_asn_forms(http, asn, expected):
    http.main = Resp(200, {**HIT, "enrichment": {"asn": asn}})
    assert iq.query_ransomlook_ip(IP)["asn"] == expected


def test_entries_that_are_not_usable_torrents_are_skipped(http):
    http.main = Resp(200, {**HIT, "torrents": [None, "x", 5, ["a"], {}, {"name": ""}, {"infohash": "bad"}, {**tor(1), "name": 7}, tor(2, name="kept.example")]})
    out = iq.query_ransomlook_ip(IP)
    assert out["torrent_total"] == 2
    assert {t["name"] for t in out["torrents"]} == {"", "kept.example"}


def test_duplicate_torrents_count_once(http):
    http.main = Resp(200, {**HIT, "torrents": [tor(1), tor(1), tor(1, group="clop"), tor(2)]})
    assert iq.query_ransomlook_ip(IP)["torrent_total"] == 2


def test_group_names_are_deduplicated_and_non_strings_dropped(http):
    http.main = Resp(200, {**HIT, "torrents": [{**tor(1), "groups": ["akira", "akira", "", None, 7, "  ", "clop"]}, {**tor(2), "groups": "akira"}, {**tor(3), "groups": []}]})
    out = iq.query_ransomlook_ip(IP)
    assert [t["groups"] for t in sorted(out["torrents"], key=lambda t: t["infohash"])] == [["akira", "clop"], [], []]
    assert {(g["group"], g["torrents"]) for g in out["groups"]} == {("akira", 1), ("clop", 1), ("", 2)}, "torrent không ghi nhóm gộp vào nhóm tên rỗng"


def test_a_torrent_keeps_at_most_six_distinct_groups_after_cleaning(http):
    junk = [None, 5, "", "  "] * 10
    http.main = Resp(200, {**HIT, "torrents": [{**tor(1), "groups": junk + [f"g{i}" for i in range(10)]}, {**tor(2), "groups": [f"g{i}" for i in range(100)]}]})
    out = iq.query_ransomlook_ip(IP)
    assert sorted(len(t["groups"]) for t in out["torrents"]) == [6, 6]
    assert next(t for t in out["torrents"] if t["infohash"] == f"{1:040x}")["groups"] == ["g0", "g1", "g2", "g3", "g4", "g5"]
    assert len(out["torrents"][0]["groups"]) <= 6


@pytest.mark.parametrize("value,expected", [(0, 0), (7, 7), (-1, None), (True, None), (False, None), (1.5, None), ("3", None), (None, None), (10 ** 30, 10 ** 12)])
def test_counts_must_be_non_negative_integers(http, value, expected):
    http.main = Resp(200, {**HIT, "torrents": [{**tor(1), "last_peers_count": value}], "seen_count": value, "seed_count": value})
    out = iq.query_ransomlook_ip(IP)
    assert out["torrents"][0]["peers"] == expected
    if expected is not None:
        assert (out["seen_count"], out["seed_count"]) == (expected, expected)


def test_a_scan_time_must_be_an_iso_utc_instant(http):
    http.main = Resp(200, {**HIT, "torrents": [{**tor(1), "last_scan": "2026-12-13 02:45:35"}, {**tor(2), "last_scan": "2026-12-13T02:45:35Z"}, {**tor(3), "last_scan": 5}]})
    out = iq.query_ransomlook_ip(IP)
    assert sorted(t["last_scan"] for t in out["torrents"]) == ["", "", "2026-12-13T02:45:35Z"]
    assert out["latest_scan"] == "2026-12-13T02:45:35Z"


def test_only_a_true_boolean_makes_a_seeder(http):
    http.main = Resp(200, {**HIT, "torrents": [{**tor(1), "is_seeder": "true"}, {**tor(2), "is_seeder": 1}, {**tor(3), "is_seeder": None}, {**tor(4), "is_seeder": True}]})
    out = iq.query_ransomlook_ip(IP)
    assert out["seeding_torrents"] == 1 and [t["seeder"] for t in out["torrents"]].count(True) == 1


# ── Giới hạn kích thước ─────────────────────────────────────────────────────────

def test_a_heavy_ip_is_summarized_and_marked_as_sampled(http):
    many = [tor(i, group=f"group{i % 40:02d}", seeder=(i % 50 == 0)) for i in range(600)]
    http.main = Resp(200, {**HIT, "torrents": many})
    out = iq.query_ransomlook_ip(IP)
    assert out["torrent_total"] == 600 and len(out["torrents"]) == 25 and out["sampled"] is True
    assert out["group_total"] == 40 and len(out["groups"]) == 15
    assert out["seeding_torrents"] == 12
    assert all(t["seeder"] for t in out["torrents"][:12]) and not any(t["seeder"] for t in out["torrents"][12:]), "seeder luôn nằm trong phần được giữ lại"
    assert len(json.dumps(out)) < 20000


def test_exactly_the_shown_limit_is_not_a_sample(http):
    http.main = Resp(200, {**HIT, "torrents": [tor(i) for i in range(25)]})
    out = iq.query_ransomlook_ip(IP)
    assert len(out["torrents"]) == 25 and out["sampled"] is False


def test_the_input_list_is_bounded(http):
    http.main = Resp(200, {**HIT, "torrents": [tor(i) for i in range(6000)]})
    assert iq.query_ransomlook_ip(IP)["torrent_total"] == 5000


# ── Nối vào luồng tra cứu IP ────────────────────────────────────────────────────

def test_the_source_is_declared_for_ip_lookups():
    meta = iq.SOURCE_CAPABILITIES["ransomlook"]
    assert meta["ip"] is True and meta["keyword"] is True and meta["domain"] is False and meta["hash"] is False and meta["url"] is False
    assert "ransomlook" in iq.ALLOWED_SOURCES["ip"] and "ransomlook" in iq.ALLOWED_SOURCES["keyword"]
    assert "ransomlook" not in iq.ALLOWED_SOURCES["domain"] and "ransomlook" not in iq.ALLOWED_SOURCES["infra"]


def test_an_ip_lookup_runs_the_torrent_telemetry(http):
    out = iq.do_ip_intel(IP, sources=["ransomlook"])
    assert out["ransomlook"]["found"] is True and out["ransomlook"]["seeding_torrents"] == 2
    assert out["sources_queried"] == ["ransomlook"]


def test_an_ip_lookup_reports_a_failing_source_as_an_error_card(http):
    http.main = Resp(503, {})
    assert iq.do_ip_intel(IP, sources=["ransomlook"])["ransomlook"] == {"error": "RansomLook.io: provider error (503)"}


def test_a_private_ip_lookup_does_not_reach_the_network(http):
    out = iq.do_ip_intel("10.1.2.3", sources=["ransomlook"])
    assert out["ransomlook"]["skipped"] is True and http.calls == []


def test_keyword_lookups_are_unchanged(monkeypatch):
    """Từ khóa vẫn đi theo đường RansomLook cũ (nhóm, tác nhân, nạn nhân), không bị lẫn với telemetry torrent."""
    seen = []
    monkeypatch.setattr(iq, "query_ransomlook", lambda keyword: seen.append(keyword) or {"posts": []})
    monkeypatch.setattr(iq, "query_ransomlook_ip", lambda ip: pytest.fail("telemetry torrent chỉ dành cho IP"))
    out = iq.do_keyword_intel("akira", "all", "", sources=["ransomlook"])
    assert seen == ["akira"] and "ransomlook" in out


# ── Bản tóm tắt trong báo cáo AI case ───────────────────────────────────────────

@pytest.fixture
def case_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(ai_case, "DATA_DIR", str(tmp_path))
    return tmp_path


def report_html(case_dir, findings, root_type="ip", root_value="203.0.113.7"):
    cid = ai_case.case_id_for(root_type, root_value)
    os.makedirs(case_dir / "temp", exist_ok=True)
    (case_dir / "temp" / f"acquire_{cid}.json").write_text(json.dumps({"findings": {"ransomlook": findings}}), encoding="utf-8")
    case = {"root": {"type": root_type, "value": root_value}, "observations": [], "claims": [],
            "source_health": [{"source": "ransomlook", "status": "findings_or_context", "count": 1, "error": ""}]}
    return ai_case._build_source_breakdown_html(cid, case)


def test_the_case_summary_of_an_ip_describes_the_swarm_telemetry(case_dir):
    html = report_html(case_dir, {"found": True, "torrent_total": 530, "seeding_torrents": 219, "group_total": 11})
    assert "Seen in <strong>530</strong> ransomware leak torrent swarm(s) across <strong>11</strong> group(s)" in html
    assert "currently seeding <strong>219</strong>" in html
    assert "No ransomware extortion leak posts" not in html


def test_the_case_summary_says_when_the_ip_only_downloads(case_dir):
    html = report_html(case_dir, {"found": True, "torrent_total": 3, "seeding_torrents": 0, "group_total": 1})
    assert "leecher role only" in html and "currently seeding" not in html


def test_the_case_summary_tells_a_past_seeder_from_a_leecher(case_dir):
    past = report_html(case_dir, {"found": True, "torrent_total": 3, "seeding_torrents": 0, "seed_count": 12, "group_total": 1})
    assert "seeded in the past but was not sharing at the latest scan" in past
    assert "leecher role only" not in past and "currently seeding" not in past
    # Số lần seeder sai kiểu hay âm không được biến một IP chỉ tải xuống thành "từng seed".
    for junk in ("12", -3, True, None, 1.5):
        html = report_html(case_dir, {"found": True, "torrent_total": 3, "seeding_torrents": 0, "seed_count": junk, "group_total": 1})
        assert "leecher role only" in html and "seeded in the past" not in html, junk


def test_the_case_summary_of_an_unseen_skipped_or_failed_ip(case_dir):
    assert "was not seen in the ransomware leak torrent swarms" in report_html(case_dir, {"found": False, "message": "x"})
    assert "only public IP addresses are looked up" in report_html(case_dir, {"found": False, "skipped": True})
    failed = report_html(case_dir, {"error": "RansomLook.io: timed out"})
    assert "lookup failed" in failed and "was not seen" not in failed


def test_the_case_summary_never_trusts_the_numbers_it_prints(case_dir):
    html = report_html(case_dir, {"found": True, "torrent_total": "<b>9</b>", "seeding_torrents": True, "group_total": -4})
    assert "<b>9</b>" not in html and "Seen in <strong>0</strong>" in html and "leecher role only" in html


def test_the_case_summary_of_a_keyword_root_keeps_the_leak_post_wording(case_dir):
    html = report_html(case_dir, {"posts": [{"x": 1}, {"x": 2}]}, root_type="keyword", root_value="akira")
    assert "Indexed <strong>2</strong> ransomware leak site post(s)" in html
    assert "torrent" not in html.lower().replace("ransomware leak site", "")
