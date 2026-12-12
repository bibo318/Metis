"""CIRCL hashlookup: nguồn tệp đã biết (không cần khóa) cho tra cứu hash.

Dạng JSON dưới đây lấy từ câu trả lời thật của hashlookup.circl.lu (NSRL: hashlookup:trust 50; tệp có ở nhiều nguồn: 100; không có bản ghi:
HTTP 404 {"message": "Non existing SHA-256"}). Khớp chỉ là ngữ cảnh, không phải kết luận độc hại hay lành tính.
"""
import pytest

import intel_query as iq

MD5 = "8ED4B4ED952526D89899E723F3488DE4"
SHA1 = "00000079FD7AAC9B2F9C988C50750E1F50B27EB5"
SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

NSRL_ANSWER = {
    "CRC32": "7A5407CA",
    "FileName": "wow64_microsoft-windows-i..timezones.resources_31bf3856ad364e35_10.0.16299.579_de-de.manifest",
    "FileSize": "2520",
    "MD5": MD5,
    "OpSystemCode": {"MfgCode": "1006", "OpSystemCode": "362", "OpSystemName": "TBD", "OpSystemVersion": "none"},
    "ProductCode": {"ApplicationType": "Security", "Language": "Multilanguage", "ProductCode": "190742",
                    "ProductName": "Cumulative Update for Windows Server 2016 for x64 (KB4338817)", "ProductVersion": "1709"},
    "SHA-1": SHA1,
    "SpecialCode": "",
    "db": "nsrl_modern_rds",
    "hashlookup:trust": 50,
    "insert-timestamp": "1630942434.8964827",
    "source": "NSRL",
}
MULTI_SOURCE_ANSWER = {
    "FileName": "./usr/lib/python3/dist-packages/zzzeeksphinx-1.0.20.egg-info/requires.txt",
    "FileSize": "0", "SHA-256": SHA256.upper(), "source": "snap:drNKnccj3BjVCUKrE8sexEX8zULMyPmi_2",
    "hashlookup:trust": 100, "hashlookup:parent-total": 7, "mimetype": "text/plain",
}


# Rút gọn từ câu trả lời thật (đã bỏ mảng `parents`, vốn rất dài). Hash của tệp rỗng nằm trong hơn 600 nghìn gói, nên tên tệp và sản phẩm chỉ là
# MỘT bản ghi ví dụ (ở đây là một gói Python lẫn sản phẩm Adobe Photoshop); `KnownMalicious: malshare.com` gắn cả vào ảnh 1x1.gif phổ biến.
EMPTY_FILE_ANSWER = {
    "CRC32": "00000000", "FileName": "./usr/lib/python3/dist-packages/zzzeeksphinx-1.0.20.egg-info/requires.txt", "FileSize": "0",
    "ProductCode": {"ApplicationType": "Graphic/Drawing", "Language": "English", "ProductCode": "15758",
                    "ProductName": "Adobe Photoshop 4.0 Application CD-ROM", "ProductVersion": "4.0.1"},
    "SHA-1": "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709", "db": "nsrl_legacy", "mimetype": "inode/x-empty",
    "source": "snap:drNKnccj3BjVCUKrE8sexEX8zULMyPmi_2", "hashlookup:parent-total": 655925, "hashlookup:trust": 100,
}
POPULAR_FLAGGED_ANSWER = {
    "FileName": "./usr/share/pnp4nagios/html/media/images/1x1.gif", "FileSize": "42", "db": "nsrl_legacy", "source": "RDS_2025.03.1_android.db",
    "ProductCode": {"ProductName": "MSDN Development Platform"}, "hashlookup:parent-total": 265, "hashlookup:trust": 100,
    "KnownMalicious": "malshare.com", "mimetype": "image/gif",
}
RARE_FLAGGED_ANSWER = {"hashlookup:trust": 30, "KnownMalicious": "malshare.com"}      # không có FileName, db, source hay parent-total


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


@pytest.fixture
def http(monkeypatch):
    """Ghi lại mọi yêu cầu HTTP; mỗi bài đặt `http.reply` (một Resp hoặc một hàm trả Resp/ném lỗi)."""
    state = {"calls": [], "reply": Resp(200, NSRL_ANSWER)}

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

def test_a_known_file_is_normalized(http):
    out = iq.query_circl_hashlookup(MD5)
    assert out["found"] is True and out["source"] == "CIRCL hashlookup"
    assert out["hash"] == MD5.lower() and out["hash_type"] == "md5"
    assert out["trust"] == 50
    assert out["file_size"] == 2520                      # FileSize là chuỗi ở phía CIRCL
    assert out["file_name"].startswith("wow64_microsoft-windows")
    assert out["known_in"] == ["NSRL", "nsrl_modern_rds"]
    assert out["product"].startswith("Cumulative Update for Windows Server 2016")
    assert out["known_malicious"] == "" and out["package_count"] is None
    assert out["service_url"] == "https://www.circl.lu/services/hashlookup/"
    assert len(http.calls) == 1 and http.calls[0]["url"] == f"https://hashlookup.circl.lu/lookup/md5/{MD5.lower()}"
    assert "Metis" in http.calls[0]["headers"]["User-Agent"] and http.calls[0]["timeout"] <= 20


def test_a_file_known_from_several_sources_carries_trust_and_package_count(http):
    http.reply = Resp(200, MULTI_SOURCE_ANSWER)
    out = iq.query_circl_hashlookup(SHA256.upper())      # chữ hoa vẫn là hash hợp lệ; gọi lên dịch vụ bằng chữ thường
    assert out["hash_type"] == "sha256" and out["trust"] == 100 and out["package_count"] == 7
    assert out["file_size"] == 0 and out["mime_type"] == "text/plain"
    assert out["known_in"] == ["snap"]                   # mã không đọc được ở cuối nguồn bị bỏ đi
    assert http.calls[0]["url"].endswith(f"/lookup/sha256/{SHA256}")


def test_sha1_is_looked_up_on_the_sha1_endpoint(http):
    assert iq.query_circl_hashlookup(SHA1)["hash_type"] == "sha1"
    assert "/lookup/sha1/" in http.calls[0]["url"]


def test_no_record_is_found_false_and_says_it_is_not_a_verdict(http):
    http.reply = Resp(404, {"message": "Non existing SHA-256"})
    out = iq.query_circl_hashlookup(SHA256)
    assert out["found"] is False and "error" not in out
    assert "does not" in out["message"] and "malicious" in out["message"]


def test_hostile_or_odd_fields_never_break_the_result(http):
    http.reply = Resp(200, {
        "FileName": ["a", "b", {"x": 1}], "FileSize": "not a number", "hashlookup:trust": "100", "hashlookup:parent-total": -3,
        "source": ["NSRL", "NSRL", "snap"], "db": None, "ProductCode": "not a dict", "mimetype": {"x": 1},
        "KnownMalicious": ["feed-a", "feed-b"],
    })
    out = iq.query_circl_hashlookup(MD5)
    assert out["trust"] == 100 and out["file_size"] is None and out["package_count"] is None
    assert out["file_name"] == "a, b" and out["known_in"] == ["NSRL, NSRL, snap"] and out["product"] == "" and out["mime_type"] == ""
    assert out["known_malicious"] == "feed-a, feed-b"


@pytest.mark.parametrize("trust,expected", [(150, 100), (0, 0), (-5, None), ("abc", None), (None, None), (True, None), (49.9, 49)])
def test_trust_is_clamped_to_0_100(http, trust, expected):
    http.reply = Resp(200, {**NSRL_ANSWER, "hashlookup:trust": trust})
    assert iq.query_circl_hashlookup(MD5)["trust"] == expected


def test_long_text_is_trimmed(http):
    http.reply = Resp(200, {**NSRL_ANSWER, "FileName": "x" * 5000, "KnownMalicious": "y" * 5000})
    out = iq.query_circl_hashlookup(MD5)
    assert len(out["file_name"]) == 200 and len(out["known_malicious"]) == 120


# ── Lỗi: rõ ràng, không lộ URL, không lưu đệm ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize("status,needle", [(400, "invalid request"), (403, "access denied"), (429, "rate limited"), (500, "provider error"), (503, "provider error")])
def test_http_errors_become_clear_error_dicts(http, status, needle):
    http.reply = Resp(status, {"message": "x"})
    out = iq.query_circl_hashlookup(MD5)
    assert needle in out["error"] and out["error"].startswith("CIRCL hashlookup")
    assert out.get("rate_limited") is (True if status == 429 else None)


def test_errors_are_not_cached_so_a_retry_asks_again(http):
    http.reply = Resp(503)
    assert "error" in iq.query_circl_hashlookup(MD5)
    http.reply = Resp(200, NSRL_ANSWER)
    assert iq.query_circl_hashlookup(MD5)["found"] is True
    assert len(http.calls) == 2


def test_timeouts_and_network_failures_are_errors_without_the_url(http):
    http.reply = iq.requests.exceptions.Timeout("slow")
    assert iq.query_circl_hashlookup(MD5) == {"error": "CIRCL hashlookup: timed out"}
    http.reply = iq.requests.exceptions.ConnectionError("https://hashlookup.circl.lu/lookup/md5/secret refused")
    out = iq.query_circl_hashlookup(SHA1)
    assert out == {"error": "CIRCL hashlookup: request failed (ConnectionError)"}


@pytest.mark.parametrize("reply", [Resp(200, bad_json=True), Resp(200, ["a list"]), Resp(200, "a string"), Resp(200, None)])
def test_malformed_answers_are_errors(http, reply):
    http.reply = reply
    assert "error" in iq.query_circl_hashlookup(MD5)


@pytest.mark.parametrize("value", ["", "   ", "zz", "g" * 32, "a" * 31, "a" * 63, "a" * 128, "a" * 96, "../../etc/passwd", MD5 + "/x", None])
def test_unsupported_values_never_reach_the_network(http, value):
    out = iq.query_circl_hashlookup(value)
    assert "only MD5, SHA-1 and SHA-256" in out["error"]
    assert http.calls == []


# ── Bộ nhớ đệm ──────────────────────────────────────────────────────────────────────────────────────────────

def test_hits_and_misses_are_cached(http):
    first = iq.query_circl_hashlookup(MD5)
    second = iq.query_circl_hashlookup(MD5.lower())
    assert first == second and len(http.calls) == 1
    http.reply = Resp(404, {"message": "Non existing SHA-256"})
    iq.query_circl_hashlookup(SHA256)
    iq.query_circl_hashlookup(SHA256)
    assert len(http.calls) == 2


def test_a_miss_is_remembered_for_less_time_than_a_hit(monkeypatch, http):
    clock = {"now": 1_000_000.0}
    monkeypatch.setattr(iq.time, "time", lambda: clock["now"])
    http.reply = Resp(404, {"message": "Non existing SHA-256"})
    iq.query_circl_hashlookup(SHA256)
    clock["now"] += iq.B3_TTL["miss"] + 1
    iq.query_circl_hashlookup(SHA256)                    # hết hạn: hỏi lại
    assert len(http.calls) == 2


def test_a_hit_is_kept_for_a_day_and_asked_again_after_that(monkeypatch, http):
    clock = {"now": 1_000_000.0}
    monkeypatch.setattr(iq.time, "time", lambda: clock["now"])
    iq.query_circl_hashlookup(MD5)
    clock["now"] += iq.B3_TTL["miss"] + 1                # quá hạn của "không có", chưa tới hạn của "có"
    iq.query_circl_hashlookup(MD5)
    clock["now"] += iq.B3_TTL["short"] + 1               # quá một giờ vẫn còn trong bộ nhớ đệm
    iq.query_circl_hashlookup(MD5)
    assert len(http.calls) == 1
    clock["now"] += iq.B3_TTL["long"]                    # quá hạn một ngày: hỏi lại
    iq.query_circl_hashlookup(MD5)
    assert len(http.calls) == 2
    assert iq.B3_TTL["long"] == 86400 and iq.B3_TTL["miss"] == 1800    # docs/ioc-lookup.md nói "một ngày" và "30 phút"


# ── Nối vào luồng tra cứu chính ─────────────────────────────────────────────────────────────────────────────

def _fake(label):
    def inner(*args, **kwargs):
        return {"source": label, "args": list(args)}
    return inner


@pytest.mark.parametrize("value", [MD5.lower(), SHA1.lower(), SHA256])
def test_hash_lookup_runs_circl_for_md5_sha1_sha256(monkeypatch, value):
    monkeypatch.setattr(iq, "query_circl_hashlookup", _fake("CIRCL hashlookup"))
    res = iq.do_hash_intel(value, sources=["circl_hashlookup"])
    assert res["circl_hashlookup"]["args"] == [value]
    assert "circl_hashlookup" in res["sources_queried"]


@pytest.mark.parametrize("value", ["a" * 128, "b" * 96])        # SHA-512 và SHA3-384: CIRCL không hỗ trợ, bỏ qua thay vì hiện thẻ lỗi
def test_hash_lookup_skips_circl_for_other_algorithms(monkeypatch, value):
    monkeypatch.setattr(iq, "query_circl_hashlookup", _fake("CIRCL hashlookup"))
    res = iq.do_hash_intel(value, sources=["circl_hashlookup"])
    assert "circl_hashlookup" not in res


def test_circl_is_only_asked_when_selected(monkeypatch):
    monkeypatch.setattr(iq, "query_circl_hashlookup", _fake("CIRCL hashlookup"))
    monkeypatch.setattr(iq, "query_threatminer_sample", _fake("ThreatMiner"))
    res = iq.do_hash_intel(MD5.lower(), sources=["threatminer"])
    assert "circl_hashlookup" not in res and "threatminer" in res


def test_circl_is_registered_as_a_keyless_hash_only_source():
    meta = iq.SOURCE_CAPABILITIES["circl_hashlookup"]
    assert meta["label"] == "CIRCL hashlookup" and meta["key"] is None and meta["passive_only"] is True
    assert meta["hash"] is True and not any(meta[t] for t in ("domain", "ip", "url", "keyword", "infra"))
    assert "circl_hashlookup" in iq.ALLOWED_SOURCES["hash"]
    for kind in ("domain", "ip", "url", "keyword", "infra"):
        assert "circl_hashlookup" not in iq.ALLOWED_SOURCES[kind]


def test_the_source_metadata_endpoint_lists_it(client):
    sources = client.get("/api/meta/sources").json()
    flat = sources if isinstance(sources, list) else [s for group in sources.values() for s in (group if isinstance(group, list) else [])]
    entry = next((s for s in flat if isinstance(s, dict) and s.get("id") == "circl_hashlookup"), None)
    assert entry is not None, "nguồn mới phải có trong /api/meta/sources để giao diện hiện ô chọn"
    assert entry["label"] == "CIRCL hashlookup"


def test_the_main_hash_route_returns_the_normalized_card_data(client, http):
    answer = client.post("/api/query/hash", json={"indicator": MD5, "sources": ["circl_hashlookup"]})
    assert answer.status_code == 200, answer.text
    card = answer.json()["circl_hashlookup"]
    assert card["found"] is True and card["trust"] == 50 and card["hash_type"] == "md5"
    assert answer.json()["sources_queried"] == ["circl_hashlookup"]


# ── Điều quan sát được trên dữ liệu thật ───────────────────────────────────────────────────────────────────

def test_a_file_in_hundreds_of_thousands_of_packages_keeps_the_count_that_tells_the_name_is_only_an_example(http):
    http.reply = Resp(200, EMPTY_FILE_ANSWER)
    out = iq.query_circl_hashlookup("da39a3ee5e6b4b0d3255bfef95601890afd80709")
    assert out["package_count"] == 655925 and out["trust"] == 100
    assert out["product"] == "Adobe Photoshop 4.0 Application CD-ROM"       # nguyên văn: giao diện mới là nơi gắn nhãn "ví dụ"
    assert out["known_in"] == ["snap", "nsrl_legacy"]


def test_a_popular_file_can_carry_known_malicious_and_it_is_passed_through_as_a_plain_string(http):
    http.reply = Resp(200, POPULAR_FLAGGED_ANSWER)
    out = iq.query_circl_hashlookup(MD5)
    assert out["known_malicious"] == "malshare.com" and out["trust"] == 100 and out["package_count"] == 265
    assert out["known_in"] == ["RDS_2025.03.1_android.db", "nsrl_legacy"]


def test_a_flagged_record_with_almost_nothing_else_still_normalizes(http):
    http.reply = Resp(200, RARE_FLAGGED_ANSWER)
    out = iq.query_circl_hashlookup(SHA1)
    assert out["found"] is True and out["trust"] == 30 and out["known_malicious"] == "malshare.com"
    assert out["file_name"] == "" and out["file_size"] is None and out["product"] == "" and out["known_in"] == []
    assert out["package_count"] is None and out["mime_type"] == ""


def test_the_same_name_in_source_and_db_is_listed_once(http):
    http.reply = Resp(200, {"hashlookup:trust": 80, "source": "NSRL", "db": "NSRL"})
    assert iq.query_circl_hashlookup(MD5)["known_in"] == ["NSRL"]
    iq.B3_CACHE.clear()
    http.reply = Resp(200, {"hashlookup:trust": 80, "source": "snap:drNKnccj3BjVCUKrE8sexEX8zULMyPmi_2", "db": "snap"})
    assert iq.query_circl_hashlookup(MD5)["known_in"] == ["snap"]      # sau khi rút gọn hai tên trùng nhau
    iq.B3_CACHE.clear()
    http.reply = Resp(200, {"hashlookup:trust": 80, "source": "", "db": None})
    assert iq.query_circl_hashlookup(MD5)["known_in"] == []


@pytest.mark.parametrize("raw,shown", [
    ("snap:drNKnccj3BjVCUKrE8sexEX8zULMyPmi_2", "snap"),
    ("snap:Z2Vs4pvFkFfbiVPJjmZ2PodTBxkGqCB9_3", "snap"),
    ("RDS_2025.03.1_android.db", "RDS_2025.03.1_android.db"),
    ("cdnjs", "cdnjs"),
    ("NSRL", "NSRL"),
    ("ubuntu:focal", "ubuntu:focal"),                  # phần sau dấu hai chấm ngắn và đọc được: giữ nguyên
    ("snap:short", "snap:short"),
    ("snap:" + "a" * 16, "snap"),                      # đúng ngưỡng 16 ký tự
    ("snap:" + "a" * 15, "snap:" + "a" * 15),
    ("x:" + "a" * 40 + " trailing", "x:" + "a" * 40 + " trailing"),
])
def test_unreadable_source_ids_are_dropped_and_readable_names_are_kept(raw, shown):
    assert iq._circl_source_label(raw) == shown
