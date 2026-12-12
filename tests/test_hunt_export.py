"""Xuất gói săn tìm (backend/hunt_export.py và POST /api/export/hunt).

Trọng tâm là an toàn: IOC đến từ nguồn không tin cậy, nên mỗi giá trị phải vào truy vấn như MỘT chuỗi nguyên vẹn. Các test dưới đây
không chỉ so từng truy vấn mẫu mà còn đọc ngược truy vấn bằng một bộ tách chuỗi nhỏ và khẳng định: các chuỗi đọc ra đúng bằng
IOC ban đầu, và phần ngoài chuỗi không chứa một ký tự nào của IOC.
"""
import random
import re
from datetime import datetime, timezone

import pytest

import hunt_export as hx

MD5 = "d41d8cd98f00b204e9800998ecf8427e"
SHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
NOW = datetime(2027, 1, 15, 8, 0, 0, tzinfo=timezone.utc)
HOLE = "\x00"  # chỗ của một chuỗi đã tách khỏi truy vấn


def build(items, fmt="splunk", **kw):
    return hx.build(items, fmt=fmt, now=NOW, **kw)


def only(result):
    assert len(result["queries"]) == 1, [q["id"] for q in result["queries"]]
    return result["queries"][0]


def read_back(query, escapes):
    """(các chuỗi trong dấu nháy kép đã bỏ thoát, phần còn lại với mỗi chuỗi thay bằng HOLE)."""
    strings, skeleton, i = [], [], 0
    while i < len(query):
        if query[i] != '"':
            skeleton.append(query[i])
            i += 1
            continue
        i += 1
        buf = []
        while True:
            assert i < len(query), f"chuỗi không được đóng: {query!r}"
            ch = query[i]
            if ch == "\\":
                assert i + 1 < len(query), f"gạch chéo ngược ở cuối truy vấn: {query!r}"
                assert query[i + 1] in escapes, f"thoát ký tự lạ \\{query[i + 1]} trong {query!r}"
                buf.append(query[i + 1])
                i += 2
            elif ch == '"':
                i += 1
                break
            else:
                buf.append(ch)
                i += 1
        strings.append("".join(buf))
        skeleton.append(HOLE)
    return strings, "".join(skeleton)


SPL_ESCAPES = {"\\", '"', "*"}
KQL_ESCAPES = {"\\", '"'}


# ── Phân loại và chuẩn hóa ──────────────────────────────────────────────────────────────────────────────────

def test_prepare_normalizes_classifies_and_dedupes():
    prepared = hx.prepare([
        "203.0.113.9", " 203.0.113.9 ", "2001:0DB8:0:0:0:0:0:1", "[2001:db8::2]",
        "EVIL.example.", "hxxp://evil[.]example/a.exe", MD5.upper(), SHA1, SHA256,
        {"value": "203.0.113.10"}, {"ioc": "x.example"}, {"indicator": "http://Y.example/p"},
    ])
    groups = prepared["groups"]
    assert groups["ip"] == ["203.0.113.9", "2001:db8::1", "2001:db8::2", "203.0.113.10"]
    assert groups["domain"] == ["evil.example", "x.example"]
    assert groups["url"] == ["http://evil.example/a.exe", "http://y.example/p"]
    assert (groups["md5"], groups["sha1"], groups["sha256"]) == ([MD5], [SHA1], [SHA256])
    assert prepared["duplicates"] == 1
    assert prepared["skipped"] == []
    assert prepared["accepted"] == 11


@pytest.mark.parametrize("raw, fragment", [
    ("not an ioc", "Không phải IP"),
    ("999.1.1.1", "Không phải IP"),
    ("fe80::1%eth0", "Không phải IP"),                    # zone id không phải IOC
    ("evil.example\nsecond.example", "Không phải IP"),    # xuống dòng: không thể thành hai truy vấn
    ("evil\u202e.example", "Không phải IP"),               # ký tự đảo chiều chữ
    ("http://evil.example/" + "a" * 3000, "Không phải IP"),
    ("", "trống"),
    ("   ", "trống"),
    (None, "trống"),
    (42, "trống"),
    ({"nothing": 1}, "trống"),
    ("a" * 56, "56 ký tự"),                                # SHA-224
    ("b" * 96, "96 ký tự"),                                # SHA-384
    ("c" * 128, "128 ký tự"),                              # SHA-512
])
def test_unusable_values_are_skipped_with_a_reason(raw, fragment):
    prepared = hx.prepare([raw, "203.0.113.9"])
    assert prepared["groups"]["ip"] == ["203.0.113.9"]
    assert prepared["accepted"] == 1
    assert len(prepared["skipped"]) == 1 and fragment in prepared["skipped"][0]["reason"]


def test_skipped_preview_is_short_and_single_line():
    prepared = hx.prepare(["x y\n\tz " * 80])
    preview = prepared["skipped"][0]["value"]
    assert "\n" not in preview and "\t" not in preview and len(preview) <= 120 and preview.endswith("...")


# ── Truy vấn mẫu theo nền tảng ──────────────────────────────────────────────────────────────────────────────

SPL_DOMAINS = '"evil.example", "*.evil.example", "bad.test", "*.bad.test"'
GOLDEN = {
    ("splunk", "ip"): '(src_ip IN ("203.0.113.9", "2001:db8::1") OR dest_ip IN ("203.0.113.9", "2001:db8::1"))',
    ("splunk", "domain"): f"(query IN ({SPL_DOMAINS}) OR url_domain IN ({SPL_DOMAINS}) OR dest_dns IN ({SPL_DOMAINS}))",
    ("splunk", "url"): 'url IN ("http://evil.example/a.exe", "https://bad.test/x?y=1")',
    ("splunk", "md5"): f'(file_hash IN ("{MD5}") OR process_hash IN ("{MD5}"))',
    ("kql", "ip"): 'DeviceNetworkEvents\n| where RemoteIP in ("203.0.113.9", "2001:db8::1") or LocalIP in ("203.0.113.9", "2001:db8::1")',
    ("kql", "domain"): 'DeviceNetworkEvents\n| where RemoteUrl has_any ("evil.example", "bad.test")',
    ("kql", "url"): 'DeviceNetworkEvents\n| where RemoteUrl has_any ("evil.example/a.exe", "bad.test/x?y=1")',
    ("kql", "sha256"): f'union DeviceFileEvents, DeviceProcessEvents\n| where SHA256 in~ ("{SHA256}") or InitiatingProcessSHA256 in~ ("{SHA256}")',
    ("kql", "sha1"): f'union DeviceFileEvents, DeviceProcessEvents\n| where SHA1 in~ ("{SHA1}") or InitiatingProcessSHA1 in~ ("{SHA1}")',
    ("kql", "md5"): f'union DeviceFileEvents, DeviceProcessEvents\n| where MD5 in~ ("{MD5}") or InitiatingProcessMD5 in~ ("{MD5}")',
    ("elastic", "ip"): 'source.ip : ("203.0.113.9" or "2001:db8::1") or destination.ip : ("203.0.113.9" or "2001:db8::1")',
    ("elastic", "domain"): ("dns.question.name : (evil.example or *.evil.example or bad.test or *.bad.test) or "
                            "url.domain : (evil.example or *.evil.example or bad.test or *.bad.test) or "
                            "destination.domain : (evil.example or *.evil.example or bad.test or *.bad.test)"),
    ("elastic", "url"): 'url.full : ("http://evil.example/a.exe" or "https://bad.test/x?y=1")',
    ("elastic", "sha1"): f'file.hash.sha1 : ("{SHA1}") or process.hash.sha1 : ("{SHA1}")',
}
SAMPLES = {
    "ip": ["203.0.113.9", "2001:db8::1"],
    "domain": ["evil.example", "bad.test"],
    "url": ["http://evil.example/a.exe", "https://bad.test/x?y=1"],
    "md5": [MD5], "sha1": [SHA1], "sha256": [SHA256],
}


@pytest.mark.parametrize("fmt, kind", sorted(GOLDEN))
def test_golden_queries(fmt, kind):
    query = only(build(SAMPLES[kind], fmt))
    assert query["kind"] == kind
    assert query["query"] == GOLDEN[(fmt, kind)]
    assert query["count"] == len(SAMPLES[kind])
    assert query["note"] and "\n" not in query["note"]


@pytest.mark.parametrize("fmt", hx.FORMATS)
@pytest.mark.parametrize("kind", hx.KIND_ORDER)
def test_every_format_supports_every_kind(fmt, kind):
    query = only(build(SAMPLES[kind], fmt))
    assert query["query"].strip() and query["id"] == f"{kind}-1" and query["title"] == hx.KIND_LABELS[kind]


def test_format_is_case_insensitive_and_defaults_are_documented():
    assert build(["203.0.113.9"], " SPLUNK ")["format"] == "splunk"
    assert hx.build(["203.0.113.9"])["format"] == "splunk"
    assert set(hx.FORMAT_LABELS) == set(hx.FORMATS) == {"splunk", "kql", "elastic"}


# ── Chia lô, thứ tự, số liệu ────────────────────────────────────────────────────────────────────────────────

def test_large_lists_are_split_in_order():
    ips = [f"198.51.100.{n}" for n in range(1, 251)]
    result = build(ips, "elastic", chunk_size=100)
    assert [q["count"] for q in result["queries"]] == [100, 100, 50]
    assert [q["id"] for q in result["queries"]] == ["ip-1", "ip-2", "ip-3"]
    assert [q["title"] for q in result["queries"]] == [f"Địa chỉ IP (phần {n}/3)" for n in (1, 2, 3)]
    seen = []
    for q in result["queries"]:
        strings, _ = read_back(q["query"], KQL_ESCAPES)
        half = len(strings) // 2  # source.ip và destination.ip dùng chung một danh sách
        assert strings[:half] == strings[half:]
        seen += strings[:half]
    assert seen == ips


def test_chunk_size_is_clamped():
    ips = [f"198.51.100.{n}" for n in range(1, 11)]
    assert [q["count"] for q in build(ips, chunk_size=0)["queries"]] == [1] * 10
    assert [q["count"] for q in build(ips, chunk_size=-5)["queries"]] == [1] * 10
    assert [q["count"] for q in build(ips, chunk_size=10 ** 6)["queries"]] == [10]
    assert build(ips, chunk_size="abc")["chunk_size"] == hx.DEFAULT_CHUNK
    assert build(ips, chunk_size=None)["chunk_size"] == hx.DEFAULT_CHUNK
    assert build(ips, chunk_size=3)["chunk_size"] == 3 and len(build(ips, chunk_size=3)["queries"]) == 4


def test_the_chunk_ceiling_applies_to_big_lists():
    ips = [f"10.0.{n >> 8}.{n & 255}" for n in range(1, 601)]
    result = build(ips, chunk_size=10 ** 6)
    assert result["chunk_size"] == hx.MAX_CHUNK == 500
    assert [q["count"] for q in result["queries"]] == [500, 100]
    assert build(ips, chunk_size=0)["chunk_size"] == hx.MIN_CHUNK == 1


def test_timestamp_is_always_utc():
    from datetime import timedelta
    local = datetime(2027, 1, 15, 15, 0, 0, tzinfo=timezone(timedelta(hours=7)))
    assert hx.build(["203.0.113.9"], now=local)["generated_at"] == "2027-01-15T08:00:00Z"
    assert hx.build(["203.0.113.9"])["generated_at"].endswith("Z")


def test_groups_come_out_in_fixed_order_whatever_the_input_order():
    items = [SHA256, "evil.example", SHA1, "203.0.113.9", "http://evil.example/a", MD5]
    assert [q["kind"] for q in build(items)["queries"]] == ["ip", "domain", "url", "md5", "sha1", "sha256"]
    assert [q["kind"] for q in build(list(reversed(items)))["queries"]] == ["ip", "domain", "url", "md5", "sha1", "sha256"]


def test_counts_add_up():
    items = ["203.0.113.9", "203.0.113.9", "evil.example", "bad value", "", MD5, "c" * 128]
    result = build(items)
    assert result["total"] == 7
    assert result["accepted"] == 3 and result["duplicates"] == 1 and len(result["skipped"]) == 3
    assert result["total"] == result["accepted"] + result["duplicates"] + len(result["skipped"])
    assert sum(q["count"] for q in result["queries"]) == result["accepted"]


def test_text_pack_lists_every_query_with_its_header():
    result = build(["203.0.113.9", "evil.example", "bad value"], "kql")
    text = result["text"]
    assert text.endswith("\n") and not text.endswith("\n\n")
    assert "2027-01-15T08:00:00Z" in result["generated_at"] and "2027-01-15T08:00:00Z" in text
    assert hx.FORMAT_LABELS["kql"] in text and "bỏ qua 1" in text
    for q in result["queries"]:
        assert f"## [{q['id']}] {q['title']} ({q['count']} giá trị)" in text
        assert q["query"] in text
    assert text.index("[ip-1]") < text.index("[domain-1]")


def test_build_is_deterministic_for_the_same_input():
    items = ["203.0.113.9", "evil.example", "http://a.example/x", MD5]
    assert build(items, "splunk") == build(items, "splunk")


@pytest.mark.parametrize("fmt", [None, "", "  ", "sigma", "SPL", "kusto"])
def test_unknown_format_is_rejected(fmt):
    with pytest.raises(hx.HuntExportError, match="Định dạng không hỗ trợ"):
        hx.build(["203.0.113.9"], fmt=fmt)


def test_nothing_usable_is_an_error():
    for items in ([], ["", "nope", "c" * 128]):
        with pytest.raises(hx.HuntExportError, match="Không có IOC hợp lệ"):
            hx.build(items)


def test_the_indicator_cap_is_enforced():
    ips = [f"10.{(n >> 8) & 255}.{n & 255}.1" for n in range(hx.MAX_INDICATORS)]
    assert hx.build(ips, now=NOW)["accepted"] == hx.MAX_INDICATORS
    with pytest.raises(hx.HuntExportError, match=str(hx.MAX_INDICATORS)):
        hx.build(ips + ["10.9.9.9"])


def test_a_generator_is_accepted():
    assert hx.build((x for x in ["203.0.113.9"]), now=NOW)["accepted"] == 1


# ── An toàn: giá trị không thể thoát khỏi chuỗi ────────────────────────────────────────────────────────────

NASTY = [
    '"', "\\", '\\"', '"\\', "\\\\", '"\\"', "|", ")", "(", "]", "[", "`", ";", "'", "*", "?", "&", "=", "$", "{", "}",
    '")', '") or 1==1 //', '"|delete', '"]|outputlookup', "*)(&", "\\*", "/*", "*/", "--", "#", "@\"", "$(id)",
    "{{7*7}}", "%22", "%00", "<script>", '"+"', '"or"', "\\n", "\\u0022", '\\"|where 1==1|\\"',
]


def nasty_urls():
    yield from (f"http://a.example/{bad}" for bad in NASTY)
    yield from (f"http://a.example/x{bad}y{bad}z" for bad in NASTY)
    rng = random.Random(20270115)
    pool = [c for bad in NASTY for c in bad] + list("abcxyz019/.:-_~")
    for _ in range(400):
        yield "https://q.example/" + "".join(rng.choice(pool) for _ in range(rng.randint(1, 40)))


@pytest.mark.parametrize("fmt, escapes", [("splunk", SPL_ESCAPES), ("kql", KQL_ESCAPES), ("elastic", KQL_ESCAPES)])
def test_hostile_urls_stay_inside_their_string(fmt, escapes):
    checked = 0
    for url in nasty_urls():
        prepared = hx.prepare([url])
        if prepared["accepted"] != 1:
            continue  # có ký tự bị bộ chuẩn hóa từ chối: không bao giờ tới được truy vấn
        normalized = prepared["groups"]["url"][0]
        query = only(build([url], fmt))["query"]
        strings, skeleton = read_back(query, escapes)
        if fmt == "kql":
            expected = [hx._strip_scheme(normalized)]
            assert skeleton == "DeviceNetworkEvents\n| where RemoteUrl has_any (" + HOLE + ")"
        elif fmt == "splunk":
            expected = [normalized]
            assert skeleton == "url IN (" + HOLE + ")"
        else:
            expected = [normalized]
            assert skeleton == "url.full : (" + HOLE + ")"
        assert strings == expected, (fmt, url, query)
        checked += 1
    assert checked > 300


def test_splunk_wildcards_in_an_ioc_are_escaped_but_the_subdomain_wildcard_is_not():
    url_query = only(build(["http://a.example/x*y"], "splunk"))["query"]
    assert url_query == 'url IN ("http://a.example/x\\*y")'
    domain_query = only(build(["evil.example"], "splunk"))["query"]
    assert '"*.evil.example"' in domain_query and "\\*" not in domain_query


def test_hostile_values_never_leak_outside_strings_for_mixed_lists():
    hostile = ['http://a.example/x"|delete index=*', 'http://a.example/\\"]|outputlookup', "http://a.example/*)(&"]
    for fmt, escapes in (("splunk", SPL_ESCAPES), ("kql", KQL_ESCAPES), ("elastic", KQL_ESCAPES)):
        result = build(hostile + ["203.0.113.9", "evil.example", MD5], fmt)
        for q in result["queries"]:
            strings, skeleton = read_back(q["query"], escapes)
            for needle in ("delete", "outputlookup", "index=", "|delete", "*)(&"):
                assert needle not in skeleton, (fmt, q["id"], skeleton)
            assert all(isinstance(s, str) for s in strings)


def test_urls_with_whitespace_or_control_characters_never_reach_a_query():
    for bad in ("http://a.example/x y", "http://a.example/x\ny", "http://a.example/x\ty", "http://a.example/ x", "http://a.example/\x00"):
        assert hx.prepare([bad])["accepted"] == 0, repr(bad)
    # Phần "chèn thêm lệnh" sau dấu cách làm cả giá trị bị loại, không phải bị cắt đi.
    result = build(['http://a.example/x" | delete index=*', "203.0.113.9"], "splunk")
    assert len(result["skipped"]) == 1
    assert "delete" not in result["text"] and "delete" not in str(result["queries"])


def test_unquoted_domains_in_elastic_contain_only_safe_characters():
    for domain in ("evil.example", "xn--bcher-kva.example", "a-b.c-d.example", "1.2.3.example"):
        query = only(build([domain], "elastic"))["query"]
        assert '"' not in query and "\\" not in query
        body = query
        for field in ("dns.question.name", "url.domain", "destination.domain"):
            body = body.replace(field, "")
        assert re.fullmatch(r"[a-z0-9.*:() -]+", body), query


# ── API ─────────────────────────────────────────────────────────────────────────────────────────────────────

class TestApi:
    @pytest.fixture(autouse=True)
    def _api(self, client, monkeypatch):
        monkeypatch.delenv("METIS_SERVER_MODE", raising=False)
        self.client = client

    def post(self, body, **kw):
        return self.client.post("/api/export/hunt", json=body, **kw)

    def test_strings_and_objects_are_accepted_and_extra_fields_ignored(self):
        resp = self.post({"indicators": ["203.0.113.9", {"value": "evil.example", "verdict": "malicious", "confidence": 90}, "bad value"],
                          "format": "kql"})
        assert resp.status_code == 200
        body = resp.json()
        assert body["format"] == "kql" and body["accepted"] == 2 and len(body["skipped"]) == 1
        assert [q["kind"] for q in body["queries"]] == ["ip", "domain"]
        assert body["text"].count("## [") == 2 and body["queries"][0]["query"] in body["text"]

    def test_default_format_is_splunk_and_chunk_size_is_honoured(self):
        ips = [f"198.51.100.{n}" for n in range(1, 8)]
        body = self.post({"indicators": ips, "chunk_size": 3}).json()
        assert body["format"] == "splunk" and [q["count"] for q in body["queries"]] == [3, 3, 1]

    @pytest.mark.parametrize("body, status", [
        ({}, 400),                                                    # không có IOC
        ({"indicators": []}, 400),
        ({"indicators": ["nope", ""]}, 400),                          # không có IOC dùng được
        ({"indicators": ["203.0.113.9"], "format": "sigma"}, 400),
        ({"indicators": ["203.0.113.9"], "chunk_size": 0}, 422),
        ({"indicators": ["203.0.113.9"], "chunk_size": 501}, 422),
        ({"indicators": [{"verdict": "malicious"}]}, 422),            # thiếu value
        ({"indicators": [f"10.0.{n >> 8}.{n & 255}" for n in range(1001)]}, 400),
    ])
    def test_bad_requests(self, body, status):
        assert self.post(body).status_code == status

    def test_error_text_is_actionable(self):
        assert "splunk, kql, elastic" in self.post({"indicators": ["203.0.113.9"], "format": "x"}).json()["detail"]
        assert "1000" in self.post({"indicators": [f"10.0.{n >> 8}.{n & 255}" for n in range(1001)]}).json()["detail"]


class TestServerMode:
    @pytest.fixture(autouse=True)
    def _team(self, client, monkeypatch):
        import main
        monkeypatch.setenv("METIS_SERVER_MODE", "1")
        table = {"t-vera": {"id": "v1", "username": "vera", "role": "viewer"}}
        monkeypatch.setattr(main.auth_mod, "verify_session_token", lambda token: table.get(token))
        self.client = client

    def test_requires_a_login(self):
        assert self.client.post("/api/export/hunt", json={"indicators": ["203.0.113.9"]}).status_code == 401
        assert self.client.post("/api/export/hunt", json={"indicators": ["203.0.113.9"]},
                                headers={"Authorization": "Bearer nope"}).status_code == 401

    def test_a_viewer_may_export(self):
        resp = self.client.post("/api/export/hunt", json={"indicators": ["203.0.113.9"], "format": "elastic"},
                                headers={"Authorization": "Bearer t-vera"})
        assert resp.status_code == 200 and resp.json()["queries"][0]["id"] == "ip-1"
