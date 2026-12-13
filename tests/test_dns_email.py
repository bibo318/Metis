"""DNS & Email Auth: bản ghi DNS và tư thế xác thực email (SPF, DMARC, MTA-STS) của một tên miền, hỏi bằng DNS-over-HTTPS, không cần khóa.

Dạng dữ liệu lấy từ câu trả lời thật của Cloudflare và Google (xem chú thích đầu khối nguồn trong intel_query.py): TXT bọc dấu nháy ở Cloudflare và nguyên văn ở
Google; "0 ." là null MX của example.com; CAA có dạng `0 issue "pki.goog"`; tên bậc con có thể là bí danh (CNAME) rồi mới tới bản ghi của tên đích; cờ AD là DNSSEC
đã được bộ phân giải xác thực; tên chưa đăng ký là Status 3 (NXDOMAIN). Các bài dưới đây dựng một bộ phân giải giả (`Zone`) trả đúng những dạng đó, nên không gọi mạng.
"""
import ipaddress
import json

import pytest
import requests

import intel_query as iq

A, NS, CNAME, SOA, MX, TXT, AAAA, CAA = 1, 2, 5, 6, 15, 16, 28, 257
PUBLIC_V4, PUBLIC_V4_B, PUBLIC_V6 = "93.184.216.34", "8.8.8.8", "2606:4700:10::6814:179a"
NO_ANSWER = {"resolver": "Cloudflare", "status": 0, "answers": [], "comment": [], "ad": False}
SOURCE = "DNS & Email Auth"


def rec(code, data, ttl=300):
    return {"type": code, "ttl": ttl, "data": data}


def quoted(text):
    """Cloudflare bọc nội dung TXT trong dấu nháy (một chuỗi, hoặc nhiều chuỗi cách nhau bởi khoảng trắng)."""
    return f'"{text}"'


class Zone:
    """Bộ phân giải giả: trả lời theo (tên, kiểu); chưa khai báo thì là NODATA (Status 0, không có bản ghi)."""

    def __init__(self):
        self.replies = {}
        self.calls = []

    def set(self, name, qtype, *records, status=0, ad=False, resolver="Cloudflare"):
        self.replies[(name, qtype)] = {"resolver": resolver, "status": status, "answers": list(records), "comment": [], "ad": ad}
        return self

    def txt(self, name, *texts, **kwargs):
        return self.set(name, "TXT", *[rec(TXT, quoted(t)) for t in texts], **kwargs)

    def fail(self, name, qtype, error="Cloudflare timed out; Google HTTP 500"):
        self.replies[(name, qtype)] = {"error": error}
        return self

    def query(self, name, qtype, **kwargs):
        self.calls.append((name, qtype, kwargs))
        return self.replies.get((name, qtype), NO_ANSWER)

    @property
    def asked(self):
        return sorted((name, qtype) for name, qtype, _ in self.calls)


@pytest.fixture(autouse=True)
def clean_cache():
    iq.B3_CACHE.clear()
    yield
    iq.B3_CACHE.clear()


@pytest.fixture
def zone(monkeypatch):
    z = Zone()
    monkeypatch.setattr(iq, "_doh_query", z.query)
    return z


def example(zone, name="example.com"):
    """example.com thật (rút gọn): hai địa chỉ, hai máy chủ tên, null MX, SPF "-all", DMARC từ chối, chữ ký DNSSEC hợp lệ."""
    zone.set(name, "A", rec(A, PUBLIC_V4), rec(A, PUBLIC_V4_B), ad=True)
    zone.set(name, "AAAA", rec(AAAA, PUBLIC_V6), ad=True)
    zone.set(name, "NS", rec(NS, "hera.ns.cloudflare.com."), rec(NS, "elliott.ns.cloudflare.com."), ad=True)
    zone.set(name, "MX", rec(MX, "0 ."), ad=True)
    zone.txt(name, "v=spf1 -all", "_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9", ad=True)
    zone.set(name, "SOA", rec(SOA, "elliott.ns.cloudflare.com. dns.cloudflare.com. 2422151317 10000 2400 604800 1800", 1800), ad=True)
    zone.txt(f"_dmarc.{name}", "v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s")
    return zone


def email_of(zone, name="example.com"):
    iq.B3_CACHE.clear()  # nhiều lần tra cùng một tên trong một bài phải đọc lại bộ phân giải giả, không đọc bộ nhớ đệm
    out = iq.query_dns_email(name)
    assert out["found"] is True, out
    return out["email"]


def spf_of(zone, record, name="example.com"):
    zone.set(name, "A", rec(A, PUBLIC_V4)).txt(name, record)
    return email_of(zone, name)["spf"]


def dmarc_of(zone, record, name="example.com"):
    zone.set(name, "A", rec(A, PUBLIC_V4)).txt(f"_dmarc.{name}", record)
    return email_of(zone, name)["dmarc"]


# ── Dữ liệu thật của example.com ────────────────────────────────────────────────────────────────────────────

def test_example_com_is_normalized(zone):
    example(zone)
    out = iq.query_dns_email("example.com")
    assert out["source"] == SOURCE and out["domain"] == "example.com" and out["registered_domain"] == "example.com"
    assert out["found"] is True and out["nxdomain"] is False and out["status"] == "NOERROR" and out["resolver"] == "Cloudflare"
    assert out["dnssec"] is True and out["incomplete"] == [] and out["truncated"] == []
    rec_ = out["records"]
    assert [r["value"] for r in rec_["A"]] == [PUBLIC_V4_B, PUBLIC_V4] and all(r["scope"] == "public" and r["ttl"] == 300 for r in rec_["A"])
    assert [r["value"] for r in rec_["AAAA"]] == [PUBLIC_V6]
    assert [r["value"] for r in rec_["NS"]] == ["elliott.ns.cloudflare.com", "hera.ns.cloudflare.com"], "đã bỏ dấu chấm cuối và sắp xếp"
    assert rec_["MX"] == [{"priority": 0, "host": "", "null": True, "ttl": 300}] and rec_["CNAME"] == [] and rec_["CAA"] == []
    assert rec_["SOA"] == {"mname": "elliott.ns.cloudflare.com", "rname": "dns.cloudflare.com", "contact": "dns@cloudflare.com", "serial": 2422151317,
                           "refresh": 10000, "retry": 2400, "expire": 604800, "minimum": 1800, "ttl": 1800}
    assert [(r["value"], r["service"]) for r in rec_["TXT"]] == [("_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9", ""), ("v=spf1 -all", "SPF")]
    mail = out["email"]
    assert mail["mail_flow"] == "null_mx" and mail["mta_sts"] == {"state": "absent"}
    assert mail["spf"] == {"state": "present", "record": "v=spf1 -all", "policy": "-all", "redirect": "", "includes": [], "include_count": 0, "lookups": 0,
                           "networks": 0, "ips": [], "issues": []}
    assert mail["dmarc"]["enforcement"] == "enforced" and mail["dmarc"]["policy"] == "reject" and mail["dmarc"]["subdomain_policy"] == "reject"
    assert mail["dmarc"]["adkim"] == "s" and mail["dmarc"]["aspf"] == "s" and mail["dmarc"]["pct"] == 100 and mail["dmarc"]["inherited_from"] == ""
    assert mail["dmarc"]["issues"] == ["no_aggregate_reports"]
    json.dumps(out)


def test_the_plan_is_nine_queries_and_txt_gets_larger_limits(zone):
    example(zone)
    iq.query_dns_email("example.com")
    assert zone.asked == sorted([("example.com", t) for t in ("A", "AAAA", "NS", "MX", "TXT", "CAA", "SOA")] + [("_dmarc.example.com", "TXT"), ("_mta-sts.example.com", "TXT")])
    for name, qtype, kwargs in zone.calls:
        assert kwargs == ({"max_data": 2048, "max_answers": 40} if qtype == "TXT" else {}), (name, qtype)


@pytest.mark.parametrize("given, asked", [
    ("EXAMPLE.com.", "example.com"), ("  Example.COM  ", "example.com"), ("*.example.com", "example.com"), ("www.example.com", "www.example.com"),
])
def test_names_are_normalized_before_asking(zone, given, asked):
    example(zone, asked)
    out = iq.query_dns_email(given)
    assert out["domain"] == asked and {name for name, _ in zone.asked if not name.startswith("_")} == {asked}


@pytest.mark.parametrize("value", ["", None, 5, "1.2.3.4", "localhost", "a b.com", "https://example.com", "exa mple.com", "-bad.com", "bad-.com", "a..com",
                                   "example.c", "example.123", "é.com", "x" * 64 + ".com", "[::1]"])
def test_values_that_are_not_domain_names_are_not_asked(zone, value):
    out = iq.query_dns_email(value)
    assert out["found"] is False and out["reason"] == "not_a_domain" and "error" not in out and "skipped" not in out
    assert zone.calls == []


@pytest.mark.parametrize("value", ["printer.local", "host.corp", "x.internal", "a.b.lan", "svc.onion", "router.home", "x.test", "x.example", "x.invalid", "1.0.0.127.in-addr.arpa"])
def test_internal_and_reserved_names_never_leave_the_machine(zone, value):
    out = iq.query_dns_email(value)
    assert out["found"] is False and out["skipped"] is True and out["reason"] == "internal_name"
    assert zone.calls == []


# ── Trạng thái tên miền ─────────────────────────────────────────────────────────────────────────────────────

def test_nxdomain_is_not_found_and_not_an_error(zone):
    for qtype in ("A", "AAAA", "NS", "MX", "TXT", "CAA", "SOA"):
        zone.set("gone.example.net", qtype, status=3, ad=True)
    out = iq.query_dns_email("gone.example.net")
    assert out["found"] is False and out["nxdomain"] is True and out["status"] == "NXDOMAIN" and "error" not in out
    assert "records" not in out and "email" not in out and "does not exist" in out["message"]


def test_a_name_with_no_records_at_all_is_not_found_but_not_nxdomain(zone):
    out = iq.query_dns_email("empty.example.net")
    assert out["found"] is False and out["nxdomain"] is False and out["status"] == "NOERROR" and out["reason"] == "no_records" and "error" not in out


def test_when_every_query_fails_the_result_is_an_error_naming_the_cause_and_is_not_cached(zone):
    for tag, prefix, qtype in iq._DNS_PLAN:
        zone.fail(prefix + "example.com", qtype)
    out = iq.query_dns_email("example.com")
    assert out == {"error": "DNS & Email Auth: DNS lookup failed (Cloudflare timed out; Google HTTP 500)"}
    assert iq.B3_CACHE == {}


def test_nothing_found_while_some_queries_failed_is_an_error_not_no_records(zone):
    zone.fail("example.com", "A").fail("example.com", "NS", "Cloudflare HTTP 500; Google HTTP 500")
    out = iq.query_dns_email("example.com")
    assert out == {"error": "DNS & Email Auth: DNS lookup failed (Cloudflare HTTP 500; Google HTTP 500; Cloudflare timed out; Google HTTP 500)"}


def test_nxdomain_from_one_resolver_wins_even_when_other_queries_failed(zone):
    zone.set("gone.example.net", "A", status=3)
    zone.fail("gone.example.net", "TXT")
    out = iq.query_dns_email("gone.example.net")
    assert out["found"] is False and out["nxdomain"] is True


def test_a_partial_failure_keeps_the_answer_and_never_claims_absence_for_what_failed(zone):
    example(zone)
    zone.fail("example.com", "TXT").fail("_dmarc.example.com", "TXT").fail("_mta-sts.example.com", "TXT").fail("example.com", "MX")
    out = iq.query_dns_email("example.com")
    assert out["found"] is True and out["incomplete"] == ["DMARC", "MTA-STS", "MX", "TXT"]
    assert out["email"]["spf"] == {"state": "unknown"} and out["email"]["mta_sts"] == {"state": "unknown"}
    assert out["email"]["dmarc"] == {"state": "unknown", "enforcement": "unknown"} and out["email"]["mail_flow"] == "unknown"
    assert out["records"]["TXT"] == [] and out["records"]["MX"] == []
    assert len(zone.calls) == 9 and iq.B3_CACHE[next(iter(iq.B3_CACHE))][2] == iq.B3_TTL["transient"], "kết quả thiếu chỉ giữ rất ngắn"


def test_a_reply_with_a_failure_status_counts_as_failed_even_if_the_resolver_layer_let_it_through(zone):
    example(zone)
    zone.set("example.com", "TXT", rec(TXT, quoted("v=spf1 -all")), status=2)  # SERVFAIL
    out = iq.query_dns_email("example.com")
    assert out["incomplete"] == ["TXT"] and out["email"]["spf"] == {"state": "unknown"} and out["records"]["TXT"] == []


def test_another_query_that_found_records_beats_a_stray_nxdomain(zone):
    zone.set("example.com", "A", status=3)
    zone.txt("example.com", "v=spf1 -all")
    out = iq.query_dns_email("example.com")
    assert out["found"] is True and out["nxdomain"] is False and out["records"]["TXT"][0]["value"] == "v=spf1 -all"


@pytest.mark.parametrize("qtype, records", [
    ("A", [rec(A, PUBLIC_V4)]), ("AAAA", [rec(AAAA, PUBLIC_V6)]), ("NS", [rec(NS, "ns1.example.net.")]), ("MX", [rec(MX, "10 mail.example.net.")]),
    ("TXT", [rec(TXT, quoted("hello"))]), ("CAA", [rec(CAA, '0 issue "pki.goog"')]), ("A", [rec(CNAME, "target.example.net.")]),
])
def test_a_single_record_type_is_enough_for_the_name_to_exist(zone, qtype, records):
    zone.set("example.com", qtype, *records)
    out = iq.query_dns_email("example.com")
    assert out["found"] is True and out["nxdomain"] is False


def test_a_lone_soa_does_not_make_a_name_exist(zone):
    zone.set("example.com", "SOA", rec(SOA, "ns1.example.net. admin.example.net. 1 2 3 4 5"))
    out = iq.query_dns_email("example.com")
    assert out["found"] is False and out["reason"] == "no_records"


def test_the_resolvers_that_answered_are_listed(zone):
    example(zone)
    zone.set("example.com", "AAAA", rec(AAAA, PUBLIC_V6), ad=True, resolver="Google")
    assert iq.query_dns_email("example.com")["resolver"] == "Cloudflare, Google"


# ── DNSSEC ──────────────────────────────────────────────────────────────────────────────────────────────────

def test_dnssec_is_true_only_when_every_answered_query_was_validated(zone):
    example(zone)
    assert iq.query_dns_email("example.com")["dnssec"] is True
    iq.B3_CACHE.clear()
    zone.set("example.com", "NS", rec(NS, "hera.ns.cloudflare.com."), ad=False)
    assert iq.query_dns_email("example.com")["dnssec"] is False, "một câu trả lời chưa xác thực là đủ để không khẳng định"


def test_dnssec_ignores_queries_with_no_answer_and_the_mail_subnames(zone):
    zone.set("example.com", "A", rec(A, PUBLIC_V4), ad=True)  # các truy vấn còn lại NODATA (ad False) và `_dmarc` có bản ghi nhưng chưa xác thực
    zone.txt("_dmarc.example.com", "v=DMARC1; p=reject", ad=False)
    assert iq.query_dns_email("example.com")["dnssec"] is True


def test_dnssec_is_unknown_when_nothing_answered_but_names_exist(zone):
    zone.txt("_dmarc.example.com", "v=DMARC1; p=reject")  # chỉ tên con `_dmarc` có bản ghi: không có câu trả lời nào ở chính tên
    out = iq.query_dns_email("example.com")
    assert out["found"] is False and "dnssec" not in out


# ── A, AAAA, NS, CNAME ──────────────────────────────────────────────────────────────────────────────────────

def test_addresses_are_validated_deduplicated_scoped_and_sorted(zone):
    zone.set("example.com", "A", rec(A, "8.8.8.8"), rec(A, "8.8.8.8"), rec(A, "127.0.0.1"), rec(A, "10.0.0.5"), rec(A, "not an ip"), rec(A, "::1"), rec(A, "1.2.3"),
             rec(A, "1.2.3.4/24"), rec(A, "http://1.2.3.4"), rec(A, " 1.1.1.1 "), rec(A, "0.0.0.0"), rec(A, 5))
    zone.set("example.com", "AAAA", rec(AAAA, "2606:4700:10::6814:179a"), rec(AAAA, "::1"), rec(AAAA, "1.2.3.4"), rec(AAAA, "fe80::1"), rec(AAAA, "2606:4700:10::6814:179a"))
    rows = iq.query_dns_email("example.com")["records"]
    assert [(r["value"], r["scope"]) for r in rows["A"]] == [("0.0.0.0", "private"), ("1.1.1.1", "public"), ("8.8.8.8", "public"), ("10.0.0.5", "private"), ("127.0.0.1", "loopback")]
    assert [(r["value"], r["scope"]) for r in rows["AAAA"]] == [("::1", "loopback"), ("2606:4700:10::6814:179a", "public"), ("fe80::1", "link_local")]


def test_an_alias_name_reports_the_cname_and_the_targets_records(zone):
    """www.github.com thật: câu trả lời gồm CNAME (type 5) rồi địa chỉ của tên đích."""
    zone.set("www.github.com", "A", rec(CNAME, "github.com.", 3353), rec(A, "140.82.112.4", 54))
    out = iq.query_dns_email("www.github.com")
    assert out["records"]["CNAME"] == [{"value": "github.com", "ttl": 3353}] and [r["value"] for r in out["records"]["A"]] == ["140.82.112.4"]
    assert out["registered_domain"] == "github.com"


def test_cname_targets_are_collected_from_any_query_and_deduplicated(zone):
    zone.set("a.example.com", "A", rec(CNAME, "t.example.net."), rec(A, PUBLIC_V4))
    zone.set("a.example.com", "TXT", rec(CNAME, "T.example.net."), rec(CNAME, "other.example.net."), rec(TXT, quoted("hello")))
    assert [r["value"] for r in iq.query_dns_email("a.example.com")["records"]["CNAME"]] == ["other.example.net", "t.example.net"]


@pytest.mark.parametrize("data", ["", ".", "..", "a b.example.com.", "-a.example.com.", "a-.example.com", "é.example.com.", "x" * 64 + ".example.com.", 5, None, "a..b.com."])
def test_malformed_host_names_are_dropped(zone, data):
    zone.set("example.com", "NS", rec(NS, data), rec(NS, "ns1.example.net."))
    assert [r["value"] for r in iq.query_dns_email("example.com")["records"]["NS"]] == ["ns1.example.net"]


def test_a_non_ascii_character_that_lowercases_to_ascii_is_not_accepted(zone):
    kelvin = chr(0x212A)  # "K" ký hiệu Kelvin: .lower() cho "k" ASCII nên phải bị loại TRƯỚC khi hạ chữ thường
    assert kelvin.lower() == "k" and kelvin.isascii() is False
    zone.set("example.com", "NS", rec(NS, kelvin + "ns.example.net."), rec(NS, "ns1.example.net."))
    assert [r["value"] for r in iq.query_dns_email("example.com")["records"]["NS"]] == ["ns1.example.net"]


def test_host_names_are_lowercased_and_may_contain_underscores(zone):
    zone.set("example.com", "NS", rec(NS, "NS1.Example.NET."), rec(NS, "_ns.example.net"))
    assert [r["value"] for r in iq.query_dns_email("example.com")["records"]["NS"]] == ["_ns.example.net", "ns1.example.net"]


def test_long_lists_are_cut_and_reported_as_truncated(zone):
    zone.set("example.com", "A", *[rec(A, f"8.8.{i // 250}.{i % 250 + 1}") for i in range(15)])
    zone.set("example.com", "NS", *[rec(NS, f"ns{i:02d}.example.net.") for i in range(20)])
    zone.txt("example.com", *[f"token-{i:02d}" for i in range(25)])
    out = iq.query_dns_email("example.com")
    assert [len(out["records"][k]) for k in ("A", "NS", "TXT")] == [10, 13, 20] and out["truncated"] == ["A", "NS", "TXT"]


# ── MX, CAA, SOA, TXT ───────────────────────────────────────────────────────────────────────────────────────

def test_mx_records_are_parsed_sorted_and_validated(zone):
    zone.set("example.com", "MX", rec(MX, "20 alt1.aspmx.l.google.com."), rec(MX, "10 ASPMX.L.GOOGLE.COM."), rec(MX, "65535 last.example.net."), rec(MX, "65536 big.example.net."),
             rec(MX, "x mail.example.net."), rec(MX, "10"), rec(MX, "10 bad host.example.net."), rec(MX, "٣ arabic.example.net."), rec(MX, "5 -bad.example.net."))
    out = iq.query_dns_email("example.com")
    assert [(r["priority"], r["host"], r["null"]) for r in out["records"]["MX"]] == [(10, "aspmx.l.google.com", False), (20, "alt1.aspmx.l.google.com", False), (65535, "last.example.net", False)]
    assert out["email"]["mail_flow"] == "receives"


@pytest.mark.parametrize("rows, flow", [
    ([rec(MX, "0 .")], "null_mx"), ([rec(MX, "0 ."), rec(MX, "0 .")], "null_mx"), ([rec(MX, "0 ."), rec(MX, "10 mail.example.net.")], "receives"),
    ([rec(MX, "10 mail.example.net.")], "receives"), ([], "no_mx"), ([rec(MX, "garbage")], "no_mx"),
])
def test_mail_flow_is_derived_from_the_mx_records(zone, rows, flow):
    zone.set("example.com", "A", rec(A, PUBLIC_V4)).set("example.com", "MX", *rows)
    assert iq.query_dns_email("example.com")["email"]["mail_flow"] == flow


def test_caa_records_are_parsed(zone):
    zone.set("example.com", "CAA", rec(CAA, '0 issue "pki.goog"'), rec(CAA, '0 issuewild ";"'), rec(CAA, '128 ISSUE letsencrypt.org'), rec(CAA, '0 iodef "mailto:abuse@example.com"'),
             rec(CAA, "999 issue x"), rec(CAA, "garbage"))
    rows = iq.query_dns_email("example.com")["records"]["CAA"]
    assert [(r["flag"], r["tag"], r["value"]) for r in rows] == [(0, "iodef", "mailto:abuse@example.com"), (128, "issue", "letsencrypt.org"), (0, "issue", "pki.goog"), (0, "issuewild", ";")]


@pytest.mark.parametrize("data", ["ns1.example.com. admin.example.com. 1 2 3 4", "ns1.example.com. admin.example.com. a 2 3 4 5", "x y z", "-bad.example.com. admin.example.com. 1 2 3 4 5",
                                  "ns1.example.com. admin.example.com. 12345678901 2 3 4 5", "ns1.example.com. admin.example.com. 1 2 3 4 5 6"])
def test_a_malformed_soa_is_dropped(zone, data):
    zone.set("example.com", "A", rec(A, PUBLIC_V4)).set("example.com", "SOA", rec(SOA, data))
    assert iq.query_dns_email("example.com")["records"]["SOA"] is None


def test_the_soa_contact_replaces_only_the_first_dot(zone):
    zone.set("example.com", "A", rec(A, PUBLIC_V4)).set("example.com", "SOA", rec(SOA, "ns1.example.com. host.master.example.com. 7 1 2 3 4"))
    assert iq.query_dns_email("example.com")["records"]["SOA"]["contact"] == "host@master.example.com"


def test_txt_content_is_unwrapped_and_cleaned_and_services_are_hinted(zone):
    zone.set("example.com", "A", rec(A, PUBLIC_V4))
    zone.set("example.com", "TXT", rec(TXT, '"google-site-verification=AbC"'), rec(TXT, "MS=ms12345"), rec(TXT, '"v=spf1 include:a.example " "~all"'),
             rec(TXT, '"line\x00with\x07control  chars"'), rec(TXT, '""'), rec(TXT, "facebook-domain-verification=zzz"), rec(TXT, '"<script>alert(1)</script>"'))
    rows = {r["value"]: r["service"] for r in iq.query_dns_email("example.com")["records"]["TXT"]}
    assert rows == {"MS=ms12345": "Microsoft 365 verification", "<script>alert(1)</script>": "", "facebook-domain-verification=zzz": "Meta domain verification",
                    "google-site-verification=AbC": "Google site verification", "line with control chars": "", "v=spf1 include:a.example ~all": "SPF"}


# ── SPF ─────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("record, policy, lookups, issues", [
    ("v=spf1 -all", "-all", 0, []),
    ("v=spf1 include:_spf.google.com ~all", "~all", 1, []),
    ("v=spf1 +all", "+all", 0, ["plus_all"]),
    ("v=spf1 all", "+all", 0, ["plus_all"]),
    ("v=spf1 ?all", "?all", 0, ["neutral_all"]),
    ("v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 -all", "-all", 0, []),
    ("v=spf1 ip4:192.0.2.1", "none", 0, ["no_all"]),
    ("v=spf1", "none", 0, ["no_all"]),
    ("v=spf1 redirect=_spf.example.net", "redirect", 1, []),
    ("v=spf1 redirect=_spf.example.net -all", "-all", 0, []),
    ("v=spf1 ptr -all", "-all", 1, ["ptr_mechanism"]),
    ("v=spf1 a mx exists:%{i}._spf.example.net -all", "-all", 3, []),
    ("v=spf1 -all include:ignored.example.net a mx", "-all", 0, []),
    ("V=SPF1 INCLUDE:Mail.Example.NET -ALL", "-all", 1, []),
    ("v=spf1 foo -all", "-all", 0, ["invalid_syntax"]),
    ("v=spf1 foo=bar -all", "-all", 0, ["invalid_syntax"]),
    ("v=spf1 exp=explain.example.net -all", "-all", 0, []),
    ("v=spf1 ~all", "~all", 0, []),
    ("v=spf1 " + " ".join(f"include:s{i}.example.net" for i in range(10)) + " -all", "-all", 10, []),
    ("v=spf1 " + " ".join(f"include:s{i}.example.net" for i in range(11)) + " -all", "-all", 11, ["too_many_lookups"]),
])
def test_spf_policy_lookups_and_issues(zone, record, policy, lookups, issues):
    spf = spf_of(zone, record)
    assert spf["state"] == "present" and spf["policy"] == policy and spf["lookups"] == lookups and spf["issues"] == issues


def test_spf_includes_are_listed_lowercased_and_capped_but_counted(zone):
    spf = spf_of(zone, "v=spf1 " + " ".join(f"include:S{i:02d}.Example.NET." for i in range(14)) + " include:s00.example.net -all")
    assert spf["includes"] == [f"s{i:02d}.example.net" for i in range(10)] and spf["include_count"] == 15 and spf["lookups"] == 15
    assert spf["issues"] == ["too_many_lookups"]


def test_spf_counts_networks_and_keeps_the_original_record(zone):
    spf = spf_of(zone, "v=spf1 ip4:192.0.2.0/24 ip4:198.51.100.7 ip6:2001:db8::/32 mx -all")
    assert spf["networks"] == 3 and spf["lookups"] == 1 and spf["record"] == "v=spf1 ip4:192.0.2.0/24 ip4:198.51.100.7 ip6:2001:db8::/32 mx -all"


@pytest.mark.parametrize("record, ips", [
    ("v=spf1 ip4:192.0.2.1 -all", ["192.0.2.1"]),
    ("v=spf1 ip4:192.0.2.1/32 +ip4:198.51.100.7 -all", ["192.0.2.1", "198.51.100.7"]),
    ("v=spf1 ip6:2001:db8::1 ip6:2001:db8::2/128 -all", ["2001:db8::1", "2001:db8::2"]),
    ("v=spf1 ip6:2001:0DB8:0:0:0:0:0:1 -all", ["2001:db8::1"]),
    ("v=spf1 ip4:192.0.2.0/24 ip4:192.0.2.1/31 ip6:2001:db8::/32 ip6:2001:db8::1/127 -all", []),
    ("v=spf1 -ip4:192.0.2.1 ~ip4:192.0.2.2 ?ip4:192.0.2.3 -ip6:2001:db8::1 -all", []),
    ("v=spf1 ip4:2001:db8::1 ip6:192.0.2.1 -all", []),
    ("v=spf1 ip4:999.1.1.1 ip4:foo ip4: ip4:/32 ip6:zz -all", []),
    ("v=spf1 -all ip4:192.0.2.1", []),
    ("v=spf1 ip4:192.0.2.1 ip4:192.0.2.1/32 -all", ["192.0.2.1"]),
    ("v=spf1 mx include:a.example.net -all", []),
])
def test_spf_lists_only_single_hosts_that_are_allowed_to_send(zone, record, ips):
    assert spf_of(zone, record)["ips"] == ips


def test_spf_sender_ips_are_capped_at_ten_but_all_networks_are_counted(zone):
    spf = spf_of(zone, "v=spf1 " + " ".join(f"ip4:198.51.100.{i}" for i in range(1, 13)) + " -all")
    assert spf["ips"] == [f"198.51.100.{i}" for i in range(1, 11)] and spf["networks"] == 12


def test_a_redirect_is_reported_only_when_it_applies(zone):
    assert spf_of(zone, "v=spf1 redirect=_SPF.Example.NET.")["redirect"] == "_spf.example.net"
    assert spf_of(zone, "v=spf1 redirect=_spf.example.net -all")["redirect"] == "", "có `all` thì redirect bị bỏ qua (RFC 7208 mục 6.1)"


def test_only_a_real_spf_version_tag_counts(zone):
    zone.set("example.com", "A", rec(A, PUBLIC_V4)).txt("example.com", "v=spf10 -all", "spf1 -all", "xv=spf1 -all", "v=spf1x -all", "google-site-verification=v=spf1 -all")
    assert email_of(zone)["spf"] == {"state": "absent"}


def test_multiple_spf_records_are_a_permanent_error(zone):
    zone.set("example.com", "A", rec(A, PUBLIC_V4)).txt("example.com", "v=spf1 -all", "v=spf1 ~all")
    spf = email_of(zone)["spf"]
    assert spf["state"] == "multiple" and spf["record_count"] == 2 and spf["issues"][0] == "multiple_records"


def test_a_long_spf_record_is_not_cut_before_its_all_mechanism(zone):
    record = "v=spf1 " + " ".join(f"ip4:198.51.{i // 250}.{i % 250 + 1}" for i in range(100)) + " include:a.example.net -all"
    assert 1024 < len(record) < 2048
    spf = spf_of(zone, record)
    assert spf["policy"] == "-all" and spf["networks"] == 100 and spf["record"] == record[:1024], "chính sách đọc từ cả bản ghi, còn bản sao hiển thị cắt ở 1024"


def test_a_missing_spf_is_absent_not_unknown(zone):
    zone.set("example.com", "A", rec(A, PUBLIC_V4)).txt("example.com", "google-site-verification=abc")
    assert email_of(zone)["spf"] == {"state": "absent"}


# ── DMARC ───────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("record, enforcement, policy, issues", [
    ("v=DMARC1; p=reject; rua=mailto:a@example.net", "enforced", "reject", []),
    ("v=DMARC1; p=quarantine; rua=mailto:a@example.net", "enforced", "quarantine", []),
    ("v=DMARC1; p=quarantine; pct=50; rua=mailto:a@example.net", "partial", "quarantine", ["partial_pct"]),
    ("v=DMARC1; p=reject; pct=0; rua=mailto:a@example.net", "partial", "reject", ["partial_pct"]),
    ("v=DMARC1; p=none; rua=mailto:a@example.net", "monitoring", "none", ["policy_none"]),
    ("v=DMARC1; p=none; pct=10", "monitoring", "none", ["policy_none", "no_aggregate_reports"]),
    ("v=DMARC1; p=reject", "enforced", "reject", ["no_aggregate_reports"]),
    ("v=DMARC1; p=reject; sp=none; rua=mailto:a@example.net", "enforced", "reject", ["subdomain_weaker"]),
    ("v=DMARC1; p=reject; sp=quarantine; rua=mailto:a@example.net", "enforced", "reject", ["subdomain_weaker"]),
    ("v=DMARC1; p=none; sp=reject; rua=mailto:a@example.net", "monitoring", "none", ["policy_none"]),
    ("v=DMARC1; p=quarantine; sp=reject; rua=mailto:a@example.net", "enforced", "quarantine", []),
    ("V=dmarc1;P=REJECT;RUA=mailto:a@example.net", "enforced", "reject", []),
    ("v=DMARC1;p=reject;rua=mailto:a@example.net", "enforced", "reject", []),
    ("v=DMARC1 ; p=reject ; rua=mailto:a@example.net ;", "enforced", "reject", []),
])
def test_dmarc_policy_enforcement_and_issues(zone, record, enforcement, policy, issues):
    dmarc = dmarc_of(zone, record)
    assert dmarc["state"] == "present" and dmarc["enforcement"] == enforcement and dmarc["policy"] == policy and dmarc["issues"] == issues


@pytest.mark.parametrize("pct", ["abc", "150", "-5", "", "1.5", "٥٠"])
def test_an_invalid_pct_is_treated_as_one_hundred(zone, pct):
    dmarc = dmarc_of(zone, f"v=DMARC1; p=reject; pct={pct}; rua=mailto:a@example.net")
    assert dmarc["pct"] == 100 and dmarc["enforcement"] == "enforced"


def test_a_valid_pct_is_kept(zone):
    assert dmarc_of(zone, "v=DMARC1; p=reject; pct=25")["pct"] == 25


@pytest.mark.parametrize("record", ["v=DMARC1; p=bogus", "v=DMARC1; rua=mailto:a@example.net", "v=DMARC1;", "v=DMARC1; p="])
def test_a_record_without_a_valid_policy_is_invalid_and_enforces_nothing(zone, record):
    dmarc = dmarc_of(zone, record)
    assert dmarc["state"] == "invalid" and dmarc["enforcement"] == "none" and dmarc["issues"] == ["invalid_policy"] and dmarc["policy"] == ""


def test_the_first_occurrence_of_a_tag_wins(zone):
    assert dmarc_of(zone, "v=DMARC1; p=reject; p=none; rua=mailto:a@example.net")["policy"] == "reject"


@pytest.mark.parametrize("text", ["p=reject", "v=DMARC2; p=reject", "xv=DMARC1; p=reject", "v=dmarc1x; p=reject", "google-site-verification=v=DMARC1; p=reject"])
def test_only_a_real_dmarc_version_tag_counts(zone, text):
    assert dmarc_of(zone, text)["state"] == "absent"


def test_multiple_dmarc_records_cancel_each_other(zone):
    zone.set("example.com", "A", rec(A, PUBLIC_V4)).txt("_dmarc.example.com", "v=DMARC1; p=reject", "v=DMARC1; p=none")
    dmarc = email_of(zone)["dmarc"]
    assert dmarc["state"] == "multiple" and dmarc["record_count"] == 2 and dmarc["enforcement"] == "none" and dmarc["issues"] == ["multiple_records"]


def test_reporting_addresses_alignment_and_subdomain_policy_are_validated(zone):
    dmarc = dmarc_of(zone, "v=DMARC1; p=reject; sp=quarantine; adkim=S; aspf=x; rua=" + ",".join(f"mailto:r{i}@example.net" for i in range(8)) + "; ruf=mailto:f@example.net, ,")
    assert dmarc["rua"] == [f"mailto:r{i}@example.net" for i in range(5)] and dmarc["ruf"] == ["mailto:f@example.net"]
    assert dmarc["adkim"] == "s" and dmarc["aspf"] == "" and dmarc["subdomain_policy"] == "quarantine"
    odd = dmarc_of(zone, "v=DMARC1; p=reject; adkim=x; aspf=S")
    assert odd["adkim"] == "" and odd["aspf"] == "s"
    assert dmarc_of(zone, "v=DMARC1; p=reject; sp=bogus")["subdomain_policy"] == ""


def test_reporting_addresses_are_cleaned(zone):
    dmarc = dmarc_of(zone, "v=DMARC1; p=reject; rua=mailto:" + "a" * 300 + "@example.net")
    assert len(dmarc["rua"][0]) == 200


def test_a_subdomain_inherits_the_dmarc_of_its_registered_domain(zone):
    zone.set("mail.example.com", "A", rec(A, PUBLIC_V4)).txt("_dmarc.example.com", "v=DMARC1; p=quarantine; rua=mailto:a@example.net")
    out = iq.query_dns_email("mail.example.com")
    assert out["registered_domain"] == "example.com" and out["email"]["dmarc"]["inherited_from"] == "example.com" and out["email"]["dmarc"]["enforcement"] == "enforced"
    assert ("_dmarc.example.com", "TXT") in zone.asked and len(zone.calls) == 10


def test_a_subdomain_with_its_own_dmarc_does_not_ask_the_registered_domain(zone):
    zone.set("mail.example.com", "A", rec(A, PUBLIC_V4)).txt("_dmarc.mail.example.com", "v=DMARC1; p=none").txt("_dmarc.example.com", "v=DMARC1; p=reject")
    out = iq.query_dns_email("mail.example.com")
    assert out["email"]["dmarc"]["policy"] == "none" and out["email"]["dmarc"]["inherited_from"] == "" and len(zone.calls) == 9


def test_no_dmarc_anywhere_is_absent_and_says_where_it_looked(zone):
    zone.set("mail.example.com", "A", rec(A, PUBLIC_V4))
    assert iq.query_dns_email("mail.example.com")["email"]["dmarc"] == {"state": "absent", "enforcement": "none", "also_checked": "example.com"}
    iq.B3_CACHE.clear()
    zone.set("example.com", "A", rec(A, PUBLIC_V4))
    assert iq.query_dns_email("example.com")["email"]["dmarc"] == {"state": "absent", "enforcement": "none", "also_checked": ""}


def test_a_failed_check_of_the_registered_domain_is_unknown_not_absent(zone):
    zone.set("mail.example.com", "A", rec(A, PUBLIC_V4)).fail("_dmarc.example.com", "TXT")
    out = iq.query_dns_email("mail.example.com")
    assert out["email"]["dmarc"] == {"state": "unknown", "enforcement": "unknown"} and out["incomplete"] == ["DMARC (organizational domain)"]


def test_a_failed_dmarc_query_is_unknown_and_the_registered_domain_is_not_asked(zone):
    zone.set("mail.example.com", "A", rec(A, PUBLIC_V4)).fail("_dmarc.mail.example.com", "TXT")
    assert iq.query_dns_email("mail.example.com")["email"]["dmarc"]["state"] == "unknown" and ("_dmarc.example.com", "TXT") not in zone.asked


@pytest.mark.parametrize("name, registered", [
    ("example.com", "example.com"), ("a.b.example.com", "example.com"), ("example.co.uk", "example.co.uk"), ("a.b.example.co.uk", "example.co.uk"),
    ("shop.example.com.au", "example.com.au"), ("example.de", "example.de"), ("x.web.de", "web.de"),
])
def test_the_registered_domain_follows_country_code_second_levels(zone, name, registered):
    zone.set(name, "A", rec(A, PUBLIC_V4))
    assert iq.query_dns_email(name)["registered_domain"] == registered


# ── MTA-STS ─────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("record, expected", [
    ("v=STSv1; id=20210803T010101;", {"state": "present", "id": "20210803T010101"}),
    ("v=STSv1;id=abc", {"state": "present", "id": "abc"}),
    ("V=stsv1; ID=x", {"state": "present", "id": "x"}),
    ("v=STSv1; id=", {"state": "present", "id": ""}),
    ("v=STSv1", {"state": "present", "id": ""}),
    ("v=STSv2; id=1", {"state": "absent"}),
    ("id=1", {"state": "absent"}),
])
def test_mta_sts_is_detected_with_its_policy_id(zone, record, expected):
    zone.set("example.com", "A", rec(A, PUBLIC_V4)).txt("_mta-sts.example.com", record)
    assert email_of(zone)["mta_sts"] == expected


# ── Bộ nhớ đệm ──────────────────────────────────────────────────────────────────────────────────────────────

def test_a_complete_answer_is_cached_for_ten_minutes_under_the_normalized_name(zone):
    example(zone)
    first = iq.query_dns_email("example.com")
    second = iq.query_dns_email("EXAMPLE.COM.")
    assert first == second and len(zone.calls) == 9
    (value, _, ttl), = iq.B3_CACHE.values()
    assert ttl == iq.DNS_EMAIL_CACHE_TTL == 600 and value is first


def test_nxdomain_is_cached_but_errors_are_not(zone):
    zone.set("gone.example.net", "A", status=3)
    iq.query_dns_email("gone.example.net")
    iq.query_dns_email("gone.example.net")
    assert len(zone.calls) == 9
    iq.B3_CACHE.clear()
    zone.calls.clear()
    for tag, prefix, qtype in iq._DNS_PLAN:
        zone.fail(prefix + "down.example.net", qtype)
    assert "error" in iq.query_dns_email("down.example.net") and "error" in iq.query_dns_email("down.example.net")
    assert len(zone.calls) == 18


def test_a_query_that_raises_is_reported_as_a_failure_without_leaking_its_message(monkeypatch):
    def boom(name, qtype, **kwargs):
        raise RuntimeError("secret proxy 10.0.0.9:3128 credentials")
    monkeypatch.setattr(iq, "_doh_query", boom)
    out = iq.query_dns_email("example.com")
    assert out == {"error": "DNS & Email Auth: DNS lookup failed (request failed (RuntimeError))"}
    assert "secret" not in json.dumps(out)


# ── Đấu nối vào luồng tra cứu chính ─────────────────────────────────────────────────────────────────────────

def test_dns_email_is_a_keyless_passive_domain_only_source():
    meta = iq.SOURCE_CAPABILITIES["dns_email"]
    assert meta["key"] is None and meta["requires_api_key"] is False and meta["optional_api_key"] is False
    assert meta["passive_only"] is True and meta["submission"] is False and meta["category"] == "dns_infrastructure"
    assert meta["label"] == "DNS & Email Auth (SPF/DMARC)" and meta["domain"] is True
    assert not any(meta[t] for t in ("hash", "ip", "url", "keyword", "infra", "threat_actor"))
    assert "dns_email" in iq.ALLOWED_SOURCES["domain"]
    for kind in ("hash", "ip", "url", "keyword", "infra"):
        assert "dns_email" not in iq.ALLOWED_SOURCES.get(kind, set())


def test_domain_lookup_runs_it_when_selected_and_not_otherwise(monkeypatch):
    seen = []
    monkeypatch.setattr(iq, "query_dns_email", lambda domain: seen.append(domain) or {"source": SOURCE, "found": False})
    out = iq.do_domain_intel("WWW.Example.COM.", sources=["dns_email"])
    assert seen == ["www.example.com"] and out["dns_email"]["source"] == SOURCE and out["sources_queried"] == ["dns_email"]
    monkeypatch.setattr(iq, "query_dns_email", lambda *a, **k: pytest.fail("không được hỏi khi không chọn"))
    monkeypatch.setattr(iq, "query_crtsh", lambda d: {"source": "crt.sh"})
    assert "dns_email" not in iq.do_domain_intel("example.com", sources=["crtsh"])


@pytest.mark.parametrize("lookup, args", [("do_ip_intel", ("8.8.8.8",)), ("do_url_intel", ("http://example.com/a",)), ("do_hash_intel", ("d" * 32,))])
def test_other_lookups_never_run_it(monkeypatch, lookup, args):
    monkeypatch.setattr(iq, "query_dns_email", lambda *a, **k: pytest.fail("chỉ dành cho tên miền"))
    assert "dns_email" not in getattr(iq, lookup)(*args, sources=["dns_email"])


def test_the_whole_domain_path_returns_a_json_safe_answer(zone):
    example(zone)
    res = iq.do_domain_intel("example.com", sources=["dns_email"])
    assert res["dns_email"]["found"] is True and res["sources_queried"] == ["dns_email"]
    json.dumps(res)


# ── _doh_query: cờ AD và giới hạn tham số hóa ───────────────────────────────────────────────────────────────

class Resp:
    def __init__(self, payload, status=200):
        self.status_code = status
        self._payload = payload

    def json(self):
        return self._payload


@pytest.fixture
def http(monkeypatch):
    state = {"reply": None}
    monkeypatch.setattr(iq.requests, "get", lambda url, **kwargs: state["reply"])
    return state


@pytest.mark.parametrize("flag, expected", [(True, True), (False, False), (None, False), ("true", False), (1, False), ("1", False)])
def test_the_ad_flag_is_true_only_for_a_literal_true(http, flag, expected):
    payload = {"Status": 0, "Answer": [{"type": 1, "TTL": 5, "data": "1.2.3.4"}]}
    if flag is not None:
        payload["AD"] = flag
    http["reply"] = Resp(payload)
    assert iq._doh_query("example.com", "A")["ad"] is expected


def test_the_ad_flag_is_absent_from_errors(http):
    http["reply"] = Resp({}, status=500)
    assert "ad" not in iq._doh_query("example.com", "A") and "error" in iq._doh_query("example.com", "A")


def test_doh_limits_default_to_512_characters_and_20_answers_and_can_be_raised(http):
    http["reply"] = Resp({"Status": 0, "Answer": [{"type": 16, "TTL": 1, "data": "x" * 3000}] * 50})
    default = iq._doh_query("example.com", "TXT")
    assert len(default["answers"]) == 20 and len(default["answers"][0]["data"]) == 512
    raised = iq._doh_query("example.com", "TXT", max_data=2048, max_answers=40)
    assert len(raised["answers"]) == 40 and len(raised["answers"][0]["data"]) == 2048
    tiny = iq._doh_query("example.com", "TXT", max_data=5, max_answers=1)
    assert [len(a["data"]) for a in tiny["answers"]] == [5]


def test_the_requests_errors_raised_by_the_resolver_layer_do_not_escape(monkeypatch):
    def fail(url, **kwargs):
        raise requests.exceptions.ConnectionError("down")
    monkeypatch.setattr(iq.requests, "get", fail)
    out = iq.query_dns_email("example.com")
    assert "error" in out and "Cloudflare request failed (ConnectionError)" in out["error"]
