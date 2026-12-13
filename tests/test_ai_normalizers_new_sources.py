"""Bộ chuẩn hóa bằng chứng của AI case cho bảy nguồn mới: CIRCL hashlookup, Team Cymru MHR, RDAP, Shodan InternetDB, Mnemonic Passive DNS, Feodo Tracker
và Criminal IP.

Các nguồn này trước đây chỉ đi qua các bước quét văn bản tự do nên: địa chỉ dịch vụ của chính nguồn ("https://www.circl.lu/services/hashlookup/"), tên tệp mẫu
("kernel32.dll"), tên MIME ("application/vnd.ms-excel") và địa chỉ thư báo lạm dụng đều có thể thành "tên miền/URL có thể pivot", còn thông tin thật sự có giá
trị (tuổi tên miền, CVE đang bị khai thác, máy chủ C2) thì không được ghi lại. Bằng chứng ÂM TÍNH (found=False, lỗi) không bao giờ được thành quan sát.
"""
import pytest

import ai_provider_normalizers as n

# Địa chỉ công khai thật (scanme.nmap.org, example.com): classify_noise coi dải TEST-NET là không định tuyến nên không dùng được khi kiểm pivot_value.
PUBLIC_IP = "45.33.32.156"
OTHER_IP = "93.184.216.34"
SHA256 = "a" * 64


def norm(source, data, root=None):
    return n.normalize_provider(source, data, root=root or {})


def of_type(out, typ):
    return [o for o in out["observations"] if o["type"] == typ]


def values(out, typ):
    return [o["value"] for o in of_type(out, typ)]


def nothing(out):
    return out == {"observations": [], "claims": [], "relationships": []}


# ---------------------------------------------------------------------------------------------------------------------------------------------
# CIRCL hashlookup
# ---------------------------------------------------------------------------------------------------------------------------------------------
CIRCL_HIT = {
    "source": "CIRCL hashlookup", "hash": SHA256, "hash_type": "sha256", "service_url": "https://www.circl.lu/services/hashlookup/",
    "found": True, "trust": 80, "file_name": "kernel32.dll", "file_size": 1024, "mime_type": "application/vnd.ms-excel", "product": "Windows 10",
    "known_in": ["NSRL", "snap"], "package_count": 12, "known_malicious": "malshare.com",
}


def test_circl_hit_is_one_known_file_observation_and_nothing_else():
    out = norm("circl_hashlookup", CIRCL_HIT, {"type": "hash", "value": SHA256})
    assert len(out["observations"]) == 1 and out["claims"] == [] and out["relationships"] == []
    row = out["observations"][0]
    assert row["type"] == "known_file"
    assert row["value"] == "known file (in NSRL, snap; trust 80/100; 12 packages)"
    assert "not a verdict" in row["statement"]


def test_circl_does_not_turn_filenames_mime_types_or_the_service_url_into_indicators():
    out = norm("circl_hashlookup", CIRCL_HIT)
    blob = " ".join(o["value"] for o in out["observations"])
    for noise in ("kernel32.dll", "vnd.ms", "circl.lu", "Windows 10", "https://"):
        assert noise not in blob


def test_circl_third_party_flag_is_a_caveat_not_a_malicious_signal():
    row = norm("circl_hashlookup", CIRCL_HIT)["observations"][0]
    assert "malshare.com" in row["statement"] and "not proof" in row["statement"]
    assert "malshare" not in row["value"]
    assert not any(o["type"] in {"threat_type", "detection_summary", "reputation_score"} for o in norm("circl_hashlookup", CIRCL_HIT)["observations"])


def test_circl_minimal_hit_still_reports_a_known_file():
    out = norm("circl_hashlookup", {"found": True})
    assert values(out, "known_file") == ["known file"]


@pytest.mark.parametrize("payload", [
    {"found": False, "message": "Hash not found"}, {"error": "CIRCL hashlookup: timed out"}, {"hash": SHA256}, {}, None, [], "known file", 7,
])
def test_circl_negative_or_malformed_payloads_produce_nothing(payload):
    assert nothing(norm("circl_hashlookup", payload))


def test_circl_hostile_strings_are_bounded():
    payload = {"found": True, "trust": "999", "known_in": ["<script>alert(1)</script>" * 40] * 9, "package_count": "-3", "known_malicious": "x" * 5000}
    row = norm("circl_hashlookup", payload)["observations"][0]
    assert len(row["value"]) <= 500 and len(row["statement"]) < 700
    assert "trust" not in row["value"]  # 999 ngoài 0-100: bỏ chứ không cắt


# ---------------------------------------------------------------------------------------------------------------------------------------------
# Team Cymru MHR
# ---------------------------------------------------------------------------------------------------------------------------------------------
def test_cymru_hit_reports_the_detection_percentage():
    out = norm("cymru_mhr", {"found": True, "detection_percent": 63, "last_seen": "2026-12-01T10:00:00Z", "resolver": "dns.google",
                             "service_url": "https://www.team-cymru.com/mhr"})
    assert len(out["observations"]) == 1
    row = out["observations"][0]
    assert (row["type"], row["value"]) == ("av_detection_percent", "63")
    assert "63%" in row["statement"] and "2026-12-01" in row["statement"]


@pytest.mark.parametrize("payload", [
    {"found": False, "resolver": "dns.google"}, {"found": True, "detection_percent": 150}, {"found": True, "detection_percent": "abc"},
    {"found": True, "detection_percent": True}, {"found": True, "detection_percent": -1}, {"found": True}, {"error": "x"}, None, [],
])
def test_cymru_negative_or_malformed_payloads_produce_nothing(payload):
    assert nothing(norm("cymru_mhr", payload))


def test_cymru_accepts_a_numeric_string_and_zero():
    assert values(norm("cymru_mhr", {"found": True, "detection_percent": "42"}), "av_detection_percent") == ["42"]
    assert values(norm("cymru_mhr", {"found": True, "detection_percent": 0}), "av_detection_percent") == ["0"]


# ---------------------------------------------------------------------------------------------------------------------------------------------
# RDAP
# ---------------------------------------------------------------------------------------------------------------------------------------------
RDAP_HIT = {
    "source": "RDAP (domain registration)", "domain": "sub.example.co.uk", "registered_domain": "example.co.uk", "found": True, "rdap_server": "rdap.nominet.uk",
    "service_url": "https://lookup.icann.org/en/lookup?name=example.co.uk", "created": "2026-11-20T00:00:00Z", "expires": "2027-11-20T00:00:00Z", "age_days": 23,
    "status": ["client transfer prohibited", "server hold", "pending delete"], "registrar": "Evil Registrar, Inc.", "registrar_iana_id": "1234",
    "abuse_email": "abuse@evilreg.example", "abuse_phone": "+1 555 0100",
    "nameservers": ["ns1.evilreg.example", "dns1.cloudflare.com", "a.ns.cloudflare.com"], "dnssec": False,
}


def test_rdap_hit_reports_age_registrar_notable_status_and_unusual_nameservers():
    out = norm("rdap", RDAP_HIT, {"type": "domain", "value": "sub.example.co.uk"})
    assert values(out, "domain_age_days") == ["23"]
    assert values(out, "registrar") == ["Evil Registrar, Inc."]
    assert values(out, "domain_status") == ["server hold", "pending delete"]  # "client transfer prohibited" là mặc định của mọi tên miền
    assert values(out, "nameserver") == ["ns1.evilreg.example"]  # Cloudflare là nền tảng dùng chung
    relation = out["relationships"][0]
    assert (relation["source_entity"], relation["relation"], relation["target_entity"]) == ("domain:example.co.uk", "uses_nameserver", "nameserver:ns1.evilreg.example")
    assert "2026-11-20" in of_type(out, "domain_age_days")[0]["statement"] and "example.co.uk" in of_type(out, "domain_age_days")[0]["statement"]


def test_rdap_does_not_leak_contact_details_or_service_addresses():
    out = norm("rdap", RDAP_HIT)
    blob = " ".join(o["value"] + " " + o["statement"] for o in out["observations"])
    for noise in ("abuse@", "evilreg.example/abuse", "+1 555", "rdap.nominet.uk", "lookup.icann.org", "1234"):
        assert noise not in blob
    assert not of_type(out, "domain") and not of_type(out, "url")


def test_rdap_unregistered_name_is_reported_with_a_caveat():
    out = norm("rdap", {"found": False, "reason": "not_registered", "domain": "x.example", "registered_domain": "x.example", "rdap_server": "rdap.example"})
    assert values(out, "domain_status") == ["no RDAP record (possibly unregistered)"]
    assert "may differ" in out["observations"][0]["statement"]
    assert len(out["observations"]) == 1


@pytest.mark.parametrize("payload", [
    {"found": False, "reason": "no_rdap_service", "tld": "ru"}, {"found": False, "reason": "not_a_domain"}, {"found": False}, {"error": "RDAP: timed out"}, {}, None, [], "x",
])
def test_rdap_says_nothing_when_it_cannot_tell(payload):
    assert nothing(norm("rdap", payload))


def test_rdap_without_a_creation_date_has_no_age_but_keeps_the_rest():
    out = norm("rdap", {"found": True, "registered_domain": "example.de", "registrar": "DENIC", "status": [], "nameservers": []})
    assert not of_type(out, "domain_age_days")
    assert values(out, "registrar") == ["DENIC"]


def test_rdap_is_bounded_and_ignores_malformed_fields():
    payload = {"found": True, "registered_domain": "example.com", "age_days": "-5", "status": ["hold"] * 3 + [f"server hold {i}" for i in range(40)] + [7, None, {"a": 1}],
               "nameservers": [f"ns{i}.unique-{i}.example" for i in range(40)] + [None, 3, "not a domain", "ns.bad domain.example"], "registrar": "R" * 900}
    out = norm("rdap", payload)
    assert not of_type(out, "domain_age_days")
    assert len(of_type(out, "domain_status")) == 3
    assert len(of_type(out, "nameserver")) == 6 and len(out["relationships"]) == 6
    assert len(values(out, "registrar")[0]) <= 120


# ---------------------------------------------------------------------------------------------------------------------------------------------
# Shodan InternetDB
# ---------------------------------------------------------------------------------------------------------------------------------------------
INTERNETDB_HIT = {
    "source": "Shodan InternetDB", "ip": PUBLIC_IP, "found": True, "service_url": "https://internetdb.shodan.io/", "host_url": f"https://www.shodan.io/host/{PUBLIC_IP}",
    "ports": [22, 80, 443, 8080], "ports_total": 4, "cpes": [{"part": "a", "vendor": "openbsd", "product": "openssh", "version": "8.0"}], "cpes_total": 1,
    "hostnames": ["mail.example.net", "x.cloudfront.net"], "hostnames_total": 2, "tags": ["cloud", "self-signed"],
    "vulns": [{"id": "CVE-2019-0001", "kev": False, "ransomware": False, "epss": 0.001}, {"id": "CVE-2021-44228", "kev": True, "ransomware": True, "epss": 0.97}],
    "vulns_total": 2, "kev_count": 1, "kev_catalog_loaded": True,
}


def test_internetdb_hit_reports_ports_cves_tags_and_hostnames():
    out = norm("internetdb", INTERNETDB_HIT, {"type": "ip", "value": PUBLIC_IP})
    assert values(out, "open_port") == ["22", "80", "443", "8080"]
    assert values(out, "known_exploited_cve") == ["CVE-2021-44228"]
    assert values(out, "cve") == ["CVE-2019-0001"]
    assert values(out, "tag") == ["cloud", "self-signed"]
    assert values(out, "domain") == ["mail.example.net", "x.cloudfront.net"]


def test_internetdb_kev_cve_is_marked_in_type_statement_and_comes_first():
    out = norm("internetdb", INTERNETDB_HIT)
    cves = [o for o in out["observations"] if o["type"] in {"cve", "known_exploited_cve"}]
    assert [o["value"] for o in cves] == ["CVE-2021-44228", "CVE-2019-0001"]
    kev = cves[0]
    assert "CISA KEV" in kev["statement"] and "ransomware" in kev["statement"] and "EPSS 0.970" in kev["statement"]
    assert "not confirmed to be exploitable" in cves[1]["statement"]
    assert "CISA KEV" not in cves[1]["statement"]


def test_internetdb_accepts_bare_cve_strings_and_drops_invalid_ids():
    payload = {"found": True, "ip": PUBLIC_IP, "vulns": ["cve-2020-1234", "CVE-2020-1234", "CVE-1-2", "'; DROP TABLE x;--", "<script>", 12, None, {"id": "CVE-2024-0002"}]}
    assert values(norm("internetdb", payload), "cve") == ["CVE-2020-1234", "CVE-2024-0002"]


def test_internetdb_shared_infrastructure_hostnames_are_not_pivot_candidates():
    rows = {o["value"]: o for o in of_type(norm("internetdb", INTERNETDB_HIT), "domain")}
    assert rows["mail.example.net"]["pivot_value"] is True
    assert rows["x.cloudfront.net"]["pivot_value"] is False


def test_internetdb_links_the_ip_to_its_hostnames():
    out = norm("internetdb", INTERNETDB_HIT)
    assert {(r["source_entity"], r["relation"], r["target_entity"]) for r in out["relationships"]} == {
        (f"ip:{PUBLIC_IP}", "has_hostname", "domain:mail.example.net"), (f"ip:{PUBLIC_IP}", "has_hostname", "domain:x.cloudfront.net")}


def test_internetdb_does_not_turn_service_addresses_into_indicators():
    out = norm("internetdb", INTERNETDB_HIT)
    assert not of_type(out, "url")
    assert "shodan.io" not in " ".join(o["value"] for o in out["observations"])


def test_internetdb_output_is_bounded_for_a_huge_host():
    payload = {"found": True, "ip": PUBLIC_IP, "ports": list(range(1, 201)), "ports_total": 5000,
               "vulns": [{"id": f"CVE-2020-{1000 + i}", "kev": i % 2 == 0, "ransomware": False, "epss": None} for i in range(300)], "vulns_total": 300,
               "tags": [f"tag{i}" for i in range(30)], "hostnames": [f"h{i}.example.net" for i in range(50)]}
    out = norm("internetdb", payload)
    assert len(of_type(out, "open_port")) == 12
    assert len(of_type(out, "known_exploited_cve")) + len(of_type(out, "cve")) == 8
    assert len(of_type(out, "known_exploited_cve")) == 8  # KEV trước: cả 8 chỗ dành cho CVE đang bị khai thác
    assert len(of_type(out, "tag")) == 6 and len(of_type(out, "domain")) == 5
    assert "5000 open ports in total" in of_type(out, "open_port")[0]["statement"]
    assert len(out["observations"]) <= 12 + 8 + 6 + 5


def test_internetdb_ignores_bools_and_out_of_range_ports():
    out = norm("internetdb", {"found": True, "ip": PUBLIC_IP, "ports": [True, False, 0, -1, 65536, "80", None, 22.0, 443]})
    assert values(out, "open_port") == ["443"]


@pytest.mark.parametrize("payload", [
    {"found": False, "message": "no information"}, {"found": False, "skipped": True, "message": "Only public IP"}, {"ip": PUBLIC_IP}, {"error": "x"}, None, [], 3,
])
def test_internetdb_negative_or_malformed_payloads_produce_nothing(payload):
    assert nothing(norm("internetdb", payload))


# ---------------------------------------------------------------------------------------------------------------------------------------------
# Mnemonic Passive DNS
# ---------------------------------------------------------------------------------------------------------------------------------------------
def pdns(kind, indicator, records, **extra):
    return {"source": "Mnemonic Passive DNS", "indicator": indicator, "kind": kind, "found": True, "total": len(records), "total_capped": False, "truncated": False,
            "sampled": False, "degraded": False, "first_seen": "2020-01-01T00:00:00Z", "last_seen": "2026-12-01T00:00:00Z", "records": records,
            "service_url": f"https://api.mnemonic.no/pdns/v3/{indicator}?aggregate=true&rrClass=in&limit=100", **extra}


def test_mnemonic_domain_root_reports_a_summary_resolved_addresses_and_cnames():
    records = [
        {"query": "evil-example.net", "type": "a", "answer": OTHER_IP, "count": 5, "first_seen": "2020-01-01", "last_seen": "2026-12-01"},
        {"query": "www.evil-example.net", "type": "cname", "answer": "evil-example.net.", "count": 1, "first_seen": "", "last_seen": ""},
        {"query": "evil-example.net", "type": "mx", "answer": "mx.evil-example.net", "count": 1, "first_seen": "", "last_seen": ""},
    ]
    out = norm("mnemonic_pdns", pdns("domain", "evil-example.net", records), {"type": "domain", "value": "evil-example.net"})
    assert values(out, "passive_dns_summary") == ["3 records, 2020-01-01 to 2026-12-01"]
    assert values(out, "ip") == [OTHER_IP]
    assert values(out, "domain") == ["evil-example.net"]  # đích của CNAME
    assert {(r["source_entity"], r["relation"], r["target_entity"]) for r in out["relationships"]} == {
        ("domain:evil-example.net", "resolves_to", f"ip:{OTHER_IP}"), ("domain:www.evil-example.net", "cname_to", "domain:evil-example.net")}
    assert not any("mx." in o["value"] for o in out["observations"])  # MX/NS/TXT không phải điểm pivot


def test_mnemonic_ip_root_reports_the_names_that_resolved_to_it():
    records = [{"query": "a.evil-example.net", "type": "a", "answer": OTHER_IP, "count": 2, "first_seen": "", "last_seen": ""},
               {"query": "b.evil-example.net", "type": "cname", "answer": "c.evil-example.net", "count": 1, "first_seen": "", "last_seen": ""}]
    out = norm("mnemonic_pdns", pdns("ip", OTHER_IP, records), {"type": "ip", "value": OTHER_IP})
    assert values(out, "domain") == ["a.evil-example.net"]
    assert not of_type(out, "ip")


def test_mnemonic_summary_carries_honest_caveats():
    out = norm("mnemonic_pdns", pdns("domain", "evil-example.net", [{"query": "evil-example.net", "type": "a", "answer": OTHER_IP}], total=1500,
                                     total_capped=True, sampled=True, degraded=True))
    assert values(out, "passive_dns_summary") == ["1500+ records, 2020-01-01 to 2026-12-01 (count capped, sampled, dates estimated)"]
    assert "does not make the name new" in of_type(out, "passive_dns_summary")[0]["statement"]


def test_mnemonic_output_is_bounded_and_skips_malformed_answers():
    records = [{"query": f"h{i}.evil-example.net", "type": "a", "answer": f"93.184.{i // 200}.{i % 200 + 1}"} for i in range(100)]
    records += [{"query": "x.evil-example.net", "type": "a", "answer": "[::1"}, {"query": "x.evil-example.net", "type": "a", "answer": "not-an-ip"},
                {"query": "", "type": "a", "answer": OTHER_IP}, {"query": "y.evil-example.net", "type": "a", "answer": ""}, "junk", None, 5]
    out = norm("mnemonic_pdns", pdns("domain", "evil-example.net", records))
    assert len(of_type(out, "ip")) == 8
    assert len(out["relationships"]) == 10
    assert len(of_type(out, "passive_dns_summary")) == 1


def test_mnemonic_repeated_pairs_are_counted_once():
    rec = {"query": "evil-example.net", "type": "a", "answer": OTHER_IP}
    out = norm("mnemonic_pdns", pdns("domain", "evil-example.net", [rec, dict(rec), dict(rec, count=9)]))
    assert values(out, "ip") == [OTHER_IP] and len(out["relationships"]) == 1


@pytest.mark.parametrize("payload", [
    {"found": False, "total": 0, "records": [], "message": "no records"}, {"found": False, "skipped": True, "message": "Only public IP"},
    {"found": False, "reason": "internal_name"}, pdns("domain", "evil-example.net", []), {"error": "x"}, None, [], "x",
])
def test_mnemonic_negative_or_empty_payloads_produce_nothing(payload):
    assert nothing(norm("mnemonic_pdns", payload))


def test_mnemonic_service_url_is_never_an_indicator():
    out = norm("mnemonic_pdns", pdns("domain", "evil-example.net", [{"query": "evil-example.net", "type": "a", "answer": OTHER_IP}]))
    assert not of_type(out, "url") and "api.mnemonic.no" not in " ".join(o["value"] for o in out["observations"])


# ---------------------------------------------------------------------------------------------------------------------------------------------
# Feodo Tracker
# ---------------------------------------------------------------------------------------------------------------------------------------------
FEODO_HIT = {"source": "Feodo Tracker", "ip": PUBLIC_IP, "found": True, "malware": "Emotet", "status": "online", "port": 443, "hostname": "c2.example.org",
             "as_number": 64501, "as_name": "EvilNet", "country": "NL", "first_seen": "2026-10-01", "last_online": "2026-12-12", "entry": {"ip_address": PUBLIC_IP}}


def test_feodo_hit_reports_the_listing_the_malware_claim_and_hosting_context():
    out = norm("feodotracker", FEODO_HIT, {"type": "ip", "value": PUBLIC_IP})
    assert values(out, "botnet_c2_listing") == ["Emotet C2 on port 443 (online)"]
    assert [(c["claim_type"], c["value"]) for c in out["claims"]] == [("malware", "Emotet")]
    assert [(r["source_entity"], r["relation"], r["target_entity"]) for r in out["relationships"]] == [(f"ip:{PUBLIC_IP}", "associated_malware_claim", "malware:Emotet")]
    assert values(out, "hosting_org") == ["EvilNet"] and values(out, "asn") == ["AS64501"]
    statement = of_type(out, "botnet_c2_listing")[0]["statement"]
    assert "First seen 2026-10-01" in statement and "Last online 2026-12-12" in statement
    assert not of_type(out, "domain")  # hostname của C2 chỉ là tên ngược của IP


def test_feodo_without_a_family_still_reports_the_listing_but_no_claim():
    out = norm("feodotracker", {"found": True, "ip": PUBLIC_IP, "port": 70000, "status": ""})
    assert values(out, "botnet_c2_listing") == ["botnet C2"]
    assert out["claims"] == [] and out["relationships"] == []


@pytest.mark.parametrize("payload", [
    {"source": "Feodo Tracker", "ip": PUBLIC_IP, "found": False, "message": "IP not found", "feed_size": 5, "feed_updated": 1}, {"error": "feed unavailable"}, {"ip": PUBLIC_IP}, None, [],
])
def test_feodo_absence_from_the_blocklist_is_not_evidence(payload):
    assert nothing(norm("feodotracker", payload))


# ---------------------------------------------------------------------------------------------------------------------------------------------
# Criminal IP
# ---------------------------------------------------------------------------------------------------------------------------------------------
CIP_IP = {
    "source": "Criminal IP", "ip": PUBLIC_IP, "found": True, "risk_level": "Dangerous", "risk_level_inbound": "Dangerous", "risk_level_outbound": "Safe",
    "inbound_score": 4, "outbound_score": 1, "issues": ["VPN", "Scanner"], "flags": {"is_vpn": True}, "categories": ["Malicious"], "ids_count": 1, "ids_alerts": ["Attempted Information Leak"],
    "country": "NL", "city": "", "organization": "EvilNet", "as_name": "EvilNet AS", "as_number": 64501,
    "open_ports": {"count": 2, "items": [{"port": 22, "transport": "tcp", "service": "OpenSSH", "version": "8.0", "vulnerable": True}, {"port": 443}]},
    "vulnerability": {"count": 1, "items": [{"cve_id": "cve-2023-0001", "cvss": 9.8, "service": "nginx"}]},
}


def test_criminalip_ip_report_is_summarised_into_evidence():
    out = norm("criminalip", CIP_IP, {"type": "ip", "value": PUBLIC_IP})
    assert values(out, "risk_level") == ["Dangerous"]
    assert "inbound Dangerous, outbound Safe" in of_type(out, "risk_level")[0]["statement"]
    assert values(out, "tag") == ["VPN", "Scanner", "Malicious"]
    assert values(out, "open_port") == ["22", "443"]
    assert "OpenSSH 8.0" in of_type(out, "open_port")[0]["statement"] and "vulnerable" in of_type(out, "open_port")[0]["statement"]
    assert values(out, "cve") == ["CVE-2023-0001"] and "CVSS 9.8" in of_type(out, "cve")[0]["statement"]
    assert values(out, "hosting_org") == ["EvilNet"] and values(out, "asn") == ["AS64501"]
    assert "Attempted Information Leak" not in " ".join(o["value"] for o in out["observations"])


def test_criminalip_domain_report_has_a_risk_level_and_issue_labels_only():
    out = norm("criminalip", {"source": "Criminal IP", "domain": "bad-example.net", "found": True, "report_count": 2, "risk_level": "Critical", "issues": ["phishing_record"],
                              "countries": ["US"], "technologies": ["nginx"], "connected_ip_count": 3,
                              "reports": [{"url": "https://bad-example.net/login", "title": "t", "risk_level": "Critical", "issues": []}]})
    assert values(out, "risk_level") == ["Critical"] and values(out, "tag") == ["phishing_record"]
    assert len(out["observations"]) == 2  # URL của các lần quét không thành chỉ báo mới


@pytest.mark.parametrize("payload", [
    {"source": "Criminal IP", "ip": PUBLIC_IP, "found": False, "risk_level": "", "issues": [], "open_ports": {"count": 0, "items": []}},
    # báo cáo "rỗng" (found=False) nhưng còn thông tin tổ chức/ASN: có mặt trong dữ liệu không làm nó thành bằng chứng
    {"source": "Criminal IP", "ip": PUBLIC_IP, "found": False, "organization": "EvilNet", "as_name": "EvilNet AS", "as_number": 64501},
    {"source": "Criminal IP", "domain": "x.example", "found": False, "report_count": 0}, {"ip": PUBLIC_IP, "risk_level": ""}, {"error": "Criminal IP: API key required."}, None, [], 5,
])
def test_criminalip_empty_report_or_error_produces_nothing(payload):
    assert nothing(norm("criminalip", payload))


def test_criminalip_output_is_bounded_and_survives_odd_item_shapes():
    payload = dict(CIP_IP, issues=[f"flag{i}" for i in range(30)], categories=[f"cat{i}" for i in range(30)],
                   open_ports={"count": 99, "items": [{"port": i} for i in range(1, 60)] + [None, "x", {"port": "abc"}, {"port": True}, {"port": 70000}]},
                   vulnerability={"count": 99, "items": [{"cve_id": f"CVE-2022-{2000 + i}"} for i in range(60)] + [{"cve_id": "nope"}, None, 4]})
    out = norm("criminalip", payload)
    assert len(of_type(out, "tag")) == 6 and len(of_type(out, "open_port")) == 10 and len(of_type(out, "cve")) == 8


# ---------------------------------------------------------------------------------------------------------------------------------------------
# Dùng chung: tên nguồn, bọc `provider_data`, kiểu dữ liệu hỏng, tích hợp
# ---------------------------------------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("alias", ["criminalip", "criminal-ip", "Criminal_IP", "CRIMINAL IP"])
def test_source_name_variants_reach_the_same_normalizer(alias):
    """Thẻ "tập trung" của giao diện đặt tên nguồn theo nhãn hiển thị đã chuyển thành slug ("Criminal IP" -> "criminal-ip")."""
    assert values(norm(alias, CIP_IP), "risk_level") == ["Dangerous"]


@pytest.mark.parametrize("alias, payload, typ", [
    ("team-cymru-mhr", {"found": True, "detection_percent": 10}, "av_detection_percent"),
    ("circl-hashlookup", {"found": True}, "known_file"),
    ("shodan-internetdb", {"found": True, "ip": PUBLIC_IP, "ports": [80]}, "open_port"),
    ("rdap-domain-registration", {"found": True, "registered_domain": "example.com", "age_days": 4}, "domain_age_days"),
    ("mnemonic-passive-dns", pdns("domain", "evil-example.net", [{"query": "evil-example.net", "type": "a", "answer": OTHER_IP}]), "passive_dns_summary"),
    ("feodo-tracker", FEODO_HIT, "botnet_c2_listing"),
])
def test_focused_card_slugs_reach_the_right_normalizer(alias, payload, typ):
    assert of_type(norm(alias, payload), typ)


def test_focused_card_wrapper_is_unwrapped():
    wrapped = {"card_title": "Criminal IP", "provider_data": {"ip": PUBLIC_IP, "risk_level": "Critical", "found": True}, "visible_card_text": "Criminal IP Critical"}
    assert values(norm("criminal-ip", wrapped), "risk_level") == ["Critical"]


@pytest.mark.parametrize("source", ["circl_hashlookup", "cymru_mhr", "rdap", "internetdb", "mnemonic_pdns", "feodotracker", "criminalip"])
@pytest.mark.parametrize("junk", [None, 0, 1.5, True, "", "found", [], [1, 2, {"found": True}], {"found": "yes"}, {"found": True, "records": "x", "ports": "80", "vulns": 3, "nameservers": {"a": 1}},
                                  {"found": True, "known_in": 5, "status": "hold", "issues": "VPN", "open_ports": [1], "vulnerability": "x"}])
def test_every_new_normalizer_survives_malformed_payloads(source, junk):
    out = norm(source, junk, {"type": "ip", "value": PUBLIC_IP})
    assert set(out) == {"observations", "claims", "relationships"}


def test_other_sources_still_use_the_free_text_extractors_but_skip_the_providers_own_address():
    out = norm("some_other_source", {"service_url": "https://svc.example.net/a", "host_url": "https://host.example.net/b", "rdap_server": "rdap.example.net",
                                     "note": "see https://seen.example.org/c and 45.33.32.156"})
    urls = values(out, "url")
    assert urls == ["https://seen.example.org/c"]
    assert "45.33.32.156" in values(out, "ip")
    assert "svc.example.net" not in " ".join(o["value"] for o in out["observations"])


def test_case_findings_combine_the_new_sources_with_unique_evidence_ids_and_links():
    context = {"page": "ip", "query": {"value": PUBLIC_IP}, "findings": {
        "feodotracker": FEODO_HIT, "internetdb": INTERNETDB_HIT, "criminalip": CIP_IP,
        "greynoise": {"classification": "benign", "noise": False, "riot": True},
        "mnemonic_pdns": pdns("ip", PUBLIC_IP, [{"query": "a.evil-example.net", "type": "a", "answer": PUBLIC_IP}]),
    }}
    out = n.normalize_case_findings(context)
    ids = [row["evidence_id"] for row in out["observations"] + out["claims"]]
    assert len(ids) == len(set(ids)) and all(i.startswith("ev-") for i in ids)
    types = {o["type"] for o in out["observations"]}
    assert {"botnet_c2_listing", "known_exploited_cve", "risk_level", "passive_dns_summary", "benign_service", "open_port"} <= types
    assert {o["source"] for o in out["observations"]} >= {"feodotracker", "internetdb", "criminalip", "greynoise", "mnemonic_pdns"}
    linked = [r for r in out["relationships"] if r["relation"] == "associated_malware_claim"]
    assert linked and linked[0]["evidence_ids"], "quan hệ phải liên kết tới bằng chứng cùng giá trị"


def test_the_same_cve_from_two_sources_is_kept_per_source():
    payload = {"found": True, "ip": PUBLIC_IP, "vulns": ["CVE-2023-0001"]}
    merged = n.normalize_case_findings({"page": "ip", "query": {"value": PUBLIC_IP}, "findings": {"internetdb": payload, "criminalip": CIP_IP}})
    sources = sorted(o["source"] for o in merged["observations"] if o["value"] == "CVE-2023-0001")
    assert sources == ["criminalip", "internetdb"]


HITS = {
    "circl_hashlookup": CIRCL_HIT, "cymru_mhr": {"found": True, "detection_percent": 63}, "rdap": RDAP_HIT, "internetdb": INTERNETDB_HIT,
    "mnemonic_pdns": pdns("domain", "evil-example.net", [{"query": "evil-example.net", "type": "a", "answer": OTHER_IP}]), "feodotracker": FEODO_HIT, "criminalip": CIP_IP,
}


@pytest.mark.parametrize("source", sorted(HITS))
def test_a_payload_that_carries_an_error_is_never_turned_into_evidence(source):
    assert not nothing(norm(source, HITS[source])), "điều kiện đầu: bản ghi mẫu phải sinh bằng chứng"
    assert nothing(norm(source, dict(HITS[source], error="upstream failed")))
