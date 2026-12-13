"""AI case: trạng thái nguồn, mâu thuẫn và mức tin cậy tự suy ra khi có bảy nguồn mới (CIRCL hashlookup, Team Cymru MHR, RDAP, InternetDB, Mnemonic PDNS, Feodo
Tracker, Criminal IP), và đường chạy thật `_run_single_source` -> `_provider_payload` -> `_provider_status` -> bộ chuẩn hóa.

Điểm mấu chốt: nguồn trả "không có bản ghi" (`found: false`) phải được tính là KHÔNG có kết quả; bốn nguồn chỉ cho bối cảnh (tệp đã biết, đăng ký tên miền, cổng mở,
lịch sử DNS) gần như luôn trả dữ liệu nên không được nâng mức tin cậy; "0/70" của VirusTotal hay AbuseIPDB 0 không phải tín hiệu xấu.
"""
import json
import os

import pytest

import ai_case_service as m
import ai_provider_normalizers as n
import intel_query

PUBLIC_IP = "45.33.32.156"
SHA256 = "a" * 64
MD5 = "b" * 32
DOMAIN = "evil-example.net"


# ---------------------------------------------------------------------------------------------------------------------------------------------
# _count_result / _provider_status
# ---------------------------------------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("payload", [
    {"source": "CIRCL hashlookup", "hash": SHA256, "hash_type": "sha256", "service_url": "https://www.circl.lu/services/hashlookup/", "found": False, "message": "Hash not found"},
    {"source": "Shodan InternetDB", "ip": PUBLIC_IP, "service_url": "https://internetdb.shodan.io/", "found": False, "message": "No information available"},
    {"source": "Shodan InternetDB", "ip": "10.0.0.1", "found": False, "skipped": True, "message": "Only public IP addresses are looked up"},
    {"source": "Mnemonic Passive DNS", "indicator": DOMAIN, "kind": "domain", "found": False, "total": 0, "records": [], "message": "no records"},
    {"source": "Feodo Tracker", "ip": PUBLIC_IP, "found": False, "message": "IP not found", "feed_size": 400, "feed_updated": "2026-12-12"},
    {"source": "Criminal IP", "ip": PUBLIC_IP, "found": False, "risk_level": "", "issues": [], "country": ""},
    {"found": True, "skipped": True, "ip": "10.0.0.1"},
])
def test_a_source_that_says_nothing_found_counts_as_no_result(payload):
    assert m._count_result(payload) == 0
    assert m._provider_status(payload) == ("no_obvious_findings", 0, "")


@pytest.mark.parametrize("payload, expected", [
    ({"found": True, "hash": SHA256, "known_in": ["NSRL"], "trust": 80}, 4),
    ({"source": "Feodo Tracker", "found": True, "ip": PUBLIC_IP, "malware": "Emotet"}, 4),
    ({"found": True, "records": [{"answer": "x"}, {"answer": "y"}]}, 2),
    ({"records": [1, 2, 3]}, 3),
    ({"found": True, "records": []}, 0),
])
def test_a_source_with_data_still_counts(payload, expected):
    assert m._count_result(payload) == expected


@pytest.mark.parametrize("payload, expected", [
    (None, 0), ("", 0), ("x", 1), ([], 0), ([1, 2], 2), ({}, 0), ({"data": [1]}, 1), ({"results": {"a": 1, "b": 2}}, 2),
    ({"message": "m", "error": "e", "raw": {"a": 1}}, 0), ({"a": 1, "b": "", "c": None}, 1), ({"found": None, "a": 1}, 1), (0, 0), (4, 1),
])
def test_the_older_shapes_are_counted_as_before(payload, expected):
    assert m._count_result(payload) == expected


def test_provider_status_error_and_missing_payload_are_unchanged():
    assert m._provider_status({"error": "timed out"}) == ("error", 0, "timed out")
    assert m._provider_status(None, {"error": "bad"}) == ("error", 0, "bad")
    assert m._provider_status(None)[0] == "error"
    assert m._provider_status({"found": True, "a": 1}) == ("findings_or_context", 2, "")


# ---------------------------------------------------------------------------------------------------------------------------------------------
# Mâu thuẫn "bối cảnh lành tính" và "tín hiệu xấu"
# ---------------------------------------------------------------------------------------------------------------------------------------------
def obs(obs_type, value):
    return {"obs_type": obs_type, "value": value}


def conflict(*observations):
    return any(c["type"] == "benign_noise_vs_malicious_signal" for c in m._case_contradictions([], list(observations)))


KNOWN_FILE = obs("known_file", "known file (in NSRL)")
RIOT = obs("benign_service", "true")


@pytest.mark.parametrize("benign", [KNOWN_FILE, RIOT, obs("internet_noise", "true")])
@pytest.mark.parametrize("quiet", [
    obs("detection_summary", "0/70"), obs("reputation_score", "0"), obs("reputation_score", "none"), obs("reputation_score", "low"), obs("reputation_score", "retired"),
    obs("av_detection_percent", "0"), obs("risk_level", "Safe"), obs("risk_level", "Low"), obs("risk_level", "Moderate"), obs("detection_summary", "n/a"),
    obs("detection_summary", ""), obs("reputation_score", ""), obs("tag", "VPN"),
])
def test_an_all_clear_signal_next_to_benign_context_is_not_a_contradiction(benign, quiet):
    assert not conflict(benign, quiet)


@pytest.mark.parametrize("benign", [KNOWN_FILE, RIOT])
@pytest.mark.parametrize("bad", [
    obs("detection_summary", "5/70"), obs("detection_summary", "1/3"), obs("reputation_score", "25"), obs("reputation_score", "0.5"), obs("reputation_score", "high"),
    obs("reputation_score", "critical"), obs("av_detection_percent", "63"), obs("av_detection_percent", "0.5"), obs("risk_level", "Dangerous"), obs("risk_level", "critical"),
    obs("threat_type", "botnet_cc"), obs("botnet_c2_listing", "Emotet C2 on port 443 (online)"),
])
def test_a_real_bad_signal_next_to_benign_context_is_a_contradiction(benign, bad):
    assert conflict(benign, bad)


def test_benign_flags_only_count_when_true():
    assert not conflict(obs("benign_service", "false"), obs("threat_type", "botnet_cc"))
    assert not conflict(obs("internet_noise", "False"), obs("botnet_c2_listing", "x"))
    assert conflict(obs("benign_service", " TRUE "), obs("threat_type", "x"))


def test_the_known_file_presence_alone_is_the_benign_signal():
    assert not conflict(KNOWN_FILE)
    assert not conflict(obs("threat_type", "botnet_cc"))
    assert conflict(KNOWN_FILE, obs("threat_type", "botnet_cc"))


def test_observations_without_a_type_or_value_do_not_break_the_check():
    assert not conflict({}, {"obs_type": None, "value": None}, {"obs_type": "detection_summary"})


# ---------------------------------------------------------------------------------------------------------------------------------------------
# assess_case: nguồn chỉ cho bối cảnh không nâng mức tin cậy
# ---------------------------------------------------------------------------------------------------------------------------------------------
def make_case(sources, obs_types=("ip", "domain", "hash"), relationships=1, claims=0, ai=None):
    return {
        "source_health": [{"source": name, "status": status, "count": 1, "error": ""} for name, status in sources],
        "observations": [{"obs_type": t, "value": f"v{i}"} for i, t in enumerate(obs_types)],
        "claims": [{"claim_type": "malware", "value": f"c{i}"} for i in range(claims)],
        "relationships": [{"relation": "resolves_to"}] * relationships,
        "ai_assessment": [ai] if ai else [], "timeline": [], "rejected_pivots": [],
    }


FOUND = "findings_or_context"
CONTEXT_ONLY = ["circl_hashlookup", "rdap", "internetdb", "mnemonic_pdns"]


def test_four_context_only_sources_do_not_make_a_malicious_finding():
    out = m.assess_case(make_case([(s, FOUND) for s in CONTEXT_ONLY], obs_types=("ip", "domain", "hash", "url")))
    assert out["sources_with_findings"] == 4  # vẫn báo đúng số nguồn có dữ liệu
    assert out["confidence"] == "insufficient_evidence"
    assert out["verdict_label"] == "Dead End / Inconclusive" and out["recommended_action"] == "Manual Follow-up Required"


def test_context_only_sources_add_nothing_on_top_of_real_ones():
    two_real = [("virustotal", FOUND), ("threatfox", FOUND)]
    assert m.assess_case(make_case(two_real))["confidence"] == "reported_association"
    padded = m.assess_case(make_case(two_real + [(s, FOUND) for s in CONTEXT_ONLY]))
    assert padded["confidence"] == "reported_association", "bốn nguồn bối cảnh không được đẩy lên corroborated_context"
    assert padded["sources_with_findings"] == 6


def test_one_real_source_plus_context_sources_is_still_insufficient():
    out = m.assess_case(make_case([("virustotal", FOUND)] + [(s, FOUND) for s in CONTEXT_ONLY]))
    assert out["confidence"] == "insufficient_evidence"


def test_three_real_sources_with_a_relationship_still_corroborate():
    out = m.assess_case(make_case([("virustotal", FOUND), ("threatfox", FOUND), ("feodotracker", FOUND)]))
    assert out["confidence"] == "corroborated_context"
    assert out["verdict_label"] == "Well-Founded Malicious Finding" and out["recommended_action"] == "Block & Isolate"


@pytest.mark.parametrize("source", ["feodotracker", "cymru_mhr", "criminalip"])
def test_the_new_sources_that_do_report_threats_count_as_corroboration(source):
    out = m.assess_case(make_case([("virustotal", FOUND), ("threatfox", FOUND), (source, FOUND)]))
    assert out["confidence"] == "corroborated_context"


def test_context_source_names_match_ignoring_case_and_spaces():
    out = m.assess_case(make_case([(" RDAP ", FOUND), ("InternetDB", FOUND), ("Mnemonic_PDNS", FOUND), ("CIRCL_Hashlookup", FOUND)]))
    assert out["confidence"] == "insufficient_evidence"


def test_errors_and_empty_sources_never_corroborate():
    out = m.assess_case(make_case([("virustotal", "error"), ("threatfox", "no_obvious_findings"), ("feodotracker", FOUND)]))
    assert out["confidence"] == "insufficient_evidence" and out["source_errors"] == 1


def test_an_ai_assessment_still_overrides_the_heuristic():
    out = m.assess_case(make_case([(s, FOUND) for s in CONTEXT_ONLY], ai={"confidence_level": "benign"}))
    assert out["confidence"] == "benign" and out["verdict_label"] == "No Findings At All — Let's Move On"


# ---------------------------------------------------------------------------------------------------------------------------------------------
# Tên hiển thị trong báo cáo
# ---------------------------------------------------------------------------------------------------------------------------------------------
NAMES = [("circl_hashlookup", "CIRCL Hashlookup"), ("cymru_mhr", "Team Cymru MHR"), ("rdap", "RDAP Registration"), ("internetdb", "Shodan InternetDB"),
         ("mnemonic_pdns", "Mnemonic Passive DNS"), ("feodotracker", "Feodo Tracker"), ("criminalip", "Criminal IP")]


@pytest.mark.parametrize("source, name", NAMES)
def test_the_evidence_table_names_the_new_sources(source, name):
    assert m._clean_obs_source(source, "", "tag", "") == name


def test_the_source_table_names_the_new_sources(tmp_path, monkeypatch):
    monkeypatch.setattr(m, "DATA_DIR", str(tmp_path))
    cid = m.case_id_for("ip", PUBLIC_IP)
    os.makedirs(tmp_path / "temp", exist_ok=True)
    (tmp_path / "temp" / f"acquire_{cid}.json").write_text(json.dumps({"findings": {}}), encoding="utf-8")
    case = {"root": {"type": "ip", "value": PUBLIC_IP}, "observations": [], "claims": [],
            "source_health": [{"source": s, "status": "findings_or_context", "count": 2, "error": ""} for s, _ in NAMES]}
    html = m._build_source_breakdown_html(cid, case)
    for _, name in NAMES:
        assert name in html, name
    assert "Internetdb" not in html and "Cymru Mhr" not in html  # tên suy ra từ id thô (đường rơi về cũ)


# ---------------------------------------------------------------------------------------------------------------------------------------------
# _extract_artifacts mức dịch vụ không biến địa chỉ dịch vụ của nguồn thành chỉ báo
# ---------------------------------------------------------------------------------------------------------------------------------------------
def test_provider_service_addresses_are_not_extracted_as_indicators():
    context = {"findings": {
        "circl_hashlookup": {"hash": SHA256, "service_url": "https://www.circl.lu/services/hashlookup/", "known_in": ["NSRL"]},
        "internetdb": {"ip": PUBLIC_IP, "service_url": "https://internetdb.shodan.io/", "host_url": f"https://www.shodan.io/host/{PUBLIC_IP}"},
        "rdap": {"registered_domain": DOMAIN, "rdap_server": "rdap.verisign.com", "service_url": f"https://lookup.icann.org/en/lookup?name={DOMAIN}"},
        "other": {"link": "https://seen.example.org/page"},
    }}
    artifacts = m._extract_artifacts(context)
    values = {a["value"] for a in artifacts}
    assert {SHA256, PUBLIC_IP, DOMAIN} <= values
    assert any("seen.example.org" in v for v in values), "địa chỉ trong dữ liệu thật của nguồn khác vẫn được trích"
    for noise in ("circl.lu", "shodan.io", "verisign.com", "icann.org"):
        assert not any(noise in v for v in values), noise


# ---------------------------------------------------------------------------------------------------------------------------------------------
# Đường chạy thật: _run_single_source -> _provider_payload -> _provider_status -> bộ chuẩn hóa (hàm tra cứu được giả lập)
# ---------------------------------------------------------------------------------------------------------------------------------------------
def fake(monkeypatch, name, payload, calls=None):
    def impl(*args, **kwargs):
        if calls is not None:
            calls.append((args, kwargs))
        return payload

    monkeypatch.setattr(intel_query, name, impl)


def run(root_type, root_value, source, keys=None):
    result = m._run_single_source(root_type, root_value, source, keys or {}, [])
    payload = m._provider_payload(result, source)
    status, count, error = m._provider_status(payload, result)
    evidence = n.normalize_provider(source, payload, {"type": root_type, "value": root_value})
    return status, count, error, evidence


def types(evidence):
    return sorted({o["type"] for o in evidence["observations"]})


def empty(evidence):
    return not (evidence["observations"] or evidence["claims"] or evidence["relationships"])


@pytest.fixture(autouse=True)
def no_server_keys(monkeypatch):
    monkeypatch.setattr(intel_query, "has_server_key", lambda name: False)


def test_circl_hit_and_miss(monkeypatch):
    fake(monkeypatch, "query_circl_hashlookup", {"source": "CIRCL hashlookup", "hash": SHA256, "found": True, "trust": 80, "known_in": ["NSRL"], "service_url": "https://www.circl.lu/"})
    status, count, _, evidence = run("hash", SHA256, "circl_hashlookup")
    assert status == "findings_or_context" and count > 0 and types(evidence) == ["known_file"]
    fake(monkeypatch, "query_circl_hashlookup", {"source": "CIRCL hashlookup", "hash": SHA256, "found": False, "message": "Hash not found", "service_url": "https://www.circl.lu/"})
    status, count, _, evidence = run("hash", SHA256, "circl_hashlookup")
    assert (status, count) == ("no_obvious_findings", 0) and empty(evidence)


def test_cymru_runs_for_md5_and_is_skipped_for_sha256(monkeypatch):
    calls = []
    fake(monkeypatch, "query_cymru_mhr", {"source": "Team Cymru MHR", "hash": MD5, "found": True, "detection_percent": 63, "last_seen": "2026-12-01T00:00:00Z"}, calls)
    status, count, _, evidence = run("hash", MD5, "cymru_mhr")
    assert status == "findings_or_context" and types(evidence) == ["av_detection_percent"] and len(calls) == 1
    status, count, error, evidence = run("hash", SHA256, "cymru_mhr")
    assert (status, count) == ("error", 0) and empty(evidence) and len(calls) == 1, "SHA-256 không được gửi cho Cymru (chỉ hỗ trợ MD5/SHA-1)"


def test_rdap_hit_and_the_unregistered_name(monkeypatch):
    fake(monkeypatch, "query_rdap_domain", {"source": "RDAP", "domain": DOMAIN, "registered_domain": DOMAIN, "found": True, "age_days": 5, "registrar": "Evil Registrar",
                                            "status": ["server hold"], "nameservers": [], "rdap_server": "rdap.verisign.com"})
    status, count, _, evidence = run("domain", DOMAIN, "rdap")
    assert status == "findings_or_context" and types(evidence) == ["domain_age_days", "domain_status", "registrar"]
    fake(monkeypatch, "query_rdap_domain", {"source": "RDAP", "domain": DOMAIN, "registered_domain": DOMAIN, "found": False, "reason": "not_registered"})
    status, count, _, evidence = run("domain", DOMAIN, "rdap")
    # trạng thái nói "chưa thấy dấu hiệu" nhưng việc chưa đăng ký vẫn được ghi lại như bối cảnh (kèm lời dè dặt)
    assert (status, count) == ("no_obvious_findings", 0) and types(evidence) == ["domain_status"]
    fake(monkeypatch, "query_rdap_domain", {"source": "RDAP", "domain": DOMAIN, "found": False, "reason": "no_rdap_service", "tld": "ru"})
    status, count, _, evidence = run("domain", DOMAIN, "rdap")
    assert (status, count) == ("no_obvious_findings", 0) and empty(evidence)


def test_internetdb_hit_miss_and_private_address(monkeypatch):
    fake(monkeypatch, "query_internetdb_ip", {"source": "Shodan InternetDB", "ip": PUBLIC_IP, "found": True, "ports": [22], "vulns": [{"id": "CVE-2021-44228", "kev": True}],
                                              "service_url": "https://internetdb.shodan.io/"})
    status, count, _, evidence = run("ip", PUBLIC_IP, "internetdb")
    assert status == "findings_or_context" and types(evidence) == ["known_exploited_cve", "open_port"]
    fake(monkeypatch, "query_internetdb_ip", {"source": "Shodan InternetDB", "ip": PUBLIC_IP, "found": False, "message": "No information available"})
    status, count, _, evidence = run("ip", PUBLIC_IP, "internetdb")
    assert (status, count) == ("no_obvious_findings", 0) and empty(evidence)
    fake(monkeypatch, "query_internetdb_ip", {"source": "Shodan InternetDB", "ip": PUBLIC_IP, "found": False, "skipped": True, "message": "Only public IP addresses are looked up"})
    status, count, _, evidence = run("ip", PUBLIC_IP, "internetdb")
    assert (status, count) == ("no_obvious_findings", 0) and empty(evidence)


def test_mnemonic_runs_for_both_domains_and_ips_with_the_right_kind(monkeypatch):
    calls = []
    record = {"query": DOMAIN, "type": "a", "answer": PUBLIC_IP, "count": 3, "first_seen": "2020-01-01", "last_seen": "2026-12-01"}
    fake(monkeypatch, "query_mnemonic_pdns", {"source": "Mnemonic Passive DNS", "indicator": DOMAIN, "kind": "domain", "found": True, "total": 1, "records": [record]}, calls)
    status, count, _, evidence = run("domain", DOMAIN, "mnemonic_pdns")
    assert status == "findings_or_context" and count > 0 and "passive_dns_summary" in types(evidence)
    fake(monkeypatch, "query_mnemonic_pdns", {"source": "Mnemonic Passive DNS", "indicator": PUBLIC_IP, "kind": "ip", "found": True, "total": 1, "records": [record]}, calls)
    status, count, _, evidence = run("ip", PUBLIC_IP, "mnemonic_pdns")
    assert status == "findings_or_context" and "domain" in types(evidence)
    assert [c[0] for c in calls] == [(DOMAIN, "domain"), (PUBLIC_IP, "ip")]
    fake(monkeypatch, "query_mnemonic_pdns", {"source": "Mnemonic Passive DNS", "indicator": DOMAIN, "kind": "domain", "found": False, "total": 0, "records": []})
    status, count, _, evidence = run("domain", DOMAIN, "mnemonic_pdns")
    assert (status, count) == ("no_obvious_findings", 0) and empty(evidence)


def test_feodo_hit_and_miss(monkeypatch):
    fake(monkeypatch, "query_feodotracker_ip", {"source": "Feodo Tracker", "ip": PUBLIC_IP, "found": True, "malware": "Emotet", "status": "online", "port": 443})
    status, count, _, evidence = run("ip", PUBLIC_IP, "feodotracker")
    assert status == "findings_or_context" and "botnet_c2_listing" in types(evidence) and evidence["claims"]
    fake(monkeypatch, "query_feodotracker_ip", {"source": "Feodo Tracker", "ip": PUBLIC_IP, "found": False, "message": "IP not found", "feed_size": 4, "feed_updated": 1})
    status, count, _, evidence = run("ip", PUBLIC_IP, "feodotracker")
    assert (status, count) == ("no_obvious_findings", 0) and empty(evidence)


@pytest.mark.parametrize("root_type, root_value, fn, report", [
    ("ip", PUBLIC_IP, "query_criminalip_ip", {"source": "Criminal IP", "ip": PUBLIC_IP, "found": True, "risk_level": "Dangerous", "issues": ["VPN"]}),
    ("domain", DOMAIN, "query_criminalip_domain", {"source": "Criminal IP", "domain": DOMAIN, "found": True, "report_count": 1, "risk_level": "Critical", "issues": ["phishing_record"]}),
])
def test_the_criminalip_key_reaches_the_provider(monkeypatch, root_type, root_value, fn, report):
    calls = []
    fake(monkeypatch, fn, report, calls)
    status, count, _, evidence = run(root_type, root_value, "criminalip", {"criminalip_key": "  k-123  "})
    assert calls == [((root_value, "k-123"), {})]
    assert status == "findings_or_context" and "risk_level" in types(evidence)


@pytest.mark.parametrize("root_type, root_value, fn", [("ip", PUBLIC_IP, "query_criminalip_ip"), ("domain", DOMAIN, "query_criminalip_domain")])
def test_without_a_criminalip_key_the_source_is_not_called_and_is_an_error(monkeypatch, root_type, root_value, fn):
    calls = []
    fake(monkeypatch, fn, {"found": True, "risk_level": "Critical"}, calls)
    status, count, error, evidence = run(root_type, root_value, "criminalip", {})
    assert calls == [] and (status, count) == ("error", 0) and empty(evidence)


@pytest.mark.parametrize("root_type, root_value, fn, report", [
    ("ip", PUBLIC_IP, "query_criminalip_ip", {"source": "Criminal IP", "ip": PUBLIC_IP, "found": False, "risk_level": "", "issues": []}),
    ("domain", DOMAIN, "query_criminalip_domain", {"source": "Criminal IP", "domain": DOMAIN, "found": False, "report_count": 0, "risk_level": ""}),
])
def test_an_empty_criminalip_report_is_not_a_result(monkeypatch, root_type, root_value, fn, report):
    fake(monkeypatch, fn, report)
    status, count, _, evidence = run(root_type, root_value, "criminalip", {"criminalip_key": "k"})
    assert (status, count) == ("no_obvious_findings", 0) and empty(evidence)


def test_a_provider_error_is_reported_as_an_error_for_every_new_source(monkeypatch):
    for fn, root, source in (("query_circl_hashlookup", ("hash", SHA256), "circl_hashlookup"), ("query_rdap_domain", ("domain", DOMAIN), "rdap"),
                             ("query_internetdb_ip", ("ip", PUBLIC_IP), "internetdb"), ("query_feodotracker_ip", ("ip", PUBLIC_IP), "feodotracker")):
        fake(monkeypatch, fn, {"error": "upstream timed out"})
        status, count, error, evidence = run(root[0], root[1], source)
        assert (status, count, error) == ("error", 0, "upstream timed out") and empty(evidence), source
