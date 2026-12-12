"""STIX 2.1 export: ngữ nghĩa verdict, escape pattern, TLP và IOC không hợp lệ."""
import pytest

pytest.importorskip("stix2")

import stix_export as sx  # noqa: E402


def _indicators(bundle):
    return [o for o in bundle["objects"] if o["type"] == "indicator"]


# --- phân loại IOC và dựng pattern ----------------------------------------------------
@pytest.mark.parametrize("ioc, expected", [
    ("203.0.113.9", ("203.0.113.9", "ipv4-addr", "[ipv4-addr:value = '203.0.113.9']")),
    ("2001:DB8::0:1", ("2001:db8::1", "ipv6-addr", "[ipv6-addr:value = '2001:db8::1']")),
    ("d41d8cd98f00b204e9800998ecf8427e", ("d41d8cd98f00b204e9800998ecf8427e", "md5",
                                          "[file:hashes.MD5 = 'd41d8cd98f00b204e9800998ecf8427e']")),
    ("DA39A3EE5E6B4B0D3255BFEF95601890AFD80709", ("da39a3ee5e6b4b0d3255bfef95601890afd80709", "sha1",
                                                  "[file:hashes.'SHA-1' = 'da39a3ee5e6b4b0d3255bfef95601890afd80709']")),
    ("Example.COM", ("example.com", "domain-name", "[domain-name:value = 'example.com']")),
    ("a.b-c.example.xn--p1ai", ("a.b-c.example.xn--p1ai", "domain-name", "[domain-name:value = 'a.b-c.example.xn--p1ai']")),
    ("ftp://files.example/x", ("ftp://files.example/x", "url", "[url:value = 'ftp://files.example/x']")),
])
def test_classify_supported_iocs(ioc, expected):
    assert sx._classify(ioc) == expected


def test_classify_sha256_and_sha512_use_quoted_hash_names():
    assert sx._classify("a" * 64)[2] == f"[file:hashes.'SHA-256' = '{'a' * 64}']"
    assert sx._classify("b" * 128)[2] == f"[file:hashes.'SHA-512' = '{'b' * 128}']"


@pytest.mark.parametrize("junk", [
    "", "   ", "999.1.1.1", "1.2.3", "1.2.3.4%eth0", "not a domain", "-bad.example", "bad_name.example",
    "localhost", "g" * 32, "a" * 33, "http://has space.example/", "javascript:alert(1)",
])
def test_classify_rejects_unsupported_values(junk):
    assert sx._classify(junk) is None


def test_url_pattern_escapes_backslash_before_quote():
    value, label, pattern = sx._classify("http://a.example/p\\q'r")
    assert label == "url"
    assert pattern == "[url:value = 'http://a.example/p\\\\q\\'r']"
    # stix2 kiểm tra cú pháp pattern: bản cũ chỉ escape dấu nháy nên URL có \ làm hỏng cả bundle
    bundle = sx.iocs_to_stix_bundle(["http://a.example/p\\q'r"])
    assert len(_indicators(bundle)) == 1


# --- ngữ nghĩa verdict ----------------------------------------------------------------
def test_plain_strings_are_unknown_not_malicious():
    bundle = sx.iocs_to_stix_bundle(["203.0.113.9", "evil.example", "8.8.8.8"])
    types = {tuple(i["indicator_types"]) for i in _indicators(bundle)}
    assert types == {("unknown",)}
    assert "malicious-activity" not in str(bundle)


def test_verdicts_map_to_stix_indicator_types_and_confidence():
    bundle = sx.iocs_to_stix_bundle([
        {"value": "203.0.113.1", "verdict": "malicious", "confidence": 90},
        {"value": "203.0.113.2", "verdict": "Suspicious", "confidence": "55"},
        {"value": "203.0.113.3", "verdict": "benign", "confidence": 100},
        {"value": "203.0.113.4", "verdict": "nonsense"},
        {"value": "203.0.113.5", "verdict": "malicious", "confidence": 150},
        {"value": "203.0.113.6", "confidence": -5},
        {"value": "203.0.113.7", "confidence": "abc"},
    ])
    by_name = {i["name"]: i for i in _indicators(bundle)}
    assert by_name["203.0.113.1"]["indicator_types"] == ["malicious-activity"]
    assert by_name["203.0.113.1"]["confidence"] == 90
    assert by_name["203.0.113.2"]["indicator_types"] == ["anomalous-activity"]
    assert by_name["203.0.113.2"]["confidence"] == 55
    assert by_name["203.0.113.3"]["indicator_types"] == ["benign"]
    assert by_name["203.0.113.4"]["indicator_types"] == ["unknown"]
    assert by_name["203.0.113.5"]["confidence"] == 100
    assert by_name["203.0.113.6"]["confidence"] == 0
    assert "confidence" not in by_name["203.0.113.7"]


def test_label_and_description_defaults():
    ind = _indicators(sx.iocs_to_stix_bundle(["203.0.113.9"], source_name="Case 7"))[0]
    assert ind["labels"] == ["ipv4-addr"]
    assert ind["description"] == "IOC extracted from Case 7"
    custom = _indicators(sx.iocs_to_stix_bundle([{"value": "203.0.113.9", "description": "seen in proxy logs"}]))[0]
    assert custom["description"] == "seen in proxy logs"


# --- IOC không hợp lệ, trùng lặp, định danh -------------------------------------------
def test_unsupported_values_are_skipped_and_reported():
    bundle = sx.iocs_to_stix_bundle(["203.0.113.9", "not an ioc", "999.1.1.1", ""])
    assert [i["name"] for i in _indicators(bundle)] == ["203.0.113.9"]
    assert bundle["x_metis_skipped"] == ["not an ioc", "999.1.1.1"]


def test_no_skipped_key_when_everything_is_valid():
    assert "x_metis_skipped" not in sx.iocs_to_stix_bundle(["203.0.113.9"])


def test_a_pattern_stix2_refuses_is_skipped_not_fatal(monkeypatch):
    real = sx.Indicator

    def picky(**props):
        if "203.0.113.66" in props["pattern"]:
            raise ValueError("refused")
        return real(**props)

    monkeypatch.setattr(sx, "Indicator", picky)
    bundle = sx.iocs_to_stix_bundle(["203.0.113.66", "203.0.113.67"])
    assert [i["name"] for i in _indicators(bundle)] == ["203.0.113.67"]
    assert bundle["x_metis_skipped"] == ["203.0.113.66"]


def test_duplicates_collapse_on_the_canonical_value():
    bundle = sx.iocs_to_stix_bundle(["Example.com", "example.COM", "EXAMPLE.com", "2001:db8::1", "2001:0DB8:0:0:0:0:0:1"])
    assert sorted(i["name"] for i in _indicators(bundle)) == ["2001:db8::1", "example.com"]


def test_identity_is_stable_across_exports():
    first = sx.iocs_to_stix_bundle(["203.0.113.9"])["objects"][0]
    second = sx.iocs_to_stix_bundle(["203.0.113.8"])["objects"][0]
    assert first["type"] == "identity" and first == second


def test_every_indicator_points_at_the_identity():
    bundle = sx.iocs_to_stix_bundle(["203.0.113.9", "evil.example"])
    ident = bundle["objects"][0]["id"]
    assert all(i["created_by_ref"] == ident for i in _indicators(bundle))


# --- TLP -------------------------------------------------------------------------------
def test_no_marking_by_default():
    bundle = sx.iocs_to_stix_bundle(["203.0.113.9"])
    assert all(o["type"] != "marking-definition" for o in bundle["objects"])
    assert "object_marking_refs" not in _indicators(bundle)[0]


@pytest.mark.parametrize("level, name", [("white", "TLP:WHITE"), ("CLEAR", "TLP:WHITE"), ("green", "TLP:GREEN"),
                                         ("amber", "TLP:AMBER"), (" red ", "TLP:RED")])
def test_tlp_marking_is_attached(level, name):
    bundle = sx.iocs_to_stix_bundle(["203.0.113.9"], tlp=level)
    markings = [o for o in bundle["objects"] if o["type"] == "marking-definition"]
    assert [m["name"] for m in markings] == [name]
    assert _indicators(bundle)[0]["object_marking_refs"] == [markings[0]["id"]]


def test_unknown_tlp_level_is_rejected():
    with pytest.raises(ValueError):
        sx.iocs_to_stix_bundle(["203.0.113.9"], tlp="purple")


# --- results_to_stix_bundle -----------------------------------------------------------
def test_results_bundle_carries_verdict_and_sources():
    bundle = sx.results_to_stix_bundle("evil.example", {}, ["VirusTotal", "Feodo Tracker"],
                                       verdict="malicious", confidence=80, tlp="amber")
    (ind,) = _indicators(bundle)
    assert ind["indicator_types"] == ["malicious-activity"] and ind["confidence"] == 80
    assert [r["source_name"] for r in ind["external_references"]] == ["VirusTotal", "Feodo Tracker"]
    assert ind["object_marking_refs"]


def test_results_bundle_defaults_to_unknown_and_rejects_non_iocs():
    (ind,) = _indicators(sx.results_to_stix_bundle("203.0.113.9", {}))
    assert ind["indicator_types"] == ["unknown"]
    assert "error" in sx.results_to_stix_bundle("what is this", {})


# --- case_to_stix_bundle --------------------------------------------------------------
def test_case_bundle_uses_unknown_and_links_note_to_indicators():
    case = {"title": "Phishing wave", "summary": "Callbacks to evil.example and 203.0.113.9 observed."}
    evidence = [{"iocs": ["198.51.100.4", "", None]}]
    bundle = sx.case_to_stix_bundle(case, evidence)
    inds = _indicators(bundle)
    assert sorted(i["name"] for i in inds) == ["198.51.100.4", "203.0.113.9", "evil.example"]
    assert {tuple(i["indicator_types"]) for i in inds} == {("unknown",)}
    (note,) = [o for o in bundle["objects"] if o["type"] == "note"]
    assert sorted(note["object_refs"]) == sorted(i["id"] for i in inds)
    assert note["abstract"] == "Phishing wave"


def test_case_without_iocs_still_exports_a_note():
    bundle = sx.case_to_stix_bundle({"title": "Empty case", "summary": ""})
    assert _indicators(bundle) == []
    (note,) = [o for o in bundle["objects"] if o["type"] == "note"]
    assert note["object_refs"] == [bundle["objects"][0]["id"]]


def test_case_marking_covers_the_note_too():
    bundle = sx.case_to_stix_bundle({"title": "C", "summary": "203.0.113.9"}, tlp="red")
    (note,) = [o for o in bundle["objects"] if o["type"] == "note"]
    assert note["object_marking_refs"] == _indicators(bundle)[0]["object_marking_refs"]


# --- sighting: "đã thấy trong mạng" ---------------------------------------------------
IDENTITY = "identity--4a2a0da3-6a81-4e1f-9db9-b66fc23e1e3b"


def _sightings(bundle):
    return [o for o in bundle["objects"] if o["type"] == "sighting"]


def _seen(**by_name):
    """Tra cứu giả: chỉ những tên trong `by_name` có số liệu (count, first, last)."""
    asked = []

    def lookup(names):
        asked.append(list(names))
        return {n: {"count": c, "first_seen": f, "last_seen": l} for n, (c, f, l) in by_name.items() if n in names}

    lookup.asked = asked
    return lookup


def test_no_lookup_means_no_sighting_objects():
    bundle = sx.iocs_to_stix_bundle(["203.0.113.9", "evil.example"])
    assert _sightings(bundle) == []


def test_a_seen_ioc_gets_one_summary_sighting_pointing_at_its_indicator():
    lookup = _seen(**{"203.0.113.9": (3, "2027-01-15T08:00:00Z", "2027-01-16T09:30:00Z")})
    bundle = sx.iocs_to_stix_bundle(["203.0.113.9", "evil.example"], sightings_lookup=lookup)
    indicators = {i["name"]: i for i in _indicators(bundle)}
    [sighting] = _sightings(bundle)
    assert sighting["sighting_of_ref"] == indicators["203.0.113.9"]["id"]
    assert sighting["where_sighted_refs"] == [IDENTITY] and sighting["created_by_ref"] == IDENTITY
    assert sighting["count"] == 3 and sighting["summary"] is True
    assert sighting["first_seen"].startswith("2027-01-15T08:00:00") and sighting["last_seen"].startswith("2027-01-16T09:30:00")
    assert any(o["type"] == "identity" and o["id"] == IDENTITY for o in bundle["objects"])   # where_sighted_refs trỏ tới đâu có đó


def test_the_lookup_gets_the_canonical_indicator_names_once():
    lookup = _seen()
    sx.iocs_to_stix_bundle(["Evil.Example.COM", "203.0.113.9", "203.0.113.9", "not an ioc"], sightings_lookup=lookup)
    assert lookup.asked == [["evil.example.com", "203.0.113.9"]]


def test_sighting_carries_the_tlp_marking_and_leaks_no_people_or_notes():
    lookup = _seen(**{"203.0.113.9": (2, "2027-01-15T08:00:00Z", "2027-01-15T09:00:00Z")})
    bundle = sx.iocs_to_stix_bundle(["203.0.113.9"], tlp="amber", sightings_lookup=lookup)
    [sighting] = _sightings(bundle)
    assert sighting["object_marking_refs"] == _indicators(bundle)[0]["object_marking_refs"]
    assert set(sighting) <= {"type", "spec_version", "id", "created", "modified", "created_by_ref", "description",
                              "first_seen", "last_seen", "count", "sighting_of_ref", "where_sighted_refs", "summary",
                              "object_marking_refs"}


def test_unusable_rows_are_skipped_without_sinking_the_export():
    lookup = _seen(**{
        "203.0.113.1": (0, "2027-01-15T08:00:00Z", "2027-01-15T08:00:00Z"),          # không có lần nào
        "203.0.113.2": ("nhiều", "2027-01-15T08:00:00Z", "2027-01-15T08:00:00Z"),    # count không phải số
        "203.0.113.3": (2, "2027-01-16T00:00:00Z", "2027-01-15T00:00:00Z"),          # mốc cuối trước mốc đầu
        "203.0.113.4": (2, None, "2027-01-15T00:00:00Z"),                             # thiếu mốc đầu
        "203.0.113.6": (2, "2027-01-15T00:00:00Z", None),                             # thiếu mốc cuối
        "203.0.113.5": (2, "2027-01-15T08:00:00Z", "2027-01-15T08:00:00Z"),          # hợp lệ
    })
    bundle = sx.iocs_to_stix_bundle([f"203.0.113.{n}" for n in range(1, 7)], sightings_lookup=lookup)
    assert len(_indicators(bundle)) == 6
    refs = {s["sighting_of_ref"] for s in _sightings(bundle)}
    assert refs == {next(i["id"] for i in _indicators(bundle) if i["name"] == "203.0.113.5")}


def test_the_count_is_capped_at_the_stix_maximum():
    lookup = _seen(**{"203.0.113.9": (10 ** 12, "2027-01-15T08:00:00Z", "2027-01-15T08:00:00Z")})
    [sighting] = _sightings(sx.iocs_to_stix_bundle(["203.0.113.9"], sightings_lookup=lookup))
    assert sighting["count"] == 999_999_999


def test_a_lookup_that_fails_is_not_hidden():
    def broken(names):
        raise RuntimeError("đĩa đầy")

    with pytest.raises(RuntimeError):
        sx.iocs_to_stix_bundle(["203.0.113.9"], sightings_lookup=broken)


def test_a_lookup_answering_none_is_the_same_as_no_data():
    assert _sightings(sx.iocs_to_stix_bundle(["203.0.113.9"], sightings_lookup=lambda names: None)) == []


def test_case_bundles_get_sightings_but_the_note_only_references_indicators():
    case = {"title": "Case 7", "summary": "C2 tại 203.0.113.9"}
    lookup = _seen(**{"203.0.113.9": (4, "2027-01-15T08:00:00Z", "2027-01-17T08:00:00Z")})
    bundle = sx.case_to_stix_bundle(case, [{"iocs": ["203.0.113.9"]}], sightings_lookup=lookup)
    [sighting] = _sightings(bundle)
    [note] = [o for o in bundle["objects"] if o["type"] == "note"]
    assert sighting["id"] not in note["object_refs"] and sighting["sighting_of_ref"] in note["object_refs"]
    assert _sightings(sx.case_to_stix_bundle(case, [{"iocs": ["203.0.113.9"]}])) == []


def test_case_sightings_carry_the_tlp_marking_too():
    case = {"title": "Case 7", "summary": "C2 tại 203.0.113.9"}
    lookup = _seen(**{"203.0.113.9": (4, "2027-01-15T08:00:00Z", "2027-01-17T08:00:00Z")})
    bundle = sx.case_to_stix_bundle(case, [{"iocs": ["203.0.113.9"]}], tlp="green", sightings_lookup=lookup)
    [sighting] = _sightings(bundle)
    marks = _indicators(bundle)[0]["object_marking_refs"]
    assert marks and sighting["object_marking_refs"] == marks
