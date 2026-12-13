"""Bộ định tuyến nguồn của AI case: các nguồn mới (CIRCL hashlookup, Team Cymru MHR, RDAP, InternetDB, Mnemonic PDNS, Feodo Tracker, Criminal IP, DNS & Email
Auth, Protective DNS) phải nằm trong danh sách ưu tiên đúng loại chỉ báo.

Lỗi cũ cần chặn tái phát: `SOURCE_PRIORITY` là danh sách viết tay, không nối với `SOURCE_CAPABILITIES`, nên một nguồn thêm vào mục "Intelligence Sources" mà
không được ghi vào đây thì tác tử AI case không bao giờ chạy nó (bảy nguồn đầu từng rơi vào tình trạng đó). Bài "chống lệch" bắt đúng loại sai sót này.
"""
import pytest

import ai_source_router as router
from intel_query import SOURCE_CAPABILITIES

NEW_SOURCES = {
    "circl_hashlookup": ["hash"],
    "cymru_mhr": ["hash"],
    "rdap": ["domain"],
    "internetdb": ["ip"],
    "mnemonic_pdns": ["domain", "ip"],
    "feodotracker": ["ip"],
    "criminalip": ["domain", "ip"],
    "dns_email": ["domain"],
    "protective_dns": ["domain"],
}
SHA256 = "a" * 64
MD5 = "b" * 32
SHA512 = "c" * 128


@pytest.mark.parametrize("source_id, types", sorted(NEW_SOURCES.items()))
def test_new_source_is_routed_for_the_types_it_supports(source_id, types):
    for lookup_type in types:
        assert source_id in router.SOURCE_PRIORITY[lookup_type]
        assert SOURCE_CAPABILITIES[source_id][lookup_type] is True
    # và không bị xếp nhầm sang loại nó không hỗ trợ (bị route_sources bỏ qua lặng lẽ, nhưng là rác trong danh sách)
    for lookup_type, order in router.SOURCE_PRIORITY.items():
        if lookup_type not in types and source_id in order:
            pytest.fail(f"{source_id} nằm trong SOURCE_PRIORITY[{lookup_type!r}] nhưng không hỗ trợ loại đó")


@pytest.mark.parametrize("source_id", sorted(NEW_SOURCES))
def test_new_source_has_role_and_safety_class(source_id):
    assert router.SOURCE_ROLE[source_id]
    inventory = {row["source_id"]: row for row in router.source_skill_inventory()}
    assert inventory[source_id]["agent_role"] == router.SOURCE_ROLE[source_id]
    assert inventory[source_id]["safety_class"] in {"PASSIVE_REMOTE", "PASSIVE_INFRA"}


def test_every_keyless_enrichment_source_is_routed():
    """Mọi nguồn không cần khóa, thụ động, thuộc các nhóm làm giàu IOC phải có trong danh sách ưu tiên của từng loại nó hỗ trợ."""
    families = {"known_files", "malware", "botnet_c2", "dns_infrastructure", "internet_infrastructure"}
    checked = set()
    for source_id, meta in SOURCE_CAPABILITIES.items():
        if meta.get("internal") or meta.get("category") not in families:
            continue
        if meta.get("key") is not None or meta.get("requires_api_key") or not meta.get("passive_only"):
            continue
        for lookup_type in ("hash", "domain", "ip", "url"):
            if meta.get(lookup_type):
                assert source_id in router.SOURCE_PRIORITY[lookup_type], f"{source_id} hỗ trợ {lookup_type} nhưng tác tử AI case không bao giờ chạy nó"
                checked.add(source_id)
    assert {"circl_hashlookup", "cymru_mhr", "rdap", "internetdb", "mnemonic_pdns", "feodotracker", "dns_email"} <= checked


def test_priority_lists_only_name_known_sources():
    for lookup_type, order in router.SOURCE_PRIORITY.items():
        assert len(order) == len(set(order)), f"{lookup_type}: nguồn bị liệt kê hai lần"


def test_hash_case_reaches_the_known_file_sources_early():
    ids = [row["source_id"] for row in router.route_sources("hash", [], limit=6, value=SHA256)]
    assert ids[:3] == ["virustotal", "malwarebazaar", "threatfox"]
    assert "circl_hashlookup" in ids
    assert "cymru_mhr" not in ids  # SHA-256 không vừa một nhãn DNS nên Team Cymru MHR không trả lời được


def test_md5_hash_gets_both_hash_registries():
    ids = [row["source_id"] for row in router.route_sources("hash", ["virustotal", "malwarebazaar", "threatfox"], limit=2, value=MD5)]
    assert ids == ["circl_hashlookup", "cymru_mhr"]


def test_long_hashes_are_not_sent_to_sources_that_cannot_answer():
    ids = [row["source_id"] for row in router.route_sources("hash", [], limit=20, value=SHA512)]
    assert "circl_hashlookup" not in ids and "cymru_mhr" not in ids
    assert "virustotal" in ids


def test_unknown_hash_length_keeps_every_source():
    """Không biết giá trị thì không đoán: giữ nguyên hành vi cũ."""
    ids = [row["source_id"] for row in router.route_sources("hash", [], limit=20)]
    assert "circl_hashlookup" in ids and "cymru_mhr" in ids


def test_ip_case_checks_the_c2_blocklist_right_after_threatfox():
    ids = [row["source_id"] for row in router.route_sources("ip", [], limit=4)]
    assert ids[:3] == ["virustotal", "threatfox", "feodotracker"]


def test_ip_and_domain_cases_reach_the_free_infrastructure_sources():
    ip_ids = [row["source_id"] for row in router.route_sources("ip", [], limit=30)]
    domain_ids = [row["source_id"] for row in router.route_sources("domain", [], limit=30)]
    assert {"internetdb", "mnemonic_pdns", "feodotracker", "criminalip"} <= set(ip_ids)
    assert {"rdap", "mnemonic_pdns", "dns_email", "protective_dns", "criminalip"} <= set(domain_ids)
    # nguồn cần khóa nằm cuối: không chiếm chỗ của nguồn miễn phí khi người dùng chưa có khóa
    assert ip_ids[-1] == "criminalip"
    assert domain_ids.index("criminalip") > domain_ids.index("rdap")
    assert domain_ids.index("dns_email") > domain_ids.index("mnemonic_pdns")


def test_dns_email_is_a_domain_only_context_source():
    """DNS & Email Auth chỉ trả lời cho tên miền, và có bản ghi DNS không chứng minh điều gì là độc hại nên không tính vào số nguồn chứng thực của vụ việc."""
    assert "dns_email" in router.CONTEXT_ONLY_SOURCES
    for lookup_type in ("hash", "ip", "url", "keyword", "infra"):
        assert "dns_email" not in router.SOURCE_PRIORITY[lookup_type]
        assert "dns_email" not in [row["source_id"] for row in router.route_sources(lookup_type, [], limit=40)]
    row = next(r for r in router.route_sources("domain", [], limit=40) if r["source_id"] == "dns_email")
    assert row["safety_class"] == "PASSIVE_INFRA" and row["requires_api_key"] is False
    assert router.SOURCE_ROLE["dns_email"] in row["reason"] and "SPF/DMARC" in row["reason"]


def test_protective_dns_is_a_domain_only_source_that_corroborates():
    """Bị bộ giải DNS lọc mã độc chặn là một tín hiệu (khác DNS & Email Auth, chỉ là bối cảnh) nên được hỏi sớm, ngay sau các danh sách mã độc có tên miền và trước các nguồn bối cảnh."""
    assert "protective_dns" not in router.CONTEXT_ONLY_SOURCES
    for lookup_type in ("hash", "ip", "url", "keyword", "infra"):
        assert "protective_dns" not in router.SOURCE_PRIORITY[lookup_type]
        assert "protective_dns" not in [row["source_id"] for row in router.route_sources(lookup_type, [], limit=40)]
    order = router.SOURCE_PRIORITY["domain"]
    assert order.index("protective_dns") == order.index("urlhaus") + 1
    assert order.index("protective_dns") < order.index("rdap") and order.index("protective_dns") < order.index("dns_email")
    row = next(r for r in router.route_sources("domain", [], limit=40) if r["source_id"] == "protective_dns")
    assert row["safety_class"] == "PASSIVE_REMOTE" and row["requires_api_key"] is False
    assert router.SOURCE_ROLE["protective_dns"] in row["reason"] and "not proof of safety" in row["reason"]


def test_already_queried_and_selected_sources_are_respected():
    ids = [row["source_id"] for row in router.route_sources("ip", ["feodotracker", "INTERNETDB"], limit=30)]
    assert "feodotracker" not in ids and "internetdb" not in ids
    only = [row["source_id"] for row in router.route_sources("domain", [], selected_sources=["rdap", "criminalip", "no_such_source"], limit=10)]
    assert only == ["rdap", "criminalip"]


def test_plan_next_step_uses_the_root_value_to_skip_unsupported_hash_sources():
    case = {"root": {"type": "hash", "value": SHA256}, "source_health": [{"source": s} for s in ("virustotal", "malwarebazaar", "threatfox")]}
    plan = router.plan_next_step(case)
    ids = [row["source_id"] for row in plan["recommended_sources"]]
    assert ids[0] == "circl_hashlookup"
    assert "cymru_mhr" not in ids
    assert plan["phase"] == "enrich"


def test_context_only_sources_are_known_sources_and_exclude_malicious_signals():
    assert router.CONTEXT_ONLY_SOURCES <= set(SOURCE_CAPABILITIES)
    # các nguồn cho tín hiệu độc hại thật sự không được coi là chỉ cho bối cảnh
    for source_id in ("feodotracker", "cymru_mhr", "criminalip", "virustotal", "threatfox"):
        assert source_id not in router.CONTEXT_ONLY_SOURCES


def test_hash_length_table_only_names_hash_sources():
    for source_id, lengths in router.SOURCE_HASH_LENGTHS.items():
        assert SOURCE_CAPABILITIES[source_id]["hash"] is True
        assert lengths <= {32, 40, 64, 96, 128}
