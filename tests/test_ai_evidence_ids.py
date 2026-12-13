"""Mã bằng chứng (`evidence_id`) của AI case phải duy nhất trong cả vụ việc và giống nhau giữa các lần chạy.

Trước đây `_dedupe` đánh số ev-001, ev-002... tuần tự cho TỪNG lần chuẩn hóa: nguồn nào cũng bắt đầu lại từ ev-001, nên bằng chứng của hai nguồn khác nhau
mang cùng một mã. Tác tử AI chỉ thấy `{id, type, value, ...}` rồi trích dẫn mã trong giả thuyết; trùng mã thì trích dẫn không chỉ ra đúng một dòng, quan hệ nối nhầm
bằng chứng và danh mục trích dẫn của báo cáo bị dòng sau ghi đè. Ở đường "chạy nguồn kế tiếp" mỗi bước lại lưu ev-001.. vào cùng một vụ việc.

Các bài dùng ba nguồn giả (không có bộ chuẩn hóa riêng, đi qua bộ trích chung) để không phụ thuộc vào bộ chuẩn hóa của một nguồn cụ thể.
"""
import hashlib
import re

import pytest

import ai_case_service as m
import ai_provider_normalizers as n

PUBLIC_IP = "45.33.32.156"
ID_RE = re.compile(r"^ev-[0-9a-f]{8}$")
ROOT = {"type": "ip", "value": PUBLIC_IP}

ALPHA = {"indicator": "evil-example.net", "resolved": PUBLIC_IP, "malware": "Emotet",
         "relationships": [{"source": "evil-example.net", "source_type": "domain", "relation": "resolves_to", "target": PUBLIC_IP, "target_type": "ip"}]}
BETA = {"hosts": [PUBLIC_IP, "evil-example.net", "other-example.org"], "family": "Emotet"}
GAMMA = {"seen": PUBLIC_IP, "also": "cdn-example.com"}
SOURCES = {"alpha_feed": ALPHA, "beta_feed": BETA, "gamma_feed": GAMMA}
CONTEXT = {"page": "ip", "query": {"value": PUBLIC_IP}, "findings": SOURCES}


def ids(rows):
    return [row["evidence_id"] for row in rows]


def all_rows(out):
    return out["observations"] + out["claims"]


def by_content(out):
    return {(r.get("type") or r.get("claim_type"), r["value"], r["source"]): r["evidence_id"] for r in all_rows(out)}


def test_the_fake_sources_really_produce_overlapping_evidence():
    """Điều kiện của các bài sau: ba nguồn cùng nói về cùng chỉ báo, có cả quan sát, claim và quan hệ."""
    outs = {name: n.normalize_provider(name, payload, ROOT) for name, payload in SOURCES.items()}
    for name, out in outs.items():
        assert len(out["observations"]) >= 2, name
    assert outs["alpha_feed"]["claims"] and outs["beta_feed"]["claims"] and outs["alpha_feed"]["relationships"]
    ip_rows = [o for out in outs.values() for o in out["observations"] if o["type"] == "ip" and o["value"] == PUBLIC_IP]
    assert len(ip_rows) == 3


def test_two_sources_never_share_an_id():
    pooled = []
    for name, payload in SOURCES.items():
        pooled += ids(all_rows(n.normalize_provider(name, payload, ROOT)))
    assert len(pooled) >= 8
    assert len(pooled) == len(set(pooled)), "mỗi nguồn bắt đầu lại từ ev-001 nên trùng mã"


def test_the_same_observation_from_two_sources_gets_two_ids():
    # cùng loại + cùng giá trị nhưng khác nguồn là hai bằng chứng khác nhau
    first = [o for o in n.normalize_provider("alpha_feed", ALPHA, ROOT)["observations"] if o["type"] == "ip"]
    second = [o for o in n.normalize_provider("beta_feed", BETA, ROOT)["observations"] if o["type"] == "ip"]
    assert first and second and first[0]["value"] == second[0]["value"]
    assert first[0]["evidence_id"] != second[0]["evidence_id"]


def test_ids_have_a_fixed_shape_and_are_unique_in_a_merged_case():
    merged = ids(all_rows(n.normalize_case_findings(CONTEXT)))
    assert len(merged) >= 8
    assert all(ID_RE.match(i) for i in merged), [i for i in merged if not ID_RE.match(i)]
    assert len(merged) == len(set(merged))


def test_ids_are_stable_across_runs_and_do_not_depend_on_other_sources_or_order():
    reordered = {"page": "ip", "query": {"value": PUBLIC_IP}, "findings": dict(reversed(list(SOURCES.items())))}
    only_one = {"page": "ip", "query": {"value": PUBLIC_IP}, "findings": {"beta_feed": BETA}}
    first = by_content(n.normalize_case_findings(CONTEXT))
    assert first == by_content(n.normalize_case_findings(CONTEXT))
    assert first == by_content(n.normalize_case_findings(reordered))
    alone = by_content(n.normalize_case_findings(only_one))
    assert alone and all(first[key] == eid for key, eid in alone.items())


def test_an_observation_and_a_claim_with_the_same_content_get_different_ids():
    out = n._dedupe({"observations": [{"type": "x", "value": "v", "source": "s"}], "claims": [{"claim_type": "x", "value": "v", "source": "s"}], "relationships": []})
    assert out["observations"][0]["evidence_id"] != out["claims"][0]["evidence_id"]


def test_duplicates_ignoring_case_collapse_to_one_row_with_one_id():
    out = n._dedupe({"observations": [{"type": "Tag", "value": "VPN", "source": "feed"}, {"type": "tag", "value": "vpn", "source": "FEED"}],
                     "claims": [], "relationships": []})
    assert len(out["observations"]) == 1 and ID_RE.match(out["observations"][0]["evidence_id"])


def test_a_preset_id_is_kept_unless_another_row_already_uses_it():
    out = n._dedupe({"observations": [{"type": "a", "value": "1", "source": "s", "evidence_id": "ev-custom"},
                                      {"type": "a", "value": "2", "source": "s", "evidence_id": "ev-custom"},
                                      {"type": "a", "value": "3", "source": "s", "evidence_id": "  "}], "claims": [], "relationships": []})
    got = ids(out["observations"])
    assert got[0] == "ev-custom" and ID_RE.match(got[1]) and ID_RE.match(got[2])
    assert len(set(got)) == 3


def test_a_hash_collision_lengthens_the_id_instead_of_reusing_one():
    key = ("observations", "a", "b", "c")
    digest = hashlib.sha256("\x1f".join(key).encode("utf-8")).hexdigest()
    assert n._evidence_id(key[0], key[1:], set()) == f"ev-{digest[:8]}"
    assert n._evidence_id(key[0], key[1:], {f"ev-{digest[:8]}"}) == f"ev-{digest[:12]}"
    assert n._evidence_id(key[0], key[1:], {f"ev-{digest[:8]}", f"ev-{digest[:12]}"}) == f"ev-{digest[:16]}"


def test_the_id_survives_text_that_cannot_be_encoded():
    out = n._dedupe({"observations": [{"type": "t", "value": "lone \ud800 surrogate", "source": "s"}], "claims": [], "relationships": []})
    assert ID_RE.match(out["observations"][0]["evidence_id"])


def test_relationships_point_at_rows_that_really_have_that_value():
    merged = n.normalize_case_findings(CONTEXT)
    by_id = {row["evidence_id"]: row for row in all_rows(merged)}
    assert len(by_id) == len(all_rows(merged))
    linked = [r for r in merged["relationships"] if r["evidence_ids"]]
    assert linked, "phải có ít nhất một quan hệ được nối với bằng chứng"
    for rel in linked:
        assert len(rel["evidence_ids"]) == len(set(rel["evidence_ids"]))
        endpoints = {rel["source_value"].strip().lower(), rel["target_value"].strip().lower()}
        for eid in rel["evidence_ids"]:
            assert eid in by_id and by_id[eid]["value"].strip().lower() in endpoints, (rel, by_id.get(eid))
    # quan hệ domain -> ip được nối với bằng chứng của CẢ ba nguồn nói về hai đầu mút
    rel = next(r for r in linked if r["relation"] == "resolves_to")
    assert {by_id[e]["source"] for e in rel["evidence_ids"]} == set(SOURCES)


# --- mức dịch vụ: lưu vào CSDL vụ việc thật ---------------------------------------------------------------------------------------------------------------
@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setattr(m, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(m, "CASE_DB_PATH", str(tmp_path / "cases.db"))
    m.init_db()
    return m.sync_case_from_context({"page": "ip", "query": {"value": PUBLIC_IP}}, note="test")["case_id"]


def stored_ids(case_id):
    got = m.get_case(case_id)
    return [r["evidence_id"] for r in got["observations"] + got["claims"] if r.get("evidence_id")]


def test_run_next_steps_into_one_case_keep_every_id_unique(case):
    for name, payload in SOURCES.items():
        m._store_normalized_evidence(case, n.normalize_provider(name, payload, ROOT))
    stored = stored_ids(case)
    assert len(stored) >= 8
    assert len(stored) == len(set(stored)), "mỗi bước chạy-nguồn-kế-tiếp lưu lại ev-001.. vào cùng một vụ việc"


def test_the_ui_path_keeps_every_id_unique(tmp_path, monkeypatch):
    monkeypatch.setattr(m, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(m, "CASE_DB_PATH", str(tmp_path / "cases.db"))
    m.init_db()
    created = m.sync_case_from_context(CONTEXT, note="test")
    stored = stored_ids(created["case_id"])
    assert len(stored) >= 8 and len(stored) == len(set(stored))


def test_running_a_source_again_changes_nothing_and_relationships_still_resolve(case):
    m._store_normalized_evidence(case, n.normalize_provider("alpha_feed", ALPHA, ROOT))
    before = m.get_case(case)
    m._store_normalized_evidence(case, n.normalize_provider("alpha_feed", ALPHA, ROOT))
    after = m.get_case(case)
    assert [r["evidence_id"] for r in after["observations"] + after["claims"]] == [r["evidence_id"] for r in before["observations"] + before["claims"]]
    assert len(after["relationships"]) == len(before["relationships"]) >= 1
    known = set(stored_ids(case))
    rels = [r for r in after["relationships"] if r["evidence_ids"]]
    assert rels and all(set(r["evidence_ids"]) <= known for r in rels)
