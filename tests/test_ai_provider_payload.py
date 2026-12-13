"""AI case: một nguồn KHÔNG chạy được (thiếu khóa API) phải được báo là lỗi, không phải "có kết quả".

`_provider_payload` lấy phần dữ liệu của đúng nguồn trong kết quả `do_*_intel`; khi không tìm thấy nó rơi về "giá trị đầu tiên không phải siêu dữ liệu". Danh sách
siêu dữ liệu thiếu `ip_version`/`ip_scope` (tra cứu IP) và `infra_query_type` (tra cứu hạ tầng), nên nguồn không chạy bị gán `ip_version` (số 4) làm dữ liệu:
`_count_result(4)` là 1 nên bảng sức khỏe nguồn ghi `findings_or_context`, count 1 và `assess_case` đếm nó vào số nguồn có kết quả.
"""
import pytest

import ai_case_service as m
import intel_query

PUBLIC_IP = "45.33.32.156"
HASH = "a" * 64

# Dạng kết quả thật của từng loại tra cứu khi KHÔNG nguồn nào chạy (khóa siêu dữ liệu + sources_queried rỗng + duration_ms).
NOTHING_RAN = {
    "ip": {"indicator": PUBLIC_IP, "type": "ip", "ip_version": 4, "ip_scope": "public", "sources_queried": [], "duration_ms": 3},
    "domain": {"indicator": "example.com", "type": "domain", "sources_queried": [], "duration_ms": 3},
    "hash": {"indicator": HASH, "type": "hash", "hash_algorithm": "sha256", "sources_queried": [], "duration_ms": 3},
    "url": {"indicator": "https://example.com/x", "type": "url", "sources_queried": [], "duration_ms": 3},
    "infra": {"indicator": "example.com", "type": "infra", "infra_query_type": "domain", "sources_queried": [], "duration_ms": 3},
    "keyword": {"indicator": "emotet", "type": "keyword", "query_type": "all", "sources_queried": [], "duration_ms": 3},
}


@pytest.mark.parametrize("kind", sorted(NOTHING_RAN))
def test_a_source_that_did_not_run_has_no_payload(kind):
    assert m._provider_payload(NOTHING_RAN[kind], "criminalip") is None


@pytest.mark.parametrize("kind", sorted(NOTHING_RAN))
def test_a_source_that_did_not_run_is_reported_as_an_error_not_as_findings(kind):
    result = NOTHING_RAN[kind]
    status, count, error = m._provider_status(m._provider_payload(result, "criminalip"), result)
    assert (status, count) == ("error", 0)
    assert "API key may be missing" in error


def test_the_real_payload_is_still_found():
    ran = dict(NOTHING_RAN["ip"], virustotal={"data": [1, 2]}, sources_queried=["virustotal"])
    assert m._provider_payload(ran, "virustotal") == {"data": [1, 2]}
    assert m._provider_status(m._provider_payload(ran, "virustotal"), ran) == ("findings_or_context", 2, "")


def test_renamed_result_keys_are_still_resolved_through_sources_queried():
    ran = dict(NOTHING_RAN["ip"], cti_mentions={"articles": [1]}, sources_queried=["cti_mentions"])
    assert m._provider_payload(ran, "cti_articles") == {"articles": [1]}


def test_hyphen_and_underscore_spellings_find_the_same_payload():
    ran = dict(NOTHING_RAN["ip"], **{"hybrid-analysis": {"verdict": "malicious"}}, sources_queried=["hybrid-analysis"])
    assert m._provider_payload(ran, "hybrid_analysis") == {"verdict": "malicious"}


def test_an_error_result_still_reports_its_message():
    result = {"error": "Invalid IP address"}
    assert m._provider_payload(result, "virustotal") is None
    assert m._provider_status(None, result) == ("error", 0, "Invalid IP address")


# --- qua đường chạy thật của nguồn: không khóa thì nguồn cần khóa không được gọi -------------------------------------------------------------------
def test_run_single_source_without_a_key_reports_an_error_and_never_calls_the_provider(monkeypatch):
    def must_not_run(*args, **kwargs):
        raise AssertionError("nguồn cần khóa không được gọi khi không có khóa")

    monkeypatch.setattr(intel_query, "query_criminalip_ip", must_not_run)
    monkeypatch.setattr(intel_query, "has_server_key", lambda name: False)
    result = m._run_single_source("ip", PUBLIC_IP, "criminalip", {}, [])
    assert result["ip_version"] == 4 and result["sources_queried"] == []
    status, count, error = m._provider_status(m._provider_payload(result, "criminalip"), result)
    assert (status, count) == ("error", 0) and "API key may be missing" in error
