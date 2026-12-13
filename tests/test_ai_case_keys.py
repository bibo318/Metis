"""Khóa API của người dùng đã lưu trên máy chủ phải tới được AI case.

Các route tra cứu (`/api/query/*`) lấp khóa rỗng trong request bằng khóa đã lưu trong DB của người dùng (`_merge_db_keys`), nên một trình duyệt mới hoặc đã
xóa localStorage vẫn tra được. `/api/ai/case/run-next` và `/api/ai/case/run-auto` đọc khóa từ `payload["keys"]` (không ở gốc request) và trước đây
chuyển nguyên request đi, nên ở trình duyệt chưa đồng bộ khóa các nguồn cần khóa (VirusTotal, AbuseIPDB, Shodan...) chạy không khóa và báo thiếu khóa.

Bài dùng TestClient trên app thật với hai hàm chạy nguồn bị thay bằng bộ ghi lại payload, và hàm đọc khóa của người dùng bị thay bằng kho giả.
"""
import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

import main  # noqa: E402

STORED = {"vt": "DB-VT", "abuseipdb": "DB-ABUSE", "shodan": "DB-SHODAN", "misp_url": "https://misp.example.test"}


@pytest.fixture
def seen(monkeypatch):
    calls = []
    monkeypatch.setattr(main.ai_case_mod, "run_case_next_source", lambda payload: calls.append(("next", payload)) or {"ok": True})
    monkeypatch.setattr(main.ai_case_mod, "run_case_auto", lambda payload: calls.append(("auto", payload)) or {"ok": True})
    monkeypatch.setattr(main.auth_mod, "get_user_api_key", lambda user_id, provider: STORED.get(provider))
    return calls


ROUTES = [("/api/ai/case/run-next", "next"), ("/api/ai/case/run-auto", "auto")]


@pytest.mark.parametrize("path,kind", ROUTES)
def test_empty_keys_are_filled_from_stored_keys(client, seen, path, kind):
    resp = client.post(path, json={"case_id": "", "page_context": {}, "keys": {}})
    assert resp.status_code == 200, resp.text
    assert [k for k, _ in seen] == [kind]
    keys = seen[0][1]["keys"]
    assert keys["vt_key"] == "DB-VT"
    assert keys["abuseipdb_key"] == "DB-ABUSE"
    assert keys["shodan_key"] == "DB-SHODAN"


@pytest.mark.parametrize("path,kind", ROUTES)
def test_browser_keys_win_over_stored_keys(client, seen, path, kind):
    resp = client.post(path, json={"keys": {"vt_key": "FROM-BROWSER", "abuseipdb_key": ""}})
    assert resp.status_code == 200, resp.text
    keys = seen[0][1]["keys"]
    assert keys["vt_key"] == "FROM-BROWSER"
    assert keys["abuseipdb_key"] == "DB-ABUSE", "khóa rỗng ở trình duyệt phải được lấp"


@pytest.mark.parametrize("path,kind", ROUTES)
def test_providers_without_a_stored_key_stay_empty(client, seen, path, kind):
    client.post(path, json={"keys": {"otx_key": "FROM-BROWSER"}})
    keys = seen[0][1]["keys"]
    assert keys["otx_key"] == "FROM-BROWSER"
    assert not keys.get("greynoise_key"), "không có khóa lưu thì không được bịa ra"
    assert not keys.get("criminalip_key")


@pytest.mark.parametrize("path,kind", ROUTES)
def test_request_without_keys_field_still_works_and_other_fields_pass_through(client, seen, path, kind):
    resp = client.post(path, json={"case_id": "case-1", "selected_sources": ["virustotal"], "github_repos": ["a/b"]})
    assert resp.status_code == 200, resp.text
    payload = seen[0][1]
    assert payload["case_id"] == "case-1"
    assert payload["selected_sources"] == ["virustotal"]
    assert payload["github_repos"] == ["a/b"]
    assert payload["keys"]["vt_key"] == "DB-VT"


def test_helper_does_not_mutate_the_request_keys_and_tolerates_bad_shapes(monkeypatch):
    monkeypatch.setattr(main.auth_mod, "get_user_api_key", lambda user_id, provider: STORED.get(provider))
    original = {"vt_key": "x"}
    out = main._merge_case_keys({"keys": original}, {"id": "u1"})
    assert original == {"vt_key": "x"}, "bản sao, không sửa dict của request"
    assert out["keys"]["vt_key"] == "x"
    assert out["keys"]["shodan_key"] == "DB-SHODAN"
    # keys sai kiểu hoặc thiếu: coi như rỗng nhưng vẫn lấp từ kho
    assert main._merge_case_keys({"keys": "chuoi"}, {"id": "u1"})["keys"]["vt_key"] == "DB-VT"
    assert main._merge_case_keys({"keys": None}, {"id": "u1"})["keys"]["vt_key"] == "DB-VT"
    assert main._merge_case_keys({}, {"id": "u1"})["keys"]["abuseipdb_key"] == "DB-ABUSE"
    # không có người dùng: không lấp gì và không nổ
    assert main._merge_case_keys({"keys": "chuoi"}, None)["keys"] == {}
    assert main._merge_case_keys({}, None)["keys"] == {}
