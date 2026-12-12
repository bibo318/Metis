"""POST /api/software-watch/import/sbom qua FastAPI thật (chế độ workstation: require_role cho qua)."""
import json
import sqlite3

URL = "/api/software-watch/import/sbom"
BOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "metadata": {"component": {"name": "web-shop"}},
    "components": [{"type": "library", "name": "lodash", "version": "4.17.21", "publisher": "OpenJS"}],
}


def _post(client, payload, name="bom.json", **params):
    data = payload if isinstance(payload, (bytes, bytearray)) else json.dumps(payload).encode()
    return client.post(URL, params=params, files={"file": (name, data, "application/json")})


def _assets(db):
    conn = sqlite3.connect(db)
    try:
        return conn.execute("SELECT system_name, environment, software_name, version FROM sw_assets").fetchall()
    finally:
        conn.close()


def test_imports_a_cyclonedx_file(client, sw_db):
    resp = _post(client, BOM)
    assert resp.status_code == 200
    body = resp.json()
    assert (body["ok"], body["created"], body["duplicates"], body["system_name"]) == (True, 1, 0, "web-shop")
    assert _assets(sw_db) == [("web-shop", "production", "lodash", "4.17.21")]


def test_environment_and_system_name_query_parameters(client, sw_db):
    resp = _post(client, BOM, environment="uat", system_name="Cửa hàng")
    assert resp.status_code == 200 and resp.json()["system_name"] == "Cửa hàng"
    assert _assets(sw_db) == [("Cửa hàng", "uat", "lodash", "4.17.21")]


def test_importing_twice_reports_duplicates(client, sw_db):
    assert _post(client, BOM).json()["created"] == 1
    again = _post(client, BOM).json()
    assert (again["created"], again["duplicates"]) == (0, 1)
    assert len(_assets(sw_db)) == 1


def test_a_file_with_a_utf8_byte_order_mark_is_accepted(client, sw_db):
    resp = _post(client, b"\xef\xbb\xbf" + json.dumps(BOM).encode())
    assert resp.status_code == 200 and resp.json()["created"] == 1


def test_a_lone_surrogate_escape_in_a_component_name_is_replaced_not_a_500(client, sw_db):
    """Tệp tải lên không đi qua middleware JSON: trình tạo SBOM cắt tên giữa một biểu tượng cảm xúc thì còn lại một nửa cặp surrogate."""
    text = json.dumps(BOM).replace('"lodash"', '"lodash' + chr(92) + 'ud83d"')
    assert (chr(92) + "ud83d") in text
    resp = _post(client, text.encode())
    assert resp.status_code == 200, resp.text
    assert _assets(sw_db) == [("web-shop", "production", "lodash" + chr(0xFFFD), "4.17.21")]


def test_invalid_json_is_a_400_not_a_500(client, sw_db):
    resp = _post(client, b"{not json")
    assert resp.status_code == 400
    assert "JSON" in resp.json()["detail"]


def test_absurdly_deep_json_is_a_400(client, sw_db):
    assert _post(client, b"[" * 200000 + b"]" * 200000).status_code == 400


def test_wrong_extension_is_refused(client, sw_db):
    assert _post(client, BOM, name="bom.txt").status_code == 400


def test_other_json_documents_are_refused_with_a_reason(client, sw_db):
    for doc, fragment in (({"bomFormat": "SPDX"}, "CycloneDX"), ({"hello": "world"}, "thiếu"), ([1, 2], "đối tượng")):
        resp = _post(client, doc)
        assert resp.status_code == 400 and fragment in resp.json()["detail"]
    assert _assets(sw_db) == []


def test_oversized_file_is_refused(client, sw_db):
    resp = _post(client, b" " * (10 * 1024 * 1024 + 1))
    assert resp.status_code == 413
