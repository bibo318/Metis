"""API sighting (/api/ioc/sightings) qua FastAPI thật: chế độ workstation, phân quyền ở server mode và xuất STIX."""
import json

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

IP = "203.0.113.9"
BASE = "/api/ioc/sightings"


@pytest.fixture
def ws(client, ioc_db, monkeypatch):
    """Chế độ workstation (require_role cho qua, người dùng là local_analyst) + kho sighting tạm."""
    monkeypatch.delenv("METIS_SERVER_MODE", raising=False)
    return client


@pytest.fixture
def team(client, ioc_db, monkeypatch):
    """Server mode với bốn người dùng: vera (viewer), alice và bob (analyst), root (admin). Trả header đăng nhập theo tên."""
    import main
    monkeypatch.setenv("METIS_SERVER_MODE", "1")
    table = {
        "t-vera": {"id": "v1", "username": "vera", "role": "viewer"},
        "t-alice": {"id": "u1", "username": "alice", "role": "analyst"},
        "t-bob": {"id": "u2", "username": "bob", "role": "analyst"},
        "t-root": {"id": "a1", "username": "root", "role": "admin"},
    }
    monkeypatch.setattr(main.auth_mod, "verify_session_token", lambda token: table.get(token))
    return {name: {"Authorization": f"Bearer t-{name}"} for name in ("vera", "alice", "bob", "root")}


def add(client, value=IP, note="", headers=None):
    return client.post(BASE, json={"value": value, "note": note}, headers=headers)


# ── Ghi nhận ────────────────────────────────────────────────────────────────────────────────────────────────

def test_creating_a_sighting(ws):
    resp = add(ws, note="EDR alert trên WS-042")
    assert resp.status_code == 201
    body = resp.json()
    assert body["created"] is True
    assert body["sighting"]["username"] == "local_analyst" and body["sighting"]["mine"] is True
    assert body["sighting"]["note"] == "EDR alert trên WS-042"
    assert body["summary"]["value"] == IP and body["summary"]["type"] == "ip" and body["summary"]["count"] == 1
    assert body["summary"]["recent"] == [body["sighting"]]


def test_pressing_twice_returns_the_same_record_and_does_not_count_again(ws):
    first = add(ws, note="x")
    second = add(ws, note="x")
    assert (first.status_code, second.status_code) == (201, 200)
    assert second.json()["created"] is False and second.json()["sighting"] == first.json()["sighting"]
    assert second.json()["summary"]["count"] == 1


def test_a_later_sighting_extends_the_range(ws, ioc_db):
    add(ws, note="a")
    ioc_db.advance(7200)
    body = add(ws, note="b").json()
    assert body["summary"]["count"] == 2
    assert body["summary"]["first_seen"] == "2027-01-15T08:00:00Z" and body["summary"]["last_seen"] == "2027-01-15T10:00:00Z"
    assert [r["note"] for r in body["summary"]["recent"]] == ["b", "a"]


def test_the_ioc_is_stored_in_its_canonical_form(ws):
    body = add(ws, value="  EVIL.Example.COM. ").json()
    assert body["summary"]["value"] == "evil.example.com" and body["summary"]["type"] == "domain"


@pytest.mark.parametrize("value", ["", "   ", "not an ioc", "CVE-2024-1234", "999.1.1.1", "user@example.com"])
def test_unsupported_values_are_rejected_with_a_readable_reason(ws, value):
    resp = add(ws, value=value)
    assert resp.status_code == 400
    assert "IOC" in resp.json()["detail"]


def test_an_overlong_note_is_rejected_and_stores_nothing(ws):
    assert add(ws, note="x" * 501).status_code == 400
    assert ws.post(BASE + "/summary", json={"values": [IP]}).json()["summaries"][IP]["count"] == 0


def test_a_missing_value_is_a_validation_error(ws):
    assert ws.post(BASE, json={"note": "x"}).status_code == 422
    assert ws.post(BASE, json={"value": 5}).status_code == 422


def test_the_per_ioc_cap_answers_409(ws, monkeypatch):
    import ioc_store
    monkeypatch.setattr(ioc_store, "MAX_PER_VALUE", 1)
    assert add(ws, note="một").status_code == 201
    resp = add(ws, note="hai")
    assert resp.status_code == 409 and "tối đa" in resp.json()["detail"]


# ── Tóm tắt và danh sách ────────────────────────────────────────────────────────────────────────────────────

def test_summary_is_keyed_by_the_callers_strings_and_skips_non_iocs(ws):
    add(ws, note="a")
    resp = ws.post(BASE + "/summary", json={"values": [IP, "Evil.Example", "keyword here", "198.51.100.7", IP]})
    assert resp.status_code == 200
    out = resp.json()["summaries"]
    assert set(out) == {IP, "Evil.Example", "198.51.100.7"}
    assert out[IP]["count"] == 1 and out["Evil.Example"]["count"] == 0 and out["Evil.Example"]["value"] == "evil.example"
    assert out["198.51.100.7"] == {"value": "198.51.100.7", "type": "ip", "count": 0,
                                   "first_seen": None, "last_seen": None, "recent": []}


def test_summary_input_limits(ws):
    assert ws.post(BASE + "/summary", json={"values": []}).status_code == 400
    assert ws.post(BASE + "/summary", json={"values": ["", "  "]}).status_code == 400
    assert ws.post(BASE + "/summary", json={}).status_code == 400
    assert ws.post(BASE + "/summary", json={"values": [IP, 5]}).status_code == 422
    full = [f"203.0.{n // 250}.{n % 250 + 1}" for n in range(200)]
    assert ws.post(BASE + "/summary", json={"values": full}).status_code == 200
    assert ws.post(BASE + "/summary", json={"values": full + ["198.51.100.7"]}).status_code == 400


def test_listing_one_ioc_newest_first(ws, ioc_db):
    for n in range(4):
        add(ws, note=f"n{n}")
        ioc_db.advance(60)
    page = ws.get(BASE, params={"value": IP}).json()
    assert page["count"] == 4 and page["value"] == IP
    assert [r["note"] for r in page["sightings"]] == ["n3", "n2", "n1", "n0"]
    assert [r["note"] for r in ws.get(BASE, params={"value": IP, "limit": 2}).json()["sightings"]] == ["n3", "n2"]


def test_listing_returns_up_to_fifty_rows_by_default(ws, ioc_db):
    for n in range(12):
        add(ws, note=f"n{n}")
        ioc_db.advance(60)
    page = ws.get(BASE, params={"value": IP}).json()
    assert page["count"] == 12 and len(page["sightings"]) == 12


@pytest.mark.parametrize("params, status", [
    ({}, 422), ({"value": "nope"}, 400), ({"value": IP, "limit": 0}, 422), ({"value": IP, "limit": 201}, 422),
    ({"value": IP, "limit": "x"}, 422), ({"value": IP, "limit": 200}, 200),
])
def test_listing_validates_its_parameters(ws, params, status):
    assert ws.get(BASE, params=params).status_code == status


# ── Xóa ─────────────────────────────────────────────────────────────────────────────────────────────────────

def test_deleting_returns_the_fresh_summary(ws, ioc_db):
    keep = add(ws, note="giữ").json()["sighting"]
    ioc_db.advance(120)
    drop = add(ws, note="bỏ").json()["sighting"]
    resp = ws.delete(f"{BASE}/{drop['id']}")
    assert resp.status_code == 200 and resp.json()["deleted"] is True
    assert resp.json()["summary"]["count"] == 1 and resp.json()["summary"]["recent"][0]["id"] == keep["id"]


def test_deleting_something_that_is_gone_or_not_a_number(ws):
    sighting = add(ws).json()["sighting"]
    assert ws.delete(f"{BASE}/{sighting['id']}").status_code == 200
    assert ws.delete(f"{BASE}/{sighting['id']}").status_code == 404
    assert ws.delete(BASE + "/999999").status_code == 404
    assert ws.delete(BASE + "/abc").status_code == 422


# ── Phân quyền ở server mode ────────────────────────────────────────────────────────────────────────────────

def test_server_mode_requires_a_login(client, team):
    assert client.post(BASE, json={"value": IP}).status_code == 401
    assert client.post(BASE + "/summary", json={"values": [IP]}).status_code == 401
    assert client.get(BASE, params={"value": IP}).status_code == 401
    assert client.delete(BASE + "/1").status_code == 401


def test_a_viewer_can_read_but_not_write(client, team):
    alice = add(client, note="x", headers=team["alice"]).json()["sighting"]
    assert client.post(BASE + "/summary", json={"values": [IP]}, headers=team["vera"]).json()["summaries"][IP]["count"] == 1
    assert client.get(BASE, params={"value": IP}, headers=team["vera"]).status_code == 200
    assert add(client, headers=team["vera"]).status_code == 403
    assert client.delete(f"{BASE}/{alice['id']}", headers=team["vera"]).status_code == 403


def test_every_answer_marks_the_callers_own_records(client, team):
    mine = add(client, note="của alice", headers=team["alice"]).json()["sighting"]
    add(client, note="của bob", headers=team["bob"])
    extra = add(client, note="alice thêm", headers=team["alice"]).json()["sighting"]

    def flags(rows):
        return {r["note"]: r["mine"] for r in rows}

    expected = {"của alice": True, "của bob": False, "alice thêm": True}
    summary = client.post(BASE + "/summary", json={"values": [IP]}, headers=team["alice"]).json()["summaries"][IP]
    assert flags(summary["recent"]) == expected
    assert flags(client.get(BASE, params={"value": IP}, headers=team["alice"]).json()["sightings"]) == expected
    assert flags(add(client, note="của alice", headers=team["alice"]).json()["summary"]["recent"]) == expected   # bấm đúp
    deleted = client.delete(f"{BASE}/{extra['id']}", headers=team["alice"]).json()
    assert flags(deleted["summary"]["recent"]) == {"của alice": True, "của bob": False}
    other = client.post(BASE + "/summary", json={"values": [IP]}, headers=team["bob"]).json()["summaries"][IP]
    assert flags(other["recent"]) == {"của alice": False, "của bob": True}
    assert mine["id"] != extra["id"]


def test_a_demoted_author_cannot_delete_their_own_old_record(client, team):
    import ioc_store
    old, _ = ioc_store.record(IP, "v1", "vera", "từ lúc vera còn là analyst")    # vera đã bị hạ xuống viewer
    resp = client.delete(f"{BASE}/{old['id']}", headers=team["vera"])
    assert resp.status_code == 403 and resp.json()["detail"] == "Không đủ quyền hạn."
    assert client.get(BASE, params={"value": IP}, headers=team["root"]).json()["count"] == 1


def test_the_sighting_is_attributed_to_the_token_holder(client, team):
    body = add(client, note="x", headers=team["alice"]).json()
    assert body["sighting"]["username"] == "alice" and body["sighting"]["mine"] is True
    seen_by_bob = client.post(BASE + "/summary", json={"values": [IP]}, headers=team["bob"]).json()["summaries"][IP]
    assert seen_by_bob["recent"][0]["username"] == "alice" and seen_by_bob["recent"][0]["mine"] is False
    assert "user_id" not in json.dumps(seen_by_bob)


def test_only_the_author_or_an_admin_can_delete(client, team):
    alice = add(client, note="của alice", headers=team["alice"]).json()["sighting"]
    resp = client.delete(f"{BASE}/{alice['id']}", headers=team["bob"])
    assert resp.status_code == 403 and "quản trị" in resp.json()["detail"]
    assert client.get(BASE, params={"value": IP}, headers=team["bob"]).json()["count"] == 1
    assert client.delete(f"{BASE}/{alice['id']}", headers=team["alice"]).status_code == 200

    bob = add(client, note="của bob", headers=team["bob"]).json()["sighting"]
    assert client.delete(f"{BASE}/{bob['id']}", headers=team["root"]).status_code == 200
    assert client.get(BASE, params={"value": IP}, headers=team["root"]).json()["count"] == 0


# ── Xuất STIX ───────────────────────────────────────────────────────────────────────────────────────────────

def _objects(resp, kind):
    return [o for o in json.loads(resp.content)["objects"] if o["type"] == kind]


def test_stix_export_has_no_sightings_unless_asked(ws, ioc_db):
    pytest.importorskip("stix2")
    add(ws, note="nội bộ: WS-042")
    plain = ws.post("/api/export/stix", json={"indicators": [IP]})
    assert plain.status_code == 200 and _objects(plain, "sighting") == []
    assert "WS-042" not in plain.text


def test_stix_export_can_include_sightings_without_notes_or_people(ws, ioc_db):
    pytest.importorskip("stix2")
    add(ws, note="nội bộ: WS-042")
    ioc_db.advance(3600)
    add(ws, note="lần hai")
    resp = ws.post("/api/export/stix", json={"indicators": [IP, "198.51.100.7"], "include_sightings": True, "tlp": "amber"})
    assert resp.status_code == 200
    [sighting] = _objects(resp, "sighting")
    by_name = {i["name"]: i for i in _objects(resp, "indicator")}
    assert sighting["sighting_of_ref"] == by_name[IP]["id"] and sighting["count"] == 2 and sighting["summary"] is True
    assert sighting["first_seen"].startswith("2027-01-15T08:00:00") and sighting["last_seen"].startswith("2027-01-15T09:00:00")
    assert sighting["object_marking_refs"] == by_name[IP]["object_marking_refs"]
    assert "WS-042" not in resp.text and "local_analyst" not in resp.text


def test_include_sightings_must_be_a_boolean(ws):
    pytest.importorskip("stix2")
    assert ws.post("/api/export/stix", json={"indicators": [IP], "include_sightings": "maybe"}).status_code == 422


def test_case_export_takes_the_same_option(ws, ioc_db, monkeypatch):
    pytest.importorskip("stix2")
    import main
    add(ws, note="x")
    monkeypatch.setattr(main.ai_case_mod, "get_case",
                        lambda case_id: {"title": "Case 7", "summary": f"C2 tại {IP}", "steps": []})
    assert _objects(ws.get("/api/ai/case/c7/export/stix"), "sighting") == []
    resp = ws.get("/api/ai/case/c7/export/stix", params={"include_sightings": "true"})
    assert resp.status_code == 200 and len(_objects(resp, "sighting")) == 1
