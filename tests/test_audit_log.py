"""Nhật ký kiểm toán (server mode): ai làm gì, từ đâu, khi nào, kết quả ra sao, mà không ghi bí mật.

- Ghi: đăng nhập (thành công, thất bại, bị chặn), mọi thay đổi trừ tra cứu chỉ-đọc, mọi 401/403/429, vài lần đọc nhạy cảm.
- Không ghi: nội dung yêu cầu, chuỗi truy vấn, tra cứu IOC; tên lạ ở lần đăng nhập thất bại chỉ lưu mã HMAC.
- Ghi nhật ký hỏng không làm hỏng yêu cầu; dung lượng bị chặn theo số dòng và số ngày.
"""
import asyncio
import re
import sqlite3

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

import audit_log  # noqa: E402
import auth_service as auth  # noqa: E402
import login_throttle  # noqa: E402

PASSWORD = "correct horse battery"
AUDIT_ENV = ("METIS_AUDIT", "METIS_AUDIT_MAX_ROWS", "METIS_AUDIT_RETENTION_DAYS", "METIS_SERVER_MODE", "METIS_ADMIN_PASSWORD")


class FakeClock:
    def __init__(self, start=1_800_000_000.0):
        self.now = float(start)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture
def audit_db(tmp_path, monkeypatch):
    """Nhật ký tạm cùng đồng hồ giả, bật server mode: không chạm vào backend/data."""
    for name in AUDIT_ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("METIS_SERVER_MODE", "1")
    monkeypatch.setattr(audit_log, "DB_PATH", str(tmp_path / "audit.db"))
    monkeypatch.setattr(audit_log, "_ready_for", None)
    monkeypatch.setattr(audit_log, "_since_prune", 0)
    clock = FakeClock()
    monkeypatch.setattr(audit_log, "_clock", clock)
    return clock


def events(**filters):
    return audit_log.list_events(limit=500, **filters)["items"]


def everything_stored():
    """Mọi giá trị đang nằm trong DB nhật ký, gộp thành một chuỗi: để chắc một bí mật không nằm ở bất kỳ cột nào."""
    with sqlite3.connect(audit_log.DB_PATH) as conn:
        return "\n".join("|".join(str(v) for v in row) for row in conn.execute("SELECT * FROM audit_events"))


# ── Cái gì được ghi ──────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("method,path,status,expected", [
    ("POST", "/api/admin/users", 200, "change"),
    ("PATCH", "/api/admin/users/abc", 200, "change"),
    ("DELETE", "/api/admin/users/abc", 200, "change"),
    ("PUT", "/api/user/api-keys/virustotal", 200, "change"),
    ("POST", "/api/ai/settings", 200, "change"),
    ("POST", "/api/ransomware-monitor/watchlist/add", 200, "change"),
    ("POST", "/api/x-monitor/accounts/delete", 200, "change"),
    ("POST", "/api/ioc/sightings", 200, "change"),
    ("POST", "/api/brand-new-route-nobody-classified", 200, "change"),    # mặc định là ghi: thừa còn hơn bỏ sót
    ("GET", "/api/admin/users", 200, "read"),
    ("GET", "/api/admin/audit", 200, "read"),
    ("GET", "/api/user/api-keys/bulk-decrypt", 200, "read"),
    ("POST", "/api/query/ip", 200, None),
    ("POST", "/api/shodan-lazy", 200, None),
    ("POST", "/api/ransomware-monitor/victims", 200, None),
    ("POST", "/api/ioc/sightings/summary", 200, None),
    ("POST", "/api/ioc/triage", 200, None),
    ("POST", "/api/warninglist/check", 200, None),
    ("GET", "/api/feeds/status", 200, None),
    ("GET", "/api/user/api-keys", 200, None),
    ("OPTIONS", "/api/admin/users", 200, None),
    ("GET", "/index.html", 200, None),
    ("POST", "/not-the-api", 200, None),
    # Bị từ chối thì ghi bất kể loại yêu cầu: dò quyền hạn, đoán mật khẩu.
    ("GET", "/api/feeds/status", 401, "denied"),
    ("POST", "/api/query/ip", 403, "denied"),
    ("POST", "/api/auth/login", 429, "denied"),
    ("DELETE", "/api/admin/users/abc", 403, "denied"),
])
def test_what_is_recorded(method, path, status, expected):
    assert audit_log.classify(method, path, status) == expected


def test_template_path_groups_ids_into_one_action_name():
    t = audit_log.template_path
    assert t("/api/admin/users/6f1c2d9a-1b2c-4d3e-8f90-a1b2c3d4e5f6") == "/api/admin/users/{id}"
    assert t("/api/ioc/sightings/42") == "/api/ioc/sightings/{id}"
    assert t("/api/taxii/servers/0123456789abcdef0123") == "/api/taxii/servers/{id}"
    assert t("/api/user/api-keys/virustotal") == "/api/user/api-keys/virustotal"
    assert t("/api/admin/users") == "/api/admin/users"


# ── Ghi, đọc, lọc, dung lượng ───────────────────────────────────────────────────────────────────────────────

def test_records_come_back_newest_first_with_every_field(audit_db):
    audit_log.record("POST /api/admin/users", "change", method="POST", path="/api/admin/users", status=200,
                     user={"id": "u-1", "username": "root", "role": "admin"}, ip="10.1.2.3", detail={"username": "newbie", "role": "viewer"})
    audit_db.advance(5)
    audit_log.record("auth.login.failure", "auth", method="POST", path="/api/auth/login", status=401, username="alice", ip="10.1.2.4")
    first, second = events()
    assert first["action"] == "auth.login.failure" and second["action"] == "POST /api/admin/users"
    assert second == {**second, "category": "change", "method": "POST", "path": "/api/admin/users", "status": 200, "user_id": "u-1",
                      "username": "root", "role": "admin", "ip": "10.1.2.3", "detail": {"username": "newbie", "role": "viewer"}}
    assert second["ts"] == pytest.approx(1_800_000_000.0) and first["ts"] == pytest.approx(1_800_000_005.0)
    assert first["detail"] is None and first["username"] == "alice"


def test_filters_and_paging(audit_db):
    for i in range(6):
        audit_log.record("POST /api/admin/users", "change", status=200, user={"id": "a", "username": "root", "role": "admin"}, ip="10.0.0.1")
        audit_db.advance(10)
    audit_log.record("auth.login.failure", "auth", status=401, username="Alice", ip="10.0.0.2")
    audit_db.advance(10)
    audit_log.record("GET /api/feeds/status", "denied", status=403, user={"id": "v", "username": "vera", "role": "viewer"}, ip="10.0.0.3")
    assert len(events()) == 8
    assert [e["username"] for e in events(username="ali")] == ["Alice"]                       # tiền tố, không phân biệt hoa thường
    assert [e["action"] for e in events(action="auth.")] == ["auth.login.failure"]
    assert len(events(category="change")) == 6 and len(events(status=403)) == 1 and len(events(ip="10.0.0.2")) == 1
    assert len(events(since=1_800_000_030.0, until=1_800_000_050.0)) == 3
    page = audit_log.list_events(limit=3, offset=2)
    assert page["total"] == 8 and len(page["items"]) == 3 and page["items"][0]["id"] == events()[2]["id"]
    assert audit_log.list_events(limit=10_000)["limit"] == audit_log.LIST_LIMIT_MAX


def test_percent_and_underscore_in_a_filter_are_literal(audit_db):
    audit_log.record("POST /api/a", "change", status=200, username="x")
    audit_log.record("POST /api/b", "change", status=200, username="x")
    assert events(action="%") == [] and events(action="POST /api/_") == [] and events(username="%") == []


def test_control_characters_and_long_values_cannot_forge_or_bloat_rows(audit_db):
    audit_log.record("auth.login.failure\n2030-01-01 FAKE ADMIN LOGIN", "auth", path="/api/auth/login\r\n" + "x" * 5000, status=401,
                     username="eve\x1b[31m" + "y" * 5000, ip="1.2.3.4\nforged", detail="d" * 5000)
    (row,) = events()
    for field in ("action", "path", "username", "ip"):
        assert "\n" not in row[field] and "\r" not in row[field] and "\x1b" not in row[field], field
    assert len(row["path"]) <= 300 and len(row["username"]) <= 128 and len(row["action"]) <= 120 and len(row["detail"]) <= 1000


def test_the_oldest_rows_go_first_when_over_the_row_limit(audit_db, monkeypatch):
    monkeypatch.setattr(audit_log, "_MIN_ROWS", 5)
    monkeypatch.setattr(audit_log, "PRUNE_EVERY", 4)
    monkeypatch.setenv("METIS_AUDIT_MAX_ROWS", "10")
    for i in range(40):
        audit_log.record(f"event-{i}", "change", status=200)
        audit_db.advance(1)
    kept = [e["action"] for e in events()]
    assert 10 <= len(kept) <= 14, kept
    assert kept[0] == "event-39", "bản ghi mới nhất phải còn"
    assert "event-0" not in kept and "event-10" not in kept


def test_rows_older_than_the_retention_period_are_deleted(audit_db, monkeypatch):
    monkeypatch.setattr(audit_log, "PRUNE_EVERY", 1)
    monkeypatch.setenv("METIS_AUDIT_RETENTION_DAYS", "30")
    audit_log.record("old", "change", status=200)
    audit_db.advance(31 * 86400)
    audit_log.record("new", "change", status=200)
    assert [e["action"] for e in events()] == ["new"]


def test_zero_retention_days_keeps_rows_for_ever(audit_db, monkeypatch):
    monkeypatch.setattr(audit_log, "PRUNE_EVERY", 1)
    monkeypatch.setenv("METIS_AUDIT_RETENTION_DAYS", "0")
    audit_log.record("old", "change", status=200)
    audit_db.advance(5000 * 86400)
    audit_log.record("new", "change", status=200)
    assert [e["action"] for e in events()] == ["new", "old"]


def test_a_broken_log_never_breaks_the_request(audit_db, monkeypatch):
    def boom():
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(audit_log, "connect", boom)
    assert audit_log.record("anything", "change", status=200) is None      # không ném lỗi


def test_the_fingerprint_of_an_unknown_name_is_stable_short_and_hides_the_name():
    first = audit_log.name_fingerprint("Hunter2-oops")
    assert first == audit_log.name_fingerprint("  hunter2-OOPS ")
    assert re.fullmatch(r"[0-9a-f]{12}", first)
    assert first != audit_log.name_fingerprint("hunter3-oops")
    assert "hunter" not in first.lower()


# ── Middleware ASGI ──────────────────────────────────────────────────────────────────────────────────────────

def run_asgi(app, method="POST", path="/api/x", state=None, client=("203.0.113.9", 5555)):
    scope = {"type": "http", "method": method, "path": path, "client": client, "state": state if state is not None else {}}
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    async def go():
        await audit_log.AuditMiddleware(app)(scope, receive, send)

    asyncio.run(go())
    return sent


def responder(status):
    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": status, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})
    return app


def test_middleware_records_status_user_and_ip_and_passes_the_response_through(audit_db):
    state = {"metis_user": {"id": "u-9", "username": "alice", "role": "analyst"}}
    sent = run_asgi(responder(200), "DELETE", "/api/ioc/sightings/17", state)
    assert [m["type"] for m in sent] == ["http.response.start", "http.response.body"] and sent[0]["status"] == 200
    (row,) = events()
    assert (row["action"], row["status"], row["username"], row["role"], row["ip"], row["category"]) == \
        ("DELETE /api/ioc/sightings/{id}", 200, "alice", "analyst", "203.0.113.9", "change")
    assert row["path"] == "/api/ioc/sightings/17"


def test_middleware_ignores_lookups_non_api_paths_and_workstation_mode(audit_db, monkeypatch):
    run_asgi(responder(200), "POST", "/api/query/ip")
    run_asgi(responder(200), "POST", "/other")
    monkeypatch.delenv("METIS_SERVER_MODE")
    run_asgi(responder(200), "POST", "/api/admin/users")
    assert events() == []
    monkeypatch.setenv("METIS_SERVER_MODE", "1")
    monkeypatch.setenv("METIS_AUDIT", "0")
    run_asgi(responder(200), "POST", "/api/admin/users")
    assert events() == []


def test_middleware_records_a_crash_as_500_and_still_raises(audit_db):
    async def crashing(scope, receive, send):
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        run_asgi(crashing, "POST", "/api/admin/users")
    (row,) = events()
    assert row["status"] == 500 and row["action"] == "POST /api/admin/users"


def test_a_note_from_the_route_names_the_action_and_the_user(audit_db):
    state = {"audit_note": {"action": "auth.login.failure", "username": "bob", "detail": {"reason": "bad_credentials"}}}
    run_asgi(responder(401), "POST", "/api/auth/login", state)
    (row,) = events()
    assert (row["action"], row["category"], row["username"], row["status"], row["detail"]) == \
        ("auth.login.failure", "denied", "bob", 401, {"reason": "bad_credentials"})
    run_asgi(responder(200), "POST", "/api/auth/login", {"audit_note": {"action": "auth.login.success", "user": {"id": "u1", "username": "bob", "role": "viewer"}}})
    assert events()[0]["category"] == "auth" and events()[0]["role"] == "viewer"


# ── Qua API thật: đăng nhập, quản trị, từ chối, đọc nhật ký ─────────────────────────────────────────────────

class Team:
    """Ba tài khoản thật trong DB tạm (admin root, analyst alice, viewer vera) đăng nhập qua /api/auth/login."""

    def __init__(self, client, ids):
        self.client = client
        self.ids = ids
        self._tokens = {}

    def login(self, name, password=PASSWORD):
        return self.client.post("/api/auth/login", json={"username": name, "password": password})

    def headers(self, name):
        if name not in self._tokens:
            self._tokens[name] = self.login(name).json()["token"]
        return {"Authorization": f"Bearer {self._tokens[name]}"}


def forget_events():
    audit_log._ensure_ready()
    with sqlite3.connect(audit_log.DB_PATH) as conn:
        conn.execute("DELETE FROM audit_events")


@pytest.fixture
def team(client, audit_db, tmp_path, monkeypatch):
    monkeypatch.setattr(auth, "USERS_DB_PATH", str(tmp_path / "users.db"))
    monkeypatch.delenv("METIS_SERVER_MODE")                  # tạo DB người dùng ở chế độ máy trạm: không sinh quản trị viên mặc định
    auth.init_users_db()
    ids = {name: auth.create_user(name, PASSWORD, role)["id"] for name, role in (("root", "admin"), ("alice", "analyst"), ("vera", "viewer"))}
    monkeypatch.setenv("METIS_SERVER_MODE", "1")
    login_throttle.get_throttle().clear()
    members = Team(client, ids)
    for name in ids:
        members.headers(name)
    forget_events()
    yield members
    login_throttle.get_throttle().clear()


def test_a_successful_login_is_recorded(team):
    assert team.login("alice").status_code == 200
    (row,) = events(category="auth")
    assert (row["action"], row["status"], row["username"], row["role"], row["ip"], row["method"], row["path"]) == \
        ("auth.login.success", 200, "alice", "analyst", "testclient", "POST", "/api/auth/login")
    assert row["user_id"] == team.ids["alice"]


def test_a_failed_login_for_a_real_account_names_it_but_never_stores_the_password(team):
    assert team.login("alice", "wrong-password-xx").status_code == 401
    (row,) = events()
    assert (row["action"], row["category"], row["status"], row["username"], row["detail"]) == \
        ("auth.login.failure", "denied", 401, "alice", {"reason": "bad_credentials"})
    assert "wrong-password-xx" not in everything_stored()


def test_a_failed_login_for_an_unknown_name_stores_only_a_fingerprint(team):
    """Người dùng hay gõ nhầm mật khẩu vào ô tên đăng nhập: tên lạ không được nằm trong nhật ký, chỉ một mã để nhận ra lần thử lặp lại."""
    for _ in range(2):
        assert team.login("hunter2-typed-as-name", "x").status_code == 401
    first, second = events()
    assert first["username"] == "" and first["action"] == "auth.login.failure"
    fingerprint = first["detail"]["name_fp"]
    assert re.fullmatch(r"[0-9a-f]{12}", fingerprint) and second["detail"]["name_fp"] == fingerprint
    assert "hunter2-typed-as-name" not in everything_stored()


def test_a_throttled_login_is_recorded_as_such(team):
    for _ in range(5):
        assert team.login("alice", "wrong-password-xx").status_code == 401
    assert team.login("alice", PASSWORD).status_code == 429
    row = events()[0]
    assert (row["action"], row["category"], row["status"], row["username"]) == ("auth.login.throttled", "denied", 429, "alice")


def test_user_administration_is_recorded_without_passwords(team, client):
    created = client.post("/api/admin/users", json={"username": "newbie", "password": "S3cret-initial-pw", "role": "viewer"},
                          headers=team.headers("root"))
    assert created.status_code == 200
    new_id = created.json()["user"]["id"]
    assert client.patch(f"/api/admin/users/{new_id}", json={"role": "analyst", "new_password": "Brand-new-secret-1"},
                        headers=team.headers("root")).status_code == 200
    assert client.delete(f"/api/admin/users/{new_id}", headers=team.headers("root")).status_code == 200
    delete, patch, create = events(category="change")
    assert (create["action"], create["username"], create["role"], create["status"]) == ("POST /api/admin/users", "root", "admin", 200)
    assert create["detail"] == {"role": "viewer", "username": "newbie"}
    assert (patch["action"], patch["detail"]) == ("PATCH /api/admin/users/{id}", {"password_reset": True, "role": "analyst", "target": new_id})
    assert (delete["action"], delete["detail"]) == ("DELETE /api/admin/users/{id}", {"target": new_id})
    stored = everything_stored()
    assert "S3cret-initial-pw" not in stored and "Brand-new-secret-1" not in stored


def test_a_denied_request_names_the_caller_and_an_anonymous_one_has_no_name(team, client):
    assert client.get("/api/admin/users", headers=team.headers("vera")).status_code == 403
    assert client.get("/api/admin/users").status_code == 401
    assert client.get("/api/admin/users", headers={"Authorization": "Bearer garbage"}).status_code == 401
    anonymous_garbage, anonymous, viewer = events()
    assert (viewer["category"], viewer["status"], viewer["username"], viewer["role"], viewer["ip"]) == ("denied", 403, "vera", "viewer", "testclient")
    for row in (anonymous, anonymous_garbage):
        assert (row["category"], row["status"], row["username"], row["role"]) == ("denied", 401, "", "")


def test_secrets_in_the_query_string_and_body_never_reach_the_log(team, client):
    resp = client.post("/api/auth/change-password?token=SECRETQUERYVALUE", json={"old_password": PASSWORD, "new_password": "Totally-new-pw-77"},
                       headers=team.headers("alice"))
    assert resp.status_code == 200
    (row,) = events()
    assert (row["action"], row["category"], row["username"], row["path"]) == ("auth.password.change", "auth", "alice", "/api/auth/change-password")
    stored = everything_stored()
    assert "SECRETQUERYVALUE" not in stored and "Totally-new-pw-77" not in stored and PASSWORD not in stored


def test_lookups_are_not_recorded_but_recorded_writes_are(team, client, ioc_db):
    lookup = client.post("/api/warninglist/check", json={"values": ["8.8.8.8"]}, headers=team.headers("alice"))
    assert lookup.status_code == 200 and events() == []
    write = client.post("/api/ioc/sightings", json={"value": "8.8.8.8", "note": "thấy trong proxy"}, headers=team.headers("alice"))
    assert write.status_code == 201
    (row,) = events()
    assert (row["action"], row["username"], row["category"], row["status"]) == ("POST /api/ioc/sightings", "alice", "change", 201)
    assert "thấy trong proxy" not in everything_stored()


def test_only_an_admin_can_read_the_log_and_reading_it_is_itself_recorded(team, client):
    client.get("/api/admin/users", headers=team.headers("vera"))                      # tạo một sự kiện bị từ chối để có gì đó mà đọc
    assert client.get("/api/admin/audit", headers=team.headers("alice")).status_code == 403
    assert client.get("/api/admin/audit", headers=team.headers("vera")).status_code == 403
    assert client.get("/api/admin/audit").status_code == 401
    body = client.get("/api/admin/audit", headers=team.headers("root")).json()
    assert body["total"] == 4, "bốn lần bị từ chối ở trên; lần đọc của chính nó chỉ được ghi sau khi đã trả lời"
    assert (body["items"][0]["status"], body["items"][0]["username"]) == (401, "")
    assert {"max_rows", "days"} <= set(body["retention"])
    reads = [e for e in events(category="read") if e["action"] == "GET /api/admin/audit"]
    assert reads and reads[0]["username"] == "root"


def test_the_audit_route_filters_and_pages(team, client):
    for _ in range(3):
        client.get("/api/admin/users", headers=team.headers("vera"))
    client.get("/api/admin/users")
    got = client.get("/api/admin/audit", params={"category": "denied", "username": "ver", "limit": 2}, headers=team.headers("root")).json()
    assert got["total"] == 3 and len(got["items"]) == 2 and all(i["username"] == "vera" for i in got["items"])
    page2 = client.get("/api/admin/audit", params={"category": "denied", "username": "ver", "limit": 2, "offset": 2}, headers=team.headers("root")).json()
    assert len(page2["items"]) == 1
    assert client.get("/api/admin/audit", params={"status": 401}, headers=team.headers("root")).json()["total"] == 1


def test_nothing_is_written_on_a_workstation_or_when_switched_off(team, client, monkeypatch):
    monkeypatch.setenv("METIS_AUDIT", "0")
    client.get("/api/admin/users", headers=team.headers("vera"))
    assert events() == []
    monkeypatch.delenv("METIS_AUDIT")
    monkeypatch.delenv("METIS_SERVER_MODE")
    client.delete("/api/admin/users/nobody-metis-test")
    assert events() == []


# ── Kiểm kê route thật: không có route nhạy cảm nào lọt khỏi nhật ký ────────────────────────────────────────

def all_routes():
    """(phương thức, đường dẫn đầy đủ) của mọi route; chịu được router được include (FastAPI mới không làm phẳng chúng)."""
    from fastapi.routing import APIRoute
    import main
    found = set()
    for route in main.app.routes:
        if isinstance(route, APIRoute):
            for method in route.methods or ():
                found.add((method, route.path))
            continue
        inner = getattr(getattr(route, "original_router", None), "routes", None) or []
        prefix = getattr(getattr(route, "include_context", None), "prefix", "") or ""
        for sub in inner:
            if isinstance(sub, APIRoute):
                for method in sub.methods or ():
                    found.add((method, prefix + sub.path))
    return {(m, p) for m, p in found if m not in ("HEAD", "OPTIONS")}


def concrete(path):
    return re.sub(r"\{[^}]+\}", "abc123", path)


MUST_BE_AUDITED = [
    ("POST", "/api/auth/login"), ("POST", "/api/auth/logout"), ("POST", "/api/auth/change-password"),
    ("POST", "/api/admin/users"), ("PATCH", "/api/admin/users/{user_id}"), ("DELETE", "/api/admin/users/{user_id}"),
    ("POST", "/api/admin/users/{user_id}/revoke-sessions"), ("GET", "/api/admin/users"), ("GET", "/api/admin/audit"),
    ("PUT", "/api/user/api-keys/{provider}"), ("DELETE", "/api/user/api-keys/{provider}"), ("GET", "/api/user/api-keys/bulk-decrypt"),
    ("POST", "/api/ai/settings"), ("POST", "/api/software-watch/settings"), ("POST", "/api/taxii/servers"),
    ("DELETE", "/api/taxii/servers/{server_id}"), ("POST", "/api/cti/sources"), ("POST", "/api/feeds/toggle"),
    ("POST", "/api/export/stix"), ("POST", "/api/export/hunt"), ("POST", "/api/ioc/sightings"), ("POST", "/api/misp-galaxy/refresh"),
    ("POST", "/api/ransomware-monitor/watchlist/add"), ("POST", "/api/x-monitor/accounts"),
]


@pytest.mark.parametrize("method,path", MUST_BE_AUDITED, ids=[f"{m} {p}" for m, p in MUST_BE_AUDITED])
def test_sensitive_routes_exist_and_are_audited(client, method, path):
    assert (method, path) in all_routes(), "route đã đổi tên hoặc bị xóa: cập nhật danh sách này"
    assert audit_log.classify(method, concrete(path), 200) is not None


def test_no_lookup_rule_is_stale(client):
    routes = all_routes()
    for prefix, _audited in audit_log.LOOKUP_RULES:
        assert any(path.startswith(prefix) for _m, path in routes), f"quy tắc {prefix!r} không khớp route nào: xóa hoặc sửa"


def test_a_route_that_changes_state_is_never_filed_under_lookups(client):
    write_words = {"settings", "delete", "add", "toggle", "sources", "servers", "users", "api-keys", "revoke-sessions", "import", "upload",
                   "create", "save", "remove", "update", "accounts", "refresh", "sync", "poll", "rename", "edit"}
    skipped = []
    for method, path in sorted(all_routes()):
        if method == "GET" or not path.startswith("/api/"):
            continue
        segments = set(path.strip("/").split("/"))
        if segments & write_words and audit_log.classify(method, concrete(path), 200) is None:
            skipped.append(f"{method} {path}")
    assert not skipped, "route đổi trạng thái đang bị coi là tra cứu chỉ-đọc (không được ghi): " + ", ".join(skipped)


def test_every_skipped_route_is_a_reviewed_lookup(client):
    """Danh sách các POST không được ghi phải nhỏ và đã duyệt: thêm route mới không tự động lọt vào đây."""
    skipped = sorted(p for m, p in all_routes() if m == "POST" and audit_log.classify(m, concrete(p), 200) is None)
    assert skipped, "không có tra cứu nào được bỏ qua?"
    assert all(p.startswith(tuple(prefix for prefix, audited in audit_log.LOOKUP_RULES if not audited)) for p in skipped)
