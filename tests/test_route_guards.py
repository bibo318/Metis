"""Mọi route phải yêu cầu đăng nhập ở server mode, trừ vài route công khai có chủ đích.

Dùng app FastAPI thật (tự bỏ qua nếu chưa cài fastapi/httpx).
"""
import json
import os
import subprocess
import sys

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

BACKEND = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend")

# Công khai có chủ đích: trang chủ, đăng nhập, và hai route chẩn đoán lúc khởi động.
PUBLIC = {
    ("GET", "/"),
    ("POST", "/api/auth/login"),
    ("GET", "/api/meta/startup-status"),
    ("GET", "/api/meta/startup-progress"),
}


def _dependency_calls(dependant):
    for dep in dependant.dependencies:
        yield dep.call
        yield from _dependency_calls(dep)


def _is_guard(call):
    name = getattr(call, "__qualname__", "")
    # require_role(...) cho người dùng; require_agent cho /api/agent (token riêng của agent)
    return name.startswith("require_role.") or name == "require_agent"


def _routes_with_extra_deps(app):
    """(APIRoute, dependency do include_router thêm vào). Chịu được cả FastAPI cũ lẫn mới."""
    from fastapi.routing import APIRoute
    for route in app.routes:
        if isinstance(route, APIRoute):
            yield route, []
            continue
        inner = getattr(getattr(route, "original_router", None), "routes", None) or []
        ctx = getattr(route, "include_context", None)
        extra = [getattr(d, "dependency", None) for d in getattr(ctx, "dependencies", None) or []]
        for sub in inner:
            if isinstance(sub, APIRoute):
                yield sub, extra


def test_every_route_is_guarded_except_the_public_ones(client):
    import main
    unguarded = []
    for route, extra in _routes_with_extra_deps(main.app):
        if any(_is_guard(c) for c in list(_dependency_calls(route.dependant)) + extra):
            continue
        for method in sorted((route.methods or set()) - {"HEAD", "OPTIONS"}):
            if (method, route.path) not in PUBLIC:
                unguarded.append(f"{method} {route.path}")
    assert not unguarded, "Route thiếu require_role(): " + ", ".join(sorted(unguarded))


def test_the_public_allowlist_has_no_stale_entries(client):
    import main
    seen = {(m, r.path) for r, _ in _routes_with_extra_deps(main.app) for m in (r.methods or set())}
    assert PUBLIC <= seen


@pytest.fixture()
def server_mode(monkeypatch):
    monkeypatch.setenv("METIS_SERVER_MODE", "1")


def _as(monkeypatch, role):
    import main
    monkeypatch.setattr(main.auth_mod, "verify_session_token",
                        lambda token: {"id": "u1", "username": "tester", "role": role} if token == "good" else None)
    return {"Authorization": "Bearer good"}


LOCKED_SAMPLE = [
    ("GET", "/api/meta/sources"),
    ("GET", "/api/orkl/sources"),
    ("GET", "/api/poc/stats"),
    ("POST", "/api/shodan-lazy"),
    ("POST", "/api/triage-report"),
    ("POST", "/api/misp-galaxy/refresh"),
    ("POST", "/api/tg/mtproto/search-global"),
    ("POST", "/api/tg/mtproto/join-channel"),
    ("GET", "/api/cve/signals/CVE-2024-3400"),
]


@pytest.mark.parametrize("method, path", LOCKED_SAMPLE)
def test_locked_routes_reject_anonymous_callers(client, server_mode, method, path):
    resp = client.request(method, path, json={} if method == "POST" else None)
    assert resp.status_code == 401, (method, path, resp.status_code, resp.text[:200])


@pytest.mark.parametrize("method, path", [
    ("POST", "/api/misp-galaxy/refresh"),
    ("POST", "/api/tg/mtproto/search-global"),
    ("POST", "/api/tg/mtproto/join-channel"),
])
def test_analyst_only_routes_reject_viewers(client, server_mode, monkeypatch, method, path):
    resp = client.request(method, path, json={}, headers=_as(monkeypatch, "viewer"))
    assert resp.status_code == 403, (method, path, resp.status_code, resp.text[:200])


def test_a_viewer_can_still_read_metadata(client, server_mode, monkeypatch):
    resp = client.get("/api/meta/sources", headers=_as(monkeypatch, "viewer"))
    assert resp.status_code == 200 and resp.json()


def test_session_401_carries_a_bearer_challenge_but_a_missing_role_is_a_plain_403(client, server_mode, monkeypatch):
    """Giao diện dựa vào thử thách Bearer để phân biệt phiên hết hạn/bị thu hồi với 401 của nhà cung cấp (khóa VirusTotal sai...)."""
    for headers in (None, {"Authorization": "Bearer nope"}):
        resp = client.get("/api/meta/sources", headers=headers)
        assert resp.status_code == 401, headers
        assert resp.headers.get("www-authenticate", "").lower() == "bearer", headers
    forbidden = client.post("/api/misp-galaxy/refresh", json={}, headers=_as(monkeypatch, "viewer"))
    assert forbidden.status_code == 403
    assert "www-authenticate" not in forbidden.headers, "thiếu quyền không phải phiên hết hạn: không được bắt đăng nhập lại"


def test_only_the_session_check_sends_the_bearer_challenge():
    """401 do khóa nhà cung cấp (VirusTotal từ chối key, tải mẫu Triage...) tuyệt đối không mang dấu này, nếu không giao diện sẽ đăng xuất người dùng."""
    with open(os.path.join(BACKEND, "main.py"), encoding="utf-8") as handle:
        source = handle.read()
    assert source.count("WWW-Authenticate") == 1
    assert 'detail="Chưa xác thực — vui lòng đăng nhập.", headers={"WWW-Authenticate": "Bearer"}' in source


def test_public_routes_stay_open_in_server_mode(client, server_mode):
    assert client.get("/api/meta/startup-status").status_code == 200
    assert client.get("/api/meta/startup-progress").status_code == 200
    # tới được handler (thiếu thông tin đăng nhập -> 422), không bị chặn bởi 401 của require_role
    assert client.post("/api/auth/login", json={}).status_code == 422


def test_workstation_mode_is_unchanged(client, monkeypatch):
    monkeypatch.delenv("METIS_SERVER_MODE", raising=False)
    assert client.get("/api/meta/sources").status_code == 200


# --- tài liệu API tự sinh ----------------------------------------------------------------
def _docs_urls(**env):
    clean = {k: v for k, v in os.environ.items() if not k.startswith("METIS_")}
    clean["METIS_SKIP_DOTENV"] = "1"  # không để .env trên máy dev thay đổi kết quả
    clean.update(env)
    code = "import json, main; print(json.dumps([main.app.docs_url, main.app.redoc_url, main.app.openapi_url]))"
    out = subprocess.run([sys.executable, "-B", "-c", code], cwd=BACKEND, env=clean,
                         capture_output=True, text=True, timeout=180)
    assert out.returncode == 0, out.stderr[-500:]
    return json.loads(out.stdout.strip().splitlines()[-1])


def test_api_docs_are_hidden_in_server_mode_unless_enabled():
    assert _docs_urls() == ["/docs", "/redoc", "/openapi.json"]
    assert _docs_urls(METIS_SERVER_MODE="1") == [None, None, None]
    assert _docs_urls(METIS_SERVER_MODE="1", METIS_ENABLE_DOCS="1") == ["/docs", "/redoc", "/openapi.json"]
