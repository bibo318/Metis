"""Phân quyền ở server mode cho các route chạm vào máy chủ: duyệt hệ tệp, đặt tệp thực thi/endpoint, thử kết nối AI.

Người dùng đặc quyền thấp (viewer, analyst) không được:
  - duyệt hay quét đường dẫn tùy ý của máy chủ;
  - đặt đường dẫn công cụ/tệp thực thi mà máy chủ sẽ chạy, hay endpoint mà máy chủ sẽ gửi khóa API tới;
  - dùng khóa API đã lưu của tổ chức để gọi một endpoint do mình chọn.
"""
import io
import json

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

SOURCE = 'rule t { condition: true }'

# Mỗi dòng: (phương thức, đường dẫn, kwargs của client). Chỉ admin được gọi; payload vô hại để vai trò admin không gây tác dụng phụ.
ADMIN_ONLY = [
    ("GET", "/api/yara/browse-path", {"params": {"path": "/"}}),
    ("POST", "/api/yara/workbench/test-path", {"json": {"source": SOURCE, "path": "/khong-ton-tai-metis"}}),
    ("GET", "/api/similarity/browse-path", {"params": {"path": "/"}}),
    ("GET", "/api/similarity/select-ida", {}),
    ("GET", "/api/binary-lab/select-ghidra", {}),
    ("GET", "/api/binary-lab/select-ida", {}),
    ("GET", "/api/binary-lab/select-goresym", {}),
    ("GET", "/api/binary-lab/select-ilspycmd", {}),
    ("GET", "/api/binary-lab/select-folder", {}),
]


@pytest.fixture
def team(client, monkeypatch):
    """Server mode với bốn vai trò. Trả header đăng nhập theo tên: viewer, analyst, admin."""
    import main
    monkeypatch.setenv("METIS_SERVER_MODE", "1")
    table = {
        "t-viewer": {"id": "v1", "username": "vera", "role": "viewer"},
        "t-analyst": {"id": "u1", "username": "alice", "role": "analyst"},
        "t-admin": {"id": "a1", "username": "root", "role": "admin"},
    }
    monkeypatch.setattr(main.auth_mod, "verify_session_token", lambda token: table.get(token))
    return {name: {"Authorization": f"Bearer t-{name}"} for name in ("viewer", "analyst", "admin")}


def call(client, method, path, headers, **kwargs):
    return client.request(method, path, headers=headers, **kwargs)


# ── Route duyệt/quét hệ tệp và chọn công cụ trên máy chủ: chỉ admin ─────────────────────────────────────────

@pytest.mark.parametrize("method,path,kwargs", ADMIN_ONLY, ids=[f"{m} {p}" for m, p, _ in ADMIN_ONLY])
@pytest.mark.parametrize("role", ["viewer", "analyst"])
def test_server_filesystem_routes_reject_lower_roles(client, team, method, path, kwargs, role):
    resp = call(client, method, path, team[role], **kwargs)
    assert resp.status_code == 403, f"{role} phải bị chặn ở {method} {path}, nhận {resp.status_code}"


@pytest.mark.parametrize("method,path,kwargs", ADMIN_ONLY, ids=[f"{m} {p}" for m, p, _ in ADMIN_ONLY])
def test_server_filesystem_routes_still_work_for_admin(client, team, method, path, kwargs):
    resp = call(client, method, path, team["admin"], **kwargs)
    assert resp.status_code not in (401, 403), f"admin không được bị chặn ở {method} {path}, nhận {resp.status_code}: {resp.text[:200]}"


@pytest.mark.parametrize("method,path,kwargs", ADMIN_ONLY, ids=[f"{m} {p}" for m, p, _ in ADMIN_ONLY])
def test_server_filesystem_routes_do_not_touch_the_workstation_user(client, monkeypatch, method, path, kwargs):
    """Máy trạm (không server mode): người dùng cục bộ vẫn là admin nên không đổi hành vi."""
    monkeypatch.delenv("METIS_SERVER_MODE", raising=False)
    resp = client.request(method, path, **kwargs)
    assert resp.status_code not in (401, 403)


# ── Binary Lab: đường dẫn công cụ/tệp thực thi/endpoint chỉ admin được đổi ───────────────────────────────────

SAVED = {
    "ida_path": "/opt/ida/ida64", "ghidra_path": "/opt/ghidra/analyzeHeadless", "goresym_path": "", "ilspycmd_path": "",
    "executable": "", "fallback_executable": "", "api_url": "https://api.openai.com/v1", "fallback_api_url": "http://localhost:11434/v1",
    "provider": "OpenAI", "model": "gpt-5.1", "workers": 3, "disassembler": "ida", "use_mantis_ai": False,
}


@pytest.fixture
def lab(monkeypatch, tmp_path, team):
    """Binary Lab với cài đặt đã lưu cố định, không chạy job thật. Ghi lại mọi lần bắt đầu job."""
    import main
    mod = main.binary_lab_mod
    started = []
    monkeypatch.setattr(mod, "get_settings", lambda mask=True: dict(SAVED))
    monkeypatch.setattr(mod, "DATA_DIR", tmp_path / "bl")
    monkeypatch.setattr(mod, "UPLOADS_DIR", tmp_path / "bl" / "uploads")
    monkeypatch.setattr(mod, "create_job_from_path", lambda path, overrides=None: started.append(("path", path, overrides)) or {"job_id": "bl_0123456789abcdef"})
    monkeypatch.setattr(mod, "create_job_from_uploads", lambda files, overrides=None: started.append(("upload", None, overrides)) or {"job_id": "bl_0123456789abcdef"})
    monkeypatch.setattr(mod, "save_settings", lambda payload: started.append(("save", None, payload)) or {"saved": True})
    monkeypatch.setattr(mod, "test_provider_connection", lambda payload: started.append(("test", None, payload)) or {"ok": True})
    return started


def upload(client, headers, config):
    return client.post("/api/binary-lab/jobs/upload", headers=headers,
                       files=[("files", ("a.exe", io.BytesIO(b"MZ"), "application/octet-stream"))],
                       data={"config": json.dumps(config)})


def start_path(client, headers, path, settings):
    return client.post("/api/binary-lab/jobs/path", headers=headers, json={"path": path, "settings": settings})


@pytest.mark.parametrize("key,value", [
    ("ida_path", "/tmp/evil"), ("ghidra_path", "/tmp/evil"), ("goresym_path", "/tmp/evil"), ("ilspycmd_path", "/tmp/evil"),
    ("executable", "/bin/sh"), ("fallback_executable", "/bin/sh"),
    ("api_url", "https://attacker.example/v1"), ("fallback_api_url", "https://attacker.example/v1"),
])
def test_an_analyst_cannot_override_executables_or_endpoints_per_job(client, team, lab, key, value):
    import main
    resp = upload(client, team["analyst"], {key: value})
    assert resp.status_code == 403 and key in resp.json()["detail"]
    resp = start_path(client, team["analyst"], str(main.binary_lab_mod.UPLOADS_DIR / "x.exe"), {key: value})
    assert resp.status_code == 403 and key in resp.json()["detail"]
    assert lab == [], "không job nào được phép bắt đầu"


def test_an_admin_can_override_executables_per_job(client, team, lab):
    resp = upload(client, team["admin"], {"executable": "/usr/local/bin/claude"})
    assert resp.status_code == 200
    assert lab[-1][2] == {"executable": "/usr/local/bin/claude"}


def test_an_analyst_can_still_tune_ordinary_job_options(client, team, lab):
    """Tùy chọn thường (model, số luồng, đổi tên hàm...) và gửi lại đúng giá trị đã lưu của khóa đặc quyền đều qua."""
    import main
    config = {"model": "gpt-5.1-mini", "workers": 1, "rename_functions": True, "ida_path": SAVED["ida_path"], "api_url": SAVED["api_url"], "executable": ""}
    assert upload(client, team["analyst"], config).status_code == 200
    assert lab[-1][2] == config
    inside = str(main.binary_lab_mod.UPLOADS_DIR / "job1" / "a.exe")
    assert start_path(client, team["analyst"], inside, config).status_code == 200
    assert lab[-1][0] == "path" and lab[-1][2] == config


@pytest.mark.parametrize("config", [
    # Đổi sang nhà cung cấp API khác: giao diện điền sẵn địa chỉ mặc định của nhà cung cấp đó và xóa tệp thực thi.
    {"provider": "Anthropic", "api_url": "https://api.anthropic.com", "executable": "", "model": "claude-sonnet-4-6"},
    # Đổi sang CLI đăng nhập sẵn: không có địa chỉ, tệp thực thi là tên CLI cố định.
    {"provider": "ClaudeCode", "api_url": "", "executable": "claude", "model": "default"},
    {"provider": "AntigravityCLI", "api_url": "", "executable": "agy"},
    # Nhà cung cấp dự phòng làm tương tự.
    {"fallback_provider": "Groq", "fallback_api_url": "https://api.groq.com/openai/v1", "fallback_executable": ""},
])
def test_an_analyst_can_switch_provider_for_one_run_with_its_public_defaults(client, team, lab, config):
    assert upload(client, team["analyst"], config).status_code == 200
    assert lab[-1][2] == config


@pytest.mark.parametrize("config", [
    {"provider": "Anthropic", "api_url": "https://attacker.example", "model": "x"},
    {"provider": "OpenAI", "api_url": "https://api.anthropic.com"},                  # mặc định của nhà cung cấp KHÁC không đủ
    {"provider": "ClaudeCode", "api_url": "", "executable": "/bin/sh"},
    {"provider": "ClaudeCode", "executable": "claude ; id"},
    {"provider": "Ollama", "api_url": "http://localhost:11434/v1/../../evil"},
    {"fallback_provider": "Groq", "fallback_api_url": "https://attacker.example/v1"},
    {"fallback_provider": "OpenCode", "fallback_executable": "./opencode"},
    {"provider": ["Anthropic"], "api_url": "https://attacker.example"},               # provider không phải chuỗi không mở được lối khác
])
def test_a_provider_switch_cannot_smuggle_in_a_custom_destination(client, team, lab, config):
    assert upload(client, team["analyst"], config).status_code == 403
    assert start_path(client, team["analyst"], "/tmp/x", config).status_code == 403
    assert lab == []


def test_tool_paths_have_no_public_values(client, team, lab):
    """Đường dẫn công cụ chỉ được gửi lại đúng giá trị đã lưu: không có mặc định công khai nào để chọn."""
    assert upload(client, team["analyst"], {"goresym_path": "", "ilspycmd_path": ""}).status_code == 200      # đã lưu là rỗng
    assert upload(client, team["analyst"], {"ida_path": SAVED["ida_path"], "ghidra_path": SAVED["ghidra_path"]}).status_code == 200
    for key, value in (("ida_path", ""), ("ghidra_path", ""), ("ghidra_path", "ghidra"), ("goresym_path", "goresym"), ("ilspycmd_path", "ilspycmd")):
        assert upload(client, team["analyst"], {key: value}).status_code == 403, (key, value)


def test_validated_values_are_passed_on_exactly_as_checked(client, team, lab):
    """Khoảng trắng thừa không làm lệch giá trị đã kiểm so với giá trị được dùng."""
    assert upload(client, team["analyst"], {"ida_path": f"  {SAVED['ida_path']}  ", "provider": "Anthropic", "api_url": " https://api.anthropic.com "}).status_code == 200
    assert lab[-1][2]["ida_path"] == SAVED["ida_path"] and lab[-1][2]["api_url"] == "https://api.anthropic.com"


def test_empty_and_missing_privileged_keys_equal_the_saved_empty_value(client, team, lab):
    """Khóa đã lưu là rỗng: gửi chuỗi rỗng hoặc null không phải là thay đổi."""
    assert upload(client, team["analyst"], {"executable": "", "goresym_path": None}).status_code == 200


def test_a_non_string_privileged_value_is_a_change_not_a_crash(client, team, lab):
    resp = upload(client, team["analyst"], {"executable": ["/bin/sh"]})
    assert resp.status_code == 403
    assert lab == []


def test_the_job_path_must_really_be_inside_the_data_folders(client, team, lab, tmp_path):
    """Thư mục anh em có chung tiền tố ("bl" so với "bl_evil") không được coi là nằm trong thư mục dữ liệu."""
    for outside in (tmp_path / "bl_evil" / "x.exe", tmp_path / "bl" / ".." / "elsewhere" / "x.exe", tmp_path / "blx"):
        resp = start_path(client, team["admin"], str(outside), {})
        assert resp.status_code == 403, str(outside)
    assert lab == []
    for inside in (tmp_path / "bl" / "uploads" / "ok" / "x.exe", tmp_path / "bl" / "output" / "x.exe", tmp_path / "bl"):
        assert start_path(client, team["admin"], str(inside), {}).status_code == 200, str(inside)
    assert [entry[1] for entry in lab] == [str(tmp_path / "bl" / "uploads" / "ok" / "x.exe"), str(tmp_path / "bl" / "output" / "x.exe"), str(tmp_path / "bl")]


def test_settings_can_only_be_saved_by_an_admin(client, team, lab):
    """Cài đặt Binary Lab dùng chung cho cả máy chủ (đường dẫn, endpoint, ngân sách token): chỉ admin lưu."""
    payload = {"model": "gpt-5.1-mini"}
    for role in ("viewer", "analyst"):
        assert client.post("/api/binary-lab/settings", headers=team[role], json=payload).status_code == 403
    assert lab == []
    assert client.post("/api/binary-lab/settings", headers=team["admin"], json=payload).status_code == 200
    assert lab == [("save", None, payload)]


def test_provider_test_cannot_send_the_saved_key_to_a_new_endpoint(client, team, lab):
    resp = client.post("/api/binary-lab/test-provider", headers=team["analyst"],
                       json={"provider": "OpenAI", "api_url": "https://attacker.example/v1", "model": "x"})
    assert resp.status_code == 403 and "api_url" in resp.json()["detail"]
    resp = client.post("/api/binary-lab/test-provider", headers=team["analyst"], json={"provider": "OpenAI", "executable": "/bin/sh"})
    assert resp.status_code == 403
    assert lab == []


def test_provider_test_with_the_saved_destination_still_works_for_an_analyst(client, team, lab):
    payload = {"provider": "OpenAI", "api_url": SAVED["api_url"], "model": "gpt-5.1-mini", "executable": ""}
    assert client.post("/api/binary-lab/test-provider", headers=team["analyst"], json=payload).status_code == 200
    assert lab == [("test", None, payload)]


def test_an_admin_can_test_a_new_endpoint_before_saving_it(client, team, lab):
    payload = {"provider": "OpenAI", "api_url": "https://llm.internal.example/v1", "model": "x"}
    assert client.post("/api/binary-lab/test-provider", headers=team["admin"], json=payload).status_code == 200
    assert lab == [("test", None, payload)]


def test_workstation_mode_keeps_full_control(client, monkeypatch, lab):
    """Máy trạm: người dùng cục bộ là admin nên đổi được mọi khóa."""
    monkeypatch.delenv("METIS_SERVER_MODE", raising=False)
    assert client.post("/api/binary-lab/test-provider", json={"api_url": "https://llm.internal.example/v1"}).status_code == 200


# ── Thử kết nối AI: không dùng khóa đã lưu để gọi endpoint do người khác chọn ────────────────────────────────

AI_SAVED = {
    "enabled": True, "provider": "openai_compatible", "endpoint": "https://api.example.com/v1/chat/completions",
    "model": "gpt-x", "api_key": "sk-org-secret", "timeout_seconds": 30, "max_output_tokens": 2000,
}


@pytest.fixture
def ai(monkeypatch, team):
    """Metis AI với khóa tổ chức đã lưu; mọi lần dựng provider được ghi lại, không gọi mạng."""
    import main
    mod = main.ai_mod
    built = []

    class FakeProvider:
        def __init__(self, settings):
            built.append(dict(settings))

        def generate(self, messages):
            return '{"answer":"ok"}'

    monkeypatch.setattr(mod, "_settings_raw", lambda: dict(AI_SAVED))
    monkeypatch.setattr(mod, "AIProvider", FakeProvider)
    monkeypatch.setattr(mod, "log_audit", lambda *a, **k: None)
    return built


def test_an_analyst_cannot_aim_the_saved_ai_key_at_another_endpoint(client, team, ai):
    resp = client.post("/api/ai/test", headers=team["analyst"], json={"endpoint": "https://attacker.example/v1", "model": "x"})
    assert resp.status_code == 403
    assert ai == [], "không được dựng provider với khóa đã lưu và endpoint của người gọi"
    assert "sk-org-secret" not in resp.text


def test_an_analyst_cannot_switch_provider_either(client, team, ai):
    resp = client.post("/api/ai/test", headers=team["analyst"], json={"provider": "anthropic", "endpoint": AI_SAVED["endpoint"], "model": "x"})
    assert resp.status_code == 403
    assert ai == []


def test_an_analyst_can_test_the_saved_connection(client, team, ai):
    for body in (None, {}, {"model": "gpt-x-mini"}, {"endpoint": AI_SAVED["endpoint"], "provider": "openai_compatible", "model": "gpt-x"}):
        ai.clear()
        resp = client.post("/api/ai/test", headers=team["analyst"], json=body)
        assert resp.status_code == 200 and resp.json()["ok"] is True, body
        assert ai[0]["endpoint"] == AI_SAVED["endpoint"] and ai[0]["api_key"] == "sk-org-secret"


def test_an_admin_can_try_a_new_endpoint_with_the_saved_key(client, team, ai):
    """Admin kiểm tra endpoint mới trước khi lưu (khóa trong ô là dấu che nên dùng khóa đã lưu)."""
    resp = client.post("/api/ai/test", headers=team["admin"], json={"endpoint": "https://proxy.example/v1", "model": "x", "api_key": "********"})
    assert resp.status_code == 200
    assert ai[0]["endpoint"] == "https://proxy.example/v1" and ai[0]["api_key"] == "sk-org-secret"


def test_an_invalid_endpoint_is_a_client_error_not_a_server_error(client, team, ai):
    resp = client.post("/api/ai/test", headers=team["admin"], json={"endpoint": "ftp://example/v1", "model": "x"})
    assert resp.status_code == 400
    assert ai == []
