"""Đăng nhập: không lộ tên đăng nhập nào tồn tại qua thời gian phản hồi, nâng cấp mã băm cũ, trùng tên là lỗi sạch.

- Tên không tồn tại (hoặc tài khoản đã khóa) trả về ngay trong khi tên có thật phải băm mật khẩu: chênh lệch hàng chục mili giây đủ để dò danh sách
  tài khoản. Nhánh "không có người dùng" phải tốn cùng công băm như nhánh "sai mật khẩu".
- Mã băm cũ (120k vòng) vẫn đăng nhập được nhưng phải được ghi lại bằng mã băm hiện hành; lần sau chỉ tốn một lần băm.
- Tạo tài khoản trùng tên (không phân biệt hoa thường, kể cả tên giữ chỗ của máy trạm) trả lỗi 400 có thông điệp rõ, không phải 500.
"""
import hashlib
import sqlite3

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

import auth_service as auth  # noqa: E402

PASSWORD = "correct horse battery"
CURRENT = auth._PBKDF2_ITERATIONS
LEGACY = auth._PBKDF2_ITERATIONS_LEGACY


@pytest.fixture
def users_db(tmp_path, monkeypatch):
    """Cơ sở dữ liệu người dùng tạm: không chạm vào backend/data/users.db."""
    monkeypatch.setattr(auth, "USERS_DB_PATH", str(tmp_path / "users.db"))
    monkeypatch.delenv("METIS_SERVER_MODE", raising=False)
    monkeypatch.delenv("METIS_ADMIN_PASSWORD", raising=False)
    auth.init_users_db()
    return auth


@pytest.fixture
def hash_calls(monkeypatch):
    """Ghi lại số vòng của mọi lần băm mật khẩu (PBKDF2)."""
    calls = []
    real = hashlib.pbkdf2_hmac

    def spy(name, password, salt, iterations, *args, **kwargs):
        calls.append(iterations)
        return real(name, password, salt, iterations, *args, **kwargs)

    monkeypatch.setattr(auth.hashlib, "pbkdf2_hmac", spy)
    return calls


def stored_hash(username):
    with sqlite3.connect(auth.USERS_DB_PATH) as conn:
        return conn.execute("SELECT password_hash FROM users WHERE username = ?", (username,)).fetchone()[0]


def add_legacy_user(username, password):
    """Tài khoản tạo từ thời mã băm còn 120k vòng."""
    salt = bytes(range(16))
    legacy = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, LEGACY).hex()
    with sqlite3.connect(auth.USERS_DB_PATH) as conn:
        conn.execute("INSERT INTO users (id, username, password_hash, salt, role, is_active, created_at) VALUES (?, ?, ?, ?, 'analyst', 1, 1)",
                     (f"id-{username}", username, legacy, salt.hex()))
    return legacy


# ── Thời gian phản hồi không lộ tên đăng nhập ─────────────────────────────────────────────────────────────

def test_an_unknown_user_costs_as_much_as_a_wrong_password(users_db, hash_calls):
    users_db.create_user("alice", PASSWORD, "analyst")
    hash_calls.clear()
    assert users_db.authenticate_user("alice", "sai-mat-khau") is None
    wrong_password = sorted(hash_calls)
    hash_calls.clear()
    assert users_db.authenticate_user("nguoi-la", "sai-mat-khau") is None
    unknown_user = sorted(hash_calls)
    assert wrong_password, "nhánh sai mật khẩu phải băm"
    assert unknown_user == wrong_password, "tên không tồn tại phải tốn cùng công băm như sai mật khẩu"


def test_a_deactivated_user_is_indistinguishable_from_an_unknown_one(users_db, hash_calls):
    created = users_db.create_user("bob", PASSWORD, "analyst")
    users_db.update_user(created["id"], is_active=False)
    hash_calls.clear()
    assert users_db.authenticate_user("bob", PASSWORD) is None
    deactivated = sorted(hash_calls)
    hash_calls.clear()
    assert users_db.authenticate_user("nguoi-la", PASSWORD) is None
    assert sorted(hash_calls) == deactivated and deactivated


def test_the_workstation_placeholder_account_cannot_log_in(users_db):
    assert users_db.authenticate_user("local_analyst", "") is None
    assert users_db.authenticate_user("local_analyst", "bat-ky") is None


def test_username_matching_ignores_case_and_surrounding_spaces(users_db):
    users_db.create_user("Carol", PASSWORD, "viewer")
    for name in ("carol", "CAROL", "  carol  "):
        assert users_db.authenticate_user(name, PASSWORD)["username"] == "carol"


# ── Mã băm hiện hành chỉ tốn một lần băm; mã băm cũ được nâng cấp ──────────────────────────────────────────────

def test_a_current_hash_is_checked_with_a_single_derivation(users_db, hash_calls):
    users_db.create_user("dave", PASSWORD, "analyst")
    hash_calls.clear()
    assert users_db.authenticate_user("dave", PASSWORD)["username"] == "dave"
    assert hash_calls == [CURRENT]


def test_a_legacy_hash_still_logs_in_and_is_upgraded(users_db, hash_calls):
    legacy = add_legacy_user("erin", PASSWORD)
    assert users_db.authenticate_user("erin", PASSWORD)["username"] == "erin"
    upgraded = stored_hash("erin")
    assert upgraded != legacy
    salt = bytes(range(16))
    assert upgraded == hashlib.pbkdf2_hmac("sha256", PASSWORD.encode("utf-8"), salt, CURRENT).hex()
    hash_calls.clear()
    assert users_db.authenticate_user("erin", PASSWORD)["username"] == "erin"
    assert hash_calls == [CURRENT], "lần sau chỉ còn một lần băm"


def test_a_wrong_password_never_upgrades_or_changes_a_legacy_hash(users_db):
    legacy = add_legacy_user("frank", PASSWORD)
    assert users_db.authenticate_user("frank", "sai-mat-khau") is None
    assert stored_hash("frank") == legacy


def test_an_upgraded_account_rejects_the_wrong_password(users_db):
    add_legacy_user("gina", PASSWORD)
    assert users_db.authenticate_user("gina", PASSWORD)
    assert users_db.authenticate_user("gina", "sai-mat-khau") is None


# ── Trùng tên người dùng ─────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("again", ["heidi", "HEIDI", "  heidi  ", "Heidi"])
def test_a_duplicate_username_is_a_clear_error(users_db, again):
    users_db.create_user("heidi", PASSWORD, "analyst")
    with pytest.raises(ValueError, match="tồn tại"):
        users_db.create_user(again, PASSWORD, "viewer")
    assert [u["username"] for u in users_db.list_users()].count("heidi") == 1


def test_the_workstation_placeholder_name_is_taken(users_db):
    with pytest.raises(ValueError, match="tồn tại"):
        users_db.create_user("local_analyst", PASSWORD, "admin")


def test_the_admin_route_answers_a_duplicate_with_400_not_500(client, users_db, monkeypatch):
    import main
    monkeypatch.setenv("METIS_SERVER_MODE", "1")
    monkeypatch.setattr(main.auth_mod, "verify_session_token", lambda token: {"id": "a1", "username": "root", "role": "admin"})
    headers = {"Authorization": "Bearer t-admin"}
    body = {"username": "ivan", "password": PASSWORD, "role": "viewer"}
    assert client.post("/api/admin/users", json=body, headers=headers).status_code == 200
    again = client.post("/api/admin/users", json={**body, "username": "IVAN"}, headers=headers)
    assert again.status_code == 400, again.text
    assert "tồn tại" in again.json()["detail"]
