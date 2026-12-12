"""Xác thực người dùng và phân quyền RBAC cho Metis."""
import os
import sys
import sqlite3
import hashlib
import hmac
import base64
import json
import time
import secrets
import logging
from typing import Dict, Any, List, Optional
from pathlib import Path

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    _CRYPTO_AVAILABLE = True
except ImportError:
    _CRYPTO_AVAILABLE = False

logger = logging.getLogger("metis.auth")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
USERS_DB_PATH = os.path.join(DATA_DIR, "users.db")
ROOT_DIR = os.path.dirname(BASE_DIR)
ENV_PATH = os.path.join(ROOT_DIR, ".env")

os.makedirs(DATA_DIR, exist_ok=True)

ROLES = ("admin", "analyst", "viewer")

# Workstation mode: không cần đăng nhập (localhost, single user)
def _is_server_mode() -> bool:
    return os.environ.get("METIS_SERVER_MODE", "").strip().lower() in ("1", "true", "yes")


def _get_or_create_secret_key() -> bytes:
    """Lấy hoặc tạo mới 32-byte secret key."""
    for env_name in ("METIS_SECRET_KEY", "MANTIS_SECRET_KEY"):
        key_hex = os.environ.get(env_name, "").strip()
        if len(key_hex) == 64:
            try:
                return bytes.fromhex(key_hex)
            except ValueError:
                pass

    if os.path.exists(ENV_PATH):
        try:
            with open(ENV_PATH, "r", encoding="utf-8") as f:
                for line in f:
                    for prefix in ("METIS_SECRET_KEY=", "MANTIS_SECRET_KEY="):
                        if line.strip().startswith(prefix):
                            val = line.split("=", 1)[1].strip().strip('"').strip("'")
                            if len(val) == 64:
                                os.environ["METIS_SECRET_KEY"] = val
                                return bytes.fromhex(val)
        except Exception:
            pass

    new_key = secrets.token_bytes(32)
    new_hex = new_key.hex()
    os.environ["METIS_SECRET_KEY"] = new_hex

    try:
        lines = []
        if os.path.exists(ENV_PATH):
            with open(ENV_PATH, "r", encoding="utf-8") as f:
                lines = f.readlines()
        if lines and not lines[-1].endswith("\n"):
            lines[-1] += "\n"
        lines.append(f"\n# Secret key cho session JWT và mã hóa API key\nMETIS_SECRET_KEY={new_hex}\n")
        with open(ENV_PATH, "w", encoding="utf-8") as f:
            f.writelines(lines)
    except Exception as e:
        logger.warning("Không thể lưu METIS_SECRET_KEY vào .env: %s", e)

    return new_key


SECRET_KEY = _get_or_create_secret_key()


def _encryption_keys() -> list:
    """Danh sách key AES-GCM theo thứ tự ưu tiên."""
    keys = []
    for env_name in ("METIS_ENCRYPTION_KEY", "MANTIS_ENCRYPTION_KEY"):
        raw = os.environ.get(env_name, "").strip()
        if len(raw) == 64:
            try:
                keys.append(bytes.fromhex(raw))
                break
            except ValueError:
                pass
    if SECRET_KEY not in keys:
        keys.append(SECRET_KEY)
    return keys


def get_db_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(USERS_DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


MIN_ADMIN_PASSWORD_LEN = 8


def update_env_admin_password(new_password: str) -> None:
    """Xóa plaintext admin password khỏi .env — hash đã được lưu trong DB."""
    # Không lưu plaintext vào .env nữa; chỉ xóa dòng cũ nếu có
    os.environ.pop("METIS_ADMIN_PASSWORD", None)
    try:
        if not os.path.exists(ENV_PATH):
            return
        with open(ENV_PATH, "r", encoding="utf-8") as f:
            lines = f.readlines()
        filtered = [l for l in lines if not l.strip().startswith("METIS_ADMIN_PASSWORD=")]
        with open(ENV_PATH, "w", encoding="utf-8") as f:
            f.writelines(filtered)
    except Exception as e:
        logger.warning("Không thể cập nhật .env: %s", e)


def set_user_password(user_id: str, new_password: str, persist_env: bool = False) -> None:
    if not new_password or len(new_password) < MIN_ADMIN_PASSWORD_LEN:
        raise ValueError(f"Mật khẩu phải ít nhất {MIN_ADMIN_PASSWORD_LEN} ký tự.")
    salt = secrets.token_bytes(16)
    pw_hash = _hash_password(new_password, salt)
    with get_db_connection() as conn:
        conn.execute(
            "UPDATE users SET password_hash = ?, salt = ? WHERE id = ?",
            (pw_hash, salt.hex(), user_id),
        )
        conn.commit()
    revoke_user_sessions(user_id)
    if persist_env:
        update_env_admin_password(new_password)


def init_users_db(rotate_admin: bool = False) -> None:
    """Khởi tạo bảng users và tạo tài khoản mặc định."""
    admin_id = None
    admin_username = None

    with get_db_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                username TEXT UNIQUE NOT NULL COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'analyst',
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL,
                last_login INTEGER
            );
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS revoked_sessions (
                token_sig TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                expires_at INTEGER NOT NULL
            );
        """)
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_revoked_sessions_exp ON revoked_sessions(expires_at);
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS session_revocations (
                user_id TEXT PRIMARY KEY,
                revoked_before INTEGER NOT NULL
            );
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS user_api_keys (
                user_id TEXT NOT NULL,
                provider TEXT NOT NULL COLLATE NOCASE,
                encrypted_key TEXT NOT NULL,
                nonce TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (user_id, provider),
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
        """)
        conn.execute("""
            INSERT OR IGNORE INTO users (id, username, password_hash, salt, role, is_active, created_at)
            VALUES ('workstation_user', 'local_analyst', '', '', 'admin', 1, ?)
        """, (int(time.time()),))
        conn.commit()

        row = conn.execute(
            "SELECT id, username FROM users WHERE role = 'admin' AND id != 'workstation_user' LIMIT 1"
        ).fetchone()
        if row:
            admin_id = row["id"]
            admin_username = row["username"]

    default_user = admin_username or os.environ.get("METIS_ADMIN_USER", "admin").strip() or "admin"
    explicit_pw = os.environ.get("METIS_ADMIN_PASSWORD", "").strip()

    if explicit_pw and len(explicit_pw) < MIN_ADMIN_PASSWORD_LEN:
        raise ValueError(f"METIS_ADMIN_PASSWORD quá ngắn (tối thiểu {MIN_ADMIN_PASSWORD_LEN} ký tự).")

    if not _is_server_mode():
        border = "=" * 68
        if not admin_id:
            create_user(username=default_user, password=explicit_pw or secrets.token_urlsafe(16), role="admin")
            if explicit_pw:
                print(f"\n{border}")
                print("  METIS: Tài khoản Admin đã tạo (từ METIS_ADMIN_PASSWORD)")
                print(f"{border}")
                print(f"  Tên đăng nhập: {default_user}")
                print("  Mật khẩu: lấy từ METIS_ADMIN_PASSWORD")
                print(f"{border}\n", flush=True)
        elif explicit_pw:
            set_user_password(admin_id, explicit_pw)
            print(f"\n{border}")
            print("  METIS: Mật khẩu Admin đã được cập nhật (từ METIS_ADMIN_PASSWORD)")
            print(f"{border}")
            print(f"  Tên đăng nhập: {admin_username}")
            print("  Mật khẩu: lấy từ METIS_ADMIN_PASSWORD")
            print(f"{border}\n", flush=True)
        return

    if admin_id and not rotate_admin:
        return
    elif explicit_pw:
        admin_pass = explicit_pw
        is_random = False
    else:
        admin_pass = secrets.token_urlsafe(16)
        is_random = True

    if admin_id:
        set_user_password(admin_id, admin_pass)
    else:
        created = create_user(username=default_user, password=admin_pass, role="admin")
        admin_id = created["id"]

    border = "=" * 68
    print(f"\n{border}")
    if is_random:
        print("  METIS BẢO MẬT: Mật khẩu Admin được tạo cho phiên này")
    else:
        print("  METIS BẢO MẬT: Tài khoản Admin đã khởi tạo (từ ENV)")
    print(f"{border}")
    print(f"  Tên đăng nhập: {default_user}")
    if is_random:
        print(f"  Mật khẩu: {admin_pass}")
        print("  Lưu ý: Mật khẩu ngẫu nhiên — đặt METIS_ADMIN_PASSWORD để cố định.")
    else:
        print("  Mật khẩu: lấy từ METIS_ADMIN_PASSWORD")
    print(f"{border}\n", flush=True)
    logger.info("Admin '%s' đã khởi tạo (random=%s)", default_user, is_random)


_PBKDF2_ITERATIONS = 210000
_PBKDF2_ITERATIONS_LEGACY = 120000


def _hash_password(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _PBKDF2_ITERATIONS).hex()


def create_user(username: str, password: str, role: str = "analyst") -> Dict[str, Any]:
    username = username.strip().lower()
    if not username or len(username) < 3:
        raise ValueError("Tên người dùng phải ít nhất 3 ký tự.")
    if not password or len(password) < 8:
        raise ValueError("Mật khẩu phải ít nhất 8 ký tự.")
    if role not in ROLES:
        role = "analyst"

    salt = secrets.token_bytes(16)
    pw_hash = _hash_password(password, salt)
    user_id = secrets.token_hex(8)
    now = int(time.time())

    try:
        with get_db_connection() as conn:
            conn.execute(
                "INSERT INTO users (id, username, password_hash, salt, role, is_active, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)",
                (user_id, username, pw_hash, salt.hex(), role, now)
            )
            conn.commit()
    except sqlite3.IntegrityError as e:
        if "unique" in str(e).lower():
            raise ValueError("Tên người dùng đã tồn tại.") from None
        raise

    return {"id": user_id, "username": username, "role": role, "created_at": now}


_DUMMY_SALT = b"\x00" * 16


def _spend_hashing_time(raw_password: bytes) -> None:
    """Nhánh không có người dùng tốn cùng công băm như nhánh sai mật khẩu, để thời gian phản hồi không lộ tên đăng nhập nào tồn tại."""
    hashlib.pbkdf2_hmac("sha256", raw_password, _DUMMY_SALT, _PBKDF2_ITERATIONS)
    hashlib.pbkdf2_hmac("sha256", raw_password, _DUMMY_SALT, _PBKDF2_ITERATIONS_LEGACY)


def authenticate_user(username: str, password: str) -> Optional[Dict[str, Any]]:
    username = username.strip().lower()
    raw_password = password.encode("utf-8")
    with get_db_connection() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ? AND is_active = 1", (username,)
        ).fetchone()
        if not row:
            _spend_hashing_time(raw_password)
            return None
        salt = bytes.fromhex(row["salt"])
        stored = row["password_hash"]
        current = hashlib.pbkdf2_hmac("sha256", raw_password, salt, _PBKDF2_ITERATIONS).hex()
        matched = hmac.compare_digest(stored, current)
        upgrade = False
        if not matched:
            # Mã băm cũ (120k vòng) vẫn đăng nhập được, rồi được ghi lại bằng mã băm hiện hành: lần sau chỉ tốn một lần băm.
            legacy = hashlib.pbkdf2_hmac("sha256", raw_password, salt, _PBKDF2_ITERATIONS_LEGACY).hex()
            matched = upgrade = hmac.compare_digest(stored, legacy)
        if not matched:
            return None
        now = int(time.time())
        if upgrade:
            conn.execute("UPDATE users SET password_hash = ?, last_login = ? WHERE id = ?", (current, now, row["id"]))
        else:
            conn.execute("UPDATE users SET last_login = ? WHERE id = ?", (now, row["id"]))
        conn.commit()
        return {"id": row["id"], "username": row["username"], "role": row["role"],
                "created_at": row["created_at"], "last_login": now}


def list_users() -> List[Dict[str, Any]]:
    with get_db_connection() as conn:
        rows = conn.execute(
            "SELECT id, username, role, is_active, created_at, last_login FROM users ORDER BY username ASC"
        ).fetchall()
        return [dict(r) for r in rows]


def delete_user(user_id: str) -> bool:
    with get_db_connection() as conn:
        cur = conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        conn.commit()
        return cur.rowcount > 0


def update_user(user_id: str, role: str = None, new_password: str = None, is_active: bool = None) -> bool:
    updates, params = [], []
    if role is not None:
        if role not in ROLES:
            raise ValueError("Role không hợp lệ.")
        updates.append("role = ?"); params.append(role)
    if new_password is not None:
        if len(new_password) < 8:
            raise ValueError("Mật khẩu phải ít nhất 8 ký tự.")
        salt = secrets.token_bytes(16)
        pw_hash = _hash_password(new_password, salt)
        updates.append("password_hash = ?"); params.append(pw_hash)
        updates.append("salt = ?"); params.append(salt.hex())
    if is_active is not None:
        updates.append("is_active = ?"); params.append(1 if is_active else 0)
    if not updates:
        return True
    params.append(user_id)
    with get_db_connection() as conn:
        cur = conn.execute(f"UPDATE users SET {', '.join(updates)} WHERE id = ?", params)
        conn.commit()
        return cur.rowcount > 0


def get_user_by_id(user_id: str) -> Optional[Dict[str, Any]]:
    with get_db_connection() as conn:
        row = conn.execute(
            "SELECT id, username, role, is_active, created_at, last_login FROM users WHERE id = ?",
            (user_id,)
        ).fetchone()
        return dict(row) if row else None


def get_user_by_username(username: str) -> Optional[Dict[str, Any]]:
    with get_db_connection() as conn:
        row = conn.execute(
            "SELECT id, username, role, is_active, created_at, last_login FROM users WHERE username = ? COLLATE NOCASE",
            (username.strip(),)
        ).fetchone()
        return dict(row) if row else None


def create_session_token(user: Dict[str, Any], expires_in_seconds: int = 86400 * 7) -> str:
    now = int(time.time())
    payload = {
        "sub": user["id"], "name": user["username"], "role": user["role"],
        "iat": now, "jti": secrets.token_hex(8), "exp": now + expires_in_seconds,
    }
    payload_bytes = json.dumps(payload, separators=(',', ':')).encode('utf-8')
    payload_b64 = base64.urlsafe_b64encode(payload_bytes).decode('ascii').rstrip('=')
    sig = hmac.new(SECRET_KEY, payload_b64.encode('ascii'), hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).decode('ascii').rstrip('=')
    return f"{payload_b64}.{sig_b64}"


def _split_token(token: str):
    if not token or "." not in token:
        return None, None
    return token.split(".", 1)


def revoke_session(token: str) -> bool:
    payload_b64, sig_b64 = _split_token(token)
    if not sig_b64:
        return False
    user_id, expires_at = "", int(time.time()) + 86400 * 7
    try:
        padded = payload_b64 + "=" * ((4 - len(payload_b64) % 4) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        user_id = str(payload.get("sub", ""))
        expires_at = int(payload.get("exp", expires_at))
    except Exception:
        pass
    try:
        with get_db_connection() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO revoked_sessions (token_sig, user_id, expires_at) VALUES (?, ?, ?)",
                (sig_b64, user_id, expires_at),
            )
            conn.execute("DELETE FROM revoked_sessions WHERE expires_at < ?", (int(time.time()),))
            conn.commit()
        return True
    except sqlite3.Error as e:
        logger.warning("Không thể revoke session: %s", e)
        return False


def revoke_user_sessions(user_id: str) -> None:
    if not user_id:
        return
    try:
        with get_db_connection() as conn:
            conn.execute(
                "INSERT INTO session_revocations (user_id, revoked_before) VALUES (?, ?) "
                "ON CONFLICT(user_id) DO UPDATE SET revoked_before = excluded.revoked_before",
                (user_id, int(time.time())),
            )
            conn.commit()
    except sqlite3.Error as e:
        logger.warning("Không thể revoke sessions cho %s: %s", user_id, e)


def verify_session_token(token: str) -> Optional[Dict[str, Any]]:
    if not token or "." not in token:
        return None
    try:
        payload_b64, sig_b64 = token.split(".", 1)

        def pad(s: str) -> bytes:
            return base64.urlsafe_b64decode(s + "=" * ((4 - len(s) % 4) % 4))

        expected_sig = hmac.new(SECRET_KEY, payload_b64.encode('ascii'), hashlib.sha256).digest()
        if not hmac.compare_digest(expected_sig, pad(sig_b64)):
            return None

        payload = json.loads(pad(payload_b64).decode('utf-8'))
        if payload.get("exp", 0) < int(time.time()):
            return None

        with get_db_connection() as conn:
            try:
                if conn.execute("SELECT 1 FROM revoked_sessions WHERE token_sig = ? LIMIT 1",
                                (sig_b64,)).fetchone():
                    return None
                epoch = conn.execute("SELECT revoked_before FROM session_revocations WHERE user_id = ?",
                                     (payload["sub"],)).fetchone()
                if epoch and int(payload.get("iat", 0)) < int(epoch["revoked_before"]):
                    return None
            except sqlite3.OperationalError:
                pass

            row = conn.execute(
                "SELECT id, username, role, is_active FROM users WHERE id = ? AND is_active = 1",
                (payload["sub"],)
            ).fetchone()
            if not row:
                return None
            return {"id": row["id"], "username": row["username"], "role": row["role"]}
    except Exception as e:
        logger.debug("Lỗi xác thực token: %s", e)
        return None


# --- Per-User Encrypted API Key Storage ---

def _encrypt_key(raw_key: str) -> tuple:
    if not _CRYPTO_AVAILABLE:
        raise RuntimeError("Thư viện cryptography chưa cài. Chạy: pip install cryptography")
    aesgcm = AESGCM(_encryption_keys()[0])
    nonce = secrets.token_bytes(12)
    ciphertext = aesgcm.encrypt(nonce, raw_key.encode("utf-8"), None)
    return base64.b64encode(ciphertext).decode("ascii"), base64.b64encode(nonce).decode("ascii")


def _decrypt_key(encrypted_b64: str, nonce_b64: str) -> str:
    if not _CRYPTO_AVAILABLE:
        raise RuntimeError("Thư viện cryptography chưa cài.")
    ciphertext = base64.b64decode(encrypted_b64)
    nonce = base64.b64decode(nonce_b64)
    last = None
    for key in _encryption_keys():
        try:
            return AESGCM(key).decrypt(nonce, ciphertext, None).decode("utf-8")
        except Exception as e:
            last = e
    raise last


def save_user_api_key(user_id: str, provider: str, raw_key: str) -> None:
    provider = provider.strip().lower()
    raw_key = raw_key.strip()
    if not raw_key:
        delete_user_api_key(user_id, provider)
        return
    enc_key, nonce = _encrypt_key(raw_key)
    now = int(time.time())
    with get_db_connection() as conn:
        conn.execute(
            "INSERT INTO user_api_keys (user_id, provider, encrypted_key, nonce, updated_at) "
            "VALUES (?, ?, ?, ?, ?) ON CONFLICT(user_id, provider) DO UPDATE SET "
            "encrypted_key = excluded.encrypted_key, nonce = excluded.nonce, updated_at = excluded.updated_at",
            (user_id, provider, enc_key, nonce, now)
        )
        conn.commit()


def delete_user_api_key(user_id: str, provider: str) -> bool:
    provider = provider.strip().lower()
    with get_db_connection() as conn:
        cur = conn.execute("DELETE FROM user_api_keys WHERE user_id = ? AND provider = ?", (user_id, provider))
        conn.commit()
        return cur.rowcount > 0


def get_user_api_key(user_id: str, provider: str) -> Optional[str]:
    provider = provider.strip().lower()
    with get_db_connection() as conn:
        row = conn.execute(
            "SELECT encrypted_key, nonce FROM user_api_keys WHERE user_id = ? AND provider = ?",
            (user_id, provider)
        ).fetchone()
        if not row:
            return None
        try:
            return _decrypt_key(row["encrypted_key"], row["nonce"])
        except Exception as e:
            logger.error("Không thể giải mã key %s/%s: %s", user_id, provider, e)
            return None


def get_all_user_api_keys(user_id: str, mask: bool = True) -> Dict[str, str]:
    result = {}
    with get_db_connection() as conn:
        rows = conn.execute(
            "SELECT provider, encrypted_key, nonce FROM user_api_keys WHERE user_id = ?",
            (user_id,)
        ).fetchall()
        for r in rows:
            prov = r["provider"]
            if mask:
                result[prov] = "••••••••••••"
            else:
                try:
                    result[prov] = _decrypt_key(r["encrypted_key"], r["nonce"])
                except Exception:
                    result[prov] = ""
    return result


def get_api_keys_status(user_id: str) -> Dict[str, bool]:
    """Trả về dict {provider: has_key} - không decrypt."""
    with get_db_connection() as conn:
        rows = conn.execute(
            "SELECT provider FROM user_api_keys WHERE user_id = ?", (user_id,)
        ).fetchall()
        return {r["provider"]: True for r in rows}


# Khởi tạo DB khi import
init_users_db()
