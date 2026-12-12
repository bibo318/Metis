"""Telegram Intelligence (backend/tg_intel.py) trên cài đặt MỚI: telegram_intel.db chưa tồn tại, mọi bảng chưa có.

Chỉ vài hàm của tg_intel gọi init_db() trước khi mở kết nối; các hàm tra cứu và điều khiển một bot theo mã (xem, xác thực, chẩn đoán,
chạy, dừng, xóa) mở connect() thẳng nên khi là lệnh đầu tiên chúng nổ "no such table: tg_bots" (500) thay vì trả "không tìm thấy bot".
Quét mọi route trên bản cài đặt mới đã bắt được lỗi này. Các test dưới đây dùng DB tạm CHƯA tồn tại và không đụng backend/data.
"""
import pytest

import tg_intel

TOKEN = "123456789:" + "A" * 35


@pytest.fixture
def fresh_tg_db(tmp_path, monkeypatch):
    path = tmp_path / "tg" / "telegram_intel.db"
    monkeypatch.setattr(tg_intel, "TG_DB_PATH", str(path))
    monkeypatch.setattr(tg_intel, "_SCHEMA_READY", set(), raising=False)
    assert not path.exists(), "DB phải chưa tồn tại: đây là cài đặt mới"
    return path


def test_looking_up_an_unknown_bot_on_a_fresh_install_is_a_404(client, fresh_tg_db):
    resp = client.get("/api/tg/bots/khong-co")
    assert resp.status_code == 404, resp.text
    assert resp.json()["detail"] == "Bot not found"


@pytest.mark.parametrize("path, status", [
    ("/api/tg/bots/khong-co/validate", 404),     # không có token trong thân yêu cầu nên dùng token đã lưu của bot
    ("/api/tg/bots/khong-co/diagnose", 404),
    ("/api/tg/bots/khong-co/start", 400),
])
def test_controlling_an_unknown_bot_on_a_fresh_install_gets_the_normal_error(client, fresh_tg_db, path, status):
    resp = client.post(path, json={})
    assert resp.status_code == status, f"{path}: {resp.status_code} {resp.text}"


@pytest.mark.parametrize("action", ["stop", "pause"])
def test_stopping_or_pausing_an_unknown_bot_on_a_fresh_install_is_harmless(client, fresh_tg_db, action):
    resp = client.post(f"/api/tg/bots/khong-co/{action}")
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"stopped": True, "bot": None}


def test_deleting_an_unknown_bot_on_a_fresh_install_is_harmless(client, fresh_tg_db):
    resp = client.delete("/api/tg/bots/khong-co")
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"deleted": True, "bot_id": "khong-co"}


def test_a_bot_added_after_those_lookups_is_found_and_can_be_paused_and_deleted(client, fresh_tg_db):
    assert client.get("/api/tg/bots/khong-co").status_code == 404
    added = client.post("/api/tg/bots", json={"token": TOKEN, "chat_id": "-1001", "dest_chat_id": "-1002", "transport": "manual"})
    assert added.status_code == 200, added.text
    bid = added.json()["id"]
    assert client.get(f"/api/tg/bots/{bid}").json()["id"] == bid
    paused = client.post(f"/api/tg/bots/{bid}/pause").json()
    assert paused["stopped"] is True and paused["bot"]["state"] == "paused"
    assert client.delete(f"/api/tg/bots/{bid}").json() == {"deleted": True, "bot_id": bid}
    assert client.get(f"/api/tg/bots/{bid}").status_code == 404


def test_the_schema_is_created_once_per_database_file_not_on_every_connection(fresh_tg_db, monkeypatch):
    calls = []
    real = tg_intel.init_db
    monkeypatch.setattr(tg_intel, "init_db", lambda *a, **k: calls.append(1) or real(*a, **k))
    for _ in range(5):
        tg_intel.connect().close()
    assert len(calls) == 1, "connect() không được chạy lại executescript + migrate ở mỗi lần mở kết nối"
    fresh_tg_db.unlink()                                    # người dùng xóa thư mục data khi ứng dụng đang chạy
    tg_intel.connect().close()
    assert len(calls) == 2
    assert tg_intel.list_bots() == {"total": 0, "bots": []}
