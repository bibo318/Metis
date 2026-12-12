"""Danh mục feed (backend/feed_manager.py) trên cài đặt MỚI: DB reputation_feeds.db chưa có bảng nào.

Bảng feed_sources chỉ được tạo khi một hàm của feed_intel chạy lần đầu (init_db). Quét mọi route GET trên bản cài đặt mới cho thấy
GET /api/feeds/catalog trả 500 ("no such table: feed_sources") nếu là lệnh gọi đầu tiên, tức là mở Cài đặt -> Feeds ngay sau khi cài xong
thì hỏng cho tới khi có thứ khác khởi tạo DB. Các test dưới đây dùng một DB tạm TRỐNG và không đụng backend/data.
"""
import pytest

import feed_intel
import feed_manager

CATALOG_CSV = (
    "Vendor;Category;Url;Description;FeedStatus\n"
    "Acme Labs;IP;https://feeds.example.org/ip.txt;Địa chỉ độc hại;active\n"
    "Acme Labs;Domain;https://feeds.example.org/domain.txt;Tên miền độc hại;active\n"
    "Beta;SHA256;https://feeds.example.org/sha.txt;Mã băm;inactive\n"
    "Gamma;Newsletter;https://feeds.example.org/news.txt;Không phải IOC;active\n"
)


class _Resp:
    status_code = 200
    text = CATALOG_CSV


@pytest.fixture
def empty_feed_db(tmp_path, monkeypatch):
    path = tmp_path / "reputation_feeds.db"
    monkeypatch.setattr(feed_intel, "FEED_DB_PATH", str(path))
    assert not path.exists(), "DB phải chưa tồn tại: đây là cài đặt mới"
    return path


def test_the_catalog_list_works_on_a_fresh_install(empty_feed_db):
    assert feed_manager.get_feed_list() == []


def test_toggling_an_unknown_feed_on_a_fresh_install_reports_not_found(empty_feed_db):
    assert feed_manager.toggle_feed("khong-co", True) == {"ok": False, "reason": "Feed source not found"}


def test_syncing_the_catalog_on_a_fresh_install_stores_the_active_ip_domain_hash_feeds(empty_feed_db, monkeypatch):
    monkeypatch.setattr(feed_manager.requests, "get", lambda *a, **k: _Resp())
    result = feed_manager.sync_catalog()
    assert result == {"ok": True, "added": 2}, result          # chỉ nguồn đang hoạt động và có loại IOC nhận ra được
    feeds = feed_manager.get_feed_list()
    assert sorted(f["id"] for f in feeds) == ["dyn_acmelabs_domain", "dyn_acmelabs_ip"]
    assert all(f["enabled"] == 0 and f["is_dynamic"] == 1 for f in feeds), "feed mới thêm luôn tắt cho tới khi quản trị bật"
    # Chạy lại không thêm trùng.
    assert feed_manager.sync_catalog() == {"ok": True, "added": 0}


def test_a_toggle_after_the_first_sync_flips_only_that_feed(empty_feed_db, monkeypatch):
    monkeypatch.setattr(feed_manager.requests, "get", lambda *a, **k: _Resp())
    feed_manager.sync_catalog()
    assert feed_manager.toggle_feed("dyn_acmelabs_ip", True) == {"ok": True}
    state = {f["id"]: f["enabled"] for f in feed_manager.get_feed_list()}
    assert state == {"dyn_acmelabs_domain": 0, "dyn_acmelabs_ip": 1}


def test_the_connection_is_closed_even_when_the_query_fails(empty_feed_db, monkeypatch):
    """get_feed_list không được để rò kết nối khi truy vấn lỗi (trước đây đóng kết nối sau truy vấn, không dùng finally)."""
    closed = []
    real_connect = feed_manager.connect

    class Tracked:
        def __init__(self, conn):
            self.conn = conn

        def execute(self, *args, **kwargs):
            raise RuntimeError("truy vấn lỗi")

        def close(self):
            closed.append(True)
            self.conn.close()

    monkeypatch.setattr(feed_manager, "connect", lambda *a, **k: Tracked(real_connect(*a, **k)))
    with pytest.raises(RuntimeError):
        feed_manager.get_feed_list()
    assert closed == [True]


# ── Qua API ─────────────────────────────────────────────────────────────────────────────────────────────────

def test_the_api_lists_an_empty_catalog_on_a_fresh_install(client, empty_feed_db):
    resp = client.get("/api/feeds/catalog")
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"sources": []}


def test_the_api_answers_404_not_500_when_toggling_on_a_fresh_install(client, empty_feed_db):
    resp = client.post("/api/feeds/toggle", json={"id": "khong-co", "enabled": True})
    assert resp.status_code == 404, resp.text


def test_the_api_syncs_then_lists_the_catalog_on_a_fresh_install(client, empty_feed_db, monkeypatch):
    monkeypatch.setattr(feed_manager.requests, "get", lambda *a, **k: _Resp())
    resp = client.post("/api/feeds/catalog/sync")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["added"] == 2
    assert sorted(s["id"] for s in body["sources"]) == ["dyn_acmelabs_domain", "dyn_acmelabs_ip"]
    assert client.get("/api/feeds/catalog").json()["sources"] == body["sources"]
