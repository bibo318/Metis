"""CTI (backend/cti_db.py) trên cài đặt MỚI: tệp cti_articles.db chưa tồn tại, mọi bảng chưa có.

Bảng chỉ được tạo khi init_db() chạy. cti_query/cti_collect gọi nó ở đầu mỗi hàm công khai nên các route đọc bài viết hoạt động, nhưng
các route quản lý nguồn và danh mục, cùng hàm tra Malpedia của AI case, mở kết nối trực tiếp (cti_db.connect()) nên khi là lệnh đầu tiên
trên máy mới chúng nổ "no such table" (500). Các test dưới đây dùng DB tạm CHƯA tồn tại và không đụng backend/data.
"""
import pytest

import cti_config
import cti_db

FEED = "https://blog.example.org/feed.xml"


@pytest.fixture
def fresh_cti_db(tmp_path, monkeypatch):
    path = tmp_path / "cti" / "cti_articles.db"
    monkeypatch.setattr(cti_config, "CTI_DB_PATH", str(path))
    monkeypatch.setattr(cti_db, "_INITIALIZED_DB_PATHS", set())
    monkeypatch.setattr(cti_db, "_MALPEDIA_CACHE", None)
    assert not path.exists(), "DB phải chưa tồn tại: đây là cài đặt mới"
    return path


# ── Route quản lý nguồn ─────────────────────────────────────────────────────────────────────────────────────

def test_adding_a_source_as_the_first_ever_cti_write_succeeds(client, fresh_cti_db):
    first = client.post("/api/cti/sources", json={"name": "Blog thử", "feed_url": FEED})
    assert first.status_code == 200, first.text
    assert first.json()["created"] is True
    sid = first.json()["id"]
    second = client.post("/api/cti/sources", json={"name": "Blog thử", "feed_url": FEED})
    assert second.status_code == 200, second.text
    assert second.json() == {"id": sid, "created": False}, "thêm lại cùng URL không được tạo bản trùng"
    listed = client.get("/api/cti/sources").json()
    assert [s["id"] for s in listed["sources"]] == [sid]
    assert listed["sources"][0]["name"] == "Blog thử"


@pytest.mark.parametrize("method, path, body", [
    ("post", "/api/cti/sources/khong-co/toggle", {"enabled": False}),
    ("post", "/api/cti/sources/khong-co/edit", {"name": "Tên mới"}),
    ("post", "/api/cti/sources/khong-co/feed", {"feed_url": FEED}),
    ("delete", "/api/cti/sources/khong-co", None),
])
def test_changing_an_unknown_source_on_a_fresh_install_is_a_404_not_a_500(client, fresh_cti_db, method, path, body):
    resp = getattr(client, method)(path, **({"json": body} if body is not None else {}))
    assert resp.status_code == 404, f"{method.upper()} {path}: {resp.status_code} {resp.text}"


def test_a_source_added_first_can_then_be_toggled_edited_and_deleted(client, fresh_cti_db):
    sid = client.post("/api/cti/sources", json={"name": "Blog", "feed_url": FEED}).json()["id"]
    assert client.post(f"/api/cti/sources/{sid}/toggle", json={"enabled": False}).json() == {"id": sid, "enabled": False}
    assert client.post(f"/api/cti/sources/{sid}/edit", json={"name": "Blog đổi tên", "category": "Báo cáo"}).status_code == 200
    row = client.get("/api/cti/sources").json()["sources"][0]
    assert (row["name"], row["enabled"]) == ("Blog đổi tên", 0)
    assert client.delete(f"/api/cti/sources/{sid}").json() == {"id": sid, "deleted": True}
    assert client.get("/api/cti/sources").json()["sources"] == []


# ── Route danh mục ──────────────────────────────────────────────────────────────────────────────────────────

def test_the_category_list_on_a_fresh_install_is_empty_not_a_500(client, fresh_cti_db):
    resp = client.get("/api/cti/categories")
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"categories": []}


def test_categories_can_be_added_renamed_and_deleted_as_the_first_ever_cti_write(client, fresh_cti_db):
    assert client.post("/api/cti/categories", json={"name": "Ransomware"}).status_code == 200
    assert client.get("/api/cti/categories").json() == {"categories": ["Ransomware"]}
    renamed = client.post("/api/cti/categories/rename", json={"old_name": "Ransomware", "new_name": "Mã độc tống tiền"})
    assert renamed.status_code == 200, renamed.text
    assert client.get("/api/cti/categories").json() == {"categories": ["Mã độc tống tiền"]}
    deleted = client.post("/api/cti/categories/delete", json={"name": "Mã độc tống tiền"})
    assert deleted.status_code == 200, deleted.text
    assert client.get("/api/cti/categories").json() == {"categories": []}


def test_deleting_a_category_on_a_fresh_install_is_not_a_500(client, fresh_cti_db):
    resp = client.delete("/api/cti/categories/khong-co")
    assert resp.status_code == 200, resp.text
    assert resp.json()["updated_sources"] == 0


# ── Hàm của cti_db mà module khác gọi thẳng ─────────────────────────────────────────────────────────────────

def test_the_malpedia_lookups_used_by_ai_cases_return_nothing_on_a_fresh_install(fresh_cti_db):
    assert cti_db.find_malpedia_actor("APT28") is None
    assert cti_db.find_malpedia_family("Emotet") is None
    assert cti_db.scan_malpedia_entities("APT28 dùng Emotet") == ([], [])


def test_a_malpedia_scan_sees_a_family_synced_after_an_earlier_empty_scan(fresh_cti_db):
    """Quét lần đầu khi bảng còn trống (đồng bộ Malpedia chưa xong) không được ghim bộ nhớ đệm rỗng tới khi khởi động lại."""
    assert cti_db.scan_malpedia_entities("Agent Tesla trong thư lừa đảo") == ([], [])
    cti_db.upsert_malpedia_family({"uuid": "u-1", "name": "win.agent_tesla", "common_name": "Agent Tesla",
                                   "description": "Keylogger .NET", "alt_names": ["AgentTesla"]})
    actors, families = cti_db.scan_malpedia_entities("Agent Tesla trong thư lừa đảo")
    assert actors == []
    assert [f["name"] for f in families] == ["win.agent_tesla"]


def test_a_malpedia_scan_sees_an_actor_synced_after_an_earlier_empty_scan(fresh_cti_db):
    assert cti_db.scan_malpedia_entities("Sandworm Team tấn công lưới điện") == ([], [])
    cti_db.upsert_malpedia_actor({"uuid": "u-2", "value": "Sandworm Team", "description": "GRU", "meta": {"country": "RU"}})
    actors, families = cti_db.scan_malpedia_entities("Sandworm Team tấn công lưới điện")
    assert families == []
    assert [a["name"] for a in actors] == ["Sandworm Team"]
