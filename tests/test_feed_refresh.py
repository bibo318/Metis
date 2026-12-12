"""Vòng làm mới feed uy tín (feed_intel.refresh_due) chạy ~120 giây sau khi khởi động, rồi mỗi giờ.

Lỗi cũ: refresh_due() hỏi bảng feed_sources (feed nào đang tắt) TRƯỚC khi có hàm nào gọi init_db(). Trên cài đặt mới chưa ai mở giao diện
thì bảng chưa tồn tại, lần chạy đầu nổ "no such table: feed_sources", vòng lặp chỉ ghi log rồi ngủ 1 giờ, lần sau lại nổ như cũ: ET Open,
Spamhaus, CINS, blocklist.de, Tor... không bao giờ được tải cho tới khi có người mở một trang làm DB được khởi tạo.
"""
import pytest

import feed_intel

JOBS = ["et_open", "spamhaus", "cins", "blocklist", "tor", "stevenblack", "destroylist", "c2intel", "threatbook_artex", "threatbook_csai"]


@pytest.fixture
def empty_feed_db(tmp_path, monkeypatch):
    path = tmp_path / "reputation_feeds.db"
    monkeypatch.setattr(feed_intel, "FEED_DB_PATH", str(path))
    assert not path.exists(), "DB phải chưa tồn tại: đây là cài đặt mới"
    return path


@pytest.fixture
def stubbed_refreshers(monkeypatch):
    """Thay các hàm tải thật bằng bản ghi nhận lời gọi: bài này không được chạm mạng."""
    called = []
    for name in JOBS:
        monkeypatch.setattr(feed_intel, f"refresh_{name}", lambda *a, _name=name, **k: called.append(_name) or {"ok": True, "reason": "stub"})
    return called


def test_the_scheduled_refresh_runs_every_feed_on_a_fresh_install(empty_feed_db, stubbed_refreshers):
    results = feed_intel.refresh_due()
    assert sorted(results) == sorted(JOBS)
    assert sorted(stubbed_refreshers) == sorted(JOBS), "mọi feed phải được gọi, kể cả khi DB mới tinh"
    assert all(r == {"ok": True, "reason": "stub"} for r in results.values()), results


def test_a_feed_the_admin_switched_off_is_still_skipped(empty_feed_db, stubbed_refreshers):
    feed_intel.init_db()
    conn = feed_intel.connect()
    try:
        conn.execute("INSERT OR REPLACE INTO feed_sources (id, name, type, enabled) VALUES ('tor', 'Tor exit nodes', 'feed', 0)")
        conn.commit()
    finally:
        conn.close()
    results = feed_intel.refresh_due()
    assert results["tor"] == {"ok": True, "reason": "disabled"}
    assert "tor" not in stubbed_refreshers
    assert sorted(stubbed_refreshers) == sorted(j for j in JOBS if j != "tor")
