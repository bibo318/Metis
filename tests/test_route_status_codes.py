"""Mã trạng thái HTTP đúng cho ba route trước đây trả 500 khi đầu vào sai hoặc nguồn bên ngoài hỏng (quét mọi route với mã giả "1"/"test").

- POST /api/binary-lab/jobs/{id}/cancel: mã job sai dạng làm ValueError thoát khỏi handler (500); resume và delete cùng nhóm đã bắt nó.
- POST /api/ai/case/{id}/assess: case không tồn tại là ValueError "Unknown Metis AI case." nhưng route biến mọi lỗi thành 500; các route export
  cùng nhóm trả 404.
- POST /api/feeds/catalog/sync: nguồn danh mục (GitHub) không tải được là lỗi của phía bên ngoài (502), không phải lỗi của Metis (500), và
  thông báo cho người dùng không được kèm nguyên văn ngoại lệ của thư viện HTTP (tên máy chủ, cấu hình proxy).
"""
import pytest
import requests

import feed_manager


# ── Binary Lab: hủy job ───────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("job_id", ["1", "khong-hop-le", "bl_zz", "bl_" + "a" * 15, "bl_" + "A" * 16])
def test_cancelling_a_job_with_a_malformed_id_is_a_404(client, job_id):
    resp = client.post(f"/api/binary-lab/jobs/{job_id}/cancel")
    assert resp.status_code == 404, f"{job_id}: {resp.status_code} {resp.text}"


def test_cancelling_a_well_formed_job_that_does_not_exist_is_still_a_404(client):
    resp = client.post("/api/binary-lab/jobs/bl_0123456789abcdef/cancel")
    assert resp.status_code == 404, resp.text


# ── AI case: đánh giá ─────────────────────────────────────────────────────────────────────────────────────

def test_assessing_an_unknown_ai_case_is_a_404_with_the_reason(client, monkeypatch):
    import main

    def unknown(case_id):
        raise ValueError("Unknown Metis AI case.")

    monkeypatch.setattr(main.ai_case_mod, "generate_case_assessment_db", unknown)
    resp = client.post("/api/ai/case/khong-co/assess")
    assert resp.status_code == 404, resp.text
    assert resp.json()["detail"] == "Unknown Metis AI case."


def test_a_real_failure_while_assessing_a_case_stays_a_500_without_the_exception_text(client, monkeypatch):
    import main

    def boom(case_id):
        raise RuntimeError("chi tiết nội bộ không được lộ ra ngoài /srv/secret")

    monkeypatch.setattr(main.ai_case_mod, "generate_case_assessment_db", boom)
    resp = client.post("/api/ai/case/c1/assess")
    assert resp.status_code == 500
    assert "secret" not in resp.text


# ── Danh mục feed: đồng bộ ────────────────────────────────────────────────────────────────────────────────

class _Resp:
    def __init__(self, status_code=200, text=""):
        self.status_code = status_code
        self.text = text


@pytest.fixture
def empty_feed_db(tmp_path, monkeypatch):
    import feed_intel
    monkeypatch.setattr(feed_intel, "FEED_DB_PATH", str(tmp_path / "reputation_feeds.db"))


def test_a_network_failure_while_fetching_the_catalog_is_a_502_without_the_library_message(client, empty_feed_db, monkeypatch):
    def offline(*args, **kwargs):
        raise requests.ConnectionError("HTTPSConnectionPool(host='raw.githubusercontent.com', port=443): ProxyError('proxy.corp.example:3128')")

    monkeypatch.setattr(feed_manager.requests, "get", offline)
    assert feed_manager.sync_catalog() == {"ok": False, "upstream": True, "reason": "Không tải được danh mục feed từ Internet."}
    resp = client.post("/api/feeds/catalog/sync")
    assert resp.status_code == 502, resp.text
    assert resp.json()["detail"] == "Không tải được danh mục feed từ Internet."
    assert "proxy.corp" not in resp.text


def test_an_http_error_from_the_catalog_host_is_a_502_naming_the_status(client, empty_feed_db, monkeypatch):
    monkeypatch.setattr(feed_manager.requests, "get", lambda *a, **k: _Resp(status_code=503))
    resp = client.post("/api/feeds/catalog/sync")
    assert resp.status_code == 502, resp.text
    assert resp.json()["detail"] == "HTTP 503"


def test_a_local_failure_while_storing_the_catalog_stays_a_500(client, empty_feed_db, monkeypatch):
    monkeypatch.setattr(feed_manager.requests, "get", lambda *a, **k: _Resp(text="Vendor;Category;Url;Description;FeedStatus\nAcme;IP;https://x.example/ip.txt;d;active\n"))

    def broken_db():
        raise RuntimeError("disk full")

    monkeypatch.setattr(feed_manager, "connect", lambda *a, **k: broken_db())
    resp = client.post("/api/feeds/catalog/sync")
    assert resp.status_code == 500, resp.text
    assert "disk full" not in resp.text, "lỗi cục bộ chỉ được ghi log, không gửi nguyên văn cho người dùng"
