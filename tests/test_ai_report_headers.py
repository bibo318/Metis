"""Các route trả báo cáo HTML của AI case phải gắn CSP có `sandbox` (origin mờ) và chặn kết nối ra ngoài.

Báo cáo chứa dữ liệu không tin cậy và có script của chính nó. Nếu một chỗ nhúng thiếu escape lọt qua, header này là lớp chặn
cuối: tab mở thẳng URL báo cáo không có origin của Metis nên script không đọc được token đăng nhập, và không gửi dữ liệu ra ngoài.
"""
import re

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

import ai_case_service as m  # noqa: E402


@pytest.fixture
def case(client, tmp_path, monkeypatch):
    """Một case thật trong CSDL tạm (không chạm backend/data), qua đường tạo case của sản phẩm."""
    monkeypatch.setattr(m, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(m, "CASE_DB_PATH", str(tmp_path / "cases.db"))
    m.init_db()
    created = m.sync_case_from_context({"page": "ip", "query": {"value": "203.0.113.9"}}, note="test")
    return created["case_id"]


def directives(resp):
    csp = resp.headers["content-security-policy"]
    return {p.split()[0]: p.split()[1:] for p in (x.strip() for x in csp.split(";")) if p}


def assert_isolated(resp):
    assert resp.status_code == 200, resp.text[:300]
    assert resp.headers["content-type"].startswith("text/html")
    d = directives(resp)
    # sandbox không có allow-same-origin: origin mờ nên không đọc được localStorage của Metis
    assert "sandbox" in d
    assert "allow-same-origin" not in d["sandbox"]
    assert "allow-top-navigation" not in d["sandbox"] and "allow-forms" not in d["sandbox"]
    assert "allow-scripts" in d["sandbox"]  # báo cáo cần script của chính nó (sao chép, defang, tải về)
    # không gọi ra ngoài được: script độc không thể gửi token/dữ liệu đi
    assert d["default-src"] == ["'none'"]
    assert d["connect-src"] == ["'none'"]
    assert d["form-action"] == ["'none'"]
    assert d["base-uri"] == ["'none'"]
    assert d["img-src"] == ["data:"]
    # chỉ CSS/font từ cdnjs, không có kho nào khác và không có ký tự đại diện
    for name, values in d.items():
        assert not any(v in ("*", "http:", "https:") for v in values), f"{name} quá rộng: {values}"
    assert d["frame-ancestors"] == ["'self'"]
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["referrer-policy"] == "no-referrer"


def test_report_html_route_is_isolated(client, case):
    resp = client.get(f"/api/ai/case/{case}/report-html")
    assert_isolated(resp)
    assert "203.0.113.9" in resp.text


def test_saved_report_route_is_isolated(client, case):
    # Lần đầu chưa có tệp: route tạo lại báo cáo từ case_id (nhánh dự phòng); lần sau đọc tệp đã lưu.
    name = f"mantis_report_{case}.html"
    assert_isolated(client.get(f"/api/ai/reports/{name}"))
    m.generate_case_html_report(case)
    assert_isolated(client.get(f"/api/ai/reports/{name}"))


def test_unknown_report_still_404_without_report_headers(client, case):
    resp = client.get("/api/ai/reports/khong_ton_tai.html")
    assert resp.status_code == 404


def test_sandbox_tokens_match_the_frontend(client, case):
    """Hộp xem (iframe) và tab mở từ nút dùng REPORT_SANDBOX/REPORT_CSP của frontend: phải khớp header của backend."""
    import os
    js = open(os.path.join(os.path.dirname(__file__), "..", "frontend", "export-utils.js"), encoding="utf-8").read()
    fe_sandbox = re.search(r"const REPORT_SANDBOX = '([^']*)'", js).group(1).split()
    d = directives(client.get(f"/api/ai/case/{case}/report-html"))
    assert sorted(d["sandbox"]) == sorted(fe_sandbox)


def test_report_scripts_do_not_need_network_or_storage(client, case):
    """Báo cáo không được nạp script ngoài hay gọi mạng: CSP `script-src 'unsafe-inline'` và `connect-src 'none'` chỉ đúng khi đó."""
    html = client.get(f"/api/ai/case/{case}/report-html").text
    assert not re.search(r"<script[^>]+\bsrc=", html, re.I)
    assert not re.search(r"\b(fetch|XMLHttpRequest|WebSocket|sendBeacon|localStorage|sessionStorage|indexedDB)\b", html)
