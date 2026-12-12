import os
import sys

import pytest

# Một file .env có thật trên máy dev (ví dụ METIS_SERVER_MODE=1) không được làm lệch kết quả test.
os.environ.setdefault("METIS_SKIP_DOTENV", "1")

BACKEND = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend")
if BACKEND not in sys.path:
    sys.path.insert(0, BACKEND)


@pytest.fixture(scope="session")
def client():
    """TestClient cho FastAPI app thật. Bỏ qua khi môi trường chưa cài fastapi/httpx.

    Import `main` tạo các file SQLite trong backend/data (đã nằm trong .gitignore).
    Không dùng `with TestClient(...)` nên các tác vụ nền lúc khởi động không chạy.
    """
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient
    import main
    return TestClient(main.app)


@pytest.fixture
def sw_db(tmp_path, monkeypatch):
    """Cơ sở dữ liệu Software Watch tạm: không chạm vào backend/data và không khởi động luồng quét nền."""
    import software_monitor as sw
    monkeypatch.setattr(sw, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(sw, "DB_PATH", str(tmp_path / "software_watch.db"))
    monkeypatch.setattr(sw, "_auto_scan_started", True)
    sw._settings_cache.clear()
    sw.init_db()
    return tmp_path / "software_watch.db"
