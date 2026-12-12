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


class FakeClock:
    """Đồng hồ giả cho kho sighting: gọi được như time.time() và nhảy tới bằng advance()."""

    def __init__(self, start):
        self.now = float(start)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture
def ioc_db(tmp_path, monkeypatch):
    """Kho sighting tạm cùng đồng hồ giả (2027-01-15T08:00:00Z): không chạm vào backend/data."""
    import ioc_store
    monkeypatch.setattr(ioc_store, "DB_PATH", str(tmp_path / "ioc_store.db"))
    monkeypatch.setattr(ioc_store, "_ready_for", None)
    clock = FakeClock(1_800_000_000)
    monkeypatch.setattr(ioc_store, "_clock", clock)
    return clock
