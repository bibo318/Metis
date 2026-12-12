import os
import sys

import pytest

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
