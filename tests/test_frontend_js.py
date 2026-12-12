"""Chạy các bài kiểm tra JavaScript trong tests/js bằng bộ chạy test có sẵn của Node (không cần npm)."""
import pathlib
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js chưa được cài")
def test_frontend_unit_tests():
    # Truyền từng file: Node 20 trở xuống không mở rộng thư mục/glob cho --test.
    files = sorted(str(p) for p in (ROOT / "tests" / "js").glob("*.test.js"))
    assert files, "không có file tests/js/*.test.js"
    out = subprocess.run(["node", "--test", *files], capture_output=True, text=True, timeout=180, cwd=ROOT)
    assert out.returncode == 0, (out.stdout + out.stderr)[-4000:]
