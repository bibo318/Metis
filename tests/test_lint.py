"""ruff không được báo lỗi chắc chắn (tên chưa định nghĩa, import bị định nghĩa lại, lỗi cú pháp...).

Bộ quy tắc nằm trong pyproject.toml. Tự bỏ qua khi chưa cài ruff.
"""
import pathlib
import shutil
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _ruff_command():
    exe = shutil.which("ruff")
    if exe:
        return [exe]
    probe = subprocess.run([sys.executable, "-m", "ruff", "--version"], capture_output=True, text=True)
    return [sys.executable, "-m", "ruff"] if probe.returncode == 0 else None


def test_ruff_finds_no_definite_errors():
    command = _ruff_command()
    if command is None:
        pytest.skip("ruff chưa được cài (pip install -r requirements-dev.txt)")
    out = subprocess.run([*command, "check", "--no-cache", "--output-format", "concise", "."],
                         capture_output=True, text=True, cwd=ROOT, timeout=300)
    assert out.returncode == 0, (out.stdout + out.stderr)[-4000:]


def test_ruff_configuration_is_the_project_one():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'select = ["E9", "F63", "F7", "F82", "F811"]' in text
    assert "ghidra" in text  # script Ghidra dùng tên toàn cục của Ghidra
