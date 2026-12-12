"""Giải nén gói GoReSym: gói chứa liên kết, tệp thiết bị hoặc tên thoát ra ngoài thư mục đích phải bị từ chối.

Mô-đun gốc chạy bên trong IDA (import ida_*, Qt) nên không nạp được ở đây; bài kiểm tra lấy đúng hàm `_extract_archive`
từ mã nguồn thật rồi chạy riêng nó, để khi mã đổi thì bài kiểm tra vẫn bắt được.
"""
import ast
import io
import os
import shutil
import tarfile
import zipfile
from pathlib import Path

import pytest

SOURCE = Path(__file__).resolve().parents[1] / "backend" / "omni_runtime" / "genesect" / "goresym_integration.py"


def _load_extract_archive():
    tree = ast.parse(SOURCE.read_text(encoding="utf-8-sig"))
    func = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_extract_archive")
    namespace = {"os": os, "zipfile": zipfile, "tarfile": tarfile, "shutil": shutil}
    exec(compile(ast.Module(body=[func], type_ignores=[]), str(SOURCE), "exec"), namespace)
    return namespace["_extract_archive"]


@pytest.fixture()
def extract():
    return _load_extract_archive()


def _tar(path: Path, entries):
    with tarfile.open(path, "w") as archive:
        for info, payload in entries:
            archive.addfile(info, io.BytesIO(payload) if payload is not None else None)
    return path


def _file(name: str, data: bytes = b"MZ-fake"):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    return info, data


def _link(name: str, target: str, hard: bool = False):
    info = tarfile.TarInfo(name)
    info.type = tarfile.LNKTYPE if hard else tarfile.SYMTYPE
    info.linkname = target
    return info, None


def test_a_plain_tar_is_extracted(tmp_path, extract):
    archive = _tar(tmp_path / "ok.tar", [_file("GoReSym_lin")])
    dest = tmp_path / "out"
    dest.mkdir()
    extract(str(archive), str(dest))
    assert (dest / "GoReSym_lin").read_bytes() == b"MZ-fake"


def test_a_symlink_entry_is_refused_and_nothing_escapes(tmp_path, extract):
    # Cổ điển: `x -> thư mục ngoài`, rồi `x/evil` ghi xuyên qua liên kết ra ngoài thư mục đích.
    outside = tmp_path / "outside"
    outside.mkdir()
    archive = _tar(tmp_path / "evil.tar", [_link("x", str(outside)), _file("x/evil", b"owned")])
    dest = tmp_path / "out"
    dest.mkdir()
    with pytest.raises(RuntimeError, match="link or device"):
        extract(str(archive), str(dest))
    assert not (outside / "evil").exists()


def test_a_hardlink_entry_is_refused(tmp_path, extract):
    archive = _tar(tmp_path / "hard.tar", [_file("a"), _link("b", "a", hard=True)])
    dest = tmp_path / "out"
    dest.mkdir()
    with pytest.raises(RuntimeError, match="link or device"):
        extract(str(archive), str(dest))


def test_a_tar_member_escaping_by_name_is_refused(tmp_path, extract):
    archive = _tar(tmp_path / "dots.tar", [_file("../evil")])
    dest = tmp_path / "out"
    dest.mkdir()
    with pytest.raises(RuntimeError, match="unsafe path"):
        extract(str(archive), str(dest))
    assert not (tmp_path / "evil").exists()


def test_a_zip_member_escaping_by_name_is_refused(tmp_path, extract):
    archive = tmp_path / "dots.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("../evil", b"owned")
    dest = tmp_path / "out"
    dest.mkdir()
    with pytest.raises(RuntimeError, match="unsafe path"):
        extract(str(archive), str(dest))
    assert not (tmp_path / "evil").exists()


def test_a_plain_binary_is_copied_as_is(tmp_path, extract):
    raw = tmp_path / "GoReSym.exe"
    raw.write_bytes(b"MZ\x90\x00")
    dest = tmp_path / "out"
    dest.mkdir()
    extract(str(raw), str(dest))
    assert (dest / "GoReSym.exe").read_bytes() == b"MZ\x90\x00"
