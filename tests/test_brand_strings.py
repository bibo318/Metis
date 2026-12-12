"""Chữ MANTIS cũ không được quay lại trong mã backend (báo cáo, prompt AI, User-Agent, tiêu đề API).

Metis là bản fork của MANTIS nên tên cũ vẫn có chỗ chính đáng: dòng ghi công, biến môi trường MANTIS_*, header
X-MANTIS-Agent-Token, mã công cụ mantis.v1.*, tên tệp, và khóa cũ "MANTIS" của bảng độ tin cậy nguồn (giữ để dữ liệu đã
lưu vẫn khớp). Mọi chữ MANTIS đứng riêng còn lại đều là chữ hiển thị sai thương hiệu: báo cáo gửi cho người khác, prompt
của AI, User-Agent gửi tới nhà cung cấp, tiêu đề Swagger.
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# MANTIS/1.0 (hậu tố phiên bản của User-Agent) cũng là chữ đứng riêng; MANTIS/đường-dẫn thì không
STANDALONE = re.compile(r"(?<![\w/-])MANTIS(?!\w)(?!/(?!\d))")
ATTRIBUTION_WORDS = ("fork", "fareedfauzi", "upstream")
LEGACY_KEY = '"MANTIS": {"tier": "local"'
SKIP_DIRS = {"data", "venv", "__pycache__"}


def _backend_files():
    for dirpath, dirs, names in os.walk(os.path.join(ROOT, "backend")):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in names:
            if name.endswith((".py", ".java", ".md")):
                yield os.path.join(dirpath, name)


def test_no_stale_brand_name_in_backend_code():
    stale = []
    for path in _backend_files():
        with open(path, encoding="utf-8", errors="replace") as f:
            for number, line in enumerate(f, 1):
                if (STANDALONE.search(line) and LEGACY_KEY not in line
                        and not any(word in line.lower() for word in ATTRIBUTION_WORDS)):
                    stale.append(f"{os.path.relpath(path, ROOT)}:{number}: {line.strip()[:100]}")
    assert not stale, "còn chữ MANTIS ngoài ngữ cảnh ghi công:\n" + "\n".join(stale)


def test_the_scan_really_finds_the_old_name():
    """Bài quét ở trên phải bắt được cả dạng User-Agent MANTIS-xxx lẫn chữ đứng riêng, và bỏ qua định danh."""
    assert STANDALONE.search('headers={"User-Agent": "MANTIS-CTI/1.0"}')
    assert STANDALONE.search('"User-Agent": "MANTIS/1.0 (passive research client)"')
    assert STANDALONE.search('"Mozilla/5.0 (compatible; MANTIS/2.1; research)"')
    assert STANDALONE.search('title="MANTIS"')
    assert STANDALONE.search("# the MANTIS report")
    for identifier in ("MANTIS_PORT", "X-MANTIS-Agent-Token", "mantis.v1.ioc_lookup_auto", "fareedfauzi/MANTIS",
                       "https://github.com/fareedfauzi/MANTIS/issues"):
        assert not STANDALONE.search(identifier), identifier


def test_source_reliability_knows_metis_and_the_legacy_name(client):
    """Nhãn nguồn so khớp mờ theo tên: nhãn mới "Metis ..." và nhãn "MANTIS ..." trong dữ liệu đã lưu đều là nguồn cục bộ."""
    import ai_service
    for label in ("Metis", "Metis Case Workspace", "Metis Similarity", "Metis knowledge", "Metis local evidence",
                  "Metis correlation", "MANTIS", "MANTIS Case Workspace", "MANTIS knowledge", "MANTIS correlation"):
        assert ai_service._source_reliability(label)["tier"] == "local", label
    assert ai_service._source_reliability("Zzz Qqq")["tier"] == "unknown"


def test_the_api_title_is_metis(client):
    import main
    assert main.app.title == "Metis"
    if main._DOCS_ENABLED:                      # workstation mode: Swagger mở, tiêu đề phải là Metis
        info = client.get("/openapi.json").json()["info"]
        assert info["title"] == "Metis"
