"""Bộ nạp .env: phân tích đúng cú pháp, không ghi đè môi trường thật, không nạp giá trị rỗng."""
import ast
import re
from pathlib import Path

import pytest

import env_loader

ROOT = Path(__file__).resolve().parent.parent


# --- phân tích cú pháp ------------------------------------------------------------------
def test_parses_plain_pairs_comments_and_blank_lines():
    text = "# ghi chú\n\nA=1\n  B = two  \nC=\n"
    assert env_loader.parse_env_text(text) == {"A": "1", "B": "two", "C": ""}


def test_export_prefix_and_crlf_and_bom_friendly_lines():
    assert env_loader.parse_env_text("export A=1\r\nB=2\r\n") == {"A": "1", "B": "2"}


def test_quoted_values_keep_hash_and_spaces():
    text = 'A="x # y"\nB=\'p q\'\nC="a\\nb\\"c"\n'
    assert env_loader.parse_env_text(text) == {"A": "x # y", "B": "p q", "C": 'a\nb"c'}


def test_inline_comment_needs_whitespace_before_hash():
    text = "A=abc #chú thích\nB=abc#khong-phai-chu-thich\n"
    assert env_loader.parse_env_text(text) == {"A": "abc", "B": "abc#khong-phai-chu-thich"}


def test_value_may_contain_equals_signs():
    assert env_loader.parse_env_text("TOKEN=ab==cd=\n") == {"TOKEN": "ab==cd="}


def test_invalid_lines_are_ignored():
    text = "not a pair\n1BAD=1\nA-B=2\n=3\nOK=4\n"
    assert env_loader.parse_env_text(text) == {"OK": "4"}


def test_unterminated_quote_does_not_raise():
    assert env_loader.parse_env_text('A="chua dong\nB=\'chua dong\n') == {"A": "chua dong", "B": "chua dong"}


# --- nạp vào môi trường -----------------------------------------------------------------
def _write(tmp_path, text):
    path = tmp_path / ".env"
    path.write_text(text, encoding="utf-8")
    return path


def test_sets_new_variables_and_reports_the_count(tmp_path, monkeypatch):
    monkeypatch.delenv("METIS_SKIP_DOTENV", raising=False)
    env = {}
    assert env_loader.load_env_file(_write(tmp_path, "A=1\nB=2\n"), environ=env) == 2
    assert env == {"A": "1", "B": "2"}


def test_existing_environment_wins_even_when_it_is_empty(tmp_path, monkeypatch):
    monkeypatch.delenv("METIS_SKIP_DOTENV", raising=False)
    env = {"A": "tu-shell", "B": ""}
    assert env_loader.load_env_file(_write(tmp_path, "A=tu-file\nB=tu-file\nC=moi\n"), environ=env) == 1
    assert env == {"A": "tu-shell", "B": "", "C": "moi"}


def test_empty_values_are_not_loaded(tmp_path, monkeypatch):
    monkeypatch.delenv("METIS_SKIP_DOTENV", raising=False)
    env = {}
    assert env_loader.load_env_file(_write(tmp_path, "METIS_SERVER_MODE=\nNETLAS_API_KEY=\n"), environ=env) == 0
    assert env == {}


def test_missing_or_unreadable_file_is_harmless(tmp_path, monkeypatch):
    monkeypatch.delenv("METIS_SKIP_DOTENV", raising=False)
    env = {}
    assert env_loader.load_env_file(tmp_path / "khong-co", environ=env) == 0
    binary = tmp_path / "bad.env"
    binary.write_bytes(b"\xff\xfe\x00\x80 not utf8 \xc3\x28")
    assert env_loader.load_env_file(binary, environ=env) == 0
    assert env == {}


def test_skip_flag_disables_loading(tmp_path, monkeypatch):
    monkeypatch.setenv("METIS_SKIP_DOTENV", "1")
    env = {}
    assert env_loader.load_env_file(_write(tmp_path, "A=1\n"), environ=env) == 0
    assert env == {}


def test_a_utf8_bom_does_not_hide_the_first_key(tmp_path, monkeypatch):
    monkeypatch.delenv("METIS_SKIP_DOTENV", raising=False)
    path = tmp_path / ".env"
    path.write_bytes(b"\xef\xbb\xbfFIRST=1\nSECOND=2\n")
    env = {}
    assert env_loader.load_env_file(path, environ=env) == 2
    assert env["FIRST"] == "1"


def test_default_path_is_the_project_root():
    assert env_loader.default_env_path() == ROOT / ".env"


def test_main_reads_dotenv_before_importing_any_project_module():
    """Nếu một module dự án được import trước, biến trong .env (ví dụ METIS_SERVER_MODE) đến quá muộn."""
    backend = ROOT / "backend"
    local = {p.stem for p in backend.glob("*.py")} | {p.name for p in backend.iterdir() if p.is_dir()}
    local.discard("env_loader")
    body = ast.parse((backend / "main.py").read_text(encoding="utf-8")).body
    call_at = next((i for i, node in enumerate(body)
                    if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
                    and ast.unparse(node.value.func) == "env_loader.load_env_file"), None)
    assert call_at is not None, "main.py không gọi env_loader.load_env_file()"
    early = []
    for node in body[:call_at]:
        if isinstance(node, ast.Import):
            early += [a.name.split(".")[0] for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            early.append(node.module.split(".")[0])
    assert not (set(early) & local), f"Module dự án được import trước khi nạp .env: {sorted(set(early) & local)}"


# --- .env.example -----------------------------------------------------------------------
EXAMPLE = (ROOT / ".env.example").read_text(encoding="utf-8")
EXAMPLE_NAMES = set(re.findall(r"^#?\s*([A-Z][A-Z0-9_]+)=", EXAMPLE, flags=re.M))


def test_example_parses_and_does_not_turn_on_anything_risky():
    values = env_loader.parse_env_text(EXAMPLE)
    for name in ("METIS_SERVER_MODE", "MANTIS_ALLOW_ALL_CORS", "MANTIS_AGENT_DEV_ALLOW_NO_TOKEN"):
        assert values.get(name, "").lower() not in {"1", "true", "yes"}, name
    # copy nguyên file mẫu không được tạo mật khẩu admin hay khóa bí mật cố định
    assert not values.get("METIS_ADMIN_PASSWORD")
    assert "METIS_SECRET_KEY" not in values


def test_every_variable_in_the_example_is_read_by_the_backend():
    source = "\n".join(p.read_text(encoding="utf-8", errors="replace")
                       for p in (ROOT / "backend").glob("*.py"))
    source += "\n".join(p.read_text(encoding="utf-8", errors="replace")
                        for p in (ROOT / "backend").glob("agent_tools/*.py"))
    missing = sorted(n for n in EXAMPLE_NAMES if n not in source)
    assert not missing, "Biến có trong .env.example nhưng không backend nào đọc: " + ", ".join(missing)


@pytest.mark.parametrize("name", ["CRIMINALIP_API_KEY", "METIS_SERVER_MODE", "METIS_ADMIN_USER",
                                  "METIS_ADMIN_PASSWORD", "METIS_ENABLE_DOCS", "METIS_SECRET_KEY"])
def test_example_documents_the_new_variables(name):
    assert name in EXAMPLE_NAMES
