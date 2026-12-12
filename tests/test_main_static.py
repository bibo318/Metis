"""Kiểm tra tĩnh main.py bằng AST (không cần cài FastAPI)."""
import ast
import pathlib

MAIN = pathlib.Path(__file__).resolve().parents[1] / "backend" / "main.py"
TREE = ast.parse(MAIN.read_text(encoding="utf-8"))


def _function(name):
    return next(n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name == name)


def test_intel_request_accepts_criminalip_key():
    cls = next(n for n in TREE.body if isinstance(n, ast.ClassDef) and n.name == "IntelRequest")
    fields = {s.target.id for s in cls.body if isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name)}
    assert "criminalip_key" in fields


def test_db_key_merge_covers_criminalip():
    for node in TREE.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "_INTEL_KEY_PROVIDERS" for t in node.targets):
            names = {e.value for e in node.value.elts if isinstance(e, ast.Constant)}
            assert "criminalip_key" in names
            return
    raise AssertionError("_INTEL_KEY_PROVIDERS not found")


def test_query_handlers_forward_criminalip_key():
    for handler in ("query_ip", "query_domain"):
        assert "criminalip_key" in ast.unparse(_function(handler))
