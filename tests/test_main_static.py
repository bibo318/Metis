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


def _routes():
    """(method, path, handler name) cho mọi hàm gắn @app.<method>("path")."""
    found = []
    for node in ast.walk(TREE):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for deco in node.decorator_list:
            if (isinstance(deco, ast.Call) and isinstance(deco.func, ast.Attribute)
                    and isinstance(deco.func.value, ast.Name) and deco.func.value.id == "app"
                    and deco.args and isinstance(deco.args[0], ast.Constant) and isinstance(deco.args[0].value, str)):
                found.append((deco.func.attr.upper(), deco.args[0].value, node.name))
    return found


def test_routes_are_registered_once():
    """FastAPI giữ route đăng ký đầu tiên; bản trùng chỉ là mã chết với kiểm tra yếu hơn."""
    seen = {}
    duplicates = []
    for method, path, name in _routes():
        key = (method, path)
        if key in seen:
            duplicates.append(f"{method} {path}: {seen[key]} / {name}")
        seen[key] = name
    assert not duplicates, duplicates


def test_route_handler_names_are_unique():
    names = [name for _, _, name in _routes()]
    repeated = sorted({n for n in names if names.count(n) > 1})
    assert not repeated, repeated
