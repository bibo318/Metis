"""Tính nhất quán giữa khai báo nguồn (SOURCE_CAPABILITIES), hàm tra cứu do_*_intel, route và giao diện.

Những chỗ này nằm ở bốn tệp khác nhau và chỉ gắn với nhau bằng chuỗi, nên một chỗ sót không báo lỗi gì mà chỉ lặng lẽ không chạy:
  - nguồn khai báo hỗ trợ một loại IOC nhưng hàm tra cứu không có nhánh cho nó: nút nguồn hiện ra, bấm vào không ra gì;
  - giao diện gửi một khóa API mà mô hình IntelRequest không có trường: máy chủ lặng lẽ bỏ khóa (Pydantic bỏ trường lạ);
  - route không chuyển một khóa mà hàm tra cứu nhận: nguồn đó chạy mà không có khóa (lỗi Criminal IP trước đây).
"""
import ast
import inspect
import os
import re

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

import intel_query as iq  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOOKUP_FUNCTIONS = {
    "ip": "do_ip_intel", "domain": "do_domain_intel", "url": "do_url_intel",
    "hash": "do_hash_intel", "keyword": "do_keyword_intel", "infra": "do_infra_intel",
}
# Tham số của do_*_intel đi kèm khóa API nhưng không phải khóa của một nhà cung cấp.
NON_KEY_PARAMS = {"misp_url", "misp_verify_ssl", "github_repos", "sources"}


def _read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        return f.read()


def _functions(source):
    return {n.name: n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.FunctionDef)}


@pytest.mark.parametrize("lookup", sorted(LOOKUP_FUNCTIONS))
def test_every_source_claiming_a_lookup_type_has_a_branch_for_it(lookup):
    """Nguồn khai báo `lookup: True` thì hàm do_<lookup>_intel phải nhắc tới id (hoặc bí danh) của nó."""
    fn = _functions(_read("backend/intel_query.py"))[LOOKUP_FUNCTIONS[lookup]]
    mentioned = {n.value for n in ast.walk(fn) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    ghosts = sorted(
        pid for pid, meta in iq.SOURCE_CAPABILITIES.items()
        if meta.get(lookup) and pid not in mentioned and not any(a in mentioned for a in meta.get("aliases", []))
    )
    assert not ghosts, f"nguồn khai báo hỗ trợ {lookup!r} nhưng {LOOKUP_FUNCTIONS[lookup]} không có nhánh: {ghosts}"


def _collect_query_keys():
    """Tên các trường mà collectQueryKeys() của giao diện đặt vào yêu cầu tra cứu."""
    js = _read("frontend/app.js")
    start = js.index("const collectQueryKeys = () => {")
    body = js[start:js.index("// hết collectQueryKeys", start)]
    returned = body[body.index("return {"):]
    return set(re.findall(r"^\s{12}([a-z_]+):", returned, re.M))


def test_the_ui_sends_a_known_set_of_fields():
    keys = _collect_query_keys()
    assert {"vt_key", "abusech_key", "criminalip_key", "misp_url", "github_repos"} <= keys, keys
    assert len(keys) >= 30, keys


def test_every_field_the_ui_sends_is_a_field_of_intel_request():
    import main
    model_fields = set(main.IntelRequest.model_fields)
    dropped = sorted(_collect_query_keys() - model_fields)
    assert not dropped, f"giao diện gửi nhưng IntelRequest không nhận (bị bỏ lặng lẽ): {dropped}"


def _route_call_sites():
    """(tên hàm, các tham số được truyền, có **kwargs không) cho mọi chỗ main.py gọi một hàm do_*_intel."""
    tree = ast.parse(_read("backend/main.py"))
    functions = set(LOOKUP_FUNCTIONS.values())
    sites = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
            continue
        if node.func.id == "_intel_or_500" and len(node.args) >= 3 and isinstance(node.args[1], ast.Name):
            name, positional = node.args[1].id, node.args[3:]  # sau (loại, hàm, giá trị)
        elif node.func.id in functions:
            name, positional = node.func.id, node.args[1:]  # sau giá trị
        else:
            continue
        if name not in functions:
            continue
        params = list(inspect.signature(getattr(iq, name)).parameters)
        passed = set(params[1:1 + len(positional)]) | {k.arg for k in node.keywords if k.arg}
        sites.append((name, passed, any(k.arg is None for k in node.keywords), node.lineno))
    return sites


def test_the_route_call_sites_are_found():
    names = {name for name, *_ in _route_call_sites()}
    assert {"do_ip_intel", "do_domain_intel", "do_url_intel", "do_hash_intel", "do_keyword_intel"} <= names


def test_routes_forward_every_key_their_lookup_function_accepts():
    import main
    request_fields = set(main.IntelRequest.model_fields)
    missing = []
    for name, passed, uses_star, line in _route_call_sites():
        if uses_star:
            continue
        accepted = [p for p in inspect.signature(getattr(iq, name)).parameters
                    if (p.endswith("_key") or p in NON_KEY_PARAMS) and p in request_fields]
        for param in accepted:
            if param not in passed:
                missing.append(f"main.py:{line} {name} không nhận {param}")
    assert not missing, "route không chuyển khóa mà hàm tra cứu nhận (nguồn chạy mà không có khóa): " + "; ".join(missing)
