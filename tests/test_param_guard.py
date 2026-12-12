"""Số nguyên quá lớn ở tham số route bị chặn một chỗ (backend/param_guard.py).

SQLite chỉ nhận số nguyên 64 bit nên `LIMIT ? OFFSET ?` hay `WHERE id = ?` với 99999999999999999999 ném OverflowError và route trả 500.
Guard là một dependency toàn cục: tham số kiểu int ở truy vấn và đường dẫn của MỌI route (mọi phương thức, kể cả router được include)
phải nằm trong ±(2**53 - 1), là số nguyên an toàn của JavaScript (giao diện không gửi chính xác được số lớn hơn) và còn đủ nhỏ để
`(page - 1) * page_size` không tràn int64. Vượt thì 422 theo đúng dạng lỗi xác thực của FastAPI.
"""
import asyncio
import typing

import pytest

import param_guard
from param_guard import MAX_SAFE_INT, is_int_type, out_of_range

BIG = "9" * 20


# ── out_of_range: mọi dạng chuỗi số nguyên mà pydantic chấp nhận ────────────────────────────────────────────

@pytest.mark.parametrize("text", [
    "0", "1", "-1", "+5", "007", "-0", "9007199254740991", "-9007199254740991", "+9007199254740991", " 5 ",
    "1_000", "9_007_199_254_740_991", "5.0", "5.000", "0" * 60 + "5", "-" + "0" * 60 + "5",
])
def test_integers_inside_the_range_pass(text):
    assert out_of_range(text) is False


@pytest.mark.parametrize("text", [
    "9007199254740992", "-9007199254740992", BIG, "-" + BIG, "+" + BIG, " " + BIG + " ", "99_999_999_999_999_999_999",
    BIG + ".0", BIG + ".000", "9" * 5000, "-" + "9" * 41, "1" + "0" * 41,
])
def test_integers_outside_the_range_are_flagged_in_every_spelling_pydantic_accepts(text):
    assert out_of_range(text) is True


@pytest.mark.parametrize("text", ["", "abc", "1e30", "1e999", "nan", "inf", "0x10", "5.5", BIG + ".5", "1-2", "--5", "12abc",
                                  "9" * 20 + "x", "９" * 20, " ", "+", "_"])
def test_text_that_is_not_an_integer_is_left_to_the_normal_validation(text):
    assert out_of_range(text) is False


def test_the_boundary_is_the_javascript_safe_integer():
    assert MAX_SAFE_INT == 2 ** 53 - 1
    assert out_of_range(str(MAX_SAFE_INT)) is False
    assert out_of_range(str(MAX_SAFE_INT + 1)) is True
    assert MAX_SAFE_INT * 500 < 2 ** 63, "page * page_size với cỡ trang tối đa vẫn nằm trong int64"


# ── is_int_type ─────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("annotation, expected", [
    (int, True),
    (typing.Optional[int], True),
    (typing.Union[int, None], True),
    (int | None, True),
    (typing.List[int], True),
    (list[int], True),
    (typing.Annotated[int, "chú thích"], True),
    (typing.Optional[typing.List[int]], True),
    (typing.Union[int, str], False),  # còn nhánh chuỗi: số lớn dạng chữ vẫn hợp lệ
    (str, False),
    (float, False),
    (bool, False),
    (bytes, False),
    (typing.List[str], False),
    (typing.Optional[str], False),
    (None, False),
    (typing.Any, False),
])
def test_is_int_type(annotation, expected):
    assert is_int_type(annotation) is expected


# ── Qua ứng dụng FastAPI nhỏ ────────────────────────────────────────────────────────────────────────────────

@pytest.fixture(scope="module")
def http():
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from fastapi import APIRouter, Depends, FastAPI, Query
    from fastapi.testclient import TestClient

    app = FastAPI(dependencies=[Depends(param_guard.reject_oversized_integers)])

    def paging(page: int = 1, tag: typing.Optional[int] = None):
        return page

    @app.get("/items/{item_id}")
    def item(item_id: int, offset: int = 0, since: typing.Optional[float] = None, name: str = "", mixed: typing.Union[int, str] = 0,
             ids: typing.List[int] = Query(default=[]), page: int = Depends(paging)):
        return {"item_id": item_id, "offset": offset, "name": name, "mixed": mixed, "ids": ids, "page": page}

    @app.delete("/items/{item_id}")
    def drop(item_id: int):
        return {"deleted": item_id}

    @app.get("/plain")
    def plain():
        return {"ok": True}

    @app.get("/conv/{n:int}")
    def converted(n: int):
        return {"n": n}

    @app.get("/aliased")
    def aliased(page_size: int = Query(10, alias="page-size")):
        return {"page_size": page_size}

    inner = APIRouter(prefix="/inc")

    @inner.post("/jobs/{job_id}/cancel")
    def cancel(job_id: int):
        return {"cancelled": job_id}

    app.include_router(inner)
    with TestClient(app) as client:
        yield client


def test_normal_values_pass_through(http):
    resp = http.get("/items/7", params={"offset": 20, "name": "abc", "ids": [1, 2]})
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"item_id": 7, "offset": 20, "name": "abc", "mixed": 0, "ids": [1, 2], "page": 1}


def test_the_largest_safe_integer_passes(http):
    resp = http.get(f"/items/{MAX_SAFE_INT}", params={"offset": MAX_SAFE_INT})
    assert resp.status_code == 200, resp.text


@pytest.mark.parametrize("params", [{"offset": BIG}, {"offset": "-" + BIG}, {"offset": " " + BIG}, {"offset": "+" + BIG},
                                    {"offset": BIG + ".0"}, {"page": BIG}, {"ids": ["1", BIG]}, {"offset": str(MAX_SAFE_INT + 1)}])
def test_a_query_integer_out_of_range_is_a_422(http, params):
    resp = http.get("/items/1", params=params)
    assert resp.status_code == 422, resp.text
    detail = resp.json()["detail"][0]
    assert detail["type"] == "int_range" and detail["loc"][0] == "query" and detail["loc"][1] in params
    assert "9007199254740991" in detail["msg"]
    assert len(detail["input"]) <= 40, "không phản chiếu lại cả chuỗi số dài"


def test_a_path_integer_out_of_range_is_a_422_for_every_method(http):
    for resp in (http.get(f"/items/{BIG}"), http.delete(f"/items/{BIG}"), http.post(f"/inc/jobs/-{BIG}/cancel")):
        assert resp.status_code == 422, resp.text
        assert resp.json()["detail"][0]["loc"][0] == "path"


def test_every_offending_parameter_is_reported(http):
    resp = http.get(f"/items/{BIG}", params={"offset": BIG, "page": BIG})
    assert {tuple(e["loc"]) for e in resp.json()["detail"]} == {("path", "item_id"), ("query", "offset"), ("query", "page")}


def test_text_parameters_are_not_touched(http):
    resp = http.get("/items/1", params={"name": BIG, "mixed": BIG})
    assert resp.status_code == 200, resp.text
    assert resp.json()["name"] == BIG, "tham số chuỗi được phép chứa số dài"
    assert resp.json()["mixed"] == BIG or resp.json()["mixed"] == int(BIG), "Union[int, str] không bị chặn"


def test_a_float_parameter_is_not_touched(http):
    assert http.get("/items/1", params={"since": "1e30"}).status_code == 200


def test_malformed_integers_are_left_to_the_ordinary_422(http):
    resp = http.get("/items/1", params={"offset": "abc"})
    assert resp.status_code == 422 and resp.json()["detail"][0]["type"] == "int_parsing"


def test_a_route_without_parameters_is_unaffected(http):
    assert http.get("/plain", params={"anything": BIG}).status_code == 200


def test_the_integer_parameters_of_a_route_are_found_once_and_kept_on_the_route(http):
    """Gồm cả tham số của dependency lồng nhau (page, tag); bỏ qua float, chuỗi và Union[int, str]."""
    http.get("/items/1")
    route = next(r for r in http.app.routes if getattr(r, "path", "") == "/items/{item_id}" and "GET" in r.methods)
    assert route._metis_int_parameters == (("item_id",), ("offset", "ids", "page", "tag"))
    kept = route._metis_int_parameters
    http.get("/items/2")
    assert route._metis_int_parameters is kept


def test_a_very_long_number_is_not_echoed_back_in_full(http):
    resp = http.get("/items/1", params={"offset": "9" * 5000})
    assert resp.status_code == 422
    assert resp.json()["detail"][0]["input"] == "9" * 40


def test_an_integer_produced_by_a_path_converter_is_checked_too(http):
    """Bộ chuyển đổi `{n:int}` của Starlette đưa vào request.path_params một số nguyên thật, không phải chuỗi."""
    assert http.get(f"/conv/{MAX_SAFE_INT}").json() == {"n": MAX_SAFE_INT}
    resp = http.get(f"/conv/{BIG}")
    assert resp.status_code == 422 and resp.json()["detail"][0]["loc"] == ["path", "n"]


@pytest.mark.parametrize("value, expected", [
    (0, False), (MAX_SAFE_INT, False), (-MAX_SAFE_INT, False), (MAX_SAFE_INT + 1, True), (-(MAX_SAFE_INT + 1), True),
    (10 ** 30, True), (-(10 ** 30), True), (True, False), (False, False), (None, False), (b"9" * 30, False),
    (BIG, True), ("-" + BIG, True), ("abc", False),
])
def test_too_big_judges_ints_and_strings_alike(value, expected):
    assert param_guard._too_big(value) is expected


def test_a_parameter_with_an_alias_is_checked_under_the_name_the_client_sends(http):
    assert http.get("/aliased", params={"page-size": 5}).json() == {"page_size": 5}
    resp = http.get("/aliased", params={"page-size": BIG})
    assert resp.status_code == 422
    assert resp.json()["detail"][0]["loc"] == ["query", "page-size"]


def _call_guard(scope):
    from starlette.requests import Request
    base = {"type": "http", "method": "GET", "path": "/", "headers": [], "path_params": {}, "query_string": f"offset={BIG}".encode()}
    return asyncio.run(param_guard.reject_oversized_integers(Request({**base, **scope})))


def test_a_request_without_a_matched_fastapi_route_is_left_alone():
    """Khớp route thất bại (404) thì dependency không chạy; nhưng nếu scope vẫn không có route hay route không phải APIRoute thì guard không được nổ."""
    from starlette.routing import Route
    assert _call_guard({}) is None
    assert _call_guard({"route": None}) is None
    assert _call_guard({"route": Route("/", lambda request: None)}) is None


# ── Ứng dụng thật ───────────────────────────────────────────────────────────────────────────────────────────

def test_the_real_app_installs_the_guard_on_every_kind_of_route(client, monkeypatch):
    import main
    monkeypatch.delenv("METIS_SERVER_MODE", raising=False)
    assert any(getattr(dep.dependency, "__name__", "") == "reject_oversized_integers" for dep in main.app.router.dependencies), \
        "FastAPI(dependencies=[Depends(param_guard.reject_oversized_integers)]) phải có trong main.py"
    for method, url in (("get", f"/api/cti/article/{BIG}"), ("get", f"/api/cti/articles?offset={BIG}"),
                        ("delete", f"/api/infra-hunts/{BIG}"), ("get", f"/api/agent/audit/recent?limit={BIG}")):
        resp = getattr(client, method)(url)
        assert resp.status_code == 422, f"{method.upper()} {url}: {resp.status_code} {resp.text[:200]}"
