"""Chặn số nguyên quá lớn ở tham số truy vấn và đường dẫn của mọi route, ở một chỗ cho cả ứng dụng.

SQLite chỉ nhận số nguyên 64 bit: `LIMIT ? OFFSET ?` hay `WHERE id = ?` với 99999999999999999999 ném OverflowError ("Python int too large to
convert to SQL") và route trả 500; phép tính thời gian như `time.time() - hours * 3600` cũng tràn. Quét tham số độc hại tìm ra khoảng mười lăm
route GET như vậy (audit, bài CTI, cảnh báo Software Watch, Telegram, infra-hunts, similarity), và các route ghi có id trong đường dẫn cũng thế.
Sửa từng tham số thì route mới lại quên, nên `reject_oversized_integers` là một dependency toàn cục (`FastAPI(dependencies=[...])`, chạy cả cho
router được include, mọi phương thức): tham số khai báo kiểu int phải nằm trong ±(2**53 - 1), là số nguyên an toàn của JavaScript, mà giao diện
cũng không gửi chính xác được số lớn hơn. Giới hạn đó còn đủ nhỏ để `(page - 1) * page_size` với cỡ trang tối đa vẫn nằm trong int64. Vượt thì
trả 422 theo đúng dạng lỗi xác thực của FastAPI.

Chỉ xét tham số khai báo là int (kể cả Optional[int], list[int] và dependency lồng nhau): tham số chuỗi được phép chứa số dài, và `Union[int, str]`
còn nhánh chuỗi nên không bị chặn. Phép tính riêng (ví dụ nhân giờ với 3600) vẫn phải tự kẹp ở route.
"""
import re
import types
import typing

from fastapi import Request
from fastapi.exceptions import RequestValidationError

MAX_SAFE_INT = 2 ** 53 - 1
_MAX_DIGITS = len(str(MAX_SAFE_INT))
# Các dạng chuỗi mà pydantic nhận làm số nguyên: dấu +/-, chữ số ASCII có thể ngăn bằng "_", phần thập phân toàn số 0 ("5.0"); khoảng trắng hai đầu
# được cắt trước. Chữ số Unicode, "1e30", "0x10" không được nhận nên để cho bước xác thực thường báo lỗi.
_INT_TEXT = re.compile(r"[+-]?([0-9][0-9_]*)(?:\.0*)?")
_CACHE_ATTRIBUTE = "_metis_int_parameters"


def out_of_range(text: str) -> bool:
    """`text` là một số nguyên (theo cách pydantic hiểu) nằm ngoài ±(2**53 - 1)? Chuỗi không phải số nguyên thì không."""
    match = _INT_TEXT.fullmatch(text.strip())
    if match is None:
        return False
    digits = match.group(1).replace("_", "").lstrip("0")
    return len(digits) > _MAX_DIGITS or (digits != "" and int(digits) > MAX_SAFE_INT)


def is_int_type(annotation) -> bool:
    """Kiểu int thuần, Optional[int], list[int]..., hoặc Annotated của chúng; không tính bool, float, str hay Union[int, str]."""
    if annotation is int:
        return True
    origin = typing.get_origin(annotation)
    args = typing.get_args(annotation)
    if origin is typing.Annotated:
        return is_int_type(args[0])
    if origin is typing.Union or origin is types.UnionType:
        members = [arg for arg in args if arg is not type(None)]
        return bool(members) and all(is_int_type(arg) for arg in members)
    if origin in (list, set, frozenset, tuple):
        return bool(args) and is_int_type(args[0])
    return False


def _int_parameters(route):
    """(tên tham số đường dẫn kiểu int, tên tham số truy vấn kiểu int) của route, gồm cả dependency lồng nhau; tính một lần rồi giữ trên route."""
    cached = getattr(route, _CACHE_ATTRIBUTE, None)
    if cached is None:
        path_names, query_names = [], []

        def walk(dependant):
            for field in dependant.path_params:
                if is_int_type(getattr(field.field_info, "annotation", None)):
                    path_names.append(field.alias or field.name)
            for field in dependant.query_params:
                if is_int_type(getattr(field.field_info, "annotation", None)):
                    query_names.append(field.alias or field.name)
            for sub in dependant.dependencies:
                walk(sub)

        walk(route.dependant)
        cached = (tuple(path_names), tuple(query_names))
        setattr(route, _CACHE_ATTRIBUTE, cached)
    return cached


def _too_big(value) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return abs(value) > MAX_SAFE_INT
    return isinstance(value, str) and out_of_range(value)


def _error(where: str, name: str, value) -> dict:
    return {"type": "int_range", "loc": (where, name), "msg": f"Số nguyên phải nằm trong khoảng ±{MAX_SAFE_INT}.", "input": str(value)[:40]}


async def reject_oversized_integers(request: Request) -> None:
    route = request.scope.get("route")
    if getattr(route, "dependant", None) is None:
        return
    path_names, query_names = _int_parameters(route)
    if not path_names and not query_names:
        return
    errors = [_error("path", name, request.path_params[name]) for name in path_names
              if name in request.path_params and _too_big(request.path_params[name])]
    for name in query_names:
        errors.extend(_error("query", name, value) for value in request.query_params.getlist(name) if _too_big(value))
    if errors:
        raise RequestValidationError(errors)
