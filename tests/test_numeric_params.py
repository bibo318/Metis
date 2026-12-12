"""Số nguyên cực lớn ở tham số truy vấn hoặc đường dẫn của route GET không được làm máy chủ trả 5xx.

SQLite chỉ nhận số nguyên 64 bit: `LIMIT ? OFFSET ?` với 99999999999999999999 ném OverflowError ("Python int too large to convert to SQL"),
và phép tính thời gian kiểu `time.time() - hours * 3600` tràn ("timestamp out of range for platform time_t"). Bảy route trả 500 khi quét
tham số độc hại: audit, bài CTI, cảnh báo Software Watch và bốn route Telegram. Test gọi mọi route GET có tham số số nguyên với bốn giá trị:
20 chữ số 9 và 2**53 - 1, mỗi giá trị cả dương lẫn âm. Giá trị đầu bị `param_guard` chặn ở lớp tiếp nhận (422); giá trị sau còn lọt qua
guard nên đi thẳng vào phép tính của route và bắt các lỗi tràn bên trong (như `hours` ở /api/cti/articles). Chỉ chấp nhận 2xx/4xx, hoặc
5xx có chủ đích (501 hộp thoại chọn tệp chỉ có ở Windows, 502 nguồn ngoài không với tới được, 503 công cụ agent cần MANTIS_AGENT_TOKEN).
Mạng bị chặn trong lúc chạy nên không route nào gọi ra ngoài.
"""
import re
import socket

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

HUGE = "9" * 20
LARGEST_SAFE = "9007199254740991"  # 2**53 - 1: còn qua được param_guard, nên đi thẳng vào phép tính của route
VALUES = {"huge": HUGE, "huge-negative": "-" + HUGE, "largest-safe": LARGEST_SAFE, "largest-safe-negative": "-" + LARGEST_SAFE}
ALLOWED_5XX = {501, 502, 503}


def _flat(routes, prefix=""):
    for route in routes:
        original = getattr(route, "original_router", None)
        if original is not None:
            context = getattr(route, "include_context", None)
            yield from _flat(original.routes, prefix + (getattr(context, "prefix", "") or ""))
        else:
            yield prefix, route


def _int_parameters():
    """(đường dẫn đầy đủ, 'query' hoặc 'path', tên) của mọi tham số số nguyên ở route GET /api."""
    import main
    from fastapi.routing import APIRoute
    found = []
    for prefix, route in _flat(main.app.routes):
        if not isinstance(route, APIRoute) or "GET" not in (route.methods or set()):
            continue
        full = prefix + route.path
        if not full.startswith("/api"):
            continue
        for kind, fields in (("query", route.dependant.query_params), ("path", route.dependant.path_params)):
            for field in fields:
                annotation = getattr(getattr(field, "field_info", None), "annotation", None)
                if annotation is int or getattr(annotation, "__args__", None) and int in annotation.__args__:
                    found.append((full, kind, field.alias or field.name))
    return sorted(set(found))


def _benign_path(path, skip, value=""):
    def fill(match):
        name = match.group(1).split(":")[0]
        if name == skip:
            return value
        return "1" if name.lower().endswith("id") or name.lower() in ("n", "index", "page") else "test"
    return re.sub(r"\{([^}]+)\}", fill, path)


PARAMETERS = _int_parameters()


def test_the_scan_finds_the_integer_parameters_it_is_meant_to_cover():
    names = {(path, name) for path, _, name in PARAMETERS}
    assert ("/api/cti/articles", "offset") in names
    assert ("/api/tg/messages", "limit") in names
    assert len(PARAMETERS) >= 20, f"chỉ tìm thấy {len(PARAMETERS)} tham số số nguyên: bộ quét đã hỏng"


@pytest.fixture
def offline(monkeypatch):
    def refuse(*args, **kwargs):
        raise socket.gaierror(-3, "offline (test)")
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


@pytest.mark.parametrize("label", list(VALUES))
@pytest.mark.parametrize("path, kind, name", PARAMETERS, ids=[f"{p}?{n}" if k == "query" else f"{p}/{{{n}}}" for p, k, n in PARAMETERS])
def test_a_huge_integer_is_not_a_server_error(client, offline, path, kind, name, label):
    value = VALUES[label]
    if kind == "path":
        url = _benign_path(path, name, value)
        params = {}
    else:
        url = _benign_path(path, "")
        params = {name: value}
    resp = client.get(url, params=params)
    assert resp.status_code < 500 or resp.status_code in ALLOWED_5XX, f"GET {url} {params}: {resp.status_code} {resp.text[:200]}"


# ── Phép tính bên trong hàm, không qua HTTP ─────────────────────────────────────────────────────────────────────

@pytest.fixture
def cti_since(tmp_path, monkeypatch):
    """Chạy `cti_query.recent` trên DB tạm và trả về mốc `since_iso` mà nó chuyển cho truy vấn."""
    import cti_config
    import cti_db
    import cti_query
    monkeypatch.setattr(cti_config, "CTI_DB_PATH", str(tmp_path / "cti" / "cti_articles.db"))
    monkeypatch.setattr(cti_db, "_INITIALIZED_DB_PATHS", set())
    seen = {}
    real = cti_db.recent_articles

    def spy(**kwargs):
        seen.update(kwargs)
        return real(**kwargs)

    monkeypatch.setattr(cti_db, "recent_articles", spy)

    def run(hours):
        seen.clear()
        result = cti_query.recent(hours=hours)
        return result, seen["since_iso"]

    return run


def _hours_ago(iso):
    import calendar
    import time
    return (time.time() - calendar.timegm(time.strptime(iso, "%Y-%m-%dT%H:%M:%S"))) / 3600


@pytest.mark.parametrize("hours", [2**53 - 1, 10**12, 10**9, 24 * 365 * 5000])
def test_a_huge_cti_time_window_is_clamped_instead_of_overflowing(cti_since, hours):
    import cti_query
    result, since = cti_since(hours)
    assert result["total"] == 0 and result["results"] == []
    assert abs(_hours_ago(since) - cti_query.MAX_WINDOW_HOURS) < 0.1, "cửa sổ quá lớn phải bị kẹp về MAX_WINDOW_HOURS"


@pytest.mark.parametrize("hours", [1, 24, 24 * 30, 24 * 365 * 20])
def test_a_reasonable_cti_time_window_is_left_untouched(cti_since, hours):
    _, since = cti_since(hours)
    assert abs(_hours_ago(since) - hours) < 0.1


@pytest.mark.parametrize("hours", [0, -5])
def test_no_cti_time_window_means_no_time_filter(cti_since, hours):
    assert cti_since(hours)[1] == ""
