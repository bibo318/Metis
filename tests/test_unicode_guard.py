"""Surrogate lẻ trong JSON không được làm hỏng route (backend/unicode_guard.py).

JSON cho phép viết một nửa cặp surrogate dưới dạng escape, và `json.loads` của Python chấp nhận, nhưng chuỗi nhận được không mã
hóa được thành UTF-8: SQLite từ chối ghi, bộ dựng phản hồi JSON của Starlette nổ khi lời báo lỗi (422/400) phản chiếu lại đầu
vào và máy chủ trả 500. Trình duyệt tự sinh ra nó khi cắt chuỗi giữa một biểu tượng cảm xúc (`text.slice(0, 200)`).
Thân JSON được làm sạch ở lớp tiếp nhận (thay bằng U+FFFD); bộ dựng phản hồi có đường lui cho dữ liệu đến từ nguồn ngoài.

Văn bản JSON trong test dùng ký hiệu `~` thay cho dấu gạch chéo ngược để file không chứa escape unicode nào: `~ud800` là escape
của surrogate cao, `~~` là một dấu gạch chéo ngược đã thoát, `~"` là dấu nháy đã thoát. Hàm `js()` đổi ngược về JSON thật.
"""
import asyncio
import inspect
import json
import random
import re

import pytest

import unicode_guard
from unicode_guard import JsonSurrogateMiddleware, sanitize_json_bytes

BS = chr(92)
FFFD = chr(0xFFFD)
LONE_HIGH = chr(0xD800)
LONE_LOW = chr(0xDC00)
EMOJI = chr(0x1F600)
LONE = re.compile("[" + chr(0xD800) + "-" + chr(0xDFFF) + "]")


def js(text: str) -> str:
    return text.replace("~", BS)


def jb(text: str) -> bytes:
    return js(text).encode("utf-8")


def _lone_free(text: str) -> bool:
    return LONE.search(text) is None


# ── sanitize_json_bytes: từng trường hợp ────────────────────────────────────────────────────────────────────

SAME = object()  # kết quả mong đợi: không đổi

CASES = [
    ("cao lẻ", '{"a":"~ud800"}', '{"a":"~ufffd"}'),
    ("thấp lẻ", '{"a":"~udc00"}', '{"a":"~ufffd"}'),
    ("chữ hoa", '{"a":"~uD83D"}', '{"a":"~ufffd"}'),
    ("cặp hợp lệ giữ nguyên", '{"a":"~ud83d~ude00"}', SAME),
    ("cặp hợp lệ chữ hoa", '{"a":"~uD83D~uDE00"}', SAME),
    ("cặp hoa-thường lẫn nhau", '{"a":"~uD83d~uDe00"}', SAME),
    ("gạch chéo ngược đã thoát: chữ thường theo sau không phải escape", '{"a":"~~ud800"}', SAME),
    ("ba gạch: một cặp rồi một escape thật", '{"a":"~~~ud800"}', '{"a":"~~~ufffd"}'),
    ("bốn gạch", '{"a":"~~~~ud800"}', SAME),
    ("năm gạch", '{"a":"~~~~~ud800"}', '{"a":"~~~~~ufffd"}'),
    ("nửa thấp sau nửa cao đã bị thoát không thành cặp", '{"a":"~~ud83d~ude00"}', '{"a":"~~ud83d~ufffd"}'),
    ("nhiều cặp nối tiếp rồi một nửa cao lẻ", '"~ud83d~ude00~ud83d~ude00~ud83d"', '"~ud83d~ude00~ud83d~ude00~ufffd"'),
    ("cao rồi cặp hợp lệ", '{"a":"~ud800~ud83d~ude00"}', '{"a":"~ufffd~ud83d~ude00"}'),
    ("cặp hợp lệ rồi thấp lẻ", '{"a":"~ud83d~ude00~ude00"}', '{"a":"~ud83d~ude00~ufffd"}'),
    ("thấp rồi cao không phải cặp", '{"a":"~udc00~ud800"}', '{"a":"~ufffd~ufffd"}'),
    ("hai cao liền nhau", '{"a":"~ud800~ud800"}', '{"a":"~ufffd~ufffd"}'),
    ("cao rồi escape thường", '{"a":"~ud800~u0041"}', '{"a":"~ufffd~u0041"}'),
    ("cao rồi ký tự thường", '{"a":"~ud800A"}', '{"a":"~ufffdA"}'),
    ("sát biên dải nhưng không phải surrogate", '{"a":"~ud7ff~ue000"}', SAME),
    ("hai đầu dải surrogate", '{"a":"~ud800","b":"~udfff"}', '{"a":"~ufffd","b":"~ufffd"}'),
    ("khóa của đối tượng", '{"~ud800":1}', '{"~ufffd":1}'),
    ("phần tử mảng", '["~ud800","ok"]', '["~ufffd","ok"]'),
    ("lồng sâu", '{"a":[{"b":{"c":"x~ud83dy"}}]}', '{"a":[{"b":{"c":"x~ufffdy"}}]}'),
    ("chữ tiếng Việt cạnh surrogate lẻ", '{"a":"Mã độc ~ud83d"}', '{"a":"Mã độc ~ufffd"}'),
    ("escape khác để nguyên", '{"a":"~n~t~"~/~~~u00e9"}', SAME),
]


@pytest.mark.parametrize("name, source, expected", CASES, ids=[c[0] for c in CASES])
def test_sanitize_json_bytes_replaces_only_lone_surrogates(name, source, expected):
    raw = jb(source)
    out = sanitize_json_bytes(raw)
    want = raw if expected is SAME else jb(expected)
    assert out == want, f"{name}: {out!r}"
    assert len(out) == len(raw), "thay thế phải cùng độ dài để Content-Length không đổi"
    parsed = json.dumps(json.loads(out), ensure_ascii=False)
    assert _lone_free(parsed), "sau khi làm sạch không còn surrogate lẻ"
    parsed.encode("utf-8")  # mã hóa UTF-8 được


def test_sanitize_json_bytes_returns_the_same_object_when_nothing_changes():
    body = jb('{"a":"ok","b":["~u00e9","~ud83d~ude00"]}')  # có escape `\ud` nhưng là cặp hợp lệ
    assert sanitize_json_bytes(body) is body
    plain = b'{"a":1}'
    assert sanitize_json_bytes(plain) is plain


def test_sanitize_json_bytes_ignores_input_that_is_not_json():
    # Không phân tích cú pháp: văn bản hỏng vẫn được xử lý, để FastAPI báo lỗi JSON như thường lệ.
    assert sanitize_json_bytes(jb("not json ~ud800")) == jb("not json ~ufffd")
    assert sanitize_json_bytes(b"") == b""


def test_sanitize_json_bytes_handles_an_escape_at_the_very_end_of_the_text():
    assert sanitize_json_bytes(jb('"~ud83d')) == jb('"~ufffd'), "nửa cao lẻ ngay cuối văn bản (không còn gì để ghép)"
    assert sanitize_json_bytes(jb('"~udc00')) == jb('"~ufffd')
    cut = jb('"~ud83')
    assert sanitize_json_bytes(cut) is cut, "escape cụt (thiếu chữ số) không phải ứng viên"
    cut = jb('"~ud83d~ude')
    assert sanitize_json_bytes(cut) == jb('"~ufffd~ude'), "nửa thấp cụt không ghép được với nửa cao"


@pytest.mark.parametrize("run, replaced", [(100001, True), (100000, False), (3, True), (2, False), (1, True)])
def test_a_long_run_of_backslashes_keeps_the_parity_rule(run, replaced):
    """`run` dấu gạch chéo ngược rồi ud800: dấu cuối chỉ mở đầu escape khi các dấu trước nó (run - 1) tạo thành các cặp trọn."""
    body = (BS * run + "ud800").encode()
    expected = BS * run + ("ufffd" if replaced else "ud800")
    assert sanitize_json_bytes(body) == expected.encode()


def test_many_candidates_after_long_runs_are_still_handled_in_one_pass():
    unit = BS * 1000 + "ud800" + "x"  # 1000 dấu (số chẵn): dấu cuối đã bị thoát, không phải escape; lặp ba nghìn lần
    body = (unit * 3000).encode()
    assert sanitize_json_bytes(body) is body
    unit = BS * 999 + "ud800" + "x"  # 999 dấu (số lẻ): 998 dấu trước tạo thành cặp trọn, dấu cuối mở đầu một escape thật
    out = sanitize_json_bytes((unit * 3000).encode())
    assert out == ((BS * 999 + "ufffd" + "x") * 3000).encode()


TOKENS = [
    "~ud800", "~udbff", "~udc00", "~udfff", "~ud83d~ude00", "~uD83D~uDE00", "~ud83d", "~ude00",
    "~~", "~~~~", '~"', "~n", "~u00e9", "~u0041", "~ud7ff", "~ue000", "~~ud800", "~/",
    "a", "é", "Ã", " ", "ud800", "ud83d",
]


def test_sanitize_json_bytes_agrees_with_the_real_json_parser():
    """So khớp với bộ phân tích JSON thật: kết quả = chuỗi gốc đã phân tích với mọi surrogate lẻ đổi thành U+FFFD."""
    rng = random.Random(20261212)
    with_lone = 0
    for _ in range(1500):
        items = ["".join(rng.choice(TOKENS) for _ in range(rng.randint(0, 12))) for _ in range(rng.randint(1, 3))]
        text = js("[" + ",".join(f'"{s}"' for s in items) + "]")
        original = json.loads(text)  # hợp lệ theo cú pháp JSON
        reference = [LONE.sub(FFFD, s) for s in original]
        if reference != original:
            with_lone += 1
        out = sanitize_json_bytes(text.encode("utf-8"))
        assert len(out) == len(text.encode("utf-8"))
        assert json.loads(out) == reference, text
    assert with_lone > 300, "bộ sinh phải thật sự tạo ra nhiều ca có surrogate lẻ"


# ── Middleware ASGI ─────────────────────────────────────────────────────────────────────────────────────────

def _scope(method="POST", content_type="application/json", extra_headers=(), kind="http"):
    headers = [(b"host", b"testserver")]
    if content_type is not None:
        headers.append((b"content-type", content_type.encode("latin-1")))
    headers.extend(extra_headers)
    return {"type": kind, "method": method, "path": "/api/x", "headers": headers}


def _request(body: bytes, more=False):
    return {"type": "http.request", "body": body, "more_body": more}


async def _drive(scope, incoming, *, max_bytes=None, reads_after_body=0):
    """Chạy middleware trên một app bên trong ghi lại mọi thông điệp nó nhận được từ `receive`."""
    queue = list(incoming)
    seen = []
    real_calls = []

    async def receive():
        real_calls.append(1)
        return queue.pop(0) if queue else {"type": "http.disconnect"}

    async def inner(sc, rcv, send):
        while True:
            message = await rcv()
            seen.append(message)
            if message["type"] != "http.request" or not message.get("more_body", False):
                break
        for _ in range(reads_after_body):
            seen.append(await rcv())

    kwargs = {} if max_bytes is None else {"max_bytes": max_bytes}
    middleware = JsonSurrogateMiddleware(inner, **kwargs)
    await middleware(scope, receive, lambda message: None)
    return seen, len(real_calls)


def drive(*args, **kwargs):
    return asyncio.run(_drive(*args, **kwargs))


def _joined(seen):
    return b"".join(m.get("body", b"") for m in seen if m["type"] == "http.request")


def test_middleware_sanitizes_a_json_body_before_the_app_reads_it():
    seen, _ = drive(_scope(), [_request(jb('{"name":"x~ud800"}'))])
    assert _joined(seen) == jb('{"name":"x~ufffd"}')
    assert len(seen) == 1 and seen[0]["more_body"] is False


def test_middleware_joins_chunks_so_an_escape_split_across_chunks_is_still_found():
    chunks = [_request(jb('{"a":"~ud'), more=True), _request(jb('800","b":"~u'), more=True), _request(jb('0041"}'))]
    seen, _ = drive(_scope(), chunks)
    assert _joined(seen) == jb('{"a":"~ufffd","b":"~u0041"}')
    assert len(seen) == 1, "app bên trong nhận một thông điệp đầy đủ"


@pytest.mark.parametrize("content_type", [
    "application/json",
    "application/json; charset=utf-8",
    "APPLICATION/JSON",
    "application/vnd.api+json",
    None,  # FastAPI coi thân không kèm Content-Type là JSON
    "",  # ... và cả khi tiêu đề có mặt nhưng rỗng
])
def test_middleware_covers_every_content_type_fastapi_reads_as_json(content_type):
    seen, _ = drive(_scope(content_type=content_type), [_request(jb('["~udc00"]'))])
    assert _joined(seen) == jb('["~ufffd"]')


@pytest.mark.parametrize("content_type", ["text/plain", "multipart/form-data; boundary=x",
                                          "application/x-www-form-urlencoded", "application/octet-stream"])
def test_middleware_leaves_other_content_types_alone(content_type):
    seen, _ = drive(_scope(content_type=content_type), [_request(jb("~ud800"))])
    assert _joined(seen) == jb("~ud800")


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS"])
def test_middleware_does_not_touch_bodiless_methods(method):
    seen, real_calls = drive(_scope(method=method), [_request(jb("~ud800"))])
    assert _joined(seen) == jb("~ud800")
    assert real_calls == 1, "app đọc trực tiếp từ receive gốc, middleware không đọc thay"


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_middleware_covers_every_method_that_can_carry_a_body(method):
    seen, _ = drive(_scope(method=method), [_request(jb('{"a":"~ud800"}'))])
    assert _joined(seen) == jb('{"a":"~ufffd"}')


@pytest.mark.parametrize("kind", ["websocket", "lifespan"])
def test_middleware_passes_websocket_and_lifespan_scopes_through(kind):
    calls = []
    reads = []

    async def inner(scope, receive, send):
        calls.append(scope["type"])  # không tự đọc: chỉ cần biết ứng dụng được gọi với receive gốc

    async def receive():
        reads.append(1)
        return {"type": f"{kind}.receive"}

    asyncio.run(JsonSurrogateMiddleware(inner)({"type": kind, "headers": []}, receive, lambda m: None))
    assert calls == [kind]
    assert reads == [], "middleware không được đọc thay ứng dụng ở các loại kết nối khác"


def test_middleware_forwards_later_reads_to_the_real_receive():
    """Sau thân, Starlette gọi receive() để phát hiện máy khách ngắt kết nối: phải đến tay receive gốc."""
    seen, real_calls = drive(_scope(), [_request(b'{"a":1}')], reads_after_body=1)
    assert seen[-1] == {"type": "http.disconnect"}
    assert real_calls == 2


def test_middleware_hands_over_the_disconnect_when_the_client_leaves_mid_body():
    partial = _request(jb('{"a":"~ud'), more=True)
    seen, _ = drive(_scope(), [partial])  # hết dữ liệu → http.disconnect
    assert seen[0] == partial, "phần đã đọc được trả nguyên vẹn"
    assert seen[-1] == {"type": "http.disconnect"}


def test_middleware_does_not_buffer_a_body_that_declares_a_size_over_the_limit():
    scope = _scope(extra_headers=[(b"content-length", b"1000")])
    seen, real_calls = drive(scope, [_request(jb('{"a":"~ud800"}'))], max_bytes=100)
    assert _joined(seen) == jb('{"a":"~ud800"}'), "quá giới hạn thì chuyển nguyên vẹn, không làm sạch"
    assert real_calls == 1


def test_middleware_stops_buffering_a_stream_that_outgrows_the_limit_and_replays_it_unchanged():
    chunks = [_request(jb('{"a":"~ud800') + b"x" * 30, more=True), _request(b"y" * 30, more=True), _request(b'"}')]
    seen, _ = drive(_scope(), chunks, max_bytes=40)
    assert [m["body"] for m in seen] == [c["body"] for c in chunks], "cùng các mảnh, cùng thứ tự"
    assert [m["more_body"] for m in seen] == [True, True, False]


def test_middleware_sanitizes_a_body_that_is_exactly_at_the_limit():
    body = jb('{"a":"~ud800"}')
    seen, _ = drive(_scope(), [_request(body)], max_bytes=len(body))
    assert _joined(seen) == jb('{"a":"~ufffd"}')


def test_the_size_limit_is_inclusive_for_a_declared_length_and_for_a_stream():
    body = jb('{"a":"~ud800"}')
    declared = _scope(extra_headers=[(b"content-length", str(len(body)).encode())])
    seen, _ = drive(declared, [_request(body)], max_bytes=len(body))
    assert _joined(seen) == jb('{"a":"~ufffd"}'), "độ dài khai báo bằng giới hạn vẫn được làm sạch"
    first, rest = body[:7], body[7:]
    seen, _ = drive(_scope(), [_request(first, more=True), _request(rest)], max_bytes=len(first))
    assert _joined(seen) == jb('{"a":"~ufffd"}'), "mảnh đầu đúng bằng giới hạn thì chưa tính là vượt"


# ── Qua ứng dụng thật ───────────────────────────────────────────────────────────────────────────────────────

def post_raw(client, path, text):
    """Gửi đúng chuỗi JSON `text` (ký hiệu `~`): như trình duyệt gửi `JSON.stringify` của chuỗi bị cắt giữa biểu tượng cảm xúc."""
    return client.post(path, content=js(text).encode("utf-8"), headers={"Content-Type": "application/json"})


def test_a_validation_error_that_echoes_a_lone_surrogate_is_a_422_not_a_500(client):
    resp = post_raw(client, "/api/abuseipdb-reports", '{"ip":"203.0.113.9","max_age":"x~ud800"}')
    assert resp.status_code == 422, resp.text
    assert resp.json()["detail"][0]["input"] == "x" + FFFD, "giá trị phản chiếu đã được làm sạch ở lớp tiếp nhận"


def test_a_lone_surrogate_in_a_stored_name_is_replaced_not_a_500(client, tmp_path, monkeypatch):
    import cti_config
    import cti_db
    monkeypatch.setattr(cti_config, "CTI_DB_PATH", str(tmp_path / "cti" / "cti_articles.db"))
    monkeypatch.setattr(cti_db, "_INITIALIZED_DB_PATHS", set())
    resp = post_raw(client, "/api/cti/categories", '{"name":"Mã độc ~ud83d"}')
    assert resp.status_code == 200, resp.text
    assert "Mã độc " + FFFD in client.get("/api/cti/categories").json()["categories"]


def test_a_lone_surrogate_in_a_sighting_note_is_replaced_not_a_500(client, ioc_db, monkeypatch):
    monkeypatch.delenv("METIS_SERVER_MODE", raising=False)
    resp = post_raw(client, "/api/ioc/sightings", '{"value":"203.0.113.9","note":"thấy lúc 14:03 ~ud83d"}')
    assert resp.status_code == 201, resp.text
    assert resp.json()["sighting"]["note"] == "thấy lúc 14:03 " + FFFD


def test_a_lone_surrogate_in_a_lookup_list_is_a_normal_answer(client):
    resp = post_raw(client, "/api/warninglist/check", '{"values":["~ud800","8.8.8.8"]}')
    assert resp.status_code == 200, resp.text
    assert set(resp.json()["results"]) <= {FFFD, "8.8.8.8"}


def test_a_valid_emoji_pair_still_arrives_intact(client, ioc_db, monkeypatch):
    monkeypatch.delenv("METIS_SERVER_MODE", raising=False)
    resp = post_raw(client, "/api/ioc/sightings", '{"value":"203.0.113.9","note":"cảnh báo ~ud83d~ude00"}')
    assert resp.status_code == 201, resp.text
    assert resp.json()["sighting"]["note"] == "cảnh báo " + EMOJI


def test_the_json_config_field_of_a_binary_lab_upload_is_sanitized_too(client, monkeypatch):
    """Trường form `config` là JSON do route tự phân tích (multipart không đi qua middleware JSON)."""
    import main
    seen = {}

    def fake_create(files, overrides):
        seen["overrides"] = overrides
        return {"ok": True}

    monkeypatch.delenv("METIS_SERVER_MODE", raising=False)
    monkeypatch.setattr(main.binary_lab_mod, "create_job_from_uploads", fake_create)
    resp = client.post("/api/binary-lab/jobs/upload", data={"config": js('{"note":"x~ud800y"}')},
                       files=[("files", ("sample.bin", b"MZ", "application/octet-stream"))])
    assert resp.status_code == 200, resp.text
    assert seen["overrides"]["note"] == "x" + FFFD + "y"


def test_the_sanitizer_is_installed_on_the_real_app(client):
    import main
    assert any(m.cls is JsonSurrogateMiddleware for m in main.app.user_middleware)


# ── Đường lui khi dựng phản hồi JSON ────────────────────────────────────────────────────────────────────────

@pytest.fixture
def plain_render(monkeypatch):
    """JSONResponse.render nguyên bản của Starlette (gỡ lớp bọc nếu main đã cài), để thử cài từ đầu."""
    responses = pytest.importorskip("starlette.responses")
    monkeypatch.setattr(responses.JSONResponse, "render", inspect.unwrap(responses.JSONResponse.render))
    return responses.JSONResponse


def test_the_real_app_renders_a_lone_surrogate_from_a_provider_answer(client, ioc_db, monkeypatch):
    """main.py cài đường lui: dữ liệu từ nguồn ngoài (ví dụ tên tệp có surrogate lẻ trên VirusTotal) không làm route 500."""
    import main
    monkeypatch.delenv("METIS_SERVER_MODE", raising=False)
    answer = {"sightings": ["tệp x" + LONE_HIGH + ".exe"]}
    monkeypatch.setattr(main.ioc_store_mod, "list_for", lambda *a, **k: answer)
    resp = client.get("/api/ioc/sightings", params={"value": "203.0.113.9"})
    assert resp.status_code == 200, resp.text
    assert resp.json() == answer


def test_starlette_alone_cannot_render_a_lone_surrogate(plain_render):
    with pytest.raises(UnicodeEncodeError):
        plain_render({"a": "x" + LONE_HIGH})


def test_safe_render_writes_a_lone_surrogate_as_a_json_escape(plain_render):
    unicode_guard.install_safe_json_response()
    resp = plain_render({"a": "x" + LONE_HIGH, "vi": "Mã độc"})
    assert resp.body == js('{"a":"x~ud800","vi":"M~u00e3 ~u0111~u1ed9c"}').encode("ascii")
    assert json.loads(resp.body) == {"a": "x" + LONE_HIGH, "vi": "Mã độc"}


def test_safe_render_leaves_normal_output_untouched(plain_render):
    expected = plain_render({"vi": "Mã độc", "n": [1, 2.5, None, True]}).body
    unicode_guard.install_safe_json_response()
    assert plain_render({"vi": "Mã độc", "n": [1, 2.5, None, True]}).body == expected
    assert expected == '{"vi":"Mã độc","n":[1,2.5,null,true]}'.encode("utf-8")


def test_safe_render_still_rejects_nan_like_starlette(plain_render):
    unicode_guard.install_safe_json_response()
    with pytest.raises(ValueError):
        plain_render({"a": float("nan"), "b": LONE_HIGH})


def test_installing_twice_wraps_only_once(plain_render):
    unicode_guard.install_safe_json_response()
    first = plain_render.render
    unicode_guard.install_safe_json_response()
    assert plain_render.render is first


def test_error_responses_and_routes_survive_a_lone_surrogate_in_provider_data(plain_render):
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from fastapi import FastAPI, HTTPException
    from fastapi.testclient import TestClient
    unicode_guard.install_safe_json_response()
    app = FastAPI()
    name = "bad" + LONE_HIGH + "name.exe"

    @app.get("/data")
    def data():
        return {"meaningful_name": name}

    @app.get("/error")
    def error():
        raise HTTPException(status_code=400, detail="không hợp lệ: " + name)

    with TestClient(app) as http:
        ok = http.get("/data")
        assert ok.status_code == 200 and ok.json() == {"meaningful_name": name}
        bad = http.get("/error")
        assert bad.status_code == 400 and bad.json() == {"detail": "không hợp lệ: " + name}
