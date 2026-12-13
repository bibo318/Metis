"""Header bảo mật mặc định, nén gzip và đánh phiên bản theo nội dung cho giao diện tĩnh.

Trước đây trang chính không có header bảo mật nào, tệp tĩnh không nén (app.js 1,7 MB) và chỉ app.js, styles.css, similarity.js được gắn `?v=`; các tệp
JS/CSS còn lại (verdict.js, auth.js, ai.js, binary-lab.js, ...) có thể là bản cũ trong bộ nhớ đệm của trình duyệt sau khi nâng cấp. Các test dưới đây chạy
trên ứng dụng thật (`main.app`), cộng vài ứng dụng nhỏ để thử riêng middleware (không ghi đè header route đã đặt, `METIS_FRAME_ANCESTORS`).
"""
import asyncio
import hashlib
import os
import re

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRONTEND = os.path.join(ROOT, "frontend")
LOCAL_ASSET = re.compile(r'\b(?:href|src)="([A-Za-z0-9_][A-Za-z0-9_.-]*\.(?:css|js))"')


def _digest(name):
    with open(os.path.join(FRONTEND, name), "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()[:10]


def _small_app(**middleware_kwargs):
    from fastapi import FastAPI
    from fastapi.responses import HTMLResponse, JSONResponse
    import security_headers
    app = FastAPI()
    app.add_middleware(security_headers.SecurityHeadersMiddleware, **middleware_kwargs)

    @app.get("/page")
    def page():
        return HTMLResponse("<p>x</p>")

    @app.get("/api/data")
    def data():
        return JSONResponse({"ok": True})

    @app.get("/api/cached")
    def cached():
        return JSONResponse({"ok": True}, headers={"Cache-Control": "private, max-age=30"})

    @app.get("/own-csp")
    def own_csp():
        return HTMLResponse("<p>x</p>", headers={"Content-Security-Policy": "default-src 'none'", "X-Frame-Options": "DENY", "Referrer-Policy": "same-origin"})

    return app


# --- header mặc định ---------------------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/", "/api/meta/startup-status", "/api/does-not-exist", "/app.js", "/favicon-32x32.png", "/docs"])
def test_every_response_carries_the_baseline_headers(client, path):
    r = client.get(path)
    assert r.headers.get("x-content-type-options") == "nosniff", (path, dict(r.headers))
    assert r.headers.get("referrer-policy") == "no-referrer", (path, dict(r.headers))


def test_html_pages_cannot_be_framed_by_other_sites(client):
    r = client.get("/")
    assert r.headers["content-type"].startswith("text/html")
    assert r.headers["x-frame-options"] == "SAMEORIGIN"
    csp = r.headers["content-security-policy"]
    for directive in ("frame-ancestors 'self'", "base-uri 'self'", "object-src 'none'", "form-action 'self'"):
        assert directive in csp, csp
    # Giao diện dùng onclick và kiểu nội tuyến: CSP chặn script sẽ làm hỏng nó, nên cố ý không có script-src/default-src.
    assert "script-src" not in csp and "default-src" not in csp, csp
    assert "camera=()" in r.headers["permissions-policy"]


def test_json_responses_do_not_get_document_headers(client):
    r = client.get("/api/meta/startup-status")
    assert "content-security-policy" not in r.headers and "x-frame-options" not in r.headers and "permissions-policy" not in r.headers


def test_api_responses_are_not_stored_but_static_files_are_revalidated(client):
    assert client.get("/api/meta/startup-status").headers["cache-control"] == "no-store"
    assert client.get("/api/does-not-exist").headers["cache-control"] == "no-store"
    assert client.get("/app.js").headers["cache-control"] == "no-cache"


def test_headers_a_route_sets_itself_are_kept_and_never_duplicated():
    from fastapi.testclient import TestClient
    http = TestClient(_small_app())
    own = http.get("/own-csp")
    assert own.headers.get_list("content-security-policy") == ["default-src 'none'"]
    assert own.headers.get_list("x-frame-options") == ["DENY"]
    assert own.headers.get_list("referrer-policy") == ["same-origin"]
    assert http.get("/api/cached").headers.get_list("cache-control") == ["private, max-age=30"]
    assert http.get("/api/data").headers.get_list("cache-control") == ["no-store"]
    page = http.get("/page")
    assert page.headers.get_list("x-frame-options") == ["SAMEORIGIN"] and len(page.headers.get_list("content-security-policy")) == 1
    # Chỉ /api/ mới bị cấm lưu đệm; trang khác không có Cache-Control thì để nguyên.
    assert "cache-control" not in page.headers


def test_ai_report_keeps_its_sandbox_policy():
    """Báo cáo AI tự đặt CSP có `sandbox`: lớp mặc định không được thay hay ghép thêm vào đó."""
    from fastapi import FastAPI
    from fastapi.responses import HTMLResponse
    from fastapi.testclient import TestClient
    import main
    import security_headers
    app = FastAPI()
    app.add_middleware(security_headers.SecurityHeadersMiddleware)

    @app.get("/report")
    def report():
        return HTMLResponse("<p>x</p>", headers=main.AI_REPORT_HEADERS)

    r = TestClient(app).get("/report")
    assert r.headers.get_list("content-security-policy") == [main.AI_REPORT_HEADERS["Content-Security-Policy"]]
    assert r.headers["content-security-policy"].startswith("sandbox ")


def test_frame_ancestors_setting_lets_a_portal_embed_the_page():
    from fastapi.testclient import TestClient
    import security_headers
    http = TestClient(_small_app(frame_ancestors=["https://portal.example.com"]))
    page = http.get("/page")
    assert "frame-ancestors 'self' https://portal.example.com;" in page.headers["content-security-policy"]
    # X-Frame-Options không diễn đạt được nhiều nguồn gốc, nên khi cho nhúng thì không gửi.
    assert "x-frame-options" not in page.headers
    assert security_headers.html_csp(()).startswith("frame-ancestors 'self';")


def test_frame_ancestors_setting_rejects_anything_that_is_not_an_origin():
    import security_headers
    raw = "https://portal.example.com, https://*.soc.example.org:8443 javascript:alert(1) https://evil.example;script-src 'unsafe-inline' http://ok.example https://portal.example.com"
    assert security_headers.parse_frame_ancestors(raw) == ["https://portal.example.com", "https://*.soc.example.org:8443", "http://ok.example"]
    assert security_headers.parse_frame_ancestors("") == [] and security_headers.parse_frame_ancestors(None) == []
    assert security_headers.parse_frame_ancestors("*") == [] and security_headers.parse_frame_ancestors("'none'") == []


def test_frame_ancestors_are_read_from_the_environment(monkeypatch):
    import security_headers
    monkeypatch.setenv("METIS_FRAME_ANCESTORS", "https://a.example https://b.example")
    assert security_headers.frame_ancestors_from_env() == ["https://a.example", "https://b.example"]
    monkeypatch.delenv("METIS_FRAME_ANCESTORS")
    assert security_headers.frame_ancestors_from_env() == []


def test_non_http_scopes_pass_through_untouched():
    import security_headers
    seen = []
    sentinel = object()

    async def inner(scope, receive, send):
        seen.append((scope["type"], send is sentinel))

    asyncio.run(security_headers.SecurityHeadersMiddleware(inner)({"type": "lifespan"}, None, sentinel))
    asyncio.run(security_headers.SecurityHeadersMiddleware(inner)({"type": "websocket"}, None, sentinel))
    assert seen == [("lifespan", True), ("websocket", True)], "lifespan/websocket phải nhận đúng hàm send gốc"


def test_main_app_reads_the_frame_ancestors_setting_at_start_up():
    """Cấu hình đọc lúc nạp `main`, nên thử ở tiến trình riêng với biến môi trường đã đặt."""
    import subprocess
    import sys
    script = (
        "import sys; sys.path.insert(0, '.')\n"
        "import main\n"
        "from fastapi.testclient import TestClient\n"
        "r = TestClient(main.app).get('/')\n"
        "print('RESULT|' + r.headers['content-security-policy'] + '|' + str(r.headers.get('x-frame-options')))\n"
    )
    env = dict(os.environ, METIS_SKIP_DOTENV="1", METIS_FRAME_ANCESTORS="https://portal.example.com")
    done = subprocess.run([sys.executable, "-c", script], cwd=os.path.join(ROOT, "backend"), env=env, capture_output=True, text=True, timeout=180)
    lines = [line for line in done.stdout.splitlines() if line.startswith("RESULT|")]
    assert lines, (done.stdout[-500:], done.stderr[-800:])
    _, csp, frame_options = lines[-1].split("|")
    assert csp.startswith("frame-ancestors 'self' https://portal.example.com;"), csp
    assert frame_options == "None"


# --- phiên bản theo nội dung, bộ nhớ đệm, nén ----------------------------------------------------------------------------------------------------------


def test_index_gives_every_local_script_and_stylesheet_a_content_version(client):
    with open(os.path.join(FRONTEND, "index.html"), encoding="utf-8") as handle:
        wanted = LOCAL_ASSET.findall(handle.read())
    assert len(wanted) >= 20 and "verdict.js" in wanted and "auth.js" in wanted and "binary-lab.css" in wanted
    html = client.get("/").text
    assert LOCAL_ASSET.findall(html) == [], "còn tham chiếu cục bộ chưa gắn ?v="
    for name in wanted:
        assert f'"{name}?v={_digest(name)}"' in html, name
    # Link CDN và tệp không có trong thư mục giao diện giữ nguyên.
    assert "cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css\"" in html
    assert "?v=" not in "".join(re.findall(r'<link[^>]*fonts\.googleapis[^>]*>', html))


def test_version_follows_the_content_not_the_modification_time(tmp_path):
    import static_assets
    first = tmp_path / "a.js"
    first.write_text("console.log(1)", encoding="utf-8")
    h1 = static_assets.asset_hash(str(tmp_path), "a.js")
    # Cùng nội dung, mtime khác: hash không đổi.
    os.utime(first, ns=(1_700_000_000_000_000_000, 1_700_000_000_000_000_000))
    assert static_assets.asset_hash(str(tmp_path), "a.js") == h1
    # Cùng độ dài, nội dung khác: hash đổi.
    first.write_text("console.log(2)", encoding="utf-8")
    os.utime(first, ns=(1_700_000_100_000_000_000, 1_700_000_100_000_000_000))
    h2 = static_assets.asset_hash(str(tmp_path), "a.js")
    assert h2 != h1 and len(h2) == static_assets.HASH_LENGTH
    assert static_assets.asset_hash(str(tmp_path), "missing.js") == "" and static_assets.asset_hash(str(tmp_path), "") == ""


def test_html_references_without_a_local_file_are_left_alone(tmp_path):
    import static_assets
    (tmp_path / "known.js").write_text("x", encoding="utf-8")
    html = '<script src="known.js"></script><script src="gone.js"></script><script src="https://cdn.example/x.js"></script><link href="/abs.css"><script src="sub/dir.js"></script>'
    out = static_assets.version_html_assets(html, str(tmp_path))
    assert f'src="known.js?v={static_assets.asset_hash(str(tmp_path), "known.js")}"' in out
    assert 'src="gone.js"' in out and 'src="https://cdn.example/x.js"' in out and 'href="/abs.css"' in out and 'src="sub/dir.js"' in out


def test_versioned_assets_are_immutable_and_everything_else_revalidates(client):
    good = _digest("verdict.js")
    assert client.get(f"/verdict.js?v={good}").headers["cache-control"] == "public, max-age=31536000, immutable"
    # Địa chỉ cũ (trang mở trước lúc nâng cấp) không được ghim nội dung mới thành bất biến.
    assert client.get("/verdict.js?v=0000000000").headers["cache-control"] == "no-cache"
    assert client.get("/verdict.js").headers["cache-control"] == "no-cache"
    assert client.get("/verdict.js?v=").headers["cache-control"] == "no-cache"


def test_conditional_requests_answer_304_and_keep_the_cache_policy(client):
    good = _digest("verdict.js")
    first = client.get(f"/verdict.js?v={good}")
    again = client.get(f"/verdict.js?v={good}", headers={"If-None-Match": first.headers["etag"]})
    assert again.status_code == 304 and again.content == b""
    assert again.headers["cache-control"] == "public, max-age=31536000, immutable"
    unversioned = client.get("/verdict.js", headers={"If-None-Match": first.headers["etag"]})
    assert unversioned.status_code == 304 and unversioned.headers["cache-control"] == "no-cache"


def test_cache_policy_needs_a_real_file_and_a_matching_version(tmp_path):
    import static_assets
    (tmp_path / "a.js").write_text("x", encoding="utf-8")
    files = static_assets.FrontendStaticFiles(directory=str(tmp_path))
    good = static_assets.asset_hash(str(tmp_path), "a.js")
    assert files._cache_policy("a.js", {"query_string": f"v={good}".encode()}) == static_assets.IMMUTABLE
    assert files._cache_policy("a.js", {"query_string": b"v=bad"}) == static_assets.REVALIDATE
    assert files._cache_policy("a.js", {"query_string": b""}) == static_assets.REVALIDATE
    # Không có tệp thì hash là rỗng: "?v=" rỗng hay thiếu không được coi là khớp.
    assert files._cache_policy("missing.js", {"query_string": b"v="}) == static_assets.REVALIDATE
    assert files._cache_policy("missing.js", {"query_string": b""}) == static_assets.REVALIDATE


def test_frontend_app_serves_folder_indexes_and_compresses_only_large_text(tmp_path):
    from fastapi.testclient import TestClient
    import static_assets
    (tmp_path / "index.html").write_text("<p>root</p>", encoding="utf-8")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "index.html").write_text("<p>sub</p>", encoding="utf-8")
    (tmp_path / "big.js").write_text("var a = 1;\n" * 500, encoding="utf-8")
    http = TestClient(static_assets.frontend_app(str(tmp_path)))
    assert http.get("/").text == "<p>root</p>" and http.get("/sub/").text == "<p>sub</p>"
    big = http.get("/big.js", headers={"Accept-Encoding": "gzip"})
    assert big.headers["content-encoding"] == "gzip" and big.headers["cache-control"] == "no-cache"
    assert "content-encoding" not in http.get("/", headers={"Accept-Encoding": "gzip"}).headers


def test_text_assets_are_gzipped_and_binaries_are_not(client):
    with open(os.path.join(FRONTEND, "app.js"), "rb") as handle:
        original = handle.read()
    packed = client.get("/app.js", headers={"Accept-Encoding": "gzip"})
    assert packed.headers["content-encoding"] == "gzip" and "accept-encoding" in packed.headers["vary"].lower()
    assert packed.content == original, "sau khi giải nén phải đúng từng byte"
    assert packed.num_bytes_downloaded < len(original) * 0.5, (packed.num_bytes_downloaded, len(original))
    plain = client.get("/app.js", headers={"Accept-Encoding": "identity"})
    assert "content-encoding" not in plain.headers and plain.content == original
    png = client.get("/favicon-32x32.png", headers={"Accept-Encoding": "gzip"})
    assert "content-encoding" not in png.headers


def test_small_files_are_not_compressed(client):
    manifest = client.get("/site.webmanifest", headers={"Accept-Encoding": "gzip"})
    assert manifest.status_code == 200 and os.path.getsize(os.path.join(FRONTEND, "site.webmanifest")) < 1024
    assert "content-encoding" not in manifest.headers


def test_api_responses_are_untouched_by_the_static_layer(client):
    r = client.get("/api/meta/startup-status", headers={"Accept-Encoding": "gzip"})
    assert r.status_code == 200 and "content-encoding" not in r.headers


@pytest.mark.parametrize("path", ["/..%2fbackend/main.py", "/%2e%2e/backend/main.py", "/..%5cbackend%5cmain.py", "/missing-file.js"])
def test_static_layer_still_refuses_paths_outside_the_frontend_folder(client, path):
    r = client.get(path)
    assert r.status_code in (404, 400) and b"def _index" not in r.content
