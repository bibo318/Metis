"""Giao diện tĩnh: đánh phiên bản theo nội dung, Cache-Control đúng và nén gzip.

Tệp JS/CSS của giao diện giữ nguyên tên giữa các bản (app.js, verdict.js, auth.js...). Không có Cache-Control, trình duyệt dùng "bộ nhớ đệm
theo kinh nghiệm" (10% tuổi của tệp tính từ Last-Modified) nên sau khi nâng cấp vẫn có thể chạy bản JS cũ vài giờ đến vài ngày với backend mới
(lỗi giao diện khó hiểu, hết sau khi nhấn Ctrl+F5). Trước đây chỉ app.js, styles.css và similarity.js được gắn `?v=`; mọi tệp còn lại thì không.

* `version_html_assets` gắn `?v=<10 ký tự đầu của sha256 nội dung>` vào MỌI tham chiếu `href="x.css"` / `src="x.js"` cục bộ của index.html. Tên tệp
  đổi theo nội dung (không theo mtime, vốn trùng nhau khi đóng gói tái lập hay chép từ kho lưu trữ).
* `FrontendStaticFiles` trả `Cache-Control: public, max-age=31536000, immutable` khi `?v=` đúng bằng hash hiện tại của tệp (URL đó không bao giờ đổi
  nội dung, nên lần tải sau không cần hỏi lại máy chủ), còn lại (không có `?v=`, `?v=` cũ, tệp tải lười) là `no-cache`: luôn hỏi lại bằng ETag, máy
  chủ trả 304 khi chưa đổi.
* Nén gzip chỉ bao quanh phần tệp tĩnh (JS, CSS, HTML, SVG...: app.js 1,7 MB xuống còn ~400 KB), không bao quanh API. Starlette bỏ qua ảnh, phông và
  tệp đã nén.
"""
import hashlib
import os
import re
from typing import Dict, Tuple
from urllib.parse import parse_qs

from starlette.middleware.gzip import GZipMiddleware
from starlette.staticfiles import StaticFiles

HASH_LENGTH = 10
IMMUTABLE = "public, max-age=31536000, immutable"
REVALIDATE = "no-cache"
# Chỉ tham chiếu cục bộ dạng tên tệp trần (không có "/", không có "://"): link CDN và đường dẫn tuyệt đối giữ nguyên.
_LOCAL_ASSET = re.compile(r'\b(?P<attr>href|src)="(?P<name>[A-Za-z0-9_][A-Za-z0-9_.-]*\.(?:css|js))"')

_hashes: Dict[Tuple[str, str], Tuple[int, int, str]] = {}


def asset_hash(directory: str, name: str) -> str:
    """Hash nội dung của tệp `name` trong `directory` ('' khi không có hoặc không đọc được). Nhớ theo (mtime, kích thước) nên chỉ băm lại khi tệp đổi."""
    path = os.path.join(directory, name)
    key = (str(directory), name)
    try:
        info = os.stat(path)
        cached = _hashes.get(key)
        if cached and cached[0] == info.st_mtime_ns and cached[1] == info.st_size:
            return cached[2]
        with open(path, "rb") as handle:
            digest = hashlib.sha256(handle.read()).hexdigest()[:HASH_LENGTH]
    except OSError:
        return ""
    _hashes[key] = (info.st_mtime_ns, info.st_size, digest)
    return digest


def version_html_assets(html: str, directory: str) -> str:
    """Gắn ?v=<hash nội dung> vào mọi script/stylesheet cục bộ tồn tại trong `directory`."""
    def add_version(match: "re.Match[str]") -> str:
        version = asset_hash(directory, match.group("name"))
        if not version:
            return match.group(0)
        return f'{match.group("attr")}="{match.group("name")}?v={version}"'
    return _LOCAL_ASSET.sub(add_version, html)


class FrontendStaticFiles(StaticFiles):
    async def get_response(self, path: str, scope):
        response = await super().get_response(path, scope)
        if response.status_code in (200, 304):
            response.headers["Cache-Control"] = self._cache_policy(path, scope)
        return response

    def _cache_policy(self, path: str, scope) -> str:
        query = parse_qs((scope.get("query_string") or b"").decode("latin-1"))
        requested = (query.get("v") or [""])[0]
        if requested and requested == asset_hash(str(self.directory), path):
            return IMMUTABLE
        return REVALIDATE


def frontend_app(directory: str):
    """Ứng dụng ASGI phục vụ thư mục giao diện: tệp tĩnh có Cache-Control đúng, nén gzip từ 1 KB."""
    return GZipMiddleware(FrontendStaticFiles(directory=directory, html=True), minimum_size=1024, compresslevel=6)
