"""Bộ nhận diện Metis (docs/brand, frontend/, website/public): ảnh đúng kích thước, được nối vào giao diện và SVG sạch.

Ảnh là tệp nhị phân nên không ai nhìn ra khi một tệp bị thay nhầm kích thước hay một đường dẫn trong index.html trỏ vào tệp không còn. Các bài dưới đây đọc chính
tệp: kích thước PNG lấy từ khối IHDR, ICO tách từng ảnh bên trong, SVG phân tích như XML. Không cần Pillow hay trình duyệt.
"""
import json
import pathlib
import re
import struct
import xml.etree.ElementTree as ET

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
FRONTEND = ROOT / "frontend"
BRAND = ROOT / "docs" / "brand"
SITE = ROOT / "website" / "public"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def png_size(path):
    data = path.read_bytes()
    assert data[:8] == PNG_SIGNATURE, f"{path.name} không phải PNG"
    return struct.unpack(">II", data[16:24])


def ico_images(path):
    """[(rộng, cao, dữ liệu PNG)] của từng ảnh trong tệp ICO."""
    data = path.read_bytes()
    reserved, kind, count = struct.unpack("<HHH", data[:6])
    assert (reserved, kind) == (0, 1), f"{path.name} không phải tệp biểu tượng ICO"
    images = []
    for i in range(count):
        width, height, _, _, _, _, size, offset = struct.unpack("<BBBBHHII", data[6 + 16 * i:22 + 16 * i])
        images.append((width or 256, height or 256, data[offset:offset + size]))
    return images


# ── Ảnh đúng kích thước ─────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("path, expected", [
    (FRONTEND / "favicon-16x16.png", (16, 16)),
    (FRONTEND / "favicon-32x32.png", (32, 32)),
    (FRONTEND / "apple-touch-icon.png", (180, 180)),
    (FRONTEND / "android-chrome-192x192.png", (192, 192)),
    (FRONTEND / "android-chrome-512x512.png", (512, 512)),
    (FRONTEND / "android-chrome-maskable-512x512.png", (512, 512)),
    (BRAND / "metis-banner.png", (1280, 400)),
    (BRAND / "metis-social.png", (1280, 640)),
    (BRAND / "metis-mark.png", (512, 512)),
    (SITE / "apple-touch-icon.png", (180, 180)),
    (SITE / "images" / "brand-banner.png", (1280, 640)),
    (SITE / "logos" / "mantis.png", (128, 128)),
], ids=lambda value: value.name if isinstance(value, pathlib.Path) else None)
def test_png_has_the_documented_size(path, expected):
    assert png_size(path) == expected


@pytest.mark.parametrize("path", [FRONTEND / "favicon.ico", SITE / "favicon.ico"], ids=["frontend", "website"])
def test_favicon_ico_holds_16_32_and_48_pixel_png_images(path):
    images = ico_images(path)
    assert sorted((w, h) for w, h, _ in images) == [(16, 16), (32, 32), (48, 48)]
    for width, height, payload in images:
        assert payload[:8] == PNG_SIGNATURE
        assert struct.unpack(">II", payload[16:24]) == (width, height), "kích thước trong tiêu đề ICO phải khớp ảnh PNG bên trong"


# ── Nối vào giao diện ───────────────────────────────────────────────────────────────────────────────────────

def test_index_html_links_only_to_icons_that_exist_with_the_declared_size():
    html = (FRONTEND / "index.html").read_text(encoding="utf-8")
    links = re.findall(r"<link\b[^>]*>", html)
    icons = [tag for tag in links if re.search(r'rel="(icon|apple-touch-icon|manifest)"', tag)]
    assert len(icons) >= 5, "thiếu thẻ <link> cho icon/manifest"
    for tag in icons:
        href = re.search(r'href="([^"]+)"', tag).group(1)
        target = FRONTEND / href
        assert target.is_file(), f"index.html trỏ tới {href} nhưng tệp không có trong frontend/"
        sizes = re.search(r'sizes="(\d+)x(\d+)"', tag)
        if sizes and href.endswith(".png"):
            assert png_size(target) == (int(sizes.group(1)), int(sizes.group(2))), f"{href} sai kích thước khai báo"
    assert any('type="image/svg+xml"' in tag and "favicon.svg" in tag for tag in icons), "thiếu favicon vector"


def test_the_web_manifest_is_valid_and_offers_a_maskable_icon():
    manifest = json.loads((FRONTEND / "site.webmanifest").read_text(encoding="utf-8"))
    assert manifest["name"] == "Metis" and manifest["short_name"] == "Metis"
    assert manifest["theme_color"] == manifest["background_color"] == "#0a0e17", "khớp màu nền của giao diện (--bg-main)"
    purposes = set()
    for icon in manifest["icons"]:
        target = FRONTEND / icon["src"].lstrip("/")
        assert target.is_file(), f"manifest trỏ tới {icon['src']} nhưng tệp không có"
        assert png_size(target) == tuple(int(n) for n in icon["sizes"].split("x"))
        purposes.add(icon.get("purpose", "any"))
    assert {"any", "maskable"} <= purposes


def test_the_interface_shows_the_new_logo_and_the_metis_name():
    html = (FRONTEND / "index.html").read_text(encoding="utf-8")
    header = re.search(r'<h1 class="main-title">(.*?)</h1>', html, re.S).group(1)
    assert "METIS" in header and "MANTIS" not in header
    assert re.search(r'<img src="favicon\.svg" alt="Metis"', header), "logo thanh bên phải là favicon.svg"
    assert (FRONTEND / "favicon.svg").is_file()
    hero = re.search(r'<img class="m-hero-mark" src="([^"]+)"', html)
    assert hero and (FRONTEND / hero.group(1)).is_file(), "biểu tượng ở trang chủ trỏ vào tệp không có"
    auth = (FRONTEND / "auth.js").read_text(encoding="utf-8")
    login = re.search(r'<img class="auth-logo-icon" src="([^"]+)"', auth)
    assert login and (FRONTEND / login.group(1)).is_file(), "logo ở trang đăng nhập trỏ vào tệp không có"


def test_the_small_favicon_in_the_frontend_is_the_one_in_the_brand_folder():
    """favicon.svg và metis-mark.svg trong frontend/ là bản sao của tệp nguồn; script dựng ảnh chép lại mỗi lần chạy."""
    assert (FRONTEND / "favicon.svg").read_bytes() == (BRAND / "metis-icon-small.svg").read_bytes()
    assert (FRONTEND / "metis-mark.svg").read_bytes() == (BRAND / "metis-mark.svg").read_bytes()


# ── SVG sạch ────────────────────────────────────────────────────────────────────────────────────────────────

SVG_FILES = sorted(BRAND.glob("*.svg")) + [FRONTEND / "favicon.svg", FRONTEND / "metis-mark.svg"]
FORBIDDEN_TAGS = {"script", "foreignObject", "image", "text", "tspan", "style", "iframe", "a", "use", "animate", "set"}


def local(tag):
    return tag.rsplit("}", 1)[-1]


@pytest.mark.parametrize("path", SVG_FILES, ids=lambda p: p.name)
def test_svg_is_self_contained_outlined_and_small(path):
    assert path.stat().st_size < 60_000, f"{path.name} quá lớn: có thể đã nhúng ảnh hoặc dữ liệu thừa"
    root = ET.fromstring(path.read_text(encoding="utf-8"))
    assert local(root.tag) == "svg" and root.get("viewBox")
    ids, refs = set(), set()
    for element in root.iter():
        assert local(element.tag) not in FORBIDDEN_TAGS, f"{path.name}: <{local(element.tag)}> không được có (chữ phải đã chuyển thành đường nét, không script, không tham chiếu ngoài)"
        for name, value in element.attrib.items():
            assert not local(name).startswith("on"), f"{path.name}: thuộc tính sự kiện {name}"
            assert local(name) != "href", f"{path.name}: không được có tham chiếu href"
            refs.update(re.findall(r"url\(#([^)]+)\)", value))
        if element.get("id"):
            ids.add(element.get("id"))
    assert refs <= ids, f"{path.name}: url(#...) trỏ tới id không tồn tại: {sorted(refs - ids)}"
    text = path.read_text(encoding="utf-8")
    assert "http" not in text.replace("http://www.w3.org/2000/svg", ""), f"{path.name}: chứa địa chỉ ngoài"


def test_every_brand_svg_has_an_accessible_name_or_is_decorative():
    for name in ("metis-mark.svg", "metis-icon.svg", "metis-icon-small.svg", "metis-icon-square.svg", "metis-logo.svg", "metis-banner.svg", "metis-social.svg"):
        root = ET.fromstring((BRAND / name).read_text(encoding="utf-8"))
        assert root.get("role") == "img" and root.get("aria-label"), f"{name} thiếu role=img và aria-label"
