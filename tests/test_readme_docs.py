"""README.md, README.vi.md và các tài liệu trong docs/ không được lệch khỏi mã.

Kiểm tra:
  - liên kết và ảnh tương đối trỏ tới tệp có thật, neo (#...) khớp một tiêu đề trong tệp đích;
  - mọi `/api/...` nêu trong tài liệu khớp một route thật của app FastAPI (đi xuyên cả router được include);
  - biến môi trường METIS_*/MANTIS_*/IOCINTEL_* và khóa nhà cung cấp nêu trong tài liệu có trong mã hoặc .env.example;
  - đường dẫn tệp mã (backend/..., frontend/..., tests/...) nêu trong tài liệu có thật;
  - các con số ghim (giới hạn, giá trị mặc định) khớp hằng số trong mã;
  - ảnh chụp màn hình trong docs/screenshots đều được dùng và là PNG hợp lệ;
  - không còn ảnh hotlink của upstream hay chữ "MANTIS AI" cũ.

Thêm một tài liệu hoặc một route mới không cần đăng ký ở đâu: các bài này tự quét thư mục docs/ và bảng route.
"""
import glob
import inspect
import os
import re
import struct
import unicodedata
from urllib.parse import unquote

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def _doc_files():
    files = [os.path.join(ROOT, n) for n in ("README.md", "README.vi.md") if os.path.exists(os.path.join(ROOT, n))]
    for dirpath, _dirs, names in os.walk(os.path.join(ROOT, "docs")):
        files += [os.path.join(dirpath, n) for n in names if n.endswith(".md")]
    return sorted(files)


DOCS = _doc_files()
DOC_IDS = [os.path.relpath(p, ROOT).replace(os.sep, "/") for p in DOCS]
doc_param = pytest.mark.parametrize("doc", DOCS, ids=DOC_IDS)


# ── Phân tích Markdown (đủ dùng, không cần thư viện ngoài) ─────────────────────────────────────────────────

def _split_blocks(text):
    """(các dòng văn xuôi, danh sách khối mã). Khối mã rào bằng ``` hoặc ~~~."""
    prose, blocks, current, in_code = [], [], [], False
    for line in text.split("\n"):
        if line.lstrip().startswith(("```", "~~~")):
            if in_code:
                blocks.append("\n".join(current))
                current = []
            in_code = not in_code
            continue
        (current if in_code else prose).append(line)
    return prose, blocks


def _slugify(heading):
    """Neo theo cách GitHub: chữ thường, bỏ dấu câu, khoảng trắng thành gạch nối."""
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", heading)
    text = re.sub(r"<[^>]+>", "", text).replace("`", "").strip().lower()
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if ch == " ":
            out.append("-")
        elif ch == "-" or cat[0] in "LMN" or cat == "Pc":
            out.append(ch)
    return "".join(out)


def _anchors(path):
    prose, _ = _split_blocks(_read(path))
    seen, anchors = {}, set()
    for line in prose:
        m = re.match(r"^#{1,6}\s+(.+?)\s*#*\s*$", line)
        if not m:
            continue
        slug = _slugify(m.group(1))
        n = seen.get(slug, 0)
        seen[slug] = n + 1
        anchors.add(slug if n == 0 else f"{slug}-{n}")
    return anchors


MD_LINK = re.compile(r"!?\[(?:[^\]]|\\\])*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
HTML_ATTR = re.compile(r"""\b(?:src|href)\s*=\s*["']([^"']+)["']""")
EXTERNAL = ("http://", "https://", "mailto:", "data:")


def _link_targets(text):
    prose, _ = _split_blocks(text)
    body = re.sub(r"`[^`\n]*`", "", "\n".join(prose))
    return MD_LINK.findall(body) + HTML_ATTR.findall(body)


def _inline_code(text):
    prose, _ = _split_blocks(text)
    return re.findall(r"`([^`\n]+)`", "\n".join(prose))


# ── Liên kết, ảnh và neo ───────────────────────────────────────────────────────────────────────────────────

@doc_param
def test_relative_links_and_images_exist(doc):
    missing = []
    for target in _link_targets(_read(doc)):
        if target.startswith(EXTERNAL) or target.startswith("#"):
            continue
        path = unquote(target.partition("#")[0])
        resolved = os.path.normpath(os.path.join(os.path.dirname(doc), path))
        if not os.path.exists(resolved):
            missing.append(target)
    assert not missing, f"{os.path.relpath(doc, ROOT)} trỏ tới tệp không tồn tại: {missing}"


@doc_param
def test_anchors_match_a_heading(doc):
    bad = []
    for target in _link_targets(_read(doc)):
        if target.startswith(EXTERNAL) or "#" not in target:
            continue
        path, _, anchor = target.partition("#")
        resolved = doc if not path else os.path.normpath(os.path.join(os.path.dirname(doc), unquote(path)))
        if not (anchor and resolved.endswith(".md") and os.path.exists(resolved)):
            continue
        if unquote(anchor).lower() not in _anchors(resolved):
            bad.append(target)
    assert not bad, f"{os.path.relpath(doc, ROOT)} có neo không khớp tiêu đề nào: {bad}"


def test_the_slugifier_follows_the_github_rules():
    assert _slugify("Warninglists (known-noise context)") == "warninglists-known-noise-context"
    assert _slugify("Intelligence exchange (STIX, TAXII, SBOM)") == "intelligence-exchange-stix-taxii-sbom"
    assert _slugify("Credits and licence") == "credits-and-licence"
    assert _slugify("Malware & Tools") == "malware--tools"
    assert _slugify("Settings → Metis AI") == "settings--metis-ai"
    assert _slugify("`METIS_SERVER_MODE`") == "metis_server_mode"
    assert _slugify("Tiếng Việt") == "tiếng-việt"


# ── Route API ──────────────────────────────────────────────────────────────────────────────────────────────

API_RE = re.compile(r"/api/[A-Za-z0-9_\-/{},*.]*")


def _route_paths(app):
    """Mọi đường dẫn route thật, kể cả route trong router được include (FastAPI mới không dàn phẳng chúng)."""
    from fastapi.routing import APIRoute
    paths = set()

    def walk(routes, prefix=""):
        for route in routes:
            if isinstance(route, APIRoute):
                paths.add(prefix + route.path)
                continue
            inner = getattr(getattr(route, "original_router", None), "routes", None)
            if inner is None:
                inner = getattr(route, "routes", None)
            if inner:
                ctx = getattr(route, "include_context", None)
                walk(inner, prefix + (getattr(ctx, "prefix", "") or ""))

    walk(app.routes)
    return paths


def _norm(path):
    return re.sub(r"\{[^{}]*\}", "{}", path)


def _expand(token):
    """`{a,b}` có dấu phẩy là các lựa chọn; `{name}` không có dấu phẩy là tham số đường dẫn."""
    m = re.search(r"\{([^{}]*,[^{}]*)\}", token)
    if not m:
        return [token]
    out = []
    for alt in m.group(1).split(","):
        out += _expand(token[:m.start()] + alt.strip() + token[m.end():])
    return out


def _api_tokens(text):
    prose, blocks = _split_blocks(text)
    tokens = set()
    for span in re.findall(r"`([^`\n]+)`", "\n".join(prose)):
        for m in API_RE.finditer(span):
            tokens.add(m.group(0).rstrip(",./"))
    for block in blocks:
        for m in re.finditer(r"(?:127\.0\.0\.1|localhost)(?::\d+)?(/api/[A-Za-z0-9_\-/{}.]*)", block):
            tokens.add(m.group(1).rstrip(",./"))
    return {t for t in tokens if t not in ("/api", "") and len(t) > len("/api/")}


def _template_regex(route):
    """`/api/agent/tools/{tool_name}` -> regex khớp mọi giá trị cụ thể của tham số."""
    return re.compile("^" + "[^/]+".join(re.escape(part) for part in re.split(r"\{[^{}]*\}", route)) + "$")


def _route_matches(token, routes):
    normalized = {_norm(r) for r in routes}
    templates = [_template_regex(r) for r in routes]
    for candidate in _expand(token):
        if "*" in candidate:                      # `/api/tg/*`: đủ một route bắt đầu bằng phần trước dấu *
            prefix = candidate.split("*", 1)[0]
            if not any(r.startswith(prefix) for r in routes):
                return False
        elif "{" in candidate:                    # `{id}` trong tài liệu: tên tham số không cần trùng mã
            if _norm(candidate) not in normalized:
                return False
        elif candidate in routes or any(t.match(candidate) for t in templates):
            continue                              # route đúng, hoặc giá trị cụ thể của một route có tham số
        elif any(r.startswith(candidate + "/") for r in routes):
            continue                              # tên một họ route: `/api/admin`
        else:
            return False
    return True


@doc_param
def test_documented_api_paths_are_real_routes(doc, client):
    import main
    routes = _route_paths(main.app)
    assert "/api/query/ip" in routes and "/api/agent/tools" in routes, "bảng route đọc thiếu (router include)"
    unknown = sorted(t for t in _api_tokens(_read(doc)) if not _route_matches(t, routes))
    assert not unknown, f"{os.path.relpath(doc, ROOT)} nêu route không có trong app: {unknown}"


def test_the_api_reference_lists_every_route_family(client):
    """docs/api.md là nơi liệt kê họ route: một họ `/api/xyz...` mới mà không được nhắc ở đó thì bài này đỏ."""
    import main
    families = set()
    for path in _route_paths(main.app):
        parts = [p for p in path.split("/") if p]
        if len(parts) >= 2 and parts[0] == "api":
            families.add(parts[1])
    named = {t.split("/")[2] for t in _api_tokens(_read(os.path.join(ROOT, "docs", "api.md")))}

    def covered(family):
        return any(family == seg or ("*" in seg and family.startswith(seg.split("*", 1)[0])) for seg in named)

    undocumented = sorted(f for f in families if not covered(f))
    assert not undocumented, f"docs/api.md chưa nhắc họ route: {undocumented}"


# ── Biến môi trường và đường dẫn tệp ───────────────────────────────────────────────────────────────────────

ENV_RE = re.compile(r"\b(?:METIS|MANTIS|IOCINTEL)_[A-Z0-9]+(?:_[A-Z0-9]+)*\b")
KEY_RE = re.compile(r"\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_(?:API_KEY|API_TOKEN|TOKEN|PAT)\b")


def _code_corpus_names():
    texts = []
    for pattern in ("backend/**/*.py", "scripts/*.py", "tests/conftest.py", ".github/workflows/*.yml"):
        for p in glob.glob(os.path.join(ROOT, pattern), recursive=True):
            if f"{os.sep}data{os.sep}" in p or f"{os.sep}venv{os.sep}" in p:
                continue
            texts.append(_read(p))
    for name in (".env.example", "run.bat", "start_linux.sh"):
        p = os.path.join(ROOT, name)
        if os.path.exists(p):
            texts.append(_read(p))
    body = "\n".join(texts)
    return set(ENV_RE.findall(body)) | set(KEY_RE.findall(body))


@doc_param
def test_documented_environment_variables_exist(doc):
    text = _read(doc)
    mentioned = set(ENV_RE.findall(text)) | set(KEY_RE.findall(text))
    unknown = sorted(mentioned - _code_corpus_names())
    assert not unknown, f"{os.path.relpath(doc, ROOT)} nêu biến môi trường không có trong mã hay .env.example: {unknown}"


PATH_RE = re.compile(r"(?<![\w/.\-])(?:backend|frontend|docs|tests|scripts|website|\.github)/[A-Za-z0-9_.\-/*]*")
RUNTIME_PREFIXES = ("backend/data/", "backend/venv")   # tạo lúc chạy, không nằm trong git


@doc_param
def test_documented_repo_paths_exist(doc):
    missing = []
    for span in _inline_code(_read(doc)):
        for m in PATH_RE.finditer(span):
            rel = m.group(0).rstrip(".,:;")
            if rel.startswith(RUNTIME_PREFIXES):
                continue
            full = os.path.join(ROOT, rel)
            if not (glob.glob(full) if "*" in rel else os.path.exists(full)):
                missing.append(rel)
    assert not missing, f"{os.path.relpath(doc, ROOT)} nêu đường dẫn không tồn tại: {sorted(set(missing))}"


# ── Các con số ghim ────────────────────────────────────────────────────────────────────────────────────────

WORD_NUMBERS = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "ten": 10}


def _int(s):
    s = s.replace(",", "").replace("_", "")
    return WORD_NUMBERS[s] if s in WORD_NUMBERS else int(s)


def _js_const(path, name):
    m = re.search(rf"const {name}\s*=\s*(\d+)", _read(os.path.join(ROOT, path)))
    assert m, f"{path} không còn hằng {name}"
    return int(m.group(1))


def _documented_numbers():
    import audit_log
    import auth_service
    import hunt_export
    import ioc_store
    import login_throttle
    import warninglists
    import ai_triage
    session_days = inspect.signature(auth_service.create_session_token).parameters["expires_in_seconds"].default // 86400
    return [
        # (tài liệu, mẫu tìm trong văn bản, giá trị mong đợi (tuple nếu có nhiều nhóm), nơi định nghĩa)
        ("docs/ioc-lookup.md", r"\(up to (\d+) characters;", (ioc_store.MAX_NOTE_LENGTH,), "ioc_store.MAX_NOTE_LENGTH"),
        ("docs/ioc-lookup.md", r"keeps at most (\d+) (?:records|entries)", (ioc_store.MAX_PER_VALUE,), "ioc_store.MAX_PER_VALUE"),
        ("docs/ioc-lookup.md", r"within (\d+) seconds", (ioc_store.DEDUP_WINDOW_SECONDS,), "ioc_store.DEDUP_WINDOW_SECONDS"),
        ("docs/ioc-lookup.md", r"answers for up to (\d+) values at once", (ioc_store.MAX_VALUES_PER_SUMMARY,), "ioc_store.MAX_VALUES_PER_SUMMARY"),
        ("docs/ioc-lookup.md", r"the (\w+) most recent records", (ioc_store.RECENT_LIMIT,), "ioc_store.RECENT_LIMIT"),
        ("docs/ioc-lookup.md", r"carry up to (\d[\d,]*) IOCs", (hunt_export.MAX_INDICATORS,), "hunt_export.MAX_INDICATORS"),
        ("docs/ioc-lookup.md", r"\(default (\d+), (\d+) to (\d+)\)",
         (hunt_export.DEFAULT_CHUNK, hunt_export.MIN_CHUNK, hunt_export.MAX_CHUNK), "hunt_export chunk size"),
        ("docs/ioc-lookup.md", r"capped at (\d[\d,]*) characters", (ai_triage.MAX_EVIDENCE_CHARS,), "ai_triage.MAX_EVIDENCE_CHARS"),
        ("docs/ioc-lookup.md", r"\*\*Input\.\*\* Up to (\d+) indicators", (_js_const("frontend/bulk-ioc.js", "MAX_ITEMS"),), "bulk-ioc.js MAX_ITEMS"),
        ("docs/ioc-lookup.md", r"\*\*(\d+) most recent lookups\*\*", (_js_const("frontend/history-utils.js", "MAX_PER_TYPE"),), "history-utils.js MAX_PER_TYPE"),
        ("README.md", r"takes up to (\d+) indicators", (_js_const("frontend/bulk-ioc.js", "MAX_ITEMS"),), "bulk-ioc.js MAX_ITEMS"),
        ("docs/api.md", r"lookups for up to (\d+) indicators", (warninglists.MAX_VALUES_PER_CHECK,), "warninglists.MAX_VALUES_PER_CHECK"),
        ("docs/api.md", r"summarise \(up to (\d+) indicators", (ioc_store.MAX_VALUES_PER_SUMMARY,), "ioc_store.MAX_VALUES_PER_SUMMARY"),
        ("docs/server-mode.md", r"`METIS_LOGIN_MAX_FAILURES`, `METIS_LOGIN_WINDOW_S` \| `(\d+)`, `(\d+)`",
         (login_throttle._DEFAULT_MAX_FAILURES, login_throttle._DEFAULT_WINDOW_S), "login_throttle defaults"),
        ("docs/server-mode.md", r"`METIS_AUDIT_RETENTION_DAYS` \| on, `(\d+)`, `(\d+)`",
         (audit_log.DEFAULT_MAX_ROWS, audit_log.DEFAULT_RETENTION_DAYS), "audit_log defaults"),
        ("docs/server-mode.md", r"`METIS_WARNINGLISTS_MAX_AGE_SECONDS` \| `(\d+)`", (warninglists.DEFAULT_MAX_AGE_SECONDS,), "warninglists.DEFAULT_MAX_AGE_SECONDS"),
        ("docs/server-mode.md", r"A session token lasts (\d+) days", (session_days,), "auth_service.create_session_token"),
        ("README.md", r"session token \(valid for (\d+) days\)", (session_days,), "auth_service.create_session_token"),
        ("README.vi.md", r"nhận tối đa (\d+) chỉ số", (_js_const("frontend/bulk-ioc.js", "MAX_ITEMS"),), "bulk-ioc.js MAX_ITEMS"),
        ("README.vi.md", r"mã phiên \(hiệu lực (\d+) ngày\)", (session_days,), "auth_service.create_session_token"),
    ]


def test_documented_numbers_match_the_code():
    problems = []
    for doc, pattern, expected, where in _documented_numbers():
        text = _read(os.path.join(ROOT, doc))
        found = re.findall(pattern, text)
        if not found:
            problems.append(f"{doc}: không tìm thấy câu khớp {pattern!r} (đã đổi lời văn? sửa bài này theo)")
            continue
        for item in found:
            values = tuple(_int(x) for x in (item if isinstance(item, tuple) else (item,)))
            if values != tuple(expected):
                problems.append(f"{doc}: nêu {values} nhưng {where} là {tuple(expected)}")
    assert not problems, "\n".join(problems)


# ── Ảnh chụp màn hình, thương hiệu, chuyển ngôn ngữ ─────────────────────────────────────────────────────────

def test_screenshots_are_valid_png_and_used():
    shots = sorted(glob.glob(os.path.join(ROOT, "docs", "screenshots", "*.png")))
    assert shots, "docs/screenshots trống"
    corpus = "\n".join(_read(p) for p in DOCS)
    for shot in shots:
        head = open(shot, "rb").read(32)
        assert head[:8] == b"\x89PNG\r\n\x1a\n", f"{shot} không phải PNG"
        width, height = struct.unpack(">II", head[16:24])
        assert width >= 800 and height >= 500, f"{shot}: {width}x{height} quá nhỏ để đọc được"
        assert f"screenshots/{os.path.basename(shot)}" in corpus, f"{shot} không được tài liệu nào dùng"


STALE_BRAND_CONTEXT = ("fork", "inherit", "upstream", "fareedfauzi", "kế thừa", "bản gốc", "multi-source analysis", "mantis by")


@doc_param
def test_no_upstream_hotlinks_or_stale_brand(doc):
    text = _read(doc)
    rel = os.path.relpath(doc, ROOT)
    assert "user-attachments" not in text, f"{rel} còn ảnh hotlink của upstream (MANTIS)"
    assert "MANTIS AI" not in text, f"{rel} còn tên cũ 'MANTIS AI'"
    stale = []
    for number, line in enumerate(text.split("\n"), 1):
        if re.search(r"(?<![/\w-])MANTIS(?![\w/-])", line) and not any(w in line.lower() for w in STALE_BRAND_CONTEXT):
            stale.append(f"{number}: {line.strip()[:100]}")
    assert not stale, f"{rel} còn tên MANTIS ngoài ngữ cảnh ghi công:\n" + "\n".join(stale)


def test_readmes_use_the_metis_banner():
    for name in ("README.md", "README.vi.md"):
        path = os.path.join(ROOT, name)
        if os.path.exists(path):
            assert "docs/brand/metis-banner.svg" in _read(path), f"{name} thiếu banner Metis"


def test_language_switch_links_both_ways():
    en, vi = os.path.join(ROOT, "README.md"), os.path.join(ROOT, "README.vi.md")
    assert os.path.exists(vi), "thiếu README.vi.md"
    assert "(README.vi.md)" in _read(en) or 'href="README.vi.md"' in _read(en)
    assert "(README.md)" in _read(vi) or 'href="README.md"' in _read(vi)


def _h2_count(path):
    prose, _ = _split_blocks(_read(path))
    return sum(1 for line in prose if line.startswith("## "))


def _file_targets(path):
    """Các tệp mà tài liệu liên kết tới (không tính neo và liên kết chuyển ngôn ngữ)."""
    out = set()
    for target in _link_targets(_read(path)):
        if not (target.startswith(EXTERNAL) or target.startswith("#")):
            out.add(target.partition("#")[0])
    return out - {"README.md", "README.vi.md"}


def test_the_two_readmes_stay_in_step():
    """Thêm một mục, một tài liệu, một route hay một biến vào README.md thì README.vi.md phải theo kịp (và ngược lại)."""
    en, vi = os.path.join(ROOT, "README.md"), os.path.join(ROOT, "README.vi.md")
    assert _file_targets(en) == _file_targets(vi), (
        f"chỉ ở bản tiếng Anh: {sorted(_file_targets(en) - _file_targets(vi))}; "
        f"chỉ ở bản tiếng Việt: {sorted(_file_targets(vi) - _file_targets(en))}")
    assert _h2_count(en) == _h2_count(vi), f"số mục ## khác nhau: {_h2_count(en)} và {_h2_count(vi)}"
    assert set(ENV_RE.findall(_read(en))) == set(ENV_RE.findall(_read(vi))), "hai bản nêu các biến môi trường khác nhau"
    assert _api_tokens(_read(en)) == _api_tokens(_read(vi)), "hai bản nêu các route khác nhau"
