"""Báo cáo HTML của AI case: dữ liệu không tin cậy (DB, mô hình AI, nhà cung cấp bên ngoài) không được tạo ra thẻ, thuộc tính
hay mã JS. Báo cáo được mở cùng origin với Metis nên một chỗ nhúng thiếu escape là XSS lưu trữ có thể lấy token đăng nhập.

Cách kiểm tra: mọi giá trị đi vào báo cáo mang một payload độc (đủ `<img onerror>`, `<script>`, `<svg onload>` và đoạn
thoát chuỗi JS `');alert(1);//`), rồi duyệt HTML sinh ra bằng html.parser và đòi hỏi chỉ còn các thẻ/thuộc tính hợp lệ của
mẫu báo cáo. Kiểm tra theo cấu trúc nên bắt được cả lỗi mà tìm chuỗi thô không thấy (ví dụ HTML-escape đúng nhưng đặt
trong ngữ cảnh JS của thuộc tính onclick).
"""
import ast
import inspect
import itertools
import json
import os
import random
import re
from html.parser import HTMLParser

import pytest

import ai_case_service as m

NOW = "2026-01-01T00:00:00Z"

# Thẻ mà mẫu báo cáo thật sự dùng; mọi thẻ khác (img, svg, iframe, object, form, base...) là dấu hiệu bị chèn.
ALLOWED_TAGS = {
    "html", "head", "meta", "title", "link", "style", "body", "div", "span", "section", "header", "footer", "h1", "h2", "h3",
    "h4", "table", "thead", "tbody", "tr", "th", "td", "button", "a", "i", "strong", "em", "code", "small", "br", "p", "ul",
    "li", "pre", "script", "b", "hr",
}
# Trình xử lý sự kiện duy nhất được phép: chuỗi cố định, không chứa dữ liệu.
ALLOWED_ONCLICK = {"toggleDefang()", "copyBrief()", "window.print()", "copyIoc(this)"}
ALLOWED_HREF_PREFIX = ("#", "https://attack.mitre.org/techniques/", "https://cdnjs.cloudflare.com/")


class Payloads:
    """Sinh payload độc có số hiệu; `where` cho biết trường nào đã mang payload số bao nhiêu.

    `long`: gộp mọi kiểu tấn công (thoát thẻ, thoát chuỗi JS, thuộc tính sự kiện) trong một chuỗi dài ~150 ký tự.
    `short`: chuỗi ngắn (<= 30 ký tự) để chạm các nhánh rút gọn `[:16]`, `len(x) > 42`... mà payload dài che mất.
    """

    SHORT = "\"'><img src=x onerror=zzxss({n})>"   # thoát thuộc tính + chèn thẻ; không có '/' nên sống sót qua `.split("/")`

    def __init__(self, kind="long"):
        self.kind = kind
        self.n = 0
        self.where = {}

    def __call__(self, tag):
        self.n += 1
        self.where[self.n] = tag
        n = self.n
        if self.kind == "short":
            return self.SHORT.format(n=n)
        # Có cả thẻ đóng của các phần tử RCDATA/văn bản thô (<title>, <textarea>, <style>) để thoát khỏi chúng.
        return (f"MK{n}\"'></title></textarea></style><img src=x onerror=alert({n})></pre></td><script>alert({n})</script>"
                f"<svg/onload=alert({n})>');alert({n});//")


class Scan(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.problems = []
        self.scripts = 0
        self.script_text = []
        self.style_text = []
        self._in = None

    def handle_starttag(self, tag, attrs):
        self._in = tag if tag in ("script", "style") else self._in
        if tag == "script":
            self.scripts += 1
        if tag not in ALLOWED_TAGS:
            self.problems.append(f"the <{tag}> khong thuoc mau bao cao: {attrs}")
        for name, value in attrs:
            value = value or ""
            if name.startswith("on") and not (name == "onclick" and value in ALLOWED_ONCLICK):
                self.problems.append(f"thuoc tinh {name}={value[:60]!r} tren <{tag}>")
            if name == "src":
                self.problems.append(f"<{tag} src={value[:60]!r}>")
            if "javascript:" in value.lower() or "data:text/html" in value.lower():
                self.problems.append(f"URL nguy hiem trong {name} tren <{tag}>")
            if name == "href" and not value.startswith(ALLOWED_HREF_PREFIX):
                self.problems.append(f"href la {value[:60]!r}")
            if name == "style" and re.search(r"url\(|expression\(|@import|behavior:", value, re.I):
                self.problems.append(f"style chua tai nguyen ngoai: {value[:60]!r}")
            if name == "target" and value != "_blank":
                self.problems.append(f"target la {value!r}")

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self._in = None

    def handle_data(self, data):
        if self._in == "script":
            self.script_text.append(data)
        elif self._in == "style":
            self.style_text.append(data)


def problems(html, whole_page):
    scan = Scan()
    scan.feed(html)
    out = list(scan.problems)
    if whole_page and scan.scripts != 1:
        out.append(f"so the <script> = {scan.scripts} (mong doi dung 1)")
    if re.search(r"MK\d|zzxss", "".join(scan.script_text)):
        out.append("script cua bao cao chua payload")
    if re.search(r"MK\d|zzxss", "".join(scan.style_text)):
        out.append("<style> chua payload")
    return out


# ── Dựng case độc ──────────────────────────────────────────────────────────────────────────────────────────

BRANDS = sorted(set(re.findall(r'^\s{8}"([a-z_\-]+)": \(".*?", "fa-', inspect.getsource(m._build_source_breakdown_html), re.M)))
ROOTS = [("hash", "a" * 64), ("ip", "8.8.8.8"), ("url", "http://example.com/x"), ("domain", "example.com"),
         ("keyword", "CVE-2024-0001"), ("infra", "AS13335")]
OBS_TYPES = ["ip", "domain", "url", "hash", "email", "asn", "cve", "mitre", "malware", "actor", "threat_actor", "family",
             "tag", "registrar", "country", "org", "port", "file", "cert", "keyword", "infra"]
CLAIM_TYPES = ["actor", "malware_family", "malware", "family", "malware/tool", "threat_actor", "campaign", "reference", "tag"]
STATEMENTS = ["references report/pulse {p}", "names actor/cluster {p}", "malware/tool context {p}", "OilRig {p}",
              "DNS Hijacking {p}", "HoneyMyte {p}", "{p}", "references {p}"]


@pytest.fixture
def case_db(tmp_path, monkeypatch):
    """CSDL case tạm: không chạm backend/data."""
    monkeypatch.setattr(m, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(m, "CASE_DB_PATH", str(tmp_path / "cases.db"))
    m.init_db()
    return tmp_path


def insert(db, table, **vals):
    """INSERT chỉ với các cột đã cho; cột NOT NULL không có mặc định được điền giá trị tối thiểu."""
    names, args = [], []
    for _cid, name, typ, notnull, default, pk in db.execute(f"PRAGMA table_info({table})").fetchall():
        if name in vals:
            names.append(name)
            args.append(vals[name])
        elif notnull and default is None and not pk:
            names.append(name)
            args.append(1 if "INT" in (typ or "").upper() else NOW if ("created" in name or "updated" in name) else "x")
    db.execute(f"INSERT INTO {table} ({','.join(names)}) VALUES ({','.join('?' * len(names))})", args)


def poisoned_case(P, root_type, root_value, sources):
    """Case mà MỌI cột chuỗi, hàng có kiểu, JSON do AI sinh ra và nguồn đều mang payload."""
    cid = m.case_id_for(root_type, root_value)
    with m._connect() as db:
        insert(db, "cases", case_id=cid, root_type=root_type, root_value=root_value, title=P("cases.title"), status=P("cases.status"))
        for table in ("ai_assessments", "observations", "claims", "relationships", "candidate_actions", "rejected_pivots",
                      "timeline", "pivots", "hypotheses"):
            vals = {}
            for _c, name, typ, _nn, _d, pk in db.execute(f"PRAGMA table_info({table})").fetchall():
                if name == "case_id":
                    vals[name] = cid
                elif "INT" in (typ or "").upper():
                    vals[name] = 1
                elif name.endswith("_json") or name in ("supporting_evidence_ids", "contradicting_evidence_ids", "gaps",
                                                        "parent_evidence", "evidence_ids"):
                    vals[name] = json.dumps([P(f"{table}.{name}")])
                elif name in ("created_at", "updated_at"):
                    vals[name] = NOW
                elif pk and name != "id":
                    vals[name] = f"id-{table}-{next(_UNIQ)}"
                else:
                    vals[name] = P(f"{table}.{name}")
            insert(db, table, **vals)
        # Hàng có kiểu: đi qua các nhánh theo loại/nguồn của báo cáo (diễn viên, mã độc, nguồn lạ -> nhánh dự phòng).
        evidence_ids = []
        for i, (otype, src) in enumerate(itertools.product(OBS_TYPES, (sources[:6] or ["x"]))):
            if i >= 110:
                break
            evidence_ids.append(f"EV{next(_UNIQ)}")
            insert(db, "observations", case_id=cid, obs_type=otype, value=P(f"obs.{otype}.{src}"), source=src,
                   statement=P(f"obs.stmt.{otype}"), evidence_id=evidence_ids[-1], raw_json=json.dumps({"k": P("raw")}),
                   created_at=f"2026-01-01T00:{i // 60:02d}:{i % 60:02d}Z")
        for i, (ctype, stmt, src) in enumerate(itertools.product(CLAIM_TYPES, STATEMENTS, (sources[:3] or ["x"]))):
            if i >= 110:
                break
            evidence_ids.append(f"CL{next(_UNIQ)}")
            insert(db, "claims", case_id=cid, claim_type=ctype, value=P(f"claim.{ctype}"), source=src,
                   statement=stmt.format(p=P(f"claim.stmt.{ctype}")), evidence_id=evidence_ids[-1],
                   created_at=f"2026-01-01T00:{i // 60:02d}:{i % 60:02d}Z")
        for i in range(6):
            insert(db, "relationships", case_id=cid, source_type=P("rel.st"), source_value=P("rel.sv"), relation=P("rel.rel"),
                   target_type=P("rel.tt"), target_value=P("rel.tv"), evidence_source=P("rel.es"),
                   evidence_ids=json.dumps([P("rel.eids")]), source_entity="" if i % 2 else P("rel.se"),
                   target_entity="" if i % 2 else ("a/b/content.txt" + P("rel.te") if i % 4 == 0 else P("rel.te2")))
        # Các cột JSON do mô hình AI sinh ra: mâu thuẫn (dict / chuỗi JSON / chuỗi thường), câu hỏi mở, MITRE.
        contradictions = [
            {"severity": P("c.sev"), "statement": P("c.stmt"), "values": [P("c.val")], "guidance": P("c.guid")},
            json.dumps({"severity": P("c.sev2"), "statement": P("c.stmt2"), "values": [P("c.val2")], "guidance": P("c.guid2")}),
            P("c.plain"),
        ]
        insert(db, "ai_assessments", assessment_id=f"a{next(_UNIQ)}", case_id=cid, version=2, assessment_text=P("a.text"),
               confidence_level=P("a.conf"), contradictions_json=json.dumps(contradictions),
               open_questions_json=json.dumps([P("a.q")]), verdict=P("a.verdict"), verdict_label=P("a.vlabel"),
               recommended_action=P("a.action"), confidence_score=77, threat_classification=P("a.tc"),
               mitre_json=json.dumps([P("a.mitre"), "T1059.001"]))
        insert(db, "hypotheses", hypothesis_id=f"h{next(_UNIQ)}", case_id=cid, hypothesis_type=P("h.type"), subject=P("h.subject"),
               hypothesis=P("h.hyp"), evidence_strength=P("h.strength"),
               supporting_evidence_ids=json.dumps(evidence_ids[:2] + evidence_ids[-2:] + [P("h.sup")]), gaps=json.dumps([P("h.gap")]))
        for src in sources:
            insert(db, "source_health", case_id=cid, source=src, status="ok", count=2, error=P(f"sh.error.{src}"))
    return cid


_UNIQ = itertools.count(1)


# ── Báo cáo chính ──────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("poison_root", [False, True], ids=["goc-sach", "goc-doc"])
@pytest.mark.parametrize("kind", ["long", "short"])
@pytest.mark.parametrize("root_type,root_value", ROOTS)
def test_report_has_no_injected_markup(case_db, root_type, root_value, kind, poison_root):
    """Mọi cột, hàng có kiểu và JSON do AI sinh ra mang payload -> báo cáo chỉ còn thẻ/thuộc tính hợp lệ."""
    P = Payloads(kind)
    if poison_root:
        root_value = root_value + P("cases.root_value")
    cid = poisoned_case(P, root_type, root_value, BRANDS + ["unknown_src"])
    html = m.generate_case_html_report(cid)["html"]
    assert problems(html, whole_page=True) == []
    # Phần của AI phải thật sự được dựng ra (nếu không thì phép thử trên vô nghĩa): mâu thuẫn, câu hỏi mở, MITRE, giả thuyết.
    for section in ("SEVERITY CONFLICT", "Unresolved Questions", "Techniques Mapped", "hypothesis-card", "ioc-cell"):
        assert section in html, f"bao cao khong dung nhanh '{section}'"


def test_copy_button_never_puts_data_into_javascript():
    """Nút Copy IOC từng dựng `onclick="copyText('<giá trị>')"`: HTML-escape không đủ vì trình duyệt giải mã `&#x27;` thành `'`
    trước khi chạy JS. Mã JS không được chứa dữ liệu; giá trị lấy từ thuộc tính data-raw."""
    source = inspect.getsource(m.generate_case_html_report)
    # Không có trình xử lý sự kiện nào nhận nội suy từ dữ liệu.
    assert not re.search(r"""on[a-z]+=\\?["'][^"']*\{""", source), "co onclick/onXXX nhung gia tri vao ma JS"
    assert "copyIoc(this)" in source


def test_copy_button_reads_exact_value_from_data_attribute(case_db):
    """Giá trị IOC có dấu nháy/thoát chuỗi vẫn được sao chép nguyên vẹn qua data-raw, không qua JS."""
    value = "');alert(1);//\"><b>x</b>&amp;"
    cid = m.case_id_for("domain", "example.com")
    with m._connect() as db:
        insert(db, "cases", case_id=cid, root_type="domain", root_value="example.com", title="t")
        insert(db, "observations", case_id=cid, obs_type="domain", value=value, source="virustotal", statement="s", evidence_id="EV1")
    html = m.generate_case_html_report(cid)["html"]

    class Cells(HTMLParser):
        raws, onclicks = [], []

        def handle_starttag(self, tag, attrs):
            d = dict(attrs)
            if "ioc-cell" in (d.get("class") or ""):
                Cells.raws.append(d.get("data-raw"))
            if tag == "button" and "action-btn" in (d.get("class") or ""):
                Cells.onclicks.append(d.get("onclick"))

    Cells.raws, Cells.onclicks = [], []
    Cells().feed(html)
    assert Cells.raws == [value]
    assert Cells.onclicks == ["copyIoc(this)"]


def test_brief_is_escaped_as_text(case_db):
    """`raw-brief-data` là <pre> ẩn chứa bản tóm tắt để sao chép; `</pre><script>` trong dữ liệu không được thoát ra."""
    P = Payloads()
    cid = poisoned_case(P, "domain", "example.com", ["virustotal"])
    html = m.generate_case_html_report(cid)["html"]
    pre = re.search(r'<pre id="raw-brief-data"[^>]*>(.*?)</pre>', html, re.S)
    assert pre, "mat the <pre id=raw-brief-data>"
    assert "<" not in pre.group(1) and "&lt;img" in pre.group(1)


def test_ai_fields_reach_the_report(case_db):
    """Lỗi cũ: `_json_rows` đổi tên cột `*_json` nhưng `assess_case` đọc khóa cũ nên MITRE, câu hỏi mở và mâu thuẫn do AI
    sinh ra không bao giờ vào báo cáo. Các trường này phải xuất hiện và vẫn được escape."""
    cid = m.case_id_for("domain", "example.com")
    with m._connect() as db:
        insert(db, "cases", case_id=cid, root_type="domain", root_value="example.com", title="t")
        insert(db, "ai_assessments", assessment_id="a1", case_id=cid, version=1, assessment_text="txt", confidence_level="high",
               contradictions_json=json.dumps([{"severity": "high", "statement": "Hai nguon bat dong", "values": ["APT1", "APT2"]},
                                               "Chuoi tu do <b>x</b>"]),
               open_questions_json=json.dumps(["Ai la chu so huu <i>?"]), mitre_json=json.dumps(["T1059.001", "T1566"]),
               verdict="WELL_FOUNDED_FINDINGS", verdict_label="L", recommended_action="A", confidence_score=80, threat_classification="TC")
    assessment = m.get_case(cid)["assessment"]
    assert assessment["mitre_techniques"] == ["T1059.001", "T1566"]
    assert assessment["open_questions"] == ["Ai la chu so huu <i>?"]
    assert [c for c in assessment["contradictions"] if isinstance(c, str)] == ["Chuoi tu do <b>x</b>"]
    html = m.generate_case_html_report(cid)["html"]
    assert "attack.mitre.org/techniques/T1059/001" in html and "Hai nguon bat dong" in html
    assert "Ai la chu so huu &lt;i&gt;?" in html and "Chuoi tu do &lt;b&gt;x&lt;/b&gt;" in html
    # Xuất Markdown không được vỡ khi mâu thuẫn là chuỗi (mô hình AI trả về danh sách chuỗi).
    assert "Chuoi tu do" in m.export_case_markdown(cid)["markdown"]


def test_corrupt_ai_json_does_not_break_the_report(case_db):
    """Cột JSON của AI sai kiểu (chuỗi/số/dict thay vì danh sách) -> bỏ qua thay vì làm hỏng báo cáo."""
    cid = m.case_id_for("domain", "example.com")
    with m._connect() as db:
        insert(db, "cases", case_id=cid, root_type="domain", root_value="example.com", title="t")
        insert(db, "ai_assessments", assessment_id="a1", case_id=cid, version=1, assessment_text="t", confidence_level="high",
               contradictions_json=json.dumps({"x": 1}), open_questions_json=json.dumps("abc"), mitre_json="khong phai json")
    assessment = m.get_case(cid)["assessment"]
    assert assessment["open_questions"] == [] and assessment["mitre_techniques"] == []
    assert "<html" in m.generate_case_html_report(cid)["html"]


def test_saved_report_listing_returns_plain_text(case_db):
    """`list_saved_reports` đọc đích/nhãn từ HTML đã escape; API phải trả văn bản thuần (giao diện tự escape khi hiển thị)."""
    cid = m.case_id_for("url", "http://example.com/?a=1&b=2")
    with m._connect() as db:
        insert(db, "cases", case_id=cid, root_type="url", root_value="http://example.com/?a=1&b=2", title="t")
        insert(db, "ai_assessments", assessment_id="a1", case_id=cid, version=1, assessment_text="t", confidence_level="high",
               verdict="WELL_FOUNDED_FINDINGS", verdict_label="Block <b>& isolate", recommended_action="A", confidence_score=80)
    m.generate_case_html_report(cid)
    item = m.list_saved_reports()[0]
    assert "&amp;" not in item["target"] and "a=1&b=2" in item["target"]
    assert item["verdict"] == "Block <b>& isolate"


# ── Bảng nguồn (dữ liệu nhà cung cấp) ──────────────────────────────────────────────────────────────────────

LIST_MODE = {"mode": "dicts"}
# Khóa mà mã so sánh/tính toán như số: trả số để nhánh chạy tiếp tới chỗ nhúng chuỗi (nếu không sẽ vỡ ở `tot > 0`).
NUMERIC_KEY = re.compile(r"^(total_count|total|count|size|score|attacks|depth|malicious|scans|\w+_count)$")


def make_poison(P):
    """Dict `độc ở mọi khóa`: `.get()` trả payload, hoặc dict/danh sách/số tùy giá trị mặc định mà mã gọi đưa vào."""

    class Poison(dict):
        def __bool__(self):
            return True

        def __len__(self):
            return 2

        def __contains__(self, key):
            return True

        def get(self, key, default=None):
            if isinstance(default, bool):
                return default
            if isinstance(default, (int, float)) or NUMERIC_KEY.match(key if isinstance(key, str) else ""):
                return 3
            if isinstance(default, dict):
                return Poison()
            if isinstance(default, list):
                return [Poison()] if LIST_MODE["mode"] == "dicts" else [P(f"{key}[0]")]
            return P(f"provider.{key}")

        def __getitem__(self, key):
            return self.get(key)

        def values(self):
            return [P("provider.values"), 3]

        def items(self):
            return [(P("provider.itemkey"), P("provider.itemval"))]

        def keys(self):
            return [P("provider.key")]

        def __iter__(self):
            return iter([P("provider.iter")])

    class Findings(dict):
        def __bool__(self):
            return True

        def get(self, key, default=None):
            return Poison()

    return Findings


def source_rows(case_db, monkeypatch, provider, root_type, root_value, mode, sanitizer_on, kind="long"):
    P = Payloads(kind)
    LIST_MODE["mode"] = mode
    findings = make_poison(P)()
    os.makedirs(case_db / "temp", exist_ok=True)
    cid = m.case_id_for(root_type, root_value)
    (case_db / "temp" / f"acquire_{cid}.json").write_text("{}")
    monkeypatch.setattr(m.json, "load", lambda *a, **k: {"findings": findings})
    if not sanitizer_on:
        monkeypatch.setattr(m, "_sanitize_summary_html", lambda fragment: str(fragment))
    case = {"root": {"type": root_type, "value": root_value}, "observations": [], "claims": [],
            "source_health": [{"source": provider, "status": "ok", "count": 2, "error": ""}]}
    try:
        return m._build_source_breakdown_html(cid, case)
    except (TypeError, AttributeError, ValueError, KeyError, IndexError):
        return None  # kiểu dữ liệu giả không hợp với nhánh này: bỏ qua (không phải lỗ hổng)


@pytest.mark.parametrize("kind", ["long", "short"])
@pytest.mark.parametrize("sanitizer_on", [True, False], ids=["voi-bo-loc", "chi-escape-tung-diem"])
def test_provider_data_never_becomes_markup(case_db, monkeypatch, sanitizer_on, kind):
    """Dữ liệu nhà cung cấp (VirusTotal, GitHub, GreyNoise, URLhaus...) mang payload ở mọi khóa mà mã đọc. Chạy cả khi TẮT bộ lọc
    thẻ để chứng minh từng điểm nhúng đều đã escape (bộ lọc chỉ là lớp bảo vệ thứ hai)."""
    ran = 0
    bad = []
    for provider, (root_type, root_value), mode in itertools.product(BRANDS, ROOTS, ("dicts", "strs")):
        html = source_rows(case_db, monkeypatch, provider, root_type, root_value, mode, sanitizer_on, kind)
        if html is None:
            continue
        ran += 1
        found = problems(f"<table>{html}</table>", whole_page=False)
        if found:
            bad.append(f"{provider}/{root_type}/{mode}: {found[:2]}")
    assert ran >= 300, f"chi {ran} to hop chay duoc: phep thu khong du bao phu"
    assert bad == []


@pytest.mark.parametrize("sanitizer_on", [True, False], ids=["voi-bo-loc", "chi-escape-tung-diem"])
def test_unknown_source_observations_are_escaped(case_db, monkeypatch, sanitizer_on):
    """Nhánh dự phòng của nguồn lạ in thẳng giá trị observation vào <code>: từng là lỗ hổng."""
    if not sanitizer_on:
        monkeypatch.setattr(m, "_sanitize_summary_html", lambda fragment: str(fragment))
    P = Payloads()
    cid = m.case_id_for("domain", "example.com")
    with m._connect() as db:
        insert(db, "cases", case_id=cid, root_type="domain", root_value="example.com", title="t")
        insert(db, "observations", case_id=cid, obs_type="tag", value=P("o.value"), source="nguon_la", statement="s", evidence_id="EV1")
        insert(db, "source_health", case_id=cid, source="nguon_la", status="ok", count=1, error="")
    case = m.get_case(cid)
    html = m._build_source_breakdown_html(cid, case)
    assert problems(f"<table>{html}</table>", whole_page=False) == []
    assert "&lt;img" in html


# ── Bộ lọc thẻ an toàn ─────────────────────────────────────────────────────────────────────────────────────

def test_sanitizer_keeps_only_exact_formatting_tags():
    s = m._sanitize_summary_html
    assert s("<strong>a</strong> <em>b</em> <code>c</code>") == "<strong>a</strong> <em>b</em> <code>c</code>"
    assert s("<strong style='color:var(--danger);'>x</strong>") == "<strong style='color:var(--danger);'>x</strong>"
    assert s("<i class='fa-solid fa-triangle-exclamation'></i> ok") == "<i class='fa-solid fa-triangle-exclamation'></i> ok"
    assert s("<img src=x onerror=alert(1)>") == "&lt;img src=x onerror=alert(1)>"
    assert s("<strong onclick=alert(1)>x</strong>") == "&lt;strong onclick=alert(1)>x</strong>"
    assert s("<strong style='color:red;'>x</strong>") == "&lt;strong style='color:red;'>x</strong>"
    assert s("<<img src=x>") == "&lt;&lt;img src=x>"          # '<' lồng nhau không lọt qua
    assert s("<strong<img src=x onerror=1>") == "&lt;strong&lt;img src=x onerror=1>"
    assert s("<!-- c --><script>alert(1)</script>") == "&lt;!-- c -->&lt;script>alert(1)&lt;/script>"
    assert s("a < b and c > d") == "a &lt; b and c > d"
    assert s("<STRONG>x</STRONG>") == "&lt;STRONG>x&lt;/STRONG>"   # chỉ chữ thường như mã tự sinh
    assert s("chưa đóng <strong") == "chưa đóng &lt;strong"
    assert s(None) == "None" and s(5) == "5"


def test_sanitizer_is_idempotent_and_safe_on_random_input():
    """Ngẫu nhiên (hạt giống cố định): đầu ra chỉ còn thẻ hợp lệ, và lọc lần hai không đổi gì."""
    pieces = ["<", ">", "<strong>", "</strong>", "<em>", "<code>", "<img src=x onerror=1>", "<script>", "</script>", "'", '"',
              "<svg/onload=1>", "&lt;", "&amp;", " ", "a", "<!--", "-->", "<strong style='color:var(--danger);'>", "<i class='fa-solid fa-x'>",
              "javascript:", "=", "/", "<a href=javascript:1>", "</", "\n"]
    rng = random.Random(20260101)
    for _ in range(3000):
        text = "".join(rng.choice(pieces) for _ in range(rng.randint(1, 14)))
        out = m._sanitize_summary_html(text)
        assert m._sanitize_summary_html(out) == out, text
        scan = Scan()
        scan.feed(f"<table>{out}</table>")
        assert scan.problems == [], (text, out)
        # Sau khi lọc, mọi dấu '<' còn lại phải mở một thẻ nằm trong danh sách cho phép.
        for token in re.findall(r"<[^>]*>?", out):
            assert m._SAFE_SUMMARY_TAG.fullmatch(token), (text, out, token)


def test_source_summary_is_always_sanitized():
    """Điểm chốt: `{summary}` của từng nguồn phải đi qua bộ lọc, không bao giờ nhúng trần."""
    source = inspect.getsource(m._build_source_breakdown_html)
    assert "{_sanitize_summary_html(summary)}" in source
    assert not re.search(r"\{summary\}", source), "co cho nhung {summary} tran vao HTML"


def test_ioc_and_labels_use_escaped_variants():
    """Nhãn verdict/hành động do AI quyết định chỉ được nhúng qua bản *_html; bản thô chỉ dùng cho bản tóm tắt clipboard."""
    tree = ast.parse(inspect.getsource(m.generate_case_html_report))
    raw_in_html = []
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            for part in node.values:
                if isinstance(part, ast.FormattedValue) and isinstance(part.value, ast.Name) \
                        and part.value.id in ("verdict_label", "recommended_action"):
                    raw_in_html.append((part.lineno, part.value.id))
    # Chỉ được xuất hiện trong chuỗi `raw_brief_text` (văn bản thuần, sau đó được html_lib.escape khi nhúng).
    assert len(raw_in_html) == 2, raw_in_html
