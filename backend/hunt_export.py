"""Xuất gói săn tìm: biến danh sách IOC thành truy vấn để dán vào SIEM/EDR của chính tổ chức.

Metis trả lời "IOC này đáng ngờ tới đâu"; câu hỏi kế tiếp của phân tích viên là "hệ thống của chúng ta có thấy nó không".
Module này sinh sẵn các truy vấn đó cho ba nền tảng phổ biến:

- ``splunk``: SPL, tên trường theo mô hình CIM (src_ip, dest_ip, query, url_domain, url, file_hash, process_hash).
- ``kql``: Microsoft Defender XDR (Advanced Hunting) và Sentinel, các bảng Device* (DeviceNetworkEvents, DeviceFileEvents,
  DeviceProcessEvents).
- ``elastic``: KQL của Kibana, tên trường theo ECS (source.ip, destination.ip, dns.question.name, url.full, file.hash.*).

Tên trường là mặc định phổ biến chứ không phải triển khai nào cũng giống nhau: người dùng chỉnh lại cho khớp nguồn log của mình.

An toàn: IOC đến từ nguồn không tin cậy (URL có dấu nháy, dấu gạch chéo ngược, `|`, `*`, ngoặc...). Mỗi giá trị chỉ vào truy vấn
dưới dạng chuỗi trong dấu nháy kép đã thoát ký tự (tên miền chỉ gồm chữ, số, gạch ngang, chấm nên được phép đứng không nháy ở
Elastic), vì vậy không thể thoát khỏi chuỗi để chèn thêm lệnh. Ký tự điều khiển và ký tự định dạng bị loại từ bước chuẩn hóa
(`ioc_store.normalize`). Module không có trạng thái, không gọi mạng.
"""
import re
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

import ioc_store

FORMATS = ("splunk", "kql", "elastic")
FORMAT_LABELS = {
    "splunk": "Splunk (SPL, trường theo CIM)",
    "kql": "Microsoft Defender XDR / Sentinel (KQL, bảng Device*)",
    "elastic": "Elastic (KQL của Kibana, trường theo ECS)",
}
DEFAULT_CHUNK = 100
MIN_CHUNK = 1
MAX_CHUNK = 500
MAX_INDICATORS = 1000

# Thứ tự các nhóm trong gói; cũng là thứ tự truy vấn xuất hiện.
KIND_ORDER = ("ip", "domain", "url", "md5", "sha1", "sha256")
KIND_LABELS = {
    "ip": "Địa chỉ IP",
    "domain": "Tên miền",
    "url": "URL",
    "md5": "Hash MD5",
    "sha1": "Hash SHA-1",
    "sha256": "Hash SHA-256",
}
_HASH_KINDS = {32: "md5", 40: "sha1", 64: "sha256"}
# Chỉ các tên miền đã qua ioc_store.normalize mới tới được đây; kiểm tra lại vì Elastic cho phép chúng đứng không nháy.
_BARE_DOMAIN_RE = re.compile(r"^[a-z0-9][a-z0-9.-]*$")


class HuntExportError(ValueError):
    """Yêu cầu không hợp lệ (định dạng lạ, không có IOC nào dùng được...)."""


# ── Chuẩn hóa đầu vào ────────────────────────────────────────────────────────────────────────────────────────

def _refang(text: str) -> str:
    """Trả IOC bị làm mờ (hxxp, [.]) về dạng thật. Import lười: intel_query rất lớn và main đã nạp sẵn nó."""
    try:
        from intel_query import refang_value
    except Exception:  # pragma: no cover - môi trường thiếu thư viện của intel_query
        return text
    try:
        return refang_value(text)
    except Exception:  # pragma: no cover - không để một giá trị lạ làm hỏng cả gói
        return text


def _raw_value(item: Any) -> Any:
    """Giá trị thô của một phần tử: chuỗi hoặc dict {value | ioc | indicator}."""
    if isinstance(item, dict):
        for key in ("value", "ioc", "indicator"):
            if item.get(key) is not None:
                return item[key]
        return None
    return item


def _preview(raw: Any) -> str:
    text = raw if isinstance(raw, str) else repr(raw)
    text = " ".join(text.split())  # xuống dòng/tab không được tràn vào thông báo
    return text if len(text) <= 120 else text[:117] + "..."


def prepare(items: Iterable[Any]) -> Dict[str, Any]:
    """Phân loại, chuẩn hóa và loại trùng.

    Trả {"groups": {kind: [giá trị...]}, "skipped": [{"value", "reason"}], "duplicates": int, "accepted": int}.
    Thứ tự giá trị trong mỗi nhóm là thứ tự xuất hiện đầu tiên.
    """
    groups: Dict[str, List[str]] = {kind: [] for kind in KIND_ORDER}
    seen = set()
    skipped: List[Dict[str, str]] = []
    duplicates = 0
    accepted = 0
    for item in items:
        raw = _raw_value(item)
        if not isinstance(raw, str) or not raw.strip():
            skipped.append({"value": _preview(raw), "reason": "Giá trị trống hoặc không phải chuỗi."})
            continue
        normalized = ioc_store.normalize(_refang(raw))
        if normalized is None:
            skipped.append({"value": _preview(raw), "reason": "Không phải IP, tên miền, URL hoặc hash hợp lệ."})
            continue
        value, kind = normalized
        if kind == "hash":
            kind = _HASH_KINDS.get(len(value))
            if kind is None:
                skipped.append({"value": _preview(raw), "reason": f"Hash {len(value)} ký tự chưa hỗ trợ (chỉ MD5, SHA-1, SHA-256)."})
                continue
        if kind == "domain" and not _BARE_DOMAIN_RE.match(value):  # pragma: no cover - normalize đã chặn
            skipped.append({"value": _preview(raw), "reason": "Tên miền chứa ký tự không an toàn."})
            continue
        key = (kind, value)
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        groups[kind].append(value)
        accepted += 1
    return {"groups": groups, "skipped": skipped, "duplicates": duplicates, "accepted": accepted}


# ── Thoát ký tự ──────────────────────────────────────────────────────────────────────────────────────────────

def _quote(value: str) -> str:
    """Chuỗi trong dấu nháy kép dùng chung cho SPL, Kusto và KQL của Kibana: thoát gạch chéo ngược trước rồi mới tới dấu nháy."""
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _spl_quote(value: str, wildcard_prefix: bool = False) -> str:
    """Như _quote nhưng SPL coi `*` trong chuỗi là ký tự đại diện: thoát để IOC được khớp đúng nghĩa đen.

    `wildcard_prefix` thêm "*." phía trước để khớp cả tên miền con (phần còn lại vẫn được thoát).
    """
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("*", "\\*")
    return '"' + ("*." if wildcard_prefix else "") + escaped + '"'


def _strip_scheme(url: str) -> str:
    return re.sub(r"^[a-z][a-z0-9+.-]*://", "", url, count=1, flags=re.I)


def _join(items: List[str], sep: str = ", ") -> str:
    return sep.join(items)


# ── Truy vấn theo nền tảng ───────────────────────────────────────────────────────────────────────────────────

def _splunk(kind: str, values: List[str]) -> Tuple[str, str]:
    """(truy vấn, ghi chú)."""
    if kind == "ip":
        lst = _join([_spl_quote(v) for v in values])
        return (f"(src_ip IN ({lst}) OR dest_ip IN ({lst}))",
                "Trường CIM Network_Traffic: src_ip, dest_ip. Thêm index=... để giới hạn phạm vi tìm.")
    if kind == "domain":
        lst = _join([x for v in values for x in (_spl_quote(v), _spl_quote(v, wildcard_prefix=True))])
        return (f"(query IN ({lst}) OR url_domain IN ({lst}) OR dest_dns IN ({lst}))",
                "Khớp tên miền và mọi tên miền con. Trường CIM: query (DNS), url_domain (Web), dest_dns.")
    if kind == "url":
        lst = _join([_spl_quote(v) for v in values])
        return (f"url IN ({lst})", "Trường CIM Web: url. Khớp đúng toàn bộ URL.")
    lst = _join([_spl_quote(v) for v in values])
    return (f"(file_hash IN ({lst}) OR process_hash IN ({lst}))",
            "Trường CIM Endpoint: file_hash, process_hash. Log chỉ có chuỗi Hashes (Sysmon) cần tách trường trước.")


def _kql(kind: str, values: List[str]) -> Tuple[str, str]:
    if kind == "ip":
        lst = _join([_quote(v) for v in values])
        return (f"DeviceNetworkEvents\n| where RemoteIP in ({lst}) or LocalIP in ({lst})",
                "Bảng DeviceNetworkEvents (Defender XDR). Với Sentinel thuần, đổi sang CommonSecurityLog/SigninLogs...")
    if kind == "domain":
        lst = _join([_quote(v) for v in values])
        return (f"DeviceNetworkEvents\n| where RemoteUrl has_any ({lst})",
                "has_any khớp tên miền và tên miền con (theo ranh giới từ); cũng khớp hậu tố như evil.com.cn nên cần rà kết quả.")
    if kind == "url":
        lst = _join([_quote(_strip_scheme(v)) for v in values])
        return (f"DeviceNetworkEvents\n| where RemoteUrl has_any ({lst})",
                "RemoteUrl có thể là FQDN hoặc URL đầy đủ nên tìm theo phần sau scheme.")
    column = {"md5": "MD5", "sha1": "SHA1", "sha256": "SHA256"}[kind]
    lst = _join([_quote(v) for v in values])
    return (f"union DeviceFileEvents, DeviceProcessEvents\n"
            f"| where {column} in~ ({lst}) or InitiatingProcess{column} in~ ({lst})",
            "Tệp (DeviceFileEvents) và tiến trình (DeviceProcessEvents), kể cả tiến trình khởi tạo.")


def _elastic(kind: str, values: List[str]) -> Tuple[str, str]:
    if kind == "ip":
        lst = " or ".join(_quote(v) for v in values)
        return (f"source.ip : ({lst}) or destination.ip : ({lst})",
                "Trường ECS: source.ip, destination.ip. Dán vào ô tìm KQL của Kibana (Discover).")
    if kind == "domain":
        lst = " or ".join(x for v in values for x in (v, f"*.{v}"))  # tên miền chỉ gồm [a-z0-9.-]: không cần nháy và nháy sẽ vô hiệu `*`
        return (f"dns.question.name : ({lst}) or url.domain : ({lst}) or destination.domain : ({lst})",
                "Khớp tên miền và mọi tên miền con. Trường ECS: dns.question.name, url.domain, destination.domain.")
    if kind == "url":
        lst = " or ".join(_quote(v) for v in values)
        return (f"url.full : ({lst})", "Trường ECS: url.full. Khớp đúng toàn bộ URL.")
    lst = " or ".join(_quote(v) for v in values)
    return (f"file.hash.{kind} : ({lst}) or process.hash.{kind} : ({lst})",
            f"Trường ECS: file.hash.{kind}, process.hash.{kind}.")


_BUILDERS: Dict[str, Callable[[str, List[str]], Tuple[str, str]]] = {
    "splunk": _splunk,
    "kql": _kql,
    "elastic": _elastic,
}


# ── Gói săn tìm ──────────────────────────────────────────────────────────────────────────────────────────────

def _chunks(values: List[str], size: int) -> List[List[str]]:
    return [values[i:i + size] for i in range(0, len(values), size)]


def _clamp_chunk(chunk_size: Any) -> int:
    try:
        size = int(chunk_size)
    except (TypeError, ValueError):
        return DEFAULT_CHUNK
    return max(MIN_CHUNK, min(MAX_CHUNK, size))


def _render_text(fmt: str, generated_at: str, queries: List[Dict[str, Any]], accepted: int, skipped: int) -> str:
    lines = [
        f"## Metis - gói săn tìm: {FORMAT_LABELS[fmt]}",
        f"## Tạo lúc {generated_at}; {accepted} IOC, {len(queries)} truy vấn" + (f", bỏ qua {skipped}" if skipped else ""),
        "## Trường mặc định có thể khác ở nguồn log của bạn: chỉnh lại trước khi chạy. Chỉ dùng cho hệ thống bạn được phép truy vấn.",
        "",
    ]
    for q in queries:
        lines.append(f"## [{q['id']}] {q['title']} ({q['count']} giá trị)")
        lines.append(f"## {q['note']}")
        lines.append(q["query"])
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def build(items: Iterable[Any], fmt: str = "splunk", chunk_size: Any = DEFAULT_CHUNK,
          now: Optional[datetime] = None) -> Dict[str, Any]:
    """Gói săn tìm cho một danh sách IOC.

    Trả {"format", "format_label", "generated_at", "total", "accepted", "duplicates", "skipped": [...], "chunk_size",
    "queries": [{"id", "kind", "title", "count", "query", "note"}], "text"}.
    Ném HuntExportError khi định dạng lạ, danh sách quá dài hoặc không có IOC nào dùng được.
    """
    fmt = str(fmt or "").strip().lower()
    if fmt not in _BUILDERS:
        raise HuntExportError(f"Định dạng không hỗ trợ: {fmt or '(trống)'}. Dùng một trong: {', '.join(FORMATS)}.")
    items = list(items)
    if len(items) > MAX_INDICATORS:
        raise HuntExportError(f"Tối đa {MAX_INDICATORS} IOC mỗi lần xuất.")
    prepared = prepare(items)
    if not prepared["accepted"]:
        raise HuntExportError("Không có IOC hợp lệ để xuất (hỗ trợ IPv4/IPv6, tên miền, URL, MD5/SHA-1/SHA-256).")
    size = _clamp_chunk(chunk_size)
    builder = _BUILDERS[fmt]
    queries: List[Dict[str, Any]] = []
    for kind in KIND_ORDER:
        values = prepared["groups"][kind]
        parts = _chunks(values, size)
        for number, part in enumerate(parts, start=1):
            query, note = builder(kind, part)
            title = KIND_LABELS[kind] + (f" (phần {number}/{len(parts)})" if len(parts) > 1 else "")
            queries.append({"id": f"{kind}-{number}", "kind": kind, "title": title, "count": len(part), "query": query, "note": note})
    stamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "format": fmt,
        "format_label": FORMAT_LABELS[fmt],
        "generated_at": stamp,
        "total": len(items),
        "accepted": prepared["accepted"],
        "duplicates": prepared["duplicates"],
        "skipped": prepared["skipped"],
        "chunk_size": size,
        "queries": queries,
        "text": _render_text(fmt, stamp, queries, prepared["accepted"], len(prepared["skipped"])),
    }
