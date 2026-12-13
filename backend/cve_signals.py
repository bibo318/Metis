"""Tín hiệu khai thác của một CVE: tách zero-day (bị khai thác trước hoặc ngay khi công bố) khỏi n-day / 1-day (đã có bản vá, khai thác xuất hiện sau đó).

Mọi nguồn dưới đây miễn phí và không cần khóa; dạng dữ liệu lấy từ phản hồi thật ngày 2026-12-13:
  - CVE Services (cveawg.mitre.org/api/cve/<id>): bản ghi CVE 5.x. Ngăn ADP của CISA Vulnrichment mang SSVC (Exploitation none/poc/active, Automatable yes/no,
    Technical Impact partial/total) và ngày vào KEV; ngăn CNA có thể mang `exploits` (lời của nhà cung cấp về mã khai thác). CVE chưa được CISA làm giàu thì không có SSVC,
    và việc thiếu SSVC KHÔNG có nghĩa là chưa bị khai thác. CVE không tồn tại trả 404 kèm {"error": "CVE_RECORD_DNE"}.
  - Microsoft Security Update Guide (api.msrc.microsoft.com/sug/v2.0): cờ `exploited` và `publiclyDisclosed` của từng CVE Microsoft phát hành. Microsoft gọi là zero-day khi
    lỗ hổng bị khai thác hoặc đã công bố công khai trước khi có bản vá. CVE của hãng khác trả `value` rỗng (dạng `$filter`; dạng /vulnerability/<id> trả 404 thân rỗng).
  - CIRCL Vulnerability-Lookup (vulnerability.circl.lu/api/sighting): sighting do cộng đồng và cảm biến báo (seen, published-proof-of-concept, exploited; có cả honeypot
    của Shadowserver). `per_page=1` cho ra tổng số trong `metadata.count` mà không phải tải hàng trăm KB. Nội dung sighting do bên thứ ba viết (có khi dài 10 KB) nên
    không bao giờ được trả về hay hiển thị: chỉ đếm và dùng nguồn để nhận ra honeypot.
  - Dữ liệu cục bộ của PoC/KEV Index (không gọi mạng): KEV (ngày thêm, hạn xử lý, dùng trong ransomware), EPSS, số liên kết mã khai thác theo nguồn.

Nhãn `stage` là suy luận, không phải kết luận: luôn đi kèm danh sách bằng chứng (`evidence`) để người dùng tự kiểm.
"""
import concurrent.futures
import datetime
import json
import re
import unicodedata
from typing import Any, Dict, List, Optional, Tuple

import requests

import intel_query as iq
import pocindex_mod

CVE_SERVICES_URL = "https://cveawg.mitre.org/api/cve/"
MSRC_SUG_URL = "https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability"
CIRCL_SIGHTING_URL = "https://vulnerability.circl.lu/api/sighting/"
HEADERS = {"User-Agent": "Metis-CVE-Signals/1.0", "Accept": "application/json"}
AT_DISCLOSURE_DAYS = 7  # KEV thêm trong vòng 7 ngày kể từ lúc công bố thì coi là bị khai thác ngay khi công bố
SIGHTING_TYPES = ("exploited", "published-proof-of-concept", "seen")
EXPLOITED_PAGE = 10  # số sighting "exploited" mới nhất được đọc để nhận ra honeypot (nội dung không bao giờ được giữ)
MAX_BODY = 4 * 1024 * 1024  # bản ghi CVE lớn nhất cỡ vài trăm KB, một trang 10 sighting cỡ 100 KB; lớn hơn nữa là bất thường và không được đọc hết vào bộ nhớ
_COUNT_CAP = 10 ** 9

_CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,7}")
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:[T ][0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]{1,9})?)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?)?")
_SSVC_VALUES = {"exploitation": {"none", "poc", "active"}, "automatable": {"yes", "no"}, "technical impact": {"partial", "total"}}
_CVE_STATES = {"PUBLISHED", "REJECTED", "RESERVED"}
_HONEYPOT_PREFIX = "The Shadowserver (honeypot/exploited"


def normalize_cve_id(value: Any) -> str:
    """CVE-YYYY-NNNN... viết hoa, hoặc chuỗi rỗng khi không đúng dạng."""
    text = value.strip().upper() if isinstance(value, str) else ""
    return text if _CVE_ID.fullmatch(text) else ""


def _clean(value: Any, limit: int) -> str:
    """Văn bản của bên thứ ba: chỉ nhận chuỗi, đổi ký tự điều khiển và ký tự định dạng thành khoảng trắng, gộp khoảng trắng, cắt ngắn."""
    if not isinstance(value, str):
        return ""
    plain = "".join(" " if unicodedata.category(ch) in ("Cc", "Cf", "Cs") else ch for ch in value)
    return " ".join(plain.split())[:limit]


def _day(value: Any) -> str:
    """YYYY-MM-DD của một mốc thời gian ISO hợp lệ (ngày phải có thật trên lịch), hoặc chuỗi rỗng."""
    if not isinstance(value, str) or not _TIMESTAMP.fullmatch(value):
        return ""
    try:
        datetime.date.fromisoformat(value[:10])
    except ValueError:
        return ""
    return value[:10]


def _count(value: Any) -> Optional[int]:
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return min(value, _COUNT_CAP)
    return None


def _yes_no(value: Any) -> str:
    text = value.strip().lower() if isinstance(value, str) else ""
    return text if text in ("yes", "no") else ""


def _days_between(first: str, second: str) -> Optional[int]:
    """Số ngày từ `first` tới `second` (âm khi `second` sớm hơn); None khi một trong hai không có."""
    if not first or not second:
        return None
    return (datetime.date.fromisoformat(second) - datetime.date.fromisoformat(first)).days


class _TooLarge(Exception):
    """Thân phản hồi vượt MAX_BODY byte (tính sau khi giải nén)."""


def _read_limited(resp: Any) -> bytes:
    """Thân phản hồi, đọc theo từng khúc và dừng ngay khi vượt MAX_BODY: không nạp cả một phản hồi khổng lồ (kể cả bom nén) vào bộ nhớ."""
    chunks: List[bytes] = []
    size = 0
    for chunk in resp.iter_content(chunk_size=65536):
        size += len(chunk)
        if size > MAX_BODY:
            raise _TooLarge()
        chunks.append(chunk)
    return b"".join(chunks)


def _get_json(url: str, params: Optional[Dict[str, Any]] = None, timeout: Tuple[int, int] = (5, 15)) -> Tuple[int, Any]:
    """(mã HTTP, JSON hoặc None khi thân không phải JSON). Không theo chuyển hướng; thân lớn hơn MAX_BODY ném _TooLarge; lỗi mạng ném ngoại lệ của requests cho nơi gọi."""
    resp = requests.get(url, params=params, timeout=timeout, headers=HEADERS, allow_redirects=False, stream=True)
    try:
        body = _read_limited(resp)
    finally:
        resp.close()  # trả kết nối về ngay cả khi bỏ dở một thân quá lớn
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        data = None
    return resp.status_code, data


def _network_error(label: str, exc: BaseException) -> Dict[str, Any]:
    if isinstance(exc, requests.exceptions.Timeout):
        return {"error": f"{label}: timed out"}
    if isinstance(exc, _TooLarge):
        return {"error": f"{label}: the answer is larger than {MAX_BODY // (1024 * 1024)} MB"}
    return {"error": f"{label}: request failed ({type(exc).__name__})"}  # chỉ tên loại ngoại lệ: thông điệp của thư viện có thể kèm máy chủ proxy


# ── CVE Services: CISA Vulnrichment ─────────────────────────────────────────────

def _parse_ssvc(content: Any) -> Optional[Dict[str, str]]:
    """SSVC của CISA: chỉ nhận đúng ba quyết định với đúng các giá trị đã biết; giá trị lạ bị bỏ qua thay vì hiển thị."""
    options = content.get("options") if isinstance(content, dict) else None
    found: Dict[str, str] = {}
    for option in (options if isinstance(options, list) else [])[:10]:
        if not isinstance(option, dict):
            continue
        for name, value in list(option.items())[:3]:
            key = name.strip().lower() if isinstance(name, str) else ""
            val = value.strip().lower() if isinstance(value, str) else ""
            if val in _SSVC_VALUES.get(key, ()):
                found[key] = val
    if not found:
        return None
    return {"exploitation": found.get("exploitation", ""), "automatable": found.get("automatable", ""),
            "technical_impact": found.get("technical impact", ""), "assessed": _day(content.get("timestamp")), "version": _clean(content.get("version"), 12)}


def query_cve_services(cve: str) -> Dict[str, Any]:
    """Bản ghi CVE (CVE Services) cùng SSVC và ngày vào KEV do CISA ADP làm giàu. Không thấy bản ghi là found=False, lỗi thật trả {"error"}."""
    label = "CVE Services"
    cache_key = f"cve_signals:cve_services:{cve}"
    cached = iq._b3_get(cache_key)
    if cached is not None:
        return cached
    try:
        status, data = _get_json(f"{CVE_SERVICES_URL}{cve}")
    except Exception as exc:
        return _network_error(label, exc)
    base = {"source": label, "cve": cve, "url": f"https://www.cve.org/CVERecord?id={cve}"}
    if status == 404:
        if isinstance(data, dict) and data.get("error") == "CVE_RECORD_DNE":
            out = {**base, "found": False, "message": "This CVE id has no record in the CVE Program database."}
            iq._b3_set(cache_key, out, iq.B3_TTL["miss"])
            return out
        return {"error": f"{label}: unexpected reply (the endpoint did not answer with its usual JSON)"}
    if status != 200:
        return iq._b3_http_error(label, status)
    meta = data.get("cveMetadata") if isinstance(data, dict) else None
    if not isinstance(meta, dict) or not isinstance(meta.get("cveId"), str) or meta["cveId"].strip().upper() != cve:
        return {"error": f"{label}: unexpected response shape"}
    containers = data.get("containers") if isinstance(data.get("containers"), dict) else {}
    cna = containers.get("cna") if isinstance(containers.get("cna"), dict) else {}
    ssvc: Optional[Dict[str, str]] = None
    kev_added = ""
    for block in (containers.get("adp") if isinstance(containers.get("adp"), list) else [])[:20]:
        if not isinstance(block, dict):
            continue
        provider = block.get("providerMetadata") if isinstance(block.get("providerMetadata"), dict) else {}
        if str(provider.get("shortName") or "").strip().upper() != "CISA-ADP":
            continue
        for metric in (block.get("metrics") if isinstance(block.get("metrics"), list) else [])[:20]:
            other = metric.get("other") if isinstance(metric, dict) else None
            if not isinstance(other, dict) or not isinstance(other.get("content"), dict):
                continue
            if other.get("type") == "ssvc" and ssvc is None:
                ssvc = _parse_ssvc(other["content"])
            elif other.get("type") == "kev" and not kev_added:
                kev_added = _day(other["content"].get("dateAdded"))
    exploits = cna.get("exploits")
    state = str(meta.get("state") or "").strip().upper()
    out = {**base, "found": True, "state": state if state in _CVE_STATES else "",
           "published": _day(meta.get("datePublished")), "public": _day(cna.get("datePublic")), "updated": _day(meta.get("dateUpdated")),
           "ssvc": ssvc, "kev_added": kev_added, "vendor_exploit_notes": min(len(exploits), 99) if isinstance(exploits, list) else 0}
    iq._b3_set(cache_key, out, iq.B3_TTL["short"])  # SSVC được CISA cập nhật theo thời gian nên chỉ giữ 1 giờ
    return out


# ── Microsoft Security Update Guide ──────────────────────────────────────────────

def query_msrc_flags(cve: str) -> Dict[str, Any]:
    """Cờ khai thác của Microsoft cho một CVE. CVE không do Microsoft phát hành là found=False (không phải lỗi)."""
    label = "Microsoft MSRC"
    cache_key = f"cve_signals:msrc:{cve}"
    cached = iq._b3_get(cache_key)
    if cached is not None:
        return cached
    # `cve` đã qua _CVE_ID.fullmatch nên chỉ gồm chữ, số và dấu gạch: nhúng thẳng vào $filter của OData là an toàn. Không dùng params=: requests mã hóa dấu cách thành "+" mà máy chủ OData không hiểu.
    url = f"{MSRC_SUG_URL}?%24filter=cveNumber%20eq%20%27{cve}%27"
    try:
        status, data = _get_json(url)
    except Exception as exc:
        return _network_error(label, exc)
    if status != 200:
        return iq._b3_http_error(label, status)
    rows = data.get("value") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return {"error": f"{label}: unexpected response shape"}
    base = {"source": label, "cve": cve, "url": f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}"}
    row = next((r for r in rows[:5] if isinstance(r, dict) and isinstance(r.get("cveNumber"), str) and r["cveNumber"].strip().upper() == cve), None)
    if row is None:
        out = {**base, "found": False, "message": "Microsoft's Security Update Guide has no entry for this CVE (it is not a Microsoft-issued CVE)."}
        iq._b3_set(cache_key, out, iq.B3_TTL["miss"])
        return out
    out = {**base, "found": True, "exploited": _yes_no(row.get("exploited")), "publicly_disclosed": _yes_no(row.get("publiclyDisclosed")),
           "exploitability": _clean(row.get("latestSoftwareRelease"), 60), "released": _day(row.get("releaseDate")), "revised": _day(row.get("latestRevisionDate")),
           "severity": _clean(row.get("severity"), 20), "impact": _clean(row.get("impact"), 40), "title": _clean(row.get("cveTitle"), 160), "product": _clean(row.get("tag"), 80)}
    iq._b3_set(cache_key, out, iq.B3_TTL["short"])
    return out


# ── CIRCL Vulnerability-Lookup: sighting ─────────────────────────────────────────

class _HttpStatus(Exception):
    """Mã HTTP khác 200 của một trang sighting: nơi gọi đổi thành lỗi có tên (429 là vượt hạn mức, 5xx là lỗi của nhà cung cấp)."""

    def __init__(self, status: int):
        super().__init__(status)
        self.status = status


def _circl_page(cve: str, sighting_type: str, per_page: int) -> Tuple[int, List[Dict[str, Any]]]:
    """(tổng số sighting loại này, vài sighting mới nhất). Ném _HttpStatus khi mã khác 200, ValueError khi phản hồi sai dạng; lỗi mạng ném ngoại lệ của requests."""
    status, data = _get_json(CIRCL_SIGHTING_URL, params={"vuln_id": cve, "type": sighting_type, "per_page": per_page}, timeout=(5, 20))
    if status != 200:
        raise _HttpStatus(status)
    meta = data.get("metadata") if isinstance(data, dict) else None
    total = _count(meta.get("count")) if isinstance(meta, dict) else None
    rows = data.get("data") if isinstance(data, dict) else None
    if total is None or not isinstance(rows, list):
        raise ValueError("shape")
    usable = [r for r in rows[:per_page] if isinstance(r, dict) and isinstance(r.get("vulnerability"), str) and r["vulnerability"].strip().upper() == cve
              and r.get("type") == sighting_type]
    return total, usable


def query_circl_sightings(cve: str) -> Dict[str, Any]:
    """Số sighting theo loại (exploited, published-proof-of-concept, seen) của một CVE và có honeypot nào báo khai thác hay không. Chỉ đếm: nội dung sighting không được giữ."""
    label = "CIRCL Vulnerability-Lookup"
    cache_key = f"cve_signals:circl:{cve}"
    cached = iq._b3_get(cache_key)
    if cached is not None:
        return cached
    sizes = {"exploited": EXPLOITED_PAGE, "published-proof-of-concept": 1, "seen": 1}
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            pages = dict(zip(SIGHTING_TYPES, pool.map(lambda t: _circl_page(cve, t, sizes[t]), SIGHTING_TYPES)))
    except _HttpStatus as exc:
        return iq._b3_http_error(label, exc.status)
    except ValueError:
        return {"error": f"{label}: unexpected response shape"}
    except Exception as exc:
        return _network_error(label, exc)

    def newest(rows: List[Dict[str, Any]]) -> str:
        return max((_day(r.get("creation_timestamp")) for r in rows), default="")

    exploited_total, exploited_rows = pages["exploited"]
    honeypot_rows = [r for r in exploited_rows if isinstance(r.get("source"), str) and r["source"].startswith(_HONEYPOT_PREFIX)]
    poc_total, poc_rows = pages["published-proof-of-concept"]
    seen_total, seen_rows = pages["seen"]
    base = {"source": label, "cve": cve, "url": f"https://vulnerability.circl.lu/vuln/{cve}"}
    if not (exploited_total or poc_total or seen_total):
        out = {**base, "found": False, "message": "No sightings of this CVE are recorded in Vulnerability-Lookup."}
        iq._b3_set(cache_key, out, iq.B3_TTL["miss"])
        return out
    out = {**base, "found": True,
           "exploited": {"count": exploited_total, "latest": newest(exploited_rows), "honeypot": bool(honeypot_rows), "latest_honeypot": newest(honeypot_rows)},
           "proof_of_concept": {"count": poc_total, "latest": newest(poc_rows)},
           "seen": {"count": seen_total, "latest": newest(seen_rows)}}
    iq._b3_set(cache_key, out, iq.B3_TTL["short"])
    return out


# ── Dữ liệu cục bộ (PoC/KEV Index) ───────────────────────────────────────────────

_index: Dict[str, Any] = {"dataset": None, "by_cve": {}}


def _poc_entry(cve: str) -> Dict[str, Any]:
    """Bản ghi CVE trong chỉ mục PoC (dựng lại khi danh sách nguồn đổi); {} khi chưa nạp hoặc không có."""
    dataset = pocindex_mod.state.get("dataset")
    if not isinstance(dataset, list):
        return {}
    if _index["dataset"] is not dataset:
        _index["by_cve"] = {e["cve"]: e for e in dataset if isinstance(e, dict) and isinstance(e.get("cve"), str)}
        _index["dataset"] = dataset
    return _index["by_cve"].get(cve) or {}


def local_signals(cve: str) -> Dict[str, Any]:
    """KEV, EPSS và số liên kết mã khai thác từ dữ liệu PoC/KEV Index đã nạp sẵn trong bộ nhớ (không gọi mạng)."""
    pocindex_mod.ensure_pocindex_loaded()
    state = pocindex_mod.state
    kev_raw = (state.get("kev") or {}).get(cve)
    kev = None
    if isinstance(kev_raw, dict):
        kev = {"date_added": _day(kev_raw.get("date_added")), "due_date": _day(kev_raw.get("due_date")),
               "ransomware": str(kev_raw.get("known_ransomware_campaign_use") or "").strip().lower() == "known",
               "vendor": _clean(kev_raw.get("vendor_project"), 80), "product": _clean(kev_raw.get("product"), 80), "name": _clean(kev_raw.get("vulnerability_name"), 160)}
    epss_raw = (state.get("epss") or {}).get(cve)
    epss = None
    if isinstance(epss_raw, (list, tuple)) and len(epss_raw) >= 2:
        score, percentile = epss_raw[0], epss_raw[1]
        if all(isinstance(v, (int, float)) and not isinstance(v, bool) and 0 <= v <= 1 for v in (score, percentile)):
            epss = {"score": round(float(score), 5), "percentile": round(float(percentile), 4)}
    entry = _poc_entry(cve)

    def links(field: str) -> int:
        value = entry.get(field)
        return min(len([u for u in value if isinstance(u, str)]), 999) if isinstance(value, list) else 0

    pocs = {"github": links("poc"), "nuclei": links("nuclei"), "metasploit": links("msf"), "exploit_db": links("edb"), "vulhub": links("vulhub")}
    pocs["total"] = sum(pocs.values())
    return {"loaded": bool(state.get("ready")), "kev": kev, "epss": epss, "pocs": pocs, "published": _day(entry.get("published"))}


# ── Suy luận giai đoạn ───────────────────────────────────────────────────────────

def _positive(value: Any) -> bool:
    """Số nguyên dương thật (bool không tính): bộ đếm từ nguồn ngoài."""
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def assess(local: Dict[str, Any], cve_services: Dict[str, Any], msrc: Dict[str, Any], circl: Dict[str, Any]) -> Dict[str, Any]:
    """`stage` và danh sách mã bằng chứng. Mỗi nguồn có thể là {} (lỗi hoặc không có): thiếu một nguồn chỉ làm mất bằng chứng của nó, không đổi nghĩa của các nguồn còn lại.

    zero_day_suspected: KEV được thêm trong vòng AT_DISCLOSURE_DAYS ngày kể từ lúc công bố, hoặc Microsoft ghi khai thác/đã công bố công khai ngay từ bản phát hành đầu tiên.
    n_day_exploited:    có bằng chứng bị khai thác (KEV, SSVC active, Microsoft ghi khai thác, honeypot) nhưng không có bằng chứng bị khai thác ngay khi công bố.
    n_day_poc:          có mã khai thác công khai (liên kết trong chỉ mục PoC, SSVC "poc" hoặc lời của nhà cung cấp) nhưng chưa thấy bằng chứng bị khai thác. Sighting PoC đơn lẻ
                        của CIRCL chỉ vào `evidence` chứ không nâng giai đoạn vì chưa được xác minh.
    no_signal:          các nguồn đã trả lời nhưng không có tín hiệu nào (không có nghĩa là an toàn).
    unknown:            không nguồn nào trả lời được."""
    evidence: List[str] = []
    kev = local.get("kev") if isinstance(local.get("kev"), dict) else None
    ssvc = cve_services.get("ssvc") if isinstance(cve_services.get("ssvc"), dict) else None
    adp_kev_added = _day(cve_services.get("kev_added"))
    kev_added = _day((kev or {}).get("date_added")) or adp_kev_added
    first_public = min([d for d in (_day(cve_services.get("published")), _day(cve_services.get("public")), _day(local.get("published"))) if d], default="")
    lag = _days_between(first_public, kev_added)
    exploited_evidence = False
    if kev or adp_kev_added:
        evidence.append("kev")
        exploited_evidence = True
        if lag is not None and lag <= AT_DISCLOSURE_DAYS:
            evidence.append("kev_at_disclosure")
    if kev and kev.get("ransomware") is True:
        evidence.append("ransomware")
    if ssvc and ssvc.get("exploitation") == "active":
        evidence.append("ssvc_active")
        exploited_evidence = True
    elif ssvc and ssvc.get("exploitation") == "poc":
        evidence.append("ssvc_poc")
    ms_exploited = msrc.get("exploited") == "yes"
    ms_disclosed = msrc.get("publicly_disclosed") == "yes"
    if ms_exploited:
        evidence.append("msrc_exploited")
        exploited_evidence = True
    if ms_disclosed:
        evidence.append("msrc_disclosed")
    if (ms_exploited or ms_disclosed) and msrc.get("released") and msrc.get("released") == msrc.get("revised"):
        evidence.append("msrc_at_release")  # cờ chưa từng bị sửa kể từ lần phát hành đầu: Microsoft đã ghi nhận ngay từ khi phát hành
    exploited = circl.get("exploited") if isinstance(circl.get("exploited"), dict) else {}
    if exploited.get("honeypot") is True:
        evidence.append("honeypot")
        exploited_evidence = True
    elif _positive(exploited.get("count")):
        evidence.append("chatter_exploited")  # chỉ là lời đồn trên mạng xã hội/kênh chat: không đủ để kết luận bị khai thác
    pocs = local.get("pocs") if isinstance(local.get("pocs"), dict) else {}
    poc_links = _positive(pocs.get("total"))
    vendor_note = _positive(cve_services.get("vendor_exploit_notes"))
    poc_sightings = _positive((circl.get("proof_of_concept") if isinstance(circl.get("proof_of_concept"), dict) else {}).get("count"))
    poc_public = poc_links or vendor_note or "ssvc_poc" in evidence  # sighting PoC chỉ là lời báo: có trong bằng chứng nhưng không nâng giai đoạn
    if poc_links:
        evidence.append("poc_public")
    if poc_sightings:
        evidence.append("poc_sighting")
    if vendor_note:
        evidence.append("vendor_exploit_note")
    if "kev_at_disclosure" in evidence or "msrc_at_release" in evidence:
        stage = "zero_day_suspected"
    elif exploited_evidence:
        stage = "n_day_exploited"
    elif poc_public:
        stage = "n_day_poc"
    elif not any((cve_services, msrc, circl)) and not (kev or poc_links or local.get("epss")):
        stage = "unknown"  # không nguồn từ xa nào trả lời (mỗi nguồn lỗi được thay bằng {}) và cũng không có gì cục bộ
    else:
        stage = "no_signal"
    return {"stage": stage, "evidence": evidence, "kev_lag_days": lag}


# ── Gộp ──────────────────────────────────────────────────────────────────────────

def _safe(fn, cve: str, label: str) -> Dict[str, Any]:
    try:
        result = fn(cve)
    except Exception as exc:  # một nguồn hỏng không được làm hỏng cả tờ tín hiệu
        return {"error": f"{label}: unexpected failure ({type(exc).__name__})"}
    return result if isinstance(result, dict) else {"error": f"{label}: unexpected response"}


def collect(cve_id: Any) -> Dict[str, Any]:
    """Tờ tín hiệu khai thác của một CVE: dữ liệu cục bộ cộng ba nguồn từ xa (gọi song song). Nguồn lỗi nằm trong `errors`, không làm hỏng cả kết quả.
    Trả {"error"} khi mã CVE sai dạng (route đổi thành 400)."""
    cve = normalize_cve_id(cve_id)
    if not cve:
        return {"error": "A valid CVE id such as CVE-2024-3400 is required."}
    local = local_signals(cve)
    jobs = {"cve_services": (query_cve_services, "CVE Services"), "msrc": (query_msrc_flags, "Microsoft MSRC"), "circl": (query_circl_sightings, "CIRCL Vulnerability-Lookup")}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        futures = {key: pool.submit(_safe, fn, cve, label) for key, (fn, label) in jobs.items()}
        remote = {key: future.result() for key, future in futures.items()}
    errors = {key: value["error"] for key, value in remote.items() if "error" in value}
    ok = {key: value for key, value in remote.items() if "error" not in value}
    verdict = assess(local, ok.get("cve_services", {}), ok.get("msrc", {}), ok.get("circl", {}))
    return {"cve": cve, **verdict, "local": local, "cve_services": ok.get("cve_services"), "msrc": ok.get("msrc"), "circl": ok.get("circl"), "errors": errors,
            "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
