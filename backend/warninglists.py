"""Warninglist cục bộ: cho biết một IOC có thuộc nhóm "đã biết" hay không.

Đây KHÔNG phải kết luận độc hại/lành tính. Mỗi kết quả khớp có một trong hai loại:

  benign  Bằng chứng IOC là nhiễu hoặc báo nhầm: địa chỉ không định tuyến, DNS công cộng nổi tiếng, tên miền
          rất phổ biến, hash hay báo nhầm. Banner verdict dùng để hạ mức đánh giá, không bao giờ vượt qua tín hiệu cứng.
  info    Ngữ cảnh trung tính: nút Tor, VPN, dải cloud/CDN, máy quét Internet, sinkhole, DNS động, rút gọn URL...
          Chỉ để hiển thị, không ảnh hưởng đánh giá.

Quy tắc chống gán lành tính nhầm (đã kiểm tra trên dữ liệu thật: top 10k của Tranco chứa github.io, blogspot.com,
duckdns.org, trycloudflare.com, pastebin.com...):
  * Danh sách độ phổ biến chỉ khớp CHÍNH XÁC (không khớp tên miền con), khác với ngữ nghĩa "hostname" của MISP.
  * Tên miền thuộc nền tảng hay bị lạm dụng (spec `abusable`) vừa hiện ngữ cảnh vừa vô hiệu hóa mọi kết quả
    "benign" dựa trên độ phổ biến của chính giá trị đó.
  * URL không bao giờ có kết quả "benign": một tên miền sạch vẫn có thể host URL độc hại.

Dữ liệu: phần dựng sẵn (IP không định tuyến, DNS công cộng nổi tiếng, tên miền dành riêng RFC 2606/6761) chạy
offline; phần còn lại tải từ MISP/misp-warninglists (CC0) về backend/data/warninglists, cache 7 ngày, ghi nguyên tử.
Biến môi trường: METIS_WARNINGLISTS_AUTOUPDATE=0 tắt tự tải khi khởi động; METIS_WARNINGLISTS_MAX_AGE_SECONDS;
METIS_WARNINGLISTS_BASE_URL (bản sao/mirror nội bộ).
"""

from __future__ import annotations

import bisect
import ipaddress
import json
import logging
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union
from urllib.parse import urlsplit

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]

logger = logging.getLogger("metis.warninglists")

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "warninglists")
MANIFEST_NAME = "manifest.json"
BASE_URL = "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/"
DEFAULT_MAX_AGE_SECONDS = 7 * 24 * 3600
MAX_LIST_BYTES = 16 * 1024 * 1024  # trần mỗi tệp tải về
MAX_LIST_ENTRIES = 300_000
MAX_VALUES_PER_CHECK = 200
MAX_VALUE_LENGTH = 2048
USER_AGENT = "Metis-Warninglists/1.0"

KIND_BENIGN = "benign"
KIND_INFO = "info"


# ── Danh mục các danh sách tải về (tên đúng như thư mục lists/<tên>/list.json của MISP) ─────────────────────────

def _spec(kind: str, applies: Iterable[str], match: str, label: str, text: str,
          abusable: bool = False, vetoed_by_abusable: bool = False) -> Dict[str, Any]:
    return {"kind": kind, "applies": frozenset(applies), "match": match, "label": label, "text": text,
            "abusable": abusable, "vetoed_by_abusable": vetoed_by_abusable}


_CLOUD_VENDORS = {
    "amazon-aws": "AWS", "microsoft-azure": "Azure", "google-gcp": "Google Cloud", "cloudflare": "Cloudflare",
    "digitalocean": "DigitalOcean", "linode": "Linode", "vultr": "Vultr", "ovh-cluster": "OVH",
    "oracle-oci": "Oracle Cloud", "alibaba-cloud": "Alibaba Cloud", "tencent-cloud": "Tencent Cloud",
    "ibm-cloud": "IBM Cloud", "huawei-cloud": "Huawei Cloud", "scaleway": "Scaleway", "leaseweb": "Leaseweb",
    "akamai": "Akamai", "fastly": "Fastly", "rackspace": "Rackspace", "bunny-net": "bunny.net", "cdn77": "CDN77",
    "imperva": "Imperva", "sucuri": "Sucuri", "zscaler": "Zscaler", "telegram-ips": "Telegram",
}

_SCANNER_VENDORS = {
    "shodan-scanning": "Shodan", "censys-scanning": "Censys", "shadowserver": "Shadowserver",
    "rapid7-scanning": "Rapid7", "binaryedge-scanning": "BinaryEdge", "onyphe-scanner": "ONYPHE",
    "leakix-scanning": "LeakIX", "criminalip-scanning": "Criminal IP", "netlas-scanning": "Netlas",
    "zoomeye-scanning": "ZoomEye", "driftnet": "Driftnet", "fofa-scanning": "FOFA", "quake-scanning": "Quake",
    "stretchoid-scanning": "Stretchoid", "internetmeasurementresearch-scanning": "Internet Measurement Research",
    "alphastrike-scanning": "Alphastrike",
}


def _build_catalog() -> Dict[str, Dict[str, Any]]:
    catalog: Dict[str, Dict[str, Any]] = {}
    # benign
    catalog["tranco10k"] = _spec(
        KIND_BENIGN, {"domain"}, "exact", "Tranco top 10k",
        "Tên miền nằm trong 10.000 trang phổ biến nhất (Tranco). Phổ biến không có nghĩa là an toàn.",
        vetoed_by_abusable=True)
    for name, label, text in (
        ("ti-falsepositives", "Hash hay báo nhầm", "Hash thường lọt vào danh sách IOC nhưng là báo nhầm (MISP ti-falsepositives)."),
        ("common-ioc-false-positive", "Hash hay báo nhầm", "Hash thường gây báo nhầm (MISP common-ioc-false-positive)."),
        ("empty-hashes", "Hash tệp rỗng", "Hash của tệp hoặc chuỗi rỗng."),
        ("eicar.com", "Tệp thử EICAR", "Hash của tệp thử chống virus EICAR (vô hại)."),
    ):
        catalog[name] = _spec(KIND_BENIGN, {"hash"}, "exact", label, text)
    # info: IP. Thứ tự là thứ tự hiển thị: danh mục cụ thể (Tor, sinkhole, máy quét, VPN) trước dải cloud/CDN chung.
    catalog["tor-exit-nodes"] = _spec(KIND_INFO, {"ip"}, "cidr", "Tor exit node", "IP là nút thoát của mạng Tor.")
    catalog["sinkholes"] = _spec(
        KIND_INFO, {"ip"}, "cidr", "Sinkhole",
        "IP thuộc sinkhole đã biết: lưu lượng tới đây thường là máy bị nhiễm, không phải máy chủ của kẻ tấn công.")
    for name, vendor in _SCANNER_VENDORS.items():
        catalog[name] = _spec(KIND_INFO, {"ip"}, "cidr", f"Máy quét: {vendor}",
                              f"IP thuộc dải máy quét Internet của {vendor}; lưu lượng quét thường không nhắm riêng vào bạn.")
    for name in ("vpn-ipv4", "vpn-ipv6"):
        catalog[name] = _spec(KIND_INFO, {"ip"}, "cidr", "VPN", "IP thuộc dải của nhà cung cấp VPN phổ biến.")
    for name, vendor in _CLOUD_VENDORS.items():
        catalog[name] = _spec(KIND_INFO, {"ip"}, "cidr", vendor,
                              f"IP thuộc dải {vendor}: hạ tầng công cộng, cả dịch vụ hợp pháp lẫn mã độc đều dùng.")
    # info: tên miền (nền tảng hay bị lạm dụng: vô hiệu hóa "benign" dựa trên độ phổ biến)
    catalog["dynamic-dns"] = _spec(KIND_INFO, {"domain"}, "suffix", "DNS động",
                                   "Tên miền thuộc dịch vụ DNS động, hay bị dùng để dựng máy chủ điều khiển.", abusable=True)
    catalog["url-shortener"] = _spec(KIND_INFO, {"domain"}, "suffix", "Rút gọn URL",
                                     "Dịch vụ rút gọn URL: đích thật nằm ở nơi khác.", abusable=True)
    catalog["public-ipfs-gateways"] = _spec(KIND_INFO, {"domain"}, "suffix", "Cổng IPFS công cộng",
                                            "Cổng IPFS công cộng, hay bị dùng để host trang lừa đảo.", abusable=True)
    catalog["lots-project"] = _spec(
        KIND_INFO, {"domain"}, "suffix", "Nền tảng hay bị lạm dụng",
        "Trang web đáng tin nhưng hay bị lạm dụng để lưu trữ hoặc điều khiển mã độc (LOTS Project).", abusable=True)
    return catalog


CATALOG: Dict[str, Dict[str, Any]] = _build_catalog()
_UPSTREAM_TYPES = {"cidr": {"cidr"}, "exact": {"string", "hostname"}, "suffix": {"hostname", "string"}}


# ── Phần dựng sẵn, không cần mạng ─────────────────────────────────────────────────────────────────────────────

def _range(cidr: str) -> Tuple[int, int, int]:
    net = ipaddress.ip_network(cidr)
    return net.version, int(net.network_address), int(net.broadcast_address)


_RESERVED_NETS: Tuple[Tuple[int, int, int, str], ...] = tuple(
    (*_range(cidr), label) for cidr, label in (
        ("0.0.0.0/8", "mạng hiện tại (RFC 1122)"),
        ("10.0.0.0/8", "địa chỉ riêng (RFC 1918)"),
        ("100.64.0.0/10", "dải chia sẻ CGNAT (RFC 6598)"),
        ("127.0.0.0/8", "loopback (RFC 1122)"),
        ("169.254.0.0/16", "link-local (RFC 3927)"),
        ("172.16.0.0/12", "địa chỉ riêng (RFC 1918)"),
        ("192.0.0.0/24", "gán cho giao thức IETF (RFC 6890)"),
        ("192.0.2.0/24", "dải tài liệu TEST-NET-1 (RFC 5737)"),
        ("192.168.0.0/16", "địa chỉ riêng (RFC 1918)"),
        ("198.18.0.0/15", "dải đo kiểm hiệu năng (RFC 2544)"),
        ("198.51.100.0/24", "dải tài liệu TEST-NET-2 (RFC 5737)"),
        ("203.0.113.0/24", "dải tài liệu TEST-NET-3 (RFC 5737)"),
        ("224.0.0.0/4", "multicast (RFC 5771)"),
        ("240.0.0.0/4", "dải dành riêng (RFC 1112)"),
        ("::/128", "địa chỉ không xác định"),
        ("::1/128", "loopback"),
        ("100::/64", "dải discard (RFC 6666)"),
        ("2001:db8::/32", "dải tài liệu (RFC 3849)"),
        ("fc00::/7", "địa chỉ riêng ULA (RFC 4193)"),
        ("fe80::/10", "link-local"),
        ("ff00::/8", "multicast"),
    )
)

# Chỉ các bộ phân giải công cộng nổi tiếng nhất; danh sách MISP public-dns có hàng chục nghìn router/ISP nên không dùng làm "benign".
def _build_public_dns() -> Dict[str, str]:
    table: Dict[str, str] = {}
    for provider, addrs in (
        ("Google Public DNS", ("8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844")),
        ("Cloudflare DNS", ("1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001")),
        ("Quad9", ("9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9")),
        ("OpenDNS", ("208.67.222.222", "208.67.220.220")),
        ("AdGuard DNS", ("94.140.14.14", "94.140.15.15")),
    ):
        for addr in addrs:
            table[ipaddress.ip_address(addr).compressed] = provider
    return table


_PUBLIC_DNS: Dict[str, str] = _build_public_dns()

_RESERVED_DOMAIN_SUFFIXES = ("localhost", "local", "test", "example", "invalid", "internal", "home.arpa",
                             "example.com", "example.net", "example.org")


def _builtin_ip_matches(ip: IPAddress) -> List[Dict[str, Any]]:
    n = int(ip)
    for version, start, end, label in _RESERVED_NETS:
        if version == ip.version and start <= n <= end:
            return [{"list": "builtin:reserved-ip", "kind": KIND_BENIGN, "label": "Địa chỉ không định tuyến",
                     "text": f"{label[0].upper()}{label[1:]}: không phải IP công khai nên thường là nhiễu khi trích xuất IOC.",
                     "source": "builtin"}]
    provider = _PUBLIC_DNS.get(ip.compressed)
    if provider:
        return [{"list": "builtin:public-dns", "kind": KIND_BENIGN, "label": "DNS công cộng nổi tiếng",
                 "text": f"{provider}: bộ phân giải công cộng phổ biến, thường chỉ là nhiễu khi xuất hiện trong IOC.",
                 "source": "builtin"}]
    return []


def _builtin_domain_matches(host: str) -> List[Dict[str, Any]]:
    for suffix in _RESERVED_DOMAIN_SUFFIXES:
        if host == suffix or host.endswith("." + suffix):
            return [{"list": "builtin:reserved-domain", "kind": KIND_BENIGN, "label": "Tên miền dành riêng",
                     "text": f"Tên miền dành riêng (RFC 2606/6761, .{suffix}): không phân giải công khai nên là nhiễu khi trích xuất IOC.",
                     "source": "builtin"}]
    return []


# ── Phân loại giá trị đầu vào ─────────────────────────────────────────────────────────────────────────────────

_HASH_LENGTHS = {32, 40, 56, 64, 96, 128}
_HEX_RE = re.compile(r"^[0-9a-f]+$")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")


def _clean_host(host: str) -> str:
    return host.strip().strip(".").lower()


def classify(raw: Any) -> Dict[str, Any]:
    """{'type': ip|domain|hash|url|unknown, 'value': giá trị đã chuẩn hóa, 'host', 'ip'}."""
    out: Dict[str, Any] = {"type": "unknown", "value": "", "host": None, "ip": None}
    if not isinstance(raw, str):
        return out
    text = raw.strip()
    if not text or len(text) > MAX_VALUE_LENGTH:
        return out
    out["value"] = text
    if "://" in text:
        try:
            host = urlsplit(text).hostname or ""
        except ValueError:
            return out
        host = _clean_host(host)
        if not host:
            return out
        out["type"], out["host"] = "url", host
        try:
            address = ipaddress.ip_address(host)
            out["ip"] = getattr(address, "ipv4_mapped", None) or address
        except ValueError:
            pass
        return out
    candidate = text[1:-1] if text.startswith("[") and text.endswith("]") else text
    try:
        address = ipaddress.ip_address(candidate)
        out["type"], out["ip"], out["value"] = "ip", getattr(address, "ipv4_mapped", None) or address, candidate
        return out
    except ValueError:
        pass
    lowered = text.lower()
    if len(lowered) in _HASH_LENGTHS and _HEX_RE.match(lowered):
        out["type"], out["value"] = "hash", lowered
        return out
    host = _clean_host(lowered)
    if _DOMAIN_RE.match(host) or host in _RESERVED_DOMAIN_SUFFIXES:
        out["type"], out["value"], out["host"] = "domain", host, host
    return out


# ── Chỉ mục khớp ──────────────────────────────────────────────────────────────────────────────────────────────

def _merge(ranges: List[Tuple[int, int]]) -> Tuple[List[int], List[int]]:
    ranges.sort()
    starts: List[int] = []
    ends: List[int] = []
    for start, end in ranges:
        if ends and start <= ends[-1] + 1:
            if end > ends[-1]:
                ends[-1] = end
        else:
            starts.append(start)
            ends.append(end)
    return starts, ends


class _CidrIndex:
    """Các dải CIDR đã gộp theo từng họ địa chỉ; tra cứu O(log n) bằng bisect."""

    __slots__ = ("v4s", "v4e", "v6s", "v6e")

    def __init__(self, entries: Iterable[Any]):
        v4: List[Tuple[int, int]] = []
        v6: List[Tuple[int, int]] = []
        for raw in entries:
            try:
                net = ipaddress.ip_network(str(raw).strip(), strict=False)
            except ValueError:
                continue
            (v4 if net.version == 4 else v6).append((int(net.network_address), int(net.broadcast_address)))
        self.v4s, self.v4e = _merge(v4)
        self.v6s, self.v6e = _merge(v6)

    def contains(self, ip: IPAddress) -> bool:
        starts, ends = (self.v4s, self.v4e) if ip.version == 4 else (self.v6s, self.v6e)
        n = int(ip)
        i = bisect.bisect_right(starts, n) - 1
        return i >= 0 and n <= ends[i]


class _NameIndex:
    """Tập tên miền/chuỗi. suffix=True: khớp chính nó và mọi tên miền con (mục có dấu chấm đầu cũng vậy)."""

    __slots__ = ("items", "suffix")

    def __init__(self, entries: Iterable[Any], suffix: bool):
        self.suffix = suffix
        self.items = frozenset(
            (str(e).strip().lower().strip(".") if suffix else str(e).strip().lower()) for e in entries if str(e).strip())

    def contains(self, value: str) -> bool:
        if not self.suffix:
            return value in self.items
        labels = value.split(".")
        return any(".".join(labels[i:]) in self.items for i in range(len(labels)))


class _Loaded:
    __slots__ = ("name", "spec", "version", "entries", "index")

    def __init__(self, name: str, spec: Dict[str, Any], version: Any, entries: int, index: Any):
        self.name, self.spec, self.version, self.entries, self.index = name, spec, version, entries, index


# ── Trạng thái ────────────────────────────────────────────────────────────────────────────────────────────────

_state_lock = threading.RLock()
_loaded: Optional[Dict[str, _Loaded]] = None
_refresh_lock = threading.Lock()
_progress: Dict[str, Any] = {"running": False, "total": 0, "done": 0, "started_at": None, "finished_at": None, "summary": None}


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def _list_path(name: str) -> str:
    if name not in CATALOG:  # tên chỉ đến từ danh mục: không có đường dẫn tùy ý
        raise KeyError(name)
    return os.path.join(DATA_DIR, f"{name}.json")


def _build_index(spec: Dict[str, Any], entries: List[Any]) -> Any:
    if spec["match"] == "cidr":
        return _CidrIndex(entries)
    return _NameIndex(entries, suffix=spec["match"] == "suffix")


def _load_one(name: str) -> Optional[_Loaded]:
    path = _list_path(name)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        entries = data["list"]
        if not isinstance(entries, list):
            raise ValueError("list không phải mảng")
        spec = CATALOG[name]
        return _Loaded(name, spec, data.get("version"), len(entries), _build_index(spec, entries))
    except FileNotFoundError:
        return None
    except Exception as exc:  # tệp hỏng không được làm hỏng cả bộ
        logger.warning("warninglist %s không đọc được: %s", name, exc)
        return None


def _load_from_disk() -> Dict[str, _Loaded]:
    global _loaded
    started = time.monotonic()
    fresh: Dict[str, _Loaded] = {}
    for name in CATALOG:
        item = _load_one(name)
        if item is not None:
            fresh[name] = item
    with _state_lock:
        _loaded = fresh
    logger.info("warninglists: nạp %d/%d danh sách trong %.2fs", len(fresh), len(CATALOG), time.monotonic() - started)
    return fresh


def ensure_loaded() -> Dict[str, _Loaded]:
    current = _loaded
    if current is None:
        with _state_lock:
            if _loaded is None:
                return _load_from_disk()
            return _loaded
    return current


def reset_for_tests() -> None:
    global _loaded
    with _state_lock:
        _loaded = None
        _progress.update({"running": False, "total": 0, "done": 0, "started_at": None, "finished_at": None, "summary": None})


# ── Tải về ────────────────────────────────────────────────────────────────────────────────────────────────────

class DownloadError(Exception):
    pass


def _base_url() -> str:
    raw = (os.environ.get("METIS_WARNINGLISTS_BASE_URL") or "").strip() or BASE_URL
    return raw if raw.endswith("/") else raw + "/"


def _max_age_seconds() -> int:
    raw = (os.environ.get("METIS_WARNINGLISTS_MAX_AGE_SECONDS") or "").strip()
    if raw:
        try:
            return max(0, int(raw))
        except ValueError:
            pass
    return DEFAULT_MAX_AGE_SECONDS


def autoupdate_enabled() -> bool:
    return (os.environ.get("METIS_WARNINGLISTS_AUTOUPDATE") or "1").strip().lower() not in {"0", "false", "no", "off"}


def _is_fresh(path: str) -> bool:
    try:
        return os.path.getsize(path) > 0 and (time.time() - os.path.getmtime(path)) < _max_age_seconds()
    except OSError:
        return False


def _http_get(url: str) -> bytes:
    import requests
    resp = requests.get(url, timeout=(5, 30), stream=True, headers={"User-Agent": USER_AGENT})
    try:
        if resp.status_code != 200:
            raise DownloadError(f"HTTP {resp.status_code}")
        chunks: List[bytes] = []
        size = 0
        for chunk in resp.iter_content(65536):
            size += len(chunk)
            if size > MAX_LIST_BYTES:
                raise DownloadError("tệp quá lớn")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        resp.close()


def _validate_and_slim(name: str, payload: bytes) -> Dict[str, Any]:
    """Kiểm tra định dạng rồi rút gọn còn name/version/type/list. Từ chối thay vì đoán khi upstream đổi kiểu."""
    try:
        data = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise DownloadError(f"JSON không hợp lệ: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("list"), list):
        raise DownloadError("thiếu mảng list")
    upstream_type = data.get("type")
    wanted = _UPSTREAM_TYPES[CATALOG[name]["match"]]
    if upstream_type not in wanted:
        raise DownloadError(f"kiểu danh sách {upstream_type!r} không khớp kỳ vọng {sorted(wanted)}")
    entries = [e for e in data["list"] if isinstance(e, str) and e.strip()]
    if not entries:
        raise DownloadError("danh sách rỗng")
    if len(entries) > MAX_LIST_ENTRIES:
        raise DownloadError(f"quá nhiều mục ({len(entries)})")
    return {"name": str(data.get("name") or name)[:200], "version": data.get("version"), "type": upstream_type, "list": entries}


def _atomic_write(path: str, text: str) -> None:
    # Tên tạm riêng cho từng tiến trình/luồng: nhiều worker uvicorn cùng tải lúc khởi động không dẫm lên nhau.
    tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def _download_one(name: str, force: bool) -> Dict[str, Any]:
    path = _list_path(name)
    if not force and _is_fresh(path):
        return {"name": name, "status": "cached"}
    try:
        slim = _validate_and_slim(name, _http_get(f"{_base_url()}{name}/list.json"))
        _atomic_write(path, json.dumps(slim, ensure_ascii=False, separators=(",", ":")))
        return {"name": name, "status": "downloaded", "entries": len(slim["list"]), "version": slim.get("version")}
    except Exception as exc:  # giữ bản cũ nếu có; không bao giờ làm hỏng cả đợt
        logger.warning("warninglist %s: tải thất bại: %s", name, exc)
        return {"name": name, "status": "failed", "error": str(exc)[:200]}


def _read_manifest() -> Dict[str, Any]:
    try:
        with open(os.path.join(DATA_DIR, MANIFEST_NAME), "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def refresh(force: bool = False, max_workers: int = 5) -> Dict[str, Any]:
    """Tải các danh sách chưa có hoặc đã cũ. Trả về tóm tắt; nếu đang có đợt khác chạy thì trả {'running': True}."""
    if not _refresh_lock.acquire(blocking=False):
        return {"running": True, "started": False}
    started = time.monotonic()
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        names = list(CATALOG)
        _progress.update({"running": True, "total": len(names), "done": 0, "started_at": _now_iso(), "finished_at": None, "summary": None})
        results: List[Dict[str, Any]] = []
        with ThreadPoolExecutor(max_workers=max(1, int(max_workers)), thread_name_prefix="metis-warninglists") as pool:
            futures = {pool.submit(_download_one, name, force): name for name in names}
            for future in as_completed(futures):
                try:
                    results.append(future.result())
                except Exception as exc:
                    results.append({"name": futures[future], "status": "failed", "error": str(exc)[:200]})
                _progress["done"] = len(results)
        counts = {"downloaded": 0, "cached": 0, "failed": 0}
        for item in results:
            counts[item["status"]] += 1
        previous = _read_manifest().get("lists", {})
        lists: Dict[str, Any] = {}
        for item in results:
            entry = {k: v for k, v in item.items() if k != "name"}
            if item["status"] == "downloaded":
                entry["fetched_at"] = _now_iso()
            else:
                old = previous.get(item["name"], {})
                if old.get("fetched_at"):
                    entry["fetched_at"] = old["fetched_at"]
            lists[item["name"]] = entry
        _atomic_write(os.path.join(DATA_DIR, MANIFEST_NAME), json.dumps({"updated_at": _now_iso(), "lists": lists}, indent=1))
        _load_from_disk()
        summary = {"started": True, "running": False, **counts, "duration_s": round(time.monotonic() - started, 2)}
        _progress.update({"running": False, "finished_at": _now_iso(), "summary": summary})
        logger.info("warninglists: refresh xong (downloaded=%d cached=%d failed=%d) trong %.2fs",
                    counts["downloaded"], counts["cached"], counts["failed"], summary["duration_s"])
        return summary
    except Exception:
        _progress.update({"running": False, "finished_at": _now_iso()})
        raise
    finally:
        _refresh_lock.release()


def is_refreshing() -> bool:
    return bool(_progress.get("running"))


# ── Kiểm tra giá trị ──────────────────────────────────────────────────────────────────────────────────────────

def _public(match: Dict[str, Any]) -> Dict[str, Any]:
    return {k: match[k] for k in ("list", "kind", "label", "text", "source")}


def _list_matches(info: Dict[str, Any], loaded: Dict[str, _Loaded], allow_benign: bool) -> List[Dict[str, Any]]:
    found: List[Dict[str, Any]] = []
    ip, host, kind = info["ip"], info["host"], info["type"]
    for name, item in loaded.items():
        spec = item.spec
        if spec["kind"] == KIND_BENIGN and not allow_benign:
            continue
        try:
            if "ip" in spec["applies"] and ip is not None and kind in ("ip", "url"):
                hit = item.index.contains(ip)
            elif "domain" in spec["applies"] and host and ip is None and kind in ("domain", "url"):
                hit = item.index.contains(host)
                if not hit and spec["match"] == "exact" and host.startswith("www."):
                    hit = item.index.contains(host[4:])
            elif "hash" in spec["applies"] and kind == "hash":
                hit = item.index.contains(info["value"])
            else:
                continue
        except Exception:  # một chỉ mục lỗi không được làm hỏng kết quả của các danh sách khác
            continue
        if hit:
            found.append({"list": name, "kind": spec["kind"], "label": spec["label"], "text": spec["text"],
                          "source": "misp", "abusable": spec["abusable"], "vetoed_by_abusable": spec["vetoed_by_abusable"]})
    return found


def check_one(raw: Any, loaded: Optional[Dict[str, _Loaded]] = None) -> Dict[str, Any]:
    loaded = ensure_loaded() if loaded is None else loaded
    info = classify(raw)
    kind = info["type"]
    result: Dict[str, Any] = {"type": kind, "matches": [], "suppressed": []}
    if kind == "unknown":
        return result
    allow_benign = kind != "url"  # một tên miền sạch vẫn có thể host URL độc hại
    matches: List[Dict[str, Any]] = []
    if kind == "ip":
        matches += _builtin_ip_matches(info["ip"])
    elif kind == "domain":
        matches += _builtin_domain_matches(info["host"])
    if not any(m["list"] == "builtin:reserved-ip" for m in matches):  # IP không định tuyến: tra dải cloud/VPN vô nghĩa
        matches += _list_matches(info, loaded, allow_benign)
    if any(m.get("abusable") for m in matches):
        kept = []
        for m in matches:
            if m["kind"] == KIND_BENIGN and m.get("vetoed_by_abusable"):
                result["suppressed"].append(m["list"])
            else:
                kept.append(m)
        matches = kept
    matches.sort(key=lambda m: 0 if m["kind"] == KIND_BENIGN else 1)
    result["matches"] = [_public(m) for m in matches]
    return result


def check(values: Iterable[Any]) -> Dict[str, Dict[str, Any]]:
    loaded = ensure_loaded()
    out: Dict[str, Dict[str, Any]] = {}
    for raw in values:
        if isinstance(raw, str) and raw not in out:
            out[raw] = check_one(raw, loaded)
    return out


def status() -> Dict[str, Any]:
    loaded = ensure_loaded()
    manifest = _read_manifest().get("lists", {})
    lists = []
    for name, spec in CATALOG.items():
        item = loaded.get(name)
        entry = manifest.get(name, {}) if isinstance(manifest.get(name), dict) else {}
        path = os.path.join(DATA_DIR, f"{name}.json")
        fetched_at = entry.get("fetched_at")
        if not fetched_at and item is not None:
            try:
                fetched_at = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(os.path.getmtime(path)))
            except OSError:
                pass
        lists.append({
            "name": name, "kind": spec["kind"], "label": spec["label"], "applies": sorted(spec["applies"]),
            "loaded": item is not None, "entries": item.entries if item else 0,
            "version": item.version if item else None, "fetched_at": fetched_at,
            "error": entry.get("error") if entry.get("status") == "failed" else None,
        })
    return {
        "builtin": ["reserved-ip", "public-dns", "reserved-domain"],
        "loaded": sum(1 for row in lists if row["loaded"]),
        "total": len(CATALOG),
        "lists": lists,
        "autoupdate": autoupdate_enabled(),
        "max_age_seconds": _max_age_seconds(),
        "refresh": dict(_progress),
    }
