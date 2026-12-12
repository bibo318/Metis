"""Warninglist cục bộ: phân loại, phần dựng sẵn, chỉ mục khớp, bộ tải và quy tắc chống gán lành tính nhầm."""
import ipaddress
import json
import os
import random
import re
import threading
import time
import types

import pytest

import warninglists as w


# ── Tiện ích ────────────────────────────────────────────────────────────────────────────────────────────────

def loaded_from(entries_by_name):
    """Dựng trạng thái đã nạp từ danh sách mẫu, theo đúng thứ tự của CATALOG (thứ tự này quyết định thứ tự hiển thị)."""
    return {
        name: w._Loaded(name, w.CATALOG[name], "v1", len(entries), w._build_index(w.CATALOG[name], entries))
        for name, entries in ((n, entries_by_name[n]) for n in w.CATALOG if n in entries_by_name)
    }


def upstream(type_, entries, version=20260101):
    return {"name": "mẫu", "version": version, "type": type_, "description": "bỏ đi", "matching_attributes": ["ip-src"], "list": entries}


def default_payload(name):
    match = w.CATALOG[name]["match"]
    if match == "cidr":
        return upstream("cidr", ["7.7.7.0/24"])
    return upstream("hostname" if match == "suffix" else "string", [f"{name}.sample.test"])


def serve(payloads=None):
    """Thay _http_get: trả payload mặc định cho mọi danh sách, ghi lại tên đã được gọi."""
    payloads = payloads or {}
    calls = []

    def fake_get(url):
        name = url.rsplit("/", 2)[-2]
        calls.append(name)
        item = payloads.get(name, default_payload(name))
        if isinstance(item, Exception):
            raise item
        return item if isinstance(item, bytes) else json.dumps(item).encode("utf-8")

    return fake_get, calls


@pytest.fixture
def wl_dir(tmp_path, monkeypatch):
    """Thư mục dữ liệu tạm + môi trường sạch: không đọc/ghi backend/data, không phụ thuộc biến môi trường của máy."""
    target = tmp_path / "warninglists"
    monkeypatch.setattr(w, "DATA_DIR", str(target))
    for name in ("METIS_WARNINGLISTS_AUTOUPDATE", "METIS_WARNINGLISTS_BASE_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("METIS_WARNINGLISTS_MAX_AGE_SECONDS", "3600")
    w.reset_for_tests()
    yield target
    w.reset_for_tests()


def lists_of(result):
    return [m["list"] for m in result["matches"]]


# ── Phân loại ───────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("raw,kind,value", [
    ("8.8.8.8", "ip", "8.8.8.8"),
    ("  8.8.8.8 ", "ip", "8.8.8.8"),
    ("2001:4860:4860::8888", "ip", "2001:4860:4860::8888"),
    ("[2001:db8::1]", "ip", "2001:db8::1"),
    ("Example.COM", "domain", "example.com"),
    ("example.com.", "domain", "example.com"),
    ("xn--bcher-kva.example", "domain", "xn--bcher-kva.example"),
    ("_dmarc.example.com", "domain", "_dmarc.example.com"),
    ("localhost", "domain", "localhost"),
    ("D41D8CD98F00B204E9800998ECF8427E", "hash", "d41d8cd98f00b204e9800998ecf8427e"),
    ("a" * 40, "hash", "a" * 40),
    ("a" * 64, "hash", "a" * 64),
    ("a" * 128, "hash", "a" * 128),
    ("https://Evil.Example.com:8443/a?b=c", "url", "https://Evil.Example.com:8443/a?b=c"),
    ("http://203.0.113.9/x", "url", "http://203.0.113.9/x"),
])
def test_classify_known_types(raw, kind, value):
    info = w.classify(raw)
    assert (info["type"], info["value"]) == (kind, value)


@pytest.mark.parametrize("raw", [
    "", "   ", "emotet", "1.2.3.4:80", "a" * 31, "a" * 33, "g" * 32, "not a domain.com", "http://", "http:///path",
    None, 5, ["8.8.8.8"], "x" * 3000, "com", "a..b.com",
])
def test_classify_rejects_everything_else(raw):
    assert w.classify(raw)["type"] == "unknown"


def test_classify_caps_the_length_of_values():
    prefix = "http://evil.test/"
    at_limit = prefix + "a" * (w.MAX_VALUE_LENGTH - len(prefix))
    assert len(at_limit) == w.MAX_VALUE_LENGTH and w.classify(at_limit)["type"] == "url"
    assert w.classify(at_limit + "a")["type"] == "unknown"


def test_classify_url_exposes_host_and_ip():
    domain_url = w.classify("https://Evil.Example.com:8443/a")
    assert domain_url["host"] == "evil.example.com" and domain_url["ip"] is None
    ip_url = w.classify("http://[2001:db8::5]:80/x")
    assert ip_url["host"] == "2001:db8::5" and ip_url["ip"] == ipaddress.ip_address("2001:db8::5")


def test_classify_maps_ipv4_mapped_ipv6_to_ipv4():
    assert w.classify("::ffff:10.0.0.1")["ip"] == ipaddress.ip_address("10.0.0.1")
    assert w.classify("http://[::ffff:8.8.8.8]/")["ip"] == ipaddress.ip_address("8.8.8.8")


# ── Phần dựng sẵn ───────────────────────────────────────────────────────────────────────────────────────────

RESERVED_EDGES = [
    # (địa chỉ ngay trong dải, địa chỉ ngay ngoài dải)
    ("10.255.255.255", "11.0.0.0"), ("10.0.0.0", "9.255.255.255"),
    ("172.16.0.0", "172.15.255.255"), ("172.31.255.255", "172.32.0.0"),
    ("192.168.0.0", "192.167.255.255"), ("192.168.255.255", "192.169.0.0"),
    ("100.64.0.0", "100.63.255.255"), ("100.127.255.255", "100.128.0.0"),
    ("127.0.0.1", "126.255.255.255"), ("169.254.1.1", "169.253.255.255"),
    ("192.0.2.1", "192.0.3.0"), ("198.51.100.7", "198.51.101.0"), ("203.0.113.9", "203.0.114.0"),
    ("198.18.0.1", "198.20.0.0"), ("224.0.0.1", "223.255.255.255"), ("239.255.255.255", None), ("240.0.0.1", None),
    ("0.0.0.0", "1.0.0.0"), ("255.255.255.255", None),
    ("::1", "::2"), ("fc00::1", "fb00::1"), ("fdff::1", "fe00::1"), ("fe80::1", "fec0::1"),
    ("2001:db8::1", "2001:db9::1"), ("ff02::1", "fe7f::1"), ("::", "::3"),
]


@pytest.mark.parametrize("inside,outside", RESERVED_EDGES)
def test_reserved_ranges_have_exact_boundaries(inside, outside):
    assert lists_of(w.check_one(inside, {})) == ["builtin:reserved-ip"], inside
    if outside:
        assert "builtin:reserved-ip" not in lists_of(w.check_one(outside, {})), outside


def test_reserved_ip_result_shape():
    result = w.check_one("192.168.1.10", {})
    assert result["type"] == "ip" and result["suppressed"] == []
    match = result["matches"][0]
    assert match["kind"] == "benign" and match["source"] == "builtin" and match["label"] == "Địa chỉ không định tuyến"
    assert "RFC 1918" in match["text"] and "địa chỉ địa chỉ" not in match["text"].lower()
    assert set(match) == {"list", "kind", "label", "text", "source"}, "không lộ cờ nội bộ"


def test_ipv4_mapped_ipv6_follows_the_ipv4_rules():
    assert lists_of(w.check_one("::ffff:192.168.1.1", {})) == ["builtin:reserved-ip"]
    assert lists_of(w.check_one("::ffff:8.8.8.8", {})) == ["builtin:public-dns"]
    assert lists_of(w.check_one("::ffff:5.5.5.5", {})) == []


@pytest.mark.parametrize("ip,provider", [
    ("8.8.8.8", "Google Public DNS"), ("8.8.4.4", "Google Public DNS"), ("2001:4860:4860::8888", "Google Public DNS"),
    ("1.1.1.1", "Cloudflare DNS"), ("1.0.0.1", "Cloudflare DNS"), ("2606:4700:4700::1111", "Cloudflare DNS"),
    ("9.9.9.9", "Quad9"), ("208.67.222.222", "OpenDNS"), ("94.140.14.14", "AdGuard DNS"),
])
def test_well_known_public_resolvers_are_benign(ip, provider):
    match = w.check_one(ip, {})["matches"][0]
    assert (match["list"], match["kind"]) == ("builtin:public-dns", "benign") and provider in match["text"]


def test_other_public_ips_have_no_builtin_match():
    for ip in ("5.5.5.5", "8.8.8.9", "1.1.1.2", "2a00:1450::1"):
        assert w.check_one(ip, {})["matches"] == [], ip


@pytest.mark.parametrize("host", [
    "localhost", "foo.localhost", "printer.local", "evil.test", "a.b.example", "bad.invalid", "host.internal", "router.home.arpa",
    "example.com", "www.example.com", "a.b.example.net", "EXAMPLE.ORG",
])
def test_reserved_domains_are_benign(host):
    assert lists_of(w.check_one(host, {})) == ["builtin:reserved-domain"], host


@pytest.mark.parametrize("host", ["notexample.com", "example.com.evil.io", "localhost.evil.com", "mytest.com", "local.io", "examples.org"])
def test_reserved_domain_suffix_needs_a_label_boundary(host):
    assert lists_of(w.check_one(host, {})) == [], host


# ── Chỉ mục CIDR ────────────────────────────────────────────────────────────────────────────────────────────

def test_cidr_index_matches_ipaddress_on_random_data():
    rng = random.Random(20261212)
    nets = []
    for _ in range(400):
        if rng.random() < 0.7:
            base = ipaddress.IPv4Address(rng.getrandbits(32))
            nets.append(ipaddress.ip_network(f"{base}/{rng.randint(8, 32)}", strict=False))
        else:
            base = ipaddress.IPv6Address(rng.getrandbits(128))
            nets.append(ipaddress.ip_network(f"{base}/{rng.randint(16, 128)}", strict=False))
    index = w._CidrIndex([str(n) for n in nets])
    probes = []
    for net in rng.sample(nets, 120):  # điểm đầu, cuối và ngay ngoài từng dải
        first, last = int(net.network_address), int(net.broadcast_address)
        cls = type(net.network_address)
        top = (1 << net.max_prefixlen) - 1
        probes += [cls(first), cls(last), cls(min(top, last + 1)), cls(max(0, first - 1))]
    probes += [ipaddress.IPv4Address(rng.getrandbits(32)) for _ in range(200)]
    probes += [ipaddress.IPv6Address(rng.getrandbits(128)) for _ in range(200)]
    for ip in probes:
        assert index.contains(ip) == any(ip in n for n in nets if n.version == ip.version), ip


def test_cidr_index_merges_overlapping_and_adjacent_ranges():
    index = w._CidrIndex(["10.0.0.0/24", "10.0.1.0/24", "10.0.0.128/25", "10.0.3.0/24", "10.0.3.5"])
    assert (index.v4s, index.v4e) == ([int(ipaddress.ip_address("10.0.0.0")), int(ipaddress.ip_address("10.0.3.0"))],
                                     [int(ipaddress.ip_address("10.0.1.255")), int(ipaddress.ip_address("10.0.3.255"))])
    assert index.contains(ipaddress.ip_address("10.0.1.200")) and not index.contains(ipaddress.ip_address("10.0.2.1"))


def test_cidr_index_accepts_single_hosts_and_skips_garbage():
    index = w._CidrIndex(["198.51.100.7", "2001:db8::9", "không phải ip", "", None, "300.1.1.1/8", "10.0.0.0/33"])
    assert index.contains(ipaddress.ip_address("198.51.100.7")) and not index.contains(ipaddress.ip_address("198.51.100.8"))
    assert index.contains(ipaddress.ip_address("2001:db8::9")) and not index.contains(ipaddress.ip_address("2001:db8::a"))


def test_cidr_index_never_mixes_ip_families():
    index = w._CidrIndex(["0.0.0.0/0"])
    assert index.contains(ipaddress.ip_address("5.6.7.8")) and not index.contains(ipaddress.ip_address("::1"))


def test_empty_cidr_index_matches_nothing():
    assert not w._CidrIndex([]).contains(ipaddress.ip_address("1.2.3.4"))


# ── Chỉ mục tên ─────────────────────────────────────────────────────────────────────────────────────────────

def test_name_index_exact_is_exact_and_case_insensitive():
    index = w._NameIndex(["Example.COM", "  popular.org  ", "", "   "], suffix=False)
    assert index.contains("example.com") and index.contains("popular.org")
    assert not index.contains("www.example.com") and not index.contains("evil.example.com") and not index.contains("com")


def test_name_index_suffix_matches_entry_and_subdomains_only():
    index = w._NameIndex([".duckdns.org", "bit.ly", "Pages.Dev"], suffix=True)
    for host in ("duckdns.org", "evil.duckdns.org", "a.b.duckdns.org", "bit.ly", "x.bit.ly", "foo.pages.dev"):
        assert index.contains(host), host
    for host in ("notduckdns.org", "duckdns.org.evil.com", "bit.ly.evil.com", "ly", "org", "evilbit.ly"):
        assert not index.contains(host), host


# ── check_one: quy tắc chống gán lành tính nhầm ─────────────────────────────────────────────────────────────

def sample_state():
    return loaded_from({
        "tranco10k": ["popular.com", "github.io", "bit.ly", "pastebin.com", "0lin.com"],
        "lots-project": [".github.io", "pastebin.com"],
        "url-shortener": ["bit.ly"],
        "dynamic-dns": [".duckdns.org"],
        "ti-falsepositives": ["d41d8cd98f00b204e9800998ecf8427e", "a" * 64],
        "eicar.com": ["44d88612fea8a8f36de82e1278abb02f"],
        "tor-exit-nodes": ["5.5.5.0/24"],
        "shodan-scanning": ["5.5.5.7/32", "2a00:1450::/32"],
        "amazon-aws": ["5.5.0.0/16", "10.0.0.0/8"],
    })


def test_popularity_list_matches_exactly_and_ignores_www():
    state = sample_state()
    assert lists_of(w.check_one("popular.com", state)) == ["tranco10k"]
    assert lists_of(w.check_one("www.popular.com", state)) == ["tranco10k"]
    assert lists_of(w.check_one("WWW.POPULAR.COM.", state)) == ["tranco10k"]
    for host in ("evil.popular.com", "popular.com.evil.io", "xpopular.com", "a.www.popular.com"):
        assert lists_of(w.check_one(host, state)) == [], host


def test_abusable_platforms_veto_the_popularity_benign_result():
    state = sample_state()
    for host in ("github.io", "pastebin.com", "bit.ly"):
        result = w.check_one(host, state)
        assert all(m["kind"] == "info" for m in result["matches"]), host
        assert result["suppressed"] == ["tranco10k"], host
    assert lists_of(w.check_one("github.io", state)) == ["lots-project"]
    assert lists_of(w.check_one("evil.github.io", state)) == ["lots-project"]
    assert lists_of(w.check_one("bit.ly", state)) == ["url-shortener"]
    assert lists_of(w.check_one("evil.duckdns.org", state)) == ["dynamic-dns"]


def test_veto_does_not_touch_other_benign_kinds():
    state = loaded_from({"lots-project": [".example.com"], "ti-falsepositives": ["a" * 64]})
    assert lists_of(w.check_one("a" * 64, state)) == ["ti-falsepositives"]
    # example.com là tên miền dành riêng (dựng sẵn, không phụ thuộc độ phổ biến) nên vẫn là benign dù nằm trong danh sách lạm dụng
    result = w.check_one("example.com", state)
    assert lists_of(result) == ["builtin:reserved-domain", "lots-project"] and result["suppressed"] == []


def test_urls_never_get_benign_results():
    state = sample_state()
    assert w.check_one("https://popular.com/payload.exe", state)["matches"] == []
    assert w.check_one("https://www.popular.com/", state)["matches"] == []
    assert w.check_one("http://192.168.1.5/admin", state)["matches"] == []
    result = w.check_one("https://bit.ly/abc", state)
    assert result["type"] == "url" and lists_of(result) == ["url-shortener"] and result["suppressed"] == []
    assert lists_of(w.check_one("http://evil.duckdns.org/x", state)) == ["dynamic-dns"]
    assert lists_of(w.check_one("http://5.5.5.9/x", state)) == ["tor-exit-nodes", "amazon-aws"]
    assert lists_of(w.check_one("http://[2a00:1450::1]/x", state)) == ["shodan-scanning"]


def test_ip_context_orders_benign_first_then_info_in_catalog_order():
    state = sample_state()
    result = w.check_one("5.5.5.7", state)
    assert lists_of(result) == ["tor-exit-nodes", "shodan-scanning", "amazon-aws"]
    assert [m["kind"] for m in result["matches"]] == ["info"] * 3
    assert all(m["source"] == "misp" for m in result["matches"])
    assert all(set(m) == {"list", "kind", "label", "text", "source"} for m in result["matches"]), "không lộ cờ nội bộ"
    dns = w.check_one("8.8.8.8", loaded_from({"amazon-aws": ["8.8.0.0/16"]}))
    assert lists_of(dns) == ["builtin:public-dns", "amazon-aws"], "benign đứng trước info"


def test_benign_matches_sort_before_info_whatever_the_load_order():
    info = w._spec(w.KIND_INFO, {"domain"}, "suffix", "Ngữ cảnh", "Chỉ để xem.")
    benign = w._spec(w.KIND_BENIGN, {"domain"}, "exact", "Lành tính", "Nhiễu.")
    state = {  # cố ý nạp info trước benign
        "x-info": w._Loaded("x-info", info, 1, 1, w._NameIndex(["site.test-corp.com"], suffix=True)),
        "x-benign": w._Loaded("x-benign", benign, 1, 1, w._NameIndex(["site.test-corp.com"], suffix=False)),
    }
    assert lists_of(w.check_one("site.test-corp.com", state)) == ["x-benign", "x-info"]


def test_non_routable_ip_skips_cloud_and_vpn_ranges():
    assert lists_of(w.check_one("10.1.2.3", sample_state())) == ["builtin:reserved-ip"]


def test_ip_families_do_not_cross_match():
    state = loaded_from({"tor-exit-nodes": ["0.0.0.0/0"], "vpn-ipv6": ["::/0"]})
    assert lists_of(w.check_one("5.6.7.8", state)) == ["tor-exit-nodes"]
    assert lists_of(w.check_one("2a00::1", state)) == ["vpn-ipv6"]


def test_hash_lists_are_exact_and_case_insensitive():
    state = sample_state()
    assert lists_of(w.check_one("D41D8CD98F00B204E9800998ECF8427E", state)) == ["ti-falsepositives"]
    assert lists_of(w.check_one("44d88612fea8a8f36de82e1278abb02f", state)) == ["eicar.com"]
    assert lists_of(w.check_one("d41d8cd98f00b204e9800998ecf8427f", state)) == []
    # hash không khớp với danh sách tên miền/IP và ngược lại
    assert lists_of(w.check_one("5.5.5.5", loaded_from({"ti-falsepositives": ["5.5.5.5"]}))) == []


def test_unknown_values_and_empty_state_return_no_matches():
    assert w.check_one("emotet", sample_state()) == {"type": "unknown", "matches": [], "suppressed": []}
    assert w.check_one("evil.example-site.com", {})["matches"] == []
    assert w.check_one("8.8.8.8", {})["matches"][0]["list"] == "builtin:public-dns", "phần dựng sẵn chạy được khi chưa tải gì"


def test_broken_index_does_not_break_other_lists():
    state = sample_state()

    class Boom:
        def contains(self, _):
            raise RuntimeError("hỏng")

    state["tor-exit-nodes"].index = Boom()
    assert lists_of(w.check_one("5.5.5.7", state)) == ["shodan-scanning", "amazon-aws"]


def test_check_dedupes_keeps_original_keys_and_ignores_non_strings(wl_dir):
    out = w.check(["8.8.8.8", " 8.8.8.8 ", "8.8.8.8", 5, None, "emotet"])
    assert list(out) == ["8.8.8.8", " 8.8.8.8 ", "emotet"]
    assert out[" 8.8.8.8 "]["matches"][0]["list"] == "builtin:public-dns"
    assert out["emotet"]["type"] == "unknown"


# ── Kiểm tra và rút gọn dữ liệu tải về ──────────────────────────────────────────────────────────────────────

def test_validate_keeps_only_the_needed_fields():
    slim = w._validate_and_slim("tor-exit-nodes", json.dumps(upstream("cidr", ["1.2.3.0/24", 5, "", None, "5.6.7.8"])).encode())
    assert slim == {"name": "mẫu", "version": 20260101, "type": "cidr", "list": ["1.2.3.0/24", "5.6.7.8"]}


@pytest.mark.parametrize("name,payload,reason", [
    ("tor-exit-nodes", b"<html>", "JSON không hợp lệ"),
    ("tor-exit-nodes", b"\xff\xfe", "JSON không hợp lệ"),
    ("tor-exit-nodes", b"[]", "thiếu mảng list"),
    ("tor-exit-nodes", json.dumps({"type": "cidr"}).encode(), "thiếu mảng list"),
    ("tor-exit-nodes", json.dumps({"type": "cidr", "list": "x"}).encode(), "thiếu mảng list"),
    ("tor-exit-nodes", json.dumps(upstream("string", ["a"])).encode(), "không khớp kỳ vọng"),
    ("tranco10k", json.dumps(upstream("cidr", ["1.2.3.0/24"])).encode(), "không khớp kỳ vọng"),
    ("tor-exit-nodes", json.dumps(upstream("cidr", [])).encode(), "rỗng"),
    ("tor-exit-nodes", json.dumps(upstream("cidr", [1, 2, None])).encode(), "rỗng"),
])
def test_validate_rejects_unusable_payloads(name, payload, reason):
    with pytest.raises(w.DownloadError, match=reason):
        w._validate_and_slim(name, payload)


def test_validate_rejects_oversized_lists(monkeypatch):
    monkeypatch.setattr(w, "MAX_LIST_ENTRIES", 3)
    with pytest.raises(w.DownloadError, match="quá nhiều mục"):
        w._validate_and_slim("tor-exit-nodes", json.dumps(upstream("cidr", ["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"])).encode())
    assert w._validate_and_slim("tor-exit-nodes", json.dumps(upstream("cidr", ["1.1.1.1", "2.2.2.2", "3.3.3.3"])).encode())


# ── Ghi nguyên tử ───────────────────────────────────────────────────────────────────────────────────────────

def test_atomic_write_replaces_the_file_and_leaves_no_temp(tmp_path):
    target = tmp_path / "a.json"
    target.write_text("cũ", encoding="utf-8")
    w._atomic_write(str(target), "mới")
    assert target.read_text(encoding="utf-8") == "mới" and os.listdir(tmp_path) == ["a.json"]


def test_atomic_write_failure_keeps_the_old_file_and_cleans_up(tmp_path, monkeypatch):
    target = tmp_path / "a.json"
    target.write_text("cũ", encoding="utf-8")

    def boom(*_args):
        raise OSError("hết chỗ")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError):
        w._atomic_write(str(target), "mới")
    assert target.read_text(encoding="utf-8") == "cũ" and os.listdir(tmp_path) == ["a.json"]


def test_atomic_write_uses_a_distinct_temp_name_per_thread(tmp_path, monkeypatch):
    seen = []
    real_replace = os.replace
    monkeypatch.setattr(os, "replace", lambda src, dst: (seen.append(src), real_replace(src, dst)))
    target = tmp_path / "a.json"
    w._atomic_write(str(target), "1")
    worker = threading.Thread(target=w._atomic_write, args=(str(target), "2"))
    worker.start()
    worker.join()
    assert len(seen) == 2 and seen[0] != seen[1] and all(name.endswith(".tmp") for name in seen)


# ── _http_get ───────────────────────────────────────────────────────────────────────────────────────────────

class FakeResponse:
    def __init__(self, status=200, chunks=(b"ok",)):
        self.status_code, self._chunks, self.closed = status, chunks, False

    def iter_content(self, _size):
        yield from self._chunks

    def close(self):
        self.closed = True


def test_http_get_sends_timeout_and_user_agent_and_closes(monkeypatch):
    requests = pytest.importorskip("requests")
    seen = {}
    response = FakeResponse(chunks=(b"ab", b"cd"))

    def fake_get(url, **kwargs):
        seen.update(url=url, **kwargs)
        return response

    monkeypatch.setattr(requests, "get", fake_get)
    assert w._http_get("https://example.test/x") == b"abcd"
    assert seen["timeout"] == (5, 30) and seen["stream"] is True and seen["headers"] == {"User-Agent": w.USER_AGENT}
    assert response.closed


def test_http_get_rejects_errors_and_oversized_bodies(monkeypatch):
    requests = pytest.importorskip("requests")
    bad = FakeResponse(status=404)
    monkeypatch.setattr(requests, "get", lambda *a, **k: bad)
    with pytest.raises(w.DownloadError, match="HTTP 404"):
        w._http_get("https://example.test/x")
    assert bad.closed
    monkeypatch.setattr(w, "MAX_LIST_BYTES", 5)
    big = FakeResponse(chunks=(b"abc", b"def"))
    monkeypatch.setattr(requests, "get", lambda *a, **k: big)
    with pytest.raises(w.DownloadError, match="quá lớn"):
        w._http_get("https://example.test/x")
    assert big.closed


def test_base_url_override_and_trailing_slash(wl_dir, monkeypatch):
    assert w._base_url() == w.BASE_URL
    monkeypatch.setenv("METIS_WARNINGLISTS_BASE_URL", "http://mirror.local/lists")
    assert w._base_url() == "http://mirror.local/lists/"
    monkeypatch.setenv("METIS_WARNINGLISTS_BASE_URL", "   ")
    assert w._base_url() == w.BASE_URL


def test_autoupdate_and_max_age_environment(wl_dir, monkeypatch):
    assert w.autoupdate_enabled() is True
    for value in ("0", "false", "No", "OFF"):
        monkeypatch.setenv("METIS_WARNINGLISTS_AUTOUPDATE", value)
        assert w.autoupdate_enabled() is False
    monkeypatch.setenv("METIS_WARNINGLISTS_MAX_AGE_SECONDS", "120")
    assert w._max_age_seconds() == 120
    monkeypatch.setenv("METIS_WARNINGLISTS_MAX_AGE_SECONDS", "abc")
    assert w._max_age_seconds() == w.DEFAULT_MAX_AGE_SECONDS
    monkeypatch.setenv("METIS_WARNINGLISTS_MAX_AGE_SECONDS", "-5")
    assert w._max_age_seconds() == 0


# ── refresh ─────────────────────────────────────────────────────────────────────────────────────────────────

def test_refresh_downloads_everything_writes_atomically_and_loads(wl_dir, monkeypatch):
    fake_get, calls = serve({"tor-exit-nodes": upstream("cidr", ["5.5.5.0/24"]), "tranco10k": upstream("hostname", ["popular.com"])})
    monkeypatch.setattr(w, "_http_get", fake_get)
    assert w.status()["loaded"] == 0, "đã nạp trạng thái rỗng vào bộ nhớ trước khi tải"
    summary = w.refresh()
    assert summary["downloaded"] == len(w.CATALOG) and summary["failed"] == 0 and summary["cached"] == 0
    assert sorted(calls) == sorted(w.CATALOG)
    files = sorted(os.listdir(wl_dir))
    assert not [f for f in files if f.endswith(".tmp")], "không để lại tệp tạm"
    assert files == sorted([f"{n}.json" for n in w.CATALOG] + ["manifest.json"])
    stored = json.loads((wl_dir / "tor-exit-nodes.json").read_text(encoding="utf-8"))
    assert set(stored) == {"name", "version", "type", "list"} and stored["list"] == ["5.5.5.0/24"]
    manifest = json.loads((wl_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["lists"]["tor-exit-nodes"]["status"] == "downloaded" and manifest["lists"]["tor-exit-nodes"]["entries"] == 1
    assert lists_of(w.check_one("5.5.5.9")) == ["tor-exit-nodes"], "đã nạp vào bộ nhớ sau khi tải"
    assert lists_of(w.check_one("popular.com")) == ["tranco10k"]
    assert w.is_refreshing() is False and w._progress["summary"]["downloaded"] == len(w.CATALOG)


def test_is_fresh_needs_a_non_empty_recent_file(wl_dir):
    wl_dir.mkdir(parents=True)
    path = wl_dir / "tor-exit-nodes.json"
    assert w._is_fresh(str(path)) is False, "chưa có tệp"
    path.write_text("", encoding="utf-8")
    assert w._is_fresh(str(path)) is False, "tệp rỗng"
    path.write_text("{}", encoding="utf-8")
    assert w._is_fresh(str(path)) is True
    old = path.stat().st_mtime - 7200
    os.utime(path, (old, old))
    assert w._is_fresh(str(path)) is False, "quá hạn 3600 giây"


def test_refresh_skips_fresh_files_and_force_redownloads(wl_dir, monkeypatch):
    fake_get, calls = serve()
    monkeypatch.setattr(w, "_http_get", fake_get)
    w.refresh()
    calls.clear()
    second = w.refresh()
    assert calls == [] and second["cached"] == len(w.CATALOG) and second["downloaded"] == 0
    third = w.refresh(force=True)
    assert len(calls) == len(w.CATALOG) and third["downloaded"] == len(w.CATALOG)


def test_refresh_redownloads_only_stale_files(wl_dir, monkeypatch):
    fake_get, calls = serve()
    monkeypatch.setattr(w, "_http_get", fake_get)
    w.refresh()
    old = 4 * 3600  # lớn hơn MAX_AGE 3600 giây của fixture
    for name in ("tor-exit-nodes", "tranco10k"):
        path = wl_dir / f"{name}.json"
        os.utime(path, (path.stat().st_atime - old, path.stat().st_mtime - old))
    calls.clear()
    summary = w.refresh()
    assert sorted(calls) == ["tor-exit-nodes", "tranco10k"] and summary["downloaded"] == 2


def test_cached_lists_keep_their_original_fetch_time(wl_dir, monkeypatch):
    fake_get, _ = serve()
    monkeypatch.setattr(w, "_http_get", fake_get)
    w.refresh()
    manifest_path = wl_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for entry in manifest["lists"].values():
        entry["fetched_at"] = "2020-01-01T00:00:00"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    assert w.refresh()["cached"] == len(w.CATALOG), "mọi tệp còn tươi nên dùng cache"
    assert {row["fetched_at"] for row in w.status()["lists"]} == {"2020-01-01T00:00:00"}


def test_failed_download_keeps_the_previous_good_file(wl_dir, monkeypatch):
    fake_get, _ = serve({"tor-exit-nodes": upstream("cidr", ["5.5.5.0/24"], version=1)})
    monkeypatch.setattr(w, "_http_get", fake_get)
    w.refresh()
    assert lists_of(w.check_one("5.5.5.9")) == ["tor-exit-nodes"]
    for broken in (w.DownloadError("HTTP 503"), "<html>lỗi</html>".encode("utf-8"), upstream("string", ["sai kiểu"]), ConnectionError("mất mạng")):
        fake_get, _ = serve({"tor-exit-nodes": broken})
        monkeypatch.setattr(w, "_http_get", fake_get)
        summary = w.refresh(force=True)
        assert summary["failed"] == 1 and summary["downloaded"] == len(w.CATALOG) - 1
        assert json.loads((wl_dir / "tor-exit-nodes.json").read_text(encoding="utf-8"))["list"] == ["5.5.5.0/24"], broken
        assert lists_of(w.check_one("5.5.5.9")) == ["tor-exit-nodes"]
    row = next(r for r in w.status()["lists"] if r["name"] == "tor-exit-nodes")
    assert row["loaded"] is True and row["error"] and row["fetched_at"], "lỗi hiện trong status nhưng dữ liệu cũ vẫn dùng được"


def test_total_network_failure_leaves_builtin_checks_working(wl_dir, monkeypatch):
    fake_get, _ = serve({name: ConnectionError("không có mạng") for name in w.CATALOG})
    monkeypatch.setattr(w, "_http_get", fake_get)
    summary = w.refresh()
    assert summary["failed"] == len(w.CATALOG) and summary["downloaded"] == 0
    assert w.status()["loaded"] == 0
    assert lists_of(w.check_one("192.168.0.1")) == ["builtin:reserved-ip"]


def test_corrupt_cache_file_is_skipped_not_fatal(wl_dir):
    wl_dir.mkdir(parents=True)
    (wl_dir / "tor-exit-nodes.json").write_text("{không phải json", encoding="utf-8")
    (wl_dir / "sinkholes.json").write_text(json.dumps({"name": "x", "version": 3, "type": "cidr", "list": ["7.7.7.7"]}), encoding="utf-8")
    (wl_dir / "vpn-ipv4.json").write_text(json.dumps({"list": "không phải mảng"}), encoding="utf-8")
    state = w.ensure_loaded()
    assert sorted(state) == ["sinkholes"]
    assert lists_of(w.check_one("7.7.7.7")) == ["sinkholes"]


def test_concurrent_refresh_is_refused_while_one_is_running(wl_dir, monkeypatch):
    gate, entered = threading.Event(), threading.Event()
    fake_get, _ = serve()

    def slow_get(url):
        entered.set()
        assert gate.wait(10)
        return fake_get(url)

    monkeypatch.setattr(w, "_http_get", slow_get)
    first = {}
    worker = threading.Thread(target=lambda: first.update(w.refresh(max_workers=1)))
    worker.start()
    try:
        assert entered.wait(10)
        assert w.is_refreshing() is True
        assert w.refresh() == {"running": True, "started": False}
        assert w.status()["refresh"]["running"] is True
    finally:
        gate.set()
        worker.join(30)
    assert first["downloaded"] == len(w.CATALOG) and w.is_refreshing() is False


def test_refresh_progress_reaches_the_total(wl_dir, monkeypatch):
    fake_get, _ = serve()
    monkeypatch.setattr(w, "_http_get", fake_get)
    w.refresh()
    progress = w.status()["refresh"]
    assert progress["done"] == progress["total"] == len(w.CATALOG) and progress["started_at"] and progress["finished_at"]


# ── status ──────────────────────────────────────────────────────────────────────────────────────────────────

def test_status_lists_every_catalog_entry(wl_dir, monkeypatch):
    fake_get, _ = serve({"tranco10k": upstream("hostname", ["a.com", "b.com"], version=7)})
    monkeypatch.setattr(w, "_http_get", fake_get)
    w.refresh()
    status = w.status()
    assert status["total"] == len(w.CATALOG) == len(status["lists"]) and status["loaded"] == len(w.CATALOG)
    assert status["builtin"] == ["reserved-ip", "public-dns", "reserved-domain"]
    assert status["autoupdate"] is True and status["max_age_seconds"] == 3600
    row = next(r for r in status["lists"] if r["name"] == "tranco10k")
    assert (row["kind"], row["applies"], row["entries"], row["version"], row["loaded"]) == ("benign", ["domain"], 2, 7, True)
    assert re.match(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$", row["fetched_at"])
    assert str(wl_dir) not in json.dumps(status), "không lộ đường dẫn tệp trên máy chủ"


def test_status_falls_back_to_the_file_time_without_a_manifest(wl_dir):
    wl_dir.mkdir(parents=True)
    path = wl_dir / "sinkholes.json"
    path.write_text(json.dumps({"name": "x", "version": 3, "type": "cidr", "list": ["7.7.7.7"]}), encoding="utf-8")
    os.utime(path, (1_700_000_000, 1_700_000_000))
    row = next(r for r in w.status()["lists"] if r["name"] == "sinkholes")
    assert row["loaded"] is True and row["version"] == 3 and row["entries"] == 1
    assert row["fetched_at"] == time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(1_700_000_000))


def test_status_before_any_download_reports_unloaded(wl_dir):
    status = w.status()
    assert status["loaded"] == 0 and all(not r["loaded"] and r["entries"] == 0 and r["fetched_at"] is None for r in status["lists"])


# ── Bất biến của danh mục ───────────────────────────────────────────────────────────────────────────────────

def test_catalog_invariants():
    safe_name = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
    for name, spec in w.CATALOG.items():
        assert safe_name.match(name) and ".." not in name, f"tên danh sách không an toàn làm tên tệp: {name}"
        assert spec["kind"] in (w.KIND_BENIGN, w.KIND_INFO) and spec["match"] in ("cidr", "exact", "suffix")
        assert spec["applies"] and spec["applies"] <= {"ip", "domain", "hash"}
        assert spec["label"].strip() and spec["text"].strip()
        if spec["match"] == "cidr":
            assert spec["applies"] == {"ip"}
        else:
            assert "ip" not in spec["applies"]
        if spec["kind"] == w.KIND_BENIGN:
            assert "ip" not in spec["applies"], "IP chỉ có 'benign' từ phần dựng sẵn (danh sách DNS công cộng của MISP có hàng chục nghìn router)"
            assert not spec["abusable"]
        else:
            assert not spec["vetoed_by_abusable"]
        if spec["abusable"]:
            assert spec["kind"] == w.KIND_INFO and spec["applies"] == {"domain"} and spec["match"] == "suffix"
        if spec["vetoed_by_abusable"]:
            assert spec["kind"] == w.KIND_BENIGN and spec["applies"] == {"domain"} and spec["match"] == "exact", \
                "danh sách độ phổ biến phải khớp chính xác, không khớp tên miền con"
    assert any(s["vetoed_by_abusable"] for s in w.CATALOG.values()) and any(s["abusable"] for s in w.CATALOG.values())


def test_list_path_only_accepts_catalog_names(wl_dir):
    for bad in ("../etc/passwd", "tranco10k/../../x", "không-có", ""):
        with pytest.raises(KeyError):
            w._list_path(bad)
    assert w._list_path("tranco10k").endswith("tranco10k.json")


CHECKOUT = os.environ.get("METIS_WARNINGLISTS_CHECKOUT", "")


@pytest.mark.skipif(not CHECKOUT or not os.path.isdir(os.path.join(CHECKOUT, "lists")),
                    reason="đặt METIS_WARNINGLISTS_CHECKOUT tới bản clone của MISP/misp-warninglists để đối chiếu danh mục với dữ liệu thật")
def test_catalog_matches_the_real_misp_repository():
    for name in w.CATALOG:
        path = os.path.join(CHECKOUT, "lists", name, "list.json")
        assert os.path.isfile(path), f"upstream không còn danh sách {name}"
        with open(path, "rb") as fh:
            slim = w._validate_and_slim(name, fh.read())
        assert slim["list"], name


# ── API ─────────────────────────────────────────────────────────────────────────────────────────────────────

def test_api_check_returns_matches_keyed_by_the_original_values(client, wl_dir, monkeypatch):
    monkeypatch.setattr(w, "_loaded", sample_state())
    resp = client.post("/api/warninglist/check", json={"values": ["8.8.8.8", " popular.com ", "https://bit.ly/x", "evil.duckdns.org", "emotet"]})
    assert resp.status_code == 200
    body = resp.json()
    assert list(body["results"]) == ["8.8.8.8", " popular.com ", "https://bit.ly/x", "evil.duckdns.org", "emotet"]
    assert [m["list"] for m in body["results"]["8.8.8.8"]["matches"]] == ["builtin:public-dns"]
    assert [m["list"] for m in body["results"][" popular.com "]["matches"]] == ["tranco10k"]
    assert [m["list"] for m in body["results"]["https://bit.ly/x"]["matches"]] == ["url-shortener"]
    assert body["results"]["emotet"] == {"type": "unknown", "matches": [], "suppressed": []}
    assert body["loaded"] == len(sample_state()) and body["total"] == len(w.CATALOG)


def test_api_check_validates_input(client, wl_dir, monkeypatch):
    monkeypatch.setattr(w, "_loaded", {})
    assert client.post("/api/warninglist/check", json={"values": []}).status_code == 400
    assert client.post("/api/warninglist/check", json={"values": ["", "   "]}).status_code == 400
    assert client.post("/api/warninglist/check", json={}).status_code == 400
    too_many = client.post("/api/warninglist/check", json={"values": [f"10.0.{i // 250}.{i % 250}" for i in range(w.MAX_VALUES_PER_CHECK + 1)]})
    assert too_many.status_code == 400 and str(w.MAX_VALUES_PER_CHECK) in too_many.json()["detail"]
    assert client.post("/api/warninglist/check", json={"values": "8.8.8.8"}).status_code == 422
    assert client.post("/api/warninglist/check", json={"values": [8]}).status_code == 422
    exactly = client.post("/api/warninglist/check", json={"values": [f"10.0.{i // 250}.{i % 250}" for i in range(w.MAX_VALUES_PER_CHECK)]})
    assert exactly.status_code == 200 and len(exactly.json()["results"]) == w.MAX_VALUES_PER_CHECK


def test_api_status(client, wl_dir, monkeypatch):
    monkeypatch.setattr(w, "_loaded", sample_state())
    resp = client.get("/api/warninglist/status")
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] == len(w.CATALOG) and body["loaded"] == len(sample_state()) and body["builtin"]
    assert {r["name"] for r in body["lists"]} == set(w.CATALOG)


def test_api_refresh_runs_in_the_background_and_forces(client, wl_dir, monkeypatch):
    called, done = {}, threading.Event()

    def fake_refresh(force=False, max_workers=5):
        called["force"] = force
        done.set()
        return {"started": True}

    monkeypatch.setattr(w, "refresh", fake_refresh)
    resp = client.post("/api/warninglist/refresh")
    assert resp.status_code == 202 and resp.json() == {"started": True}
    assert done.wait(5) and called["force"] is True


def test_api_refresh_returns_before_the_download_finishes(client, wl_dir, monkeypatch):
    gate, entered = threading.Event(), threading.Event()

    def slow_refresh(force=False, max_workers=5):
        entered.set()
        gate.wait(3)  # chặn tối đa 3 giây: nếu route chạy đồng bộ thì request phải chờ đúng khoảng này

    monkeypatch.setattr(w, "refresh", slow_refresh)
    started = time.monotonic()
    try:
        resp = client.post("/api/warninglist/refresh")
        elapsed = time.monotonic() - started
        assert resp.status_code == 202 and elapsed < 2, f"route bị chặn {elapsed:.1f}s"
        assert entered.wait(5), "tác vụ nền phải được khởi động"
    finally:
        gate.set()


def test_api_refresh_refuses_a_second_run(client, wl_dir, monkeypatch):
    monkeypatch.setattr(w, "is_refreshing", lambda: True)
    started = []
    monkeypatch.setattr(w, "refresh", lambda *a, **k: started.append(1))
    resp = client.post("/api/warninglist/refresh")
    assert resp.status_code == 409 and started == [], "không được khởi động thêm đợt tải khi đang có đợt chạy"


def test_startup_hook_honours_the_autoupdate_switch(client, monkeypatch):
    """Công tắc METIS_WARNINGLISTS_AUTOUPDATE phải quyết định có khởi động luồng tải hay không."""
    import main
    started = []

    class FakeThread:
        def __init__(self, target=None, name=None, args=(), daemon=None, **_kw):
            self.name = name

        def start(self):
            started.append(self.name)

    class FakeExecutor:
        def __init__(self, *_a, **_k):
            pass

        def submit(self, *_a, **_k):
            pass

    monkeypatch.setattr(main, "threading", types.SimpleNamespace(Thread=FakeThread))
    monkeypatch.setattr(main, "ThreadPoolExecutor", FakeExecutor)
    monkeypatch.setattr(main, "_startup_executor", None)
    monkeypatch.setattr(main, "_startup_status", {})
    monkeypatch.setattr(main.auth_mod, "init_users_db", lambda **_k: None)
    monkeypatch.setattr(main.http_defaults_mod, "install", lambda: None)
    monkeypatch.setattr(main.startup_progress, "register", lambda *_a, **_k: None)
    monkeypatch.setenv("MANTIS_INFRA_MONITOR_ENABLED", "false")
    for value, expected in (("1", True), ("0", False), ("off", False)):
        monkeypatch.setenv("METIS_WARNINGLISTS_AUTOUPDATE", value)
        monkeypatch.setattr(main, "_background_updates_started", False)
        started.clear()
        main.start_background_update_loops()
        assert ("metis-warninglists" in started) is expected, value
        assert "metis-heavy-starter" in started, "phần khởi động còn lại vẫn chạy"


def test_startup_download_does_not_force_and_swallows_errors(client, monkeypatch):
    import main
    calls = []
    monkeypatch.setattr(w, "refresh", lambda force=False, max_workers=5: calls.append(force) or {"started": True})
    main._warninglists_startup(0)
    assert calls == [False], "khởi động chỉ tải thứ còn thiếu hoặc đã cũ"

    def boom(*_a, **_k):
        raise RuntimeError("không có mạng")

    monkeypatch.setattr(w, "refresh", boom)
    main._warninglists_startup(0)  # lỗi chỉ được ghi log, không làm hỏng luồng khởi động


@pytest.fixture
def as_role(client, monkeypatch):
    """Bật server mode và trả hàm tạo header đăng nhập theo vai trò."""
    import main
    monkeypatch.setenv("METIS_SERVER_MODE", "1")

    def make(role):
        monkeypatch.setattr(main.auth_mod, "verify_session_token",
                            lambda token: {"id": "u1", "username": "tester", "role": role} if token == "good" else None)
        return {"Authorization": "Bearer good"}

    return make


def test_api_needs_a_login_in_server_mode(client, wl_dir, as_role):
    for method, path in (("GET", "/api/warninglist/status"), ("POST", "/api/warninglist/check"), ("POST", "/api/warninglist/refresh")):
        resp = client.request(method, path, json={"values": ["8.8.8.8"]} if method == "POST" else None)
        assert resp.status_code == 401, (method, path, resp.status_code)


def test_api_viewers_may_read_but_only_analysts_may_refresh(client, wl_dir, as_role, monkeypatch):
    monkeypatch.setattr(w, "_loaded", {})
    viewer = as_role("viewer")
    assert client.get("/api/warninglist/status", headers=viewer).status_code == 200
    assert client.post("/api/warninglist/check", json={"values": ["8.8.8.8"]}, headers=viewer).status_code == 200
    assert client.post("/api/warninglist/refresh", headers=viewer).status_code == 403
    monkeypatch.setattr(w, "refresh", lambda force=False, max_workers=5: {"started": True})
    assert client.post("/api/warninglist/refresh", headers=as_role("analyst")).status_code == 202
