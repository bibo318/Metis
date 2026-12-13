"""Hợp đồng giữa thẻ "Nguồn uy tín" của backend và nhà cung cấp `reputation_feeds` trong frontend/verdict.js.

verdict.js đọc chính các dòng hiển thị của thẻ (khóa "<nguồn> (<nhóm>)", "Effective Confidence", "Data Freshness"), nên bài này đưa đầu ra THẬT của
backend (DB feed tạm → match_ip/match_domain → _reputation_feed_card) qua verdict.js bằng Node: đổi định dạng bên Python mà quên bên JS (hoặc ngược lại)
là bài này đỏ. Không có mạng và không đụng backend/data.
"""
import datetime
import json
import pathlib
import shutil
import subprocess
import time

import pytest

import feed_intel
import intel_query

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="Node.js chưa được cài")

ROOT = pathlib.Path(__file__).resolve().parents[1]
DAY = 86400

# Chạy verdict.js trong một vm trống (không có DOM): đọc [{type, results}] từ stdin, in [{level, score, observed, hard, signals}] ra stdout.
RUNNER = r"""
const fs = require('fs');
const vm = require('vm');
const win = {};
const sandbox = { window: win, document: { createElement: () => ({}) }, Object, Array, Number, String, JSON, Math, WeakMap, Promise, Map };
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(process.argv[1], 'utf8'), sandbox);
const cases = JSON.parse(fs.readFileSync(0, 'utf8'));
const out = cases.map((c) => {
    const v = win.MetisVerdict.compute(c.results, { type: c.type });
    return v && {
        level: v.level, score: v.score, observed: v.observed, hard: v.hard,
        signals: v.signals.map((s) => ({ id: s.id, state: s.state, p: s.p, hard: s.hard, text: s.text })),
    };
});
process.stdout.write(JSON.stringify(out));
"""


def verdicts(cases):
    """Kết quả compute() của verdict.js cho từng ca {type, results}."""
    done = subprocess.run(["node", "-e", RUNNER, str(ROOT / "frontend" / "verdict.js")], input=json.dumps(cases),
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


def feed_verdict(type_, card):
    (out,) = verdicts([{"type": type_, "results": {"reputation_feeds": card}}])
    return out


def feed_signal(type_, card):
    out = feed_verdict(type_, card)
    (signal,) = [s for s in out["signals"] if s["id"] == "reputation_feeds"]
    return signal


def iso(seconds_ago):
    return datetime.datetime.fromtimestamp(time.time() - seconds_ago, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


@pytest.fixture
def db(tmp_path, monkeypatch):
    path = str(tmp_path / "feeds.db")
    monkeypatch.setattr(feed_intel, "FEED_DB_PATH", path)  # match_*() không truyền conn cũng đọc DB tạm
    feed_intel.init_db(path)
    return path


def seed(source_id, indicators=(), networks=()):
    """Nạp dữ liệu một nguồn bằng chính hàm mà các bộ làm mới feed dùng (độ tin cậy gốc và hạn dùng do backend tự tính)."""
    result = feed_intel._replace_dataset(source_id, source_id, f"https://example.test/{source_id}", list(indicators), list(networks))
    assert result["ok"], result


def ind(kind, value, category=""):
    return (kind, value, value.lower(), category, "", "", "", {})


def net(cidr, category):
    return (cidr, int(cidr.split("/")[1]), "", category, {})


def shift(source_id, synced_days_ago, expires_in_days=None):
    """Lùi mốc đồng bộ của một nguồn (và hạn dùng của các dòng của nó) để dựng dữ liệu cũ hoặc quá hạn."""
    conn = feed_intel.connect()
    try:
        conn.execute("UPDATE feed_sources SET last_success = ? WHERE id = ?", (iso(synced_days_ago * DAY), source_id))
        if expires_in_days is not None:
            conn.execute("UPDATE feed_indicators SET expires_at = ? WHERE source = ?", (int(time.time() + expires_in_days * DAY), source_id))
        conn.commit()
    finally:
        conn.close()


# ── Từng feed dựng sẵn, qua DB thật ─────────────────────────────────────────────────────────────────────────

# (nguồn, loại, giá trị, nhóm do backend gán, trọng số kỳ vọng; None = chỉ là ngữ cảnh, không có trọng số)
BUILT_IN = [
    ("c2intel", "ip", "203.0.113.10", "c2", 0.65),
    ("threatbook_artex", "ip", "203.0.113.11", "c2", 0.65),
    ("threatbook_csai", "ip", "203.0.113.12", "c2", 0.65),
    ("cins", "ip", "203.0.113.13", "CINS Army", 0.4),
    ("blocklist", "ip", "203.0.113.14", "ssh", 0.4),
    ("tor", "ip", "203.0.113.15", "tor_exit", None),
    ("et_open", "ip", "203.0.113.16", "emerging-botcc", 0.65),
    ("et_open", "ip", "203.0.113.17", "emerging-compromised", 0.5),
    ("et_open", "ip", "203.0.113.18", "emerging-info", 0.2),
    ("destroylist", "domain", "phish.example", "phishing", 0.55),
    ("stevenblack", "domain", "ads.example", "adware/malware aggregate", 0.2),
    ("c2intel", "domain", "c2.example", "c2", 0.65),
    ("et_open", "domain", "et.example", "emerging-malware", 0.5),
]


def test_every_built_in_feed_reads_with_the_weight_the_frontend_documents(db):
    by_source = {}
    for source, kind, value, category, _ in BUILT_IN:
        by_source.setdefault(source, []).append(ind(kind, value, category))
    for source, rows in by_source.items():
        seed(source, rows)
    for source, kind, value, category, expected in BUILT_IN:
        card = intel_query._query_reputation_feeds_ip(value) if kind == "ip" else intel_query._query_reputation_feeds_domain(value)
        key = f"{source} ({category})"
        assert key in card, f"{value}: backend không còn dùng khóa {key!r}: {list(card)}"
        signal = feed_signal(kind, card)
        if expected is None:
            assert signal["state"] == "unknown", (key, signal)
            assert "không phải chỉ báo độc hại" in signal["text"]
            continue
        assert signal["state"] == "hit", (key, signal)
        assert signal["p"] == pytest.approx(expected, abs=1e-9), (key, signal)
        assert signal["hard"] is False
        assert key in signal["text"]


def test_a_listed_network_reads_as_a_hijacked_netblock(db):
    seed("spamhaus", networks=[net("198.51.100.0/24", "drop_v4")])
    card = intel_query._query_reputation_feeds_ip("198.51.100.77")
    assert list(card) == ["spamhaus (drop_v4)"] and card["spamhaus (drop_v4)"]["Network"] == "198.51.100.0/24"
    signal = feed_signal("ip", card)
    assert signal["state"] == "hit" and signal["p"] == pytest.approx(0.6)
    assert signal["text"] == "Khớp 1 feed cục bộ: spamhaus (drop_v4)"


# ── Nhiều nguồn, suy giảm, quá hạn ──────────────────────────────────────────────────────────────────────────

def test_several_sources_on_one_ip_combine_and_stay_below_the_cap(db):
    ip = "198.51.100.77"
    seed("c2intel", [ind("ip", ip, "c2")])
    seed("spamhaus", networks=[net("198.51.100.0/24", "drop_v4")])
    seed("blocklist", [ind("ip", ip, "ssh"), ind("ip", ip, "mail")])  # cùng một nguồn hai nhóm: chỉ tính một lần (và INSERT OR IGNORE có thể gộp)
    card = intel_query._query_reputation_feeds_ip(ip)
    assert {"c2intel (c2)", "spamhaus (drop_v4)", "blocklist (ssh)"} <= set(card)
    out = feed_verdict("ip", card)
    signal = [s for s in out["signals"] if s["id"] == "reputation_feeds"][0]
    assert signal["p"] == pytest.approx(0.9), "ba nguồn độc lập: 1 - 0,35 * 0,4 * 0,6 = 0,916 bị chặn ở trần 0,9"
    assert out["level"] == "malicious" and out["hard"] is False
    assert signal["text"].startswith("Khớp 3 feed cục bộ: c2intel (c2), spamhaus (drop_v4), blocklist (")


def test_decay_and_staleness_from_the_real_card_lower_the_weight(db):
    ip = "203.0.113.20"
    seed("blocklist", [ind("ip", ip, "ssh")])
    fresh = feed_signal("ip", intel_query._query_reputation_feeds_ip(ip))
    assert fresh["p"] == pytest.approx(0.4) and "đã suy giảm" not in fresh["text"] and "quá hạn" not in fresh["text"]
    assert intel_query._query_reputation_feeds_ip(ip)["blocklist (ssh)"]["Effective Confidence"] == "65/100", "chưa suy giảm: chỉ 'NN/100', không có phần 'base ...'"

    shift("blocklist", synced_days_ago=7)  # một nửa đời (7 ngày) của blocklist.de
    card = intel_query._query_reputation_feeds_ip(ip)
    assert card["blocklist (ssh)"]["Effective Confidence"].startswith("32/100 (base 65, decayed over 7 days, half-life 7 days)")
    decayed = feed_signal("ip", card)
    assert decayed["p"] == pytest.approx(0.4 * 32 / 65, abs=1e-6)
    assert decayed["text"].endswith("(đã suy giảm theo thời gian)")

    shift("blocklist", synced_days_ago=45, expires_in_days=-15)  # không được làm mới từ lâu và đã qua hạn
    card = intel_query._query_reputation_feeds_ip(ip)
    assert card["blocklist (ssh)"]["Data Freshness"].startswith("Stale:")
    stale = feed_signal("ip", card)
    assert stale["p"] == pytest.approx(0.4 * 0.25 * 0.5), "suy giảm chạm sàn 0,25 và quá hạn nhân 0,5"
    assert stale["state"] == "hit" and stale["text"].endswith("(đã suy giảm theo thời gian; dữ liệu cục bộ đã quá hạn)")
    assert feed_verdict("ip", card)["level"] == "weak"


# ── Không khớp và lỗi ───────────────────────────────────────────────────────────────────────────────────────

def test_no_match_is_unknown_and_never_counts_as_a_clean_answer(db):
    card = intel_query._query_reputation_feeds_ip("203.0.113.99")
    assert card == {"matches": [], "note": "No local feed intelligence found."}
    out = feed_verdict("ip", card)
    assert out["level"] == "insufficient" and out["observed"] == 0
    assert out["signals"][0]["state"] == "unknown"
    domain = intel_query._query_reputation_feeds_domain("nothing.example")
    assert feed_verdict("domain", domain)["observed"] == 0


def test_a_failed_local_lookup_is_an_error_signal(monkeypatch):
    def boom(value):
        raise RuntimeError("ổ đĩa lỗi")
    monkeypatch.setattr("feed_intel.match_ip", boom)
    card = intel_query._query_reputation_feeds_ip("203.0.113.9")
    signal = feed_signal("ip", card)
    assert signal["state"] == "error" and "ổ đĩa lỗi" in signal["text"]
    assert feed_verdict("ip", card)["observed"] == 0


def test_the_domain_card_is_case_insensitive_and_reads_the_same(db):
    seed("destroylist", [ind("domain", "Phish.Example", "phishing")])
    card = intel_query._query_reputation_feeds_domain("PHISH.example.")
    signal = feed_signal("domain", card)
    assert signal["state"] == "hit" and signal["p"] == pytest.approx(0.55)
    assert feed_verdict("domain", card)["level"] == "suspicious"
