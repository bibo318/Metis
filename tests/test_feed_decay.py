"""Suy giảm độ tin cậy của feed cục bộ theo thời gian (backend/feed_intel.py) và thẻ "Nguồn uy tín" (intel_query).

Mọi thứ tính lúc đọc từ dữ liệu đã lưu: các test dựng một DB tạm với dữ liệu tương đối so với giờ hiện tại, không đụng backend/data.
"""
import datetime
import time

import pytest

import feed_intel
import intel_query

DAY = 86400
IP = "203.0.113.7"
NET_IP = "198.51.100.77"


def iso(seconds_ago):
    return datetime.datetime.fromtimestamp(time.time() - seconds_ago, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


# ── Đọc mốc thời gian ───────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("value, expected", [
    ("2027-01-15T08:00:00Z", 1800000000.0),
    ("2027-01-15T08:00:00", 1800000000.0),
    ("2027-01-15 08:00:00", 1800000000.0),
    ("2027-01-15 08:00:00 UTC", 1800000000.0),
    ("2027-01-15T08:00:00+00:00", 1800000000.0),
    ("2027-01-15T15:00:00+07:00", 1800000000.0),
    ("2027-01-15", 1799971200.0),
    ("1799740800", 1799740800.0),
    (1799740800, 1799740800.0),
    (1799740800.5, 1799740800.5),
    (1799740800000, 1799740800.0),
])
def test_epoch_reads_the_common_time_formats(value, expected):
    assert feed_intel._epoch(value) == expected


@pytest.mark.parametrize("value", [None, "", "  ", "không phải ngày", "2027-13-45", "12", 0, 5, -3, True, False, float("nan"), float("inf"), [], {}])
def test_epoch_refuses_everything_else(value):
    assert feed_intel._epoch(value) is None


# ── Công thức suy giảm ──────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("score, age, half, expected", [
    (80, 0, 30, 80),
    (80, 30, 30, 40),
    (80, 60, 30, 20),
    (80, 90, 30, 10),
    (80, 15, 30, 57),        # 80 * 0,5^0,5 = 56,57
    (100, 7, 7, 50),
    (85, 1000, 3, 0),        # cạn dần về 0, không âm
    (80, -5, 30, 80),        # mốc ở tương lai (đồng hồ lệch) không làm tăng điểm
    (80, None, 30, 80),      # không biết tuổi thì không suy giảm
    (80, 30, None, 80),      # không có nửa đời thì không suy giảm
    (80, 30, 0, 80),
    (80, 30, -1, 80),
    (150, 0, 30, 100),       # kẹp trong 0..100
    (-5, 0, 30, 0),
])
def test_decay_confidence_halves_every_half_life(score, age, half, expected):
    assert feed_intel.decay_confidence(score, age, half) == expected


# ── Độ tươi của một dòng ────────────────────────────────────────────────────────────────────────────────────

NOW = 1_800_000_000.0


def stamp(days_ago):
    """Mốc ISO (UTC, có múi giờ) cách NOW `days_ago` ngày."""
    return datetime.datetime.fromtimestamp(NOW - days_ago * DAY, datetime.timezone.utc).isoformat()


def row(**extra):
    base = {"source": "blocklist", "confidence_score": 80, "first_seen": "", "last_seen": "", "expires_at": None}
    base.update(extra)
    return base


def test_the_age_is_the_older_of_the_indicator_and_the_feed_sync():
    # Nguồn thấy chỉ báo lần cuối 14 ngày trước, nguồn vừa đồng bộ hôm qua: tuổi theo chỉ báo.
    got = feed_intel._freshness(row(last_seen=stamp(14)), {"blocklist": NOW - 1 * DAY}, NOW)
    assert got["age_days"] == 14.0 and got["half_life_days"] == 7 and got["effective_confidence"] == 20
    # Chỉ báo "mới" nhưng nguồn đã 14 ngày không đồng bộ: tuổi theo lần đồng bộ.
    got = feed_intel._freshness(row(last_seen=stamp(1)), {"blocklist": NOW - 14 * DAY}, NOW)
    assert got["age_days"] == 14.0 and got["effective_confidence"] == 20


def test_first_seen_is_used_only_when_there_is_no_last_seen():
    assert feed_intel._freshness(row(first_seen=stamp(7)), {}, NOW)["age_days"] == 7.0
    assert feed_intel._freshness(row(first_seen=stamp(30), last_seen=stamp(7)), {}, NOW)["age_days"] == 7.0


def test_no_timestamp_and_no_sync_means_no_decay_instead_of_an_invented_age():
    got = feed_intel._freshness(row(), {}, NOW)
    assert got["age_days"] is None and got["effective_confidence"] == 80 and got["stale"] is False and got["expires_at"] is None


def test_a_timestamp_in_the_future_never_raises_the_confidence_or_gives_a_negative_age():
    got = feed_intel._freshness(row(last_seen=stamp(-5)), {}, NOW)
    assert got["age_days"] == 0.0 and got["effective_confidence"] == 80


@pytest.mark.parametrize("source, half", [
    ("tor", 3), ("blocklist", 7), ("cins", 14), ("et_open", 21), ("feodotracker", 30), ("threatfox", 60),
    ("spamhaus", 180), ("stevenblack", 180), ("nguon_la", 90), ("", 90),
])
def test_each_source_has_its_own_half_life_and_unknown_ones_use_the_default(source, half):
    assert feed_intel._freshness(row(source=source), {}, NOW)["half_life_days"] == half


def test_the_base_confidence_comes_from_the_row_then_the_source_then_70():
    assert feed_intel._freshness(row(confidence_score=55), {}, NOW)["confidence_score"] == 55
    assert feed_intel._freshness(row(confidence_score=None, source="spamhaus"), {}, NOW)["confidence_score"] == 85
    assert feed_intel._freshness(row(confidence_score=None, source="nguon_la"), {}, NOW)["confidence_score"] == 70
    assert feed_intel._freshness(row(confidence_score="cao"), {}, NOW)["confidence_score"] == 65, "chuỗi không phải điểm; dùng điểm gốc của nguồn"
    assert feed_intel._freshness(row(confidence_score=True), {}, NOW)["confidence_score"] == 65, "boolean không phải điểm; dùng điểm gốc của nguồn"
    assert feed_intel._freshness(row(confidence_score=500), {}, NOW)["confidence_score"] == 100
    assert feed_intel._freshness(row(confidence_score=-9), {}, NOW)["confidence_score"] == 0


def test_stale_means_the_local_data_expired_not_that_the_indicator_stopped_being_bad():
    stale = feed_intel._freshness(row(expires_at=int(NOW - 3 * DAY)), {}, NOW)
    assert stale["stale"] is True and stale["expires_at"] == int(NOW - 3 * DAY)
    fresh = feed_intel._freshness(row(expires_at=int(NOW + 3 * DAY)), {}, NOW)
    assert fresh["stale"] is False
    assert feed_intel._freshness(row(expires_at=int(NOW)), {}, NOW)["stale"] is False, "đúng lúc hết hạn chưa tính là quá hạn"


def test_a_row_without_expires_at_falls_back_to_the_last_sync_plus_the_source_ttl():
    # blocklist có TTL 30 ngày: đồng bộ cuối 40 ngày trước thì đã quá hạn 10 ngày; 20 ngày trước thì còn hạn.
    old = feed_intel._freshness(row(source="blocklist"), {"blocklist": NOW - 40 * DAY}, NOW)
    assert old["stale"] is True and old["expires_at"] == int(NOW - 10 * DAY)
    assert feed_intel._freshness(row(source="blocklist"), {"blocklist": NOW - 20 * DAY}, NOW)["stale"] is False
    # nguồn không có TTL riêng: 180 ngày
    assert feed_intel._freshness(row(source="nguon_la"), {"nguon_la": NOW - 179 * DAY}, NOW)["stale"] is False
    assert feed_intel._freshness(row(source="nguon_la"), {"nguon_la": NOW - 181 * DAY}, NOW)["stale"] is True
    # không biết lần đồng bộ cũng không có expires_at thì không kết luận quá hạn
    assert feed_intel._freshness(row(source="blocklist"), {}, NOW)["stale"] is False


def test_a_stored_expires_at_beats_the_computed_one():
    got = feed_intel._freshness(row(source="blocklist", expires_at=int(NOW + 100 * DAY)), {"blocklist": NOW - 400 * DAY}, NOW)
    assert got["stale"] is False and got["expires_at"] == int(NOW + 100 * DAY)


# ── Dòng hiển thị ───────────────────────────────────────────────────────────────────────────────────────────

def match(**extra):
    base = {"confidence_score": 85, "effective_confidence": 85, "age_days": None, "half_life_days": 30, "stale": False, "expires_at": None}
    base.update(extra)
    return base


def test_rows_for_an_undecayed_listing_are_just_the_score():
    assert feed_intel.freshness_rows(match(), NOW) == {"Effective Confidence": "85/100"}


def test_rows_explain_why_the_confidence_went_down():
    rows = feed_intel.freshness_rows(match(effective_confidence=21, age_days=60.0, half_life_days=30), NOW)
    assert rows == {"Effective Confidence": "21/100 (base 85, decayed over 60 days, half-life 30 days)"}
    assert feed_intel.freshness_rows(match(effective_confidence=60, age_days=12.5, half_life_days=7), NOW)["Effective Confidence"] \
        == "60/100 (base 85, decayed over 12.5 days, half-life 7 days)"


def test_rows_warn_only_when_the_data_is_stale():
    rows = feed_intel.freshness_rows(match(stale=True, expires_at=int(NOW - 3 * DAY)), NOW)
    assert rows["Data Freshness"].startswith("Stale: this local feed was not refreshed before its expiry 3 days ago.")
    assert "Settings -> Feeds" in rows["Data Freshness"]
    assert "Data Freshness" not in feed_intel.freshness_rows(match(stale=False), NOW)
    assert feed_intel.freshness_rows(match(stale=True, expires_at=None), NOW)["Data Freshness"].startswith("Stale: this local feed was not refreshed before its expiry.")


@pytest.mark.parametrize("odd", [None, {}, [], "x", {"effective_confidence": None}, {"effective_confidence": "85", "confidence_score": "85"}])
def test_rows_ignore_matches_from_an_older_result_shape(odd):
    assert feed_intel.freshness_rows(odd, NOW) == {}


# ── Với một DB thật ─────────────────────────────────────────────────────────────────────────────────────────

class Seed:
    """Dựng dữ liệu cho một DB feed tạm."""

    def __init__(self, conn):
        self.conn = conn

    def source(self, source_id, synced_days_ago=None):
        self.conn.execute("INSERT OR REPLACE INTO feed_sources (id, name, last_success) VALUES (?, ?, ?)",
                          (source_id, source_id, "" if synced_days_ago is None else iso(synced_days_ago * DAY)))

    def indicator(self, source_id, kind, value, category="", confidence="", first="", last="", score=80, expires_in_days=None):
        expires = None if expires_in_days is None else int(time.time() + expires_in_days * DAY)
        self.conn.execute(
            "INSERT INTO feed_indicators (source, indicator_type, value, normalized_value, category, confidence, first_seen, last_seen,"
            " metadata_json, confidence_score, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, ?)",
            (source_id, kind, value, value.lower(), category, confidence, first, last, score, expires))

    def network(self, source_id, cidr, asn="", category=""):
        self.conn.execute("INSERT INTO feed_networks (source, cidr, prefix_length, asn, category) VALUES (?, ?, 24, ?, ?)", (source_id, cidr, asn, category))

    def commit(self):
        self.conn.commit()


@pytest.fixture
def db(tmp_path, monkeypatch):
    path = str(tmp_path / "feeds.db")
    monkeypatch.setattr(feed_intel, "FEED_DB_PATH", path)  # match_*() không truyền conn cũng đọc DB tạm, không đụng backend/data
    feed_intel.init_db(path)
    conn = feed_intel.connect(path)
    yield Seed(conn)
    conn.close()


def test_an_ip_match_carries_the_decayed_confidence_and_the_freshness_fields(db):
    db.source("blocklist", synced_days_ago=14)
    db.indicator("blocklist", "ip", IP, category="ssh", expires_in_days=16)
    db.commit()
    (hit,) = feed_intel.match_ip(IP, conn=db.conn)["matches"]
    assert hit["source"] == "blocklist" and hit["category"] == "ssh"
    assert hit["confidence_score"] == 80
    assert hit["age_days"] == pytest.approx(14.0, abs=0.1)
    assert hit["half_life_days"] == 7
    assert hit["effective_confidence"] == 20, "14 ngày = hai nửa đời: 80 -> 20"
    assert hit["stale"] is False and isinstance(hit["expires_at"], int)


def test_an_indicator_timestamp_older_than_the_sync_wins(db):
    db.source("threatfox", synced_days_ago=1)
    db.indicator("threatfox", "ip", IP, last=iso(120 * DAY), score=90, expires_in_days=100)
    db.commit()
    (hit,) = feed_intel.match_ip(IP, conn=db.conn)["matches"]
    assert hit["age_days"] == pytest.approx(120.0, abs=0.1)
    assert hit["effective_confidence"] == 22, "120 ngày = hai nửa đời (60 ngày) của ThreatFox: 90 -> 22"


def test_a_source_that_stopped_syncing_is_flagged_stale(db):
    db.source("blocklist", synced_days_ago=45)
    db.indicator("blocklist", "ip", IP, expires_in_days=-15)  # đồng bộ cách đây 45 ngày, TTL 30 ngày
    db.commit()
    (hit,) = feed_intel.match_ip(IP, conn=db.conn)["matches"]
    assert hit["stale"] is True
    assert hit["effective_confidence"] < 5, "45 ngày so với nửa đời 7 ngày"


def test_a_domain_match_works_and_decays(db):
    # Trước đây match_domain ném AttributeError ('sqlite3.Row' không có get) ở mọi lần khớp.
    db.source("stevenblack", synced_days_ago=180)
    db.indicator("stevenblack", "domain", "Evil.Example", category="malware", score=70, expires_in_days=-120)
    db.commit()
    (hit,) = feed_intel.match_domain("evil.example.", conn=db.conn)["matches"]
    assert (hit["source"], hit["indicator_type"], hit["value"], hit["category"]) == ("stevenblack", "domain", "Evil.Example", "malware")
    assert hit["half_life_days"] == 180 and hit["effective_confidence"] == 35
    assert hit["stale"] is True
    assert feed_intel.match_domain("other.example", conn=db.conn) == {"matches": []}
    assert feed_intel.match_domain("", conn=db.conn) == {"matches": []}


def test_a_network_match_has_a_base_confidence_from_its_source_and_a_ttl_based_expiry(db):
    db.source("spamhaus", synced_days_ago=60)
    db.network("spamhaus", "198.51.100.0/24", asn="AS64500", category="drop")
    db.commit()
    (hit,) = feed_intel.match_ip(NET_IP, conn=db.conn)["matches"]
    assert (hit["indicator_type"], hit["network"], hit["asn"]) == ("network", "198.51.100.0/24", "AS64500")
    assert hit["confidence_score"] == 85, "feed_networks không có cột điểm: lấy điểm gốc của nguồn"
    assert hit["age_days"] == pytest.approx(60.0, abs=0.1) and hit["half_life_days"] == 180
    assert hit["effective_confidence"] == 67
    assert hit["stale"] is True, "đồng bộ cuối 60 ngày trước, TTL của Spamhaus là 30 ngày"


def test_an_asn_match_works(db):
    # Trước đây match_asn cũng ném AttributeError ở mọi lần khớp.
    db.network("spamhaus", "198.51.100.0/24", asn="AS64500", category="drop")
    db.commit()
    (hit,) = feed_intel.match_asn("64500", conn=db.conn)["matches"]
    assert (hit["source"], hit["value"], hit["category"]) == ("spamhaus", "AS64500", "drop")
    assert feed_intel.match_asn("AS1", conn=db.conn) == {"matches": []}


def test_a_source_that_never_synced_has_no_sync_age(db):
    db.source("blocklist")  # last_success rỗng
    db.indicator("blocklist", "ip", IP)
    db.commit()
    (hit,) = feed_intel.match_ip(IP, conn=db.conn)["matches"]
    assert hit["age_days"] is None and hit["effective_confidence"] == 80 and hit["stale"] is False


def test_a_missing_feed_sources_table_is_not_fatal(tmp_path):
    path = str(tmp_path / "bare.db")
    conn = feed_intel.connect(path)
    conn.execute("CREATE TABLE feed_indicators (id INTEGER PRIMARY KEY, source TEXT, indicator_type TEXT, value TEXT, normalized_value TEXT,"
                 " category TEXT, confidence TEXT, first_seen TEXT, last_seen TEXT, metadata_json TEXT)")
    conn.execute("CREATE TABLE feed_networks (id INTEGER PRIMARY KEY, source TEXT, cidr TEXT, prefix_length INTEGER, asn TEXT, category TEXT, metadata_json TEXT)")
    conn.execute("INSERT INTO feed_indicators (source, indicator_type, value, normalized_value, category, confidence, first_seen, last_seen, metadata_json)"
                 " VALUES ('blocklist', 'ip', ?, ?, '', '', '', '', '{}')", (IP, IP))
    conn.commit()
    (hit,) = feed_intel.match_ip(IP, conn=conn)["matches"]
    assert hit["confidence_score"] == 65 and hit["effective_confidence"] == 65 and hit["age_days"] is None
    conn.close()


# ── Thẻ "Nguồn uy tín" ──────────────────────────────────────────────────────────────────────────────────────

def test_the_card_puts_the_confidence_rows_right_after_the_timestamps_and_before_the_metadata(monkeypatch):
    hit = {"source": "blocklist", "category": "ssh", "value": IP, "confidence": "high", "first_seen": "2027-01-01", "last_seen": "2027-01-10",
           "metadata": {"service": "ssh", "attacks": "12"}, "confidence_score": 80, "effective_confidence": 20, "age_days": 14.0,
           "half_life_days": 7, "stale": True, "expires_at": int(time.time() - 2 * DAY)}
    monkeypatch.setattr("feed_intel.match_ip", lambda ip: {"matches": [hit]})
    card = intel_query._query_reputation_feeds_ip(IP)
    assert list(card) == ["blocklist (ssh)"]
    keys = list(card["blocklist (ssh)"])
    assert keys == ["Value", "Network", "ASN", "Confidence", "First Seen", "Last Seen", "Effective Confidence", "Data Freshness", "service", "attacks"]
    body = card["blocklist (ssh)"]
    assert body["Effective Confidence"] == "20/100 (base 80, decayed over 14 days, half-life 7 days)"
    assert body["Data Freshness"].startswith("Stale:")
    assert body["Value"] == IP and body["Network"] is None and body["ASN"] is None


def test_the_card_shows_which_network_matched(monkeypatch):
    hit = {"source": "spamhaus", "category": "drop", "value": NET_IP, "network": "198.51.100.0/24", "asn": "AS64500", "metadata": {},
           "confidence_score": 85, "effective_confidence": 85, "age_days": 1.0, "half_life_days": 180, "stale": False, "expires_at": None}
    monkeypatch.setattr("feed_intel.match_ip", lambda ip: {"matches": [hit]})
    body = intel_query._query_reputation_feeds_ip(NET_IP)["spamhaus (drop)"]
    assert (body["Network"], body["ASN"], body["Effective Confidence"]) == ("198.51.100.0/24", "AS64500", "85/100")
    assert "Data Freshness" not in body


def test_the_domain_card_is_built_the_same_way(monkeypatch):
    hit = {"source": "stevenblack", "category": "malware", "value": "evil.example", "confidence": "", "first_seen": "", "last_seen": "", "metadata": {},
           "confidence_score": 70, "effective_confidence": 70, "age_days": None, "half_life_days": 180, "stale": False, "expires_at": None}
    monkeypatch.setattr("feed_intel.match_domain", lambda domain: {"matches": [hit]})
    card = intel_query._query_reputation_feeds_domain("evil.example")
    assert list(card) == ["stevenblack (malware)"] and card["stevenblack (malware)"]["Effective Confidence"] == "70/100"


def test_a_match_from_an_older_shape_still_renders(monkeypatch):
    hit = {"source": "tor", "value": IP, "confidence": "", "first_seen": "", "last_seen": "", "metadata": {}}
    monkeypatch.setattr("feed_intel.match_ip", lambda ip: {"matches": [hit]})
    assert list(intel_query._query_reputation_feeds_ip(IP)["tor"]) == ["Value", "Network", "ASN", "Confidence", "First Seen", "Last Seen"]


def test_no_match_and_failures_keep_their_old_shapes(monkeypatch):
    monkeypatch.setattr("feed_intel.match_ip", lambda ip: {"matches": []})
    assert intel_query._query_reputation_feeds_ip(IP) == {"matches": [], "note": "No local feed intelligence found."}
    monkeypatch.setattr("feed_intel.match_domain", lambda domain: {"matches": []})
    assert intel_query._query_reputation_feeds_domain("a.example") == {"matches": [], "note": "No local feed intelligence found."}

    def boom(value):
        raise RuntimeError("ổ đĩa lỗi")
    monkeypatch.setattr("feed_intel.match_ip", boom)
    assert intel_query._query_reputation_feeds_ip(IP) == {"error": "Local feed query failed: ổ đĩa lỗi"}


def test_the_card_end_to_end_over_a_real_database(db):
    db.source("blocklist", synced_days_ago=14)
    db.source("spamhaus", synced_days_ago=1)
    db.source("stevenblack", synced_days_ago=1)
    db.indicator("blocklist", "ip", IP, category="ssh", confidence="medium", expires_in_days=16)
    db.indicator("stevenblack", "domain", "evil.example", category="malware", score=70, expires_in_days=59)
    db.network("spamhaus", "203.0.113.0/24", asn="AS64500", category="drop")
    db.commit()
    card = intel_query._query_reputation_feeds_ip(IP)
    assert set(card) == {"blocklist (ssh)", "spamhaus (drop)"}
    assert card["blocklist (ssh)"]["Effective Confidence"] == "20/100 (base 80, decayed over 14 days, half-life 7 days)"
    assert card["blocklist (ssh)"]["Confidence"] == "medium"
    assert "Data Freshness" not in card["blocklist (ssh)"]
    assert (card["spamhaus (drop)"]["Network"], card["spamhaus (drop)"]["ASN"]) == ("203.0.113.0/24", "AS64500")
    assert card["spamhaus (drop)"]["Effective Confidence"].startswith("85/100") or card["spamhaus (drop)"]["Effective Confidence"].startswith("84/100")
    domain = intel_query._query_reputation_feeds_domain("EVIL.example")
    assert domain["stevenblack (malware)"]["Value"] == "evil.example"
    assert domain["stevenblack (malware)"]["Effective Confidence"].startswith("70/100") or domain["stevenblack (malware)"]["Effective Confidence"].startswith("69/100")
    assert intel_query._query_reputation_feeds_domain("clean.example") == {"matches": [], "note": "No local feed intelligence found."}
