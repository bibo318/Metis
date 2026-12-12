"""Kho sighting (ioc_store): chuẩn hóa IOC, ghi nhận, tóm tắt, xóa, giới hạn và truy cập đồng thời."""
import ipaddress
import os
import sqlite3
import subprocess
import threading
import time

import pytest

import ioc_store as store
import stix_export


def sight(value="203.0.113.9", user="u1", name="alice", note=""):
    return store.record(value, user, name, note)


def stored_rows(sql="SELECT * FROM ioc_sightings ORDER BY id"):
    """Đọc thẳng bảng (kiểm tra thứ mà API không trả ra: user_id và type)."""
    conn = store.connect()
    try:
        return [dict(row) for row in conn.execute(sql)]
    finally:
        conn.close()


# ── Chuẩn hóa ───────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("raw, expected", [
    ("203.0.113.9", ("203.0.113.9", "ip")),
    ("  203.0.113.9\n", ("203.0.113.9", "ip")),
    ("2001:DB8:0:0:0:0:0:1", ("2001:db8::1", "ip")),
    ("[2001:db8::1]", ("2001:db8::1", "ip")),
    ("::ffff:203.0.113.9", ("::ffff:203.0.113.9", "ip")),
    ("D41D8CD98F00B204E9800998ECF8427E", ("d41d8cd98f00b204e9800998ecf8427e", "hash")),
    ("a" * 40, ("a" * 40, "hash")),
    ("A" * 56, ("a" * 56, "hash")),     # SHA-224
    ("b" * 64, ("b" * 64, "hash")),
    ("c" * 96, ("c" * 96, "hash")),     # SHA-384
    ("d" * 128, ("d" * 128, "hash")),
    ("Evil.Example.COM", ("evil.example.com", "domain")),
    ("evil.example.com.", ("evil.example.com", "domain")),
    ("xn--bcher-kva.example", ("xn--bcher-kva.example", "domain")),
    ("HTTP://Evil.Example.COM:8080/Path/Case?Q=1#Frag", ("http://evil.example.com:8080/Path/Case?Q=1#Frag", "url")),
    ("https://evil.example/a%20b?x=%41", ("https://evil.example/a%20b?x=%41", "url")),   # % hợp lệ trong URL
    ("ftp://203.0.113.9/payload.bin", ("ftp://203.0.113.9/payload.bin", "url")),
    ("http://evil.example", ("http://evil.example", "url")),
])
def test_normalize_accepts_supported_iocs(raw, expected):
    assert store.normalize(raw) == expected


@pytest.mark.parametrize("raw", [
    None, 123, b"203.0.113.9", [], "", "   ", "not an ioc", "999.1.1.1", "999.1.1.10", "1.2.3",
    "203.0.113.9%eth0", "fe80::1%eth0",                    # zone id không phải IOC
    "a" * 31, "a" * 33, "g" * 32,                            # độ dài/ký tự hex sai
    "http://", "http:// ", "http:///path", "http://exa mple.com",
    "evil.example.com\x00", "evil\u202e.example.com", "http://evil.example/\x1b[31m",   # điều khiển/định dạng
    "user@example.com", "CVE-2024-12345", "AS13335", "10.0.0.0/8", "localhost", "evil_.example.com",
    "https://" + "a" * 2050, "a" * 2049 + ".com",
])
def test_normalize_rejects_everything_else(raw):
    assert store.normalize(raw) is None


def long_domain(total):
    """Tên miền dài đúng `total` ký tự: ba nhãn 63 ký tự, một nhãn đệm rồi ".com"."""
    head = ".".join(["a" * 63] * 3)
    return f"{head}.{'b' * (total - len(head) - len('.') - len('.com'))}.com"


def test_name_and_url_length_limits_are_exact():
    assert len(long_domain(253)) == 253 and len(long_domain(254)) == 254
    assert store.normalize(long_domain(253)) == (long_domain(253), "domain")
    assert store.normalize(long_domain(254)) is None
    prefix = "https://example.com/"
    url = prefix + "x" * (2048 - len(prefix))
    assert len(url) == 2048
    assert store.normalize(url) == (url, "url")
    assert store.normalize(url + "x") is None


@pytest.mark.parametrize("host, ok", [
    ("a" * 63 + ".com", True), ("a" * 64 + ".com", False),               # nhãn tối đa 63 ký tự
    ("example." + "a" * 63, True), ("example." + "a" * 64, False),       # TLD chữ cái tối đa 63
    ("example.co", True), ("example.c", False), ("example.1", False),    # TLD tối thiểu 2 chữ cái, không phải số
    ("example.xn--p1ai", True), ("example.xn--", False),                 # TLD punycode
    ("example.xn--" + "a" * 59, True), ("example.xn--" + "a" * 60, False),
    ("-bad.example", False), ("bad-.example", False), ("ok-1.example", True),
])
def test_domain_label_and_tld_rules_match_the_stix_indicator_rules(host, ok):
    assert (store.normalize(host) is not None) == ok, host
    assert (stix_export._classify(host) is not None) == ok, host   # cùng quy tắc với indicator STIX


@pytest.mark.parametrize("raw", [
    "http://evil.example/a\u200bb",          # ký tự rộng bằng không (định dạng) trong đường dẫn
    "http://evil.example/\u202eexe.txt",     # đảo chiều chữ
    "http://evil.example/\ufeffx",           # BOM
    "http://evil\u200b.example/",            # trong tên máy chủ
    "a" + "g" * 31, "0" * 31 + "g", "0" * 32 + "g" * 8,           # hex ở đầu nhưng không phải hash
    ipaddress.ip_address("203.0.113.9"), ipaddress.ip_address("2001:db8::1"),   # đối tượng, không phải chuỗi
])
def test_normalize_rejects_hidden_characters_partial_hex_and_non_strings(raw):
    assert store.normalize(raw) is None


@pytest.mark.parametrize("raw", [
    "203.0.113.9", "2001:DB8::1", "d41d8cd98f00b204e9800998ecf8427e", "Evil.Example.COM.", "evil.example",
    "HTTP://Evil.Example/Path?q=1", "[2001:db8::1]",
])
def test_normalize_is_idempotent(raw):
    first = store.normalize(raw)
    assert first is not None and store.normalize(first[0]) == first


@pytest.mark.parametrize("raw", [
    "203.0.113.9", "2001:db8::1", "2001:DB8:0:0:0:0:0:1", "d41d8cd98f00b204e9800998ecf8427e", "A" * 40, "e" * 64, "f" * 128,
    "Evil.Example.COM", "evil.example.com", "http://Evil.Example/Path?q=1", "https://203.0.113.9:8443/x",
])
def test_sighting_key_matches_the_stix_indicator_name(raw):
    """STIX tra sighting bằng tên indicator (giá trị chuẩn hóa của stix_export): hai bên phải ra cùng một khóa."""
    classified = stix_export._classify(raw)
    assert classified is not None, raw
    assert store.normalize(classified[0]) == store.normalize(raw)


def test_documented_limits_are_pinned():
    """docs/ioc-lookup.md (có test_readme_docs.py canh), sighting.js và các test API nêu đúng những con số này; đổi một con số là phải sửa cả ba chỗ."""
    assert store.MAX_PER_VALUE == 500
    assert store.MAX_NOTE_LENGTH == 500
    assert store.MAX_VALUE_LENGTH == 2048
    assert store.MAX_VALUES_PER_SUMMARY == 200
    assert store.LIST_LIMIT_MAX == 200
    assert store.RECENT_LIMIT == 5
    assert store.DEDUP_WINDOW_SECONDS == 30


# ── Ghi nhận và tóm tắt ─────────────────────────────────────────────────────────────────────────────────────

def test_a_first_sighting_is_summarised(ioc_db):
    row, created = sight(note="EDR alert trên host WS-042")
    assert created is True
    assert set(row) == {"id", "username", "note", "seen_at", "mine"}   # không lộ user_id
    assert row["username"] == "alice" and row["note"] == "EDR alert trên host WS-042"
    assert row["seen_at"] == "2027-01-15T08:00:00Z" and row["mine"] is True

    summary = store.summarize(["203.0.113.9"], viewer_id="u1")["203.0.113.9"]
    assert summary["value"] == "203.0.113.9" and summary["type"] == "ip" and summary["count"] == 1
    assert summary["first_seen"] == summary["last_seen"] == "2027-01-15T08:00:00Z"
    assert summary["recent"] == [row]


def test_mine_depends_on_the_viewer(ioc_db):
    sight()
    assert store.summarize(["203.0.113.9"], viewer_id="u1")["203.0.113.9"]["recent"][0]["mine"] is True
    assert store.summarize(["203.0.113.9"], viewer_id="u2")["203.0.113.9"]["recent"][0]["mine"] is False
    assert store.summarize(["203.0.113.9"])["203.0.113.9"]["recent"][0]["mine"] is False


def test_counts_first_and_last_seen_and_newest_first_order(ioc_db):
    for index in range(7):
        sight(note=f"lần {index}")
        ioc_db.advance(3600)
    summary = store.summarize(["203.0.113.9"])["203.0.113.9"]
    assert summary["count"] == 7
    assert summary["first_seen"] == "2027-01-15T08:00:00Z"
    assert summary["last_seen"] == "2027-01-15T14:00:00Z"
    assert [r["note"] for r in summary["recent"]] == ["lần 6", "lần 5", "lần 4", "lần 3", "lần 2"]   # RECENT_LIMIT = 5


def test_equal_timestamps_keep_the_newest_insert_first(ioc_db):
    sight(note="một")
    sight(note="hai")
    sight(note="ba")
    assert [r["note"] for r in store.summarize(["203.0.113.9"])["203.0.113.9"]["recent"]] == ["ba", "hai", "một"]


def test_spellings_of_one_ioc_share_a_counter_and_summaries_use_the_callers_strings(ioc_db):
    sight("EVIL.example.com.", note="a")
    sight("evil.example.com", note="b")
    out = store.summarize(["EVIL.example.com.", "evil.example.com", "evil.example.com"])
    assert set(out) == {"EVIL.example.com.", "evil.example.com"}
    assert out["EVIL.example.com."]["count"] == out["evil.example.com"]["count"] == 2
    assert out["evil.example.com"]["value"] == "evil.example.com" and out["evil.example.com"]["type"] == "domain"


def test_summary_covers_valid_unseen_iocs_and_leaves_out_the_rest(ioc_db):
    sight("203.0.113.9")
    out = store.summarize(["203.0.113.9", "198.51.100.7", "not an ioc", "", 42, None, "CVE-2024-1"])
    assert set(out) == {"203.0.113.9", "198.51.100.7"}
    assert out["198.51.100.7"] == {"value": "198.51.100.7", "type": "ip", "count": 0,
                                   "first_seen": None, "last_seen": None, "recent": []}
    assert store.summarize([]) == {} and store.summarize(["nope"]) == {}


def test_summaries_of_different_iocs_do_not_mix(ioc_db):
    sight("203.0.113.9", note="ip")
    sight("evil.example", note="miền")
    sight("http://evil.example/x", note="url")
    out = store.summarize(["203.0.113.9", "evil.example", "http://evil.example/x"])
    assert {k: v["count"] for k, v in out.items()} == {"203.0.113.9": 1, "evil.example": 1, "http://evil.example/x": 1}
    assert [r["note"] for r in out["evil.example"]["recent"]] == ["miền"]


def test_a_large_batch_is_answered_in_one_call(ioc_db):
    hits = [f"203.0.{n // 250}.{n % 250 + 1}" for n in range(900)]
    sight(hits[0], note="đầu")
    sight(hits[-1], note="cuối")
    out = store.summarize(hits)   # vượt xa một lô tham số SQL
    assert len(out) == 900 and out[hits[0]]["count"] == 1 and out[hits[-1]]["count"] == 1 and out[hits[5]]["count"] == 0
    assert set(store.totals(hits)) == {hits[0], hits[-1]}


def test_data_survives_a_restart(ioc_db):
    sight(note="giữ lại")
    store._ready_for = None   # như một tiến trình mới: khởi tạo schema lại phải không xóa gì
    assert store.summarize(["203.0.113.9"])["203.0.113.9"]["count"] == 1


# ── Ghi chú, người ghi và đầu vào sai ─────────────────────────────────────────────────────────────────────────

def test_notes_are_made_single_line_and_invisible_characters_dropped(ioc_db):
    row, _ = sight(note="  host\tWS-042\r\n  log\x00 proxy\u202e  ")
    assert row["note"] == "host WS-042 log proxy"
    assert sight(note=None, value="198.51.100.7")[0]["note"] == ""


def test_note_length_limit(ioc_db):
    assert sight(note="ă" * store.MAX_NOTE_LENGTH)[0]["note"] == "ă" * store.MAX_NOTE_LENGTH
    with pytest.raises(store.InvalidSighting):
        sight(note="x" * (store.MAX_NOTE_LENGTH + 1), value="198.51.100.7")
    assert store.summarize(["198.51.100.7"])["198.51.100.7"]["count"] == 0   # bị từ chối thì không để lại dòng nào


@pytest.mark.parametrize("bad", ["", "not an ioc", "CVE-2024-1234", "999.1.1.1", None, 7])
def test_unsupported_iocs_are_rejected(ioc_db, bad):
    with pytest.raises(store.InvalidSighting):
        store.record(bad, "u1", "alice")
    assert issubclass(store.InvalidSighting, ValueError)


def test_a_missing_username_falls_back_to_the_user_id(ioc_db):
    assert store.record("203.0.113.9", "u7", "  ")[0]["username"] == "u7"


def test_the_stored_row_holds_the_canonical_value_and_type(ioc_db):
    sight("HTTP://Evil.Example/Path", note="a")
    sight("D41D8CD98F00B204E9800998ECF8427E", note="b")
    sight("Evil.Example.COM.", note="c")
    sight("2001:DB8:0:0:0:0:0:1", note="d")
    assert [(r["value"], r["type"]) for r in stored_rows()] == [
        ("http://evil.example/Path", "url"), ("d41d8cd98f00b204e9800998ecf8427e", "hash"),
        ("evil.example.com", "domain"), ("2001:db8::1", "ip"),
    ]


def test_long_names_are_cut_and_long_user_ids_still_match_their_owner(ioc_db):
    assert store.record("203.0.113.9", "u1", "n" * 300)[0]["username"] == "n" * 128
    long_id = "u" * 300
    row, _ = store.record("203.0.113.9", long_id, "alice", "x")
    assert row["mine"] is True
    assert max(len(r["user_id"]) for r in stored_rows()) == 128    # cột không phình theo đầu vào
    assert store.summarize(["203.0.113.9"], long_id)["203.0.113.9"]["recent"][0]["mine"] is True
    assert store.list_for("203.0.113.9", viewer_id=long_id)["sightings"][0]["mine"] is True
    assert store.record("203.0.113.9", long_id, "alice", "x")[1] is False      # bấm đúp vẫn nhận ra cùng một người
    assert store.delete(row["id"], long_id) == "203.0.113.9"                   # chủ bản ghi vẫn xóa được


def test_chunks_cover_every_item_exactly_once():
    items = [str(n) for n in range(10)]
    for size in (1, 2, 3, 5, 10, 11):
        chunks = list(store._chunks(items, size))
        assert [item for chunk in chunks for item in chunk] == items, size
        assert all(chunks) and all(len(chunk) <= size for chunk in chunks), size
    assert list(store._chunks([], 3)) == []


def test_every_value_is_answered_when_the_batch_spans_several_sql_chunks(ioc_db, monkeypatch):
    monkeypatch.setattr(store, "_SQL_CHUNK", 3)
    hits = [f"203.0.113.{n}" for n in range(1, 11)]
    for n, hit in enumerate(hits):
        for _ in range(n + 1):
            sight(hit, note=f"n{_}")
    out = store.summarize(hits)
    assert {hit: out[hit]["count"] for hit in hits} == {hit: n + 1 for n, hit in enumerate(hits)}
    assert {hit: row["count"] for hit, row in store.totals(hits).items()} == {hit: n + 1 for n, hit in enumerate(hits)}


def test_lookups_by_value_use_the_index(ioc_db):
    sight()
    conn = store.connect()
    try:
        plan = " ".join(str(row["detail"]) for row in conn.execute(
            "EXPLAIN QUERY PLAN SELECT * FROM ioc_sightings WHERE value = ? ORDER BY seen_at DESC, id DESC LIMIT 5", ("x",)))
    finally:
        conn.close()
    assert "idx_ioc_sightings_value" in plan and "TEMP B-TREE" not in plan.upper(), plan


def test_reads_are_not_blocked_by_a_writer(ioc_db):
    sight(note="x")
    writer = sqlite3.connect(store.DB_PATH, timeout=1, isolation_level=None)
    writer.execute("BEGIN IMMEDIATE")      # một lần ghi đang giữ khóa ghi
    try:
        started = time.monotonic()
        assert store.summarize(["203.0.113.9"])["203.0.113.9"]["count"] == 1
        assert store.totals(["203.0.113.9"])["203.0.113.9"]["count"] == 1
        assert store.list_for("203.0.113.9")["count"] == 1
        assert time.monotonic() - started < 2, "đọc phải chạy ngay (WAL), không chờ khóa ghi"
    finally:
        writer.execute("ROLLBACK")
        writer.close()


# ── Trùng lặp và trần ───────────────────────────────────────────────────────────────────────────────────────

def test_the_same_person_pressing_twice_counts_once(ioc_db):
    first, created_first = sight(note="x")
    ioc_db.advance(store.DEDUP_WINDOW_SECONDS)   # đúng mép cửa sổ vẫn là trùng
    again, created_again = sight(note="x")
    assert (created_first, created_again) == (True, False)
    assert again == first
    assert store.summarize(["203.0.113.9"])["203.0.113.9"]["count"] == 1


def test_after_the_window_a_new_sighting_is_recorded(ioc_db):
    sight(note="x")
    ioc_db.advance(store.DEDUP_WINDOW_SECONDS + 1)
    assert sight(note="x")[1] is True
    assert store.summarize(["203.0.113.9"])["203.0.113.9"]["count"] == 2


def test_the_double_press_window_is_thirty_seconds(ioc_db):
    sight(note="x")
    ioc_db.advance(29)
    assert sight(note="x")[1] is False        # 29 giây: vẫn là bấm đúp
    ioc_db.advance(2)
    assert sight(note="x")[1] is True         # 31 giây sau lần ghi đầu: lần ghi mới


def test_other_people_other_notes_and_other_iocs_are_never_duplicates(ioc_db):
    sight(note="x")
    assert sight(note="x", user="u2", name="bob")[1] is True
    assert sight(note="y")[1] is True
    assert sight(value="198.51.100.7", note="x")[1] is True
    assert store.summarize(["203.0.113.9"])["203.0.113.9"]["count"] == 3


def test_a_duplicate_reports_the_viewers_own_flag(ioc_db):
    sight(note="x", user="u1")
    twin, created = sight(note="x", user="u1")
    assert created is False and twin["mine"] is True


def test_per_ioc_cap(ioc_db, monkeypatch):
    monkeypatch.setattr(store, "MAX_PER_VALUE", 3)
    for n in range(3):
        sight(note=f"n{n}")
    with pytest.raises(store.LimitReached):
        sight(note="n3")
    assert sight(value="198.51.100.7")[1] is True                # IOC khác không bị ảnh hưởng
    assert store.summarize(["203.0.113.9"])["203.0.113.9"]["count"] == 3
    victim = store.summarize(["203.0.113.9"])["203.0.113.9"]["recent"][0]["id"]
    store.delete(victim, "u1")
    assert sight(note="n4")[1] is True                           # xóa một dòng là có chỗ trở lại


def test_a_duplicate_is_still_answered_when_the_cap_is_full(ioc_db, monkeypatch):
    monkeypatch.setattr(store, "MAX_PER_VALUE", 1)
    first, _ = sight(note="x")
    again, created = sight(note="x")        # bấm đúp lúc đã đầy: trả lại dòng đã có, không báo lỗi
    assert created is False and again == first


# ── Danh sách ───────────────────────────────────────────────────────────────────────────────────────────────

def test_list_for_returns_everything_newest_first(ioc_db):
    for n in range(8):
        sight(note=f"n{n}", user="u1" if n % 2 == 0 else "u2")
        ioc_db.advance(60)
    page = store.list_for("203.0.113.9", limit=50, viewer_id="u1")
    assert page["value"] == "203.0.113.9" and page["type"] == "ip" and page["count"] == 8
    assert [r["note"] for r in page["sightings"]] == [f"n{n}" for n in range(7, -1, -1)]
    assert [r["mine"] for r in page["sightings"]] == [False, True] * 4


@pytest.mark.parametrize("limit, expected", [(0, 1), (-5, 1), (3, 3), (5, 5), (10 ** 6, 5)])
def test_list_for_clamps_the_limit(ioc_db, monkeypatch, limit, expected):
    monkeypatch.setattr(store, "LIST_LIMIT_MAX", 5)   # thấp hơn số dòng để thấy trần có tác dụng
    for n in range(8):
        sight(note=f"n{n}")
    page = store.list_for("203.0.113.9", limit=limit)
    assert len(page["sightings"]) == expected
    assert page["count"] == 8     # tổng số lần ghi nhận, không phải số dòng đang trả về


def test_list_for_an_unseen_or_invalid_ioc(ioc_db):
    assert store.list_for("198.51.100.7")["sightings"] == []
    assert store.list_for("198.51.100.7")["count"] == 0
    with pytest.raises(store.InvalidSighting):
        store.list_for("nope")


def test_totals_only_cover_iocs_that_were_seen(ioc_db):
    sight("203.0.113.9", note="a")
    ioc_db.advance(120)
    sight("203.0.113.9", note="b")
    assert store.totals(["203.0.113.9", "198.51.100.7", "nope", ""]) == {
        "203.0.113.9": {"count": 2, "first_seen": "2027-01-15T08:00:00Z", "last_seen": "2027-01-15T08:02:00Z"}}
    assert store.totals([]) == {} and store.totals(["nope"]) == {}


# ── Xóa ─────────────────────────────────────────────────────────────────────────────────────────────────────

def test_the_author_can_delete_their_own_sighting(ioc_db):
    row, _ = sight(value="Evil.Example.", user="u1")
    assert store.delete(row["id"], "u1") == "evil.example"
    assert store.summarize(["evil.example"])["evil.example"]["count"] == 0


def test_someone_else_cannot_delete_but_an_admin_can(ioc_db):
    row, _ = sight(user="u1")
    with pytest.raises(store.NotAllowed):
        store.delete(row["id"], "u2")
    assert store.summarize(["203.0.113.9"])["203.0.113.9"]["count"] == 1
    assert store.delete(row["id"], "u2", is_admin=True) == "203.0.113.9"
    assert store.summarize(["203.0.113.9"])["203.0.113.9"]["count"] == 0


def test_deleting_an_unknown_or_already_deleted_id(ioc_db):
    row, _ = sight()
    store.delete(row["id"], "u1")
    for missing in (row["id"], 999999, 0):
        with pytest.raises(store.NotFound):
            store.delete(missing, "u1", is_admin=True)


def test_delete_leaves_other_sightings_alone(ioc_db):
    keep, _ = sight(note="giữ")
    drop, _ = sight(note="bỏ")
    store.delete(drop["id"], "u1")
    assert [r["note"] for r in store.summarize(["203.0.113.9"])["203.0.113.9"]["recent"]] == ["giữ"]
    assert keep["id"] != drop["id"]


# ── Nhiều luồng cùng ghi ────────────────────────────────────────────────────────────────────────────────────

def _run_threads(count, work):
    results, errors = [], []
    barrier = threading.Barrier(count)

    def runner(n):
        barrier.wait()
        try:
            results.append(work(n))
        except Exception as exc:   # noqa: BLE001 - thu lỗi để test báo lại
            errors.append(exc)

    threads = [threading.Thread(target=runner, args=(n,)) for n in range(count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    return results, errors


def test_concurrent_writers_do_not_lose_or_lock(ioc_db):
    results, errors = _run_threads(12, lambda n: sight(note=f"luồng {n}", user=f"u{n}", name=f"user{n}"))
    assert not errors and len(results) == 12
    assert store.summarize(["203.0.113.9"])["203.0.113.9"]["count"] == 12


def test_the_cap_holds_under_a_race(ioc_db, monkeypatch):
    monkeypatch.setattr(store, "MAX_PER_VALUE", 5)

    def work(n):
        try:
            return sight(note=f"luồng {n}")[1]
        except store.LimitReached:
            return "full"

    results, errors = _run_threads(12, work)
    assert not errors
    assert results.count(True) == 5 and results.count("full") == 7
    assert store.summarize(["203.0.113.9"])["203.0.113.9"]["count"] == 5


def test_identical_simultaneous_presses_count_once(ioc_db):
    results, errors = _run_threads(8, lambda n: sight(note="giống hệt")[1])
    assert not errors and results.count(True) == 1 and results.count(False) == 7
    assert store.summarize(["203.0.113.9"])["203.0.113.9"]["count"] == 1


# ── Kho dữ liệu thật không bị đưa lên git ─────────────────────────────────────────────────────────────────────

def test_the_real_database_file_is_git_ignored():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    try:
        done = subprocess.run(["git", "check-ignore", "-q", "backend/data/ioc_store.db"], cwd=root, timeout=30)
    except (OSError, subprocess.SubprocessError):
        pytest.skip("git không dùng được")
    if done.returncode == 128:
        pytest.skip("không phải kho git")
    assert done.returncode == 0
