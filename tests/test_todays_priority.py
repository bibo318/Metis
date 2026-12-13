"""Today's Intelligence: nhãn ưu tiên P1-P4, giai đoạn khai thác cục bộ (zero-day hay n-day), thống kê KEV 7 ngày và hình dạng dữ liệu mà dải KPI ở Trang chủ đọc.

Trang chủ đọc `priority_cves[].priority_label`, `stats.kev_last_7d`, `stats.pocs` và `health[]`; trước đây giao diện đọc những tên không có thật (`priority_label` chưa bao giờ được sinh,
`kev_count`, `poc_count`, `source_health`) nên bốn ô KPI luôn bằng 0 và mọi CVE mang nhãn P5. Bài này giữ cho hai phía khớp nhau.
"""
import datetime

import pytest

import pocindex_mod
import todays_intelligence as ti


def kev_item(cve, published="", added="", ransomware="Unknown", poc=0, **extra):
    """Một dòng của kev_items(): `published` rơi về ngày vào KEV khi thiếu ngày công bố, còn `cve_published` thì không."""
    return {"cve": cve, "title": f"{cve} title", "severity": "HIGH", "published": published or added, "cve_published": published, "kev_date_added": added,
            "vendor": "Vendor", "product": "Product", "known_ransomware": ransomware, "poc_count": poc, "epss": None, "epss_percentile": None, **extra}


def rows(kev=(), pocs=(), lanes=None):
    return {r["cve"]: r for r in ti.priority_cves({"items": list(kev)}, {"items": list(pocs)}, lanes or {}, limit=50)}


# ── Nhãn ưu tiên ────────────────────────────────────────────────────────────────

def test_a_kev_listing_with_public_exploit_code_is_p1():
    row = rows(kev=[kev_item("CVE-2026-0001", published="2026-01-01", added="2026-06-01", poc=3)])["CVE-2026-0001"]
    assert row["priority_label"] == "P1" and row["exploit_stage"] == "n_day_exploited" and row["recommended_action"] == "Patch and validate exposure"


def test_a_kev_listing_alone_is_p2():
    row = rows(kev=[kev_item("CVE-2026-0002", published="2026-01-01", added="2026-06-01")])["CVE-2026-0002"]
    assert row["priority_label"] == "P2" and row["exploit_stage"] == "n_day_exploited" and row["recommended_action"] == "Patch triage"


def test_known_ransomware_use_makes_a_kev_listing_p1_but_unknown_does_not():
    out = rows(kev=[kev_item("CVE-2026-0003", published="2026-01-01", added="2026-06-01", ransomware="Known"),
                    kev_item("CVE-2026-0004", published="2026-01-01", added="2026-06-01", ransomware="Unknown"),
                    kev_item("CVE-2026-0005", published="2026-01-01", added="2026-06-01", ransomware="")])
    assert [out[c]["priority_label"] for c in ("CVE-2026-0003", "CVE-2026-0004", "CVE-2026-0005")] == ["P1", "P2", "P2"]


def test_only_known_ransomware_use_adds_to_the_score():
    """CISA ghi "Unknown" cho gần như mọi dòng: chuỗi đó không rỗng nên trước đây vẫn được cộng điểm ransomware."""
    out = rows(kev=[kev_item("CVE-2026-0006", published="2026-01-01", added="2026-06-01", ransomware="Known"),
                    kev_item("CVE-2026-0007", published="2026-01-01", added="2026-06-01", ransomware="Unknown")])
    assert out["CVE-2026-0006"]["score"] - out["CVE-2026-0007"]["score"] == 20
    assert out["CVE-2026-0007"]["score"] == 60


@pytest.mark.parametrize("value,expected", [("Known", True), ("known", True), (" KNOWN ", True), ("Unknown", False), ("", False), (None, False), (1, False), (["Known"], False)])
def test_kev_ransomware_flag(value, expected):
    assert ti._kev_known_ransomware(value) is expected


def test_public_exploit_code_without_kev_is_p3():
    row = rows(pocs=[{"cve": "CVE-2026-0008", "description": "x"}])["CVE-2026-0008"]
    assert row["priority_label"] == "P3" and row["exploit_stage"] == "n_day_poc" and row["recommended_action"] == "Assess exposure"


def test_an_advisory_alone_is_p4_and_has_no_exploit_stage():
    row = rows(lanes={"nvd": {"items": [{"title": "CVE-2026-0009 is a flaw", "severity": "HIGH"}]}})["CVE-2026-0009"]
    assert row["priority_label"] == "P4" and row["exploit_stage"] == "" and row["recommended_action"] == "Monitor advisory"


def test_kev_beats_public_exploit_code_beats_an_advisory_when_one_cve_has_several_sources():
    out = rows(kev=[kev_item("CVE-2026-0010", published="2026-01-01", added="2026-06-01")], pocs=[{"cve": "CVE-2026-0010"}],
               lanes={"nvd": {"items": [{"title": "CVE-2026-0010", "severity": "HIGH"}]}})
    assert out["CVE-2026-0010"]["priority_label"] == "P1"  # KEV cộng PoC công khai
    assert out["CVE-2026-0010"]["sources"] == ["KEV", "PoC", "NVD"]


# ── Nghi zero-day từ dữ liệu cục bộ ─────────────────────────────────────────────

@pytest.mark.parametrize("lag,stage,label", [(-2, "zero_day_suspected", "P1"), (0, "zero_day_suspected", "P1"), (1, "zero_day_suspected", "P1"), (7, "zero_day_suspected", "P1"),
                                             (8, "n_day_exploited", "P2"), (90, "n_day_exploited", "P2")])
def test_a_kev_listing_within_a_week_of_publication_is_a_suspected_zero_day(lag, stage, label):
    published = datetime.date(2026, 10, 22)
    added = (published + datetime.timedelta(days=lag)).isoformat()
    row = rows(kev=[kev_item("CVE-2026-0011", published=published.isoformat(), added=added)])["CVE-2026-0011"]
    assert (row["exploit_stage"], row["priority_label"]) == (stage, label)


def test_a_suspected_zero_day_ranks_above_an_older_exploited_flaw_with_the_same_evidence():
    out = ti.priority_cves({"items": [kev_item("CVE-2026-0012", published="2025-01-01", added="2025-06-01"), kev_item("CVE-2026-0013", published="2026-10-22", added="2026-10-23")]},
                           {"items": []}, {}, limit=10)
    assert [r["cve"] for r in out] == ["CVE-2026-0013", "CVE-2026-0012"]
    assert out[0]["score"] - out[1]["score"] == 10


def test_a_missing_publication_date_is_never_a_zero_day():
    """`published` của dòng KEV rơi về ngày vào KEV khi thiếu ngày công bố; dùng nó để tính khoảng cách sẽ ra 0 ngày và gán nhầm nghi zero-day."""
    row = rows(kev=[kev_item("CVE-2026-0014", published="", added="2026-06-01")])["CVE-2026-0014"]
    assert row["cve_published"] == "" and row["kev_date_added"] == "2026-06-01"
    assert (row["exploit_stage"], row["priority_label"]) == ("n_day_exploited", "P2")


def test_a_row_without_a_kev_date_is_exploited_but_not_a_zero_day():
    row = rows(kev=[kev_item("CVE-2026-0015", published="2026-10-22", added="")])["CVE-2026-0015"]
    assert (row["exploit_stage"], row["priority_label"]) == ("n_day_exploited", "P2")


def test_the_dates_of_a_kev_row_survive_the_merge_with_other_sources():
    out = rows(kev=[kev_item("CVE-2026-0016", published="2026-10-22", added="2026-10-24")], pocs=[{"cve": "CVE-2026-0016"}], lanes={"msrc": {"items": [{"title": "CVE-2026-0016"}]}})
    assert (out["CVE-2026-0016"]["cve_published"], out["CVE-2026-0016"]["kev_date_added"]) == ("2026-10-22", "2026-10-24")
    assert out["CVE-2026-0016"]["exploit_stage"] == "zero_day_suspected"


def test_the_local_stage_comes_from_the_same_rules_as_the_signals_endpoint(monkeypatch):
    seen = []
    real = ti.cve_signals.assess

    def spy(local, *others):
        seen.append((local, others))
        return real(local, *others)

    monkeypatch.setattr(ti.cve_signals, "assess", spy)
    rows(kev=[kev_item("CVE-2026-0017", published="2026-10-22", added="2026-10-23", ransomware="Known", poc=2)])
    (local, others), = seen
    assert local == {"kev": {"date_added": "2026-10-23", "ransomware": True}, "pocs": {"total": 2}, "epss": None, "published": "2026-10-22"}
    assert others == ({}, {}, {}), "không gọi mạng: các nguồn từ xa để trống"


@pytest.mark.parametrize("value,flag", [("Known", True), ("Unknown", False), ("", False)])
def test_only_known_ransomware_use_reaches_the_signal_rules_as_a_flag(monkeypatch, value, flag):
    seen = []
    real = ti.cve_signals.assess
    monkeypatch.setattr(ti.cve_signals, "assess", lambda local, *others: (seen.append(local), real(local, *others))[1])
    rows(kev=[kev_item("CVE-2026-0018", published="2026-10-22", added="2026-10-23", ransomware=value)])
    assert seen[-1]["kev"]["ransomware"] is flag


def test_a_row_outside_kev_reaches_the_signal_rules_without_a_kev_entry(monkeypatch):
    seen = []
    real = ti.cve_signals.assess
    monkeypatch.setattr(ti.cve_signals, "assess", lambda local, *others: (seen.append(local), real(local, *others))[1])
    rows(pocs=[{"cve": "CVE-2026-0019"}])
    assert seen[-1]["kev"] is None and seen[-1]["pocs"] == {"total": 1} and seen[-1]["published"] == ""


# ── KEV mới trong 7 ngày ────────────────────────────────────────────────────────

def test_kev_added_within_counts_the_whole_catalog_not_the_visible_rows(monkeypatch):
    today = datetime.datetime.now(datetime.timezone.utc).date()

    def day(back):
        return (today - datetime.timedelta(days=back)).isoformat()

    catalog = {"CVE-A": {"date_added": day(0)}, "CVE-B": {"date_added": day(3)}, "CVE-C": {"date_added": day(7)}, "CVE-D": {"date_added": day(8)}, "CVE-E": {"date_added": day(400)},
               "CVE-F": {"date_added": ""}, "CVE-G": {}, "CVE-H": "2026-12-13", "CVE-I": None, "CVE-J": {"date_added": f"{day(2)}T10:00:00Z"}}
    monkeypatch.setattr(pocindex_mod, "state", {"kev": catalog})
    assert ti.kev_added_within(7) == 4  # A, B, C (đúng 7 ngày trước vẫn tính) và J (có kèm giờ)
    assert ti.kev_added_within(0) == 1
    assert ti.kev_added_within(500) == 6  # A, B, C, D, E và J; dòng rỗng, thiếu ngày hoặc không phải dict vẫn bị bỏ qua


def test_kev_added_within_is_zero_without_a_catalog(monkeypatch):
    for state in ({}, {"kev": None}, {"kev": {}}):
        monkeypatch.setattr(pocindex_mod, "state", state)
        assert ti.kev_added_within(7) == 0


# ── Hai ngày của một dòng KEV ───────────────────────────────────────────────────

def test_kev_items_keep_the_publication_date_and_the_kev_date_apart(monkeypatch):
    results = [{"cve": "CVE-2026-0020", "title": "t", "published": "2026-10-22", "kev_date_added": "2026-10-27", "kev_known_ransomware_campaign_use": "Known", "_allLinks": ["a", "b"]},
               {"cve": "CVE-2026-0021", "title": "t", "kev_date_added": "2026-10-28", "_allLinks": []}]
    monkeypatch.setattr(pocindex_mod, "search_poc", lambda *a, **k: {"total": 1762, "results": results})
    monkeypatch.setattr(pocindex_mod, "state", {"epss": {"CVE-2026-0020": [0.5, 0.9]}})
    first, second = ti.kev_items(limit=5)["items"]
    assert (first["published"], first["cve_published"], first["kev_date_added"], first["known_ransomware"], first["poc_count"], first["epss"]) == ("2026-10-22", "2026-10-22", "2026-10-27", "Known", 2, 0.5)
    assert (second["published"], second["cve_published"], second["kev_date_added"]) == ("2026-10-28", "", "2026-10-28")


# ── Hình dạng mà dải KPI của Trang chủ đọc ─────────────────────────────────────

@pytest.fixture
def quiet_dashboard(monkeypatch):
    """build_dashboard với mọi làn dữ liệu ngoài được thay bằng kết quả trống; mạng bị cấm."""
    def forbidden(*args, **kwargs):
        raise AssertionError("bài này không được gọi mạng")

    monkeypatch.setattr(ti.requests, "get", forbidden)
    monkeypatch.setattr(ti.requests, "post", forbidden)

    def empty(*args, **kwargs):
        return {"name": "x", "configured": True, "total": 0, "items": []}

    for name in ("github_advisories", "nvd_recent_cves", "msrc_updates", "vendor_advisories", "regional_cert_advisories", "security_news", "malwarebazaar_recent", "threatfox_recent",
                 "urlhaus_recent", "feodo_tracker_activity", "sslbl_activity", "otx_pulses", "tweetfeed_social_pulse", "recent_breaches_intel", "telegram_intel_lane", "enrichment_leads"):
        monkeypatch.setattr(ti, name, empty)
    monkeypatch.setattr(ti, "today_articles", lambda *a, **k: {"total": 0, "items": []})
    monkeypatch.setattr(ti, "ransomware_items", lambda *a, **k: {"total": 0, "items": [], "sources": []})
    monkeypatch.setattr(ti, "poc_items", lambda *a, **k: {"total": 1, "items": [{"cve": "CVE-2026-0031", "description": "trending"}]})
    today = datetime.datetime.now(datetime.timezone.utc).date()
    recent = (today - datetime.timedelta(days=2)).isoformat()
    monkeypatch.setattr(ti, "kev_items", lambda *a, **k: {"total": 2, "items": [kev_item("CVE-2026-0030", published=recent, added=recent, poc=1),
                                                                                kev_item("CVE-2026-0032", published="2020-01-01", added="2021-01-01")]})
    def day(back):
        return (today - datetime.timedelta(days=back)).isoformat()

    # danh mục đầy đủ lớn hơn các dòng đang hiển thị (2 dòng): hôm qua, 2 ngày trước và đúng 7 ngày trước được tính; 8 ngày trước và 2021 thì không
    catalog = {"CVE-2026-0030": {"date_added": recent}, "CVE-2026-0032": {"date_added": "2021-01-01"}, "CVE-2026-0033": {"date_added": day(7)}, "CVE-2026-0034": {"date_added": day(8)},
               "CVE-2026-0035": {"date_added": day(1)}}
    monkeypatch.setattr(pocindex_mod, "state", {"kev": catalog, "epss": {}, "ready": True})
    monkeypatch.setattr(pocindex_mod, "get_sync_status", lambda: {"state": "loaded"})
    monkeypatch.setattr(ti.ai_service, "_settings_raw", lambda: {})


def test_the_dashboard_sends_the_fields_the_home_kpi_strip_reads(quiet_dashboard):
    data = ti.build_dashboard(limit=12)
    stats = data["stats"]
    assert stats["kev"] == 2 and stats["kev_last_7d"] == 3 and stats["pocs"] == 1 and stats["ransomware_victims"] == 0
    priority = {r["cve"]: r for r in data["priority_cves"]}
    assert priority["CVE-2026-0030"]["priority_label"] == "P1" and priority["CVE-2026-0030"]["exploit_stage"] == "zero_day_suspected"
    assert priority["CVE-2026-0032"]["priority_label"] == "P2"
    assert priority["CVE-2026-0031"]["priority_label"] == "P3"
    assert all(r["priority_label"] in {"P1", "P2", "P3", "P4"} for r in data["priority_cves"])
    health = data["health"]
    assert isinstance(health, list) and health, "giao diện đếm các mục `ok` trong danh sách này"
    assert all(set(h) == {"label", "status", "detail", "ok"} and isinstance(h["ok"], bool) for h in health)
    assert "source_health" not in data and "kev_count" not in stats and "poc_count" not in stats, "tên cũ giao diện từng đọc nhầm"
