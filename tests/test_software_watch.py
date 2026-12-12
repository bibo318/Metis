"""Software Watch: import SBOM CycloneDX và quét tự động theo cài đặt."""
import sqlite3

import pytest

import software_monitor as sw


def _rows(db):
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute("SELECT * FROM sw_assets ORDER BY id")]
    finally:
        conn.close()


def _bom(*components, **extra):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": list(components)}
    doc.update(extra)
    return doc


LOG4J = {"type": "library", "group": "org.apache.logging.log4j", "name": "log4j-core", "version": "2.14.1",
         "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}
NGINX = {"type": "application", "publisher": "F5", "name": "nginx", "version": "1.25.3"}


# --- SBOM CycloneDX ------------------------------------------------------------------------
def test_import_creates_assets_from_components(sw_db):
    bom = _bom(LOG4J, NGINX, metadata={"component": {"name": "billing-app"}})
    res = sw.import_sbom_cyclonedx(bom, environment="staging")
    assert res["ok"] and (res["created"], res["skipped"], res["duplicates"], res["total"]) == (2, 0, 0, 2)
    assert res["system_name"] == "billing-app" and res["truncated"] is False
    rows = {r["software_name"]: r for r in _rows(sw_db)}
    assert rows["log4j-core"]["system_name"] == "billing-app"
    assert rows["log4j-core"]["environment"] == "staging"
    assert rows["log4j-core"]["vendor"] == "org.apache.logging.log4j"
    assert rows["log4j-core"]["version"] == "2.14.1"
    assert rows["log4j-core"]["cve_search_term"] == "log4j-core 2.14.1"
    assert "purl:pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" in rows["log4j-core"]["notes"]
    assert rows["nginx"]["vendor"] == "F5" and rows["nginx"]["notes"] == "type:application"


def test_unusable_components_are_skipped_not_fatal(sw_db):
    bom = _bom(
        LOG4J,
        {"type": "library", "name": "no-version"},
        {"type": "library", "version": "1.0"},                    # thiếu tên
        {"type": "file", "name": "README.md", "version": "1"},    # tệp đơn lẻ, không có CVE
        {"type": "data", "name": "dataset", "version": "1"},
        "not-a-dict",
        None,
    )
    res = sw.import_sbom_cyclonedx(bom)
    assert (res["created"], res["skipped"], res["total"]) == (1, 6, 7)
    assert [r["software_name"] for r in _rows(sw_db)] == ["log4j-core"]


def test_importing_the_same_file_again_creates_no_copies(sw_db):
    bom = _bom(LOG4J, NGINX)
    assert sw.import_sbom_cyclonedx(bom)["created"] == 2
    again = sw.import_sbom_cyclonedx(bom)
    assert (again["created"], again["duplicates"], again["errors"]) == (0, 2, [])
    assert len(_rows(sw_db)) == 2


def test_same_package_in_two_versions_keeps_the_first(sw_db):
    # Khóa duy nhất của bảng là (hệ thống, tên, hãng): hai phiên bản của cùng một gói không cùng tồn tại.
    other = dict(LOG4J, version="2.17.2", purl="")
    res = sw.import_sbom_cyclonedx(_bom(LOG4J, other))
    assert (res["created"], res["duplicates"]) == (1, 1)
    assert _rows(sw_db)[0]["version"] == "2.14.1"


def test_system_name_argument_wins_over_the_sbom_metadata(sw_db):
    bom = _bom(NGINX, metadata={"component": {"name": "from-metadata"}})
    assert sw.import_sbom_cyclonedx(bom, system_name="  from-user  ")["system_name"] == "from-user"
    assert _rows(sw_db)[0]["system_name"] == "from-user"


@pytest.mark.parametrize("metadata", [None, [], "text", {"component": None}, {"component": []}, {"component": {"name": 5}}])
def test_odd_metadata_does_not_crash_and_falls_back(sw_db, metadata):
    res = sw.import_sbom_cyclonedx(_bom(NGINX, metadata=metadata))
    assert res["ok"]
    assert res["system_name"] in ("SBOM Import", "5")


def test_nested_components_are_imported(sw_db):
    inner = {"type": "library", "name": "inner-lib", "version": "3.0"}
    outer = {"type": "library", "name": "outer-lib", "version": "1.0", "components": [inner, {"components": [
        {"type": "library", "name": "deep-lib", "version": "9"}]}]}
    res = sw.import_sbom_cyclonedx(_bom(outer))
    assert res["created"] == 3
    assert {r["software_name"] for r in _rows(sw_db)} == {"outer-lib", "inner-lib", "deep-lib"}


def test_very_deep_nesting_does_not_hit_the_recursion_limit(sw_db):
    node = {"type": "library", "name": "leaf", "version": "1"}
    for i in range(3000):
        node = {"type": "library", "name": f"n{i}", "version": "1", "components": [node]}
    res = sw.import_sbom_cyclonedx(_bom(node))
    assert res["ok"] and res["created"] == 3001


def test_import_stops_at_the_component_cap(sw_db, monkeypatch):
    monkeypatch.setattr(sw, "_SBOM_MAX_COMPONENTS", 3)
    comps = [{"type": "library", "name": f"lib{i}", "version": "1"} for i in range(5)]
    res = sw.import_sbom_cyclonedx(_bom(*comps))
    assert (res["total"], res["created"], res["truncated"]) == (3, 3, True)


@pytest.mark.parametrize("doc, fragment", [
    ([], "đối tượng JSON"),
    ("text", "đối tượng JSON"),
    ({}, "thiếu bomFormat"),
    ({"packages": []}, "thiếu bomFormat"),                      # SPDX, không phải CycloneDX
    ({"bomFormat": "SPDX", "components": []}, "bomFormat"),
    ({"bomFormat": "CycloneDX", "components": "x"}, "danh sách"),
    ({"bomFormat": "CycloneDX", "components": {"a": 1}}, "danh sách"),
])
def test_non_cyclonedx_documents_are_refused(sw_db, doc, fragment):
    res = sw.import_sbom_cyclonedx(doc)
    assert res["ok"] is False and fragment in res["error"]
    assert _rows(sw_db) == []


def test_declared_cyclonedx_without_components_is_an_empty_import(sw_db):
    res = sw.import_sbom_cyclonedx({"bomFormat": "CycloneDX", "specVersion": "1.5"})
    assert res["ok"] and (res["created"], res["total"]) == (0, 0)


def test_import_refreshes_the_cached_summary(sw_db):
    sw._summary_cache["ts"] = 123456.0
    sw.import_sbom_cyclonedx(_bom(NGINX))
    assert sw._summary_cache["ts"] == 0.0
    sw._summary_cache["ts"] = 123456.0
    sw.import_sbom_cyclonedx(_bom(NGINX))                        # không có gì mới => giữ nguyên bộ nhớ đệm
    assert sw._summary_cache["ts"] == 123456.0


def test_fields_are_length_limited(sw_db):
    res = sw.import_sbom_cyclonedx(_bom({"type": "library", "name": "x" * 1000, "version": "9" * 1000, "publisher": "v" * 1000}),
                                   environment="e" * 500, system_name="s" * 500)
    assert res["ok"] and res["created"] == 1
    row = _rows(sw_db)[0]
    assert (len(row["software_name"]), len(row["version"]), len(row["vendor"])) == (255, 100, 255)
    assert (len(row["environment"]), len(row["system_name"])) == (64, 200)


# --- quét tự động ---------------------------------------------------------------------------
def _settings(monkeypatch, **values):
    store = {k: str(v) for k, v in values.items()}
    monkeypatch.setattr(sw, "get_setting", lambda key, default="": store.get(key, default))
    return store


def test_auto_scan_is_due_after_one_interval(monkeypatch):
    _settings(monkeypatch, auto_scan_enabled=1, auto_scan_interval_hours=2)
    assert not sw._auto_scan_due(0, 2 * 3600 - 1)
    assert sw._auto_scan_due(0, 2 * 3600)


def test_disabled_auto_scan_is_never_due(monkeypatch):
    _settings(monkeypatch, auto_scan_enabled=0, auto_scan_interval_hours=1)
    assert not sw._auto_scan_due(0, 10 ** 9)


@pytest.mark.parametrize("configured, hours", [("0.1", 1), ("-5", 1), ("1000", 168), ("abc", 24), ("", 24)])
def test_interval_is_clamped_to_a_sane_range(monkeypatch, configured, hours):
    _settings(monkeypatch, auto_scan_enabled=1, auto_scan_interval_hours=configured)
    assert not sw._auto_scan_due(0, hours * 3600 - 1)
    assert sw._auto_scan_due(0, hours * 3600)


def test_unreadable_settings_fall_back_to_daily_scanning(monkeypatch):
    def boom(key, default=""):
        raise sqlite3.OperationalError("database is locked")
    monkeypatch.setattr(sw, "get_setting", boom)
    assert not sw._auto_scan_due(0, 24 * 3600 - 1)
    assert sw._auto_scan_due(0, 24 * 3600)


class _Stop(Exception):
    pass


def test_loop_follows_setting_changes_without_a_restart(monkeypatch):
    settings = _settings(monkeypatch, auto_scan_enabled=1, auto_scan_interval_hours=1)
    state = {"now": 1000.0, "ticks": 0}
    slept, scans = [], []

    def sleep(seconds):
        slept.append(seconds)
        state["ticks"] += 1
        state["now"] += 3600
        if state["ticks"] == 2:
            settings["auto_scan_enabled"] = "0"
        elif state["ticks"] == 4:
            settings["auto_scan_enabled"] = "1"
        elif state["ticks"] == 7:
            raise _Stop

    def scan_all():
        scans.append(state["ticks"])
        if len(scans) == 1:
            raise RuntimeError("quét lỗi không được làm chết luồng nền")
        return {}

    monkeypatch.setattr(sw, "scan_all", scan_all)
    with pytest.raises(_Stop):
        sw._auto_scan_loop(clock=lambda: state["now"], sleep=sleep)
    # tick 1 đến hạn (lỗi nhưng vòng lặp vẫn chạy); 2-3 đang tắt; 4-6 bật lại và đến hạn mỗi giờ
    assert scans == [1, 4, 5, 6]
    assert set(slept) == {sw._AUTO_SCAN_POLL_SECONDS}


def test_loop_does_not_scan_before_the_first_interval_has_passed(monkeypatch):
    _settings(monkeypatch, auto_scan_enabled=1, auto_scan_interval_hours=24)
    state = {"now": 0.0, "ticks": 0}
    scans = []

    def sleep(seconds):
        state["ticks"] += 1
        state["now"] += 60
        if state["ticks"] > 100:
            raise _Stop

    monkeypatch.setattr(sw, "scan_all", lambda: scans.append(1))
    with pytest.raises(_Stop):
        sw._auto_scan_loop(clock=lambda: state["now"], sleep=sleep)
    assert scans == []
