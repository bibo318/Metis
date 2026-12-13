"""Kết quả tìm kiếm PoC/KEV mang EPSS (điểm và phân vị) lấy từ chỉ mục cục bộ.

Giao diện (chip "EPSS 0.97" ở mỗi dòng của tab PoC) đọc `item.epss`, nhưng `search_poc` trả nguyên dòng của chỉ mục mà chỉ mục không có trường này
(EPSS nằm riêng ở `state["epss"][cve] = [điểm, phân vị]`), nên chip không bao giờ hiện. Bài này giữ cho hai phía khớp nhau và bảo đảm dòng dùng chung của chỉ mục không bị ghi đè.
"""
import pytest

import pocindex_mod


def entry(cve, year, num, links=(), severity="HIGH"):
    return {"cve": cve, "_year": year, "_num": num, "_cveText": cve.lower(), "_descText": "", "_titleText": "", "severity": severity,
            "poc": list(links), "_allLinks": list(links), "_sources": {"GITHUB"} if links else set()}


@pytest.fixture
def index(monkeypatch):
    dataset = [entry("CVE-2026-0003", 2026, 3, ["https://github.com/x/poc3"]), entry("CVE-2026-0002", 2026, 2), entry("CVE-2026-0001", 2026, 1, ["https://github.com/x/poc1"])]
    state = {"dataset": dataset, "ready": True, "kev": {"CVE-2026-0003": {"date_added": "2026-10-01"}},
             "epss": {"CVE-2026-0003": [0.97321, 0.99912], "CVE-2026-0001": [0.00123, 0.31]}}
    monkeypatch.setattr(pocindex_mod, "state", state)
    return dataset


def by_cve(result):
    return {row["cve"]: row for row in result["results"]}


def test_every_result_row_carries_the_epss_score_and_percentile(index):
    rows = by_cve(pocindex_mod.search_poc(""))
    assert (rows["CVE-2026-0003"]["epss"], rows["CVE-2026-0003"]["epss_percentile"]) == (0.97321, 0.99912)
    assert (rows["CVE-2026-0001"]["epss"], rows["CVE-2026-0001"]["epss_percentile"]) == (0.00123, 0.31)


def test_a_cve_without_epss_gets_none_not_zero(index):
    row = by_cve(pocindex_mod.search_poc(""))["CVE-2026-0002"]
    assert row["epss"] is None and row["epss_percentile"] is None


def test_the_rows_of_the_shared_index_are_not_written_to(index):
    pocindex_mod.search_poc("")
    assert all("epss" not in row and "epss_percentile" not in row for row in index)
    rows = pocindex_mod.search_poc("")["results"]
    assert all(row is not source for row, source in zip(rows, index)), "trang kết quả phải là bản sao"
    assert rows[0]["cve"] == "CVE-2026-0003" and rows[0]["poc"] == ["https://github.com/x/poc3"] and rows[0]["_sources"] == {"GITHUB"}, "mọi trường cũ vẫn còn"


def test_epss_follows_the_row_through_filters_sorting_and_paging(index):
    only_kev = pocindex_mod.search_poc("", kev_only=True)
    assert [(r["cve"], r["epss"]) for r in only_kev["results"]] == [("CVE-2026-0003", 0.97321)] and only_kev["total"] == 1
    newest_first = pocindex_mod.search_poc("", limit=2)
    assert [r["cve"] for r in newest_first["results"]] == ["CVE-2026-0003", "CVE-2026-0002"] and newest_first["total"] == 3
    second_page = pocindex_mod.search_poc("", limit=2, offset=2)
    assert [(r["cve"], r["epss"]) for r in second_page["results"]] == [("CVE-2026-0001", 0.00123)]
    assert pocindex_mod.search_poc("", limit=2, offset=10) == {"total": 3, "results": []}


def test_an_empty_index_still_answers_like_before(monkeypatch):
    monkeypatch.setattr(pocindex_mod, "state", {"dataset": [], "ready": False, "kev": {}, "epss": {}})
    monkeypatch.setattr(pocindex_mod, "ensure_pocindex_loaded", lambda: None)
    assert pocindex_mod.search_poc("anything") == {"total": 0, "results": []}


@pytest.mark.parametrize("raw,expected", [
    ([0.5, 0.25], (0.5, 0.25)),
    ((0.5, 0.25), (0.5, 0.25)),
    ([0, 1], (0.0, 1.0)),
    ([1, 0], (1.0, 0.0)),
    ([0.5], (0.5, None)),
    ([0.5, None], (0.5, None)),
    ([None, 0.25], (None, 0.25)),
    ([], (None, None)),
    (["0.5", "0.25"], (None, None)),
    ([True, False], (None, None)),
    ([-0.1, 1.1], (None, None)),
    ([float("nan"), float("inf")], (None, None)),
    ([0.5, 7], (0.5, None)),
    ({"score": 0.5}, (None, None)),
    ("0.5", (None, None)),
    (0.5, (None, None)),
    (None, (None, None)),
])
def test_epss_for_accepts_only_numbers_between_zero_and_one(monkeypatch, raw, expected):
    monkeypatch.setattr(pocindex_mod, "state", {"epss": {"CVE-2026-0009": raw}})
    got = pocindex_mod.epss_for("CVE-2026-0009")
    assert got == expected
    assert all(value is None or type(value) is float for value in got), "luôn là float hoặc None"


def test_epss_for_without_a_table_or_with_an_unknown_cve(monkeypatch):
    for state in ({}, {"epss": None}, {"epss": {}}, {"epss": {"CVE-2026-0001": [0.5, 0.5]}}):
        monkeypatch.setattr(pocindex_mod, "state", state)
        assert pocindex_mod.epss_for("CVE-2026-0009") == (None, None)


def test_the_api_returns_epss_in_each_result_row(client, index):
    body = client.get("/api/poc/search", params={"q": ""}).json()
    rows = by_cve(body)
    assert rows["CVE-2026-0003"]["epss"] == 0.97321 and rows["CVE-2026-0003"]["epss_percentile"] == 0.99912
    assert rows["CVE-2026-0002"]["epss"] is None
    assert body["total"] == 3


def test_todays_intelligence_kev_rows_keep_their_own_epss(monkeypatch, index):
    """kev_items tự tính EPSS từ chỉ mục; thêm EPSS vào dòng kết quả không được làm hỏng hay đổi nghĩa của nó."""
    import todays_intelligence as ti
    item = ti.kev_items(limit=5)["items"][0]
    assert item["cve"] == "CVE-2026-0003" and item["epss"] == 0.97321 and item["epss_percentile"] == 0.99912
