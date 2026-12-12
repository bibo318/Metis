"""Báo cáo HTML của AI case: dòng tóm tắt nguồn "Reputation Feeds" phải nói đúng số blocklist cục bộ đã khớp.

Khi có khớp, `_query_reputation_feeds_ip/domain` trả một dict theo tên nguồn, ví dụ {"Feodo Tracker (botnet_cc)": {...}}, không có
khóa "matches"; khi không có thì {"matches": [], "note": ...}. Bản tóm tắt từng chỉ đọc khóa "matches" nên luôn viết "0 listings",
kể cả khi IP nằm trong blocklist: báo cáo nói ngược sự thật ngay ở dòng quan trọng nhất của nguồn này.
"""
import json
import os

import pytest

import ai_case_service as m
import intel_query

IP = "203.0.113.7"


@pytest.fixture
def case_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(m, "DATA_DIR", str(tmp_path))
    return tmp_path


def report_html(case_dir, findings, root_type="ip", root_value=IP, status="findings_or_context", count=1):
    """HTML các dòng nguồn của một case mà nguồn duy nhất là reputation_feeds, với `findings` là kết quả thô của nguồn."""
    cid = m.case_id_for(root_type, root_value)
    os.makedirs(case_dir / "temp", exist_ok=True)
    (case_dir / "temp" / f"acquire_{cid}.json").write_text(json.dumps({"findings": {"reputation_feeds": findings}}), encoding="utf-8")
    case = {"root": {"type": root_type, "value": root_value}, "observations": [], "claims": [],
            "source_health": [{"source": "reputation_feeds", "status": status, "count": count, "error": ""}]}
    return m._build_source_breakdown_html(cid, case)


def test_a_listed_ip_is_reported_as_flagged(case_dir):
    findings = {
        "Feodo Tracker (botnet_cc)": {"Value": IP, "Confidence": "90"},
        "blocklist.de (attack)": {"Value": IP, "Confidence": "65"},
    }
    html = report_html(case_dir, findings)
    assert "Flagged on <strong>2</strong> reputation feed(s)" in html
    assert "Feodo Tracker (botnet_cc)" in html
    assert "0 listings" not in html


def test_one_feed_is_enough(case_dir):
    html = report_html(case_dir, {"Spamhaus DROP": {"Network": "203.0.113.0/24"}})
    assert "Flagged on <strong>1</strong> reputation feed(s)" in html
    assert "Spamhaus DROP" in html


def test_no_match_still_says_zero_listings(case_dir):
    html = report_html(case_dir, {"matches": [], "note": "No local feed intelligence found."}, status="no_obvious_findings", count=0)
    assert "0 listings" in html
    assert "Flagged on" not in html


def test_an_empty_result_says_zero_listings(case_dir):
    html = report_html(case_dir, {}, status="no_obvious_findings", count=0)
    assert "0 listings" in html


def test_an_error_result_is_not_counted_as_a_listing(case_dir):
    html = report_html(case_dir, {"error": "Local feed query failed: database is locked"}, status="error", count=0)
    assert "Flagged on" not in html


def test_the_older_matches_list_shape_still_works(case_dir):
    html = report_html(case_dir, {"matches": [{"feed": "Legacy feed"}, {"feed": "Other feed"}, "khong-phai-dict"]})
    assert "Flagged on <strong>2</strong> reputation feed(s)" in html
    assert "Legacy feed" in html


def test_a_domain_case_is_reported_the_same_way(case_dir):
    html = report_html(case_dir, {"StevenBlack Hosts": {"Value": "bad.example"}}, root_type="domain", root_value="bad.example")
    assert "Flagged on <strong>1</strong> reputation feed(s)" in html


def test_feed_names_are_escaped(case_dir):
    html = report_html(case_dir, {"<img src=x onerror=alert(1)>": {"Value": IP}})
    assert "<img src=x" not in html
    assert "&lt;img src=x" in html


def test_note_and_error_keys_are_never_taken_for_feeds(case_dir):
    html = report_html(case_dir, {"Feodo Tracker (botnet_cc)": {"Value": IP}, "note": {"x": 1}, "error": {"y": 2}})
    assert "Flagged on <strong>1</strong> reputation feed(s)" in html


def test_the_summary_agrees_with_what_the_real_backend_produces(case_dir):
    """Khớp với hình dạng thật backend sinh ra (cùng helper dựng thẻ), không chỉ với dữ liệu tự bịa trong test."""
    match = {"source": "Feodo Tracker", "category": "botnet_cc", "value": IP, "confidence": "90", "first_seen": "", "last_seen": "",
             "metadata": {}, "effective_confidence": 90, "confidence_score": 90, "stale": False}
    card = intel_query._reputation_feed_card([match])
    assert list(card) == ["Feodo Tracker (botnet_cc)"]
    html = report_html(case_dir, card)
    assert "Flagged on <strong>1</strong> reputation feed(s)" in html
    assert "Feodo Tracker (botnet_cc)" in html
