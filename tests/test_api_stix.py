"""POST /api/export/stix qua FastAPI thật (chế độ workstation: require_role cho qua)."""
import json

import pytest

pytest.importorskip("stix2")


def _indicators(resp):
    return [o for o in json.loads(resp.content)["objects"] if o["type"] == "indicator"]


def test_plain_strings_export_as_unknown(client):
    resp = client.post("/api/export/stix", json={"indicators": ["203.0.113.9", "evil.example"]})
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/stix+json")
    assert "metis_export.stix2.json" in resp.headers["content-disposition"]
    assert {tuple(i["indicator_types"]) for i in _indicators(resp)} == {("unknown",)}


def test_items_with_verdict_and_confidence_and_tlp(client):
    resp = client.post("/api/export/stix", json={
        "indicators": [
            {"value": "203.0.113.1", "verdict": "malicious", "confidence": 90},
            {"value": "203.0.113.2", "verdict": "suspicious"},
            "203.0.113.3",
        ],
        "source_name": "Case 12",
        "tlp": "amber",
    })
    assert resp.status_code == 200
    by_name = {i["name"]: i for i in _indicators(resp)}
    assert by_name["203.0.113.1"]["indicator_types"] == ["malicious-activity"]
    assert by_name["203.0.113.1"]["confidence"] == 90
    assert by_name["203.0.113.2"]["indicator_types"] == ["anomalous-activity"]
    assert by_name["203.0.113.3"]["indicator_types"] == ["unknown"]
    assert by_name["203.0.113.3"]["description"] == "IOC extracted from Case 12"
    assert all(i["object_marking_refs"] for i in by_name.values())


@pytest.mark.parametrize("body, status", [
    ({"indicators": []}, 400),
    ({"indicators": ["", "   "]}, 400),
    ({"indicators": ["203.0.113.9"], "tlp": "purple"}, 400),
    ({"indicators": ["not an ioc", "999.1.1.1"]}, 400),
    ({"indicators": [{"value": "203.0.113.9", "confidence": 150}]}, 422),
    ({"indicators": [{"verdict": "malicious"}]}, 422),
])
def test_bad_requests_are_rejected(client, body, status):
    assert client.post("/api/export/stix", json=body).status_code == status


def test_invalid_values_are_reported_but_valid_ones_still_export(client):
    resp = client.post("/api/export/stix", json={"indicators": ["203.0.113.9", "not an ioc"]})
    assert resp.status_code == 200
    assert [i["name"] for i in _indicators(resp)] == ["203.0.113.9"]
    assert json.loads(resp.content)["x_metis_skipped"] == ["not an ioc"]
