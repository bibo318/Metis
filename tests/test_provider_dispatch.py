"""Hồi quy: Feodo Tracker và Criminal IP phải được gọi trong luồng tra cứu chính."""
import pytest

import intel_query as iq

CIP_ENVS = ("CRIMINAL_IP_API_KEY", "CRIMINALIP_API_KEY", "MANTIS_CRIMINALIP_KEY")


@pytest.fixture(autouse=True)
def _no_server_key(monkeypatch):
    for name in CIP_ENVS:
        monkeypatch.delenv(name, raising=False)


def _fake(label):
    def _inner(*args, **kwargs):
        return {"source": label, "args": list(args)}
    return _inner


def test_ip_lookup_runs_feodo_and_criminalip(monkeypatch):
    monkeypatch.setattr(iq, "query_feodotracker_ip", _fake("Feodo Tracker"))
    monkeypatch.setattr(iq, "query_criminalip_ip", _fake("Criminal IP"))
    res = iq.do_ip_intel("203.0.113.9", sources=["feodotracker", "criminalip"], criminalip_key="k")
    assert res["feodotracker"]["args"] == ["203.0.113.9"]
    assert res["criminalip"]["args"] == ["203.0.113.9", "k"]


def test_ip_lookup_skips_criminalip_without_any_key(monkeypatch):
    monkeypatch.setattr(iq, "query_criminalip_ip", _fake("Criminal IP"))
    res = iq.do_ip_intel("203.0.113.9", sources=["criminalip"])
    assert "criminalip" not in res


def test_ip_lookup_uses_server_key(monkeypatch):
    monkeypatch.setenv("CRIMINALIP_API_KEY", "server-key")
    monkeypatch.setattr(iq, "query_criminalip_ip", _fake("Criminal IP"))
    res = iq.do_ip_intel("203.0.113.9", sources=["criminalip"])
    assert "criminalip" in res


def test_domain_lookup_runs_criminalip_only(monkeypatch):
    monkeypatch.setattr(iq, "query_criminalip_domain", _fake("Criminal IP"))
    monkeypatch.setattr(iq, "query_feodotracker_ip", _fake("Feodo Tracker"))
    res = iq.do_domain_intel("example.com", sources=["criminalip", "feodotracker"], criminalip_key="k")
    assert res["criminalip"]["args"] == ["example.com", "k"]
    assert "feodotracker" not in res


def test_infra_capability_flags_are_off():
    for name in ("criminalip", "feodotracker"):
        assert iq.SOURCE_CAPABILITIES[name]["infra"] is False
        assert name not in iq.ALLOWED_SOURCES["infra"]


class _Resp:
    def __init__(self, status=200, payload=None):
        self.status_code = status
        self._payload = payload

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


@pytest.fixture()
def feodo_state(monkeypatch):
    monkeypatch.setattr(iq, "_feodo_feed_ts", 0.0)
    monkeypatch.setattr(iq, "_feodo_fail_ts", 0.0)
    monkeypatch.setattr(iq, "_feodo_ip_index", {})


def test_feodo_reports_error_when_feed_unavailable(monkeypatch, feodo_state):
    calls = []

    def boom(*args, **kwargs):
        calls.append(1)
        raise RuntimeError("network down")

    monkeypatch.setattr(iq.requests, "get", boom)
    first = iq.query_feodotracker_ip("203.0.113.9")
    second = iq.query_feodotracker_ip("203.0.113.9")
    assert "error" in first and "found" not in first
    assert "error" in second
    assert len(calls) == 1


def test_feodo_lookup_hit_and_miss(monkeypatch, feodo_state):
    feed = [{"ip_address": "198.51.100.7", "port": 443, "status": "online", "malware": "Emotet", "country": "US"}]
    monkeypatch.setattr(iq.requests, "get", lambda *a, **k: _Resp(200, feed))
    hit = iq.query_feodotracker_ip("198.51.100.7")
    miss = iq.query_feodotracker_ip("203.0.113.9")
    assert hit["found"] is True and hit["malware"] == "Emotet"
    assert miss["found"] is False
