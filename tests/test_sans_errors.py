"""SANS ISC: phản hồi khác 200 phải thành lỗi có cấu trúc, không được gây NameError."""
import pytest

import intel_query as iq


class _Resp:
    def __init__(self, status=200, payload=None):
        self.status_code = status
        self._payload = payload

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


@pytest.fixture(autouse=True)
def _clean_cache():
    iq.B3_CACHE.clear()
    yield
    iq.B3_CACHE.clear()


@pytest.mark.parametrize("status, expected", [
    (400, "invalid request (400)"),
    (403, "access denied (403)"),
    (404, "not found (404)"),
    (408, "timed out (408)"),
    (503, "provider error (503)"),
    (418, "unexpected status (418)"),
])
def test_http_error_mapping(status, expected):
    assert iq._b3_http_error("SANS ISC", status) == {"error": f"SANS ISC: {expected}"}


def test_rate_limit_is_flagged():
    out = iq._b3_http_error("SANS ISC", 429)
    assert out["rate_limited"] is True and "429" in out["error"]


def test_sans_ip_reports_non_200_instead_of_crashing(monkeypatch):
    calls = []

    def fake_get(*args, **kwargs):
        calls.append(1)
        return _Resp(503)

    monkeypatch.setattr(iq.requests, "get", fake_get)
    out = iq.query_sans_ip("203.0.113.9")
    assert out == {"error": "SANS ISC: provider error (503)"}
    # lỗi không được cache: lần sau phải thử lại
    iq.query_sans_ip("203.0.113.9")
    assert len(calls) == 2


def test_sans_ip_success_still_works(monkeypatch):
    payload = {"ip": {"network": "203.0.113.0/24", "as": 64500, "asname": "DOC-NET", "attacks": 7}}
    monkeypatch.setattr(iq.requests, "get", lambda *a, **k: _Resp(200, payload))
    out = iq.query_sans_ip("203.0.113.9")
    assert out["source"] == "SANS ISC" and out["asn"] == "64500" and out["attacks"] == 7
