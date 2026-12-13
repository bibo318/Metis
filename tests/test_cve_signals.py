"""Tín hiệu khai thác của một CVE: tách zero-day khỏi n-day bằng CISA SSVC (CVE Services), cờ khai thác của Microsoft và sighting của CIRCL, cộng KEV/EPSS/PoC cục bộ.

Dạng JSON lấy từ phản hồi thật ngày 2026-12-13 (đã rút gọn):
  - GET https://cveawg.mitre.org/api/cve/CVE-2024-3400: bản ghi CVE 5.1; containers.adp có khối providerMetadata.shortName "CISA-ADP" mang metrics[].other
    {type: "ssvc", content: {options: [{"Exploitation": "active"}, {"Automatable": "yes"}, {"Technical Impact": "total"}], version, timestamp}} và {type: "kev", content: {dateAdded}};
    containers.cna.exploits là danh sách lời của nhà cung cấp. CVE không tồn tại: 404 {"error": "CVE_RECORD_DNE"}.
  - GET https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability?$filter=cveNumber eq '<id>' trả {value: [{cveNumber, exploited: "Yes", publiclyDisclosed: "No",
    latestSoftwareRelease: "Exploitation Detected", releaseDate, latestRevisionDate, ...}]}; CVE không phải của Microsoft thì value rỗng.
  - GET https://vulnerability.circl.lu/api/sighting/?vuln_id=<id>&type=<loại>&per_page=<n> trả {metadata: {count, page, per_page}, data: [{type, source, content, vulnerability,
    creation_timestamp, ...}]}; nội dung sighting có thể dài cả chục KB và do bên thứ ba viết.
"""
import datetime
import json

import pytest
import requests

import cve_signals as cs
import intel_query as iq
import pocindex_mod

CVE = "CVE-2024-3400"
MS_CVE = "CVE-2024-38193"
HONEYPOT = "The Shadowserver (honeypot/exploited-vulnerabilities) - (2026-12-08)"
VENDOR_TEXT = "Palo Alto Networks is aware of an increasing number of attacks that leverage the exploitation of this vulnerability"


def cve_record(cve=CVE, ssvc=("active", "yes", "total"), kev="2024-04-12", published="2024-04-12T07:20:00.707Z", public="2024-04-12T06:55:00.000Z", exploits=True):
    metrics = []
    if ssvc:
        metrics.append({"other": {"type": "ssvc", "content": {"id": cve, "role": "CISA Coordinator", "version": "2.0.3", "timestamp": "2024-04-17T04:00:13.543064Z",
                                                              "options": [{"Exploitation": ssvc[0]}, {"Automatable": ssvc[1]}, {"Technical Impact": ssvc[2]}]}}})
    if kev:
        metrics.append({"other": {"type": "kev", "content": {"dateAdded": kev, "reference": f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve={cve}"}}})
    cna = {"datePublic": public, "descriptions": [{"lang": "en", "value": "x"}]}
    if exploits:
        cna["exploits"] = [{"lang": "en", "supportingMedia": [{"base64": False, "type": "text/html", "value": VENDOR_TEXT}]}]
    adp = [{"providerMetadata": {"orgId": "134c704f", "shortName": "CISA-ADP"}, "title": "CISA ADP Vulnrichment", "metrics": metrics},
           {"providerMetadata": {"orgId": "af854a3a", "shortName": "CVE"}, "title": "CVE Program Container"}]
    return {"dataType": "CVE_RECORD", "dataVersion": "5.1",
            "cveMetadata": {"cveId": cve, "state": "PUBLISHED", "datePublished": published, "dateUpdated": "2025-10-21T23:05:21.315Z"},
            "containers": {"cna": cna, "adp": adp}}


MSRC_ROW = {"cveNumber": MS_CVE, "cveTitle": "Windows Ancillary Function Driver for WinSock Elevation of Privilege Vulnerability", "releaseDate": "2024-08-13T07:00:00Z",
            "latestRevisionDate": "2024-08-13T07:00:00Z", "publiclyDisclosed": "No", "exploited": "Yes", "latestSoftwareRelease": "Exploitation Detected",
            "severity": "Important", "impact": "Elevation of Privilege", "tag": "Windows Ancillary Function Driver for WinSock", "baseScore": "7.8"}


def sighting(kind, source="https://t.me/somechannel/12", day="2026-12-05", cve=CVE, content=""):
    return {"uuid": "e5aa3957-6732-4a98-af93-81a4530e3463", "vulnerability_lookup_origin": "1a89b78e", "creation_timestamp": f"{day}T00:00:00+00:00", "type": kind,
            "source": source, "content": content, "vulnerability": cve, "author": {"login": "automation"}}


class Resp:
    """Phản hồi giả đọc theo khúc như requests với stream=True. Thân là JSON của `payload`; `json_error` giả lập thân không phải JSON; `raw` là thân thô tùy ý.
    `pulled` đếm số khúc đã bị đọc và `closed` cho biết kết nối đã được trả lại."""

    def __init__(self, status=200, payload=None, json_error=None, raw=None):
        self.status_code = status
        self._payload = payload
        self._json_error = json_error
        self._raw = raw
        self.closed = False
        self.pulled = 0

    def _body(self):
        if self._raw is not None:
            return self._raw
        if self._json_error is not None:
            return b"<html>not json</html>"
        return json.dumps(self._payload).encode("utf-8")

    def iter_content(self, chunk_size=1):
        self.chunk_size = chunk_size
        body = self._body()
        for start in range(0, len(body), chunk_size):
            self.pulled += 1
            yield body[start:start + chunk_size]

    def close(self):
        self.closed = True


def circl_page(rows, count=None, per_page=10):
    return Resp(200, {"metadata": {"count": len(rows) if count is None else count, "page": 1, "per_page": per_page}, "data": rows})


def default_circl(cve=CVE):
    return {"exploited": circl_page([sighting("exploited", HONEYPOT, "2026-12-08", cve), sighting("exploited", day="2026-12-05", cve=cve)], count=160),
            "published-proof-of-concept": circl_page([sighting("published-proof-of-concept", day="2026-11-13", cve=cve)], count=77, per_page=1),
            "seen": circl_page([sighting("seen", day="2026-11-13", cve=cve)], count=175, per_page=1)}


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    """Không chạm vào bộ nhớ đệm chung, không nạp 90 MB dữ liệu PoC thật, và chỉ mục CVE cục bộ bắt đầu trống."""
    iq.B3_CACHE.clear()
    monkeypatch.setattr(pocindex_mod, "ensure_pocindex_loaded", lambda: True)
    monkeypatch.setattr(pocindex_mod, "state", {"dataset": [], "kev": {}, "epss": {}, "ready": True})
    monkeypatch.setattr(cs, "_index", {"dataset": None, "by_cve": {}})
    yield
    iq.B3_CACHE.clear()


@pytest.fixture
def http(monkeypatch):
    """Ghi lại mọi yêu cầu HTTP và chỉ cho phép ba máy chủ cố định. `http.cve_services`/`http.msrc` là một Resp (hoặc ngoại lệ để ném); `http.circl` là Resp chung
    hoặc dict theo loại sighting."""
    state = {"calls": [], "cve_services": Resp(200, cve_record()), "msrc": Resp(200, {"value": []}), "circl": default_circl()}

    def fake_get(url, **kwargs):
        state["calls"].append({"url": url, **kwargs})
        if url.startswith(cs.CVE_SERVICES_URL):
            reply = state["cve_services"]
        elif url.startswith(cs.MSRC_SUG_URL):
            reply = state["msrc"]
        elif url == cs.CIRCL_SIGHTING_URL:
            circl = state["circl"]
            reply = circl[kwargs["params"]["type"]] if isinstance(circl, dict) else circl
        else:
            raise AssertionError(f"yêu cầu tới máy chủ không được phép: {url}")
        if isinstance(reply, BaseException):
            raise reply
        return reply

    monkeypatch.setattr(cs.requests, "get", fake_get)

    class Handle:
        calls = state["calls"]
        cve_services = property(lambda self: state["cve_services"], lambda self, v: state.__setitem__("cve_services", v))
        msrc = property(lambda self: state["msrc"], lambda self, v: state.__setitem__("msrc", v))
        circl = property(lambda self: state["circl"], lambda self, v: state.__setitem__("circl", v))

        def urls(self, prefix):
            return [c["url"] for c in state["calls"] if c["url"].startswith(prefix)]

    return Handle()


def ttl_of(key):
    return iq.B3_CACHE[key][2]


def set_local(monkeypatch, kev=None, epss=None, entries=()):
    monkeypatch.setattr(pocindex_mod, "state", {"dataset": list(entries), "kev": kev or {}, "epss": epss or {}, "ready": True})


# ── Mã CVE và các hàm nhỏ ───────────────────────────────────────────────────────

@pytest.mark.parametrize("value,expected", [("CVE-2024-3400", "CVE-2024-3400"), (" cve-2024-3400 ", "CVE-2024-3400"), ("CVE-2024-1234567", "CVE-2024-1234567"),
                                            ("CVE-1999-0001", "CVE-1999-0001"), ("CVE-2024-3400\n", "CVE-2024-3400"), ("\tcve-2024-3400\r\n", "CVE-2024-3400")])
def test_valid_cve_ids_are_normalized(value, expected):
    assert cs.normalize_cve_id(value) == expected


@pytest.mark.parametrize("value", ["", "CVE-2024-123", "CVE-24-1234", "CVE-2024-12345678", "CVE 2024 3400", "CVE-2024-3400; DROP", "CVE-2024-3400/../x", "CVE-2024-\n3400", "CVE-2024-3400\nCVE-2024-3401", "CVE-2024-3400'",
                                   "CVE-２０２４-3400", "1", None, 5, ["CVE-2024-3400"], {"id": "CVE-2024-3400"}])
def test_anything_that_is_not_a_cve_id_is_refused(value):
    assert cs.normalize_cve_id(value) == ""


@pytest.mark.parametrize("value,expected", [("2024-04-12", "2024-04-12"), ("2024-04-12T07:20:00.707Z", "2024-04-12"), ("2024-04-12T07:20:00+00:00", "2024-04-12"),
                                            ("2024-04-12 07:20", "2024-04-12"), ("2024-02-30", ""), ("2024-13-01", ""), ("20240412", ""), ("12/04/2024", ""), ("2024-04-12; x", ""),
                                            ("2024-04-12T07:20:00.707Zjunk", ""), ("", ""), (None, ""), (20240412, ""), ("٢٠٢٤-٠٤-١٢", "")])
def test_day_only_accepts_real_iso_dates(value, expected):
    assert cs._day(value) == expected


def test_days_between_handles_missing_and_negative_gaps():
    assert cs._days_between("2024-04-12", "2024-04-19") == 7
    assert cs._days_between("2024-04-12", "2024-04-10") == -2
    assert cs._days_between("", "2024-04-10") is None and cs._days_between("2024-04-12", "") is None


def test_clean_removes_control_and_format_characters():
    assert cs._clean(f"Win{chr(0x202e)}dows\x00\n  x{chr(0x200b)}y " + "z" * 300, 20) == "Win dows x y zzzzzzz"[:20]
    assert cs._clean(None, 10) == "" and cs._clean(5, 10) == "" and cs._clean(["a"], 10) == ""


# ── CVE Services: CISA Vulnrichment ─────────────────────────────────────────────

def test_a_record_with_vulnrichment_is_normalized(http):
    out = cs.query_cve_services(CVE)
    assert out["found"] is True and out["source"] == "CVE Services" and out["cve"] == CVE
    assert out["url"] == f"https://www.cve.org/CVERecord?id={CVE}"
    assert out["state"] == "PUBLISHED" and out["published"] == "2024-04-12" and out["public"] == "2024-04-12" and out["updated"] == "2025-10-21"
    assert out["ssvc"] == {"exploitation": "active", "automatable": "yes", "technical_impact": "total", "assessed": "2024-04-17", "version": "2.0.3"}
    assert out["kev_added"] == "2024-04-12" and out["vendor_exploit_notes"] == 1


def test_the_record_date_and_the_public_disclosure_date_are_two_different_fields(http):
    """datePublished là lúc bản ghi lên CVE Program, datePublic là lúc thông tin ra công chúng (có thể sớm hơn): đồng hồ zero-day dùng ngày sớm nhất trong hai ngày."""
    http.cve_services = Resp(200, cve_record(published="2024-04-12T07:20:00.707Z", public="2024-04-10T06:55:00.000Z"))
    out = cs.query_cve_services(CVE)
    assert out["published"] == "2024-04-12" and out["public"] == "2024-04-10"


def test_the_vendor_text_is_counted_but_never_returned(http):
    assert VENDOR_TEXT not in json.dumps(cs.query_cve_services(CVE))


def test_the_request_is_a_plain_read_of_the_fixed_host(http):
    cs.query_cve_services(CVE)
    (call,) = http.calls
    assert call["url"] == f"https://cveawg.mitre.org/api/cve/{CVE}"
    assert call["allow_redirects"] is False and call["stream"] is True and call["timeout"] == (5, 15) and call["headers"]["User-Agent"].startswith("Metis-")


def test_a_second_lookup_comes_from_the_cache(http):
    first = cs.query_cve_services(CVE)
    assert cs.query_cve_services(CVE) == first and len(http.calls) == 1
    assert ttl_of(f"cve_signals:cve_services:{CVE}") == iq.B3_TTL["short"]


def test_a_record_without_the_cisa_container_has_no_ssvc(http):
    record = cve_record(ssvc=None, kev=None)
    record["containers"]["adp"] = [record["containers"]["adp"][1]]
    http.cve_services = Resp(200, record)
    out = cs.query_cve_services("CVE-2024-3400")
    assert out["found"] is True and out["ssvc"] is None and out["kev_added"] == ""


def test_a_metrics_block_from_another_provider_is_not_trusted(http):
    """Chỉ ngăn ADP của CISA-ADP được tin: một ngăn khác (hay một CNA) tự xưng SSVC/KEV không được đọc."""
    record = cve_record(ssvc=None, kev=None)
    fake = cve_record(ssvc=("active", "yes", "total"), kev="2024-04-12")["containers"]["adp"][0]
    fake["providerMetadata"]["shortName"] = "evil-adp"
    fake["title"] = "CISA ADP Vulnrichment"
    record["containers"]["adp"] = [fake]
    record["containers"]["cna"]["metrics"] = cve_record()["containers"]["adp"][0]["metrics"]
    http.cve_services = Resp(200, record)
    out = cs.query_cve_services(CVE)
    assert out["ssvc"] is None and out["kev_added"] == ""


@pytest.mark.parametrize("options,expected", [
    ([{"Exploitation": "poc"}, {"Automatable": "no"}, {"Technical Impact": "partial"}], ("poc", "no", "partial")),
    ([{"Exploitation": "none"}], ("none", "", "")),
    ([{"Exploitation": "ACTIVE "}, {"automatable": " Yes"}], ("active", "yes", "")),
    ([{"Exploitation": "<script>"}, {"Automatable": "maybe"}, {"Technical Impact": 3}], None),
    ([{"Mission Prevalence": "high"}, {"Exploitation": ["active"]}], None),
    ([None, "x", 5, {"Exploitation": "active", "Automatable": "yes", "Technical Impact": "total", "Extra": "ignored", "More": "ignored"}], ("active", "yes", "total")),
    ("not-a-list", None), ([], None), (None, None),
])
def test_ssvc_decisions_must_have_a_known_name_and_value(http, options, expected):
    record = cve_record(ssvc=None)
    record["containers"]["adp"][0]["metrics"].append({"other": {"type": "ssvc", "content": {"options": options, "version": "2.0.3", "timestamp": "2024-04-17T04:00:13Z"}}})
    http.cve_services = Resp(200, record)
    ssvc = cs.query_cve_services(CVE)["ssvc"]
    assert (None if ssvc is None else (ssvc["exploitation"], ssvc["automatable"], ssvc["technical_impact"])) == expected


def test_only_the_first_ssvc_and_kev_metric_count(http):
    record = cve_record(ssvc=("none", "no", "partial"), kev="2024-04-12")
    record["containers"]["adp"][0]["metrics"] += [{"other": {"type": "ssvc", "content": {"options": [{"Exploitation": "active"}]}}},
                                                   {"other": {"type": "kev", "content": {"dateAdded": "2030-01-01"}}}]
    http.cve_services = Resp(200, record)
    out = cs.query_cve_services(CVE)
    assert out["ssvc"]["exploitation"] == "none" and out["kev_added"] == "2024-04-12"


def test_work_on_a_hostile_record_is_bounded(http):
    """Bản ghi do bên ngoài dựng: chỉ xem 20 ngăn ADP, 20 chỉ số mỗi ngăn, 10 lựa chọn SSVC và 3 cặp mỗi lựa chọn. Quyết định hợp lệ nằm sau các mốc đó bị bỏ qua."""
    real = cve_record()["containers"]["adp"][0]
    ssvc_metric = real["metrics"][0]
    junk_block = {"providerMetadata": {"shortName": "other"}, "metrics": []}
    record = cve_record(ssvc=None, kev=None)
    record["containers"]["adp"] = [junk_block] * 20 + [real]
    http.cve_services = Resp(200, record)
    assert cs.query_cve_services(CVE)["ssvc"] is None and cs.query_cve_services(CVE)["kev_added"] == ""
    iq.B3_CACHE.clear()
    late = {**real, "metrics": [{"other": {"type": "x", "content": {}}}] * 20 + real["metrics"]}
    record["containers"]["adp"] = [late]
    http.cve_services = Resp(200, record)
    assert cs.query_cve_services(CVE)["ssvc"] is None
    iq.B3_CACHE.clear()
    options = [{"Mission Prevalence": "high"}] * 10 + [{"Exploitation": "active"}]
    deep = {**real, "metrics": [{"other": {"type": "ssvc", "content": {"options": options}}}]}
    record["containers"]["adp"] = [deep]
    http.cve_services = Resp(200, record)
    assert cs.query_cve_services(CVE)["ssvc"] is None
    iq.B3_CACHE.clear()
    wide = {"a": "x", "b": "y", "c": "z", "Exploitation": "active"}
    record["containers"]["adp"] = [{**real, "metrics": [{"other": {"type": "ssvc", "content": {"options": [wide]}}}]}]
    http.cve_services = Resp(200, record)
    assert cs.query_cve_services(CVE)["ssvc"] is None
    assert ssvc_metric["other"]["type"] == "ssvc"


def test_the_ssvc_version_and_dates_are_cleaned(http):
    record = cve_record()
    content = record["containers"]["adp"][0]["metrics"][0]["other"]["content"]
    content["version"] = "9" * 50
    content["timestamp"] = "not a date"
    http.cve_services = Resp(200, record)
    ssvc = cs.query_cve_services(CVE)["ssvc"]
    assert ssvc["version"] == "9" * 12 and ssvc["assessed"] == ""


def test_odd_metadata_is_dropped_not_displayed(http):
    record = cve_record(published="soon", public="2024-02-30T00:00:00Z", exploits=False)
    record["cveMetadata"]["state"] = "<b>PUBLISHED</b>"
    record["cveMetadata"]["dateUpdated"] = 5
    record["containers"]["cna"]["exploits"] = "text"
    http.cve_services = Resp(200, record)
    out = cs.query_cve_services(CVE)
    assert (out["state"], out["published"], out["public"], out["updated"], out["vendor_exploit_notes"]) == ("", "", "", "", 0)


def test_the_vendor_note_count_is_bounded(http):
    record = cve_record()
    record["containers"]["cna"]["exploits"] = [{"lang": "en"}] * 500
    http.cve_services = Resp(200, record)
    assert cs.query_cve_services(CVE)["vendor_exploit_notes"] == 99


def test_a_cve_that_does_not_exist_is_not_found_and_not_an_error(http):
    http.cve_services = Resp(404, {"error": "CVE_RECORD_DNE", "message": "The cve record for the cve id does not exist."})
    out = cs.query_cve_services("CVE-2099-0001")
    assert out["found"] is False and "error" not in out
    assert ttl_of("cve_signals:cve_services:CVE-2099-0001") == iq.B3_TTL["miss"]


@pytest.mark.parametrize("reply", [Resp(404, None, ValueError("html")), Resp(404, {"message": "Not Found"}), Resp(404, ["x"]), Resp(404, {"error": "OTHER"})])
def test_any_other_404_is_an_error(http, reply):
    http.cve_services = reply
    out = cs.query_cve_services(CVE)
    assert "error" in out and "found" not in out
    assert f"cve_signals:cve_services:{CVE}" not in iq.B3_CACHE


@pytest.mark.parametrize("status,needle", [(400, "invalid request (400)"), (403, "access denied (403)"), (429, "rate limited (429)"), (500, "provider error (500)"),
                                           (302, "unexpected status (302)")])
def test_http_failures_are_errors(http, status, needle):
    http.cve_services = Resp(status, {"error": "x"})
    out = cs.query_cve_services(CVE)
    assert needle in out["error"] and out["error"].startswith("CVE Services")
    assert f"cve_signals:cve_services:{CVE}" not in iq.B3_CACHE


@pytest.mark.parametrize("reply", [Resp(200, None, ValueError("x")), Resp(200, raw=b"[" * 100000), Resp(200, raw=b""), Resp(200, raw=b"\xff\xfe{"), Resp(200, ["x"]), Resp(200, "text"), Resp(200, {}), Resp(200, {"cveMetadata": []}),
                                   Resp(200, {"cveMetadata": {"cveId": "CVE-2020-0001"}}), Resp(200, {"cveMetadata": {"cveId": 5}})])
def test_a_200_with_the_wrong_shape_is_an_error(http, reply):
    http.cve_services = reply
    assert "unexpected response shape" in cs.query_cve_services(CVE)["error"]


@pytest.mark.parametrize("exc,message", [(requests.exceptions.Timeout(), "CVE Services: timed out"), (requests.exceptions.ConnectionError("proxy.corp.example:3128 refused"),
                                                                                                   "CVE Services: request failed (ConnectionError)"),
                                         (RuntimeError("boom /srv/secret"), "CVE Services: request failed (RuntimeError)")])
def test_network_failures_are_errors_without_the_library_message(http, exc, message):
    http.cve_services = exc
    assert cs.query_cve_services(CVE) == {"error": message}


# ── Giới hạn kích thước phản hồi ────────────────────────────────────────────────

def padded_json(total):
    """Một thân JSON hợp lệ dài đúng `total` byte (đệm khoảng trắng ở cuối)."""
    body = b'{"value": []}'
    return body + b" " * (total - len(body))


def test_the_body_limit_accepts_exactly_the_limit_and_refuses_one_byte_more(http):
    http.msrc = Resp(200, raw=padded_json(cs.MAX_BODY))
    assert cs.query_msrc_flags(MS_CVE)["found"] is False  # đọc được cả thân, JSON hợp lệ nhưng không có dòng nào
    iq.B3_CACHE.clear()
    http.msrc = Resp(200, raw=padded_json(cs.MAX_BODY + 1))
    assert cs.query_msrc_flags(MS_CVE) == {"error": "Microsoft MSRC: the answer is larger than 4 MB"}


@pytest.mark.parametrize("source,call,prefix,requests_made", [("cve_services", lambda: cs.query_cve_services(CVE), "CVE Services", 1), ("msrc", lambda: cs.query_msrc_flags(MS_CVE), "Microsoft MSRC", 1),
                                                              ("circl", lambda: cs.query_circl_sightings(CVE), "CIRCL Vulnerability-Lookup", 3)])
def test_an_oversized_answer_is_an_error_that_is_neither_read_to_the_end_nor_cached(http, source, call, prefix, requests_made):
    huge = Resp(200, raw=b"x" * (cs.MAX_BODY * 3))  # CIRCL hỏi ba loại sighting cùng lúc nên cùng một thân giả bị đọc ba lần
    setattr(http, source, huge)
    assert call() == {"error": f"{prefix}: the answer is larger than 4 MB"}
    assert huge.pulled <= requests_made * (cs.MAX_BODY // 65536 + 2), "phải dừng đọc ngay khi vượt giới hạn"
    assert huge.chunk_size == 65536, "đọc từng khúc 64 KiB để bộ nhớ không phình theo thân"
    assert huge.closed is True
    assert not [k for k in iq.B3_CACHE if k.startswith("cve_signals:")]


def test_the_connection_is_returned_after_every_answer(http):
    replies = {"cve_services": Resp(200, cve_record()), "msrc": Resp(200, {"value": [MSRC_ROW]}), "circl": default_circl()}
    http.cve_services, http.msrc, http.circl = replies["cve_services"], replies["msrc"], replies["circl"]
    cs.collect(CVE)
    cs.query_msrc_flags(MS_CVE)
    assert replies["cve_services"].closed is True and replies["msrc"].closed is True
    assert all(page.closed for page in replies["circl"].values())
    # Cả khi thân không đọc được hay là lỗi HTTP.
    for reply in (Resp(500, {"error": "x"}), Resp(200, json_error=ValueError("x"))):
        iq.B3_CACHE.clear()
        http.cve_services = reply
        cs.query_cve_services(CVE)
        assert reply.closed is True


# ── Microsoft Security Update Guide ──────────────────────────────────────────────

def test_microsoft_flags_are_normalized(http):
    http.msrc = Resp(200, {"@odata.count": 1, "value": [MSRC_ROW]})
    out = cs.query_msrc_flags(MS_CVE)
    assert out == {"source": "Microsoft MSRC", "cve": MS_CVE, "url": f"https://msrc.microsoft.com/update-guide/vulnerability/{MS_CVE}", "found": True,
                   "exploited": "yes", "publicly_disclosed": "no", "exploitability": "Exploitation Detected", "released": "2024-08-13", "revised": "2024-08-13",
                   "severity": "Important", "impact": "Elevation of Privilege", "title": "Windows Ancillary Function Driver for WinSock Elevation of Privilege Vulnerability",
                   "product": "Windows Ancillary Function Driver for WinSock"}
    assert ttl_of(f"cve_signals:msrc:{MS_CVE}") == iq.B3_TTL["short"]


def test_microsoft_release_and_revision_dates_are_not_mixed_up(http):
    http.msrc = Resp(200, {"value": [{**MSRC_ROW, "cveNumber": "CVE-2021-44228", "releaseDate": "2021-12-16T08:00:00Z", "latestRevisionDate": "2022-01-20T08:00:00Z"}]})
    out = cs.query_msrc_flags("CVE-2021-44228")
    assert (out["released"], out["revised"]) == ("2021-12-16", "2022-01-20")


def test_the_odata_filter_is_built_by_hand_with_percent_encoded_spaces(http):
    """requests mã hóa dấu cách trong params= thành "+" mà máy chủ OData không hiểu, nên URL phải dựng tay (mã CVE đã qua regex nên an toàn)."""
    cs.query_msrc_flags(MS_CVE)
    (call,) = http.calls
    assert call["url"] == f"https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability?%24filter=cveNumber%20eq%20%27{MS_CVE}%27"
    assert "params" not in call or not call["params"]
    assert call["allow_redirects"] is False and call["stream"] is True and call["timeout"] == (5, 15)


def test_a_cve_microsoft_did_not_issue_is_not_found_and_not_an_error(http):
    out = cs.query_msrc_flags(CVE)
    assert out["found"] is False and "error" not in out and "not a Microsoft-issued CVE" in out["message"]
    assert ttl_of(f"cve_signals:msrc:{CVE}") == iq.B3_TTL["miss"]


def test_a_row_for_another_cve_is_ignored(http):
    http.msrc = Resp(200, {"value": [{**MSRC_ROW, "cveNumber": "CVE-2024-99999"}, "x", None, 5]})
    assert cs.query_msrc_flags(MS_CVE)["found"] is False


@pytest.mark.parametrize("raw,expected", [("Yes", "yes"), ("No", "no"), (" yes ", "yes"), ("YES", "yes"), ("N/A", ""), ("", ""), (None, ""), (True, ""), (1, ""), (["Yes"], "")])
def test_microsoft_flags_are_yes_no_or_unknown(http, raw, expected):
    http.msrc = Resp(200, {"value": [{**MSRC_ROW, "exploited": raw, "publiclyDisclosed": raw}]})
    out = cs.query_msrc_flags(MS_CVE)
    assert (out["exploited"], out["publicly_disclosed"]) == (expected, expected)


def test_a_row_without_the_flags_leaves_them_unknown(http):
    row = {k: v for k, v in MSRC_ROW.items() if k not in ("exploited", "publiclyDisclosed", "latestSoftwareRelease")}
    http.msrc = Resp(200, {"value": [row]})
    out = cs.query_msrc_flags(MS_CVE)
    assert out["found"] is True and (out["exploited"], out["publicly_disclosed"], out["exploitability"]) == ("", "", "")


def test_microsoft_texts_are_cleaned_and_bounded(http):
    rlo = chr(0x202e)
    http.msrc = Resp(200, {"value": [{**MSRC_ROW, "cveTitle": f"Evil{rlo}\x00 title " + "x" * 400, "tag": "p" * 300, "severity": "S" * 99, "impact": "I" * 99,
                                      "latestSoftwareRelease": "R" * 99, "releaseDate": "soon", "latestRevisionDate": None}]})
    out = cs.query_msrc_flags(MS_CVE)
    assert out["title"].startswith("Evil title xxx") and len(out["title"]) == 160 and len(out["product"]) == 80
    assert len(out["severity"]) == 20 and len(out["impact"]) == 40 and len(out["exploitability"]) == 60
    assert out["released"] == "" and out["revised"] == ""
    assert rlo not in json.dumps(out, ensure_ascii=False) and "\x00" not in json.dumps(out)


@pytest.mark.parametrize("reply", [Resp(200, None, ValueError("x")), Resp(200, ["x"]), Resp(200, {}), Resp(200, {"value": "x"}), Resp(200, {"value": None}), Resp(200, "text")])
def test_a_microsoft_200_with_the_wrong_shape_is_an_error(http, reply):
    http.msrc = reply
    assert "unexpected response shape" in cs.query_msrc_flags(MS_CVE)["error"]
    assert f"cve_signals:msrc:{MS_CVE}" not in iq.B3_CACHE


@pytest.mark.parametrize("status,needle", [(404, "not found (404)"), (429, "rate limited (429)"), (500, "provider error (500)")])
def test_microsoft_http_failures_are_errors(http, status, needle):
    http.msrc = Resp(status, None, ValueError("empty body"))
    assert needle in cs.query_msrc_flags(MS_CVE)["error"]


def test_microsoft_network_failures_are_errors(http):
    http.msrc = requests.exceptions.Timeout()
    assert cs.query_msrc_flags(MS_CVE) == {"error": "Microsoft MSRC: timed out"}
    http.msrc = requests.exceptions.ConnectionError("secret-proxy")
    assert cs.query_msrc_flags(MS_CVE) == {"error": "Microsoft MSRC: request failed (ConnectionError)"}


# ── CIRCL Vulnerability-Lookup: sighting ─────────────────────────────────────────

def test_sightings_are_counted_by_type_and_a_honeypot_is_recognized(http):
    out = cs.query_circl_sightings(CVE)
    assert out == {"source": "CIRCL Vulnerability-Lookup", "cve": CVE, "url": f"https://vulnerability.circl.lu/vuln/{CVE}", "found": True,
                   "exploited": {"count": 160, "latest": "2026-12-08", "honeypot": True, "latest_honeypot": "2026-12-08"},
                   "proof_of_concept": {"count": 77, "latest": "2026-11-13"}, "seen": {"count": 175, "latest": "2026-11-13"}}
    assert ttl_of(f"cve_signals:circl:{CVE}") == iq.B3_TTL["short"]


def test_one_small_request_per_sighting_type(http):
    cs.query_circl_sightings(CVE)
    by_type = {c["params"]["type"]: c for c in http.calls}
    assert set(by_type) == {"exploited", "published-proof-of-concept", "seen"} and len(http.calls) == 3
    assert {t: c["params"]["per_page"] for t, c in by_type.items()} == {"exploited": 10, "published-proof-of-concept": 1, "seen": 1}
    for call in http.calls:
        assert call["url"] == "https://vulnerability.circl.lu/api/sighting/" and call["params"]["vuln_id"] == CVE
        assert call["allow_redirects"] is False and call["stream"] is True and call["timeout"] == (5, 20)


def test_sighting_content_and_sources_are_never_returned(http):
    secret = "ĐỪNG HIỂN THỊ " * 400
    http.circl = {"exploited": circl_page([sighting("exploited", HONEYPOT, "2026-12-08", content=secret), sighting("exploited", "https://evil.example/<script>", content=secret)], count=2),
                  "published-proof-of-concept": circl_page([], count=0, per_page=1), "seen": circl_page([sighting("seen", content=secret)], count=1, per_page=1)}
    text = json.dumps(cs.query_circl_sightings(CVE), ensure_ascii=False)
    assert "ĐỪNG" not in text and "evil.example" not in text and "Shadowserver" not in text and len(text) < 600


def test_a_server_that_returns_more_rows_than_asked_is_cut_to_the_page_size(http):
    pages = default_circl()
    pages["seen"] = circl_page([sighting("seen", day="2026-11-13"), sighting("seen", day="2026-12-30")], count=175, per_page=1)
    http.circl = pages
    assert cs.query_circl_sightings(CVE)["seen"] == {"count": 175, "latest": "2026-11-13"}


def test_the_latest_honeypot_day_comes_only_from_honeypot_rows(http):
    pages = default_circl()
    pages["exploited"] = circl_page([sighting("exploited", day="2026-12-10"), sighting("exploited", HONEYPOT, "2026-12-08")], count=2)
    http.circl = pages
    assert cs.query_circl_sightings(CVE)["exploited"] == {"count": 2, "latest": "2026-12-10", "honeypot": True, "latest_honeypot": "2026-12-08"}


def test_chatter_alone_is_not_a_honeypot(http):
    http.circl = {"exploited": circl_page([sighting("exploited", "https://bsky.app/profile/x", "2026-12-05"), sighting("exploited", "https://t.me/y", "2026-12-04")], count=40),
                  "published-proof-of-concept": circl_page([], count=0, per_page=1), "seen": circl_page([], count=0, per_page=1)}
    out = cs.query_circl_sightings(CVE)
    assert out["exploited"] == {"count": 40, "latest": "2026-12-05", "honeypot": False, "latest_honeypot": ""}


@pytest.mark.parametrize("source", ["The Shadowserver (honeypot/compromised-website) - (2026-12-08)", "shadowserver", "the Shadowserver (honeypot/exploited-vulnerabilities)",
                                    "https://x.example/The Shadowserver (honeypot/exploited-vulnerabilities)", "", None, 5])
def test_only_the_exact_exploited_honeypot_source_counts(http, source):
    http.circl = {"exploited": circl_page([sighting("exploited", source)], count=1), "published-proof-of-concept": circl_page([], count=0, per_page=1), "seen": circl_page([], count=0, per_page=1)}
    assert cs.query_circl_sightings(CVE)["exploited"]["honeypot"] is False


def test_rows_for_another_cve_or_type_are_ignored(http):
    http.circl = {"exploited": circl_page([sighting("exploited", HONEYPOT, cve="CVE-2024-9999"), sighting("seen", HONEYPOT), "x", None, 5], count=3),
                  "published-proof-of-concept": circl_page([], count=0, per_page=1), "seen": circl_page([], count=0, per_page=1)}
    out = cs.query_circl_sightings(CVE)
    assert out["exploited"]["honeypot"] is False and out["exploited"]["latest"] == ""


def test_a_cve_without_sightings_is_not_found_and_not_an_error(http):
    http.circl = {t: circl_page([], count=0, per_page=1) for t in cs.SIGHTING_TYPES}
    out = cs.query_circl_sightings(CVE)
    assert out["found"] is False and "error" not in out and "exploited" not in out
    assert ttl_of(f"cve_signals:circl:{CVE}") == iq.B3_TTL["miss"]


@pytest.mark.parametrize("bad", [True, -1, "5", 1.5, None])
def test_a_count_that_is_not_a_non_negative_integer_is_an_error(http, bad):
    http.circl = Resp(200, {"metadata": {"count": bad}, "data": []})
    assert "unexpected response shape" in cs.query_circl_sightings(CVE)["error"]


def test_a_huge_count_is_capped(http):
    http.circl = {t: circl_page([], count=10 ** 30, per_page=1) for t in cs.SIGHTING_TYPES}
    assert cs.query_circl_sightings(CVE)["seen"]["count"] == 10 ** 9


@pytest.mark.parametrize("reply", [Resp(200, None, ValueError("x")), Resp(200, ["x"]), Resp(200, {}), Resp(200, {"metadata": {"count": 1}}), Resp(200, {"metadata": {"count": 1}, "data": "x"}),
                                   Resp(200, {"metadata": [], "data": []})])
def test_a_200_from_circl_with_the_wrong_shape_is_an_error(http, reply):
    http.circl = reply
    assert cs.query_circl_sightings(CVE) == {"error": "CIRCL Vulnerability-Lookup: unexpected response shape"}
    assert f"cve_signals:circl:{CVE}" not in iq.B3_CACHE


@pytest.mark.parametrize("status,needle,flag", [(429, "rate limited (429)", True), (500, "provider error (500)", False), (403, "access denied (403)", False)])
def test_a_failing_status_on_any_page_is_a_named_error(http, status, needle, flag):
    pages = default_circl()
    pages["seen"] = Resp(status, {"detail": "x"})
    http.circl = pages
    out = cs.query_circl_sightings(CVE)
    assert needle in out["error"] and bool(out.get("rate_limited")) is flag


def test_circl_network_failures_are_errors(http):
    http.circl = requests.exceptions.Timeout()
    assert cs.query_circl_sightings(CVE) == {"error": "CIRCL Vulnerability-Lookup: timed out"}
    http.circl = requests.exceptions.ConnectionError("secret-proxy")
    assert cs.query_circl_sightings(CVE) == {"error": "CIRCL Vulnerability-Lookup: request failed (ConnectionError)"}


# ── Dữ liệu cục bộ ──────────────────────────────────────────────────────────────

KEV_ROW = {"date_added": "2024-04-12", "due_date": "2024-04-19", "vendor_project": "Palo Alto Networks", "product": "PAN-OS", "vulnerability_name": "PAN-OS Command Injection",
           "known_ransomware_campaign_use": "Known", "sources": ["CISA KEV"]}


def test_local_signals_read_kev_epss_and_poc_counts(monkeypatch):
    entry = {"cve": CVE, "published": "2024-04-12", "poc": ["https://github.com/a/b"] * 3, "nuclei": ["https://x/n"], "msf": ["https://x/m"], "edb": [], "vulhub": None}
    set_local(monkeypatch, kev={CVE: KEV_ROW}, epss={CVE: [0.99999, 1.0]}, entries=[entry, {"cve": "CVE-2000-0001"}])
    out = cs.local_signals(CVE)
    assert out["loaded"] is True and out["published"] == "2024-04-12"
    assert out["kev"] == {"date_added": "2024-04-12", "due_date": "2024-04-19", "ransomware": True, "vendor": "Palo Alto Networks", "product": "PAN-OS", "name": "PAN-OS Command Injection"}
    assert out["epss"] == {"score": 0.99999, "percentile": 1.0}
    assert out["pocs"] == {"github": 3, "nuclei": 1, "metasploit": 1, "exploit_db": 0, "vulhub": 0, "total": 5}


def test_local_signals_are_empty_when_the_dataset_is_not_loaded(monkeypatch):
    monkeypatch.setattr(pocindex_mod, "state", {"ready": False})
    out = cs.local_signals(CVE)
    assert out == {"loaded": False, "kev": None, "epss": None, "pocs": {"github": 0, "nuclei": 0, "metasploit": 0, "exploit_db": 0, "vulhub": 0, "total": 0}, "published": ""}


def test_a_cve_missing_from_every_local_table_is_all_empty(monkeypatch):
    set_local(monkeypatch, kev={"CVE-2000-0001": KEV_ROW}, epss={"CVE-2000-0001": [0.1, 0.2]}, entries=[{"cve": "CVE-2000-0001", "poc": ["u"]}])
    out = cs.local_signals(CVE)
    assert out["kev"] is None and out["epss"] is None and out["pocs"]["total"] == 0


@pytest.mark.parametrize("raw", [[2, 0.5], [0.5, 2], [-0.1, 0.5], [True, 0.5], ["0.5", 0.5], [0.5], [], None, "x", {"a": 1}, [None, None]])
def test_epss_values_must_be_probabilities(monkeypatch, raw):
    set_local(monkeypatch, epss={CVE: raw})
    assert cs.local_signals(CVE)["epss"] is None


def test_ransomware_is_only_true_for_known(monkeypatch):
    for value, expected in (("Known", True), ("known", True), ("Unknown", False), ("", False), (None, False), (1, False)):
        set_local(monkeypatch, kev={CVE: {**KEV_ROW, "known_ransomware_campaign_use": value}})
        assert cs.local_signals(CVE)["kev"]["ransomware"] is expected, value


def test_a_kev_row_that_is_not_a_dict_is_ignored_and_dates_are_validated(monkeypatch):
    set_local(monkeypatch, kev={CVE: ["2024-04-12", 1]})
    assert cs.local_signals(CVE)["kev"] is None
    set_local(monkeypatch, kev={CVE: {**KEV_ROW, "date_added": "soon", "due_date": None, "vendor_project": "V" * 300}})
    out = cs.local_signals(CVE)["kev"]
    assert out["date_added"] == "" and out["due_date"] == "" and len(out["vendor"]) == 80


def test_only_strings_in_a_poc_list_are_links(monkeypatch):
    set_local(monkeypatch, entries=[{"cve": CVE, "poc": ["u", None, 5, ["x"], {"a": 1}, "v"], "nuclei": [None, 7], "msf": ["m"]}])
    pocs = cs.local_signals(CVE)["pocs"]
    assert (pocs["github"], pocs["nuclei"], pocs["metasploit"], pocs["total"]) == (2, 0, 1, 3)


def test_poc_link_counts_only_count_strings_and_are_bounded(monkeypatch):
    set_local(monkeypatch, entries=[{"cve": CVE, "poc": ["u", None, 5, ["x"], "v"] + ["w"] * 2000, "nuclei": "not-a-list", "published": "2024-13-45"}])
    out = cs.local_signals(CVE)
    assert out["pocs"]["github"] == 999 and out["pocs"]["nuclei"] == 0 and out["published"] == ""


def test_the_local_index_is_rebuilt_when_the_dataset_changes(monkeypatch):
    set_local(monkeypatch, entries=[{"cve": CVE, "poc": ["a"]}])
    assert cs.local_signals(CVE)["pocs"]["github"] == 1
    set_local(monkeypatch, entries=[{"cve": CVE, "poc": ["a", "b"]}])
    assert cs.local_signals(CVE)["pocs"]["github"] == 2


def test_the_local_lookup_loads_the_index_from_disk_first(monkeypatch):
    """Lần gọi đầu tiên sau khi khởi động có thể đến trước khi chỉ mục PoC/KEV được nạp: phải nạp (từ đĩa, không từ mạng) trước khi đọc."""
    calls = []
    monkeypatch.setattr(pocindex_mod, "ensure_pocindex_loaded", lambda: calls.append("load") or True)
    cs.local_signals(CVE)
    assert calls == ["load"]


def test_the_local_lookup_never_touches_the_network(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("dữ liệu cục bộ không được gọi mạng")

    monkeypatch.setattr(cs.requests, "get", forbidden)
    set_local(monkeypatch, kev={CVE: KEV_ROW})
    assert cs.local_signals(CVE)["kev"] is not None


# ── Suy luận giai đoạn ──────────────────────────────────────────────────────────

def local_with(kev_added=None, published="", ransomware=False, poc_total=0, epss=None):
    kev = {"date_added": kev_added, "due_date": "", "ransomware": ransomware, "vendor": "", "product": "", "name": ""} if kev_added else None
    return {"loaded": True, "kev": kev, "epss": epss, "pocs": {"github": poc_total, "nuclei": 0, "metasploit": 0, "exploit_db": 0, "vulhub": 0, "total": poc_total}, "published": published}


def services(**overrides):
    base = {"found": True, "published": "2024-04-12", "public": "", "ssvc": None, "kev_added": "", "vendor_exploit_notes": 0}
    base.update(overrides)
    return base


def ssvc(exploitation="none"):
    return {"exploitation": exploitation, "automatable": "no", "technical_impact": "partial", "assessed": "2024-04-17", "version": "2.0.3"}


def circl_found(exploited=0, honeypot=False, poc=0, seen=0):
    return {"found": True, "exploited": {"count": exploited, "latest": "", "honeypot": honeypot, "latest_honeypot": ""}, "proof_of_concept": {"count": poc, "latest": ""},
            "seen": {"count": seen, "latest": ""}}


MS_NO = {"found": False}


@pytest.mark.parametrize("lag,stage", [(0, "zero_day_suspected"), (7, "zero_day_suspected"), (8, "n_day_exploited"), (400, "n_day_exploited"), (-3, "zero_day_suspected")])
def test_kev_listed_within_a_week_of_disclosure_is_a_suspected_zero_day(lag, stage):
    published = datetime.date(2024, 4, 12)
    added = (published + datetime.timedelta(days=lag)).isoformat()
    out = cs.assess(local_with(kev_added=added, published=published.isoformat()), {}, {}, {})
    assert out["stage"] == stage and out["kev_lag_days"] == lag and "kev" in out["evidence"]
    assert ("kev_at_disclosure" in out["evidence"]) == (stage == "zero_day_suspected")


def test_the_earliest_known_public_date_starts_the_clock():
    out = cs.assess(local_with(kev_added="2024-04-30", published="2024-04-25"), services(published="2024-04-20", public="2024-04-14"), MS_NO, {})
    assert out["kev_lag_days"] == 16 and out["stage"] == "n_day_exploited"


def test_kev_without_any_publication_date_is_exploited_but_not_a_zero_day():
    out = cs.assess(local_with(kev_added="2024-04-12"), {}, {}, {})
    assert out["stage"] == "n_day_exploited" and out["kev_lag_days"] is None


def test_the_kev_date_from_cisa_adp_counts_when_the_local_catalog_has_no_entry():
    out = cs.assess(local_with(), services(kev_added="2024-04-13", published="2024-04-12"), {}, {})
    assert out["stage"] == "zero_day_suspected" and out["evidence"][:2] == ["kev", "kev_at_disclosure"]


def test_the_local_kev_date_wins_over_the_cisa_adp_date_when_both_exist():
    early = cs.assess(local_with(kev_added="2024-04-12", published="2024-04-12"), services(kev_added="2024-06-01", published="2024-04-12"), {}, {})
    assert early["kev_lag_days"] == 0 and early["stage"] == "zero_day_suspected"
    late = cs.assess(local_with(kev_added="2024-06-01", published="2024-04-12"), services(kev_added="2024-04-12", published="2024-04-12"), {}, {})
    assert late["kev_lag_days"] == 50 and late["stage"] == "n_day_exploited"
    # Dòng KEV cục bộ không có ngày dùng được thì ngày của ADP thay vào.
    fallback = cs.assess(local_with(kev_added="soon", published="2024-04-12"), services(kev_added="2024-04-13", published="2024-04-12"), {}, {})
    assert fallback["kev_lag_days"] == 1 and fallback["stage"] == "zero_day_suspected"


def test_microsoft_flags_set_at_the_first_release_make_a_suspected_zero_day():
    ms = {"found": True, "exploited": "yes", "publicly_disclosed": "no", "released": "2024-08-13", "revised": "2024-08-13"}
    out = cs.assess(local_with(), services(), ms, {})
    assert out["stage"] == "zero_day_suspected" and {"msrc_exploited", "msrc_at_release"} <= set(out["evidence"])


def test_a_flag_that_was_revised_after_release_is_exploited_but_not_provably_a_zero_day():
    ms = {"found": True, "exploited": "yes", "publicly_disclosed": "no", "released": "2021-12-16", "revised": "2022-01-20"}
    out = cs.assess(local_with(), services(), ms, {})
    assert out["stage"] == "n_day_exploited" and "msrc_at_release" not in out["evidence"]


def test_public_disclosure_before_the_patch_counts_for_microsoft_even_without_exploitation():
    ms = {"found": True, "exploited": "no", "publicly_disclosed": "yes", "released": "2024-08-13", "revised": "2024-08-13"}
    out = cs.assess(local_with(), services(), ms, {})
    assert out["stage"] == "zero_day_suspected" and "msrc_disclosed" in out["evidence"] and "msrc_exploited" not in out["evidence"]


def test_microsoft_no_flags_is_no_evidence():
    ms = {"found": True, "exploited": "no", "publicly_disclosed": "no", "released": "2024-08-13", "revised": "2024-08-13"}
    assert cs.assess(local_with(), services(), ms, {})["stage"] == "no_signal"


def test_ssvc_active_means_exploited_and_poc_means_a_public_exploit():
    assert cs.assess(local_with(), services(ssvc=ssvc("active")), MS_NO, {})["stage"] == "n_day_exploited"
    out = cs.assess(local_with(), services(ssvc=ssvc("poc")), MS_NO, {})
    assert out["stage"] == "n_day_poc" and out["evidence"] == ["ssvc_poc"]
    assert cs.assess(local_with(), services(ssvc=ssvc("none")), MS_NO, {})["stage"] == "no_signal"


def test_a_honeypot_proves_exploitation_but_chatter_does_not():
    out = cs.assess(local_with(), services(), MS_NO, circl_found(exploited=5, honeypot=True))
    assert out["stage"] == "n_day_exploited" and out["evidence"] == ["honeypot"]
    out = cs.assess(local_with(), services(), MS_NO, circl_found(exploited=500, honeypot=False))
    assert out["stage"] == "no_signal" and out["evidence"] == ["chatter_exploited"]


def test_a_public_exploit_without_exploitation_evidence_is_an_n_day_poc():
    out = cs.assess(local_with(poc_total=3), services(), MS_NO, circl_found())
    assert out["stage"] == "n_day_poc" and out["evidence"] == ["poc_public"]


def test_a_vendor_exploit_note_counts_as_exploit_information():
    out = cs.assess(local_with(), services(vendor_exploit_notes=1), MS_NO, {})
    assert out["stage"] == "n_day_poc" and out["evidence"] == ["vendor_exploit_note"]


def test_poc_sightings_alone_are_recorded_but_do_not_raise_the_stage():
    out = cs.assess(local_with(), services(), MS_NO, circl_found(poc=30))
    assert out["stage"] == "no_signal" and out["evidence"] == ["poc_sighting"]


def test_exploitation_outranks_a_public_exploit():
    out = cs.assess(local_with(kev_added="2024-08-01", published="2024-01-01", poc_total=9), services(), MS_NO, {})
    assert out["stage"] == "n_day_exploited" and out["evidence"] == ["kev", "poc_public"]


def test_ransomware_use_is_evidence_but_does_not_change_the_stage():
    out = cs.assess(local_with(kev_added="2020-01-01", published="2019-01-01", ransomware=True), {}, {}, {})
    assert out["stage"] == "n_day_exploited" and out["evidence"] == ["kev", "ransomware"]


def test_no_answer_from_anywhere_is_unknown_but_an_answer_of_nothing_is_no_signal():
    assert cs.assess(local_with(), {}, {}, {})["stage"] == "unknown"
    assert cs.assess(local_with(), {"found": False}, {}, {})["stage"] == "no_signal"
    assert cs.assess(local_with(epss={"score": 0.01, "percentile": 0.2}), {}, {}, {})["stage"] == "no_signal"


def test_local_evidence_still_counts_when_every_remote_source_failed():
    out = cs.assess(local_with(kev_added="2024-04-12", published="2024-04-12"), {}, {}, {})
    assert out["stage"] == "zero_day_suspected"


def test_malformed_source_shapes_count_for_nothing():
    junk = {"ssvc": "x", "exploited": ["a"], "proof_of_concept": 5, "kev_added": 7, "vendor_exploit_notes": "many", "published": 5, "public": ["x"]}
    out = cs.assess({"kev": "x", "pocs": "y", "epss": None, "published": 20240412}, junk, {"exploited": 5, "released": 1, "revised": 1}, junk)
    assert out == {"stage": "no_signal", "evidence": [], "kev_lag_days": None}


@pytest.mark.parametrize("exploited", [{"count": True}, {"count": "9"}, {"count": -4}, {"count": 2.5}, {"honeypot": "yes"}, {"honeypot": 1}, {"count": 0, "honeypot": False}])
def test_untyped_sighting_values_are_not_evidence(exploited):
    out = cs.assess(local_with(), services(), MS_NO, {"found": True, "exploited": exploited})
    assert out == {"stage": "no_signal", "evidence": [], "kev_lag_days": None}


@pytest.mark.parametrize("counts", [{"vendor_exploit_notes": True}, {"vendor_exploit_notes": "1"}, {"vendor_exploit_notes": -1}, {"kev_added": "soon"}, {"kev_added": 20240412}])
def test_untyped_remote_values_are_not_evidence(counts):
    assert cs.assess(local_with(), services(**counts), MS_NO, {})["evidence"] == []


def test_a_kev_row_with_no_usable_date_is_still_exploitation_evidence_but_has_no_lag():
    local = local_with(kev_added="2024-04-12", published="2024-04-10")
    local["kev"]["date_added"] = "soon"
    local["kev"]["ransomware"] = "Known"  # chỉ True thật mới tính: chuỗi lạ không phải bằng chứng
    out = cs.assess(local, {}, {}, {})
    assert out == {"stage": "n_day_exploited", "evidence": ["kev"], "kev_lag_days": None}


# ── Gộp ─────────────────────────────────────────────────────────────────────────

def test_collect_merges_local_and_remote_signals(http, monkeypatch):
    set_local(monkeypatch, kev={CVE: KEV_ROW}, epss={CVE: [0.99999, 1.0]}, entries=[{"cve": CVE, "published": "2024-04-12", "poc": ["u1", "u2"], "msf": ["m"]}])
    out = cs.collect(" cve-2024-3400 ")
    assert out["cve"] == CVE and out["stage"] == "zero_day_suspected" and out["errors"] == {}
    assert out["kev_lag_days"] == 0
    assert out["evidence"] == ["kev", "kev_at_disclosure", "ransomware", "ssvc_active", "honeypot", "poc_public", "poc_sighting", "vendor_exploit_note"]
    assert out["local"]["pocs"]["total"] == 3 and out["cve_services"]["ssvc"]["exploitation"] == "active"
    assert out["msrc"]["found"] is False and out["circl"]["exploited"]["honeypot"] is True
    assert datetime.datetime.strptime(out["generated_at"], "%Y-%m-%dT%H:%M:%SZ")


def test_collect_asks_each_remote_source_once_and_only_the_known_hosts(http):
    cs.collect(CVE)
    assert len(http.urls(cs.CVE_SERVICES_URL)) == 1 and len(http.urls(cs.MSRC_SUG_URL)) == 1 and len(http.urls(cs.CIRCL_SIGHTING_URL)) == 3
    cs.collect(CVE)
    assert len(http.calls) == 5, "lần thứ hai chỉ dùng bộ nhớ đệm"


@pytest.mark.parametrize("bad", ["", "1", "test", "CVE-2024-3400;x", None, 5, "../etc/passwd"])
def test_collect_refuses_a_malformed_id_and_sends_nothing(http, bad):
    out = cs.collect(bad)
    assert out == {"error": "A valid CVE id such as CVE-2024-3400 is required."} and http.calls == []


def test_one_failing_source_does_not_spoil_the_others(http):
    http.cve_services = Resp(503, {})
    out = cs.collect(CVE)
    assert out["errors"] == {"cve_services": "CVE Services: provider error (503)"} and out["cve_services"] is None
    assert out["msrc"]["found"] is False and out["circl"]["found"] is True
    assert out["stage"] == "n_day_exploited" and "honeypot" in out["evidence"]


def test_every_source_failing_without_local_data_is_unknown(http):
    http.cve_services = requests.exceptions.Timeout()
    http.msrc = requests.exceptions.ConnectionError("x")
    http.circl = Resp(500, {})
    out = cs.collect(CVE)
    assert out["stage"] == "unknown" and set(out["errors"]) == {"cve_services", "msrc", "circl"}
    assert out["cve_services"] is None and out["msrc"] is None and out["circl"] is None


@pytest.mark.parametrize("exc", [RuntimeError("boom /srv/secret"), KeyError("k"), RecursionError()])
def test_an_unexpected_exception_in_a_source_is_contained(monkeypatch, http, exc):
    def explode(cve):
        raise exc

    monkeypatch.setattr(cs, "query_msrc_flags", explode)
    out = cs.collect(CVE)
    assert out["errors"]["msrc"] == f"Microsoft MSRC: unexpected failure ({type(exc).__name__})" and "secret" not in json.dumps(out)
    assert out["cve_services"]["found"] is True


def test_a_source_that_returns_a_non_dict_is_an_error(monkeypatch, http):
    monkeypatch.setattr(cs, "query_circl_sightings", lambda cve: ["x"])
    assert cs.collect(CVE)["errors"]["circl"] == "CIRCL Vulnerability-Lookup: unexpected response"


def test_the_result_is_small_even_for_a_heavily_discussed_cve(http):
    big = "x" * 20000
    http.circl = {"exploited": circl_page([sighting("exploited", HONEYPOT, content=big)] * 10, count=1456), "published-proof-of-concept": circl_page([sighting("published-proof-of-concept", content=big)], count=190, per_page=1),
                  "seen": circl_page([sighting("seen", content=big)], count=516, per_page=1)}
    assert len(json.dumps(cs.collect(CVE))) < 3000


# ── Route ───────────────────────────────────────────────────────────────────────

def test_the_route_returns_the_signal_sheet(client, http):
    resp = client.get(f"/api/cve/signals/{CVE.lower()}")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["cve"] == CVE and body["stage"] == "zero_day_suspected" and set(body) >= {"stage", "evidence", "local", "cve_services", "msrc", "circl", "errors", "generated_at"}


@pytest.mark.parametrize("bad", ["1", "test", "CVE-2024-3400x", "CVE-24-1", "%27%3B--"])
def test_the_route_answers_400_for_a_malformed_id(client, http, bad):
    resp = client.get(f"/api/cve/signals/{bad}")
    assert resp.status_code == 400 and "CVE id" in resp.json()["detail"], resp.text
    assert http.calls == []


def test_the_route_needs_a_session_in_server_mode(client, monkeypatch, http):
    monkeypatch.setenv("METIS_SERVER_MODE", "1")
    assert client.get(f"/api/cve/signals/{CVE}").status_code == 401
    assert http.calls == []
