"""TAXII 2.1: cấu hình MITRE đúng, đọc có phân trang/lọc, lưu bền máy chủ tùy chỉnh (token mã hóa).

Dùng một máy chủ TAXII 2.1 giả trên 127.0.0.1 để chạy thư viện taxii2client thật.
"""
import base64
import http.server
import json
import logging
import os
import stat
import threading
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

pytest.importorskip("taxii2client")

import taxii_client as tc  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
MEDIA = "application/taxii+json;version=2.1"
COLL_ID = "11111111-2222-4333-8444-555555555555"


def _technique(n, **extra):
    obj = {"type": "attack-pattern", "id": f"attack-pattern--{n:08d}-0000-4000-8000-000000000000",
           "name": f"Technique {n}", "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
           "x_mitre_platforms": ["Windows"], "x_mitre_is_subtechnique": n % 2 == 0,
           "external_references": [{"source_name": "mitre-attack", "external_id": f"T{1000 + n}"}]}
    obj.update(extra)
    return obj


class MockTaxii:
    """Máy chủ TAXII 2.1 tối thiểu: discovery, api root, collections, objects (limit/next/type/added_after)."""

    def __init__(self):
        self.requests = []
        self.objects = [_technique(i) for i in range(1, 8)]
        self.page_cap = 100           # máy chủ có thể trả ít hơn `limit` được yêu cầu
        self.extra_roots = 0          # số api root phụ (để thử giới hạn duyệt)
        self.auth_seen = []
        self.base = ""

    def handler(self):
        mock = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _send(self, payload, status=200):
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", MEDIA)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                url = urlparse(self.path)
                query = parse_qs(url.query)
                mock.requests.append((url.path, {k: v for k, v in query.items()}))
                mock.auth_seen.append(self.headers.get("Authorization") or self.headers.get("X-Api-Key"))
                path = url.path
                if path == "/taxii2/":
                    roots = ["/api/v21/"] + [f"/api/extra{i}/" for i in range(mock.extra_roots)]
                    return self._send({"title": "Mock", "default": "/api/v21/", "api_roots": roots})
                if path.startswith("/api/") and path.endswith("/") and path.count("/") == 3:
                    return self._send({"title": "root", "versions": [MEDIA], "max_content_length": 1048576})
                if path.endswith("/collections/"):
                    colls = [{"id": COLL_ID, "title": "Mock Collection", "can_read": True, "can_write": False,
                              "media_types": [MEDIA]}] if path.startswith("/api/v21/") else []
                    return self._send({"collections": colls})
                if path == f"/api/v21/collections/{COLL_ID}/":
                    return self._send({"id": COLL_ID, "title": "Mock Collection", "can_read": True,
                                       "can_write": False, "media_types": [MEDIA]})
                if path == f"/api/v21/collections/{COLL_ID}/objects/":
                    items = mock.objects
                    wanted = query.get("match[type]")
                    if wanted:
                        types = set(",".join(wanted).split(","))
                        items = [o for o in items if o["type"] in types]
                    start = int((query.get("next") or ["0"])[0])
                    size = min(int((query.get("limit") or ["100"])[0]), mock.page_cap)
                    page = items[start:start + size]
                    envelope = {"objects": page}
                    if start + size < len(items):
                        envelope.update(more=True, next=str(start + size))
                    return self._send(envelope)
                self._send({"title": "not found"}, 404)

            def log_message(self, *args):
                pass

        return Handler


@pytest.fixture()
def mock(monkeypatch, tmp_path):
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.setenv(name, "127.0.0.1,localhost")
    # kho cấu hình riêng cho từng test, và "mã hóa" giả để không phụ thuộc auth_service
    monkeypatch.setattr(tc, "STORE_PATH", str(tmp_path / "taxii_servers.json"))
    monkeypatch.setattr(tc, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(tc, "_custom_servers", {})
    monkeypatch.setattr(tc, "_loaded", False)
    monkeypatch.setattr(tc, "_encrypt_secret", lambda v: {"enc": base64.b64encode(v[::-1].encode()).decode(), "nonce": "n"})
    monkeypatch.setattr(tc, "_decrypt_secret", lambda blob: base64.b64decode(blob["enc"]).decode()[::-1])
    server = MockTaxii()
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), server.handler())
    threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    server.base = f"http://127.0.0.1:{httpd.server_address[1]}"
    yield server
    httpd.shutdown()
    httpd.server_close()


def _paths(mock):
    return [path for path, _ in mock.requests]


# --- cấu hình công cộng -----------------------------------------------------------------------
def test_mitre_points_at_the_live_taxii_21_server():
    cfg = tc.PUBLIC_TAXII_SERVERS["mitre-attack"]
    assert cfg["url"] == "https://attack-taxii.mitre.org/taxii2/"
    assert cfg["api_root"] == "https://attack-taxii.mitre.org/api/v21/"
    assert set(cfg["collections"]) == {"enterprise-attack", "mobile-attack", "ics-attack"}
    assert all(v.startswith("x-mitre-collection--") for v in cfg["collections"].values())


def test_the_retired_mitre_taxii_20_host_is_gone_from_the_backend():
    offenders = [p.name for p in (ROOT / "backend").glob("*.py")
                 if "cti-taxii.mitre.org" in p.read_text(encoding="utf-8", errors="replace")
                 and p.name != "taxii_client.py"]
    assert not offenders
    assert "cti-taxii.mitre.org" not in "".join(
        line for line in (ROOT / "backend" / "taxii_client.py").read_text(encoding="utf-8").splitlines()
        if not line.lstrip().startswith(("#", '"""')) and "đã ngừng" not in line)


# --- đọc dữ liệu ---------------------------------------------------------------------------------
def _public_mock(monkeypatch, mock, **overrides):
    cfg = {"url": mock.base + "/taxii2/", "api_root": mock.base + "/api/v21/", "label": "Mock",
           "collections": {"mock": COLL_ID}}
    cfg.update(overrides)
    monkeypatch.setitem(tc.PUBLIC_TAXII_SERVERS, "mock", cfg)


def test_a_known_collection_is_opened_without_discovery(monkeypatch, mock):
    _public_mock(monkeypatch, mock)
    result = tc.poll_collection("mock", "mock", limit=3)
    assert result["count"] == 3 and result["more"] is True and "error" not in result
    assert "/taxii2/" not in _paths(mock), "đã biết ID collection thì không được duyệt các API root"
    assert not any(p.endswith("/collections/") for p in _paths(mock))


def test_the_type_filter_and_added_after_reach_the_server(monkeypatch, mock):
    _public_mock(monkeypatch, mock)
    mock.objects = [_technique(1), {"type": "malware", "id": "malware--00000001-0000-4000-8000-000000000000", "name": "m"}]
    result = tc.poll_collection("mock", "mock", limit=10, added_after="2024-01-01T00:00:00Z", types=["attack-pattern"])
    assert [o["type"] for o in result["objects"]] == ["attack-pattern"]
    query = [q for p, q in mock.requests if p.endswith("/objects/")][0]
    assert query["match[type]"] == ["attack-pattern"] and query["added_after"] == ["2024-01-01T00:00:00Z"]
    assert query["limit"] == ["10"]


def test_pagination_follows_next_until_the_limit_or_the_end(monkeypatch, mock):
    _public_mock(monkeypatch, mock)
    mock.page_cap = 2                                   # máy chủ chỉ trả 2 đối tượng mỗi trang
    result = tc.poll_collection("mock", "mock", limit=5)
    assert [o["name"] for o in result["objects"]] == [f"Technique {i}" for i in range(1, 6)]
    assert result["count"] == 5 and result["more"] is True      # còn 2 đối tượng chưa lấy
    full = tc.poll_collection("mock", "mock", limit=500)
    assert full["count"] == 7 and full["more"] is False


def test_the_limit_is_clamped(monkeypatch, mock):
    _public_mock(monkeypatch, mock)
    assert tc.poll_collection("mock", "mock", limit=0)["count"] == 1
    assert tc.poll_collection("mock", "mock", limit="abc")["count"] == 7  # mặc định 100


def test_invalid_types_are_rejected_before_any_request(monkeypatch, mock):
    _public_mock(monkeypatch, mock)
    result = tc.poll_collection("mock", "mock", types=["attack-pattern", "x y;"])
    assert "error" in result and mock.requests == []


def test_unknown_server_is_an_error():
    assert "Unknown TAXII server" in tc.poll_collection("khong-co", "x")["error"]


def test_custom_server_finds_the_collection_in_the_default_root_first(mock):
    mock.extra_roots = 40            # giống ATT&CK: hàng chục API root theo phiên bản
    tc.add_custom_server("lab", mock.base + "/taxii2/", label="Lab")
    result = tc.poll_collection("lab", "Mock Collection", limit=2)
    assert result["count"] == 2 and "error" not in result
    assert not any("/api/extra" in p for p in _paths(mock)), "không được duyệt các API root phụ khi đã thấy ở root mặc định"


def test_unknown_collection_scans_a_bounded_number_of_roots(mock):
    mock.extra_roots = 40
    tc.add_custom_server("lab", mock.base + "/taxii2/")
    result = tc.poll_collection("lab", "khong-co-collection")
    assert "not found" in result["error"]
    scanned = [p for p in _paths(mock) if p.endswith("/collections/")]
    assert len(scanned) <= tc.MAX_ROOTS_SCANNED


def test_custom_server_with_an_explicit_api_root_skips_discovery(mock):
    tc.add_custom_server("lab", mock.base + "/taxii2/", api_root=mock.base + "/api/v21/")
    assert tc.poll_collection("lab", COLL_ID, limit=1)["count"] == 1
    assert "/taxii2/" not in _paths(mock)


def test_the_auth_header_is_sent_to_custom_servers(mock):
    tc.add_custom_server("lab", mock.base + "/taxii2/", auth_header="X-Api-Key", auth_token="s3cret")
    tc.poll_collection("lab", "Mock Collection", limit=1)
    assert set(mock.auth_seen) == {"s3cret"}


def test_a_token_without_a_header_name_uses_authorization(mock):
    tc.add_custom_server("lab", mock.base + "/taxii2/", auth_token="Bearer abc")
    tc.poll_collection("lab", "Mock Collection", limit=1)
    assert set(mock.auth_seen) == {"Bearer abc"}


def test_errors_do_not_leak_credentials_embedded_in_the_url(monkeypatch):
    monkeypatch.setitem(tc.PUBLIC_TAXII_SERVERS, "mock", {
        "url": "http://user:pa55word@127.0.0.1:1/taxii2/", "api_root": "http://user:pa55word@127.0.0.1:1/api/v21/",
        "collections": {"mock": COLL_ID}})
    result = tc.poll_collection("mock", "mock")
    assert "error" in result and "pa55word" not in result["error"]


# --- ATT&CK --------------------------------------------------------------------------------------
def test_attack_techniques_ask_the_server_for_attack_patterns_only(monkeypatch, mock):
    mock.objects = [{"type": "malware", "id": "malware--00000001-0000-4000-8000-000000000000", "name": "m"}] + \
                   [_technique(i) for i in range(1, 4)]
    cfg = {"url": mock.base + "/taxii2/", "api_root": mock.base + "/api/v21/",
           "collections": {"enterprise-attack": COLL_ID}}
    monkeypatch.setitem(tc.PUBLIC_TAXII_SERVERS, "mitre-attack", {**tc.PUBLIC_TAXII_SERVERS["mitre-attack"], **cfg})
    result = tc.get_attack_techniques(limit=10)
    assert result["count"] == 3 and all(t["type"] == "attack-pattern" for t in result["techniques"])
    assert result["summary"][0] == {"id": result["techniques"][0]["id"], "attack_id": "T1001", "name": "Technique 1",
                                    "tactics": ["execution"], "platforms": ["Windows"], "is_subtechnique": False}
    query = [q for p, q in mock.requests if p.endswith("/objects/")][0]
    assert query["match[type]"] == ["attack-pattern"]


def test_revoked_and_deprecated_techniques_are_hidden_unless_requested(monkeypatch, mock):
    mock.objects = [_technique(1), _technique(2, revoked=True), _technique(3, x_mitre_deprecated=True)]
    cfg = {"url": mock.base + "/taxii2/", "api_root": mock.base + "/api/v21/",
           "collections": {"enterprise-attack": COLL_ID}}
    monkeypatch.setitem(tc.PUBLIC_TAXII_SERVERS, "mitre-attack", {**tc.PUBLIC_TAXII_SERVERS["mitre-attack"], **cfg})
    assert [t["name"] for t in tc.get_attack_techniques()["techniques"]] == ["Technique 1"]
    assert tc.get_attack_techniques(include_inactive=True)["count"] == 3


def test_attack_malware_uses_the_malware_type(monkeypatch, mock):
    mock.objects = [_technique(1), {"type": "malware", "id": "malware--00000001-0000-4000-8000-000000000000", "name": "m"}]
    cfg = {"url": mock.base + "/taxii2/", "api_root": mock.base + "/api/v21/",
           "collections": {"enterprise-attack": COLL_ID}}
    monkeypatch.setitem(tc.PUBLIC_TAXII_SERVERS, "mitre-attack", {**tc.PUBLIC_TAXII_SERVERS["mitre-attack"], **cfg})
    result = tc.get_attack_malware()
    assert result["count"] == 1 and result["malware"][0]["type"] == "malware"


def test_technique_summary_tolerates_sparse_objects():
    assert tc.summarize_technique({}) == {"id": "", "attack_id": "", "name": "", "tactics": [],
                                          "platforms": [], "is_subtechnique": False}
    odd = {"kill_chain_phases": ["x", {"phase_name": ""}], "external_references": ["x", {"source_name": "other"}]}
    assert tc.summarize_technique(odd)["tactics"] == [] and tc.summarize_technique(odd)["attack_id"] == ""


# --- lưu bền máy chủ tùy chỉnh ---------------------------------------------------------------------
def _store(mock):
    return json.loads(Path(tc.STORE_PATH).read_text(encoding="utf-8"))


def _restart():
    tc._custom_servers.clear()
    tc._loaded = False


def test_custom_servers_survive_a_restart_and_the_token_is_encrypted_at_rest(mock):
    tc.add_custom_server("Lab", "https://taxii.example.org/taxii2/", label="Lab server", auth_token="s3cret")
    raw = Path(tc.STORE_PATH).read_text(encoding="utf-8")
    assert "s3cret" not in raw and "auth_token_enc" in raw
    assert stat.S_IMODE(os.stat(tc.STORE_PATH).st_mode) == 0o600
    _restart()
    servers = {s["id"]: s for s in tc.list_servers()}
    assert servers["lab"]["label"] == "Lab server" and servers["lab"]["has_auth"] is True
    assert "s3cret" not in json.dumps(tc.list_servers())
    assert tc._custom_servers["lab"]["auth_token"] == "s3cret"
    assert tc._custom_servers["lab"]["auth_header"] == "Authorization"


def test_a_server_without_a_token_stores_no_secret(mock):
    tc.add_custom_server("open", "https://taxii.example.org/taxii2/")
    assert "auth_token_enc" not in _store(mock)["servers"]["open"]
    assert next(s for s in tc.list_servers() if s["id"] == "open")["has_auth"] is False


def test_removing_a_server_persists(mock):
    tc.add_custom_server("lab", "https://taxii.example.org/taxii2/")
    assert tc.remove_custom_server("lab") is True and tc.remove_custom_server("lab") is False
    _restart()
    assert [s["id"] for s in tc.list_servers()] == ["mitre-attack"]


def test_updating_a_server_replaces_it(mock):
    tc.add_custom_server("lab", "https://a.example.org/taxii2/", label="A")
    tc.add_custom_server("LAB", "https://b.example.org/taxii2/", label="B")
    assert [s["label"] for s in tc.list_servers() if s["id"] == "lab"] == ["B"]


@pytest.mark.parametrize("sid", ["", " ", "has space", "-lead", "a/b", "x" * 65, "mitre-attack", "MITRE-ATTACK"])
def test_bad_or_reserved_ids_are_rejected(mock, sid):
    with pytest.raises(ValueError):
        tc.add_custom_server(sid, "https://taxii.example.org/taxii2/")


@pytest.mark.parametrize("url, api_root, header", [
    ("ftp://x.example.org/", "", ""), ("", "", ""), ("javascript:alert(1)", "", ""),
    ("https://x.example.org/", "file:///etc", ""), ("https://x.example.org/", "", "Bad Header!"),
])
def test_bad_urls_and_headers_are_rejected(mock, url, api_root, header):
    with pytest.raises(ValueError):
        tc.add_custom_server("lab", url, api_root=api_root, auth_header=header, auth_token="t" if header else "")
    assert not os.path.exists(tc.STORE_PATH)


def test_a_failed_save_rolls_the_change_back(mock, monkeypatch):
    tc.add_custom_server("lab", "https://a.example.org/taxii2/", label="A")

    def boom():
        raise OSError("disk đầy")
    monkeypatch.setattr(tc, "_save_custom_servers", boom)
    with pytest.raises(ValueError, match="Không lưu được"):
        tc.add_custom_server("lab", "https://b.example.org/taxii2/", label="B")
    with pytest.raises(ValueError):
        tc.add_custom_server("moi", "https://c.example.org/taxii2/")
    assert tc._custom_servers["lab"]["label"] == "A" and "moi" not in tc._custom_servers
    with pytest.raises(OSError):
        tc.remove_custom_server("lab")
    assert "lab" in tc._custom_servers


def test_an_undecryptable_token_keeps_the_server_but_drops_the_secret(mock, monkeypatch, caplog):
    tc.add_custom_server("lab", "https://a.example.org/taxii2/", auth_token="s3cret")
    _restart()

    def wrong_key(blob):
        raise ValueError("khóa bí mật đã đổi")
    monkeypatch.setattr(tc, "_decrypt_secret", wrong_key)
    with caplog.at_level(logging.WARNING, logger="metis.taxii"):
        servers = {s["id"]: s for s in tc.list_servers()}
    assert servers["lab"]["has_auth"] is False
    assert any("lab" in r.getMessage() for r in caplog.records)
    assert "s3cret" not in caplog.text


def test_a_corrupt_store_is_ignored(mock):
    Path(tc.STORE_PATH).write_text("{ không phải json", encoding="utf-8")
    assert [s["id"] for s in tc.list_servers()] == ["mitre-attack"]
    _restart()
    Path(tc.STORE_PATH).write_text(json.dumps({"servers": {"BAD ID": {"url": "x"}, "ok": {"url": "https://a/"}, "no-url": {}}}),
                                   encoding="utf-8")
    assert sorted(s["id"] for s in tc.list_servers()) == ["mitre-attack", "ok"]


def test_credentials_in_a_stored_url_are_masked_in_the_listing(mock):
    tc.add_custom_server("lab", "https://user:pa55word@taxii.example.org/taxii2/")
    listed = next(s for s in tc.list_servers() if s["id"] == "lab")
    assert "pa55word" not in listed["url"] and "***@" in listed["url"]


def test_real_encryption_round_trip():
    pytest.importorskip("cryptography")
    blob = tc._encrypt_secret("tok-123")
    assert blob["enc"] != "tok-123" and "tok-123" not in json.dumps(blob)
    assert tc._decrypt_secret(blob) == "tok-123"


# --- API -------------------------------------------------------------------------------------------
@pytest.fixture()
def workstation(monkeypatch):
    monkeypatch.delenv("METIS_SERVER_MODE", raising=False)


def test_api_lists_adds_and_deletes_servers(client, mock, workstation):
    assert client.get("/api/taxii/servers").json()["servers"][0]["id"] == "mitre-attack"
    resp = client.post("/api/taxii/servers", json={"server_id": "Lab", "url": "https://taxii.example.org/taxii2/",
                                                  "auth_token": "s3cret"})
    assert resp.status_code == 200 and resp.json() == {"ok": True, "server_id": "lab"}
    listed = client.get("/api/taxii/servers")
    assert "s3cret" not in listed.text and any(s["id"] == "lab" and s["has_auth"] for s in listed.json()["servers"])
    assert client.delete("/api/taxii/servers/lab").status_code == 200
    assert client.delete("/api/taxii/servers/lab").status_code == 404
    assert client.delete("/api/taxii/servers/mitre-attack").status_code == 404


@pytest.mark.parametrize("body", [
    {"server_id": "", "url": "https://x.example.org/"},
    {"server_id": "mitre-attack", "url": "https://x.example.org/"},
    {"server_id": "lab", "url": "ftp://x.example.org/"},
    {"server_id": "bad id", "url": "https://x.example.org/"},
])
def test_api_rejects_invalid_servers(client, mock, workstation, body):
    assert client.post("/api/taxii/servers", json=body).status_code == 400


def test_api_poll_passes_filters_and_maps_errors(client, workstation, monkeypatch):
    import main
    seen = {}

    def fake_poll(**kwargs):
        seen.update(kwargs)
        return {"error": "boom"} if kwargs["server_id"] == "bad" else {"objects": [], "count": 0}

    monkeypatch.setattr(main._taxii_mod, "poll_collection", fake_poll)
    ok = client.post("/api/taxii/poll", json={"limit": 9999, "types": ["malware"], "added_after": "2024-01-01T00:00:00Z"})
    assert ok.status_code == 200 and seen["limit"] == 500 and seen["types"] == ["malware"]
    assert seen["added_after"] == "2024-01-01T00:00:00Z"
    assert client.post("/api/taxii/poll", json={"server_id": "bad"}).status_code == 502
    assert client.post("/api/taxii/poll", json={"types": ["a"] * 21}).status_code == 400


def test_api_techniques_validates_the_domain(client, workstation, monkeypatch):
    import main
    seen = {}
    monkeypatch.setattr(main._taxii_mod, "get_attack_techniques",
                        lambda **kw: seen.update(kw) or {"techniques": [], "count": 0})
    assert client.get("/api/taxii/mitre-attack/techniques?domain=../../etc").status_code == 400
    assert client.get("/api/taxii/mitre-attack/techniques?domain=mobile-attack&limit=99999&include_inactive=true").status_code == 200
    assert seen == {"limit": 500, "domain": "mobile-attack", "include_inactive": True}
