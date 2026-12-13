"""RDAP: thông tin đăng ký tên miền (ngày đăng ký, nhà đăng ký, trạng thái, máy chủ tên) đọc thẳng từ máy chủ RDAP của registry, không cần khóa.

Các bản ghi mẫu bên dưới là bản rút gọn của câu trả lời THẬT (Verisign, PIR, Nominet, DENIC, SIDN, lấy ngày 2026-12-12): giữ nguyên cấu trúc và giá trị, chỉ bỏ phần
`notices`, `links` và rút chuỗi băm DNSSEC. Chúng mang những đặc điểm mà mã phải chịu được: ngày ở nhiều dạng ("...Z", giây lẻ 3 và 6 chữ số, "+01:00"), hậu tố co.uk
có bản ghi nhưng không có ngày đăng ký, .de chỉ có "last changed", chủ sở hữu bị che, nhà đăng ký có thể có hoặc không có mã IANA, liên hệ lạm dụng có khi rỗng.
Không có test nào gọi mạng: máy chủ IANA và RDAP đều là bản giả.
"""
import json
from datetime import datetime, timezone

import pytest
import requests

import intel_query as iq
import net_safety

VERISIGN_EXAMPLE_COM = {'objectClassName': 'domain',
 'handle': '2336799_DOMAIN_COM-VRSN',
 'ldhName': 'EXAMPLE.COM',
 'status': ['client delete prohibited', 'client transfer prohibited', 'client update prohibited'],
 'events': [{'eventAction': 'registration', 'eventDate': '1995-08-14T04:00:00Z'},
            {'eventAction': 'expiration', 'eventDate': '2027-08-13T04:00:00Z'},
            {'eventAction': 'last changed', 'eventDate': '2026-08-14T08:01:43Z'},
            {'eventAction': 'last update of RDAP database', 'eventDate': '2026-12-12T17:30:29Z'}],
 'nameservers': [{'objectClassName': 'nameserver', 'ldhName': 'ELLIOTT.NS.CLOUDFLARE.COM'},
                 {'objectClassName': 'nameserver', 'ldhName': 'HERA.NS.CLOUDFLARE.COM'}],
 'secureDNS': {'delegationSigned': True, 'dsData': [{'keyTag': 2371, 'algorithm': 13, 'digestType': 2, 'digest': 'REDACTED-FOR-TEST'}]},
 'entities': [{'objectClassName': 'entity',
               'handle': '376',
               'roles': ['registrar'],
               'publicIds': [{'type': 'IANA Registrar ID', 'identifier': '376'}],
               'vcardArray': ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'RESERVED-Internet Assigned Numbers Authority']]],
               'entities': [{'objectClassName': 'entity',
                             'roles': ['abuse'],
                             'vcardArray': ['vcard',
                                            [['version', {}, 'text', '4.0'],
                                             ['fn', {}, 'text', ''],
                                             ['tel', {'type': 'voice'}, 'uri', ''],
                                             ['email', {}, 'text', '']]]}]}],
 'rdapConformance': ['rdap_level_0', 'icann_rdap_technical_implementation_guide_1', 'icann_rdap_response_profile_1']}

PIR_WIKIPEDIA_ORG = {'objectClassName': 'domain',
 'ldhName': 'wikipedia.org',
 'unicodeName': 'wikipedia.org',
 'status': ['client delete prohibited', 'client transfer prohibited', 'client update prohibited', 'renew period'],
 'events': [{'eventAction': 'transfer', 'eventDate': '2012-03-09T16:33:50.754Z'},
            {'eventAction': 'expiration', 'eventDate': '2028-01-13T00:12:14Z'},
            {'eventAction': 'registration', 'eventDate': '2001-01-13T00:12:14.754Z'},
            {'eventAction': 'last changed', 'eventDate': '2026-12-12T09:30:17.67Z'},
            {'eventAction': 'last update of RDAP database', 'eventDate': '2026-12-12T17:30:38.849Z'}],
 'nameservers': [{'objectClassName': 'nameserver', 'ldhName': 'ns0.wikimedia.org'},
                 {'objectClassName': 'nameserver', 'ldhName': 'ns1.wikimedia.org'},
                 {'objectClassName': 'nameserver', 'ldhName': 'ns2.wikimedia.org'}],
 'secureDNS': {'delegationSigned': False},
 'entities': [{'objectClassName': 'entity',
               'handle': '292',
               'roles': ['registrar'],
               'publicIds': [{'type': 'IANA Registrar ID', 'identifier': '292'}],
               'vcardArray': ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'MarkMonitor Inc.']]],
               'entities': [{'objectClassName': 'entity',
                             'roles': ['abuse'],
                             'vcardArray': ['vcard',
                                            [['version', {}, 'text', '4.0'],
                                             ['fn', {}, 'text', ''],
                                             ['tel', {'type': 'voice'}, 'uri', 'tel:+1.2083895740'],
                                             ['email', {}, 'text', 'abusecomplaints@markmonitor.com']]]}]}],
 'rdapConformance': ['rdap_level_0', 'icann_rdap_response_profile_1', 'icann_rdap_technical_implementation_guide_1', 'redacted']}

NOMINET_BBC_CO_UK = {'objectClassName': 'domain',
 'handle': 'D_7090031-UK',
 'ldhName': 'bbc.co.uk',
 'unicodeName': 'bbc.co.uk',
 'status': ['server delete prohibited', 'server transfer prohibited', 'server update prohibited'],
 'events': [{'eventAction': 'registration', 'eventDate': '1994-12-13T03:49:48Z'},
            {'eventAction': 'last changed', 'eventDate': '2025-10-29T03:51:11.009091Z'},
            {'eventAction': 'expiration', 'eventDate': '2034-12-13T03:49:48Z'},
            {'eventAction': 'last update of RDAP database', 'eventDate': '2026-12-12T17:30:35.399Z'}],
 'nameservers': [{'objectClassName': 'nameserver', 'ldhName': 'ddns0.bbc.co.uk.'},
                 {'objectClassName': 'nameserver', 'ldhName': 'ddns0.bbc.com.'},
                 {'objectClassName': 'nameserver', 'ldhName': 'ddns1.bbc.co.uk.'}],
 'secureDNS': {'delegationSigned': False},
 'entities': [{'objectClassName': 'entity',
               'handle': 'BBC',
               'roles': ['registrar'],
               'publicIds': [{'type': 'Registry Identifier', 'identifier': 'BBC'}],
               'vcardArray': ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'British Broadcasting Corporation']]],
               'entities': [{'objectClassName': 'entity',
                             'roles': ['abuse'],
                             'vcardArray': ['vcard',
                                            [['version', {}, 'text', '4.0'],
                                             ['fn', {}, 'text', 'Abuse contact'],
                                             ['email', {}, 'text', 'nominet.admins@bbc.co.uk']]]}]},
              {'objectClassName': 'entity',
               'roles': ['registrant'],
               'vcardArray': ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', ''], ['email', {}, 'text', 'redacted@nominet.uk']]]}],
 'rdapConformance': ['redacted', 'rdap_level_0']}

NOMINET_CO_UK = {'objectClassName': 'domain',
 'handle': 'RD_2-UK',
 'ldhName': 'co.uk',
 'unicodeName': 'co.uk',
 'status': ['server update prohibited', 'server delete prohibited', 'server transfer prohibited'],
 'events': [{'eventAction': 'last update of RDAP database', 'eventDate': '2026-12-12T17:30:40.73Z'}],
 'nameservers': [{'objectClassName': 'nameserver', 'ldhName': 'dns1.nic.uk.'},
                 {'objectClassName': 'nameserver', 'ldhName': 'dns2.nic.uk.'},
                 {'objectClassName': 'nameserver', 'ldhName': 'dns3.nic.uk.'}],
 'secureDNS': {'delegationSigned': True, 'dsData': [{'keyTag': 11810, 'algorithm': 8, 'digestType': 2, 'digest': 'REDACTED-FOR-TEST'}]},
 'entities': [{'objectClassName': 'entity',
               'handle': 'NOMINET',
               'roles': ['registrar'],
               'publicIds': [{'type': 'Registry Identifier', 'identifier': 'NOMINET'}],
               'vcardArray': ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'Nominet UK']]],
               'entities': [{'objectClassName': 'entity',
                             'roles': ['abuse'],
                             'vcardArray': ['vcard',
                                            [['version', {}, 'text', '4.0'],
                                             ['fn', {}, 'text', 'Abuse contact'],
                                             ['tel', {'type': 'voice'}, 'uri', 'tel:+44.1865332244'],
                                             ['email', {}, 'text', 'abuse@nominet.uk']]]}]}],
 'rdapConformance': ['rdap_level_0']}

DENIC_DENIC_DE = {'objectClassName': 'domain',
 'ldhName': 'denic.de',
 'status': ['active'],
 'events': [{'eventAction': 'last changed', 'eventDate': '2024-12-19T13:33:43+01:00'}],
 'nameservers': [{'objectClassName': 'nameserver', 'ldhName': 'ns1.denic.de.'},
                 {'objectClassName': 'nameserver', 'ldhName': 'ns2.denic.de.'},
                 {'objectClassName': 'nameserver', 'ldhName': 'ns3.denic.de.'}],
 'secureDNS': {'keyData': [{'algorithm': 8, 'flags': 257, 'protocol': 3, 'publicKey': 'REDACTED-FOR-TEST'}]},
 'entities': [],
 'rdapConformance': ['rdap_level_0', 'denic_version_0']}

SIDN_SIDN_NL = {'objectClassName': 'domain',
 'handle': 'REDACTED-BY-SIDN',
 'ldhName': 'sidn.nl',
 'status': ['locked'],
 'events': [{'eventAction': 'registration', 'eventDate': '1999-11-18T12:47:20Z'},
            {'eventAction': 'last changed', 'eventDate': '2026-05-12T07:16:39Z'},
            {'eventAction': 'last update of RDAP database', 'eventDate': '2026-12-12T17:30:42Z'}],
 'nameservers': [{'objectClassName': 'nameserver', 'ldhName': 'ns2.sidn.nl'},
                 {'objectClassName': 'nameserver', 'ldhName': 'ns1.sidn.nl'},
                 {'objectClassName': 'nameserver', 'ldhName': 'ns3.sidn.nl'}],
 'secureDNS': {'delegationSigned': True, 'dsData': [{'keyTag': 62949, 'algorithm': 13, 'digestType': 2, 'digest': 'REDACTED-FOR-TEST'}]},
 'entities': [{'objectClassName': 'entity',
               'handle': 'STI044010-SIDN',
               'roles': ['administrative'],
               'vcardArray': ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'REDACTED FOR PRIVACY']]]},
              {'objectClassName': 'entity',
               'handle': 'SID000920-SIDN',
               'roles': ['technical'],
               'vcardArray': ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'REDACTED FOR PRIVACY']]]},
              {'objectClassName': 'entity',
               'handle': 'STI044010-SIDN',
               'roles': ['registrant'],
               'vcardArray': ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'REDACTED FOR PRIVACY']]]},
              {'objectClassName': 'entity',
               'handle': '0000',
               'roles': ['registrar'],
               'publicIds': [{'identifier': '0000', 'type': 'IANA Registrar ID'}],
               'vcardArray': ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'Stichting Internet Domeinregistratie Nederland']]],
               'entities': [{'objectClassName': 'entity',
                             'handle': 'ABUSE-SIDN',
                             'roles': ['abuse'],
                             'vcardArray': ['vcard',
                                            [['version', {}, 'text', '4.0'],
                                             ['fn', {}, 'text', 'abuse@sidn.nl'],
                                             ['tel', {'type': 'voice'}, 'text', '+31.263525555'],
                                             ['email', {}, 'text', 'abuse@sidn.nl']]]}]}],
 'rdapConformance': ['rdap_level_0', 'icann_rdap_response_profile_1', 'icann_rdap_technical_implementation_guide_1', 'redacted']}


BOOTSTRAP = {
    "description": "RDAP bootstrap file for Domain Name System registrations", "publication": "2026-12-02T20:00:03Z", "version": "1.0",
    "services": [
        [["com", "net", "cc"], ["https://rdap.verisign.com/com/v1/"]],
        [["org"], ["https://rdap.publicinterestregistry.org/rdap/"]],
        [["uk"], ["https://rdap.nominet.uk/uk/"]],
        [["nl"], ["https://rdap.sidn.nl/"]],
        [["info", "xyz"], ["https://rdap.identitydigital.services/rdap/"]],
        [["au"], ["https://rdap.cctld.au/rdap/"]],
        [["insecure"], ["http://rdap.insecure.example/"]],
        [["mixed"], ["http://rdap.mixed.example/", "https://rdap.mixed.example/rdap"]],
    ],
}
NOW = datetime(2026, 12, 12, 18, 0, 0, tzinfo=timezone.utc).timestamp()
DAY = 86400


class Resp:
    """Phản hồi giả đủ cho mã đang kiểm thử: status_code, iter_content và close."""

    def __init__(self, status=200, payload=None, body=None):
        self.status_code = status
        self._body = body if body is not None else (b"" if payload is None else json.dumps(payload).encode("utf-8"))
        self.closed = False
        self.chunks_read = 0

    def iter_content(self, chunk_size=1):
        for start in range(0, len(self._body), chunk_size):
            self.chunks_read += 1
            yield self._body[start:start + chunk_size]

    def close(self):
        self.closed = True


class Endless(Resp):
    """Phản hồi không bao giờ hết: mã đọc phải tự dừng ở giới hạn kích thước."""

    def iter_content(self, chunk_size=1):
        while True:
            self.chunks_read += 1
            yield b"x" * chunk_size


class Net:
    """Thay requests.get: ghi lại mọi yêu cầu, trả bản giả của tệp bootstrap IANA hoặc của máy chủ RDAP (mặc định 404 như một tên chưa đăng ký)."""

    def __init__(self):
        self.calls = []
        self.bootstrap = Resp(200, BOOTSTRAP)
        self.answers = {}  # tên miền -> Resp | ngoại lệ | hàm (url, kwargs) -> Resp

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if url == iq.RDAP_BOOTSTRAP_URL:
            answer = self.bootstrap
        else:
            assert "/domain/" in url, url
            answer = self.answers.get(url.rsplit("/domain/", 1)[1], Resp(404))
        if callable(answer):
            answer = answer(url, kwargs)
        if isinstance(answer, BaseException):
            raise answer
        return answer

    @property
    def rdap_calls(self):
        return [c for c in self.calls if c[0] != iq.RDAP_BOOTSTRAP_URL]

    @property
    def bootstrap_calls(self):
        return [c for c in self.calls if c[0] == iq.RDAP_BOOTSTRAP_URL]


class Clock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    iq.B3_CACHE.clear()
    monkeypatch.setattr(iq.net_safety, "check_public_http_url", lambda url, proxy_aware=False: None)  # không phân giải DNS thật
    yield
    iq.B3_CACHE.clear()


@pytest.fixture
def clock(monkeypatch):
    c = Clock(NOW)
    monkeypatch.setattr(iq.time, "time", c)
    return c


@pytest.fixture
def net(monkeypatch, clock):
    n = Net()
    monkeypatch.setattr(iq.requests, "get", n.get)
    return n


# ── Chọn tên cần hỏi ─────────────────────────────────────────────────────────────────────────────────────────────

LONGEST_VALID = ".".join(["a" * 63] * 3 + ["a" * 57]) + ".com"     # đúng 253 ký tự, mỗi nhãn không quá 63
TOO_LONG = ".".join(["a" * 63] * 3 + ["a" * 58]) + ".com"          # 254 ký tự


def test_the_boundary_names_have_the_lengths_they_claim():
    assert len(LONGEST_VALID) == 253 and len(TOO_LONG) == 254
    assert max(len(label) for label in TOO_LONG.split(".")) == 63



@pytest.mark.parametrize("value,expected", [
    ("example.com", "example.com"),
    ("WWW.Example.COM.", "www.example.com"),
    ("  example.com  ", "example.com"),
    ("example.com\n", "example.com"),                      # dán từ một dòng: dấu xuống dòng cuối được bỏ như khoảng trắng
    ("xn--bcher-kva.de", "xn--bcher-kva.de"),
    ("a-b.c-d.example.co.uk", "a-b.c-d.example.co.uk"),
    ("1.example.com", "1.example.com"),
    ("a" * 63 + ".com", "a" * 63 + ".com"),
    (LONGEST_VALID, LONGEST_VALID),
    ("example.xn--p1ai", "example.xn--p1ai"),
])
def test_a_valid_ascii_name_is_kept_in_lower_case(value, expected):
    assert iq._rdap_clean_domain(value) == expected


@pytest.mark.parametrize("value", [
    "", "   ", ".", "example", "localhost", "8.8.8.8", "1.2.3.4.5", "example.123", "example.c", "-bad.com", "bad-.com", "a..com", ".com", "exa mple.com", "exa_mple.com",
    "*.example.com", "bücher.de", "example.com/path", "example.com:80", "http://example.com", "user@example.com", "a" * 64 + ".com", TOO_LONG,
    "xn--.com", "example.com~", "example.com.~", "١٢٣.com", "exa\nmple.com", "example.com\n.evil.net", "ex\x00ample.com", None, 5, [], b"example.com", {"d": "example.com"},
])
def test_anything_that_is_not_a_plain_domain_name_is_rejected(value):
    assert iq._rdap_clean_domain(value) == ""


@pytest.mark.parametrize("name,registered", [
    ("example.com", "example.com"),
    ("www.example.com", "example.com"),
    ("a.b.c.d.example.com", "example.com"),
    ("example.xyz", "example.xyz"),
    ("login.paypal.secure-update.top", "secure-update.top"),
    ("bbc.co.uk", "bbc.co.uk"),
    ("www.bbc.co.uk", "bbc.co.uk"),
    ("a.b.bbc.co.uk", "bbc.co.uk"),
    ("co.uk", "co.uk"),                       # chính hậu tố được hỏi: hỏi đúng tên đó
    ("foo.com.au", "foo.com.au"),
    ("www.foo.com.au", "foo.com.au"),
    ("x.y.com.br", "y.com.br"),
    ("foo.me.uk", "foo.me.uk"),
    ("foo.asso.fr", "foo.asso.fr"),
    ("foo.co.id", "foo.co.id"),
    # TLD phẳng: web.de và info.pl là tên miền thật, không phải hậu tố
    ("web.de", "web.de"),
    ("mail.web.de", "web.de"),
    ("info.pl", "info.pl"),
    ("foo.info.pl", "info.pl"),
    # nhãn cấu trúc chỉ có nghĩa dưới ccTLD (hai ký tự): ở gTLD vẫn là tên đăng ký thường
    ("foo.co.com", "co.com"),
    ("www.com.org", "com.org"),
    ("xn--bcher-kva.de", "xn--bcher-kva.de"),
    ("foo.xn--bcher-kva.de", "xn--bcher-kva.de"),
])
def test_the_registered_name_is_the_last_two_labels_or_three_under_a_structured_cctld(name, registered):
    assert iq._rdap_registered_name(name) == registered


# ── Ngày tháng ───────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("value,expected", [
    ("1995-08-14T04:00:00Z", "1995-08-14T04:00:00Z"),
    ("2001-01-13T00:12:14.754Z", "2001-01-13T00:12:14Z"),             # PIR: mili giây
    ("2025-10-29T03:51:11.009091Z", "2025-10-29T03:51:11Z"),          # Nominet: micro giây
    ("2024-12-19T13:33:43+01:00", "2024-12-19T12:33:43Z"),            # DENIC: múi giờ
    ("2024-12-19T13:33:43-05:30", "2024-12-19T19:03:43Z"),
    ("2024-12-19", "2024-12-19T00:00:00Z"),
    ("2024-12-19T13:33:43", "2024-12-19T13:33:43Z"),                  # thiếu múi giờ: coi là UTC
    ("2024-12-19t13:33:43z", "2024-12-19T13:33:43Z"),
    ("2024-12-19 13:33:43Z", "2024-12-19T13:33:43Z"),
    ("  2024-12-19T13:33:43Z  ", "2024-12-19T13:33:43Z"),
    ("2024-12-19T13:33:43.123456789Z", "2024-12-19T13:33:43Z"),
    ("1985-01-01T00:00:00Z", "1985-01-01T00:00:00Z"),                 # mốc sớm nhất chấp nhận được
    ("2026-12-13T17:59:59Z", "2026-12-13T17:59:59Z"),                 # chưa quá một ngày sau hiện tại
    ("2026-12-13T18:00:00Z", "2026-12-13T18:00:00Z"),
    ("2024-12-19T23:59:59+23:59", "2024-12-19T00:00:59Z"),
    ("2024-12-19T00:00:00-23:59", "2024-12-19T23:59:00Z"),
])
def test_dates_are_read_in_every_form_registries_use_and_returned_in_utc(clock, value, expected):
    assert iq._rdap_iso(iq._rdap_date(value)) == expected


@pytest.mark.parametrize("value", [
    "2024-13-01T00:00:00Z", "2024-02-30T00:00:00Z", "2024-00-10T00:00:00Z", "2024-12-19T24:00:00Z", "2024-12-19T23:59:60Z", "2024-12-19T10:00:00+24:00",
    "2024-12-19T10:00:00+01:60", "1984-12-31T23:59:59Z", "1985-01-01T00:00:00+01:00", "1970-01-01T00:00:00Z", "0001-01-01T00:00:00Z",
    "2026-12-13T18:00:01Z", "9999-12-31T23:59:59Z", "not a date", "", "   ", "2024-12-19T13:33:43.Z", "2024-12-19T13:33:43.1234567890Z", "20241219",
    "2024-12-19T13:33Z", "٢٠٢٤-١٢-١٩T٠٠:٠٠:٠٠Z", "2024-12-19T13:33:43Z extra", None, 20241219, 1.5, True, ["2024-12-19"], {"d": "2024-12-19"},
])
def test_unreadable_or_implausible_dates_are_dropped(clock, value):
    assert iq._rdap_date(value) is None


def test_the_future_limit_can_be_widened_for_expiry_dates(clock):
    assert iq._rdap_date("2036-01-01T00:00:00Z") is None
    assert iq._rdap_iso(iq._rdap_date("2036-01-01T00:00:00Z", future_days=366 * 12)) == "2036-01-01T00:00:00Z"
    assert iq._rdap_date("2060-01-01T00:00:00Z", future_days=366 * 12) is None


def test_iso_of_nothing_is_empty():
    assert iq._rdap_iso(None) == ""


def test_text_from_a_registry_is_stripped_of_control_characters_and_cut():
    assert iq._rdap_text("  Mark\x00Monitor\n\tInc.\x7f ", 50) == "Mark Monitor Inc."
    assert iq._rdap_text("x" * 500, 200) == "x" * 200
    for value in (None, 5, [], {}, b"abc"):
        assert iq._rdap_text(value, 50) == ""


# ── Tệp bootstrap của IANA ───────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("value,expected", [
    ("https://rdap.verisign.com/com/v1/", "https://rdap.verisign.com/com/v1/"),
    ("https://rdap.sidn.nl/", "https://rdap.sidn.nl/"),
    ("https://rdap.mixed.example/rdap", "https://rdap.mixed.example/rdap/"),     # thêm dấu / cuối
    ("https://rdap.example.net:8443/rdap/", "https://rdap.example.net:8443/rdap/"),
    ("https://rdap.example.net", "https://rdap.example.net/"),
])
def test_a_plain_https_base_url_is_accepted(value, expected):
    assert iq._rdap_base_url(value) == expected


@pytest.mark.parametrize("value", [
    "http://rdap.example.net/", "ftp://rdap.example.net/", "//rdap.example.net/", "rdap.example.net/", "https://", "https:///rdap/", "https://user:pass@rdap.example.net/",
    "https://user@rdap.example.net/", "https://rdap.example.net/?x=1", "https://rdap.example.net/#frag", "https://rdap.example.net:99999/", "https://rdap.example.net:abc/",
    "https://rdap.example.net/a b/", "https://rdap.exämple.net/", "https://rdap.example.net/" + "a" * 300, "HTTPS://rdap.example.net/", "javascript:alert(1)", "",
    None, 5, [], {"u": "https://rdap.example.net/"},
])
def test_anything_but_a_plain_https_base_url_is_refused(value):
    assert iq._rdap_base_url(value) == ""


def test_the_bootstrap_maps_every_tld_to_its_https_server():
    services = iq._rdap_parse_bootstrap(BOOTSTRAP)
    assert services["com"] == services["net"] == services["cc"] == "https://rdap.verisign.com/com/v1/"
    assert services["uk"] == "https://rdap.nominet.uk/uk/"
    assert services["xyz"] == services["info"] == "https://rdap.identitydigital.services/rdap/"
    assert services["mixed"] == "https://rdap.mixed.example/rdap/"      # chọn địa chỉ https trong danh sách
    assert "insecure" not in services                                    # chỉ có http: bỏ
    assert len(services) == 10


def test_the_bootstrap_parser_skips_bad_entries_but_keeps_the_good_ones():
    doc = {"services": [
        "not a list", [], [["a"]], [["com"], "https://x.example/"], [["com"], ["https://good.example/"], "extra"],
        [["xx"], ["https://one.example/"]], [[5, None, ["x"]], ["https://two.example/"]], [["yy"], [None, 5, "http://bad.example/", "https://three.example"]],
        [["COM"], ["https://later.example/"]], [["zz"], ["https://user:pw@evil.example/"]],
        [["1", "a", "toolongtld" * 10, "co.uk", "xn--"], ["https://four.example/"]],
        [5, ["https://five.example/"]], [{"aa": 1}, ["https://dict.example/"]], [["bb"], 5], [["cc"], {"u": "https://map.example/"}], [None, None],
    ]}
    # mục "com" có ba phần tử bị bỏ (RFC 9224: đúng hai phần tử), nên mục "COM" hợp lệ đầu tiên mới là mục thắng
    assert iq._rdap_parse_bootstrap(doc) == {"xx": "https://one.example/", "yy": "https://three.example/", "com": "https://later.example/"}


def test_the_first_server_listed_for_a_tld_wins_and_case_is_ignored():
    doc = {"services": [[["Com", "NET"], ["https://first.example/"]], [["com"], ["https://second.example/"]]]}
    assert iq._rdap_parse_bootstrap(doc) == {"com": "https://first.example/", "net": "https://first.example/"}


def test_an_internationalized_tld_is_stored_in_punycode():
    doc = {"services": [[["рф", "XN--P1AI", "中国"], ["https://rdap.example.ru/"]]]}
    services = iq._rdap_parse_bootstrap(doc)
    assert services["xn--p1ai"] == "https://rdap.example.ru/"
    assert services["xn--fiqs8s"] == "https://rdap.example.ru/"


@pytest.mark.parametrize("doc", [None, [], "services", 5, {}, {"services": None}, {"services": "x"}, {"services": {}}, {"services": [None, 5, "x"]}])
def test_a_bootstrap_without_usable_services_is_empty(doc):
    assert iq._rdap_parse_bootstrap(doc) == {}


def test_a_huge_bootstrap_is_cut_instead_of_processed_forever():
    junk = [[[f"q{i}"], ["http://nothing.example/"]] for i in range(5000)]
    doc = {"services": junk + [[["late"], ["https://late.example/"]]]}
    assert iq._rdap_parse_bootstrap(doc) == {}


def test_the_bootstrap_is_fetched_once_and_kept_for_a_day(net, clock):
    first = iq._rdap_services()
    assert first[1] == "" and first[0]["com"] == "https://rdap.verisign.com/com/v1/"
    assert iq._rdap_services() == first
    assert len(net.bootstrap_calls) == 1
    clock.advance(DAY - 5)
    iq._rdap_services()
    assert len(net.bootstrap_calls) == 1
    clock.advance(10)
    iq._rdap_services()
    assert len(net.bootstrap_calls) == 2


def test_the_bootstrap_request_is_a_plain_json_get_with_no_redirects(net):
    iq._rdap_services()
    url, kwargs = net.bootstrap_calls[0]
    assert url == "https://data.iana.org/rdap/dns.json"
    assert kwargs["allow_redirects"] is False and kwargs["stream"] is True
    assert kwargs["headers"] == {"Accept": "application/json", "User-Agent": "rdap-client/1.0"}
    assert kwargs["timeout"] == (5, 15)


@pytest.mark.parametrize("answer,problem", [
    (Resp(500), "HTTP 500"),
    (Resp(302), "HTTP 302"),
    (Resp(404), "HTTP 404"),
    (Resp(201, BOOTSTRAP), "HTTP 201"),
    (Resp(204), "HTTP 204"),
    (Resp(399), "HTTP 399"),
    (Resp(200, body=b"<html>not json</html>"), "malformed file"),
    (Resp(200, body=b"\xff\xfe\x00bad"), "malformed file"),
    (Resp(200, payload={"services": []}), "no usable service in the file"),
    (Resp(200, payload=["a", "b"]), "no usable service in the file"),
    (Resp(200, body=b"x" * (iq.RDAP_BOOTSTRAP_MAX_BYTES + 1)), "the file is too large"),
    (requests.exceptions.ConnectTimeout("t"), "timed out"),
    (requests.exceptions.ReadTimeout("t"), "timed out"),
    (requests.exceptions.ConnectionError("secret-host"), "request failed (ConnectionError)"),
    (RuntimeError("boom"), "request failed (RuntimeError)"),
])
def test_a_bootstrap_that_cannot_be_used_is_reported_without_details_and_retried_after_a_minute(net, clock, answer, problem):
    net.bootstrap = answer
    assert iq._rdap_services() == ({}, problem)
    assert iq._rdap_services() == ({}, problem)
    assert len(net.bootstrap_calls) == 1               # lỗi được giữ 60 giây để IANA hỏng không bị gọi dồn
    clock.advance(61)
    net.bootstrap = Resp(200, BOOTSTRAP)
    services, problem_after = iq._rdap_services()
    assert problem_after == "" and "com" in services   # và hồi phục ngay khi IANA trả lời lại
    assert len(net.bootstrap_calls) == 2


def test_the_oversize_bootstrap_is_not_read_to_the_end(net):
    big = Endless(200)
    net.bootstrap = big
    assert iq._rdap_services() == ({}, "the file is too large")
    assert big.chunks_read <= iq.RDAP_BOOTSTRAP_MAX_BYTES // 65536 + 1
    assert big.closed


def test_the_bootstrap_response_is_always_closed(net):
    for answer in (Resp(200, BOOTSTRAP), Resp(500), Resp(200, body=b"nope")):
        iq.B3_CACHE.clear()
        net.bootstrap = answer
        iq._rdap_services()
        assert answer.closed


# ── Chuẩn hóa bản ghi ────────────────────────────────────────────────────────────────────────────────────────────

def test_a_verisign_record_is_normalized(clock):
    assert iq._rdap_parse(VERISIGN_EXAMPLE_COM, "example.com") == {
        "created": "1995-08-14T04:00:00Z", "expires": "2027-08-13T04:00:00Z", "updated": "2026-08-14T08:01:43Z",
        "status": ["client delete prohibited", "client transfer prohibited", "client update prohibited"],
        "registrar": "RESERVED-Internet Assigned Numbers Authority", "registrar_iana_id": "376", "abuse_email": "", "abuse_phone": "",
        "nameservers": ["elliott.ns.cloudflare.com", "hera.ns.cloudflare.com"], "dnssec": True}


def test_a_pir_record_gets_its_abuse_contact_and_drops_the_milliseconds(clock):
    assert iq._rdap_parse(PIR_WIKIPEDIA_ORG, "wikipedia.org") == {
        "created": "2001-01-13T00:12:14Z", "expires": "2028-01-13T00:12:14Z", "updated": "2026-12-12T09:30:17Z",
        "status": ["client delete prohibited", "client transfer prohibited", "client update prohibited", "renew period"],
        "registrar": "MarkMonitor Inc.", "registrar_iana_id": "292", "abuse_email": "abusecomplaints@markmonitor.com", "abuse_phone": "+1.2083895740",
        "nameservers": ["ns0.wikimedia.org", "ns1.wikimedia.org", "ns2.wikimedia.org"], "dnssec": False}


def test_a_nominet_record_has_no_iana_id_and_nameservers_lose_their_trailing_dot(clock):
    record = iq._rdap_parse(NOMINET_BBC_CO_UK, "bbc.co.uk")
    assert record["created"] == "1994-12-13T03:49:48Z" and record["updated"] == "2025-10-29T03:51:11Z"
    assert record["registrar"] == "British Broadcasting Corporation"
    assert record["registrar_iana_id"] == ""                        # "Registry Identifier" không phải mã IANA
    assert record["nameservers"] == ["ddns0.bbc.co.uk", "ddns0.bbc.com", "ddns1.bbc.co.uk"]
    assert record["abuse_email"] == "nominet.admins@bbc.co.uk"


def test_a_suffix_record_has_no_registration_date(clock):
    record = iq._rdap_parse(NOMINET_CO_UK, "co.uk")
    assert record["created"] == "" and record["expires"] == "" and record["updated"] == ""
    assert record["registrar"] == "Nominet UK"
    assert (record["abuse_email"], record["abuse_phone"]) == ("abuse@nominet.uk", "+44.1865332244")


def test_denic_has_only_a_last_changed_date_in_another_time_zone(clock):
    record = iq._rdap_parse(DENIC_DENIC_DE, "denic.de")
    assert record["created"] == "" and record["updated"] == "2024-12-19T12:33:43Z"
    assert record["status"] == ["active"] and record["registrar"] == ""
    assert record["dnssec"] is True                                  # chỉ có keyData, không có delegationSigned


def test_sidn_keeps_the_zero_registrar_id_and_never_reads_the_redacted_contacts(clock):
    record = iq._rdap_parse(SIDN_SIDN_NL, "sidn.nl")
    assert record["registrar"] == "Stichting Internet Domeinregistratie Nederland" and record["registrar_iana_id"] == "0000"
    assert "REDACTED" not in json.dumps(record)
    assert (record["abuse_email"], record["abuse_phone"]) == ("abuse@sidn.nl", "+31.263525555")


def test_the_owner_of_the_domain_is_never_read(clock):
    raw = json.loads(json.dumps(VERISIGN_EXAMPLE_COM))
    raw["entities"].append({"objectClassName": "entity", "roles": ["registrant"], "handle": "PERSON-1",
                            "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Alice Example"], ["email", {}, "text", "alice@example.net"],
                                                     ["adr", {}, "text", ["", "", "1 Main St", "Town", "", "12345", "US"]], ["tel", {}, "uri", "tel:+1.5551234567"]]]})
    raw["entities"].append({"objectClassName": "entity", "roles": ["technical"], "vcardArray": ["vcard", [["fn", {}, "text", "Bob Tech"], ["email", {}, "text", "bob@example.net"]]]})
    text = json.dumps(iq._rdap_parse(raw, "example.com"))
    for secret in ("Alice", "alice@", "Bob", "bob@", "Main St", "5551234567"):
        assert secret not in text


@pytest.mark.parametrize("raw", [None, [], "domain", 5, {}, {"objectClassName": "nameserver", "ldhName": "example.com"}, {"objectClassName": "entity"}, {"ldhName": "other.com"},
                                 {"objectClassName": "domain", "ldhName": "other.com"}, {"objectClassName": "domain", "ldhName": "example.com.evil.net"},
                                 {"errorCode": 404, "title": "Not Found"}, {"events": []}, {"objectClassName": "domain", "ldhName": "example.com~"}, {"ldhName": "example.com.~"}, {"objectClassName": 5, "ldhName": "example.com"}])
def test_something_that_is_not_the_record_of_that_name_is_refused(clock, raw):
    assert iq._rdap_parse(raw, "example.com") is None


@pytest.mark.parametrize("raw", [{"objectClassName": "domain"}, {"ldhName": "EXAMPLE.COM."}, {"objectClassName": "domain", "ldhName": " Example.Com "}, {"ldhName": "example.com", "objectClassName": None}])
def test_a_record_needs_a_domain_class_or_the_right_name_but_not_both(clock, raw):
    record = iq._rdap_parse(raw, "example.com")
    assert record is not None and record["created"] == "" and record["status"] == [] and record["dnssec"] is None


def test_the_registration_date_is_the_latest_of_registration_and_reregistration(clock):
    raw = {"objectClassName": "domain", "events": [
        {"eventAction": "registration", "eventDate": "2010-05-05T00:00:00Z"}, {"eventAction": "Reregistration", "eventDate": "2025-01-02T03:04:05Z"},
        {"eventAction": "registration", "eventDate": "2001-01-01T00:00:00Z"}]}
    assert iq._rdap_parse(raw, "example.com")["created"] == "2025-01-02T03:04:05Z"


def test_the_event_names_are_matched_case_insensitively_and_the_latest_date_wins(clock):
    raw = {"objectClassName": "domain", "events": [
        {"eventAction": "EXPIRATION", "eventDate": "2027-01-01T00:00:00Z"}, {"eventAction": " expiration ", "eventDate": "2029-06-01T00:00:00Z"},
        {"eventAction": "Last Changed", "eventDate": "2024-01-01T00:00:00Z"}, {"eventAction": "last changed", "eventDate": "2025-02-02T00:00:00Z"}]}
    record = iq._rdap_parse(raw, "example.com")
    assert record["expires"] == "2029-06-01T00:00:00Z" and record["updated"] == "2025-02-02T00:00:00Z"


def test_events_of_other_kinds_and_bad_dates_are_ignored(clock):
    raw = {"objectClassName": "domain", "events": [
        {"eventAction": "transfer", "eventDate": "2012-03-09T16:33:50Z"}, {"eventAction": "last update of RDAP database", "eventDate": "2026-12-12T17:00:00Z"},
        {"eventAction": "registration", "eventDate": "yesterday"}, {"eventAction": "registration", "eventDate": "1970-01-01T00:00:00Z"},
        {"eventAction": "registration", "eventDate": "2999-01-01T00:00:00Z"}, {"eventAction": 5, "eventDate": "2020-01-01T00:00:00Z"},
        {"eventDate": "2020-01-01T00:00:00Z"}, "registration", None, 7, ["registration"]]}
    record = iq._rdap_parse(raw, "example.com")
    assert (record["created"], record["expires"], record["updated"]) == ("", "", "")


def test_a_registration_in_the_future_is_not_a_registration(clock):
    raw = {"objectClassName": "domain", "events": [{"eventAction": "registration", "eventDate": "2026-12-20T00:00:00Z"}]}
    assert iq._rdap_parse(raw, "example.com")["created"] == ""


@pytest.mark.parametrize("events", [None, "events", 5, {"eventAction": "registration"}])
def test_events_that_are_not_a_list_are_ignored(clock, events):
    assert iq._rdap_parse({"objectClassName": "domain", "events": events}, "example.com")["created"] == ""


def test_statuses_are_lower_cased_deduplicated_and_must_look_like_epp_statuses(clock):
    raw = {"objectClassName": "domain", "status": [" Client Hold ", "client hold", "pending delete", "ok", "x" * 80, "<script>", "123abc", "", None, 5, ["a"], "a b-c"]}
    assert iq._rdap_parse(raw, "example.com")["status"] == ["client hold", "pending delete", "ok", "a b-c"]


def test_a_long_status_list_is_cut(clock):
    raw = {"objectClassName": "domain", "status": [f"status {chr(97 + i % 26)}{chr(97 + i // 26)}" for i in range(100)]}
    assert len(iq._rdap_parse(raw, "example.com")["status"]) == 30


@pytest.mark.parametrize("status", [None, "active", 5, {"a": 1}])
def test_a_status_that_is_not_a_list_is_ignored(clock, status):
    assert iq._rdap_parse({"objectClassName": "domain", "status": status}, "example.com")["status"] == []


def test_nameservers_must_be_valid_host_names_without_duplicates_and_are_capped(clock):
    servers = [{"ldhName": n} for n in ["NS1.Example.NET.", "ns1.example.net", "bad host", "", "ns_2.example.net", "ns9.example.net~", "ns8.example.net.~", "xn--bcher-kva.example", "bücher.example", "a" * 64 + ".example"]]
    servers += ["ns3.example.net", None, 5, {"ldhName": None}, {"ldhName": 7}, {"name": "ns4.example.net"}]
    assert iq._rdap_parse({"objectClassName": "domain", "nameservers": servers}, "example.com")["nameservers"] == ["ns1.example.net", "xn--bcher-kva.example"]
    many = [{"ldhName": f"ns{i}.example.net"} for i in range(40)]
    assert len(iq._rdap_parse({"objectClassName": "domain", "nameservers": many}, "example.com")["nameservers"]) == 13


@pytest.mark.parametrize("secure,expected", [
    ({"delegationSigned": True}, True), ({"delegationSigned": False}, False), ({"delegationSigned": False, "dsData": [{"keyTag": 1}]}, False),
    ({"dsData": [{"keyTag": 1}]}, True), ({"keyData": [{"flags": 257}]}, True), ({"dsData": []}, None), ({}, None), ({"delegationSigned": "yes"}, None),
    ({"delegationSigned": 1}, None), (None, None), ("signed", None), (True, None), ([{"delegationSigned": True}], None),
])
def test_dnssec_is_a_real_boolean_or_unknown(clock, secure, expected):
    assert iq._rdap_parse({"objectClassName": "domain", "secureDNS": secure}, "example.com")["dnssec"] is expected


def _registrar(fn="Example Registrar, Inc.", ids=None, nested=None, roles=("registrar",)):
    entity = {"objectClassName": "entity", "roles": list(roles), "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", fn]]]}
    if ids is not None:
        entity["publicIds"] = ids
    if nested is not None:
        entity["entities"] = nested
    return entity


def _abuse(email="", tel=""):
    return {"objectClassName": "entity", "roles": ["abuse"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["email", {}, "text", email], ["tel", {"type": "voice"}, "uri", tel]]]}


def _parse_entities(entities):
    return iq._rdap_parse({"objectClassName": "domain", "entities": entities}, "example.com")


def test_the_registrar_name_is_cleaned_and_cut(clock):
    assert _parse_entities([_registrar("  Mark\x00 Monitor\n Inc. ")])["registrar"] == "Mark Monitor Inc."
    assert len(_parse_entities([_registrar("R" * 500)])["registrar"]) == 200
    assert _parse_entities([_registrar(fn=5)])["registrar"] == ""


def test_only_the_first_registrar_entity_counts_and_other_roles_are_ignored(clock):
    record = _parse_entities([_registrar("Not A Registrar", roles=("reseller",)), _registrar("First Registrar"), _registrar("Second Registrar")])
    assert record["registrar"] == "First Registrar"
    assert _parse_entities([_registrar("X", roles=("Registrar",))])["registrar"] == "X"        # vai trò không phân biệt hoa thường
    assert _parse_entities([_registrar("X", roles=())])["registrar"] == ""


@pytest.mark.parametrize("ids,expected", [
    ([{"type": "IANA Registrar ID", "identifier": "292"}], "292"),
    ([{"type": "iana registrar id", "identifier": "0000"}], "0000"),
    ([{"type": "Registry Identifier", "identifier": "NOMINET"}], ""),
    ([{"type": "IANA Registrar ID", "identifier": "29a2"}], ""),
    ([{"type": "IANA Registrar ID", "identifier": "123456789"}], ""),
    ([{"type": "IANA Registrar ID", "identifier": 292}], ""),
    ([{"type": "IANA Registrar ID"}], ""),
    ([{"type": "Other", "identifier": "5"}, {"type": "IANA Registrar ID", "identifier": "376"}], "376"),
    ([None, 5, "x"], ""), ("IANA Registrar ID", ""), (None, ""),
])
def test_the_iana_registrar_id_must_be_digits(clock, ids, expected):
    assert _parse_entities([_registrar(ids=ids)])["registrar_iana_id"] == expected


@pytest.mark.parametrize("email,tel,expected", [
    ("abuse@registrar.example", "tel:+1.2083895740", ("abuse@registrar.example", "+1.2083895740")),
    ("abuse@registrar.example", "+44 1865 332244", ("abuse@registrar.example", "+44 1865 332244")),
    ("abuse@registrar.example", "TEL:+1.555.1234", ("abuse@registrar.example", "+1.555.1234")),
    ("", "", ("", "")),
    ("not an email", "call me", ("", "")),
    ("a@b@c.example", "<script>", ("", "")),
    ("abuse@registrar.example\nbcc: x@y.example", "+1 555 1234\n", ("", "+1 555 1234")),      # ký tự xuống dòng bị gộp thành khoảng trắng, nên email sai dạng
    ("abuse@" + "x" * 300, "+" + "1" * 40, ("", "")),
    ("mailto:abuse@registrar.example", "tel:", ("", "")),
])
def test_the_registrar_abuse_contact_is_only_kept_when_it_looks_like_one(clock, email, tel, expected):
    record = _parse_entities([_registrar(nested=[_abuse(email, tel)])])
    assert (record["abuse_email"], record["abuse_phone"]) == expected


def test_the_abuse_contact_can_sit_at_the_top_level_or_nested(clock):
    nested = _parse_entities([_registrar(nested=[_abuse("nested@registrar.example")]), _abuse("top@registry.example")])
    assert nested["abuse_email"] == "nested@registrar.example"                          # trong thực thể nhà đăng ký thì ưu tiên
    top = _parse_entities([_registrar(), _abuse("top@registry.example", "+1 555 0100")])
    assert (top["abuse_email"], top["abuse_phone"]) == ("top@registry.example", "+1 555 0100")
    assert _parse_entities([_abuse("only-top@registry.example")])["abuse_email"] == "only-top@registry.example"
    assert _parse_entities([_registrar(nested=[_abuse("", "")]), _abuse("top@registry.example")])["abuse_email"] == "top@registry.example"


def test_malformed_vcards_and_entity_lists_are_ignored(clock):
    entities = [None, 5, "x", [], {"roles": "registrar"}, {"roles": ["registrar"], "vcardArray": "vcard"}, {"roles": ["registrar"], "vcardArray": ["vcard", "x"]},
                {"roles": ["registrar"], "vcardArray": ["vcard", [None, 5, ["fn"], ["fn", {}, "text"], ["fn", {}, "text", 5], ["fn", {}, "text", "   "]]]}]
    record = _parse_entities(entities)
    assert record["registrar"] == "" and record["abuse_email"] == ""
    for bad in (None, "entities", 5, {"roles": ["registrar"]}):
        assert iq._rdap_parse({"objectClassName": "domain", "entities": bad}, "example.com")["registrar"] == ""


def test_a_hostile_record_with_huge_lists_is_bounded(clock):
    raw = {"objectClassName": "domain", "ldhName": "example.com", "events": [{"eventAction": "registration", "eventDate": "2000-01-01T00:00:00Z"}] * 100000,
           "status": ["client hold"] * 100000, "nameservers": [{"ldhName": "ns.example.net"}] * 100000, "entities": [_registrar()] * 100000}
    record = iq._rdap_parse(raw, "example.com")
    assert record["created"] == "2000-01-01T00:00:00Z" and record["status"] == ["client hold"] and record["nameservers"] == ["ns.example.net"]


# ── Tra cứu một tên miền ─────────────────────────────────────────────────────────────────────────────────────────

def test_a_registered_domain_is_looked_up_at_its_registry_and_the_age_is_computed(net):
    net.answers["example.com"] = Resp(200, VERISIGN_EXAMPLE_COM)
    out = iq.query_rdap_domain("example.com")
    assert out["found"] is True and out["source"] == "RDAP"
    assert out["domain"] == "example.com" and out["registered_domain"] == "example.com"
    assert out["created"] == "1995-08-14T04:00:00Z" and out["age_days"] == 11443
    assert out["rdap_server"] == "rdap.verisign.com"
    assert out["service_url"] == "https://lookup.icann.org/en/lookup?name=example.com"
    assert out["registrar"] == "RESERVED-Internet Assigned Numbers Authority" and out["dnssec"] is True
    assert "error" not in out


def test_the_request_is_a_plain_get_to_the_registry_without_redirects(net):
    net.answers["example.com"] = Resp(200, VERISIGN_EXAMPLE_COM)
    iq.query_rdap_domain("example.com")
    url, kwargs = net.rdap_calls[0]
    assert url == "https://rdap.verisign.com/com/v1/domain/example.com"
    assert kwargs["allow_redirects"] is False and kwargs["stream"] is True and kwargs["timeout"] == (5, 10)
    assert kwargs["headers"] == {"Accept": "application/rdap+json", "User-Agent": "rdap-client/1.0"}


def test_the_user_agent_never_names_the_product_because_sidn_refuses_that():
    assert "metis" not in iq.RDAP_USER_AGENT.lower()


def test_a_subdomain_is_looked_up_as_its_registered_domain(net):
    net.answers["bbc.co.uk"] = Resp(200, NOMINET_BBC_CO_UK)
    out = iq.query_rdap_domain("www.bbc.co.uk")
    assert out["found"] is True and out["domain"] == "www.bbc.co.uk" and out["registered_domain"] == "bbc.co.uk"
    assert [c[0] for c in net.rdap_calls] == ["https://rdap.nominet.uk/uk/domain/bbc.co.uk"]


def test_an_unregistered_name_under_co_uk_is_never_answered_with_the_suffix_record(net):
    net.answers["co.uk"] = Resp(200, NOMINET_CO_UK)
    out = iq.query_rdap_domain("not-registered-1234.co.uk")
    assert out["found"] is False and out["reason"] == "not_registered"
    assert out["registered_domain"] == "not-registered-1234.co.uk"
    assert [c[0] for c in net.rdap_calls] == ["https://rdap.nominet.uk/uk/domain/not-registered-1234.co.uk"]


def test_asking_for_the_suffix_itself_returns_its_record_without_an_age(net):
    net.answers["co.uk"] = Resp(200, NOMINET_CO_UK)
    out = iq.query_rdap_domain("co.uk")
    assert out["found"] is True and out["created"] == "" and "age_days" not in out and out["registrar"] == "Nominet UK"


def test_a_wildcard_is_the_whole_domain(net):
    net.answers["example.org"] = Resp(200, PIR_WIKIPEDIA_ORG | {"ldhName": "example.org"})
    out = iq.query_rdap_domain("*.example.org")
    assert out["found"] is True and out["domain"] == "example.org"


def test_input_is_cleaned_before_it_reaches_the_url(net):
    net.answers["example.com"] = Resp(200, VERISIGN_EXAMPLE_COM)
    iq.query_rdap_domain("  WWW.Example.COM. ")
    assert net.rdap_calls[0][0] == "https://rdap.verisign.com/com/v1/domain/example.com"


def test_an_internationalized_domain_is_asked_in_punycode(net):
    net.answers["xn--mnchen-3ya.info"] = Resp(200, {"objectClassName": "domain", "ldhName": "xn--mnchen-3ya.info", "unicodeName": "münchen.info", "status": ["client transfer prohibited"],
                                                      "events": [{"eventAction": "registration", "eventDate": "2014-06-10T09:35:30Z"}]})
    out = iq.query_rdap_domain(iq.normalize_domain("münchen.info"))
    assert out["found"] is True and out["registered_domain"] == "xn--mnchen-3ya.info"
    assert net.rdap_calls[0][0] == "https://rdap.identitydigital.services/rdap/domain/xn--mnchen-3ya.info"


def test_the_age_is_counted_in_whole_days_at_the_time_of_the_answer(net, clock):
    net.answers["fresh.xyz"] = Resp(200, {"objectClassName": "domain", "ldhName": "fresh.xyz", "events": [{"eventAction": "registration", "eventDate": "2026-12-10T19:00:00Z"}]})
    assert iq.query_rdap_domain("fresh.xyz")["age_days"] == 1                              # 47 giờ
    clock.advance(3600)
    assert iq.query_rdap_domain("fresh.xyz")["age_days"] == 2                              # 48 giờ, lấy từ cache
    assert len(net.rdap_calls) == 1
    clock.advance(DAY * 5)
    assert iq.query_rdap_domain("fresh.xyz")["age_days"] == 7


def test_a_domain_registered_today_is_zero_days_old(net):
    net.answers["today.xyz"] = Resp(200, {"objectClassName": "domain", "ldhName": "today.xyz", "events": [{"eventAction": "registration", "eventDate": "2026-12-12T17:59:00Z"}]})
    assert iq.query_rdap_domain("today.xyz")["age_days"] == 0


def test_no_age_is_reported_without_a_registration_date(net):
    net.answers["denic.nl"] = Resp(200, {"objectClassName": "domain", "ldhName": "denic.nl", "status": ["active"]})
    out = iq.query_rdap_domain("denic.nl")
    assert out["found"] is True and out["created"] == "" and "age_days" not in out


def test_a_name_the_registry_does_not_know_is_a_miss_kept_for_half_an_hour(net, clock):
    out = iq.query_rdap_domain("never-registered-9f8e.com")
    assert out["found"] is False and out["reason"] == "not_registered" and out["rdap_server"] == "rdap.verisign.com"
    assert "not registered" in out["message"] and "never-registered-9f8e.com" in out["message"]
    iq.query_rdap_domain("never-registered-9f8e.com")
    assert len(net.rdap_calls) == 1
    clock.advance(1801)
    iq.query_rdap_domain("never-registered-9f8e.com")
    assert len(net.rdap_calls) == 2


def test_a_found_record_is_kept_for_six_hours(net, clock):
    net.answers["example.com"] = Resp(200, VERISIGN_EXAMPLE_COM)
    iq.query_rdap_domain("example.com")
    iq.query_rdap_domain("www.example.com")                                                 # cùng tên đăng ký: dùng chung bản ghi
    assert len(net.rdap_calls) == 1
    clock.advance(21599)
    iq.query_rdap_domain("example.com")
    assert len(net.rdap_calls) == 1
    clock.advance(2)
    iq.query_rdap_domain("example.com")
    assert len(net.rdap_calls) == 2


def test_the_cached_record_answers_for_the_name_that_was_asked(net):
    net.answers["example.com"] = Resp(200, VERISIGN_EXAMPLE_COM)
    first = iq.query_rdap_domain("example.com")
    second = iq.query_rdap_domain("mail.example.com")
    assert first["domain"] == "example.com" and second["domain"] == "mail.example.com"
    assert first["registered_domain"] == second["registered_domain"] == "example.com"


def test_a_tld_without_an_rdap_service_is_not_an_error_and_makes_no_registry_request(net):
    out = iq.query_rdap_domain("yandex.ru")
    assert out["found"] is False and out["reason"] == "no_rdap_service" and out["tld"] == "ru"
    assert ".ru" in out["message"] and out["registered_domain"] == "yandex.ru"
    assert net.rdap_calls == []


def test_a_tld_with_only_an_http_server_is_treated_as_having_no_service(net):
    out = iq.query_rdap_domain("example.insecure")
    assert out["reason"] == "no_rdap_service" and net.rdap_calls == []


@pytest.mark.parametrize("value", ["8.8.8.8", "2001:db8::1", "localhost", "", "   ", "example", "exa mple.com", "http://example.com/path", "a" * 300 + ".com", "bücher.de", None, 5, [], {"d": "x.com"}])
def test_a_value_that_is_not_a_domain_name_is_answered_without_any_request(net, value):
    out = iq.query_rdap_domain(value)
    assert out["found"] is False and out["reason"] == "not_a_domain" and out["source"] == "RDAP"
    assert "error" not in out
    assert net.calls == []                                                                  # kể cả tệp bootstrap cũng không được gọi


def test_the_value_echoed_for_a_non_domain_is_cut_and_cleaned(net):
    out = iq.query_rdap_domain("x\x00y " * 200)
    assert out["reason"] == "not_a_domain" and len(out["domain"]) <= 253 and "\x00" not in out["domain"]


def test_when_the_iana_list_is_unavailable_the_lookup_is_an_error_not_a_miss(net):
    net.bootstrap = Resp(503)
    out = iq.query_rdap_domain("example.com")
    assert out == {"error": "RDAP: the IANA RDAP list is unavailable (HTTP 503)"}
    assert net.rdap_calls == []


@pytest.mark.parametrize("answer,message", [
    (Resp(500), "RDAP: provider error (500)"),
    (Resp(503), "RDAP: provider error (503)"),
    (Resp(429), "RDAP: rate limited (429)"),
    (Resp(403, body=b"<html>403 Forbidden</html>"), "RDAP: access denied (403)"),
    (Resp(401), "RDAP: access denied (401)"),
    (Resp(400, body=b"<html>bad</html>"), "RDAP: invalid request (400)"),
    (Resp(301), "RDAP: the server answered with a redirect (HTTP 301), which Metis does not follow"),
    (Resp(302), "RDAP: the server answered with a redirect (HTTP 302), which Metis does not follow"),
    (Resp(307), "RDAP: the server answered with a redirect (HTTP 307), which Metis does not follow"),
    (Resp(308), "RDAP: the server answered with a redirect (HTTP 308), which Metis does not follow"),
    (Resp(300), "RDAP: the server answered with a redirect (HTTP 300), which Metis does not follow"),
    (Resp(399), "RDAP: the server answered with a redirect (HTTP 399), which Metis does not follow"),
    (Resp(299), "RDAP: unexpected status (299)"),
    (Resp(201, VERISIGN_EXAMPLE_COM), "RDAP: unexpected status (201)"),
    (Resp(204), "RDAP: unexpected status (204)"),
    (Resp(408), "RDAP: timed out (408)"),
    (Resp(504), "RDAP: timed out (504)"),
    (requests.exceptions.ConnectTimeout("t"), "RDAP: the registry's server timed out"),
    (requests.exceptions.ReadTimeout("t"), "RDAP: the registry's server timed out"),
    (requests.exceptions.ConnectionError("HTTPSConnectionPool(host='rdap.verisign.com')"), "RDAP: request failed (ConnectionError)"),
    (requests.exceptions.SSLError("certificate"), "RDAP: request failed (SSLError)"),
    (RuntimeError("secret detail"), "RDAP: request failed (RuntimeError)"),
    (Resp(200, body=b"<html>maintenance</html>"), "RDAP: malformed response"),
    (Resp(200, body=b"\xff\xfe not utf-8"), "RDAP: malformed response"),
    (Resp(200, body=b""), "RDAP: malformed response"),
    (Resp(200, payload=["domain"]), "RDAP: unexpected response"),
    (Resp(200, payload={"errorCode": 200, "title": "odd"}), "RDAP: unexpected response"),
    (Resp(200, payload={"objectClassName": "domain", "ldhName": "someone-else.com"}), "RDAP: unexpected response"),
    (Resp(200, payload={"objectClassName": "nameserver", "ldhName": "example.com"}), "RDAP: unexpected response"),
])
def test_a_failing_registry_is_an_error_that_never_leaks_details_and_is_not_cached(net, answer, message):
    net.answers["example.com"] = answer
    out = iq.query_rdap_domain("example.com")
    assert out["error"] == message, out
    assert "rdap.verisign.com" not in out["error"] and "secret" not in out["error"]
    net.answers["example.com"] = Resp(200, VERISIGN_EXAMPLE_COM)
    assert iq.query_rdap_domain("example.com")["found"] is True                             # lỗi không được giữ lại
    assert len(net.rdap_calls) == 2


def test_a_rate_limit_is_flagged_as_such(net):
    net.answers["example.com"] = Resp(429)
    assert iq.query_rdap_domain("example.com").get("rate_limited") is True


def test_an_oversize_answer_stops_being_read_and_is_an_error(net):
    big = Endless(200)
    net.answers["example.com"] = big
    out = iq.query_rdap_domain("example.com")
    assert out == {"error": "RDAP: the answer is larger than 512 KB"}
    assert big.chunks_read <= iq.RDAP_MAX_BYTES // 65536 + 1 and big.closed


def test_an_answer_just_under_the_limit_is_still_read(net):
    padding = "x" * (iq.RDAP_MAX_BYTES - 2000)
    net.answers["example.com"] = Resp(200, VERISIGN_EXAMPLE_COM | {"remarks": [{"description": [padding]}]})
    assert iq.query_rdap_domain("example.com")["found"] is True


@pytest.mark.parametrize("answer", [Resp(200, VERISIGN_EXAMPLE_COM), Resp(404), Resp(500), Resp(302), Resp(200, body=b"nope"), Endless(200)])
def test_the_registry_response_is_always_closed(net, answer):
    net.answers["example.com"] = answer
    iq.query_rdap_domain("example.com")
    assert answer.closed


def test_a_server_the_safety_check_refuses_is_never_contacted(net, monkeypatch):
    seen = []

    def refuse(url, proxy_aware=False):
        seen.append((url, proxy_aware))
        return "it points to an internal address"

    monkeypatch.setattr(iq.net_safety, "check_public_http_url", refuse)
    out = iq.query_rdap_domain("example.com")
    assert out == {"error": "RDAP: the registry's RDAP server was refused (it points to an internal address)"}
    assert net.rdap_calls == []
    assert seen == [("https://rdap.verisign.com/com/v1/domain/example.com", True)]


def test_a_connection_refused_by_the_guard_is_an_error_without_the_address(net):
    net.answers["example.com"] = net_safety.UnsafeURL("connection refused: it points to an internal address")
    out = iq.query_rdap_domain("example.com")
    assert out == {"error": "RDAP: the connection was refused (connection refused: it points to an internal address)"}


def test_the_connection_guard_is_active_while_the_registry_is_called(net, monkeypatch):
    monkeypatch.setattr(net_safety, "_through_proxy", lambda url: False)
    states = []

    def answer(url, kwargs):
        states.append(net_safety._PUBLIC_ONLY.get())
        return Resp(200, VERISIGN_EXAMPLE_COM)

    net.answers["example.com"] = answer
    iq.query_rdap_domain("example.com")
    assert states == [True]
    assert net_safety._PUBLIC_ONLY.get() is False                                           # và được trả về sau khi xong


def test_a_registry_name_in_the_url_is_quoted(net):
    net.answers["example.com"] = Resp(200, VERISIGN_EXAMPLE_COM)
    iq.query_rdap_domain("example.com")
    assert "%" not in net.rdap_calls[0][0]
    assert iq.urllib.parse.quote("a/b?c", safe="") == "a%2Fb%3Fc"


# ── Biên và giới hạn ────────────────────────────────────────────────────────────────────────────────────────────
# Mỗi giới hạn được kiểm ở cả hai phía: phần tử/byte cuối cùng còn được nhận, phần tử/byte kế tiếp thì không.

def _stamp(seconds_from_now):
    return datetime.fromtimestamp(NOW + seconds_from_now, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _record(**fields):
    return iq._rdap_parse({"objectClassName": "domain", **fields}, "example.com")


def _exact_json(size):
    """Thân JSON hợp lệ dài đúng `size` byte (đệm bằng một trường dài)."""
    doc = {"objectClassName": "domain", "ldhName": "example.com", "pad": ""}
    doc["pad"] = "x" * (size - len(json.dumps(doc).encode("utf-8")))
    body = json.dumps(doc).encode("utf-8")
    assert len(body) == size
    return body


def _exact_bootstrap(size):
    doc = {"services": [[["com"], ["https://rdap.verisign.com/com/v1/"]]], "pad": ""}
    doc["pad"] = "x" * (size - len(json.dumps(doc).encode("utf-8")))
    body = json.dumps(doc).encode("utf-8")
    assert len(body) == size
    return body


def _tld(i):
    return "".join(chr(97 + (i // 26 ** k) % 26) for k in range(4))        # aaaa, baaa, caaa, ... đều hợp lệ và khác nhau


def test_the_size_limits_are_the_documented_ones():
    assert iq.RDAP_MAX_BYTES == 512 * 1024
    assert iq.RDAP_BOOTSTRAP_MAX_BYTES == 2 * 1024 * 1024


@pytest.mark.parametrize("size,limit,expected", [(0, 10, 0), (10, 10, 10), (11, 10, None), (65536, 65536, 65536), (65537, 65536, None), (131072, 131072, 131072), (200000, 65536, None)])
def test_a_body_is_read_up_to_the_limit_and_not_a_byte_more(size, limit, expected):
    body = iq._rdap_read_limited(Resp(200, body=b"a" * size), limit)
    assert (None if body is None else len(body)) == expected


def test_a_registry_answer_of_exactly_the_limit_is_read_and_one_byte_more_is_refused(net):
    net.answers["example.com"] = Resp(200, body=_exact_json(iq.RDAP_MAX_BYTES))
    assert iq.query_rdap_domain("example.com")["found"] is True
    iq.B3_CACHE.clear()
    net.answers["example.com"] = Resp(200, body=_exact_json(iq.RDAP_MAX_BYTES + 1))
    assert iq.query_rdap_domain("example.com") == {"error": "RDAP: the answer is larger than 512 KB"}


def test_a_bootstrap_of_exactly_the_limit_is_read_and_one_byte_more_is_refused(net):
    net.bootstrap = Resp(200, body=_exact_bootstrap(iq.RDAP_BOOTSTRAP_MAX_BYTES))
    assert iq._rdap_services() == ({"com": "https://rdap.verisign.com/com/v1/"}, "")
    iq.B3_CACHE.clear()
    net.bootstrap = Resp(200, body=_exact_bootstrap(iq.RDAP_BOOTSTRAP_MAX_BYTES + 1))
    assert iq._rdap_services() == ({}, "the file is too large")


def test_a_base_url_may_be_300_characters_long_but_not_301():
    prefix = "https://rdap.example.net/"
    fits, too_long = prefix + "a" * (300 - len(prefix)), prefix + "a" * (301 - len(prefix))
    assert (len(fits), len(too_long)) == (300, 301)
    assert iq._rdap_base_url(fits) == fits + "/"
    assert iq._rdap_base_url(too_long) == ""


def test_the_time_zone_offset_may_reach_23_59_in_either_direction_but_not_beyond(clock):
    assert iq._rdap_iso(iq._rdap_date("2024-12-19T23:59:59+23:59")) == "2024-12-19T00:00:59Z"
    assert iq._rdap_iso(iq._rdap_date("2024-12-19T00:00:00-23:59")) == "2024-12-19T23:59:00Z"
    assert iq._rdap_date("2024-12-19T00:00:00+23:60") is None
    assert iq._rdap_date("2024-12-19T00:00:00-24:00") is None


def test_an_expiry_up_to_twelve_years_ahead_is_kept_and_one_second_more_is_not(clock):
    limit = 366 * 12 * DAY
    for seconds, kept in ((limit - DAY, True), (limit, True), (limit + 1, False), (limit + DAY, False)):
        expires = _record(events=[{"eventAction": "expiration", "eventDate": _stamp(seconds)}])["expires"]
        assert (expires != "") is kept, seconds


def test_the_age_turns_one_exactly_24_hours_after_registration_and_is_never_negative(clock):
    assert iq._rdap_present({"created": _stamp(-DAY)})["age_days"] == 1
    assert iq._rdap_present({"created": _stamp(-DAY + 1)})["age_days"] == 0
    assert iq._rdap_present({"created": _stamp(-DAY * 3 - 5)})["age_days"] == 3
    assert iq._rdap_present({"created": _stamp(6 * 3600)})["age_days"] == 0           # đồng hồ lệch nhẹ về phía trước
    for created in ("", "garbage", None):
        assert "age_days" not in iq._rdap_present({"created": created})
    assert "age_days" not in iq._rdap_present({})
    original = {"created": _stamp(-DAY)}
    iq._rdap_present(original)
    assert original == {"created": _stamp(-DAY)}                                        # bản ghi trong cache không bị sửa


def test_only_the_first_forty_events_are_read(clock):
    def with_registration_at(position):
        return [{"eventAction": "transfer", "eventDate": "2012-03-09T16:33:50Z"}] * position + [{"eventAction": "registration", "eventDate": "2000-01-01T00:00:00Z"}]

    assert _record(events=with_registration_at(39))["created"] == "2000-01-01T00:00:00Z"
    assert _record(events=with_registration_at(40))["created"] == ""


def test_only_the_first_twenty_entities_are_searched_for_the_registrar(clock):
    other = {"objectClassName": "entity", "roles": ["reseller"]}
    assert _parse_entities([other] * 19 + [_registrar("Twentieth")])["registrar"] == "Twentieth"
    assert _parse_entities([other] * 20 + [_registrar("Twenty-first")])["registrar"] == ""


def test_only_the_first_ten_entities_are_searched_for_the_abuse_contact():
    other = {"objectClassName": "entity", "roles": ["technical"]}
    assert iq._rdap_abuse([other] * 9 + [_abuse("tenth@registrar.example")]) == ("tenth@registrar.example", "")
    assert iq._rdap_abuse([other] * 10 + [_abuse("eleventh@registrar.example")]) == ("", "")


def test_only_the_first_ten_roles_of_an_entity_are_read():
    assert iq._rdap_roles({"roles": ["x"] * 9 + ["registrar"]}) == ["x"] * 9 + ["registrar"]
    assert iq._rdap_roles({"roles": ["x"] * 10 + ["registrar"]}) == ["x"] * 10
    assert iq._rdap_roles({"roles": [" Registrar ", 5, None, "ABUSE"]}) == ["registrar", "abuse"]
    for entity in (None, "x", [], {"roles": "registrar"}, {"roles": None}, {}):
        assert iq._rdap_roles(entity) == []


def test_only_the_first_forty_vcard_fields_are_read():
    other, name = ["note", {}, "text", "x"], ["fn", {}, "text", "Late Name"]
    assert iq._rdap_vcard(["vcard", [other] * 39 + [name]], "fn") == "Late Name"
    assert iq._rdap_vcard(["vcard", [other] * 40 + [name]], "fn") == ""


def test_only_the_first_five_public_ids_are_read(clock):
    other, iana = {"type": "Other", "identifier": "5"}, {"type": "IANA Registrar ID", "identifier": "376"}
    assert _parse_entities([_registrar(ids=[other] * 4 + [iana])])["registrar_iana_id"] == "376"
    assert _parse_entities([_registrar(ids=[other] * 5 + [iana])])["registrar_iana_id"] == ""


def test_only_the_first_thirty_raw_nameserver_entries_are_read(clock):
    broken, good = {"ldhName": "bad host"}, {"ldhName": "ns.example.net"}
    assert _record(nameservers=[broken] * 29 + [good])["nameservers"] == ["ns.example.net"]
    assert _record(nameservers=[broken] * 30 + [good])["nameservers"] == []


def test_a_nameserver_host_may_be_253_characters_long_but_not_254(clock):
    assert _record(nameservers=[{"ldhName": LONGEST_VALID}])["nameservers"] == [LONGEST_VALID]
    assert _record(nameservers=[{"ldhName": TOO_LONG}])["nameservers"] == []


@pytest.mark.parametrize("vcard", [
    {0: "vcard", 1: [["fn", {}, "text", "Hidden Registrar"]]},               # một dict có khóa 0 và 1 không phải jCard
    {"vcard": 1, "other": [["fn", {}, "text", "Hidden Registrar"]]},
    ["vcard", [["fn", {}, "text", "Hidden Registrar"]], "extra"],           # jCard đúng hai phần tử
    ["vcard"], [], "vcard",
])
def test_a_vcard_must_be_a_list_of_exactly_two_items(clock, vcard):
    assert _parse_entities([{"objectClassName": "entity", "roles": ["registrar"], "vcardArray": vcard}])["registrar"] == ""
    assert iq._rdap_vcard(vcard, "fn") == ""


def test_only_the_first_five_thousand_bootstrap_entries_are_read():
    skipped = [[[_tld(i)], ["http://nothing.example/"]] for i in range(4999)]
    last = [[["lastone"], ["https://last.example/"]]]
    assert iq._rdap_parse_bootstrap({"services": skipped + last}) == {"lastone": "https://last.example/"}
    assert iq._rdap_parse_bootstrap({"services": skipped + [skipped[0]] + last}) == {}


def test_only_the_first_five_thousand_tlds_of_a_bootstrap_entry_are_read():
    tlds = [_tld(i) for i in range(4999)]
    servers = ["https://x.example/"]
    assert iq._rdap_parse_bootstrap({"services": [[tlds + ["lastone"], servers]]})["lastone"] == "https://x.example/"
    assert "lastone" not in iq._rdap_parse_bootstrap({"services": [[tlds + ["extra", "lastone"], servers]]})


def test_only_the_first_ten_server_addresses_of_a_bootstrap_entry_are_considered():
    unusable = ["http://bad.example/"] * 9
    assert iq._rdap_parse_bootstrap({"services": [[["com"], unusable + ["https://tenth.example/"]]]}) == {"com": "https://tenth.example/"}
    assert iq._rdap_parse_bootstrap({"services": [[["com"], unusable + ["http://tenth.example/", "https://eleventh.example/"]]]}) == {}


STRUCTURAL_LABELS = ("co com net org gov edu ac sch mil int or ne go gob govt nom ltd plc me id asn gen firm ind res nic idv per adm adv arq eco eng jus med psi srv vet asso gouv").split()


def test_the_structural_second_level_labels_are_exactly_the_documented_ones():
    assert iq._RDAP_SECOND_LEVELS == frozenset(STRUCTURAL_LABELS)
    for flat in ("web", "info", "biz", "name", "pro", "shop", "app", "dev", "xyz"):   # tên đăng ký thật ở nhiều TLD phẳng, nên không được coi là hậu tố
        assert flat not in iq._RDAP_SECOND_LEVELS


@pytest.mark.parametrize("label", STRUCTURAL_LABELS)
def test_a_structural_label_keeps_three_labels_under_a_cctld_and_only_two_elsewhere(label):
    assert iq._rdap_registered_name(f"www.shop.{label}.uk") == f"shop.{label}.uk"
    assert iq._rdap_registered_name(f"www.shop.{label}.fr") == f"shop.{label}.fr"
    assert iq._rdap_registered_name(f"www.shop.{label}.com") == f"{label}.com"
    assert iq._rdap_registered_name(f"www.shop.{label}.xyz") == f"{label}.xyz"


def test_the_value_echoed_for_a_non_domain_is_cut_to_253_characters_and_explained(net):
    value = "a" * 300 + ".com"
    out = iq.query_rdap_domain(value)
    assert out["reason"] == "not_a_domain" and out["domain"] == value[:253] and len(out["domain"]) == 253
    assert out["message"] == "RDAP only covers registered domain names; this value is not one (an IP address, a single label or an invalid name)."


JUNK_VCARD_FIELDS = [None, 5, "x", ["fn"], ["fn", {}], ["fn", {}, "text"], ["fn", {}, "text", 5], ["fn", {}, "text", None], ["fn", {}, "text", "   "],
                     ["fn", {}, "text", ["a"]], ["other", {}, "text", "Wrong Field"], {"fn": "Wrong Type"}]


def test_a_vcard_field_must_be_a_complete_text_value_of_the_right_name():
    assert iq._rdap_vcard(["vcard", JUNK_VCARD_FIELDS], "fn") == ""
    assert iq._rdap_vcard(["vcard", JUNK_VCARD_FIELDS + [["fn", {}, "text", "  Real Name "]]], "fn") == "Real Name"
    assert iq._rdap_vcard(["vcard", [["fn", {}, "text", "A"], ["fn", {}, "text", "B"]]], "fn") == "A"


def test_the_fetch_helper_reports_ok_notfound_or_error(net):
    base = "https://rdap.verisign.com/com/v1/"
    net.answers["example.com"] = Resp(200, VERISIGN_EXAMPLE_COM)
    assert iq._rdap_fetch(base, "example.com") == ("ok", VERISIGN_EXAMPLE_COM)
    net.answers["example.com"] = Resp(404)
    assert iq._rdap_fetch(base, "example.com") == ("notfound", None)
    net.answers["example.com"] = Resp(500)
    assert iq._rdap_fetch(base, "example.com") == ("error", {"error": "RDAP: provider error (500)"})


def test_an_abuse_email_of_255_characters_is_kept_whole_and_a_longer_one_is_dropped_not_cut(clock):
    fits, too_long, huge = "a" * 64 + "@" + "b" * 190, "a" * 64 + "@" + "b" * 191, "a" * 64 + "@" + "b" * 400
    assert (len(fits), len(too_long)) == (255, 256)
    assert _parse_entities([_registrar(nested=[_abuse(fits)])])["abuse_email"] == fits
    assert _parse_entities([_registrar(nested=[_abuse(too_long)])])["abuse_email"] == ""
    assert _parse_entities([_registrar(nested=[_abuse(huge)])])["abuse_email"] == ""


def test_the_registrar_id_type_is_only_read_up_to_60_characters(clock):
    fits = {"type": "x" * 43 + "IANA Registrar ID", "identifier": "9"}
    too_far = {"type": "x" * 44 + "IANA Registrar ID", "identifier": "9"}
    assert (len(fits["type"]), len(too_far["type"])) == (60, 61)
    assert _parse_entities([_registrar(ids=[fits])])["registrar_iana_id"] == "9"
    assert _parse_entities([_registrar(ids=[too_far])])["registrar_iana_id"] == ""


# ── Đấu nối vào tra cứu tên miền ─────────────────────────────────────────────────────────────────────────────────

def test_rdap_is_a_keyless_passive_domain_only_source():
    meta = iq.SOURCE_CAPABILITIES["rdap"]
    assert meta["domain"] is True
    assert not any(meta[k] for k in ("hash", "ip", "url", "keyword", "infra", "threat_actor", "submission"))
    assert meta["key"] is None and meta["requires_api_key"] is False and meta["optional_api_key"] is False
    assert meta["passive_only"] is True and meta["category"] == "dns_infrastructure" and meta["label"].startswith("RDAP")
    assert "rdap" in iq.ALLOWED_SOURCES["domain"]
    for other in ("ip", "url", "hash", "keyword", "infra"):
        assert "rdap" not in iq.ALLOWED_SOURCES.get(other, set())


def test_a_domain_lookup_runs_rdap_when_it_is_selected(monkeypatch):
    seen = []
    monkeypatch.setattr(iq, "query_rdap_domain", lambda d: seen.append(d) or {"source": "RDAP", "domain": d, "found": False})
    res = iq.do_domain_intel("WWW.Example.COM.", sources=["rdap"])
    assert seen == ["www.example.com"]
    assert res["rdap"]["source"] == "RDAP" and res["sources_queried"] == ["rdap"]


def test_a_domain_lookup_skips_rdap_when_it_was_not_selected(monkeypatch):
    monkeypatch.setattr(iq, "query_rdap_domain", lambda d: pytest.fail("RDAP không được hỏi khi không chọn"))
    monkeypatch.setattr(iq, "query_crtsh", lambda d: {"source": "crt.sh"})
    res = iq.do_domain_intel("example.com", sources=["crtsh"])
    assert "rdap" not in res and res["sources_queried"] == ["crtsh"]


@pytest.mark.parametrize("lookup,args", [("do_ip_intel", ("8.8.8.8",)), ("do_url_intel", ("http://example.com/a",)), ("do_hash_intel", ("d" * 32,))])
def test_other_lookups_never_run_rdap(monkeypatch, lookup, args):
    monkeypatch.setattr(iq, "query_rdap_domain", lambda d: pytest.fail("RDAP chỉ dành cho tên miền"))
    res = getattr(iq, lookup)(*args, sources=["rdap"])
    assert "rdap" not in res
