"""ThreatActorUsernames: tìm tên người dùng của tác nhân đe dọa trên các diễn đàn tội phạm mạng (không cần khóa).

Dạng JSON lấy từ câu trả lời thật của threatactorusernames.com/api/search?q=lockbit (11 dòng, mỗi dòng username + forum + logo là đường dẫn tương đối
của site gốc). Từ khóa không có trong CSDL là phản hồi bình thường (found=false), không phải lỗi.
"""
import pytest
import requests

import intel_query as iq

REAL_ANSWER = {
    "query": "lockbit", "found": True, "count": 11,
    "results": [
        {"username": "LockBit", "forum": "Altenens", "logo": "/static/logos/altenens_usernames.png"},
        {"username": "LOCKBIT", "forum": "Bf St Forum", "logo": "/static/logos/BF_st_forum_usernames.png"},
        {"username": "lockbit", "forum": "Darkforums", "logo": "/static/logos/darkforums_usernames.png"},
        {"username": "LockBIt", "forum": "Xss", "logo": "/static/logos/xss_usernames.png"},
    ],
}
NOT_FOUND_ANSWER = {"query": "zzqxjv", "found": False, "count": 0, "results": []}


class Resp:
    def __init__(self, status=200, payload=None, bad_json=False):
        self.status_code = status
        self._payload = payload
        self._bad_json = bad_json

    def json(self):
        if self._bad_json:
            raise ValueError("not json")
        return self._payload


@pytest.fixture(autouse=True)
def clean_cache():
    iq.B3_CACHE.clear()
    yield
    iq.B3_CACHE.clear()


@pytest.fixture
def net(monkeypatch):
    """Giả requests.get: ghi lại mọi lời gọi, trả lần lượt các phản hồi (hoặc ném ngoại lệ) đã xếp sẵn."""
    calls = []
    queue = []

    def fake_get(url, **kwargs):
        calls.append((url, kwargs))
        item = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(item, BaseException):
            raise item
        return item

    monkeypatch.setattr(iq.requests, "get", fake_get)

    class Net:
        pass

    n = Net()
    n.calls = calls
    n.reply = lambda *items: (queue.clear(), queue.extend(items))
    return n


def test_tim_thay_giu_username_va_forum_bo_logo(net):
    net.reply(Resp(200, REAL_ANSWER))
    out = iq.query_threatactorusernames("lockbit")
    assert "error" not in out
    assert out["found"] is True
    assert out["count"] == 11                      # tổng của site gốc, lớn hơn số dòng nhận về
    assert out["query"] == "lockbit"
    assert out["results"][0] == {"username": "LockBit", "forum": "Altenens"}
    assert all(set(row) == {"username", "forum"} for row in out["results"]), "logo là đường dẫn tương đối của site gốc, không được chuyển tiếp"
    # Cùng tên người dùng viết khác hoa/thường ở các diễn đàn khác nhau là các dòng khác nhau (không gộp).
    assert [row["username"] for row in out["results"]] == ["LockBit", "LOCKBIT", "lockbit", "LockBIt"]


def test_khong_co_ban_ghi_khong_phai_loi(net):
    net.reply(Resp(200, NOT_FOUND_ANSWER))
    out = iq.query_threatactorusernames("zzqxjv")
    assert "error" not in out, "từ khóa không có trong CSDL là kết quả bình thường; trước đây trả {'error': 'No usernames found...'}"
    assert out["found"] is False
    assert out["results"] == []
    assert out["count"] == 0
    assert out["query"] == "zzqxjv"


def test_tu_khoa_qua_ngan_khong_goi_mang(net):
    net.reply(Resp(200, REAL_ANSWER))
    for value in ("", " ", "a", " b ", None):
        assert iq.query_threatactorusernames(value) == {"error": "Keyword too short"}
    assert net.calls == []


def test_tu_khoa_duoc_ma_hoa_phan_tram_va_cat_o_100_ky_tu(net):
    net.reply(Resp(200, NOT_FOUND_ANSWER))
    iq.query_threatactorusernames("a b/c&d=é")
    url = net.calls[0][0]
    assert url == "https://threatactorusernames.com/api/search?q=a%20b%2Fc%26d%3D%C3%A9", url
    iq.query_threatactorusernames("x" * 500)
    assert net.calls[1][0].endswith("?q=" + "x" * 100)


@pytest.mark.parametrize("status,fragment", [
    (404, "not found (404)"),
    (429, "rate limited (429)"),
    (500, "provider error (500)"),
    (503, "provider error (503)"),
    (403, "access denied (403)"),
])
def test_ma_http_khac_200_la_loi_co_nhan(net, status, fragment):
    net.reply(Resp(status, {}))
    out = iq.query_threatactorusernames("lockbit")
    assert out["error"] == f"ThreatActorUsernames: {fragment}"
    assert ("rate_limited" in out) == (status == 429)


def test_loi_mang_khong_lo_chi_tiet(net):
    net.reply(requests.exceptions.Timeout("deadline"))
    assert iq.query_threatactorusernames("lockbit") == {"error": "ThreatActorUsernames: timed out"}
    net.reply(requests.exceptions.ConnectionError("HTTPSConnectionPool(host='threatactorusernames.com', port=443): token=SECRET"))
    out = iq.query_threatactorusernames("lockbit2")
    assert out == {"error": "ThreatActorUsernames: request failed (ConnectionError)"}


def test_phan_hoi_hong_khong_nem_ngoai_le(net):
    net.reply(Resp(200, None, bad_json=True))
    assert iq.query_threatactorusernames("lockbit") == {"error": "ThreatActorUsernames: malformed response"}
    net.reply(Resp(200, ["không", "phải", "dict"]))
    assert iq.query_threatactorusernames("lockbit2") == {"error": "ThreatActorUsernames: unexpected response shape"}


def test_dong_hong_bi_bo_trung_lap_bi_gop_gioi_han_do_dai(net):
    answer = {"found": True, "count": 6, "results": [
        {"username": "  Alpha  ", "forum": " Xss "},
        {"username": "alpha", "forum": "XSS"},          # trùng (khác hoa/thường) ở cùng diễn đàn
        {"username": "Alpha", "forum": "Exploit"},       # cùng tên, khác diễn đàn: giữ
        {"username": "", "forum": "Rỗng"},               # không có username: bỏ
        {"forum": "Thiếu"},                              # thiếu hẳn username: bỏ
        "chuỗi lạ", 42, None, ["lẫn"],                   # không phải dict: bỏ
        {"username": "B" * 500, "forum": "F" * 500},     # cắt độ dài
        {"username": "NoForum"},                         # thiếu forum: giữ với forum rỗng
        {"username": 12345, "forum": None},              # số/None: chuyển thành chuỗi, không nổ
    ]}
    net.reply(Resp(200, answer))
    out = iq.query_threatactorusernames("alpha")
    assert out["results"] == [
        {"username": "Alpha", "forum": "Xss"},
        {"username": "Alpha", "forum": "Exploit"},
        {"username": "B" * 120, "forum": "F" * 120},
        {"username": "NoForum", "forum": ""},
        {"username": "12345", "forum": ""},
    ]
    assert out["found"] is True


def test_toi_da_200_dong(net):
    answer = {"found": True, "count": 5000, "results": [{"username": f"u{i}", "forum": "F"} for i in range(500)]}
    net.reply(Resp(200, answer))
    out = iq.query_threatactorusernames("many")
    assert len(out["results"]) == 200
    assert out["count"] == 5000, "tổng của site gốc vẫn được báo để giao diện nói rõ 'hiển thị 200 / 5000'"


@pytest.mark.parametrize("count,expected", [
    (3, 3), (0, 3),               # nhỏ hơn số dòng nhận về: không thể, dùng số dòng
    (True, 3),                    # bool không phải số
    ("99", 3), (None, 3), (-5, 3), (2.5, 3),
])
def test_tong_khong_hop_le_dung_so_dong(net, count, expected):
    net.reply(Resp(200, {"found": True, "count": count, "results": [{"username": f"u{i}", "forum": "F"} for i in range(3)]}))
    assert iq.query_threatactorusernames("abc")["count"] == expected


def test_results_khong_phai_danh_sach(net):
    net.reply(Resp(200, {"found": True, "count": 4, "results": {"username": "x"}}))
    out = iq.query_threatactorusernames("abc")
    assert out["found"] is False and out["results"] == [] and out["count"] == 0


def test_cache_ket_qua_nhung_khong_cache_loi(net):
    net.reply(Resp(200, REAL_ANSWER))
    first = iq.query_threatactorusernames("LockBit")
    again = iq.query_threatactorusernames("lockbit")                # cùng từ khóa, khác hoa/thường
    assert again == first and len(net.calls) == 1
    # Không có bản ghi cũng được nhớ (30 phút), nhưng lỗi thì không: lần sau phải gọi lại.
    net.reply(Resp(200, NOT_FOUND_ANSWER))
    iq.query_threatactorusernames("zzqxjv")
    iq.query_threatactorusernames("zzqxjv")
    assert len(net.calls) == 2
    net.reply(Resp(500, {}), Resp(200, REAL_ANSWER))
    assert "error" in iq.query_threatactorusernames("broken")
    assert "error" not in iq.query_threatactorusernames("broken")
    assert len(net.calls) == 4


def test_dinh_dang_khop_voi_noi_tieu_thu_khac(net):
    """ai_case_service đọc results (đếm) và threat_attribution đọc username/forum của từng dòng: dạng trả về phải giữ các khóa này."""
    net.reply(Resp(200, REAL_ANSWER))
    out = iq.query_threatactorusernames("lockbit")
    assert isinstance(out["results"], list)
    assert all(isinstance(row.get("username"), str) and isinstance(row.get("forum"), str) for row in out["results"])
    net.reply(Resp(200, NOT_FOUND_ANSWER))
    empty = iq.query_threatactorusernames("zzqxjv")
    assert not empty["results"] and not empty.get("error")
