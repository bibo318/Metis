"""Bộ nhớ đệm tùy chọn của /api/todays-intelligence (`max_age`).

build_dashboard hỏi khoảng 15 nguồn ngoài mỗi lần và không tự nhớ gì, còn Trang chủ tự làm mới theo giờ và mỗi lần người dùng quay lại. `max_age` cho phép
máy chủ dùng lại một bản dựng gần đây: bỏ trống thì giữ nguyên hành vi cũ, 0 là "làm mới" (dựng mới rồi lưu), còn số dương là tuổi tối đa của bản dùng lại.
Bài này giữ các quy tắc đó, ranh giới giữa các người dùng có khóa khác nhau, giới hạn kích thước và việc nhiều yêu cầu chỉ kích hoạt một lần dựng.
"""
import threading
import time

import pytest

import todays_intelligence as ti


class Clock:
    def __init__(self):
        self.t = 1000.0


class FakeTime:
    """Thay module `time` của todays_intelligence: chỉ `monotonic` là giả, phần còn lại là của thư viện thật (không đụng đồng hồ của cả tiến trình)."""

    def __init__(self, clock):
        self._clock = clock

    def monotonic(self):
        return self._clock.t

    def __getattr__(self, name):
        return getattr(time, name)


class Builder:
    """Thay build_dashboard: đếm số lần dựng, mỗi lần trả một đối tượng mới để phân biệt được bản nào được dùng lại."""

    def __init__(self):
        self.calls = []
        self.error_on = set()

    def __call__(self, rwlive_key="", limit=12, filters=None, keys=None):
        self.calls.append({"rwlive_key": rwlive_key, "limit": limit, "filters": dict(filters or {}), "keys": dict(keys or {})})
        if len(self.calls) in self.error_on:
            raise RuntimeError("nguồn ngoài hỏng")
        return {"build": len(self.calls), "limit": limit, "filters": dict(filters or {})}


@pytest.fixture(autouse=True)
def clean_cache():
    ti._DASH_CACHE.clear()
    ti._DASH_BUILDING.clear()
    yield
    ti._DASH_CACHE.clear()
    ti._DASH_BUILDING.clear()


@pytest.fixture
def builder(monkeypatch):
    b = Builder()
    monkeypatch.setattr(ti, "build_dashboard", b)
    return b


@pytest.fixture
def clock(monkeypatch):
    c = Clock()
    monkeypatch.setattr(ti, "time", FakeTime(c))
    return c


def cached(max_age, **kwargs):
    kwargs.setdefault("filters", {"range": "today"})
    return ti.build_dashboard_cached(max_age, **kwargs)


# ── Quy tắc tuổi ──────────────────────────────────────────────────────────────

def test_without_max_age_nothing_is_cached_and_behaviour_is_unchanged(builder, clock):
    first, second, third = cached(None), cached(None), cached(None)
    assert len(builder.calls) == 3
    assert first is not second and second is not third
    assert len(ti._DASH_CACHE) == 0 and len(ti._DASH_BUILDING) == 0


def test_a_request_within_max_age_reuses_the_snapshot_and_one_after_it_rebuilds(builder, clock):
    first = cached(300)
    clock.t += 299
    assert cached(300) is first and len(builder.calls) == 1
    clock.t += 2  # 301 giây sau lần dựng
    third = cached(300)
    assert third is not first and len(builder.calls) == 2


def test_the_age_is_measured_from_the_build_not_from_the_last_read(builder, clock):
    first = cached(300)
    for _ in range(5):
        clock.t += 100  # đọc liên tục vẫn không kéo dài tuổi của bản dựng
        cached(300)
    assert len(builder.calls) == 2 and cached(300) is not first


def test_max_age_zero_always_rebuilds_but_stores_the_result_for_later_requests(builder, clock):
    cached(0)
    clock.t += 1
    second = cached(0)
    assert len(builder.calls) == 2
    clock.t += 1
    assert cached(300) is second and len(builder.calls) == 2, "bản vừa dựng cho nút Làm mới phục vụ các yêu cầu sau"


def test_a_shorter_max_age_wins_over_a_longer_one_used_before(builder, clock):
    first = cached(300)
    clock.t += 100
    assert cached(300) is first
    assert cached(50) is not first and len(builder.calls) == 2, "bản 100 giây tuổi không đạt yêu cầu 50 giây"


def test_a_snapshot_exactly_max_age_old_is_still_usable_and_a_moment_older_is_not(builder, clock):
    first = cached(300)
    clock.t += 300
    assert cached(300) is first and len(builder.calls) == 1
    clock.t += 0.001
    assert cached(300) is not first


def test_max_age_is_capped_at_the_limit(builder, clock):
    first = cached(10 ** 9)
    clock.t += ti.DASH_CACHE_MAX_AGE - 1
    assert cached(10 ** 9) is first
    clock.t += 2
    assert cached(10 ** 9) is not first and len(builder.calls) == 2


def test_a_negative_max_age_is_treated_as_zero(builder, clock):
    cached(-5)
    clock.t += 1
    cached(-5)
    assert len(builder.calls) == 2


# ── Khóa của mục: ai dùng chung, ai không ─────────────────────────────────────

def test_requests_with_a_different_limit_or_filter_do_not_share_an_entry(builder, clock):
    base = cached(300, limit=12)
    assert cached(300, limit=12) is base
    assert cached(300, limit=20) is not base
    assert cached(300, limit=12, filters={"range": "7d"}) is not base
    assert cached(300, limit=12, filters={"range": "today", "country": "VN"}) is not base
    assert len(builder.calls) == 4


def test_different_api_keys_never_share_an_entry_and_the_secret_is_not_stored(builder, clock):
    alice = cached(300, keys={"vt_key": "alice-secret-value"})
    bob = cached(300, keys={"vt_key": "bob-secret-value"})
    assert alice is not bob and len(builder.calls) == 2
    assert cached(300, keys={"vt_key": "alice-secret-value"}) is alice
    assert len(ti._DASH_BUILDING) == 0
    assert not any("secret" in key for key in ti._DASH_CACHE), "khóa của mục chỉ chứa dấu vân tay, không chứa khóa API"
    assert not any("alice" in key or "bob" in key for key in ti._DASH_BUILDING)


def test_the_name_of_the_key_matters_not_only_its_value(builder, clock):
    one = cached(300, keys={"vt_key": "same-value"})
    two = cached(300, keys={"greynoise_key": "same-value"})
    assert one is not two


def test_the_rwlive_key_is_part_of_the_fingerprint(builder, clock):
    one = cached(300, rwlive_key="key-a")
    assert cached(300, rwlive_key="key-a") is one
    assert cached(300, rwlive_key="key-b") is not one
    assert cached(300) is not one


def test_empty_and_missing_keys_are_the_same_request(builder, clock):
    """Trang chủ gửi mọi khóa rỗng: phải dùng chung mục với yêu cầu không có khóa nào, và với khoảng trắng."""
    first = cached(300, keys={})
    assert cached(300, keys={"vt_key": "", "otx_key": "   "}) is first
    assert cached(300, keys=None) is first
    assert len(builder.calls) == 1


def test_the_cache_key_is_stable_and_has_no_trace_of_the_secret():
    key = ti._dash_cache_key("rw-secret", 12, {"range": "today"}, {"vt_key": "vt-secret"})
    assert key == ti._dash_cache_key("rw-secret", 12, {"range": "today"}, {"vt_key": "vt-secret"})
    assert "secret" not in key
    assert key != ti._dash_cache_key("rw-secret", 12, {"range": "today"}, {"vt_key": "vt-secret2"})


# ── Lỗi và kích thước ─────────────────────────────────────────────────────────

def test_an_error_is_never_cached_and_leaves_no_stray_lock(builder, clock):
    builder.error_on = {1}
    with pytest.raises(RuntimeError):
        cached(300)
    assert len(ti._DASH_CACHE) == 0 and len(ti._DASH_BUILDING) == 0
    ok = cached(300)
    assert len(builder.calls) == 2 and ok["build"] == 2
    assert cached(300) is ok and len(builder.calls) == 2


def test_the_cache_holds_at_most_the_configured_number_of_entries_and_drops_the_oldest(builder, clock):
    for i in range(ti.DASH_CACHE_ENTRIES + 6):
        cached(300, filters={"range": "today", "country": f"C{i}"})
        clock.t += 1
    assert len(ti._DASH_CACHE) == ti.DASH_CACHE_ENTRIES
    assert len(ti._DASH_BUILDING) == 0, "khóa dựng chỉ tồn tại trong lúc dựng"
    builder.calls.clear()
    cached(300, filters={"range": "today", "country": "C0"})
    assert len(builder.calls) == 1, "mục cũ nhất đã bị đẩy ra"
    cached(300, filters={"range": "today", "country": f"C{ti.DASH_CACHE_ENTRIES + 5}"})
    assert len(builder.calls) == 1, "mục mới nhất vẫn còn"


def test_reading_an_entry_keeps_it_from_being_evicted_first(builder, clock):
    for i in range(ti.DASH_CACHE_ENTRIES):
        cached(300, filters={"range": "today", "country": f"C{i}"})
        clock.t += 1
    cached(300, filters={"range": "today", "country": "C0"})  # đọc mục cũ nhất: nó thành mới nhất
    cached(300, filters={"range": "today", "country": "NEW"})  # đẩy ra một mục: là C1 chứ không phải C0
    builder.calls.clear()
    cached(300, filters={"range": "today", "country": "C0"})
    assert builder.calls == []
    cached(300, filters={"range": "today", "country": "C1"})
    assert len(builder.calls) == 1


# ── Nhiều yêu cầu đồng thời ───────────────────────────────────────────────────

class SlowBuilder:
    """Một lần dựng chậm: dừng ở `release` cho tới khi bài test cho đi, và báo `started` khi đã vào."""

    def __init__(self):
        self.started = threading.Event()
        self.release = threading.Event()
        self.count = 0
        self._lock = threading.Lock()

    def __call__(self, rwlive_key="", limit=12, filters=None, keys=None):
        with self._lock:
            self.count += 1
            mine = self.count
        self.started.set()
        assert self.release.wait(10), "bài test không cho lần dựng đi tiếp"
        return {"build": mine}


def run_in_threads(count, max_age, results):
    def work():
        results.append(cached(max_age))

    threads = [threading.Thread(target=work) for _ in range(count)]
    for t in threads:
        t.start()
    return threads


def test_concurrent_requests_for_the_same_entry_trigger_one_build(monkeypatch):
    slow = SlowBuilder()
    monkeypatch.setattr(ti, "build_dashboard", slow)
    results = []
    threads = run_in_threads(6, 300, results)
    assert slow.started.wait(10)
    time.sleep(0.2)  # để các luồng còn lại kịp xếp hàng chờ khóa của mục
    slow.release.set()
    for t in threads:
        t.join(10)
    assert not any(t.is_alive() for t in threads)
    assert slow.count == 1 and len(results) == 6 and all(r is results[0] for r in results)


def test_a_refresh_that_arrives_during_a_build_waits_for_it_instead_of_building_again(monkeypatch):
    slow = SlowBuilder()
    monkeypatch.setattr(ti, "build_dashboard", slow)
    results = []
    threads = run_in_threads(1, 0, results)
    assert slow.started.wait(10)
    threads += run_in_threads(1, 0, results)  # nút Làm mới bấm khi lần dựng trước còn đang chạy
    time.sleep(0.2)
    slow.release.set()
    for t in threads:
        t.join(10)
    assert slow.count == 1 and len(results) == 2 and results[0] is results[1]


def test_different_entries_are_built_in_parallel_not_one_behind_the_other(monkeypatch):
    slow = SlowBuilder()
    monkeypatch.setattr(ti, "build_dashboard", slow)
    done = []
    threads = [threading.Thread(target=lambda c=c: done.append(cached(300, filters={"range": "today", "country": c}))) for c in ("A", "B")]
    for t in threads:
        t.start()
    deadline = time.time() + 10
    while slow.count < 2 and time.time() < deadline:
        time.sleep(0.01)
    assert slow.count == 2, "hai mục khác nhau không được chờ nhau"
    slow.release.set()
    for t in threads:
        t.join(10)
    assert len(done) == 2


def test_a_failed_build_lets_the_waiting_request_build_for_itself(monkeypatch):
    state = {"calls": 0}
    gate = threading.Event()
    entered = threading.Event()

    def flaky(rwlive_key="", limit=12, filters=None, keys=None):
        state["calls"] += 1
        mine = state["calls"]
        if mine == 1:
            entered.set()
            assert gate.wait(10)
            raise RuntimeError("lần đầu hỏng")
        return {"build": mine}

    monkeypatch.setattr(ti, "build_dashboard", flaky)
    outcomes = []

    def work():
        try:
            outcomes.append(cached(300))
        except RuntimeError as exc:
            outcomes.append(exc)

    first = threading.Thread(target=work)
    first.start()
    assert entered.wait(10)
    second = threading.Thread(target=work)
    second.start()
    time.sleep(0.2)
    gate.set()
    first.join(10)
    second.join(10)
    kinds = sorted(type(o).__name__ for o in outcomes)
    assert kinds == ["RuntimeError", "dict"], "luồng đầu nhận lỗi, luồng chờ tự dựng bản của mình"
    assert state["calls"] == 2


# ── Route ─────────────────────────────────────────────────────────────────────

def test_the_route_reuses_a_snapshot_only_when_the_request_asks_for_it(client, builder, clock):
    for _ in range(2):
        assert client.post("/api/todays-intelligence", json={"range": "today"}).status_code == 200
    assert len(builder.calls) == 2, "không có max_age thì mỗi lần là một lần dựng, như trước"
    builder.calls.clear()
    bodies = [client.post("/api/todays-intelligence", json={"range": "today", "max_age": 300}).json() for _ in range(3)]
    assert len(builder.calls) == 1 and bodies[0] == bodies[1] == bodies[2]
    clock.t += 1
    assert client.post("/api/todays-intelligence", json={"range": "today", "max_age": 0}).status_code == 200
    assert len(builder.calls) == 2


def test_the_route_passes_limit_filters_and_keys_through_to_the_cache_key(client, builder, clock):
    client.post("/api/todays-intelligence", json={"range": "7d", "limit": 999, "country": "VN", "vt_key": " k1 ", "max_age": 300})
    call = builder.calls[0]
    assert call["limit"] == 40 and call["filters"]["range"] == "7d" and call["filters"]["country"] == "VN" and call["keys"]["vt_key"] == "k1"
    client.post("/api/todays-intelligence", json={"range": "7d", "limit": 999, "country": "VN", "vt_key": "k1", "max_age": 300})
    assert len(builder.calls) == 1, "khoảng trắng quanh khóa không tạo ra mục khác"
    client.post("/api/todays-intelligence", json={"range": "7d", "limit": 999, "country": "VN", "vt_key": "k2", "max_age": 300})
    assert len(builder.calls) == 2


@pytest.mark.parametrize("bad", [-1, "abc", [], {}, 1.5])
def test_the_route_rejects_a_malformed_max_age(client, builder, bad):
    response = client.post("/api/todays-intelligence", json={"max_age": bad})
    assert response.status_code == 422 and builder.calls == []


def test_the_route_accepts_null_max_age_as_the_old_behaviour(client, builder, clock):
    for _ in range(2):
        assert client.post("/api/todays-intelligence", json={"max_age": None}).status_code == 200
    assert len(builder.calls) == 2


def test_a_failing_build_is_a_500_and_the_next_request_tries_again(client, builder, clock):
    builder.error_on = {1}
    first = client.post("/api/todays-intelligence", json={"max_age": 300})
    assert first.status_code == 500 and "Today's Intelligence failed" in first.json()["detail"]
    second = client.post("/api/todays-intelligence", json={"max_age": 300})
    assert second.status_code == 200 and len(builder.calls) == 2


def test_the_ai_brief_routes_still_accept_the_request_model_with_max_age(client):
    """TodaysIntelRequest dùng chung với ai-brief/ai-report: trường mới được nhận mà không làm vỡ chúng (chỉ kiểm lược đồ, không gọi AI)."""
    import main
    model = main.TodaysIntelRequest(max_age=300, range="today")
    assert model.max_age == 300 and main.TodaysIntelRequest().max_age is None
