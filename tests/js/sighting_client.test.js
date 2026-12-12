'use strict';
// sighting.js là phần bổ sung cho kết quả tra cứu: nó không bao giờ được làm hỏng trang, gộp các lời gọi cùng nhịp thành một
// request, chỉ nhận dữ liệu máy chủ ở dạng đã biết và không chạm tới điểm verdict. Phần giao diện chạy trên Chromium thật
// ở sighting_ui.test.js; đây là hàm thuần, lớp mạng và việc nối dây tĩnh vào trang.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.join(__dirname, '..', '..');
const read = (...parts) => fs.readFileSync(path.join(ROOT, ...parts), 'utf8');
const SIGHTING_JS = read('frontend', 'sighting.js');
const APP_JS = read('frontend', 'app.js');
const INDEX_HTML = read('frontend', 'index.html');

// Dữ liệu đi qua ranh giới vm có prototype khác nên chuẩn hóa về JSON thuần trước khi so sánh.
const plain = (value) => JSON.parse(JSON.stringify(value));

function load({ protocol = 'http:', origin = 'http://metis.test' } = {}) {
    const win = { location: { protocol, origin } };
    const state = { handler: null, requests: [] };
    const fetchImpl = async (url, init) => {
        const body = JSON.parse(init.body);
        state.requests.push({ url, init, body });
        const reply = await state.handler(body.values, state.requests.length);
        if (reply instanceof Error) throw reply;
        return {
            ok: reply.ok !== false,
            status: reply.status || 200,
            json: async () => {
                if (reply.badJson) throw new SyntaxError('Unexpected token <');
                return reply.body;
            },
        };
    };
    const sandbox = {
        window: win, fetch: fetchImpl, console: { debug() {} }, setTimeout, clearTimeout,
        Promise, Map, WeakMap, Set, Object, Array, String, Number, JSON, Math, Date, Symbol,
    };
    vm.createContext(sandbox);
    vm.runInContext(SIGHTING_JS, sandbox);
    return { S: win.MetisSighting, win, state };
}

const row = (id, extra = {}) => Object.assign({ id, username: 'alice', note: '', seen_at: '2027-01-15T08:00:00Z', mine: false }, extra);
const seen = (value, count, extra = {}) => Object.assign({
    value, type: 'ip', count,
    first_seen: count ? '2027-01-14T08:00:00Z' : null, last_seen: count ? '2027-01-15T08:00:00Z' : null,
    recent: count ? [row(1)] : [],
}, extra);
const answer = (values, perValue = {}) => ({
    body: { summaries: Object.fromEntries(values.map((v) => [v, Object.prototype.hasOwnProperty.call(perValue, v) ? perValue[v] : seen(v, 0)])) },
});
const settle = () => new Promise((resolve) => setTimeout(resolve, 15));

// ── Thời gian ─────────────────────────────────────────────────────────────────

const NOW = Date.parse('2027-01-15T12:00:00Z');
const ago = (ms) => new Date(NOW - ms).toISOString();
const SEC = 1000;
const MIN = 60 * SEC;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;

test('formatAgo: các mốc phút, giờ, ngày và ngày tuyệt đối', () => {
    const { S } = load();
    const cases = [
        [0, 'vừa xong'], [59 * SEC, 'vừa xong'], [60 * SEC, '1 phút trước'], [59 * MIN + 59 * SEC, '59 phút trước'],
        [60 * MIN, '1 giờ trước'], [23 * HOUR + 59 * MIN, '23 giờ trước'], [24 * HOUR, '1 ngày trước'],
        [29 * DAY + 23 * HOUR, '29 ngày trước'],
    ];
    for (const [delta, expected] of cases) assert.strictEqual(S.formatAgo(ago(delta), NOW), expected, `${delta} ms`);
    assert.strictEqual(S.formatAgo(ago(30 * DAY), NOW), '2026-12-16', 'từ 30 ngày thì hiện ngày tuyệt đối (UTC)');
    assert.strictEqual(S.formatAgo(ago(400 * DAY), NOW), '2025-12-11');
});

test('formatAgo: đồng hồ lệch nhẹ vẫn là "vừa xong", lệch quá xa thì hiện ngày; đầu vào lạ cho chuỗi rỗng', () => {
    const { S } = load();
    assert.strictEqual(S.formatAgo(ago(-4 * MIN), NOW), 'vừa xong');
    assert.strictEqual(S.formatAgo(ago(-6 * MIN), NOW), '2027-01-15');
    for (const bad of ['', 'không phải ngày', null, undefined, 123, {}, [], NaN]) assert.strictEqual(S.formatAgo(bad, NOW), '', String(bad));
});

test('formatAgo: không truyền đồng hồ (hoặc đồng hồ không phải số) thì dùng giờ hiện tại', () => {
    const { S } = load();
    const stamp = (ms) => new Date(Date.now() - ms).toISOString();
    assert.strictEqual(S.formatAgo(stamp(0)), 'vừa xong');
    assert.strictEqual(S.formatAgo(stamp(2 * HOUR + 30 * SEC)), '2 giờ trước');
    for (const notAClock of [NaN, undefined, null, 'x', Infinity]) {
        assert.strictEqual(S.formatAgo(stamp(3 * DAY + HOUR), notAClock), '3 ngày trước', String(notAClock));
    }
});

test('describe: chưa ghi nhận, một lần và nhiều lần', () => {
    const { S } = load();
    assert.strictEqual(S.describe(seen('1.2.3.4', 0), NOW), 'Chưa ghi nhận thấy trong mạng của bạn.');
    assert.strictEqual(S.describe(seen('1.2.3.4', 1, { last_seen: ago(2 * HOUR) }), NOW), 'Đã thấy trong mạng 1 lần · 2 giờ trước');
    assert.strictEqual(
        S.describe(seen('1.2.3.4', 5, { first_seen: ago(3 * DAY), last_seen: ago(10 * MIN) }), NOW),
        'Đã thấy trong mạng 5 lần · lần đầu 3 ngày trước · gần nhất 10 phút trước');
});

test('describe: thiếu mốc thời gian thì bỏ phần đó chứ không in "undefined"', () => {
    const { S } = load();
    assert.strictEqual(S.describe(seen('1.2.3.4', 4, { first_seen: null, last_seen: null }), NOW), 'Đã thấy trong mạng 4 lần');
    assert.strictEqual(S.describe(seen('1.2.3.4', 1, { last_seen: null }), NOW), 'Đã thấy trong mạng 1 lần');
    for (const bad of [null, undefined, {}, { count: 'x' }, { count: 1.5 }, { count: -2 }]) {
        assert.strictEqual(S.describe(bad, NOW), 'Chưa ghi nhận thấy trong mạng của bạn.', JSON.stringify(bad));
    }
});

// ── Chấp nhận dữ liệu máy chủ ─────────────────────────────────────────────────

test('clean: giữ đúng các trường đã biết và bỏ dòng hỏng', () => {
    const { S } = load();
    const out = plain(S.clean({
        value: '1.2.3.4', type: 'ip', count: 2, first_seen: 'a', last_seen: 'b', extra: 'bỏ', user_id: 'lộ',
        recent: [row(2, { mine: true, note: 'x', extra: 1 }), { id: 'x' }, null, 5, row(3), { username: 'thiếu id' }],
    }));
    assert.deepStrictEqual(out, {
        value: '1.2.3.4', type: 'ip', count: 2, first_seen: 'a', last_seen: 'b',
        recent: [row(2, { mine: true, note: 'x' }), row(3)],
    });
});

test('clean: tên người, ghi chú và thời điểm không phải chuỗi thì thành chuỗi rỗng, kiểu lạ không lọt xuống giao diện', () => {
    const { S } = load();
    const dirty = [
        { id: 7, username: 5, note: { x: 1 }, seen_at: 123456, mine: true },
        { id: 8, username: null, note: ['a'], seen_at: {}, mine: false },
        { id: 9, username: true, note: 0, seen_at: [], mine: false },
    ];
    const out = plain(S.clean({ value: 'v', count: 3, recent: dirty })).recent;
    assert.deepStrictEqual(out, [
        { id: 7, username: '', note: '', seen_at: '', mine: true },
        { id: 8, username: '', note: '', seen_at: '', mine: false },
        { id: 9, username: '', note: '', seen_at: '', mine: false },
    ]);
});

test('clean: mine chỉ nhận đúng true, không đoán từ giá trị "gần giống"', () => {
    const { S } = load();
    const rows = (mine) => plain(S.clean({ value: 'v', count: 1, recent: [row(1, { mine })] })).recent;
    assert.strictEqual(rows(true)[0].mine, true);
    for (const notTrue of [false, 'true', 1, 'yes', {}, null, undefined]) assert.strictEqual(rows(notTrue)[0].mine, false, String(notTrue));
});

test('clean: từ chối mọi thứ không đúng dạng', () => {
    const { S } = load();
    for (const bad of [null, undefined, 'x', 5, [], {}, { value: '' , count: 1 }, { value: 'v' }, { value: 'v', count: -1 },
        { value: 'v', count: 1.5 }, { value: 'v', count: '3' }, { value: 5, count: 1 }]) {
        assert.strictEqual(S.clean(bad), null, JSON.stringify(bad));
    }
    const lenient = plain(S.clean({ value: 'v', count: 0, recent: 'không phải mảng', first_seen: 7, last_seen: {} }));
    assert.deepStrictEqual(lenient, { value: 'v', type: '', count: 0, first_seen: null, last_seen: null, recent: [] });
});

// ── Mạng ──────────────────────────────────────────────────────────────────────

test('lookup: các lời gọi cùng nhịp gộp thành một POST cùng origin, giá trị trùng chỉ gửi một lần', async () => {
    const { S, state } = load();
    state.handler = (values) => answer(values, { '1.2.3.4': seen('1.2.3.4', 2) });
    const [a, b, c, d] = await Promise.all([S.lookup('1.2.3.4'), S.lookup('evil.example'), S.lookup('1.2.3.4'), S.lookup('5.6.7.8')]);
    assert.strictEqual(state.requests.length, 1);
    const [request] = state.requests;
    assert.strictEqual(request.url, 'http://metis.test/api/ioc/sightings/summary');
    assert.strictEqual(request.init.method, 'POST');
    assert.deepStrictEqual(plain(request.init.headers), { 'Content-Type': 'application/json' });
    assert.deepStrictEqual(plain(request.body), { values: ['1.2.3.4', 'evil.example', '5.6.7.8'] });
    assert.strictEqual(a.count, 2);
    assert.strictEqual(c.count, 2, 'hai người hỏi cùng giá trị đều nhận câu trả lời');
    assert.strictEqual(b.count, 0);
    assert.strictEqual(d.count, 0);
});

test('lookup: tối đa 200 giá trị mỗi request, phần còn lại đi request kế tiếp', async () => {
    const { S, state } = load();
    state.handler = (values) => answer(values);
    const values = Array.from({ length: 450 }, (_, n) => `10.0.${Math.floor(n / 250)}.${n % 250}`);
    const results = await Promise.all(values.map((v) => S.lookup(v)));
    assert.deepStrictEqual(state.requests.map((r) => r.body.values.length), [200, 200, 50]);
    assert.ok(results.every((r, n) => r && r.value === values[n]));
});

test('lookup: không nhớ lại, mỗi lần hỏi là một request mới (số lần ghi nhận đổi liên tục)', async () => {
    const { S, state } = load();
    let count = 0;
    state.handler = (values) => answer(values, { '1.2.3.4': seen('1.2.3.4', ++count) });
    assert.strictEqual((await S.lookup('1.2.3.4')).count, 1);
    await settle();
    assert.strictEqual((await S.lookup('1.2.3.4')).count, 2);
    assert.strictEqual(state.requests.length, 2);
});

test('lookup: lỗi mạng, HTTP lỗi, JSON hỏng hay dạng lạ đều thành null và không bao giờ reject', async () => {
    const replies = [
        new Error('mất mạng'),
        { ok: false, status: 401, body: { detail: 'Chưa xác thực' } },
        { ok: false, status: 500, body: {} },
        { badJson: true },
        { body: null },
        { body: {} },
        { body: { summaries: null } },
        { body: { summaries: 'x' } },
        { body: { summaries: { '1.2.3.4': 'hỏng' } } },
        { body: { summaries: { '1.2.3.4': { value: 'v', count: 'x' } } } },
        { body: { summaries: { khac: seen('khac', 1) } } },
        // HTTP lỗi thì không được dùng dữ liệu nằm trong thân, dù thân trông hợp lệ
        { ok: false, status: 500, body: { summaries: { '1.2.3.4': seen('1.2.3.4', 3) } } },
        { ok: false, status: 403, body: { summaries: { '1.2.3.4': seen('1.2.3.4', 3) } } },
    ];
    for (const reply of replies) {
        const { S, state } = load();
        state.handler = () => reply;
        assert.strictEqual(await S.lookup('1.2.3.4'), null, JSON.stringify(reply));
    }
});

test('lookup: một giá trị hỏng không kéo theo các giá trị khác trong cùng lô', async () => {
    const { S, state } = load();
    state.handler = () => ({ body: { summaries: { '1.2.3.4': seen('1.2.3.4', 3), '5.6.7.8': 'hỏng' } } });
    const [good, bad] = await Promise.all([S.lookup('1.2.3.4'), S.lookup('5.6.7.8')]);
    assert.strictEqual(good.count, 3);
    assert.strictEqual(bad, null);
});

test('hằng số phía trình duyệt khớp giới hạn của backend (gộp tối đa bao nhiêu giá trị, ghi chú dài bao nhiêu)', () => {
    const py = read('backend', 'ioc_store.py');
    const pyConst = (name) => Number(py.match(new RegExp(`^${name}\\s*=\\s*(\\d+)`, 'm'))[1]);
    const jsConst = (name) => Number(SIGHTING_JS.match(new RegExp(`const ${name}\\s*=\\s*(\\d+)`))[1]);
    assert.strictEqual(jsConst('MAX_BATCH'), pyConst('MAX_VALUES_PER_SUMMARY'), 'gộp nhiều hơn backend cho phép sẽ bị từ chối 400');
    assert.strictEqual(jsConst('MAX_NOTE'), pyConst('MAX_NOTE_LENGTH'), 'ô ghi chú cho gõ dài hơn backend nhận');
    const main = read('backend', 'main.py');
    assert.ok(main.includes('ioc_store_mod.MAX_VALUES_PER_SUMMARY'), 'route summary phải dùng đúng hằng số đó');
});

test('chạy từ file:// thì gọi backend cục bộ', async () => {
    const { S, state } = load({ protocol: 'file:', origin: 'null' });
    state.handler = (values) => answer(values);
    await S.lookup('1.2.3.4');
    assert.strictEqual(state.requests[0].url, 'http://127.0.0.1:9999/api/ioc/sightings/summary');
});

// ── Điều kiện gọi attach ──────────────────────────────────────────────────────

test('attach: chỉ IP, domain, URL và hash; giá trị rỗng hoặc wrapper thiếu thì bỏ qua mà không gọi mạng', async () => {
    const { S, state } = load();
    state.handler = (values) => answer(values);
    for (const [wrapper, value, type] of [
        [{}, '1.2.3.4', 'keyword'], [{}, 'x', 'infra'], [{}, 'x@example.com', 'email'], [{}, '1.2.3.4', ''], [{}, '1.2.3.4', undefined],
        [{}, '', 'ip'], [{}, '   ', 'ip'], [{}, null, 'ip'], [{}, 8, 'ip'], [null, '1.2.3.4', 'ip'], [undefined, '1.2.3.4', 'ip'],
    ]) {
        assert.strictEqual(await S.attach(wrapper, 0, value, type), null);
    }
    assert.strictEqual(state.requests.length, 0);
});

// ── Nối dây tĩnh ──────────────────────────────────────────────────────────────

test('index.html nạp sighting.js sau verdict.js và warninglist.js, trước app.js', () => {
    const at = (name) => INDEX_HTML.indexOf(`<script src="${name}"></script>`);
    for (const name of ['verdict.js', 'warninglist.js', 'sighting.js', 'app.js']) assert.ok(at(name) > 0, `${name} chưa được nạp`);
    assert.ok(at('sighting.js') > at('warninglist.js'));
    assert.ok(at('sighting.js') < at('app.js'));
    assert.strictEqual(INDEX_HTML.split('src="sighting.js"').length, 2, 'chỉ nạp một lần');
});

test('app.js hỏi sighting ở cả hai chỗ đã hỏi warninglist: kết quả từng nguồn và lúc bắt đầu tra cứu', () => {
    assert.ok(/window\.MetisWarninglist\?\.attach\(wrapper, index, data\?\.indicator, data\?\.type\);\s*window\.MetisSighting\?\.attach\(wrapper, index, data\?\.indicator, data\?\.type\);/.test(APP_JS),
        'renderResults');
    assert.ok(/const warninglistReady = window\.MetisWarninglist\?\.attach\(wrapper, i, requestIndicator, actualType\);\s*window\.MetisSighting\?\.attach\(wrapper, i, requestIndicator, actualType\);/.test(APP_JS),
        'performSearch');
    assert.strictEqual(APP_JS.split('MetisSighting?.attach(').length, 3, 'đúng hai chỗ gọi');
});

test('thanh tab nguồn được chèn dưới thanh phân tích AI, thanh sighting hay banner verdict (cái nào có thì lấy theo thứ tự đó)', () => {
    const start = APP_JS.indexOf('const rebuildResultSubNav = (index, wrapper) => {');
    assert.ok(start > 0);
    const body = APP_JS.slice(start, start + 2500);
    const lead = body.search(/const lead = wrapper\.querySelector\(':scope > \.triage-bar'\) \|\| wrapper\.querySelector\(':scope > \.sighting-bar'\) \|\| wrapper\.querySelector\(':scope > \.verdict-banner'\) \|\| header;/);
    const insert = body.search(/if \(lead\?\.nextSibling\) wrapper\.insertBefore\(inlineTabs, lead\.nextSibling\);/);
    assert.ok(lead > 0 && insert > lead, 'cách chọn mốc chèn thanh tab');
    assert.ok(!/header\?\.nextSibling/.test(body), 'không còn chèn thẳng sau tiêu đề');
});

test('sighting.js không dùng HTML thô, không đụng tới verdict và chỉ nói chuyện với đúng API của nó', () => {
    for (const forbidden of ['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval(', 'new Function', 'srcdoc']) {
        assert.ok(!SIGHTING_JS.includes(forbidden), `không được dùng ${forbidden}`);
    }
    assert.ok(!/MetisVerdict/.test(SIGHTING_JS), 'sighting không đổi điểm hay nhãn verdict');
    const endpoints = SIGHTING_JS.match(/\/api\/[\w/]*(?:\$\{[^}]*\})?/g).map((s) => s.replace(/\$\{[^}]*\}/g, '{}'));
    assert.deepStrictEqual([...new Set(endpoints)].sort(), ['/api/ioc/sightings', '/api/ioc/sightings/summary', '/api/ioc/sightings/{}']);
});

test('styles.css có kiểu cho thanh và vẫn ẩn được khối đã đặt display', () => {
    const css = read('frontend', 'styles.css');
    for (const selector of ['.sighting-bar {', '.sighting-bar[data-state="none"]', '.sighting-btn {', '.sighting-form {', '.sighting-input {', '.sighting-row {']) {
        assert.ok(css.includes(selector), selector);
    }
    assert.ok(/\.sighting-bar \[hidden\]\s*\{\s*display:\s*none !important;/.test(css), 'thuộc tính hidden phải thắng display của form/details');
});
