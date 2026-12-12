'use strict';
// warninglist.js là phần bổ sung cho banner verdict: nó không bao giờ được làm hỏng trang kết quả, gộp các lời gọi
// cùng nhịp thành một request, và chỉ nhớ kết quả khi backend đã nạp đủ danh sách.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.join(__dirname, '..', '..');
const read = (...parts) => fs.readFileSync(path.join(ROOT, ...parts), 'utf8');
const WL_JS = read('frontend', 'warninglist.js');

// Dữ liệu đi qua ranh giới vm có prototype khác nên chuẩn hóa về JSON thuần trước khi so sánh.
const plain = (value) => JSON.parse(JSON.stringify(value));

function load({ protocol = 'http:', origin = 'http://metis.test' } = {}) {
    const verdictCalls = [];
    const win = { location: { protocol, origin } };
    win.MetisVerdict = {
        setContext: (wrapper, context) => verdictCalls.push(['setContext', wrapper, plain(context)]),
        update: (wrapper, index) => verdictCalls.push(['update', wrapper, index]),
    };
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
        Promise, Map, WeakMap, Object, Array, String, Number, JSON, Math,
    };
    vm.createContext(sandbox);
    vm.runInContext(WL_JS, sandbox);
    return { W: win.MetisWarninglist, win, verdictCalls, state };
}

const none = { type: 'ip', matches: [], suppressed: [] };
const answer = (values, perValue = {}, extra = {}) => ({
    body: Object.assign({
        results: Object.fromEntries(values.map((v) => [v, Object.prototype.hasOwnProperty.call(perValue, v) ? perValue[v] : none])),
        loaded: 53,
        total: 53,
    }, extra),
});
const match = (list, kind, label, text = `${label}: mô tả`) => ({ list, kind, label, text, source: list.startsWith('builtin:') ? 'builtin' : 'misp' });
const wrapperOf = () => ({});
// Node chạy hết microtask giữa hai timer, nên đợi một nhịp timer trước khi đếm request để thấy cả các lần flush muộn.
const settle = () => new Promise((resolve) => setTimeout(resolve, 15));
const contextsOf = (calls) => calls.filter((c) => c[0] === 'setContext');

// ── Điều kiện gọi ─────────────────────────────────────────────────────────────

test('chỉ IP, domain, URL và hash được hỏi; giá trị rỗng hoặc wrapper thiếu thì bỏ qua mà không gọi mạng', async () => {
    const { W, state, verdictCalls } = load();
    state.handler = (values) => answer(values);
    for (const [wrapper, value, type] of [
        [wrapperOf(), '8.8.8.8', 'keyword'], [wrapperOf(), 'x', 'infra'], [wrapperOf(), 'x', 'ransomware'], [wrapperOf(), '8.8.8.8', ''],
        [wrapperOf(), '8.8.8.8', undefined], [wrapperOf(), '', 'ip'], [wrapperOf(), '   ', 'ip'], [wrapperOf(), null, 'ip'],
        [wrapperOf(), 8, 'ip'], [null, '8.8.8.8', 'ip'], [undefined, '8.8.8.8', 'ip'],
    ]) {
        assert.strictEqual(await W.attach(wrapper, 0, value, type), null);
    }
    assert.strictEqual(state.requests.length, 0);
    assert.strictEqual(verdictCalls.length, 0);
});

test('gửi đúng một POST tới API cùng origin với giá trị đã cắt khoảng trắng, rồi đưa ngữ cảnh cho banner', async () => {
    const { W, state, verdictCalls } = load();
    state.handler = (values) => answer(values, { '8.8.8.8': { type: 'ip', matches: [match('builtin:public-dns', 'benign', 'DNS công cộng nổi tiếng', 'Google Public DNS.')], suppressed: [] } });
    const wrapper = wrapperOf();
    const context = await W.attach(wrapper, 3, '  8.8.8.8  ', 'IP');
    assert.strictEqual(state.requests.length, 1);
    const [request] = state.requests;
    assert.strictEqual(request.url, 'http://metis.test/api/warninglist/check');
    assert.strictEqual(request.init.method, 'POST');
    assert.deepStrictEqual(plain(request.init.headers), { 'Content-Type': 'application/json' });
    assert.deepStrictEqual(plain(request.body), { values: ['8.8.8.8'] });
    assert.deepStrictEqual(verdictCalls.map((c) => c[0]), ['setContext', 'update'], 'setContext rồi mới update');
    assert.strictEqual(verdictCalls[0][1], wrapper);
    assert.strictEqual(verdictCalls[1][2], 3, 'update nhận đúng chỉ số khối kết quả');
    assert.deepStrictEqual(verdictCalls[0][2], {
        type: 'ip',
        benign: [{ id: 'warninglist:builtin:public-dns', label: 'Warninglist · DNS công cộng nổi tiếng', text: 'Google Public DNS.' }],
        info: [],
        suppressed: [],
    });
    assert.strictEqual(context.benign.length, 1);
});

test('mở bằng file:// thì dùng cổng mặc định của Metis', async () => {
    const { W, state } = load({ protocol: 'file:', origin: 'null' });
    state.handler = (values) => answer(values);
    await W.attach(wrapperOf(), 0, '1.1.1.1', 'ip');
    assert.strictEqual(state.requests[0].url, 'http://127.0.0.1:9999/api/warninglist/check');
});

// ── Ánh xạ kết quả ────────────────────────────────────────────────────────────

test('benign thành tín hiệu có tiền tố "Warninglist ·", info giữ nguyên nhãn, loại lạ bị bỏ, suppressed có nhãn dễ đọc', async () => {
    const { W, state, verdictCalls } = load();
    state.handler = (values) => answer(values, {
        'github.io': {
            type: 'domain',
            matches: [
                match('lots-project', 'info', 'Nền tảng hay bị lạm dụng', 'Hay bị lạm dụng.'),
                match('x-future', 'something-new', 'Loại chưa biết'),
                { list: 'no-label', kind: 'info', text: 'thiếu nhãn' },
                null,
                'chuỗi',
                match('tranco10k', 'benign', 'Tranco top 10k'),
            ],
            suppressed: ['tranco10k', 'ten-la'],
        },
    });
    await W.attach(wrapperOf(), 0, 'github.io', 'domain');
    assert.deepStrictEqual(verdictCalls[0][2], {
        type: 'domain',
        benign: [{ id: 'warninglist:tranco10k', label: 'Warninglist · Tranco top 10k', text: 'Tranco top 10k: mô tả' }],
        info: [{ id: 'warninglist:lots-project', label: 'Nền tảng hay bị lạm dụng', text: 'Hay bị lạm dụng.' }],
        suppressed: [{ id: 'warninglist:tranco10k', label: 'Tranco top 10k' }, { id: 'warninglist:ten-la', label: 'ten-la' }],
    });
});

test('trả về dạng khác (thiếu matches, matches không phải mảng) vẫn cho ngữ cảnh rỗng thay vì ném lỗi', async () => {
    const { W, state, verdictCalls } = load();
    state.handler = (values) => answer(values, { a: { type: 'ip' }, b: { type: 'ip', matches: 'x', suppressed: 5 } });
    await W.attach(wrapperOf(), 0, 'a', 'ip');
    await W.attach(wrapperOf(), 0, 'b', 'ip');
    for (const call of contextsOf(verdictCalls)) assert.deepStrictEqual(call[2], { type: 'ip', benign: [], info: [], suppressed: [] });
});

test('toContext là hàm thuần dùng được riêng', () => {
    const { W } = load();
    assert.deepStrictEqual(plain(W.toContext({ matches: [match('vpn-ipv4', 'info', 'VPN', 'dải VPN')] })), {
        benign: [], info: [{ id: 'warninglist:vpn-ipv4', label: 'VPN', text: 'dải VPN' }], suppressed: [],
    });
});

// ── Gộp request, cache, trùng lặp ─────────────────────────────────────────────

test('các lời gọi cùng nhịp được gộp thành một request và giá trị trùng chỉ gửi một lần', async () => {
    const { W, state, verdictCalls } = load();
    state.handler = (values) => answer(values);
    const wrappers = [wrapperOf(), wrapperOf(), wrapperOf(), wrapperOf()];
    await Promise.all([
        W.attach(wrappers[0], 0, '1.1.1.1', 'ip'),
        W.attach(wrappers[1], 1, 'evil.test', 'domain'),
        W.attach(wrappers[2], 2, '1.1.1.1', 'ip'), // trùng giá trị với wrapper đầu, khác wrapper
        W.attach(wrappers[3], 3, 'https://evil.test/a', 'url'),
    ]);
    await settle();
    assert.strictEqual(state.requests.length, 1, 'một request duy nhất, không có request rỗng nào theo sau');
    assert.deepStrictEqual(plain(state.requests[0].body.values), ['1.1.1.1', 'evil.test', 'https://evil.test/a']);
    assert.strictEqual(contextsOf(verdictCalls).length, 4, 'mỗi wrapper đều nhận ngữ cảnh');
});

test('quá 200 giá trị thì tách thành nhiều request, mỗi request tối đa 200', async () => {
    const { W, state } = load();
    state.handler = (values) => answer(values);
    const values = Array.from({ length: 201 }, (_, i) => `10.0.${Math.floor(i / 250)}.${i % 250}`);
    await Promise.all(values.map((v, i) => W.attach(wrapperOf(), i, v, 'ip')));
    await settle();
    assert.deepStrictEqual(state.requests.map((r) => r.body.values.length), [200, 1]);
    assert.strictEqual(new Set(state.requests.flatMap((r) => r.body.values)).size, 201);
});

test('cùng wrapper và cùng giá trị chỉ hỏi và cập nhật một lần (renderResults chạy một lần cho mỗi nguồn)', async () => {
    const { W, state, verdictCalls } = load();
    state.handler = (values) => answer(values);
    const wrapper = wrapperOf();
    await W.attach(wrapper, 0, '1.1.1.1', 'ip');
    for (let i = 0; i < 5; i += 1) assert.strictEqual(await W.attach(wrapper, 0, '1.1.1.1', 'ip'), null);
    assert.strictEqual(state.requests.length, 1);
    assert.strictEqual(contextsOf(verdictCalls).length, 1);
});

test('kết quả đầy đủ được nhớ trong trang; kết quả khi backend chưa nạp đủ danh sách thì không', async () => {
    const full = load();
    full.state.handler = (values) => answer(values);
    await full.W.attach(wrapperOf(), 0, '1.1.1.1', 'ip');
    await full.W.attach(wrapperOf(), 0, '1.1.1.1', 'ip');
    assert.strictEqual(full.state.requests.length, 1, 'đủ danh sách: dùng lại');

    const partial = load();
    partial.state.handler = (values) => answer(values, {}, { loaded: 10, total: 53 });
    const first = wrapperOf();
    await partial.W.attach(first, 0, '1.1.1.1', 'ip');
    assert.strictEqual(contextsOf(partial.verdictCalls).length, 1, 'vẫn dùng kết quả hiện có');
    await partial.W.attach(wrapperOf(), 0, '1.1.1.1', 'ip');
    assert.strictEqual(partial.state.requests.length, 2, 'đang tải dở: hỏi lại lần sau');
});

test('bộ nhớ đệm có trần và bỏ giá trị cũ nhất', async () => {
    const { W, state } = load();
    state.handler = (values) => answer(values);
    for (let i = 0; i < 501; i += 1) await W.attach(wrapperOf(), 0, `10.1.${Math.floor(i / 250)}.${i % 250}`, 'ip');
    assert.strictEqual(state.requests.length, 501);
    await W.attach(wrapperOf(), 0, '10.1.0.0', 'ip'); // mục cũ nhất đã bị loại
    assert.strictEqual(state.requests.length, 502);
    await W.attach(wrapperOf(), 0, '10.1.2.0', 'ip'); // mục mới nhất còn trong bộ nhớ
    assert.strictEqual(state.requests.length, 502);
});

// ── Lỗi không được lan ra ngoài ───────────────────────────────────────────────

test('mọi kiểu lỗi đều bị nuốt: mạng, HTTP 401/403/404/500, JSON hỏng, thiếu results, giá trị không có trong results', async () => {
    const { W, state, verdictCalls } = load();
    const cases = [
        () => new TypeError('Failed to fetch'),
        () => ({ ok: false, status: 401, body: { detail: 'Chưa xác thực' } }),
        () => ({ ok: false, status: 403, body: {} }),
        () => ({ ok: false, status: 404, body: {} }),
        () => ({ ok: false, status: 500, body: {} }),
        () => ({ ok: false, status: 502, body: { results: { '1.1.1.1': { type: 'ip', matches: [match('tor-exit-nodes', 'info', 'Tor exit node')], suppressed: [] } }, loaded: 53, total: 53 } }),
        () => ({ badJson: true }),
        () => ({ body: null }),
        () => ({ body: {} }),
        () => ({ body: { results: null, loaded: 1, total: 1 } }),
        () => ({ body: { results: {}, loaded: 1, total: 1 } }),
        () => ({ body: { results: { khac: none }, loaded: 1, total: 1 } }),
        () => ({ body: { results: { '1.1.1.1': 'không phải object' }, loaded: 1, total: 1 } }),
    ];
    for (const make of cases) {
        state.handler = () => make();
        assert.strictEqual(await W.attach(wrapperOf(), 0, '1.1.1.1', 'ip'), null);
    }
    assert.strictEqual(verdictCalls.length, 0, 'banner không bị chạm tới');
    state.handler = (values) => answer(values);
    assert.ok(await W.attach(wrapperOf(), 0, '1.1.1.1', 'ip'), 'lần sau hỏi lại được: lỗi không bị nhớ');
    assert.strictEqual(state.requests.length, cases.length + 1);
});

test('lỗi của chính banner (setContext ném) cũng không làm attach reject', async () => {
    const { W, win, state } = load();
    state.handler = (values) => answer(values);
    win.MetisVerdict.setContext = () => { throw new Error('banner hỏng'); };
    assert.strictEqual(await W.attach(wrapperOf(), 0, '1.1.1.1', 'ip'), null);
});

test('thiếu MetisVerdict (verdict.js chưa nạp) thì im lặng bỏ qua', async () => {
    const { W, win, state } = load();
    state.handler = (values) => answer(values);
    delete win.MetisVerdict;
    assert.strictEqual(await W.attach(wrapperOf(), 0, '1.1.1.1', 'ip'), null);
    win.MetisVerdict = {};
    assert.strictEqual(await W.attach(wrapperOf(), 1, '1.1.1.2', 'ip'), null, 'không có setContext');
});

test('wrapper được dùng lại cho IOC khác thì câu trả lời cũ bị bỏ, không ghi đè ngữ cảnh mới', async () => {
    const { W, state, verdictCalls } = load();
    const releases = {};
    state.handler = (values) => new Promise((resolve) => {
        releases[values[0]] = () => resolve(answer(values, { [values[0]]: { type: 'ip', matches: [match(`l-${values[0]}`, 'info', `Nhãn ${values[0]}`)], suppressed: [] } }));
    });
    const wrapper = wrapperOf();
    const first = W.attach(wrapper, 0, '1.1.1.1', 'ip');
    await new Promise((r) => setTimeout(r, 5)); // request đầu đã đi
    const second = W.attach(wrapper, 0, '2.2.2.2', 'ip');
    await new Promise((r) => setTimeout(r, 5));
    releases['2.2.2.2']();
    await second;
    releases['1.1.1.1'](); // trả lời cũ về muộn
    assert.strictEqual(await first, null);
    const contexts = contextsOf(verdictCalls);
    assert.strictEqual(contexts.length, 1);
    assert.strictEqual(contexts[0][2].info[0].label, 'Nhãn 2.2.2.2');
});

test('giá trị trông giống thuộc tính của Object không bao giờ được đọc từ prototype', async () => {
    const { W, state, verdictCalls } = load();
    state.handler = () => ({ body: { results: {}, loaded: 1, total: 1 } });
    for (const value of ['constructor', '__proto__', 'hasOwnProperty', 'toString', 'valueOf']) {
        assert.strictEqual(await W.attach(wrapperOf(), 0, value, 'domain'), null, value);
    }
    assert.strictEqual(verdictCalls.length, 0);
    state.handler = (values) => answer(values); // khi backend có trả lời thật thì vẫn dùng bình thường
    for (const value of ['constructor', '__proto__']) assert.ok(await W.attach(wrapperOf(), 0, value, 'domain'), value);
    assert.strictEqual(contextsOf(verdictCalls).length, 2);
});

// ── Khớp với backend và nối vào giao diện ─────────────────────────────────────

test('các trường mà client đọc có thật trong backend', () => {
    const main = read('backend', 'main.py');
    assert.match(main, /@app\.post\("\/api\/warninglist\/check"\)/);
    for (const key of ['"results": warninglists_mod.check(values)', '"loaded": len(warninglists_mod.ensure_loaded())', '"total": len(warninglists_mod.CATALOG)']) {
        assert.ok(main.includes(key), `main.py thiếu ${key}`);
    }
    const py = read('backend', 'warninglists.py');
    assert.ok(py.includes('{k: match[k] for k in ("list", "kind", "label", "text", "source")}'), 'các trường của một kết quả khớp');
    assert.ok(py.includes('result: Dict[str, Any] = {"type": kind, "matches": [], "suppressed": []}'));
    assert.ok(py.includes('KIND_BENIGN = "benign"') && py.includes('KIND_INFO = "info"'));
    assert.ok(py.includes('MAX_VALUES_PER_CHECK = 200'), 'MAX_BATCH của client phải bằng giới hạn của backend');
    assert.match(WL_JS, /const MAX_BATCH = 200;/);
    // Nhãn dễ đọc của danh sách bị bỏ qua phải đúng với danh mục backend.
    assert.match(py, /catalog\["tranco10k"\] = _spec\(\s*KIND_BENIGN, \{"domain"\}, "exact", "Tranco top 10k"/);
    assert.match(WL_JS, /SUPPRESSED_LABELS = \{ tranco10k: 'Tranco top 10k' \}/);
});

test('app.js gọi attach cho cả luồng tra cứu mới lẫn luồng dựng lại kết quả (lịch sử, nhập JSON)', () => {
    const app = read('frontend', 'app.js');
    assert.match(app, /window\.MetisVerdict\?\.record\(wrapper, data\);\s*window\.MetisWarninglist\?\.attach\(wrapper, index, data\?\.indicator, data\?\.type\);/);
    // Lời hứa được giữ lại để Lịch sử chờ ngữ cảnh warninglist trước khi chụp đánh giá (xem tests/js/history_utils.test.js).
    assert.match(app, /ensureResultNavGroup\(i, \{ indicator: requestIndicator, type: actualType \}, 'loading'\);\s*const warninglistReady = window\.MetisWarninglist\?\.attach\(wrapper, i, requestIndicator, actualType\);/);
    assert.strictEqual(app.split('MetisWarninglist?.attach').length - 1, 2, 'đúng hai điểm gọi');
    const html = read('frontend', 'index.html');
    const at = (name) => html.indexOf(`<script src="${name}"></script>`);
    assert.ok(at('verdict.js') > 0 && at('verdict.js') < at('warninglist.js') && at('warninglist.js') < at('app.js'), 'thứ tự nạp: verdict.js, warninglist.js, app.js');
    const css = read('frontend', 'styles.css');
    for (const selector of ['.verdict-context', '.verdict-context-title', '.verdict-chip']) assert.ok(css.includes(`${selector} {`), `CSS thiếu ${selector}`);
});

test('warninglist.js không dựng HTML từ dữ liệu và không dùng API ngoài phạm vi', () => {
    assert.doesNotMatch(WL_JS, /innerHTML|insertAdjacentHTML|outerHTML|document\.write|eval\(|new Function/);
    assert.doesNotMatch(WL_JS, /localStorage|sessionStorage|XMLHttpRequest|window\.open/);
    assert.ok(!/fetch\(`?\$\{API_BASE\}\/api\/(?!warninglist\/check)/.test(WL_JS), 'chỉ gọi /api/warninglist/check');
});
