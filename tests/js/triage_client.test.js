'use strict';
// ioc-triage.js là phần bổ sung cho kết quả tra cứu: nó chỉ gửi đúng những gì máy chủ đọc, chỉ nhận câu trả lời ở dạng đã biết,
// không bao giờ làm hỏng trang và không chạm tới điểm verdict. Phần giao diện chạy trên Chromium thật ở triage_ui.test.js;
// đây là hàm thuần, hợp đồng với backend/ai_triage.py và verdict.js, và việc nối dây tĩnh vào trang.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.join(__dirname, '..', '..');
const read = (...parts) => fs.readFileSync(path.join(ROOT, ...parts), 'utf8');
const TRIAGE_JS = read('frontend', 'ioc-triage.js');
const VERDICT_JS = read('frontend', 'verdict.js');
const APP_JS = read('frontend', 'app.js');
const INDEX_HTML = read('frontend', 'index.html');
const STYLES = read('frontend', 'styles.css');
const BACKEND_TRIAGE = read('backend', 'ai_triage.py');
const BACKEND_MAIN = read('backend', 'main.py');

// Dữ liệu đi qua ranh giới vm có prototype khác nên chuẩn hóa về JSON thuần trước khi so sánh.
const plain = (value) => JSON.parse(JSON.stringify(value));

function loadModule(source, extra = {}) {
    const win = { location: { protocol: 'http:', origin: 'http://metis.test' } };
    const sandbox = Object.assign({
        window: win, console: { debug() {} }, setTimeout, clearTimeout,
        Promise, Map, WeakMap, Set, Object, Array, String, Number, JSON, Math, Date, Symbol, Boolean, Error,
    }, extra);
    vm.createContext(sandbox);
    vm.runInContext(source, sandbox);
    return win;
}

const T = loadModule(TRIAGE_JS).MetisTriage;
const V = loadModule(VERDICT_JS).MetisVerdict;

const verdict = (extra = {}) => Object.assign({
    type: 'ip', level: 'malicious', label: 'Độc hại', score: 0.97, observed: 2, total: 3, hard: true, conflict: false,
    signals: [
        { id: 'feodotracker', label: 'Feodo Tracker', order: 1, state: 'hit', p: 0.95, hard: true, text: 'Emotet C2 (online)' },
        { id: 'virustotal', label: 'VirusTotal', order: 0, state: 'hit', p: 0.6, hard: false, text: '40/72 engine báo độc hại' },
        { id: 'greynoise', label: 'GreyNoise', order: 3, state: 'nohit', p: 0, hard: false, text: 'Không có bản ghi' },
    ],
    info: [{ id: 'tor', label: 'Tor exit node', text: 'Nút thoát Tor' }],
    suppressed: [{ id: 'warninglist:cdn', label: 'CDN' }],
    summary: 'Feodo Tracker: Emotet C2 (online)', stixVerdict: 'malicious',
}, extra);

// ── Dấu vân tay ───────────────────────────────────────────────────────────────

test('fingerprint: giống nhau khi banner giống nhau, đổi khi bất cứ thứ gì banner hiển thị đổi', () => {
    const base = T.fingerprint(verdict());
    assert.strictEqual(typeof base, 'string');
    assert.strictEqual(T.fingerprint(verdict()), base);
    assert.strictEqual(T.fingerprint(verdict({ label: 'khác', stixVerdict: 'unknown', type: 'domain', order: 9 })), base, 'trường banner không in thì không tính');
    const changed = {
        level: verdict({ level: 'suspicious' }),
        score: verdict({ score: 0.5 }),
        summary: verdict({ summary: 'khác' }),
        observed: verdict({ observed: 3 }),
        total: verdict({ total: 4 }),
        'trạng thái tín hiệu': verdict({ signals: verdict().signals.map((s, i) => (i === 1 ? Object.assign({}, s, { state: 'nohit' }) : s)) }),
        'xác suất tín hiệu': verdict({ signals: verdict().signals.map((s, i) => (i === 0 ? Object.assign({}, s, { p: 0.9 }) : s)) }),
        'chữ tín hiệu': verdict({ signals: verdict().signals.map((s, i) => (i === 2 ? Object.assign({}, s, { text: 'khác' }) : s)) }),
        'thêm tín hiệu': verdict({ signals: verdict().signals.concat([{ id: 'x', label: 'X', state: 'hit', p: 0.1, text: 't' }]) }),
        'ngữ cảnh': verdict({ info: [] }),
        'chữ ngữ cảnh': verdict({ info: [{ id: 'tor', label: 'Tor exit node', text: 'khác' }] }),
        'danh sách đã bỏ': verdict({ suppressed: [] }),
    };
    for (const [name, other] of Object.entries(changed)) assert.notStrictEqual(T.fingerprint(other), base, name);
});

test('fingerprint: dữ liệu lạ không ném lỗi', () => {
    for (const odd of [null, undefined, 0, 'x', [], [1], true]) assert.strictEqual(T.fingerprint(odd), '', String(odd));
    assert.doesNotThrow(() => T.fingerprint({ signals: 'x', info: [null, 1, 'x'], suppressed: { a: 1 } }));
    assert.strictEqual(T.fingerprint({ signals: [null, 5, 'x'] }), T.fingerprint({ signals: [] }), 'phần tử không phải đối tượng bị bỏ');
});

// ── Thân yêu cầu ──────────────────────────────────────────────────────────────

test('slimVerdict: đúng các trường máy chủ đọc và không kèm gì khác', () => {
    const slim = plain(T.slimVerdict(verdict()));
    assert.deepStrictEqual(Object.keys(slim).sort(), ['conflict', 'hard', 'info', 'level', 'observed', 'score', 'signals', 'summary', 'suppressed', 'total']);
    assert.deepStrictEqual(slim.signals[0], { id: 'feodotracker', label: 'Feodo Tracker', state: 'hit', p: 0.95, hard: true, text: 'Emotet C2 (online)' });
    assert.deepStrictEqual(slim.info, [{ id: 'tor', label: 'Tor exit node', text: 'Nút thoát Tor' }]);
    assert.deepStrictEqual(slim.suppressed, [{ id: 'warninglist:cdn', label: 'CDN' }]);
    assert.strictEqual(slim.level, 'malicious');
    assert.strictEqual(JSON.stringify(slim).includes('stixVerdict'), false);
});

test('slimVerdict: giới hạn số phần tử và độ dài, ép kiểu về an toàn', () => {
    const many = (n, make) => Array.from({ length: n }, (_, i) => make(i));
    const slim = plain(T.slimVerdict({
        level: 'malicious'.repeat(10), score: Infinity, observed: NaN, total: '3', hard: 'yes', conflict: 1, summary: 's'.repeat(1000),
        signals: many(50, (i) => ({ id: `id${i}`, label: 'L'.repeat(200), state: 'hit', p: i === 0 ? -Infinity : 0.5, hard: i === 1 ? 'true' : true, text: 't '.repeat(400) })),
        info: many(30, (i) => ({ id: `i${i}`, label: `Ngữ cảnh ${i}`, text: 'x'.repeat(500) })),
        suppressed: many(30, (i) => ({ id: `s${i}`, label: `Bỏ ${i}` })),
    }));
    assert.strictEqual(slim.level.length, 20);
    assert.deepStrictEqual([slim.score, slim.observed, slim.total, slim.hard, slim.conflict], [0, 0, 0, false, false]);
    assert.strictEqual(slim.summary.length, 400);
    assert.strictEqual(slim.signals.length, 20);
    assert.strictEqual(slim.signals[0].p, 0);
    assert.strictEqual(slim.signals[0].label.length, 60);
    assert.strictEqual(slim.signals[0].text.length, 240);
    assert.strictEqual(slim.signals[1].hard, false, 'chỉ đúng boolean true mới là tín hiệu cứng');
    assert.strictEqual(slim.info.length, 8);
    assert.strictEqual(slim.info[0].text.length, 200);
    assert.strictEqual(slim.suppressed.length, 8);
});

test('slimVerdict: đầu vào hỏng cho ra bản rỗng hợp lệ', () => {
    for (const odd of [null, undefined, 'x', 7, [], { signals: 'x', info: { a: 1 }, suppressed: [null, 'x', 4] }]) {
        const slim = plain(T.slimVerdict(odd));
        assert.deepStrictEqual([slim.signals, slim.info, slim.suppressed], [[], [], []], JSON.stringify(odd));
        assert.strictEqual(slim.level, '');
    }
});

test('slimVerdict: chữ nhiều dòng thành một dòng, chữ khác kiểu thành rỗng', () => {
    const slim = plain(T.slimVerdict({ summary: ' a\n\n b\t c ', signals: [{ label: 7, text: { x: 1 }, id: ['a'] }] }));
    assert.strictEqual(slim.summary, 'a b c');
    assert.deepStrictEqual(slim.signals[0], { id: '', label: '7', state: '', p: 0, hard: false, text: '' });
});

test('slimVerdict: số không hữu hạn không bao giờ thành chữ ("NaN", "Infinity"); số hữu hạn thì thành chữ', () => {
    const slim = plain(T.slimVerdict({ level: NaN, summary: Infinity, signals: [{ id: -Infinity, label: 3.5, text: NaN }] }));
    assert.deepStrictEqual([slim.level, slim.summary], ['', '']);
    assert.deepStrictEqual(slim.signals[0], { id: '', label: '3.5', state: '', p: 0, hard: false, text: '' });
});

test('buildRequest: IOC, loại, đánh giá, và "đã thấy trong mạng" chỉ khi đã có ghi nhận', () => {
    const none = plain(T.buildRequest('203.0.113.9', 'ip', verdict(), null));
    assert.deepStrictEqual(Object.keys(none).sort(), ['indicator', 'type', 'verdict']);
    assert.strictEqual(none.indicator, '203.0.113.9');
    assert.strictEqual(none.type, 'ip');
    for (const odd of [undefined, {}, { count: 0 }, { count: -2 }, { count: 1.5 }, { count: '3' }, 'x', [3]]) {
        assert.strictEqual('sightings' in plain(T.buildRequest('a', 'ip', verdict(), odd)), false, JSON.stringify(odd));
    }
    const seen = plain(T.buildRequest('203.0.113.9', 'ip', verdict(), {
        value: 'x', type: 'ip', count: 3, first_seen: '2027-01-01T00:00:00Z', last_seen: '2027-01-15T08:00:00Z',
        recent: [{ id: 1, username: 'alice', note: 'host FIN-LAPTOP-12', seen_at: 'x', mine: true }],
    }));
    assert.deepStrictEqual(seen.sightings, { count: 3, first_seen: '2027-01-01T00:00:00Z', last_seen: '2027-01-15T08:00:00Z' });
    assert.strictEqual(JSON.stringify(seen).includes('alice'), false, 'tên người ghi nhận ở lại trong Metis');
    assert.strictEqual(JSON.stringify(seen).includes('FIN-LAPTOP-12'), false, 'ghi chú ở lại trong Metis');
});

test('buildRequest: hai mốc thời gian chỉ là chữ ngắn một dòng, giá trị lạ không được chép nguyên', () => {
    const long = plain(T.buildRequest('a', 'ip', verdict(), { count: 2, first_seen: 'x'.repeat(100), last_seen: ' 2027-01-15T08:00:00Z\n' })).sightings;
    assert.strictEqual(long.first_seen.length, 40);
    assert.strictEqual(long.last_seen, '2027-01-15T08:00:00Z');
    const odd = plain(T.buildRequest('a', 'ip', verdict(), { count: 2, first_seen: { when: 1 }, last_seen: ['x'] })).sightings;
    assert.deepStrictEqual(odd, { count: 2, first_seen: '', last_seen: '' });
});

// ── Câu trả lời ───────────────────────────────────────────────────────────────

const answer = (extra = {}) => Object.assign({
    available: true, model: 'test-model', indicator: '203.0.113.9', type: 'ip', level: 'malicious', summary: 'Hạ tầng C2 Emotet đang hoạt động.',
    action: 'block', action_label: 'Chặn', action_adjusted: false, rationale: ['Feodo xác nhận C2 online.'], caveats: ['Chưa kiểm tra nhật ký nội bộ.'],
}, extra);

test('cleanResult: nhận câu trả lời đúng dạng', () => {
    assert.deepStrictEqual(plain(T.cleanResult(answer())), {
        summary: 'Hạ tầng C2 Emotet đang hoạt động.', rationale: ['Feodo xác nhận C2 online.'], caveats: ['Chưa kiểm tra nhật ký nội bộ.'],
        action: 'block', actionLabel: 'Chặn', adjusted: false, model: 'test-model',
    });
    assert.strictEqual(T.cleanResult(answer({ action_adjusted: true })).adjusted, true);
    assert.strictEqual(T.cleanResult(answer({ action_adjusted: 'true' })).adjusted, false, 'chỉ đúng boolean true');
});

test('cleanResult: nhãn hành động lấy từ bảng của giao diện, không tin nhãn máy chủ cho hành động đã biết', () => {
    for (const [action, label] of [['block', 'Chặn'], ['investigate', 'Điều tra thêm'], ['monitor', 'Theo dõi'], ['dismiss', 'Bỏ qua']]) {
        assert.strictEqual(T.cleanResult(answer({ action, action_label: 'Nhãn lạ' })).actionLabel, label, action);
    }
    const unknown = plain(T.cleanResult(answer({ action: 'quarantine', action_label: 'Cách ly' })));
    assert.deepStrictEqual([unknown.action, unknown.actionLabel], ['', 'Cách ly'], 'hành động lạ: không có mã, giữ nhãn dạng chữ');
    for (const name of ['constructor', '__proto__', 'toString', 'hasOwnProperty']) {
        assert.strictEqual(T.cleanResult(answer({ action: name })).action, '', name);
    }
    assert.deepStrictEqual(plain(T.cleanResult(answer({ action: undefined, action_label: undefined }))).actionLabel, '');
});

test('cleanResult: không có nội dung thì không phải câu trả lời', () => {
    for (const odd of [null, undefined, 'x', 5, [], {}, { summary: '  ' }, { summary: '', rationale: [] }, { summary: {}, rationale: [null, {}, ['a'], '  '] }, { action: 'block' }]) {
        assert.strictEqual(T.cleanResult(odd), null, JSON.stringify(odd));
    }
    assert.ok(T.cleanResult({ summary: 'chỉ có tóm tắt' }));
    assert.ok(T.cleanResult({ rationale: ['chỉ có cơ sở'] }));
    // Mảng không bao giờ là câu trả lời, kể cả khi bị gắn thêm trường trông giống câu trả lời.
    assert.strictEqual(T.cleanResult(Object.assign(['x'], { summary: 'có chữ', rationale: ['và cơ sở'] })), null);
});

test('cleanResult: giới hạn độ dài và số dòng, chỉ giữ chữ', () => {
    const r = plain(T.cleanResult(answer({
        summary: 'S'.repeat(2000), model: 'M'.repeat(300),
        rationale: ['R'.repeat(900), { a: 1 }, null, true, 7, 'ok', 'b', 'c', 'd', 'e'],
        caveats: 'một câu', // không phải mảng
    })));
    assert.strictEqual(r.summary.length, 800);
    assert.strictEqual(r.model.length, 80);
    assert.strictEqual(r.rationale.length, 6);
    assert.strictEqual(r.rationale[0].length, 500);
    assert.deepStrictEqual(r.rationale.slice(1, 3), ['7', 'ok'], 'đối tượng, null và boolean bị bỏ; số được đọc như chữ');
    assert.deepStrictEqual(r.caveats, []);
    const long = plain(T.cleanResult(answer({ caveats: Array.from({ length: 9 }, (_, i) => `c${i}`) })));
    assert.deepStrictEqual(long.caveats, ['c0', 'c1', 'c2', 'c3']);
});

test('cleanResult: chữ nhiều dòng thành một dòng; thẻ HTML giữ nguyên là chữ (giao diện chỉ dùng textContent)', () => {
    const r = plain(T.cleanResult(answer({ summary: 'dòng 1\n\ndòng 2', rationale: ['<b>x</b>\r\ny'] })));
    assert.strictEqual(r.summary, 'dòng 1 dòng 2');
    assert.deepStrictEqual(r.rationale, ['<b>x</b> y']);
});

test('describeFailure: mỗi mã lỗi có một câu tiếng Việt rõ ràng', () => {
    const cases = [
        [0, '', 'Không kết nối được máy chủ.'],
        [401, '', 'Phiên đăng nhập đã hết hạn. Hãy đăng nhập lại.'],
        [403, 'x', 'Chỉ phân tích viên hoặc quản trị viên mới dùng được phân tích AI.'],
        [409, 'Metis AI: thiếu endpoint, model hoặc API key.', 'Chưa cấu hình Metis AI: nhập endpoint, model và API key trong mục Metis AI rồi thử lại.'],
        [504, 'quá thời gian', 'AI trả lời quá lâu. Hãy thử lại sau.'],
        [502, '', 'AI không trả được kết quả dùng được. Hãy thử lại.'],
        [502, 'nhà cung cấp báo lỗi', 'AI không trả được kết quả dùng được (nhà cung cấp báo lỗi).'],
        [400, 'Loại IOC phải là ip, domain, url hoặc hash.', 'Loại IOC phải là ip, domain, url hoặc hash.'],
        [400, '', 'Yêu cầu phân tích không hợp lệ.'],
        [422, '', 'Yêu cầu phân tích không hợp lệ.'],
        [500, '', 'Không phân tích được (lỗi 500).'],
        [500, 'Lỗi nội bộ', 'Không phân tích được (lỗi 500): Lỗi nội bộ'],
        [418, 'x'.repeat(500), `Không phân tích được (lỗi 418): ${'x'.repeat(200)}`],
    ];
    for (const [status, detail, expected] of cases) assert.strictEqual(T.describeFailure(status, detail), expected, `${status} ${detail}`);
});

// ── Hợp đồng với backend ──────────────────────────────────────────────────────

test('hợp đồng: mọi trường backend đọc đều có trong thân yêu cầu, và mọi nhãn hành động khớp với backend', () => {
    const reads = (key) => BACKEND_TRIAGE.includes(`.get("${key}")`);
    const verdictKeys = ['level', 'score', 'observed', 'total', 'hard', 'conflict', 'summary', 'signals', 'info', 'suppressed'];
    const signalKeys = ['label', 'id', 'state', 'p', 'hard', 'text'];
    const sightingKeys = ['count', 'first_seen', 'last_seen'];
    for (const key of [...verdictKeys, ...signalKeys, ...sightingKeys]) assert.ok(reads(key), `backend không còn đọc "${key}": cập nhật slimVerdict/buildRequest`);
    const body = plain(T.buildRequest('203.0.113.9', 'ip', verdict(), { count: 1, first_seen: 'a', last_seen: 'b' }));
    assert.deepStrictEqual(Object.keys(body.verdict).sort(), verdictKeys.slice().sort());
    assert.deepStrictEqual(Object.keys(body.verdict.signals[0]).sort(), signalKeys.slice().sort());
    assert.deepStrictEqual(Object.keys(body.sightings).sort(), sightingKeys.slice().sort());
    assert.deepStrictEqual(Object.keys(body).sort(), ['indicator', 'sightings', 'type', 'verdict']);

    const labels = BACKEND_TRIAGE.match(/ACTION_LABELS\s*=\s*\{([^}]*)\}/);
    assert.ok(labels, 'không thấy ACTION_LABELS trong backend/ai_triage.py');
    const server = Object.fromEntries([...labels[1].matchAll(/"(\w+)":\s*"([^"]+)"/g)].map((m) => [m[1], m[2]]));
    assert.deepStrictEqual(plain(T.ACTIONS), server, 'nhãn hành động của giao diện lệch backend');
    assert.ok(Object.isFrozen(T.ACTIONS));
});

test('hợp đồng: dữ liệu của verdict.js thật đi qua slimVerdict còn nguyên ý nghĩa', () => {
    const vt = { data: { attributes: { last_analysis_stats: { malicious: 40, suspicious: 0, harmless: 20, undetected: 10, timeout: 0 } } } };
    const feodo = { source: 'Feodo Tracker', ip: '203.0.113.9', found: true, malware: 'Emotet', status: 'online', port: 8080, as_name: 'EXAMPLE' };
    const real = V.compute({ indicator: '203.0.113.9', type: 'ip', virustotal: vt, feodotracker: feodo });
    assert.strictEqual(real.level, 'malicious');
    const slim = plain(T.slimVerdict(real));
    assert.strictEqual(slim.level, 'malicious');
    assert.strictEqual(slim.hard, true);
    assert.ok(slim.observed >= 2 && slim.total >= slim.observed);
    const feodoSignal = slim.signals.find((s) => s.id === 'feodotracker');
    assert.deepStrictEqual([feodoSignal.state, feodoSignal.hard, feodoSignal.p > 0.5], ['hit', true, true]);
    assert.ok(feodoSignal.text.includes('Emotet'), feodoSignal.text);
    assert.ok(slim.signals.every((s) => s.label && s.state), 'mọi tín hiệu có tên nguồn và trạng thái');
    assert.ok(T.fingerprint(real).length > 10);
});

// ── Nối dây tĩnh ──────────────────────────────────────────────────────────────

test('trang nạp ioc-triage.js sau sighting.js và trước app.js', () => {
    const scripts = [...INDEX_HTML.matchAll(/<script src="([^"]+)"/g)].map((m) => m[1]);
    const at = (name) => scripts.indexOf(name);
    assert.ok(at('ioc-triage.js') > -1, 'index.html chưa nạp ioc-triage.js');
    assert.strictEqual(scripts.filter((s) => s === 'ioc-triage.js').length, 1);
    assert.ok(at('sighting.js') < at('ioc-triage.js'), 'phải nạp sau sighting.js (để dùng MetisSighting.lookup)');
    assert.ok(at('verdict.js') < at('ioc-triage.js'));
    assert.ok(at('ioc-triage.js') < at('app.js'), 'phải nạp trước app.js');
});

test('app.js gắn IOC ở cả hai đường dựng kết quả và đồng bộ đánh giá ngay sau banner', () => {
    const attaches = [...APP_JS.matchAll(/window\.MetisTriage\?\.attach\(([^)]*)\)/g)].map((m) => m[1]);
    assert.deepStrictEqual(attaches, ['wrapper, index, data?.indicator, data?.type', 'wrapper, i, requestIndicator, actualType'],
        'cạnh MetisSighting.attach ở renderResults và performSearch');
    const sightings = [...APP_JS.matchAll(/window\.MetisSighting\?\.attach\(([^)]*)\)/g)].map((m) => m[1]);
    assert.deepStrictEqual(attaches, sightings, 'cùng đối số với thanh sighting');
    const update = APP_JS.match(/function updateVerdictBanner\(index, wrapper\) \{[\s\S]*?\n    \}\n/);
    assert.ok(update, 'không thấy updateVerdictBanner');
    assert.match(update[0], /const verdict = window\.MetisVerdict\?\.update\(wrapper, index\);\s*window\.MetisTriage\?\.sync\(wrapper, index, verdict\);/);
    assert.match(update[0], /catch \(err\)/, 'lỗi ở thanh không được làm hỏng trang kết quả');
});

test('thanh tab nguồn đứng sau thanh phân tích AI (mốc của rebuildResultSubNav)', () => {
    const lead = APP_JS.match(/const lead = ([^;]+);/g).find((line) => line.includes('verdict-banner'));
    assert.ok(lead, 'không thấy dòng chọn mốc của thanh tab');
    const order = ['.triage-bar', '.sighting-bar', '.verdict-banner'].map((name) => lead.indexOf(name));
    assert.ok(order.every((n) => n > -1) && order[0] < order[1] && order[1] < order[2], lead);
});

test('đường API và quyền khớp với backend', () => {
    assert.ok(TRIAGE_JS.includes("'/api/ioc/triage'"));
    assert.match(BACKEND_MAIN, /@app\.post\("\/api\/ioc\/triage"\)\s*\ndef ioc_triage\([^)]*require_role\("analyst"\)/);
    assert.ok(TRIAGE_JS.includes("hasRole('analyst')"), 'thanh chỉ hiện cho phân tích viên trở lên, đúng quyền của route');
});

test('mô-đun chỉ đặt chữ bằng textContent và không dùng HTML thô', () => {
    assert.strictEqual(/innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function/.test(TRIAGE_JS), false);
    assert.ok(/textContent/.test(TRIAGE_JS));
});

test('CSS có đủ lớp mà mô-đun dựng ra (trừ vài lớp chỉ làm móc cho test và bộ chọn)', () => {
    const HOOKS = new Set(['triage-result', 'triage-adjusted', 'triage-rationale', 'triage-caveats']); // không cần kiểu riêng
    const classes = new Set([...TRIAGE_JS.matchAll(/el\('\w+', '([^']+)'/g)].flatMap((m) => m[1].split(/\s+/)).filter((c) => c.startsWith('triage-')));
    assert.ok(classes.size >= 10, [...classes].join(','));
    for (const name of HOOKS) assert.ok(classes.has(name), `${name} không còn được dựng: bỏ khỏi HOOKS`);
    for (const name of classes) if (!HOOKS.has(name)) assert.ok(STYLES.includes(`.${name}`), `styles.css thiếu .${name}`);
});

test('giao diện mở API duy nhất và không phụ thuộc mô-đun khác để chạy', () => {
    const win = loadModule(TRIAGE_JS);
    assert.deepStrictEqual(Object.keys(win.MetisTriage).sort(),
        ['ACTIONS', 'attach', 'buildRequest', 'cleanResult', 'describeFailure', 'fingerprint', 'slimVerdict', 'sync']);
    // Không có document/MetisVerdict/MetisSighting: attach và sync với đối số hỏng là không làm gì và không ném.
    for (const odd of [[null], [undefined, 0, 'x', 'ip'], [{}, 0, '', 'ip'], [{}, 0, 'x', 'keyword'], [{}, 0, 'x', undefined]]) {
        assert.doesNotThrow(() => win.MetisTriage.attach(...odd), JSON.stringify(odd));
    }
    assert.doesNotThrow(() => win.MetisTriage.sync(null, 0, verdict()));
    assert.doesNotThrow(() => win.MetisTriage.sync({}, 0, verdict()), 'khối chưa attach thì bỏ qua');
});

test('MetisVerdict.peek ném lỗi thì coi như chưa có đánh giá: attach không ném ra ngoài làm hỏng trang kết quả', () => {
    const win = loadModule(TRIAGE_JS);
    win.MetisVerdict = { peek() { throw new Error('boom'); } };
    win.authHasRole = () => true;
    assert.doesNotThrow(() => win.MetisTriage.attach({}, 0, '203.0.113.9', 'ip'));
});
