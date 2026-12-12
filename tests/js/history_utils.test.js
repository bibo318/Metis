'use strict';
// history-utils.js: phần hàm thuần của Lịch sử tra cứu (giới hạn bản ghi, tóm tắt verdict lưu kèm, lọc). IndexedDB và DOM nằm ở
// app.js nên được kiểm bằng cách đọc mã nguồn ở đây và bằng trình duyệt thật trong kiểm thử chạy thật.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.join(__dirname, '..', '..');
const read = (...parts) => fs.readFileSync(path.join(ROOT, ...parts), 'utf8');

function load() {
    const win = {};
    const sandbox = { window: win, document: { createElement: () => ({}) }, Object, Array, Number, String, JSON, Math, WeakMap, Promise };
    vm.createContext(sandbox);
    vm.runInContext(read('frontend', 'verdict.js'), sandbox);
    vm.runInContext(read('frontend', 'history-utils.js'), sandbox);
    return { H: win.MetisHistory, V: win.MetisVerdict };
}
const { H, V } = load();
// Mã chạy trong một realm vm riêng nên mảng nó trả về có prototype khác; Array.from tạo mảng ở realm của test.
const arr = (list) => Array.from(list);
const rec = (id, t, extra = {}) => Object.assign({ id, t, q: `q${id}` }, extra);
const vt = (m) => ({ data: { attributes: { last_analysis_stats: { malicious: m, suspicious: 0, harmless: 60, undetected: 10, timeout: 0 } } } });

// ── Giới hạn số bản ghi và dung lượng ────────────────────────────────────────

test('giới hạn mặc định là 200 mục mỗi loại', () => {
    assert.strictEqual(H.MAX_PER_TYPE, 200);
    assert.ok(H.MAX_BYTES_PER_TYPE >= 16 * 1024 * 1024 && H.MAX_BYTES_PER_TYPE <= 256 * 1024 * 1024, 'trần dung lượng hữu hạn và hợp lý');
});

test('excessIds: trần dung lượng mặc định áp dụng khi không truyền maxBytes', () => {
    const MB = 1024 * 1024;
    const big = Array.from({ length: 5 }, (_, i) => rec(i + 1, 100 + i, { size: 30 * MB })); // id 5 mới nhất
    assert.deepStrictEqual(arr(H.excessIds(big, { reserveBytes: 0 })).sort(), [1, 2, 3], '64 MB chỉ đủ 2 bản 30 MB');
    assert.deepStrictEqual(arr(H.excessIds(big.slice(0, 2), { reserveBytes: 0 })), [], 'hai bản 30 MB vừa trần mặc định');
});

test('excessIds: giữ 199 bản cũ nhất định + bản sắp thêm = 200, xóa các bản cũ nhất', () => {
    const records = Array.from({ length: 250 }, (_, i) => rec(i + 1, 1000 + i)); // t tăng theo id: id 250 mới nhất
    const doomed = arr(H.excessIds(records));
    assert.strictEqual(doomed.length, 51, '250 bản cũ + 1 bản mới = 251, giữ 200 nên xóa 51');
    assert.deepStrictEqual(doomed.slice().sort((a, b) => a - b), Array.from({ length: 51 }, (_, i) => i + 1), 'xóa đúng các bản cũ nhất');
});

test('excessIds: chưa đủ giới hạn thì không xóa gì; đúng bằng giới hạn thì chừa chỗ cho bản mới', () => {
    assert.deepStrictEqual(arr(H.excessIds(Array.from({ length: 10 }, (_, i) => rec(i + 1, i)))), []);
    assert.deepStrictEqual(arr(H.excessIds(Array.from({ length: 199 }, (_, i) => rec(i + 1, i)))), []);
    assert.deepStrictEqual(arr(H.excessIds(Array.from({ length: 200 }, (_, i) => rec(i + 1, i)))), [1], 'bản cũ nhất nhường chỗ');
    assert.deepStrictEqual(arr(H.excessIds(Array.from({ length: 200 }, (_, i) => rec(i + 1, i)), { reserve: 0 })), [], 'không thêm bản nào');
});

test('excessIds: không phụ thuộc thứ tự đầu vào, bỏ qua mục không phải đối tượng và mục không có id', () => {
    // max 3: giữ id 3 và id 2 (mới nhất) + chỗ cho bản mới; id 1 bị xóa; mục không có id không thể xóa nên không xuất hiện
    const doomed = arr(H.excessIds([rec(3, 30), rec(1, 10), rec(2, 20), null, 'x', 7, { t: 5 }], { max: 3 }));
    assert.deepStrictEqual(doomed, [1]);
});

test('excessIds: tham số `max` nhỏ và đầu vào lạ', () => {
    assert.deepStrictEqual(arr(H.excessIds([rec(1, 1), rec(2, 2), rec(3, 3)], { max: 2 })).sort(), [1, 2], 'max 2: giữ id 3 + bản mới');
    assert.deepStrictEqual(arr(H.excessIds([rec(1, 1), rec(2, 2)], { max: 1 })).sort(), [1, 2], 'max 1: chỉ còn bản mới');
    assert.deepStrictEqual(arr(H.excessIds(null)), []);
    assert.deepStrictEqual(arr(H.excessIds(undefined, { max: 5 })), []);
    assert.deepStrictEqual(arr(H.excessIds([rec(1, 1)], { max: 'abc' })), [], 'max không hợp lệ quay về mặc định');
});

test('excessIds: trần dung lượng giữ một đoạn liên tục của các lần gần nhất, không giữ bản nhỏ cũ hơn bản đã bị loại', () => {
    const records = [rec('a', 5, { size: 30 }), rec('b', 4, { size: 30 }), rec('c', 3, { size: 30 }), rec('d', 2, { size: 1 })];
    // bản mới 20 + a 30 + b 30 = 80 ≤ 100; thêm c thành 110 > 100 → cắt tại c, kể cả d chỉ 1 byte
    assert.deepStrictEqual(arr(H.excessIds(records, { maxBytes: 100, reserveBytes: 20 })), ['c', 'd']);
});

test('excessIds: bản mới lớn hơn cả trần thì mọi bản cũ bị xóa nhưng bản mới vẫn được lưu', () => {
    const records = [rec(1, 1, { size: 10 }), rec(2, 2, { size: 10 })];
    assert.deepStrictEqual(arr(H.excessIds(records, { maxBytes: 100, reserveBytes: 500 })).sort(), [1, 2]);
});

test('excessIds: kích thước thiếu hoặc không hợp lệ tính là 0 (bản ghi v1 chưa có size)', () => {
    const records = [rec(1, 1), rec(2, 2, { size: 'abc' }), rec(3, 3, { size: -5 }), rec(4, 4, { size: null })];
    assert.deepStrictEqual(arr(H.excessIds(records, { maxBytes: 10, reserveBytes: 10 })), [], 'cộng 0 byte nên vừa trần');
});

// ── Bản tóm tắt verdict ──────────────────────────────────────────────────────

test('planSave: tra cứu lại cùng IOC thì thay bản cũ, các IOC khác giữ nguyên', () => {
    const existing = [{ id: 1, q: 'a.com', t: 1 }, { id: 2, q: 'b.com', t: 2 }, { id: 3, q: 'a.com', t: 3 }];
    assert.deepStrictEqual(arr(H.planSave(existing, 'a.com', { size: 10 })).sort(), [1, 3], 'mọi bản cùng IOC bị thay');
    assert.deepStrictEqual(arr(H.planSave(existing, 'c.com', { size: 10 })), [], 'IOC mới và còn chỗ: không xóa gì');
    assert.deepStrictEqual(arr(H.planSave(existing, 'A.com', { size: 10 })), [], 'so khớp đúng từng ký tự (IOC đã được chuẩn hóa trước khi lưu)');
});

test('planSave: ở mức đầy, tra cứu lại một IOC chỉ xóa đúng bản trùng (không mất thêm mục nào khác)', () => {
    const full = Array.from({ length: 200 }, (_, i) => ({ id: i + 1, q: `ioc${i + 1}`, t: 1000 + i, size: 1 }));
    assert.deepStrictEqual(arr(H.planSave(full, 'ioc100', { size: 1 })), [100], '199 bản còn lại + bản mới = 200');
    assert.deepStrictEqual(arr(H.planSave(full, 'ioc-moi', { size: 1 })), [1], 'IOC mới: bản cũ nhất nhường chỗ');
    assert.deepStrictEqual(arr(H.planSave(full.slice(0, 199), 'ioc-moi', { size: 1 })), [], 'còn đúng một chỗ trống');
});

test('planSave: vừa thay bản trùng vừa cắt bớt, tính cả kích thước bản mới theo trần dung lượng', () => {
    const existing = [
        { id: 1, q: 'a', t: 1, size: 10 }, { id: 2, q: 'b', t: 2, size: 10 }, { id: 3, q: 'c', t: 3, size: 10 },
        { id: 4, q: 'd', t: 4, size: 10 }, { id: 5, q: 'e', t: 5, size: 10 },
    ];
    // trần 35, bản mới 10: chỗ cho 2 bản cũ (10 + 10 + 10 = 30 ≤ 35; thêm bản thứ ba là 40 > 35)
    assert.deepStrictEqual(arr(H.planSave(existing, 'x', { size: 10, maxBytes: 35 })).sort(), [1, 2, 3]);
    // bản trùng (id 5, mới nhất) bị thay nên không chiếm chỗ: giữ được 2 bản cũ khác (4, 3)
    assert.deepStrictEqual(arr(H.planSave(existing, 'e', { size: 10, maxBytes: 35 })).sort(), [1, 2, 5]);
    assert.deepStrictEqual(arr(H.planSave(existing, 'x', { size: 10, max: 3 })).sort(), [1, 2, 3], 'max 3: giữ 2 bản cũ + bản mới');
});

test('planSave: đầu vào lạ không ném lỗi và không xóa nhầm', () => {
    assert.deepStrictEqual(arr(H.planSave(null, 'a')), []);
    assert.deepStrictEqual(arr(H.planSave(undefined, 'a', undefined)), []);
    assert.deepStrictEqual(arr(H.planSave([null, 'x', 7, { q: 'a' }, { id: 9, q: 'a' }], 'a')), [9], 'mục không có id không thể xóa nên bị bỏ qua');
});

test('snapshot: chỉ nhận mức hợp lệ, làm tròn điểm và kẹp trong [0, 1]', () => {
    assert.deepStrictEqual({ ...H.snapshot({ level: 'malicious', score: 0.987654, observed: 3, total: 4 }) }, { level: 'malicious', score: 0.99, observed: 3, total: 4 });
    assert.strictEqual(H.snapshot({ level: 'weird', score: 0.5 }), null);
    assert.strictEqual(H.snapshot(null), null);
    assert.strictEqual(H.snapshot('malicious'), null);
    assert.strictEqual(H.snapshot([]), null);
    assert.strictEqual(H.snapshot({ level: 'clear', score: 7 }).score, 1);
    assert.strictEqual(H.snapshot({ level: 'clear', score: -2 }).score, 0);
    assert.deepStrictEqual({ ...H.snapshot({ level: 'weak', score: 'abc', observed: -1, total: 2.9 }) }, { level: 'weak', score: 0, observed: 0, total: 2 });
});

test('snapshot nhận cả kết quả MetisVerdict.compute thật và chỉ giữ các trường gọn', () => {
    const verdict = V.compute({ type: 'ip', virustotal: vt(9) });
    const snap = H.snapshot(verdict);
    assert.strictEqual(snap.level, verdict.level);
    assert.deepStrictEqual(Object.keys(snap).sort(), ['level', 'observed', 'score', 'total']);
});

test('verdictOf: ưu tiên bản đã lưu, bản ghi cũ thì tính lại từ dữ liệu, loại không hỗ trợ thì null', () => {
    const stored = { type: 'ip', q: '1.1.1.1', verdict: { level: 'suspicious', score: 0.5 }, data: { type: 'ip', virustotal: vt(0) } };
    assert.strictEqual(H.verdictOf(stored, V.compute).level, 'suspicious', 'không tính lại khi đã có bản lưu');
    const legacy = { type: 'ip', q: '1.1.1.1', data: { type: 'ip', virustotal: vt(9) } };
    assert.strictEqual(H.verdictOf(legacy, V.compute).level, V.compute(legacy.data).level);
    assert.strictEqual(H.verdictOf(legacy), null, 'không có hàm tính thì không đoán');
    assert.strictEqual(H.verdictOf({ type: 'keyword', q: 'apt', data: { type: 'keyword', virustotal: vt(9) } }, V.compute), null);
    assert.strictEqual(H.verdictOf({ type: 'ip', q: 'x', data: null }, V.compute), null);
    assert.strictEqual(H.verdictOf(null, V.compute), null);
    assert.strictEqual(H.verdictOf({ type: 'ip', q: 'x', data: [{ type: 'ip', virustotal: vt(9) }] }, V.compute).level, V.compute({ type: 'ip', virustotal: vt(9) }).level, 'dạng mảng cũ: lấy phần tử đầu');
});

test('verdictOf: bản lưu hỏng không làm hỏng danh sách, hàm tính ném lỗi thì thành null', () => {
    const bad = { type: 'ip', q: 'x', verdict: { level: 'nonsense' }, data: { type: 'ip' } };
    assert.strictEqual(H.verdictOf(bad, () => { throw new Error('boom'); }), null);
    assert.strictEqual(H.verdictOf(bad, () => null), null);
});

// ── Lọc ──────────────────────────────────────────────────────────────────────

test('normalize: chữ thường, bỏ khoảng trắng đầu/cuối, refang dạng defang thường gặp', () => {
    assert.strictEqual(H.normalize('  Evil[.]Example(.)COM  '), 'evil.example.com');
    assert.strictEqual(H.normalize('hxxps://evil[.]com/a'), 'https://evil.com/a');
    assert.strictEqual(H.normalize('1[dot]2(dot)3{.}4'), '1.2.3.4');
    assert.strictEqual(H.normalize('http[:]//x'), 'http://x');
    assert.strictEqual(H.normalize(null), '');
    assert.strictEqual(H.normalize(undefined), '');
    assert.strictEqual(H.normalize(123), '123');
});

test('filterItems: chuỗi con không phân biệt hoa thường, nhiều từ phải khớp hết, giữ thứ tự', () => {
    const items = [{ q: '203.0.113.9' }, { q: 'Evil.Example.com' }, { q: 'evil.example.net' }, { q: '198.51.100.7' }];
    const q = (query) => arr(H.filterItems(items, { query })).map((i) => i.q);
    assert.deepStrictEqual(q(''), items.map((i) => i.q), 'không có bộ lọc thì giữ nguyên');
    assert.deepStrictEqual(q('   '), items.map((i) => i.q));
    assert.deepStrictEqual(q('203.0.113'), ['203.0.113.9']);
    assert.deepStrictEqual(q('EVIL'), ['Evil.Example.com', 'evil.example.net']);
    assert.deepStrictEqual(q('evil .net'), ['evil.example.net'], 'mọi từ phải có mặt');
    assert.deepStrictEqual(q('evil[.]example'), ['Evil.Example.com', 'evil.example.net'], 'dán IOC defang vẫn khớp');
    assert.deepStrictEqual(q('không có'), []);
});

test('filterItems: lọc theo mức đánh giá cần hàm verdict; "none" là mục chưa có đánh giá; mức lạ bị bỏ qua', () => {
    const items = [{ q: 'a', verdict: { level: 'malicious' } }, { q: 'b', verdict: { level: 'clear' } }, { q: 'c' }, { q: 'd', verdict: { level: 'malicious' } }];
    const verdict = (item) => item.verdict || null;
    const q = (opts) => arr(H.filterItems(items, Object.assign({ verdict }, opts))).map((i) => i.q);
    assert.deepStrictEqual(q({ level: 'malicious' }), ['a', 'd']);
    assert.deepStrictEqual(q({ level: 'clear' }), ['b']);
    assert.deepStrictEqual(q({ level: 'none' }), ['c']);
    assert.deepStrictEqual(q({ level: 'suspicious' }), []);
    assert.deepStrictEqual(q({ level: 'khong-co-muc-nay' }), ['a', 'b', 'c', 'd'], 'mức lạ không được làm mất dữ liệu');
    assert.deepStrictEqual(q({ level: 'malicious', query: 'd' }), ['d'], 'kết hợp chuỗi và mức');
    assert.deepStrictEqual(arr(H.filterItems(items, { level: 'malicious' })), [], 'thiếu hàm verdict thì không mục nào có mức');
});

test('filterItems: `text` tùy biến cho báo cáo AI và đầu vào lạ không ném lỗi', () => {
    const reports = [{ target: '203.0.113.9', case_id: 'case_ab', verdict: 'High Severity' }, { target: 'evil.example', case_id: 'case_cd', verdict: 'Dead End' }];
    const text = (r) => [r.target, r.case_id, r.verdict].join(' ');
    assert.deepStrictEqual(arr(H.filterItems(reports, { query: 'dead end', text })).map((r) => r.case_id), ['case_cd']);
    assert.deepStrictEqual(arr(H.filterItems(reports, { query: 'CASE_AB', text })).map((r) => r.target), ['203.0.113.9']);
    assert.deepStrictEqual(arr(H.filterItems(null, { query: 'x' })), []);
    assert.deepStrictEqual(arr(H.filterItems([null, 5, 'x', { q: 'ok' }], { query: 'ok' })).length, 1);
    assert.deepStrictEqual(arr(H.filterItems([{ q: 'a' }])).length, 1, 'không có opts');
});

test('reportText: lọc báo cáo AI theo đích, mã case, kết luận và tên tệp, không theo đường dẫn', () => {
    const r = { target: '1.2.3.4', case_id: 'case-9', verdict: 'Malicious', filename: 'report_1.html', url: '/api/ai/reports/secret' };
    for (const query of ['1.2.3', 'CASE-9', 'malicious', 'report_1']) {
        assert.strictEqual(arr(H.filterItems([r], { query, text: H.reportText })).length, 1, query);
    }
    assert.strictEqual(arr(H.filterItems([r], { query: 'secret', text: H.reportText })).length, 0, 'url không phải nội dung để lọc');
    assert.strictEqual(arr(H.filterItems([{ target: 'x' }], { query: 'undefined', text: H.reportText })).length, 0, 'trường thiếu không thành chữ "undefined"');
    assert.strictEqual(H.reportText(null), '');
    assert.strictEqual(H.reportText('chuỗi'), '');
});

test('countLevels: đếm theo mức, "none" cho mục chưa có đánh giá', () => {
    const items = [{ v: 'malicious' }, { v: 'malicious' }, { v: 'clear' }, {}, { v: 'bogus' }];
    const counts = H.countLevels(items, (i) => (i.v ? { level: i.v } : null));
    assert.strictEqual(counts.malicious, 2);
    assert.strictEqual(counts.clear, 1);
    assert.strictEqual(counts.none, 2, 'không có đánh giá + mức lạ');
    assert.strictEqual(counts.suspicious, 0);
    assert.strictEqual(H.countLevels(null).none, 0);
    assert.strictEqual(H.countLevels([{}, {}]).none, 2, 'thiếu hàm verdict: tất cả là none');
});

test('mức trong LEVELS trùng với mức mà verdict.js tạo ra', () => {
    assert.deepStrictEqual(arr(H.LEVELS).sort(), Object.keys(V.LEVELS).sort());
});

// ── MetisVerdict.peek ────────────────────────────────────────────────────────

test('MetisVerdict.peek: cùng đánh giá với banner (kể cả ngữ cảnh warninglist) nhưng không đụng tới DOM', () => {
    const win = {};
    const created = [];
    const sandbox = {
        window: win, Object, Array, Number, String, JSON, Math, WeakMap, Promise,
        document: { createElement: () => { const n = { children: [], dataset: {}, attrs: {}, className: '', setAttribute() {}, append() {}, prepend() {}, remove() {}, replaceChildren() {} }; created.push(n); return n; } },
    };
    vm.createContext(sandbox);
    vm.runInContext(read('frontend', 'verdict.js'), sandbox);
    const wrapper = { children: [], insertBefore() { throw new Error('peek không được dựng banner'); }, prepend() { throw new Error('peek không được dựng banner'); } };
    const M = win.MetisVerdict;
    assert.strictEqual(M.peek(null), null);
    assert.strictEqual(M.peek(wrapper), null, 'chưa có dữ liệu');
    M.record(wrapper, { type: 'ip', virustotal: vt(9) });
    const plain = M.peek(wrapper);
    assert.strictEqual(plain.level, 'malicious');
    assert.strictEqual(created.length, 0, 'peek không tạo phần tử DOM nào');
    M.setContext(wrapper, { type: 'ip', benign: [{ id: 'wl', label: 'Danh sách X', text: 'khớp' }] });
    const withContext = M.peek(wrapper);
    assert.strictEqual(withContext.level, 'suspicious', 'ngữ cảnh lành tính hạ nhãn "độc hại" xuống "đáng ngờ" (không có tín hiệu cứng)');
    assert.strictEqual(withContext.signals.some((s) => s.id === 'wl'), true);
    assert.strictEqual(created.length, 0);
});

// ── Nối dây trong app.js / index.html ────────────────────────────────────────

const APP_JS = read('frontend', 'app.js');
const STORE_JS = read('frontend', 'history-store.js');
const INDEX_HTML = read('frontend', 'index.html');
const section = (source, start, end) => {
    const a = source.indexOf(start);
    const b = source.indexOf(end, a + start.length);
    assert.ok(a >= 0 && b > a, `không thấy đoạn ${start} … ${end}`);
    return source.slice(a, b);
};
const body = (start, end) => section(APP_JS, start, end);

test('index.html nạp history-utils.js và history-store.js trước app.js, có thanh lọc của Lịch sử', () => {
    const at = (needle) => INDEX_HTML.indexOf(needle);
    assert.ok(at('src="history-utils.js"') > at('src="verdict.js"'), 'sau verdict.js');
    assert.ok(at('src="history-store.js"') > at('src="history-utils.js"'), 'kho cần hàm thuần nên nạp sau history-utils.js');
    assert.ok(at('src="history-store.js"') < at('src="app.js"'), 'trước app.js');
    for (const id of ['history-filter-input', 'history-level-filter', 'history-filter-count']) assert.ok(INDEX_HTML.includes(`id="${id}"`), id);
    assert.ok(at('id="history-filterbar"') > at('id="history-subtabs"') && at('id="history-filterbar"') < at('id="history-grid"'), 'thanh lọc nằm giữa các tab con và lưới');
});

test('history-store.js: v2 với chỉ mục khóa kép; liệt kê và lưu chỉ dùng con trỏ khóa, không nạp `data`', () => {
    assert.match(STORE_JS, /const DB_VERSION = 2;/);
    assert.match(STORE_JS, /const LIST_KEY = \['type', 't', 'q', 'size', 'vlevel', 'vscore'\];/);
    const list = section(STORE_JS, 'async function list(type)', 'async function get(id)');
    assert.match(list, /openKeyCursor\(/, 'liệt kê bằng con trỏ khóa');
    assert.ok(!/\.getAll\(|openCursor\(/.test(list), 'list không được nạp bản ghi đầy đủ');
    const save = section(STORE_JS, 'async function save(', '/** Xóa toàn bộ');
    assert.match(save, /openKeyCursor\(/);
    assert.ok(!/\.getAll\(|openCursor\(/.test(save), 'save không được nạp lại mọi bản ghi (200 mục × kết quả đầy đủ)');
    assert.match(save, /planSave\(existing, query, \{[^}]*size: size[^}]*\}\)\.forEach\(\(id\) => store\.delete\(id\)\)/, 'thay bản cũ và cắt bớt đi qua planSave');
    assert.ok(save.indexOf('planSave(') < save.indexOf('store.add(record)'), 'xóa theo kế hoạch trước khi thêm bản mới');
    assert.match(save, /record\.vlevel = verdict \? verdict\.level : '';/);
    assert.match(save, /record\.vscore = verdict \? verdict\.score : 0;/);
    assert.match(save, /tx\.onabort = \(\) => reject\(/, 'giao dịch bị hủy (đầy dung lượng...) phải làm lời hứa bị từ chối chứ không treo mãi');
});

test('history-store.js: nâng cấp v1→v2 bù size/vlevel/vscore cho bản ghi cũ mà không xóa dữ liệu', () => {
    const up = section(STORE_JS, 'function upgrade(e)', 'function open()');
    assert.match(up, /e\.oldVersion >= 1 && e\.oldVersion < 2/);
    assert.match(up, /cursor\.update\(upgraded\)/);
    assert.match(up, /store\.createIndex\('list', LIST_KEY/);
    assert.match(up, /size: size, vlevel: verdict \? verdict\.level : '', vscore: verdict \? verdict\.score : 0/);
    assert.ok(!/deleteObjectStore|\.clear\(\)|\.delete\(/.test(up), 'nâng cấp không được xóa dữ liệu của người dùng');
    assert.match(STORE_JS, /onversionchange/, 'đóng kết nối cũ để tab khác nâng cấp được');
    const listing = section(STORE_JS, 'async function list(type)', 'async function get(id)');
    assert.match(listing, /verdict: vlevel \? \{ level: vlevel, score: vscore \} : null/, 'đọc mức đánh giá từ khóa chỉ mục');
});

test('app.js: nối vào kho history-store.js, không còn mã IndexedDB riêng', () => {
    assert.match(APP_JS, /const historyStore = window\.MetisHistoryStore\.create\(\);/);
    assert.match(APP_JS, /window\.saveHistory = \(type, queryStr, dataObj, meta\) => historyStore\.save\(type, queryStr, dataObj, meta\);/);
    assert.match(APP_JS, /await historyStore\.clear\(\);/);
    assert.ok(!/initHistoryDB|mantisDB|MantisHistoryDB|getHistory\(/.test(APP_JS), 'không còn đường truy cập IndexedDB trực tiếp trong app.js');
});

test('app.js: performSearch lưu kèm đánh giá đúng với banner (có ngữ cảnh warninglist)', () => {
    assert.match(APP_JS, /window\.saveHistory\(actualType, requestIndicator, currentResults, \{ verdict: window\.MetisVerdict\?\.peek\(wrapper\) \}\)/);
});

test('app.js: performSearch chờ ngữ cảnh warninglist (có giới hạn thời gian) rồi mới chụp đánh giá để lưu', () => {
    // Ngữ cảnh warninglist về bất đồng bộ và có thể đổi banner (IP riêng: "độc hại" → "đáng ngờ"); chụp sớm thì chip lịch sử lệch banner.
    const flow = body('const warninglistReady = window.MetisWarninglist?.attach(wrapper, i, requestIndicator, actualType);', "ensureResultNavGroup(i, currentResults[i] || currentResults, 'success');");
    const wait = flow.indexOf('await Promise.race([');
    const save = flow.indexOf('window.saveHistory(');
    assert.ok(wait >= 0 && save > wait, 'chờ trước khi gọi saveHistory');
    assert.match(flow, /Promise\.resolve\(warninglistReady\)\.catch\(\(\) => null\)/, 'lời hứa của warninglist, lỗi cũng không làm hỏng việc lưu');
    const limit = /setTimeout\(resolve, (\d+)\)/.exec(flow);
    assert.ok(limit && Number(limit[1]) >= 500 && Number(limit[1]) <= 3000, 'giới hạn chờ hợp lý, không treo việc lưu khi warninglist chậm');
    assert.match(flow, /clearTimeout\(contextTimer\)/, 'không để lại bộ đếm giờ');
});

test('app.js: nút Xem nạp đúng một bản ghi theo id; đổi tab con xóa bộ lọc và ô nhập; gõ lọc không đọc lại IndexedDB', () => {
    const view = body("grid.querySelectorAll('.hist-rerun')", "grid.querySelectorAll('.hist-relookup')");
    assert.match(view, /getHistoryRecord\(meta\.id\)/);
    const sub = body("document.querySelectorAll('#history-subtabs .galaxy-subtab').forEach(btn => {", "document.getElementById('btn-clear-history')");
    assert.match(sub, /historyFilter\.query = '';/);
    assert.match(sub, /historyFilter\.level = '';/);
    assert.match(sub, /filterInput\.value = '';/, 'ô nhập cũng được xóa, nếu không chuỗi cũ còn hiện mà không còn tác dụng');
    const filter = body('(function initHistoryFilter()', "document.getElementById('btn-clear-history')");
    assert.match(filter, /renderHistoryGrid\(\{ reload: false \}\)/, 'lọc lại từ bộ nhớ, không đọc lại kho');
    const delay = /setTimeout\(\(\) => \{[\s\S]*?\}, (\d+)\);/.exec(filter);
    assert.ok(delay && Number(delay[1]) >= 50 && Number(delay[1]) <= 500, 'gõ liên tục được gộp lại sau một khoảng ngắn');
    const render = body('async function renderHistoryGrid(options)', "document.querySelectorAll('#history-subtabs .galaxy-subtab').forEach(btn => {");
    assert.match(render, /!reload && historyCache\.tab === historyActiveTab && historyCache\.items/, 'lọc lại dùng danh sách đã nạp');
});

test('app.js: renderHistoryGrid bỏ kết quả của lần vẽ cũ, dùng chip có nhãn chữ và dọn mức lọc khi tab không có đánh giá', () => {
    const whole = body('async function renderHistoryGrid(options)', "document.querySelectorAll('#history-subtabs .galaxy-subtab').forEach(btn => {");
    assert.match(whole, /const seq = \+\+historyRenderSeq;/);
    assert.ok((whole.match(/seq !== historyRenderSeq/g) || []).length >= 2, 'cả nhánh báo cáo AI và nhánh IOC đều kiểm tra');
    assert.match(whole, /historyVerdictChip\(verdictOf\(item\)\)/);
    assert.match(whole, /if \(!hasLevels\) historyFilter\.level = '';/, 'tab không có đánh giá thì ô chọn mức bị ẩn nên không được giữ mức lọc cũ');
    assert.match(whole, /text: window\.MetisHistory\.reportText/, 'báo cáo AI lọc theo đích, mã case, kết luận và tên tệp');
    const chip = body('function historyVerdictChip(', 'async function renderHistoryGrid(options)');
    assert.match(chip, /esc\(labels\[verdict\.level\]\)/, 'nhãn qua esc()');
    assert.match(chip, /esc\(verdict\.level\)/);
});

test('Lịch sử: lưới co được và thẻ tự xuống dòng ở màn hình hẹp (nút "Xem" và "Re-lookup" không bị cắt)', () => {
    // Cột `1fr` không co nhỏ hơn nội dung nên một IOC dài (băm 64 ký tự, tên miền dài) đẩy thẻ rộng ra ngoài màn hình điện thoại.
    const grid = /id="history-grid"[\s\S]{0,400}?grid-template-columns: ([^;]+);/.exec(INDEX_HTML);
    assert.ok(grid && grid[1].trim() === 'minmax(0, 1fr)', `cột lưới phải là minmax(0, 1fr), đang là ${grid && grid[1]}`);
    const render = body('async function renderHistoryGrid(options)', "document.querySelectorAll('#history-subtabs .galaxy-subtab').forEach(btn => {");
    const cards = render.split('\n').filter((line) => line.includes('class="galaxy-card"'));
    assert.strictEqual(cards.length, 2, 'thẻ IOC và thẻ báo cáo AI');
    cards.forEach((line) => assert.match(line, /flex-wrap: wrap;/, 'thẻ xuống dòng khi không đủ chỗ cho nút'));
    assert.strictEqual((render.match(/flex: 1 1 220px; min-width: 0;/g) || []).length, 2, 'cột thông tin có chiều rộng cơ sở để nút xuống dòng thay vì bóp nó về 0');
});

test('app.js: tên tệp báo cáo AI trong nút xóa được escape', () => {
    assert.ok(!/data-fname="\$\{item\.filename\}"/.test(APP_JS));
    assert.match(APP_JS, /data-fname="\$\{esc\(item\.filename\)\}"/);
});
