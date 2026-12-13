'use strict';
// Trang chủ: dải KPI và bảng "CVE Ưu Tiên Hàng Đầu". Các hàm dựng (homeKpiValues, homeKpiHtml, homeTopCvesHtml) nằm trong closure DOMContentLoaded của app.js nên được trích ra
// theo mốc dòng rồi chạy với escapeHtml THẬT. Dạng dữ liệu lấy từ POST /api/todays-intelligence (backend/todays_intelligence.py, test ở tests/test_todays_priority.py).
// Lỗi cũ cần chặn tái phát: giao diện từng đọc `stats.kev_count`, `stats.poc_count`, `intel.source_health` và `c.priority_label` mà backend không gửi, nên bốn ô KPI luôn bằng 0
// ("Nguồn OK" luôn 0/1) và mọi CVE mang nhãn P5. Bài "chỉ đọc các trường backend thật sự gửi" đối chiếu thẳng với mã nguồn backend để lỗi đó không lặp lại.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..', '..');
const lines = fs.readFileSync(path.join(ROOT, 'frontend', 'app.js'), 'utf8').split('\n');
const BACKEND = fs.readFileSync(path.join(ROOT, 'backend', 'todays_intelligence.py'), 'utf8');

function extract(header, closing) {
    const start = lines.findIndex((l) => l === header);
    assert.ok(start >= 0, `không thấy trong app.js: ${header}`);
    let end = start + 1;
    while (lines[end] !== closing) { end++; assert.ok(end < lines.length, `không thấy dòng đóng của: ${header}`); }
    return lines.slice(start, end + 1).join('\n');
}
const oneLine = (prefix) => {
    const found = lines.filter((l) => l.startsWith(prefix));
    assert.strictEqual(found.length, 1, `phải có đúng một dòng bắt đầu bằng: ${prefix}`);
    return found[0];
};

const KPI_SOURCE = extract('    function homeKpiValues(intel, sw) {', '    }');
const TOP_SOURCE = extract('    function homeTopCvesHtml(priorityCves) {', '    }');
const SOURCE = [
    extract('function escapeHtml(str) {', '}'),
    oneLine('    const homeCount = '),
    KPI_SOURCE,
    extract('    function homeKpiHtml(k) {', '    }'),
    TOP_SOURCE,
].join('\n');
const api = new Function(`${SOURCE}\nreturn { homeCount, homeKpiValues, homeKpiHtml, homeTopCvesHtml };`)();

const has = (html, needle) => assert.ok(html.includes(needle), `thiếu: ${needle}\n${html}`);
const lacks = (html, needle) => assert.ok(!html.includes(needle), `thừa: ${needle}\n${html}`);
// Mỗi ô: { cls, num, label } đọc lại từ HTML.
const tiles = (html) => [...html.matchAll(/<div class="home-kpi-tile([^"]*)" title="[^"]*"><div class="home-kpi-num">([^<]*)<\/div><div class="home-kpi-label">([^<]*)<\/div><\/div>/g)]
    .map((m) => ({ cls: m[1].trim(), num: m[2], label: m[3] }));
const tile = (html, label) => tiles(html).find((t) => t.label === label);

// Dạng dữ liệu thật của /api/todays-intelligence (rút gọn): chỉ những khóa mà giao diện đọc.
const INTEL = {
    stats: { cti_articles: 12, kev: 12, kev_last_7d: 5, pocs: 12, ransomware_victims: 30, actor_mentions: 4 },
    priority_cves: [
        { cve: 'CVE-2026-0001', priority_label: 'P1', exploit_stage: 'zero_day_suspected', sources: ['KEV', 'PoC'], poc_count: 3, epss: 0.97321, vendor: 'Acme', product: 'Gate', score: 175 },
        { cve: 'CVE-2026-0002', priority_label: 'P1', exploit_stage: 'n_day_exploited', sources: ['KEV'], poc_count: 1, epss: 0.5, vendor: 'Acme', product: '', score: 165 },
        { cve: 'CVE-2026-0003', priority_label: 'P2', exploit_stage: 'n_day_exploited', sources: ['KEV'], poc_count: 0, epss: null, vendor: '', product: 'Router', score: 60 },
        { cve: 'CVE-2026-0004', priority_label: 'P3', exploit_stage: 'n_day_poc', sources: ['PoC'], poc_count: 1, epss: 0.01, vendor: '', product: '', score: 35 },
        { cve: 'CVE-2026-0005', priority_label: 'P4', exploit_stage: '', sources: ['NVD'], poc_count: 0, epss: null, vendor: '', product: '', score: 10 },
        { cve: 'CVE-2026-0006', priority_label: 'P4', exploit_stage: '', sources: ['NVD'], poc_count: 0, epss: null, vendor: '', product: '', score: 10 },
    ],
    health: [
        { label: 'CTI', status: '3 recent', detail: '', ok: true }, { label: 'PoCIndex', status: 'loaded', detail: '', ok: true }, { label: 'KEV', status: '12 loaded', detail: '', ok: true },
        { label: 'ransomware.live', status: 'key missing', detail: '', ok: false }, { label: 'AI', status: 'not configured', detail: '', ok: false },
    ],
};

test('giao diện chỉ đọc các trường mà backend thật sự gửi', () => {
    const statsBlock = BACKEND.slice(BACKEND.indexOf('    stats = {'), BACKEND.indexOf('\n    }\n', BACKEND.indexOf('    stats = {')));
    assert.ok(statsBlock.includes('"kev_last_7d"'), 'không tìm thấy khối stats của build_dashboard');
    const readKeys = (source, variable) => [...new Set([...source.matchAll(new RegExp(`\\b${variable}\\.([A-Za-z_][A-Za-z0-9_]*)`, 'g'))].map((m) => m[1]))];
    for (const key of readKeys(KPI_SOURCE, 'stats')) assert.ok(statsBlock.includes(`"${key}":`), `stats.${key} không có trong khối stats của backend`);
    const dashboardKeys = BACKEND.slice(BACKEND.indexOf('def build_dashboard'));
    for (const key of readKeys(KPI_SOURCE, 'intel')) assert.ok(dashboardKeys.includes(`"${key}":`), `intel.${key} không có trong kết quả build_dashboard`);
    const rowBlock = BACKEND.slice(BACKEND.indexOf('def priority_cves'), BACKEND.indexOf('def correlations'));
    for (const key of [...readKeys(KPI_SOURCE, 'c'), ...readKeys(TOP_SOURCE, 'c')]) assert.ok(rowBlock.includes(`"${key}"`), `c.${key} không có trong dòng CVE ưu tiên của backend`);
    const healthBlock = BACKEND.slice(BACKEND.indexOf('def _health_item'), BACKEND.indexOf('def source_health'));
    for (const key of readKeys(KPI_SOURCE, 'h')) assert.ok(healthBlock.includes(`"${key}"`), `h.${key} không có trong mục health của backend`);
    // Tên cũ giao diện từng đọc nhầm.
    for (const wrong of ['kev_count', 'poc_count_24h', 'source_health', 'ransom_victims_24h']) lacks(KPI_SOURCE, wrong);
});

test('yêu cầu gửi đúng tên trường của TodaysIntelRequest: `range`, không phải `range_mode` (tên lạ bị backend bỏ qua)', () => {
    const MAIN = fs.readFileSync(path.join(ROOT, 'backend', 'main.py'), 'utf8');
    const model = MAIN.slice(MAIN.indexOf('class TodaysIntelRequest(BaseModel):'));
    assert.ok(/\n    range: str = "today"\n/.test(model.slice(0, model.indexOf('\nclass ', 10))), 'backend phải có trường range mặc định "today"');
    const calls = lines.filter((l) => l.includes("getJson('/api/todays-intelligence'"));
    assert.strictEqual(calls.length, 1);
    assert.ok(calls[0].includes("JSON.stringify({ range: 'today' })"), calls[0]);
    assert.ok(!calls[0].includes('range_mode'), calls[0]);
});

test('dữ liệu thật của backend ra đúng số trên từng ô', () => {
    const k = api.homeKpiValues(INTEL, { critical: 7, high: 21 });
    assert.deepStrictEqual(k, { p1: 2, p2: 1, zeroDay: 1, kevWeek: 5, pocs: 12, ransom: 30, swCritical: 7, swHigh: 21, srcOk: 3, srcTotal: 5 });
    const html = api.homeKpiHtml(k);
    assert.deepStrictEqual(tiles(html).map((t) => `${t.label}=${t.num}`), [
        'CVE P1=2', 'CVE P2=1', 'Nghi zero-day=1', 'KEV 7 ngày=5', 'PoC xu hướng=12', 'SW Critical=7', 'SW High=21', 'Nạn nhân RW=30', 'Nguồn OK=3/5',
    ]);
});

test('không tải được thì ô hiện "—" chứ không phải 0', () => {
    for (const [intel, sw] of [[null, null], [undefined, undefined], [[], 'x'], ['text', 5]]) {
        const k = api.homeKpiValues(intel, sw);
        assert.deepStrictEqual(k, { p1: null, p2: null, zeroDay: null, kevWeek: null, pocs: null, ransom: null, swCritical: null, swHigh: null, srcOk: null, srcTotal: null });
        const html = api.homeKpiHtml(k);
        assert.strictEqual(tiles(html).length, 9);
        assert.ok(tiles(html).every((t) => t.num === '—'), html);
        lacks(html, 'NaN'); lacks(html, 'undefined'); lacks(html, 'null');
    }
});

test('mỗi nguồn dữ liệu lỗi riêng: Today Intelligence lỗi không làm ô Software Watch thành "—" và ngược lại', () => {
    const onlySw = api.homeKpiHtml(api.homeKpiValues(null, { critical: 2, high: 3 }));
    assert.strictEqual(tile(onlySw, 'SW Critical').num, '2');
    assert.strictEqual(tile(onlySw, 'SW High').num, '3');
    assert.strictEqual(tile(onlySw, 'CVE P1').num, '—');
    const onlyIntel = api.homeKpiHtml(api.homeKpiValues(INTEL, null));
    assert.strictEqual(tile(onlyIntel, 'CVE P1').num, '2');
    assert.strictEqual(tile(onlyIntel, 'SW Critical').num, '—');
    assert.strictEqual(tile(onlyIntel, 'SW High').num, '—');
    const oneSw = api.homeKpiValues(INTEL, { critical: 4, high: null });
    assert.strictEqual(oneSw.swCritical, 4);
    assert.strictEqual(oneSw.swHigh, null);
});

test('số đếm hỏng (âm, NaN, chuỗi, thập phân) không bao giờ thành số lạ trên ô', () => {
    assert.strictEqual(api.homeCount(5), 5);
    assert.strictEqual(api.homeCount(0), 0);
    assert.strictEqual(api.homeCount(4.9), 4);
    for (const bad of [-1, NaN, Infinity, -Infinity, '5', null, undefined, {}, [], true]) assert.strictEqual(api.homeCount(bad), 0, String(bad));
    const k = api.homeKpiValues({ stats: { kev_last_7d: -3, pocs: '12', ransomware_victims: NaN }, priority_cves: [], health: [] }, { critical: -1, high: Infinity });
    assert.strictEqual(k.kevWeek, 0);
    assert.strictEqual(k.pocs, 0);
    assert.strictEqual(k.ransom, 0);
    assert.strictEqual(k.swCritical, 0, 'số âm không phải số đếm hợp lệ nên về 0');
    assert.strictEqual(k.swHigh, null, 'vô cực không phải số hữu hạn nên coi như không hỏi được');
});

test('dữ liệu rỗng nhưng hợp lệ: số 0 thật, nguồn chưa có danh sách thì "—"', () => {
    const k = api.homeKpiValues({}, { critical: 0, high: 0 });
    assert.deepStrictEqual(k, { p1: 0, p2: 0, zeroDay: 0, kevWeek: 0, pocs: 0, ransom: 0, swCritical: 0, swHigh: 0, srcOk: null, srcTotal: null });
    const html = api.homeKpiHtml(k);
    assert.strictEqual(tile(html, 'CVE P1').num, '0');
    assert.strictEqual(tile(html, 'Nguồn OK').num, '—');
    assert.strictEqual(tile(html, 'Nguồn OK').cls, '');
});

test('đếm theo nhãn và giai đoạn, bỏ qua dòng hỏng', () => {
    const k = api.homeKpiValues({ priority_cves: [null, 5, 'x', [], { priority_label: 'P1' }, { priority_label: 'p1' }, { priority_label: 'P2', exploit_stage: 'zero_day_suspected' }, { exploit_stage: 'zero_day_suspected' }, { exploit_stage: 'n_day_exploited' }] }, null);
    assert.strictEqual(k.p1, 1);
    assert.strictEqual(k.p2, 1);
    assert.strictEqual(k.zeroDay, 2);
});

test('"Nguồn OK" đếm đúng mục ok === true và đổi màu theo ngưỡng 70%', () => {
    const mk = (okCount, total) => ({ health: Array.from({ length: total }, (_, i) => ({ label: `s${i}`, status: 'x', detail: '', ok: i < okCount })) });
    assert.strictEqual(tile(api.homeKpiHtml(api.homeKpiValues(mk(7, 10), null)), 'Nguồn OK').cls, 'home-kpi-ok', '7/10 đúng bằng ngưỡng nên vẫn là ok');
    assert.strictEqual(tile(api.homeKpiHtml(api.homeKpiValues(mk(6, 10), null)), 'Nguồn OK').cls, 'home-kpi-warn');
    assert.strictEqual(tile(api.homeKpiHtml(api.homeKpiValues(mk(10, 10), null)), 'Nguồn OK').num, '10/10');
    assert.strictEqual(tile(api.homeKpiHtml(api.homeKpiValues(mk(0, 4), null)), 'Nguồn OK').cls, 'home-kpi-warn');
    const loose = api.homeKpiValues({ health: [{ ok: true }, { ok: 'true' }, { ok: 1 }, null, 'x', { ok: false }, {}] }, null);
    assert.deepStrictEqual([loose.srcOk, loose.srcTotal], [1, 5], 'chỉ ok === true mới là ok; phần tử không phải đối tượng bị bỏ');
});

test('ô SW Critical chỉ đỏ khi có cảnh báo', () => {
    assert.strictEqual(tile(api.homeKpiHtml(api.homeKpiValues(null, { critical: 3, high: 0 })), 'SW Critical').cls, 'home-kpi-danger');
    assert.strictEqual(tile(api.homeKpiHtml(api.homeKpiValues(null, { critical: 0, high: 9 })), 'SW Critical').cls, '');
    assert.strictEqual(tile(api.homeKpiHtml(api.homeKpiValues(null, null)), 'SW Critical').cls, '');
});

test('mỗi ô có lớp màu và gợi ý riêng', () => {
    const html = api.homeKpiHtml(api.homeKpiValues(INTEL, { critical: 1, high: 1 }));
    assert.deepStrictEqual(tiles(html).map((t) => t.cls), ['home-kpi-p1', 'home-kpi-p2', 'home-kpi-zero', 'home-kpi-kev', 'home-kpi-poc', 'home-kpi-danger', '', '', 'home-kpi-warn']);
    const hints = [...html.matchAll(/title="([^"]*)"/g)].map((m) => m[1]);
    assert.strictEqual(hints.length, 9);
    assert.strictEqual(new Set(hints).size, 9, 'mỗi ô một gợi ý riêng');
    assert.ok(hints.every((h) => h.length > 15), 'gợi ý phải đủ nghĩa');
});

test('bảng CVE ưu tiên: nhãn, chip, EPSS và nhà cung cấp lấy đúng từ dữ liệu', () => {
    const html = api.homeTopCvesHtml(INTEL.priority_cves);
    const rows = [...html.matchAll(/<tr>\s*<td>(.*?)<\/td>\s*<td>(.*?)<\/td>\s*<td>(.*?)<\/td>\s*<td>(.*?)<\/td>\s*<\/tr>/gs)].map((m) => m.slice(1, 5));
    assert.strictEqual(rows.length, 5, 'chỉ 5 dòng đầu');
    has(html, '<div class="home-top-cves-title">CVE Ưu Tiên Hàng Đầu</div>');
    has(html, '<table class="home-cve-table">');
    has(html, '<th>CVE</th><th>Độ ưu tiên</th><th>EPSS</th><th>Nhà cung cấp / Sản phẩm</th>');
    const [first, second, third, fourth, fifth] = rows;
    has(first[0], 'href="https://nvd.nist.gov/vuln/detail/CVE-2026-0001"');
    has(first[0], 'target="_blank" rel="noopener noreferrer" class="home-cve-link">CVE-2026-0001</a>');
    has(first[1], '<span class="priority-badge priority-p1">P1</span>');
    has(first[1], 'poc-chip is-kev');
    has(first[1], 'poc-chip is-zero-day');
    has(first[1], 'Nghi zero-day');
    has(first[1], 'poc-chip is-poc');
    assert.strictEqual(first[2], '97.3%');
    assert.strictEqual(first[3], 'Acme / Gate');
    has(second[1], 'priority-p1');
    lacks(second[1], 'is-zero-day');
    has(second[1], 'is-kev');
    assert.strictEqual(second[3], 'Acme', 'thiếu sản phẩm thì không có dấu gạch chéo thừa');
    has(third[1], 'priority-p2');
    lacks(third[1], 'is-poc');
    assert.strictEqual(third[2], '—');
    assert.strictEqual(third[3], 'Router', 'thiếu nhà cung cấp thì không có dấu gạch chéo đứng đầu');
    has(fourth[1], 'priority-p3');
    lacks(fourth[1], 'is-kev');
    has(fourth[1], 'is-poc');
    has(fifth[1], 'priority-p4');
    lacks(fifth[1], 'poc-chip');
    assert.strictEqual(fifth[3], '');
    lacks(html, 'CVE-2026-0006');
});

test('nhãn thiếu hoặc lạ hiện "—" với màu xám, không bịa ra P5', () => {
    for (const label of [undefined, null, '', 'P5', 'p1', 'P0', 'X', 1, ['P1'], 'P12', 'XP1', 'P1x', ' P1', 'P1 ', 'P1\n', '<b>P1</b>']) {
        const html = api.homeTopCvesHtml([{ cve: 'CVE-2026-1111', priority_label: label }]);
        has(html, '<span class="priority-badge priority-p5">—</span>');
        lacks(html, '>P5<');
    }
});

test('chip chỉ hiện khi có căn cứ', () => {
    const chips = (row) => api.homeTopCvesHtml([{ cve: 'CVE-2026-1112', priority_label: 'P1', ...row }]);
    lacks(chips({ sources: ['PoC'] }), 'is-kev');
    lacks(chips({ sources: 'KEV' }), 'is-kev');
    lacks(chips({}), 'is-kev');
    has(chips({ sources: ['NVD', 'KEV'] }), 'is-kev');
    lacks(chips({ exploit_stage: 'n_day_exploited' }), 'is-zero-day');
    lacks(chips({ exploit_stage: ['zero_day_suspected'] }), 'is-zero-day');
    has(chips({ exploit_stage: 'zero_day_suspected' }), 'is-zero-day');
    lacks(chips({ poc_count: 0 }), 'is-poc');
    lacks(chips({ poc_count: 'x' }), 'is-poc');
    lacks(chips({ poc_count: -1 }), 'is-poc');
    has(chips({ poc_count: 2 }), 'is-poc');
});

test('EPSS: chỉ số thật trong [0, 1] mới hiện, định dạng một chữ số thập phân', () => {
    const epss = (value) => api.homeTopCvesHtml([{ cve: 'CVE-2026-1113', priority_label: 'P2', epss: value }]).match(/<td>([^<]*)<\/td>\s*<td><\/td>/)[1];
    assert.strictEqual(epss(0.5), '50.0%');
    assert.strictEqual(epss(1), '100.0%');
    assert.strictEqual(epss(0.00123), '0.1%');
    assert.strictEqual(epss(0), '0.0%');
    for (const bad of [null, undefined, '0.5', NaN, Infinity, -0.1, 1.5, 50, {}, [], true]) assert.strictEqual(epss(bad), '—', String(bad));
});

test('mọi chuỗi từ backend đều bị thoát: không tạo thẻ, không thoát khỏi thuộc tính href', () => {
    const evil = '"><img src=x onerror=alert(1)>';
    const html = api.homeTopCvesHtml([{ cve: `CVE-2026-9999${evil}`, priority_label: 'P1', vendor: `<b>v</b>${evil}`, product: `<i>p</i>${evil}`, sources: ['KEV'] }]);
    lacks(html, '<img');
    lacks(html, '<b>');
    lacks(html, '<i>');
    lacks(html, 'onerror=alert(1)>');
    has(html, '&lt;b&gt;v&lt;/b&gt;');
    const href = html.match(/href="([^"]*)"/)[1];
    assert.ok(!/[<>"]/.test(href), href);
    assert.ok(href.startsWith('https://nvd.nist.gov/vuln/detail/CVE-2026-9999'), href);
});

test('nhà cung cấp và sản phẩm không phải chuỗi thì bị bỏ, không in "5" hay "[object Object]"', () => {
    const cell = (vendor, product) => api.homeTopCvesHtml([{ cve: 'CVE-2026-0001', priority_label: 'P4', vendor, product }]).match(/<td>([^<]*)<\/td>\s*<\/tr>/)[1];
    assert.strictEqual(cell(5, { a: 1 }), '');
    assert.strictEqual(cell(['x'], true), '');
    assert.strictEqual(cell('Acme', 7), 'Acme');
    assert.strictEqual(cell(null, 'Gate'), 'Gate');
    assert.strictEqual(cell('Acme', 'Gate'), 'Acme / Gate');
});

test('mọi lớp CSS mà dải KPI và bảng dùng đều có luật trong styles.css (không có ô hay chip "trơ")', () => {
    const css = fs.readFileSync(path.join(ROOT, 'frontend', 'styles.css'), 'utf8');
    const html = api.homeKpiHtml(api.homeKpiValues(INTEL, { critical: 1, high: 1 }))
        + [1, 2, 3, 4, 5].map((n) => api.homeTopCvesHtml([{ cve: `CVE-2026-0${n}`, priority_label: `P${n}`, sources: ['KEV'], exploit_stage: 'zero_day_suspected', poc_count: 1, epss: 0.5 }])).join('')
        + api.homeKpiHtml(api.homeKpiValues(null, null))
        + api.homeKpiHtml(api.homeKpiValues({ stats: {}, priority_cves: [], health: [{ ok: true }, { ok: true }] }, { critical: 0, high: 0 }));
    const classes = new Set([...html.matchAll(/class="([^"]+)"/g)].flatMap((m) => m[1].split(/\s+/)).filter(Boolean));
    for (const needed of ['home-kpi-tile', 'home-kpi-num', 'home-kpi-label', 'home-kpi-p1', 'home-kpi-p2', 'home-kpi-zero', 'home-kpi-kev', 'home-kpi-poc', 'home-kpi-danger', 'home-kpi-warn', 'home-kpi-ok',
        'home-top-cves-title', 'home-cve-table', 'home-cve-link', 'priority-badge', 'priority-p1', 'priority-p2', 'priority-p3', 'priority-p4', 'priority-p5', 'poc-chip', 'is-kev', 'is-zero-day', 'is-poc']) {
        assert.ok(classes.has(needed), `HTML dựng ra không dùng lớp ${needed}`);
    }
    for (const name of classes) {
        assert.ok(new RegExp(`\\.${name}(?![\\w-])`).test(css), `styles.css không có luật cho lớp .${name}`);
    }
    const rule = (selector) => {
        const found = css.split('\n').filter((line) => line.includes(selector));
        assert.ok(found.length >= 1, `thiếu luật ${selector}`);
        return found.join('\n');
    };
    assert.match(rule('.home-kpi-zero'), /var\(--danger\)/, 'ô nghi zero-day màu nguy hiểm');
    assert.match(rule('.poc-chip.is-zero-day'), /background: var\(--danger\)/, 'chip zero-day nền đỏ đặc để nổi hơn chip KEV');
    assert.match(rule('.poc-chip.is-zero-day'), /color: var\(--bg-main\)/, 'chữ tối trên nền đỏ đặc (cùng màu với nền thì không đọc được)');
    assert.match(rule('.poc-chip.is-poc'), /var\(--highlight\)/, 'chip PoC màu hổ phách');
    assert.match(rule('.home-cve-table .poc-chip'), /font-size: 0\.65rem/, 'chip trong bảng nhỏ hơn chip ở trang PoC');
    assert.match(rule('.home-cve-table .poc-chip'), /white-space: nowrap/, 'chip không gãy chữ giữa chừng ("NGHI ZERO-" / "DAY")');
    assert.match(rule('.home-cve-link'), /white-space: nowrap/, 'mã CVE không bị ngắt thành nhiều dòng');
});

test('lưới KPI đủ chỗ cho mọi ô trên một hàng trong khung .home-dashboard (không có ô mồ côi ở hàng hai)', () => {
    const css = fs.readFileSync(path.join(ROOT, 'frontend', 'styles.css'), 'utf8');
    const line = (start) => { const found = css.split('\n').filter((l) => l.startsWith(start)); assert.strictEqual(found.length, 1, `cần đúng một luật ${start}`); return found[0]; };
    const grid = line('.home-kpi-grid {');
    const dash = line('.home-dashboard {');
    const min = Number(grid.match(/minmax\((\d+)px/)[1]);
    const gap = Number(grid.match(/gap: (\d+)px/)[1]);
    const maxWidth = Number(dash.match(/max-width: (\d+)px/)[1]);
    const sidePadding = Number(dash.match(/padding: \d+px (\d+)px/)[1]);
    const tiles = (api.homeKpiHtml(api.homeKpiValues(INTEL, { critical: 1, high: 1 })).match(/class="home-kpi-tile/g) || []).length;
    assert.strictEqual(tiles, 9);
    assert.match(dash, /width: 100%/, 'cha .mantis-home-pane là flex cột: không có width thì margin auto làm khung co theo nội dung (bảng ngắn → lưới KPI chỉ còn 4 ô/hàng)');
    const need = tiles * min + (tiles - 1) * gap;
    const room = maxWidth - 2 * sidePadding;
    assert.ok(need <= room, `${tiles} ô x ${min}px + khoảng cách = ${need}px nhưng khung chỉ rộng ${room}px: ô cuối rớt xuống hàng hai`);
});

test('danh sách rỗng, hỏng hoặc có dòng hỏng', () => {
    for (const bad of [undefined, null, [], 'x', 5, {}, [null], [5], ['CVE-2026-0001'], [{}], [{ cve: '' }], [{ cve: 5 }], [[]]]) {
        const html = api.homeTopCvesHtml(bad);
        assert.strictEqual(html, '<div class="home-top-cves-empty">Chưa có dữ liệu CVE hôm nay</div>', JSON.stringify(bad));
    }
    const mixed = api.homeTopCvesHtml([null, 7, { cve: 'CVE-2026-0007', priority_label: 'P4' }, 'x']);
    has(mixed, 'CVE-2026-0007');
    assert.strictEqual((mixed.match(/<tr>\s*<td>/g) || []).length, 1, 'chỉ dòng hợp lệ mới thành hàng');
});

test('dòng hỏng nằm ở đầu danh sách không làm bảng mất dòng: vẫn đủ 5 dòng hợp lệ đầu tiên', () => {
    const valid = [1, 2, 3, 4, 5, 6, 7].map((n) => ({ cve: `CVE-2026-000${n}`, priority_label: 'P4' }));
    const html = api.homeTopCvesHtml([null, { cve: '' }, 'x', ...valid]);
    assert.strictEqual((html.match(/<tr>\s*<td>/g) || []).length, 5);
    has(html, 'CVE-2026-0001');
    has(html, 'CVE-2026-0005');
    lacks(html, 'CVE-2026-0006');
});
