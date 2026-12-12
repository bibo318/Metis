'use strict';
// renderCymruMHR nằm trong closure DOMContentLoaded của app.js nên được trích ra theo mốc dòng rồi chạy với stub.
// Team Cymru MHR cho biết % CSDL chống virus báo một hash (MD5/SHA-1): đó là tín hiệu, KHÔNG phải kết luận (MD5 của tệp rỗng từng có bản ghi 91%),
// nên thẻ phải nói rõ điều đó, ghi điều khoản (miễn phí cho mục đích phi thương mại) và chỉ cho chuỗi từ bên ngoài vào trang dưới dạng văn bản đã thoát.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const lines = fs.readFileSync(path.join(__dirname, '..', '..', 'frontend', 'app.js'), 'utf8').split('\n');

function extract(header, closing = '    };') {
    const start = lines.findIndex((l) => l === header);
    assert.ok(start > 0, `không thấy trong app.js: ${header}`);
    let end = start + 1;
    while (lines[end] !== closing) end++;
    return lines.slice(start, end + 1).join('\n');
}

// Giống esc() thật: innerHTML của text node, chỉ thoát & < > (KHÔNG thoát dấu nháy).
const esc = (s) => (s === undefined || s === null ? '' : String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'));
const render = new Function('esc', 'renderError', 'renderNoData',
    `${extract('    const renderCymruMHR = (data) => {')}\nreturn renderCymruMHR;`)(esc, (e) => `[ERROR:${esc(e)}]`, (m) => `[NODATA:${esc(m)}]`);
const statusRank = new Function(`${extract('    const getResultStatusRank = (card) => {')}\nreturn getResultStatusRank;`)();
const fakeCard = (html) => ({
    innerText: html.replace(/<[^>]*>/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim(),
    classList: { contains: () => false },
    querySelector: () => null,
    querySelectorAll: (selector) => (selector === '.hash-intel-empty' ? (html.match(/class="hash-intel-empty"/g) || []) : []),
});

const has = (html, needle) => assert.ok(html.includes(needle), `thiếu: ${needle}\n${html}`);
const lacks = (html, needle) => assert.ok(!html.includes(needle), `thừa: ${needle}\n${html}`);

// verdict.js chạy trong một realm vm riêng (không cần DOM cho phần compute): dùng nó làm chuẩn để màu thẻ không mâu thuẫn với banner.
const verdictWindow = {};
vm.runInContext(fs.readFileSync(path.join(__dirname, '..', '..', 'frontend', 'verdict.js'), 'utf8'),
    vm.createContext({ window: verdictWindow, document: {}, Object, Array, Number, String, JSON, Math, WeakMap, Promise }));
const bannerLevel = (pct) => verdictWindow.MetisVerdict.compute({ type: 'hash', cymru_mhr: { found: true, detection_percent: pct } }).level;

// "Bây giờ" cố định để câu "N ngày trước" không phụ thuộc đồng hồ máy chạy test.
const NOW = Date.parse('2026-12-12T00:00:00Z');
const atNow = (fn) => {
    const real = Date.now;
    Date.now = () => NOW;
    try { return fn(); } finally { Date.now = real; }
};
const found = (percent, extra = {}) => ({
    source: 'Team Cymru MHR', hash: '44d88612fea8a8f36de82e1278abb02f', hash_type: 'md5', found: true, detection_percent: percent,
    last_seen: '2026-12-08T19:44:25Z', resolver: 'Cloudflare', service_url: 'https://team-cymru.com/community-services/mhr/', ...extra,
});

test('lỗi và dữ liệu rỗng hoặc thiếu tỷ lệ phát hiện', () => {
    assert.strictEqual(render(null), '[NODATA:Không có dữ liệu Team Cymru MHR]');
    assert.strictEqual(render({ error: 'Team Cymru MHR: DNS lookup failed (Cloudflare timed out; Google HTTP 500)' }),
        '[ERROR:Team Cymru MHR: DNS lookup failed (Cloudflare timed out; Google HTTP 500)]');
    assert.strictEqual(render({ source: 'Team Cymru MHR' }), '[NODATA:Không có dữ liệu Team Cymru MHR]');
    assert.strictEqual(render({ found: 'true', detection_percent: 90 }), '[NODATA:Không có dữ liệu Team Cymru MHR]', 'found phải đúng là true');
    for (const bad of [undefined, null, '', '   ', 'abc', {}, [], [5], true, false, NaN, Infinity, -Infinity]) {
        assert.strictEqual(render(found(bad)), '[NODATA:Không có dữ liệu Team Cymru MHR]', `detection_percent ${String(bad)}`);
    }
});

test('chưa có bản ghi: không có nghĩa là an toàn, nói rõ hash đi qua đâu và điều khoản', () => {
    const html = render({ source: 'Team Cymru MHR', hash: 'b'.repeat(32), hash_type: 'md5', found: false, resolver: 'Google' });
    has(html, 'class="hash-intel-empty"');
    has(html, 'chưa có trong Malware Hash Registry của Team Cymru');
    has(html, 'không có nghĩa là tệp an toàn');
    has(html, 'href="https://team-cymru.com/community-services/mhr/" target="_blank" rel="noopener"');
    has(html, 'truy vấn qua DNS-over-HTTPS của Google');
    has(html, 'Miễn phí cho mục đích phi thương mại');
    has(render({ found: false }), 'truy vấn qua DNS.');
    // tên điểm cuối lạ không được lọt vào trang
    const odd = render({ found: false, resolver: '<img src=x onerror=alert(1)>' });
    lacks(odd, '<img');
    has(odd, 'truy vấn qua DNS.');
    lacks(render({ found: false, resolver: 'a'.repeat(40) }), 'aaaa');
});

test('có bản ghi: hash, loại hash, tỷ lệ, lần thấy cuối (kèm "bao lâu trước"), điều khoản và lời nhắc không phải kết luận', () => {
    const html = atNow(() => render(found(97)));
    has(html, '44d88612fea8a8f36de82e1278abb02f');
    has(html, '>MD5<');
    has(html, '97% CSDL chống virus báo');
    has(html, '97% của hơn 30 CSDL');
    has(html, 'Thấy lần cuối');
    has(html, '2026-12-08 (3 ngày trước)');
    has(html, 'Tỷ lệ phát hiện không phải kết luận');
    has(html, 'qua DNS-over-HTTPS của Cloudflare');
    has(html, 'Miễn phí cho mục đích phi thương mại');
    lacks(html, 'Tỷ lệ thấp');
    has(atNow(() => render(found(50, { hash_type: 'sha1', hash: 'c'.repeat(40) }))), '>SHA-1<');
    lacks(atNow(() => render(found(50, { hash_type: 'sha256' }))), 'border-radius:10px;padding:1px 7px;">', 'loại hash lạ thì không hiện nhãn');
});

test('màu theo tỷ lệ khớp mức banner đọc từ cùng tỷ lệ: xám (yếu/không), vàng (đáng ngờ), cam (độc hại), đỏ từ 50%', () => {
    const tone = (pct) => (atNow(() => render(found(pct))).match(/color:(#[0-9a-f]{6});padding:3px 12px/) || [])[1];
    const expected = (pct) => {
        const level = bannerLevel(pct);
        if (level === 'suspicious') return '#eab308';
        if (level === 'malicious') return pct >= 50 ? '#ef4444' : '#f97316';
        return '#94a3b8';
    };
    for (let pct = 0; pct <= 100; pct++) assert.strictEqual(tone(pct), expected(pct), `${pct}% (banner: ${bannerLevel(pct)})`);
    // ranh giới cụ thể, để đổi ngưỡng ở verdict.js phải sửa cả thẻ
    for (const [pct, level, color] of [[0, 'clear', '#94a3b8'], [7, 'weak', '#94a3b8'], [8, 'suspicious', '#eab308'], [15, 'suspicious', '#eab308'],
        [16, 'malicious', '#f97316'], [49, 'malicious', '#f97316'], [50, 'malicious', '#ef4444'], [100, 'malicious', '#ef4444']]) {
        assert.strictEqual(tone(pct), color, `${pct}%`);
        if (pct > 0) assert.strictEqual(bannerLevel(pct), level, `banner ${pct}%`);
    }
});

test('ghi chú theo tỷ lệ: 0% và dưới 8% nói đây thường là cảnh báo sai; từ 8% thì không', () => {
    const zero = atNow(() => render(found(0)));
    has(zero, '0% CSDL chống virus báo');
    has(zero, 'đã có bản ghi nhưng chưa CSDL chống virus nào báo'.replace('đã', 'Hash đã'));
    const low = atNow(() => render(found(5)));
    has(low, 'Tỷ lệ thấp');
    has(low, 'cảnh báo sai hoặc phần mềm không mong muốn');
    lacks(low, 'chưa CSDL chống virus nào báo');
    has(atNow(() => render(found(7))), 'Tỷ lệ thấp');
    for (const pct of [8, 16, 20, 55, 100]) lacks(atNow(() => render(found(pct))), 'Tỷ lệ thấp');   // từ 8% banner đã coi là "đáng ngờ" nên thẻ không nói "thấp"
    for (const pct of [0, 5, 20, 100]) has(atNow(() => render(found(pct))), 'Tỷ lệ phát hiện không phải kết luận');
});

test('tỷ lệ ngoài 0-100 bị kẹp, số dạng chuỗi hay lẻ được làm tròn', () => {
    has(atNow(() => render(found(150))), '100% CSDL chống virus báo');
    has(atNow(() => render(found(-5))), '0% CSDL chống virus báo');
    has(atNow(() => render(found('55'))), '55% CSDL chống virus báo');
    has(atNow(() => render(found(54.6))), '55% CSDL chống virus báo');
});

test('"bao lâu trước": hôm nay, ngày, tháng, năm; mốc ở tương lai hay sai dạng thì chỉ hiện ngày hoặc không hiện', () => {
    const seen = (iso) => atNow(() => render(found(80, { last_seen: iso })));
    has(seen('2026-12-11T20:00:00Z'), '2026-12-11 (hôm nay)');
    has(seen('2026-12-02T00:00:00Z'), '2026-12-02 (10 ngày trước)');
    has(seen('2026-10-14T00:00:00Z'), '2026-10-14 (59 ngày trước)');
    has(seen('2026-10-13T00:00:00Z'), '2026-10-13 (2 tháng trước)');
    has(seen('2025-07-20T23:18:28Z'), '2025-07-20 (17 tháng trước)');   // 509 ngày
    has(seen('2015-10-16T18:06:29Z'), '2015-10-16 (11 năm trước)');
    has(seen('2026-12-20T00:00:00Z'), '>2026-12-20</div>');                   // ở tương lai: chỉ hiện ngày, không "(hôm nay)" hay "(... trước)"
    // Các mốc chuyển đơn vị: 1 ngày, 59/60 ngày (ngày → tháng), 729/730 ngày (tháng → năm), làm tròn xuống ở năm.
    const daysAgo = (n) => new Date(NOW - n * 86400000).toISOString();
    has(seen(daysAgo(0.5)), '(hôm nay)');
    has(seen(daysAgo(1)), '(1 ngày trước)');
    has(seen(daysAgo(59)), '(59 ngày trước)');
    has(seen(daysAgo(60)), '(2 tháng trước)');
    has(seen(daysAgo(729)), '(24 tháng trước)');
    has(seen(daysAgo(730)), '(2 năm trước)');
    has(seen(daysAgo(1000)), '(2 năm trước)');                                 // 2,74 năm: cắt xuống, không làm tròn lên 3
    for (const bad of ['', null, undefined, 'abc', 20261208, {}, '2026-12-08', '12/08/2026', ['2026-12-08T19:44:25Z'], { toString: () => '2026-12-08T19:44:25Z' }]) {
        lacks(seen(bad), 'Thấy lần cuối');
    }
});

test('chuỗi do bên ngoài kiểm soát không thoát được khỏi văn bản hay thuộc tính', () => {
    const evil = '<img src=x onerror=alert(1)>';
    const html = atNow(() => render(found(80, { hash: evil, hash_type: evil, resolver: evil, last_seen: `2026-12-08T00:00:00Z${evil}` })));
    lacks(html, '<img');
    has(html, '&lt;img src=x onerror=alert(1)&gt;');
    lacks(html, 'onerror=alert(1)>');
    const tags = [...html.matchAll(/<(\w+)([^>]*)>/g)].filter((m) => /onerror|alert/.test(m[2]));
    assert.deepStrictEqual(tags, []);
});

test('dữ liệu sai hình dạng không làm thẻ bị lỗi', () => {
    for (const raw of [{ found: true, detection_percent: 50 }, { found: true, detection_percent: 50, hash: 5, hash_type: [], last_seen: {}, resolver: 7 },
        { found: false, resolver: {} }, found(50, { last_seen: NaN })]) {
        let html;
        assert.doesNotThrow(() => { html = atNow(() => render(raw)); }, JSON.stringify(raw));
        assert.strictEqual(typeof html, 'string');
    }
});

test('chấm trạng thái tab nguồn: có bản ghi → "Có kết quả" (0), chưa có bản ghi → "Không tìm thấy" (2)', () => {
    assert.strictEqual(statusRank(fakeCard(atNow(() => render(found(97))))), 0);
    assert.strictEqual(statusRank(fakeCard(atNow(() => render(found(0))))), 0);
    assert.strictEqual(statusRank(fakeCard(render({ found: false, hash: 'b'.repeat(32) }))), 2);
});

test('đấu nối trong app.js: nguồn dự phòng chỉ ở tab hash, nhãn, tóm tắt AI, thứ tự tab, danh mục và dựng thẻ', () => {
    const app = lines.join('\n');
    // 1) danh sách nguồn dự phòng: chỉ tab hash
    const listOf = (name) => app.slice(app.indexOf(`        ${name}: [`), app.indexOf(`        ${name}: [`) + 200000).split('\n        ],')[0];
    assert.match(listOf('hash'), /\{ id: 'cymru_mhr', label: 'Team Cymru MHR', icon: 'fa-solid fa-biohazard', key: null \}/);
    for (const other of ['ip', 'domain', 'url']) assert.ok(!listOf(other).includes("id: 'cymru_mhr'"), `MHR chỉ dành cho hash, không thuộc ${other}`);
    // 2) dựng thẻ → tiêu đề phải được getResultSourceName đổi thành đúng nhãn mà các bảng kia dùng
    const card = app.match(/if \(data\.cymru_mhr\) \{\s+hasData = true;\s+wrapper\.appendChild\(createIntelCard\('([^']+)', '([^']+)', renderCymruMHR\(data\.cymru_mhr\)\)\);\s+\}/);
    assert.ok(card, 'không thấy khối dựng thẻ Team Cymru MHR');
    const [, title, cardIcon] = card;
    assert.strictEqual(cardIcon, 'fa-solid fa-biohazard');
    const nameOf = new Function(`${extract('    const getResultSourceName = (titleText) => {')}\nreturn getResultSourceName;`)();
    const label = nameOf(title);
    assert.strictEqual(label, 'Team Cymru MHR', 'nhãn tab nguồn trùng nhãn ở bộ chọn nguồn');
    const keys = new Function(`${extract('    const PROVIDER_AI_SOURCE_KEYS = {')}\nreturn PROVIDER_AI_SOURCE_KEYS;`)();
    assert.deepStrictEqual(keys[label], ['cymru_mhr'], 'tóm tắt AI từng thẻ lấy đúng khóa dữ liệu');
    assert.deepStrictEqual(keys['CIRCL hashlookup'], ['circl_hashlookup']);
    const order = new Function(`${extract('    const RESULT_SOURCE_ORDER = [', '    ];')}\nreturn RESULT_SOURCE_ORDER;`)();
    assert.strictEqual(order.filter((x) => x === label).length, 1);
    assert.strictEqual(order.indexOf(label), order.indexOf('CIRCL hashlookup') + 1, 'đứng ngay sau thẻ CIRCL hashlookup');
    // 3) danh mục nguồn
    assert.match(app, /\n        cymru_mhr: 'malware',\n/);
    // 4) không nguồn nào khác bị bắt nhầm sang nhãn này, và nhãn này không bị nhánh khác nuốt
    for (const other of ['VirusTotal Report', 'MalwareBazaar Details', 'CIRCL hashlookup', 'Hybrid Analysis', 'Malware.News', 'ThreatFox']) assert.notStrictEqual(nameOf(other), label, other);
    assert.strictEqual(nameOf('Team Cymru MHR'), 'Team Cymru MHR');
    // Tiêu đề có thêm hậu tố hoặc viết gọn vẫn về cùng một tab nguồn (nhánh riêng của MHR trong getResultSourceName, không rơi xuống nhánh mặc định).
    assert.strictEqual(nameOf('Team Cymru MHR (SHA-1)'), 'Team Cymru MHR');
    assert.strictEqual(nameOf('Cymru MHR'), 'Team Cymru MHR');
});
