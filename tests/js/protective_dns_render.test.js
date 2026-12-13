'use strict';
// renderProtectiveDns nằm trong closure DOMContentLoaded của app.js nên được trích ra theo mốc dòng rồi chạy với stub.
// Protective DNS hỏi bộ giải DNS lọc mã độc của Cloudflare (security.cloudflare-dns.com, 1.1.1.2) qua DNS-over-HTTPS: tên miền bị chặn khi bộ giải này trả 0.0.0.0 (kèm Extended DNS Error)
// trong khi bộ giải không lọc trả địa chỉ thật. Điều bắt buộc của thẻ: "bị chặn" là kết quả thật (không được mang khối .hash-intel-empty), còn "không bị chặn", "chưa kết luận được", tên bị bỏ qua
// và không phải tên miền đều là "trống" và KHÔNG được đọc thành an toàn; mọi chuỗi là dữ liệu của bên thứ ba nên chỉ vào trang dưới dạng văn bản đã thoát; liên kết pivot chỉ dựng cho địa chỉ IPv4
// đúng dạng và chỉ NẠP chỉ báo vào ô tìm kiếm.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..', '..');
const lines = fs.readFileSync(path.join(ROOT, 'frontend', 'app.js'), 'utf8').split('\n');

function extract(header, closing = '    };') {
    const start = lines.findIndex((l) => l === header);
    assert.ok(start > 0, `không thấy trong app.js: ${header}`);
    let end = start + 1;
    while (lines[end] !== closing) end++;
    return lines.slice(start, end + 1).join('\n');
}
function grabLine(prefix) {
    const line = lines.find((l) => l.startsWith(prefix));
    assert.ok(line, `không thấy trong app.js: ${prefix}`);
    return line;
}

// Giống esc() thật: innerHTML của text node, chỉ thoát & < > (KHÔNG thoát dấu nháy).
const esc = (s) => (s === undefined || s === null ? '' : String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'));
const code = [
    extract('    const scanText = (value, max = 200, depth = 0) => {'),
    grabLine('    const scanDim = '),
    grabLine('    const scanTable = '),
    grabLine('    const isNotFoundMessage = '),
    grabLine('    const isQuotaMessage = '),
    extract('    const isEmptyResultError = (data) => {'),
    extract('    const renderSourceFailure = (data, emptyMessage) => {'),
    extract('    const renderProtectiveDns = (data) => {'),
    'return { renderProtectiveDns };',
].join('\n');
const { renderProtectiveDns: render } = new Function('esc', 'renderError', 'renderNoData', code)(esc, (e) => `[ERROR:${esc(e)}]`, (m) => `[NODATA:${esc(m)}]`);

const statusRank = new Function(`${extract('    const getResultStatusRank = (card) => {')}\nreturn getResultStatusRank;`)();
// Giống DOM thật ở những chỗ getResultStatusRank quan tâm: dòng bảng hoặc liên kết pivot là "kết quả cụ thể", khối .hash-intel-empty là "trống".
const fakeCard = (html) => ({
    innerText: html.replace(/<[^>]*>/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim(),
    classList: { contains: () => false },
    querySelector: (selector) => {
        if (selector.includes('table tbody tr')) return /<tbody><tr>/.test(html) || html.includes('class="pivot-link"') ? {} : null;
        if (selector === '.provider-error') return html.includes('provider-error') ? {} : null;
        return null;
    },
    querySelectorAll: (selector) => (selector === '.hash-intel-empty' ? (html.match(/class="hash-intel-empty"/g) || []) : []),
});

const has = (html, needle) => assert.ok(html.includes(needle), `thiếu: ${needle}\n${html}`);
const lacks = (html, needle) => assert.ok(!html.includes(needle), `thừa: ${needle}\n${html}`);
// Thẻ HTML nào mang thuộc tính sự kiện (onerror=, onmouseover=...): phải rỗng. Giá trị nằm trong dấu nháy kép (đã thoát) chỉ là văn bản nên được bỏ trước khi so.
const activeTags = (html) => (html.match(/<[^>]+>/g) || []).filter((tag) => /\son[a-z]+\s*=/i.test(tag.replace(/"[^"]*"/g, '""')));
const tags = (html) => [...new Set((html.match(/<([a-z][a-z0-9]*)/gi) || []).map((t) => t.slice(1).toLowerCase()))].sort();
const SAFE_TAGS = ['a', 'b', 'div', 'i', 'span'];
const pivots = (html) => [...html.matchAll(/<a href="#" class="pivot-link" data-type="([a-z]+)" data-indicator="([^"]*)"/g)].map((m) => [m[1], m[2]]);
const textOf = (html) => html.replace(/<[^>]*>/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim();

const SOURCE = 'Protective DNS';
const NODATA = '[NODATA:Không có dữ liệu Protective DNS]';
const CF_TEST = 'malware.testcategory.com';

// Dạng dữ liệu của query_protective_dns (backend): lấy từ tests/test_protective_dns.py.
const BLOCKED = {
    source: SOURCE, domain: CF_TEST, found: true, blocked: true, verdict: 'blocked', resolver: 'Cloudflare Security (1.1.1.2)',
    basis: 'extended_dns_error', resolver_note: 'EDE(16): Censored', status: 'NOERROR', answers: ['0.0.0.0'],
    unfiltered: { resolver: 'Cloudflare', state: 'resolves', addresses: ['104.18.4.35', '104.18.5.35'] }, message: 'm',
};
const blocked = (extra = {}) => ({ ...BLOCKED, ...extra });
const NOT_BLOCKED = {
    source: SOURCE, domain: 'example.com', found: false, blocked: false, verdict: 'not_blocked', resolver: 'Cloudflare Security (1.1.1.2)', basis: '', resolver_note: '',
    status: 'NOERROR', answers: ['93.184.216.34'], unfiltered: { resolver: 'Cloudflare', state: 'resolves', addresses: ['93.184.216.34'] }, message: 'm',
};
const INCONCLUSIVE = { ...NOT_BLOCKED, domain: 'parked.example.net', verdict: 'inconclusive', answers: ['0.0.0.0'], unfiltered: { resolver: '', state: 'unavailable', addresses: [] } };
const NXDOMAIN = { ...NOT_BLOCKED, domain: 'gone.example.net', status: 'NXDOMAIN', answers: [], unfiltered: { resolver: 'Cloudflare', state: 'nxdomain', addresses: [] } };
const INTERNAL = { source: SOURCE, domain: 'printer.local', found: false, blocked: false, skipped: true, reason: 'internal_name', message: 'm' };
const NOT_A_DOMAIN = { source: SOURCE, domain: '10.0.0.1', found: false, blocked: false, reason: 'not_a_domain', message: 'm' };

// ── Tên miền bị chặn ──────────────────────────────────────────────────────────────────────────────────────

test('bị chặn: huy hiệu đỏ, căn cứ Extended DNS Error, địa chỉ thật của bộ giải không lọc dưới dạng liên kết pivot và lời nhắc báo nhầm', () => {
    const html = render(BLOCKED);
    has(html, CF_TEST);
    has(html, 'Bị chặn');
    has(html, 'fa-shield-halved');
    has(html, 'rgba(239,68,68');
    has(html, '<b>từ chối phân giải</b>');
    has(html, 'Extended DNS Error (RFC 8914)');
    has(html, 'EDE(16): Censored');
    has(html, 'Bộ giải không lọc vẫn phân giải tên này');
    assert.deepStrictEqual(pivots(html), [['ip', '104.18.4.35'], ['ip', '104.18.5.35']]);
    has(html, 'có thể báo nhầm');
    has(html, 'đối chiếu với các nguồn khác');
    has(html, 'Tên miền đang tra được gửi tới Cloudflare');
    lacks(html, 'hash-intel-empty');
    assert.deepStrictEqual(activeTags(html), []);
    assert.deepStrictEqual(tags(html).filter((tag) => !SAFE_TAGS.includes(tag)), [], html);
    for (const s of ['undefined', '[object Object]', 'NaN', 'Infinity', '[NODATA', '[ERROR']) lacks(html, s);
});

test('bị chặn: kết quả thật ở tab nguồn (hạng 0), kể cả khi không có địa chỉ nào để làm liên kết pivot', () => {
    assert.strictEqual(statusRank(fakeCard(render(BLOCKED))), 0);
    for (const unfiltered of [{ resolver: '', state: 'unavailable', addresses: [] }, { resolver: 'Cloudflare', state: 'nxdomain', addresses: [] }, undefined, null, 'x']) {
        const html = render(blocked({ unfiltered }));
        assert.strictEqual(statusRank(fakeCard(html)), 0, JSON.stringify(unfiltered));
        lacks(html, 'hash-intel-empty');
        has(html, 'Bị chặn');
    }
});

test('căn cứ: Extended DNS Error kèm ghi chú, không ghi chú, hoặc suy ra từ 0.0.0.0; căn cứ lạ thì không bịa ra', () => {
    has(render(blocked({ basis: 'extended_dns_error', resolver_note: 'EDE(15): Blocked' })), 'EDE(15): Blocked');
    const noNote = render(blocked({ basis: 'extended_dns_error', resolver_note: '' }));
    has(noNote, 'Căn cứ: Extended DNS Error (RFC 8914) trong câu trả lời.');
    const inferred = render(blocked({ basis: 'null_address', resolver_note: '' }));
    has(inferred, 'Căn cứ: suy ra từ việc bộ giải chỉ trả 0.0.0.0');
    has(inferred, '(không có Extended DNS Error)');
    lacks(inferred, 'RFC 8914');
    lacks(inferred, 'EDE(');
    for (const basis of ['', undefined, null, 5, 'something_else', ['extended_dns_error']]) lacks(render(blocked({ basis, resolver_note: '' })), 'Căn cứ:');
});

test('trạng thái của bộ giải không lọc được nói rõ, và chỉ "phân giải" mới có liên kết pivot', () => {
    const cases = {
        resolves: 'Bộ giải không lọc vẫn phân giải tên này',
        nxdomain: 'không còn phân giải tên này (NXDOMAIN): có thể đã bị gỡ',
        no_address: 'không có bản ghi địa chỉ (A)',
        null_address: 'Chính bộ giải không lọc cũng trả 0.0.0.0',
        unavailable: 'Không hỏi được bộ giải không lọc để đối chiếu',
    };
    for (const [state, words] of Object.entries(cases)) {
        const html = render(blocked({ unfiltered: { resolver: 'Cloudflare', state, addresses: ['104.18.4.35'] } }));
        has(html, words);
        assert.deepStrictEqual(pivots(html), state === 'resolves' ? [['ip', '104.18.4.35']] : [], state);
    }
    // "phân giải" mà không có địa chỉ dùng được, và trạng thái lạ: dùng câu "không hỏi được" thay vì bịa ra địa chỉ
    for (const unfiltered of [{ state: 'resolves', addresses: [] }, { state: 'resolves', addresses: ['999.1.1.1'] }, { state: 'mystery', addresses: ['1.2.3.4'] }, {}, [], 'x', 5]) {
        const html = render(blocked({ unfiltered }));
        has(html, 'Không hỏi được bộ giải không lọc để đối chiếu');
        assert.deepStrictEqual(pivots(html), [], JSON.stringify(unfiltered));
    }
});

test('liên kết pivot chỉ dựng cho địa chỉ IPv4 đúng dạng, tối đa mười, và chỉ mang giá trị đã thoát', () => {
    const addresses = ['1.2.3.4', ' 8.8.8.8 ', '999.1.1.1', '1.2.3', '1.2.3.4.5', '::1', '2606:4700::1111', 'example.com', '<b>5.6.7.8</b>', '5.6.7.8" onmouseover="alert(1)', 5, null, undefined, {}, [], ''];
    const html = render(blocked({ unfiltered: { resolver: 'Cloudflare', state: 'resolves', addresses } }));
    assert.deepStrictEqual(pivots(html), [['ip', '1.2.3.4'], ['ip', '8.8.8.8']]);
    assert.deepStrictEqual(activeTags(html), []);
    const many = Array.from({ length: 25 }, (_, i) => `198.51.100.${i + 1}`);
    assert.strictEqual(pivots(render(blocked({ unfiltered: { resolver: 'Cloudflare', state: 'resolves', addresses: many } }))).length, 10);
    for (const bad of [{ addresses: 'not-an-array', state: 'resolves' }, { addresses: { 0: '1.2.3.4' }, state: 'resolves' }]) assert.deepStrictEqual(pivots(render(blocked({ unfiltered: bad }))), []);
});

// ── Không bị chặn, chưa kết luận được, bị bỏ qua: "trống", không phải "an toàn" ─────────────────────────────

test('không bị chặn: khối trống trung tính, nói rõ đó không phải bằng chứng an toàn, không có huy hiệu đỏ hay liên kết', () => {
    const html = render(NOT_BLOCKED);
    has(html, 'class="hash-intel-empty"');
    has(html, '<b>example.com</b>');
    has(html, 'phân giải bình thường');
    has(html, 'Điều đó không có nghĩa là an toàn');
    has(html, 'Tên miền đang tra được gửi tới Cloudflare');
    for (const s of ['Bị chặn', 'fa-shield-halved', 'rgba(239,68,68', 'fa-circle-check', '#34d399', 'từ chối phân giải', 'Căn cứ:']) lacks(html, s);
    assert.deepStrictEqual(pivots(html), []);
    assert.deepStrictEqual(activeTags(html), []);
    assert.strictEqual(statusRank(fakeCard(html)), 2);
});

test('tên không tồn tại: nói là NXDOMAIN và cũng không bảo là an toàn', () => {
    const html = render(NXDOMAIN);
    has(html, '<b>gone.example.net</b>');
    has(html, 'NXDOMAIN');
    has(html, 'không có gì để chặn');
    has(html, 'Điều đó không có nghĩa là an toàn');
    lacks(html, 'phân giải bình thường');
    assert.strictEqual(statusRank(fakeCard(html)), 2);
});

test('chưa kết luận được: 0.0.0.0 không kèm dấu hiệu chặn thì không kết tội', () => {
    const html = render(INCONCLUSIVE);
    has(html, '<b>parked.example.net</b>');
    has(html, 'chưa kết luận được');
    has(html, 'đỗ tên');
    for (const s of ['Bị chặn', 'rgba(239,68,68', 'từ chối phân giải', 'phân giải bình thường']) lacks(html, s);
    assert.strictEqual(statusRank(fakeCard(html)), 2);
});

test('tên nội bộ bị bỏ qua và giá trị không phải tên miền: giải thích vì sao không hỏi, là khối trống', () => {
    const internal = render(INTERNAL);
    has(internal, 'Không tra tên nội bộ hay dành riêng');
    has(internal, 'không gửi chúng tới bộ giải công cộng');
    const notDomain = render(NOT_A_DOMAIN);
    has(notDomain, 'chỉ áp dụng cho tên miền');
    for (const html of [internal, notDomain]) {
        has(html, 'class="hash-intel-empty"');
        for (const s of ['Bị chặn', 'rgba(239,68,68', 'phân giải bình thường']) lacks(html, s);
        assert.strictEqual(statusRank(fakeCard(html)), 2);
    }
});

test('không tên miền trong dữ liệu thì dùng "Tên này", không in chữ undefined', () => {
    const { domain, ...noName } = NOT_BLOCKED;
    const html = render(noName);
    has(html, 'Tên này');
    for (const s of ['undefined', 'null', '<b></b>']) lacks(html, s);
    lacks(render({ ...INCONCLUSIVE, domain: '' }), '<b></b>');
});

// ── Lỗi và dữ liệu lạ ─────────────────────────────────────────────────────────────────────────────────────

test('thiếu dữ liệu hoặc dạng lạ: khối "Không có dữ liệu"; lỗi của nguồn qua renderSourceFailure', () => {
    assert.strictEqual(render(null), NODATA);
    assert.strictEqual(render(undefined), NODATA);
    assert.strictEqual(render({}), NODATA);
    assert.strictEqual(render({ source: SOURCE }), NODATA);
    assert.strictEqual(render({ error: 'Protective DNS: the malware-blocking resolver did not answer (Cloudflare Security timed out).' }), '[ERROR:Protective DNS: the malware-blocking resolver did not answer (Cloudflare Security timed out).]');
    // bị chặn chỉ khi CẢ HAI cờ đúng là "blocked" và true
    for (const raw of [{ ...BLOCKED, blocked: 'true' }, { ...BLOCKED, blocked: 1 }, { ...BLOCKED, blocked: false }, { ...BLOCKED, blocked: undefined }, { ...BLOCKED, verdict: 'Blocked' },
        { ...BLOCKED, verdict: undefined }, { ...BLOCKED, verdict: 'unknown' }, { blocked: true }, { verdict: 'blocked' }, { found: true }]) {
        const html = render(raw);
        assert.strictEqual(html, NODATA, JSON.stringify(raw));
    }
    // nhưng một câu trả lời "không chặn" hợp lệ vẫn được hiện dù thiếu nhiều trường
    has(render({ verdict: 'not_blocked' }), 'phân giải bình thường');
    has(render({ verdict: 'inconclusive' }), 'chưa kết luận được');
});

test('mọi chuỗi của bên thứ ba chỉ vào trang dưới dạng văn bản đã thoát và bị cắt độ dài', () => {
    const bidi = String.fromCharCode(0x202e);
    const hostile = [
        blocked({ domain: '<img src=x onerror=alert(1)>', resolver_note: '"><script>alert(1)</script>' }),
        blocked({ domain: `evil${bidi}moc.example`, resolver_note: `EDE(16)${bidi}: <b onmouseover=alert(1)>` }),
        { ...NOT_BLOCKED, domain: '<svg/onload=alert(1)>' },
        { ...INCONCLUSIVE, domain: '"><iframe src=javascript:alert(1)>' },
        { ...NXDOMAIN, domain: "'><script>alert(1)</script>" },
        { ...INTERNAL, domain: '<img src=x onerror=alert(1)>' },
    ];
    for (const raw of hostile) {
        const html = render(raw);
        assert.deepStrictEqual(activeTags(html), [], html);
        assert.deepStrictEqual(tags(html).filter((tag) => !SAFE_TAGS.includes(tag)), [], html);
        lacks(html, bidi);
        lacks(html, '<script');
        lacks(html, '<img');
    }
    const long = render(blocked({ domain: 'a'.repeat(400) + '.example.net', resolver_note: 'x'.repeat(500) }));
    lacks(long, 'a'.repeat(254));
    lacks(long, 'x'.repeat(101));
    has(long, 'x'.repeat(100));
});

test('thẻ không chấm điểm: không có từ "Độc hại", "Điểm", "Sạch" hay "Nguy hiểm" ở mọi trường hợp', () => {
    for (const raw of [BLOCKED, NOT_BLOCKED, INCONCLUSIVE, NXDOMAIN, INTERNAL, NOT_A_DOMAIN]) {
        const text = textOf(render(raw));
        for (const word of ['Độc hại', 'Điểm', 'score', 'verdict', 'Sạch', 'Nguy hiểm', 'Lành tính']) assert.ok(!text.includes(word), `${word}: ${text}`);
    }
});

test('chấm trạng thái tab nguồn: chỉ "bị chặn" là "Có kết quả" (0); các trường hợp còn lại là "Không tìm thấy" (2); chữ cố định không chứa từ khóa tiếng Anh làm lệch', () => {
    assert.strictEqual(statusRank(fakeCard(render(BLOCKED))), 0);
    for (const raw of [NOT_BLOCKED, INCONCLUSIVE, NXDOMAIN, INTERNAL, NOT_A_DOMAIN]) assert.strictEqual(statusRank(fakeCard(render(raw))), 2);
    for (const raw of [BLOCKED, NOT_BLOCKED, INCONCLUSIVE, NXDOMAIN, INTERNAL, NOT_A_DOMAIN]) {
        const text = fakeCard(render(raw)).innerText.toLowerCase();
        assert.ok(!/\b(loading|processing|fetching|searching|querying|syncing)\b/.test(text), text);
        for (const s of ['lookup error:', 'failed to fetch:', ' error:', 'no data', 'not found']) assert.ok(!text.includes(s), s);
    }
});

// ── Đấu nối trong app.js ──────────────────────────────────────────────────────────────────────────────────

test('đấu nối trong app.js: nguồn dự phòng chỉ ở tab tên miền, nhãn tab, tóm tắt AI, thứ tự tab, danh mục và dựng thẻ', () => {
    const app = lines.join('\n');
    const names = new Function(`${extract('    const SOURCE_DISPLAY_NAMES = {')}
${extract('    const formatResultSourceLabel = (sourceName) => {')}
${extract('    const getResultSourceName = (titleText) => {')}
${extract('    const RESULT_TAB_BY_SOURCE_ID = {')}
${extract('    const resultTabForSource = (sourceId) => (', '    );')}
${extract('    const FALLBACK_SOURCES_BY_TAB = {')}
${extract('    const PROVIDER_AI_SOURCE_KEYS = {')}
${extract('    const RESULT_SOURCE_ORDER = [', '    ];')}
return { SOURCE_DISPLAY_NAMES, formatResultSourceLabel, getResultSourceName, RESULT_TAB_BY_SOURCE_ID, resultTabForSource, FALLBACK_SOURCES_BY_TAB, PROVIDER_AI_SOURCE_KEYS, RESULT_SOURCE_ORDER };`)();
    // 1) danh sách nguồn dự phòng: chỉ tab tên miền, đúng một mục (nhãn khớp SOURCE_CAPABILITIES của backend)
    const entry = { id: 'protective_dns', label: 'Protective DNS (malware-blocking resolver)', icon: 'fa-solid fa-shield-halved', key: null };
    assert.deepStrictEqual(names.FALLBACK_SOURCES_BY_TAB.domain.filter((s) => s.id === 'protective_dns'), [entry]);
    for (const [tab, list] of Object.entries(names.FALLBACK_SOURCES_BY_TAB)) {
        if (tab !== 'domain') assert.ok(!list.some((s) => s.id === 'protective_dns'), `Protective DNS chỉ dành cho tên miền, không thuộc tab ${tab}`);
    }
    const backend = fs.readFileSync(path.join(ROOT, 'backend', 'intel_query.py'), 'utf8');
    const capability = backend.split('\n').find((l) => l.startsWith('    "protective_dns": {'));
    assert.ok(capability, 'không thấy protective_dns trong SOURCE_CAPABILITIES');
    for (const piece of [`"label": "${entry.label}"`, `"icon": "${entry.icon}"`, '"key": None', '"requires_api_key": False', '"domain": True', '"hash": False', '"ip": False', '"url": False']) {
        assert.ok(capability.includes(piece), `backend phải khai báo ${piece} (danh sách dự phòng ở tab tên miền phải khớp)`);
    }
    // 2) dựng thẻ → tiêu đề phải được getResultSourceName đổi thành đúng nhãn mà các bảng kia dùng
    const card = app.match(/if \(data\.protective_dns\) \{\s+hasData = true;\s+wrapper\.appendChild\(createIntelCard\('([^']+)', '([^']+)', renderProtectiveDns\(data\.protective_dns\)\)\);\s+\}/);
    assert.ok(card, 'không thấy khối dựng thẻ Protective DNS');
    const [, title, cardIcon] = card;
    assert.strictEqual(cardIcon, 'fa-solid fa-shield-halved');
    const label = names.getResultSourceName(title);
    assert.strictEqual(label, 'Protective DNS', 'nhãn tab nguồn trùng nhãn ở bộ chọn nguồn');
    assert.strictEqual(names.resultTabForSource('protective_dns'), label, 'khối giữ chỗ và thẻ thật về cùng một tab');
    assert.strictEqual(names.formatResultSourceLabel(label), 'Protective DNS');
    // 3) tóm tắt AI từng thẻ lấy đúng khóa dữ liệu
    assert.deepStrictEqual(names.PROVIDER_AI_SOURCE_KEYS[label], ['protective_dns']);
    // 4) thứ tự tab: đứng ngay sau DNS & Email Auth, đúng một lần
    assert.strictEqual(names.RESULT_SOURCE_ORDER.filter((x) => x === label).length, 1);
    assert.strictEqual(names.RESULT_SOURCE_ORDER.indexOf(label), names.RESULT_SOURCE_ORDER.indexOf('DNS & Email Auth') + 1);
    // 5) danh mục nguồn: tình báo mối đe dọa, đúng một chỗ
    assert.strictEqual((app.match(/\n {8}protective_dns: 'threat_intelligence',\n/g) || []).length, 1);
    // 6) không nguồn nào khác bị bắt nhầm sang nhãn này, và các tiêu đề lân cận giữ nhãn cũ
    for (const other of ['Passive DNS', 'RDAP · Đăng ký tên miền', 'DNSDumpster', 'Mnemonic Passive DNS', 'DNS Records', 'Email Security', 'DNS', 'DNS & Email Auth', 'Tình báo Silent Push', 'Shodan InternetDB', 'ThreatMiner', 'VirusTotal Information']) {
        assert.notStrictEqual(names.getResultSourceName(other), label, other);
    }
    assert.strictEqual(names.getResultSourceName('Protective DNS'), label);
    assert.strictEqual(names.getResultSourceName('Protective DNS · Cloudflare 1.1.1.2'), label);
});
