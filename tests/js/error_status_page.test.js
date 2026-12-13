'use strict';
// Trạng thái của thẻ báo lỗi cấp dữ liệu. Nguồn trả HTTP 200 kèm {error: "..."} (hết thời gian, khóa sai, nguồn ngừng...) được vẽ thành khối "Lỗi tra cứu: ...".
// Trước đây bộ phân loại trạng thái dò chữ tiếng Anh "lookup error:" nên sau khi Việt hóa chữ này, khối lỗi bị xếp "Không tìm thấy kết quả" ở tab nguồn và ở
// trạng thái tổng: người dùng đọc thành "đã tra, không có gì" trong khi nguồn chưa hề trả lời. Nay khối lỗi mang lớp provider-error và bộ phân loại dò theo lớp.
// Phần đầu chạy nhanh trên hàm thật trích từ app.js; phần sau chạy trang chính thật trên Chromium (tự bỏ qua khi thiếu Playwright hoặc Chromium).
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { searchPage: search } = require('./_page_harness');

const source = fs.readFileSync(path.join(__dirname, '..', '..', 'frontend', 'app.js'), 'utf8');
const lines = source.split('\n');

function extract(header, closing = '    };') {
    const start = lines.findIndex((l) => l === header);
    assert.ok(start > 0, `không thấy trong app.js: ${header}`);
    let end = start + 1;
    while (lines[end] !== closing) end++;
    return lines.slice(start, end + 1).join('\n');
}
function oneLine(prefix) {
    const found = lines.filter((l) => l.startsWith(prefix));
    assert.strictEqual(found.length, 1, `phải có đúng một dòng bắt đầu bằng: ${prefix}`);
    return found[0];
}

// Giống esc() thật: innerHTML của text node, chỉ thoát & < > (KHÔNG thoát dấu nháy).
const esc = (s) => (s === undefined || s === null ? '' : String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'));
const renderError = new Function('esc', `${extract('    const renderError = (error) => {')}\nreturn renderError;`)(esc);
const renderProviderIssues = new Function('esc', `${oneLine('    const isQuotaMessage = ')}\n${extract('    const renderProviderIssues = (providerName, issues) => {')}\nreturn renderProviderIssues;`)(esc);
const statusRank = new Function(`${extract('    const getResultStatusRank = (card) => {')}\nreturn getResultStatusRank;`)();
const { renderSourceFailure, isEmptyResultError } = new Function('esc', 'renderError',
    `${oneLine('    const isNotFoundMessage = ')}\n${oneLine('    const isQuotaMessage = ')}\n${extract('    const isEmptyResultError = (data) => {')}\n${extract('    const renderSourceFailure = (data, emptyMessage) => {')}\nreturn { renderSourceFailure, isEmptyResultError };`)(esc, renderError);

// Thẻ giả dựng từ chuỗi HTML: đủ cho getResultStatusRank (innerText, classList, vài bộ chọn). Bộ chọn lớp dò đúng thuộc tính class của chuỗi.
const textOf = (html) => html.replace(/<[^>]*>/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim();
const hasClass = (html, name) => new RegExp(`class="[^"]*\\b${name}\\b[^"]*"`).test(html);
const cardOf = (html, classes = ['intel-card']) => ({
    innerText: textOf(html),
    classList: { contains: (name) => classes.includes(name) },
    querySelector: (selector) => {
        if (selector === '.provider-error') return hasClass(html, 'provider-error') ? {} : null;
        if (selector.startsWith('table tbody tr')) return /<tbody>\s*<tr/.test(html) ? {} : null;
        return null;
    },
    querySelectorAll: (selector) => (selector === '.hash-intel-empty' ? (html.match(/class="[^"]*\bhash-intel-empty\b[^"]*"/g) || []) : []),
});
const TABLE = '<table class="vt-table"><thead><tr><th>Địa chỉ</th></tr></thead><tbody><tr><td>203.0.113.7</td></tr></tbody></table>';

test('renderError đánh dấu khối lỗi bằng lớp provider-error và vẫn thoát HTML', () => {
    const html = renderError('RDAP upstream timeout');
    assert.ok(hasClass(html, 'provider-error'), html);
    assert.ok(hasClass(html, 'hash-intel-empty'), html);
    assert.ok(html.includes('Lỗi tra cứu: RDAP upstream timeout'), html);
    // Các dạng lỗi khác nhau của nguồn đều vẽ ra cùng một khối lỗi có đánh dấu.
    for (const err of [true, { message: 'x' }, { detail: 'y' }, '']) assert.ok(hasClass(renderError(err), 'provider-error'), String(err));
    const evil = renderError('<img src=x onerror=window.__pwned=1>');
    assert.ok(!evil.includes('<img'), evil);
    assert.ok(evil.includes('&lt;img'), evil);
});

test('lỗi theo điểm cuối: lỗi thật có lớp provider-error, hết hạn mức thì không (chỉ là cảnh báo)', () => {
    const real = renderProviderIssues('Validin', [{ path: 'dns', message: 'HTTP 500 Internal Server Error' }]);
    assert.ok(hasClass(real, 'provider-error'), real);
    assert.ok(real.includes('Lỗi tra cứu: dns'), real);
    for (const message of ['Validin quota exceeded', 'rate limit reached', 'Too many requests', 'daily limit hit', 'monthly limit hit', 'upstream said HTTP 429']) {
        const html = renderProviderIssues('Validin', [{ path: 'dns', message }]);
        assert.ok(!hasClass(html, 'provider-error'), `${message} không được tính là lỗi: ${html}`);
        assert.ok(html.includes('Giới hạn quota: dns'), html);
        assert.ok(html.includes('#f59e0b'), 'cảnh báo hạn mức phải giữ màu cam');
    }
    // Trộn: chỉ khối không phải hạn mức mang lớp lỗi.
    const mixed = renderProviderIssues('Validin', [{ path: 'dns', message: 'quota exceeded' }, { path: 'certs', message: 'timeout' }]);
    assert.strictEqual((mixed.match(/provider-error/g) || []).length, 1, mixed);
});

test('getResultStatusRank: khối lỗi của nguồn là hạng 3 (lỗi), không phải hạng 2 (không có kết quả)', () => {
    // Đây là hồi quy chính: khối "Lỗi tra cứu: ..." là một .hash-intel-empty không có bảng nên từng bị tính là hạng 2.
    assert.strictEqual(statusRank(cardOf(renderError('RDAP upstream timeout'))), 3);
    assert.strictEqual(statusRank(cardOf(renderProviderIssues('Validin', [{ path: 'dns', message: 'HTTP 500' }]))), 3);
    // Hết hạn mức vẫn như cũ: cảnh báo cam, không tính lỗi.
    assert.strictEqual(statusRank(cardOf(renderProviderIssues('Validin', [{ path: 'dns', message: 'quota exceeded' }]))), 2);
    // Thẻ có cả dữ liệu lẫn một điểm cuối lỗi vẫn là "có kết quả": lỗi từng phần không được che phần dữ liệu đã lấy được.
    assert.strictEqual(statusRank(cardOf(`${TABLE}${renderProviderIssues('Validin', [{ path: 'certs', message: 'timeout' }])}`)), 0);
    assert.strictEqual(statusRank(cardOf(`${TABLE}${renderError('một phần bị lỗi')}`)), 0);
    // Các nhánh cũ giữ nguyên.
    assert.strictEqual(statusRank(cardOf('<div>x</div>', ['intel-card', 'pending-intel-card', 'error-placeholder'])), 3);
    assert.strictEqual(statusRank(cardOf('<div class="hash-intel-empty">Lookup error: boom</div>')), 3);
    assert.strictEqual(statusRank(cardOf('<div class="hash-intel-empty">Hash này không có trong CIRCL hashlookup.</div>')), 2);
    assert.strictEqual(statusRank(cardOf(TABLE)), 0);
});

test('khối trống tô đỏ (var(--danger)) là khối lỗi của nguồn và phải mang lớp provider-error', () => {
    // Một khối lỗi tự viết mà thiếu lớp này sẽ lặp lại đúng lỗi cũ: là một .hash-intel-empty không có bảng nên bị xếp "không có kết quả".
    const redBlocks = [];
    lines.forEach((line, i) => {
        if (line.includes('hash-intel-empty') && line.includes('var(--danger)')) redBlocks.push([i + 1, line]);
    });
    // Ít nhất hai chỗ: renderError và khối lỗi theo điểm cuối. Ít hơn nghĩa là bài quét này đã không còn nhìn đúng đối tượng.
    assert.ok(redBlocks.length >= 2, `chỉ thấy ${redBlocks.length} khối trống tô đỏ`);
    const offenders = redBlocks.filter(([, line]) => !line.includes('provider-error')).map(([n, line]) => `${n}: ${line.trim().slice(0, 160)}`);
    assert.deepStrictEqual(offenders, [], `khối lỗi thiếu lớp provider-error:\n${offenders.join('\n')}`);
});

// Backend của vài nguồn dùng chính trường error để báo cả lỗi thật lẫn "không có bản ghi": RansomLook trả {error: "No RansomLook matches found for this keyword."} cho
// từ khóa không khớp nhóm nào (rất hay gặp), 404 thành {error: "<nhãn> not found", status: 404}; Ransomware.live đặt thêm cờ not_found; Kaspersky TIP trả "Status 404".
const BENIGN = [
    { error: 'No RansomLook matches found for this keyword.' },
    { error: 'RansomLook group not found', status: 404 },
    { error: 'RansomLook actor not found' },
    { error: 'ORKL report not found' },
    { error: 'Status 404' },
    { error: 'HTTP 404' },
    { error: '404' },
    { error: 'ransomware.live record not found', not_found: true },
    { error: 'chữ bất kỳ', not_found: true },
    { error: 'chữ bất kỳ', status: 404 },
];
const QUOTA = [
    { error: 'RansomLook rate limit exceeded' },
    { error: 'ORKL rate limit exceeded' },
    { error: 'ransomware.live API-PRO rate limit exceeded', rate_limited: true },
    { error: 'Too many requests' },
];
const REAL = [
    { error: 'RansomLook request timeout' },
    { error: 'RansomLook server error (HTTP 503)' },
    { error: 'RansomLook API access denied', status: 403 },
    { error: 'ORKL service unavailable' },
    { error: 'ORKL request failed (HTTP 502)' },
    { error: 'ransomware.live API-PRO key invalid or missing', auth_error: true },
    { error: 'No ransomware.live API-PRO key provided', missing_key: true },
    { error: 'No API Key provided' },
    { error: 'Status 500' },
    { error: 'Empty RansomLook query' },
    { error: "RansomLook search failed: HTTPSConnectionPool(host='www.ransomlook.io', port=443): Max retries exceeded" },
    { error: { message: 'boom' } },
    { error: true },
];

test('renderSourceFailure: "không tìm thấy" là khối trống trung tính, hết hạn mức là cảnh báo cam, còn lại là lỗi', () => {
    for (const data of BENIGN) {
        const html = renderSourceFailure(data, 'RỖNG');
        assert.ok(isEmptyResultError(data), `phải là kết quả rỗng: ${JSON.stringify(data)}`);
        assert.ok(hasClass(html, 'hash-intel-empty') && !hasClass(html, 'provider-error'), `không được tô lỗi: ${html}`);
        assert.ok(html.includes(esc(data.error)), `phải giữ nguyên chữ của nguồn: ${html}`);
        assert.ok(!html.includes('Lỗi tra cứu') && !html.includes('Giới hạn quota'), html);
        assert.strictEqual(statusRank(cardOf(html)), 2, `phải là hạng 2: ${html}`);
    }
    for (const data of QUOTA) {
        const html = renderSourceFailure(data, 'RỖNG');
        assert.ok(!isEmptyResultError(data), JSON.stringify(data));
        assert.ok(!hasClass(html, 'provider-error'), `hết hạn mức không phải lỗi: ${html}`);
        assert.ok(html.includes('Giới hạn quota:') && html.includes('#f59e0b'), html);
        assert.strictEqual(statusRank(cardOf(html)), 2, html);
    }
    for (const data of REAL) {
        const html = renderSourceFailure(data, 'RỖNG');
        assert.ok(!isEmptyResultError(data), `không được coi là rỗng: ${JSON.stringify(data)}`);
        assert.ok(hasClass(html, 'provider-error') && html.includes('Lỗi tra cứu:'), `phải là khối lỗi: ${html}`);
        assert.strictEqual(statusRank(cardOf(html)), 3, `phải là hạng 3: ${html}`);
    }
    // Không có lỗi (hoặc không có dữ liệu): chữ "rỗng" do nơi gọi cấp, vẫn là khối trống trung tính.
    for (const data of [null, undefined, {}, { error: '' }, { error: null }, { error: false }]) {
        const html = renderSourceFailure(data, 'RỖNG');
        assert.ok(html.includes('RỖNG') && !hasClass(html, 'provider-error'), `${JSON.stringify(data)} → ${html}`);
        assert.strictEqual(statusRank(cardOf(html)), 2, html);
    }
});

test('renderSourceFailure thoát HTML ở cả ba nhánh và ở chữ "rỗng"', () => {
    const evil = '<img src=x onerror=window.__pwned=1>';
    for (const data of [{ error: `${evil} not found` }, { error: `${evil} rate limit` }, { error: `${evil} boom` }]) {
        const html = renderSourceFailure(data, 'RỖNG');
        assert.ok(!html.includes('<img'), html);
        assert.ok(html.includes('&lt;img'), html);
    }
    const empty = renderSourceFailure(null, '<b>x</b>');
    assert.ok(!empty.includes('<b>') && empty.includes('&lt;b&gt;'), empty);
});

test('mọi bộ dựng thẻ nhận error của nguồn đều đi qua renderSourceFailure, không còn in chữ lỗi vào khối trống trung tính', () => {
    // Dạng cũ: `<div class="hash-intel-empty">${esc(data?.error || '...')}</div>` coi lỗi thật (hết thời gian, HTTP 5xx, bị từ chối) như "không có dữ liệu".
    const raw = [];
    lines.forEach((line, i) => {
        if (/class="hash-intel-empty">\$\{esc\([^)]*\.error/.test(line)) raw.push(`${i + 1}: ${line.trim().slice(0, 140)}`);
    });
    assert.deepStrictEqual(raw, [], `còn bộ dựng thẻ in thẳng chữ lỗi vào khối trống:\n${raw.join('\n')}`);
    const calls = lines.filter((l) => l.includes('renderSourceFailure(data, ')).length;
    assert.ok(calls >= 5, `chỉ còn ${calls} chỗ gọi renderSourceFailure (RansomLook, Torrent Telemetry, Ransomware.live, ORKL, TIP)`);
});

// ---- Trang chính thật trên Chromium ----

const ZOOMEYE = {
    provider: 'zoomeye', query: 'site="example.com"', total: 1, page: 1, pagesize: 20, raw: {},
    records: [{ ip: '203.0.113.7', port: 443, domain: 'portal.example.net', service: 'https', title: ['Cổng đăng nhập'], country: 'United States', city: 'Ashburn', asn: 14618, update_time: '2026-05-02T10:00:00' }],
};
const ZOOMEYE_EMPTY = { provider: 'zoomeye', query: 'site="example.com"', total: 0, records: [], hits: [], raw: {} };
const RDAP_ERROR = { error: 'RDAP upstream timeout' };

// Chạy một kịch bản trên tab tên miền; tự đóng trình duyệt.
async function scenario(t, opts, check) {
    const res = await search(t, { tab: 'domain', value: 'example.com', ...opts });
    if (!res) return;
    try {
        assert.deepStrictEqual(res.errors, [], 'trang không được nổ lỗi JavaScript');
        await check(res.dom, res);
    } finally {
        await res.browser.close();
    }
}
const tabsOf = (dom) => dom.tabs.map((x) => [x.source, x.status]).sort((a, b) => a[0].localeCompare(b[0]));

test('trang thật: một nguồn trả {error} thì tab nguồn và trạng thái tổng là "Lỗi tra cứu", không còn "Không tìm thấy kết quả"', { timeout: 120000 }, async (t) => {
    await scenario(t, { sources: ['rdap'], respond: () => ({ rdap: RDAP_ERROR }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['RDAP', 'error']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Lỗi tra cứu');
        const card = dom.cards.find((x) => x.text.includes('Lỗi tra cứu: RDAP upstream timeout'));
        assert.ok(card, `thẻ lỗi phải hiện nguyên nhân: ${JSON.stringify(dom.cards.map((x) => x.text))}`);
    });
});

test('trang thật: nguồn lỗi cạnh nguồn có kết quả thì tab lỗi vẫn riêng, trạng thái tổng là "Có kết quả" (có dữ liệu thì không nhuộm lỗi cả lần tra)', { timeout: 120000 }, async (t) => {
    await scenario(t, {
        sources: ['rdap', 'zoomeye'],
        keys: { ioc_zoomeye_key: 'k' },
        respond: (id) => (id === 'rdap' ? { rdap: RDAP_ERROR } : { zoomeye: ZOOMEYE }),
    }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['RDAP', 'error'], ['ZoomEye', 'findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Có kết quả');
    });
});

test('trang thật: lỗi thắng "không có kết quả" ở trạng thái tổng (một nguồn lỗi, nguồn kia trống: chưa thể nói là sạch)', { timeout: 120000 }, async (t) => {
    await scenario(t, {
        sources: ['rdap', 'zoomeye'],
        keys: { ioc_zoomeye_key: 'k' },
        respond: (id) => (id === 'rdap' ? { rdap: RDAP_ERROR } : { zoomeye: ZOOMEYE_EMPTY }),
    }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['RDAP', 'error'], ['ZoomEye', 'no-findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Lỗi tra cứu');
    });
});

test('trang thật: đối chứng, nguồn trống thật sự vẫn là "Không tìm thấy kết quả" (sửa lỗi không biến mọi thứ thành lỗi)', { timeout: 120000 }, async (t) => {
    await scenario(t, {
        sources: ['zoomeye'], keys: { ioc_zoomeye_key: 'k' }, respond: () => ({ zoomeye: ZOOMEYE_EMPTY }),
    }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['ZoomEye', 'no-findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Không tìm thấy kết quả');
    });
});

test('trang thật: lỗi cấp dữ liệu (HTTP 200 kèm {error}) và lỗi cấp mạng (HTTP 500) cho cùng một trạng thái', { timeout: 120000 }, async (t) => {
    await scenario(t, {
        sources: ['rdap'], respond: () => ({}), status: () => 500,
    }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['RDAP', 'error']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Lỗi tra cứu');
    });
});

test('trang thật (tab từ khóa): lỗi thật của RansomLook và TIP là "lỗi"; "không tìm thấy" của ORKL và hết hạn mức của Ransomware.live thì không', { timeout: 120000 }, async (t) => {
    const answers = {
        ransomlook: { error: 'RansomLook request timeout' },
        orkl: { error: 'ORKL report not found' },
        rwlive: { error: 'ransomware.live rate limit exceeded', rate_limited: true },
        tip: { error: 'Status 500' },
    };
    await scenario(t, {
        tab: 'keyword', value: 'lockbit', sources: ['ransomlook', 'orkl', 'rwlive', 'tip'], keys: { ioc_tip_key: 'k', ioc_rwlive_key: 'k' },
        respond: (id) => ({ [id]: answers[id] }),
    }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['Kaspersky TIP', 'error'], ['ORKL CTI', 'no-findings'], ['RansomLook.io', 'error'], ['Ransomware.live', 'no-findings']].sort((a, b) => a[0].localeCompare(b[0])), JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Lỗi tra cứu');
        const text = (title) => (dom.cards.find((c) => c.title === title) || {}).text || '';
        assert.ok(text('RansomLook.io').includes('Lỗi tra cứu: RansomLook request timeout'), text('RansomLook.io'));
        assert.ok(text('Kaspersky TIP').includes('Lỗi tra cứu: Status 500'), text('Kaspersky TIP'));
        assert.ok(text('Ransomware.live').includes('Giới hạn quota: ransomware.live rate limit exceeded'), text('Ransomware.live'));
        assert.ok(text('ORKL CTI Library').includes('ORKL report not found') && !text('ORKL CTI Library').includes('Lỗi tra cứu'), text('ORKL CTI Library'));
    });
});

test('trang thật (tab từ khóa): từ khóa không khớp nhóm nào ("No RansomLook matches found") vẫn là "Không tìm thấy kết quả", không báo lỗi giả', { timeout: 120000 }, async (t) => {
    await scenario(t, {
        tab: 'keyword', value: 'zzqxjv', sources: ['ransomlook', 'orkl'],
        respond: (id) => (id === 'ransomlook' ? { ransomlook: { error: 'No RansomLook matches found for this keyword.' } } : { orkl: { error: 'ORKL report not found' } }),
    }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['ORKL CTI', 'no-findings'], ['RansomLook.io', 'no-findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Không tìm thấy kết quả');
    });
});
