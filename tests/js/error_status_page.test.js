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
