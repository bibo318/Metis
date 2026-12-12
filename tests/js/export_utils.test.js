'use strict';
// export-utils.js tải tệp xuất bằng fetch có token (window.open() không gửi Authorization nên ở
// server mode các nút "Export" cũ nhận 401). Hàm thuần được chạy trong sandbox; phần nối vào giao diện
// được kiểm bằng cách đọc mã nguồn; hộp chọn STIX được thử thật bằng trình duyệt khi kiểm thử chạy thật.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.join(__dirname, '..', '..');
const read = (...parts) => fs.readFileSync(path.join(ROOT, ...parts), 'utf8');
const EXPORT_JS = read('frontend', 'export-utils.js');
const ORIGIN = 'http://metis.test';

// DOM tối thiểu cho buildIsolatedPage: ghi lại cấu trúc node để kiểm tra (độ đúng của việc escape là việc của
// trình duyệt, được thử thật trong kiểm thử chạy thật).
function fakeNode(tag) {
    const node = { tag, attrs: {}, children: [], textContent: '' };
    node.setAttribute = (k, v) => { node.attrs[k] = String(v); };
    node.appendChild = (child) => { node.children.push(child); return child; };
    return node;
}
function fakeDoc(title) {
    const doc = { title, head: fakeNode('head'), body: fakeNode('body'), createElement: fakeNode };
    doc.documentElement = { get outerHTML() { return `<html>${JSON.stringify({ head: doc.head, body: doc.body })}</html>`; } };
    return doc;
}

function load({ fetchImpl, openImpl, navigatorImpl, storage } = {}) {
    const created = [];
    const blobs = [];
    const opened = [];
    const listeners = {};
    const builtDocs = [];
    const notices = [];
    const revoked = [];
    const timers = [];
    const fetchCalls = [];
    const clicked = [];
    const document = {
        addEventListener: (type, fn) => { (listeners[type] = listeners[type] || []).push(fn); },
        implementation: { createHTMLDocument: (title) => { const d = fakeDoc(title); builtDocs.push(d); return d; } },
        createElement: () => {
            const node = { style: {}, click() { clicked.push(node); }, remove() { node.removed = true; } };
            created.push(node);
            return node;
        },
        body: { appendChild() {} },
    };
    const win = {
        location: { protocol: 'http:', origin: ORIGIN },
        fetch: (url, init) => { fetchCalls.push({ url, init }); return fetchImpl(url, init); },
        open: (...args) => { opened.push(args); return openImpl ? openImpl(...args) : null; },
        showNotification: (m) => { notices.push(m); },
    };
    const sandbox = {
        window: win, document,
        // URL thật (apiLinkSpec cần phân tích địa chỉ) cộng hai hàm Blob giả.
        URL: Object.assign(function URLShim(...args) { return new globalThis.URL(...args); }, {
            createObjectURL: (blob) => { blobs.push(blob); return `blob:fake/${created.length}-${blob.size}`; },
            revokeObjectURL: (u) => revoked.push(u),
        }),
        ...(navigatorImpl ? { navigator: navigatorImpl } : {}),
        localStorage: storage || { getItem: () => null, setItem() {} },
        setTimeout: (fn, ms) => { timers.push({ fn, ms }); return timers.length; },
        Promise, Number, Math, String, Array, JSON, Blob, console, encodeURIComponent, decodeURIComponent,
    };
    vm.createContext(sandbox);
    vm.runInContext(EXPORT_JS, sandbox);
    return { api: win.MetisExport, fetchCalls, created, clicked, revoked, timers, blobs, opened, listeners, builtDocs, notices };
}

const response = ({ ok = true, status = 200, disposition = null, body = null, text = '', type = null, csp = null } = {}) => ({
    ok, status,
    headers: {
        get: (name) => (/content-disposition/i.test(name) ? disposition
            : /content-type/i.test(name) ? type
                : /content-security-policy/i.test(name) ? csp : null),
    },
    json: async () => { if (body === null) throw new SyntaxError('not json'); return body; },
    text: async () => text,
    blob: async () => new Blob([text], { type: type || '' }),
});

// ── Tên tệp ───────────────────────────────────────────────────────────────────

test('filenameFrom: filename="..." và filename*= (RFC 5987)', () => {
    const { api } = load({ fetchImpl: async () => response() });
    assert.strictEqual(api.filenameFrom('attachment; filename="metis_export.stix2.json"', 'x'), 'metis_export.stix2.json');
    assert.strictEqual(api.filenameFrom('attachment; filename=metis_case_1.md', 'x'), 'metis_case_1.md');
    assert.strictEqual(api.filenameFrom("attachment; filename*=UTF-8''b%C3%A1o%20c%C3%A1o.json", 'x'), 'báo cáo.json');
    // Khi có cả hai thì filename*= thắng.
    assert.strictEqual(api.filenameFrom('attachment; filename="fallback.json"; filename*=UTF-8\'\'real.json', 'x'), 'real.json');
});

test('filenameFrom: không bao giờ trả về đường dẫn hay tên ẩn', () => {
    const { api } = load({ fetchImpl: async () => response() });
    assert.strictEqual(api.filenameFrom('attachment; filename="../../etc/passwd"', 'x'), 'passwd');
    assert.strictEqual(api.filenameFrom('attachment; filename="..\\\\..\\\\evil.json"', 'x'), 'evil.json');
    assert.strictEqual(api.filenameFrom('attachment; filename=".htaccess"', 'x'), 'htaccess');
    assert.strictEqual(api.filenameFrom("attachment; filename*=UTF-8''..%2F..%2Fa.json", 'x'), 'a.json');
    assert.strictEqual(api.filenameFrom('attachment; filename="a\u0000b\u001f.json"', 'x'), 'ab.json');
    assert.ok(api.filenameFrom(`attachment; filename="${'a'.repeat(400)}.json"`, 'x').length <= 150);
});

test('filenameFrom: dùng tên dự phòng khi thiếu hoặc hỏng', () => {
    const { api } = load({ fetchImpl: async () => response() });
    assert.strictEqual(api.filenameFrom(null, 'fallback.json'), 'fallback.json');
    assert.strictEqual(api.filenameFrom('inline', 'fallback.json'), 'fallback.json');
    assert.strictEqual(api.filenameFrom('attachment; xfilename="a.json"', 'fallback.json'), 'fallback.json');
    assert.strictEqual(api.filenameFrom(null, '../up/fallback.json'), 'fallback.json');
    assert.strictEqual(api.filenameFrom(null, ''), 'metis_export');
    // Mã hóa phần trăm hỏng thì rơi về filename="..." thay vì ném lỗi.
    assert.strictEqual(api.filenameFrom('attachment; filename*=UTF-8\'\'%E0%A4%A; filename="ok.json"', 'x'), 'ok.json');
});

// ── Thông báo lỗi ─────────────────────────────────────────────────────────────

test('errorText: detail chuỗi, lỗi 422, error và phản hồi không phải JSON', async () => {
    const { api } = load({ fetchImpl: async () => response() });
    assert.strictEqual(await api.errorText(response({ ok: false, status: 401, body: { detail: 'Chưa xác thực — vui lòng đăng nhập.' } })),
        'Chưa xác thực — vui lòng đăng nhập.');
    assert.strictEqual(await api.errorText(response({ ok: false, status: 422, body: { detail: [{ msg: 'Field required' }, { msg: 'Bad value' }, {}] } })),
        'Field required; Bad value');
    assert.strictEqual(await api.errorText(response({ ok: false, status: 500, body: { error: 'boom' } })), 'boom');
    assert.strictEqual(await api.errorText(response({ ok: false, status: 502 })), 'HTTP 502');
    assert.strictEqual(await api.errorText(response({ ok: false, status: 500, body: { detail: '   ' } })), 'HTTP 500');
    assert.strictEqual(await api.errorText(response({ ok: false, status: 500, body: null })), 'HTTP 500');
});

// ── Dựng yêu cầu STIX ─────────────────────────────────────────────────────────

test('buildStixRequest: chuỗi trần là "unknown", đối tượng giữ đánh giá hợp lệ', () => {
    const { api } = load({ fetchImpl: async () => response() });
    const body = api.buildStixRequest([
        '  198.51.100.7 ',
        { value: 'evil.example', verdict: 'MALICIOUS', confidence: 87.6, description: '  C2 đã xác nhận  ' },
        { value: 'odd.example', verdict: 'definitely-bad' },
        { value: '   ' },
        '',
        null,
    ], { tlp: 'AMBER', sourceName: 'Metis SOC' });
    assert.deepStrictEqual(JSON.parse(JSON.stringify(body)), {
        indicators: [
            { value: '198.51.100.7', verdict: 'unknown' },
            { value: 'evil.example', verdict: 'malicious', confidence: 88, description: 'C2 đã xác nhận' },
            { value: 'odd.example', verdict: 'unknown' },
        ],
        tlp: 'amber',
        source_name: 'Metis SOC',
    });
});

test('buildStixRequest: confidence kẹp trong 0-100, bỏ giá trị không phải số, cắt mô tả và danh sách', () => {
    const { api } = load({ fetchImpl: async () => response() });
    const conf = (c) => api.buildStixRequest([{ value: 'a.example', confidence: c }]).indicators[0].confidence;
    assert.strictEqual(conf(250), 100);
    assert.strictEqual(conf(-5), 0);
    assert.strictEqual(conf('42'), 42);
    assert.strictEqual(conf(0), 0);
    for (const bad of [null, undefined, '', 'cao', NaN]) assert.strictEqual(conf(bad), undefined, `confidence ${String(bad)}`);
    assert.strictEqual(api.buildStixRequest([{ value: 'a.example', description: 'x'.repeat(900) }]).indicators[0].description.length, 500);
    const many = Array.from({ length: 800 }, (_, i) => `10.0.${i >> 8}.${i & 255}`);
    assert.strictEqual(api.buildStixRequest(many).indicators.length, 500);
    // Một giá trị đơn (không phải mảng) cũng được nhận.
    assert.strictEqual(api.buildStixRequest('example.com').indicators[0].value, 'example.com');
    assert.deepStrictEqual(JSON.parse(JSON.stringify(api.buildStixRequest([]))), { indicators: [], tlp: '' });
});

test('TLP: nhận white/clear/green/amber/red, còn lại là không gắn TLP', () => {
    const { api } = load({ fetchImpl: async () => response() });
    assert.strictEqual(api.normalizeTlp('CLEAR'), 'white');
    for (const ok of ['white', 'green', 'amber', 'red']) assert.strictEqual(api.normalizeTlp(` ${ok.toUpperCase()} `), ok);
    for (const bad of ['', null, undefined, 'purple', 'amber+strict', 'TLP:RED']) assert.strictEqual(api.normalizeTlp(bad), '');
});

test('lựa chọn xuất được nhớ: TLP chuẩn hóa cả khi ghi lẫn khi đọc, sighting là cờ 1/0, kho bị chặn không gây lỗi', () => {
    const store = new Map();
    const storage = { getItem: (k) => (store.has(k) ? store.get(k) : null), setItem: (k, v) => store.set(k, v) };
    const { api } = load({ fetchImpl: async () => response(), storage });

    assert.strictEqual(api.getTlpPreference(), '', 'chưa lưu gì thì không gắn TLP');
    api.setTlpPreference(' AMBER ');
    assert.strictEqual(store.get('metis_stix_tlp'), 'amber', 'ghi bản đã chuẩn hóa');
    assert.strictEqual(api.getTlpPreference(), 'amber');
    api.setTlpPreference('purple');
    assert.strictEqual(store.get('metis_stix_tlp'), '', 'mức lạ được ghi thành "không gắn TLP"');

    // Kho có thể do bản cũ hoặc người dùng sửa tay: đọc ra vẫn phải qua chuẩn hóa, không trả nguyên văn.
    store.set('metis_stix_tlp', ' GREEN ');
    assert.strictEqual(api.getTlpPreference(), 'green');
    store.set('metis_stix_tlp', 'CLEAR');
    assert.strictEqual(api.getTlpPreference(), 'white');
    for (const bad of ['TLP:RED', 'purple', 'amber+strict', '0']) {
        store.set('metis_stix_tlp', bad);
        assert.strictEqual(api.getTlpPreference(), '', `giá trị lạ "${bad}" bị bỏ`);
    }

    assert.strictEqual(api.getSightingsPreference(), false, 'mặc định không kèm sighting');
    api.setSightingsPreference(true);
    assert.strictEqual(store.get('metis_stix_sightings'), '1');
    assert.strictEqual(api.getSightingsPreference(), true);
    api.setSightingsPreference(false);
    assert.strictEqual(store.get('metis_stix_sightings'), '0');
    assert.strictEqual(api.getSightingsPreference(), false, '"0" là đã tắt, không phải đã bật');
    store.set('metis_stix_sightings', 'true');
    assert.strictEqual(api.getSightingsPreference(), false, 'chỉ đúng "1" mới là bật');

    const blocked = { getItem() { throw new Error('bị chặn'); }, setItem() { throw new Error('bị chặn'); } };
    const { api: blockedApi } = load({ fetchImpl: async () => response(), storage: blocked });
    assert.strictEqual(blockedApi.getTlpPreference(), '');
    assert.strictEqual(blockedApi.getSightingsPreference(), false);
    assert.doesNotThrow(() => blockedApi.setTlpPreference('red'));
    assert.doesNotThrow(() => blockedApi.setSightingsPreference(true));
});

test('stixSupports: chỉ IP, domain, URL và hash có độ dài STIX hỗ trợ', () => {
    const { api } = load({ fetchImpl: async () => response() });
    assert.ok(api.stixSupports('ip', '203.0.113.9'));
    assert.ok(api.stixSupports('domain', 'example.com'));
    assert.ok(api.stixSupports('url', 'http://example.com/a'));
    for (const n of [32, 40, 64, 128]) assert.ok(api.stixSupports('hash', 'a'.repeat(n)), `hash ${n}`);
    assert.ok(!api.stixSupports('hash', 'a'.repeat(96)), 'SHA-384 backend không dựng được pattern');
    for (const type of ['infra', 'keyword', 'ransomware', 'ta', '', undefined]) assert.ok(!api.stixSupports(type, 'example.com'), `type ${type}`);
    assert.ok(!api.stixSupports('ip', '   '));
    assert.ok(!api.stixSupports('ip', null));
});

test('danh sách đánh giá, TLP và độ dài hash khớp với stix_export.py', () => {
    const { api } = load({ fetchImpl: async () => response() });
    const py = read('backend', 'stix_export.py');
    const block = (name) => {
        const m = py.match(new RegExp(`${name}\\s*=\\s*\\{([\\s\\S]*?)\\n\\}`)) || py.match(new RegExp(`${name}\\s*=\\s*\\{([^}]*)\\}`));
        assert.ok(m, `không thấy ${name} trong stix_export.py`);
        return m[1];
    };
    const verdicts = [...block('_VERDICT_TO_TYPE').matchAll(/"(\w+)"\s*:/g)].map((m) => m[1]);
    for (const v of verdicts) assert.strictEqual(api.normalizeVerdict(v), v, `backend nhận "${v}" nhưng giao diện không`);
    assert.strictEqual(api.normalizeVerdict('khong-co'), 'unknown');
    const lengths = [...block('_HASH_TYPES').matchAll(/(\d+)\s*:\s*\(/g)].map((m) => Number(m[1]));
    for (const n of lengths) assert.ok(api.stixSupports('hash', 'f'.repeat(n)), `backend hỗ trợ hash dài ${n}`);
    assert.strictEqual(api.stixSupports('hash', 'f'.repeat(48)), false);
    const tlp = py.match(/markings\s*=\s*\{([^}]*)\}/);
    assert.ok(tlp, 'không thấy bảng TLP trong stix_export.py');
    for (const name of [...tlp[1].matchAll(/"(\w+)"\s*:/g)].map((m) => m[1])) {
        assert.notStrictEqual(api.normalizeTlp(name), '', `backend nhận TLP "${name}" nhưng giao diện bỏ nó`);
    }
});

// ── Tải tệp ───────────────────────────────────────────────────────────────────

test('download: gọi API cùng origin, lưu Blob với tên từ Content-Disposition rồi thu hồi URL', async () => {
    const { api, fetchCalls, created, clicked, revoked, timers } = load({
        fetchImpl: async () => response({ disposition: 'attachment; filename="metis_case_7.stix2.json"', text: '{"type":"bundle"}' }),
    });
    const name = await api.download('/api/ai/case/7/export/stix', { method: 'GET' }, 'fallback.json');
    assert.strictEqual(name, 'metis_case_7.stix2.json');
    assert.strictEqual(fetchCalls.length, 1);
    assert.strictEqual(fetchCalls[0].url, `${ORIGIN}/api/ai/case/7/export/stix`);
    assert.strictEqual(fetchCalls[0].init.method, 'GET');
    const link = created.find((n) => n.download);
    assert.ok(link, 'không tạo thẻ <a download>');
    assert.strictEqual(link.download, 'metis_case_7.stix2.json');
    assert.match(link.href, /^blob:/);
    assert.strictEqual(clicked.length, 1);
    assert.ok(link.removed, 'thẻ <a> phải được gỡ sau khi bấm');
    assert.strictEqual(revoked.length, 0, 'chưa thu hồi ngay: trình duyệt cần thời gian bắt đầu tải');
    assert.strictEqual(timers.length, 1);
    timers[0].fn();
    assert.deepStrictEqual(revoked, [link.href]);
});

test('download: URL tuyệt đối được giữ nguyên, thiếu Content-Disposition thì dùng tên dự phòng', async () => {
    const { api, fetchCalls, created } = load({ fetchImpl: async () => response({ text: 'x' }) });
    const name = await api.download(`${ORIGIN}/api/ai/case/9/export`, {}, 'metis_case_9.md');
    assert.strictEqual(name, 'metis_case_9.md');
    assert.strictEqual(fetchCalls[0].url, `${ORIGIN}/api/ai/case/9/export`);
    assert.strictEqual(created.find((n) => n.download).download, 'metis_case_9.md');
});

test('download: lỗi HTTP thành Error mang thông báo của backend và không lưu tệp', async () => {
    const { api, created, clicked } = load({
        fetchImpl: async () => response({ ok: false, status: 401, body: { detail: 'Chưa xác thực — vui lòng đăng nhập.' } }),
    });
    await assert.rejects(api.download('/api/ai/case/1/export', {}, 'x.md'), /Chưa xác thực — vui lòng đăng nhập\./);
    assert.strictEqual(created.length, 0);
    assert.strictEqual(clicked.length, 0);
});

// ── Mở trang HTML của API ở tab mới ───────────────────────────────────────────

// Tab giả: opener còn tham chiếu về trang gọi, location.replace ghi lại nơi tab được trỏ tới.
function fakeTab() {
    const tab = {
        opener: { trang: 'metis' },
        closed: false,
        document: { title: '', body: { textContent: '' } },
        replaced: [],
        location: { replace(u) { tab.replaced.push(u); } },
        close() { tab.closed = true; },
    };
    return tab;
}

const htmlResponse = (html) => ({ ...response(), text: async () => html });

test('openHtml: mở tab ngay lúc bấm (trước khi chờ mạng), tải bằng fetch rồi trỏ tab sang Blob UTF-8 đã bọc cách ly', async () => {
    const tab = fakeTab();
    let release;
    const gate = new Promise((resolve) => { release = resolve; });
    const html = '<!doctype html><title>Báo cáo</title><p>tiếng Việt: đáng ngờ</p>';
    const { api, fetchCalls, opened, blobs, builtDocs } = load({
        openImpl: () => tab,
        fetchImpl: async () => { await gate; return htmlResponse(html); },
    });
    const pending = api.openHtml('/api/ai/reports/mantis_report_7.html');
    // Đồng bộ với cú bấm: tab đã mở dù phản hồi chưa về (mở sau await dễ bị chặn popup).
    assert.deepStrictEqual(Array.from(opened[0]), ['', '_blank']);
    assert.strictEqual(opened.length, 1);
    assert.strictEqual(tab.opener, null, 'tab mới không được giữ tham chiếu ngược về Metis');
    assert.strictEqual(tab.document.body.textContent, 'Đang tải…');
    assert.strictEqual(tab.replaced.length, 0, 'chưa có gì để hiển thị');
    release();
    const href = await pending;
    assert.strictEqual(fetchCalls.length, 1);
    assert.strictEqual(fetchCalls[0].url, `${ORIGIN}/api/ai/reports/mantis_report_7.html`);
    assert.strictEqual(fetchCalls[0].init.method, 'GET');
    assert.deepStrictEqual(tab.replaced, [href]);
    assert.match(href, /^blob:/);
    assert.strictEqual(opened.length, 1, 'không mở thêm tab thứ hai');
    assert.strictEqual(tab.closed, false);
    assert.strictEqual(blobs[0].type, 'text/html;charset=utf-8', 'thiếu charset thì tiếng Việt bị đọc sai');
    // Báo cáo không được mở thẳng bằng Blob (cùng origin với Metis, script đọc được token): nó nằm trong srcdoc của iframe cách ly.
    assert.ok(!(await blobs[0].text()).startsWith(html), 'Blob không phải HTML trần của báo cáo');
    const { frame, csp } = reportFrame(builtDocs[0]);
    assert.strictEqual(frame.attrs.srcdoc, html);
    assert.strictEqual(csp.attrs.content, api.REPORT_CSP);
    assert.strictEqual(builtDocs[0].title, 'mantis_report_7.html');
});

test('openHtml: lỗi HTTP đóng tab trống và báo thông báo của backend, không tạo Blob', async () => {
    const tab = fakeTab();
    const { api, blobs } = load({
        openImpl: () => tab,
        fetchImpl: async () => response({ ok: false, status: 401, body: { detail: 'Chưa xác thực — vui lòng đăng nhập.' } }),
    });
    await assert.rejects(api.openHtml('/api/ai/reports/x.html'), /Chưa xác thực — vui lòng đăng nhập\./);
    assert.strictEqual(tab.closed, true, 'tab trống phải được đóng');
    assert.strictEqual(tab.replaced.length, 0);
    assert.strictEqual(blobs.length, 0);
});

test('openHtml: lỗi mạng cũng đóng tab trống và ném lại lỗi gốc', async () => {
    const tab = fakeTab();
    const { api } = load({ openImpl: () => tab, fetchImpl: async () => { throw new TypeError('Failed to fetch'); } });
    await assert.rejects(api.openHtml('/api/ai/reports/x.html'), /Failed to fetch/);
    assert.strictEqual(tab.closed, true);
});

test('openHtml: URL tuyệt đối được giữ nguyên và init của người gọi được dùng', async () => {
    const { api, fetchCalls } = load({ openImpl: () => fakeTab(), fetchImpl: async () => htmlResponse('<p>x</p>') });
    await api.openHtml(`${ORIGIN}/api/ai/reports/a.html`, { method: 'GET', headers: { Accept: 'text/html' } });
    assert.strictEqual(fetchCalls[0].url, `${ORIGIN}/api/ai/reports/a.html`);
    assert.strictEqual(fetchCalls[0].init.headers.Accept, 'text/html');
});

test('openHtml: trình duyệt chặn tab trống thì mở Blob sau khi tải xong (noopener)', async () => {
    const second = fakeTab();
    const { api, opened } = load({
        openImpl: (url) => (url === '' ? null : second),
        fetchImpl: async () => htmlResponse('<p>x</p>'),
    });
    const href = await api.openHtml('/api/ai/reports/x.html');
    assert.strictEqual(opened.length, 2);
    assert.deepStrictEqual(Array.from(opened[1]), [href, '_blank', 'noopener']);
});

test('openHtml: bị chặn cả hai lần thì báo lỗi rõ ràng thay vì im lặng', async () => {
    const { api } = load({ openImpl: () => null, fetchImpl: async () => htmlResponse('<p>x</p>') });
    await assert.rejects(api.openHtml('/api/ai/reports/x.html'), /chặn tab mới/);
});

test('openHtml: không trang trí được tab trống (document ném lỗi) vẫn dùng tab đó', async () => {
    const tab = fakeTab();
    Object.defineProperty(tab, 'document', { get() { throw new Error('cross-origin'); } });
    const { api } = load({ openImpl: () => tab, fetchImpl: async () => htmlResponse('<p>x</p>') });
    const href = await api.openHtml('/api/ai/reports/x.html');
    assert.deepStrictEqual(tab.replaced, [href]);
    assert.strictEqual(tab.opener, null);
});

test('openHtml: không thu hồi Blob ngay (tab còn tải lại được), chỉ bỏ cái cũ nhất khi vượt 20', async () => {
    let n = 0;
    const { api, revoked } = load({
        openImpl: () => fakeTab(),
        // Kích thước khác nhau → URL khác nhau trong mock createObjectURL.
        fetchImpl: async () => htmlResponse('x'.repeat(++n)),
    });
    const hrefs = [];
    for (let i = 0; i < 20; i += 1) hrefs.push(await api.openHtml('/api/ai/reports/x.html'));
    assert.strictEqual(new Set(hrefs).size, 20);
    assert.deepStrictEqual(revoked, [], 'đủ 20 Blob vẫn giữ nguyên');
    for (let i = 0; i < 3; i += 1) hrefs.push(await api.openHtml('/api/ai/reports/x.html'));
    assert.deepStrictEqual(Array.from(revoked), hrefs.slice(0, 3), 'bỏ theo thứ tự cũ nhất trước');
});

// ── Báo cáo AI: script của chính nó chạy được nhưng ở origin mờ, không đọc được token ─────────

// Bỏ chú thích khối và chú thích cả dòng: chú thích được phép giải thích vì sao một thứ bị cấm, kiểm tra chỉ áp dụng cho mã.
function stripComments(text) {
    return String(text).replace(/\/\*[\s\S]*?\*\//g, '').replace(/^[ \t]*\/\/.*$/gm, '');
}

function reportFrame(doc) {
    const frame = doc.body.children.find((n) => n.tag === 'iframe');
    const csp = doc.head.children.find((n) => n.tag === 'meta' && n.attrs['http-equiv'] === 'Content-Security-Policy');
    return { frame, csp };
}

test('báo cáo AI: sandbox cho script/tải về/in nhưng KHÔNG BAO GIỜ có allow-same-origin (nếu có thì đọc được token)', () => {
    const { api } = load();
    const tokens = api.REPORT_SANDBOX.split(/\s+/);
    for (const needed of ['allow-scripts', 'allow-modals', 'allow-downloads']) assert.ok(tokens.includes(needed), needed);
    assert.ok(!tokens.includes('allow-same-origin'));
    assert.ok(!tokens.includes('allow-top-navigation') && !tokens.includes('allow-forms'));
    // Người gọi có cố bật lại cũng không được: buildIsolatedPage bỏ allow-same-origin.
    const { api: a2, builtDocs } = load();
    a2.buildIsolatedPage('<p>x</p>', "default-src 'none'", 't', 'allow-scripts allow-same-origin allow-modals');
    assert.strictEqual(reportFrame(builtDocs[0]).frame.attrs.sandbox, 'allow-scripts allow-modals');
});

test('báo cáo AI: CSP chặn mọi kết nối ra ngoài và chỉ cho tải CSS/font từ cdnjs', () => {
    const { api } = load();
    const directives = Object.fromEntries(api.REPORT_CSP.split(';').map((d) => d.trim().split(/\s+/)).map(([k, ...v]) => [k, v]));
    assert.deepStrictEqual(directives['default-src'], ["'none'"]);
    assert.deepStrictEqual(directives['connect-src'], ["'none'"], 'script độc không được gửi dữ liệu ra ngoài');
    assert.deepStrictEqual(directives['form-action'], ["'none'"]);
    assert.deepStrictEqual(directives['base-uri'], ["'none'"]);
    assert.deepStrictEqual(directives['img-src'], ['data:'], 'ảnh từ máy chủ ngoài dùng làm beacon');
    assert.deepStrictEqual(directives['style-src'], ["'unsafe-inline'", 'https://cdnjs.cloudflare.com']);
    assert.deepStrictEqual(directives['font-src'], ['https://cdnjs.cloudflare.com', 'data:']);
    for (const [name, values] of Object.entries(directives)) {
        assert.ok(!values.some((v) => v === '*' || v === 'http:' || v === 'https:'), `${name} quá rộng`);
    }
});

test('báo cáo AI: nút Mở tab mới dùng cùng CSP/sandbox với route của backend (không lệch nhau)', () => {
    const { api } = load();
    const main = read('backend', 'main.py');
    const block = main.match(/AI_REPORT_HEADERS = \{\s*"Content-Security-Policy": \(([\s\S]*?)\),\s*"X-Content-Type-Options"/);
    assert.ok(block, 'không thấy AI_REPORT_HEADERS trong backend/main.py');
    const header = [...block[1].matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1]).join('');
    const directives = header.split(';').map((d) => d.trim()).filter(Boolean);
    const sandbox = directives.find((d) => /^sandbox\b/.test(d));
    assert.ok(sandbox, 'header của backend phải có directive sandbox (mở thẳng URL báo cáo cũng cách ly)');
    assert.deepStrictEqual(sandbox.split(/\s+/).slice(1).sort(), api.REPORT_SANDBOX.split(/\s+/).sort());
    assert.ok(!/allow-same-origin/.test(header));
    // <meta> không hỗ trợ sandbox và frame-ancestors: phần còn lại phải giống hệt.
    const rest = directives.filter((d) => !/^(sandbox|frame-ancestors)\b/.test(d)).join('; ');
    assert.strictEqual(rest, api.REPORT_CSP);
    assert.match(header, /frame-ancestors 'self'/);
});

test('withReportCsp: chèn CSP ngay sau <head> (trước mọi nội dung khác); không có <head> thì chèn ở đầu', () => {
    const { api } = load();
    const tag = `<meta http-equiv="Content-Security-Policy" content="${api.REPORT_CSP}">`;
    const out = api.withReportCsp('<!DOCTYPE html>\n<html>\n<head>\n<meta charset="UTF-8"><title>x</title></head><body></body></html>');
    assert.ok(out.includes(`<head>${tag}\n<meta charset="UTF-8">`), out.slice(0, 200));
    assert.strictEqual(api.withReportCsp('<p>không có head</p>'), `${tag}<p>không có head</p>`);
    assert.strictEqual(out.split(tag).length - 1, 1);
});

test('openReport: báo cáo có sẵn trong bộ nhớ mở ngay ở tab mới trong cú bấm, không gọi mạng', () => {
    const tab = fakeTab();
    const { api, fetchCalls, opened, blobs, builtDocs } = load({ openImpl: () => tab, fetchImpl: async () => { throw new Error('không được gọi'); } });
    const href = api.openReport('<p>Báo cáo</p>', 'case.html');
    assert.deepStrictEqual(Array.from(opened[0]), ['', '_blank']);
    assert.strictEqual(tab.opener, null);
    assert.strictEqual(fetchCalls.length, 0);
    assert.deepStrictEqual(tab.replaced, [href]);
    assert.strictEqual(blobs[0].type, 'text/html;charset=utf-8');
    assert.strictEqual(reportFrame(builtDocs[0]).frame.attrs.srcdoc, '<p>Báo cáo</p>');
    assert.strictEqual(reportFrame(builtDocs[0]).frame.attrs.sandbox, api.REPORT_SANDBOX);
    assert.strictEqual(reportFrame(builtDocs[0]).frame.attrs.allow, 'clipboard-write');
});

test('openReport: trình duyệt chặn popup (window.open trả null cả hai lần) thì báo lỗi rõ ràng, không im lặng', () => {
    const { api, opened } = load({ openImpl: () => null });
    assert.throws(() => api.openReport('<p>x</p>', 'a.html'), /chặn tab mới/);
    assert.strictEqual(opened.length, 2, 'thử tab trống rồi thử mở thẳng một lần');
});

test('openReport: trỏ tab sang trang báo cáo thất bại thì đóng tab trống thay vì để lại tab "Đang tải…"', () => {
    const tab = fakeTab();
    tab.location.replace = () => { throw new Error('không điều hướng được'); };
    const { api } = load({ openImpl: () => tab });
    assert.throws(() => api.openReport('<p>x</p>', 'a.html'), /không điều hướng được/);
    assert.strictEqual(tab.closed, true);
});

test('hộp xem báo cáo AI (ai.js): iframe không còn allow-same-origin và Mở tab mới đi qua bản cách ly', () => {
    const ai = read('frontend', 'ai.js');
    const fn = ai.match(/function showReportViewerModal[\s\S]*?\n    \}\n/);
    assert.ok(fn, 'không thấy showReportViewerModal');
    const code = stripComments(fn[0]);
    assert.ok(!/allow-same-origin/.test(code));
    assert.match(code, /iframe\.setAttribute\('sandbox', exporter\.REPORT_SANDBOX/);
    assert.match(code, /iframe\.setAttribute\('allow', 'clipboard-write'\)/, 'thiếu quyền clipboard thì nút Copy trong báo cáo không chạy');
    assert.match(code, /iframe\.setAttribute\('referrerpolicy', 'no-referrer'\)/);
    assert.match(code, /exporter\.withReportCsp\(htmlContent\)/);
    assert.match(code, /window\.MetisExport\.openReport\(htmlContent/);
    assert.ok(!/window\.open\(blobUrl/.test(code), 'mở thẳng Blob của báo cáo là chạy script với origin của Metis');
});

test('toàn bộ frontend: không nơi nào bật allow-same-origin cho nội dung do dữ liệu tạo ra', () => {
    for (const file of fs.readdirSync(path.join(ROOT, 'frontend')).filter((f) => /\.(js|html)$/.test(f))) {
        const text = stripComments(read('frontend', file));
        const hits = [...text.matchAll(/allow-same-origin/g)].length;
        // export-utils.js chỉ nhắc tới nó trong mã để LOẠI khỏi sandbox.
        const allowed = file === 'export-utils.js' ? 1 : 0;
        assert.ok(hits <= allowed, `${file}: ${hits} chỗ nhắc allow-same-origin`);
    }
});

test('không nơi nào mở thẳng Blob HTML ở tab mới (cùng origin với Metis): phải qua openReport/openHtml/openPage', () => {
    for (const file of fs.readdirSync(path.join(ROOT, 'frontend')).filter((f) => /\.js$/.test(f))) {
        if (file === 'export-utils.js') continue; // nơi duy nhất dựng trang bọc cách ly rồi mới mở
        const code = stripComments(read('frontend', file));
        assert.ok(!/window\.open\(\s*URL\.createObjectURL/.test(code), `${file}: window.open(URL.createObjectURL(...))`);
        assert.ok(!/window\.open\(\s*(?:blobUrl|blob_url|objectUrl|url)\s*[,)]/.test(code.replace(/window\.open\(\s*url\s*,\s*'_blank'/g, '')),
            `${file}: window.open() thẳng một Blob URL`);
    }
});

// ── Mở tài nguyên không tin cậy (artifact Binary Lab): cách ly, đúng MIME, hoặc tải về ───────────

const BL_CSP = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:";

test('mimeOf: bỏ tham số, về chữ thường', () => {
    const { api } = load({ fetchImpl: async () => response() });
    assert.strictEqual(api.mimeOf('Text/HTML; charset=utf-8'), 'text/html');
    assert.strictEqual(api.mimeOf('  application/pdf '), 'application/pdf');
    assert.strictEqual(api.mimeOf(null), '');
});

test('cspForMeta: giữ chính sách của máy chủ, bỏ directive mà <meta> không hỗ trợ, thiếu thì dùng mặc định chặt', () => {
    const { api } = load({ fetchImpl: async () => response() });
    assert.strictEqual(api.cspForMeta(BL_CSP), "default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:");
    assert.strictEqual(api.cspForMeta("default-src 'none'; frame-ancestors 'none'; report-uri /x; report-to y; img-src data:"), "default-src 'none'; img-src data:");
    assert.strictEqual(api.cspForMeta('SANDBOX allow-scripts; Default-Src \'self\''), "Default-Src 'self'");
    const strict = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:";
    for (const missing of [null, undefined, '', '   ', 'sandbox', ' ; sandbox allow-scripts ; ']) {
        assert.strictEqual(api.cspForMeta(missing), strict, `header ${JSON.stringify(missing)} phải về mặc định chặt`);
    }
});

test('buildIsolatedPage: iframe sandbox rỗng + CSP, nội dung đi qua srcdoc bằng setAttribute (không nối chuỗi HTML)', () => {
    const { api, builtDocs } = load({ fetchImpl: async () => response() });
    const hostile = '"><script>alert(1)</script><img src=x onerror=alert(2)>';
    const page = api.buildIsolatedPage(hostile, "default-src 'none'", 'report.html');
    assert.match(page, /^<!doctype html><html>/);
    assert.strictEqual(builtDocs.length, 1);
    const doc = builtDocs[0];
    assert.strictEqual(doc.title, 'report.html');
    const [charset, policy] = doc.head.children;
    assert.strictEqual(charset.attrs.charset, 'utf-8');
    assert.strictEqual(policy.attrs['http-equiv'], 'Content-Security-Policy');
    assert.strictEqual(policy.attrs.content, "default-src 'none'");
    assert.strictEqual(doc.head.children[0], charset, 'meta CSP đứng trong <head>, trước nội dung báo cáo');
    assert.strictEqual(doc.body.children.length, 1, 'thân trang chỉ có đúng một iframe');
    const frame = doc.body.children[0];
    assert.strictEqual(frame.tag, 'iframe');
    assert.strictEqual(frame.attrs.sandbox, '', 'sandbox rỗng: không script, không form, không popup, không same-origin');
    assert.strictEqual(frame.attrs.srcdoc, hostile);
    assert.strictEqual(frame.attrs.referrerpolicy, 'no-referrer');
    assert.ok(!Object.keys(frame.attrs).some((k) => /^on/i.test(k)), 'không gắn trình xử lý sự kiện');
});

test('openPage: HTML được bọc cách ly, dùng đúng CSP của máy chủ, tab mở ngay lúc bấm', async () => {
    const tab = fakeTab();
    const html = '<!doctype html><title>Báo cáo</title><script>window.stolen = localStorage.token</script><p>tiếng Việt</p>';
    const { api, fetchCalls, opened, blobs, builtDocs } = load({
        openImpl: () => tab,
        fetchImpl: async () => response({ type: 'text/html; charset=utf-8', csp: BL_CSP, text: html }),
    });
    const pending = api.openPage('/api/binary-lab/jobs/bl_0123456789abcdef/artifacts/out%2Freport.html');
    assert.deepStrictEqual(Array.from(opened[0]), ['', '_blank'], 'mở tab đồng bộ với cú bấm');
    const result = await pending;
    assert.strictEqual(fetchCalls[0].url, `${ORIGIN}/api/binary-lab/jobs/bl_0123456789abcdef/artifacts/out%2Freport.html`);
    assert.strictEqual(result.action, 'open');
    assert.deepStrictEqual(tab.replaced, [result.href]);
    assert.strictEqual(blobs[0].type, 'text/html;charset=utf-8');
    // Tab chỉ nhận trang bọc, không bao giờ nhận HTML gốc: Blob URL cùng origin với Metis nên script gốc đọc được token.
    assert.match(await blobs[0].text(), /^<!doctype html><html>/);
    // Trong cây DOM đã dựng, HTML gốc chỉ được xuất hiện ở đúng một chỗ: thuộc tính srcdoc của iframe cách ly.
    const holders = [];
    const walk = (n) => {
        for (const [k, v] of Object.entries(n.attrs || {})) if (String(v).includes('localStorage.token')) holders.push(`${n.tag}[${k}]`);
        if (String(n.textContent || '').includes('localStorage.token')) holders.push(`${n.tag}.textContent`);
        (n.children || []).forEach(walk);
    };
    walk(builtDocs[0].head);
    walk(builtDocs[0].body);
    assert.deepStrictEqual(holders, ['iframe[srcdoc]']);
    const frame = builtDocs[0].body.children[0];
    assert.strictEqual(frame.attrs.sandbox, '');
    assert.strictEqual(frame.attrs.srcdoc, html);
    assert.strictEqual(builtDocs[0].head.children[1].attrs.content, "default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:");
    assert.strictEqual(builtDocs[0].title, 'report.html', 'tiêu đề tab là tên tệp, đã bỏ đường dẫn');
});

test('openPage: PDF, văn bản, JSON và ảnh raster mở bằng Blob đúng MIME, không bọc', async () => {
    const cases = [
        ['application/pdf', 'application/pdf'],
        ['text/plain', 'text/plain;charset=utf-8'],
        ['text/plain; charset=utf-8', 'text/plain;charset=utf-8'],
        ['application/json', 'application/json'],
        ['image/png', 'image/png'],
        ['image/jpeg', 'image/jpeg'],
        ['image/gif', 'image/gif'],
        ['image/webp', 'image/webp'],
    ];
    for (const [type, expected] of cases) {
        const tab = fakeTab();
        const { api, blobs, builtDocs, created } = load({ openImpl: () => tab, fetchImpl: async () => response({ type, text: 'noi dung' }) });
        const result = await api.openPage('/api/binary-lab/jobs/bl_0123456789abcdef/artifacts/x');
        assert.strictEqual(result.action, 'open', type);
        assert.strictEqual(blobs[0].type, expected, type);
        assert.strictEqual(builtDocs.length, 0, `${type} không cần bọc`);
        assert.strictEqual(created.filter((n) => n.download).length, 0, `${type} không bị tải về`);
        assert.deepStrictEqual(tab.replaced, [result.href], type);
    }
});

test('openPage: loại có thể chạy script với origin của Metis (SVG/XML/XHTML) và mọi loại lạ bị tải về, không mở', async () => {
    const risky = ['image/svg+xml', 'text/xml', 'application/xml', 'application/xhtml+xml', 'text/javascript',
        'application/javascript', 'text/css', 'text/csv', 'application/zip', 'application/octet-stream',
        'application/x-msdownload', 'multipart/x-mixed-replace', 'video/mp4', '', 'image/svg+xml; charset=utf-8'];
    for (const type of risky) {
        const tab = fakeTab();
        const { api, created, clicked, builtDocs } = load({
            openImpl: () => tab,
            fetchImpl: async () => response({ type: type || null, text: '<svg onload="alert(1)"/>' }),
        });
        const result = await api.openPage('/api/binary-lab/jobs/bl_0123456789abcdef/artifacts/dir/evil.svg');
        assert.deepStrictEqual({ ...result }, { action: 'download', name: 'evil.svg' }, `loại ${JSON.stringify(type)}`);
        assert.strictEqual(tab.closed, true, `tab trống phải đóng (${JSON.stringify(type)})`);
        assert.strictEqual(tab.replaced.length, 0, `không được hiển thị ${JSON.stringify(type)}`);
        assert.strictEqual(builtDocs.length, 0);
        assert.strictEqual(clicked.length, 1);
        assert.strictEqual(created.find((n) => n.download).download, 'evil.svg');
    }
});

test('openPage: PDF chỉ mở khi trình duyệt có bộ xem PDF, không thì tải về đúng tên và không để lại tab trống', async () => {
    const run = async (navigatorImpl) => {
        const tab = fakeTab();
        const env = load({ openImpl: () => tab, navigatorImpl, fetchImpl: async () => response({ type: 'application/pdf', text: '%PDF' }) });
        const result = await env.api.openPage('/api/binary-lab/jobs/bl_0123456789abcdef/artifacts/bao%20cao.pdf');
        return { result: { ...result }, tab, env };
    };
    const noViewer = await run({ pdfViewerEnabled: false });
    assert.deepStrictEqual(noViewer.result, { action: 'download', name: 'bao cao.pdf' });
    assert.strictEqual(noViewer.tab.closed, true, 'tab trống phải đóng');
    assert.strictEqual(noViewer.tab.replaced.length, 0);
    assert.strictEqual(noViewer.env.created.find((n) => n.download).download, 'bao cao.pdf');
    // Có bộ xem, hoặc trình duyệt không khai báo (cũ): giữ hành vi mở trong tab.
    for (const nav of [{ pdfViewerEnabled: true }, {}, undefined]) {
        const shown = await run(nav);
        assert.strictEqual(shown.result.action, 'open', JSON.stringify(nav));
        assert.strictEqual(shown.tab.replaced.length, 1);
        assert.strictEqual(shown.env.created.filter((n) => n.download).length, 0);
    }
    // Chỉ PDF bị ảnh hưởng: văn bản vẫn mở dù không có bộ xem PDF.
    const tab = fakeTab();
    const { api } = load({ openImpl: () => tab, navigatorImpl: { pdfViewerEnabled: false }, fetchImpl: async () => response({ type: 'text/plain', text: 'x' }) });
    assert.strictEqual((await api.openPage('/api/binary-lab/jobs/bl_0123456789abcdef/artifacts/r.md')).action, 'open');
});

test('openPage: Content-Disposition attachment luôn tải về, lấy tên từ máy chủ', async () => {
    const tab = fakeTab();
    const { api, created } = load({
        openImpl: () => tab,
        fetchImpl: async () => response({ type: 'application/pdf', disposition: 'attachment; filename="bao cao.pdf"', text: '%PDF' }),
    });
    const result = await api.openPage('/api/binary-lab/jobs/bl_0123456789abcdef/artifacts/x.pdf?download=true');
    assert.deepStrictEqual({ ...result }, { action: 'download', name: 'bao cao.pdf' });
    assert.strictEqual(tab.closed, true);
    assert.strictEqual(created.find((n) => n.download).download, 'bao cao.pdf');
});

test('openPage: lỗi HTTP đóng tab trống, báo thông báo của backend và không tạo Blob', async () => {
    const tab = fakeTab();
    const { api, blobs, builtDocs } = load({
        openImpl: () => tab,
        fetchImpl: async () => response({ ok: false, status: 404, body: { detail: 'Artifact not found.' } }),
    });
    await assert.rejects(api.openPage('/api/binary-lab/jobs/bl_0123456789abcdef/artifacts/nope.html'), /Artifact not found\./);
    assert.strictEqual(tab.closed, true);
    assert.strictEqual(blobs.length, 0);
    assert.strictEqual(builtDocs.length, 0);
});

test('openPage: popup bị chặn thì mở sau khi tải xong; bị chặn hẳn thì báo lỗi rõ ràng', async () => {
    const second = fakeTab();
    const ok = load({ openImpl: (url) => (url === '' ? null : second), fetchImpl: async () => response({ type: 'text/plain', text: 'x' }) });
    const result = await ok.api.openPage('/api/binary-lab/jobs/bl_0123456789abcdef/artifacts/r.md');
    assert.deepStrictEqual(Array.from(ok.opened[1]), [result.href, '_blank', 'noopener']);
    const blocked = load({ openImpl: () => null, fetchImpl: async () => response({ type: 'text/plain', text: 'x' }) });
    await assert.rejects(blocked.api.openPage('/api/binary-lab/jobs/bl_0123456789abcdef/artifacts/r.md'), /chặn tab mới/);
});

// ── Liên kết <a> trỏ vào API ──────────────────────────────────────────────────

function fakeAnchor(attrs) {
    return { getAttribute: (k) => (k in attrs ? attrs[k] : null), hasAttribute: (k) => k in attrs };
}

test('apiLinkSpec: chỉ nhận <a> cùng origin trỏ /api/ mà mở tab mới hoặc tải về', () => {
    const { api } = load({ fetchImpl: async () => response() });
    const api1 = `${ORIGIN}/api/binary-lab/jobs/bl_0123456789abcdef/artifacts/out/r%20a.html`;
    assert.deepStrictEqual({ ...api.apiLinkSpec(fakeAnchor({ href: api1, target: '_blank' })) }, { url: api1, download: false, name: 'r a.html' });
    // href tương đối cũng được hiểu theo origin của API
    assert.strictEqual(api.apiLinkSpec(fakeAnchor({ href: '/api/x/report.pdf', target: '_blank' })).url, `${ORIGIN}/api/x/report.pdf`);
    // tải về: thuộc tính download, đuôi /download hoặc ?download=true
    assert.strictEqual(api.apiLinkSpec(fakeAnchor({ href: `${ORIGIN}/api/binary-lab/jobs/bl_0123456789abcdef/download`, target: '_blank' })).download, true);
    assert.strictEqual(api.apiLinkSpec(fakeAnchor({ href: '/api/x/file.bin', download: '' })).download, true);
    assert.strictEqual(api.apiLinkSpec(fakeAnchor({ href: '/api/x/file.bin?download=true', target: '_blank' })).download, true);
    assert.strictEqual(api.apiLinkSpec(fakeAnchor({ href: '/api/x/file.bin?download=false', target: '_blank' })).download, false);
    // Không phải diện cần token: để trình duyệt xử lý như thường.
    const skipped = [
        { href: `${ORIGIN}/api/x/y` },                                   // cùng tab, không tải về
        { href: `${ORIGIN}/api/x/y`, target: '_self' },
        { href: 'https://evil.example/api/x/y', target: '_blank' },      // origin khác: không gửi token cho họ
        { href: `${ORIGIN}.evil.example/api/x`, target: '_blank' },
        { href: `${ORIGIN}/apix/y`, target: '_blank' },
        { href: `${ORIGIN}/api`, target: '_blank' },
        { href: `${ORIGIN}/static/app.js`, target: '_blank' },
        { href: 'https://attack.mitre.org/techniques/T1059/', target: '_blank' },
        { href: 'blob:http://metis.test/0b9a', download: 'r.html' },
        { href: 'javascript:alert(1)', target: '_blank' },
        { href: 'mailto:a@b.c', target: '_blank' },
        { href: '#top', target: '_blank' },
        { target: '_blank' },
        { href: '', target: '_blank' },
    ];
    for (const attrs of skipped) assert.strictEqual(api.apiLinkSpec(fakeAnchor(attrs)), null, JSON.stringify(attrs));
    assert.strictEqual(api.apiLinkSpec(null), null);
    assert.strictEqual(api.apiLinkSpec({}), null);
});

function clickEvent(anchor, extra = {}) {
    const ev = {
        type: 'click', button: 0, defaultPrevented: false, prevented: 0,
        preventDefault() { ev.defaultPrevented = true; ev.prevented += 1; },
        target: { closest: (sel) => (sel === 'a[href]' ? anchor : null) },
        ...extra,
    };
    return ev;
}

test('ủy quyền click: <a target=_blank> trỏ API đi qua fetch có token; liên kết khác không bị đụng', async () => {
    const tab = fakeTab();
    const { api, listeners, fetchCalls } = load({
        openImpl: () => tab,
        fetchImpl: async () => response({ type: 'text/plain', text: 'x' }),
    });
    assert.ok(listeners.click && listeners.auxclick, 'chưa đăng ký click/auxclick ở document');
    const run = (ev) => { for (const fn of listeners[ev.type]) fn(ev); return ev; };
    const settle = () => new Promise((resolve) => setImmediate(resolve));

    const apiLink = fakeAnchor({ href: `${ORIGIN}/api/binary-lab/jobs/bl_0123456789abcdef/artifacts/r.md`, target: '_blank' });
    const ev1 = run(clickEvent(apiLink));
    assert.strictEqual(ev1.prevented, 1, 'phải chặn điều hướng mặc định (không token)');
    await settle();
    assert.strictEqual(fetchCalls.length, 1);
    assert.strictEqual(fetchCalls[0].url, `${ORIGIN}/api/binary-lab/jobs/bl_0123456789abcdef/artifacts/r.md`);
    assert.strictEqual(tab.replaced.length, 1);

    // Chuột giữa (auxclick) cũng bị chặn; chuột phải thì không.
    assert.strictEqual(run(clickEvent(apiLink, { type: 'auxclick', button: 1 })).prevented, 1);
    assert.strictEqual(run(clickEvent(apiLink, { type: 'auxclick', button: 2 })).prevented, 0);
    assert.strictEqual(run(clickEvent(apiLink, { button: 2 })).prevented, 0);
    await settle();
    assert.strictEqual(fetchCalls.length, 2);

    // Liên kết ngoài, liên kết cùng tab, sự kiện đã bị chặn trước đó, hay không có <a> đều để yên.
    const outside = fakeAnchor({ href: 'https://attack.mitre.org/techniques/T1059/', target: '_blank' });
    assert.strictEqual(run(clickEvent(outside)).prevented, 0);
    assert.strictEqual(run(clickEvent(fakeAnchor({ href: '/api/x/y' }))).prevented, 0);
    assert.strictEqual(run(clickEvent(apiLink, { defaultPrevented: true })).prevented, 0);
    assert.strictEqual(run(clickEvent(null)).prevented, 0);
    assert.strictEqual(run({ type: 'click', button: 0, defaultPrevented: false, preventDefault() { throw new Error('không được gọi'); }, target: {} }).defaultPrevented, false);
    await settle();
    assert.strictEqual(fetchCalls.length, 2, 'không có yêu cầu thừa');
    assert.ok(api.openPage);
});

test('ủy quyền click: liên kết tải về dùng download(), lỗi được báo bằng thông báo', async () => {
    const { listeners, fetchCalls, created, notices } = load({
        openImpl: () => null,
        fetchImpl: async (url) => (/missing/.test(url)
            ? response({ ok: false, status: 404, body: { detail: 'Artifact not found.' } })
            : response({ disposition: 'attachment; filename="bl_0123456789abcdef.zip"', type: 'application/zip', text: 'PK' })),
    });
    const settle = () => new Promise((resolve) => setImmediate(resolve));
    const run = (anchor) => { const ev = clickEvent(anchor); for (const fn of listeners.click) fn(ev); return ev; };

    run(fakeAnchor({ href: `${ORIGIN}/api/binary-lab/jobs/bl_0123456789abcdef/download`, target: '_blank' }));
    await settle();
    assert.strictEqual(fetchCalls[0].init.method, 'GET');
    assert.strictEqual(created.find((n) => n.download).download, 'bl_0123456789abcdef.zip');

    run(fakeAnchor({ href: `${ORIGIN}/api/binary-lab/jobs/bl_0123456789abcdef/artifacts/missing.bin`, download: '' }));
    await settle();
    assert.deepStrictEqual(notices, ['Không mở được tệp: Artifact not found.']);
});

test('exportStix: POST JSON tới /api/export/stix với đánh giá và TLP đã chuẩn hóa', async () => {
    const { api, fetchCalls } = load({
        fetchImpl: async () => response({ disposition: 'attachment; filename="metis_export.stix2.json"', text: '{}' }),
    });
    const name = await api.exportStix([{ value: 'evil.example', verdict: 'Suspicious' }], { tlp: 'green' });
    assert.strictEqual(name, 'metis_export.stix2.json');
    const call = fetchCalls[0];
    assert.strictEqual(call.url, `${ORIGIN}/api/export/stix`);
    assert.strictEqual(call.init.method, 'POST');
    assert.strictEqual(call.init.headers['Content-Type'], 'application/json');
    assert.deepStrictEqual(JSON.parse(call.init.body), { indicators: [{ value: 'evil.example', verdict: 'suspicious' }], tlp: 'green' });
});

test('sighting chỉ đi theo gói STIX khi được yêu cầu đúng nghĩa: includeSightings === true', async () => {
    const { api } = load({ fetchImpl: async () => response({ text: '{}' }) });
    assert.strictEqual(api.buildStixRequest(['203.0.113.9'], { includeSightings: true }).include_sightings, true);
    for (const off of [undefined, false, null, 0, 1, 'true', 'yes', {}]) {
        const body = api.buildStixRequest(['203.0.113.9'], { includeSightings: off });
        assert.ok(!('include_sightings' in body), `không gửi include_sightings cho ${JSON.stringify(off)}`);
    }
    assert.ok(!('include_sightings' in api.buildStixRequest(['203.0.113.9'])), 'không có tuỳ chọn thì không có khóa');
});

test('exportStix và exportCaseStix chuyển tuỳ chọn sighting lên backend', async () => {
    const { api, fetchCalls } = load({ fetchImpl: async () => response({ text: '{}' }) });
    await api.exportStix(['203.0.113.9'], { tlp: 'amber', includeSightings: true });
    assert.deepStrictEqual(JSON.parse(fetchCalls[0].init.body), { indicators: [{ value: '203.0.113.9', verdict: 'unknown' }], tlp: 'amber', include_sightings: true });
    await api.exportStix(['203.0.113.9'], { tlp: 'amber' });
    assert.ok(!('include_sightings' in JSON.parse(fetchCalls[1].init.body)));
    await api.exportCaseStix('c7', { includeSightings: true });
    await api.exportCaseStix('c7', { includeSightings: 'true' });
    await api.exportCaseStix('c7');
    assert.deepStrictEqual(fetchCalls.slice(2).map((c) => c.url), [
        `${ORIGIN}/api/ai/case/c7/export/stix?include_sightings=true`,
        `${ORIGIN}/api/ai/case/c7/export/stix`,
        `${ORIGIN}/api/ai/case/c7/export/stix`,
    ]);
});

test('exportStix và exportCaseStix từ chối sớm khi thiếu dữ liệu, không gọi mạng', async () => {
    const { api, fetchCalls } = load({ fetchImpl: async () => response() });
    await assert.rejects(api.exportStix([]), /Không có IOC nào để xuất/);
    await assert.rejects(api.exportStix(['  ', null]), /Không có IOC nào để xuất/);
    await assert.rejects(api.exportCaseStix(''), /Chưa có case để xuất/);
    assert.strictEqual(fetchCalls.length, 0);
});

test('exportCaseStix: mã hóa case id trong đường dẫn', async () => {
    const { api, fetchCalls } = load({ fetchImpl: async () => response({ text: '{}' }) });
    await api.exportCaseStix('a/b c');
    assert.strictEqual(fetchCalls[0].url, `${ORIGIN}/api/ai/case/a%2Fb%20c/export/stix`);
    assert.strictEqual(fetchCalls[0].init.method, 'GET');
});

// ── Nối vào giao diện ─────────────────────────────────────────────────────────

test('index.html nạp export-utils.js trước app.js', () => {
    const html = read('frontend', 'index.html');
    const exportAt = html.indexOf('<script src="export-utils.js"></script>');
    const appAt = html.indexOf('<script src="app.js"></script>');
    assert.ok(exportAt > 0, 'index.html chưa nạp export-utils.js');
    assert.ok(exportAt < appAt, 'export-utils.js phải nạp trước app.js');
});

test('ai.js tải tệp xuất bằng fetch có token, không còn window.open tới API', () => {
    const ai = read('frontend', 'ai.js');
    assert.doesNotMatch(ai, /window\.open\(\s*`\$\{API_BASE\}\/api\//, 'window.open tới API không gửi Authorization');
    assert.doesNotMatch(ai, /export-workspace/, 'backend không có route export-workspace');
    assert.doesNotMatch(ai, /(^|[^\w.])toast\(/m, 'ai.js không định nghĩa toast()');
    for (const id of ['ai-case-export', 'ai-case-export-json', 'ai-case-export-stix']) {
        assert.ok(ai.includes(`id="${id}"`), `thiếu nút #${id}`);
        assert.ok(ai.includes(`'${id}': {`), `#${id} chưa có trong CASE_EXPORTS`);
    }
    // Mỗi đường dẫn xuất trong ai.js phải là route có thật ở backend.
    const main = read('backend', 'main.py');
    for (const suffix of ['/export', '/export-json', '/export/stix']) {
        assert.ok(main.includes(`@app.get("/api/ai/case/{case_id}${suffix}")`), `backend thiếu route ${suffix}`);
        assert.ok(ai.includes(`path: '${suffix}'`), `ai.js thiếu đường dẫn ${suffix}`);
    }
});

test('app.js gắn nút xuất STIX vào tiêu đề kết quả và chỉ hiện cho IOC được hỗ trợ', () => {
    const app = read('frontend', 'app.js');
    assert.match(app, /class="result-entry-action" data-action="export-stix"[^>]*\bhidden\b/);
    assert.match(app, /window\.MetisExport\?\.stixSupports\(data\?\.type \|\| currentTab, exportValue\)/);
    assert.match(app, /exportAction\.hidden = !exportOk;/);
    // Nhãn trạng thái vẫn là phần tử con của tiêu đề: updateResultEntryStatus tìm nó bằng querySelector.
    assert.match(app, /<div class="result-entry-actions">[\s\S]*?<span class="result-entry-status"/);
});

test('Lịch sử: nút mở báo cáo AI ở tab mới đi qua MetisExport.openHtml, không còn thẻ <a target=_blank> tới API', () => {
    const app = read('frontend', 'app.js');
    // <a target="_blank" href=API> không gửi Authorization: ở server mode tab mới nhận 401.
    assert.doesNotMatch(app, /<a\b[^>]*href="\$\{API_BASE\}[^>]*target="_blank"/);
    assert.doesNotMatch(app, /<a\b[^>]*target="_blank"[^>]*href="\$\{API_BASE\}/);
    assert.match(app, /<button type="button" class="btn-secondary hist-open-ai-report" data-url="\$\{esc\(item\.url\)\}"/);
    assert.match(app, /grid\.querySelectorAll\('\.hist-open-ai-report'\)\.forEach\(b => \{[\s\S]*?window\.MetisExport\.openHtml\(b\.dataset\.url\)/);
    // Lỗi phải hiện cho người dùng, không nuốt.
    assert.match(app, /showNotification\('Mở báo cáo thất bại: ' \+ err\.message\)/);
    // Đường dẫn mà nút mở có thật ở backend và cần đăng nhập (đây là lý do phải kèm token).
    const main = read('backend', 'main.py');
    assert.match(main, /@app\.get\("\/api\/ai\/reports\/\{filename\}"\)\s*\ndef ai_report_get_file\(filename: str, _user: dict = Depends\(require_role\("viewer"\)\)\)/);
    assert.ok(read('backend', 'ai_case_service.py').includes('"url": f"/api/ai/reports/{fname}"'));
});

test('binary-lab.js: mọi <a target=_blank> trỏ vào API đều được ủy quyền click nhận (không còn 401 ở server mode)', () => {
    const src = read('frontend', 'binary-lab.js');
    // Biến *Url được khởi tạo bằng đường dẫn API (kể cả dạng điều kiện: pdfUrl = cond ? `${API_BASE}/api/...` : null).
    const apiVars = new Set([...src.matchAll(/(?:const|let)\s+(\w+Url)\s*=\s*(?:[^`;\n]*\?\s*)?`\$\{API_BASE\}\/api\//g)].map((m) => m[1]));
    for (const name of ['htmlUrl', 'pdfUrl', 'mdUrl', 'attrUrl']) assert.ok(apiVars.has(name), `${name} không còn là đường dẫn API?`);
    const { api } = load({ fetchImpl: async () => response() });
    let seen = 0;
    for (const tag of [...src.matchAll(/<a\b[^>]*\btarget="_blank"[^>]*>/g)].map((m) => m[0])) {
        const href = (tag.match(/\bhref="([^"]*)"/) || [])[1];
        if (href === undefined) continue;
        const variable = href.match(/^\$\{(\w+)\}$/);
        const isApi = variable ? apiVars.has(variable[1]) : href.startsWith('${API_BASE}/api/');
        if (!isApi) continue;
        seen += 1;
        const concrete = variable
            ? `${ORIGIN}/api/binary-lab/jobs/bl_0123456789abcdef/artifacts/x`
            : href.replace('${API_BASE}', ORIGIN).replace(/\$\{[^}]*\}/g, 'x');
        const spec = api.apiLinkSpec(fakeAnchor({ href: concrete, target: '_blank' }));
        assert.ok(spec, `ủy quyền click bỏ sót: ${tag.slice(0, 140)}`);
    }
    assert.ok(seen >= 10, `chỉ thấy ${seen} liên kết API trong binary-lab.js (kỳ vọng ≥ 10): regex có còn khớp mã nguồn?`);
    // Hai nút tải ZIP phải được hiểu là tải về, không phải mở tab.
    const zip = src.match(/href="\$\{API_BASE\}\/api\/binary-lab\/jobs\/\$\{[^}]*\}\/download"/g) || [];
    assert.ok(zip.length >= 2, 'không thấy các nút Download ZIP');
    assert.strictEqual(api.apiLinkSpec(fakeAnchor({ href: `${ORIGIN}/api/binary-lab/jobs/bl_0123456789abcdef/download`, target: '_blank' })).download, true);
});

test('route Binary Lab mà giao diện mở bằng liên kết đều cần đăng nhập (nên mới phải kèm token)', () => {
    const main = read('backend', 'main.py');
    for (const sig of [
        '@app.get("/api/binary-lab/jobs/{job_id}/artifacts/{artifact_path:path}")\ndef binary_lab_job_artifact(',
        '@app.get("/api/binary-lab/jobs/{job_id}/download")\ndef binary_lab_download_job(',
    ]) {
        const at = main.indexOf(sig);
        assert.ok(at >= 0, `không thấy route: ${sig.split('\n')[0]}`);
        const header = main.slice(at, main.indexOf(':\n', at + sig.length));
        assert.match(header, /Depends\(require_role\("analyst"\)\)/, sig.split('\n')[0]);
    }
    // Backend gắn CSP cho artifact HTML: openPage() phải giữ được mức cách ly này khi mở bằng Blob.
    assert.match(main, /headers\["Content-Security-Policy"\] = \(\s*"sandbox; default-src 'none'; style-src 'unsafe-inline'; "\s*"img-src data:; font-src data:"/);
});

test('Blob HTML của báo cáo (trang bọc mở ở tab mới, tệp tải về) phải khai báo charset UTF-8', () => {
    // Blob URL không có tiêu đề Content-Type của máy chủ: thiếu charset thì tiếng Việt bị đọc sai (mojibake).
    // Chỉ còn hai nơi tạo Blob HTML: trang bọc cách ly (export-utils.js) và liên kết "Download HTML" của hộp xem (ai.js);
    // app.js không còn tự mở Blob HTML nữa (đi qua MetisExport.openReport).
    let seen = 0;
    for (const file of ['ai.js', 'app.js', 'export-utils.js']) {
        for (const m of read('frontend', file).matchAll(/new Blob\(\[(?:html|htmlContent|wrapper)\],\s*\{\s*type:\s*'([^']*)'/g)) {
            seen += 1;
            assert.match(m[1], /charset=utf-8/i, `${file}: Blob HTML thiếu charset`);
        }
    }
    assert.strictEqual(seen, 2, `thấy ${seen} chỗ tạo Blob HTML (cần đúng 2: trang bọc và tệp tải về)`);
});

test('mọi window.open(...) còn lại ở frontend không trỏ vào /api/ (sẽ thiếu token)', () => {
    for (const file of fs.readdirSync(path.join(ROOT, 'frontend')).filter((f) => f.endsWith('.js'))) {
        const src = read('frontend', file);
        for (const m of src.matchAll(/window\.open\(([^)]*)\)/g)) {
            assert.ok(!/\/api\//.test(m[1]), `${file}: ${m[0]}`);
        }
    }
});

// ── Truy vấn săn tìm (POST /api/export/hunt) ───────────────────────────────────

test('normalizeHuntFormat: chấp nhận splunk, kql, elastic (không phân biệt hoa thường), còn lại về splunk', () => {
    const { api } = load({ fetchImpl: async () => response() });
    assert.strictEqual(api.normalizeHuntFormat('splunk'), 'splunk');
    assert.strictEqual(api.normalizeHuntFormat(' KQL '), 'kql');
    assert.strictEqual(api.normalizeHuntFormat('Elastic'), 'elastic');
    for (const bad of ['', null, undefined, 'sigma', 'spl', 42, {}]) assert.strictEqual(api.normalizeHuntFormat(bad), 'splunk', String(bad));
});

test('buildHuntRequest: nhận chuỗi trần và đối tượng {value}, cắt khoảng trắng, bỏ giá trị trống, tối đa 1000, định dạng được chuẩn hóa', () => {
    const { api } = load({ fetchImpl: async () => response() });
    assert.deepStrictEqual(JSON.parse(JSON.stringify(api.buildHuntRequest(
        [' 203.0.113.9 ', { value: 'evil.example', verdict: 'malicious', confidence: 90 }, '', '   ', null, undefined, { verdict: 'x' }, { value: null }, 42],
        { format: 'KQL' }))), { indicators: ['203.0.113.9', 'evil.example', '42'], format: 'kql' });
    assert.deepStrictEqual(JSON.parse(JSON.stringify(api.buildHuntRequest('203.0.113.9'))), { indicators: ['203.0.113.9'], format: 'splunk' });
    assert.deepStrictEqual(JSON.parse(JSON.stringify(api.buildHuntRequest(null, { format: 'x' }))), { indicators: [], format: 'splunk' });
    const many = Array.from({ length: 1500 }, (_, i) => `10.0.${i >> 8}.${i & 255}`);
    const body = api.buildHuntRequest(many, { format: 'elastic' });
    assert.strictEqual(body.indicators.length, 1000);
    assert.strictEqual(body.indicators[999], many[999], 'giữ đúng thứ tự, cắt ở cuối');
});

test('exportHunt: POST JSON tới API cùng origin rồi lưu cả gói truy vấn thành .txt UTF-8 theo giờ địa phương', async () => {
    const pack = { format: 'kql', accepted: 2, skipped: [{ value: 'x', reason: 'y' }], queries: [{ id: 'ip-1' }, { id: 'domain-1' }], text: '## Metis - gói săn tìm\nDeviceNetworkEvents\n' };
    const { api, fetchCalls, created, clicked, blobs } = load({ fetchImpl: async () => response({ body: pack }) });
    const result = await api.exportHunt(['203.0.113.9', 'evil.example'], { format: 'kql', now: new Date(2027, 0, 15, 8, 5, 9) });
    assert.deepStrictEqual(JSON.parse(JSON.stringify(result)), { filename: 'metis_hunt_kql_20270115-080509.txt', accepted: 2, queries: 2, skipped: 1 });
    assert.strictEqual(fetchCalls.length, 1);
    assert.strictEqual(fetchCalls[0].url, `${ORIGIN}/api/export/hunt`);
    assert.strictEqual(fetchCalls[0].init.method, 'POST');
    assert.strictEqual(fetchCalls[0].init.headers['Content-Type'], 'application/json');
    assert.deepStrictEqual(JSON.parse(fetchCalls[0].init.body), { indicators: ['203.0.113.9', 'evil.example'], format: 'kql' });
    assert.strictEqual(blobs.length, 1);
    assert.strictEqual(blobs[0].type, 'text/plain;charset=utf-8');
    assert.strictEqual(await blobs[0].text(), pack.text, 'văn bản nguyên vẹn, không thêm BOM');
    const link = created.find((n) => n.download);
    assert.strictEqual(link.download, 'metis_hunt_kql_20270115-080509.txt');
    assert.strictEqual(clicked.length, 1);
});

test('exportHunt: không có IOC thì không gọi máy chủ; định dạng lạ về splunk; thiếu "now" dùng giờ hiện tại', async () => {
    const { api, fetchCalls } = load({ fetchImpl: async () => response({ body: { text: 'q', accepted: 1, queries: [{}], skipped: [] } }) });
    await assert.rejects(api.exportHunt(['', '  ', null], { format: 'kql' }), /Không có IOC nào để xuất\./);
    await assert.rejects(api.exportHunt([], {}), /Không có IOC nào để xuất\./);
    assert.strictEqual(fetchCalls.length, 0);
    const result = await api.exportHunt(['203.0.113.9'], { format: 'sigma' });
    assert.match(result.filename, /^metis_hunt_splunk_\d{8}-\d{6}\.txt$/);
    assert.strictEqual(JSON.parse(fetchCalls[0].init.body).format, 'splunk');
});

test('exportHunt: lỗi của máy chủ, phản hồi hỏng hay rỗng, lỗi mạng đều thành Error rõ ràng và không lưu tệp', async () => {
    const cases = [
        [response({ ok: false, status: 400, body: { detail: 'Không có IOC hợp lệ để xuất.' } }), /Không có IOC hợp lệ để xuất\./],
        [response({ ok: false, status: 422, body: { detail: [{ msg: 'chunk_size quá lớn' }] } }), /chunk_size quá lớn/],
        [response({ ok: false, status: 401, body: { detail: 'Chưa xác thực — vui lòng đăng nhập.' } }), /Chưa xác thực/],
        [response({ ok: false, status: 502 }), /HTTP 502/],
        [response({ body: null }), /Máy chủ không trả về truy vấn nào\./],
        [response({ body: { text: '' } }), /Máy chủ không trả về truy vấn nào\./],
        [response({ body: { text: '   \n' } }), /Máy chủ không trả về truy vấn nào\./],
        [response({ body: { text: 42 } }), /Máy chủ không trả về truy vấn nào\./],
    ];
    for (const [reply, pattern] of cases) {
        const { api, created, clicked } = load({ fetchImpl: async () => reply });
        await assert.rejects(api.exportHunt(['203.0.113.9']), pattern);
        assert.strictEqual(created.length + clicked.length, 0, 'không lưu tệp khi lỗi');
    }
    const { api } = load({ fetchImpl: async () => { throw new TypeError('Failed to fetch'); } });
    await assert.rejects(api.exportHunt(['203.0.113.9']), /Failed to fetch/);
});

test('exportHunt: thiếu trường đếm trong phản hồi vẫn trả số 0 thay vì NaN', async () => {
    const { api } = load({ fetchImpl: async () => response({ body: { text: 'q' } }) });
    const result = await api.exportHunt(['203.0.113.9'], { now: new Date(2027, 0, 15, 8, 0, 0) });
    assert.deepStrictEqual(JSON.parse(JSON.stringify(result)), { filename: 'metis_hunt_splunk_20270115-080000.txt', accepted: 0, queries: 0, skipped: 0 });
});

test('định dạng truy vấn được nhớ: mặc định splunk, ghi bản đã chuẩn hóa, giá trị lạ trong kho bị bỏ, kho bị chặn không gây lỗi', () => {
    const store = new Map();
    const storage = { getItem: (k) => (store.has(k) ? store.get(k) : null), setItem: (k, v) => store.set(k, v) };
    const { api } = load({ fetchImpl: async () => response(), storage });
    assert.strictEqual(api.getHuntFormatPreference(), 'splunk');
    api.setHuntFormatPreference(' Elastic ');
    assert.strictEqual(store.get('metis_hunt_format'), 'elastic');
    assert.strictEqual(api.getHuntFormatPreference(), 'elastic');
    api.setHuntFormatPreference('sigma');
    assert.strictEqual(store.get('metis_hunt_format'), 'splunk');
    store.set('metis_hunt_format', 'rồi cũng lạ');
    assert.strictEqual(api.getHuntFormatPreference(), 'splunk');
    const blocked = { getItem() { throw new Error('bị chặn'); }, setItem() { throw new Error('bị chặn'); } };
    const { api: blockedApi } = load({ fetchImpl: async () => response(), storage: blocked });
    assert.strictEqual(blockedApi.getHuntFormatPreference(), 'splunk');
    assert.doesNotThrow(() => blockedApi.setHuntFormatPreference('kql'));
});
