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

function load({ fetchImpl, openImpl } = {}) {
    const created = [];
    const blobs = [];
    const opened = [];
    const revoked = [];
    const timers = [];
    const fetchCalls = [];
    const clicked = [];
    const document = {
        addEventListener() {},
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
    };
    const sandbox = {
        window: win, document, URL: {
            createObjectURL: (blob) => { blobs.push(blob); return `blob:fake/${created.length}-${blob.size}`; },
            revokeObjectURL: (u) => revoked.push(u),
        },
        localStorage: { getItem: () => null, setItem() {} },
        setTimeout: (fn, ms) => { timers.push({ fn, ms }); return timers.length; },
        Promise, Number, Math, String, Array, JSON, Blob, console, encodeURIComponent, decodeURIComponent,
    };
    vm.createContext(sandbox);
    vm.runInContext(EXPORT_JS, sandbox);
    return { api: win.MetisExport, fetchCalls, created, clicked, revoked, timers, blobs, opened };
}

const response = ({ ok = true, status = 200, disposition = null, body = null, text = '' } = {}) => ({
    ok, status,
    headers: { get: (name) => (/content-disposition/i.test(name) ? disposition : null) },
    json: async () => { if (body === null) throw new SyntaxError('not json'); return body; },
    blob: async () => ({ size: text.length }),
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

test('openHtml: mở tab ngay lúc bấm (trước khi chờ mạng), tải bằng fetch rồi trỏ tab sang Blob UTF-8', async () => {
    const tab = fakeTab();
    let release;
    const gate = new Promise((resolve) => { release = resolve; });
    const html = '<!doctype html><title>Báo cáo</title><p>tiếng Việt: đáng ngờ</p>';
    const { api, fetchCalls, opened, blobs } = load({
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
    assert.strictEqual(await blobs[0].text(), html);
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

test('báo cáo HTML mở lại ở tab mới từ Blob phải khai báo charset UTF-8', () => {
    // Blob URL không có tiêu đề Content-Type của máy chủ: thiếu charset thì tiếng Việt bị đọc sai (mojibake).
    let seen = 0;
    for (const file of ['ai.js', 'app.js', 'export-utils.js']) {
        for (const m of read('frontend', file).matchAll(/new Blob\(\[(?:html|htmlContent)\],\s*\{\s*type:\s*'([^']*)'/g)) {
            seen += 1;
            assert.match(m[1], /charset=utf-8/i, `${file}: Blob HTML thiếu charset`);
        }
    }
    assert.ok(seen >= 3, `chỉ thấy ${seen} Blob HTML`);
});

test('mọi window.open(...) còn lại ở frontend không trỏ vào /api/ (sẽ thiếu token)', () => {
    for (const file of fs.readdirSync(path.join(ROOT, 'frontend')).filter((f) => f.endsWith('.js'))) {
        const src = read('frontend', file);
        for (const m of src.matchAll(/window\.open\(([^)]*)\)/g)) {
            assert.ok(!/\/api\//.test(m[1]), `${file}: ${m[0]}`);
        }
    }
});
