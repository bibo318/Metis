'use strict';
// renderRdap nằm trong closure DOMContentLoaded của app.js nên được trích ra theo mốc dòng rồi chạy với stub.
// RDAP cho biết tên miền đăng ký từ bao giờ, qua nhà đăng ký nào và đang ở trạng thái EPP nào. Tên miền MỚI là dấu hiệu quen thuộc của phishing/C2 nhưng tên miền CŨ
// không chứng minh được gì, nên thẻ chỉ báo mức mới và không bao giờ nói "an toàn"; màu huy hiệu phải khớp mức mà banner verdict đọc từ cùng ngày đăng ký.
// Giá trị từ registry chỉ vào trang dưới dạng văn bản đã thoát, riêng địa chỉ ICANN Lookup chỉ nhận đúng dạng backend tự dựng.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.join(__dirname, '..', '..');
const APP_JS = fs.readFileSync(path.join(ROOT, 'frontend', 'app.js'), 'utf8');
const lines = APP_JS.split('\n');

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
const built = new Function('esc', 'renderError', 'renderNoData',
    `${extract('    const RDAP_STATUS_INFO = {')}\n${grabLine('    const RDAP_STATUS_TONE = ')}\n${extract('    const renderRdap = (data) => {')}\nreturn { renderRdap, RDAP_STATUS_INFO, RDAP_STATUS_TONE };`)(
    esc, (e) => `[ERROR:${esc(e)}]`, (m) => `[NODATA:${esc(m)}]`);
const render = built.renderRdap;
const { RDAP_STATUS_INFO, RDAP_STATUS_TONE } = built;

const has = (html, needle) => assert.ok(html.includes(needle), `thiếu: ${needle}\n${html}`);
const lacks = (html, needle) => assert.ok(!html.includes(needle), `thừa: ${needle}\n${html}`);

// "Bây giờ" cố định để câu "N ngày tuổi" không phụ thuộc đồng hồ máy chạy test.
const NOW_ISO = '2026-12-12T18:00:00Z';
const NOW = Date.parse(NOW_ISO);
const atNow = (fn, now = NOW) => {
    const real = Date.now;
    Date.now = () => now;
    try { return fn(); } finally { Date.now = real; }
};
const ago = (days, hours = 0) => new Date(NOW - days * 86400000 - hours * 3600000).toISOString().replace(/\.\d{3}Z$/, 'Z');
const found = (extra = {}) => ({
    source: 'RDAP', domain: 'example.com', registered_domain: 'example.com', service_url: 'https://lookup.icann.org/en/lookup?name=example.com', found: true,
    rdap_server: 'rdap.verisign.com', created: '1995-08-14T04:00:00Z', expires: '2027-08-13T04:00:00Z', updated: '2026-08-14T08:01:43Z',
    status: ['client delete prohibited', 'client transfer prohibited', 'client update prohibited'], registrar: 'RESERVED-Internet Assigned Numbers Authority',
    registrar_iana_id: '376', abuse_email: '', abuse_phone: '', nameservers: ['elliott.ns.cloudflare.com', 'hera.ns.cloudflare.com'], dnssec: true, age_days: 11443, ...extra,
});
const view = (data, now = NOW) => atNow(() => render(data), now);

// verdict.js chạy trong một realm vm riêng với đồng hồ cố định: dùng nó làm chuẩn để màu huy hiệu không mâu thuẫn với banner.
function verdictAt(nowIso) {
    const FixedDate = class extends Date { static now() { return Date.parse(nowIso); } };
    const win = {};
    vm.runInContext(fs.readFileSync(path.join(ROOT, 'frontend', 'verdict.js'), 'utf8'),
        vm.createContext({ window: win, document: {}, Object, Array, Number, String, JSON, Math, WeakMap, Promise, Date: FixedDate }));
    return win.MetisVerdict;
}
const V = verdictAt(NOW_ISO);

// Huy hiệu tuổi: màu và chữ.
const badge = (html) => {
    const m = html.match(/<span style="background:(#[0-9a-f]{6})22;[^"]*"><i class="fa-solid fa-calendar-day"[^>]*><\/i>([^<]*)<\/span>/);
    return m ? { color: m[1], text: m[2] } : null;
};
// Thẻ HTML nào mang thuộc tính sự kiện (onerror=, onmouseover=...): phải rỗng, dù văn bản có chứa chữ đó.
const activeTags = (html) => (html.match(/<[^>]+>/g) || []).filter((tag) => /\son[a-z]+\s*=/i.test(tag));
// Các chip trạng thái: [chữ, màu, có title không].
const chips = (html) => [...html.matchAll(/<span (title="[^"]*" )?style="[^"]*color:(#[0-9a-f]{6});background:#[0-9a-f]{6}1a;[^"]*">([^<]*)<\/span>/g)]
    .map((m) => ({ text: m[3], color: m[2], titled: Boolean(m[1]) }));

test('lỗi, dữ liệu rỗng và giá trị found không đúng kiểu', () => {
    assert.strictEqual(render(null), '[NODATA:Không có dữ liệu RDAP]');
    assert.strictEqual(render(undefined), '[NODATA:Không có dữ liệu RDAP]');
    assert.strictEqual(render({ error: 'RDAP: provider error (500)' }), '[ERROR:RDAP: provider error (500)]');
    assert.strictEqual(render({ error: 'RDAP: rate limited (429)', rate_limited: true }), '[ERROR:RDAP: rate limited (429)]');
    assert.strictEqual(render({ source: 'RDAP' }), '[NODATA:Không có dữ liệu RDAP]');
    for (const bad of ['true', 1, 'yes', {}, [], null, undefined]) {
        assert.strictEqual(render({ found: bad, created: '2026-12-10T00:00:00Z' }), '[NODATA:Không có dữ liệu RDAP]', `found: ${JSON.stringify(bad)}`);
    }
    assert.strictEqual(render({ found: false }), '[NODATA:Không có dữ liệu RDAP]', 'không rõ lý do: không bịa một câu giải thích');
    for (const reason of [undefined, null, 5, 'other', 'constructor', {}]) assert.strictEqual(render({ found: false, reason }), '[NODATA:Không có dữ liệu RDAP]', String(reason));
});

test('chưa có thông tin đăng ký: mỗi lý do có câu riêng và không bao giờ nói tên miền "an toàn"', () => {
    const base = { source: 'RDAP', found: false, rdap_server: 'rdap.verisign.com', service_url: 'https://lookup.icann.org/en/lookup?name=example.com' };

    const noDomain = render({ source: 'RDAP', domain: '8.8.8.8', found: false, reason: 'not_a_domain', message: 'x' });
    has(noDomain, 'RDAP chỉ áp dụng cho tên miền đã đăng ký; giá trị này không phải tên miền (địa chỉ IP, tên chỉ có một nhãn hoặc tên không hợp lệ).</span>');
    has(noDomain, 'class="hash-intel-empty"');
    lacks(noDomain, 'ICANN Lookup');

    const noService = render({ ...base, reason: 'no_rdap_service', tld: 'ru', registered_domain: 'yandex.ru' });
    has(noService, 'chưa có dịch vụ RDAP công khai cho .ru (nhiều đuôi quốc gia như .ru, .cn hay .io chưa có)');
    has(noService, 'dùng WHOIS của registry đó');
    for (const tld of ['<b>', 'RU', 'r', 'a'.repeat(64), 'ru"x', '', null, 5, {}]) {
        const html = render({ ...base, reason: 'no_rdap_service', tld });
        has(html, 'chưa có dịch vụ RDAP công khai cho đuôi tên miền này (nhiều đuôi quốc gia như .ru, .cn hay .io chưa có)');
        lacks(html, '<b>');
    }

    const unregistered = render({ ...base, reason: 'not_registered', registered_domain: 'never-registered-9f8e.com', rdap_server: 'rdap.verisign.com' });
    has(unregistered, 'Registry không có bản ghi cho <b>never-registered-9f8e.com</b>: tên chưa được đăng ký hoặc đã bị xóa');
    has(unregistered, 'DGA');
    has(unregistered, 'Nguồn: RDAP của registry (rdap.verisign.com)');
    has(unregistered, '<a href="https://lookup.icann.org/en/lookup?name=example.com" target="_blank" rel="noopener"');
    for (const html of [noDomain, noService, unregistered]) {
        for (const claim of ['an toàn', 'lành tính', 'sạch']) lacks(html, claim);
    }
    // tên trong câu là văn bản đã thoát
    const evil = render({ ...base, reason: 'not_registered', registered_domain: '<img src=x onerror=alert(1)>' });
    lacks(evil, '<img');
    has(evil, '&lt;img src=x onerror=alert(1)&gt;');
});

test('bản ghi đầy đủ: ngày, nhà đăng ký, máy chủ tên, trạng thái, DNSSEC và nguồn', () => {
    const html = view(found());
    has(html, '>example.com</span>');
    assert.deepStrictEqual(badge(html), { color: '#94a3b8', text: '31 năm tuổi' }, '11443 ngày: 31 năm, tên miền cũ nên không có mức "mới"');
    has(html, 'Ngày đăng ký</div><div style="font-family:var(--font-mono);font-size:0.85rem;word-break:break-word;">1995-08-14</div>');
    has(html, 'Hết hạn</div><div style="font-family:var(--font-mono);font-size:0.85rem;word-break:break-word;">2027-08-13</div>');
    lacks(html, 'đã quá hạn');
    has(html, '>2026-08-14</div>');
    has(html, 'RESERVED-Internet Assigned Numbers Authority <span style="color:var(--text-muted);">IANA 376</span>');
    has(html, 'DNSSEC</div><div style="font-family:var(--font-mono);font-size:0.85rem;word-break:break-word;">Đã ký</div>');
    has(html, 'Máy chủ tên');
    has(html, '>elliott.ns.cloudflare.com</span>');
    has(html, '>hera.ns.cloudflare.com</span>');
    has(html, 'Trạng thái đăng ký (EPP)');
    assert.deepStrictEqual(chips(html).map((c) => [c.text, c.color, c.titled]),
        [['client delete prohibited', '#64748b', true], ['client transfer prohibited', '#64748b', true], ['client update prohibited', '#64748b', true]]);
    has(html, 'Tuổi tên miền chỉ là ngữ cảnh: tên miền mới đáng chú ý hơn, nhưng tên miền cũ vẫn có thể đã bị chiếm quyền hoặc dùng vào việc xấu.</div>');
    has(html, 'Nguồn: RDAP của registry (rdap.verisign.com), địa chỉ máy chủ lấy từ danh sách của IANA.');
    has(html, '<a href="https://lookup.icann.org/en/lookup?name=example.com" target="_blank" rel="noopener" style="color:var(--accent);">ICANN Lookup</a>');
    // khóa chống xóa/chuyển/sửa là bình thường nên không có dòng cảnh báo riêng
    lacks(html, '<b>client');
    // không đầu mối lạm dụng thì không có ô đó
    lacks(html, 'Đầu mối báo lạm dụng');
    // không kết luận
    for (const claim of ['an toàn', 'lành tính', 'độc hại']) lacks(html, claim);

    const withAbuse = view(found({ abuse_email: 'abusecomplaints@markmonitor.com', abuse_phone: '+1.2083895740', dnssec: false, registrar_iana_id: '' }));
    has(withAbuse, 'Đầu mối báo lạm dụng');
    has(withAbuse, 'abusecomplaints@markmonitor.com<br>+1.2083895740');
    lacks(withAbuse, 'href="mailto:');
    lacks(withAbuse, '>IANA ');
    has(withAbuse, 'DNSSEC</div><div style="font-family:var(--font-mono);font-size:0.85rem;word-break:break-word;">Chưa ký</div>');
    const emailOnly = view(found({ abuse_email: 'abuse@sidn.nl' }));
    has(emailOnly, 'abuse@sidn.nl</div>');
    lacks(emailOnly, '<br>');
    // DNSSEC không rõ: không có ô
    lacks(view(found({ dnssec: null })), 'DNSSEC');
    lacks(view(found({ dnssec: 'true' })), 'DNSSEC');
});

test('huy hiệu tuổi: ranh giới và màu khớp mức mà banner verdict đọc từ cùng ngày đăng ký', () => {
    const cases = [
        [0, '#ef4444', 'đăng ký hôm nay · rất mới'], [1, '#ef4444', '1 ngày tuổi · rất mới'], [3, '#ef4444', '3 ngày tuổi · rất mới'], [6, '#ef4444', '6 ngày tuổi · rất mới'],
        [7, '#f97316', '7 ngày tuổi · mới'], [29, '#f97316', '29 ngày tuổi · mới'],
        [30, '#eab308', '30 ngày tuổi · khá mới'], [59, '#eab308', '59 ngày tuổi · khá mới'], [60, '#eab308', '2 tháng tuổi · khá mới'], [89, '#eab308', '3 tháng tuổi · khá mới'],
        [90, '#94a3b8', '3 tháng tuổi'], [400, '#94a3b8', '13 tháng tuổi'], [729, '#94a3b8', '24 tháng tuổi'], [730, '#94a3b8', '2 năm tuổi'], [4000, '#94a3b8', '10 năm tuổi'],
    ];
    const pToColor = { 0.3: '#ef4444', 0.2: '#f97316', 0.1: '#eab308' };
    for (const [days, color, text] of cases) {
        const raw = found({ created: ago(days, 1), age_days: days });
        assert.deepStrictEqual(badge(view(raw)), { color, text }, `${days} ngày`);
        // banner verdict: cùng ranh giới, cùng mức
        const signal = V.compute({ type: 'domain', rdap: raw }).signals.find((s) => s.id === 'rdap');
        assert.strictEqual(pToColor[signal.p] || '#94a3b8', color, `${days} ngày: màu huy hiệu phải khớp mức p ${signal.p} của banner`);
    }
    // ranh giới theo ngày tròn
    assert.strictEqual(badge(view(found({ created: ago(6, 23) }))).color, '#ef4444');
    assert.strictEqual(badge(view(found({ created: ago(7, 0) }))).color, '#f97316');
    // tên miền cũ không có thông điệp "mới" nào
    assert.strictEqual(badge(view(found({ created: ago(500) }))).text, '17 tháng tuổi');
    assert.ok(!/mới/.test(badge(view(found({ created: ago(500) }))).text), 'tên miền cũ không được gắn nhãn "mới"');
});

test('không có ngày đăng ký hợp lệ thì không có huy hiệu và không tính tuổi', () => {
    for (const created of ['', null, undefined, 'abc', '2026-12-09', '2026-12-09T00:00:00+01:00', '2026-12-09T00:00:00', 20261209, {}, [], ['2026-12-09T00:00:00Z']]) {
        const html = view(found({ created, age_days: 3 }));
        assert.strictEqual(badge(html), null, JSON.stringify(created));
        has(html, 'Registry không công bố</span></div>');
        has(html, 'Registry không công bố ngày đăng ký của tên này (thường gặp ở một số đuôi quốc gia và với hậu tố như co.uk) nên không tính được tuổi.</div>');
        lacks(html, 'Tuổi tên miền chỉ là ngữ cảnh');
    }
});

test('đồng hồ máy khách lệch (trước ngày đăng ký): tin tuổi mà backend tính lúc trả lời', () => {
    const skewed = Date.parse('2020-01-01T00:00:00Z');
    const raw = found({ created: '2026-12-09T12:00:00Z', age_days: 3 });
    assert.deepStrictEqual(badge(view(raw, skewed)), { color: '#ef4444', text: '3 ngày tuổi · rất mới' });
    assert.deepStrictEqual(badge(view({ ...raw, age_days: '3' }, skewed)), null, 'age_days phải là số nguyên thật');
    for (const bad of [undefined, null, -1, 2.5, 'x', {}, [], NaN, Infinity]) {
        assert.strictEqual(badge(view({ ...raw, age_days: bad }, skewed)), null, `age_days ${String(bad)}`);
    }
    // đồng hồ đúng thì con số tự tính từ ngày đăng ký thắng age_days cũ
    assert.strictEqual(badge(view({ ...raw, age_days: 999 })).text, '3 ngày tuổi · rất mới');
});

test('tên bậc con: nói rõ tên đã tra và tên đăng ký thật sự được hỏi', () => {
    const html = view(found({ domain: 'www.example.com' }));
    has(html, 'Đã tra <span style="font-family:var(--font-mono);">www.example.com</span>: RDAP chỉ có dữ liệu ở mức tên miền đăng ký nên Metis hỏi <span style="font-family:var(--font-mono);">example.com</span>.');
    lacks(view(found()), 'Đã tra');
    lacks(view(found({ domain: '' })), 'Đã tra');
    lacks(view(found({ domain: 'EXAMPLE.com' })), 'Metis hỏi', 'khác hoa thường vẫn là một tên: không phải tên con');
    has(view(found({ registered_domain: '' })), '>example.com</span>', 'thiếu tên đăng ký thì dùng tên đã tra làm tiêu đề');
});

test('hết hạn: ngày đã qua được đánh dấu', () => {
    has(view(found({ expires: '2026-12-01T00:00:00Z' })), '2026-12-01 <span style="color:#ef4444;">(đã quá hạn)</span></div>');
    lacks(view(found({ expires: NOW_ISO })), 'đã quá hạn');          // đúng thời điểm hiện tại: chưa quá hạn
    lacks(view(found({ expires: '2026-12-12T23:00:00Z' })), 'đã quá hạn');
    has(view(found({ expires: '2026-12-12T17:59:59Z' })), 'đã quá hạn');
    lacks(view(found({ expires: '2030-01-01T00:00:00Z' })), 'đã quá hạn');
    lacks(view(found({ expires: '' })), 'Hết hạn');
    lacks(view(found({ expires: 'soon' })), 'Hết hạn');
    lacks(view(found({ updated: '' })), 'Cập nhật gần nhất');
    lacks(view(found({ registrar: '' })), 'Nhà đăng ký');
});

test('trạng thái EPP: hold và sắp xóa hiện cảnh báo bằng chữ, khóa chống chuyển chỉ là chip mờ, trạng thái lạ không có giải thích bịa', () => {
    const html = view(found({ status: ['client hold', 'server hold', 'pending delete', 'redemption period', 'add period', 'ok', 'active', 'auto renew period', 'client transfer prohibited', 'weird custom status'] }));
    const byText = Object.fromEntries(chips(html).map((c) => [c.text, c]));
    assert.deepStrictEqual(byText['client hold'], { text: 'client hold', color: '#ef4444', titled: true });
    assert.strictEqual(byText['server hold'].color, '#ef4444');
    assert.strictEqual(byText['pending delete'].color, '#eab308');
    assert.strictEqual(byText['redemption period'].color, '#eab308');
    assert.strictEqual(byText['add period'].color, '#eab308');
    assert.strictEqual(byText['ok'].color, '#34d399');
    assert.strictEqual(byText['active'].color, '#34d399');
    assert.strictEqual(byText['auto renew period'].color, '#94a3b8');
    assert.strictEqual(byText['client transfer prohibited'].color, '#64748b');
    assert.deepStrictEqual(byText['weird custom status'], { text: 'weird custom status', color: '#94a3b8', titled: false });
    // dòng giải thích cho mức bad/warn, không cho các mức còn lại
    has(html, '<div style="font-size:0.78rem;color:#ef4444;"><b>client hold</b>: nhà đăng ký đã tạm ngưng tên miền, nó không còn được phân giải trong DNS.</div>');
    has(html, '<b>server hold</b>: registry đã tạm ngưng tên miền');
    has(html, '<div style="font-size:0.78rem;color:#eab308;"><b>pending delete</b>: tên miền đang chờ bị xóa khỏi registry.</div>');
    has(html, '<b>redemption period</b>: chủ tên miền đã xóa nó, còn trong thời gian có thể khôi phục');
    has(html, '<b>add period</b>: giai đoạn ân hạn ngay sau khi đăng ký mới');
    for (const quiet of ['ok', 'active', 'auto renew period', 'client transfer prohibited', 'weird custom status']) lacks(html, `<b>${quiet}</b>`);
    // chú thích trong thuộc tính title có đủ nội dung
    has(html, 'title="nhà đăng ký đã tạm ngưng tên miền, nó không còn được phân giải trong DNS"');

    // khóa tên thuộc tính của Object: không được tra nhầm vào prototype
    for (const key of ['constructor', '__proto__', 'toString', 'hasOwnProperty', 'valueOf', 'isPrototypeOf']) {
        const out = view(found({ status: [key] }));
        assert.deepStrictEqual(chips(out).map((c) => [c.text, c.color, c.titled]), [[key, '#94a3b8', false]], key);
    }
    // không quá 30 chip, mục không phải chuỗi bị bỏ
    const many = Array.from({ length: 80 }, (_, i) => `status ${i}`);
    assert.strictEqual(chips(view(found({ status: many }))).length, 30);
    assert.strictEqual(chips(view(found({ status: [5, null, {}, [], '', 'ok'] }))).length, 1);
    lacks(view(found({ status: [] })), 'Trạng thái đăng ký');
    lacks(view(found({ status: 'client hold' })), 'Trạng thái đăng ký');
});

test('máy chủ tên và giá trị dài bị cắt, mục sai kiểu bị bỏ', () => {
    const many = Array.from({ length: 40 }, (_, i) => `ns${i}.example.net`);
    const html = view(found({ nameservers: many }));
    assert.strictEqual((html.match(/>ns\d+\.example\.net<\/span>/g) || []).length, 13);
    lacks(view(found({ nameservers: [] })), 'Máy chủ tên');
    lacks(view(found({ nameservers: 'ns1.example.net' })), 'Máy chủ tên');
    lacks(view(found({ nameservers: [5, null, {}, ''] })), 'Máy chủ tên');
    assert.ok(!view(found({ registrar: 'R'.repeat(500) })).includes('R'.repeat(201)));
    has(view(found({ registrar: 'R'.repeat(500) })), 'R'.repeat(200));
    assert.ok(!view(found({ abuse_email: `${'a'.repeat(300)}@x.example` })).includes('a'.repeat(255)));
    // mã IANA chỉ là chữ số
    for (const id of ['29a2', '123456789', '', null, 292, '<b>']) lacks(view(found({ registrar_iana_id: id })), '>IANA ');
    has(view(found({ registrar_iana_id: '0000' })), '>IANA 0000</span>');
});

test('dữ liệu thù địch từ registry chỉ vào trang dưới dạng văn bản đã thoát; liên kết chỉ nhận đúng dạng backend tự dựng', () => {
    const evil = '<img src=x onerror=alert(1)>"\'`<script>alert(2)</script>';
    const html = view(found({
        domain: evil, registered_domain: evil, registrar: evil, registrar_iana_id: evil, abuse_email: evil, abuse_phone: evil, nameservers: [evil], status: [evil],
        rdap_server: evil, service_url: 'https://lookup.icann.org/en/lookup?name=x" onmouseover="alert(1)', created: evil, expires: evil, updated: evil, age_days: evil, dnssec: evil,
    }));
    for (const tag of ['<img', '<script', '</script']) lacks(html, tag);
    assert.deepStrictEqual(activeTags(html), [], 'không thẻ nào mang thuộc tính sự kiện');
    lacks(html, 'href=');
    lacks(html, 'ICANN Lookup');
    lacks(html, 'Nguồn: RDAP của registry (');
    // đúng dạng thì có liên kết, mọi biến thể sai thì không
    has(view(found()), 'href="https://lookup.icann.org/en/lookup?name=example.com"');
    has(view(found({ service_url: 'https://lookup.icann.org/en/lookup?name=xn--bcher-kva.de' })), 'href="https://lookup.icann.org/en/lookup?name=xn--bcher-kva.de"');
    for (const url of ['http://lookup.icann.org/en/lookup?name=example.com', 'https://lookup.icann.org.evil.example/en/lookup?name=example.com', 'https://evil.example/https://lookup.icann.org/en/lookup?name=a',
        'https://lookup.icann.org/en/lookup?name=example.com&x=1', 'https://lookup.icann.org/en/lookup?name=', 'https://lookup.icann.org/en/lookup?name=a b', 'https://lookup.icann.org/en/lookup?name=a"b',
        "https://lookup.icann.org/en/lookup?name=a'b", 'https://lookup.icann.org/en/lookup?name=a<b', 'javascript:alert(1)', 'HTTPS://lookup.icann.org/en/lookup?name=example.com',
        'https://lookup.icann.org/en/lookup?name=example.com\n', 'https://lookup.icann.org/en/lookup?name=' + 'a'.repeat(301), '', null, 5, {}, ['https://lookup.icann.org/en/lookup?name=example.com']]) {
        lacks(view(found({ service_url: url })), 'href=');
    }
    // máy chủ RDAP chỉ nhận tên máy chủ
    has(view(found({ rdap_server: 'rdap.identitydigital.services' })), '(rdap.identitydigital.services)');
    for (const server of ['rdap.example.com/path', 'rdap example', 'rdap.example.com"', '<b>', '', null, 5, 'a'.repeat(254)]) lacks(view(found({ rdap_server: server })), 'Nguồn: RDAP của registry (');
    // title của chip lấy từ bảng tĩnh, không từ dữ liệu: dấu nháy trong tên trạng thái không thoát được thuộc tính
    const quoted = view(found({ status: ['client hold" onmouseover="alert(1)'] }));
    assert.deepStrictEqual(activeTags(quoted), [], 'chữ onmouseover chỉ nằm trong văn bản, không nằm trong thẻ nào');
    has(quoted, '>client hold" onmouseover="alert(1)</span>');
    assert.deepStrictEqual(chips(quoted).map((c) => [c.text, c.titled]), [['client hold" onmouseover="alert(1)', false]], 'tên lạ không khớp bảng nên không có title');
});

test('dữ liệu sai hình dạng không làm thẻ ném lỗi', () => {
    const junk = [undefined, null, 0, 1, -1, NaN, Infinity, '', ' ', 'x', 'true', true, false, {}, [], [[]], { a: 1 }, ['x'], () => 1, Symbol.iterator, 10n ** 30n];
    const fields = ['domain', 'registered_domain', 'rdap_server', 'service_url', 'created', 'expires', 'updated', 'status', 'registrar', 'registrar_iana_id', 'abuse_email',
        'abuse_phone', 'nameservers', 'dnssec', 'age_days', 'reason', 'tld'];
    for (const field of fields) {
        for (const value of junk) {
            for (const shape of [{ found: true }, { found: false, reason: 'not_registered' }, { found: false, reason: 'no_rdap_service' }]) {
                let html;
                assert.doesNotThrow(() => { html = view({ ...found(), ...shape, [field]: value }); }, `${field} = ${String(value)}`);
                assert.strictEqual(typeof html, 'string');
            }
        }
    }
    assert.doesNotThrow(() => view({ found: true }));
    assert.doesNotThrow(() => view([]));
    assert.doesNotThrow(() => view('RDAP'));
});

test('đấu nối trong app.js: danh sách nguồn dự phòng, nhóm, thứ tự tab, tên hiển thị, khóa gửi AI và khối dựng thẻ', () => {
    const fallback = new Function(`${extract('    const FALLBACK_SOURCES_BY_TAB = {')}\nreturn FALLBACK_SOURCES_BY_TAB;`)();
    const rdapEntries = Object.entries(fallback).flatMap(([tab, list]) => list.filter((s) => s.id === 'rdap').map((s) => [tab, s]));
    assert.deepStrictEqual(rdapEntries.map(([tab]) => tab), ['domain'], 'RDAP chỉ có ở tab tên miền');
    assert.deepStrictEqual(rdapEntries[0][1], { id: 'rdap', label: 'RDAP (domain registration)', icon: 'fa-solid fa-id-card', key: null });

    const category = new Function(`${extract('    const SOURCE_CATEGORY = {')}\nreturn SOURCE_CATEGORY;`)();
    assert.strictEqual(category.rdap, 'infrastructure');
    const aiKeys = new Function(`${extract('    const PROVIDER_AI_SOURCE_KEYS = {')}\nreturn PROVIDER_AI_SOURCE_KEYS;`)();
    assert.deepStrictEqual(aiKeys.RDAP, ['rdap']);
    const display = new Function(`${extract('    const SOURCE_DISPLAY_NAMES = {')}\nreturn SOURCE_DISPLAY_NAMES;`)();
    assert.strictEqual(display.RDAP, 'RDAP', 'không thì nhãn tab bị hạ thành "Rdap"');
    const order = new Function(`${extract('    const RESULT_SOURCE_ORDER = [', '    ];')}\nreturn RESULT_SOURCE_ORDER;`)();
    assert.strictEqual(order.indexOf('RDAP'), order.indexOf('DNSDumpster') + 1);
    assert.strictEqual(new Set(order).size, order.length, 'thứ tự tab không có mục trùng');

    // tiêu đề thẻ → tên nguồn: thẻ RDAP nhận đúng tên, và không thẻ nào khác bị nhận nhầm thành RDAP
    const nameOf = new Function(`${extract('    const getResultSourceName = (titleText) => {')}\nreturn getResultSourceName;`)();
    assert.strictEqual(nameOf('RDAP · Đăng ký tên miền'), 'RDAP');
    assert.strictEqual(nameOf('RDAP'), 'RDAP');
    for (const near of ['LDAP Directory', 'Not RDAP', 'rdap lower', 'Fraud · rdap']) assert.notStrictEqual(nameOf(near), 'RDAP', `${near} không phải thẻ RDAP`);
    const titles = [...APP_JS.matchAll(/createIntelCard\('([^']+)'/g)].map((m) => m[1]);
    assert.ok(titles.length > 50 && titles.includes('RDAP · Đăng ký tên miền'));
    for (const title of new Set(titles)) {
        assert.strictEqual(nameOf(title) === 'RDAP', title.startsWith('RDAP'), `tiêu đề "${title}" → ${nameOf(title)}`);
    }

    // khối dựng thẻ: chỉ khi có data.rdap, đánh dấu hasData, đúng tiêu đề, biểu tượng và hàm vẽ
    const block = APP_JS.match(/        if \(data\.rdap\) \{\n([\s\S]*?)\n        \}\n/);
    assert.ok(block, 'không thấy khối if (data.rdap)');
    assert.strictEqual(block[1], "            hasData = true;\n            wrapper.appendChild(createIntelCard('RDAP · Đăng ký tên miền', 'fa-solid fa-id-card', renderRdap(data.rdap)));");
    assert.strictEqual((APP_JS.match(/\bdata\.rdap\b/g) || []).length, 2, 'data.rdap chỉ xuất hiện ở khối dựng thẻ (điều kiện và lời gọi)');
});

test('mọi trường mà thẻ đọc đều có thật trong kết quả của backend (chống lệch khi backend đổi)', () => {
    const py = fs.readFileSync(path.join(ROOT, 'backend', 'intel_query.py'), 'utf8');
    const fn = (name) => {
        const m = py.match(new RegExp(`^def ${name}\\([\\s\\S]*?(?=^def |^class |^[A-Z_]+ = )`, 'm'));
        assert.ok(m, `không thấy ${name}`);
        return m[0];
    };
    const backend = ['_rdap_parse', '_rdap_present', 'query_rdap_domain'].map(fn).join('\n');
    const source = extract('    const renderRdap = (data) => {');
    const read = [...new Set([...source.matchAll(/\bdata\.([a-z_]+)/g)].map((m) => m[1]))].sort();
    assert.ok(read.length >= 15, `trích được ${read.length} trường: mốc sai?`);
    for (const field of read) {
        if (field === 'error') continue; // lỗi trả bằng {"error": ...}, kiểm ở dưới
        assert.ok(backend.includes(`"${field}"`), `thẻ đọc data.${field} nhưng backend không đặt khóa "${field}"`);
    }
    assert.ok(backend.includes('{"error"'), 'backend trả lỗi bằng {"error": ...}');
    for (const reason of ['not_a_domain', 'no_rdap_service', 'not_registered']) {
        assert.ok(backend.includes(`"reason": "${reason}"`), `backend không còn lý do ${reason}`);
        assert.ok(source.includes(`'${reason}'`), `thẻ không xử lý lý do ${reason}`);
    }
    // mọi trạng thái EPP mà backend chuẩn hóa (chữ thường, cách nhau bằng dấu cách) khớp khóa của bảng chú thích
    const statuses = [...extract('    const RDAP_STATUS_INFO = {').matchAll(/^        '([^']+)':/gm)].map((m) => m[1]);
    assert.ok(statuses.includes('client hold') && statuses.includes('server hold'));
    for (const s of statuses) assert.match(s, /^[a-z]+(?: [a-z]+)*$/, `khóa trạng thái "${s}" phải ở dạng backend trả về`);
});

test('bảng trạng thái EPP: đúng mức và đúng lời giải thích của từng trạng thái (nhầm "hold" với "khóa" là hiểu sai hạ tầng)', () => {
    const expected = {
            'client hold': ['bad', 'nhà đăng ký đã tạm ngưng tên miền, nó không còn được phân giải trong DNS'],
            'server hold': ['bad', 'registry đã tạm ngưng tên miền, nó không còn được phân giải trong DNS'],
            'pending delete': ['warn', 'tên miền đang chờ bị xóa khỏi registry'],
            'redemption period': ['warn', 'chủ tên miền đã xóa nó, còn trong thời gian có thể khôi phục'],
            'pending restore': ['warn', 'đang chờ khôi phục từ giai đoạn chuộc lại'],
            'inactive': ['warn', 'chưa có máy chủ tên nên chưa phân giải được'],
            'add period': ['warn', 'giai đoạn ân hạn ngay sau khi đăng ký mới: tên miền vừa được đăng ký'],
            'pending create': ['warn', 'đang chờ hoàn tất đăng ký'],
            'pending transfer': ['warn', 'đang chuyển sang nhà đăng ký khác'],
            'pending update': ['warn', 'đang chờ cập nhật'],
            'pending renew': ['info', 'đang chờ gia hạn'],
            'auto renew period': ['info', 'giai đoạn ân hạn sau khi tự động gia hạn'],
            'renew period': ['info', 'giai đoạn ân hạn sau khi gia hạn'],
            'transfer period': ['info', 'giai đoạn ân hạn sau khi chuyển nhà đăng ký'],
            'client delete prohibited': ['lock', 'khóa chống xóa do nhà đăng ký đặt'],
            'client transfer prohibited': ['lock', 'khóa chống chuyển nhà đăng ký do nhà đăng ký đặt'],
            'client update prohibited': ['lock', 'khóa chống sửa do nhà đăng ký đặt'],
            'client renew prohibited': ['lock', 'khóa chống gia hạn do nhà đăng ký đặt'],
            'server delete prohibited': ['lock', 'khóa chống xóa do registry đặt'],
            'server transfer prohibited': ['lock', 'khóa chống chuyển nhà đăng ký do registry đặt'],
            'server update prohibited': ['lock', 'khóa chống sửa do registry đặt'],
            'server renew prohibited': ['lock', 'khóa chống gia hạn do registry đặt'],
            'ok': ['ok', 'trạng thái bình thường, không có hạn chế nào'],
            'active': ['ok', 'tên miền đang hoạt động'],
    };
    assert.deepStrictEqual(RDAP_STATUS_INFO, expected);
    assert.deepStrictEqual(RDAP_STATUS_TONE, { bad: '#ef4444', warn: '#eab308', info: '#94a3b8', lock: '#64748b', ok: '#34d399' });
    // mỗi trạng thái trong bảng được vẽ đúng màu của mức nó, có giải thích ở title, và chỉ mức bad/warn có dòng riêng
    for (const [key, [level, why]] of Object.entries(RDAP_STATUS_INFO)) {
        const html = view(found({ status: [key] }));
        assert.deepStrictEqual(chips(html).map((c) => [c.text, c.color, c.titled]), [[key, RDAP_STATUS_TONE[level], true]], key);
        has(html, `title="${why}"`);
        assert.strictEqual(html.includes(`<b>${key}</b>`), level === 'bad' || level === 'warn', key);
    }
});

test('chú thích trong thuộc tính title luôn qua thoát dấu nháy, kể cả khi bảng tĩnh có dấu nháy hay thẻ HTML sau này', () => {
    const original = RDAP_STATUS_INFO.ok;
    RDAP_STATUS_INFO.ok = ['ok', 'say "hi" & it\'s <b onmouseover="x">bold</b>'];
    try {
        const html = view(found({ status: ['ok'] }));
        has(html, 'title="say &quot;hi&quot; &amp; it&#39;s &lt;b onmouseover=&quot;x&quot;&gt;bold&lt;/b&gt;"');
        // thẻ chip chỉ có đúng hai thuộc tính (title, style): chữ onmouseover chỉ nằm trong giá trị đã thoát của title
        const open = html.match(/<span title="([^"]*)"([^>]*)>/);
        assert.ok(open && /^ style="[^"]*"$/.test(open[2]), `thẻ chip bị vỡ thuộc tính: ${open && open[2]}`);
    } finally {
        RDAP_STATUS_INFO.ok = original;
    }
});

test('nhãn của các ô và khối đúng nguyên văn', () => {
    const html = view(found({ abuse_email: 'abuse@registrar.example' }));
    for (const label of ['Ngày đăng ký', 'Hết hạn', 'Cập nhật gần nhất', 'Nhà đăng ký', 'Đầu mối báo lạm dụng', 'DNSSEC', 'Máy chủ tên', 'Trạng thái đăng ký (EPP)']) has(html, `>${label}</div>`);
});

test('giá trị dài bị cắt đúng giới hạn hiển thị', () => {
    const names = view(found({ registered_domain: 'r'.repeat(300), domain: 'd'.repeat(300) }));
    has(names, `>${'r'.repeat(253)}</span>`);
    lacks(names, 'r'.repeat(254));
    has(names, `>${'d'.repeat(253)}</span>`);
    lacks(names, 'd'.repeat(254));
    const contact = view(found({ abuse_email: 'e'.repeat(300), abuse_phone: '1'.repeat(100) }));
    has(contact, `>${'e'.repeat(254)}<br>${'1'.repeat(40)}</div>`);
    lacks(contact, 'e'.repeat(255));
    lacks(contact, '1'.repeat(41));
});

test('tuổi: ranh giới đến từng mili giây, ngày đầu tiên và đồng hồ lệch', () => {
    const sevenDaysOld = found({ created: '2026-12-05T18:00:00Z' });
    assert.deepStrictEqual(badge(view(sevenDaysOld, NOW)), { color: '#f97316', text: '7 ngày tuổi · mới' }, 'đúng 7 ngày');
    assert.deepStrictEqual(badge(view(sevenDaysOld, NOW - 1)), { color: '#ef4444', text: '6 ngày tuổi · rất mới' }, 'thiếu 1 mili giây vẫn là 6 ngày');
    // đăng ký hôm nay (0 ngày) không phải đồng hồ lệch: không cần age_days của backend
    const today = found({ created: '2026-12-12T17:00:00Z' });
    delete today.age_days;
    assert.deepStrictEqual(badge(view(today)), { color: '#ef4444', text: 'đăng ký hôm nay · rất mới' });
    // đồng hồ lệch: age_days 0 là hợp lệ, không có age_days thì không có tuổi
    const behind = Date.parse('2026-12-12T16:00:00Z');
    assert.deepStrictEqual(badge(view({ ...today, age_days: 0 }, behind)), { color: '#ef4444', text: 'đăng ký hôm nay · rất mới' });
    assert.strictEqual(badge(view(today, behind)), null);
    // số năm chia cho 365 ngày
    for (const [days, text] of [[729, '24 tháng tuổi'], [730, '2 năm tuổi'], [1094, '2 năm tuổi'], [1095, '3 năm tuổi'], [1460, '4 năm tuổi']]) {
        assert.strictEqual(badge(view(found({ created: ago(days, 1) }))).text, text, `${days} ngày`);
    }
});
