'use strict';
// renderDnsEmail nằm trong closure DOMContentLoaded của app.js nên được trích ra theo mốc dòng rồi chạy với stub.
// DNS & Email Auth là bản ghi DNS HIỆN TẠI của một tên miền (hỏi DNS-over-HTTPS) cùng tư thế xác thực email (SPF, DMARC, MTA-STS): thẻ chỉ là NGỮ CẢNH, KHÔNG chấm điểm và
// không kết luận độc hại hay sạch (tên miền lành tính có đủ các bản ghi này, "không có SPF/DMARC" là chuyện thường của tên miền không gửi thư). Điều bắt buộc: truy vấn lỗi
// ("unknown") không bao giờ hiện như "không có"; mọi chuỗi là dữ liệu DNS của bên thứ ba (một bản ghi TXT chứa được chữ bất kỳ) nên chỉ vào trang dưới dạng văn bản đã thoát;
// liên kết pivot chỉ dựng cho giá trị đúng dạng IP hoặc tên máy chủ chặt và chỉ NẠP chỉ báo vào ô tìm kiếm.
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
    grabLine('    const DNS_TONES = '),
    extract('    const DNS_TYPE_HINTS = {'),
    grabLine('    const DNS_SCOPE_LABELS = '),
    extract('    const DNS_SPF_POLICY = {'),
    extract('    const DNS_DMARC_POLICY = {'),
    extract('    const DNS_ISSUE_TEXT = {'),
    extract('    const renderDnsEmail = (data) => {'),
    'return { renderDnsEmail, DNS_ISSUE_TEXT, DNS_TYPE_HINTS, DNS_SCOPE_LABELS, DNS_SPF_POLICY, DNS_DMARC_POLICY };',
].join('\n');
const { renderDnsEmail: render, DNS_ISSUE_TEXT, DNS_TYPE_HINTS, DNS_SCOPE_LABELS, DNS_SPF_POLICY, DNS_DMARC_POLICY } = new Function('esc', 'renderError', 'renderNoData', code)(
    esc, (e) => `[ERROR:${esc(e)}]`, (m) => `[NODATA:${esc(m)}]`);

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
// Thẻ HTML nào mang thuộc tính sự kiện (onerror=, onmouseover=...): phải rỗng. Giá trị nằm trong dấu nháy kép (đã thoát) chỉ là văn bản nên được bỏ trước khi so,
// còn nếu kẻ xấu thoát được khỏi thuộc tính thì tên sự kiện sẽ nằm ngoài dấu nháy và bị bắt.
const activeTags = (html) => (html.match(/<[^>]+>/g) || []).filter((tag) => /\son[a-z]+\s*=/i.test(tag.replace(/"[^"]*"/g, '""')));
const tags = (html) => [...new Set((html.match(/<([a-z][a-z0-9]*)/gi) || []).map((t) => t.slice(1).toLowerCase()))].sort();
const SAFE_TAGS = ['a', 'b', 'div', 'i', 'span', 'table', 'tbody', 'td', 'th', 'thead', 'tr'];
const rowsOf = (html) => (html.match(/<tbody>[\s\S]*<\/tbody>/) || [''])[0].split('<tr>').slice(1);
const cellsOf = (row) => [...row.matchAll(/<td>([\s\S]*?)<\/td>/g)].map((m) => m[1]);
const pivots = (html) => [...html.matchAll(/<a href="#" class="pivot-link" data-type="([a-z]+)" data-indicator="([^"]*)"/g)].map((m) => [m[1], m[2]]);
const textOf = (html) => html.replace(/<[^>]*>/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim();
// Khối SPF, DMARC hay MTA-STS của thẻ: từ nhãn của nó tới nhãn kế tiếp (hoặc dòng ghi chú DKIM sau khối cuối).
const LABEL = (name) => `uppercase;">${name}</div>`;
const section = (html, name) => {
    const at = html.indexOf(LABEL(name));
    assert.ok(at >= 0, `không thấy khối ${name}\n${html}`);
    const rest = html.slice(at + 1);
    const stops = [...['SPF', 'DMARC', 'MTA-STS'].map((n) => rest.indexOf(LABEL(n))), rest.indexOf('DKIM không kiểm tra được')].filter((i) => i > 0);
    return rest.slice(0, Math.min(...stops));
};
const TONE = { ok: '#34d399', info: '#94a3b8', warn: '#eab308', bad: '#ef4444', mute: '#64748b' };
const toned = (name) => `color:${TONE[name]};background:${TONE[name]}1a;`;

const SOURCE = 'DNS & Email Auth';
const NODATA = '[NODATA:Không có dữ liệu DNS &amp; Email Auth]';
const PUBLIC_V4 = '93.184.216.34';
const PUBLIC_V4_B = '8.8.8.8';
const PUBLIC_V6 = '2606:4700:10::6814:179a';
const addr = (value, scope = 'public', ttl = 300) => ({ value, ttl, scope });
const host = (value, ttl = 300) => ({ value, ttl });
const spf = (extra = {}) => ({ state: 'present', record: 'v=spf1 -all', policy: '-all', redirect: '', includes: [], include_count: 0, lookups: 0, networks: 0, ips: [], issues: [], ...extra });
const dmarc = (extra = {}) => ({
    state: 'present', record: 'v=DMARC1; p=reject; rua=mailto:r@example.net', policy: 'reject', subdomain_policy: '', pct: 100, rua: ['mailto:r@example.net'], ruf: [], adkim: '', aspf: '',
    enforcement: 'enforced', issues: [], inherited_from: '', ...extra,
});
const SOA = { mname: 'ns1.example.org', rname: 'hostmaster.example.org', contact: 'hostmaster@example.org', serial: 2024010101, refresh: 7200, retry: 3600, expire: 1209600, minimum: 300, ttl: 3600 };

// Dạng dữ liệu của query_dns_email (backend): lấy từ kết quả thật của bộ phân giải giả trong tests/test_dns_email.py.
const EXAMPLE = { // example.com thật, rút gọn: hai địa chỉ, null MX, SPF "-all", DMARC từ chối, chữ ký DNSSEC hợp lệ
    source: SOURCE, domain: 'example.com', found: true, nxdomain: false, status: 'NOERROR', registered_domain: 'example.com', resolver: 'Cloudflare', dnssec: true,
    records: {
        A: [addr(PUBLIC_V4_B), addr(PUBLIC_V4)], AAAA: [addr(PUBLIC_V6)], CNAME: [], NS: [host('elliott.ns.cloudflare.com'), host('hera.ns.cloudflare.com')],
        MX: [{ priority: 0, host: '', null: true, ttl: 300 }], CAA: [],
        SOA: { mname: 'elliott.ns.cloudflare.com', rname: 'dns.cloudflare.com', contact: 'dns@cloudflare.com', serial: 2422151317, refresh: 10000, retry: 2400, expire: 604800, minimum: 1800, ttl: 1800 },
        TXT: [{ value: '_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9', ttl: 300, service: '' }, { value: 'v=spf1 -all', ttl: 300, service: 'SPF' }],
    },
    truncated: [], incomplete: [],
    email: {
        mail_flow: 'null_mx', mta_sts: { state: 'absent' }, spf: spf(),
        dmarc: dmarc({ record: 'v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s', subdomain_policy: 'reject', rua: [], adkim: 's', aspf: 's', issues: ['no_aggregate_reports'] }),
    },
};
const RICH = { // một máy chủ thư thật sự: SPF ~all có include và máy gửi, DMARC cách ly 50% có báo cáo, MTA-STS, CAA, DNSSEC chưa ký
    source: SOURCE, domain: 'mail.corp-example.org', found: true, nxdomain: false, status: 'NOERROR', registered_domain: 'corp-example.org', resolver: 'Cloudflare', dnssec: false,
    records: {
        A: [addr(PUBLIC_V4_B), addr(PUBLIC_V4)], AAAA: [addr('2606:4700:4700::1111')], CNAME: [],
        NS: [host('ns1.corp-example.org'), host('ns2.corp-example.org')],
        MX: [{ priority: 10, host: 'mx1.corp-example.org', null: false, ttl: 300 }, { priority: 20, host: 'mx2.corp-example.org', null: false, ttl: 300 }],
        CAA: [{ flag: 0, tag: 'iodef', value: 'mailto:sec@corp-example.org', ttl: 300 }, { flag: 0, tag: 'issue', value: 'letsencrypt.org', ttl: 300 }],
        SOA: { ...SOA, mname: 'ns1.corp-example.org', rname: 'hostmaster.corp-example.org', contact: 'hostmaster@corp-example.org' },
        TXT: [
            { value: 'google-site-verification=abcdef', ttl: 300, service: 'Google site verification' },
            { value: 'v=spf1 ip4:93.184.216.34 ip4:198.51.100.0/24 include:_spf.google.com include:spf.protection.outlook.com ~all', ttl: 300, service: 'SPF' },
        ],
    },
    truncated: [], incomplete: [],
    email: {
        mail_flow: 'receives', mta_sts: { state: 'present', id: '20240101T000000' },
        spf: spf({
            record: 'v=spf1 ip4:93.184.216.34 ip4:198.51.100.0/24 include:_spf.google.com include:spf.protection.outlook.com ~all', policy: '~all',
            includes: ['_spf.google.com', 'spf.protection.outlook.com'], include_count: 2, lookups: 2, networks: 2, ips: [PUBLIC_V4],
        }),
        dmarc: dmarc({
            record: 'v=DMARC1; p=quarantine; pct=50; rua=mailto:dmarc@corp-example.org; ruf=mailto:forensics@corp-example.org; adkim=r; aspf=s', policy: 'quarantine', pct: 50,
            rua: ['mailto:dmarc@corp-example.org'], ruf: ['mailto:forensics@corp-example.org'], adkim: 'r', aspf: 's', enforcement: 'partial', issues: ['partial_pct'],
        }),
    },
};
const BASIC = { // tên miền con thường: một địa chỉ, một máy chủ tên, SPF và DMARC đều "từ chối"
    source: SOURCE, domain: 'www.example.net', found: true, nxdomain: false, status: 'NOERROR', registered_domain: 'example.net', resolver: 'Cloudflare', dnssec: false,
    records: { A: [addr(PUBLIC_V4)], AAAA: [], CNAME: [], NS: [host('ns1.example.org')], MX: [], CAA: [], SOA: null, TXT: [] },
    truncated: [], incomplete: [], email: { mail_flow: 'no_mx', spf: spf(), dmarc: dmarc(), mta_sts: { state: 'absent' } },
};
const answer = ({ email = {}, records = {}, ...patch } = {}) => ({ ...BASIC, ...patch, email: { ...BASIC.email, ...email }, records: { ...BASIC.records, ...records } });
const emailOf = (patch) => render(answer({ email: patch }));

test('lỗi và dữ liệu rỗng', () => {
    assert.strictEqual(render(null), NODATA);
    assert.strictEqual(render(undefined), NODATA);
    assert.strictEqual(render({ source: SOURCE }), NODATA);
    assert.strictEqual(render({ found: 'true', records: EXAMPLE.records, email: EXAMPLE.email }), NODATA, 'found phải đúng là true');
    assert.strictEqual(render({ found: false }), NODATA, 'không biết vì sao không có thì không bịa ra lý do');
    assert.strictEqual(render({ error: 'DNS & Email Auth: DNS lookup failed (Cloudflare timed out)' }), '[ERROR:DNS &amp; Email Auth: DNS lookup failed (Cloudflare timed out)]');
    // Hết hạn mức chỉ là cảnh báo cam (không tính lỗi); "không tìm thấy" là khối trống trung tính: cùng quy tắc với các nguồn khác.
    const quota = render({ error: 'DNS & Email Auth: rate limited (429)', rate_limited: true });
    has(quota, 'Giới hạn quota: DNS &amp; Email Auth: rate limited (429)');
    lacks(quota, '[ERROR');
    const gone = render({ error: 'DNS & Email Auth: not found (404)' });
    has(gone, 'class="hash-intel-empty"');
    lacks(gone, '[ERROR');
});

test('tên nội bộ hay giá trị không phải tên miền: không gửi đi, nói rõ như vậy, khối trống trung tính', () => {
    const internal = render({ source: SOURCE, domain: 'printer.local', found: false, skipped: true, reason: 'internal_name' });
    has(internal, 'class="hash-intel-empty"');
    has(internal, 'Không tra tên nội bộ hay dành riêng (.local, .corp, .internal, .lan, .onion...)');
    has(internal, 'Metis không gửi chúng tới bộ phân giải công cộng');
    const ip = render({ source: SOURCE, domain: PUBLIC_V4, found: false, reason: 'not_a_domain' });
    has(ip, 'class="hash-intel-empty"');
    has(ip, 'giá trị này không phải tên miền (địa chỉ IP, tên chỉ có một nhãn hoặc tên không hợp lệ)');
    // Cả hai trường hợp không gửi gì đi, nên lời ghi công không được nói "tên miền đang tra được gửi tới bộ phân giải".
    for (const html of [internal, ip]) {
        has(html, 'DNS-over-HTTPS của Cloudflare (Google dự phòng), không cần khóa. Giá trị này không được gửi đi.');
        lacks(html, 'được gửi tới các bộ phân giải công cộng');
        lacks(html, '<table');
    }
});

test('tên không tồn tại hoặc chưa có bản ghi: không có nghĩa là an toàn, và cho biết tên miền ĐÃ được gửi tới bộ phân giải', () => {
    const gone = render({ source: SOURCE, domain: 'ghost.example.net', found: false, nxdomain: true, status: 'NXDOMAIN', resolver: 'Cloudflare' });
    has(gone, 'class="hash-intel-empty"');
    has(gone, '<b>ghost.example.net</b> không tồn tại trong DNS (NXDOMAIN)');
    has(gone, 'Điều đó không có nghĩa là an toàn');
    has(gone, 'tên do thuật toán sinh tự động (DGA)');
    const empty = render({ source: SOURCE, domain: 'empty.example.net', found: false, nxdomain: false, status: 'NOERROR', reason: 'no_records' });
    has(empty, 'class="hash-intel-empty"');
    has(empty, '<b>empty.example.net</b> tồn tại trong DNS nhưng không có bản ghi địa chỉ, máy chủ tên, thư, văn bản hay CAA.');
    for (const html of [gone, empty]) {
        has(html, 'Tên miền đang tra được gửi tới các bộ phân giải công cộng này; Metis không gửi tên nội bộ.');
        has(html, 'Bản ghi là trạng thái HIỆN TẠI của DNS, không phải lịch sử.');
        lacks(html, '<table');
    }
    // Thiếu tên thì nói "Tên này" chứ không để trống câu.
    has(render({ source: SOURCE, found: false, nxdomain: true }), 'Tên này không tồn tại trong DNS (NXDOMAIN)');
    has(render({ source: SOURCE, domain: '   ', found: false, reason: 'no_records' }), 'Tên này tồn tại trong DNS');
});

test('example.com thật: DNSSEC, null MX, SPF "-all", DMARC từ chối, bảng bản ghi đủ thứ tự và có chú thích', () => {
    const html = render(EXAMPLE);
    has(html, 'font-weight:700;color:var(--text-main);word-break:break-all;">example.com</span>');
    has(html, 'fa-lock" style="margin-right:4px;"></i>DNSSEC đã xác thực');
    has(html, 'title="Bộ phân giải xác nhận chữ ký DNSSEC của các bản ghi chính (cờ AD)"');
    has(html, '>Null MX: không nhận thư</span>');
    has(html, 'title="Bộ phân giải đã trả lời" style="');
    has(html, '>Cloudflare</span>');
    lacks(html, 'Tên miền đăng ký');   // trùng với tên đang tra thì không nhắc lại
    lacks(html, 'Một số truy vấn DNS không trả lời được');
    lacks(html, 'Một số loại bản ghi có nhiều dòng hơn');
    lacks(html, 'địa chỉ không định tuyến');
    const spfBlock = section(html, 'SPF');
    has(spfBlock, '<b>-all</b> · Từ chối');
    has(spfBlock, toned('ok'));
    has(spfBlock, 'Thư từ máy chủ không được liệt kê bị yêu cầu từ chối (hard fail).');
    assert.ok(textOf(spfBlock).includes('0 include · 0/10 lần tra DNS · 0 dải hoặc địa chỉ IP'), textOf(spfBlock));
    has(spfBlock, '>v=spf1 -all</div>');
    const dmarcBlock = section(html, 'DMARC');
    has(dmarcBlock, '<b>p=reject</b> · Từ chối');
    has(dmarcBlock, toned('ok'));
    has(dmarcBlock, 'chính sách tên miền con: reject · căn chỉnh DKIM: chặt (s) · căn chỉnh SPF: chặt (s)');
    has(dmarcBlock, DNS_ISSUE_TEXT.no_aggregate_reports);
    lacks(dmarcBlock, '% thư');
    const stsBlock = section(html, 'MTA-STS');
    has(stsBlock, '>Không có</span>');
    has(stsBlock, 'Rất phổ biến, không phải lỗi.');
    has(html, 'DKIM không kiểm tra được: khóa nằm ở &lt;selector&gt;._domainkey.&lt;tên miền&gt; và selector chỉ người gửi thư biết.');
    assert.deepStrictEqual([...html.matchAll(/<th>([^<]*)<\/th>/g)].map((m) => m[1]), ['Loại', 'Giá trị', 'TTL']);
    const rows = rowsOf(html).map(cellsOf);
    assert.deepStrictEqual(rows.map((r) => textOf(r[0])), ['A', 'A', 'AAAA', 'NS', 'NS', 'MX', 'SOA', 'TXT', 'TXT']);
    has(rows[0][0], `title="${DNS_TYPE_HINTS.A}"`);
    has(rows[2][0], `title="${DNS_TYPE_HINTS.AAAA}"`);
    assert.strictEqual(textOf(rows[0][1]), PUBLIC_V4_B);
    assert.strictEqual(textOf(rows[2][1]), PUBLIC_V6);
    has(rows[0][2], '>300s<');
    has(rows[5][1], '>0 .</span>');
    has(rows[5][1], 'Null MX (RFC 7505): tên miền khai báo không nhận thư');
    const soa = textOf(rows[6][1]);
    assert.ok(soa.startsWith('elliott.ns.cloudflare.com dns@cloudflare.com serial 2422151317 · làm mới 10000s · thử lại 2400s · hết hạn 604800s · tối thiểu 1800s'), soa);
    has(rows[6][2], '>1800s<');
    assert.strictEqual(textOf(rows[7][1]), '_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9');
    assert.strictEqual(textOf(rows[8][1]), 'v=spf1 -all SPF', 'bản ghi TXT của dịch vụ có chip tên dịch vụ');
    // Chỉ IP và tên máy chủ thật sự mới có liên kết; địa chỉ công cộng không có chip phạm vi.
    assert.deepStrictEqual(pivots(html), [
        ['ip', PUBLIC_V4_B], ['ip', PUBLIC_V4], ['ip', PUBLIC_V6], ['domain', 'elliott.ns.cloudflare.com'], ['domain', 'hera.ns.cloudflare.com'], ['domain', 'elliott.ns.cloudflare.com'],
    ]);
    has(html, 'title="Nạp vào ô tìm kiếm"');
    has(html, 'Bản ghi DNS và chính sách email chỉ là ngữ cảnh');
    has(html, 'Bấm một IP hoặc tên máy chủ để nạp vào ô tìm kiếm, rồi nhấn Enter để tra.');
    has(html, 'Nguồn: DNS-over-HTTPS của Cloudflare (Google dự phòng), không cần khóa. Tên miền đang tra được gửi tới các bộ phân giải công cộng này');
    assert.deepStrictEqual(activeTags(html), []);
    lacks(html, '[NODATA');
});

test('máy chủ thư thật sự: SPF "~all" có include và máy được phép gửi, DMARC cách ly 50%, MTA-STS, CAA, DNSSEC chưa ký', () => {
    const html = render(RICH);
    has(html, 'fa-lock-open" style="margin-right:4px;"></i>DNSSEC chưa ký');
    has(html, '>Nhận thư (có MX)</span>');
    has(html, 'Tên miền đăng ký: <span style="font-family:var(--font-mono);">corp-example.org</span> (nơi tìm DMARC kế thừa).');
    const spfBlock = section(html, 'SPF');
    has(spfBlock, '<b>~all</b> · Soft fail');
    has(spfBlock, 'Rất phổ biến ở tên miền lành tính.');
    assert.ok(textOf(spfBlock).includes('2 include · 2/10 lần tra DNS · 2 dải hoặc địa chỉ IP'), textOf(spfBlock));
    has(spfBlock, 'title="Tên miền được include" style="');
    has(spfBlock, '>_spf.google.com</span>');
    has(spfBlock, '>spf.protection.outlook.com</span>');
    has(spfBlock, `Máy được phép gửi thư (theo địa chỉ): <a href="#" class="pivot-link" data-type="ip" data-indicator="${PUBLIC_V4}"`);
    has(spfBlock, 'ip4:198.51.100.0/24');   // bản ghi gốc nguyên văn, kể cả dải mạng không nằm trong danh sách máy
    lacks(spfBlock, toned('ok'));
    const dmarcBlock = section(html, 'DMARC');
    has(dmarcBlock, '<b>p=quarantine</b> · Cách ly');
    has(dmarcBlock, 'chỉ 50% thư</span>');
    has(dmarcBlock, 'title="pct dưới 100: chính sách chỉ áp dụng cho một phần thư"');
    has(dmarcBlock, 'Thư không qua được xác thực bị yêu cầu cách ly (thường vào thư rác).');
    has(dmarcBlock, 'căn chỉnh DKIM: lỏng (r) · căn chỉnh SPF: chặt (s)');
    lacks(dmarcBlock, 'chính sách tên miền con');
    has(dmarcBlock, 'Báo cáo tổng hợp (rua): <span style="font-family:var(--font-mono);word-break:break-all;">mailto:dmarc@corp-example.org</span>');
    has(dmarcBlock, 'Báo cáo pháp y (ruf): <span style="font-family:var(--font-mono);word-break:break-all;">mailto:forensics@corp-example.org</span>');
    has(dmarcBlock, DNS_ISSUE_TEXT.partial_pct);
    lacks(dmarcBlock, DNS_ISSUE_TEXT.no_aggregate_reports);
    const stsBlock = section(html, 'MTA-STS');
    has(stsBlock, '>Có</span>');
    has(stsBlock, 'Có bản ghi _mta-sts (id <span style="font-family:var(--font-mono);">20240101T000000</span>)');
    has(stsBlock, 'Metis không tải tệp chính sách.');
    const rows = rowsOf(html).map(cellsOf);
    assert.deepStrictEqual(rows.map((r) => textOf(r[0])), ['A', 'A', 'AAAA', 'NS', 'NS', 'MX', 'MX', 'CAA', 'CAA', 'SOA', 'TXT', 'TXT']);
    assert.deepStrictEqual(rows.slice(5, 9).map((r) => textOf(r[1])), ['10 mx1.corp-example.org', '20 mx2.corp-example.org', '0 iodef "mailto:sec@corp-example.org"', '0 issue "letsencrypt.org"']);
    has(rows[5][1], 'title="Số ưu tiên: nhỏ hơn được thử trước"');
    assert.strictEqual(textOf(rows[9][1]).split(' serial')[0], 'ns1.corp-example.org hostmaster@corp-example.org');
    assert.strictEqual(textOf(rows[10][1]), 'google-site-verification=abcdef Google site verification');
    // IP của máy được phép gửi thư (khối SPF) đứng trước bảng; include chỉ là chữ vì đó là tên trong chính sách chứ không phải máy chủ để tra.
    assert.deepStrictEqual(pivots(html), [
        ['ip', PUBLIC_V4], ['ip', PUBLIC_V4_B], ['ip', PUBLIC_V4], ['ip', '2606:4700:4700::1111'],
        ['domain', 'ns1.corp-example.org'], ['domain', 'ns2.corp-example.org'], ['domain', 'mx1.corp-example.org'], ['domain', 'mx2.corp-example.org'], ['domain', 'ns1.corp-example.org'],
    ]);
    assert.deepStrictEqual(activeTags(html), []);
});

test('chính sách SPF: từng mức có nhãn, giải thích và màu riêng; "+all" là đỏ, "~all" chỉ là thông tin', () => {
    const cases = [
        ['-all', 'Từ chối', 'ok'], ['~all', 'Soft fail', 'info'], ['?all', 'Trung lập', 'warn'], ['+all', 'Cho phép tất cả', 'bad'], ['none', 'Không có "all"', 'warn'],
    ];
    for (const [policy, label, tone] of cases) {
        const block = section(emailOf({ spf: spf({ policy }) }), 'SPF');
        has(block, `<b>${policy}</b> · ${label}`);
        has(block, toned(tone));
        has(block, DNS_SPF_POLICY[policy][2]);
    }
    assert.deepStrictEqual(Object.keys(DNS_SPF_POLICY).sort(), ['+all', '-all', '?all', 'redirect', 'none', '~all'].sort());
    // redirect: chính sách nằm ở tên miền khác, nên đó là liên kết pivot; bản ghi gốc vẫn hiện.
    const redirect = section(emailOf({ spf: spf({ record: 'v=spf1 redirect=spf.example.org', policy: 'redirect', redirect: 'spf.example.org', lookups: 1 }) }), 'SPF');
    has(redirect, '<b>redirect</b> · Ủy quyền');
    has(redirect, 'Chính sách nằm ở bản ghi SPF của <a href="#" class="pivot-link" data-type="domain" data-indicator="spf.example.org"');
    lacks(redirect, 'Chính sách nằm ở bản ghi SPF của một tên miền khác.');   // câu giải thích chung nhường chỗ cho câu có tên cụ thể
    has(redirect, '1/10 lần tra DNS');
    // Chính sách lạ hay độc hại: hiện thành chữ đã thoát với màu trung tính, không có giải thích bịa ra.
    const odd = section(emailOf({ spf: spf({ policy: '<b>x</b>' }) }), 'SPF');
    has(odd, '&lt;b&gt;x&lt;/b&gt;');
    has(odd, toned('mute'));
    const proto = section(emailOf({ spf: spf({ policy: '__proto__' }) }), 'SPF');
    has(proto, '__proto__');
    has(proto, toned('mute'));
    has(section(emailOf({ spf: spf({ policy: '' }) }), 'SPF'), '>không rõ</span>');
});

test('SPF: chưa có, nhiều bản ghi (lỗi cố định), truy vấn lỗi (không xác định, KHÔNG phải "chưa có"), quá 10 lần tra DNS', () => {
    const none = section(emailOf({ spf: { state: 'absent' } }), 'SPF');
    has(none, 'Chưa có SPF');
    has(none, toned('warn'));
    has(none, 'Phổ biến ở tên miền không gửi thư, tên miền mới đăng ký và tên miền dùng một lần.');
    const multi = section(emailOf({ spf: spf({ state: 'multiple', record_count: 2, policy: '+all', issues: ['multiple_records', 'plus_all'] }) }), 'SPF');
    has(multi, 'Nhiều bản ghi (2)');
    has(multi, toned('bad'));
    has(multi, 'title="RFC 7208 mục 4.5: nhiều bản ghi SPF là lỗi vĩnh viễn (permerror), người nhận bỏ qua SPF"');
    has(multi, DNS_ISSUE_TEXT.multiple_records);
    has(multi, DNS_ISSUE_TEXT.plus_all);
    lacks(multi, DNS_SPF_POLICY['+all'][2]);   // đã lỗi cố định thì chính sách của bản ghi đầu không còn ý nghĩa để giải thích
    has(section(emailOf({ spf: spf({ state: 'multiple', record_count: 1 }) }), 'SPF'), 'Nhiều bản ghi</span>');   // số lượng vô lý thì không in
    for (const bad of [{ state: 'unknown' }, { state: 'bogus' }, {}, null, 'present', [], { state: ['present'] }]) {
        const block = section(emailOf({ spf: bad }), 'SPF');
        has(block, 'Không xác định');
        has(block, 'Đây KHÔNG phải "không có".');
        lacks(block, 'Chưa có SPF');
        lacks(block, 'Soft fail');
    }
    const over = section(emailOf({ spf: spf({ lookups: 11, issues: ['too_many_lookups'] }) }), 'SPF');
    has(over, '<span style="color:#ef4444;">11/10 lần tra DNS</span>');
    has(over, DNS_ISSUE_TEXT.too_many_lookups);
    const edge = section(emailOf({ spf: spf({ lookups: 10 }) }), 'SPF');
    has(edge, '10/10 lần tra DNS');
    lacks(edge, 'color:#ef4444;">10/10');
    // Con số hỏng thì bỏ phần đó chứ không in "NaN" hay "-1".
    const broken = section(emailOf({ spf: spf({ lookups: -1, include_count: 'x', networks: 1.5 }) }), 'SPF');
    for (const s of ['NaN', '-1', '1.5', 'undefined', 'null']) lacks(broken, s);
    lacks(broken, 'lần tra DNS');
});

test('mọi mã vấn đề của SPF và DMARC có câu giải thích; mã lạ bị bỏ; câu giải thích là chữ cố định, không lấy từ dữ liệu', () => {
    const codes = Object.keys(DNS_ISSUE_TEXT);
    assert.deepStrictEqual(codes.sort(), [
        'invalid_policy', 'invalid_syntax', 'multiple_records', 'neutral_all', 'no_aggregate_reports', 'no_all', 'partial_pct', 'plus_all', 'policy_none', 'ptr_mechanism',
        'subdomain_weaker', 'too_many_lookups',
    ]);
    const block = section(emailOf({ spf: spf({ issues: codes }), dmarc: dmarc({ issues: codes }) }), 'SPF');
    for (const code of codes) has(block, DNS_ISSUE_TEXT[code]);
    const bad = section(emailOf({ spf: spf({ issues: ['__proto__', 'constructor', 'toString', '<img src=x>', 'hasOwnProperty', 7, null, {}, ['plus_all']] }) }), 'SPF');
    for (const text of Object.values(DNS_ISSUE_TEXT)) lacks(bad, text);
    lacks(bad, 'triangle-exclamation');
    lacks(bad, '<img');
    lacks(bad, 'function');
    const notList = section(emailOf({ spf: spf({ issues: 'plus_all' }) }), 'SPF');
    lacks(notList, DNS_ISSUE_TEXT.plus_all);
});

test('DMARC: các chính sách, pct dưới 100, tên miền con, kế thừa từ tên miền tổ chức, tối đa 5 địa chỉ báo cáo', () => {
    for (const [policy, label, tone] of [['reject', 'Từ chối', 'ok'], ['quarantine', 'Cách ly', 'ok'], ['none', 'Chỉ giám sát', 'warn']]) {
        const block = section(emailOf({ dmarc: dmarc({ policy }) }), 'DMARC');
        has(block, `<b>p=${policy}</b> · ${label}`);
        has(block, toned(tone));
        has(block, DNS_DMARC_POLICY[policy][2]);
        lacks(block, 'chỉ 100%');
    }
    has(section(emailOf({ dmarc: dmarc({ policy: 'REJECT' }) }), 'DMARC'), '<b>p=reject</b> · Từ chối');   // hoa thường không quan trọng
    // pct: chỉ chip khi là số nguyên từ 0 tới 99
    for (const pct of [0, 1, 50, 99]) has(section(emailOf({ dmarc: dmarc({ pct }) }), 'DMARC'), `chỉ ${pct}% thư`);
    for (const pct of [100, 101, -1, 50.5, '50', null, NaN, undefined]) lacks(section(emailOf({ dmarc: dmarc({ pct }) }), 'DMARC'), 'thư</span>');
    const sub = section(emailOf({ dmarc: dmarc({ subdomain_policy: 'none', policy: 'reject' }) }), 'DMARC');
    has(sub, 'chính sách tên miền con: none');
    for (const sp of ['bogus', '', null, '__proto__']) lacks(section(emailOf({ dmarc: dmarc({ subdomain_policy: sp }) }), 'DMARC'), 'chính sách tên miền con');
    const inherited = section(emailOf({ dmarc: dmarc({ inherited_from: 'example.net' }) }), 'DMARC');
    has(inherited, 'Kế thừa từ tên miền tổ chức <b>example.net</b>: tên này không có bản ghi DMARC riêng.');
    lacks(section(emailOf({ dmarc: dmarc() }), 'DMARC'), 'Kế thừa');
    const many = Array.from({ length: 8 }, (_, i) => `mailto:r${i}@example.net`);
    const reports = section(emailOf({ dmarc: dmarc({ rua: many, ruf: many }) }), 'DMARC');
    assert.strictEqual((reports.match(/mailto:r[0-9]@example\.net<\/span>/g) || []).length, 10, 'tối đa 5 địa chỉ rua và 5 địa chỉ ruf');
    lacks(reports, 'mailto:r5@example.net</span>');
    for (const align of [['s', 'chặt (s)'], ['r', 'lỏng (r)']]) has(section(emailOf({ dmarc: dmarc({ adkim: align[0] }) }), 'DMARC'), `căn chỉnh DKIM: ${align[1]}`);
    lacks(section(emailOf({ dmarc: dmarc({ adkim: 'x', aspf: '' }) }), 'DMARC'), 'căn chỉnh');
});

test('DMARC: chưa có (kể cả khi đã tìm ở tên miền tổ chức), nhiều bản ghi, không hợp lệ, truy vấn lỗi (không xác định, KHÔNG phải "chưa có")', () => {
    const own = section(emailOf({ dmarc: { state: 'absent', enforcement: 'none', also_checked: '' } }), 'DMARC');
    has(own, 'Chưa có DMARC');
    has(own, toned('warn'));
    has(own, 'Không tìm thấy bản ghi DMARC, nên');
    lacks(own, 'tên miền tổ chức');
    const org = section(emailOf({ dmarc: { state: 'absent', enforcement: 'none', also_checked: 'example.net' } }), 'DMARC');
    has(org, 'Không tìm thấy bản ghi DMARC ở tên này và ở tên miền tổ chức <b>example.net</b>, nên');
    has(org, 'Phổ biến ở tên miền không gửi thư.');
    const multi = section(emailOf({ dmarc: { state: 'multiple', record_count: 2, policy: '', enforcement: 'none', issues: ['multiple_records'], inherited_from: '' } }), 'DMARC');
    has(multi, 'Nhiều bản ghi');
    has(multi, toned('bad'));
    has(multi, 'RFC 7489 mục 6.6.3: khi có nhiều bản ghi DMARC, người nhận bỏ qua tất cả');
    const invalid = section(emailOf({ dmarc: { state: 'invalid', record: 'v=DMARC1; p=bogus', policy: '', enforcement: 'none', issues: ['invalid_policy'], inherited_from: '' } }), 'DMARC');
    has(invalid, 'Không hợp lệ');
    has(invalid, 'Có bản ghi DMARC nhưng không có chính sách p= hợp lệ nên người nhận bỏ qua nó.');
    has(invalid, '>v=DMARC1; p=bogus</div>');
    for (const bad of [{ state: 'unknown', enforcement: 'unknown' }, { state: 'bogus' }, {}, null, 'present', []]) {
        const block = section(emailOf({ dmarc: bad }), 'DMARC');
        has(block, 'Không xác định');
        has(block, 'Đây KHÔNG phải "không có".');
        lacks(block, 'Chưa có DMARC');
        lacks(block, 'Cách ly');
    }
});

test('MTA-STS: có (kèm id nếu hợp lệ), không có (chuyện thường), không xác định; id hỏng thì bỏ chứ không in bậy', () => {
    const present = section(emailOf({ mta_sts: { state: 'present', id: '20240101T000000' } }), 'MTA-STS');
    has(present, toned('ok'));
    has(present, '(id <span style="font-family:var(--font-mono);">20240101T000000</span>)');
    const noId = section(emailOf({ mta_sts: { state: 'present', id: '' } }), 'MTA-STS');
    has(noId, 'Có bản ghi _mta-sts: máy chủ gửi thư');
    lacks(noId, '(id');
    const absent = section(emailOf({ mta_sts: { state: 'absent' } }), 'MTA-STS');
    has(absent, toned('mute'));
    has(absent, 'Không có bản ghi _mta-sts: thư tới tên miền này không bị ép dùng TLS. Rất phổ biến, không phải lỗi.');
    for (const bad of [{ state: 'unknown' }, { state: 'bogus' }, {}, null, 'present']) {
        const block = section(emailOf({ mta_sts: bad }), 'MTA-STS');
        has(block, 'Không xác định');
        lacks(block, 'Không có bản ghi _mta-sts');
        lacks(block, '>Có</span>');
    }
    const hostile = section(emailOf({ mta_sts: { state: 'present', id: '<img src=x onerror=alert(1)>' } }), 'MTA-STS');
    has(hostile, '&lt;img src=x onerror=alert(1)&gt;');
    lacks(hostile, '<img');
});

test('DNSSEC và hướng thư: chỉ chip khi dữ liệu là giá trị đã biết; giá trị lạ không in gì', () => {
    const chip = (patch) => render(answer(patch));
    has(chip({ dnssec: true }), 'DNSSEC đã xác thực');
    has(chip({ dnssec: false }), 'DNSSEC chưa ký');
    for (const value of [null, undefined, 'true', 1, 0, [], {}]) {
        const html = chip({ dnssec: value });
        lacks(html, 'DNSSEC');
    }
    for (const [flow, text] of [['receives', 'Nhận thư (có MX)'], ['null_mx', 'Null MX: không nhận thư'], ['no_mx', 'Không có MX'], ['unknown', 'MX không xác định']]) {
        const html = emailOf({ mail_flow: flow });
        has(html, `>${text}</span>`);
    }
    const silent = emailOf({ mail_flow: undefined });
    for (const flow of ['bogus', '', null, undefined, 5, [], {}, '__proto__', 'constructor', 'toString']) {
        const html = emailOf({ mail_flow: flow });
        for (const text of ['Nhận thư', 'Null MX: không', 'Không có MX', 'MX không xác định']) lacks(html, text);
        assert.strictEqual(html, silent, 'hướng thư lạ không được để lại chip hay chữ nào');
    }
});

test('địa chỉ không định tuyến được trên Internet công cộng: chip phạm vi và một lời cảnh báo; địa chỉ công cộng thì không', () => {
    const publicOnly = render(answer());
    lacks(publicOnly, 'địa chỉ không định tuyến');
    const labels = { loopback: 'loopback', private: 'nội bộ', link_local: 'link-local', multicast: 'multicast', reserved: 'dành riêng', unspecified: 'chưa xác định', special: 'đặc biệt' };
    assert.deepStrictEqual(DNS_SCOPE_LABELS, labels);
    const ips = { loopback: '127.0.0.1', private: '10.1.2.3', link_local: '169.254.1.1', multicast: '224.0.0.1', reserved: '240.0.0.1', unspecified: '0.0.0.0', special: '192.0.0.1' };
    for (const [scope, label] of Object.entries(labels)) {
        const html = render(answer({ records: { A: [addr(ips[scope], scope)] } }));
        has(html, `title="Địa chỉ không định tuyến được trên Internet công cộng" style="color:#ef4444;`);
        has(html, `>${label}</span>`);
        has(html, 'Có địa chỉ không định tuyến được trên Internet công cộng (loopback, nội bộ...).');
        has(html, 'cũng là dấu hiệu của kỹ thuật DNS rebinding.');
        has(html, `data-indicator="${ips[scope]}"`);
    }
    const mixed = render(answer({ records: { A: [addr('127.0.0.1', 'loopback'), addr('10.0.0.1', 'private'), addr(PUBLIC_V4)], AAAA: [addr('::1', 'loopback')] } }));
    assert.strictEqual(mixed.split('Có địa chỉ không định tuyến').length - 1, 1, 'cảnh báo chỉ hiện một lần');
    assert.strictEqual((mixed.match(/title="Địa chỉ không định tuyến được/g) || []).length, 3, 'mỗi địa chỉ không định tuyến có chip riêng');
    // Phạm vi lạ, hoặc "public", hoặc không phải chuỗi: không chip và không cảnh báo.
    for (const scope of ['public', 'invalid', 'weird', '', null, undefined, 7, [], {}, '__proto__', 'constructor']) {
        const html = render(answer({ records: { A: [addr(PUBLIC_V4, scope)] } }));
        lacks(html, 'Địa chỉ không định tuyến');
        lacks(html, 'địa chỉ không định tuyến');
    }
    // Dòng không có giá trị không hiện, nên cũng không kéo theo cảnh báo.
    lacks(render(answer({ records: { A: [addr('', 'loopback'), addr(PUBLIC_V4)] } })), 'địa chỉ không định tuyến');
});

test('truy vấn lỗi một phần và bản ghi bị cắt: cảnh báo cam, nói rõ "không xác định" chứ không phải "không có"', () => {
    const partial = render(answer({ incomplete: ['DMARC', 'MTA-STS', 'MX', 'TXT'] }));
    has(partial, 'Một số truy vấn DNS không trả lời được (DMARC, MTA-STS, MX, TXT): phần tương ứng ghi "không xác định" chứ không phải "không có". Tra lại sau ít phút để có kết quả đầy đủ.');
    has(partial, 'background:rgba(245,158,11,0.1)');
    lacks(render(answer({ incomplete: [] })), 'Một số truy vấn DNS không trả lời được');
    for (const bad of ['TXT', null, undefined, 5, {}, [], [''], [null, 3, {}]]) lacks(render(answer({ incomplete: bad })), 'Một số truy vấn DNS không trả lời được');
    const capped = render(answer({ incomplete: Array.from({ length: 20 }, (_, i) => `Q${i}`) }));
    has(capped, 'Q11)');
    lacks(capped, 'Q12');
    const cut = render(answer({ truncated: ['A', 'TXT'] }));
    has(cut, 'Một số loại bản ghi có nhiều dòng hơn mức hiển thị (A, TXT).');
    lacks(render(answer({ truncated: [] })), 'nhiều dòng hơn mức hiển thị');
    has(render(answer({ incomplete: ['<b>x</b>'], truncated: ['<i>y</i>'] })), '&lt;b&gt;x&lt;/b&gt;');
});

test('bản ghi: CNAME, CAA, MX, SOA, TXT dài, TTL; dòng sai dạng bị bỏ, không dòng nào dùng được thì là "không có dữ liệu"', () => {
    const html = render(answer({
        records: {
            A: [], NS: [], CNAME: [host('target.example.org')],
            MX: [{ priority: -1, host: 'neg.example.org', null: false, ttl: 'x' }, { priority: 70000, host: 'big.example.org', null: false, ttl: -5 }, { priority: '10', host: 'str.example.org', null: false },
                { priority: 5, host: '', null: false, ttl: 1 }, { priority: 5, host: 'ok.example.org', null: false, ttl: 60 }],
            CAA: [{ flag: 128, tag: 'issue', value: 'pki.goog', ttl: 1 }, { flag: 'x', tag: 'issuewild', value: ';', ttl: 1 }, { flag: 0, tag: 'bad tag', value: 'x', ttl: 1 }, { flag: 0, tag: '', value: 'x', ttl: 1 }],
            SOA: { ...SOA, serial: 'x', refresh: -1, retry: 1.5, expire: null },
            TXT: [{ value: 'a'.repeat(700), ttl: 60, service: '' }, { value: '', ttl: 60, service: '' }, { value: '   ', ttl: 1, service: '' }],
        },
    }));
    const rows = rowsOf(html).map(cellsOf);
    assert.deepStrictEqual(rows.map((r) => textOf(r[0])), ['CNAME', 'MX', 'MX', 'MX', 'MX', 'CAA', 'CAA', 'SOA', 'TXT']);
    has(rows[0][0], `title="${DNS_TYPE_HINTS.CNAME}"`);
    assert.strictEqual(textOf(rows[0][1]), 'target.example.org');
    has(rows[0][1], 'data-type="domain" data-indicator="target.example.org"');
    has(html, 'max-height:420px;overflow-y:auto;');
    // Số ưu tiên chỉ hiện khi là số nguyên 0..65535; host vẫn hiện.
    assert.deepStrictEqual(rows.slice(1, 5).map((r) => textOf(r[1])), ['neg.example.org', 'big.example.org', 'str.example.org', '5 ok.example.org']);
    assert.deepStrictEqual(rows.slice(1, 5).map((r) => textOf(r[2])), ['—', '—', '—', '60s'], 'TTL chỉ hiện khi là số nguyên không âm; ô trống là dấu gạch của scanTable');
    // CAA: nhãn phải là chữ-số; cờ chỉ hiện khi là số nguyên.
    assert.deepStrictEqual(rows.slice(5, 7).map((r) => textOf(r[1])), ['128 issue "pki.goog"', 'issuewild ";"']);
    const soa = textOf(rows[7][1]);
    assert.ok(soa.includes('serial ? · làm mới ? · thử lại ? · hết hạn ? · tối thiểu 300s'), soa);
    const txt = textOf(rows[8][1]);
    assert.strictEqual(txt, `${'a'.repeat(600)}…`, 'TXT dài bị cắt ở 600 ký tự và có dấu …');
    // Mọi dòng đều sai dạng: không còn gì để hiện.
    assert.strictEqual(render(answer({ records: { A: [{ value: '' }, null, 'x', 5, []], NS: [], TXT: [{ value: '' }], SOA: null } })), NODATA);
    assert.strictEqual(render({ ...BASIC, records: {} }), NODATA);
    assert.strictEqual(render({ ...BASIC, records: undefined }), NODATA);
    assert.strictEqual(render({ ...BASIC, records: 'x' }), NODATA);
    assert.strictEqual(render({ ...BASIC, records: [] }), NODATA);
    // SOA không có tên máy chủ thì bỏ dòng SOA, không đoán.
    assert.deepStrictEqual(rowsOf(render(answer({ records: { SOA: { ...SOA, mname: '' } } }))).map(cellsOf).map((r) => textOf(r[0])), ['A', 'NS']);
});

test('liên kết pivot chỉ cho IP hoặc tên máy chủ đúng dạng; chính tên đang tra và giá trị lạ là chữ thường', () => {
    const valid = {
        A: [addr('1.2.3.4'), addr('255.255.255.255')],
        AAAA: [addr('2606:4700:10::6814:179a'), addr('::1', 'loopback'), addr('::ffff:1.2.3.4'), addr('2001:db8:0:0:0:0:0:1'), addr('::'), addr('1:2:3:4:5:6:1.2.3.4')],
        NS: [host('ns1.example.org'), host('a.b.c.example.co.uk'), host('xn--bcher-kva.example'), host('A.WWW.EXAMPLE.NET')],
    };
    const html = render(answer({ records: { ...valid, MX: [], TXT: [] } }));
    assert.deepStrictEqual(pivots(html), [
        ['ip', '1.2.3.4'], ['ip', '255.255.255.255'], ['ip', '2606:4700:10::6814:179a'], ['ip', '::1'], ['ip', '::ffff:1.2.3.4'], ['ip', '2001:db8:0:0:0:0:0:1'], ['ip', '::'], ['ip', '1:2:3:4:5:6:1.2.3.4'],
        ['domain', 'ns1.example.org'], ['domain', 'a.b.c.example.co.uk'], ['domain', 'xn--bcher-kva.example'], ['domain', 'A.WWW.EXAMPLE.NET'],
    ]);
    const odd = [
        ':::', '1:2:3', 'fe80::1%eth0', '1::2::3', '1::2::3::4::5::6::7::8', '1:2:3:4:5:6:7::8', '::1:2:3:4:5:6:7:8', '1:2:3:4:5:6:7:1.2.3.4', ':1:2:3:4:5:6:7', '1:2:3:4:5:6:7:8:', '1:2:3:4:5:6:7:8:9', 'g::1', '12345::1', '::1.2.3', '999.1.1.1', '1.2.3', '1.2.3.4.5', '01234',
        'localhost', 'a_b.example.org', '_spf.example.org', 'example.123', 'a..b.com', '-a.example.com', 'a-.example.com', `${'a'.repeat(64)}.example.com`, 'foo bar.example.com', 'x.y',
        'http://example.com', 'example.com/x', 'user@example.com', 'ex ample.com', '*.example.com', 'xn--.com',
    ];
    const none = render(answer({ domain: 'www.example.net', records: { A: odd.map((v) => addr(v)), AAAA: [], NS: odd.map((v) => host(v)), MX: [], TXT: [] } }));
    assert.deepStrictEqual(pivots(none), [], 'giá trị lạ không bao giờ thành liên kết');
    assert.strictEqual(rowsOf(none).length, odd.length * 2, 'nhưng vẫn hiện thành chữ đã thoát để người phân tích thấy dữ liệu nhận được');
    // Chính tên đang tra không phải liên kết dù viết hoa thường khác nhau; tên con của nó thì có.
    const self = render(answer({ domain: 'WWW.Example.NET', records: { A: [], NS: [host('www.example.net'), host('Www.Example.Net'), host('a.www.example.net')], MX: [{ priority: 1, host: 'www.example.net', null: false, ttl: 1 }], TXT: [] } }));
    assert.deepStrictEqual(pivots(self), [['domain', 'a.www.example.net']]);
    has(self, 'www.example.net</span>');
    // Tên miền ngoài SPF cũng vậy: máy gửi thư là IP nên là liên kết, redirect trỏ về chính tên thì không.
    const spfSelf = section(emailOf({ spf: spf({ policy: 'redirect', redirect: 'www.example.net', ips: ['1.2.3.4', 'not-an-ip', ':::'] }) }), 'SPF');
    assert.deepStrictEqual(pivots(spfSelf), [['ip', '1.2.3.4']]);
    for (const [, value] of [...pivots(html), ...pivots(self)]) assert.ok(/^[A-Za-z0-9.:-]+$/.test(value), `giá trị lạ trong liên kết pivot: ${value}`);
});

test('giới hạn hiển thị và dữ liệu mâu thuẫn: không in quá mức, không tin trường lạc chỗ, không có dòng chỉ gồm nhãn', () => {
    // Backend đã giới hạn 10 include và 10 máy gửi; giao diện không tin điều đó mà tự cắt.
    const includes = Array.from({ length: 15 }, (_, i) => `inc${i}.example.org`);
    const ips = Array.from({ length: 15 }, (_, i) => `198.51.100.${i + 1}`);
    const big = section(emailOf({ spf: spf({ includes, include_count: 15, ips }) }), 'SPF');
    assert.strictEqual((big.match(/title="Tên miền được include"/g) || []).length, 10);
    has(big, 'inc9.example.org');
    lacks(big, 'inc10.example.org');
    assert.strictEqual(pivots(big).length, 10);
    has(big, 'data-indicator="198.51.100.10"');
    lacks(big, 'data-indicator="198.51.100.11"');
    // redirect chỉ có nghĩa khi chính sách là redirect: ở chính sách khác thì trường này bị bỏ, không thành câu hay liên kết.
    const stray = section(emailOf({ spf: spf({ policy: '-all', redirect: 'other.example.org' }) }), 'SPF');
    lacks(stray, 'Chính sách nằm ở bản ghi SPF của');
    lacks(stray, 'other.example.org');
    // Số đếm âm hoặc không phải số nguyên không được in.
    for (const bad of [-1, 2.5, '3', null, NaN]) {
        const html = section(emailOf({ spf: spf({ include_count: bad, networks: bad }) }), 'SPF');
        lacks(html, 'include');
        lacks(html, 'dải hoặc địa chỉ IP');
    }
    // DMARC không có địa chỉ báo cáo thì không in dòng báo cáo (chứ không in dòng trống).
    const quiet = section(emailOf({ dmarc: dmarc({ rua: [], ruf: [] }) }), 'DMARC');
    lacks(quiet, 'Báo cáo tổng hợp');
    lacks(quiet, 'Báo cáo pháp y');
    // Bản ghi DMARC không hợp lệ là lỗi (đỏ), không phải cảnh báo.
    const invalid = section(emailOf({ dmarc: { state: 'invalid', record: 'v=DMARC1; p=bogus', policy: '', enforcement: 'none', issues: ['invalid_policy'] } }), 'DMARC');
    has(invalid, toned('bad'));
    // Địa chỉ không có giá trị nhưng có phạm vi: không có dòng nào, không có chip lẻ loi.
    const lone = render(answer({ records: { A: [addr('', 'loopback'), addr(PUBLIC_V4)] } }));
    assert.strictEqual(rowsOf(lone).length, 2, 'một dòng A và một dòng NS');
    lacks(lone, 'title="Địa chỉ không định tuyến');
    // Null MX chỉ khi đúng là true; mọi giá trị khác là một máy chủ thư bình thường.
    for (const flag of ['no', 'true', 1, [], {}]) {
        const mx = render(answer({ records: { MX: [{ priority: 10, host: 'mx.example.org', null: flag, ttl: 1 }] } }));
        lacks(mx, 'Null MX (RFC 7505)');
        has(mx, 'data-indicator="mx.example.org"');
    }
    // nxdomain chỉ nhận đúng true: giá trị khác không được hiện thành "không tồn tại".
    for (const flag of ['yes', 'true', 1, [], {}]) assert.strictEqual(render({ source: SOURCE, domain: 'gone.example.org', found: false, nxdomain: flag }), NODATA);
    // Tên dài hơn mức tối đa của DNS bị cắt khi hiện, và phần đã cắt có thể là một tên hợp lệ KHÁC: không bao giờ là liên kết, nhưng dòng vẫn hiện.
    const longHost = `${'a.'.repeat(125)}example.com`;
    const cutRows = render(answer({ records: { NS: [host(longHost)], A: [], MX: [], TXT: [] } }));
    assert.deepStrictEqual(pivots(cutRows), []);
    assert.strictEqual(rowsOf(cutRows).length, 1);
    // Giá trị không phải chuỗi không là liên kết, dù scanText đọc được thành một tên hợp lệ.
    const notText = render(answer({ records: { NS: [host(['ns1.example.org']), host(12345)], A: [], MX: [], TXT: [] } }));
    assert.deepStrictEqual(pivots(notText), []);
    assert.strictEqual(rowsOf(notText).length, 2);
    // Tên miền đăng ký chỉ hiện khi khác tên đang tra, không phân biệt hoa thường.
    lacks(render(answer({ domain: 'www.example.net', registered_domain: 'WWW.EXAMPLE.NET' })), 'Tên miền đăng ký');
    has(render(answer({ domain: 'www.example.net', registered_domain: 'example.net' })), 'Tên miền đăng ký');
});

test('giá trị độc hại từ DNS của bên thứ ba chỉ vào trang dưới dạng văn bản đã thoát', () => {
    const bidi = String.fromCharCode(0x202e);
    const hostile = [
        '<img src=x onerror=alert(1)>', '"><script>alert(1)</script>', '" onmouseover="alert(1)', '<svg onload=alert(1)>', 'javascript:alert(1)', `x${bidi}moc.elpmaxe`,
        `a${String.fromCharCode(0)}b${String.fromCharCode(27)}[31m`, `${'z'.repeat(400)}.example.org`, '&lt;b&gt;', "'><iframe src=//evil.test>",
    ];
    for (const value of hostile) {
        const html = render({
            source: SOURCE, domain: value, found: true, nxdomain: false, status: 'NOERROR', registered_domain: value, resolver: value, dnssec: value,
            truncated: [value], incomplete: [value],
            records: {
                A: [{ value, ttl: value, scope: value }, addr(value, 'loopback')], AAAA: [addr(value, value)], CNAME: [host(value)], NS: [host(value)],
                MX: [{ priority: value, host: value, null: false, ttl: value }], CAA: [{ flag: value, tag: value, value, ttl: value }], SOA: { ...SOA, mname: value, contact: value, serial: value },
                TXT: [{ value, ttl: value, service: value }],
            },
            email: {
                mail_flow: value,
                spf: spf({ record: value, policy: value, redirect: value, includes: [value], ips: [value], issues: [value] }),
                dmarc: dmarc({ record: value, policy: value, subdomain_policy: value, rua: [value], ruf: [value], inherited_from: value, adkim: value, aspf: value, issues: [value] }),
                mta_sts: { state: 'present', id: value },
            },
        });
        assert.deepStrictEqual(activeTags(html), [], html);
        assert.deepStrictEqual(tags(html).filter((tag) => !SAFE_TAGS.includes(tag)), [], `thẻ lạ: ${tags(html)}`);
        for (const s of ['<script', '<img', '<svg', '<iframe', 'javascript:alert(1)">', bidi]) lacks(html, s);
        // Chỉ giá trị đúng dạng tên máy chủ hay IP (không có ở đây) mới thành liên kết.
        assert.deepStrictEqual(pivots(html).filter(([, v]) => !/^[A-Za-z0-9.:-]+$/.test(v)), []);
    }
    // Cùng một chuỗi ở các khối riêng lẻ (không bị khối khác che): chữ vẫn hiện, đã thoát, để người phân tích thấy chính xác dữ liệu nhận được.
    const evil = '<img src=x onerror=alert(1)>';
    const txt = render(answer({ records: { TXT: [{ value: evil, ttl: 1, service: '' }] } }));
    has(txt, '&lt;img src=x onerror=alert(1)&gt;');
    const name = render(answer({ domain: evil }));
    has(name, '&lt;img src=x onerror=alert(1)&gt;');
    const nx = render({ source: SOURCE, domain: evil, found: false, nxdomain: true });
    has(nx, '<b>&lt;img src=x onerror=alert(1)&gt;</b> không tồn tại');
    const caa = render(answer({ records: { CAA: [{ flag: 0, tag: 'issue', value: evil, ttl: 1 }] } }));
    has(caa, 'issue "&lt;img src=x onerror=alert(1)&gt;"');
    const also = section(emailOf({ dmarc: { state: 'absent', enforcement: 'none', also_checked: evil } }), 'DMARC');
    has(also, '<b>&lt;img src=x onerror=alert(1)&gt;</b>');
    const short = '<img src=x>'; // chính sách chỉ được giữ 12 ký tự đầu
    const spfPolicy = section(emailOf({ spf: spf({ policy: short }) }), 'SPF');
    has(spfPolicy, '&lt;img src=x&gt;');
    const dmarcPolicy = section(emailOf({ dmarc: dmarc({ policy: short }) }), 'DMARC');
    has(dmarcPolicy, '&lt;img src=x&gt;');
    for (const html of [txt, name, nx, caa, also, spfPolicy, dmarcPolicy]) {
        assert.deepStrictEqual(activeTags(html), [], html);
        lacks(html, '<img');
    }
});

test('dữ liệu hỏng kiểu (chuỗi, số, mảng, đối tượng ở chỗ không đúng) không làm nổ thẻ và không sinh thẻ HTML lạ', () => {
    const weird = [null, undefined, true, false, 0, -1, 1.5, NaN, Infinity, '', ' ', 'x', [], [null], [[]], {}, { a: 1 }, { names: { en: '<b>x</b>' } }, 'x'.repeat(5000), ['<img src=x>'], Object.create(null)];
    const top = ['domain', 'registered_domain', 'resolver', 'dnssec', 'records', 'truncated', 'email', 'incomplete', 'status'];
    const recordKeys = ['A', 'AAAA', 'CNAME', 'NS', 'MX', 'CAA', 'SOA', 'TXT'];
    const emailKeys = ['mail_flow', 'spf', 'dmarc', 'mta_sts'];
    const spfKeys = ['state', 'record', 'policy', 'redirect', 'includes', 'include_count', 'lookups', 'networks', 'ips', 'issues', 'record_count'];
    const dmarcKeys = ['state', 'record', 'policy', 'subdomain_policy', 'pct', 'rua', 'ruf', 'adkim', 'aspf', 'issues', 'inherited_from', 'also_checked'];
    const variants = [];
    for (const key of top) for (const value of weird) variants.push({ ...EXAMPLE, [key]: value });
    for (const key of recordKeys) for (const value of weird) variants.push({ ...RICH, records: { ...RICH.records, [key]: value } });
    for (const key of recordKeys) for (const value of weird) variants.push({ ...RICH, records: { ...RICH.records, [key]: [value, { value }, { host: value, priority: value, tag: value }] } });
    for (const key of emailKeys) for (const value of weird) variants.push({ ...RICH, email: { ...RICH.email, [key]: value } });
    for (const key of spfKeys) for (const value of weird) variants.push({ ...RICH, email: { ...RICH.email, spf: { ...RICH.email.spf, [key]: value } } });
    for (const key of dmarcKeys) for (const value of weird) variants.push({ ...RICH, email: { ...RICH.email, dmarc: { ...RICH.email.dmarc, [key]: value } } });
    variants.push(...weird.map((value) => ({ found: true, records: value, email: value })), ...weird.map((value) => value));
    assert.ok(variants.length > 700);
    for (const data of variants) {
        let html;
        assert.doesNotThrow(() => { html = render(data); }, JSON.stringify(data, (k, v) => (typeof v === 'number' && !Number.isFinite(v) ? String(v) : v)));
        assert.strictEqual(typeof html, 'string');
        assert.deepStrictEqual(activeTags(html), [], html);
        assert.deepStrictEqual(tags(html).filter((tag) => !SAFE_TAGS.includes(tag)), [], html);
        for (const s of ['undefined', '[object Object]', 'NaN', 'Infinity']) lacks(html, s);
    }
});

test('thẻ không chấm điểm và không kết luận độc hại hay sạch', () => {
    for (const html of [render(EXAMPLE), render(RICH), render(BASIC), render(answer({ email: { spf: { state: 'absent' }, dmarc: { state: 'absent', also_checked: '' } } }))]) {
        for (const word of ['Độc hại', 'độc hại:', 'Điểm', 'score', 'verdict', 'an toàn:', 'Sạch', 'Nguy hiểm']) lacks(html, word);
        has(html, 'chỉ là ngữ cảnh');
        has(html, 'tên miền lành tính có đủ chúng');
    }
    has(render({ source: SOURCE, domain: 'x.example.net', found: false, nxdomain: true }), 'Điều đó không có nghĩa là an toàn');
});

test('chấm trạng thái tab nguồn: có bản ghi → "Có kết quả" (0); không tồn tại, không bản ghi, bị bỏ qua hoặc không phải tên miền → "Không tìm thấy" (2)', () => {
    for (const raw of [EXAMPLE, RICH, BASIC, answer({ incomplete: ['TXT'] }), answer({ email: { spf: { state: 'absent' }, dmarc: { state: 'absent', also_checked: '' }, mta_sts: { state: 'absent' } } })]) {
        assert.strictEqual(statusRank(fakeCard(render(raw))), 0);
    }
    // Hai khối "Không xác định" và cảnh báo vẫn là kết quả (có bảng bản ghi).
    assert.strictEqual(statusRank(fakeCard(render(answer({ incomplete: ['DMARC', 'MX', 'TXT'], email: { spf: { state: 'unknown' }, dmarc: { state: 'unknown' }, mta_sts: { state: 'unknown' }, mail_flow: 'unknown' } })))), 0);
    for (const raw of [
        { source: SOURCE, domain: 'ghost.example.net', found: false, nxdomain: true },
        { source: SOURCE, domain: 'empty.example.net', found: false, reason: 'no_records' },
        { source: SOURCE, domain: 'printer.local', found: false, skipped: true },
        { source: SOURCE, domain: PUBLIC_V4, found: false, reason: 'not_a_domain' },
    ]) assert.strictEqual(statusRank(fakeCard(render(raw))), 2);
    // Không tính "đang xử lý" hay "lỗi" từ chữ của chính thẻ: không có từ khóa tiếng Anh nào trong chữ cố định.
    for (const html of [render(EXAMPLE), render(RICH)]) {
        const text = fakeCard(html).innerText.toLowerCase();
        assert.ok(!/\b(loading|processing|fetching|searching|querying|syncing)\b/.test(text), text);
        for (const s of ['lookup error:', 'failed to fetch:', ' error:', 'no data', 'not found']) assert.ok(!text.includes(s), s);
    }
});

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
    const entry = { id: 'dns_email', label: 'DNS & Email Auth (SPF/DMARC)', icon: 'fa-solid fa-at', key: null };
    assert.deepStrictEqual(names.FALLBACK_SOURCES_BY_TAB.domain.filter((s) => s.id === 'dns_email'), [entry]);
    for (const [tab, list] of Object.entries(names.FALLBACK_SOURCES_BY_TAB)) {
        if (tab !== 'domain') assert.ok(!list.some((s) => s.id === 'dns_email'), `DNS & Email Auth chỉ dành cho tên miền, không thuộc tab ${tab}`);
    }
    const backend = fs.readFileSync(path.join(ROOT, 'backend', 'intel_query.py'), 'utf8');
    const capability = backend.split('\n').find((l) => l.startsWith('    "dns_email": {'));
    assert.ok(capability, 'không thấy dns_email trong SOURCE_CAPABILITIES');
    for (const piece of [`"label": "${entry.label}"`, `"icon": "${entry.icon}"`, '"key": None', '"requires_api_key": False', '"domain": True', '"hash": False', '"ip": False', '"url": False']) {
        assert.ok(capability.includes(piece), `backend phải khai báo ${piece} (danh sách dự phòng ở tab tên miền phải khớp)`);
    }
    // 2) dựng thẻ → tiêu đề phải được getResultSourceName đổi thành đúng nhãn mà các bảng kia dùng
    const card = app.match(/if \(data\.dns_email\) \{\s+hasData = true;\s+wrapper\.appendChild\(createIntelCard\('([^']+)', '([^']+)', renderDnsEmail\(data\.dns_email\)\)\);\s+\}/);
    assert.ok(card, 'không thấy khối dựng thẻ DNS & Email Auth');
    const [, title, cardIcon] = card;
    assert.strictEqual(cardIcon, 'fa-solid fa-at');
    const label = names.getResultSourceName(title);
    assert.strictEqual(label, 'DNS & Email Auth', 'nhãn tab nguồn trùng nhãn ở bộ chọn nguồn');
    assert.strictEqual(names.resultTabForSource('dns_email'), label, 'khối giữ chỗ và thẻ thật về cùng một tab');
    assert.strictEqual(names.formatResultSourceLabel(label), 'DNS & Email Auth', 'nhãn hiển thị giữ nguyên chữ viết tắt');
    // 3) tóm tắt AI từng thẻ lấy đúng khóa dữ liệu
    assert.deepStrictEqual(names.PROVIDER_AI_SOURCE_KEYS[label], ['dns_email']);
    // 4) thứ tự tab: đứng ngay sau Mnemonic Passive DNS, đúng một lần
    assert.strictEqual(names.RESULT_SOURCE_ORDER.filter((x) => x === label).length, 1);
    assert.strictEqual(names.RESULT_SOURCE_ORDER.indexOf(label), names.RESULT_SOURCE_ORDER.indexOf('Mnemonic Passive DNS') + 1);
    // 5) danh mục nguồn: hạ tầng, chỉ ở bảng của tab tên miền
    assert.strictEqual((app.match(/\n {8}dns_email: 'infrastructure',\n/g) || []).length, 1);
    // 6) không nguồn nào khác bị bắt nhầm sang nhãn này, và các tiêu đề lân cận giữ nhãn cũ
    for (const other of ['Passive DNS', 'RDAP · Đăng ký tên miền', 'DNSDumpster', 'Mnemonic Passive DNS', 'DNS Records', 'Email Security', 'DNS', 'Tình báo Silent Push', 'Shodan InternetDB', 'ThreatMiner', 'VirusTotal Information']) {
        assert.notStrictEqual(names.getResultSourceName(other), label, other);
    }
    assert.strictEqual(names.getResultSourceName('DNS & Email Auth'), label);
    assert.strictEqual(names.getResultSourceName('DNS & Email Auth · SPF/DMARC'), label);
});
