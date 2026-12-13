'use strict';
// renderNetlas, renderZoomeye và renderThreatActorUsernames nằm trong closure DOMContentLoaded của app.js nên được trích ra theo mốc dòng rồi chạy với stub.
// Netlas và ZoomEye là công cụ quét Internet thụ động: thẻ chỉ liệt kê "máy chủ này từng được thấy mở dịch vụ ấy", không bao giờ kết luận độc hại hay sạch.
// Tiêu đề, banner, tên miền do chính máy chủ bị quét kiểm soát (và tên người dùng diễn đàn do kẻ xấu đặt), nên mọi giá trị chỉ vào trang dưới dạng văn bản đã thoát.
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
const readable = (d) => (typeof d === 'string' ? d : (d && (d.error || d.message)) || 'Lỗi nhà cung cấp không xác định');
const code = [
    grabLine('    const SCAN_MAX_ROWS = '),
    extract('    const scanText = (value, max = 200, depth = 0) => {'),
    extract('    const scanPick = (row, ...paths) => {'),
    grabLine('    const scanDim = '),
    grabLine('    const scanDay = '),
    grabLine('    const scanTable = '),
    extract('    const scanError = (provider, data) => {'),
    extract('    const scanShell = (provider, icon, shown, total, query, tableHtml, truncated) => {'),
    grabLine('    const scanRecords = '),
    extract('    const renderNetlas = (data) => {'),
    extract('    const renderZoomeye = (data) => {'),
    extract('    const renderThreatActorUsernames = (data) => {'),
    'return { scanText, scanPick, scanDay, renderNetlas, renderZoomeye, renderThreatActorUsernames, SCAN_MAX_ROWS };',
].join('\n');
const api = new Function('esc', 'renderError', 'renderNoData', 'readableProviderError', code)(
    esc, (e) => `[ERROR:${esc(e)}]`, (m) => `[NODATA:${esc(m)}]`, readable);
const { scanText, scanPick, scanDay, renderNetlas, renderZoomeye, renderThreatActorUsernames, SCAN_MAX_ROWS } = api;

const has = (html, needle) => assert.ok(html.includes(needle), `thiếu: ${needle}\n${html}`);
const lacks = (html, needle) => assert.ok(!html.includes(needle), `thừa: ${needle}\n${html}`);
// Thẻ HTML nào mang thuộc tính sự kiện (onerror=, onmouseover=...): phải rỗng. Giá trị nằm trong dấu nháy kép (đã thoát) chỉ là văn bản nên được bỏ trước khi so,
// còn nếu kẻ xấu thoát được khỏi thuộc tính thì tên sự kiện sẽ nằm ngoài dấu nháy và bị bắt.
const activeTags = (html) => (html.match(/<[^>]+>/g) || []).filter((tag) => /\son[a-z]+\s*=/i.test(tag.replace(/"[^"]*"/g, '""')));
const tags = (html) => [...new Set((html.match(/<([a-z][a-z0-9]*)/gi) || []).map((t) => t.slice(1).toLowerCase()))].sort();
const SAFE_TAGS = ['a', 'b', 'br', 'div', 'i', 'span', 'table', 'tbody', 'td', 'th', 'thead', 'tr'];
const rowsOf = (html) => (html.match(/<tbody>[\s\S]*<\/tbody>/) || [''])[0].split('<tr>').slice(1);
const cellsOf = (row) => [...row.matchAll(/<td>([\s\S]*?)<\/td>/g)].map((m) => m[1]);

const HOSTILE = {
    img: '<img src=x onerror=alert(1)>',
    script: '"><script>alert(1)</script>',
    attr: 'x" onmouseover="alert(1)',
    single: "x' onmouseover='alert(1)",
    entity: '&lt;b&gt;&amp;',
};

// ── tiện ích dùng chung ────────────────────────────────────────────────────────
test('bộ dò thẻ mang sự kiện: bắt thuộc tính bị chèn thật, bỏ qua chữ "onerror=" nằm trong giá trị đã thoát', () => {
    assert.strictEqual(activeTags('<span title="x" onmouseover="alert(1)">').length, 1);
    assert.strictEqual(activeTags('<img src=x onerror=alert(1)>').length, 1);
    assert.strictEqual(activeTags('<span title="&lt;img src=x onerror=alert(1)&gt;" style="a:b;">').length, 0);
    assert.strictEqual(activeTags('<span title="a onmouseover=b">').length, 0);
});

test('scanText: chuỗi, số, mảng, đối tượng có tên; kiểu khác thành rỗng; cắt độ dài; bỏ ký tự điều khiển và ký tự đảo chiều', () => {
    assert.strictEqual(scanText('  a \t b\n c  '), 'a b c');
    assert.strictEqual(scanText(443), '443');
    assert.strictEqual(scanText(NaN), '');
    assert.strictEqual(scanText(Infinity), '');
    for (const junk of [null, undefined, true, false, () => 1, Symbol('x')]) assert.strictEqual(scanText(junk), '', String(junk));
    assert.strictEqual(scanText(['a', '', null, 'b', 3]), 'a, b, 3');
    assert.strictEqual(scanText(['1', '2', '3', '4', '5', '6', '7']), '1, 2, 3, 4, 5', 'chỉ lấy 5 phần tử đầu');
    assert.strictEqual(scanText({ names: { en: 'China', 'zh-CN': '中国' } }), 'China');
    assert.strictEqual(scanText({ names: { 'zh-CN': '中国' } }), '中国', 'không có tên tiếng Anh thì lấy tên đầu tiên');
    assert.strictEqual(scanText({ name: 'Viet Nam' }), 'Viet Nam');
    assert.strictEqual(scanText({ code: 'VN' }), '', 'đối tượng không có tên: bỏ, không in "[object Object]"');
    assert.strictEqual(scanText('x'.repeat(500)).length, 200);
    assert.strictEqual(scanText('x'.repeat(500), 20).length, 20);
    // Ký tự đảo chiều chữ (RLO...) có thể làm tiêu đề độc hiển thị ngược; ký tự điều khiển (NUL, ESC) không có chỗ trong văn bản hiển thị.
    const rlo = String.fromCharCode(0x202e);
    assert.strictEqual(scanText(`evil${rlo}gpj.exe`), 'evil gpj.exe');
    assert.strictEqual(scanText(`a${String.fromCharCode(0)}b${String.fromCharCode(27)}[31mc`), 'a b [31mc');
    assert.strictEqual(scanText(`x${String.fromCharCode(0x2066)}y${String.fromCharCode(0x2069)}z`), 'x y z');
});

test('scanText: đối tượng tự tham chiếu và lồng quá sâu không gây đệ quy vô hạn', () => {
    const cyclic = {};
    cyclic.names = cyclic;
    assert.strictEqual(scanText(cyclic), '');
    const selfArray = [];
    selfArray.push(selfArray);
    assert.strictEqual(scanText(selfArray), '');
    let deep = 'đáy';
    for (let i = 0; i < 50; i++) deep = [deep];
    assert.strictEqual(scanText(deep), '', 'lồng quá 3 tầng thì bỏ');
    assert.strictEqual(scanText([[['đáy']]]), 'đáy');
});

test('scanPick: khóa phẳng dạng "ssl.jarm" trước, rồi đường dẫn lồng nhau; bỏ qua giá trị rỗng; không đi vào prototype', () => {
    assert.strictEqual(scanPick({ 'ssl.jarm': 'flat', ssl: { jarm: 'nested' } }, 'ssl.jarm'), 'flat');
    assert.strictEqual(scanPick({ ssl: { jarm: 'nested' } }, 'ssl.jarm'), 'nested');
    assert.strictEqual(scanPick({ ip: '', host: '  ', domain: 'd.example' }, 'ip', 'host', 'domain'), 'd.example');
    assert.strictEqual(scanPick({ portinfo: { port: 8080 } }, 'port', 'portinfo.port'), '8080');
    assert.strictEqual(scanPick({ geoinfo: { country: { names: { en: 'China' } } } }, 'country', 'geoinfo.country'), 'China');
    assert.strictEqual(scanPick({}, 'toString', 'constructor', '__proto__', 'a.__proto__.b', 'x.constructor'), '');
    assert.strictEqual(scanPick({ a: null, b: undefined }, 'a', 'b', 'a.b'), '');
    assert.strictEqual(scanPick({ a: 'tầng 1' }, 'a.b.c'), '');
});

test('scanDay: lấy phần ngày của mốc thời gian, giữ nguyên chuỗi khác (cắt 40 ký tự)', () => {
    assert.strictEqual(scanDay('2026-05-01T10:20:30Z'), '2026-05-01');
    assert.strictEqual(scanDay('2026-05-01 10:20:30'), '2026-05-01');
    assert.strictEqual(scanDay('hôm qua'), 'hôm qua');
    assert.strictEqual(scanDay('z'.repeat(100)).length, 40);
});

// ── Netlas ─────────────────────────────────────────────────────────────────────
const netlas = (records, extra = {}) => ({ raw: {}, normalized: { source: 'Netlas', kind: 'response_search', query: 'ip:93.184.216.34', records, total: records.length, start: 0, size: 20, has_more: false, ...extra } });
const NETLAS_RECORD = {
    ip: '93.184.216.34', host: 'example.com', port: 443, protocol: 'https', uri: 'https://example.com:443', domain: 'example.com', http_title: 'Example Domain',
    http_server: 'ECS (dcb/7F37)', certificate_subject: 'CN=www.example.org', certificate_issuer: 'CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1',
    certificate_sha256: 'ab12cd34', asn: 15133, asn_name: 'EDGECAST', country: 'US', last_seen: '2026-05-01T10:20:30Z',
};

test('Netlas: bản ghi hiện đủ địa chỉ, host, dịch vụ, mạng và ngày thấy lần cuối', () => {
    const html = renderNetlas(netlas([NETLAS_RECORD]));
    has(html, '1 bản ghi');
    has(html, 'truy vấn: ip:93.184.216.34');
    for (const head of ['Địa chỉ', 'Host / URI', 'Dịch vụ', 'Mạng', 'Thấy lần cuối']) has(html, `<th>${head}</th>`);
    const cells = cellsOf(rowsOf(html)[0]);
    assert.strictEqual(cells.length, 5);
    assert.ok(cells[0].includes('93.184.216.34:443') && cells[0].includes('https'), cells[0]);
    assert.ok(cells[1].includes('example.com') && cells[1].includes('https://example.com:443'), cells[1]);
    assert.ok(cells[2].includes('<b>Example Domain</b>') && cells[2].includes('Máy chủ: ECS (dcb/7F37)') && cells[2].includes('TLS: CN=www.example.org'), cells[2]);
    assert.ok(cells[2].includes('Nhà cấp: CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1 | SHA-256: ab12cd34'), 'nhà cấp và dấu vân tay chứng chỉ nằm ở chú giải');
    assert.ok(cells[3].includes('AS15133 · EDGECAST') && cells[3].includes('US'), cells[3]);
    assert.ok(cells[4].includes('2026-05-01') && cells[4].includes('title="2026-05-01T10:20:30Z"'), cells[4]);
    assert.deepStrictEqual(tags(html).filter((t) => !SAFE_TAGS.includes(t)), []);
});

test('Netlas: thẻ nói rõ dữ liệu quét thụ động, không kết luận độc hại hay sạch, và không có liên kết pivot chết', () => {
    const html = renderNetlas(netlas([NETLAS_RECORD]));
    has(html, 'không có nghĩa là độc hại');
    has(html, 'không thấy cũng không có nghĩa là sạch');
    lacks(html, 'pivot-link');
    lacks(html, 'href=');
    lacks(html, '<a ');
    for (const word of ['An toàn', 'an toàn', 'Độc hại:', 'Nguy hiểm']) lacks(html, word);
});

test('Netlas: tổng lớn hơn số bản ghi nhận về thì nói rõ "đầu tiên trên tổng"; quá 50 bản ghi thì cắt và báo', () => {
    has(renderNetlas(netlas([NETLAS_RECORD], { total: 1500 })), '1 bản ghi đầu tiên trên tổng 1500');
    lacks(renderNetlas(netlas([NETLAS_RECORD], { total: 1 })), 'trên tổng');
    for (const bad of ['abc', null, undefined, -3, NaN]) lacks(renderNetlas(netlas([NETLAS_RECORD], { total: bad })), 'trên tổng');
    const many = Array.from({ length: SCAN_MAX_ROWS + 15 }, (_, i) => ({ ip: `10.0.0.${i}`, port: 80 + i }));
    const html = renderNetlas(netlas(many, { total: 400 }));
    assert.strictEqual(rowsOf(html).length, SCAN_MAX_ROWS);
    has(html, `Chỉ hiển thị ${SCAN_MAX_ROWS} bản ghi đầu tiên`);
    has(html, `${SCAN_MAX_ROWS} bản ghi đầu tiên trên tổng 400`);
    lacks(renderNetlas(netlas(many.slice(0, SCAN_MAX_ROWS))), 'Chỉ hiển thị');
});

test('Netlas: kiểu giá trị lạ (số, mảng, đối tượng) không nổ và không in "[object Object]" hay "undefined"', () => {
    const html = renderNetlas(netlas([
        { ip: '1.2.3.4', port: '8080', protocol: ['http', 'proxy'], http_title: ['Trang A', 'Trang B'], asn: 'AS64500', asn_name: { names: { en: 'Example Net' } }, country: { code: 'VN' }, last_seen: 1760000000 },
        { ip: { nested: true }, port: 99999999, certificate_subject: 12345 },
    ]));
    for (const bad of ['[object Object]', 'undefined', 'null', 'NaN']) lacks(html, bad);
    const rows = rowsOf(html);
    assert.strictEqual(rows.length, 2);
    const first = cellsOf(rows[0]);
    assert.ok(first[0].includes('1.2.3.4:8080') && first[0].includes('http, proxy'), first[0]);
    assert.ok(first[2].includes('Trang A, Trang B'), first[2]);
    assert.ok(first[3].includes('AS64500 · Example Net'), first[3]);
    const second = cellsOf(rows[1]);
    assert.ok(!second[0].includes(':99999999'), 'cổng không hợp lệ bị bỏ');
    assert.ok(second[2].includes('TLS: 12345'), second[2]);
});

test('Netlas: host trùng IP không lặp lại; tên miền trùng host chỉ hiện một lần; ô trống hiện dấu gạch', () => {
    const html = renderNetlas(netlas([{ ip: '8.8.8.8', host: '8.8.8.8', domain: 'dns.google', port: 53 }, { ip: '1.1.1.1', host: 'one.one.one.one', domain: 'one.one.one.one' }]));
    const rows = rowsOf(html);
    const a = cellsOf(rows[0]);
    assert.strictEqual((a[0].match(/8\.8\.8\.8/g) || []).length, 1);
    assert.ok(!a[1].includes('8.8.8.8') && a[1].includes('dns.google'), a[1]);
    assert.ok(a[2].includes('—'), 'dịch vụ trống');
    const b = cellsOf(rows[1]);
    assert.strictEqual((b[1].match(/one\.one\.one\.one/g) || []).length, 1, b[1]);
});

test('Netlas: không có bản ghi, bản ghi rác hoặc phản hồi thiếu thì báo "không có dữ liệu" và không nói đã sạch', () => {
    const empty = [null, undefined, {}, { normalized: null }, { normalized: {} }, netlas([]), netlas([null, 'x', 5, [], {}, { ip: '' }]), { normalized: { records: 'không phải mảng' } }];
    for (const data of empty) {
        const html = renderNetlas(data);
        assert.ok(html.startsWith('[NODATA:'), JSON.stringify(data) + ' → ' + html);
        for (const word of ['an toàn', 'sạch', 'không độc']) assert.ok(!html.includes(word) || html.includes('không có nghĩa là sạch'), html);
    }
    has(renderNetlas(netlas([])), 'chưa quét thấy, hoặc chưa được lập chỉ mục');
});

test('Netlas: lỗi thiếu khóa, khóa bị từ chối, hết hạn mức và lỗi chung', () => {
    const missing = renderNetlas({ error: 'Netlas API key required' });
    has(missing, '[ERROR:Netlas API key required]');
    has(missing, 'Chưa có khóa API Netlas: nhập khóa trong Cài đặt rồi tra cứu lại.');
    const denied = renderNetlas({ error: 'Netlas request failed: Invalid token', status: 401 });
    has(denied, '[ERROR:Netlas request failed: Invalid token]');
    has(denied, 'Netlas từ chối khóa API (HTTP 401)');
    has(renderNetlas({ error: 'Netlas request failed: forbidden', status: 403 }), 'Netlas từ chối khóa API (HTTP 403)');
    has(renderNetlas({ error: 'Netlas request failed: too many requests', status: 429 }), 'giới hạn tần suất hoặc đã hết hạn mức (HTTP 429)');
    const generic = renderNetlas({ error: 'Netlas request failed: timeout', status: 500 });
    has(generic, '[ERROR:Netlas request failed: timeout]');
    lacks(generic, 'từ chối khóa API');
    lacks(generic, 'Chưa có khóa');
});

test('Netlas: giá trị độc hại từ máy chủ bị quét chỉ vào trang dưới dạng văn bản đã thoát, kể cả trong thuộc tính title', () => {
    for (const [name, evil] of Object.entries(HOSTILE)) {
        const html = renderNetlas(netlas([{
            ip: evil, host: evil, port: 443, protocol: evil, uri: evil, domain: evil, http_title: evil, http_server: evil,
            certificate_subject: evil, certificate_issuer: evil, certificate_sha256: evil, asn: evil, asn_name: evil, country: evil, last_seen: evil,
        }], { query: evil }));
        assert.deepStrictEqual(activeTags(html), [], `${name}: thẻ mang sự kiện`);
        assert.deepStrictEqual(tags(html).filter((t) => !SAFE_TAGS.includes(t)), [], `${name}: thẻ lạ`);
        lacks(html, '<img');
        lacks(html, '<script');
        lacks(html, 'title="x" ');
    }
    // Dấu nháy trong chú giải phải thành thực thể để không thoát khỏi thuộc tính title.
    const html = renderNetlas(netlas([{ ip: '1.1.1.1', certificate_subject: 'a', certificate_issuer: HOSTILE.attr, last_seen: HOSTILE.attr }], { query: HOSTILE.attr }));
    has(html, 'title="Nhà cấp: x&quot; onmouseover=&quot;alert(1)"');
    has(html, 'title="x&quot; onmouseover=&quot;alert(1)"');
    const single = renderNetlas(netlas([{ ip: '1.1.1.1', certificate_subject: 'a', certificate_issuer: HOSTILE.single }], { query: HOSTILE.single }));
    has(single, 'Nhà cấp: x&#39; onmouseover=&#39;alert(1)');
    has(single, 'title="x&#39; onmouseover=&#39;alert(1)"');   // chip truy vấn của khung chung
});

test('Netlas: ký tự điều khiển và ký tự đảo chiều trong tiêu đề bị bỏ, khoảng trắng được gộp', () => {
    const rlo = String.fromCharCode(0x202e);
    const html = renderNetlas(netlas([{ ip: '1.1.1.1', http_title: `Đăng nhập${rlo}\n\n   ngân\thàng${String.fromCharCode(0)}` }]));
    has(html, '<b>Đăng nhập ngân hàng</b>');
    lacks(html, rlo);
});

// ── ZoomEye ────────────────────────────────────────────────────────────────────
const ZOOM_V2 = {
    ip: '203.0.113.7', port: 443, domain: 'portal.example.net', service: 'https', title: ['Cổng đăng nhập'], country: 'United States', city: 'Ashburn', asn: 14618,
    'ssl.jarm': '27d27d27d00027d1dc27d27d27d27d6b36ec1bdb23a47c1c4e9fa6a9e0b8f0', update_time: '2026-05-02T10:00:00',
};
const ZOOM_V1 = {
    ip: '198.51.100.9', timestamp: '2020-01-01T00:00:00',
    portinfo: { port: 80, service: 'http', app: 'nginx', version: '1.18.0', hostname: 'host.example.org', title: ['Test Page'], banner: 'HTTP/1.1 200 OK' },
    geoinfo: { country: { code: 'CN', names: { en: 'China', 'zh-CN': '中国' } }, city: { names: { en: 'Beijing' } }, asn: 4134, organization: 'CHINANET' },
};
const zoom = (records, extra = {}) => ({ provider: 'zoomeye', query: 'ip="203.0.113.7"', total: records.length, page: 1, pagesize: 20, records, hits: records, raw: {}, ...extra });

test('ZoomEye v2: trường phẳng, title dạng mảng và JARM dạng khóa "ssl.jarm"', () => {
    const html = renderZoomeye(zoom([ZOOM_V2]));
    has(html, '1 bản ghi');
    has(html, 'truy vấn: ip="203.0.113.7"');
    for (const head of ['Địa chỉ', 'Tên miền / Tiêu đề', 'Vị trí · ASN', 'JARM', 'Cập nhật']) has(html, `<th>${head}</th>`);
    const cells = cellsOf(rowsOf(html)[0]);
    assert.ok(cells[0].includes('203.0.113.7:443') && cells[0].includes('https'), cells[0]);
    assert.ok(cells[1].includes('portal.example.net') && cells[1].includes('<b>Cổng đăng nhập</b>'), cells[1]);
    assert.ok(cells[2].includes('Ashburn, United States') && cells[2].includes('AS14618'), cells[2]);
    assert.ok(cells[3].includes('27d27d27d00027d1…') && cells[3].includes(`title="${ZOOM_V2['ssl.jarm']}"`), cells[3]);
    assert.ok(cells[4].includes('2026-05-02') && cells[4].includes('title="2026-05-02T10:00:00"'), cells[4]);
    lacks(html, 'pivot-link');
    lacks(html, 'href=');
});

test('ZoomEye v1: trường lồng portinfo/geoinfo với tên quốc gia và thành phố dạng {names:{en}}', () => {
    const html = renderZoomeye(zoom([ZOOM_V1], { query: 'app:nginx' }));
    const cells = cellsOf(rowsOf(html)[0]);
    assert.ok(cells[0].includes('198.51.100.9:80') && cells[0].includes('http · nginx 1.18.0'), cells[0]);
    assert.ok(cells[1].includes('host.example.org') && cells[1].includes('<b>Test Page</b>'), cells[1]);
    assert.ok(cells[2].includes('Beijing, China') && cells[2].includes('AS4134 · CHINANET'), cells[2]);
    assert.ok(cells[3].includes('—'), 'v1 không có JARM');
    assert.ok(cells[4].includes('2020-01-01'), cells[4]);
    for (const bad of ['[object Object]', 'undefined', '中国', 'HTTP/1.1 200 OK']) lacks(html, bad);
});

test('ZoomEye: dùng hits khi không có records; bản ghi rác bị bỏ; tổng lớn hơn số nhận về được nói rõ', () => {
    const viaHits = renderZoomeye({ query: 'x', total: 3, hits: [ZOOM_V2, null, 'x', 7, []] });
    has(viaHits, '1 bản ghi đầu tiên trên tổng 3');
    assert.strictEqual(rowsOf(viaHits).length, 1);
    const many = Array.from({ length: SCAN_MAX_ROWS + 5 }, (_, i) => ({ ip: `10.1.0.${i}`, port: 22 }));
    const html = renderZoomeye(zoom(many, { total: 9000 }));
    assert.strictEqual(rowsOf(html).length, SCAN_MAX_ROWS);
    has(html, `Chỉ hiển thị ${SCAN_MAX_ROWS} bản ghi đầu tiên`);
    has(html, `${SCAN_MAX_ROWS} bản ghi đầu tiên trên tổng 9000`);
});

test('ZoomEye: không có bản ghi hoặc phản hồi thiếu thì báo "không có dữ liệu"', () => {
    for (const data of [null, undefined, {}, zoom([]), zoom([null, {}, { ip: '' }]), { records: 'x', hits: 'y' }]) {
        const html = renderZoomeye(data);
        assert.ok(html.startsWith('[NODATA:'), JSON.stringify(data) + ' → ' + html);
    }
    has(renderZoomeye(zoom([])), 'ZoomEye không có bản ghi nào cho truy vấn này');
});

test('ZoomEye: lỗi thiếu khóa, khóa bị từ chối (code), hết hạn mức và lỗi chung', () => {
    has(renderZoomeye({ error: 'Missing ZoomEye API Key' }), 'Chưa có khóa API ZoomEye: nhập khóa trong Cài đặt rồi tra cứu lại.');
    has(renderZoomeye({ error: 'ZoomEye API error (HTTP 401): invalid key', code: 401 }), 'ZoomEye từ chối khóa API (HTTP 401)');
    has(renderZoomeye({ error: 'ZoomEye API error (HTTP 429): quota', code: 429 }), 'giới hạn tần suất hoặc đã hết hạn mức (HTTP 429)');
    const generic = renderZoomeye({ error: 'ZoomEye query failed: timed out' });
    has(generic, '[ERROR:ZoomEye query failed: timed out]');
    lacks(generic, 'từ chối khóa API');
    lacks(generic, 'Chưa có khóa');
});

test('ZoomEye: giá trị độc hại chỉ vào trang dưới dạng văn bản đã thoát', () => {
    for (const [name, evil] of Object.entries(HOSTILE)) {
        const html = renderZoomeye(zoom([{ ip: evil, port: 443, domain: evil, service: evil, title: [evil, evil], country: evil, city: evil, asn: evil, organization: evil, 'ssl.jarm': evil, update_time: evil }], { query: evil }));
        assert.deepStrictEqual(activeTags(html), [], `${name}: thẻ mang sự kiện`);
        assert.deepStrictEqual(tags(html).filter((t) => !SAFE_TAGS.includes(t)), [], `${name}: thẻ lạ`);
        lacks(html, '<img');
        lacks(html, '<script');
    }
    has(renderZoomeye(zoom([{ ip: '1.1.1.1', 'ssl.jarm': HOSTILE.attr }])), 'title="x&quot; onmouseover=&quot;alert(1)"');
});

// ── ThreatActorUsernames ───────────────────────────────────────────────────────
const TAU = {
    source: 'ThreatActorUsernames', query: 'lockbit', found: true, count: 11,
    results: [
        { username: 'LockBit', forum: 'Xss' }, { username: 'LOCKBIT', forum: 'Bf St Forum' }, { username: 'lockbit', forum: 'Darkforums' },
        { username: 'LockBit', forum: 'Altenens' }, { username: 'lockbit', forum: 'Spear' },
    ],
};

test('ThreatActorUsernames: bảng diễn đàn → tên người dùng, xếp theo diễn đàn, kèm số lượng, từ khóa và lời nhắc không kết luận cùng một người', () => {
    const html = renderThreatActorUsernames(TAU);
    has(html, '5 tên người dùng trên tổng 11');
    has(html, '5 diễn đàn');
    has(html, 'từ khóa: lockbit');
    for (const head of ['Diễn đàn', 'Tên người dùng']) has(html, `<th>${head}</th>`);
    const rows = rowsOf(html).map(cellsOf);
    assert.deepStrictEqual(rows.map((c) => c[0]), ['Altenens', 'Bf St Forum', 'Darkforums', 'Spear', 'Xss']);
    assert.ok(rows[0][1].includes('>LockBit</span>'), rows[0][1]);
    has(html, 'không chứng minh');
    has(html, 'trùng ngẫu nhiên');
    has(html, '<a href="https://threatactorusernames.com/" target="_blank" rel="noopener"');
    lacks(html, '<img');
    lacks(html, 'pivot-link');
    lacks(html, 'logo');
});

test('ThreatActorUsernames: không có bản ghi là kết quả bình thường, không phải lỗi', () => {
    for (const data of [{ query: 'zzqxjv', found: false, count: 0, results: [] }, { results: [] }, { results: 'x' }, { results: [null, 5, 'x', [], {}, { username: '' }, { forum: 'F' }] }, {}]) {
        const html = renderThreatActorUsernames(data);
        assert.ok(html.startsWith('[NODATA:'), JSON.stringify(data) + ' → ' + html);
        has(html, 'không có tên người dùng nào khớp');
    }
    assert.ok(renderThreatActorUsernames(null).startsWith('[NODATA:'));
    assert.ok(renderThreatActorUsernames(undefined).startsWith('[NODATA:'));
});

test('ThreatActorUsernames: từ khóa quá ngắn nói bằng tiếng Việt; lỗi khác giữ nguyên thông điệp', () => {
    has(renderThreatActorUsernames({ error: 'Keyword too short' }), '[ERROR:Từ khóa quá ngắn (cần ít nhất 2 ký tự)]');
    has(renderThreatActorUsernames({ error: 'ThreatActorUsernames: rate limited (429)' }), '[ERROR:ThreatActorUsernames: rate limited (429)]');
});

test('ThreatActorUsernames: bỏ dòng trùng và dòng rác, gộp khoảng trắng, cắt ở 100 dòng và báo', () => {
    const rows = [{ username: ' Alpha ', forum: ' Xss ' }, { username: 'alpha', forum: 'XSS' }, { username: 'Alpha', forum: 'Exploit' }, { username: 'Beta' }, { username: 12345, forum: null }, null, 'x', { forum: 'F' }];
    const html = renderThreatActorUsernames({ query: 'a', results: rows });
    has(html, '4 tên người dùng');
    assert.strictEqual(rowsOf(html).length, 4);
    lacks(html, 'trên tổng');
    const many = Array.from({ length: 130 }, (_, i) => ({ username: `user${String(i).padStart(3, '0')}`, forum: `Forum ${i % 9}` }));
    const big = renderThreatActorUsernames({ query: 'user', count: 400, results: many });
    assert.strictEqual(rowsOf(big).length, 100);
    has(big, '130 tên người dùng trên tổng 400');
    has(big, 'Chỉ hiển thị 100 dòng đầu tiên');
    has(big, '9 diễn đàn');
    for (const bad of [-1, NaN, 'abc', 5]) lacks(renderThreatActorUsernames({ query: 'user', count: bad, results: many.slice(0, 20) }), 'trên tổng');
});

test('ThreatActorUsernames: tên người dùng, diễn đàn và từ khóa độc hại chỉ vào trang dưới dạng văn bản đã thoát', () => {
    for (const [name, evil] of Object.entries(HOSTILE)) {
        const html = renderThreatActorUsernames({ query: evil, count: 2, results: [{ username: evil, forum: evil }, { username: `${evil}2`, forum: `${evil}2` }] });
        assert.deepStrictEqual(activeTags(html), [], `${name}: thẻ mang sự kiện`);
        assert.deepStrictEqual(tags(html).filter((t) => !SAFE_TAGS.includes(t)), [], `${name}: thẻ lạ`);
        lacks(html, '<img');
        lacks(html, '<script');
    }
});
