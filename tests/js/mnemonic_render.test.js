'use strict';
// renderMnemonicPdns nằm trong closure DOMContentLoaded của app.js nên được trích ra theo mốc dòng rồi chạy với stub.
// Mnemonic Passive DNS là lịch sử phân giải DNS (tên ↔ IP): thẻ chỉ liệt kê để người dùng pivot, KHÔNG chấm điểm và không kết luận độc hại hay sạch. Tên và
// câu trả lời là dữ liệu DNS của bên thứ ba (nhãn DNS có thể chứa ký tự bất kỳ), nên mọi giá trị chỉ vào trang dưới dạng văn bản đã thoát, và liên kết pivot
// chỉ được dựng cho giá trị đúng dạng địa chỉ IP hoặc tên máy chủ chặt.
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
    grabLine('    const MNEMONIC_MAX_ROWS = '),
    extract('    const MNEMONIC_TYPE_HINTS = {'),
    extract('    const renderMnemonicPdns = (data) => {'),
    'return { renderMnemonicPdns, MNEMONIC_MAX_ROWS };',
].join('\n');
const { renderMnemonicPdns: render, MNEMONIC_MAX_ROWS } = new Function('esc', 'renderError', 'renderNoData', code)(
    esc, (e) => `[ERROR:${esc(e)}]`, (m) => `[NODATA:${esc(m)}]`);

const statusRank = new Function(`${extract('    const getResultStatusRank = (card) => {')}\nreturn getResultStatusRank;`)();
const fakeCard = (html) => ({
    innerText: html.replace(/<[^>]*>/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim(),
    classList: { contains: () => false },
    querySelector: () => null,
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

const SERVICE = (value) => `https://api.mnemonic.no/pdns/v3/${value}?aggregate=true&rrClass=in&limit=100`;
const rec = (query, type, answer, count, first, last) => ({ query, type, answer, count, first_seen: first, last_seen: last });
const IP_ANSWER = {
    source: 'Mnemonic Passive DNS', indicator: '93.184.216.34', kind: 'ip', found: true, total: 1000, total_capped: true, truncated: true, sampled: true, degraded: false, types: { A: 3 },
    first_seen: '2020-05-21T19:37:49Z', last_seen: '2024-10-27T15:56:51Z', service_url: SERVICE('93.184.216.34'),
    records: [
        rec('platelet.rxrx.io', 'A', '93.184.216.34', 37, '2020-11-18T15:26:11Z', '2024-10-27T15:56:51Z'),
        rec('image-explorer-api.rxrx.io', 'A', '93.184.216.34', 16, '2023-03-07T19:13:31Z', '2024-10-27T09:26:44Z'),
        rec('catalyst-auth.rxrx.io', 'A', '93.184.216.34', 41, '2020-05-21T19:37:49Z', '2024-10-26T17:19:40Z'),
    ],
};
const DOMAIN_ANSWER = {
    source: 'Mnemonic Passive DNS', indicator: 'example.com', kind: 'domain', found: true, total: 5, total_capped: false, truncated: false, sampled: false, degraded: false,
    types: { A: 1, AAAA: 1, CNAME: 1, PTR: 1, '?': 1 }, first_seen: '2024-04-04T00:06:07Z', last_seen: '2024-10-27T15:56:51Z', service_url: SERVICE('example.com'),
    records: [
        rec('example.com', 'AAAA', '2606:4700:10::6814:179a', 1259, '2024-04-10T10:11:07Z', '2024-10-27T15:56:51Z'),
        rec('example.com', 'A', '104.20.23.154', 22488, '2024-04-10T08:57:58Z', '2024-10-27T09:26:44Z'),
        rec('bing.trafficmanager.net', 'CNAME', 'example.com', 550, '2024-06-25T15:29:18Z', '2024-06-26T13:34:25Z'),
        rec('185.166.84.146', 'PTR', 'example.com', 50, '2023-12-28T23:13:23Z', '2024-04-04T00:06:07Z'),
        rec('62ad.com', '?', 'example.com', 4, '', ''),
    ],
};
const NONE_DOMAIN = { source: 'Mnemonic Passive DNS', indicator: 'new-domain.example.net', kind: 'domain', found: false, total: 0, records: [] };
const wrap = (records, extra = {}) => ({ ...DOMAIN_ANSWER, records, total: records.length, types: {}, ...extra });

test('lỗi và dữ liệu rỗng', () => {
    assert.strictEqual(render(null), '[NODATA:Không có dữ liệu Mnemonic Passive DNS]');
    assert.strictEqual(render({ source: 'Mnemonic Passive DNS' }), '[NODATA:Không có dữ liệu Mnemonic Passive DNS]');
    assert.strictEqual(render({ found: 'true', records: DOMAIN_ANSWER.records }), '[NODATA:Không có dữ liệu Mnemonic Passive DNS]', 'found phải đúng là true');
    assert.strictEqual(render({ error: 'Mnemonic Passive DNS: timed out' }), '[ERROR:Mnemonic Passive DNS: timed out]');
    assert.strictEqual(render({ error: 'Mnemonic Passive DNS: provider error (503)' }), '[ERROR:Mnemonic Passive DNS: provider error (503)]');
    // Hết hạn mức chỉ là cảnh báo cam (không tính lỗi); "không tìm thấy" là khối trống trung tính: cùng quy tắc với các nguồn khác.
    const quota = render({ error: 'Mnemonic Passive DNS: rate limited (429)', rate_limited: true });
    has(quota, 'Giới hạn quota: Mnemonic Passive DNS: rate limited (429)');
    lacks(quota, '[ERROR');
    const gone = render({ error: 'Mnemonic Passive DNS: not found (404)' });
    has(gone, 'class="hash-intel-empty"');
    lacks(gone, '[ERROR');
});

test('không tra IP hay tên nội bộ: nói rõ Metis không gửi đi, đánh dấu như "không có kết quả"', () => {
    const ip = render({ source: 'Mnemonic Passive DNS', indicator: '10.0.0.1', kind: 'ip', found: false, skipped: true });
    has(ip, 'class="hash-intel-empty"');
    has(ip, 'Metis không gửi những địa chỉ này tới Mnemonic');
    has(ip, 'TLP:WHITE');
    const name = render({ source: 'Mnemonic Passive DNS', indicator: 'printer.local', kind: 'domain', found: false, skipped: true, reason: 'internal_name' });
    has(name, 'class="hash-intel-empty"');
    has(name, 'không có trong DNS công cộng nên Metis không gửi chúng tới Mnemonic');
    lacks(name, 'Metis không gửi những địa chỉ này');
});

test('không phải tên miền, hoặc chưa có bản ghi: không có nghĩa là mới hay an toàn', () => {
    const notDomain = render({ source: 'Mnemonic Passive DNS', indicator: 'single', kind: 'domain', found: false, reason: 'not_a_domain' });
    has(notDomain, 'class="hash-intel-empty"');
    has(notDomain, 'giá trị này không phải tên miền');
    const none = render({ source: 'Mnemonic Passive DNS', indicator: 'new-domain.example.net', kind: 'domain', found: false, total: 0, records: [] });
    has(none, 'class="hash-intel-empty"');
    has(none, 'chưa có bản ghi DNS lịch sử nào cho tên miền này');
    has(none, 'không có nghĩa là mới xuất hiện hay an toàn');
    const noneIp = render({ source: 'Mnemonic Passive DNS', indicator: '8.8.4.4', kind: 'ip', found: false, total: 0, records: [] });
    has(noneIp, 'cho IP này');
    for (const html of [notDomain, none, noneIp]) {
        has(html, 'href="https://www.mnemonic.no/" target="_blank" rel="noopener noreferrer"');
        lacks(html, '<table');
    }
});

test('tra IP: tên từng phân giải về IP, mới nhất trước, chip tổng số + khoảng thời gian + loại, mẫu chưa chắc là mới nhất', () => {
    const html = render(IP_ANSWER);
    for (const s of ['3 trên 1000+ bản ghi', '2020-05-21 → 2024-10-27', '<b>A</b> 3', 'Lần đầu và lần cuối thấy trong các dòng đã lấy', 'Số dòng loại A trong mẫu đã lấy']) has(html, s);
    assert.deepStrictEqual([...html.matchAll(/<th>([^<]*)<\/th>/g)].map((m) => m[1]), ['Truy vấn', 'Loại', 'Trả lời', 'Số lần', 'Thấy đầu', 'Thấy cuối']);
    const rows = rowsOf(html);
    assert.strictEqual(rows.length, 3);
    const first = cellsOf(rows[0]);
    has(first[0], 'platelet.rxrx.io');
    has(first[1], '>A<');
    has(first[1], 'title="Địa chỉ IPv4"');
    has(first[2], '<b style="font-family:var(--font-mono);word-break:break-all;">93.184.216.34</b>');
    has(first[3], '>37<');
    has(first[4], '<span title="2020-11-18T15:26:11Z">2020-11-18</span>');
    has(first[5], '<span title="2024-10-27T15:56:51Z">2024-10-27</span>');
    // Các tên là liên kết pivot (tên miền), còn IP đang tra thì in đậm và không phải liên kết.
    assert.deepStrictEqual(pivots(html), [['domain', 'platelet.rxrx.io'], ['domain', 'image-explorer-api.rxrx.io'], ['domain', 'catalyst-auth.rxrx.io']]);
    has(html, 'title="Nạp vào ô tìm kiếm"');
    // Mẫu: API báo từ 1000 bản ghi, Metis chỉ lấy một trang; cảnh báo IP dùng chung; ghi công và liên kết dữ liệu thô.
    has(html, 'Mnemonic báo 1000+ bản ghi nhưng Metis chỉ lấy một trang đầu của kết quả (tối đa 1000 dòng, mức của API công khai)');
    has(html, 'chưa chắc gồm các bản ghi mới nhất; con số tổng dừng ở 1000');
    has(html, 'IP dùng chung (CDN, hosting đại trà, DNS công cộng) kéo theo cả trăm tên không liên quan');
    has(html, 'không có nghĩa là độc hại, và không thấy cũng không có nghĩa là sạch');
    has(html, 'Bấm một tên hoặc IP để nạp vào ô tìm kiếm, rồi nhấn Enter để tra');
    has(html, 'href="https://www.mnemonic.no/" target="_blank" rel="noopener noreferrer"');
    has(html, 'href="https://api.mnemonic.no/pdns/v3/93.184.216.34?aggregate=true&amp;rrClass=in&amp;limit=100" target="_blank" rel="noopener noreferrer"');
    has(html, 'Xem dữ liệu thô (JSON)');
    lacks(html, '[NODATA');
    assert.deepStrictEqual(activeTags(html), []);
});

test('tra tên miền: A/AAAA là nơi nó phân giải về, CNAME/PTR là tên khác trỏ về nó; loại không chắc được giải thích', () => {
    const html = render(DOMAIN_ANSWER);
    has(html, '5 bản ghi');
    lacks(html, 'trên 5');
    lacks(html, 'Mnemonic báo');            // đã lấy đủ nên không có ghi chú "mẫu"
    has(html, 'Dòng có tên đang tra ở cột Truy vấn cho biết nó phân giải về đâu (A, AAAA); dòng có tên đó ở cột Trả lời (CNAME, PTR) là các tên khác trỏ về nó');
    lacks(html, 'IP dùng chung');
    for (const s of ['<b>A</b> 1', '<b>AAAA</b> 1', '<b>CNAME</b> 1', '<b>PTR</b> 1', '<b>?</b> 1']) has(html, s);
    const rows = rowsOf(html);
    assert.strictEqual(rows.length, 5);
    // Tên đang tra không bao giờ thành liên kết (kể cả ở cột Trả lời của dòng CNAME/PTR); IP và tên khác thì có.
    assert.deepStrictEqual(pivots(html), [
        ['ip', '2606:4700:10::6814:179a'], ['ip', '104.20.23.154'], ['domain', 'bing.trafficmanager.net'], ['ip', '185.166.84.146'], ['domain', '62ad.com'],
    ]);
    const cname = cellsOf(rows[2]);
    has(cname[1], 'title="Tên bí danh: truy vấn trỏ sang tên ở cột Trả lời"');
    has(cname[2], '<b style="font-family:var(--font-mono);word-break:break-all;">example.com</b>');
    has(cellsOf(rows[3])[1], 'title="DNS ngược: IP ở cột Truy vấn có tên ở cột Trả lời"');
    const unsure = cellsOf(rows[4]);
    has(unsure[1], '>?<');
    has(unsure[1], 'Metis không xác định chắc đây là CNAME, NS hay loại khác');
    // Dòng chưa có ngày thấy: ô ngày là dấu gạch ngang mờ, không phải ngày giả.
    has(unsure[4], '—');
    has(unsure[5], '—');
});

test('ghi chú mẫu: đã lấy đủ thì nói đủ; chỉ lấy một trang đầu (hoặc thiếu cờ) thì cảnh báo đây là mẫu', () => {
    const many = Array.from({ length: 120 }, (_, i) => rec(`h${i}.example.org`, 'A', '9.9.9.9', 1, '2024-01-01T00:00:00Z', '2024-02-01T00:00:00Z'));
    const ask = (extra) => render({ ...IP_ANSWER, indicator: '9.9.9.9', records: many, total: 120, total_capped: false, ...extra });
    const complete = ask({ sampled: false });
    has(complete, '100 trên 120 bản ghi');
    has(complete, 'Đã lấy đủ 120 bản ghi Mnemonic báo; hiển thị 100 dòng có lần thấy cuối mới nhất.');
    lacks(complete, 'chưa chắc gồm các bản ghi mới nhất');
    lacks(complete, 'chỉ lấy một trang đầu');
    for (const sampled of [true, undefined, null, 'false', 0, []]) {
        const html = ask({ sampled });
        has(html, 'Mnemonic báo 120 bản ghi nhưng Metis chỉ lấy một trang đầu của kết quả (tối đa 1000 dòng, mức của API công khai)');
        has(html, 'chưa chắc gồm các bản ghi mới nhất');
        lacks(html, 'Đã lấy đủ');
    }
    // Không dòng nào bị cắt thì không có ghi chú nào, dù cờ nói gì.
    for (const sampled of [true, false]) {
        const html = render({ ...DOMAIN_ANSWER, sampled });
        lacks(html, 'Mnemonic báo');
        lacks(html, 'Đã lấy đủ');
    }
});

test('bản rút gọn của Mnemonic: ghi chú cam, mọi ngày có dấu ~ và chú thích "ước lượng"; bản thường thì không có dấu nào', () => {
    const html = render({ ...DOMAIN_ANSWER, degraded: true });
    has(html, 'Mnemonic chỉ trả bản rút gọn cho lần tra này');
    has(html, 'dòng ghi ? có thể là CNAME, NS hay loại khác');
    has(html, 'các ngày có dấu ~ chỉ là ước lượng từ lúc tạo và lần cập nhật cuối của bản ghi');
    has(html, 'Tra lại sau ít phút có thể lấy được bản đầy đủ');
    has(html, 'fa-triangle-exclamation');
    const rows = rowsOf(html).map(cellsOf);
    has(rows[0][4], '<span title="Ước lượng từ lúc tạo và lần cập nhật cuối của bản ghi: 2024-04-10T10:11:07Z">~2024-04-10</span>');
    has(rows[0][5], '<span title="Ước lượng từ lúc tạo và lần cập nhật cuối của bản ghi: 2024-10-27T15:56:51Z">~2024-10-27</span>');
    has(html, '~2024-04-04 → ~2024-10-27');
    // Dòng không có ngày vẫn là gạch ngang, không có dấu ~ lẻ loi.
    has(rows[4][4], '—');
    lacks(rows[4][4], '~');
    lacks(rows[4][5], '~');
    has(render({ ...DOMAIN_ANSWER, first_seen: '', degraded: true }), 'thấy lần cuối ~2024-10-27');
    // Chỉ đúng `true` mới là bản rút gọn: giá trị lạ không được làm dấu ~ hay ghi chú xuất hiện.
    for (const degraded of [false, undefined, null, 'true', 1, 0, [], {}]) {
        const plain = render({ ...DOMAIN_ANSWER, degraded });
        lacks(plain, 'Mnemonic chỉ trả bản rút gọn');
        lacks(plain, '~');
        lacks(plain, 'Ước lượng');
        has(plain, '<span title="2024-04-10T10:11:07Z">2024-04-10</span>');
        has(plain, '2024-04-04 → 2024-10-27');
    }
    assert.deepStrictEqual(activeTags(html), []);
});

test('liên kết pivot chỉ cho IP hoặc tên máy chủ đúng dạng; giá trị khác (kể cả tên đang tra) là chữ thường', () => {
    const cases = [
        ['1.2.3.4', 'ip'], ['255.255.255.255', 'ip'], ['203.0.113.7', 'ip'], ['2606:4700:4700::1111', 'ip'], ['::1', 'ip'], ['2001:db8::', 'ip'], ['fe80::1', 'ip'],
        ['example.org', 'domain'], ['a.b.c.example.co.uk', 'domain'], ['xn--bcher-kva.de', 'domain'], ['EXAMPLE.ORG', 'domain'], ['mail-01.example.org', 'domain'],
        ['999.1.1.1', null], ['256.1.1.1', null], ['1.2.3', null], ['1.2.3.4.5', null], ['localhost', null], ['single', null], ['a_b.example.com', null], ['example.com.', null],
        ['-a.example.com', null], [`${'a'.repeat(64)}.com`, null], ['example.c', null], ['exa mple.com', null], ['http://x.example.com', null], ['a:b', null], ['zz::1', null],
        [':::::::::', null], ['<b>x</b>.example.com', null], ['x.example.com/path', null], ['x@example.com', null], ['indicator.example.net', null],
    ];
    const html = render(wrap(cases.map(([value]) => rec(value, 'A', 'indicator.example.net', 1, '', '')), { indicator: 'indicator.example.net' }));
    const found = new Map(pivots(html).map(([type, value]) => [value, type]));
    for (const [value, type] of cases) {
        assert.strictEqual(found.get(value) || null, type, `${JSON.stringify(value)} → ${found.get(value) || 'không phải liên kết'}`);
    }
    assert.strictEqual(pivots(html).length, cases.filter(([, type]) => type).length);
    assert.deepStrictEqual(activeTags(html), []);
});

test('chỉ báo đang tra in đậm dù viết hoa thường khác nhau, và không bao giờ thành liên kết', () => {
    const html = render(wrap([
        rec('Example.COM', 'A', '203.0.113.9', 1, '', ''),
        rec('www.example.com', 'CNAME', 'EXAMPLE.com', 1, '', ''),
    ], { indicator: 'EXAMPLE.com' }));
    has(html, '<b style="font-family:var(--font-mono);word-break:break-all;">Example.COM</b>');
    has(html, '<b style="font-family:var(--font-mono);word-break:break-all;">EXAMPLE.com</b>');
    assert.deepStrictEqual(pivots(html), [['ip', '203.0.113.9'], ['domain', 'www.example.com']]);
});

test('dòng sai dạng bị bỏ; không dòng nào dùng được thì là "không có dữ liệu"; tối đa 100 dòng', () => {
    const noisy = wrap([null, 'x', 5, [], { query: 'a.example.org' }, { answer: 'b.example.org' }, { query: '', answer: 'x' }, rec('good.example.org', 'A', '198.51.100.7', 1, '', '')], { total: 8 });
    const html = render(noisy);
    assert.strictEqual(rowsOf(html).length, 1);
    has(html, '1 trên 8 bản ghi');
    assert.strictEqual(render(wrap([null, 'x', { query: 'a.example.org' }])), '[NODATA:Không có dữ liệu Mnemonic Passive DNS]');
    assert.strictEqual(render(wrap([])), '[NODATA:Không có dữ liệu Mnemonic Passive DNS]');
    assert.strictEqual(render({ ...DOMAIN_ANSWER, records: 'oops' }), '[NODATA:Không có dữ liệu Mnemonic Passive DNS]');
    const many = wrap(Array.from({ length: 130 }, (_, i) => rec(`host${String(i).padStart(3, '0')}.example.org`, 'A', '198.51.100.7', 1, '', '')), { total: 130 });
    const big = render(many);
    assert.strictEqual(MNEMONIC_MAX_ROWS, 100);
    assert.strictEqual(rowsOf(big).length, 100);
    has(big, '100 trên 130 bản ghi');
    has(big, 'host099.example.org');
    lacks(big, 'host100.example.org');
    has(big, 'max-height:420px;overflow-y:auto;');
});

test('con số tổng không đáng tin thì lấy số dòng; số lần và ngày chỉ hiện khi hợp lệ', () => {
    const base = [rec('a.example.org', 'A', '198.51.100.7', 12, '2024-01-02T03:04:05Z', '2024-02-03T04:05:06Z')];
    for (const total of ['abc', null, undefined, -1, 0, 0.5, '7']) {
        const html = render(wrap(base, { total, total_capped: true }));
        has(html, '1 bản ghi');
        lacks(html, 'trên');
        lacks(html, 'Mnemonic báo');
    }
    const odd = render(wrap([
        rec('zero.example.org', 'A', '198.51.100.1', 0, 'yesterday', '2024-10-27'),
        rec('neg.example.org', 'A', '198.51.100.2', -5, '2024-01-02T03:04:05', '2024-02-03T04:05:06+07:00'),
        rec('frac.example.org', 'A', '198.51.100.3', 2.5, '2024-01-02T03:04:05Z', '2024-02-03T04:05:06Z'),
        rec('text.example.org', 'A', '198.51.100.4', '7', '', ''),
        rec('ok.example.org', 'A', '198.51.100.5', 12, '2024-01-02T03:04:05Z', ''),
    ]));
    const cells = rowsOf(odd).map(cellsOf);
    for (const i of [0, 1, 2, 3]) has(cells[i][3], '—');
    has(cells[4][3], '>12<');
    has(cells[0][4], '—');
    has(cells[0][5], '—');
    has(cells[1][4], '—');
    has(cells[1][5], '—');
    has(cells[4][4], '2024-01-02');
    has(cells[4][5], '—');
});

test('chip khoảng thời gian: đủ hai đầu, chỉ lần cuối, hoặc không có', () => {
    has(render(wrap(DOMAIN_ANSWER.records, { first_seen: '2020-01-02T00:00:00Z', last_seen: '2024-03-04T00:00:00Z' })), '2020-01-02 → 2024-03-04');
    const onlyLast = render(wrap(DOMAIN_ANSWER.records, { first_seen: '', last_seen: '2024-03-04T00:00:00Z' }));
    has(onlyLast, 'thấy lần cuối 2024-03-04');
    lacks(onlyLast, '→');
    const none = render(wrap(DOMAIN_ANSWER.records, { first_seen: '', last_seen: '' }));
    lacks(none, 'Lần đầu và lần cuối');
    lacks(render(wrap(DOMAIN_ANSWER.records, { first_seen: 'x', last_seen: '2024-03-04' })), 'Lần đầu và lần cuối');
});

test('chip loại: chỉ nhận tên loại hợp lệ và số nguyên dương', () => {
    const html = render(wrap(DOMAIN_ANSWER.records, {
        types: { A: 3, AAAA: '4', CNAME: -1, PTR: 0, MX: 1.5, '<img src=x>': 2, 'a b': 1, [`${'x'.repeat(13)}`]: 1, NS: 2 },
    }));
    has(html, '<b>A</b> 3');
    has(html, '<b>NS</b> 2');
    for (const s of ['<b>AAAA</b>', '<b>CNAME</b>', '<b>PTR</b>', '<b>MX</b>', '<img', 'a b', 'xxxxxxxxxxxxx']) lacks(html, s);
    for (const bad of [null, [], 'A', 5]) lacks(render(wrap(DOMAIN_ANSWER.records, { types: bad })), '<b>A</b>');
});

test('giá trị độc hại từ DNS của bên thứ ba chỉ vào trang dưới dạng văn bản đã thoát', () => {
    const bidi = String.fromCharCode(0x202e);
    const hostile = [
        '<img src=x onerror=alert(1)>', '"><script>alert(1)</script>', '" onmouseover="alert(1)', '<svg onload=alert(1)>', 'javascript:alert(1)', `x${bidi}moc.elpmaxe`,
        `a${String.fromCharCode(0)}b${String.fromCharCode(27)}[31m`, `${'z'.repeat(400)}.example.org`, '&lt;b&gt;', "'><iframe src=//evil.test>",
    ];
    const html = render(wrap(hostile.flatMap((value) => [
        rec(value, value, 'indicator.example.net', 5, value, value),
        rec('ok.example.net', 'A', value, 5, value, value),
    ]), { indicator: 'indicator.example.net', types: Object.fromEntries(hostile.map((v) => [v, 3])), first_seen: hostile[0], last_seen: hostile[1] }));
    assert.deepStrictEqual(activeTags(html), [], html);
    assert.deepStrictEqual(tags(html).filter((tag) => !SAFE_TAGS.includes(tag)), [], `thẻ lạ: ${tags(html)}`);
    for (const s of ['<script', '<img', '<svg', '<iframe', 'javascript:alert(1)">', bidi]) lacks(html, s);
    // Chữ vẫn hiện (đã thoát) để người phân tích thấy chính xác dữ liệu nhận được.
    has(html, '&lt;img src=x onerror=alert(1)&gt;');
    has(html, '&lt;script&gt;alert(1)&lt;/script&gt;');
    // Chỉ ba giá trị đúng dạng tên máy chủ ("ok.example.net" là tên hợp lệ, hai tên 400 ký tự thì bị cắt còn 253 nên vẫn hợp lệ) mới có thể thành liên kết,
    // và mọi liên kết có giá trị an toàn trong thuộc tính.
    for (const [, value] of pivots(html)) assert.ok(/^[A-Za-z0-9.:-]+$/.test(value), `giá trị lạ trong liên kết pivot: ${value}`);
});

test('chỉ báo thù địch (trùng với giá trị trong bảng) cũng chỉ vào trang dưới dạng chữ đã thoát', () => {
    const evil = '<img src=x onerror=alert(1)>';
    const html = render(wrap([rec(evil, 'A', '203.0.113.9', 1, '', ''), rec('www.example.com', 'CNAME', evil, 1, '', '')], { indicator: evil }));
    assert.deepStrictEqual(activeTags(html), [], html);
    assert.deepStrictEqual(tags(html).filter((tag) => !SAFE_TAGS.includes(tag)), [], `thẻ lạ: ${tags(html)}`);
    lacks(html, '<img');
    has(html, '&lt;img src=x onerror=alert(1)&gt;');
    // Chữ thường và chữ hoa của loại bản ghi đều được chấp nhận, hiện chữ hoa và có chú thích.
    const mixed = render(wrap([rec('a.example.org', 'cname', 'b.example.org', 1, '', ''), rec('c.example.org', 'Aaaa', '2001:db8::1', 1, '', '')]));
    const cells = rowsOf(mixed).map(cellsOf);
    has(cells[0][1], '>CNAME<');
    has(cells[0][1], 'title="Tên bí danh: truy vấn trỏ sang tên ở cột Trả lời"');
    has(cells[1][1], '>AAAA<');
    has(cells[1][1], 'title="Địa chỉ IPv6"');
});

test('địa chỉ dữ liệu thô chỉ nhận đúng dạng backend tự dựng', () => {
    const bad = [
        'javascript:alert(1)', 'https://api.mnemonic.no/pdns/v3/example.com?aggregateResult=true&rrClass=in&limit=100', 'http://api.mnemonic.no/pdns/v3/example.com?aggregate=true&rrClass=in&limit=100',
        'https://api.mnemonic.no.evil.test/pdns/v3/example.com?aggregate=true&rrClass=in&limit=100',
        'https://evil.test/https://api.mnemonic.no/pdns/v3/example.com?aggregate=true&rrClass=in&limit=100',
        'https://api.mnemonic.no/pdns/v3/example.com" onmouseover="alert(1)?aggregate=true&rrClass=in&limit=100',
        'https://api.mnemonic.no/pdns/v3/example.com?aggregate=true&rrClass=in&limit=100&x=1', 'https://api.mnemonic.no/pdns/v3/?aggregate=true&rrClass=in&limit=100',
        'https://api.mnemonic.no/pdns/v3/example.com?aggregate=true&limit=100', 5, null, {}, [], '',
    ];
    for (const service_url of bad) {
        const html = render({ ...DOMAIN_ANSWER, service_url });
        lacks(html, 'Xem dữ liệu thô');
        lacks(html, 'api.mnemonic.no/pdns');
        has(html, 'href="https://www.mnemonic.no/"');
    }
    has(render({ ...DOMAIN_ANSWER, service_url: SERVICE('2606:4700:4700::1111') }), 'Xem dữ liệu thô (JSON)');
    has(render({ ...DOMAIN_ANSWER, service_url: SERVICE('xn--bcher-kva.de') }), 'Xem dữ liệu thô (JSON)');
});

test('thẻ không chấm điểm và không kết luận độc hại hay sạch', () => {
    for (const html of [render(IP_ANSWER), render(DOMAIN_ANSWER)]) {
        for (const word of ['độc hại:', 'Độc hại', 'Điểm', 'score', 'verdict', 'an toàn:']) lacks(html, word);
        has(html, 'không có nghĩa là độc hại');
    }
});

test('chấm trạng thái tab nguồn: có bản ghi → "Có kết quả" (0); không có bản ghi, bị bỏ qua hoặc không phải tên miền → "Không tìm thấy" (2)', () => {
    for (const raw of [IP_ANSWER, DOMAIN_ANSWER, { ...DOMAIN_ANSWER, degraded: true }]) assert.strictEqual(statusRank(fakeCard(render(raw))), 0);
    assert.strictEqual(statusRank(fakeCard(render(NONE_DOMAIN))), 2);
    assert.strictEqual(statusRank(fakeCard(render({ ...NONE_DOMAIN, kind: 'ip', indicator: '8.8.4.4' }))), 2);
    assert.strictEqual(statusRank(fakeCard(render({ source: 'Mnemonic Passive DNS', indicator: '10.0.0.1', kind: 'ip', found: false, skipped: true }))), 2);
    assert.strictEqual(statusRank(fakeCard(render({ source: 'Mnemonic Passive DNS', indicator: 'single', kind: 'domain', found: false, reason: 'not_a_domain' }))), 2);
});

test('đấu nối trong app.js: nguồn dự phòng ở tab tên miền và tab IP, nhãn tab, tóm tắt AI, thứ tự tab, danh mục và dựng thẻ', () => {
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
    // 1) danh sách nguồn dự phòng: chỉ tab tên miền và tab IP, đúng một mục mỗi tab
    const entry = { id: 'mnemonic_pdns', label: 'Mnemonic Passive DNS', icon: 'fa-solid fa-clock-rotate-left', key: null };
    for (const tab of ['domain', 'ip']) assert.deepStrictEqual(names.FALLBACK_SOURCES_BY_TAB[tab].filter((s) => s.id === 'mnemonic_pdns'), [entry], tab);
    for (const [tab, list] of Object.entries(names.FALLBACK_SOURCES_BY_TAB)) {
        if (tab !== 'domain' && tab !== 'ip') assert.ok(!list.some((s) => s.id === 'mnemonic_pdns'), `Mnemonic chỉ dành cho tên miền và IP, không thuộc tab ${tab}`);
    }
    // 2) dựng thẻ → tiêu đề phải được getResultSourceName đổi thành đúng nhãn mà các bảng kia dùng
    const card = app.match(/if \(data\.mnemonic_pdns\) \{\s+hasData = true;\s+wrapper\.appendChild\(createIntelCard\('([^']+)', '([^']+)', renderMnemonicPdns\(data\.mnemonic_pdns\)\)\);\s+\}/);
    assert.ok(card, 'không thấy khối dựng thẻ Mnemonic');
    const [, title, cardIcon] = card;
    assert.strictEqual(cardIcon, 'fa-solid fa-clock-rotate-left');
    const label = names.getResultSourceName(title);
    assert.strictEqual(label, 'Mnemonic Passive DNS', 'nhãn tab nguồn trùng nhãn ở bộ chọn nguồn');
    assert.strictEqual(names.resultTabForSource('mnemonic_pdns'), label, 'khối giữ chỗ và thẻ thật về cùng một tab');
    assert.strictEqual(names.formatResultSourceLabel(label), 'Mnemonic Passive DNS', 'nhãn hiển thị giữ nguyên chữ viết tắt DNS');
    // 3) tóm tắt AI từng thẻ lấy đúng khóa dữ liệu
    assert.deepStrictEqual(names.PROVIDER_AI_SOURCE_KEYS[label], ['mnemonic_pdns']);
    // 4) thứ tự tab: đứng ngay sau RDAP, đúng một lần
    assert.strictEqual(names.RESULT_SOURCE_ORDER.filter((x) => x === label).length, 1);
    assert.strictEqual(names.RESULT_SOURCE_ORDER.indexOf(label), names.RESULT_SOURCE_ORDER.indexOf('RDAP') + 1);
    // 5) danh mục nguồn: hạ tầng. SOURCE_CATEGORY là MỘT bảng và mỗi khóa chỉ được có một lần (khóa trùng làm giá trị sau ghi đè giá trị trước một cách âm thầm; ESLint chặn cả loại này).
    assert.strictEqual((app.match(/\n {8}mnemonic_pdns: 'infrastructure',\n/g) || []).length, 1);
    // 6) không nguồn nào khác bị bắt nhầm sang nhãn này, và các tiêu đề lân cận giữ nhãn cũ
    for (const other of ['Passive DNS', 'RDAP · Đăng ký tên miền', 'DNSDumpster', 'Tình báo Silent Push', 'Shodan InternetDB', 'ThreatMiner', 'VirusTotal Information']) {
        assert.notStrictEqual(names.getResultSourceName(other), label, other);
    }
    assert.strictEqual(names.getResultSourceName('Mnemonic Passive DNS'), label);
    assert.strictEqual(names.getResultSourceName('Mnemonic Passive DNS · Lịch sử phân giải'), label);
});
