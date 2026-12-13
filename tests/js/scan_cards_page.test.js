'use strict';
// Trang chính THẬT trên Chromium (Playwright) với backend giả: dữ liệu của Netlas, ZoomEye (tab tên miền) và ThreatActorUsernames (tab từ khóa) phải thành thẻ
// nằm đúng tab của nguồn. Trước đây backend có truy vấn ba nguồn này nhưng app.js không có bộ dựng thẻ, nên dù nguồn trả kết quả thì khối giữ chỗ vẫn thành
// "<nguồn> - Không có dữ liệu" và dữ liệu bị bỏ rơi. Tự bỏ qua khi thiếu Playwright hoặc Chromium.
const test = require('node:test');
const assert = require('node:assert');
const { searchPage: search } = require('./_page_harness');

const NETLAS = {
    raw: {},
    normalized: {
        source: 'Netlas', kind: 'response_search', query: '(host:example.com OR domain:example.com OR certificate.names:example.com)', total: 120, start: 0, size: 20, has_more: true,
        records: [
            { ip: '93.184.216.34', host: 'example.com', port: 443, protocol: 'https', http_title: 'Example Domain', http_server: 'ECS', certificate_subject: 'CN=www.example.org', asn: 15133, asn_name: 'EDGECAST', country: 'US', last_seen: '2026-05-01T10:20:30Z' },
            { ip: '93.184.216.34', host: 'example.com', port: 80, protocol: 'http', http_title: '<img src=x onerror=window.__pwned=1>', last_seen: '2026-04-30T01:02:03Z' },
        ],
    },
};
const ZOOMEYE = {
    provider: 'zoomeye', query: 'site="example.com"', total: 1, page: 1, pagesize: 20, raw: {},
    records: [{ ip: '203.0.113.7', port: 443, domain: 'portal.example.net', service: 'https', title: ['Cổng đăng nhập'], country: 'United States', city: 'Ashburn', asn: 14618, 'ssl.jarm': '27d27d27d00027d1dc27d27d27d27d6b36ec1bdb23a47c1c4e9fa6a9e0b8f0', update_time: '2026-05-02T10:00:00' }],
};
const TAU = {
    source: 'ThreatActorUsernames', query: 'lockbit', found: true, count: 11,
    results: [{ username: 'LockBit', forum: 'Xss' }, { username: 'LOCKBIT', forum: 'Bf St Forum' }, { username: 'lockbit', forum: 'Darkforums' }, { username: '<script>window.__pwned=1</script>', forum: 'Altenens' }],
};

test('tab tên miền: Netlas và ZoomEye có dữ liệu thành thẻ thật nằm đúng tab (không còn "Không có dữ liệu"), giá trị độc hại không chạy', { timeout: 120000 }, async (t) => {
    const res = await search(t, {
        tab: 'domain', sources: ['netlas', 'zoomeye'], value: 'example.com',
        respond: (id) => (id === 'netlas' ? { netlas: NETLAS } : { zoomeye: ZOOMEYE }),
    });
    if (!res) return;
    const { dom, errors, asked, browser } = res;
    try {
        assert.deepStrictEqual([...asked].sort(), ['netlas', 'zoomeye']);
        assert.deepStrictEqual(errors, []);
        assert.deepStrictEqual(dom.placeholders, [], `khối giữ chỗ phải biến mất khi thẻ thật về: ${JSON.stringify(dom.placeholders)}`);
        assert.deepStrictEqual(dom.tabs.map((x) => [x.source, x.status]).sort(), [['Netlas', 'findings'], ['ZoomEye', 'findings']], JSON.stringify(dom.tabs));
        const card = (title) => { const c = dom.cards.find((x) => x.title === title); assert.ok(c, `thiếu thẻ ${title}: ${JSON.stringify(dom.cards.map((x) => x.title))}`); return c; };
        const netlas = card('Netlas');
        assert.strictEqual(netlas.source, 'Netlas');
        assert.strictEqual(netlas.rows, 2);
        assert.deepStrictEqual(netlas.headers, ['Địa chỉ', 'Host / URI', 'Dịch vụ', 'Mạng', 'Thấy lần cuối']);
        for (const want of ['2 bản ghi đầu tiên trên tổng 120', '93.184.216.34:443', 'Example Domain', 'AS15133 · EDGECAST', '2026-05-01', 'không có nghĩa là độc hại']) {
            assert.ok(netlas.text.includes(want), `Netlas thiếu "${want}": ${netlas.text}`);
        }
        // Tiêu đề trang chứa thẻ <img onerror>: phải hiện thành chữ, không thành phần tử và không chạy.
        assert.ok(netlas.text.includes('<img src=x onerror=window.__pwned=1>'), netlas.text);
        assert.strictEqual(netlas.images, 0);
        assert.strictEqual(dom.pwned, false, 'giá trị độc hại đã chạy trong trang');
        const zoom = card('ZoomEye');
        assert.strictEqual(zoom.source, 'ZoomEye');
        assert.strictEqual(zoom.rows, 1);
        assert.deepStrictEqual(zoom.headers, ['Địa chỉ', 'Tên miền / Tiêu đề', 'Vị trí · ASN', 'JARM', 'Cập nhật']);
        for (const want of ['203.0.113.7:443', 'portal.example.net', 'Cổng đăng nhập', 'Ashburn, United States', 'AS14618', '27d27d27d00027d1…', '2026-05-02']) {
            assert.ok(zoom.text.includes(want), `ZoomEye thiếu "${want}": ${zoom.text}`);
        }
    } finally {
        await browser.close();
    }
});

test('tab tên miền: nguồn trả lỗi cấp dữ liệu hoặc không có bản ghi vẫn ra thẻ có lời giải thích, không nổ và không nói đã sạch', { timeout: 120000 }, async (t) => {
    const res = await search(t, {
        tab: 'domain', sources: ['netlas', 'zoomeye'], value: 'example.com',
        respond: (id) => (id === 'netlas'
            ? { netlas: { error: 'Netlas request failed: Invalid token', status: 401 } }
            : { zoomeye: { provider: 'zoomeye', query: 'site="example.com"', total: 0, records: [], hits: [], raw: {} } }),
    });
    if (!res) return;
    const { dom, errors, browser } = res;
    try {
        assert.deepStrictEqual(errors, []);
        const netlas = dom.cards.find((x) => x.title === 'Netlas');
        assert.ok(netlas, JSON.stringify(dom.cards.map((x) => x.title)));
        for (const want of ['Lỗi tra cứu: Netlas request failed: Invalid token', 'Netlas từ chối khóa API (HTTP 401)']) assert.ok(netlas.text.includes(want), netlas.text);
        assert.strictEqual(netlas.rows, 0);
        const zoom = dom.cards.find((x) => x.title === 'ZoomEye');
        assert.ok(zoom, JSON.stringify(dom.cards.map((x) => x.title)));
        assert.ok(zoom.text.includes('ZoomEye không có bản ghi nào cho truy vấn này'), zoom.text);
        for (const word of ['an toàn', 'Không có mối đe dọa']) assert.ok(!zoom.text.includes(word), zoom.text);
        assert.strictEqual(zoom.rows, 0);
    } finally {
        await browser.close();
    }
});

test('tab từ khóa: ThreatActorUsernames có dữ liệu thành thẻ thật; không có bản ghi là "không có dữ liệu" chứ không phải lỗi', { timeout: 120000 }, async (t) => {
    const found = await search(t, {
        tab: 'keyword', sources: ['threatactorusernames'], value: 'lockbit',
        respond: () => ({ threatactorusernames: TAU }),
    });
    if (!found) return;
    try {
        const { dom, errors, asked } = found;
        assert.deepStrictEqual(asked, ['threatactorusernames']);
        assert.deepStrictEqual(errors, []);
        assert.deepStrictEqual(dom.placeholders, []);
        assert.deepStrictEqual(dom.tabs.map((x) => [x.source, x.status]), [['ThreatActorUsernames', 'findings']], JSON.stringify(dom.tabs));
        const card = dom.cards.find((x) => x.title === 'ThreatActorUsernames');
        assert.ok(card, JSON.stringify(dom.cards.map((x) => x.title)));
        assert.strictEqual(card.source, 'ThreatActorUsernames');
        assert.strictEqual(card.rows, 4);
        assert.deepStrictEqual(card.headers, ['Diễn đàn', 'Tên người dùng']);
        for (const want of ['4 tên người dùng trên tổng 11', '4 diễn đàn', 'từ khóa: lockbit', 'Altenens', 'Bf St Forum', 'Darkforums', 'Xss', 'không chứng minh']) {
            assert.ok(card.text.includes(want), `thiếu "${want}": ${card.text}`);
        }
        // Tên người dùng có thẻ <script>: hiện thành chữ, không thành phần tử và không chạy.
        assert.ok(card.text.includes('<script>window.__pwned=1</script>'), card.text);
        assert.strictEqual(card.scripts, 0);
        assert.strictEqual(card.images, 0);
        assert.strictEqual(dom.pwned, false);
    } finally {
        await found.browser.close();
    }

    const none = await search(t, {
        tab: 'keyword', sources: ['threatactorusernames'], value: 'zzqxjv',
        respond: () => ({ threatactorusernames: { source: 'ThreatActorUsernames', query: 'zzqxjv', found: false, results: [], count: 0 } }),
    });
    if (!none) return;
    try {
        assert.deepStrictEqual(none.errors, []);
        assert.deepStrictEqual(none.dom.tabs.map((x) => [x.source, x.status]), [['ThreatActorUsernames', 'no-findings']], JSON.stringify(none.dom.tabs));
        const card = none.dom.cards.find((x) => x.title === 'ThreatActorUsernames');
        assert.ok(card, JSON.stringify(none.dom.cards.map((x) => x.title)));
        assert.ok(card.text.includes('không có tên người dùng nào khớp'), card.text);
        assert.ok(!card.text.includes('Lỗi tra cứu'), card.text);
        assert.strictEqual(card.rows, 0);
    } finally {
        await none.browser.close();
    }
});
