'use strict';
// DNS & Email Auth trên trang chính THẬT (Chromium + Playwright, backend giả): dữ liệu của nguồn phải thành thẻ nằm đúng tab "DNS & Email Auth" của tab tên miền, trạng thái từng
// tab nguồn và trạng thái tổng phải đúng (có bản ghi, không tồn tại, bị bỏ qua, hết hạn mức, lỗi), phần "không xác định" (truy vấn lỗi) không được nói thành "không có", liên kết
// pivot chỉ NẠP chỉ báo vào ô tìm kiếm (nhấn Enter mới tra), và bản ghi TXT hay tên máy chủ độc hại không được chạy trong trang. Tự bỏ qua khi thiếu Playwright hoặc Chromium.
const test = require('node:test');
const assert = require('node:assert');
const { searchPage: search, sleep } = require('./_page_harness');

const SOURCE = 'DNS & Email Auth';
const HOSTILE = '<img src=x onerror=window.__pwned=1>.evil.test';
const addr = (value, scope = 'public') => ({ value, ttl: 300, scope });
const host = (value) => ({ value, ttl: 300 });
const SOA = { mname: 'elliott.ns.cloudflare.com', rname: 'dns.cloudflare.com', contact: 'dns@cloudflare.com', serial: 2422151317, refresh: 10000, retry: 2400, expire: 604800, minimum: 1800, ttl: 1800 };

const FOUND = {
    source: SOURCE, domain: 'example.com', found: true, nxdomain: false, status: 'NOERROR', registered_domain: 'example.com', resolver: 'Cloudflare', dnssec: true,
    records: {
        A: [addr('93.184.216.34')], AAAA: [addr('2606:4700:10::6814:179a')], CNAME: [], NS: [host('elliott.ns.cloudflare.com'), host('hera.ns.cloudflare.com')],
        MX: [{ priority: 10, host: 'mail.example.com', null: false, ttl: 300 }], CAA: [], SOA,
        TXT: [{ value: 'v=spf1 include:_spf.google.com -all', ttl: 300, service: 'SPF' }],
    },
    truncated: [], incomplete: [],
    email: {
        mail_flow: 'receives', mta_sts: { state: 'absent' },
        spf: { state: 'present', record: 'v=spf1 include:_spf.google.com -all', policy: '-all', redirect: '', includes: ['_spf.google.com'], include_count: 1, lookups: 1, networks: 0, ips: [], issues: [] },
        dmarc: {
            state: 'present', record: 'v=DMARC1; p=reject; rua=mailto:r@example.com', policy: 'reject', subdomain_policy: '', pct: 100, rua: ['mailto:r@example.com'], ruf: [], adkim: '', aspf: '',
            enforcement: 'enforced', issues: [], inherited_from: '',
        },
    },
};

const tabsOf = (dom) => dom.tabs.map((x) => [x.source, x.status]);
const cardOf = (dom) => { const c = dom.cards.find((x) => x.title === SOURCE); assert.ok(c, `thiếu thẻ DNS & Email Auth: ${JSON.stringify(dom.cards.map((x) => x.title))}`); return c; };
// Trạng thái ô tìm kiếm và tab đang chọn.
const state = (page) => page.evaluate(() => ({
    activeTab: (document.querySelector('.ioc-tab.active') || {}).dataset?.iocTab || null,
    input: document.getElementById('ioc-input').value,
    focused: document.activeElement === document.getElementById('ioc-input'),
    blocks: document.querySelectorAll('#results-container .result-block').length,
    pwned: window.__pwned === 1,
}));
const linksOf = (page) => page.evaluate(() => Array.from(document.querySelectorAll('#results-container .pivot-link')).map((a) => [a.dataset.type, a.dataset.indicator]));

// Chạy một kịch bản; tự đóng trình duyệt.
async function scenario(t, opts, check) {
    const res = await search(t, { tab: 'domain', sources: ['dns_email'], ...opts });
    if (!res) return;
    try {
        assert.deepStrictEqual(res.errors, [], 'trang không được nổ lỗi JavaScript');
        assert.deepStrictEqual(res.asked, ['dns_email'], 'mỗi nguồn được hỏi đúng một lần');
        await check(res.dom, res);
    } finally {
        await res.browser.close();
    }
}

test('tab tên miền: thẻ nằm đúng tab, có SPF, DMARC, MTA-STS và bảng bản ghi; bấm IP chỉ nạp vào ô tìm kiếm, nhấn Enter mới tra', { timeout: 120000 }, async (t) => {
    await scenario(t, { value: 'example.com', respond: () => ({ dns_email: FOUND }) }, async (dom, res) => {
        assert.deepStrictEqual(dom.placeholders, [], `khối giữ chỗ phải biến mất khi thẻ thật về: ${JSON.stringify(dom.placeholders)}`);
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'findings']], JSON.stringify(dom.tabs));
        assert.ok(dom.tabs[0].label.startsWith(SOURCE), dom.tabs[0].label);
        assert.strictEqual(dom.overall, 'Có kết quả');
        const card = cardOf(dom);
        assert.strictEqual(card.source, SOURCE);
        assert.strictEqual(card.rows, 7, 'A, AAAA, hai NS, MX, SOA và TXT');
        assert.deepStrictEqual(card.headers, ['Loại', 'Giá trị', 'TTL']);
        for (const want of ['DNSSEC đã xác thực', 'Nhận thư (có MX)', 'Cloudflare', '-all · Từ chối', 'p=reject · Từ chối', 'Báo cáo tổng hợp (rua): mailto:r@example.com',
            'Không có bản ghi _mta-sts', 'DKIM không kiểm tra được', 'elliott.ns.cloudflare.com', 'mail.example.com', '_spf.google.com', '1/10 lần tra DNS',
            'chỉ là ngữ cảnh', 'DNS-over-HTTPS của Cloudflare']) {
            assert.ok(card.text.includes(want), `thiếu "${want}": ${card.text}`);
        }
        assert.ok(!card.text.includes('Chưa có SPF') && !card.text.includes('Chưa có DMARC') && !card.text.includes('Không xác định'), card.text);
        assert.strictEqual(dom.pwned, false);
        // Chỉ IP và tên máy chủ thật có liên kết; chính tên đang tra thì không.
        assert.deepStrictEqual(await linksOf(res.page), [
            ['ip', '93.184.216.34'], ['ip', '2606:4700:10::6814:179a'], ['domain', 'elliott.ns.cloudflare.com'], ['domain', 'hera.ns.cloudflare.com'], ['domain', 'mail.example.com'],
            ['domain', 'elliott.ns.cloudflare.com'],
        ]);
        const before = await state(res.page);
        assert.strictEqual(before.activeTab, 'domain');
        assert.strictEqual(res.queries.length, 1);
        await res.page.evaluate(() => document.querySelector('#results-container .pivot-link[data-type="ip"]').click());
        await sleep(500);
        const after = await state(res.page);
        assert.strictEqual(after.activeTab, 'ip', 'phải chuyển sang tab IP');
        assert.strictEqual(after.input, '93.184.216.34');
        assert.strictEqual(after.focused, true);
        assert.strictEqual(after.blocks, 1, 'kết quả đang xem không được bị thay');
        assert.strictEqual(res.queries.length, 1, `bấm liên kết không được tự tra: ${JSON.stringify(res.queries)}`);
        await res.page.keyboard.press('Enter');
        const t0 = Date.now();
        while (res.queries.length < 2 && Date.now() - t0 < 10000) await sleep(50);
        assert.ok(res.queries.length >= 2, 'nhấn Enter phải chạy tra cứu');
        assert.strictEqual(res.queries[1].tab, 'ip');
        assert.strictEqual(res.queries[1].indicator, '93.184.216.34');
    });
});

test('bấm tên máy chủ: ở lại tab tên miền, nạp tên vào ô tìm kiếm, không tự tra', { timeout: 120000 }, async (t) => {
    await scenario(t, { value: 'example.com', respond: () => ({ dns_email: FOUND }) }, async (dom, res) => {
        assert.strictEqual(res.queries.length, 1);
        await res.page.evaluate(() => document.querySelector('#results-container .pivot-link[data-type="domain"][data-indicator="hera.ns.cloudflare.com"]').click());
        await sleep(500);
        const after = await state(res.page);
        assert.strictEqual(after.activeTab, 'domain');
        assert.strictEqual(after.input, 'hera.ns.cloudflare.com');
        assert.strictEqual(after.blocks, 1);
        assert.strictEqual(res.queries.length, 1, 'bấm liên kết không được tự tra');
    });
});

test('tên không tồn tại, chưa có bản ghi hoặc là tên nội bộ: "Không tìm thấy kết quả", không phải lỗi, và nói rõ không có nghĩa là an toàn', { timeout: 180000 }, async (t) => {
    await scenario(t, {
        value: 'ghost.example.net', respond: () => ({ dns_email: { source: SOURCE, domain: 'ghost.example.net', found: false, nxdomain: true, status: 'NXDOMAIN', resolver: 'Cloudflare', message: 'x' } }),
    }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'no-findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Không tìm thấy kết quả');
        const card = cardOf(dom);
        assert.ok(card.text.includes('ghost.example.net không tồn tại trong DNS (NXDOMAIN)'), card.text);
        assert.ok(card.text.includes('Điều đó không có nghĩa là an toàn'), card.text);
        assert.ok(!card.text.includes('Lỗi tra cứu'), card.text);
        assert.strictEqual(card.rows, 0);
    });
    await scenario(t, {
        value: 'empty.example.net', respond: () => ({ dns_email: { source: SOURCE, domain: 'empty.example.net', found: false, nxdomain: false, status: 'NOERROR', reason: 'no_records', message: 'x' } }),
    }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'no-findings']], JSON.stringify(dom.tabs));
        assert.ok(cardOf(dom).text.includes('tồn tại trong DNS nhưng không có bản ghi địa chỉ'), cardOf(dom).text);
    });
    await scenario(t, {
        value: 'printer.local', respond: () => ({ dns_email: { source: SOURCE, domain: 'printer.local', found: false, skipped: true, reason: 'internal_name', message: 'skipped' } }),
    }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'no-findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Không tìm thấy kết quả');
        assert.ok(cardOf(dom).text.includes('Metis không gửi chúng tới bộ phân giải công cộng'), cardOf(dom).text);
        assert.ok(cardOf(dom).text.includes('Giá trị này không được gửi đi.'), cardOf(dom).text);
    });
});

test('lỗi thật là "Lỗi tra cứu"; hết hạn mức và "không tìm thấy (404)" thì không tính là lỗi', { timeout: 180000 }, async (t) => {
    await scenario(t, { value: 'example.com', respond: () => ({ dns_email: { error: 'DNS & Email Auth: DNS lookup failed (Cloudflare timed out)' } }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'error']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Lỗi tra cứu');
        assert.ok(cardOf(dom).text.includes('Lỗi tra cứu: DNS & Email Auth: DNS lookup failed (Cloudflare timed out)'), cardOf(dom).text);
        assert.strictEqual(cardOf(dom).rows, 0);
    });
    await scenario(t, { value: 'example.com', respond: () => ({ dns_email: { error: 'DNS & Email Auth: rate limited (429)', rate_limited: true } }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'no-findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Không tìm thấy kết quả');
        assert.ok(cardOf(dom).text.includes('Giới hạn quota: DNS & Email Auth: rate limited (429)'), cardOf(dom).text);
        assert.ok(!cardOf(dom).text.includes('Lỗi tra cứu'), cardOf(dom).text);
    });
    await scenario(t, { value: 'example.com', respond: () => ({ dns_email: { error: 'DNS & Email Auth: not found (404)' } }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'no-findings']], JSON.stringify(dom.tabs));
        assert.ok(!cardOf(dom).text.includes('Lỗi tra cứu'), cardOf(dom).text);
    });
    // Lỗi cấp mạng (HTTP 500 từ chính Metis) cho cùng trạng thái với lỗi cấp dữ liệu.
    await scenario(t, { value: 'example.com', respond: () => ({}), status: () => 500 }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'error']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Lỗi tra cứu');
    });
});

test('truy vấn lỗi một phần: phần tương ứng ghi "Không xác định" chứ không phải "Chưa có", tab vẫn là "Có kết quả"', { timeout: 120000 }, async (t) => {
    const partial = {
        ...FOUND, domain: 'partial.example.net', registered_domain: 'example.net', incomplete: ['DMARC', 'MTA-STS', 'MX', 'TXT'],
        records: { ...FOUND.records, MX: [], TXT: [] },
        email: { mail_flow: 'unknown', spf: { state: 'unknown' }, dmarc: { state: 'unknown', enforcement: 'unknown' }, mta_sts: { state: 'unknown' } },
    };
    await scenario(t, { value: 'partial.example.net', respond: () => ({ dns_email: partial }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Có kết quả');
        const card = cardOf(dom);
        assert.ok(card.text.includes('Một số truy vấn DNS không trả lời được (DMARC, MTA-STS, MX, TXT)'), card.text);
        assert.strictEqual((card.text.match(/Không xác định/g) || []).length, 3, card.text);
        assert.ok(card.text.includes('MX không xác định'), card.text);
        for (const bad of ['Chưa có SPF', 'Chưa có DMARC', 'Không có bản ghi _mta-sts', 'Không có MX']) assert.ok(!card.text.includes(bad), `không được nói "${bad}": ${card.text}`);
        assert.ok(card.text.includes('Tên miền đăng ký: example.net'), card.text);
    });
});

test('tên miền không có SPF, DMARC: nói đó là chuyện thường, không kết luận độc hại; địa chỉ nội bộ có cảnh báo riêng', { timeout: 120000 }, async (t) => {
    const bare = {
        ...FOUND, domain: 'sinkhole.example.net', registered_domain: 'example.net', dnssec: false,
        records: { ...FOUND.records, A: [addr('127.0.0.1', 'loopback'), addr('10.1.2.3', 'private')], AAAA: [], MX: [], NS: [host('ns1.example.org')], SOA: null, TXT: [] },
        email: { mail_flow: 'no_mx', spf: { state: 'absent' }, dmarc: { state: 'absent', enforcement: 'none', also_checked: 'example.net' }, mta_sts: { state: 'absent' } },
    };
    await scenario(t, { value: 'sinkhole.example.net', respond: () => ({ dns_email: bare }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'findings']], JSON.stringify(dom.tabs));
        const card = cardOf(dom);
        for (const want of ['Chưa có SPF', 'Chưa có DMARC', 'ở tên này và ở tên miền tổ chức example.net', 'Phổ biến ở tên miền không gửi thư', 'DNSSEC chưa ký', 'Không có MX',
            'Có địa chỉ không định tuyến được trên Internet công cộng', 'loopback', 'nội bộ', 'DNS rebinding']) {
            assert.ok(card.text.includes(want), `thiếu "${want}": ${card.text}`);
        }
        for (const bad of ['Độc hại', 'độc hại:', 'Điểm', 'verdict']) assert.ok(!card.text.includes(bad), `không được kết luận "${bad}": ${card.text}`);
    });
});

test('dữ liệu DNS hỏng hoặc thù địch không làm nổ trang và không chạy mã', { timeout: 120000 }, async (t) => {
    const evil = {
        ...FOUND, domain: 'evil.example.org', registered_domain: 'example.org', resolver: HOSTILE, incomplete: [HOSTILE], truncated: [HOSTILE],
        records: {
            A: [addr(HOSTILE), { value: '198.51.100.7', ttl: HOSTILE, scope: HOSTILE }, null, 'x', 5, []], AAAA: [], CNAME: [host(HOSTILE)], NS: [host(HOSTILE), host('ns.example.org')],
            MX: [{ priority: HOSTILE, host: HOSTILE, null: false, ttl: HOSTILE }], CAA: [{ flag: HOSTILE, tag: 'issue', value: HOSTILE, ttl: 1 }],
            SOA: { ...SOA, mname: HOSTILE, contact: HOSTILE },
            TXT: [{ value: '<script>window.__pwned=1</script>', ttl: 1, service: HOSTILE }, { value: "'\"><svg onload=window.__pwned=1>", ttl: 1, service: '' }],
        },
        email: {
            mail_flow: HOSTILE, mta_sts: { state: 'present', id: HOSTILE },
            spf: { state: 'present', record: HOSTILE, policy: HOSTILE, redirect: HOSTILE, includes: [HOSTILE], include_count: 1, lookups: 1, networks: 1, ips: [HOSTILE], issues: [HOSTILE, 'plus_all'] },
            dmarc: {
                state: 'present', record: HOSTILE, policy: HOSTILE, subdomain_policy: HOSTILE, pct: 50, rua: [HOSTILE], ruf: [HOSTILE], adkim: HOSTILE, aspf: HOSTILE, enforcement: 'x', issues: [HOSTILE],
                inherited_from: HOSTILE,
            },
        },
    };
    await scenario(t, { value: 'evil.example.org', respond: () => ({ dns_email: evil }) }, async (dom, res) => {
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'findings']], JSON.stringify(dom.tabs));
        const card = cardOf(dom);
        assert.ok(card.text.includes(HOSTILE), card.text);
        assert.ok(card.text.includes('<script>window.__pwned=1</script>'), card.text);
        assert.strictEqual(card.images, 0);
        assert.strictEqual(card.scripts, 0);
        assert.strictEqual(dom.pwned, false, 'giá trị độc hại đã chạy trong trang');
        // Không giá trị độc hại nào thành liên kết pivot: chỉ ns.example.org và 198.51.100.7 hợp lệ.
        assert.deepStrictEqual(await linksOf(res.page), [['ip', '198.51.100.7'], ['domain', 'ns.example.org']]);
    });
});
