'use strict';
// Protective DNS trên trang chính THẬT (Chromium + Playwright, backend giả): dữ liệu của nguồn phải thành thẻ nằm đúng tab "Protective DNS" của tab tên miền; chỉ "bị chặn" là
// "Có kết quả", còn không bị chặn, chưa kết luận được, không tồn tại, tên nội bộ và hết hạn mức đều là "Không tìm thấy kết quả" (và không bao giờ nói là an toàn), lỗi thật là
// "Lỗi tra cứu"; liên kết pivot chỉ NẠP chỉ báo vào ô tìm kiếm (nhấn Enter mới tra); chuỗi độc hại của bên thứ ba không được chạy trong trang. Tự bỏ qua khi thiếu Playwright hoặc Chromium.
const test = require('node:test');
const assert = require('node:assert');
const { searchPage: search, sleep } = require('./_page_harness');

const SOURCE = 'Protective DNS';
const HOSTILE = '<img src=x onerror=window.__pwned=1>.evil.test';

const BLOCKED = {
    source: SOURCE, domain: 'malware.testcategory.com', found: true, blocked: true, verdict: 'blocked', resolver: 'Cloudflare Security (1.1.1.2)',
    basis: 'extended_dns_error', resolver_note: 'EDE(16): Censored', status: 'NOERROR', answers: ['0.0.0.0'],
    unfiltered: { resolver: 'Cloudflare', state: 'resolves', addresses: ['104.18.4.35', '104.18.5.35'] }, message: 'm',
};
const NOT_BLOCKED = {
    source: SOURCE, domain: 'example.com', found: false, blocked: false, verdict: 'not_blocked', resolver: 'Cloudflare Security (1.1.1.2)', basis: '', resolver_note: '',
    status: 'NOERROR', answers: ['93.184.216.34'], unfiltered: { resolver: 'Cloudflare', state: 'resolves', addresses: ['93.184.216.34'] }, message: 'm',
};

const tabsOf = (dom) => dom.tabs.map((x) => [x.source, x.status]);
const cardOf = (dom) => { const c = dom.cards.find((x) => x.title === SOURCE); assert.ok(c, `thiếu thẻ Protective DNS: ${JSON.stringify(dom.cards.map((x) => x.title))}`); return c; };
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
    const res = await search(t, { tab: 'domain', sources: ['protective_dns'], ...opts });
    if (!res) return;
    try {
        assert.deepStrictEqual(res.errors, [], 'trang không được nổ lỗi JavaScript');
        assert.deepStrictEqual(res.asked, ['protective_dns'], 'mỗi nguồn được hỏi đúng một lần');
        await check(res.dom, res);
    } finally {
        await res.browser.close();
    }
}

test('bị chặn: thẻ nằm đúng tab, "Có kết quả", có căn cứ và liên kết IP; bấm IP chỉ nạp vào ô tìm kiếm, nhấn Enter mới tra', { timeout: 120000 }, async (t) => {
    await scenario(t, { value: 'malware.testcategory.com', respond: () => ({ protective_dns: BLOCKED }) }, async (dom, res) => {
        assert.deepStrictEqual(dom.placeholders, [], `khối giữ chỗ phải biến mất khi thẻ thật về: ${JSON.stringify(dom.placeholders)}`);
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'findings']], JSON.stringify(dom.tabs));
        assert.ok(dom.tabs[0].label.startsWith(SOURCE), dom.tabs[0].label);
        assert.strictEqual(dom.overall, 'Có kết quả');
        const card = cardOf(dom);
        assert.strictEqual(card.source, SOURCE);
        for (const want of ['malware.testcategory.com', 'Bị chặn', 'từ chối phân giải', 'Extended DNS Error (RFC 8914)', 'EDE(16): Censored', 'Bộ giải không lọc vẫn phân giải tên này',
            '104.18.4.35', '104.18.5.35', 'có thể báo nhầm', 'Tên miền đang tra được gửi tới Cloudflare']) {
            assert.ok(card.text.includes(want), `thiếu "${want}": ${card.text}`);
        }
        assert.ok(!card.text.includes('Không có dữ liệu') && !card.text.includes('Lỗi tra cứu'), card.text);
        assert.strictEqual(dom.pwned, false);
        assert.deepStrictEqual(await linksOf(res.page), [['ip', '104.18.4.35'], ['ip', '104.18.5.35']]);
        const before = await state(res.page);
        assert.strictEqual(before.activeTab, 'domain');
        assert.strictEqual(res.queries.length, 1);
        await res.page.evaluate(() => document.querySelector('#results-container .pivot-link[data-type="ip"]').click());
        await sleep(500);
        const after = await state(res.page);
        assert.strictEqual(after.activeTab, 'ip', 'phải chuyển sang tab IP');
        assert.strictEqual(after.input, '104.18.4.35');
        assert.strictEqual(after.focused, true);
        assert.strictEqual(after.blocks, 1, 'kết quả đang xem không được bị thay');
        assert.strictEqual(res.queries.length, 1, `bấm liên kết không được tự tra: ${JSON.stringify(res.queries)}`);
        await res.page.keyboard.press('Enter');
        const t0 = Date.now();
        while (res.queries.length < 2 && Date.now() - t0 < 10000) await sleep(50);
        assert.ok(res.queries.length >= 2, 'nhấn Enter phải chạy tra cứu');
        assert.strictEqual(res.queries[1].tab, 'ip');
        assert.strictEqual(res.queries[1].indicator, '104.18.4.35');
    });
});

test('bị chặn nhưng không hỏi được bộ giải không lọc: vẫn là "Có kết quả", không có liên kết pivot', { timeout: 120000 }, async (t) => {
    const lone = { ...BLOCKED, unfiltered: { resolver: '', state: 'unavailable', addresses: [] } };
    await scenario(t, { value: 'malware.testcategory.com', respond: () => ({ protective_dns: lone }) }, async (dom, res) => {
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Có kết quả');
        const card = cardOf(dom);
        assert.ok(card.text.includes('Bị chặn') && card.text.includes('Không hỏi được bộ giải không lọc để đối chiếu'), card.text);
        assert.deepStrictEqual(await linksOf(res.page), []);
    });
});

test('không bị chặn, chưa kết luận được, không tồn tại hoặc là tên nội bộ: "Không tìm thấy kết quả", không phải lỗi, và nói rõ không có nghĩa là an toàn', { timeout: 240000 }, async (t) => {
    await scenario(t, { value: 'example.com', respond: () => ({ protective_dns: NOT_BLOCKED }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'no-findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Không tìm thấy kết quả');
        const card = cardOf(dom);
        assert.ok(card.text.includes('phân giải bình thường example.com'), card.text);
        assert.ok(card.text.includes('Điều đó không có nghĩa là an toàn'), card.text);
        for (const bad of ['Bị chặn', 'Lỗi tra cứu', 'Độc hại']) assert.ok(!card.text.includes(bad), `không được nói "${bad}": ${card.text}`);
    });
    await scenario(t, {
        value: 'parked.example.net',
        respond: () => ({ protective_dns: { ...NOT_BLOCKED, domain: 'parked.example.net', verdict: 'inconclusive', answers: ['0.0.0.0'], unfiltered: { resolver: '', state: 'unavailable', addresses: [] } } }),
    }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'no-findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Không tìm thấy kết quả');
        assert.ok(cardOf(dom).text.includes('chưa kết luận được'), cardOf(dom).text);
        assert.ok(!cardOf(dom).text.includes('Bị chặn'), cardOf(dom).text);
    });
    await scenario(t, {
        value: 'gone.example.net',
        respond: () => ({ protective_dns: { ...NOT_BLOCKED, domain: 'gone.example.net', status: 'NXDOMAIN', answers: [], unfiltered: { resolver: 'Cloudflare', state: 'nxdomain', addresses: [] } } }),
    }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'no-findings']], JSON.stringify(dom.tabs));
        assert.ok(cardOf(dom).text.includes('gone.example.net không tồn tại trong DNS (NXDOMAIN)'), cardOf(dom).text);
    });
    await scenario(t, {
        value: 'printer.local',
        respond: () => ({ protective_dns: { source: SOURCE, domain: 'printer.local', found: false, blocked: false, skipped: true, reason: 'internal_name', message: 'skipped' } }),
    }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'no-findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Không tìm thấy kết quả');
        assert.ok(cardOf(dom).text.includes('Metis không gửi chúng tới bộ giải công cộng'), cardOf(dom).text);
    });
});

test('lỗi thật là "Lỗi tra cứu"; hết hạn mức và "không tìm thấy (404)" thì không tính là lỗi', { timeout: 240000 }, async (t) => {
    await scenario(t, { value: 'example.com', respond: () => ({ protective_dns: { error: 'Protective DNS: the malware-blocking resolver did not answer (Cloudflare Security timed out).' } }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'error']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Lỗi tra cứu');
        assert.ok(cardOf(dom).text.includes('Lỗi tra cứu: Protective DNS: the malware-blocking resolver did not answer'), cardOf(dom).text);
    });
    await scenario(t, { value: 'example.com', respond: () => ({ protective_dns: { error: 'Protective DNS: rate limited (429)', rate_limited: true } }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'no-findings']], JSON.stringify(dom.tabs));
        assert.ok(!cardOf(dom).text.includes('Lỗi tra cứu'), cardOf(dom).text);
    });
    // Lỗi cấp mạng (HTTP 500 từ chính Metis) cho cùng trạng thái với lỗi cấp dữ liệu.
    await scenario(t, { value: 'example.com', respond: () => ({}), status: () => 500 }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'error']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Lỗi tra cứu');
    });
});

test('dữ liệu thù địch không làm nổ trang và không chạy mã; chỉ địa chỉ IPv4 đúng dạng thành liên kết', { timeout: 120000 }, async (t) => {
    const evil = {
        ...BLOCKED, domain: HOSTILE, basis: HOSTILE, resolver_note: HOSTILE, resolver: HOSTILE,
        unfiltered: { resolver: HOSTILE, state: 'resolves', addresses: [HOSTILE, '198.51.100.7', '<script>window.__pwned=1</script>', "1.2.3.4\"><svg onload=window.__pwned=1>", '999.1.1.1', null, 5] },
    };
    await scenario(t, { value: 'evil.example.org', respond: () => ({ protective_dns: evil }) }, async (dom, res) => {
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'findings']], JSON.stringify(dom.tabs));
        const card = cardOf(dom);
        assert.ok(card.text.includes(HOSTILE), card.text);
        assert.strictEqual(card.images, 0);
        assert.strictEqual(card.scripts, 0);
        assert.strictEqual(dom.pwned, false, 'giá trị độc hại đã chạy trong trang');
        assert.deepStrictEqual(await linksOf(res.page), [['ip', '198.51.100.7']]);
    });
});
