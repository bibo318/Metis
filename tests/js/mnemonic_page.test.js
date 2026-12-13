'use strict';
// Mnemonic Passive DNS trên trang chính THẬT (Chromium + Playwright, backend giả): dữ liệu của nguồn phải thành thẻ nằm đúng tab "Mnemonic Passive DNS" ở cả tab tên miền
// lẫn tab IP, trạng thái từng tab nguồn và trạng thái tổng phải đúng (có bản ghi, không có bản ghi, hết hạn mức, lỗi), liên kết pivot trong bảng chỉ NẠP chỉ báo vào ô tìm
// kiếm (nhấn Enter mới tra), và tên máy chủ hay câu trả lời DNS độc hại không được chạy trong trang. Tự bỏ qua khi thiếu Playwright hoặc Chromium.
const test = require('node:test');
const assert = require('node:assert');
const { searchPage: search, sleep } = require('./_page_harness');

const SERVICE = (value) => `https://api.mnemonic.no/pdns/v3/${value}?aggregate=true&rrClass=in&limit=100`;
const rec = (query, type, answer, count, first, last) => ({ query, type, answer, count, first_seen: first, last_seen: last });
const HOSTILE = '<img src=x onerror=window.__pwned=1>.evil.test';

const IP_ANSWER = {
    source: 'Mnemonic Passive DNS', indicator: '93.184.216.34', kind: 'ip', found: true, total: 1000, total_capped: true, truncated: true, types: { A: 4 },
    first_seen: '2020-05-21T19:37:49Z', last_seen: '2024-10-27T15:56:51Z', service_url: SERVICE('93.184.216.34'),
    records: [
        rec('platelet.rxrx.io', 'A', '93.184.216.34', 37, '2020-11-18T15:26:11Z', '2024-10-27T15:56:51Z'),
        rec('image-explorer-api.rxrx.io', 'A', '93.184.216.34', 16, '2023-03-07T19:13:31Z', '2024-10-27T09:26:44Z'),
        rec('catalyst-auth.rxrx.io', 'A', '93.184.216.34', 41, '2020-05-21T19:37:49Z', '2024-10-26T17:19:40Z'),
        // Tên do hạ tầng bị điều tra tự khai: phải hiện thành chữ, không thành phần tử và không chạy.
        rec(HOSTILE, 'A', '93.184.216.34', 1, '2024-01-01T00:00:00Z', '2024-01-02T00:00:00Z'),
    ],
};
const DOMAIN_ANSWER = {
    source: 'Mnemonic Passive DNS', indicator: 'example.com', kind: 'domain', found: true, total: 5, total_capped: false, truncated: false,
    types: { A: 1, AAAA: 1, CNAME: 1, PTR: 1, '?': 1 }, first_seen: '2024-04-04T00:06:07Z', last_seen: '2024-10-27T15:56:51Z', service_url: SERVICE('example.com'),
    records: [
        rec('example.com', 'AAAA', '2606:4700:10::6814:179a', 1259, '2024-04-10T10:11:07Z', '2024-10-27T15:56:51Z'),
        rec('example.com', 'A', '104.20.23.154', 22488, '2024-04-10T08:57:58Z', '2024-10-27T09:26:44Z'),
        rec('bing.trafficmanager.net', 'CNAME', 'example.com', 550, '2024-06-25T15:29:18Z', '2024-06-26T13:34:25Z'),
        rec('185.166.84.146', 'PTR', 'example.com', 50, '2023-12-28T23:13:23Z', '2024-04-04T00:06:07Z'),
        rec('62ad.com', '?', 'example.com', 4, '', ''),
    ],
};
const NONE = (indicator, kind) => ({ source: 'Mnemonic Passive DNS', indicator, kind, found: false, total: 0, records: [], message: 'No records.' });

const tabsOf = (dom) => dom.tabs.map((x) => [x.source, x.status]);
const cardOf = (dom) => { const c = dom.cards.find((x) => x.title === 'Mnemonic Passive DNS'); assert.ok(c, `thiếu thẻ Mnemonic: ${JSON.stringify(dom.cards.map((x) => x.title))}`); return c; };
// Trạng thái ô tìm kiếm và tab đang chọn.
const state = (page) => page.evaluate(() => ({
    activeTab: (document.querySelector('.ioc-tab.active') || {}).dataset?.iocTab || null,
    input: document.getElementById('ioc-input').value,
    focused: document.activeElement === document.getElementById('ioc-input'),
    blocks: document.querySelectorAll('#results-container .result-block').length,
    pwned: window.__pwned === 1,
}));

// Chạy một kịch bản; tự đóng trình duyệt.
async function scenario(t, opts, check) {
    const res = await search(t, { sources: ['mnemonic_pdns'], ...opts });
    if (!res) return;
    try {
        assert.deepStrictEqual(res.errors, [], 'trang không được nổ lỗi JavaScript');
        assert.deepStrictEqual(res.asked, ['mnemonic_pdns'], 'mỗi nguồn được hỏi đúng một lần');
        await check(res.dom, res);
    } finally {
        await res.browser.close();
    }
}

test('tab IP: các tên từng phân giải về IP thành thẻ nằm đúng tab; tên độc hại hiện thành chữ; bấm tên chỉ nạp vào ô tìm kiếm, nhấn Enter mới tra', { timeout: 120000 }, async (t) => {
    await scenario(t, { tab: 'ip', value: '93.184.216.34', respond: () => ({ mnemonic_pdns: IP_ANSWER }) }, async (dom, res) => {
        assert.deepStrictEqual(dom.placeholders, [], `khối giữ chỗ phải biến mất khi thẻ thật về: ${JSON.stringify(dom.placeholders)}`);
        assert.deepStrictEqual(tabsOf(dom), [['Mnemonic Passive DNS', 'findings']], JSON.stringify(dom.tabs));
        assert.ok(dom.tabs[0].label.startsWith('Mnemonic Passive DNS'), dom.tabs[0].label);
        assert.strictEqual(dom.overall, 'Có kết quả');
        const card = cardOf(dom);
        assert.strictEqual(card.source, 'Mnemonic Passive DNS');
        assert.strictEqual(card.rows, 4);
        assert.deepStrictEqual(card.headers, ['Truy vấn', 'Loại', 'Trả lời', 'Số lần', 'Thấy đầu', 'Thấy cuối']);
        for (const want of ['4 trên 1000+ bản ghi', '2020-05-21 → 2024-10-27', 'platelet.rxrx.io', 'catalyst-auth.rxrx.io', '2024-10-27', 'con số tổng dừng ở 1000',
            'IP dùng chung', 'không có nghĩa là độc hại', 'Xem dữ liệu thô (JSON)']) {
            assert.ok(card.text.includes(want), `thiếu "${want}": ${card.text}`);
        }
        // Tên độc hại: hiện thành chữ (không thành ảnh hay mã chạy) và không phải liên kết pivot.
        assert.ok(card.text.includes(HOSTILE), card.text);
        assert.strictEqual(card.images, 0);
        assert.strictEqual(card.scripts, 0);
        assert.strictEqual(dom.pwned, false, 'giá trị độc hại đã chạy trong trang');
        const links = await res.page.evaluate(() => Array.from(document.querySelectorAll('#results-container .pivot-link')).map((a) => [a.dataset.type, a.dataset.indicator]));
        assert.deepStrictEqual(links, [['domain', 'platelet.rxrx.io'], ['domain', 'image-explorer-api.rxrx.io'], ['domain', 'catalyst-auth.rxrx.io']]);
        // IP đang tra in đậm, không phải liên kết.
        const selfLinks = await res.page.evaluate(() => document.querySelectorAll('#results-container .pivot-link[data-indicator="93.184.216.34"]').length);
        assert.strictEqual(selfLinks, 0);

        const before = await state(res.page);
        assert.strictEqual(before.activeTab, 'ip');
        assert.strictEqual(res.queries.length, 1);
        await res.page.evaluate(() => document.querySelector('#results-container .pivot-link[data-type="domain"]').click());
        await sleep(500);
        const after = await state(res.page);
        assert.strictEqual(after.activeTab, 'domain', 'phải chuyển sang tab tên miền');
        assert.strictEqual(after.input, 'platelet.rxrx.io');
        assert.strictEqual(after.focused, true);
        assert.strictEqual(after.blocks, 1, 'kết quả đang xem không được bị thay');
        assert.strictEqual(res.queries.length, 1, `bấm liên kết không được tự tra: ${JSON.stringify(res.queries)}`);
        await res.page.keyboard.press('Enter');
        const t0 = Date.now();
        while (res.queries.length < 2 && Date.now() - t0 < 10000) await sleep(50);
        assert.ok(res.queries.length >= 2, 'nhấn Enter phải chạy tra cứu');
        assert.strictEqual(res.queries[1].tab, 'domain');
        assert.strictEqual(res.queries[1].indicator, 'platelet.rxrx.io');
    });
});

test('tab tên miền: tên phân giải về IP nào và tên nào trỏ về nó; bấm IP nạp sang tab IP; tên đang tra không phải liên kết', { timeout: 120000 }, async (t) => {
    await scenario(t, { tab: 'domain', value: 'example.com', respond: () => ({ mnemonic_pdns: DOMAIN_ANSWER }) }, async (dom, res) => {
        assert.deepStrictEqual(dom.placeholders, []);
        assert.deepStrictEqual(tabsOf(dom), [['Mnemonic Passive DNS', 'findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Có kết quả');
        const card = cardOf(dom);
        assert.strictEqual(card.rows, 5);
        for (const want of ['5 bản ghi', 'AAAA', 'CNAME', 'PTR', '2606:4700:10::6814:179a', '104.20.23.154', 'bing.trafficmanager.net', '185.166.84.146', '22488',
            'Dòng có tên đang tra ở cột Truy vấn']) {
            assert.ok(card.text.includes(want), `thiếu "${want}": ${card.text}`);
        }
        assert.ok(!card.text.includes('Mnemonic báo'), 'đã lấy đủ nên không có ghi chú mẫu');
        const links = await res.page.evaluate(() => Array.from(document.querySelectorAll('#results-container .pivot-link')).map((a) => [a.dataset.type, a.dataset.indicator]));
        assert.deepStrictEqual(links, [['ip', '2606:4700:10::6814:179a'], ['ip', '104.20.23.154'], ['domain', 'bing.trafficmanager.net'], ['ip', '185.166.84.146'], ['domain', '62ad.com']]);
        await res.page.evaluate(() => document.querySelector('#results-container .pivot-link[data-type="ip"]').click());
        await sleep(500);
        const after = await state(res.page);
        assert.strictEqual(after.activeTab, 'ip');
        assert.strictEqual(after.input, '2606:4700:10::6814:179a');
        assert.strictEqual(after.blocks, 1);
        assert.strictEqual(res.queries.length, 1, 'bấm liên kết không được tự tra');
    });
});

test('chưa có bản ghi: "Không tìm thấy kết quả" kèm lời nhắc không có nghĩa là mới hay an toàn, không phải lỗi', { timeout: 120000 }, async (t) => {
    await scenario(t, { tab: 'domain', value: 'new-domain.example.net', respond: () => ({ mnemonic_pdns: NONE('new-domain.example.net', 'domain') }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['Mnemonic Passive DNS', 'no-findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Không tìm thấy kết quả');
        const card = cardOf(dom);
        assert.ok(card.text.includes('chưa có bản ghi DNS lịch sử nào cho tên miền này'), card.text);
        assert.ok(card.text.includes('không có nghĩa là mới xuất hiện hay an toàn'), card.text);
        assert.ok(!card.text.includes('Lỗi tra cứu'), card.text);
        assert.strictEqual(card.rows, 0);
    });
    await scenario(t, { tab: 'ip', value: '8.8.4.4', respond: () => ({ mnemonic_pdns: NONE('8.8.4.4', 'ip') }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['Mnemonic Passive DNS', 'no-findings']], JSON.stringify(dom.tabs));
        assert.ok(cardOf(dom).text.includes('cho IP này'), cardOf(dom).text);
    });
});

test('IP nội bộ hoặc tên nội bộ: Metis không gửi đi, tab nguồn là "không có kết quả" (không phải lỗi)', { timeout: 120000 }, async (t) => {
    await scenario(t, {
        tab: 'ip', value: '10.0.0.1', respond: () => ({ mnemonic_pdns: { source: 'Mnemonic Passive DNS', indicator: '10.0.0.1', kind: 'ip', found: false, skipped: true, message: 'skipped' } }),
    }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['Mnemonic Passive DNS', 'no-findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Không tìm thấy kết quả');
        assert.ok(cardOf(dom).text.includes('Metis không gửi những địa chỉ này tới Mnemonic'), cardOf(dom).text);
    });
    await scenario(t, {
        tab: 'domain', value: 'printer.local',
        respond: () => ({ mnemonic_pdns: { source: 'Mnemonic Passive DNS', indicator: 'printer.local', kind: 'domain', found: false, skipped: true, reason: 'internal_name', message: 'skipped' } }),
    }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['Mnemonic Passive DNS', 'no-findings']], JSON.stringify(dom.tabs));
        assert.ok(cardOf(dom).text.includes('không có trong DNS công cộng nên Metis không gửi chúng tới Mnemonic'), cardOf(dom).text);
    });
});

test('lỗi thật là "Lỗi tra cứu"; hết hạn mức và "không tìm thấy (404)" thì không tính là lỗi', { timeout: 180000 }, async (t) => {
    await scenario(t, { tab: 'domain', value: 'example.com', respond: () => ({ mnemonic_pdns: { error: 'Mnemonic Passive DNS: timed out' } }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['Mnemonic Passive DNS', 'error']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Lỗi tra cứu');
        assert.ok(cardOf(dom).text.includes('Lỗi tra cứu: Mnemonic Passive DNS: timed out'), cardOf(dom).text);
        assert.strictEqual(cardOf(dom).rows, 0);
    });
    await scenario(t, {
        tab: 'ip', value: '1.1.1.1', respond: () => ({ mnemonic_pdns: { error: 'Mnemonic Passive DNS: rate limited (429)', rate_limited: true } }),
    }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['Mnemonic Passive DNS', 'no-findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Không tìm thấy kết quả');
        assert.ok(cardOf(dom).text.includes('Giới hạn quota: Mnemonic Passive DNS: rate limited (429)'), cardOf(dom).text);
        assert.ok(!cardOf(dom).text.includes('Lỗi tra cứu'), cardOf(dom).text);
    });
    await scenario(t, { tab: 'ip', value: '1.1.1.1', respond: () => ({ mnemonic_pdns: { error: 'Mnemonic Passive DNS: not found (404)' } }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['Mnemonic Passive DNS', 'no-findings']], JSON.stringify(dom.tabs));
        assert.ok(cardOf(dom).text.includes('not found (404)'), cardOf(dom).text);
        assert.ok(!cardOf(dom).text.includes('Lỗi tra cứu'), cardOf(dom).text);
    });
    // Lỗi cấp mạng (HTTP 500 từ chính Metis) cho cùng trạng thái với lỗi cấp dữ liệu.
    await scenario(t, { tab: 'domain', value: 'example.com', respond: () => ({}), status: () => 500 }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['Mnemonic Passive DNS', 'error']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Lỗi tra cứu');
    });
});

test('dữ liệu DNS hỏng hoặc thù địch không làm nổ trang và không chạy mã', { timeout: 120000 }, async (t) => {
    const rows = [
        null, 'x', 5, [], { query: 'a.example.org' }, { answer: 'b.example.org' },
        rec(HOSTILE, '<script>window.__pwned=1</script>', "'\"><svg onload=window.__pwned=1>", 'nhieu', 'hom qua', '2024-10-27'),
        rec('ok.example.org', 'A', '198.51.100.7', 3, '2024-01-02T03:04:05Z', '2024-02-03T04:05:06Z'),
    ];
    await scenario(t, {
        tab: 'domain', value: 'example.org',
        respond: () => ({
            mnemonic_pdns: {
                ...DOMAIN_ANSWER, indicator: 'example.org', records: rows, total: 'nhieu', types: { A: 1, '<img src=x onerror=window.__pwned=1>': 2 },
                first_seen: '<img src=x>', service_url: 'javascript:window.__pwned=1',
            },
        }),
    }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['Mnemonic Passive DNS', 'findings']], JSON.stringify(dom.tabs));
        const card = cardOf(dom);
        assert.strictEqual(card.rows, 2, 'chỉ hai dòng đủ truy vấn và câu trả lời mới được vẽ');
        assert.ok(card.text.includes(HOSTILE), card.text);
        assert.ok(card.text.includes('ok.example.org'), card.text);
        assert.ok(!card.text.includes('Xem dữ liệu thô'), 'địa chỉ dữ liệu thô sai dạng không được thành liên kết');
        assert.strictEqual(card.images, 0);
        assert.strictEqual(card.scripts, 0);
        assert.strictEqual(dom.pwned, false, 'giá trị độc hại đã chạy trong trang');
    });
});

test('bản rút gọn của Mnemonic hiện ghi chú cam và ngày ước lượng trên trang thật, tab vẫn là "Có kết quả"', { timeout: 120000 }, async (t) => {
    const reduced = { ...DOMAIN_ANSWER, degraded: true, sampled: true, total: 997, truncated: true };
    await scenario(t, { tab: 'domain', value: 'example.com', respond: () => ({ mnemonic_pdns: reduced }) }, (dom) => {
        assert.deepStrictEqual(dom.placeholders, []);
        assert.deepStrictEqual(tabsOf(dom), [['Mnemonic Passive DNS', 'findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Có kết quả');
        const card = cardOf(dom);
        assert.strictEqual(card.rows, 5);
        for (const want of ['Mnemonic chỉ trả bản rút gọn cho lần tra này', 'Tra lại sau ít phút', '~2024-04-10', '~2024-04-04 → ~2024-10-27', '5 trên 997 bản ghi',
            'chỉ lấy một trang đầu']) {
            assert.ok(card.text.includes(want), `thiếu "${want}": ${card.text}`);
        }
        assert.strictEqual(dom.pwned, false);
    });
});
