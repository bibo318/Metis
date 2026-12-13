'use strict';
// "Chưa có bản ghi" của nguồn Batch 1 phải là khối trống, không phải thẻ trông như có kết quả. Backend trả {source, url|sha256|ip, data: [], note: "No <nguồn> record"} cho
// URLhaus và GreyNoise (404 hoặc query_status "no_results"); chỉ báo được hỏi vẫn nằm trong thẻ (url, sha256, ip) nên bộ dựng thẻ dò theo "không có url/ip" không bao giờ thấy trống:
// URLhaus in URL cùng "Lần đầu thấy: — · Lần cuối online: —" và GreyNoise in "Chưa thấy noise / No riot" như thể có dữ liệu, còn tab nguồn và trạng thái tổng báo "Có kết quả" cho
// mọi URL hay IP chưa từng thấy (rất hay gặp). Criminal IP cũng chỉ còn một dòng "chưa có đánh giá rủi ro" nhưng vẫn được tính là "Có kết quả". Banner verdict đã đọc cả ba đúng
// (không có bản ghi); nay thẻ và tab nói cùng một ý. Đối chứng: bản ghi thật vẫn là "Có kết quả".
// Tự bỏ qua khi thiếu Playwright hoặc Chromium.
const test = require('node:test');
const assert = require('node:assert');
const { searchPage: search } = require('./_page_harness');

const KEYS = {};
for (const name of ['abusech', 'greynoise', 'criminalip']) KEYS[`ioc_${name}_key`] = 'k';

const HASH = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const URL_VALUE = 'http://example.test/a';
const tabsOf = (dom) => dom.tabs.map((x) => [x.source, x.status]);
const bannerOf = (page) => page.evaluate(() => {
    const b = document.querySelector('#results-container .result-block .verdict-banner');
    if (!b) return null;
    return {
        level: b.dataset.level,
        signals: Array.from(b.querySelectorAll('.verdict-signal')).map((li) => ({ state: li.dataset.state, name: li.querySelector('.verdict-signal-name')?.textContent, text: li.querySelector('.verdict-signal-text')?.textContent })),
    };
});
const cardText = (dom, title) => { const c = dom.cards.find((x) => x.title === title); assert.ok(c, `thiếu thẻ ${title}: ${JSON.stringify(dom.cards.map((x) => x.title))}`); return c.text; };

// Chạy một kịch bản; tự đóng trình duyệt.
async function scenario(t, opts, check) {
    const res = await search(t, { keys: KEYS, ...opts });
    if (!res) return;
    try {
        assert.deepStrictEqual(res.errors, [], 'trang không được nổ lỗi JavaScript');
        assert.deepStrictEqual([...res.asked].sort(), [...opts.sources].sort(), 'mỗi nguồn được hỏi đúng một lần');
        await check(res.dom, res);
    } finally {
        await res.browser.close();
    }
}

// Dạng THẬT backend trả (intel_query.query_urlhaus_url / query_urlhaus_payload / query_greynoise) khi nhà cung cấp báo chưa có bản ghi.
const URLHAUS_MISS_URL = { source: 'URLhaus', url: URL_VALUE, data: [], note: 'No URLhaus record' };
const URLHAUS_MISS_HASH = { source: 'URLhaus', sha256: HASH, data: [], note: 'No URLhaus record' };
const URLHAUS_HIT = {
    source: 'URLhaus', url: URL_VALUE, status: 'online', threat: 'malware_download', tags: ['elf', 'Mozi'], first_seen: '2026-01-02 03:04:05 UTC', last_seen: '2026-01-03 04:05:06 UTC', reporter: 'abuse_ch',
    payloads: [{ sha256: HASH, md5: '', filename: 'mozi.m', file_type: 'elf', signature: 'Mozi', firstseen: '2026-01-02', lastseen: '2026-01-03', reporter: 'abuse_ch', vt_result: '', virustotal_percent: 50 }],
};
// Bản ghi hash thật (query_urlhaus_payload): không có khóa data, không có status/threat/payloads, chỉ có urls[]; không được bị coi là "chưa có bản ghi".
const URLHAUS_HASH_HIT = {
    source: 'URLhaus', sha256: HASH, md5: '', filename: 'mozi.m', file_type: 'elf', file_size: '4096', signature: 'Mozi', first_seen: '2026-01-02', last_seen: '2026-01-03',
    urls: [{ url: URL_VALUE, status: 'online', date_added: '2026-01-02' }],
};
const GREYNOISE_MISS = { source: 'GreyNoise', ip: '203.0.113.9', data: [], note: 'No GreyNoise record' };
const GREYNOISE_HIT = { source: 'GreyNoise', ip: '203.0.113.9', noise: true, riot: false, classification: 'malicious', name: 'Mirai', link: 'https://viz.greynoise.io/ip/203.0.113.9', last_seen: '2026-01-03', message: 'Success' };
// 200 hợp lệ nhưng chưa phân loại (không noise, không RIOT): GreyNoise đã trả lời "chưa thấy quét diện rộng", đó vẫn là một câu trả lời chứ không phải "chưa có bản ghi".
const GREYNOISE_ANSWERED_NOTHING = { source: 'GreyNoise', ip: '203.0.113.9', noise: false, riot: false, classification: '', name: '', link: '', last_seen: '', message: 'Success' };
const GREYNOISE_SEEN_QUIET = { source: 'GreyNoise', ip: '203.0.113.9', noise: false, riot: true, classification: 'benign', name: 'Example CDN', link: '', last_seen: '2026-01-03', message: 'Success' };
const CRIMINALIP_MISS = {
    source: 'Criminal IP', ip: '203.0.113.9', risk_level: '', issues: [], categories: [], ids_count: 0, ids_alerts: [], country: '', city: '', organization: '', as_name: '', as_number: null,
    open_ports: { count: 0, items: [] }, vulnerability: { count: 0, items: [] },
};
const CRIMINALIP_SAFE = { ...CRIMINALIP_MISS, risk_level: 'Safe', risk_level_inbound: 'Safe', risk_level_outbound: 'Safe', inbound_score: 1, outbound_score: 1 };

test('URLhaus chưa có bản ghi cho URL: khối trống, tab và trạng thái tổng "Không tìm thấy kết quả" (không in "Lần đầu thấy: —")', { timeout: 120000 }, async (t) => {
    await scenario(t, { tab: 'url', value: URL_VALUE, sources: ['urlhaus'], respond: () => ({ urlhaus: URLHAUS_MISS_URL }) }, async (dom, res) => {
        assert.deepStrictEqual(tabsOf(dom), [['URLhaus', 'no-findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Không tìm thấy kết quả');
        const text = cardText(dom, 'URLhaus');
        assert.ok(text.includes('Không có bản ghi URLhaus'), text);
        assert.ok(!text.includes('Lần đầu thấy') && !text.includes(URL_VALUE), `không được vẽ như có bản ghi: ${text}`);
        // Thẻ và banner nói cùng một ý.
        const banner = await bannerOf(res.page);
        assert.deepStrictEqual(banner.signals.map((s) => [s.state, s.text]), [['nohit', 'Không có bản ghi URLhaus']]);
    });
});

test('URLhaus chưa có bản ghi cho hash: khối trống bằng chữ của giao diện (không còn chữ tiếng Anh "No URLhaus record" của backend)', { timeout: 120000 }, async (t) => {
    await scenario(t, { tab: 'hash', value: HASH, sources: ['urlhaus'], respond: () => ({ urlhaus: URLHAUS_MISS_HASH }) }, (dom) => {
        const tab = dom.tabs.find((x) => x.source === 'URLhaus');
        assert.strictEqual(tab && tab.status, 'no-findings', JSON.stringify(dom.tabs));
        const text = cardText(dom, 'URLhaus');
        assert.ok(text.includes('Không có bản ghi URLhaus') && !text.includes('No URLhaus record'), text);
    });
});

test('URLhaus có bản ghi (đối chứng): vẫn là "Có kết quả", thẻ nêu trạng thái, mối đe dọa, thẻ gắn, payload; hash chỉ có urls[] cũng vậy', { timeout: 240000 }, async (t) => {
    await scenario(t, { tab: 'url', value: URL_VALUE, sources: ['urlhaus'], respond: () => ({ urlhaus: URLHAUS_HIT }) }, async (dom, res) => {
        assert.deepStrictEqual(tabsOf(dom), [['URLhaus', 'findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Có kết quả');
        const text = cardText(dom, 'URLhaus');
        for (const want of [URL_VALUE, 'online', 'malware_download', 'Mozi', 'Lần đầu thấy: 2026-01-02 03:04:05 UTC']) assert.ok(text.includes(want), `thiếu "${want}": ${text}`);
        assert.ok(!text.includes('Không có bản ghi URLhaus'), text);
        const banner = await bannerOf(res.page);
        assert.strictEqual(banner.signals[0].state, 'hit');
    });
    // Bản ghi hash (chỉ có urls[], không có status/threat/payloads) cũng không bị coi là "chưa có bản ghi".
    await scenario(t, { tab: 'hash', value: HASH, sources: ['urlhaus'], respond: () => ({ urlhaus: URLHAUS_HASH_HIT }) }, (dom) => {
        const tab = dom.tabs.find((x) => x.source === 'URLhaus');
        assert.strictEqual(tab && tab.status, 'findings', JSON.stringify(dom.tabs));
        const text = cardText(dom, 'URLhaus');
        for (const want of ['mozi.m', URL_VALUE]) assert.ok(text.includes(want), `thiếu "${want}": ${text}`);
        assert.ok(!text.includes('Không có bản ghi URLhaus'), text);
    });
    // Bản ghi chưa phân loại (không trạng thái, không mối đe dọa) nhưng có payload vẫn không bị coi là "chưa có bản ghi".
    const withPayloadOnly = { source: 'URLhaus', url: URL_VALUE, status: '', threat: '', tags: [], first_seen: '', last_seen: '', reporter: '', payloads: URLHAUS_HIT.payloads };
    await scenario(t, { tab: 'url', value: URL_VALUE, sources: ['urlhaus'], respond: () => ({ urlhaus: withPayloadOnly }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['URLhaus', 'findings']], JSON.stringify(dom.tabs));
    });
});

test('GreyNoise chưa từng thấy IP: khối trống "Không có bản ghi GreyNoise Community", tab "Không tìm thấy kết quả"', { timeout: 120000 }, async (t) => {
    await scenario(t, { tab: 'ip', value: '203.0.113.9', sources: ['greynoise'], respond: () => ({ greynoise: GREYNOISE_MISS }) }, async (dom, res) => {
        assert.deepStrictEqual(tabsOf(dom), [['GreyNoise', 'no-findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Không tìm thấy kết quả');
        const text = cardText(dom, 'GreyNoise');
        assert.ok(text.includes('Không có bản ghi GreyNoise Community') && !text.includes('No GreyNoise record'), text);
        assert.ok(!text.includes('Chưa thấy noise') && !text.includes('No riot'), `không được vẽ như có bản ghi: ${text}`);
        const banner = await bannerOf(res.page);
        assert.deepStrictEqual(banner.signals.map((s) => [s.state, s.text]), [['nohit', 'No GreyNoise record']]);
    });
});

test('GreyNoise có phản hồi (đối chứng): noise độc hại, dịch vụ RIOT lành tính và "chưa thấy quét" đều là "Có kết quả"', { timeout: 240000 }, async (t) => {
    await scenario(t, { tab: 'ip', value: '203.0.113.9', sources: ['greynoise'], respond: () => ({ greynoise: GREYNOISE_HIT }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['GreyNoise', 'findings']], JSON.stringify(dom.tabs));
        assert.ok(cardText(dom, 'GreyNoise').includes('Mirai'), cardText(dom, 'GreyNoise'));
    });
    await scenario(t, { tab: 'ip', value: '203.0.113.9', sources: ['greynoise'], respond: () => ({ greynoise: GREYNOISE_SEEN_QUIET }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['GreyNoise', 'findings']], JSON.stringify(dom.tabs));
        assert.ok(cardText(dom, 'GreyNoise').includes('Example CDN'), cardText(dom, 'GreyNoise'));
    });
    await scenario(t, { tab: 'ip', value: '203.0.113.9', sources: ['greynoise'], respond: () => ({ greynoise: GREYNOISE_ANSWERED_NOTHING }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['GreyNoise', 'findings']], JSON.stringify(dom.tabs));
        assert.ok(cardText(dom, 'GreyNoise').includes('Chưa thấy noise'), cardText(dom, 'GreyNoise'));
    });
});

test('Criminal IP chưa có đánh giá rủi ro: khối trống (tab "Không tìm thấy kết quả"); IP đã có mức Safe vẫn là "Có kết quả"', { timeout: 240000 }, async (t) => {
    await scenario(t, { tab: 'ip', value: '203.0.113.9', sources: ['criminalip'], respond: () => ({ criminalip: CRIMINALIP_MISS }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['Criminal IP', 'no-findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Không tìm thấy kết quả');
        assert.ok(cardText(dom, 'Criminal IP').includes('chưa có đánh giá rủi ro'), cardText(dom, 'Criminal IP'));
    });
    await scenario(t, { tab: 'ip', value: '203.0.113.9', sources: ['criminalip'], respond: () => ({ criminalip: CRIMINALIP_SAFE }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['Criminal IP', 'findings']], JSON.stringify(dom.tabs));
        assert.ok(!cardText(dom, 'Criminal IP').includes('chưa có đánh giá rủi ro'), cardText(dom, 'Criminal IP'));
    });
});

test('nguồn chưa có bản ghi cạnh nguồn có kết quả: trạng thái tổng là "Có kết quả" và tab trống vẫn riêng', { timeout: 120000 }, async (t) => {
    await scenario(t, {
        tab: 'ip', value: '203.0.113.9', sources: ['greynoise', 'criminalip'],
        respond: (id) => (id === 'greynoise' ? { greynoise: GREYNOISE_HIT } : { criminalip: CRIMINALIP_MISS }),
    }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom).sort(), [['Criminal IP', 'no-findings'], ['GreyNoise', 'findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Có kết quả');
    });
});
