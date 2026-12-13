'use strict';
// "Nguồn uy tín" (feed cục bộ) trên trang chính THẬT (Chromium + Playwright, backend giả): thẻ, tab nguồn, trạng thái tổng và banner verdict phải khớp nhau với đúng dạng dữ liệu
// mà backend trả (intel_query._reputation_feed_card): có khớp, không khớp ({ matches: [], note }), chỉ có Tor (ngữ cảnh), lỗi, và dữ liệu thù địch (tên feed, nhóm và giá trị đều do
// bên thứ ba cấp) không được chạy trong trang. Tự bỏ qua khi thiếu Playwright hoặc Chromium.
const test = require('node:test');
const assert = require('node:assert');
const { searchPage: search } = require('./_page_harness');

const SOURCE = 'Reputation Feeds';
const TAB_LABEL = 'Nguồn uy tín';
const HOSTILE = '<img src=x onerror=window.__pwned=1>';

const row = (extra = {}) => ({ Value: '203.0.113.9', Network: null, ASN: null, Confidence: 'high', 'First Seen': '', 'Last Seen': '', ...extra });
const MISS = { matches: [], note: 'No local feed intelligence found.' };
const STALE = 'Stale: this local feed was not refreshed before its expiry 3 days ago. The listing may be outdated.';

const tabsOf = (dom) => dom.tabs.map((x) => [x.source, x.status, x.label]);
const cardOf = (dom) => { const c = dom.cards.find((x) => x.title === SOURCE); assert.ok(c, `thiếu thẻ ${SOURCE}: ${JSON.stringify(dom.cards.map((x) => x.title))}`); return c; };
// Banner verdict của kết quả đang xem (textContent, đúng thứ người dùng đọc).
const bannerOf = (page) => page.evaluate(() => {
    const b = document.querySelector('#results-container .result-block .verdict-banner');
    if (!b) return null;
    return {
        level: b.dataset.level,
        badge: b.querySelector('.verdict-badge')?.textContent,
        summary: b.querySelector('.verdict-summary')?.textContent,
        meta: b.querySelector('.verdict-meta')?.textContent,
        signals: Array.from(b.querySelectorAll('.verdict-signal')).map((li) => ({
            state: li.dataset.state, name: li.querySelector('.verdict-signal-name')?.textContent, text: li.querySelector('.verdict-signal-text')?.textContent,
            p: li.querySelector('.verdict-signal-p')?.textContent,
        })),
        images: b.querySelectorAll('img').length,
    };
});

// Chạy một kịch bản; tự đóng trình duyệt.
async function scenario(t, opts, check) {
    const res = await search(t, { sources: ['reputation_feeds'], tab: 'ip', ...opts });
    if (!res) return;
    try {
        assert.deepStrictEqual(res.errors, [], 'trang không được nổ lỗi JavaScript');
        assert.deepStrictEqual(res.asked, ['reputation_feeds'], 'mỗi nguồn được hỏi đúng một lần');
        await check(res.dom, await bannerOf(res.page), res);
    } finally {
        await res.browser.close();
    }
}

test('IP trùng feed C2 và Spamhaus DROP: thẻ có từng khối, tab "Có kết quả", banner Độc hại (0,86, không cứng) kể cả khi chưa có khóa API nào', { timeout: 120000 }, async (t) => {
    const card = { 'c2intel (c2)': row({ 'Effective Confidence': '65/100' }), 'spamhaus (drop_v4)': row({ Network: '203.0.113.0/24', 'Effective Confidence': '60/100' }) };
    await scenario(t, { value: '203.0.113.9', respond: () => ({ reputation_feeds: card }) }, (dom, banner) => {
        assert.deepStrictEqual(dom.placeholders, [], JSON.stringify(dom.placeholders));
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'findings', TAB_LABEL]], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Có kết quả');
        const text = cardOf(dom).text;
        for (const want of ['c2intel (c2)', 'spamhaus (drop_v4)', '203.0.113.0/24', 'Effective Confidence', '65/100']) assert.ok(text.includes(want), `thiếu "${want}": ${text}`);
        assert.ok(!/\bmatches\b|\bnote\b|No local feed/.test(text), `không được in khóa nội bộ của dạng không khớp: ${text}`);
        assert.ok(!text.includes('Không tìm thấy'), text);
        assert.strictEqual(banner.level, 'malicious');
        assert.strictEqual(banner.badge, 'Độc hại');
        assert.strictEqual(banner.meta, 'Tóm tắt heuristic · 1/1 nguồn có dữ liệu');
        assert.deepStrictEqual(banner.signals, [{ state: 'hit', name: TAB_LABEL, text: 'Khớp 2 feed cục bộ: c2intel (c2), spamhaus (drop_v4)', p: '0.86' }]);
    });
});

test('một feed C2 đứng một mình chỉ là "Đáng ngờ"; feed cũ đã quá hạn tụt xuống "Tín hiệu yếu" và banner nói rõ vì sao', { timeout: 240000 }, async (t) => {
    await scenario(t, { value: '203.0.113.9', respond: () => ({ reputation_feeds: { 'c2intel (c2)': row() } }) }, (dom, banner) => {
        assert.strictEqual(banner.level, 'suspicious');
        assert.strictEqual(banner.badge, 'Đáng ngờ');
        assert.strictEqual(banner.signals[0].p, '0.65');
    });
    const old = { 'c2intel (c2)': row({ 'Effective Confidence': '16/100 (base 65, decayed over 400 days, half-life 7 days)', 'Data Freshness': STALE }) };
    await scenario(t, { value: '203.0.113.9', respond: () => ({ reputation_feeds: old }) }, (dom, banner) => {
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'findings', TAB_LABEL]], JSON.stringify(dom.tabs));
        for (const want of ['Data Freshness', 'Stale: this local feed was not refreshed', 'decayed over 400 days']) assert.ok(cardOf(dom).text.includes(want), `thiếu "${want}": ${cardOf(dom).text}`);
        assert.strictEqual(banner.level, 'weak');
        assert.strictEqual(banner.badge, 'Tín hiệu yếu');
        assert.strictEqual(banner.signals[0].text, 'Khớp 1 feed cục bộ: c2intel (c2) (đã suy giảm theo thời gian; dữ liệu cục bộ đã quá hạn)');
        assert.strictEqual(banner.signals[0].p, '0.08');
    });
});

test('tên miền nằm trong danh sách phishing cục bộ: "Đáng ngờ" (0,55)', { timeout: 120000 }, async (t) => {
    await scenario(t, { tab: 'domain', value: 'evil.example', respond: () => ({ reputation_feeds: { 'destroylist (phishing)': row({ Value: 'evil.example' }) } }) }, (dom, banner) => {
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'findings', TAB_LABEL]], JSON.stringify(dom.tabs));
        assert.strictEqual(banner.badge, 'Đáng ngờ');
        assert.deepStrictEqual(banner.signals, [{ state: 'hit', name: TAB_LABEL, text: 'Khớp 1 feed cục bộ: destroylist (phishing)', p: '0.55' }]);
    });
});

test('không khớp feed nào: thẻ nói "Không tìm thấy thông tin feed cục bộ", tab "Không tìm thấy kết quả", không in khóa nội bộ, và banner không coi đó là sạch', { timeout: 240000 }, async (t) => {
    for (const tab of ['ip', 'domain']) {
        await scenario(t, { tab, value: tab === 'ip' ? '203.0.113.10' : 'clean.example', respond: () => ({ reputation_feeds: MISS }) }, (dom, banner) => {
            assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'no-findings', TAB_LABEL]], `${tab}: ${JSON.stringify(dom.tabs)}`);
            assert.strictEqual(dom.overall, 'Không tìm thấy kết quả');
            const text = cardOf(dom).text;
            assert.ok(text.includes('Không tìm thấy thông tin feed cục bộ.'), text);
            assert.ok(!/\bmatches\b|\bnote\b|No local feed/.test(text), `${tab}: không được in "matches []" / "note ..." như một feed: ${text}`);
            assert.strictEqual(banner.level, 'insufficient');
            assert.strictEqual(banner.badge, 'Không đủ dữ liệu');
            assert.strictEqual(banner.meta, 'Tóm tắt heuristic · 0/1 nguồn có dữ liệu', 'không khớp không được tính là một nguồn đã trả lời');
            assert.strictEqual(banner.signals.length, 1);
            assert.strictEqual(banner.signals[0].state, 'unknown');
            assert.ok(banner.signals[0].text.includes('chưa đồng bộ nên không coi là sạch'), banner.signals[0].text);
        });
    }
});

test('nút thoát Tor chỉ là ngữ cảnh: thẻ vẫn hiện, nhưng banner không coi là chỉ báo độc hại và không tính là nguồn đã trả lời', { timeout: 120000 }, async (t) => {
    await scenario(t, { value: '203.0.113.9', respond: () => ({ reputation_feeds: { 'tor (tor_exit)': row() } }) }, (dom, banner) => {
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'findings', TAB_LABEL]], JSON.stringify(dom.tabs));
        assert.ok(cardOf(dom).text.includes('tor (tor_exit)'), cardOf(dom).text);
        assert.strictEqual(banner.badge, 'Không đủ dữ liệu');
        assert.strictEqual(banner.meta, 'Tóm tắt heuristic · 0/1 nguồn có dữ liệu');
        assert.deepStrictEqual(banner.signals, [{ state: 'unknown', name: TAB_LABEL, text: 'Khớp danh sách ngữ cảnh (tor (tor_exit)): không phải chỉ báo độc hại', p: '—' }]);
    });
});

test('lỗi tra cứu cục bộ: tab "Lỗi tra cứu", thẻ nói rõ lỗi, banner ghi nguồn lỗi và không đủ dữ liệu', { timeout: 120000 }, async (t) => {
    await scenario(t, { value: '203.0.113.9', respond: () => ({ reputation_feeds: { error: 'Local feed query failed: database is locked' } }) }, (dom, banner) => {
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'error', TAB_LABEL]], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Lỗi tra cứu');
        assert.ok(cardOf(dom).text.includes('Lỗi tra cứu: Local feed query failed: database is locked'), cardOf(dom).text);
        assert.strictEqual(banner.badge, 'Không đủ dữ liệu');
        assert.deepStrictEqual(banner.signals, [{ state: 'error', name: TAB_LABEL, text: 'Local feed query failed: database is locked', p: '—' }]);
    });
});

test('tên feed, nhóm và giá trị là dữ liệu của bên thứ ba: HTML trong đó không chạy và không thành phần tử, banner chỉ dùng văn bản', { timeout: 120000 }, async (t) => {
    const card = {
        [`${HOSTILE} (c2)`]: row({ Value: '<script>window.__pwned=1</script>', Network: HOSTILE, ASN: `"><svg onload=window.__pwned=1>`, [HOSTILE]: HOSTILE }),
        [`ok_feed (<svg onload=window.__pwned=1>)`]: row({ 'Effective Confidence': HOSTILE, 'Data Freshness': HOSTILE }),
    };
    await scenario(t, { value: '203.0.113.9', respond: () => ({ reputation_feeds: card }) }, (dom, banner) => {
        assert.deepStrictEqual(tabsOf(dom), [[SOURCE, 'findings', TAB_LABEL]], JSON.stringify(dom.tabs));
        const found = cardOf(dom);
        assert.ok(found.text.includes(HOSTILE), `giá trị độc hại phải hiện nguyên văn như văn bản: ${found.text}`);
        assert.strictEqual(found.images, 0, 'không được dựng phần tử <img> từ dữ liệu');
        assert.strictEqual(found.scripts, 0, 'không được dựng phần tử <script> từ dữ liệu');
        assert.strictEqual(dom.pwned, false, 'giá trị độc hại đã chạy trong trang');
        assert.strictEqual(banner.images, 0);
        assert.strictEqual(banner.signals[0].state, 'hit');
        assert.ok(banner.signals[0].text.includes(HOSTILE), banner.signals[0].text);
    });
});
