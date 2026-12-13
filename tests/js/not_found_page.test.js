'use strict';
// "Not Found" của một nguồn nghĩa là nguồn chưa có bản ghi cho chỉ báo này, không phải nguồn hỏng. Backend chuẩn hóa HTTP 404 thành {error: "Not Found"} ở nhiều nhà cung cấp
// (VirusTotal, AlienVault OTX, URLScan, GitHub, Malware.News, ThreatFox, DNSDumpster) hoặc thành chữ riêng có "not found" (CyberBriefing, SANS ISC) hay "Status 404" (YARAify).
// Trước đây các thẻ này in "Lỗi tra cứu: Not Found" nên tab nguồn và trạng thái tổng báo lỗi cho mọi chỉ báo chưa từng thấy (rất hay gặp nhất là VirusTotal), trong khi Shodan,
// Censys và Silent Push cùng tình huống lại báo đúng "Không tìm thấy kết quả". Nay mọi nguồn đó dùng chung renderNotFoundOrFailure; lỗi thật (khóa sai, 5xx, nguồn không dùng được)
// vẫn là lỗi. URLScan trả danh sách quét rỗng (HTTP 200) cũng từng bị tab xếp "Có kết quả" vì khối trống không mang lớp hash-intel-empty.
// Phần đầu chạy nhanh trên hàm thật trích từ app.js; phần sau chạy trang chính thật trên Chromium (tự bỏ qua khi thiếu Playwright hoặc Chromium).
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { searchPage: search } = require('./_page_harness');

const source = fs.readFileSync(path.join(__dirname, '..', '..', 'frontend', 'app.js'), 'utf8');
const lines = source.split('\n');

function extract(header, closing = '    };') {
    const start = lines.findIndex((l) => l === header);
    assert.ok(start > 0, `không thấy trong app.js: ${header}`);
    let end = start + 1;
    while (lines[end] !== closing) end++;
    return lines.slice(start, end + 1).join('\n');
}
function oneLine(prefix) {
    const found = lines.filter((l) => l.startsWith(prefix));
    assert.strictEqual(found.length, 1, `phải có đúng một dòng bắt đầu bằng: ${prefix}`);
    return found[0];
}

// Giống esc() thật: innerHTML của text node, chỉ thoát & < > (KHÔNG thoát dấu nháy).
const esc = (s) => (s === undefined || s === null ? '' : String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'));
const renderError = new Function('esc', `${extract('    const renderError = (error) => {')}\nreturn renderError;`)(esc);
const renderNoData = new Function('esc', `${extract("    const renderNoData = (message = 'Không tìm thấy dữ liệu') => {")}\nreturn renderNoData;`)(esc);
const statusRank = new Function(`${extract('    const getResultStatusRank = (card) => {')}\nreturn getResultStatusRank;`)();
const { renderNotFoundOrFailure, isEmptyResultError } = new Function('renderError', 'renderNoData',
    `${oneLine('    const isNotFoundMessage = ')}\n${oneLine('    const isQuotaMessage = ')}\n${extract('    const isEmptyResultError = (data) => {')}\n${extract('    const renderNotFoundOrFailure = (data, label, errorText) => {')}\nreturn { renderNotFoundOrFailure, isEmptyResultError };`)(renderError, renderNoData);

// Thẻ giả dựng từ chuỗi HTML: đủ cho getResultStatusRank (innerText, classList, vài bộ chọn).
const textOf = (html) => html.replace(/<[^>]*>/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim();
const hasClass = (html, name) => new RegExp(`class="[^"]*\\b${name}\\b[^"]*"`).test(html);
const cardOf = (html) => ({
    innerText: textOf(html),
    classList: { contains: () => false },
    querySelector: (selector) => {
        if (selector === '.provider-error') return hasClass(html, 'provider-error') ? {} : null;
        if (selector.startsWith('table tbody tr')) return /<tbody>\s*<tr/.test(html) ? {} : null;
        return null;
    },
    querySelectorAll: (selector) => (selector === '.hash-intel-empty' ? (html.match(/class="[^"]*\bhash-intel-empty\b[^"]*"/g) || []) : []),
});

// Dạng THẬT backend trả khi nhà cung cấp báo HTTP 404 (intel_query: _json_request, query_vt, _urlscan_get, _malware_news_get, GitHub, DNSDumpster, CyberBriefing, _b3_http_error).
const NOT_FOUND = { error: 'Not Found' };
const MISS = {
    virustotal: NOT_FOUND, alienvault: NOT_FOUND, threatfox: NOT_FOUND, urlscan: NOT_FOUND, github: NOT_FOUND, github_repos: NOT_FOUND, malware_news: NOT_FOUND, dnsdumpster: NOT_FOUND,
    yaraify: { error: 'Status 404' }, cb: { error: 'CyberBriefing IOC not found' }, sans: { error: 'SANS ISC: not found (404)' },
};

test('renderNotFoundOrFailure: "không có bản ghi" là khối trống trung tính (hạng 2), nói bằng lời của giao diện thay vì in lại chữ thô của backend', () => {
    const MISSES = [
        { error: 'Not Found' }, { error: 'not found' }, { error: 'Status 404' }, { error: 'HTTP 404' }, { error: '404' },
        { error: 'CyberBriefing IOC not found' }, { error: 'SANS ISC: not found (404)' }, { error: 'chữ bất kỳ', status: 404 }, { error: 'chữ bất kỳ', not_found: true },
    ];
    for (const data of MISSES) {
        const html = renderNotFoundOrFailure(data, 'VirusTotal');
        assert.ok(isEmptyResultError(data), JSON.stringify(data));
        assert.ok(hasClass(html, 'hash-intel-empty') && !hasClass(html, 'provider-error'), `không được tô lỗi: ${html}`);
        assert.ok(html.includes('Không tìm thấy kết quả VirusTotal'), html);
        assert.ok(!html.includes('Lỗi tra cứu') && !html.includes(esc(data.error)), `không in lại chữ thô của backend: ${html}`);
        assert.strictEqual(statusRank(cardOf(html)), 2, `phải là hạng 2: ${html}`);
    }
});

test('renderNotFoundOrFailure: lỗi thật vẫn là lỗi (hạng 3) và chữ lỗi tùy biến được dùng khi có', () => {
    const REAL = [
        { error: 'Status 401' }, { error: 'Status 429' }, { error: 'HTTP 503' }, { error: 'Request timeout' }, { error: 'URLScan authentication failure (HTTP 401)' },
        { error: 'GitHub authentication failure (HTTP 401): the saved token is invalid, expired, or lacks access; update it in Settings' },
        { error: 'VirusTotal quota exceeded' }, { error: { message: 'boom' } }, { error: true },
    ];
    for (const data of REAL) {
        const html = renderNotFoundOrFailure(data, 'VirusTotal');
        assert.ok(!isEmptyResultError(data), `không được coi là rỗng: ${JSON.stringify(data)}`);
        assert.ok(hasClass(html, 'provider-error') && html.includes('Lỗi tra cứu:'), `phải là khối lỗi: ${html}`);
        assert.ok(!html.includes('Không tìm thấy kết quả'), html);
        assert.strictEqual(statusRank(cardOf(html)), 3, `phải là hạng 3: ${html}`);
    }
    const custom = renderNotFoundOrFailure({ error: 'Status 500' }, 'ThreatFox', 'Chữ lỗi đã Việt hóa');
    assert.ok(custom.includes('Lỗi tra cứu: Chữ lỗi đã Việt hóa') && !custom.includes('Status 500'), custom);
    // Chữ tùy biến chỉ thay chữ lỗi; "không có bản ghi" vẫn là khối trống dù có chữ tùy biến.
    const miss = renderNotFoundOrFailure({ error: 'Not Found' }, 'ThreatFox', 'Không tìm thấy');
    assert.ok(hasClass(miss, 'hash-intel-empty') && !hasClass(miss, 'provider-error') && miss.includes('Không tìm thấy kết quả ThreatFox'), miss);
});

test('renderNotFoundOrFailure thoát HTML ở cả hai nhánh', () => {
    const evil = '<img src=x onerror=window.__pwned=1>';
    const real = renderNotFoundOrFailure({ error: `${evil} boom` }, 'VirusTotal');
    assert.ok(!real.includes('<img') && real.includes('&lt;img'), real);
    const miss = renderNotFoundOrFailure({ error: 'Not Found' }, evil);
    assert.ok(!miss.includes('<img') && miss.includes('&lt;img'), miss);
});

// ---- Trang chính thật trên Chromium ----

// Nguồn cần khóa chỉ được tick khi đã có khóa: đặt giá trị giả (như các bài trang khác).
const KEYS = {};
for (const name of ['vt', 'otx', 'urlscan', 'github', 'dnsdumpster', 'cb', 'abusech', 'abuseipdb', 'triage']) KEYS[`ioc_${name}_key`] = 'k';

const TABS = {
    hash: { value: '0123456789abcdef0123456789abcdef', sources: ['virustotal', 'alienvault', 'threatfox', 'yaraify', 'github', 'github_repos', 'malware_news', 'cb'] },
    ip: { value: '203.0.113.9', sources: ['virustotal', 'alienvault', 'threatfox', 'urlscan', 'malware_news', 'cb', 'sans'] },
    domain: { value: 'example.test', sources: ['virustotal', 'alienvault', 'threatfox', 'urlscan', 'malware_news', 'cb', 'dnsdumpster'] },
    url: { value: 'http://example.test/a', sources: ['virustotal', 'alienvault', 'threatfox', 'urlscan', 'malware_news', 'cb', 'github'] },
};
// Tên tab nguồn (data-source) và câu mà thẻ chính của nguồn phải nói khi chưa có bản ghi.
const TAB_NAME = {
    virustotal: 'VirusTotal', alienvault: 'AlienVault OTX', threatfox: 'ThreatFox', urlscan: 'URLScan.io', github: 'GitHub Code Search', github_repos: 'GitHub Threat Intel Repos',
    malware_news: 'Malware.News', dnsdumpster: 'DNSDumpster', yaraify: 'YARAify', cb: 'CyberBriefing', sans: 'SANS ISC',
};
const SAYS = {
    virustotal: 'Không tìm thấy kết quả VirusTotal', alienvault: 'Không tìm thấy kết quả AlienVault OTX', threatfox: 'Không tìm thấy kết quả ThreatFox', urlscan: 'Không tìm thấy kết quả URLScan.io',
    github: 'Không tìm thấy kết quả GitHub', github_repos: 'Không tìm thấy kết quả GitHub', malware_news: 'Không tìm thấy kết quả Malware.News', dnsdumpster: 'Không tìm thấy bản ghi DNSDumpster',
    yaraify: 'Không tìm thấy kết quả YARAify', cb: 'Không tìm thấy kết quả CyberBriefing', sans: 'Không tìm thấy kết quả SANS ISC',
};
const tabsOf = (dom) => dom.tabs.map((x) => [x.source, x.status]).sort((a, b) => a[0].localeCompare(b[0]));
const bannerOf = (page) => page.evaluate(() => {
    const b = document.querySelector('#results-container .result-block .verdict-banner');
    if (!b) return null;
    return {
        level: b.dataset.level,
        badge: b.querySelector('.verdict-badge')?.textContent,
        signals: Array.from(b.querySelectorAll('.verdict-signal')).map((li) => ({ state: li.dataset.state, name: li.querySelector('.verdict-signal-name')?.textContent, text: li.querySelector('.verdict-signal-text')?.textContent })),
    };
});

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

for (const [tab, { value, sources }] of Object.entries(TABS)) {
    test(`trang thật (tab ${tab}): mọi nguồn báo "Not Found"/404 đều là "Không tìm thấy kết quả", không còn "Lỗi tra cứu"`, { timeout: 240000 }, async (t) => {
        await scenario(t, { tab, value, sources, respond: (id) => ({ [id]: MISS[id] }) }, (dom) => {
            assert.deepStrictEqual(tabsOf(dom), sources.map((id) => [TAB_NAME[id], 'no-findings']).sort((a, b) => a[0].localeCompare(b[0])), JSON.stringify(dom.tabs));
            assert.strictEqual(dom.overall, 'Không tìm thấy kết quả');
            const all = dom.cards.map((c) => c.text).join(' | ');
            assert.ok(!all.includes('Lỗi tra cứu'), `không được có khối lỗi: ${all}`);
            for (const id of sources) assert.ok(dom.cards.some((c) => c.text.includes(SAYS[id])), `thiếu câu "${SAYS[id]}" của ${id}: ${JSON.stringify(dom.cards.map((c) => c.text.slice(0, 90)))}`);
            // VirusTotal chỉ còn một thẻ "Detection" nói rõ chưa có bản ghi; hai thẻ phụ (Information, File DNA) không lặp lại cùng một thông điệp.
            const vt = dom.cards.filter((c) => c.title.startsWith('VirusTotal')).map((c) => c.title);
            assert.ok(vt.includes('VirusTotal Detection'), JSON.stringify(vt));
            assert.ok(!vt.includes('VirusTotal Information') && !vt.includes('VirusTotal File DNA'), JSON.stringify(vt));
        });
    });
}

test('trang thật: URLScan trả danh sách quét rỗng (HTTP 200, rất hay gặp) là "Không tìm thấy kết quả", không còn tính là "Có kết quả"', { timeout: 120000 }, async (t) => {
    const empty = { results: [], total: 0, normalized: { query_kind: 'ip', query: '203.0.113.9', total: 0, groups: { match: [] } } };
    await scenario(t, { tab: 'ip', value: '203.0.113.9', sources: ['urlscan'], respond: () => ({ urlscan: empty }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['URLScan.io', 'no-findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Không tìm thấy kết quả');
        assert.ok(dom.cards.some((c) => c.text.includes('Không tìm thấy lịch sử quét trên URLScan')), JSON.stringify(dom.cards.map((c) => c.text.slice(0, 120))));
    });
});

test('trang thật: lỗi thật vẫn là lỗi (khóa sai, hết mức, 5xx; 404 của nguồn không dùng được hoặc sai đường dẫn không phải "chưa có bản ghi")', { timeout: 240000 }, async (t) => {
    const REAL = {
        virustotal: { error: 'Status 401' }, alienvault: { error: 'Status 500' }, urlscan: { error: 'URLScan authentication failure (HTTP 401)' },
        abuseipdb: { error: 'AbuseIPDB request failed (HTTP 404)' }, triage: { error: 'Triage search unavailable (Not Found)' },
        // Trang chắn của Cloudflare thay cho JSON: bộ đọc lỗi của nguồn đổi thành câu dễ hiểu và câu đó phải được giữ (errorText), không in lại chữ thô.
        threatfox: { error: 'Just a moment... challenges.cloudflare.com' },
    };
    const sources = Object.keys(REAL);
    await scenario(t, { tab: 'ip', value: '203.0.113.9', sources, respond: (id) => ({ [id]: REAL[id] }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['AbuseIPDB', 'error'], ['AlienVault OTX', 'error'], ['ThreatFox', 'error'], ['Triage Sandbox', 'error'], ['URLScan.io', 'error'], ['VirusTotal', 'error']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Lỗi tra cứu');
        for (const want of ['Lỗi tra cứu: Status 401', 'Lỗi tra cứu: Status 500', 'Lỗi tra cứu: URLScan authentication failure (HTTP 401)', 'Lỗi tra cứu: AbuseIPDB request failed (HTTP 404)', 'Lỗi tra cứu: Triage search unavailable (Not Found)', 'Lỗi tra cứu: Provider returned an HTML challenge page instead of JSON.']) {
            assert.ok(dom.cards.some((c) => c.text.includes(want)), `thiếu "${want}": ${JSON.stringify(dom.cards.map((c) => c.text.slice(0, 120)))}`);
        }
    });
});

test('trang thật: nguồn chưa có bản ghi cạnh nguồn có kết quả thì không kéo trạng thái tổng xuống; cạnh nguồn lỗi thật thì lỗi vẫn thắng', { timeout: 240000 }, async (t) => {
    const ZOOMEYE = {
        provider: 'zoomeye', query: 'site="example.test"', total: 1, page: 1, pagesize: 20, raw: {},
        records: [{ ip: '203.0.113.7', port: 443, domain: 'portal.example.net', service: 'https', title: ['Cổng đăng nhập'], country: 'United States', city: 'Ashburn', asn: 14618, update_time: '2026-05-02T10:00:00' }],
    };
    await scenario(t, { tab: 'domain', value: 'example.test', sources: ['virustotal', 'zoomeye'], respond: (id) => (id === 'virustotal' ? { virustotal: NOT_FOUND } : { zoomeye: ZOOMEYE }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['VirusTotal', 'no-findings'], ['ZoomEye', 'findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Có kết quả');
    });
    await scenario(t, { tab: 'domain', value: 'example.test', sources: ['virustotal', 'rdap'], respond: (id) => (id === 'virustotal' ? { virustotal: NOT_FOUND } : { rdap: { error: 'RDAP upstream timeout' } }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['RDAP', 'error'], ['VirusTotal', 'no-findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Lỗi tra cứu');
    });
});

test('trang thật: VirusTotal chưa có bản ghi thì banner verdict nói "chưa có bản ghi" (không đủ dữ liệu), thẻ và banner cùng một ý', { timeout: 120000 }, async (t) => {
    await scenario(t, { tab: 'ip', value: '203.0.113.9', sources: ['virustotal'], respond: () => ({ virustotal: NOT_FOUND }) }, async (dom, res) => {
        assert.deepStrictEqual(tabsOf(dom), [['VirusTotal', 'no-findings']], JSON.stringify(dom.tabs));
        const banner = await bannerOf(res.page);
        assert.ok(banner, 'phải có banner verdict');
        assert.strictEqual(banner.level, 'insufficient');
        assert.deepStrictEqual(banner.signals.map((s) => [s.state, s.text]), [['unknown', 'Chưa có bản ghi']]);
    });
});
