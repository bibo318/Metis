'use strict';
// Trang chính THẬT trên Chromium (Playwright) với backend giả: dữ liệu của Netlas, ZoomEye (tab tên miền) và ThreatActorUsernames (tab từ khóa) phải thành thẻ
// nằm đúng tab của nguồn. Trước đây backend có truy vấn ba nguồn này nhưng app.js không có bộ dựng thẻ, nên dù nguồn trả kết quả thì khối giữ chỗ vẫn thành
// "<nguồn> - Không có dữ liệu" và dữ liệu bị bỏ rơi. Tự bỏ qua khi thiếu Playwright hoặc Chromium.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..', '..');
const FRONTEND = path.join(ROOT, 'frontend');
const ORIGIN = 'http://metis.test';
const TYPES = {
    '.html': 'text/html; charset=utf-8', '.js': 'application/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
    '.json': 'application/json', '.png': 'image/png', '.ico': 'image/x-icon', '.webmanifest': 'application/manifest+json',
};
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function loadPlaywright() {
    try { return require('playwright'); } catch (_) { return null; }
}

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

// Mở trang, vào tab `tab`, chọn đúng các nguồn `sources`, tra `value`, đợi mọi nguồn trả lời rồi đọc DOM kết quả.
async function search(t, { tab, sources, value, respond, keys = {} }) {
    const pw = loadPlaywright();
    if (!pw) { t.skip('chưa có Playwright (đặt NODE_PATH tới thư mục node_modules có playwright)'); return null; }
    let browser;
    try {
        browser = await pw.chromium.launch({ args: ['--no-sandbox'] });
    } catch (err) {
        t.skip(`không khởi chạy được Chromium: ${String(err.message).split('\n')[0]}`);
        return null;
    }
    try {
        const context = await browser.newContext({ viewport: { width: 1400, height: 900 } });
        await context.addInitScript((stored) => {
            try { for (const [name, v] of Object.entries(stored)) localStorage.setItem(name, v); } catch (_) { /* không có localStorage */ }
        }, { ioc_netlas_key: 'k', ioc_zoomeye_key: 'k', ...keys });
        const page = await context.newPage();
        const errors = [];
        const asked = [];
        page.on('pageerror', (e) => errors.push(String(e).split('\n')[0]));
        await page.route('**/*', async (route) => {
            const request = route.request();
            const url = new URL(request.url());
            if (url.origin !== ORIGIN) return route.abort();
            if (url.pathname.startsWith('/api/')) {
                let body = {};
                if (url.pathname === `/api/query/${tab}`) {
                    const sent = JSON.parse(request.postData() || '{}');
                    const id = (sent.sources || [])[0];
                    asked.push(id);
                    body = { indicator: sent.indicator, type: tab, ...respond(id, sent) };
                } else if (url.pathname === '/api/auth/me') {
                    body = { id: 'workstation_user', username: 'local_analyst', role: 'admin' };
                } else if (url.pathname === '/api/meta/tags' || url.pathname === '/api/meta/malware') {
                    body = [];
                }
                return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
            }
            const file = path.join(FRONTEND, url.pathname === '/' ? 'index.html' : url.pathname.slice(1));
            if (!file.startsWith(FRONTEND) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) return route.fulfill({ status: 404, body: 'not found' });
            return route.fulfill({ status: 200, contentType: TYPES[path.extname(file)] || 'application/octet-stream', body: fs.readFileSync(file) });
        });
        await page.goto(`${ORIGIN}/`);
        await page.waitForLoadState('networkidle');
        await sleep(500);
        const click = (selector) => page.evaluate((sel) => { const el = document.querySelector(sel); if (el) el.click(); return !!el; }, selector);
        await click('.nav-item[data-tab="ioc-search"]');
        await page.waitForFunction((id) => document.getElementById(id), `ioc-tab-${tab}`, { timeout: 15000 });
        await click(`#ioc-tab-${tab}`);
        await sleep(400);
        const offered = await page.evaluate(() => Array.from(document.querySelectorAll('#source-checkboxes input[type=checkbox]')).map((cb) => cb.dataset.source));
        for (const id of sources) assert.ok(offered.includes(id), `thiếu nguồn ở tab ${tab}: ${id} (có: ${offered})`);
        await page.evaluate((want) => {
            document.querySelectorAll('#source-checkboxes input[type=checkbox]').forEach((cb) => {
                const on = want.includes(cb.dataset.source);
                if (cb.checked !== on) { cb.checked = on; cb.dispatchEvent(new Event('change', { bubbles: true })); }
            });
        }, sources);
        await page.evaluate((v) => { document.getElementById('ioc-input').value = v; }, value);
        await click('#btn-search');
        await page.waitForFunction(() => document.querySelector('#results-container .result-block'), null, { timeout: 15000 });
        const t0 = Date.now();
        while (asked.length < sources.length && Date.now() - t0 < 15000) await sleep(50);
        await page.waitForFunction(() => !document.querySelector('#results-container .pending-intel-card:not(.no-data-placeholder):not(.error-placeholder)'), null, { timeout: 15000 });
        await sleep(600);
        const dom = await page.evaluate(() => {
            const entry = document.querySelector('#results-container .result-block');
            const clean = (s) => String(s || '').replace(/\s+/g, ' ').trim();
            return {
                tabs: Array.from(entry.querySelectorAll('.result-source-tab')).map((b) => ({ source: b.dataset.source, status: b.dataset.status, label: clean(b.textContent) })),
                placeholders: Array.from(entry.querySelectorAll('.pending-intel-card')).map((el) => ({ id: el.id, title: clean(el.querySelector('h3')?.textContent), classes: el.className })),
                cards: Array.from(entry.querySelectorAll('.intel-card:not(.pending-intel-card)')).map((el) => ({
                    title: clean(el.querySelector('h3')?.textContent), source: el.dataset.source, text: clean(el.innerText), html: el.querySelector('.intel-card-body')?.innerHTML || '',
                    rows: el.querySelectorAll('table tbody tr').length, images: el.querySelectorAll('img').length, scripts: el.querySelectorAll('script').length,
                    headers: Array.from(el.querySelectorAll('th')).map((th) => clean(th.textContent)),
                })),
                pwned: window.__pwned === 1,
            };
        });
        return { dom, errors, asked, browser };
    } catch (err) {
        await browser.close();
        throw err;
    }
}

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
