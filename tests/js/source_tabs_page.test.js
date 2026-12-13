'use strict';
// Trang chính THẬT trên Chromium (Playwright) với backend giả, tab tên miền: các khối giữ chỗ "Đang tải / Lỗi / Không có dữ liệu" của nhiều nguồn phải
// (1) nằm đúng tab của nguồn và gọi nguồn bằng nhãn dễ đọc, không phải id thô, ở cả ba trạng thái; (2) khi thẻ thật về thì nằm cùng tab với khối giữ chỗ vừa biến mất.
// Trước đây "tip", "rdap", "crtsh"... không khớp luật tab nào nên mỗi trạng thái nở thành một tab riêng ("Đang tải tip...", "tip - Lỗi").
// Tự bỏ qua khi thiếu Playwright hoặc Chromium.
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

const lines = fs.readFileSync(path.join(FRONTEND, 'app.js'), 'utf8').split('\n');
function extract(header, closing = '    };') {
    const start = lines.findIndex((l) => l === header);
    assert.ok(start > 0, `không thấy trong app.js: ${header}`);
    let end = start + 1;
    while (lines[end] !== closing) end++;
    return lines.slice(start, end + 1).join('\n');
}
// Thứ tự tab trên trang: trạng thái, rồi thứ hạng trong RESULT_SOURCE_ORDER (tab lạ xếp cuối), rồi nhãn hiển thị.
const { ORDER, format } = new Function(`${extract('    const RESULT_SOURCE_ORDER = [', '    ];')}\n${extract('    const SOURCE_DISPLAY_NAMES = {')}\n${extract('    const formatResultSourceLabel = (sourceName) => {')}\nreturn { ORDER: RESULT_SOURCE_ORDER, format: formatResultSourceLabel };`)();
const rankOf = (tab) => { const i = ORDER.indexOf(tab); return i === -1 ? ORDER.length : i; };
const byRankThenLabel = (a, b) => rankOf(a) - rankOf(b) || format(a).localeCompare(format(b));

function loadPlaywright() {
    try { return require('playwright'); } catch (_) { return null; }
}

// id nguồn → [tab, nhãn hiển thị]. Viết tay, độc lập với bảng trong app.js, để bài này bắt cả lỗi của bảng.
const EXPECT = {
    tip: ['Kaspersky TIP', 'Kaspersky TIP'],
    cb: ['CyberBriefing', 'CyberBriefing'],
    rdap: ['RDAP', 'RDAP'],
    crtsh: ['crt.sh', 'crt.sh'],
    misp: ['MISP Intelligence', 'MISP Intelligence'],
    tweetfeed: ['TweetFeed', 'TweetFeed'],
    archive: ['Internet Archive', 'Internet Archive'],
    reputation_feeds: ['Reputation Feeds', 'Nguồn danh tiếng'],
    netlas: ['Netlas', 'Netlas'],
    zoomeye: ['ZoomEye', 'ZoomEye'],
};
const CHOSEN = Object.keys(EXPECT);
const RDAP_FOUND = {
    source: 'RDAP', domain: 'example.com', registered_domain: 'example.com', service_url: 'https://lookup.icann.org/en/lookup?name=example.com', found: true,
    rdap_server: 'rdap.verisign.com', created: '1995-08-14T04:00:00Z', expires: '2027-08-13T04:00:00Z', updated: '2026-08-14T08:01:43Z', status: ['client transfer prohibited'],
    registrar: 'Example Registrar, Inc.', registrar_iana_id: '292', abuse_email: '', abuse_phone: '', nameservers: ['ns1.example.net', 'ns2.example.net'], dnssec: false, age_days: 11443,
};

async function open(t) {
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
        // Nguồn cần khóa (tip, cb, zoomeye) hoặc cần URL MISP chỉ được tick khi đã cấu hình: đặt giá trị giả trước khi trang chạy.
        await context.addInitScript(() => {
            try {
                const keys = { ioc_tip_key: 'k', ioc_cb_key: 'k', ioc_zoomeye_key: 'k', ioc_misp_key: 'k', ioc_misp_url: 'https://misp.example' };
                for (const [name, value] of Object.entries(keys)) localStorage.setItem(name, value);
            } catch (_) { /* không có localStorage: bài sẽ tự báo thiếu nguồn */ }
        });
        const page = await context.newPage();
        const errors = [];
        const asked = [];
        // Yêu cầu tra cứu bị giữ lại tới khi test mở cổng, để đọc được trạng thái "Đang tải" ổn định.
        const state = { release: null, gate: null };
        state.arm = () => { state.gate = new Promise((resolve) => { state.release = resolve; }); };
        state.arm();
        page.on('pageerror', (e) => errors.push(String(e).split('\n')[0]));
        await page.route('**/*', async (route) => {
            const request = route.request();
            const url = new URL(request.url());
            if (url.origin !== ORIGIN) return route.abort();
            if (url.pathname.startsWith('/api/')) {
                let status = 200;
                let body = {};
                if (url.pathname === '/api/query/domain') {
                    const sent = JSON.parse(request.postData() || '{}');
                    const id = (sent.sources || [])[0];
                    asked.push(id);
                    await state.gate;
                    // tip: lỗi HTTP; rdap: có thẻ thật; mọi nguồn khác: trả rỗng (không thẻ nào).
                    if (id === 'tip') { status = 500; body = { detail: 'upstream down' }; }
                    else if (id === 'rdap') body = { indicator: sent.indicator, type: 'domain', rdap: RDAP_FOUND };
                    else body = { indicator: sent.indicator, type: 'domain' };
                } else if (url.pathname === '/api/auth/me') {
                    body = { id: 'workstation_user', username: 'local_analyst', role: 'admin' };
                } else if (url.pathname === '/api/meta/tags' || url.pathname === '/api/meta/malware') {
                    body = [];
                }
                return route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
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
        await page.waitForFunction(() => document.getElementById('ioc-tab-domain'), null, { timeout: 15000 });
        await click('#ioc-tab-domain');
        await sleep(400);
        const sourceIds = await page.evaluate(() => Array.from(document.querySelectorAll('#source-checkboxes input[type=checkbox]')).map((cb) => cb.dataset.source));
        // Đọc DOM kết quả: tab (chip), khối giữ chỗ và thẻ.
        const read = () => page.evaluate(() => {
            const entry = document.querySelector('#results-container .result-block');
            const clean = (s) => String(s || '').replace(/\s+/g, ' ').trim();
            return {
                tabs: Array.from(entry.querySelectorAll('.result-source-tab')).map((b) => ({ source: b.dataset.source, status: b.dataset.status, label: clean(b.textContent) })),
                placeholders: Array.from(entry.querySelectorAll('.pending-intel-card')).map((el) => ({
                    id: el.id, tab: el.dataset.tabName, source: el.dataset.source, title: clean(el.querySelector('h3')?.textContent), text: clean(el.innerText),
                    classes: el.className, shown: el.style.display !== 'none',
                })),
                cards: Array.from(entry.querySelectorAll('.intel-card:not(.pending-intel-card)')).map((el) => ({ title: clean(el.querySelector('h3')?.textContent), source: el.dataset.source })),
                text: clean(entry.innerText),
            };
        });
        return { browser, page, errors, asked, state, click, sourceIds, read, sleep };
    } catch (err) {
        await browser.close();
        throw err;
    }
}

test('trang chính thật: khối giữ chỗ nằm đúng tab và mang nhãn dễ đọc ở cả ba trạng thái, thẻ thật về cùng tab', { timeout: 180000 }, async (t) => {
    const env = await open(t);
    if (!env) return;
    const { browser, page, errors, asked, state, click, sourceIds, read } = env;
    try {
        for (const id of CHOSEN) assert.ok(sourceIds.includes(id), `thiếu nguồn ở tab tên miền: ${id} (có: ${sourceIds})`);
        await page.evaluate((want) => {
            document.querySelectorAll('#source-checkboxes input[type=checkbox]').forEach((cb) => {
                const on = want.includes(cb.dataset.source);
                if (cb.checked !== on) { cb.checked = on; cb.dispatchEvent(new Event('change', { bubbles: true })); }
            });
        }, CHOSEN);
        await page.evaluate(() => { document.getElementById('ioc-input').value = 'example.com'; });
        await click('#btn-search');
        await page.waitForFunction(() => document.querySelector('#results-container .result-block'), null, { timeout: 15000 });
        const t0 = Date.now();
        while (asked.length < CHOSEN.length && Date.now() - t0 < 15000) await sleep(50);
        assert.deepStrictEqual([...asked].sort(), [...CHOSEN].sort(), 'mỗi nguồn được hỏi bằng một yêu cầu riêng');
        await sleep(300);

        // ── Đang tải (mọi yêu cầu còn bị giữ) ──
        let dom = await read();
        const expectedTabs = [...new Set(CHOSEN.map((id) => EXPECT[id][0]))].sort();
        assert.deepStrictEqual(dom.tabs.map((x) => x.source).sort(), expectedTabs, `tab khi đang tải: ${JSON.stringify(dom.tabs)}`);
        assert.ok(dom.tabs.every((x) => x.status === 'processing'), `mọi tab phải "đang xử lý": ${JSON.stringify(dom.tabs)}`);
        assert.strictEqual(dom.placeholders.length, CHOSEN.length);
        for (const id of CHOSEN) {
            const [tab, label] = EXPECT[id];
            const ph = dom.placeholders.find((p) => p.id === `ph-0-${id}`);
            assert.ok(ph, `thiếu khối giữ chỗ của ${id}`);
            assert.strictEqual(ph.tab, tab, `${id}: tab của khối giữ chỗ`);
            assert.strictEqual(ph.source, tab, `${id}: tab mà thanh điều hướng gán cho khối`);
            assert.strictEqual(ph.title, `Đang tải ${label}...`, id);
        }
        assert.ok(!/Đang tải (tip|cb|rdap|crtsh|misp|tweetfeed|archive|reputation_feeds|netlas|zoomeye)\b/.test(dom.text), `còn id thô trong trang: ${dom.text}`);
        // Thứ tự: tab theo thứ hạng của tab (không phải của chữ trên khối giữ chỗ), và các khối giữ chỗ cũng xếp theo thứ hạng đó.
        assert.deepStrictEqual(dom.tabs.map((x) => x.source), [...expectedTabs].sort(byRankThenLabel), 'thứ tự tab khi đang tải');
        assert.deepStrictEqual(dom.placeholders.map((p) => p.tab),
            CHOSEN.map((id) => EXPECT[id]).sort((a, b) => rankOf(a[0]) - rankOf(b[0]) || `Đang tải ${a[1]}...`.localeCompare(`Đang tải ${b[1]}...`)).map((x) => x[0]), 'thứ tự khối giữ chỗ khi đang tải');
        assert.ok(!dom.tabs.some((x) => /\.\.\.| - /.test(x.source)), `tab mang chữ trên khối giữ chỗ: ${JSON.stringify(dom.tabs)}`);

        // ── Trả lời xong: tip lỗi HTTP, rdap có thẻ thật, còn lại rỗng ──
        state.release();
        await page.waitForFunction(() => document.querySelector('#results-container .result-block')
            && !document.querySelector('#results-container .pending-intel-card:not(.no-data-placeholder):not(.error-placeholder)'), null, { timeout: 15000 });
        await sleep(600);
        dom = await read();
        const tabStatus = Object.fromEntries(dom.tabs.map((x) => [x.source, x.status]));
        assert.deepStrictEqual(dom.tabs.map((x) => x.source).sort(), expectedTabs, `tab sau khi trả lời: ${JSON.stringify(dom.tabs)}`);
        assert.strictEqual(new Set(dom.tabs.map((x) => x.source)).size, dom.tabs.length, 'không được có hai tab trùng tên');
        // Có kết quả (RDAP) lên đầu, rồi các tab trống theo thứ hạng, lỗi (Kaspersky TIP) cuối.
        const emptyTabs = expectedTabs.filter((tab) => tab !== 'RDAP' && tab !== 'Kaspersky TIP').sort(byRankThenLabel);
        assert.deepStrictEqual(dom.tabs.map((x) => x.source), ['RDAP', ...emptyTabs, 'Kaspersky TIP'], 'thứ tự tab sau khi trả lời');
        assert.strictEqual(tabStatus['Kaspersky TIP'], 'error');
        assert.strictEqual(tabStatus.RDAP, 'findings');
        for (const id of CHOSEN.filter((x) => x !== 'tip' && x !== 'rdap')) assert.strictEqual(tabStatus[EXPECT[id][0]], 'no-findings', id);

        // Khối lỗi và khối "không có dữ liệu" gọi nguồn bằng nhãn, nằm đúng tab.
        const byId = (id) => dom.placeholders.find((p) => p.id === `ph-0-${id}`);
        assert.ok(byId('tip').classes.includes('error-placeholder'));
        assert.strictEqual(byId('tip').title, 'Kaspersky TIP - Lỗi');
        assert.ok(byId('tip').text.includes('upstream down'), byId('tip').text);
        assert.strictEqual(byId('tip').source, 'Kaspersky TIP');
        for (const id of CHOSEN.filter((x) => x !== 'tip' && x !== 'rdap')) {
            const [tab, label] = EXPECT[id];
            assert.ok(byId(id).classes.includes('no-data-placeholder'), id);
            assert.strictEqual(byId(id).title, `${label} - Không có dữ liệu`, id);
            assert.strictEqual(byId(id).source, tab, id);
        }
        // Thẻ thật của RDAP nằm ở chính tab mà khối giữ chỗ đã chiếm, và khối giữ chỗ đã biến mất.
        assert.strictEqual(byId('rdap'), undefined, 'khối giữ chỗ RDAP phải bị gỡ khi thẻ thật về');
        const rdapCards = dom.cards.filter((c) => c.title.startsWith('RDAP'));
        assert.strictEqual(rdapCards.length, 1, JSON.stringify(dom.cards));
        assert.strictEqual(rdapCards[0].source, 'RDAP');
        assert.ok(!/(^| )(tip|cb|rdap|crtsh|misp|tweetfeed|archive|reputation_feeds|netlas|zoomeye) - /.test(dom.text), `còn id thô trong trang: ${dom.text}`);

        assert.deepStrictEqual(errors, [], `lỗi JavaScript:\n${errors.join('\n')}`);
    } finally {
        await browser.close();
    }
});
