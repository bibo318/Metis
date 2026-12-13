'use strict';
// Nút "Tín hiệu khai thác" trong dòng kết quả của tab PoC/KEV, chạy trên trang chính THẬT (Chromium) với backend giả: chỉ dòng có mã CVE hợp lệ mới có nút,
// bấm lần đầu mới hỏi backend (một lần, kể cả khi bấm dồn), các lần sau chỉ ẩn/hiện, lỗi thì lần bấm kế tiếp thử lại, dữ liệu độc hại không chạy được,
// và khung không làm vỡ bố cục ở màn hình hẹp. Hàm dựng HTML có test riêng ở cve_signals_render.test.js.
// Không có Playwright hay Chromium thì bài này tự bỏ qua; muốn chạy thì đặt NODE_PATH tới thư mục node_modules có `playwright`.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const FRONTEND = path.join(__dirname, '..', '..', 'frontend');
const ORIGIN = 'http://metis.test';
const TYPES = {
    '.html': 'text/html; charset=utf-8', '.js': 'application/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
    '.json': 'application/json', '.png': 'image/png', '.ico': 'image/x-icon', '.webmanifest': 'application/manifest+json', '.svg': 'image/svg+xml',
};
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const loadPlaywright = () => { try { return require('playwright'); } catch (_) { return null; } };

const ROWS = [
    { cve: 'CVE-2024-3400', desc: 'PAN-OS GlobalProtect command injection', severity: 'CRITICAL', kev: true, poc: ['https://github.com/example/poc-3400'], nuclei: [], msf: [], edb: [], vulhub: [] },
    { cve: 'CVE-2099-0001', desc: 'Một lỗ hổng chưa có tín hiệu nào', severity: 'LOW', kev: false, poc: [], nuclei: [], msf: [], edb: [], vulhub: [] },
    { cve: 'GHSA-xxxx-yyyy-zzzz', desc: 'Không phải mã CVE nên không có nút', severity: 'MEDIUM', kev: false, poc: [], nuclei: [], msf: [], edb: [], vulhub: [] },
];

const SIGNALS_ZERO_DAY = {
    cve: 'CVE-2024-3400', stage: 'zero_day_suspected', kev_lag_days: 0, evidence: ['kev', 'kev_at_disclosure', 'ssvc_active', 'honeypot', 'poc_public'],
    local: { loaded: true, kev: { date_added: '2024-04-12', due_date: '2024-04-19', ransomware: false, vendor: 'Palo Alto Networks', product: 'PAN-OS', name: 'x' }, epss: { score: 0.99999, percentile: 1 },
             pocs: { github: 1, nuclei: 0, metasploit: 0, exploit_db: 0, vulhub: 0, total: 1 }, published: '2024-04-12' },
    cve_services: { found: true, url: 'https://www.cve.org/CVERecord?id=CVE-2024-3400', published: '2024-04-12', ssvc: { exploitation: 'active', automatable: 'yes', technical_impact: 'total' }, kev_added: '2024-04-12' },
    msrc: { found: false }, circl: { found: true, url: 'https://vulnerability.circl.lu/vuln/CVE-2024-3400', exploited: { count: 160, latest: '2026-12-08', honeypot: true, latest_honeypot: '2026-12-08' }, proof_of_concept: { count: 77 }, seen: { count: 175 } },
    errors: {}, generated_at: '2026-12-13T08:00:00Z',
};
const SIGNALS_NONE = {
    cve: 'CVE-2099-0001', stage: 'no_signal', kev_lag_days: null, evidence: [], local: { loaded: true, kev: null, epss: null, pocs: { total: 0 }, published: '' },
    cve_services: { found: false }, msrc: { found: false }, circl: { found: false }, errors: {}, generated_at: '2026-12-13T08:00:00Z',
};

// opts.signals(cve, attempt) → { status, body, delay } ; opts.rows = các dòng backend giả trả cho /api/poc/search.
async function openPoc(t, opts = {}) {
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
        const context = await browser.newContext({ viewport: opts.viewport || { width: 1400, height: 900 } });
        const page = await context.newPage();
        const errors = [];
        const signalCalls = [];
        page.on('pageerror', (e) => errors.push(String(e).split('\n')[0]));
        await page.route('**/*', async (route) => {
            const url = new URL(route.request().url());
            if (url.origin !== ORIGIN) return route.abort();
            if (url.pathname.startsWith('/api/')) {
                let status = 200;
                let body = {};
                let delay = 0;
                const signalId = (url.pathname.match(/^\/api\/cve\/signals\/(.+)$/) || [])[1];
                if (url.pathname === '/api/auth/me') body = { id: 'workstation_user', username: 'local_analyst', role: 'admin' };
                else if (url.pathname === '/api/meta/tags' || url.pathname === '/api/meta/malware') body = [];
                else if (url.pathname === '/api/poc/stats') body = { total_cves: 3, with_pocs: 1, kev_count: 1 };
                else if (url.pathname === '/api/poc/trending') body = { results: [] };
                else if (url.pathname === '/api/poc/search') body = { total: (opts.rows || ROWS).length, results: opts.rows || ROWS };
                else if (signalId) {
                    const attempt = signalCalls.filter((c) => c.id === signalId).length + 1;
                    signalCalls.push({ id: signalId, url: url.pathname + url.search, headers: route.request().headers() });
                    ({ status = 200, body = {}, delay = 0 } = opts.signals(decodeURIComponent(signalId), attempt));
                }
                if (delay) await sleep(delay);
                return route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
            }
            const file = path.join(FRONTEND, url.pathname === '/' ? 'index.html' : url.pathname.slice(1));
            if (!file.startsWith(FRONTEND) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) return route.fulfill({ status: 404, body: 'not found' });
            return route.fulfill({ status: 200, contentType: TYPES[path.extname(file)] || 'application/octet-stream', body: fs.readFileSync(file) });
        });
        await page.goto(`${ORIGIN}/`);
        await page.waitForLoadState('networkidle');
        await sleep(500);
        await page.evaluate(() => document.querySelector('.nav-item[data-tab="poc-index"]').click());
        await page.waitForFunction(() => { const el = document.getElementById('poc-search-input'); return el && el.offsetParent !== null; }, null, { timeout: 15000 });
        await page.evaluate(() => {
            const input = document.getElementById('poc-search-input');
            input.value = 'CVE';
            input.dispatchEvent(new Event('input', { bubbles: true }));
        });
        await page.waitForSelector('#poc-search-rows .poc-result-row', { timeout: 15000 });
        const toggle = (cve) => page.evaluate((id) => { const b = document.querySelector(`.poc-signals-toggle[data-cve="${id}"]`); if (b) b.click(); return !!b; }, cve);
        const panel = (cve) => page.evaluate((id) => {
            const button = document.querySelector(`.poc-signals-toggle[data-cve="${id}"]`);
            const el = button ? button.closest('.poc-result-row').querySelector('.poc-signals') : null;
            if (!el) return null;
            const box = el.getBoundingClientRect();
            return {
                hidden: el.hidden, state: el.dataset.state || '', expanded: button.getAttribute('aria-expanded'), text: el.innerText.replace(/\s+/g, ' ').trim(),
                banner: (el.querySelector('.poc-signal-banner strong') || {}).textContent || '', bannerClass: (el.querySelector('.poc-signal-banner') || {}).className || '',
                rows: Array.from(el.querySelectorAll('.poc-signal-source')).map((r) => `${r.className}|${r.innerText.replace(/\s+/g, ' ').trim()}`),
                links: Array.from(el.querySelectorAll('a')).map((a) => ({ href: a.getAttribute('href'), target: a.target, rel: a.rel })),
                images: el.querySelectorAll('img').length, scripts: el.querySelectorAll('script').length, width: box.width, right: box.right, innerWidth: window.innerWidth,
                overflowX: document.documentElement.scrollWidth > document.documentElement.clientWidth, pwned: window.__pwned === 1,
            };
        }, cve);
        return { browser, page, errors, signalCalls, toggle, panel };
    } catch (err) {
        await browser.close();
        throw err;
    }
}

test('chỉ dòng có mã CVE hợp lệ mới có nút; khung ẩn sẵn và chưa hỏi backend', { timeout: 90000 }, async (t) => {
    const env = await openPoc(t, { signals: () => ({ body: SIGNALS_NONE }) });
    if (!env) return;
    try {
        const info = await env.page.evaluate(() => Array.from(document.querySelectorAll('#poc-search-rows .poc-result-row')).map((row) => {
            const button = row.querySelector('.poc-signals-toggle');
            const panel = row.querySelector('.poc-signals');
            return {
                cve: row.querySelector('.poc-cve-id').dataset.cve, button: button ? button.dataset.cve : null, text: button ? button.textContent.trim() : '',
                expanded: button ? button.getAttribute('aria-expanded') : null, hidden: panel ? panel.hidden : null, display: panel ? getComputedStyle(panel).display : null,
            };
        }));
        assert.deepStrictEqual(info.map((r) => [r.cve, r.button]), [['CVE-2024-3400', 'CVE-2024-3400'], ['CVE-2099-0001', 'CVE-2099-0001'], ['GHSA-xxxx-yyyy-zzzz', null]]);
        assert.strictEqual(info[0].text.toLowerCase(), 'tín hiệu khai thác');
        assert.deepStrictEqual([info[0].expanded, info[0].hidden, info[0].display], ['false', true, 'none']);
        assert.strictEqual(info[2].hidden, null, 'dòng không phải CVE không có khung');
        assert.strictEqual(env.signalCalls.length, 0, 'chưa bấm thì không được hỏi backend');
        assert.deepStrictEqual(env.errors, []);
    } finally {
        await env.browser.close();
    }
});

test('bấm lần đầu hỏi đúng một lần và hiện giai đoạn; bấm tiếp chỉ ẩn/hiện, không hỏi lại', { timeout: 90000 }, async (t) => {
    const env = await openPoc(t, { signals: (cve) => ({ body: cve === 'CVE-2024-3400' ? SIGNALS_ZERO_DAY : SIGNALS_NONE }) });
    if (!env) return;
    try {
        assert.strictEqual(await env.toggle('CVE-2024-3400'), true);
        await env.page.waitForFunction(() => document.querySelector('.poc-signals[data-state="done"]'), null, { timeout: 10000 });
        const open = await env.panel('CVE-2024-3400');
        assert.strictEqual(open.hidden, false);
        assert.strictEqual(open.expanded, 'true');
        assert.strictEqual(open.banner, 'Nghi zero-day: bị khai thác ngay khi công bố');
        assert.match(open.bannerClass, /is-zero-day/);
        assert.match(open.text, /KEV ghi nhận ngay trong ngày công bố/);
        assert.match(open.text, /Honeypot của Shadowserver đã thấy khai thác/);
        assert.deepStrictEqual(open.rows.map((r) => r.split('|')[0]), ['poc-signal-source is-ok', 'poc-signal-source is-ok', 'poc-signal-source is-empty', 'poc-signal-source is-ok']);
        assert.deepStrictEqual(open.links, [
            { href: 'https://www.cve.org/CVERecord?id=CVE-2024-3400', target: '_blank', rel: 'noopener noreferrer' },
            { href: 'https://vulnerability.circl.lu/vuln/CVE-2024-3400', target: '_blank', rel: 'noopener noreferrer' },
        ]);
        assert.ok(open.width > 300, `khung quá hẹp: ${open.width}`);
        assert.strictEqual(env.signalCalls.length, 1);
        assert.strictEqual(env.signalCalls[0].url, '/api/cve/signals/CVE-2024-3400');

        await env.toggle('CVE-2024-3400');
        const closed = await env.panel('CVE-2024-3400');
        assert.deepStrictEqual([closed.hidden, closed.expanded], [true, 'false']);
        await env.toggle('CVE-2024-3400');
        const reopened = await env.panel('CVE-2024-3400');
        assert.deepStrictEqual([reopened.hidden, reopened.expanded, reopened.banner], [false, 'true', 'Nghi zero-day: bị khai thác ngay khi công bố']);
        assert.strictEqual(env.signalCalls.length, 1, 'ẩn/hiện không được hỏi lại backend');

        // Mỗi dòng giữ khung riêng: mở CVE thứ hai không động tới CVE thứ nhất.
        await env.toggle('CVE-2099-0001');
        await env.page.waitForFunction(() => document.querySelectorAll('.poc-signals[data-state="done"]').length === 2, null, { timeout: 10000 });
        const second = await env.panel('CVE-2099-0001');
        assert.strictEqual(second.banner, 'Chưa thấy tín hiệu khai thác');
        assert.match(second.text, /không có nghĩa là an toàn/);
        assert.match(second.bannerClass, /is-none/);
        assert.deepStrictEqual((await env.panel('CVE-2024-3400')).hidden, false);
        assert.strictEqual(env.signalCalls.length, 2);
        assert.deepStrictEqual(env.errors, []);
    } finally {
        await env.browser.close();
    }
});

test('bấm dồn khi đang tải chỉ gửi một yêu cầu', { timeout: 90000 }, async (t) => {
    const env = await openPoc(t, { signals: () => ({ body: SIGNALS_ZERO_DAY, delay: 600 }) });
    if (!env) return;
    try {
        await env.toggle('CVE-2024-3400');
        await env.toggle('CVE-2024-3400');
        await env.toggle('CVE-2024-3400');
        const loading = await env.panel('CVE-2024-3400');
        assert.strictEqual(loading.state, 'loading');
        assert.strictEqual(loading.text, 'Đang hỏi CISA, Microsoft và CIRCL...');
        await env.page.waitForFunction(() => document.querySelector('.poc-signals[data-state="done"]'), null, { timeout: 10000 });
        assert.strictEqual(env.signalCalls.length, 1, 'bấm dồn không được sinh thêm yêu cầu');
        assert.strictEqual((await env.panel('CVE-2024-3400')).hidden, false);
        assert.deepStrictEqual(env.errors, []);
    } finally {
        await env.browser.close();
    }
});

test('lỗi HTTP hiện thông báo và lần bấm kế tiếp thử lại (không bị kẹt ở trạng thái lỗi)', { timeout: 90000 }, async (t) => {
    const env = await openPoc(t, { signals: (cve, attempt) => (attempt === 1 ? { status: 500, body: { detail: 'boom' } } : { body: SIGNALS_ZERO_DAY }) });
    if (!env) return;
    try {
        await env.toggle('CVE-2024-3400');
        await env.page.waitForFunction(() => document.querySelector('.poc-signals[data-state="error"]'), null, { timeout: 10000 });
        const failed = await env.panel('CVE-2024-3400');
        assert.strictEqual(failed.hidden, false);
        assert.match(failed.text, /^Không lấy được tín hiệu khai thác: HTTP 500\. Bấm lại để thử lại\.$/);
        assert.strictEqual(failed.banner, '');

        await env.toggle('CVE-2024-3400');
        await env.page.waitForFunction(() => document.querySelector('.poc-signals[data-state="done"]'), null, { timeout: 10000 });
        const recovered = await env.panel('CVE-2024-3400');
        assert.strictEqual(recovered.banner, 'Nghi zero-day: bị khai thác ngay khi công bố');
        assert.strictEqual(recovered.hidden, false);
        assert.strictEqual(env.signalCalls.length, 2);
        assert.deepStrictEqual(env.errors, []);
    } finally {
        await env.browser.close();
    }
});

test('phản hồi không phải đối tượng JSON được coi là lỗi, không làm trang vỡ', { timeout: 90000 }, async (t) => {
    for (const body of [[], 'text', null, 5]) {
        const env = await openPoc(t, { signals: () => ({ body }) });
        if (!env) return;
        try {
            await env.toggle('CVE-2024-3400');
            await env.page.waitForFunction(() => document.querySelector('.poc-signals[data-state="error"]'), null, { timeout: 10000 });
            assert.match((await env.panel('CVE-2024-3400')).text, /^Không lấy được tín hiệu khai thác: phản hồi không hợp lệ\. Bấm lại để thử lại\.$/, JSON.stringify(body));
            assert.deepStrictEqual(env.errors, []);
        } finally {
            await env.browser.close();
        }
    }
});

test('chuỗi độc hại từ nguồn ngoài chỉ hiện dưới dạng văn bản: không tạo thẻ, không chạy script, liên kết chỉ https', { timeout: 90000 }, async (t) => {
    const evil = '<img src=x onerror="window.__pwned=1"><script>window.__pwned=1</script>';
    const hostile = JSON.parse(JSON.stringify(SIGNALS_ZERO_DAY));
    hostile.local.kev.vendor = evil;
    hostile.cve_services.url = 'javascript:window.__pwned=1';
    hostile.cve_services.ssvc.exploitation = evil;
    hostile.circl.url = 'https://vulnerability.circl.lu/x" onmouseover="window.__pwned=1';
    hostile.circl.exploited.latest = evil;
    hostile.errors = { msrc: evil };
    hostile.msrc = null;
    hostile.generated_at = evil;
    hostile.evidence.push(evil);
    const env = await openPoc(t, { signals: () => ({ body: hostile }) });
    if (!env) return;
    try {
        await env.toggle('CVE-2024-3400');
        await env.page.waitForFunction(() => document.querySelector('.poc-signals[data-state="done"]'), null, { timeout: 10000 });
        await sleep(300);
        const view = await env.panel('CVE-2024-3400');
        assert.strictEqual(view.images, 0, 'thẻ <img> từ dữ liệu ngoài lọt vào DOM');
        assert.strictEqual(view.scripts, 0, 'thẻ <script> từ dữ liệu ngoài lọt vào DOM');
        assert.strictEqual(view.pwned, false, 'mã từ dữ liệu ngoài đã chạy');
        assert.ok(view.text.includes('<img src=x onerror="window.__pwned=1">'), 'chuỗi độc hại phải hiện nguyên văn như văn bản');
        assert.deepStrictEqual(view.links.map((l) => l.href), ['https://vulnerability.circl.lu/x" onmouseover="window.__pwned=1'], 'chỉ liên kết https còn lại và thuộc tính không bị phá');
        const attrs = await env.page.evaluate(() => Array.from(document.querySelectorAll('.poc-signals a')).map((a) => Array.from(a.attributes).map((x) => x.name).sort().join(',')));
        assert.deepStrictEqual(attrs, ['href,rel,target'], 'dấu nháy trong địa chỉ không được sinh thêm thuộc tính (onmouseover)');
        assert.deepStrictEqual(env.errors, []);
    } finally {
        await env.browser.close();
    }
});

test('màn hình hẹp (điện thoại): khung nằm gọn trong trang, không sinh thanh cuộn ngang', { timeout: 90000 }, async (t) => {
    const env = await openPoc(t, { viewport: { width: 375, height: 800 }, signals: () => ({ body: SIGNALS_ZERO_DAY }) });
    if (!env) return;
    try {
        await env.toggle('CVE-2024-3400');
        await env.page.waitForFunction(() => document.querySelector('.poc-signals[data-state="done"]'), null, { timeout: 10000 });
        const view = await env.panel('CVE-2024-3400');
        assert.ok(view.right <= view.innerWidth + 1, `khung tràn ra ngoài màn hình: right=${view.right}, rộng=${view.innerWidth}`);
        assert.strictEqual(view.overflowX, false, 'trang có thanh cuộn ngang');
        assert.ok(view.width > 200, `khung bị ép quá hẹp: ${view.width}`);
        assert.deepStrictEqual(env.errors, []);
    } finally {
        await env.browser.close();
    }
});

test('nút bị sửa data-cve thành giá trị lạ thì không gửi yêu cầu nào', { timeout: 90000 }, async (t) => {
    const env = await openPoc(t, { signals: () => ({ body: SIGNALS_NONE }) });
    if (!env) return;
    try {
        for (const bad of ['', 'abc', 'CVE-2024-3400/../../admin', 'CVE-2024-3400?x=1', 'CVE-24-1', 'cve-2024-3400 ', '../CVE-2024-3400']) {
            const clicked = await env.page.evaluate((value) => {
                const button = document.querySelector('.poc-signals-toggle[data-cve="CVE-2024-3400"]');
                button.dataset.cve = value;
                button.click();
                const panel = button.closest('.poc-result-row').querySelector('.poc-signals');
                const result = { hidden: panel.hidden, state: panel.dataset.state || '', expanded: button.getAttribute('aria-expanded') };
                button.dataset.cve = 'CVE-2024-3400';
                return result;
            }, bad);
            assert.deepStrictEqual(clicked, { hidden: true, state: '', expanded: 'false' }, `giá trị ${JSON.stringify(bad)} không được mở khung`);
        }
        await sleep(300);
        assert.deepStrictEqual(env.signalCalls, [], 'không được gửi yêu cầu nào với mã CVE sai dạng');
        assert.deepStrictEqual(env.errors, []);
    } finally {
        await env.browser.close();
    }
});

test('chip EPSS ở dòng kết quả hiện điểm và phân vị backend gửi, bỏ qua giá trị hỏng', { timeout: 90000 }, async (t) => {
    const base = { desc: 'Mô tả', severity: 'HIGH', kev: false, poc: [], nuclei: [], msf: [], edb: [], vulhub: [] };
    const title = 'Xác suất bị khai thác trong 30 ngày tới theo EPSS (FIRST.org)';
    const rows = [
        { ...base, cve: 'CVE-2024-3400', epss: 0.97321, epss_percentile: 0.9871 },
        { ...base, cve: 'CVE-2099-0001', epss: 0.00043, epss_percentile: 0.05 },
        { ...base, cve: 'CVE-2099-0002', epss: 0.25 },
        { ...base, cve: 'CVE-2099-0003', epss: null, epss_percentile: null },
        { ...base, cve: 'CVE-2099-0004' },
        { ...base, cve: 'CVE-2099-0005', epss: '0.5', epss_percentile: 7 },
        { ...base, cve: 'CVE-2099-0006', epss: 0.5, epss_percentile: '"><img src=x onerror="window.__pwned=1">' },
    ];
    const env = await openPoc(t, { rows, signals: () => ({ body: SIGNALS_NONE }) });
    if (!env) return;
    try {
        const chips = await env.page.evaluate(() => Object.fromEntries(Array.from(document.querySelectorAll('#poc-search-rows .poc-result-row')).map((row) => [
            row.querySelector('.poc-cve-id').dataset.cve,
            Array.from(row.querySelectorAll('.poc-chip.is-epss')).map((chip) => [chip.textContent.trim(), chip.title]),
        ])));
        assert.deepStrictEqual(chips, {
            'CVE-2024-3400': [['EPSS 97.321%', `${title}; phân vị 99`]],
            'CVE-2099-0001': [['EPSS 0.043%', `${title}; phân vị 5`]],
            'CVE-2099-0002': [['EPSS 25%', title]],
            'CVE-2099-0003': [],
            'CVE-2099-0004': [],
            'CVE-2099-0005': [],
            'CVE-2099-0006': [['EPSS 50%', title]],
        });
        assert.deepStrictEqual(await env.page.evaluate(() => ({ pwned: window.__pwned === 1, images: document.querySelectorAll('#poc-search-rows img').length })), { pwned: false, images: 0 });
        assert.deepStrictEqual(env.errors, []);
    } finally {
        await env.browser.close();
    }
});
