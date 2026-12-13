'use strict';
// Trang chủ trên trang chính THẬT (Chromium) với backend giả: dải KPI và bảng "CVE Ưu Tiên Hàng Đầu" đọc đúng các trường mà /api/todays-intelligence gửi,
// mỗi nguồn lỗi riêng thì chỉ các ô của nó hiện "—" (không bị đổi thành 0), nút làm mới gọi lại, và chuỗi độc hại từ backend không chạy được.
// Hàm dựng HTML có test riêng ở home_kpi_render.test.js. Không có Playwright hay Chromium thì bài này tự bỏ qua; muốn chạy thì đặt NODE_PATH tới thư mục node_modules có `playwright`.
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

const INTEL = {
    stats: { cti_articles: 12, kev: 12, kev_last_7d: 5, pocs: 12, ransomware_victims: 30, actor_mentions: 4 },
    priority_cves: [
        { cve: 'CVE-2026-0001', priority_label: 'P1', exploit_stage: 'zero_day_suspected', sources: ['KEV', 'PoC'], poc_count: 3, epss: 0.97321, vendor: 'Acme', product: 'Gate', score: 175 },
        { cve: 'CVE-2026-0002', priority_label: 'P1', exploit_stage: 'n_day_exploited', sources: ['KEV'], poc_count: 1, epss: 0.5, vendor: 'Acme', product: '', score: 165 },
        { cve: 'CVE-2026-0003', priority_label: 'P2', exploit_stage: 'n_day_exploited', sources: ['KEV'], poc_count: 0, epss: null, vendor: '', product: 'Router', score: 60 },
        { cve: 'CVE-2026-0004', priority_label: 'P3', exploit_stage: 'n_day_poc', sources: ['PoC'], poc_count: 1, epss: 0.01, vendor: '', product: '', score: 35 },
        { cve: 'CVE-2026-0005', priority_label: 'P4', exploit_stage: '', sources: ['NVD'], poc_count: 0, epss: null, vendor: '', product: '', score: 10 },
    ],
    health: [
        { label: 'CTI', status: '3 recent', detail: '', ok: true }, { label: 'PoCIndex', status: 'loaded', detail: '', ok: true }, { label: 'KEV', status: '12 loaded', detail: '', ok: true },
        { label: 'ransomware.live', status: 'key missing', detail: '', ok: false }, { label: 'AI', status: 'not configured', detail: '', ok: false },
    ],
};
const SW_TOTALS = { CRITICAL: 7, HIGH: 21 };

// opts.intel(attempt) → { status, body } ; opts.sw(severity, attempt) → { status, body } ; opts.clock: đồng hồ giả tua được ; opts.early: trả về khi yêu cầu đầu đã đi, không đợi vẽ xong.
// Kết quả còn có thể là { abort: true } (ngắt kết nối, fetch bị từ chối), { raw: '...' } (thân trả về nguyên văn, dùng cho JSON hỏng) hoặc { delay: ms } (trả chậm).
async function openHome(t, opts = {}) {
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
        const context = await browser.newContext({ viewport: { width: 1400, height: 900 }, timezoneId: 'UTC' });
        const page = await context.newPage();
        // Giờ 1 chữ số, phút có số 0 đứng đầu: ép kiểm cả hai cách định dạng. Mặc định đóng băng giờ; opts.clock đặt đồng hồ giả có thể tua (page.clock.fastForward) cho bài hẹn giờ.
        if (opts.clock) await page.clock.install({ time: new Date('2026-12-13T09:05:00Z') });
        else await page.clock.setFixedTime(new Date('2026-12-13T09:05:00Z'));
        const errors = [];
        const calls = [];
        page.on('pageerror', (e) => errors.push(String(e).split('\n')[0]));
        await page.route('**/*', async (route) => {
            const url = new URL(route.request().url());
            if (url.origin !== ORIGIN) return route.abort();
            if (url.pathname.startsWith('/api/')) {
                let status = 200;
                let body = {};
                let raw = null;
                if (url.pathname === '/api/auth/me') body = { id: 'workstation_user', username: 'local_analyst', role: 'admin' };
                else if (url.pathname === '/api/meta/tags' || url.pathname === '/api/meta/malware') body = [];
                else if (url.pathname === '/api/todays-intelligence') {
                    const attempt = calls.filter((c) => c.kind === 'intel').length + 1;
                    calls.push({ kind: 'intel', method: route.request().method(), body: route.request().postData(), headers: route.request().headers() });
                    const result = (opts.intel || (() => ({ body: INTEL })))(attempt);
                    if (result.abort) return route.abort();
                    if (result.delay) await sleep(result.delay);
                    ({ status = 200, body = {}, raw = null } = result);
                } else if (url.pathname === '/api/software-watch/alerts') {
                    const severity = url.searchParams.get('severity') || '';
                    const attempt = calls.filter((c) => c.kind === 'sw' && c.severity === severity).length + 1;
                    calls.push({ kind: 'sw', severity, query: url.search });
                    const result = (opts.sw || ((sev) => ({ body: { alerts: [], total: SW_TOTALS[sev] ?? 0, page: 1, per_page: 10 } })))(severity, attempt);
                    if (result.abort) return route.abort();
                    ({ status = 200, body = {}, raw = null } = result);
                }
                return route.fulfill({ status, contentType: 'application/json', body: raw === null ? JSON.stringify(body) : raw });
            }
            const file = path.join(FRONTEND, url.pathname === '/' ? 'index.html' : url.pathname.slice(1));
            if (!file.startsWith(FRONTEND) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) return route.fulfill({ status: 404, body: 'not found' });
            return route.fulfill({ status: 200, contentType: TYPES[path.extname(file)] || 'application/octet-stream', body: fs.readFileSync(file) });
        });
        await page.goto(`${ORIGIN}/`);
        if (opts.early) {
            // Không đợi lần tải đầu xong (bài bấm làm mới lúc nó còn chậm): chỉ đợi tới khi yêu cầu tình báo đầu tiên đã đi.
            for (let i = 0; i < 800 && !calls.some((c) => c.kind === 'intel'); i += 1) await sleep(25);
            assert.ok(calls.some((c) => c.kind === 'intel'), 'Trang chủ phải gọi /api/todays-intelligence ngay khi mở');
        } else {
            // Ô giữ chỗ "Đang tải..." trong index.html cũng là .home-kpi-tile, nên phải đợi ô có số (.home-kpi-num) thì mới là dữ liệu đã vẽ.
            await page.waitForFunction(() => document.querySelectorAll('#home-kpi-grid .home-kpi-num').length > 0, null, { timeout: 20000 });
        }
        const read = () => page.evaluate(() => ({
            tiles: [...document.querySelectorAll('#home-kpi-grid .home-kpi-tile')].map((el) => ({
                cls: el.className.replace('home-kpi-tile', '').trim(), num: el.querySelector('.home-kpi-num').textContent, label: el.querySelector('.home-kpi-label').textContent, title: el.title,
            })),
            status: (document.getElementById('home-dash-refresh-status') || {}).textContent || '',
            rows: [...document.querySelectorAll('#home-top-cves tbody tr')].map((tr) => [...tr.children].map((td) => td.textContent.replace(/\s+/g, ' ').trim())),
            links: [...document.querySelectorAll('#home-top-cves a')].map((a) => ({ href: a.getAttribute('href'), target: a.target, rel: a.rel })),
            empty: (document.querySelector('#home-top-cves .home-top-cves-empty') || {}).textContent || '',
            visible: (() => { const box = document.getElementById('home-dashboard').getBoundingClientRect(); return getComputedStyle(document.getElementById('home-dashboard')).display !== 'none' && box.width > 0 && box.height > 0; })(),
            tileBoxes: [...document.querySelectorAll('#home-kpi-grid .home-kpi-tile')].map((el) => { const box = el.getBoundingClientRect(); return [Math.round(box.width), Math.round(box.height)]; }),
            tileTops: [...document.querySelectorAll('#home-kpi-grid .home-kpi-tile')].map((el) => Math.round(el.getBoundingClientRect().top)),
            dashWidth: Math.round(document.getElementById('home-dashboard').getBoundingClientRect().width),
            chipWhiteSpace: [...new Set([...document.querySelectorAll('#home-top-cves .poc-chip')].map((el) => getComputedStyle(el).whiteSpace))],
            linkWhiteSpace: [...new Set([...document.querySelectorAll('#home-top-cves .home-cve-link')].map((el) => getComputedStyle(el).whiteSpace))],
            images: document.querySelectorAll('#home-top-cves img, #home-kpi-grid img').length,
            pwned: window.__pwned === 1,
        }));
        return { browser, page, errors, calls, read };
    } catch (err) {
        await browser.close();
        throw err;
    }
}
const nums = (state) => state.tiles.map((tile) => `${tile.label}=${tile.num}`);

test('dải KPI và bảng CVE ưu tiên hiện đúng số liệu backend gửi', { timeout: 90000 }, async (t) => {
    const env = await openHome(t);
    if (!env) return;
    try {
        const state = await env.read();
        assert.deepStrictEqual(nums(state), ['CVE P1=2', 'CVE P2=1', 'Nghi zero-day=1', 'KEV 7 ngày=5', 'PoC xu hướng=12', 'SW Critical=7', 'SW High=21', 'Nạn nhân RW=30', 'Nguồn OK=3/5']);
        assert.strictEqual(state.tiles.find((tile) => tile.label === 'SW Critical').cls, 'home-kpi-danger');
        assert.strictEqual(state.tiles.find((tile) => tile.label === 'Nguồn OK').cls, 'home-kpi-warn');
        assert.strictEqual(state.status, 'Cập nhật: 9:05');
        assert.strictEqual(state.rows.length, 5);
        assert.deepStrictEqual(state.rows[0], ['CVE-2026-0001', 'P1 KEV Nghi zero-day PoC', '97.3%', 'Acme / Gate']);
        assert.deepStrictEqual(state.rows[1], ['CVE-2026-0002', 'P1 KEV PoC', '50.0%', 'Acme']);
        assert.deepStrictEqual(state.rows[2], ['CVE-2026-0003', 'P2 KEV', '—', 'Router']);
        assert.deepStrictEqual(state.rows[3], ['CVE-2026-0004', 'P3 PoC', '1.0%', '']);
        assert.deepStrictEqual(state.rows[4], ['CVE-2026-0005', 'P4', '—', '']);
        assert.deepStrictEqual(state.links[0], { href: 'https://nvd.nist.gov/vuln/detail/CVE-2026-0001', target: '_blank', rel: 'noopener noreferrer' });
        const intelCalls = env.calls.filter((c) => c.kind === 'intel');
        assert.strictEqual(intelCalls.length, 1);
        assert.strictEqual(intelCalls[0].method, 'POST');
        assert.deepStrictEqual(JSON.parse(intelCalls[0].body), { range: 'today', max_age: 240 }, 'lần tải thường cho máy chủ dùng lại bản dựng không quá 4 phút');
        assert.strictEqual(intelCalls[0].headers['content-type'], 'application/json', 'backend chỉ đọc thân JSON khi có Content-Type này');
        assert.strictEqual(state.visible, true, 'bảng điều khiển phải hiện ra (không còn display:none)');
        assert.ok(state.tileBoxes.length === 9 && state.tileBoxes.every(([w, h]) => w > 50 && h > 30), `ô KPI có kích thước thật: ${JSON.stringify(state.tileBoxes)}`);
        assert.strictEqual(new Set(state.tileTops).size, 1, `cả 9 ô nằm trên một hàng ở khung 1400px, không có ô rớt xuống hàng hai: ${JSON.stringify(state.tileTops)}`);
        assert.strictEqual(state.dashWidth, 1200, 'khung dashboard luôn rộng tối đa 1200px, không co theo độ dài nội dung');
        assert.deepStrictEqual(state.chipWhiteSpace, ['nowrap'], 'chip trong bảng không gãy chữ giữa chừng');
        assert.deepStrictEqual(state.linkWhiteSpace, ['nowrap'], 'mã CVE không bị ngắt thành nhiều dòng');
        const sw = env.calls.filter((c) => c.kind === 'sw').map((c) => c.query).sort();
        assert.deepStrictEqual(sw, ['?status=new&severity=CRITICAL&per_page=10', '?status=new&severity=HIGH&per_page=10']);
        assert.deepStrictEqual(env.errors, []);
    } finally {
        await env.browser.close();
    }
});

test('Today Intelligence lỗi: ô của nó hiện "—", Software Watch vẫn có số, bảng báo chưa có dữ liệu', { timeout: 90000 }, async (t) => {
    const env = await openHome(t, { intel: () => ({ status: 500, body: { detail: 'boom' } }) });
    if (!env) return;
    try {
        const state = await env.read();
        assert.deepStrictEqual(nums(state), ['CVE P1=—', 'CVE P2=—', 'Nghi zero-day=—', 'KEV 7 ngày=—', 'PoC xu hướng=—', 'SW Critical=7', 'SW High=21', 'Nạn nhân RW=—', 'Nguồn OK=—']);
        assert.strictEqual(state.status, 'Không tải được dữ liệu tình báo');
        assert.strictEqual(state.empty, 'Chưa có dữ liệu CVE hôm nay');
        assert.strictEqual(state.dashWidth, 1200, 'bảng rỗng (nội dung ngắn) vẫn không làm khung co lại');
        assert.strictEqual(new Set(state.tileTops).size, 1, `9 ô vẫn nằm một hàng khi bảng rỗng: ${JSON.stringify(state.tileTops)}`);
        assert.deepStrictEqual(env.errors, []);
    } finally {
        await env.browser.close();
    }
});

test('Software Watch lỗi: hai ô SW hiện "—", các ô tình báo vẫn đủ', { timeout: 90000 }, async (t) => {
    const env = await openHome(t, { sw: () => ({ status: 503, body: { detail: 'down' } }) });
    if (!env) return;
    try {
        const state = await env.read();
        assert.deepStrictEqual(nums(state), ['CVE P1=2', 'CVE P2=1', 'Nghi zero-day=1', 'KEV 7 ngày=5', 'PoC xu hướng=12', 'SW Critical=—', 'SW High=—', 'Nạn nhân RW=30', 'Nguồn OK=3/5']);
        assert.strictEqual(state.tiles.find((tile) => tile.label === 'SW Critical').cls, '');
        assert.strictEqual(state.status, 'Cập nhật: 9:05');
        assert.deepStrictEqual(env.errors, []);
    } finally {
        await env.browser.close();
    }
});

const INTEL_DOWN = ['CVE P1=—', 'CVE P2=—', 'Nghi zero-day=—', 'KEV 7 ngày=—', 'PoC xu hướng=—', 'SW Critical=7', 'SW High=21', 'Nạn nhân RW=—', 'Nguồn OK=—'];

test('Today Intelligence bị ngắt kết nối: xử lý như lỗi, không treo ở "Đang tải"', { timeout: 90000 }, async (t) => {
    const env = await openHome(t, { intel: () => ({ abort: true }) });
    if (!env) return;
    try {
        const state = await env.read();
        assert.deepStrictEqual(nums(state), INTEL_DOWN);
        assert.strictEqual(state.status, 'Không tải được dữ liệu tình báo');
        assert.strictEqual(state.empty, 'Chưa có dữ liệu CVE hôm nay');
        assert.deepStrictEqual(env.errors, []);
    } finally {
        await env.browser.close();
    }
});

test('Today Intelligence trả JSON hỏng hoặc không phải đối tượng: xử lý như lỗi', { timeout: 90000 }, async (t) => {
    for (const reply of [{ raw: '<html>502 Bad Gateway</html>' }, { body: [] }, { body: null }, { body: 'chuoi' }]) {
        const env = await openHome(t, { intel: () => reply });
        if (!env) return;
        try {
            const state = await env.read();
            assert.deepStrictEqual(nums(state), INTEL_DOWN, JSON.stringify(reply));
            assert.strictEqual(state.status, 'Không tải được dữ liệu tình báo', JSON.stringify(reply));
            assert.deepStrictEqual(env.errors, [], JSON.stringify(reply));
        } finally {
            await env.browser.close();
        }
    }
});

test('Software Watch bị ngắt kết nối hoặc trả JSON hỏng: chỉ ô của nó hiện "—", ô kia vẫn có số', { timeout: 90000 }, async (t) => {
    const env = await openHome(t, { sw: (severity) => (severity === 'CRITICAL' ? { abort: true } : { raw: '{"alerts": [' }) });
    if (!env) return;
    try {
        const state = await env.read();
        assert.deepStrictEqual(nums(state), ['CVE P1=2', 'CVE P2=1', 'Nghi zero-day=1', 'KEV 7 ngày=5', 'PoC xu hướng=12', 'SW Critical=—', 'SW High=—', 'Nạn nhân RW=30', 'Nguồn OK=3/5']);
        assert.strictEqual(state.status, 'Cập nhật: 9:05');
        assert.deepStrictEqual(env.errors, []);
    } finally {
        await env.browser.close();
    }
});

test('mỗi mức Software Watch tính riêng: một mức lỗi thì mức kia vẫn hiện số', { timeout: 90000 }, async (t) => {
    const env = await openHome(t, { sw: (severity) => (severity === 'HIGH' ? { status: 500, body: {} } : { body: { alerts: [], total: 4, page: 1, per_page: 10 } }) });
    if (!env) return;
    try {
        const state = await env.read();
        assert.deepStrictEqual(nums(state).slice(5, 7), ['SW Critical=4', 'SW High=—']);
        assert.strictEqual(state.tiles.find((tile) => tile.label === 'SW Critical').cls, 'home-kpi-danger');
        assert.deepStrictEqual(env.errors, []);
    } finally {
        await env.browser.close();
    }
});

test('khi làm mới, dòng trạng thái báo "Đang tải..." cho tới khi backend trả lời', { timeout: 90000 }, async (t) => {
    const env = await openHome(t, { intel: (attempt) => ({ body: INTEL, delay: attempt === 1 ? 0 : 1500 }) });
    if (!env) return;
    try {
        const status = () => env.page.evaluate(() => document.getElementById('home-dash-refresh-status').textContent);
        assert.strictEqual(await status(), 'Cập nhật: 9:05');
        await env.page.evaluate(() => document.getElementById('home-dash-refresh-btn').click());
        await env.page.waitForFunction(() => document.getElementById('home-dash-refresh-status').textContent === 'Đang tải...', null, { timeout: 5000 });
        await env.page.waitForFunction(() => document.getElementById('home-dash-refresh-status').textContent === 'Cập nhật: 9:05', null, { timeout: 10000 });
        assert.deepStrictEqual(env.errors, []);
    } finally {
        await env.browser.close();
    }
});

test('nút làm mới gọi lại backend và cập nhật số liệu', { timeout: 90000 }, async (t) => {
    const second = { ...INTEL, stats: { ...INTEL.stats, kev_last_7d: 9 }, priority_cves: INTEL.priority_cves.slice(2) };
    const env = await openHome(t, { intel: (attempt) => ({ body: attempt === 1 ? INTEL : second }) });
    if (!env) return;
    try {
        assert.strictEqual((await env.read()).tiles[3].num, '5');
        await env.page.evaluate(() => document.getElementById('home-dash-refresh-btn').click());
        await env.page.waitForFunction(() => [...document.querySelectorAll('#home-kpi-grid .home-kpi-label')].some((l) => l.textContent === 'KEV 7 ngày' && l.previousElementSibling.textContent === '9'), null, { timeout: 10000 });
        const state = await env.read();
        assert.deepStrictEqual(nums(state).slice(0, 4), ['CVE P1=0', 'CVE P2=1', 'Nghi zero-day=0', 'KEV 7 ngày=9']);
        assert.strictEqual(state.rows.length, 3);
        const intelCalls = env.calls.filter((c) => c.kind === 'intel');
        assert.strictEqual(intelCalls.length, 2);
        assert.deepStrictEqual(intelCalls.map((c) => JSON.parse(c.body)), [{ range: 'today', max_age: 240 }, { range: 'today', max_age: 0 }], 'nút làm mới đòi bản mới (max_age 0), không dùng lại bản cũ của máy chủ');
        assert.deepStrictEqual(env.errors, []);
    } finally {
        await env.browser.close();
    }
});

test('chuỗi độc hại từ backend chỉ hiện dưới dạng văn bản', { timeout: 90000 }, async (t) => {
    const evil = '"><img src=x onerror="window.__pwned=1">';
    const body = { ...INTEL, priority_cves: [{ cve: `CVE-2026-0666${evil}`, priority_label: 'P1', exploit_stage: 'zero_day_suspected', sources: ['KEV'], poc_count: 1, epss: 0.5, vendor: `<b>v</b>${evil}`, product: `<i>p</i>${evil}` }] };
    const env = await openHome(t, { intel: () => ({ body }) });
    if (!env) return;
    try {
        await sleep(500);
        const state = await env.read();
        assert.strictEqual(state.images, 0);
        assert.strictEqual(state.pwned, false);
        assert.strictEqual(state.rows.length, 1);
        assert.ok(state.rows[0][0].includes('<img'), 'chuỗi nguy hiểm hiện nguyên văn như chữ');
        assert.ok(!/[<>"]/.test(state.links[0].href), state.links[0].href);
        assert.deepStrictEqual(env.errors, []);
    } finally {
        await env.browser.close();
    }
});

// ── Làm mới: giờ của dữ liệu, bấm liên tiếp và hẹn giờ 5 phút ──────────────────────────────────────────────────────────────────────────────────

const intelCallsOf = (env) => env.calls.filter((c) => c.kind === 'intel');
const swCallsOf = (env) => env.calls.filter((c) => c.kind === 'sw');
// Đợi tới khi số lời gọi tình báo đạt n (tối đa ~5 giây), rồi khẳng định đúng n.
async function expectIntelCalls(env, n, message) {
    for (let i = 0; i < 100 && intelCallsOf(env).length < n; i += 1) await sleep(50);
    assert.strictEqual(intelCallsOf(env).length, n, message);
}
// Chờ một lúc để lời gọi thừa (nếu có) kịp tới, rồi khẳng định số lời gọi vẫn là n.
async function expectNoMoreIntelCalls(env, n, message) {
    await sleep(700);
    assert.strictEqual(intelCallsOf(env).length, n, message);
}
// Đợi lần tải đang chạy xong (dòng trạng thái từ "Đang tải..." thành "Cập nhật: ..."). expectIntelCalls chỉ đợi yêu cầu ĐI, chưa đợi nó VỀ; hẹn giờ gặp lần tải còn dở
// thì dùng chung nó và không gọi thêm (đúng thiết kế), nên tua đồng hồ trước lúc đó là cuộc đua của chính bài test (máy bận là lệch: 3 !== 4).
const loadSettled = (env) => env.page.waitForFunction(() => /^Cập nhật/.test(document.getElementById('home-dash-refresh-status').textContent), null, { timeout: 10000 });

test('dòng trạng thái ghi giờ dựng của dữ liệu (generated_at); thiếu hoặc hỏng thì dùng giờ hiện tại', { timeout: 90000 }, async (t) => {
    const cases = [
        ['2026-12-13T07:30:00Z', 'Cập nhật: 7:30'],
        ['2026-12-13T07:05:00Z', 'Cập nhật: 7:05'],
        [undefined, 'Cập nhật: 9:05'],
        ['khong phai ngay', 'Cập nhật: 9:05'],
    ];
    for (const [generated_at, expected] of cases) {
        const env = await openHome(t, { intel: () => ({ body: { ...INTEL, generated_at } }) });
        if (!env) return;
        try {
            assert.strictEqual((await env.read()).status, expected, String(generated_at));
            assert.deepStrictEqual(env.errors, [], String(generated_at));
        } finally {
            await env.browser.close();
        }
    }
});

test('bấm làm mới liên tiếp lúc lần tải đầu còn chậm chỉ tạo đúng một lần tải mới (đòi bản mới)', { timeout: 90000 }, async (t) => {
    const env = await openHome(t, { early: true, intel: (attempt) => ({ body: INTEL, delay: attempt === 1 ? 1500 : 0 }) });
    if (!env) return;
    try {
        assert.strictEqual(intelCallsOf(env).length, 1, 'mới mở trang: một lần tải đầu, đang chậm');
        await env.page.evaluate(() => { const btn = document.getElementById('home-dash-refresh-btn'); btn.click(); btn.click(); btn.click(); });
        await env.page.waitForFunction(() => document.getElementById('home-dash-refresh-status').textContent === 'Cập nhật: 9:05', null, { timeout: 15000 });
        await expectIntelCalls(env, 2, 'ba lần bấm lúc lần đầu còn đang tải gộp thành một lần tải mới sau nó');
        await env.page.waitForFunction(() => document.getElementById('home-dash-refresh-status').textContent === 'Cập nhật: 9:05' && document.querySelectorAll('#home-kpi-grid .home-kpi-num').length === 9, null, { timeout: 15000 });
        await expectNoMoreIntelCalls(env, 2, 'không có lần tải thứ ba');
        assert.deepStrictEqual(intelCallsOf(env).map((c) => JSON.parse(c.body)), [{ range: 'today', max_age: 240 }, { range: 'today', max_age: 0 }]);
        assert.strictEqual(swCallsOf(env).length, 4, 'mỗi lần tải gọi Software Watch hai mức (CRITICAL, HIGH)');
        assert.deepStrictEqual(nums(await env.read()).slice(0, 3), ['CVE P1=2', 'CVE P2=1', 'Nghi zero-day=1']);
        assert.deepStrictEqual(env.errors, []);
    } finally {
        await env.browser.close();
    }
});

test('hẹn giờ 5 phút chỉ tải lại khi khung Trang chủ đang hiện và tab trình duyệt đang được xem', { timeout: 120000 }, async (t) => {
    const env = await openHome(t, { clock: true });
    if (!env) return;
    try {
        const tick = () => env.page.clock.fastForward('05:01');
        const homeVisible = () => env.page.evaluate(() => document.getElementById('mantis-home-pane').getClientRects().length > 0);
        assert.strictEqual(await homeVisible(), true);
        assert.strictEqual(intelCallsOf(env).length, 1);

        // 1) Đang xem Trang chủ: đến hạn thì tải lại, bằng lần tải thường (không đòi bản mới).
        await tick();
        await expectIntelCalls(env, 2, 'Trang chủ đang hiện: hẹn giờ phải tải lại');
        assert.deepStrictEqual(JSON.parse(intelCallsOf(env)[1].body), { range: 'today', max_age: 240 });
        await loadSettled(env);

        // 2) Sang trang khác bằng thanh điều hướng thật (ẩn khung Trang chủ): đến hạn cũng không được gọi chục nguồn ngoài vô ích.
        await env.page.evaluate(() => document.querySelector('.nav-item[data-tab="ioc-search"]').click());
        await env.page.waitForFunction(() => document.getElementById('mantis-home-pane').getClientRects().length === 0, null, { timeout: 10000 });
        await tick();
        await expectNoMoreIntelCalls(env, 2, 'đang ở trang khác: hẹn giờ không được tải');

        // 3) Về Trang chủ: tự tải một lần khi mở (lời gọi thường), rồi hẹn giờ lại hoạt động.
        await env.page.evaluate(() => document.getElementById('nav-item-home').click());
        await expectIntelCalls(env, 3, 'mở lại Trang chủ thì tải');
        await loadSettled(env);
        await tick();
        await expectIntelCalls(env, 4, 'hiện lại rồi thì hẹn giờ lại tải');
        await loadSettled(env);

        // 4) Tab trình duyệt bị ẩn (người dùng đang ở cửa sổ khác): không tải; hiện lại thì tải.
        await env.page.evaluate(() => Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'hidden' }));
        await tick();
        await expectNoMoreIntelCalls(env, 4, 'tab bị ẩn: hẹn giờ không được tải');
        await env.page.evaluate(() => { delete document.visibilityState; });
        await tick();
        await expectIntelCalls(env, 5, 'tab hiện lại thì hẹn giờ lại tải');
        assert.ok(intelCallsOf(env).every((c) => JSON.parse(c.body).max_age === 240), 'mọi lần tải tự động đều là lần tải thường');
        assert.deepStrictEqual(env.errors, []);
    } finally {
        await env.browser.close();
    }
});
