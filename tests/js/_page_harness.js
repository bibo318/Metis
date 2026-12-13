'use strict';
// Khung chung cho các bài chạy trang chính THẬT trên Chromium (Playwright) với backend giả: mở trang, vào một tab tra cứu, chọn đúng các nguồn, tra một giá trị,
// để mỗi nguồn trả lời theo kịch bản rồi đọc DOM kết quả (tab nguồn, thẻ, khối giữ chỗ, trạng thái tổng).
// Tệp này không phải test (tên không kết thúc bằng .test.js) nên `node --test tests/js/*.test.js` bỏ qua nó.
// Tự bỏ qua (t.skip) khi thiếu Playwright hoặc Chromium: CI cài sẵn cả hai, máy khác đặt NODE_PATH tới thư mục node_modules có playwright.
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

function loadPlaywright() {
    try { return require('playwright'); } catch (_) { return null; }
}

// opts: { tab, sources, value, respond(id, sent) → phần thân thêm vào {indicator, type}, status(id) → mã HTTP (mặc định 200), keys: khóa giả đặt vào localStorage }.
// Trả về null khi bị bỏ qua; ngược lại { dom, errors, asked, browser } và NGƯỜI GỌI phải đóng browser.
async function searchPage(t, opts) {
    const { tab, sources, value, respond, status = () => 200, keys = {} } = opts;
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
        // Nguồn cần khóa chỉ được tick khi đã cấu hình khóa: đặt giá trị giả trước khi trang chạy.
        await context.addInitScript((stored) => {
            try { for (const [name, v] of Object.entries(stored)) localStorage.setItem(name, v); } catch (_) { /* không có localStorage */ }
        }, { ioc_netlas_key: 'k', ioc_zoomeye_key: 'k', ...keys });
        const page = await context.newPage();
        const errors = [];
        const asked = [];
        const queries = [];
        page.on('pageerror', (e) => errors.push(String(e).split('\n')[0]));
        await page.route('**/*', async (route) => {
            const request = route.request();
            const url = new URL(request.url());
            if (url.origin !== ORIGIN) return route.abort();
            if (url.pathname.startsWith('/api/')) {
                let body = {};
                let code = 200;
                const queryTab = (url.pathname.match(/^\/api\/query\/([a-z_]+)$/) || [])[1];
                if (queryTab) {
                    const sent = JSON.parse(request.postData() || '{}');
                    const id = (sent.sources || [])[0];
                    queries.push({ tab: queryTab, id, indicator: sent.indicator });
                    if (queryTab === tab) {
                        asked.push(id);
                        code = status(id);
                        body = { indicator: sent.indicator, type: tab, ...respond(id, sent) };
                    } else {
                        // Tra cứu ở tab khác (ví dụ sau khi bấm liên kết pivot): trả rỗng, chỉ ghi nhận lại.
                        body = { indicator: sent.indicator, type: queryTab };
                    }
                } else if (url.pathname === '/api/auth/me') {
                    body = { id: 'workstation_user', username: 'local_analyst', role: 'admin' };
                } else if (url.pathname === '/api/meta/tags' || url.pathname === '/api/meta/malware') {
                    body = [];
                }
                return route.fulfill({ status: code, contentType: 'application/json', body: JSON.stringify(body) });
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
        const read = () => page.evaluate(() => {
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
                overall: clean(entry.querySelector('.result-entry-status')?.textContent),
                pwned: window.__pwned === 1,
            };
        });
        const dom = await read();
        return { dom, errors, asked, queries, browser, page, read };
    } catch (err) {
        await browser.close();
        throw err;
    }
}

module.exports = { ORIGIN, FRONTEND, sleep, searchPage };
