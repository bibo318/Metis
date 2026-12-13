'use strict';
// Trang chính THẬT trên Chromium (Playwright) với backend giả, cho nguồn RDAP ở tab tên miền: nguồn có trong danh sách, thẻ hiện đúng tuổi và trạng thái, tab nguồn và
// trạng thái tổng đúng, banner verdict đọc ngày đăng ký, và không có lỗi JavaScript nào. Tự bỏ qua khi thiếu Playwright hoặc Chromium.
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

// Ngày đăng ký tính từ đồng hồ thật của máy (trang cũng dùng đồng hồ này), lệch giờ một chút để "N ngày" không nằm sát ranh giới.
const ago = (days) => new Date(Date.now() - days * 86400000 - 3600000).toISOString().replace(/\.\d{3}Z$/, 'Z');
const record = (domain, registered, extra) => ({
    source: 'RDAP', domain, registered_domain: registered, service_url: `https://lookup.icann.org/en/lookup?name=${registered}`, found: true, rdap_server: 'rdap.verisign.com',
    created: '', expires: '2027-08-13T04:00:00Z', updated: '2026-08-14T08:01:43Z', status: ['client transfer prohibited'], registrar: 'Example Registrar, Inc.', registrar_iana_id: '292',
    abuse_email: 'abuse@registrar.example', abuse_phone: '', nameservers: ['ns1.example.net', 'ns2.example.net'], dnssec: false, ...extra,
});
const RECORDS = {
    'login.fresh-login.top': () => record('login.fresh-login.top', 'fresh-login.top', { created: ago(3), age_days: 3, status: ['client hold', 'add period'] }),
    'old-site.com': () => record('old-site.com', 'old-site.com', { created: ago(3650), age_days: 3650 }),
    'yandex.ru': () => ({ source: 'RDAP', domain: 'yandex.ru', registered_domain: 'yandex.ru', service_url: 'https://lookup.icann.org/en/lookup?name=yandex.ru', found: false,
        reason: 'no_rdap_service', tld: 'ru', message: "IANA's list has no public RDAP service for .ru, so Metis cannot read the registration data of this domain." }),
    'never-registered-9f8e.com': () => ({ source: 'RDAP', domain: 'never-registered-9f8e.com', registered_domain: 'never-registered-9f8e.com', found: false, reason: 'not_registered',
        rdap_server: 'rdap.verisign.com', service_url: 'https://lookup.icann.org/en/lookup?name=never-registered-9f8e.com', message: 'x' }),
};

function answer(body) {
    const id = (body.sources || [])[0];
    const out = { indicator: body.indicator, type: 'domain' };
    if (id === 'rdap') {
        out.rdap = RECORDS[body.indicator] ? RECORDS[body.indicator]() : { error: 'RDAP: provider error (500)' };
    }
    return out;
}

async function openDomainSearch(t) {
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
        const page = await context.newPage();
        const errors = [];
        const asked = [];
        page.on('pageerror', (e) => errors.push(String(e).split('\n')[0]));
        await page.route('**/*', (route) => {
            const request = route.request();
            const url = new URL(request.url());
            if (url.origin !== ORIGIN) return route.abort();
            if (url.pathname.startsWith('/api/')) {
                let body = {};
                if (url.pathname === '/api/query/domain') {
                    const sent = JSON.parse(request.postData() || '{}');
                    asked.push({ indicator: sent.indicator, sources: sent.sources });
                    body = answer(sent);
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
        await page.waitForFunction(() => document.getElementById('ioc-tab-domain'), null, { timeout: 15000 });
        const sourceIds = () => page.evaluate(() => Array.from(document.querySelectorAll('#source-checkboxes input[type=checkbox]')).map((cb) => cb.dataset.source));
        const openTab = async (tab) => { await click(`#ioc-tab-${tab}`); await sleep(400); };
        await openTab('domain');

        async function search(value, ids) {
            asked.length = 0;
            await page.evaluate((want) => {
                document.querySelectorAll('#source-checkboxes input[type=checkbox]').forEach((cb) => {
                    const on = want.includes(cb.dataset.source);
                    if (cb.checked !== on) { cb.checked = on; cb.dispatchEvent(new Event('change', { bubbles: true })); }
                });
            }, ids);
            await page.evaluate((v) => { document.getElementById('ioc-input').value = v; }, value);
            await click('#btn-search');
            await page.waitForFunction(() => document.querySelector('#results-container .result-block')
                && !document.querySelector('#results-container .pending-intel-card:not(.no-data-placeholder):not(.error-placeholder)'), null, { timeout: 15000 });
            await sleep(600);
            const dom = await page.evaluate(() => {
                const entry = document.querySelector('#results-container .result-block');
                return {
                    status: (entry.querySelector('.result-entry-status')?.innerText || '').trim(),
                    tabs: Array.from(entry.querySelectorAll('.result-source-tab')).map((b) => `${b.dataset.source}:${b.dataset.status}`),
                    text: entry.innerText.replace(/\s+/g, ' '),
                    verdict: entry.querySelector('.verdict-badge')?.textContent || '',
                    signals: Array.from(entry.querySelectorAll('.verdict-signal')).map((li) => ({
                        name: li.querySelector('.verdict-signal-name')?.textContent, state: li.dataset.state, text: li.querySelector('.verdict-signal-text')?.textContent,
                        p: li.querySelector('.verdict-signal-p')?.textContent,
                    })),
                    chips: Array.from(entry.querySelectorAll('span[title]')).map((e) => ({ text: e.textContent, title: e.getAttribute('title') })),
                    links: Array.from(entry.querySelectorAll('a[href]')).map((a) => a.getAttribute('href')),
                    cards: entry.querySelectorAll('.pending-intel-card, .intel-card').length,
                };
            });
            const result = { asked: asked.map((a) => `${a.indicator}|${(a.sources || []).join(',')}`), ...dom };
            await click('#btn-reset');
            await sleep(300);
            await openTab('domain');
            return result;
        }
        return { browser, errors, search, openTab, sourceIds };
    } catch (err) {
        await browser.close();
        throw err;
    }
}

test('trang chính thật: RDAP có ở tab tên miền và chỉ ở đó', { timeout: 180000 }, async (t) => {
    const env = await openDomainSearch(t);
    if (!env) return;
    const { browser, errors, openTab, sourceIds } = env;
    try {
        const domain = await sourceIds();
        assert.ok(domain.includes('rdap') && domain.includes('virustotal') && domain.includes('crtsh'), `thiếu nguồn ở tab tên miền: ${domain}`);
        assert.strictEqual(domain.filter((id) => id === 'rdap').length, 1);
        for (const tab of ['ip', 'url', 'hash', 'keyword', 'infra']) {
            await openTab(tab);
            const ids = await sourceIds();
            assert.ok(ids.length > 3, `tab ${tab} không nạp được nguồn`);
            assert.ok(!ids.includes('rdap'), `RDAP không được có ở tab ${tab}`);
        }
        assert.deepStrictEqual(errors, [], `lỗi JavaScript:\n${errors.join('\n')}`);
    } finally {
        await browser.close();
    }
});

test('trang chính thật: tên miền mới đăng ký hiện huy hiệu "rất mới", cảnh báo hold và banner "Tín hiệu yếu"', { timeout: 180000 }, async (t) => {
    const env = await openDomainSearch(t);
    if (!env) return;
    const { browser, errors, search } = env;
    try {
        const r = await search('login.fresh-login.top', ['rdap']);
        assert.deepStrictEqual(r.asked, ['login.fresh-login.top|rdap'], 'chỉ hỏi RDAP, một yêu cầu');
        assert.deepStrictEqual(r.tabs, ['RDAP:findings']);
        assert.strictEqual(r.status, 'Có kết quả');
        assert.ok(r.text.includes('3 ngày tuổi · rất mới'), r.text);
        assert.ok(r.text.includes('Đã tra login.fresh-login.top'), 'tên bậc con phải được nói rõ');
        assert.ok(r.text.includes('Metis hỏi fresh-login.top'), r.text);
        assert.ok(r.text.includes('client hold: nhà đăng ký đã tạm ngưng tên miền, nó không còn được phân giải trong DNS.'), r.text);
        assert.ok(r.text.includes('add period: giai đoạn ân hạn ngay sau khi đăng ký mới'), r.text);
        assert.ok(r.text.includes('Example Registrar, Inc. IANA 292'), r.text);
        assert.ok(r.text.includes('abuse@registrar.example'), r.text);
        assert.ok(r.text.includes('ns1.example.net') && r.text.includes('ns2.example.net'));
        assert.ok(!/(^|\s)rdap(\s|-|$)/.test(r.text), `không được lộ mã nguồn thô (tên máy chủ rdap.verisign.com thì được): ${r.text}`);
        assert.deepStrictEqual(r.links, ['https://lookup.icann.org/en/lookup?name=fresh-login.top']);
        assert.ok(r.chips.some((c) => c.text === 'client hold' && c.title.startsWith('nhà đăng ký đã tạm ngưng')), JSON.stringify(r.chips));
        // banner: một mình tuổi tên miền chỉ là tín hiệu yếu, không bao giờ "độc hại"
        assert.strictEqual(r.verdict, 'Tín hiệu yếu');
        const signal = r.signals.find((s) => s.name === 'RDAP');
        assert.ok(signal, JSON.stringify(r.signals));
        assert.strictEqual(signal.state, 'hit');
        assert.strictEqual(signal.p, '0.30');
        assert.match(signal.text, /^Tên miền mới đăng ký \d{4}-\d{2}-\d{2} \(3 ngày trước\); đang bị tạm ngưng \(hold\)$/);
        assert.deepStrictEqual(errors, [], `lỗi JavaScript:\n${errors.join('\n')}`);
    } finally {
        await browser.close();
    }
});

test('trang chính thật: tên miền cũ không bị gắn nhãn mới và tuổi không biến thành bằng chứng lành tính', { timeout: 180000 }, async (t) => {
    const env = await openDomainSearch(t);
    if (!env) return;
    const { browser, errors, search } = env;
    try {
        const r = await search('old-site.com', ['rdap']);
        assert.deepStrictEqual(r.tabs, ['RDAP:findings']);
        assert.strictEqual(r.status, 'Có kết quả');
        assert.ok(r.text.includes('9 năm tuổi') || r.text.includes('10 năm tuổi'), r.text);
        assert.ok(!/rất mới|khá mới/.test(r.text), r.text);
        assert.ok(!r.text.includes('Đã tra'), 'tên đăng ký trùng tên đã tra thì không có ghi chú');
        assert.strictEqual(r.verdict, 'Không đủ dữ liệu', 'một mình RDAP của tên miền cũ không phải bằng chứng gì');
        const signal = r.signals.find((s) => s.name === 'RDAP');
        assert.strictEqual(signal.state, 'unknown');
        assert.strictEqual(signal.p, '—');
        assert.match(signal.text, /tuổi tên miền không phải bằng chứng lành tính$/);
        assert.deepStrictEqual(errors, [], `lỗi JavaScript:\n${errors.join('\n')}`);
    } finally {
        await browser.close();
    }
});

test('trang chính thật: đuôi không có RDAP, tên chưa đăng ký và lỗi từ registry đều không thành "Có kết quả"', { timeout: 180000 }, async (t) => {
    const env = await openDomainSearch(t);
    if (!env) return;
    const { browser, errors, search } = env;
    try {
        let r = await search('yandex.ru', ['rdap']);
        assert.deepStrictEqual(r.tabs, ['RDAP:no-findings']);
        assert.strictEqual(r.status, 'Không tìm thấy kết quả');
        assert.ok(r.text.includes('chưa có dịch vụ RDAP công khai cho .ru'), r.text);
        assert.strictEqual(r.signals.find((s) => s.name === 'RDAP').state, 'unknown');

        r = await search('never-registered-9f8e.com', ['rdap']);
        assert.deepStrictEqual(r.tabs, ['RDAP:no-findings']);
        assert.strictEqual(r.status, 'Không tìm thấy kết quả');
        assert.ok(r.text.includes('Registry không có bản ghi cho never-registered-9f8e.com'), r.text);

        // registry lỗi: thẻ lỗi, không phải "không có bản ghi" và không thành kết quả
        r = await search('broken-registry.com', ['rdap']);
        assert.ok(r.text.includes('RDAP: provider error (500)'), r.text);
        assert.notStrictEqual(r.status, 'Có kết quả');
        assert.strictEqual(r.signals.find((s) => s.name === 'RDAP').state, 'error');
        assert.deepStrictEqual(errors, [], `lỗi JavaScript:\n${errors.join('\n')}`);
    } finally {
        await browser.close();
    }
});
