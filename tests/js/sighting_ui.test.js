'use strict';
// Giao diện thanh "đã thấy trong mạng" (sighting.js) chạy trên Chromium THẬT qua Playwright: vị trí so với banner và thanh tab,
// biểu mẫu ghi nhận, xóa, lỗi, trạng thái bận, nhiều khối cùng một IOC, nội dung độc hại và màn hình hẹp đều là chuyện của DOM/CSS thật.
// Backend được thay bằng một bản giả mô phỏng đúng hợp đồng API (phân quyền, trùng lặp, lỗi); phần backend thật có test pytest riêng.
// Không có Playwright hay Chromium thì bài này tự bỏ qua; muốn chạy thì đặt NODE_PATH tới thư mục node_modules có `playwright`.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const FRONTEND = path.join(__dirname, '..', '..', 'frontend');
const SERVED = new Set(['sighting.js', 'export-utils.js', 'styles.css']);
const PAGE = '<!doctype html><meta charset="utf-8"><title>sighting</title><link rel="stylesheet" href="/styles.css">'
    + '<script>window.__role = "analyst"; window.authHasRole = (min) => ({ viewer: 1, analyst: 2, admin: 3 }[window.__role] >= { viewer: 1, analyst: 2, admin: 3 }[min]);</script>'
    + '<script src="/sighting.js"></script><script src="/export-utils.js"></script><div id="results"></div>';

function loadPlaywright() {
    try { return require('playwright'); } catch (_) { return null; }
}

// ── Backend giả ───────────────────────────────────────────────────────────────

const MIN = 60 * 1000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const iso = (ms) => new Date(ms).toISOString().replace(/\.\d+Z$/, 'Z');
const canon = (v) => String(v).trim().toLowerCase().replace(/\.$/, '');
const notIoc = (v) => !v || /^(bad|keyword)/i.test(String(v).trim());

function makeApi() {
    const api = {
        rows: [], nextId: 1, me: { id: 'u1', username: 'alice' }, role: 'analyst', requests: [],
        hold: null, holdKinds: [], fail: null, exports: [],
    };
    const summaryOf = (raw) => {
        const value = canon(raw);
        const mine = api.rows.filter((r) => r.value === value)
            .sort((a, b) => (a.seen_at < b.seen_at ? 1 : a.seen_at > b.seen_at ? -1 : b.id - a.id));
        return {
            value, type: 'ip', count: mine.length,
            first_seen: mine.length ? mine[mine.length - 1].seen_at : null, last_seen: mine.length ? mine[0].seen_at : null,
            recent: mine.slice(0, 5).map((r) => ({ id: r.id, username: r.username, note: r.note, seen_at: r.seen_at, mine: r.user_id === api.me.id })),
        };
    };
    const weight = { viewer: 1, analyst: 2, admin: 3 };
    api.seed = (value, { user = 'u2', username = 'bob', note = '', ageMs = 3 * HOUR + 5 * MIN } = {}) => {
        const row = { id: api.nextId++, value: canon(value), user_id: user, username, note, seen_at: iso(Date.now() - ageMs) };
        api.rows.push(row);
        return row;
    };
    api.pause = (kinds = ['POST', 'DELETE']) => {
        let release;
        api.hold = new Promise((resolve) => { release = resolve; });
        api.holdKinds = kinds;
        api.release = () => { api.hold = null; release(); };
    };
    api.handle = async (route) => {
        const req = route.request();
        const url = new URL(req.url());
        const kind = url.pathname.endsWith('/summary') ? 'summary' : req.method();
        const body = req.postData() ? JSON.parse(req.postData()) : null;
        api.requests.push({ kind, method: req.method(), path: url.pathname, body, type: req.headers()['content-type'] || '' });
        if (api.hold && api.holdKinds.includes(kind)) await api.hold;
        const reply = (status, data) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(data) });
        if (api.fail && api.fail.match === kind) {
            if (api.fail.abort) return route.abort();
            if (api.fail.raw) return route.fulfill({ status: api.fail.status, contentType: 'text/html', body: '<h1>Bad gateway</h1>' });
            return reply(api.fail.status, { detail: api.fail.detail });
        }
        if (kind === 'summary') {
            return reply(200, { summaries: Object.fromEntries(body.values.filter((v) => !notIoc(v)).map((v) => [v, summaryOf(v)])) });
        }
        if (weight[api.role] < weight.analyst) return reply(403, { detail: 'Không đủ quyền hạn.' });
        if (kind === 'POST') {
            if (notIoc(body.value)) return reply(400, { detail: 'Giá trị này không phải IOC được hỗ trợ (IP, tên miền, URL hoặc hash).' });
            const value = canon(body.value);
            const note = String(body.note || '').trim();
            const twin = api.rows.find((r) => r.value === value && r.user_id === api.me.id && r.note === note && Date.now() - Date.parse(r.seen_at) < 30000);
            const row = twin || api.seed(body.value, { user: api.me.id, username: api.me.username, note, ageMs: 0 });
            const sighting = summaryOf(value).recent.find((r) => r.id === row.id);
            const summary = summaryOf(value);
            if (api.rewrite) summary.value = api.rewrite(summary.value); // máy chủ khác phiên bản có thể chuẩn hóa khác đi
            return reply(twin ? 200 : 201, { created: !twin, sighting, summary });
        }
        if (kind === 'DELETE') {
            const id = Number(url.pathname.split('/').pop());
            const row = api.rows.find((r) => r.id === id);
            if (!row) return reply(404, { detail: 'Không tìm thấy bản ghi này (có thể đã bị xóa).' });
            if (api.role !== 'admin' && row.user_id !== api.me.id) return reply(403, { detail: 'Chỉ người đã ghi nhận hoặc quản trị viên mới được xóa bản ghi này.' });
            api.rows.splice(api.rows.indexOf(row), 1);
            return reply(200, { deleted: true, summary: summaryOf(row.value) });
        }
        return reply(405, { detail: 'method' });
    };
    return api;
}

// ── Phần chạy trong trang ─────────────────────────────────────────────────────

const PAGE_HELPERS = () => {
    window.__w = {};
    const cls = (node) => String(node.className).split(' ')[0];
    window.__t = {
        reset() {
            document.getElementById('results').replaceChildren();
            window.__w = {};
            window.__xss = undefined;
            window.__role = 'analyst';
        },
        // Khối kết quả giả: tiêu đề, (banner), (thanh tab), nội dung. Đúng thứ tự mà app.js và verdict.js dựng.
        mk(index, options = {}) {
            const wrapper = document.createElement('div');
            wrapper.className = 'result-entry';
            if (options.header !== false) {
                const header = document.createElement('div');
                header.className = 'result-entry-header';
                header.textContent = 'tiêu đề';
                wrapper.append(header);
            }
            if (options.banner) {
                const banner = document.createElement('section');
                banner.className = 'verdict-banner';
                banner.textContent = 'banner';
                wrapper.append(banner);
            }
            if (options.tabs) {
                const tabs = document.createElement('div');
                tabs.className = 'result-source-tabs';
                tabs.textContent = 'tabs';
                wrapper.append(tabs);
            }
            const content = document.createElement('div');
            content.className = 'result-body';
            content.textContent = 'nội dung';
            wrapper.append(content);
            document.getElementById('results').append(wrapper);
            window.__w[index] = wrapper;
            return wrapper;
        },
        async attach(index, value, type = 'ip', options) {
            const wrapper = window.__w[index] || window.__t.mk(index, options);
            const summary = await window.MetisSighting.attach(wrapper, index, value, type);
            return summary ? summary.count : null;
        },
        order(index) { return Array.from(window.__w[index].children).map(cls); },
        snap(index) {
            const wrapper = window.__w[index];
            const bar = wrapper.querySelector(':scope > .sighting-bar');
            if (!bar) return { bar: false, order: window.__t.order(index) };
            const q = (selector) => bar.querySelector(selector);
            const shown = (node) => node.offsetParent !== null;
            return {
                bar: true,
                order: window.__t.order(index),
                state: bar.dataset.state,
                text: q('.sighting-text').textContent,
                add: { text: q('.sighting-add').textContent, shown: shown(q('.sighting-add')), expanded: q('.sighting-add').getAttribute('aria-expanded'), focused: document.activeElement === q('.sighting-add') },
                form: { shown: shown(q('.sighting-form')), note: q('.sighting-input').value, focused: document.activeElement === q('.sighting-input') },
                status: { text: q('.sighting-status').textContent, tone: q('.sighting-status').dataset.tone || '', shown: shown(q('.sighting-status')) },
                details: { shown: shown(q('.sighting-details')), toggle: q('.sighting-toggle').textContent },
                rows: Array.from(bar.querySelectorAll('.sighting-row')).map((row) => ({
                    when: row.querySelector('.sighting-when').textContent,
                    who: row.querySelector('.sighting-who').textContent,
                    note: (row.querySelector('.sighting-row-note') || {}).textContent || '',
                    del: !!row.querySelector('.sighting-del'),
                })),
                disabled: Array.from(bar.querySelectorAll('button, input')).filter(shown).map((node) => node.disabled),
            };
        },
    };
};

test('sighting.js trên Chromium thật', { timeout: 240000 }, async (t) => {
    const pw = loadPlaywright();
    if (!pw) return t.skip('chưa có Playwright (đặt NODE_PATH tới thư mục node_modules có playwright)');
    let browser;
    try {
        browser = await pw.chromium.launch({ args: ['--no-sandbox'] });
    } catch (err) {
        return t.skip(`không khởi chạy được Chromium: ${String(err.message).split('\n')[0]}`);
    }
    try {
        const page = await (await browser.newContext()).newPage();
        const pageErrors = [];
        page.on('pageerror', (e) => pageErrors.push(String(e)));
        let api = makeApi();
        await page.route('**/*', (route) => {
            const url = new URL(route.request().url());
            if (url.origin !== 'http://metis.test') return route.abort(); // không để trang chờ mạng thật (phông, CDN)
            if (url.pathname.startsWith('/api/ioc/sightings')) return api.handle(route);
            if (url.pathname === '/api/export/stix') {
                api.exports.push(JSON.parse(route.request().postData()));
                return route.fulfill({ status: 200, contentType: 'application/stix+json', headers: { 'Content-Disposition': 'attachment; filename="metis_export.stix2.json"' }, body: '{"objects":[]}' });
            }
            const name = url.pathname.slice(1);
            if (url.pathname === '/') return route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', body: PAGE });
            if (SERVED.has(name)) {
                const type = name.endsWith('.css') ? 'text/css' : 'application/javascript';
                return route.fulfill({ status: 200, contentType: `${type}; charset=utf-8`, body: fs.readFileSync(path.join(FRONTEND, name), 'utf8') });
            }
            return route.fulfill({ status: 404, body: 'not found' });
        });
        await page.goto('http://metis.test/');
        await page.evaluate(PAGE_HELPERS);

        const fresh = async (mutate) => {
            api = makeApi();
            if (mutate) mutate(api);
            await page.setViewportSize({ width: 1100, height: 800 });
            await page.evaluate(() => window.__t.reset());
        };
        const attach = (index, value, type, options) => page.evaluate(([i, v, ty, o]) => window.__t.attach(i, v, ty, o), [index, value, type || 'ip', options]);
        const snap = (index) => page.evaluate((i) => window.__t.snap(i), index);
        const sel = (index, part) => `#sighting-bar-${index} ${part}`;
        const until = (fn, arg) => page.waitForFunction(fn, arg, { timeout: 5000 });
        const textIs = (index, part, text) => until(([s, expected]) => document.querySelector(s)?.textContent === expected, [sel(index, part), text]);
        const posts = () => api.requests.filter((r) => r.kind === 'POST');
        const addStixButton = () => page.evaluate(() => {
            const host = document.createElement('div');
            host.className = 'result-entry-actions';
            host.style.cssText = 'position: relative; display: flex; justify-content: flex-end; width: 700px; margin-top: 8px;'; // như thanh hành động ở tiêu đề kết quả
            const button = document.createElement('button');
            button.type = 'button';
            button.id = 'stix-btn';
            button.dataset.action = 'export-stix';
            button.dataset.value = '203.0.113.9';
            button.textContent = 'STIX';
            host.append(button);
            document.getElementById('results').append(host);
        });
        const stixExported = async (count) => {
            for (let n = 0; n < 50 && api.exports.length < count; n += 1) await new Promise((resolve) => setTimeout(resolve, 100));
            assert.strictEqual(api.exports.length, count, 'chưa thấy yêu cầu xuất');
            await until(() => !document.querySelector('.stix-menu')); // hộp tự đóng khi xuất xong
        };

        await t.test('vị trí: ngay dưới tiêu đề, dưới banner khi đã có, và banner chèn sau vẫn đứng trên thanh', async () => {
            await fresh();
            await attach(0, '203.0.113.9', 'ip', { tabs: true });
            assert.deepStrictEqual((await snap(0)).order, ['result-entry-header', 'sighting-bar', 'result-source-tabs', 'result-body']);
            await page.evaluate(() => { // verdict.js chèn banner ngay sau tiêu đề
                const w = window.__w[0];
                const banner = document.createElement('section');
                banner.className = 'verdict-banner';
                w.insertBefore(banner, w.querySelector('.result-entry-header').nextSibling);
            });
            assert.deepStrictEqual((await snap(0)).order, ['result-entry-header', 'verdict-banner', 'sighting-bar', 'result-source-tabs', 'result-body']);

            await attach(1, '203.0.113.10', 'ip', { banner: true, tabs: true });
            assert.deepStrictEqual((await snap(1)).order, ['result-entry-header', 'verdict-banner', 'sighting-bar', 'result-source-tabs', 'result-body']);

            await attach(2, '203.0.113.11', 'ip', { header: false });
            assert.deepStrictEqual((await snap(2)).order, ['sighting-bar', 'result-body']);
            assert.strictEqual(await page.evaluate(() => document.querySelectorAll('.sighting-bar').length), 3);
            assert.strictEqual(await page.evaluate(() => document.getElementById('sighting-bar-1').getAttribute('aria-label')), 'Đã thấy trong mạng');
        });

        await t.test('chỉ xét các phần tử con trực tiếp của khối kết quả: banner hay tiêu đề lồng trong nội dung không được lấy làm mốc', async () => {
            await fresh();
            await page.evaluate(() => {
                const decoy = (name) => {
                    const node = document.createElement('div');
                    node.className = name;
                    node.textContent = 'lồng bên trong';
                    return node;
                };
                window.__t.mk(0).querySelector('.result-body').append(decoy('verdict-banner'), decoy('result-entry-header'));
                window.__t.mk(1, { header: false }).querySelector('.result-body').append(decoy('verdict-banner'), decoy('result-entry-header'));
            });
            assert.strictEqual(await attach(0, '203.0.113.9'), 0);
            assert.strictEqual(await attach(1, '203.0.113.10'), 0);
            assert.deepStrictEqual((await snap(0)).order, ['result-entry-header', 'sighting-bar', 'result-body']);
            assert.deepStrictEqual((await snap(1)).order, ['sighting-bar', 'result-body']);
        });

        await t.test('phân tích viên: IOC chưa ghi nhận hiện thanh nhạt kèm nút, biểu mẫu và danh sách ẩn', async () => {
            await fresh();
            assert.strictEqual(await attach(0, '203.0.113.9'), 0);
            const s = await snap(0);
            assert.strictEqual(s.state, 'none');
            assert.strictEqual(s.text, 'Chưa ghi nhận thấy trong mạng của bạn.');
            assert.deepStrictEqual(s.add, { text: 'Ghi nhận đã thấy', shown: true, expanded: 'false', focused: false });
            assert.strictEqual(s.form.shown, false);
            assert.strictEqual(s.status.shown, false);
            assert.strictEqual(s.details.shown, false);
            assert.deepStrictEqual(s.rows, []);
        });

        await t.test('người chỉ có quyền xem: IOC chưa ghi nhận không hiện gì, IOC đã ghi nhận hiện số liệu nhưng không có nút nào', async () => {
            await fresh((a) => {
                a.role = 'viewer';
                a.seed('203.0.113.7', { ageMs: 2 * DAY + 5 * MIN });
                a.seed('203.0.113.7', { ageMs: 3 * HOUR + 5 * MIN, note: 'proxy log' });
                a.seed('203.0.113.7', { ageMs: 40 * MIN });
            });
            await page.evaluate(() => { window.__role = 'viewer'; });
            assert.strictEqual(await attach(0, '203.0.113.9'), 0);
            assert.deepStrictEqual(await snap(0), { bar: false, order: ['result-entry-header', 'result-body'] });

            assert.strictEqual(await attach(1, '203.0.113.7'), 3);
            const s = await snap(1);
            assert.strictEqual(s.state, 'seen');
            assert.strictEqual(s.text, 'Đã thấy trong mạng 3 lần · lần đầu 2 ngày trước · gần nhất 40 phút trước');
            assert.strictEqual(s.add.shown, false);
            assert.strictEqual(s.details.shown, true);
            assert.strictEqual(s.details.toggle, 'Lần ghi nhận gần đây (3)');
            assert.deepStrictEqual(s.rows.map((r) => [r.when, r.who, r.note, r.del]),
                [['40 phút trước', 'bob', '', false], ['3 giờ trước', 'bob', 'proxy log', false], ['2 ngày trước', 'bob', '', false]]);
        });

        await t.test('hơn 5 lần ghi nhận: danh sách chỉ liệt kê 5 lần gần nhất và nói rõ "5 trong N"; đúng 5 lần thì không có chữ "trong"', async () => {
            await fresh((a) => {
                for (let n = 0; n < 7; n += 1) a.seed('203.0.113.9', { note: `lần ${n}`, ageMs: (n + 1) * HOUR + 5 * MIN });
            });
            assert.strictEqual(await attach(0, '203.0.113.9'), 7);
            let s = await snap(0);
            assert.strictEqual(s.details.toggle, 'Lần ghi nhận gần đây (5 trong 7)');
            assert.strictEqual(s.rows.length, 5);
            assert.strictEqual(s.text, 'Đã thấy trong mạng 7 lần · lần đầu 7 giờ trước · gần nhất 1 giờ trước');

            await fresh((a) => {
                for (let n = 0; n < 5; n += 1) a.seed('203.0.113.9', { ageMs: (n + 1) * HOUR + 5 * MIN });
            });
            assert.strictEqual(await attach(0, '203.0.113.9'), 5);
            s = await snap(0);
            assert.deepStrictEqual([s.details.toggle, s.rows.length], ['Lần ghi nhận gần đây (5)', 5]);
        });

        await t.test('không biết quyền của người dùng (thiếu hàm kiểm quyền hoặc hàm ném lỗi) thì coi như chỉ được xem', async () => {
            await fresh((a) => {
                a.seed('203.0.113.7', { user: 'u1', username: 'alice' }); // chính người này đã ghi nhận
            });
            const broken = {
                'thiếu hàm kiểm quyền': () => { window.__keepAuth = window.authHasRole; delete window.authHasRole; },
                'hàm kiểm quyền ném lỗi': () => { window.authHasRole = () => { throw new Error('auth hỏng'); }; },
            };
            let n = 0;
            try {
                for (const [label, breakAuth] of Object.entries(broken)) {
                    await page.evaluate(breakAuth);
                    assert.strictEqual(await attach(n, '203.0.113.9'), 0, label);
                    assert.deepStrictEqual(await snap(n), { bar: false, order: ['result-entry-header', 'result-body'] }, `${label}: chưa ghi nhận thì không hiện gì`);
                    assert.strictEqual(await attach(n + 1, '203.0.113.7'), 1, label);
                    const s = await snap(n + 1);
                    assert.strictEqual(s.bar, true, label);
                    assert.strictEqual(s.add.shown, false, `${label}: không có nút ghi nhận`);
                    assert.deepStrictEqual(s.rows.map((r) => [r.who, r.del]), [['alice', false]], `${label}: không có nút xóa`);
                    n += 2;
                }
            } finally {
                await page.evaluate(() => { if (window.__keepAuth) window.authHasRole = window.__keepAuth; });
            }
        });

        await t.test('mọi kiểu IOC hỗ trợ (ip, domain, url, hash) đều hiện thanh; người đã bị hạ quyền xuống chỉ xem thì không có nút xóa', async () => {
            await fresh((a) => {
                a.role = 'viewer';
                a.seed('http://evil.example/x', { user: 'u1', username: 'alice' }); // bản ghi của chính người này từ lúc còn là analyst
            });
            await page.evaluate(() => { window.__role = 'viewer'; });
            const values = [['203.0.113.9', 'ip'], ['evil.example', 'domain'], ['http://evil.example/x', 'url'], ['d41d8cd98f00b204e9800998ecf8427e', 'hash']];
            for (const [n, [value, type]] of values.entries()) assert.ok([0, 1].includes(await attach(n, value, type)), `${type}`);
            assert.strictEqual((await snap(2)).bar, true, 'url đã có ghi nhận phải hiện cho người chỉ xem');
            assert.deepStrictEqual((await snap(2)).rows.map((r) => [r.who, r.del]), [['alice', false]]);
            await page.evaluate(() => { window.__role = 'analyst'; });
            for (const [n, [value, type]] of values.entries()) {
                assert.strictEqual(await attach(n + 10, value, type), n === 2 ? 1 : 0);
                assert.strictEqual((await snap(n + 10)).bar, true, `analyst thấy thanh cho ${type}`);
            }
        });

        await t.test('người dùng bị hạ quyền khi trang đang mở: biểu mẫu đang gõ dở ở mọi khối đóng lại và nút ghi nhận biến mất', async () => {
            await fresh();
            await page.evaluate(() => Promise.all([0, 1].map((index) => window.MetisSighting.attach(window.__t.mk(index), index, 'a.example', 'domain'))));
            for (const index of [0, 1]) {
                await page.click(sel(index, '.sighting-add'));
                await page.fill(sel(index, '.sighting-input'), `đang gõ ${index}`);
            }
            await page.evaluate(() => { window.__role = 'viewer'; }); // quyền đổi khi trang vẫn mở (đăng nhập lại ở thẻ khác, quản trị viên hạ quyền)
            await page.click(sel(1, '.sighting-save')); // máy chủ giả còn nhận lần này; điều cần xem là khối kia được vẽ lại theo quyền mới
            await textIs(1, '.sighting-status', 'Đã ghi nhận.');
            for (const index of [0, 1]) {
                const s = await snap(index);
                assert.deepStrictEqual([s.add.shown, s.form.shown, s.form.note], [false, false, ''], `khối ${index}`);
                assert.ok(s.text.startsWith('Đã thấy trong mạng 1 lần'), s.text);
            }
        });

        await t.test('ghi nhận: mở biểu mẫu, gõ ghi chú, Enter; thanh cập nhật, biểu mẫu đóng và trả tiêu điểm về nút', async () => {
            await fresh();
            await attach(0, '203.0.113.9');
            await page.click(sel(0, '.sighting-add'));
            let s = await snap(0);
            assert.ok(s.form.shown && s.form.focused, 'biểu mẫu mở và ô ghi chú có tiêu điểm');
            assert.strictEqual(s.add.expanded, 'true');
            assert.strictEqual(await page.getAttribute(sel(0, '.sighting-input'), 'maxlength'), '500');

            await page.fill(sel(0, '.sighting-input'), '  EDR alert trên WS-042 ');
            await page.press(sel(0, '.sighting-input'), 'Enter');
            await until(([i]) => document.querySelector(`#sighting-bar-${i} .sighting-status`).textContent === 'Đã ghi nhận.', [0]);
            assert.deepStrictEqual(posts().map((r) => r.body), [{ value: '203.0.113.9', note: 'EDR alert trên WS-042' }]);
            assert.strictEqual(posts()[0].type, 'application/json', 'FastAPI chỉ đọc thân JSON khi có đúng Content-Type');
            s = await snap(0);
            assert.strictEqual(s.state, 'seen');
            assert.strictEqual(s.text, 'Đã thấy trong mạng 1 lần · vừa xong');
            assert.strictEqual(s.add.text, 'Ghi nhận thêm');
            assert.ok(s.add.focused, 'tiêu điểm về nút để dùng bàn phím tiếp');
            assert.deepStrictEqual([s.form.shown, s.form.note], [false, '']);
            assert.deepStrictEqual(s.status, { text: 'Đã ghi nhận.', tone: 'ok', shown: true });
            assert.deepStrictEqual(s.rows, [{ when: 'vừa xong', who: 'alice', note: 'EDR alert trên WS-042', del: true }]);
            assert.strictEqual(s.details.toggle, 'Lần ghi nhận gần đây (1)');

            await page.click(sel(0, '.sighting-add'));
            s = await snap(0);
            assert.ok(s.form.shown);
            assert.deepStrictEqual(s.status, { text: '', tone: '', shown: false }, 'mở biểu mẫu lần nữa thì thông báo cũ biến mất, không để một dòng trống');
        });

        await t.test('bấm đúp cùng ghi chú không đếm thêm và báo rõ; ghi chú khác thì đếm, mới nhất lên đầu', async () => {
            await fresh();
            await attach(0, '203.0.113.9');
            const record = async (note) => {
                await page.click(sel(0, '.sighting-add'));
                await page.fill(sel(0, '.sighting-input'), note);
                await page.click(sel(0, '.sighting-save'));
            };
            await record('lần một');
            await textIs(0, '.sighting-status', 'Đã ghi nhận.');
            await record('lần một');
            await textIs(0, '.sighting-status', 'Bạn vừa ghi nhận giống hệt, không tính thêm.');
            assert.strictEqual((await snap(0)).rows.length, 1);
            await record('lần hai');
            await until(() => document.querySelectorAll('#sighting-bar-0 .sighting-row').length === 2);
            const s = await snap(0);
            assert.strictEqual(s.text, 'Đã thấy trong mạng 2 lần · lần đầu vừa xong · gần nhất vừa xong');
            assert.deepStrictEqual(s.rows.map((r) => r.note), ['lần hai', 'lần một']);
            assert.strictEqual(posts().length, 3);
        });

        await t.test('hủy bằng nút Hủy hoặc phím Escape: đóng, xóa ghi chú đang gõ, không gửi gì, tiêu điểm về nút', async () => {
            await fresh();
            await attach(0, '203.0.113.9');
            for (const how of ['button', 'escape']) {
                await page.click(sel(0, '.sighting-add'));
                await page.fill(sel(0, '.sighting-input'), 'đang gõ dở');
                if (how === 'button') await page.click(sel(0, '.sighting-cancel'));
                else await page.press(sel(0, '.sighting-input'), 'Escape');
                const s = await snap(0);
                assert.deepStrictEqual([s.form.shown, s.form.note, s.add.focused, s.add.expanded], [false, '', true, 'false'], how);
            }
            await page.click(sel(0, '.sighting-add')); // bấm nút lần nữa khi đang mở thì đóng lại
            assert.strictEqual((await snap(0)).form.shown, true);
            await page.click(sel(0, '.sighting-add'));
            assert.strictEqual((await snap(0)).form.shown, false);
            assert.strictEqual(api.requests.filter((r) => r.kind !== 'summary').length, 0);
        });

        await t.test('ô ghi chú: tắt tự điền của trình duyệt; Escape không lan ra các hộp thoại khác; đang gửi thì Escape không làm mất ghi chú', async () => {
            await fresh();
            await attach(0, '203.0.113.9');
            await page.evaluate(() => {
                window.__esc = 0;
                window.__escListener = (event) => { if (event.key === 'Escape') window.__esc += 1; };
                document.addEventListener('keydown', window.__escListener);
            });
            try {
                await page.click(sel(0, '.sighting-add'));
                assert.strictEqual(await page.getAttribute(sel(0, '.sighting-input'), 'autocomplete'), 'off', 'ghi chú có thể chứa tên máy nội bộ: không để trình duyệt nhớ');
                await page.fill(sel(0, '.sighting-input'), 'ghi chú');
                await page.press(sel(0, '.sighting-input'), 'Escape');
                assert.strictEqual((await snap(0)).form.shown, false);
                assert.strictEqual(await page.evaluate(() => window.__esc), 0, 'Escape của biểu mẫu không được đóng luôn các hộp thoại khác của trang');
                await page.keyboard.press('Escape'); // tiêu điểm đã về nút; Escape ở đây thì trang phải nhận được (kiểm chứng trình lắng nghe còn sống)
                assert.strictEqual(await page.evaluate(() => window.__esc), 1);

                await page.click(sel(0, '.sighting-add'));
                await page.fill(sel(0, '.sighting-input'), 'đang gửi');
                api.pause(['POST']);
                await page.click(sel(0, '.sighting-save'));
                await until(() => document.querySelector('#sighting-bar-0 .sighting-save').disabled);
                await page.evaluate(() => document.querySelector('#sighting-bar-0 .sighting-input').dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true })));
                const s = await snap(0);
                assert.deepStrictEqual([s.form.shown, s.form.note], [true, 'đang gửi'], 'đang chờ máy chủ thì Escape không được đóng biểu mẫu và xóa ghi chú');
                api.release();
                await textIs(0, '.sighting-status', 'Đã ghi nhận.');
                assert.strictEqual(posts().length, 1);
            } finally {
                await page.evaluate(() => document.removeEventListener('keydown', window.__escListener));
            }
        });

        await t.test('xóa: người ghi chỉ xóa được bản ghi của mình, admin xóa được hết; thanh cập nhật theo bản tóm tắt mới', async () => {
            await fresh((a) => {
                a.seed('203.0.113.9', { user: 'u1', username: 'alice', note: 'của tôi', ageMs: 2 * HOUR });
                a.seed('203.0.113.9', { user: 'u2', username: 'bob', note: 'của bob', ageMs: HOUR });
            });
            await attach(0, '203.0.113.9');
            assert.deepStrictEqual((await snap(0)).rows.map((r) => [r.who, r.del]), [['bob', false], ['alice', true]]);
            await page.click(sel(0, '.sighting-toggle')); // nút Xóa nằm trong danh sách thu gọn
            await page.click(sel(0, '.sighting-del'));
            await textIs(0, '.sighting-status', 'Đã xóa bản ghi.');
            assert.deepStrictEqual(api.requests.filter((r) => r.method === 'DELETE').map((r) => r.path.replace(/\d+$/, 'ID')), ['/api/ioc/sightings/ID']);
            let s = await snap(0);
            assert.strictEqual(s.text, 'Đã thấy trong mạng 1 lần · 1 giờ trước');
            assert.deepStrictEqual(s.rows.map((r) => r.who), ['bob']);

            await page.evaluate(() => { window.__role = 'admin'; });
            api.role = 'admin';
            await attach(1, '203.0.113.9');
            assert.deepStrictEqual((await snap(1)).rows.map((r) => [r.who, r.del]), [['bob', true]], 'admin thấy nút xóa ở bản ghi của người khác');
            await page.click(sel(1, '.sighting-toggle'));
            await page.click(sel(1, '.sighting-del'));
            await textIs(1, '.sighting-text', 'Chưa ghi nhận thấy trong mạng của bạn.');
            s = await snap(1);
            assert.deepStrictEqual([s.state, s.details.shown, s.rows], ['none', false, []]);
        });

        await t.test('lỗi khi ghi nhận: báo lý do, giữ biểu mẫu và ghi chú đang gõ, mở khóa nút; thử lại thành công', async () => {
            await fresh();
            await attach(0, '203.0.113.9');
            await page.click(sel(0, '.sighting-add'));
            await page.fill(sel(0, '.sighting-input'), 'ghi chú quan trọng');
            const cases = [
                [{ match: 'POST', status: 403, detail: 'Không đủ quyền hạn.' }, 'Không ghi nhận được: Không đủ quyền hạn.'],
                [{ match: 'POST', status: 502, raw: true }, 'Không ghi nhận được: lỗi 502'],
                [{ match: 'POST', status: 422, detail: [{ loc: ['body', 'value'], msg: 'field required', type: 'missing' }] }, 'Không ghi nhận được: lỗi 422'], // FastAPI trả danh sách lỗi, không phải chuỗi
                [{ match: 'POST', abort: true }, 'Không ghi nhận được: không kết nối được máy chủ'],
            ];
            for (const [fail, message] of cases) {
                api.fail = fail;
                await page.click(sel(0, '.sighting-save'));
                await until(([s, expected]) => document.querySelector(s).textContent.startsWith(expected), [sel(0, '.sighting-status'), message]);
                const s = await snap(0);
                assert.strictEqual(s.status.tone, 'error');
                assert.deepStrictEqual([s.form.shown, s.form.note], [true, 'ghi chú quan trọng']);
                assert.ok(s.disabled.every((d) => d === false), 'nút và ô nhập được mở khóa để thử lại');
                assert.strictEqual(s.text, 'Chưa ghi nhận thấy trong mạng của bạn.', 'số liệu không đổi khi lỗi');
            }
            api.fail = null;
            await page.click(sel(0, '.sighting-save'));
            await textIs(0, '.sighting-status', 'Đã ghi nhận.');
            assert.strictEqual((await snap(0)).rows[0].note, 'ghi chú quan trọng');
        });

        await t.test('lỗi khi xóa: báo lý do, giữ nguyên danh sách, mở khóa nút và thử lại được', async () => {
            await fresh((a) => a.seed('203.0.113.9', { user: 'u1', username: 'alice', ageMs: HOUR }));
            await attach(0, '203.0.113.9');
            api.fail = { match: 'DELETE', status: 404, detail: 'Không tìm thấy bản ghi này (có thể đã bị xóa).' };
            await page.click(sel(0, '.sighting-toggle'));
            await page.click(sel(0, '.sighting-del'));
            await textIs(0, '.sighting-status', 'Không xóa được: Không tìm thấy bản ghi này (có thể đã bị xóa).');
            const s = await snap(0);
            assert.deepStrictEqual([s.status.tone, s.rows.length, s.text], ['error', 1, 'Đã thấy trong mạng 1 lần · 1 giờ trước']);
            assert.deepStrictEqual(s.disabled, [false, false], 'nút Ghi nhận thêm và nút Xóa phải được mở khóa sau lỗi');

            api.fail = null;
            await page.click(sel(0, '.sighting-del'));
            await textIs(0, '.sighting-status', 'Đã xóa bản ghi.');
            assert.strictEqual(api.requests.filter((r) => r.method === 'DELETE').length, 2);
            assert.deepStrictEqual((await snap(0)).rows, []);
        });

        await t.test('đang xóa: kể cả khi nút Xóa bị bật lại và bấm tiếp, chỉ một lệnh xóa được gửi', async () => {
            await fresh((a) => a.seed('203.0.113.9', { user: 'u1', username: 'alice', ageMs: HOUR }));
            await attach(0, '203.0.113.9');
            await page.click(sel(0, '.sighting-toggle'));
            api.pause(['DELETE']);
            await page.click(sel(0, '.sighting-del'));
            await until(() => document.querySelector('#sighting-bar-0 .sighting-del').disabled);
            await page.evaluate(() => { // bất kể thứ gì khiến nút sáng lại (dựng lại danh sách, tiện ích trình duyệt...), trạng thái bận vẫn phải chặn
                const button = document.querySelector('#sighting-bar-0 .sighting-del');
                button.disabled = false;
                button.click();
                button.click();
            });
            await new Promise((resolve) => setTimeout(resolve, 150));
            api.release();
            await textIs(0, '.sighting-status', 'Đã xóa bản ghi.');
            assert.strictEqual(api.requests.filter((r) => r.method === 'DELETE').length, 1);
            assert.ok((await snap(0)).disabled.every((d) => d === false));
        });

        await t.test('dòng thiếu dữ liệu: không ghi chú thì không có phần tử ghi chú, không tên thì hiện dấu gạch, mốc thời gian lạ giữ nguyên chữ', async () => {
            await fresh((a) => {
                a.seed('203.0.113.9', { user: 'u1', username: '', note: '', ageMs: 3 * HOUR + 5 * MIN });
                a.seed('203.0.113.9', { user: 'u2', username: 'bob', note: 'có ghi chú', ageMs: 2 * DAY + 5 * MIN });
                a.seed('203.0.113.9', { user: 'u1', username: 'alice', note: '', ageMs: HOUR }).seen_at = 'chưa rõ';
            });
            await attach(0, '203.0.113.9');
            await page.click(sel(0, '.sighting-toggle'));
            const rows = await page.evaluate(() => Array.from(document.querySelectorAll('#sighting-bar-0 .sighting-row')).map((row) => {
                const when = row.querySelector('.sighting-when');
                const del = row.querySelector('.sighting-del');
                return {
                    when: when.textContent, title: when.title, who: row.querySelector('.sighting-who').textContent,
                    notes: row.querySelectorAll('.sighting-row-note').length, label: del ? del.getAttribute('aria-label') : null,
                };
            }));
            const byWho = Object.fromEntries(rows.map((r) => [r.who, r]));
            assert.deepStrictEqual(Object.keys(byWho).sort(), ['alice', 'bob', '—']);

            assert.strictEqual(byWho['—'].notes, 0, 'ghi chú rỗng thì không dựng phần tử ghi chú');
            assert.strictEqual(byWho.bob.notes, 1);
            assert.strictEqual(byWho.alice.notes, 0);

            const seenAt = (who) => api.rows.find((r) => r.username === who).seen_at;
            const local = (value) => page.evaluate((v) => new Date(v).toLocaleString(), value);
            assert.strictEqual(byWho['—'].when, '3 giờ trước');
            assert.strictEqual(byWho['—'].title, await local(seenAt('')), 'rê chuột vào thời gian thấy giờ chính xác');
            assert.strictEqual(byWho.bob.title, await local(seenAt('bob')));
            assert.strictEqual(byWho.alice.when, 'chưa rõ', 'mốc thời gian không đọc được thì hiện nguyên văn');
            assert.strictEqual(byWho.alice.title, 'chưa rõ');
            assert.strictEqual(byWho.alice.label, 'Xóa bản ghi của alice lúc chưa rõ');
            assert.strictEqual(byWho['—'].label, `Xóa bản ghi của người dùng lúc ${await local(seenAt(''))}`);
        });

        await t.test('khối dùng lại cho IOC khác: thanh của IOC cũ biến mất ngay trong lúc chờ, kể cả khi IOC mới chưa có ghi nhận nào mà người xem chỉ có quyền xem', async () => {
            await fresh((a) => {
                a.seed('a.example', { note: 'của A 1' });
                a.seed('a.example', { note: 'của A 2' });
                a.seed('b.example', { note: 'của B' });
            });
            assert.strictEqual(await attach(0, 'a.example', 'domain'), 2);
            assert.strictEqual((await snap(0)).bar, true);

            api.pause(['summary']);
            await page.evaluate(() => { window.__next = window.MetisSighting.attach(window.__w[0], 0, 'b.example', 'domain'); });
            await new Promise((resolve) => setTimeout(resolve, 100));
            assert.deepStrictEqual(await snap(0), { bar: false, order: ['result-entry-header', 'result-body'] }, 'thanh của A không được nằm đó khi khối đã sang B');
            api.release();
            assert.strictEqual(await page.evaluate(() => window.__next.then((s) => s.count)), 1);
            assert.strictEqual((await snap(0)).rows[0].note, 'của B');
            await page.click(sel(0, '.sighting-add'));
            await page.fill(sel(0, '.sighting-input'), 'ghi cho B');
            await page.click(sel(0, '.sighting-save'));
            await textIs(0, '.sighting-status', 'Đã ghi nhận.');
            assert.deepStrictEqual(posts().map((r) => r.body), [{ value: 'b.example', note: 'ghi cho B' }], 'ghi nhận gửi đúng IOC hiện tại của khối, không phải IOC cũ');
            assert.deepStrictEqual((await snap(0)).rows.map((r) => r.note), ['ghi cho B', 'của B']);

            // Người chỉ có quyền xem: IOC mới chưa có ghi nhận thì không có thanh nào, thanh của IOC cũ cũng không được ở lại.
            await page.evaluate(() => { window.__role = 'viewer'; });
            api.role = 'viewer';
            assert.strictEqual(await attach(1, 'a.example', 'domain'), 2);
            assert.strictEqual((await snap(1)).bar, true);
            assert.strictEqual(await attach(1, 'c.example', 'domain'), 0);
            assert.deepStrictEqual(await snap(1), { bar: false, order: ['result-entry-header', 'result-body'] });
            assert.strictEqual(await page.evaluate(() => document.querySelectorAll('#sighting-bar-1').length), 0);
        });

        await t.test('đang chờ máy chủ: mọi nút (cả nút Xóa) bị khóa và một lần gửi không thành hai', async () => {
            await fresh((a) => a.seed('203.0.113.9', { user: 'u1', username: 'alice', ageMs: HOUR }));
            await attach(0, '203.0.113.9');
            await page.click(sel(0, '.sighting-toggle')); // mở danh sách để nút Xóa hiện ra
            await page.click(sel(0, '.sighting-add'));
            await page.fill(sel(0, '.sighting-input'), 'chờ');
            api.pause();
            await page.click(sel(0, '.sighting-save'));
            await until(() => document.querySelector('#sighting-bar-0 .sighting-save').disabled);
            const s = await snap(0);
            assert.ok(s.disabled.length >= 5 && s.disabled.every((d) => d === true), JSON.stringify(s.disabled)); // Ghi nhận, ô, Lưu, Hủy, Xóa
            await page.evaluate(() => document.querySelector('#sighting-bar-0 .sighting-form').requestSubmit());
            await page.evaluate(() => document.querySelector('#sighting-bar-0 .sighting-form').requestSubmit());
            api.release();
            await textIs(0, '.sighting-status', 'Đã ghi nhận.');
            assert.strictEqual(posts().length, 1);
            assert.ok((await snap(0)).disabled.every((d) => d === false));
        });

        await t.test('đang chờ máy chủ mà khối bị vẽ lại (do khối khác cùng IOC cập nhật): các nút xóa mới dựng vẫn bị khóa', async () => {
            await fresh((a) => {
                a.seed('203.0.113.9', { user: 'u1', username: 'alice', note: 'một', ageMs: 2 * HOUR });
                a.seed('203.0.113.9', { user: 'u1', username: 'alice', note: 'hai', ageMs: HOUR });
            });
            await page.evaluate(() => Promise.all([0, 1].map((index) => window.MetisSighting.attach(window.__t.mk(index), index, '203.0.113.9', 'ip'))));
            await page.click(sel(0, '.sighting-toggle'));
            await page.click(sel(0, '.sighting-add'));
            await page.fill(sel(0, '.sighting-input'), 'đang gửi');
            api.pause(['POST']);
            await page.click(sel(0, '.sighting-save'));
            await until(() => document.querySelector('#sighting-bar-0 .sighting-save').disabled);
            await page.evaluate(() => document.querySelector('#sighting-bar-1 .sighting-del').click()); // khối 1 xóa một bản ghi, khối 0 phải vẽ lại danh sách
            await textIs(1, '.sighting-status', 'Đã xóa bản ghi.');
            let s = await snap(0);
            assert.strictEqual(s.rows.length, 1, 'khối 0 đã vẽ lại danh sách');
            assert.ok(s.disabled.length >= 5 && s.disabled.every((d) => d === true), JSON.stringify(s.disabled));
            api.release();
            await textIs(0, '.sighting-status', 'Đã ghi nhận.');
            s = await snap(0);
            assert.strictEqual(s.rows.length, 2);
            assert.ok(s.disabled.every((d) => d === false));
        });

        await t.test('khối khác cùng IOC cập nhật: ô ghi chú đang gõ dở vẫn giữ tiêu điểm và chữ, thanh không bị tháo ra gắn lại', async () => {
            await fresh((a) => a.seed('203.0.113.9', { user: 'u1', username: 'alice', ageMs: HOUR }));
            await page.evaluate(() => Promise.all([0, 1].map((index) => window.MetisSighting.attach(window.__t.mk(index), index, '203.0.113.9', 'ip'))));
            await page.click(sel(0, '.sighting-add'));
            await page.fill(sel(0, '.sighting-input'), 'đang gõ dở');
            await page.evaluate(() => {
                window.__moved = 0;
                window.__observer = new MutationObserver((records) => { window.__moved += records.length; });
                window.__observer.observe(window.__w[0], { childList: true });
            });
            await page.evaluate(() => document.querySelector('#sighting-bar-1 .sighting-del').click()); // khối 1 xóa bản ghi, khối 0 được làm mới
            await textIs(1, '.sighting-status', 'Đã xóa bản ghi.');
            await textIs(0, '.sighting-text', 'Chưa ghi nhận thấy trong mạng của bạn.');
            const out = await page.evaluate(() => {
                window.__observer.disconnect();
                const input = document.querySelector('#sighting-bar-0 .sighting-input');
                return { focused: document.activeElement === input, value: input.value, moved: window.__moved };
            });
            assert.deepStrictEqual(out, { focused: true, value: 'đang gõ dở', moved: 0 });
        });

        await t.test('cùng một IOC ở nhiều khối (kể cả viết khác hoa/thường) được làm mới cùng lúc, khối đã rời trang bị bỏ qua', async () => {
            await fresh();
            await page.evaluate(() => Promise.all([
                [0, 'Evil.Example'], [1, 'evil.example'], [2, 'evil.example'],
            ].map(([index, value]) => window.MetisSighting.attach(window.__t.mk(index), index, value, 'domain'))));
            assert.strictEqual(api.requests.filter((r) => r.kind === 'summary').length, 1, 'cùng nhịp thì một request');
            assert.deepStrictEqual(api.requests[0].body.values, ['Evil.Example', 'evil.example']);
            assert.strictEqual(api.requests[0].type, 'application/json');
            await page.evaluate(() => window.__w[2].remove());
            await page.click(sel(0, '.sighting-add'));
            await page.fill(sel(0, '.sighting-input'), 'từ khối 0');
            await page.click(sel(0, '.sighting-save'));
            await textIs(1, '.sighting-text', 'Đã thấy trong mạng 1 lần · vừa xong');
            assert.deepStrictEqual(posts().map((r) => r.body.value), ['Evil.Example'], 'gửi đúng giá trị người dùng đã tra; máy chủ tự chuẩn hóa');
            assert.strictEqual(api.requests.filter((r) => r.kind === 'summary').length, 1, 'khối khác được làm mới mà không phải hỏi lại');
            assert.deepStrictEqual((await snap(1)).rows.map((r) => r.note), ['từ khối 0']);
            assert.strictEqual(await page.evaluate(() => window.__w[2].querySelector('.sighting-text').textContent), 'Chưa ghi nhận thấy trong mạng của bạn.', 'khối đã gỡ khỏi trang không bị đụng tới');
        });

        await t.test('các khối kết quả đã gỡ khỏi trang được dọn, không giữ mãi trong bộ nhớ', async () => {
            await fresh();
            const tracked = await page.evaluate(async () => {
                for (let n = 0; n < 450; n += 1) {
                    const wrapper = window.__t.mk(n);
                    await window.MetisSighting.attach(wrapper, n, `10.9.${Math.floor(n / 250)}.${n % 250}`, 'ip');
                    wrapper.remove(); // người dùng tra cứu tiếp, khối cũ bị gỡ
                }
                return window.MetisSighting.stats().tracked;
            });
            assert.ok(tracked <= 201, `đang giữ ${tracked} IOC của các khối đã gỡ`);
            const alive = await page.evaluate(async () => {
                const wrapper = window.__t.mk(999);
                await window.MetisSighting.attach(wrapper, 999, '10.99.0.1', 'ip');
                return window.MetisSighting.stats().tracked;
            });
            assert.ok(alive >= 1, 'khối còn trên trang vẫn được theo dõi');
        });

        await t.test('khối dùng lại cho IOC khác: câu trả lời muộn của IOC cũ không ghi đè câu trả lời của IOC mới', async () => {
            await fresh((a) => {
                a.seed('a.example', { note: 'của A' });
                a.seed('b.example', { note: 'của B 1' });
                a.seed('b.example', { note: 'của B 2' });
            });
            api.pause(['summary']);
            await page.evaluate(() => {
                const w = window.__t.mk(0);
                window.__first = window.MetisSighting.attach(w, 0, 'a.example', 'domain');
                window.__again = window.MetisSighting.attach(w, 0, 'a.example', 'domain');
            });
            assert.strictEqual(await page.evaluate(() => window.__first === window.__again), true, 'cùng wrapper, cùng giá trị: trả đúng lời hứa cũ');
            await new Promise((resolve) => setTimeout(resolve, 80)); // request của A đã đi và đang chờ máy chủ
            await page.evaluate(() => { window.__second = window.MetisSighting.attach(window.__w[0], 0, 'b.example', 'domain'); });
            await new Promise((resolve) => setTimeout(resolve, 80));
            assert.strictEqual(api.requests.filter((r) => r.kind === 'summary').length, 2);
            api.release();
            const out = await page.evaluate(async () => ({ first: await window.__first, second: (await window.__second).count }));
            assert.strictEqual(out.first, null, 'câu trả lời của IOC cũ bị bỏ');
            assert.strictEqual(out.second, 2);
            const s = await snap(0);
            assert.ok(s.text.startsWith('Đã thấy trong mạng 2 lần'), s.text);
            assert.deepStrictEqual(s.rows.map((r) => r.note).sort(), ['của B 1', 'của B 2']);
            assert.strictEqual(await page.evaluate(() => document.querySelectorAll('.sighting-bar').length), 1, 'dùng lại thanh cũ, không dựng thêm');
        });

        await t.test('khối dùng lại cho IOC khác: thông báo, biểu mẫu mở dở và chữ đang gõ của IOC cũ không theo sang IOC mới', async () => {
            await fresh((a) => {
                a.seed('a.example');
                a.seed('b.example');
            });
            await attach(0, 'a.example', 'domain');
            await page.click(sel(0, '.sighting-add'));
            await page.fill(sel(0, '.sighting-input'), 'ghi cho A');
            await page.click(sel(0, '.sighting-save'));
            await textIs(0, '.sighting-status', 'Đã ghi nhận.');
            assert.strictEqual(await attach(0, 'b.example', 'domain'), 1);
            let s = await snap(0);
            assert.deepStrictEqual(s.status, { text: '', tone: '', shown: false }, 'thông báo của IOC cũ không hiện ở IOC mới');

            await page.click(sel(0, '.sighting-add'));
            await page.fill(sel(0, '.sighting-input'), 'gõ dở cho B');
            assert.strictEqual(await attach(0, 'a.example', 'domain'), 2);
            s = await snap(0);
            assert.deepStrictEqual([s.form.shown, s.form.note, s.add.expanded], [false, '', 'false'], 'biểu mẫu mở dở được đóng và xóa chữ khi khối sang IOC khác');
        });

        await t.test('máy chủ trả giá trị chuẩn hóa khác lúc ghi nhận: thanh vẫn cập nhật bình thường', async () => {
            await fresh((a) => { a.rewrite = (value) => `${value}.`; });
            await attach(0, 'a.example', 'domain');
            await page.click(sel(0, '.sighting-add'));
            await page.fill(sel(0, '.sighting-input'), 'x');
            await page.click(sel(0, '.sighting-save'));
            await textIs(0, '.sighting-status', 'Đã ghi nhận.');
            const s = await snap(0);
            assert.ok(s.text.startsWith('Đã thấy trong mạng 1 lần'), s.text);
            assert.deepStrictEqual(s.rows.map((r) => r.note), ['x']);
        });

        for (const action of ['ghi nhận', 'xóa']) {
            await t.test(`khối đổi sang IOC khác khi lệnh ${action} còn đang chờ: câu trả lời cũ không đụng tới khối`, async () => {
                await fresh((a) => {
                    a.seed('a.example', { user: 'u1', username: 'alice', note: 'của A', ageMs: HOUR });
                    a.seed('b.example', { note: 'của B 1' });
                    a.seed('b.example', { note: 'của B 2' });
                });
                assert.strictEqual(await attach(0, 'a.example', 'domain'), 1);
                if (action === 'ghi nhận') {
                    await page.click(sel(0, '.sighting-add'));
                    await page.fill(sel(0, '.sighting-input'), 'cho A');
                    api.pause(['POST']);
                    await page.click(sel(0, '.sighting-save'));
                } else {
                    await page.click(sel(0, '.sighting-toggle'));
                    api.pause(['DELETE']);
                    await page.click(sel(0, '.sighting-del'));
                }
                await until(() => document.querySelector('#sighting-bar-0 .sighting-add').disabled);
                assert.strictEqual(await attach(0, 'b.example', 'domain'), 2, 'khối dùng lại cho IOC khác trong lúc chờ');
                api.release();
                await new Promise((resolve) => setTimeout(resolve, 300)); // câu trả lời của IOC cũ đã về
                const s = await snap(0);
                assert.ok(s.text.startsWith('Đã thấy trong mạng 2 lần'), `phải còn là của B: ${s.text}`);
                assert.deepStrictEqual(s.rows.map((r) => r.note).sort(), ['của B 1', 'của B 2']);
                assert.deepStrictEqual(s.status, { text: '', tone: '', shown: false }, 'thông báo của lệnh cũ không hiện ở khối mới');
                assert.strictEqual(s.form.shown, false);
                assert.ok(s.disabled.every((d) => d === false), 'khối mới không bị khóa');
            });
        }

        await t.test('khối đã chuyển sang IOC khác không còn bị làm mới theo IOC cũ', async () => {
            await fresh((a) => {
                a.seed('a.example', { note: 'của A' });
                a.seed('b.example', { note: 'của B' });
            });
            assert.strictEqual(await attach(0, 'a.example', 'domain'), 1);
            assert.strictEqual(await attach(1, 'a.example', 'domain'), 1);
            assert.strictEqual(await attach(0, 'b.example', 'domain'), 1, 'khối 0 dùng lại cho IOC khác');
            await page.click(sel(1, '.sighting-add'));
            await page.fill(sel(1, '.sighting-input'), 'lần hai của A');
            await page.click(sel(1, '.sighting-save'));
            await textIs(1, '.sighting-status', 'Đã ghi nhận.');
            const [s0, s1] = [await snap(0), await snap(1)];
            assert.ok(s1.text.startsWith('Đã thấy trong mạng 2 lần'), s1.text);
            assert.ok(s0.text.startsWith('Đã thấy trong mạng 1 lần'), `khối 0 vẫn là của B: ${s0.text}`);
            assert.deepStrictEqual(s0.rows.map((r) => r.note), ['của B']);
        });

        await t.test('không tải được (HTTP lỗi, mất mạng): không có thanh, attach trả null và trang không báo lỗi', async () => {
            for (const fail of [{ match: 'summary', status: 500, detail: 'lỗi' }, { match: 'summary', abort: true }, { match: 'summary', status: 401, detail: 'Chưa xác thực' }]) {
                await fresh();
                api.fail = fail;
                assert.strictEqual(await attach(0, '203.0.113.9'), null);
                assert.deepStrictEqual(await snap(0), { bar: false, order: ['result-entry-header', 'result-body'] });
            }
            assert.deepStrictEqual(pageErrors, []);
        });

        await t.test('tên kiểu IOC viết hoa hay thường kiểu nào cũng được hiểu', async () => {
            await fresh();
            const values = [['203.0.113.9', 'IP'], ['evil.example', 'Domain'], ['http://evil.example/x', 'URL'], ['d41d8cd98f00b204e9800998ecf8427e', 'Hash']];
            for (const [n, [value, type]] of values.entries()) {
                assert.strictEqual(await attach(n, value, type), 0, type);
                assert.strictEqual((await snap(n)).bar, true, `thanh cho kiểu ${type}`);
            }
        });

        await t.test('lỗi bất ngờ khi dựng thanh (khối kết quả hỏng): attach vẫn trả null, không ném lỗi ra ngoài', async () => {
            await fresh();
            const out = await page.evaluate(async () => {
                const settled = await Promise.allSettled([window.MetisSighting.attach({}, 0, 'a.example', 'domain')]); // không phải phần tử DOM
                return settled.map((r) => [r.status, r.value === null]);
            });
            assert.deepStrictEqual(out, [['fulfilled', true]]);
            assert.deepStrictEqual(pageErrors, []);
        });

        await t.test('kiểu IOC không hỗ trợ: không gửi gì', async () => {
            await fresh();
            for (const [value, type] of [['từ khóa', 'keyword'], ['AS13335', 'infra'], ['a@b.example', 'email'], ['', 'ip']]) {
                assert.strictEqual(await attach(0, value, type), null);
            }
            assert.strictEqual(api.requests.length, 0);
        });

        await t.test('nội dung độc hại từ máy chủ chỉ là chữ: không thành phần tử, không chạy mã', async () => {
            const evilName = '<img src=x onerror="window.__xss=1">';
            const evilNote = '"><script>window.__xss=2</script><svg onload="window.__xss=3"><a href="javascript:window.__xss=4">x</a>';
            await fresh((a) => {
                a.me = { id: 'u1', username: evilName };
                a.seed('203.0.113.9', { user: 'u1', username: evilName, note: evilNote });
            });
            await attach(0, '203.0.113.9');
            await page.click(sel(0, '.sighting-toggle'));
            const out = await page.evaluate(() => {
                const bar = document.querySelector('.sighting-bar');
                return {
                    xss: window.__xss,
                    foreign: bar.querySelectorAll('img, script, svg, a, iframe, style').length,
                    who: bar.querySelector('.sighting-who').textContent,
                    note: bar.querySelector('.sighting-row-note').textContent,
                    label: bar.querySelector('.sighting-del').getAttribute('aria-label'),
                };
            });
            assert.deepStrictEqual([out.xss, out.foreign], [undefined, 0]);
            assert.strictEqual(out.who, evilName);
            assert.strictEqual(out.note, evilNote);
            assert.ok(out.label.includes(evilName));
            assert.deepStrictEqual(pageErrors, []);
        });

        await t.test('màn hình hẹp: ghi chú dài không dính chữ cũng không làm trang tràn ngang', async () => {
            await fresh((a) => {
                a.seed('203.0.113.9', { user: 'u1', username: 'alice', note: 'x'.repeat(500), ageMs: HOUR });
                a.seed('203.0.113.9', { user: 'u2', username: 'bob-' + 'y'.repeat(60), note: 'z '.repeat(120), ageMs: 2 * HOUR });
            });
            await page.setViewportSize({ width: 320, height: 700 });
            await attach(0, '203.0.113.9');
            await page.click(sel(0, '.sighting-toggle'));
            await page.click(sel(0, '.sighting-add'));
            await page.fill(sel(0, '.sighting-input'), 'w'.repeat(500));
            const out = await page.evaluate(() => {
                const bar = document.querySelector('.sighting-bar');
                const box = bar.getBoundingClientRect();
                const overflowing = Array.from(bar.querySelectorAll('*')).filter((n) => n.offsetParent !== null && n.getBoundingClientRect().right > box.right + 1).map((n) => n.className);
                return { page: document.scrollingElement.scrollWidth, view: window.innerWidth, bar: [bar.scrollWidth, bar.clientWidth], overflowing, width: box.width };
            });
            assert.ok(out.page <= out.view, `trang tràn ngang: ${out.page} > ${out.view}`);
            assert.ok(out.bar[0] <= out.bar[1], `thanh tràn: ${out.bar}`);
            assert.deepStrictEqual(out.overflowing, []);
            assert.ok(out.width > 200 && out.width <= 320, `độ rộng thanh ${out.width}`);
        });

        await t.test('hộp xuất STIX: kèm sighting mặc định tắt, nhớ lựa chọn của người dùng và chỉ gửi include_sightings khi được chọn', async () => {
            await fresh();
            await page.evaluate(() => localStorage.removeItem('metis_stix_sightings'));
            await addStixButton();
            const checked = () => page.evaluate(() => document.querySelector('.stix-menu-check input').checked);
            const exported = stixExported;

            await page.click('#stix-btn');
            assert.strictEqual(await checked(), false, 'mặc định tắt: dữ liệu nội bộ');
            assert.ok((await page.textContent('.stix-menu-check')).includes('sighting'));
            assert.ok((await page.getAttribute('.stix-menu-check', 'title')).includes('không kèm người ghi nhận hay ghi chú'), 'chú thích nói rõ gói không lộ người ghi nhận');
            assert.ok((await page.textContent('.stix-menu-hint')).includes('dữ liệu nội bộ'), 'hộp nói rõ sighting là dữ liệu nội bộ');
            await page.click('.stix-menu-btn-primary');
            await exported(1);
            assert.ok(!('include_sightings' in api.exports[0]), JSON.stringify(api.exports[0]));

            await page.click('#stix-btn');
            await page.check('.stix-menu-check input');
            await page.click('.stix-menu-btn-primary');
            await exported(2);
            assert.strictEqual(api.exports[1].include_sightings, true);

            await page.click('#stix-btn');
            assert.strictEqual(await checked(), true, 'nhớ lựa chọn lần trước');
            await page.uncheck('.stix-menu-check input');
            await page.click('.stix-menu-btn-primary');
            await exported(3);
            assert.ok(!('include_sightings' in api.exports[2]));
            await page.click('#stix-btn');
            assert.strictEqual(await checked(), false, 'bỏ chọn cũng được nhớ');
            await page.keyboard.press('Escape');
        });

        await t.test('hộp xuất STIX: lựa chọn sighting và TLP được nhớ riêng, không đè lên nhau; kho lưu trữ hỏng thì sighting mặc định tắt', async () => {
            await fresh();
            await page.evaluate(() => { localStorage.removeItem('metis_stix_sightings'); localStorage.removeItem('metis_stix_tlp'); });
            await addStixButton();
            const state = () => page.evaluate(() => ({
                tlp: document.querySelectorAll('.stix-menu-select')[1].value,
                sightings: document.querySelector('.stix-menu-check input').checked,
            }));
            try {
                await page.click('#stix-btn');
                await page.locator('.stix-menu-select').nth(1).selectOption('amber');
                await page.check('.stix-menu-check input');
                await page.click('.stix-menu-btn-primary');
                await stixExported(1);
                assert.deepStrictEqual([api.exports[0].tlp, api.exports[0].include_sightings], ['amber', true]);

                await page.click('#stix-btn');
                assert.deepStrictEqual(await state(), { tlp: 'amber', sightings: true }, 'hai lựa chọn nhớ riêng, không đè lên nhau');
                await page.keyboard.press('Escape');

                await page.evaluate(() => { // trình duyệt chặn lưu trữ (chế độ riêng tư, chính sách doanh nghiệp): dữ liệu nội bộ vẫn mặc định tắt
                    window.__getItem = Storage.prototype.getItem;
                    Storage.prototype.getItem = () => { throw new Error('bị chặn'); };
                });
                await page.click('#stix-btn');
                assert.deepStrictEqual(await state(), { tlp: '', sightings: false });
                await page.keyboard.press('Escape');
            } finally {
                await page.evaluate(() => {
                    if (window.__getItem) Storage.prototype.getItem = window.__getItem;
                    localStorage.removeItem('metis_stix_sightings');
                    localStorage.removeItem('metis_stix_tlp');
                });
            }
        });

        assert.deepStrictEqual(pageErrors, [], 'không có lỗi script trong suốt các kịch bản');
    } finally {
        await browser.close();
    }
});
