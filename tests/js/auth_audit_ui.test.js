'use strict';
// Hộp thoại "Nhật ký kiểm toán" của quản trị viên (auth.js + auth.css) chạy trên Chromium THẬT, backend được giả bằng page.route. Khóa:
//  - mục menu chỉ có ở admin (analyst/viewer không thấy; máy chủ vẫn chặn bằng 403, đây chỉ là phần giao diện);
//  - bảng dựng đúng từ GET /api/admin/audit: loại, người dùng (hoặc "ẩn danh"), hành động, mã trạng thái, IP, chi tiết dạng khóa=giá trị;
//  - mọi giá trị trong nhật ký đều do người ngoài quyết định một phần (tên đăng nhập thử, đường dẫn bị dò) nên KHÔNG được thành HTML hay thoát
//    khỏi thuộc tính (XSS lưu trữ vào chính trang của quản trị viên);
//  - bộ lọc gửi đúng tham số, đổi bộ lọc quay về trang đầu, phân trang theo 50 dòng và khóa nút ở hai đầu;
//  - lỗi 403/500/mất kết nối hiện thông báo rõ; phản hồi chậm của lần tải cũ không ghi đè lần tải mới; trang bị dọn trống thì quay về đầu;
//  - đóng bằng nút ✕, bấm nền, hoặc khi phiên hết hạn; bố cục vừa màn hình ở máy tính và điện thoại, phần phân trang luôn nhìn thấy.
// Không có Playwright hay Chromium thì bài này tự bỏ qua; muốn chạy thì đặt NODE_PATH tới thư mục node_modules có `playwright`.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const FRONTEND = path.join(__dirname, '..', '..', 'frontend');
const ORIGIN = 'http://metis.test';
const PAGE = `<!doctype html><meta charset="utf-8"><title>nhat ky</title>
<link rel="stylesheet" href="/auth.css">
<main class="main-content"><h1>Trang</h1></main>
<script src="/auth.js"></script>`;

function loadPlaywright() {
    try { return require('playwright'); } catch (_) { return null; }
}

const deferred = () => {
    let resolve;
    const promise = new Promise((res) => { resolve = res; });
    return { promise, resolve };
};

const waitFor = async (fn, what, ms = 4000) => {
    const end = Date.now() + ms;
    while (Date.now() < end) {
        if (await fn()) return;
        await new Promise((r) => setTimeout(r, 25));
    }
    throw new Error(`hết thời gian chờ: ${what}`);
};

// Một sự kiện nhật ký có đủ trường như backend/audit_log.py trả về.
const event = (i, over = {}) => ({
    id: 1000 - i, ts: 1760000000 + i, category: 'change', action: 'POST /api/admin/users', method: 'POST', path: '/api/admin/users',
    status: 200, user_id: 'u1', username: 'alice', role: 'admin', ip: '10.0.0.5', detail: { username: 'bob', role: 'analyst' }, ...over,
});

const RETENTION = { max_rows: 200000, days: 365 };
const pageOf = (items, total, offset) => ({ status: 200, body: { items, total, limit: 50, offset, retention: RETENTION } });

function makeApi(role) {
    const api = { role, audits: [], authorization: [], reply: null, holdNext: null, completed: 0 };
    api.reply = (q) => pageOf([event(1), event(2)], 2, Number(q.offset));
    api.handle = async (route) => {
        const req = route.request();
        const url = new URL(req.url());
        const json = (status, body) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
        if (url.pathname === '/api/auth/me') return json(200, { id: 'u1', username: 'alice', role: api.role });
        if (url.pathname === '/api/admin/audit') {
            const query = Object.fromEntries(url.searchParams);
            api.audits.push(query);
            api.authorization.push(req.headers().authorization || '');
            const gate = api.holdNext;
            if (gate) { api.holdNext = null; await gate.promise; }
            const answer = api.reply(query);
            api.completed += 1;
            if (answer === 'abort') return route.abort();
            if (typeof answer.body === 'string') return route.fulfill({ status: answer.status, contentType: 'text/plain', body: answer.body });
            return json(answer.status, answer.body);
        }
        return route.fulfill({ status: 404, body: 'not found' });
    };
    return api;
}

// Đọc bảng trong hộp thoại thành mảng các hàng; mỗi hàng là mảng văn bản của 7 ô.
const rows = (page) => page.evaluate(() => [...document.querySelectorAll('#audit-table-wrap tbody tr')]
    .map((tr) => [...tr.children].map((td) => td.textContent.trim())));
const modalCount = (page) => page.locator('#auth-audit-modal').count(); // số nguyên: đưa ElementHandle vào assert thì khi đỏ Node in diff của cả đối tượng Playwright (rất nặng)
const tableText = (page) => page.evaluate(() => document.getElementById('audit-table-wrap').textContent.trim());
const range = (page) => page.evaluate(() => document.getElementById('audit-range').textContent);
const pagerState = (page) => page.evaluate(() => ({
    newer: document.getElementById('audit-newer').disabled, older: document.getElementById('audit-older').disabled,
}));

test('hộp thoại nhật ký kiểm toán trên Chromium thật (auth.js + auth.css)', { timeout: 240000 }, async (t) => {
    const pw = loadPlaywright();
    if (!pw) return t.skip('chưa có Playwright (đặt NODE_PATH tới thư mục node_modules có playwright)');
    let browser;
    try {
        browser = await pw.chromium.launch({ args: ['--no-sandbox'] });
    } catch (err) {
        return t.skip(`không khởi chạy được Chromium: ${String(err.message).split('\n')[0]}`);
    }
    try {
        const open = async ({ role = 'admin', viewport = null } = {}) => {
            const context = await browser.newContext(viewport ? { viewport } : {});
            const page = await context.newPage();
            const errors = [];
            page.on('pageerror', (e) => errors.push(String(e)));
            const api = makeApi(role);
            await context.addInitScript(() => { try { sessionStorage.setItem('metis_session_token', 'tok-A'); } catch (_) { /* bỏ qua */ } });
            await page.route('**/*', (route) => {
                const url = new URL(route.request().url());
                if (url.origin !== ORIGIN) return route.abort();
                if (url.pathname === '/') return route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', body: PAGE });
                if (url.pathname === '/auth.js' || url.pathname === '/auth.css') {
                    const type = url.pathname.endsWith('.css') ? 'text/css' : 'application/javascript';
                    return route.fulfill({ status: 200, contentType: `${type}; charset=utf-8`, body: fs.readFileSync(path.join(FRONTEND, url.pathname.slice(1)), 'utf8') });
                }
                return api.handle(route);
            });
            await page.goto(`${ORIGIN}/`);
            await page.waitForSelector('#auth-user-menu');
            return { page, api, errors, context };
        };
        const openModal = async (s) => {
            await s.page.click('#auth-badge-btn');
            await s.page.click('#auth-audit-btn');
            await s.page.waitForSelector('#auth-audit-modal');
        };
        const done = async (s) => {
            assert.deepStrictEqual(s.errors, [], 'trang không được có lỗi JavaScript chưa bắt');
            await s.context.close();
        };

        await t.test('mục menu chỉ có ở quản trị viên', async () => {
            for (const role of ['admin', 'analyst', 'viewer']) {
                const s = await open({ role });
                await s.page.click('#auth-badge-btn');
                const has = (await s.page.$('#auth-audit-btn')) !== null;
                assert.strictEqual(has, role === 'admin', `vai trò ${role}`);
                if (role === 'admin') assert.strictEqual(await s.page.evaluate(() => typeof window.authShowAuditModal), 'function');
                await done(s);
            }
        });

        await t.test('mở hộp thoại: gọi đúng API kèm token và dựng bảng từ nhật ký', async () => {
            const s = await open();
            s.api.reply = (q) => pageOf([
                event(1, { category: 'auth', action: 'auth.login.success', path: '/api/auth/login', detail: null }),
                event(2, { category: 'auth', action: 'auth.login.failure', path: '/api/auth/login', status: 401, user_id: null, username: null, role: null,
                    ip: '203.0.113.9', detail: { name_fp: 'ab12cd34ef56', reason: 'bad_credentials' } }),
                event(3, { category: 'denied', action: 'GET /api/admin/audit', method: 'GET', path: '/api/admin/audit', status: 403, username: 'bob', role: 'viewer', detail: null }),
                event(4, { category: 'change', action: 'POST /api/export/stix', path: '/api/export/stix', status: 500, detail: null }),
            ], 4, Number(q.offset));
            await openModal(s);
            await waitFor(async () => (await rows(s.page)).length === 4, 'bảng có 4 hàng');
            assert.deepStrictEqual(s.api.audits, [{ limit: '50', offset: '0' }]);
            assert.deepStrictEqual(s.api.authorization, ['Bearer tok-A']);
            const table = await rows(s.page);
            assert.strictEqual(table[0][1], 'Đăng nhập');
            assert.strictEqual(table[0][2], 'alice' + 'admin');
            assert.strictEqual(table[0][3], 'auth.login.success');
            assert.strictEqual(table[0][4], '200');
            assert.strictEqual(table[0][5], '10.0.0.5');
            assert.strictEqual(table[1][2], '(ẩn danh)');
            assert.strictEqual(table[1][5], '203.0.113.9');
            assert.strictEqual(table[1][6], 'name_fp=ab12cd34ef56 · reason=bad_credentials');
            assert.strictEqual(table[2][1], 'Bị từ chối');
            assert.strictEqual(table[3][1], 'Thay đổi');
            assert.strictEqual(table[3][6], '', 'không có chi tiết thì ô trống');
            // Thời gian theo giờ máy người xem; mã trạng thái tô màu theo nhóm; phương thức và đường dẫn đầy đủ nằm trong chú thích.
            const detail = await s.page.evaluate(() => {
                const trs = [...document.querySelectorAll('#audit-table-wrap tbody tr')];
                return {
                    when: trs.map((tr) => tr.children[0].textContent),
                    statusClass: trs.map((tr) => tr.children[4].firstElementChild.className),
                    cat: trs.map((tr) => tr.children[1].firstElementChild.className),
                    title: trs.map((tr) => tr.children[3].getAttribute('title')),
                    expected: [1, 2, 3, 4].map((i) => new Date((1760000000 + i) * 1000).toLocaleString('vi-VN')),
                };
            });
            assert.deepStrictEqual(detail.when, detail.expected);
            assert.deepStrictEqual(detail.statusClass, ['auth-audit-status ok', 'auth-audit-status warn', 'auth-audit-status warn', 'auth-audit-status err']);
            assert.deepStrictEqual(detail.cat, ['auth-audit-cat auth-audit-cat-auth', 'auth-audit-cat auth-audit-cat-auth', 'auth-audit-cat auth-audit-cat-denied', 'auth-audit-cat auth-audit-cat-change']);
            assert.strictEqual(detail.title[2], 'GET /api/admin/audit');
            assert.strictEqual(await range(s.page), '1–4 / 4');
            assert.match(await s.page.textContent('#audit-note'), /Chỉ đọc.*200000 dòng, 365 ngày/);
            assert.deepStrictEqual(await pagerState(s.page), { newer: true, older: true });
            await done(s);
        });

        await t.test('giá trị trong nhật ký không bao giờ thành HTML hay thoát khỏi thuộc tính (XSS lưu trữ)', async () => {
            const s = await open();
            const evil = '<img src=x onerror="window.__pwn=1">';
            s.api.reply = (q) => pageOf([
                event(1, {
                    username: evil, role: '<b>admin</b>', action: '</td><script>window.__pwn=1</script>', method: 'GET', path: '" onmouseover="window.__pwn=1',
                    ip: '"><svg onload=window.__pwn=1>', category: '"><i>', status: '<u>500</u>', detail: { x: '<b>y</b>', nested: { z: '<s>1</s>' } },
                }),
            ], 1, Number(q.offset));
            await openModal(s);
            await waitFor(async () => (await rows(s.page)).length === 1, 'bảng có 1 hàng');
            const found = await s.page.evaluate(() => ({
                injected: document.querySelectorAll('#audit-table-wrap img, #audit-table-wrap svg, #audit-table-wrap script, #audit-table-wrap b, #audit-table-wrap i, #audit-table-wrap u, #audit-table-wrap s').length,
                cells: document.querySelector('#audit-table-wrap tbody tr').children.length,
                pwn: window.__pwn === undefined,
                title: document.querySelector('#audit-table-wrap tbody tr').children[3].getAttribute('title'),
                text: document.querySelector('#audit-table-wrap tbody tr').textContent,
                detailTitle: document.querySelector('#audit-table-wrap tbody tr').children[6].getAttribute('title'),
                handlers: [...document.querySelectorAll('#audit-table-wrap *')].filter((el) => [...el.attributes].some((a) => /^on/i.test(a.name))).length,
            }));
            assert.strictEqual(found.injected, 0, 'không phần tử nào do dữ liệu nhật ký tạo ra');
            assert.strictEqual(found.cells, 7, 'hàng vẫn đủ 7 ô');
            assert.strictEqual(found.pwn, true, 'không có mã nào chạy');
            assert.strictEqual(found.handlers, 0, 'không thuộc tính on* nào xuất hiện');
            assert.strictEqual(found.title, 'GET " onmouseover="window.__pwn=1', 'chú thích giữ nguyên văn, không phá thuộc tính');
            assert.ok(found.text.includes(evil) && found.text.includes('<b>admin</b>'), 'hiện nguyên văn dưới dạng chữ');
            assert.strictEqual(found.detailTitle, 'x=<b>y</b> · nested={"z":"<s>1</s>"}');
            await done(s);
        });

        await t.test('bộ lọc gửi đúng tham số; đổi bộ lọc quay về trang đầu; Enter cũng lọc', async () => {
            const s = await open();
            s.api.reply = (q) => pageOf([event(1)], 120, Number(q.offset));
            await openModal(s);
            await waitFor(async () => (await rows(s.page)).length === 1, 'tải lần đầu');
            await s.page.fill('#audit-username', '  ali ');
            await s.page.fill('#audit-action', 'auth.login');
            await s.page.selectOption('#audit-category', 'denied'); // chọn loại là lọc ngay
            await waitFor(() => s.api.audits.length >= 2, 'lọc theo loại');
            await s.page.click('#audit-refresh');
            await waitFor(() => s.api.audits.length >= 3, 'bấm Lọc');
            const last = s.api.audits[s.api.audits.length - 1];
            assert.deepStrictEqual(last, { limit: '50', offset: '0', username: 'ali', action: 'auth.login', category: 'denied' });
            // Sang trang 2 rồi đổi bộ lọc: về offset 0.
            await s.page.click('#audit-older');
            await waitFor(() => s.api.audits.length >= 4, 'sang trang 2');
            assert.strictEqual(s.api.audits[3].offset, '50');
            await s.page.fill('#audit-action', 'auth.logout');
            await s.page.press('#audit-action', 'Enter');
            await waitFor(() => s.api.audits.length >= 5, 'Enter ở ô hành động');
            assert.deepStrictEqual(s.api.audits[4], { limit: '50', offset: '0', username: 'ali', action: 'auth.logout', category: 'denied' });
            await s.page.fill('#audit-username', '');
            await s.page.fill('#audit-action', '');
            await s.page.selectOption('#audit-category', '');
            await waitFor(() => s.api.audits.length >= 6, 'bỏ lọc');
            assert.deepStrictEqual(s.api.audits[5], { limit: '50', offset: '0' }, 'bộ lọc trống không gửi tham số thừa');
            await done(s);
        });

        await t.test('phân trang 50 dòng: khóa nút ở hai đầu, khoảng hiển thị đúng', async () => {
            const s = await open();
            const make = (from, count) => Array.from({ length: count }, (_, i) => event(from + i));
            s.api.reply = (q) => {
                const offset = Number(q.offset);
                return pageOf(make(offset, Math.min(50, 120 - offset)), 120, offset);
            };
            await openModal(s);
            await waitFor(async () => (await rows(s.page)).length === 50, 'trang 1');
            assert.strictEqual(await range(s.page), '1–50 / 120');
            assert.deepStrictEqual(await pagerState(s.page), { newer: true, older: false });
            await s.page.click('#audit-older');
            await waitFor(async () => (await range(s.page)) === '51–100 / 120', 'trang 2');
            assert.deepStrictEqual(await pagerState(s.page), { newer: false, older: false });
            await s.page.click('#audit-older');
            await waitFor(async () => (await range(s.page)) === '101–120 / 120', 'trang 3');
            assert.strictEqual((await rows(s.page)).length, 20);
            assert.deepStrictEqual(await pagerState(s.page), { newer: false, older: true });
            await s.page.click('#audit-newer');
            await waitFor(async () => (await range(s.page)) === '51–100 / 120', 'về trang 2');
            assert.deepStrictEqual(s.api.audits.map((q) => q.offset), ['0', '50', '100', '50']);
            // Phòng thủ: ép bấm "Mới hơn" ở đầu danh sách (nút đang khóa) cũng không bao giờ gửi offset âm.
            await s.page.click('#audit-newer');
            await waitFor(async () => (await range(s.page)) === '1–50 / 120', 'về trang đầu');
            await s.page.evaluate(() => { const b = document.getElementById('audit-newer'); b.disabled = false; b.click(); });
            await waitFor(() => s.api.audits.length === 6, 'yêu cầu ép bấm');
            assert.strictEqual(s.api.audits[5].offset, '0', 'offset không bao giờ âm');
            await done(s);
        });

        await t.test('không có sự kiện: hiện thông báo trống, hai nút phân trang khóa', async () => {
            const s = await open();
            s.api.reply = (q) => pageOf([], 0, Number(q.offset));
            await openModal(s);
            await waitFor(async () => /Không có sự kiện nào khớp/.test(await tableText(s.page)), 'thông báo trống');
            assert.strictEqual(await range(s.page), '0 sự kiện');
            assert.deepStrictEqual(await pagerState(s.page), { newer: true, older: true });
            await done(s);
        });

        await t.test('lỗi: 403, 500 không phải JSON, phản hồi lạ và mất kết nối đều hiện thông báo rõ rồi tải lại được', async () => {
            const s = await open();
            s.api.reply = () => ({ status: 403, body: { detail: 'Không đủ quyền (cần: admin).' } });
            await openModal(s);
            await waitFor(async () => /Không đủ quyền \(cần: admin\)/.test(await tableText(s.page)), 'thông báo 403');
            assert.deepStrictEqual(await pagerState(s.page), { newer: true, older: true });
            // Thông báo lỗi do máy chủ trả cũng chỉ được hiện như chữ, không thành HTML.
            s.api.reply = () => ({ status: 400, body: { detail: '<img src=x onerror="window.__pwn=1"> tham số lạ' } });
            await s.page.click('#audit-refresh');
            await waitFor(async () => /tham số lạ/.test(await tableText(s.page)), 'thông báo 400');
            const unsafe = await s.page.evaluate(() => ({ imgs: document.querySelectorAll('#audit-table-wrap img').length, pwn: window.__pwn === undefined, text: document.getElementById('audit-table-wrap').textContent }));
            assert.deepStrictEqual([unsafe.imgs, unsafe.pwn], [0, true]);
            assert.ok(unsafe.text.includes('<img src=x onerror="window.__pwn=1">'), 'hiện nguyên văn dưới dạng chữ');
            s.api.reply = () => ({ status: 500, body: 'Internal Server Error' });
            await s.page.click('#audit-refresh');
            await waitFor(async () => /Lỗi tải nhật ký \(500\)/.test(await tableText(s.page)), 'thông báo 500');
            s.api.reply = () => ({ status: 422, body: { detail: [{ loc: ['query', 'limit'], msg: 'x' }] } });
            await s.page.click('#audit-refresh');
            await waitFor(async () => /Lỗi tải nhật ký \(422\)/.test(await tableText(s.page)), 'detail không phải chuỗi thì dùng thông báo chung');
            s.api.reply = () => ({ status: 200, body: { unexpected: true } });
            await s.page.click('#audit-refresh');
            await waitFor(async () => /Phản hồi không hợp lệ/.test(await tableText(s.page)), 'phản hồi sai dạng');
            s.api.reply = () => 'abort';
            await s.page.click('#audit-refresh');
            await waitFor(async () => /Lỗi kết nối/.test(await tableText(s.page)), 'mất kết nối');
            s.api.reply = (q) => pageOf([event(1)], 1, Number(q.offset));
            await s.page.click('#audit-refresh');
            await waitFor(async () => (await rows(s.page)).length === 1, 'tải lại thành công sau lỗi');
            await done(s);
        });

        await t.test('phản hồi chậm của lần tải cũ không ghi đè kết quả của lần tải mới', async () => {
            const s = await open();
            const gate = deferred();
            s.api.holdNext = gate; // lần tải đầu (khi mở hộp thoại) bị giữ lại
            s.api.reply = (q) => (q.username === 'zed'
                ? pageOf([event(7, { username: 'zed', action: 'auth.login.success' })], 1, 0)
                : pageOf([event(1, { username: 'alice' }), event(2, { username: 'alice' })], 2, 0));
            await openModal(s);
            await waitFor(() => s.api.audits.length === 1, 'lần tải đầu đã gửi');
            await s.page.fill('#audit-username', 'zed');
            await s.page.press('#audit-username', 'Enter');
            await waitFor(async () => (await rows(s.page)).length === 1, 'kết quả của zed');
            gate.resolve(); // phản hồi muộn của lần đầu (alice, 2 dòng) đến SAU
            await waitFor(() => s.api.completed === 2, 'cả hai phản hồi đã trả');
            await new Promise((r) => setTimeout(r, 200));
            const table = await rows(s.page);
            assert.strictEqual(table.length, 1);
            assert.ok(table[0][2].startsWith('zed'));
            assert.strictEqual(await range(s.page), '1–1 / 1');
            await done(s);
        });

        await t.test('trang cuối bị dọn trống trong lúc xem thì quay về trang đầu', async () => {
            const s = await open();
            s.api.reply = (q) => pageOf(Number(q.offset) >= 50 ? [] : [event(1), event(2), event(3)], 3, Number(q.offset));
            await openModal(s);
            await waitFor(async () => (await rows(s.page)).length === 3, 'trang đầu');
            // Ép hộp thoại sang offset 50 như khi bản ghi cũ vừa bị dọn: nút "Cũ hơn" đang khóa nên bấm thẳng qua DOM.
            await s.page.evaluate(() => { const b = document.getElementById('audit-older'); b.disabled = false; b.click(); });
            await waitFor(() => s.api.audits.length >= 3, 'tự quay về trang đầu');
            assert.deepStrictEqual(s.api.audits.slice(1).map((q) => q.offset), ['50', '0']);
            await waitFor(async () => (await rows(s.page)).length === 3, 'hiện lại trang đầu');
            assert.strictEqual(await range(s.page), '1–3 / 3');
            await done(s);
        });

        await t.test('đóng bằng nút ✕, bấm nền, hoặc khi phiên hết hạn; phản hồi muộn sau khi đóng không gây lỗi', async () => {
            const s = await open();
            await openModal(s);
            await waitFor(async () => (await rows(s.page)).length === 2, 'bảng');
            await s.page.click('#audit-close');
            assert.strictEqual(await modalCount(s.page), 0, 'nút ✕ đóng hộp thoại');
            // Bấm nền (ngoài khung) đóng; bấm trong khung thì không.
            await openModal(s);
            await s.page.click('#audit-table-wrap');
            assert.strictEqual(await modalCount(s.page), 1, 'bấm bên trong khung không đóng');
            await s.page.mouse.click(3, 3);
            assert.strictEqual(await modalCount(s.page), 0, 'bấm nền đóng hộp thoại');
            // Mở lại: chỉ còn một hộp thoại, không nhân đôi.
            await openModal(s);
            await s.page.evaluate(() => window.authShowAuditModal());
            assert.strictEqual(await modalCount(s.page), 1, 'mở lần nữa thay hộp cũ, không chồng thêm');
            // Phiên hết hạn: hộp thoại tự gỡ.
            await s.page.evaluate(() => window.dispatchEvent(new CustomEvent('metis:session-expired')));
            assert.strictEqual(await modalCount(s.page), 0, 'phiên hết hạn thì gỡ hộp thoại');
            // Đóng khi phản hồi còn đang bay: sau đó trả về cũng không được động vào trang.
            const gate = deferred();
            const before = s.api.completed;
            s.api.holdNext = gate;
            await openModal(s);
            await waitFor(() => s.api.audits.length > 0 && s.api.completed === before, 'yêu cầu đang bị giữ');
            await s.page.click('#audit-close');
            gate.resolve();
            await waitFor(() => s.api.completed === before + 1, 'phản hồi muộn đã trả');
            await new Promise((r) => setTimeout(r, 150));
            assert.strictEqual(await modalCount(s.page), 0);
            await done(s);
        });

        for (const viewport of [{ width: 1366, height: 768 }, { width: 390, height: 844 }]) {
            await t.test(`bố cục vừa màn hình ${viewport.width}×${viewport.height}: khung nằm trong màn hình, bảng cuộn được, phân trang luôn thấy`, async () => {
                const s = await open({ viewport });
                s.api.reply = (q) => pageOf(Array.from({ length: 50 }, (_, i) => event(i, { detail: { note: 'x'.repeat(220) } })), 120, Number(q.offset));
                await openModal(s);
                await waitFor(async () => (await rows(s.page)).length === 50, '50 hàng');
                const m = await s.page.evaluate(() => {
                    const rect = (sel) => { const r = document.querySelector(sel).getBoundingClientRect(); return { top: r.top, bottom: r.bottom, left: r.left, right: r.right, height: r.height }; };
                    const scroll = document.getElementById('audit-table-wrap');
                    return {
                        vw: window.innerWidth, vh: window.innerHeight, docOverflow: document.documentElement.scrollWidth - window.innerWidth,
                        modal: rect('.auth-audit-modal'), pager: rect('.auth-audit-pager'), newer: rect('#audit-newer'), older: rect('#audit-older'),
                        filters: rect('.auth-audit-filters'), close: rect('#audit-close'),
                        overflowY: getComputedStyle(scroll).overflowY, scrollHeight: scroll.clientHeight,
                        // Cuộn được THẬT: đặt scrollTop mà khung không cuộn (overflow: visible) thì vẫn về 0; scrollHeight > clientHeight thì không đủ chứng minh.
                        scrolled: (() => { scroll.scrollTop = 60; const moved = scroll.scrollTop; scroll.scrollTop = 0; return moved; })(),
                    };
                });
                const inside = (r, label) => assert.ok(r.top >= 0 && r.bottom <= m.vh + 0.5 && r.left >= 0 && r.right <= m.vw + 0.5, `${label} nằm trong màn hình: ${JSON.stringify(r)} / ${m.vw}×${m.vh}`);
                // Chi tiết dài bị cắt ở ô (140 ký tự + dấu …) nhưng chú thích giữ nguyên bản đầy đủ.
                const longDetail = await s.page.evaluate(() => {
                    const cell = document.querySelector('#audit-table-wrap tbody tr').children[6];
                    return { shown: cell.textContent.length, title: cell.getAttribute('title').length };
                });
                assert.deepStrictEqual(longDetail, { shown: 141, title: 'note='.length + 220 });
                inside(m.modal, 'khung hộp thoại');
                inside(m.pager, 'dải phân trang');
                inside(m.newer, 'nút Mới hơn');
                inside(m.older, 'nút Cũ hơn');
                inside(m.close, 'nút đóng');
                assert.ok(m.docOverflow <= 0, `trang không bị tràn ngang (${m.docOverflow}px)`);
                assert.ok(['auto', 'scroll'].includes(m.overflowY) && m.scrolled > 0, `50 hàng cuộn được trong khung bảng (overflow-y ${m.overflowY}, cuộn được ${m.scrolled}px)`);
                assert.ok(m.scrollHeight >= 100, `khung bảng không bị ép xẹp (${m.scrollHeight}px)`);
                // Các điều khiển lọc nằm trọn trong khung hộp thoại (và trong màn hình) và không chồng lên nhau: ở điện thoại 4 cột không vừa nên phải xếp dọc.
                const fields = await s.page.evaluate(() => ['#audit-username', '#audit-action', '#audit-category', '#audit-refresh'].map((sel) => {
                    const r = document.querySelector(sel).getBoundingClientRect();
                    return { sel, top: r.top, bottom: r.bottom, left: r.left, right: r.right };
                }));
                for (const f of fields) {
                    assert.ok(f.left >= m.modal.left - 0.5 && f.right <= m.modal.right + 0.5 && f.right <= m.vw + 0.5, `${f.sel} nằm trong khung hộp thoại: ${JSON.stringify(f)} / khung ${JSON.stringify(m.modal)}`);
                    // Ô nhập bị ép hẹp (4 cột trong 346 px) vẫn "nằm trong khung" nhưng không gõ được gì: phải đủ rộng để đọc chữ gợi ý.
                    if (f.sel !== '#audit-refresh') assert.ok(f.right - f.left >= 120, `${f.sel} đủ rộng để dùng (${Math.round(f.right - f.left)}px)`);
                }
                for (let a = 0; a < fields.length; a += 1) {
                    for (let b = a + 1; b < fields.length; b += 1) {
                        const x = fields[a]; const y = fields[b];
                        const overlap = x.left < y.right - 0.5 && x.right > y.left + 0.5 && x.top < y.bottom - 0.5 && x.bottom > y.top + 0.5;
                        assert.ok(!overlap, `${x.sel} và ${y.sel} chồng lên nhau`);
                    }
                }
                await done(s);
            });
        }
    } finally {
        await browser.close();
    }
});
