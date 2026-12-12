'use strict';
// Phiên đăng nhập hết hạn hoặc bị thu hồi GIỮA CHỪNG (quá 7 ngày, quản trị viên vô hiệu hóa tài khoản, đổi khóa bí mật...): từ đó mọi lệnh
// gọi API trả 401 và, nếu giao diện không phản ứng, người dùng chỉ thấy các khối trống/lỗi chung chung cho tới khi tự tải lại trang.
// Bài này chạy auth.js và auth.css THẬT trên Chromium THẬT, với backend được giả bằng page.route, và khóa các hành vi:
//  - 401 kèm "WWW-Authenticate: Bearer" (lỗi xác thực phiên của backend) cho yêu cầu đã gửi token hiện tại thì: xóa phiên, gỡ menu người dùng
//    cùng dải trống của nó, đóng hộp thoại modal đang mở (nó làm phần còn lại của trang không thao tác được), hiện trang đăng nhập kèm lý do,
//    và báo cho app bằng sự kiện metis:session-expired; chỉ một lần dù có nhiều yêu cầu cùng lỗi;
//  - 401 KHÔNG kèm thử thách đó (khóa VirusTotal sai, tải mẫu Triage bị từ chối...) thì không đăng xuất ai;
//  - phản hồi muộn của phiên cũ không đăng xuất phiên mới; origin khác, chế độ máy trạm (không token) và Authorization do nơi gọi tự đặt
//    cũng không bị coi là phiên hết hạn;
//  - đăng nhập lại, đăng xuất và đổi mật khẩu đều để lại một trang sạch (không còn menu của phiên cũ).
// Không có Playwright hay Chromium thì bài này tự bỏ qua; muốn chạy thì đặt NODE_PATH tới thư mục node_modules có `playwright`.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const FRONTEND = path.join(__dirname, '..', '..', 'frontend');
const ORIGIN = 'http://metis.test';
const USER = { id: 'u1', username: 'alice', role: 'analyst' };
const EXPIRED_NOTICE = 'Phiên đăng nhập đã hết hạn. Hãy đăng nhập lại.';
const PAGE = `<!doctype html><meta charset="utf-8"><title>phien</title>
<link rel="stylesheet" href="/auth.css">
<script>
window.__events = { expired: 0, login: 0 };
window.addEventListener('metis:session-expired', () => { window.__events.expired += 1; });
window.addEventListener('metis:login', () => { window.__events.login += 1; });
</script>
<main class="main-content"><h1>Trang</h1><button id="inside">Nút trong trang</button></main>
<dialog id="modal"><p>Hộp thoại modal</p><input id="modal-input"></dialog>
<script src="/auth.js"></script>`;

function loadPlaywright() {
    try { return require('playwright'); } catch (_) { return null; }
}

// ── Backend giả ───────────────────────────────────────────────────────────────

function makeApi() {
    const api = { requests: [], me: 'ok', data: { status: 200, challenge: true }, gate: null, changePassword: { status: 200 }, logout: { status: 200 } };
    api.hold = () => {
        let release;
        api.gate = new Promise((resolve) => { release = resolve; });
        api.release = () => { api.gate = null; release(); };
    };
    api.handle = async (route) => {
        const req = route.request();
        const url = new URL(req.url());
        const headers = req.headers();
        const json = (status, body, extra = {}) => route.fulfill({ status, contentType: 'application/json', headers: extra, body: JSON.stringify(body) });
        const challenge = { 'WWW-Authenticate': 'Bearer' };
        api.requests.push({ method: req.method(), path: url.pathname, authorization: headers.authorization || '' });
        if (url.origin !== ORIGIN) {
            // Máy chủ bên thứ ba cũng có thể trả đúng dạng này (và còn khai Expose-Headers để trang đọc được thử thách): tuyệt đối không được
            // coi là phiên của Metis hết hạn. Không có Expose-Headers thì trình duyệt giấu tiêu đề đó của phản hồi khác origin và bài này vô nghĩa.
            return route.fulfill({
                status: 401,
                headers: { 'WWW-Authenticate': 'Bearer', 'Access-Control-Allow-Origin': '*', 'Access-Control-Expose-Headers': 'WWW-Authenticate' },
                body: 'no',
            });
        }
        if (url.pathname === '/api/auth/me') {
            return api.me === 'ok' ? json(200, USER) : json(401, { detail: 'Chưa xác thực — vui lòng đăng nhập.' }, challenge);
        }
        if (url.pathname === '/api/auth/login') return json(200, { token: 'tok-B', user: USER });
        if (url.pathname === '/api/auth/logout') {
            // Route đăng xuất cũng qua require_role: token đã hết hạn thì máy chủ trả đúng 401 kèm thử thách Bearer.
            return api.logout.status === 401 ? json(401, { detail: 'Chưa xác thực — vui lòng đăng nhập.' }, challenge) : json(200, {});
        }
        if (url.pathname === '/api/auth/change-password') return json(api.changePassword.status, {});
        if (url.pathname === '/api/user/api-keys/bulk-decrypt') return json(200, { keys: {} });
        if (url.pathname.startsWith('/api/data/')) {
            if (api.gate && url.pathname === '/api/data/slow') await api.gate;
            return json(api.data.status, { detail: 'x' }, api.data.challenge ? challenge : {});
        }
        return route.fulfill({ status: 404, body: 'not found' });
    };
    return api;
}

const state = (page) => page.evaluate(() => {
    const notice = document.getElementById('auth-error-msg');
    return {
        overlays: document.querySelectorAll('#auth-login-overlay').length,
        menu: !!document.getElementById('auth-user-menu'),
        gap: document.body.classList.contains('has-user-menu'),
        token: window.authGetToken(),
        expired: window.__events.expired,
        login: window.__events.login,
        modalOpen: document.getElementById('modal').open,
        notice: notice ? notice.textContent : null,
        noticeShown: notice ? notice.classList.contains('visible') : null,
    };
});

const LOGGED_IN = { overlays: 0, menu: true, gap: true, token: 'tok-A', expired: 0, login: 0, modalOpen: false, notice: null, noticeShown: null };

test('phiên hết hạn giữa chừng trên Chromium thật (auth.js + auth.css)', { timeout: 180000 }, async (t) => {
    const pw = loadPlaywright();
    if (!pw) return t.skip('chưa có Playwright (đặt NODE_PATH tới thư mục node_modules có playwright)');
    let browser;
    try {
        browser = await pw.chromium.launch({ args: ['--no-sandbox'] });
    } catch (err) {
        return t.skip(`không khởi chạy được Chromium: ${String(err.message).split('\n')[0]}`);
    }
    try {
        // Mỗi bài một ngữ cảnh trình duyệt riêng (sessionStorage/localStorage tách biệt) và một backend giả riêng.
        const open = async ({ token = 'tok-A', me = 'ok' } = {}) => {
            const context = await browser.newContext();
            const page = await context.newPage();
            const errors = [];
            page.on('pageerror', (e) => errors.push(String(e)));
            const api = makeApi();
            api.me = me;
            if (token) await context.addInitScript((value) => { try { sessionStorage.setItem('metis_session_token', value); } catch (_) { /* bỏ qua */ } }, token);
            await page.route('**/*', (route) => {
                const url = new URL(route.request().url());
                if (url.origin === ORIGIN && url.pathname === '/') return route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', body: PAGE });
                if (url.origin === ORIGIN && (url.pathname === '/auth.js' || url.pathname === '/auth.css')) {
                    const type = url.pathname.endsWith('.css') ? 'text/css' : 'application/javascript';
                    return route.fulfill({ status: 200, contentType: `${type}; charset=utf-8`, body: fs.readFileSync(path.join(FRONTEND, url.pathname.slice(1)), 'utf8') });
                }
                if (url.origin !== ORIGIN && url.origin !== 'http://other.test') return route.abort();
                return api.handle(route);
            });
            await page.goto(`${ORIGIN}/`);
            return { page, api, errors, context };
        };
        const ask = (page, url, init) => page.evaluate(async ([u, i]) => (await fetch(u, i || undefined)).status, [url, init || null]);
        const done = async (session) => {
            assert.deepStrictEqual(session.errors, [], 'trang không được có lỗi JavaScript chưa bắt');
            await session.context.close();
        };

        await t.test('đang đăng nhập bình thường: có menu và dải trống, chưa có trang đăng nhập', async () => {
            const s = await open();
            await s.page.waitForSelector('#auth-user-menu');
            assert.deepStrictEqual(await state(s.page), LOGGED_IN);
            assert.strictEqual(await ask(s.page, '/api/data/x'), 200, 'phản hồi bình thường đi qua nguyên vẹn');
            assert.deepStrictEqual(await state(s.page), LOGGED_IN);
            assert.strictEqual(s.api.requests.find((r) => r.path === '/api/data/x').authorization, 'Bearer tok-A');
            await done(s);
        });

        await t.test('401 của phiên (kèm Bearer): xóa phiên, gỡ menu và dải trống, đóng modal, hiện đăng nhập kèm lý do, bắn sự kiện, dùng được biểu mẫu', async () => {
            const s = await open();
            await s.page.waitForSelector('#auth-user-menu');
            await s.page.evaluate(() => document.getElementById('modal').showModal());
            assert.strictEqual((await state(s.page)).modalOpen, true);
            s.api.data = { status: 401, challenge: true };
            assert.strictEqual(await ask(s.page, '/api/data/x'), 401);
            await s.page.waitForSelector('#auth-login-overlay');
            assert.deepStrictEqual(await state(s.page), {
                overlays: 1, menu: false, gap: false, token: null, expired: 1, login: 0, modalOpen: false, notice: EXPIRED_NOTICE, noticeShown: true,
            });
            // Hộp thoại modal đã đóng nên biểu mẫu đăng nhập không còn bị khóa: điền được ngay.
            await s.page.fill('#auth-username', 'alice', { timeout: 3000 });
            await done(s);
        });

        await t.test('một hộp thoại không đóng được (close ném lỗi) không cản trang đăng nhập hiện ra, và phản hồi vẫn trả cho nơi gọi', async () => {
            const s = await open();
            await s.page.waitForSelector('#auth-user-menu');
            await s.page.evaluate(() => {
                const modal = document.getElementById('modal');
                modal.showModal();
                modal.close = () => { throw new Error('không đóng được'); };
            });
            s.api.data = { status: 401, challenge: true };
            assert.strictEqual(await ask(s.page, '/api/data/x'), 401, 'lời gọi gốc nhận đúng phản hồi, không bị lỗi xử lý phiên làm hỏng');
            await s.page.waitForSelector('#auth-login-overlay');
            const after = await state(s.page);
            assert.deepStrictEqual([after.overlays, after.menu, after.gap, after.token, after.expired], [1, false, false, null, 1]);
            assert.strictEqual(after.notice, EXPIRED_NOTICE);
            await done(s);
        });

        await t.test('nhiều yêu cầu cùng bị 401: chỉ một trang đăng nhập và một sự kiện', async () => {
            const s = await open();
            await s.page.waitForSelector('#auth-user-menu');
            s.api.data = { status: 401, challenge: true };
            await s.page.evaluate(async () => { await Promise.all([1, 2, 3, 4, 5].map(() => fetch('/api/data/x'))); });
            await s.page.waitForSelector('#auth-login-overlay');
            const after = await state(s.page);
            assert.deepStrictEqual([after.overlays, after.expired, after.token, after.menu], [1, 1, null, false]);
            assert.strictEqual(await ask(s.page, '/api/data/x'), 401); // đã đăng xuất: không còn token, không bắn thêm gì
            assert.deepStrictEqual([(await state(s.page)).overlays, (await state(s.page)).expired], [1, 1]);
            await done(s);
        });

        await t.test('401 KHÔNG kèm Bearer (khóa nhà cung cấp sai, tải mẫu bị từ chối) không đăng xuất ai', async () => {
            const s = await open();
            await s.page.waitForSelector('#auth-user-menu');
            s.api.data = { status: 401, challenge: false };
            assert.strictEqual(await ask(s.page, '/api/data/x'), 401);
            await new Promise((resolve) => setTimeout(resolve, 200));
            assert.deepStrictEqual(await state(s.page), LOGGED_IN);
            s.api.data = { status: 403, challenge: true }; // thiếu quyền không phải hết phiên, kể cả khi có thử thách
            assert.strictEqual(await ask(s.page, '/api/data/x'), 403);
            await new Promise((resolve) => setTimeout(resolve, 200));
            assert.deepStrictEqual(await state(s.page), LOGGED_IN);
            await done(s);
        });

        await t.test('phản hồi muộn của phiên cũ không đăng xuất phiên mới (đã đăng nhập lại trong lúc chờ)', async () => {
            const s = await open();
            await s.page.waitForSelector('#auth-user-menu');
            s.api.data = { status: 401, challenge: true };
            s.api.hold();
            const pending = s.page.evaluate(async () => (await fetch('/api/data/slow')).status);
            for (let n = 0; n < 60 && !s.api.requests.some((r) => r.path === '/api/data/slow'); n += 1) await new Promise((resolve) => setTimeout(resolve, 50));
            assert.ok(s.api.requests.some((r) => r.path === '/api/data/slow' && r.authorization === 'Bearer tok-A'), 'yêu cầu mang token cũ');
            await s.page.evaluate(() => sessionStorage.setItem('metis_session_token', 'tok-NEW')); // như đã đăng nhập lại
            s.api.release();
            assert.strictEqual(await pending, 401);
            await new Promise((resolve) => setTimeout(resolve, 200));
            assert.deepStrictEqual(await state(s.page), Object.assign({}, LOGGED_IN, { token: 'tok-NEW' }));
            await done(s);
        });

        await t.test('không bị coi là hết phiên: origin khác, chế độ máy trạm (không token), Authorization do nơi gọi tự đặt', async () => {
            const s = await open();
            await s.page.waitForSelector('#auth-user-menu');
            s.api.data = { status: 401, challenge: true };
            assert.strictEqual(await ask(s.page, 'http://other.test/x'), 401);
            assert.strictEqual(await ask(s.page, '/api/data/x', { headers: { Authorization: 'Bearer something-else' } }), 401);
            await new Promise((resolve) => setTimeout(resolve, 200));
            assert.deepStrictEqual(await state(s.page), LOGGED_IN);
            assert.strictEqual(s.api.requests.find((r) => r.path === '/x').authorization, '', 'token không bao giờ rời khỏi Metis');
            await done(s);

            const local = await open({ token: null }); // máy trạm: không có token, backend vẫn cho vào
            await local.page.waitForSelector('#auth-user-menu');
            local.api.data = { status: 401, challenge: true };
            assert.strictEqual(await ask(local.page, '/api/data/x'), 401);
            await new Promise((resolve) => setTimeout(resolve, 200));
            assert.deepStrictEqual(await state(local.page), Object.assign({}, LOGGED_IN, { token: null }));
            await done(local);
        });

        await t.test('đăng nhập lại sau khi hết phiên: menu và dải trống quay lại, token mới được dùng, sự kiện metis:login bắn một lần', async () => {
            const s = await open();
            await s.page.waitForSelector('#auth-user-menu');
            await s.page.click('#auth-badge-btn'); // đang mở danh sách của menu lúc hết phiên
            assert.strictEqual(await s.page.evaluate(() => document.getElementById('auth-dropdown').classList.contains('open')), true);
            s.api.data = { status: 401, challenge: true };
            await ask(s.page, '/api/data/x');
            await s.page.waitForSelector('#auth-login-overlay');
            await s.page.fill('#auth-username', 'alice');
            await s.page.fill('#auth-password', 'mat-khau-dung');
            await s.page.click('#auth-submit-btn');
            await s.page.waitForSelector('#auth-user-menu');
            assert.deepStrictEqual(await state(s.page), { overlays: 0, menu: true, gap: true, token: 'tok-B', expired: 1, login: 1, modalOpen: false, notice: null, noticeShown: null });
            await s.page.click('#auth-badge-btn');
            assert.strictEqual(await s.page.evaluate(() => document.getElementById('auth-dropdown').classList.contains('open')), true,
                'menu mới mở được ngay ở lần bấm đầu (trạng thái mở của menu cũ không được ở lại)');
            s.api.data = { status: 200, challenge: true };
            assert.strictEqual(await ask(s.page, '/api/data/y'), 200);
            assert.strictEqual(s.api.requests.filter((r) => r.path === '/api/data/y')[0].authorization, 'Bearer tok-B');
            await done(s);
        });

        await t.test('đổi mật khẩu thành công: trang đăng nhập hiện ra mà không còn menu hay dải trống của phiên cũ', async () => {
            const s = await open();
            await s.page.waitForSelector('#auth-user-menu');
            await s.page.click('#auth-badge-btn');
            await s.page.click('#auth-chpw-btn');
            await s.page.fill('#chpw-old', 'mat-khau-cu');
            await s.page.fill('#chpw-new', 'mat-khau-moi-123');
            await s.page.click('#chpw-save');
            await s.page.waitForSelector('#auth-login-overlay');
            assert.deepStrictEqual(await state(s.page), { overlays: 1, menu: false, gap: false, token: null, expired: 0, login: 0, modalOpen: false, notice: '', noticeShown: false });
            assert.strictEqual(await s.page.evaluate(() => document.querySelectorAll('.auth-modal-overlay').length), 0);
            await done(s);
        });

        await t.test('đăng xuất: menu, dải trống và token đều mất, hiện trang đăng nhập (không kèm lý do hết phiên)', async () => {
            const s = await open();
            await s.page.waitForSelector('#auth-user-menu');
            await s.page.click('#auth-badge-btn');
            await s.page.click('#auth-logout-btn');
            await s.page.waitForSelector('#auth-login-overlay');
            assert.deepStrictEqual(await state(s.page), { overlays: 1, menu: false, gap: false, token: null, expired: 0, login: 0, modalOpen: false, notice: '', noticeShown: false });
            assert.ok(s.api.requests.some((r) => r.path === '/api/auth/logout' && r.authorization === 'Bearer tok-A'), 'báo cho máy chủ thu hồi token');
            await done(s);
        });

        await t.test('đăng xuất khi token đã hết hạn từ trước (máy chủ trả 401 kèm Bearer): vẫn chỉ một trang đăng nhập, không kèm lý do, không bắn sự kiện hết phiên', async () => {
            const s = await open();
            await s.page.waitForSelector('#auth-user-menu');
            s.api.logout = { status: 401 };
            await s.page.click('#auth-badge-btn');
            await s.page.click('#auth-logout-btn');
            await s.page.waitForSelector('#auth-login-overlay');
            await s.page.waitForTimeout(300); // đủ thời gian cho một trang đăng nhập thứ hai (nếu có lỗi) được dựng
            assert.deepStrictEqual(await state(s.page), { overlays: 1, menu: false, gap: false, token: null, expired: 0, login: 0, modalOpen: false, notice: '', noticeShown: false });
            assert.strictEqual(await s.page.evaluate(() => document.querySelectorAll('#auth-username').length), 1, 'không trùng id của biểu mẫu');
            assert.ok(s.api.requests.some((r) => r.path === '/api/auth/logout' && r.authorization === 'Bearer tok-A'), 'vẫn báo máy chủ thu hồi token');
            await done(s);
        });

        await t.test('trang đăng nhập chỉ có một bản dù bị dựng nhiều lần (đăng xuất ngay khi đang ở trang đăng nhập)', async () => {
            const s = await open({ me: 'expired' });
            await s.page.waitForSelector('#auth-login-overlay');
            await s.page.evaluate(() => window.authLogout());
            await s.page.evaluate(() => window.authLogout());
            const counts = await s.page.evaluate(() => [document.querySelectorAll('#auth-login-overlay').length, document.querySelectorAll('#auth-username').length, document.querySelectorAll('#auth-submit-btn').length]);
            assert.deepStrictEqual(counts, [1, 1, 1]);
            await done(s);
        });

        await t.test('mở trang khi token đã hết hạn từ trước: hiện thẳng trang đăng nhập, không có menu', async () => {
            const s = await open({ me: 'expired' });
            await s.page.waitForSelector('#auth-login-overlay');
            const after = await state(s.page);
            assert.deepStrictEqual([after.overlays, after.menu, after.gap], [1, false, false]);
            // Token cũ vẫn nằm trong kho: yêu cầu đầu tiên bị 401 làm sạch nó, và không dựng thêm hay dựng lại trang đăng nhập.
            await s.page.fill('#auth-username', 'alice'); // người dùng đã bắt đầu gõ vào trang đăng nhập đang hiện
            s.api.data = { status: 401, challenge: true };
            assert.strictEqual(await ask(s.page, '/api/data/x'), 401);
            const cleaned = await state(s.page);
            assert.deepStrictEqual([cleaned.overlays, cleaned.token, cleaned.expired], [1, null, 1]);
            assert.strictEqual(await s.page.inputValue('#auth-username'), 'alice', 'trang đăng nhập đang hiện được giữ nguyên, không mất chữ đã gõ');
            await done(s);
        });
    } finally {
        await browser.close();
    }
});
