'use strict';
// Menu người dùng (auth.js) là một phần tử CỐ ĐỊNH ở góc trên phải. Nếu vùng nội dung không chừa chỗ, nó đè lên tiêu đề và các nút của
// từng màn hình (nút "Nhập JSON" ở 1366 px, tiêu đề "Tìm kiếm thông tin IOC" trên điện thoại). Bài này dựng khung trang
// (app-container > .sidebar + main.main-content > .content-header) với styles.css và auth.css THẬT, menu dựng từ đúng mẫu HTML trong auth.js,
// trên Chromium THẬT, rồi đo: không phần tử nào của vùng nội dung bị menu che.
// Không có Playwright hay Chromium thì phần đo tự bỏ qua; muốn chạy thì đặt NODE_PATH tới thư mục node_modules có `playwright`.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const FRONTEND = path.join(__dirname, '..', '..', 'frontend');
const read = (name) => fs.readFileSync(path.join(FRONTEND, name), 'utf8');
const AUTH_JS = read('auth.js');
const AUTH_CSS = read('auth.css');

function loadPlaywright() {
    try { return require('playwright'); } catch (_) { return null; }
}

// Mẫu HTML của menu lấy nguyên văn từ auth.js (để bài này không lệch khỏi mã thật).
function menuMarkup() {
    const m = AUTH_JS.match(/wrap\.innerHTML = `([\s\S]*?)`;/);
    assert.ok(m, 'không thấy mẫu HTML của menu trong auth.js');
    const render = new Function('initials', 'escHtml', 'user', 'roleClass', 'roleLabel', `return \`${m[1]}\`;`);
    return render('LO', (s) => String(s), { username: 'local_analyst', role: 'admin' }, 'auth-role-admin', 'Admin');
}

// ── Nối dây trong auth.js và auth.css ───────────────────────────────────────

test('auth.js đặt lớp has-user-menu ngay khi dựng menu và gỡ cùng lúc với menu (đăng xuất, đổi mật khẩu, phiên hết hạn)', () => {
    const from = AUTH_JS.indexOf('function _renderUserMenu()');
    const to = AUTH_JS.indexOf('async function doLogout()');
    assert.ok(from > 0 && to > from, 'không thấy _renderUserMenu/doLogout');
    assert.match(AUTH_JS.slice(from, to), /document\.body\.appendChild\(wrap\);\s*document\.body\.classList\.add\('has-user-menu'\);/);
    const removal = AUTH_JS.match(/function _removeUserMenu\(\) \{([\s\S]*?)\n    \}\n/);
    assert.ok(removal, 'không thấy _removeUserMenu');
    assert.match(removal[1], /menu\.remove\(\);\s*document\.body\.classList\.remove\('has-user-menu'\);/);
    // Mọi nơi bỏ phiên rồi hiện trang đăng nhập đều phải gỡ menu của phiên cũ; hành vi thật được đo ở auth_session_ui.test.js.
    const dropped = [...AUTH_JS.matchAll(/clearSession\(\);([^\n]*\n\s*){0,2}?[^\n]*renderLoginPage\(/g)];
    assert.ok(dropped.length >= 2, 'đăng xuất và đổi mật khẩu đều gọi clearSession rồi renderLoginPage');
    for (const m of dropped) assert.ok(/_removeUserMenu\(\)/.test(m[0]), `thiếu _removeUserMenu giữa clearSession và renderLoginPage: ${m[0]}`);
});

test('auth.css chừa dải trống đủ cao cho menu cố định (cao 34 px, cách mép trên 10 px) ở đầu vùng nội dung', () => {
    const rule = AUTH_CSS.match(/body\.has-user-menu \.main-content\s*\{\s*padding-top:\s*(\d+)px;?\s*\}/);
    assert.ok(rule, 'thiếu quy tắc body.has-user-menu .main-content');
    assert.ok(Number(rule[1]) >= 48, `dải trống ${rule[1]} px thấp hơn đáy menu (44 px) cộng khoảng thở`);
    const menu = AUTH_CSS.match(/\.auth-user-menu\s*\{([^}]*)\}/);
    assert.ok(menu && /position:\s*fixed/.test(menu[1]) && /top:\s*10px/.test(menu[1]), 'giả định về vị trí menu đã đổi: cập nhật quy tắc chừa chỗ');
});

// ── Đo trên Chromium thật ───────────────────────────────────────────────────

const PAGE = (withClass, collapsed) => `<!doctype html><meta charset="utf-8"><title>menu</title>
<link rel="stylesheet" href="/styles.css"><link rel="stylesheet" href="/auth.css">
<body class="${withClass ? 'has-user-menu' : ''}">
<div class="app-container">
  <aside class="sidebar${collapsed ? ' collapsed' : ''}"></aside>
  <main class="main-content">
    <div class="content-header">
      <h2 id="current-tab-title">Tìm kiếm thông tin IOC</h2>
      <div class="header-actions">
        <button class="btn-primary" id="btn-save">Lưu Kết quả</button>
        <button class="btn-secondary" id="btn-import">Nhập JSON</button>
      </div>
    </div>
    <p id="below">Nội dung bên dưới tiêu đề.</p>
  </main>
</div>
<div class="auth-user-menu" id="auth-user-menu">${menuMarkup()}</div></body>`;

const SCREENS = [
    { width: 1366, height: 900, collapsed: false },
    { width: 1100, height: 800, collapsed: false },
    { width: 768, height: 900, collapsed: false },
    { width: 390, height: 844, collapsed: true },
];

test('menu người dùng không đè lên tiêu đề và nút của vùng nội dung ở các độ rộng màn hình thường gặp', { timeout: 180000 }, async (t) => {
    const pw = loadPlaywright();
    if (!pw) return t.skip('chưa có Playwright (đặt NODE_PATH tới thư mục node_modules có playwright)');
    let browser;
    try {
        browser = await pw.chromium.launch({ args: ['--no-sandbox'] });
    } catch (err) {
        return t.skip(`không khởi chạy được Chromium: ${String(err.message).split('\n')[0]}`);
    }
    try {
        const ctx = await browser.newContext();
        const page = await ctx.newPage();
        const pageErrors = [];
        page.on('pageerror', (e) => pageErrors.push(String(e)));
        let html = '';
        await page.route('**/*', (route) => {
            const url = new URL(route.request().url());
            if (url.origin !== 'http://metis.test') return route.abort(); // không để trang chờ mạng thật (phông, CDN)
            if (url.pathname === '/') return route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', body: html });
            if (url.pathname === '/styles.css' || url.pathname === '/auth.css') {
                return route.fulfill({ status: 200, contentType: 'text/css; charset=utf-8', body: read(url.pathname.slice(1)) });
            }
            return route.fulfill({ status: 404, body: 'not found' });
        });

        const measure = async (screen, withClass) => {
            html = PAGE(withClass, screen.collapsed);
            await page.setViewportSize({ width: screen.width, height: screen.height });
            await page.goto('http://metis.test/');
            return page.evaluate(() => {
                const menu = document.getElementById('auth-user-menu').getBoundingClientRect();
                const overlap = [];
                for (const node of document.querySelectorAll('.main-content, .main-content *')) {
                    const r = node.getBoundingClientRect();
                    if (!r.width || !r.height) continue;
                    if (node.matches('.main-content, .content-header')) continue; // khung chứa: chỉ xét các phần tử con cụ thể
                    if (r.left < menu.right && r.right > menu.left && r.top < menu.bottom && r.bottom > menu.top) {
                        overlap.push(`${node.tagName.toLowerCase()}${node.id ? '#' + node.id : ''}`);
                    }
                }
                const title = document.getElementById('current-tab-title').getBoundingClientRect();
                return {
                    menu: { top: Math.round(menu.top), bottom: Math.round(menu.bottom), left: Math.round(menu.left), right: Math.round(menu.right) },
                    titleTop: Math.round(title.top), overlap, page: document.documentElement.scrollWidth, view: window.innerWidth,
                };
            });
        };

        // Đối chứng: không có lớp thì ít nhất ở 1366 px menu đè lên nút "Nhập JSON" — đúng lỗi mà quy tắc này sửa.
        const without = await measure(SCREENS[0], false);
        assert.ok(without.overlap.includes('button#btn-import'), `không có dải trống thì menu phải che nút Nhập JSON, thấy: ${JSON.stringify(without)}`);

        for (const screen of SCREENS) {
            await t.test(`${screen.width} px: không phần tử nào của vùng nội dung nằm dưới menu, trang không tràn ngang`, async () => {
                const got = await measure(screen, true);
                assert.deepStrictEqual(got.overlap, [], JSON.stringify(got));
                assert.ok(got.titleTop >= got.menu.bottom, `tiêu đề (${got.titleTop}) phải nằm dưới đáy menu (${got.menu.bottom})`);
                assert.ok(got.page <= got.view, `trang tràn ngang: ${got.page} > ${got.view}`);
            });
        }
        assert.deepStrictEqual(pageErrors, [], 'không có lỗi JavaScript');
    } finally {
        await browser.close();
    }
});
