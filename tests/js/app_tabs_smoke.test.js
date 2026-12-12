'use strict';
// Khói: nạp trang chính THẬT (index.html cùng mọi tệp .js, đúng thứ tự thẻ <script>) trên Chromium rồi thao tác như người dùng: bấm từng tab
// điều hướng, bấm nút tìm kiếm. app.js dài hàng chục nghìn dòng, chia thành nhiều closure và nhiều tệp chỉ gắn với nhau bằng tên toàn cục.
// Một hàm gọi từ closure này nhưng định nghĩa ở closure kia mà quên gán vào `window`, hoặc một biến dùng ngoài khối khai báo nó, không báo
// lỗi gì lúc nạp, chỉ nổ ReferenceError khi người dùng bấm (VT LiveHunt từng mở ra một khung trống; tìm kiếm AI khi ô nhập trống từng ném
// "input is not defined"). Bài này bắt cả lớp lỗi đó bằng cách chạy thật, không đoán qua mã nguồn.
// Backend được thay bằng bản giả trả `{}` cho mọi đường dẫn /api (đủ để mã vẽ giao diện chạy qua); chỉ kiểm tra lỗi JavaScript chưa bắt
// (pageerror), không kiểm tra nội dung. Phần backend thật và hợp đồng API có test riêng.
// Không có Playwright hay Chromium thì bài này tự bỏ qua; muốn chạy thì đặt NODE_PATH tới thư mục node_modules có `playwright`.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const FRONTEND = path.join(__dirname, '..', '..', 'frontend');
const ORIGIN = 'http://metis.test';
const TYPES = {
    '.html': 'text/html; charset=utf-8', '.js': 'application/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
    '.json': 'application/json', '.png': 'image/png', '.ico': 'image/x-icon', '.webmanifest': 'application/manifest+json',
};
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function loadPlaywright() {
    try { return require('playwright'); } catch (_) { return null; }
}

// Phản hồi tối thiểu cho vài đường dẫn mà trang đọc ngay khi nạp; mọi đường dẫn /api khác trả `{}`.
function stubApi(pathname) {
    if (pathname === '/api/auth/me') return { id: 'workstation_user', username: 'local_analyst', role: 'admin' };
    if (pathname === '/api/meta/tags' || pathname === '/api/meta/malware') return [];
    return {};
}

// Mở trang chính trên Chromium với backend giả. Trả null (và đánh dấu bỏ qua) khi môi trường thiếu Playwright hoặc Chromium.
// `setPhase` đặt nhãn ngữ cảnh gắn vào mỗi lỗi bắt được, để thông báo chỉ rõ thao tác nào gây lỗi.
async function openMetis(t) {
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
        let phase = 'nạp trang';
        const errors = [];
        page.on('pageerror', (e) => errors.push(`[${phase}] ${String(e).split('\n')[0]}`));
        await page.route('**/*', (route) => {
            const url = new URL(route.request().url());
            if (url.origin !== ORIGIN) return route.abort(); // không để trang chờ mạng thật (phông, CDN)
            if (url.pathname.startsWith('/api/')) {
                return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(stubApi(url.pathname)) });
            }
            const file = path.join(FRONTEND, url.pathname === '/' ? 'index.html' : url.pathname.slice(1));
            if (!file.startsWith(FRONTEND) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
                return route.fulfill({ status: 404, body: 'not found' });
            }
            return route.fulfill({ status: 200, contentType: TYPES[path.extname(file)] || 'application/octet-stream', body: fs.readFileSync(file) });
        });
        await page.goto(`${ORIGIN}/`);
        await page.waitForLoadState('networkidle');
        await sleep(500); // các khối khởi tạo sau DOMContentLoaded
        assert.deepStrictEqual(errors, [], 'lỗi JavaScript ngay khi nạp trang');
        return { browser, page, errors, setPhase: (name) => { phase = name; } };
    } catch (err) {
        await browser.close();
        throw err;
    }
}

test('mọi tab điều hướng của trang chính mở được mà không có lỗi JavaScript chưa bắt', { timeout: 180000 }, async (t) => {
    const env = await openMetis(t);
    if (!env) return;
    const { browser, page, errors, setPhase } = env;
    try {
        // Bấm theo thứ tự trong DOM, kể cả mục của menu con đang thu gọn: nhóm cha và mục con dùng chung mã `data-tab` nhưng mang bộ lọc khác nhau.
        const tabs = await page.$$eval('.nav-item[data-tab]', (nodes) => nodes.map((node) => `${node.dataset.tab} (${node.textContent.trim().slice(0, 30)})`));
        assert.ok(tabs.length >= 40, `chỉ thấy ${tabs.length} mục: trang không nạp đủ thanh điều hướng`);
        for (let i = 0; i < tabs.length; i += 1) {
            setPhase(`tab ${tabs[i]}`);
            await page.evaluate((index) => document.querySelectorAll('.nav-item[data-tab]')[index].click(), i);
            await sleep(150);
        }
        setPhase('sau khi bấm hết các tab');
        await sleep(300); // lỗi trong chuỗi promise đến muộn
        assert.deepStrictEqual(errors, [], `lỗi JavaScript khi mở tab:\n${errors.join('\n')}`);
    } finally {
        await browser.close();
    }
});

test('nút tìm kiếm thường và tìm kiếm AI không ném lỗi JavaScript, kể cả khi ô nhập trống', { timeout: 120000 }, async (t) => {
    const env = await openMetis(t);
    if (!env) return;
    const { browser, page, errors, setPhase } = env;
    try {
        // Bấm bằng click() của DOM thay vì chuột thật: nút tìm AI có thể đang ẩn khi chưa cấu hình nhà cung cấp AI, nhưng mã xử lý vẫn gắn sẵn.
        const click = (id) => page.evaluate((buttonId) => document.getElementById(buttonId).click(), id);
        const setInput = (value) => page.evaluate((text) => { document.getElementById('ioc-input').value = text; }, value);
        const cases = [
            ['tìm AI, ô trống', '', 'btn-ai-search'],
            ['tìm thường, ô trống', '', 'btn-search'],
            ['tìm thường, 8.8.8.8', '8.8.8.8', 'btn-search'],
            ['tìm AI, 8.8.8.8', '8.8.8.8', 'btn-ai-search'],
        ];
        for (const [label, value, button] of cases) {
            setPhase(label);
            await setInput(value);
            await click(button);
            await sleep(700);
        }
        setPhase('sau khi bấm hết các nút tìm kiếm');
        await sleep(300); // lỗi trong chuỗi promise đến muộn
        assert.deepStrictEqual(errors, [], `lỗi JavaScript khi tìm kiếm:\n${errors.join('\n')}`);
    } finally {
        await browser.close();
    }
});
