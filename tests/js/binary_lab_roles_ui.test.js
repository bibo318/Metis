'use strict';
// Cài đặt Binary Lab (đường dẫn IDA/Ghidra, tệp thực thi CLI, địa chỉ API, ngân sách token) dùng chung cho cả máy chủ nên ở server mode chỉ
// quản trị viên được lưu. Giao diện phải nói rõ điều đó và khóa nút Lưu cho người đã biết là không phải admin, thay vì để họ sửa biểu mẫu rồi
// nhận lỗi 403. Ngược lại KHÔNG được khóa khi chưa biết người dùng (máy trạm, auth.js chưa chạy xong): backend mới là nơi quyết định.
// Bài này chạy binary-lab.js THẬT trên Chromium THẬT, với backend giả bằng page.route.
// Không có Playwright hay Chromium thì bài này tự bỏ qua; muốn chạy thì đặt NODE_PATH tới thư mục node_modules có `playwright`.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const FRONTEND = path.join(__dirname, '..', '..', 'frontend');
const ORIGIN = 'http://metis.test';
const SETTINGS = {
    disassembler: 'ida', ida_path: '/opt/ida/idat64', ghidra_path: '', goresym_path: '', ilspycmd_path: '', provider: 'OpenAI',
    api_url: 'https://api.openai.com/v1', model: 'gpt-5.1', executable: '', workers: 3, token_budget: 0, use_mantis_ai: true,
    dotnet_mode: 'decompile', providers: [{ id: 'OpenAI', models: ['gpt-5.1'], defaults: ['https://api.openai.com/v1', 'gpt-5.1', ''] }],
};
const PAGE = `<!doctype html><meta charset="utf-8"><title>lab</title>
<div id="binary-lab-pane"></div>
<script>
const API_BASE = '';
function escapeHtml(s) { return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); }
function showNotification(message) { (window.__notes = window.__notes || []).push(message); }
</script>
<script src="/binary-lab.js"></script>`;

function loadPlaywright() {
    try { return require('playwright'); } catch (_) { return null; }
}

async function openSettings(browser, user) {
    const page = await browser.newPage();
    const saved = [];
    await page.route('**/*', async (route) => {
        const req = route.request();
        const url = new URL(req.url());
        const json = (body) => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
        if (url.pathname === '/') return route.fulfill({ status: 200, contentType: 'text/html', body: PAGE });
        if (url.pathname === '/binary-lab.js') return route.fulfill({ status: 200, contentType: 'text/javascript', body: fs.readFileSync(path.join(FRONTEND, 'binary-lab.js'), 'utf8') });
        if (url.pathname === '/api/binary-lab/status') return json({ ida_available: true, ghidra_available: false, disassembler: 'ida' });
        if (url.pathname === '/api/binary-lab/settings') {
            if (req.method() === 'POST') { saved.push(req.postData()); return json(SETTINGS); }
            return json(SETTINGS);
        }
        if (url.pathname === '/api/binary-lab/jobs') return json({ jobs: [] });
        return route.fulfill({ status: 404, body: '' });
    });
    await page.addInitScript((u) => { window.authGetUser = () => u; }, user);
    await page.goto(ORIGIN + '/');
    await page.evaluate(() => window.openBinaryLab('settings'));
    await page.waitForSelector('#bl-settings');
    return { page, saved };
}

test('quyền lưu cài đặt Binary Lab trên Chromium thật (binary-lab.js)', { timeout: 180000 }, async (t) => {
    const pw = loadPlaywright();
    if (!pw) return t.skip('chưa có Playwright (đặt NODE_PATH tới thư mục node_modules có playwright)');
    let browser;
    try {
        browser = await pw.chromium.launch({ args: ['--no-sandbox'] });
    } catch (err) {
        return t.skip(`không khởi chạy được Chromium: ${String(err.message).split('\n')[0]}`);
    }
    try {
        // Người đã biết là không phải admin: thấy lý do, nút Lưu bị khóa và Enter trong một ô nhập không lách qua được.
        for (const role of ['analyst', 'viewer']) {
            const { page, saved } = await openSettings(browser, { id: 'u1', username: 'alice', role });
            assert.strictEqual(await page.locator('#bl-settings button[type="submit"]').isDisabled(), true, `${role}: nút Lưu phải bị khóa`);
            const note = (await page.locator('#bl-settings-note').innerText()).toLowerCase();
            assert.ok(note.includes('administrator'), `${role}: ghi chú phải nói rõ chỉ quản trị viên được lưu: "${note}"`);
            await page.locator('#bl-set-model').press('Enter');
            assert.deepStrictEqual(saved, [], `${role}: không được gửi gì lên máy chủ`);
            await page.close();
        }

        // Admin: không có cảnh báo, lưu được.
        {
            const { page, saved } = await openSettings(browser, { id: 'a1', username: 'root', role: 'admin' });
            assert.strictEqual(await page.locator('#bl-settings button[type="submit"]').isDisabled(), false);
            assert.strictEqual((await page.locator('#bl-settings-note').innerText()).trim(), '');
            await page.locator('#bl-settings button[type="submit"]').click();
            await page.waitForFunction(() => (window.__notes || []).some((n) => /saved/i.test(n)));
            assert.strictEqual(saved.length, 1);
            await page.close();
        }

        // Chưa biết người dùng (máy trạm, auth.js chưa chạy xong hoặc không tải được): không khóa, backend quyết định.
        {
            const { page } = await openSettings(browser, null);
            assert.strictEqual(await page.locator('#bl-settings button[type="submit"]').isDisabled(), false);
            assert.strictEqual((await page.locator('#bl-settings-note').innerText()).trim(), '');
            await page.close();
        }
        {
            const page = await browser.newPage();
            await page.route('**/*', (route) => {
                const url = new URL(route.request().url());
                const json = (body) => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
                if (url.pathname === '/') return route.fulfill({ status: 200, contentType: 'text/html', body: PAGE });
                if (url.pathname === '/binary-lab.js') return route.fulfill({ status: 200, contentType: 'text/javascript', body: fs.readFileSync(path.join(FRONTEND, 'binary-lab.js'), 'utf8') });
                if (url.pathname === '/api/binary-lab/status') return json({ ida_available: true });
                if (url.pathname === '/api/binary-lab/settings') return json(SETTINGS);
                if (url.pathname === '/api/binary-lab/jobs') return json({ jobs: [] });
                return route.fulfill({ status: 404, body: '' });
            });
            await page.goto(ORIGIN + '/');
            await page.evaluate(() => { delete window.authGetUser; window.openBinaryLab('settings'); });
            await page.waitForSelector('#bl-settings');
            assert.strictEqual(await page.locator('#bl-settings button[type="submit"]').isDisabled(), false, 'không có auth.js thì không khóa');
            await page.close();
        }
    } finally {
        await browser.close();
    }
});
