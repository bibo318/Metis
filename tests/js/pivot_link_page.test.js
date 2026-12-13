'use strict';
// Liên kết pivot (.pivot-link) trong thẻ kết quả. Từ commit đầu, trình xử lý click của chúng chỉ gọi preventDefault: hàng trăm tên máy chủ, IP, hash, URL
// được vẽ như liên kết (màu nhấn, gạch chân nét đứt) nhưng bấm vào không có gì xảy ra. Nay bấm vào nạp chỉ báo vào ô tìm kiếm của đúng tab và dừng ở đó:
// KHÔNG tự tra, vì performSearch thay cả trang kết quả đang xem và mỗi lần tra gửi chỉ báo tới hàng chục nguồn bên thứ ba.
// Chạy trang chính thật trên Chromium (tự bỏ qua khi thiếu Playwright hoặc Chromium).
const test = require('node:test');
const assert = require('node:assert');
const { searchPage: search, sleep } = require('./_page_harness');

const INTERNETDB = {
    source: 'Shodan InternetDB', ip: '178.32.243.162', found: true, service_url: 'https://internetdb.shodan.io/', host_url: 'https://www.shodan.io/host/178.32.243.162',
    ports: [22, 443], ports_total: 2, cpes: [], cpes_total: 0, tags: [], vulns: [], vulns_total: 0, kev_count: 0, kev_catalog_loaded: true,
    hostnames: ['mail.example.org', '<img src=x onerror=window.__pwned=1>.evil.test'], hostnames_total: 2,
};

// Trạng thái ô tìm kiếm và tab đang chọn.
const state = (page) => page.evaluate(() => ({
    activeTab: (document.querySelector('.ioc-tab.active') || {}).dataset?.iocTab || null,
    input: document.getElementById('ioc-input').value,
    focused: document.activeElement === document.getElementById('ioc-input'),
    blocks: document.querySelectorAll('#results-container .result-block').length,
    toast: Array.from(document.querySelectorAll('#notification-container div')).map((d) => d.textContent).join(' | '),
    pwned: window.__pwned === 1,
}));

test('bấm liên kết pivot: nạp chỉ báo vào đúng tab và ô tìm kiếm, giữ nguyên kết quả đang xem, không tự tra', { timeout: 120000 }, async (t) => {
    const res = await search(t, {
        tab: 'ip', sources: ['internetdb'], value: '178.32.243.162', respond: () => ({ internetdb: INTERNETDB }),
    });
    if (!res) return;
    const { page, errors, queries, browser } = res;
    try {
        const before = await state(page);
        assert.strictEqual(before.activeTab, 'ip');
        assert.strictEqual(before.blocks, 1);
        assert.strictEqual(queries.length, 1, `chỉ có lần tra ban đầu: ${JSON.stringify(queries)}`);
        // Bấm liên kết đầu tiên (tên máy chủ → data-type="domain").
        const clicked = await page.evaluate(() => {
            const link = document.querySelector('#results-container .pivot-link[data-type="domain"]');
            if (!link) return null;
            const info = { indicator: link.dataset.indicator, type: link.dataset.type };
            link.click();
            return info;
        });
        assert.deepStrictEqual(clicked, { indicator: 'mail.example.org', type: 'domain' });
        await sleep(500);
        const after = await state(page);
        assert.strictEqual(after.activeTab, 'domain', 'phải chuyển sang tab của loại chỉ báo');
        assert.strictEqual(after.input, 'mail.example.org');
        assert.strictEqual(after.focused, true, 'ô tìm kiếm phải có tiêu điểm để nhấn Enter');
        assert.strictEqual(after.blocks, 1, 'kết quả đang xem không được bị thay');
        assert.ok(after.toast.includes('mail.example.org') && after.toast.includes('Enter'), after.toast);
        assert.strictEqual(queries.length, 1, `bấm liên kết không được tự tra: ${JSON.stringify(queries)}`);
        // Nhấn Enter thì mới tra, ở tab tên miền.
        await page.keyboard.press('Enter');
        const t0 = Date.now();
        while (queries.length < 2 && Date.now() - t0 < 10000) await sleep(50);
        assert.ok(queries.length >= 2, 'nhấn Enter phải chạy tra cứu');
        assert.strictEqual(queries[1].tab, 'domain');
        assert.strictEqual(queries[1].indicator, 'mail.example.org');
        assert.deepStrictEqual(errors, []);
    } finally {
        await browser.close();
    }
});

test('liên kết pivot: mọi loại chỉ báo (hash, ip, domain, url, infra) về đúng tab; loại lạ hoặc rỗng được đoán theo giá trị; giá trị độc hại không chạy', { timeout: 120000 }, async (t) => {
    const res = await search(t, {
        tab: 'ip', sources: ['internetdb'], value: '178.32.243.162', respond: () => ({ internetdb: INTERNETDB }),
    });
    if (!res) return;
    const { page, errors, queries, browser } = res;
    try {
        const sha = 'a'.repeat(64);
        const cases = [
            { type: 'hash', value: sha, tab: 'hash' },
            { type: 'ip', value: '203.0.113.7', tab: 'ip' },
            { type: 'domain', value: 'portal.example.net', tab: 'domain' },
            { type: 'url', value: 'https://portal.example.net/login', tab: 'url' },
            { type: 'infra', value: 'AS13335', tab: 'infra' },
            // Loại khai báo được tôn trọng (không phân biệt hoa thường) ngay cả khi giá trị trông khác: URL không có giao thức vẫn về tab URL.
            { type: 'URL', value: 'portal.example.net/login', tab: 'url' },
            { type: 'DOMAIN', value: 'upper.example.net', tab: 'domain' },
            // Loại lạ hoặc thiếu: đoán theo giá trị, cuối cùng là từ khóa.
            { type: 'email', value: '198.51.100.9', tab: 'ip' },
            { type: '', value: 'lockbit', tab: 'keyword' },
            { type: 'whatever', value: sha.slice(0, 32), tab: 'hash' },
            // Giá trị do hạ tầng bị điều tra tự khai: đi vào ô nhập và thông báo như chuỗi, không phải HTML.
            { type: 'domain', value: '<img src=x onerror=window.__pwned=1>', tab: 'domain' },
        ];
        for (const c of cases) {
            // Liên kết chèn vào trang đúng như app.js vẽ: giá trị đi qua thuộc tính HTML đã thoát.
            await page.evaluate(({ type, value }) => {
                const a = document.createElement('a');
                a.href = '#'; a.className = 'pivot-link'; a.id = 'probe-link';
                a.dataset.type = type; a.dataset.indicator = value; a.textContent = value;
                document.querySelector('#results-container .result-block').appendChild(a);
            }, c);
            await page.evaluate(() => { const l = document.getElementById('probe-link'); l.click(); l.remove(); });
            await sleep(250);
            const s = await state(page);
            assert.strictEqual(s.activeTab, c.tab, `${JSON.stringify(c)} → tab ${s.activeTab}`);
            assert.strictEqual(s.input, c.value, JSON.stringify(c));
            assert.strictEqual(s.blocks, 1, 'kết quả đang xem không được bị thay');
        }
        // Giá trị rỗng hoặc toàn khoảng trắng: không làm gì (không xóa ô đang nhập).
        await page.evaluate(() => { document.getElementById('ioc-input').value = 'giữ nguyên'; });
        for (const empty of ['', '   ']) {
            await page.evaluate((value) => {
                const a = document.createElement('a');
                a.href = '#'; a.className = 'pivot-link'; a.id = 'probe-link'; a.dataset.type = 'domain'; a.dataset.indicator = value;
                document.querySelector('#results-container .result-block').appendChild(a);
                a.click(); a.remove();
            }, empty);
        }
        await sleep(250);
        assert.strictEqual((await state(page)).input, 'giữ nguyên');
        // Bấm vào một phần tử con bên trong liên kết thật do app vẽ vẫn tính là bấm liên kết.
        const inner = await page.evaluate(() => {
            const link = document.querySelector('#results-container .pivot-link[data-type="domain"]');
            const child = document.createElement('span');
            child.textContent = 'x';
            link.appendChild(child);
            child.click();
            return link.dataset.indicator;
        });
        assert.strictEqual(inner, 'mail.example.org');
        await sleep(300);
        const s = await state(page);
        assert.strictEqual(s.activeTab, 'domain');
        assert.strictEqual(s.input, 'mail.example.org');
        assert.strictEqual(s.pwned, false, 'giá trị độc hại đã chạy trong trang');
        assert.strictEqual(queries.length, 1, `không lần bấm nào được tự tra: ${JSON.stringify(queries)}`);
        assert.deepStrictEqual(errors, []);
    } finally {
        await browser.close();
    }
});
