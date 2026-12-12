'use strict';
// history-store.js chạy trên IndexedDB THẬT của Chromium (Playwright), không phải bản giả: nâng cấp v1 → v2 là bước di trú dữ liệu của người dùng,
// và thứ tự khóa kép của IndexedDB là chuyện của trình duyệt. Không có Playwright hay Chromium thì bài này tự bỏ qua; muốn chạy thì đặt
// NODE_PATH tới thư mục node_modules có `playwright`, ví dụ: NODE_PATH=/opt/node22/lib/node_modules node --test tests/js/history_store.test.js
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const FRONTEND = path.join(__dirname, '..', '..', 'frontend');
const SERVED = new Set(['verdict.js', 'history-utils.js', 'history-store.js']);
const PAGE = '<!doctype html><meta charset="utf-8"><title>history</title>'
    + '<script src="/verdict.js"></script><script src="/history-utils.js"></script><script src="/history-store.js"></script>';

function loadPlaywright() {
    try { return require('playwright'); } catch (_) { return null; }
}

// Phần chạy trong trang: tạo CSDL riêng cho từng kịch bản và dựng sẵn dữ liệu v1 đúng như bản Metis cũ đã ghi.
const PAGE_HELPERS = () => {
    let counter = 0;
    window.__h = {
        vt: (m) => ({ data: { attributes: { last_analysis_stats: { malicious: m, suspicious: 0, harmless: 60, undetected: 10, timeout: 0 } } } }),
        fresh(extra) {
            const name = `t_${Date.now().toString(36)}_${++counter}_${Math.random().toString(36).slice(2, 8)}`;
            let clock = 1000;
            const store = window.MetisHistoryStore.create(Object.assign({ dbName: name, now: () => ++clock }, extra));
            return { name, store };
        },
        // v1: store `history` (keyPath id, autoIncrement) với chỉ mục `type` và `t`, bản ghi { type, q, t, data }.
        legacy(name, records) {
            return new Promise((resolve, reject) => {
                const request = indexedDB.open(name, 1);
                request.onupgradeneeded = () => {
                    const store = request.result.createObjectStore('history', { keyPath: 'id', autoIncrement: true });
                    store.createIndex('type', 'type', { unique: false });
                    store.createIndex('t', 't', { unique: false });
                    records.forEach((record) => store.add(record));
                };
                request.onsuccess = () => { request.result.close(); resolve(); };
                request.onerror = () => reject(request.error);
            });
        },
        info(name) {
            return new Promise((resolve, reject) => {
                const request = indexedDB.open(name);
                request.onsuccess = () => {
                    const db = request.result;
                    const out = { version: db.version, stores: Array.from(db.objectStoreNames), indexes: [] };
                    if (out.stores.includes('history')) out.indexes = Array.from(db.transaction(['history']).objectStore('history').indexNames);
                    db.close();
                    resolve(out);
                };
                request.onerror = () => reject(request.error);
            });
        },
        drop(name) {
            return new Promise((resolve) => {
                const request = indexedDB.deleteDatabase(name);
                request.onsuccess = request.onerror = request.onblocked = () => resolve();
            });
        },
    };
};

test('history-store.js trên IndexedDB thật của Chromium', { timeout: 180000 }, async (t) => {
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
        await page.route('http://metis.test/**', (route) => {
            const url = new URL(route.request().url());
            const name = url.pathname.slice(1);
            if (url.pathname === '/') return route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', body: PAGE });
            if (SERVED.has(name)) return route.fulfill({ status: 200, contentType: 'application/javascript; charset=utf-8', body: fs.readFileSync(path.join(FRONTEND, name), 'utf8') });
            return route.fulfill({ status: 404, body: 'not found' });
        });
        await page.goto('http://metis.test/');
        await page.evaluate(PAGE_HELPERS);

        await t.test('cài mới: danh sách rỗng, v2 có chỉ mục list, đọc id không có thì null', async () => {
            const out = await page.evaluate(async () => {
                const { name, store } = window.__h.fresh();
                const result = { ips: await store.list('ip'), missing: await store.get(12345), info: await window.__h.info(name) };
                store.close();
                await window.__h.drop(name);
                return result;
            });
            assert.deepStrictEqual(out.ips, []);
            assert.strictEqual(out.missing, null);
            assert.strictEqual(out.info.version, 2);
            assert.deepStrictEqual([...out.info.indexes].sort(), ['list', 't', 'type']);
        });

        await t.test('nâng cấp v1 → v2: không mất bản ghi nào, bù size và đánh giá, dữ liệu gốc còn nguyên', async () => {
            const out = await page.evaluate(async () => {
                const h = window.__h;
                const name = `legacy_${Date.now()}`;
                const ioc = { indicator: '1.1.1.1', type: 'ip', virustotal: h.vt(9) };
                await h.legacy(name, [
                    { type: 'ip', q: '1.1.1.1', t: 1000, data: ioc },
                    { type: 'ip', q: '2.2.2.2', t: 2000, data: { indicator: '2.2.2.2', type: 'ip' } },
                    { type: 'domain', q: 'evil.example', t: 3000, data: [{ indicator: 'evil.example', type: 'domain', virustotal: h.vt(9) }] },
                    { type: 'url', q: 'http://x.example/', t: 4000 }, // bản ghi hỏng: không có data
                ]);
                const store = window.MetisHistoryStore.create({ dbName: name });
                const ips = await store.list('ip');
                const result = {
                    ips,
                    domains: await store.list('domain'),
                    urls: await store.list('url'),
                    full: await store.get(ips.find((i) => i.q === '1.1.1.1').id),
                    info: await h.info(name),
                    original: ioc,
                };
                // sau nâng cấp vẫn lưu được và vẫn sắp xếp đúng
                await store.save('ip', '3.3.3.3', { indicator: '3.3.3.3' });
                result.afterSave = (await store.list('ip')).map((i) => i.q);
                store.close();
                await h.drop(name);
                return result;
            });
            assert.deepStrictEqual(out.ips.map((i) => i.q), ['2.2.2.2', '1.1.1.1'], 'đủ 2 bản ghi, mới nhất trước');
            const old = out.ips[1];
            assert.strictEqual(old.t, 1000);
            assert.ok(old.size > 20, 'size được bù từ độ dài JSON của data');
            assert.strictEqual(old.verdict.level, 'malicious', 'đánh giá của bản ghi cũ được tính lại từ dữ liệu');
            assert.strictEqual(out.ips[0].verdict, null, 'không có nguồn nào thì chưa có đánh giá (compute trả null)');
            assert.deepStrictEqual(out.domains.map((i) => [i.q, i.verdict && i.verdict.level]), [['evil.example', 'malicious']], 'data dạng mảng lấy phần tử đầu');
            assert.deepStrictEqual(out.urls.map((i) => [i.q, i.verdict, i.size]), [['http://x.example/', null, 0]], 'bản ghi không có data vẫn được liệt kê');
            assert.deepStrictEqual(out.full.data, out.original, 'dữ liệu gốc còn nguyên');
            assert.strictEqual(out.full.verdict.level, 'malicious', 'đánh giá bù được lưu kèm bản ghi');
            assert.deepStrictEqual(Object.keys(out.full.verdict).sort(), ['level', 'observed', 'score', 'total']);
            assert.strictEqual(out.full.q, '1.1.1.1');
            assert.strictEqual(out.info.version, 2);
            assert.deepStrictEqual([...out.info.indexes].sort(), ['list', 't', 'type']);
            assert.deepStrictEqual(out.afterSave, ['3.3.3.3', '2.2.2.2', '1.1.1.1']);
        });

        await t.test('lưu và liệt kê: mới nhất trước, tách theo loại, đánh giá lấy từ bản chụp lúc tra cứu nếu có', async () => {
            const out = await page.evaluate(async () => {
                const h = window.__h;
                const { name, store } = h.fresh();
                await store.save('ip', 'a', { indicator: 'a', virustotal: h.vt(9) });
                await store.save('ip', 'b', { indicator: 'b', virustotal: h.vt(9) }, { verdict: { level: 'benign_likely', score: 0.2, observed: 3, total: 4 } });
                await store.save('ip', 'c', { indicator: 'c' }, { verdict: { level: 'bogus', score: 1 } });
                await store.save('hash', 'h1', { indicator: 'h1' });
                const result = { ips: await store.list('ip'), hashes: await store.list('hash'), domains: await store.list('domain') };
                result.record = await store.get(result.ips[1].id);
                store.close();
                await h.drop(name);
                return result;
            });
            assert.deepStrictEqual(out.ips.map((i) => i.q), ['c', 'b', 'a']);
            assert.deepStrictEqual(out.ips.map((i) => i.verdict && i.verdict.level), [null, 'benign_likely', 'malicious'],
                'bản chụp hợp lệ được ưu tiên (b), bản chụp lạ bị bỏ và tính lại thành chưa có đánh giá (c), không có bản chụp thì tính lại (a)');
            assert.strictEqual(out.ips[1].verdict.score, 0.2);
            assert.ok(out.ips.every((i) => !('data' in i)), 'danh sách không mang theo data');
            assert.ok(out.ips.every((i) => i.type === 'ip' && i.size > 0));
            assert.deepStrictEqual(out.hashes.map((i) => i.q), ['h1']);
            assert.deepStrictEqual(out.domains, []);
            assert.strictEqual(out.record.q, 'b');
            assert.deepStrictEqual(out.record.data, { indicator: 'b', virustotal: out.record.data.virustotal });
            assert.strictEqual(out.record.vlevel, 'benign_likely');
            assert.strictEqual(out.record.vscore, 0.2);
            assert.deepStrictEqual(out.record.verdict, { level: 'benign_likely', score: 0.2, observed: 3, total: 4 }, 'bản chụp được lưu nguyên vẹn kèm bản ghi');
        });

        await t.test('liệt kê và lưu không nạp `data` của bất kỳ bản ghi nào (chỉ con trỏ khóa)', async () => {
            const out = await page.evaluate(async () => {
                const h = window.__h;
                const counts = { getAll: 0, openCursor: 0, get: 0 };
                const restore = [];
                for (const [proto, label] of [[IDBObjectStore.prototype, 'store'], [IDBIndex.prototype, 'index']]) {
                    for (const method of ['getAll', 'openCursor', 'get']) {
                        const original = proto[method];
                        proto[method] = function (...args) { counts[method] += 1; return original.apply(this, args); };
                        restore.push(() => { proto[method] = original; });
                    }
                }
                const { name, store } = h.fresh();
                for (let i = 0; i < 6; i += 1) await store.save('ip', `ioc${i % 4}`, { indicator: `ioc${i}`, pad: 'x'.repeat(1000) });
                const items = await store.list('ip');
                const listed = { ...counts };
                const one = await store.get(items[0].id);
                const afterGet = { ...counts };
                restore.forEach((fn) => fn());
                store.close();
                await h.drop(name);
                return { listed, afterGet, length: items.length, hasData: !!(one && one.data) };
            });
            assert.deepStrictEqual(out.listed, { getAll: 0, openCursor: 0, get: 0 }, 'save + list không đọc nội dung bản ghi');
            assert.strictEqual(out.afterGet.get, 1, 'chỉ "Xem" mới nạp đúng một bản ghi đầy đủ');
            assert.strictEqual(out.length, 4, '6 lần lưu trên 4 IOC khác nhau');
            assert.strictEqual(out.hasData, true);
        });

        await t.test('tra cứu lại cùng IOC thì thay bản cũ (chỉ trong cùng loại)', async () => {
            const out = await page.evaluate(async () => {
                const h = window.__h;
                const { name, store } = h.fresh();
                await store.save('ip', 'a', { n: 1 });
                await store.save('ip', 'b', { n: 1 });
                await store.save('ip', 'a', { n: 2 });
                await store.save('domain', 'a', { n: 3 });
                const ips = await store.list('ip');
                const result = { ips, domains: await store.list('domain'), latest: await store.get(ips[0].id) };
                store.close();
                await h.drop(name);
                return result;
            });
            assert.deepStrictEqual(out.ips.map((i) => i.q), ['a', 'b']);
            assert.strictEqual(out.latest.data.n, 2, 'bản mới thay bản cũ');
            assert.deepStrictEqual(out.domains.map((i) => i.q), ['a'], 'cùng chuỗi ở loại khác không bị đụng tới');
        });

        await t.test('giới hạn 200 mục mỗi loại; ở mức đầy, tra cứu lại một IOC không làm mất mục nào khác', async () => {
            const out = await page.evaluate(async () => {
                const h = window.__h;
                const { name, store } = h.fresh();
                for (let i = 1; i <= 205; i += 1) await store.save('ip', `ioc${i}`, { i });
                const full = (await store.list('ip')).map((x) => x.q);
                await store.save('ip', 'ioc100', { i: 'again' });
                const again = (await store.list('ip')).map((x) => x.q);
                await store.save('ip', 'ioc206', { i: 206 });
                const next = (await store.list('ip')).map((x) => x.q);
                store.close();
                await h.drop(name);
                return { full, again, next };
            });
            assert.strictEqual(out.full.length, 200);
            assert.strictEqual(out.full[0], 'ioc205');
            assert.strictEqual(out.full[199], 'ioc6', 'năm bản cũ nhất bị loại');
            assert.strictEqual(out.again.length, 200, 'thay bản trùng nên không mất thêm mục nào');
            assert.strictEqual(out.again[0], 'ioc100');
            assert.ok(out.again.includes('ioc6'), 'bản cũ nhất vẫn còn vì bản trùng đã nhường chỗ');
            assert.strictEqual(out.next.length, 200);
            assert.ok(!out.next.includes('ioc6') && out.next[0] === 'ioc206', 'IOC mới thì bản cũ nhất nhường chỗ');
        });

        await t.test('trần số lượng và dung lượng có thể cấu hình (kiểm thử dùng trần nhỏ)', async () => {
            const out = await page.evaluate(async () => {
                const h = window.__h;
                const pad = 'x'.repeat(380);
                const a = h.fresh({ maxPerType: 3 });
                for (let i = 1; i <= 5; i += 1) await a.store.save('ip', `n${i}`, { i });
                const byCount = (await a.store.list('ip')).map((x) => x.q);
                const b = h.fresh({ maxBytes: 1000 });
                for (let i = 1; i <= 4; i += 1) await b.store.save('ip', `s${i}`, { pad, i });
                const bySize = await b.store.list('ip');
                const c = h.fresh({ maxBytes: 100 });
                await c.store.save('ip', 'old', { i: 1 });
                await c.store.save('ip', 'huge', { pad, i: 2 });
                const huge = (await c.store.list('ip')).map((x) => x.q);
                for (const s of [a, b, c]) { s.store.close(); await h.drop(s.name); }
                return { byCount, bySize, huge };
            });
            assert.deepStrictEqual(out.byCount, ['n5', 'n4', 'n3']);
            assert.deepStrictEqual(out.bySize.map((i) => i.q), ['s4', 's3'], '1000 ký tự chỉ đủ hai bản ~390 ký tự');
            assert.deepStrictEqual(out.huge, ['huge'], 'bản mới lớn hơn cả trần vẫn được lưu, mọi bản cũ bị xóa');
        });

        await t.test('đầu vào không hợp lệ không để lại bản ghi và không ném lỗi', async () => {
            const out = await page.evaluate(async () => {
                const h = window.__h;
                const { name, store } = h.fresh();
                const circular = {};
                circular.self = circular;
                await store.save('weird', 'a', {});
                await store.save('ip', '', {});
                await store.save('ip', 123, {});
                await store.save('ip', undefined, {});
                await store.save('ip', 'cyc', circular);
                await store.save('ip', 'undef', undefined);
                const result = {};
                for (const type of ['weird', 'ip', 'hash', 'domain', 'url', 'keyword', 'infra']) result[type] = (await store.list(type)).length;
                store.close();
                await h.drop(name);
                return result;
            });
            assert.deepStrictEqual(Object.values(out).reduce((a, b) => a + b, 0), 0, JSON.stringify(out));
        });

        await t.test('dữ liệu có hàm hoặc phần tử DOM được làm sạch (JSON) thay vì làm hỏng giao dịch', async () => {
            const out = await page.evaluate(async () => {
                const h = window.__h;
                const { name, store } = h.fresh();
                const data = { indicator: 'x', cb() {}, el: document.createElement('div'), nested: { ok: 1, fn: () => 1 }, list: [1, undefined, 3] };
                await store.save('ip', 'dirty', data);
                const items = await store.list('ip');
                const record = await store.get(items[0].id);
                store.close();
                await h.drop(name);
                return { count: items.length, record };
            });
            assert.strictEqual(out.count, 1);
            assert.deepStrictEqual(out.record.data, { indicator: 'x', el: {}, nested: { ok: 1 }, list: [1, null, 3] });
        });

        await t.test('giao dịch lưu bị hủy thì lời hứa bị từ chối chứ không treo, và kho vẫn dùng được sau đó', async () => {
            const out = await page.evaluate(async () => {
                const h = window.__h;
                const { name, store } = h.fresh();
                await store.save('ip', 'before', {});
                const original = IDBObjectStore.prototype.add;
                IDBObjectStore.prototype.add = function () { throw new Error('boom'); };
                let outcome;
                try {
                    outcome = await Promise.race([
                        store.save('ip', 'broken', {}).then(() => 'resolved', () => 'rejected'),
                        new Promise((resolve) => setTimeout(() => resolve('hang'), 3000)),
                    ]);
                } finally {
                    IDBObjectStore.prototype.add = original;
                }
                await store.save('ip', 'after', {});
                const items = (await store.list('ip')).map((i) => i.q);
                store.close();
                await h.drop(name);
                return { outcome, items };
            });
            assert.strictEqual(out.outcome, 'rejected');
            assert.deepStrictEqual(out.items, ['after', 'before'], 'lần lưu hỏng không để lại bản ghi, các lần sau vẫn lưu được');
        });

        await t.test('giao dịch xóa bị hủy thì lời hứa bị từ chối (nút xóa báo được lỗi), dữ liệu còn nguyên', async () => {
            const out = await page.evaluate(async () => {
                const h = window.__h;
                const { name, store } = h.fresh();
                await store.save('ip', 'keep', {});
                const original = IDBObjectStore.prototype.clear;
                IDBObjectStore.prototype.clear = function () { this.transaction.abort(); };
                let outcome;
                try {
                    outcome = await Promise.race([
                        store.clear().then(() => 'resolved', (err) => `rejected: ${err && err.message}`),
                        new Promise((resolve) => setTimeout(() => resolve('hang'), 3000)),
                    ]);
                } finally {
                    IDBObjectStore.prototype.clear = original;
                }
                const items = (await store.list('ip')).map((i) => i.q);
                store.close();
                await h.drop(name);
                return { outcome, items };
            });
            assert.match(out.outcome, /^rejected: .*bị hủy/);
            assert.deepStrictEqual(out.items, ['keep']);
        });

        await t.test('xóa toàn bộ lịch sử của mọi loại', async () => {
            const out = await page.evaluate(async () => {
                const h = window.__h;
                const { name, store } = h.fresh();
                await store.save('ip', 'a', {});
                await store.save('hash', 'b', {});
                await store.save('keyword', 'c', {});
                const before = (await store.list('ip')).length + (await store.list('hash')).length + (await store.list('keyword')).length;
                await store.clear();
                const after = (await store.list('ip')).length + (await store.list('hash')).length + (await store.list('keyword')).length;
                await store.save('ip', 'again', {});
                const reuse = (await store.list('ip')).map((x) => x.q);
                store.close();
                await h.drop(name);
                return { before, after, reuse };
            });
            assert.deepStrictEqual(out, { before: 3, after: 0, reuse: ['again'] });
        });

        await t.test('nhiều thao tác đầu tiên chạy đồng thời đều thành công', async () => {
            const out = await page.evaluate(async () => {
                const h = window.__h;
                const { name, store } = h.fresh();
                await Promise.all([store.list('ip'), store.list('hash'), store.save('ip', 'x', {}), store.save('hash', 'y', {})]);
                const result = { ip: (await store.list('ip')).map((i) => i.q), hash: (await store.list('hash')).map((i) => i.q) };
                store.close();
                await h.drop(name);
                return result;
            });
            assert.deepStrictEqual(out, { ip: ['x'], hash: ['y'] });
        });

        await t.test('tab khác nâng cấp CSDL: kết nối cũ tự đóng nên việc nâng cấp không bị chặn', async () => {
            const out = await page.evaluate(async () => {
                const h = window.__h;
                const { name, store } = h.fresh();
                await store.save('ip', 'x', {});
                const outcome = await new Promise((resolve) => {
                    let blocked = false;
                    const request = indexedDB.open(name, 3);
                    request.onblocked = () => { blocked = true; };
                    request.onupgradeneeded = () => {};
                    request.onsuccess = () => { request.result.close(); resolve({ blocked, ok: true }); };
                    request.onerror = () => resolve({ blocked, ok: false });
                    setTimeout(() => resolve({ blocked, ok: false, timeout: true }), 4000);
                });
                await h.drop(name);
                return outcome;
            });
            assert.deepStrictEqual(out, { blocked: false, ok: true });
        });

        // Chỉ ngoại lệ 'boom' do kịch bản giao dịch bị hủy cố ý ném là được phép xuất hiện.
        assert.deepStrictEqual(pageErrors.filter((e) => e !== 'Error: boom'), [], 'trang không có lỗi script ngoài ý muốn');
    } finally {
        await browser.close();
    }
});
