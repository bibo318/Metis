'use strict';
// Giao diện thanh "Phân tích AI" (ioc-triage.js) chạy trên Chromium THẬT qua Playwright, cùng verdict.js và sighting.js thật:
// vị trí so với banner/thanh sighting/thanh tab, quyền, trạng thái bận, kết quả, lỗi, kết quả cũ khi đánh giá đổi,
// khối được dùng lại cho IOC khác, nội dung độc hại và màn hình hẹp đều là chuyện của DOM/CSS thật.
// Backend được thay bằng một bản giả mô phỏng đúng hợp đồng API; phần backend thật có test pytest riêng (tests/test_ioc_triage.py).
// Không có Playwright hay Chromium thì bài này tự bỏ qua; muốn chạy thì đặt NODE_PATH tới thư mục node_modules có `playwright`.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const FRONTEND = path.join(__dirname, '..', '..', 'frontend');
const SERVED = new Set(['verdict.js', 'sighting.js', 'ioc-triage.js', 'styles.css']);
const PAGE = '<!doctype html><meta charset="utf-8"><title>triage</title><link rel="stylesheet" href="/styles.css">'
    + '<script>window.__role = "analyst"; window.authHasRole = (min) => ({ viewer: 1, analyst: 2, admin: 3 }[window.__role] >= { viewer: 1, analyst: 2, admin: 3 }[min]);</script>'
    + '<script src="/verdict.js"></script><script src="/sighting.js"></script><script src="/ioc-triage.js"></script><div id="results"></div>';

function loadPlaywright() {
    try { return require('playwright'); } catch (_) { return null; }
}

// ── Backend giả ───────────────────────────────────────────────────────────────

const canon = (v) => String(v).trim().toLowerCase().replace(/\.$/, '');
const LABELS = { block: 'Chặn', investigate: 'Điều tra thêm', monitor: 'Theo dõi', dismiss: 'Bỏ qua' };
const DEFAULT_ACTION = { malicious: 'block', suspicious: 'investigate', weak: 'monitor', insufficient: 'investigate', clear: 'monitor', benign_likely: 'dismiss' };

function makeApi() {
    const api = { requests: [], rows: [], nextId: 1, hold: null, holdKinds: [], plan: null, summaryFails: false };
    api.seed = (value, { ageMs = 3 * 3600 * 1000 } = {}) => {
        api.rows.push({ id: api.nextId++, value: canon(value), username: 'bob', note: 'host FIN-LAPTOP-12', seen_at: new Date(Date.now() - ageMs).toISOString().replace(/\.\d+Z$/, 'Z') });
    };
    const summaryOf = (raw) => {
        const value = canon(raw);
        const mine = api.rows.filter((r) => r.value === value).sort((a, b) => (a.seen_at < b.seen_at ? 1 : -1));
        return {
            value, type: 'ip', count: mine.length, first_seen: mine.length ? mine[mine.length - 1].seen_at : null, last_seen: mine.length ? mine[0].seen_at : null,
            recent: mine.slice(0, 5).map((r) => ({ id: r.id, username: r.username, note: r.note, seen_at: r.seen_at, mine: false })),
        };
    };
    // Câu trả lời đúng dạng máy chủ thật; `over` ghi đè từng trường.
    api.answer = (body, over = {}) => Object.assign({
        available: true, model: 'test-model', indicator: body.indicator, type: body.type, level: body.verdict.level,
        summary: `Nhận định cho ${body.indicator}.`, action: DEFAULT_ACTION[body.verdict.level], action_label: LABELS[DEFAULT_ACTION[body.verdict.level]],
        action_adjusted: false, rationale: ['Cơ sở thứ nhất.', 'Cơ sở thứ hai.'], caveats: ['Lưu ý thứ nhất.'],
    }, over);
    api.pause = (kinds = ['triage']) => {
        let release;
        api.hold = new Promise((resolve) => { release = resolve; });
        api.holdKinds = kinds;
        api.release = () => { api.hold = null; release(); };
    };
    api.handle = async (route) => {
        const req = route.request();
        const url = new URL(req.url());
        const kind = url.pathname.endsWith('/summary') ? 'summary' : 'triage';
        const body = req.postData() ? JSON.parse(req.postData()) : null;
        api.requests.push({ kind, method: req.method(), path: url.pathname, body, type: req.headers()['content-type'] || '' });
        if (api.hold && api.holdKinds.includes(kind)) await api.hold;
        const reply = (status, data) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(data) });
        if (kind === 'summary') {
            if (api.summaryFails) return route.abort();
            return reply(200, { summaries: Object.fromEntries(body.values.map((v) => [v, summaryOf(v)])) });
        }
        const plan = typeof api.plan === 'function' ? api.plan(body, api.requests.filter((r) => r.kind === 'triage').length) : api.plan;
        if (plan && plan.abort) return route.abort();
        if (plan && plan.raw) return route.fulfill({ status: plan.status, contentType: 'text/html', body: '<h1>Bad gateway</h1>' });
        if (plan && plan.status) return reply(plan.status, plan.data !== undefined ? plan.data : { detail: plan.detail });
        return reply(200, api.answer(body, (plan && plan.over) || {}));
    };
    api.triages = () => api.requests.filter((r) => r.kind === 'triage');
    return api;
}

// ── Phần chạy trong trang ─────────────────────────────────────────────────────

const PAGE_HELPERS = () => {
    window.__w = {};
    window.__origAuth = window.authHasRole;
    const cls = (node) => String(node.className).split(' ')[0];
    const vt = (m, s = 0, h = 60, u = 10) => ({ data: { attributes: { last_analysis_stats: { malicious: m, suspicious: s, harmless: h, undetected: u, timeout: 0 } } } });
    const feodo = { source: 'Feodo Tracker', ip: '203.0.113.9', found: true, malware: 'Emotet', status: 'online', port: 8080, as_name: 'EXAMPLE' };
    const abuse = (score, reports = 10) => ({ data: {}, normalized: { source: 'AbuseIPDB', score, total_reports: reports, whitelist: false } });
    window.__samples = { malicious: { virustotal: vt(40), feodotracker: feodo }, weak: { virustotal: vt(1) }, abuse: { abuseipdb: abuse(80) }, errored: { virustotal: { error: 'HTTP 429' } } };
    const wire = (wrapper, index, results) => {
        window.MetisVerdict.record(wrapper, results);
        const verdict = window.MetisVerdict.update(wrapper, index);
        if (window.MetisTriage) window.MetisTriage.sync(wrapper, index, verdict);
        return verdict ? verdict.level : null;
    };
    window.__t = {
        reset() {
            document.getElementById('results').replaceChildren();
            window.__w = {};
            window.__xss = undefined;
            window.__role = 'analyst';
            window.authHasRole = window.__origAuth;
            window.__orig = window.__orig || { sighting: window.MetisSighting, triage: window.MetisTriage };
            window.MetisSighting = window.__orig.sighting;
            window.MetisTriage = window.__orig.triage;
        },
        // Khối kết quả giả: tiêu đề, (thanh tab), nội dung. Banner và các thanh do verdict.js/sighting.js/ioc-triage.js dựng.
        mk(index, options = {}) {
            const wrapper = document.createElement('div');
            wrapper.className = 'result-entry';
            if (options.header !== false) {
                const header = document.createElement('div');
                header.className = 'result-entry-header';
                header.textContent = 'tiêu đề';
                wrapper.append(header);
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
        // Làm đúng những gì app.js làm cho một kết quả: ghi nhận kết quả nguồn, gắn IOC cho các thanh, rồi cập nhật banner và đồng bộ đánh giá.
        feed(index, value, type, results, options) {
            const wrapper = window.__w[index] || window.__t.mk(index, options);
            window.MetisVerdict.record(wrapper, Object.assign({ indicator: value, type }, results));
            if (window.MetisSighting) window.MetisSighting.attach(wrapper, index, value, type);
            if (window.MetisTriage) window.MetisTriage.attach(wrapper, index, value, type);
            return wire(wrapper, index, {});
        },
        // Chỉ ghi nhận kết quả nguồn (như app.js làm trước khi gắn các thanh): chưa gắn IOC cho thanh phân tích, chưa đồng bộ, chưa dựng banner.
        rec(index, value, type, results, options) {
            const wrapper = window.__w[index] || window.__t.mk(index, options);
            window.MetisVerdict.record(wrapper, Object.assign({ indicator: value, type }, results));
            return wrapper;
        },
        more(index, results) { return wire(window.__w[index], index, results); },
        resync(index) { return wire(window.__w[index], index, {}); },
        attachOnly(index, value, type) { window.MetisTriage.attach(window.__w[index], index, value, type); },
        order(index) { return Array.from(window.__w[index].children).map(cls); },
        snap(index) {
            const wrapper = window.__w[index];
            const bar = wrapper.querySelector(':scope > .triage-bar');
            const order = Array.from(wrapper.children).map(cls);
            if (!bar) return { bar: false, order };
            const q = (selector) => bar.querySelector(selector);
            const shown = (node) => node.offsetParent !== null;
            const run = q('.triage-btn');
            const titles = bar.querySelectorAll('.triage-subtitle'); // "Cơ sở", rồi "Lưu ý"
            return {
                bar: true,
                order,
                state: bar.dataset.state,
                stale: bar.dataset.stale,
                busy: bar.getAttribute('aria-busy'),
                label: bar.getAttribute('aria-label'),
                run: { text: run.textContent, ariaDisabled: run.getAttribute('aria-disabled'), focused: document.activeElement === run, title: run.title, type: run.getAttribute('type') },
                hint: { text: q('.triage-text').textContent, shown: shown(q('.triage-text')) },
                status: { text: q('.triage-status').textContent, tone: q('.triage-status').dataset.tone || '', shown: shown(q('.triage-status')) },
                statusRole: q('.triage-status').getAttribute('role'),
                result: {
                    shown: shown(q('.triage-result')),
                    action: { text: q('.triage-action').textContent, data: q('.triage-action').dataset.action || '', shown: shown(q('.triage-action')) },
                    adjusted: shown(q('.triage-adjusted')),
                    staleTag: shown(q('.triage-stale')),
                    model: { text: q('.triage-model').textContent, shown: shown(q('.triage-model')) },
                    summary: { text: q('.triage-summary').textContent, shown: shown(q('.triage-summary')) },
                    rationale: Array.from(q('.triage-rationale').children).map((li) => li.textContent),
                    rationaleShown: shown(q('.triage-rationale')),
                    rationaleTitleShown: shown(titles[0]),
                    caveats: Array.from(q('.triage-caveats').children).map((li) => li.textContent),
                    caveatsShown: shown(q('.triage-caveats')),
                    caveatsTitleShown: shown(titles[1]),
                    note: q('.triage-note').textContent,
                },
            };
        },
    };
};

test('ioc-triage.js trên Chromium thật', { timeout: 240000 }, async (t) => {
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
            if (url.pathname === '/api/ioc/triage' || url.pathname === '/api/ioc/sightings/summary') return api.handle(route);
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
        const feed = (index, value, type, results, options) => page.evaluate(([i, v, ty, r, o]) => window.__t.feed(i, v, ty, window.__samples[r] || r, o), [index, value, type || 'ip', results || 'malicious', options]);
        const more = (index, results) => page.evaluate(([i, r]) => window.__t.more(i, window.__samples[r] || r), [index, results]);
        const snap = (index) => page.evaluate((i) => window.__t.snap(i), index);
        const order = (index) => page.evaluate((i) => window.__t.order(i), index);
        const run = (index) => page.click(`#triage-bar-${index} .triage-btn`);
        const until = (fn, arg) => page.waitForFunction(fn, arg, { timeout: 5000 });
        const doneWith = (index, text) => until(([i, expected]) => document.querySelector(`#triage-bar-${i} .triage-status`)?.textContent === expected, [index, text]);
        const finished = (index) => doneWith(index, 'Đã phân tích xong.');
        const IOC = '203.0.113.9';

        await t.test('hiện cho phân tích viên khi đã có nguồn trả lời; chưa có nguồn nào, quyền xem, loại không hỗ trợ thì không hiện', async () => {
            await fresh();
            assert.strictEqual(await feed(0, IOC, 'ip', 'malicious'), 'malicious');
            let s = await snap(0);
            assert.strictEqual(s.bar, true);
            assert.strictEqual(s.label, 'Phân tích AI');
            assert.strictEqual(s.state, 'idle');
            assert.strictEqual(s.run.text, 'Phân tích AI');
            assert.strictEqual(s.run.ariaDisabled, 'false');
            assert.strictEqual(s.hint.shown, true);
            assert.strictEqual(s.result.shown, false);
            assert.strictEqual(s.status.shown, false);
            assert.ok(/không gửi khóa API/.test(s.run.title) && /không gửi khóa API/.test(s.hint.text), 'nói rõ trước khi bấm điều gì sẽ được gửi đi');
            assert.strictEqual(s.run.type, 'button', 'nút không phải nút gửi biểu mẫu');
            assert.strictEqual(s.statusRole, 'status', 'thông báo trạng thái được trình đọc màn hình đọc lên');

            await feed(1, IOC, 'ip', 'errored'); // chỉ có nguồn lỗi: chưa có gì để phân tích
            assert.strictEqual((await snap(1)).bar, false);

            await page.evaluate(() => { window.__role = 'viewer'; });
            await feed(2, IOC, 'ip', 'malicious');
            assert.strictEqual((await snap(2)).bar, false, 'người chỉ có quyền xem không thấy nút');

            await page.evaluate(() => { window.__role = 'admin'; });
            await feed(3, IOC, 'ip', 'weak');
            assert.strictEqual((await snap(3)).bar, true, 'quản trị viên cũng dùng được');
            await feed(4, 'keyword', 'keyword', 'malicious');
            assert.strictEqual((await snap(4)).bar, false, 'từ khóa không phải IOC hỗ trợ');
            assert.strictEqual(api.triages().length, 0, 'không có yêu cầu nào trước khi người dùng bấm nút');
        });

        await t.test('quyền đổi giữa chừng: lần đồng bộ kế tiếp ẩn thanh, và hiện lại khi có quyền', async () => {
            await fresh();
            await feed(0, IOC);
            assert.strictEqual((await snap(0)).bar, true);
            await page.evaluate(() => { window.__role = 'viewer'; window.__t.resync(0); });
            assert.strictEqual((await snap(0)).bar, false, 'quyền xem thì thanh biến mất ở lần đồng bộ kế tiếp');
            await page.evaluate(() => { window.__role = 'analyst'; window.__t.resync(0); });
            assert.strictEqual((await snap(0)).bar, true);
        });

        await t.test('vị trí: dưới banner, dưới thanh sighting khi có, trước thanh tab; sighting đến sau vẫn đứng trên thanh này', async () => {
            await fresh();
            await feed(0, IOC, 'ip', 'malicious', { tabs: true });
            await until(() => !!document.querySelector('#results > .result-entry > .sighting-bar'));
            assert.deepStrictEqual((await snap(0)).order, ['result-entry-header', 'verdict-banner', 'sighting-bar', 'triage-bar', 'result-source-tabs', 'result-body']);

            await fresh((a) => a.seed(IOC));
            await feed(0, IOC, 'ip', 'malicious', { tabs: true });
            await until(() => !!document.querySelector('#results > .result-entry > .sighting-bar'));
            assert.deepStrictEqual((await snap(0)).order, ['result-entry-header', 'verdict-banner', 'sighting-bar', 'triage-bar', 'result-source-tabs', 'result-body']);

            await fresh((a) => { a.seed(IOC); a.pause(['summary']); }); // sighting trả lời chậm: thanh phân tích đã hiện trước
            await feed(0, IOC, 'ip', 'malicious', { tabs: true });
            assert.deepStrictEqual((await snap(0)).order, ['result-entry-header', 'verdict-banner', 'triage-bar', 'result-source-tabs', 'result-body']);
            api.release();
            await until(() => !!document.querySelector('#results > .result-entry > .sighting-bar'));
            assert.deepStrictEqual((await snap(0)).order, ['result-entry-header', 'verdict-banner', 'sighting-bar', 'triage-bar', 'result-source-tabs', 'result-body']);

            await fresh();
            await feed(1, IOC, 'ip', 'malicious', { header: false });
            await until(() => document.querySelectorAll('#results > .result-entry > .sighting-bar').length === 1);
            assert.deepStrictEqual((await snap(1)).order, ['verdict-banner', 'sighting-bar', 'triage-bar', 'result-body']);
        });

        await t.test('chỉ xét các phần tử con trực tiếp của khối kết quả: banner hay thanh lồng trong nội dung không được lấy làm mốc', async () => {
            await fresh();
            await page.evaluate(() => {
                const decoy = (name) => {
                    const node = document.createElement('div');
                    node.className = name;
                    node.textContent = 'lồng bên trong';
                    return node;
                };
                window.__t.mk(0).querySelector('.result-body').append(decoy('sighting-bar'), decoy('verdict-banner'));
            });
            await feed(0, IOC);
            await until(() => !!document.querySelector('#results > .result-entry > .sighting-bar'));
            assert.deepStrictEqual((await snap(0)).order, ['result-entry-header', 'verdict-banner', 'sighting-bar', 'triage-bar', 'result-body']);
        });

        await t.test('khối chưa có tiêu đề, banner hay thanh sighting nào: thanh đứng đầu, trước thanh tab', async () => {
            await fresh();
            await page.evaluate(([value]) => {
                window.__t.rec(0, value, 'ip', window.__samples.malicious, { header: false, tabs: true });
                window.__t.attachOnly(0, value, 'ip');
            }, [IOC]);
            assert.deepStrictEqual((await snap(0)).order, ['triage-bar', 'result-source-tabs', 'result-body']);
        });

        await t.test('mốc đặt thanh khớp đúng tên lớp: phần tử con có tên lớp chỉ chứa tên khác không bị nhầm là thanh sighting hay banner', async () => {
            await fresh();
            await page.evaluate(([value]) => {
                const wrapper = window.__t.mk(0);
                const decoy = document.createElement('div');
                decoy.className = 'legacy-sighting-bar';
                decoy.textContent = 'không phải thanh sighting';
                wrapper.querySelector('.result-entry-header').after(decoy);
                window.__t.feed(0, value, 'ip', window.__samples.malicious);
            }, [IOC]);
            assert.deepStrictEqual((await snap(0)).order, ['result-entry-header', 'verdict-banner', 'triage-bar', 'legacy-sighting-bar', 'result-body']);

            await fresh();
            await page.evaluate(([value]) => {
                const wrapper = window.__t.mk(0);
                const decoy = document.createElement('div');
                decoy.className = 'verdict-banner-old';
                decoy.textContent = 'không phải banner';
                wrapper.prepend(decoy);
                window.__t.feed(0, value, 'ip', window.__samples.malicious);
            }, [IOC]);
            assert.deepStrictEqual((await snap(0)).order, ['verdict-banner-old', 'result-entry-header', 'verdict-banner', 'triage-bar', 'result-body']);
        });

        await t.test('không rõ quyền thì không hiện nút (chưa có hàm kiểm tra quyền, hàm ném lỗi, không phải hàm); quyền vừa mất mà chưa đồng bộ thì bấm cũng không gửi gì', async () => {
            await fresh();
            await page.evaluate(() => { window.authHasRole = undefined; });
            await feed(0, IOC);
            assert.strictEqual((await snap(0)).bar, false, 'auth.js chưa nạp');
            await page.evaluate(() => { window.authHasRole = () => { throw new Error('boom'); }; });
            await feed(1, IOC);
            assert.strictEqual((await snap(1)).bar, false, 'hàm kiểm tra quyền ném lỗi');
            await page.evaluate(() => { window.authHasRole = 'analyst'; });
            await feed(2, IOC);
            assert.strictEqual((await snap(2)).bar, false, 'authHasRole không phải hàm');

            await fresh();
            await feed(0, IOC);
            assert.strictEqual((await snap(0)).bar, true);
            await page.evaluate(() => { window.__role = 'viewer'; }); // quyền mất đi nhưng chưa có lần đồng bộ nào
            await page.evaluate(() => document.querySelector('#triage-bar-0 .triage-btn').click());
            await new Promise((resolve) => setTimeout(resolve, 250));
            assert.strictEqual(api.triages().length, 0, 'không gửi gì khi không còn quyền');
            assert.strictEqual((await snap(0)).state, 'idle');
        });

        await t.test('loại ip/domain/url/hash đều được hỗ trợ (không phân biệt hoa thường) và IOC được cắt khoảng trắng; từ khóa, CVE, loại lạ hay giá trị trống thì không có thanh', async () => {
            await fresh();
            const supported = [['203.0.113.9', 'ip', 'ip'], ['evil.example', 'DOMAIN', 'domain'], ['http://evil.example/a', 'Url', 'url'], ['d41d8cd98f00b204e9800998ecf8427e', 'hash', 'hash']];
            for (const [index, [value, type, sent]] of supported.entries()) {
                await page.evaluate(([i, v, ty]) => {
                    window.__t.rec(i, v, 'ip', window.__samples.malicious); // đánh giá luôn tính như IP: chỉ loại truyền cho thanh phân tích thay đổi
                    window.__t.attachOnly(i, `  ${v}  `, ty); // không có lần đồng bộ nào: attach tự lấy đánh giá đang có
                }, [index, value, type]);
                assert.strictEqual((await snap(index)).bar, true, `loại ${type} phải được hỗ trợ`);
                await run(index);
                await finished(index);
                const body = api.triages()[index].body;
                assert.deepStrictEqual([body.indicator, body.type], [value, sent], type);
            }
            const refused = [['lockbit', 'keyword'], ['CVE-2024-3094', 'cve'], ['a@b.example', 'email'], ['203.0.113.9', ''], ['   ', 'ip'], ['', 'ip']];
            for (const [offset, [value, type]] of refused.entries()) {
                const index = 10 + offset;
                await page.evaluate(([i, v, ty]) => {
                    window.__t.rec(i, '203.0.113.9', 'ip', window.__samples.malicious); // đã có đánh giá đủ điều kiện: chỉ loại hoặc giá trị là lý do bị từ chối
                    window.__t.attachOnly(i, v, ty);
                }, [index, value, type]);
                assert.strictEqual((await snap(index)).bar, false, `${JSON.stringify(type)} / ${JSON.stringify(value)} không được có thanh`);
            }
        });

        await t.test('bấm nút: bận, một yêu cầu đúng dạng, rồi kết quả hiện đủ và nút thành "Phân tích lại"', async () => {
            await fresh((a) => a.pause());
            await feed(0, IOC, 'ip', 'malicious');
            await run(0);
            await until(() => document.querySelector('#triage-bar-0 .triage-btn')?.textContent === 'Đang phân tích…');
            let s = await snap(0);
            assert.deepStrictEqual([s.state, s.busy, s.run.ariaDisabled, s.run.focused], ['busy', 'true', 'true', true], 'nút vẫn giữ tiêu điểm khi bận');
            // Playwright coi aria-disabled là không bấm được nên bấm thẳng bằng click(): người dùng thật vẫn bấm được nút đang bận.
            await page.evaluate(() => document.querySelector('#triage-bar-0 .triage-btn').click());
            await page.keyboard.press('Enter');
            for (let n = 0; n < 40 && !api.triages().length; n += 1) await new Promise((resolve) => setTimeout(resolve, 50));
            assert.strictEqual(api.triages().length, 1);
            const request = api.triages()[0];
            assert.deepStrictEqual([request.method, request.path, request.type], ['POST', '/api/ioc/triage', 'application/json']);
            assert.deepStrictEqual(Object.keys(request.body).sort(), ['indicator', 'type', 'verdict']);
            assert.deepStrictEqual([request.body.indicator, request.body.type, request.body.verdict.level], [IOC, 'ip', 'malicious']);
            assert.ok(request.body.verdict.observed >= 2 && request.body.verdict.signals.some((x) => x.id === 'feodotracker' && x.hard === true));
            assert.strictEqual('stixVerdict' in request.body.verdict, false);
            api.release();
            await finished(0);
            s = await snap(0);
            assert.deepStrictEqual([s.state, s.stale, s.busy, s.run.text, s.run.ariaDisabled, s.run.focused], ['done', 'false', 'false', 'Phân tích lại', 'false', true]);
            assert.deepStrictEqual([s.hint.shown, s.result.shown], [false, true]);
            assert.deepStrictEqual(s.status, { text: 'Đã phân tích xong.', tone: 'ok', shown: true });
            assert.deepStrictEqual(s.result.action, { text: 'Chặn', data: 'block', shown: true });
            assert.deepStrictEqual([s.result.adjusted, s.result.staleTag], [false, false]);
            assert.deepStrictEqual(s.result.model, { text: 'test-model', shown: true });
            assert.deepStrictEqual(s.result.summary, { text: `Nhận định cho ${IOC}.`, shown: true });
            assert.deepStrictEqual(s.result.rationale, ['Cơ sở thứ nhất.', 'Cơ sở thứ hai.']);
            assert.deepStrictEqual(s.result.caveats, ['Lưu ý thứ nhất.']);
            assert.ok(/không thay đổi điểm hay đánh giá/.test(s.result.note));
            assert.strictEqual(api.triages().length, 1, 'bấm khi đang bận không gửi thêm');
        });

        await t.test('bàn phím: Enter và Space đều chạy được, tiêu điểm ở lại nút', async () => {
            await fresh();
            await feed(0, IOC);
            await page.focus('#triage-bar-0 .triage-btn');
            await page.keyboard.press('Enter');
            await finished(0);
            assert.strictEqual(api.triages().length, 1);
            await page.keyboard.press('Space');
            await until(() => document.querySelector('#triage-bar-0 .triage-status')?.textContent === 'Đã phân tích xong.');
            assert.strictEqual(api.triages().length, 2);
            assert.strictEqual((await snap(0)).run.focused, true);
        });

        await t.test('"đã thấy trong mạng": gửi số lần và hai mốc thời gian, không gửi tên người hay ghi chú; chưa có ghi nhận thì không có trường', async () => {
            await fresh((a) => { a.seed(IOC, { ageMs: 2 * 24 * 3600 * 1000 }); a.seed(IOC); });
            await feed(0, IOC);
            await run(0);
            await finished(0);
            const body = api.triages()[0].body;
            assert.strictEqual(body.sightings.count, 2);
            assert.deepStrictEqual(Object.keys(body.sightings).sort(), ['count', 'first_seen', 'last_seen']);
            assert.ok(Date.parse(body.sightings.first_seen) < Date.parse(body.sightings.last_seen));
            assert.strictEqual(JSON.stringify(body).includes('bob'), false);
            assert.strictEqual(JSON.stringify(body).includes('FIN-LAPTOP-12'), false);

            await fresh();
            await feed(0, IOC);
            await run(0);
            await finished(0);
            assert.strictEqual('sightings' in api.triages()[0].body, false);

            await fresh((a) => { a.seed(IOC); a.summaryFails = true; });
            await feed(0, IOC);
            await run(0);
            await finished(0);
            assert.strictEqual('sightings' in api.triages()[0].body, false, 'tra cứu sighting lỗi không chặn phân tích');

            await fresh((a) => a.seed(IOC));
            await feed(0, IOC);
            await page.evaluate(() => { delete window.MetisSighting; });
            await run(0);
            await finished(0);
            assert.strictEqual('sightings' in api.triages()[0].body, false, 'không có mô-đun sighting thì vẫn phân tích được');
        });

        await t.test('hành động đã bị máy chủ điều chỉnh, hành động lạ và câu trả lời tối thiểu', async () => {
            await fresh((a) => { a.plan = { over: { action: 'block', action_adjusted: true, caveats: ['Hành động mô hình đề xuất (Bỏ qua) không hợp với mức Độc hại, đã đổi sang Chặn.'] } }; });
            await feed(0, IOC);
            await run(0);
            await finished(0);
            let s = await snap(0);
            assert.strictEqual(s.result.adjusted, true);
            assert.deepStrictEqual(s.result.caveats, ['Hành động mô hình đề xuất (Bỏ qua) không hợp với mức Độc hại, đã đổi sang Chặn.']);

            await fresh((a) => { a.plan = { over: { action: 'quarantine', action_label: 'Cách ly' } }; });
            await feed(0, IOC);
            await run(0);
            await finished(0);
            s = await snap(0);
            assert.deepStrictEqual(s.result.action, { text: 'Cách ly', data: 'unknown', shown: true }, 'hành động lạ vẫn hiện bằng nhãn chữ của máy chủ');

            await fresh((a) => { a.plan = { over: { action: undefined, action_label: undefined, model: '', rationale: [], caveats: [], summary: 'Chỉ có tóm tắt.' } }; });
            await feed(0, IOC);
            await run(0);
            await finished(0);
            s = await snap(0);
            assert.strictEqual(s.result.action.shown, false, 'không có hành động thì không vẽ chip rỗng');
            assert.strictEqual(s.result.model.shown, false);
            assert.deepStrictEqual([s.result.rationaleShown, s.result.rationaleTitleShown, s.result.caveatsShown, s.result.caveatsTitleShown], [false, false, false, false], 'không có dòng nào thì không vẽ tiêu đề trống');
            assert.strictEqual(s.result.summary.text, 'Chỉ có tóm tắt.');

            await fresh((a) => { a.plan = { over: { summary: '', rationale: ['Chỉ có cơ sở.'], caveats: [] } }; });
            await feed(0, IOC);
            await run(0);
            await finished(0);
            s = await snap(0);
            assert.strictEqual(s.result.summary.shown, false, 'không có tóm tắt thì không vẽ đoạn trống');
            assert.deepStrictEqual([s.result.rationaleShown, s.result.rationaleTitleShown, s.result.caveatsShown, s.result.caveatsTitleShown], [true, true, false, false]);

            await fresh((a) => { a.plan = { over: { rationale: [], caveats: ['Chỉ có lưu ý.'] } }; });
            await feed(0, IOC);
            await run(0);
            await finished(0);
            s = await snap(0);
            assert.deepStrictEqual([s.result.rationaleShown, s.result.rationaleTitleShown, s.result.caveatsShown, s.result.caveatsTitleShown], [false, false, true, true]);
        });

        await t.test('mỗi loại lỗi có một thông báo rõ và nút dùng lại được; kết quả đã có không bị mất', async () => {
            const cases = [
                [{ status: 409, detail: 'Metis AI: thiếu endpoint, model hoặc API key.' }, 'Chưa cấu hình Metis AI: nhập endpoint, model và API key trong mục Metis AI rồi thử lại.'],
                [{ status: 401, detail: 'Chưa đăng nhập.' }, 'Phiên đăng nhập đã hết hạn. Hãy đăng nhập lại.'],
                [{ status: 403, detail: 'Không đủ quyền hạn.' }, 'Chỉ phân tích viên hoặc quản trị viên mới dùng được phân tích AI.'],
                [{ status: 502, detail: 'AI provider returned a malformed triage answer.' }, 'AI không trả được kết quả dùng được (AI provider returned a malformed triage answer.).'],
                [{ status: 504, detail: 'quá thời gian' }, 'AI trả lời quá lâu. Hãy thử lại sau.'],
                [{ status: 400, detail: 'Loại IOC phải là ip, domain, url hoặc hash.' }, 'Loại IOC phải là ip, domain, url hoặc hash.'],
                [{ status: 422, data: { detail: [{ loc: ['body'], msg: 'Field required' }] } }, 'Yêu cầu phân tích không hợp lệ.'],
                [{ status: 502, raw: true }, 'AI không trả được kết quả dùng được. Hãy thử lại.'],
                [{ status: 500, detail: 'Không phân tích được IOC bằng AI.' }, 'Không phân tích được (lỗi 500): Không phân tích được IOC bằng AI.'],
                [{ abort: true }, 'Không kết nối được máy chủ.'],
                [{ status: 200, data: { ok: true } }, 'AI trả lời không đúng định dạng. Hãy thử lại.'],
                [{ status: 200, data: { summary: '  ', rationale: [] } }, 'AI trả lời không đúng định dạng. Hãy thử lại.'],
            ];
            for (const [plan, message] of cases) {
                await fresh((a) => { a.plan = plan; });
                await feed(0, IOC);
                await run(0);
                await doneWith(0, message);
                const s = await snap(0);
                assert.deepStrictEqual([s.status.tone, s.status.shown, s.state, s.run.text, s.run.ariaDisabled, s.result.shown], ['error', true, 'idle', 'Phân tích AI', 'false', false], message);
            }

            await fresh();
            await feed(0, IOC);
            await run(0);
            await finished(0);
            api.plan = { status: 504, detail: 'x' };
            await run(0);
            await doneWith(0, 'AI trả lời quá lâu. Hãy thử lại sau.');
            let s = await snap(0);
            assert.deepStrictEqual([s.result.shown, s.result.action.text, s.state, s.status.tone], [true, 'Chặn', 'done', 'error'], 'lần chạy lại lỗi không xóa kết quả trước');
            api.plan = null;
            await run(0);
            await finished(0);
            s = await snap(0);
            assert.deepStrictEqual([s.status.tone, s.status.text], ['ok', 'Đã phân tích xong.']);
        });

        await t.test('đánh giá đổi sau khi phân tích: kết quả vẫn đọc được nhưng bị đánh dấu cũ; phân tích lại dùng đánh giá mới', async () => {
            await fresh();
            await feed(0, IOC, 'ip', 'weak');
            await run(0);
            await finished(0);
            let s = await snap(0);
            assert.deepStrictEqual([s.stale, s.result.staleTag, s.result.action.data], ['false', false, 'monitor']);
            await page.evaluate(() => { for (let n = 0; n < 5; n += 1) window.__t.resync(0); });
            assert.strictEqual((await snap(0)).stale, 'false', 'đồng bộ lặp lại với cùng đánh giá không làm kết quả thành cũ');

            await more(0, 'abuse'); // một nguồn nữa trả lời: banner đổi
            s = await snap(0);
            assert.deepStrictEqual([s.stale, s.result.staleTag, s.result.shown, s.result.summary.shown], ['true', true, true, true]);
            assert.ok(/nên phân tích lại/.test(await page.textContent('#triage-bar-0 .triage-stale')));

            await run(0);
            await finished(0);
            s = await snap(0);
            assert.deepStrictEqual([s.stale, s.result.staleTag], ['false', false]);
            const sent = api.triages()[1].body.verdict;
            assert.ok(sent.signals.some((x) => x.id === 'abuseipdb'), 'lần sau gửi đánh giá mới, có nguồn vừa thêm');
        });

        await t.test('đánh giá đổi trong lúc chờ AI: câu trả lời đến sau vẫn được đánh dấu cũ ngay từ đầu', async () => {
            await fresh((a) => a.pause());
            await feed(0, IOC, 'ip', 'weak');
            await run(0);
            for (let n = 0; n < 40 && !api.triages().length; n += 1) await new Promise((resolve) => setTimeout(resolve, 50));
            await more(0, 'abuse');
            api.release();
            await finished(0);
            const s = await snap(0);
            assert.deepStrictEqual([s.stale, s.result.staleTag, s.result.shown], ['true', true, true]);
            assert.strictEqual(api.triages()[0].body.verdict.signals.some((x) => x.id === 'abuseipdb'), false, 'yêu cầu mang đúng đánh giá lúc bấm');
        });

        await t.test('banner dựng lại không làm mất hay xê dịch thanh; đồng bộ liên tục không dựng lại nội dung kết quả', async () => {
            await fresh();
            await feed(0, IOC, 'ip', 'weak', { tabs: true });
            await run(0);
            await finished(0);
            await page.evaluate(() => {
                const bar = window.__w[0].querySelector(':scope > .triage-bar');
                window.__keep = { bar, item: bar.querySelector('.triage-rationale li'), button: bar.querySelector('.triage-btn'), text: bar.querySelector('.triage-summary') };
                for (let n = 0; n < 200; n += 1) window.__t.resync(0);
            });
            assert.deepStrictEqual(await page.evaluate(() => {
                const k = window.__keep;
                const bar = window.__w[0].querySelector(':scope > .triage-bar');
                return [bar === k.bar, bar.querySelector('.triage-rationale li') === k.item, bar.querySelector('.triage-btn') === k.button, bar.querySelector('.triage-summary') === k.text];
            }), [true, true, true, true]);
            await more(0, 'malicious'); // banner được dựng lại bằng replaceChildren
            assert.deepStrictEqual((await snap(0)).order, ['result-entry-header', 'verdict-banner', 'sighting-bar', 'triage-bar', 'result-source-tabs', 'result-body']);
            assert.strictEqual(await page.evaluate(() => window.__w[0].querySelector(':scope > .triage-bar') === window.__keep.bar), true);
        });

        await t.test('khối được dùng lại cho IOC khác: kết quả cũ biến mất và câu trả lời đang chờ cho IOC cũ bị bỏ', async () => {
            await fresh();
            await feed(0, IOC, 'ip', 'malicious');
            await run(0);
            await finished(0);
            await page.evaluate(() => window.__t.attachOnly(0, '203.0.113.20', 'ip'));
            let s = await snap(0);
            assert.deepStrictEqual([s.state, s.result.shown, s.hint.shown, s.run.text, s.status.shown], ['idle', false, true, 'Phân tích AI', false]);

            await fresh((a) => a.pause());
            await feed(0, IOC, 'ip', 'malicious');
            await run(0);
            for (let n = 0; n < 40 && !api.triages().length; n += 1) await new Promise((resolve) => setTimeout(resolve, 50));
            await page.evaluate(() => window.__t.attachOnly(0, '203.0.113.20', 'ip'));
            s = await snap(0);
            assert.deepStrictEqual([s.state, s.busy, s.run.ariaDisabled], ['idle', 'false', 'false'], 'IOC mới không bị kẹt ở trạng thái bận của IOC cũ');
            api.release();
            await new Promise((resolve) => setTimeout(resolve, 150));
            s = await snap(0);
            assert.deepStrictEqual([s.state, s.result.shown, s.status.shown], ['idle', false, false], 'câu trả lời muộn cho IOC cũ không được hiện ở IOC mới');
            await run(0);
            await finished(0);
            assert.strictEqual(api.triages().length, 2);
            assert.strictEqual(api.triages()[1].body.indicator, '203.0.113.20');
            assert.strictEqual((await snap(0)).result.summary.text, 'Nhận định cho 203.0.113.20.');
        });

        await t.test('gắn lại cùng IOC (renderResults chạy một lần cho mỗi nguồn) không làm mất kết quả hay hủy yêu cầu đang chờ', async () => {
            await fresh((a) => a.pause());
            await feed(0, IOC);
            await run(0);
            await until(() => document.querySelector('#triage-bar-0 .triage-btn')?.textContent === 'Đang phân tích…');
            await page.evaluate(() => {
                window.__t.attachOnly(0, '203.0.113.9', 'ip');
                window.__t.attachOnly(0, '  203.0.113.9  ', 'IP'); // vẫn là cùng IOC sau khi chuẩn hóa
            });
            let s = await snap(0);
            assert.deepStrictEqual([s.state, s.busy], ['busy', 'true'], 'yêu cầu đang chờ không bị hủy');
            api.release();
            await finished(0);
            await page.evaluate(() => window.__t.attachOnly(0, '203.0.113.9', 'ip'));
            s = await snap(0);
            assert.deepStrictEqual([s.state, s.result.shown, s.result.action.text], ['done', true, 'Chặn'], 'kết quả đã có không bị xóa');
        });

        await t.test('khối dùng lại cho IOC khác loại: yêu cầu kế tiếp mang đúng IOC và loại mới', async () => {
            await fresh();
            await feed(0, IOC, 'ip', 'malicious');
            await run(0);
            await finished(0);
            await page.evaluate(() => window.__t.attachOnly(0, 'evil.example', 'domain'));
            await run(0);
            await finished(0);
            const [first, second] = api.triages().map((r) => r.body);
            assert.deepStrictEqual([first.indicator, first.type], [IOC, 'ip']);
            assert.deepStrictEqual([second.indicator, second.type], ['evil.example', 'domain']);
        });

        await t.test('đổi IOC trong lúc chờ tra cứu "đã thấy trong mạng": không gửi yêu cầu nào cho IOC mới bằng đánh giá của IOC cũ', async () => {
            await fresh((a) => { a.seed(IOC); a.pause(['summary']); });
            await feed(0, IOC);
            await run(0);
            await until(() => document.querySelector('#triage-bar-0 .triage-btn')?.textContent === 'Đang phân tích…');
            await page.evaluate(() => window.__t.attachOnly(0, '203.0.113.20', 'ip'));
            api.release();
            await new Promise((resolve) => setTimeout(resolve, 300));
            assert.strictEqual(api.triages().length, 0, 'tra cứu đã quay về nhưng khối đã sang IOC khác');
            const s = await snap(0);
            assert.deepStrictEqual([s.state, s.busy, s.result.shown, s.status.shown], ['idle', 'false', false, false]);
            await run(0);
            await finished(0);
            assert.strictEqual(api.triages().length, 1);
            assert.strictEqual(api.triages()[0].body.indicator, '203.0.113.20');
        });

        await t.test('đánh giá đổi trong lúc chờ tra cứu "đã thấy trong mạng": yêu cầu vẫn mang đánh giá lúc bấm và kết quả bị đánh dấu cũ', async () => {
            await fresh((a) => a.pause(['summary']));
            await feed(0, IOC, 'ip', 'weak');
            await run(0);
            await until(() => document.querySelector('#triage-bar-0 .triage-btn')?.textContent === 'Đang phân tích…');
            await more(0, 'abuse');
            api.release();
            await finished(0);
            const s = await snap(0);
            assert.deepStrictEqual([s.stale, s.result.staleTag], ['true', true]);
            assert.strictEqual(api.triages()[0].body.verdict.signals.some((x) => x.id === 'abuseipdb'), false, 'gửi đúng đánh giá đã hiển thị lúc bấm');
        });

        await t.test('phân tích lại: kết quả của lần sau thay cho lần trước', async () => {
            await fresh((a) => { a.plan = (body, n) => ({ over: { summary: `Nhận định lần ${n}.`, rationale: [`Cơ sở của lần ${n}.`], caveats: [], model: `mô hình ${n}` } }); });
            await feed(0, IOC);
            await run(0);
            await finished(0);
            assert.strictEqual((await snap(0)).result.summary.text, 'Nhận định lần 1.');
            await run(0);
            await until(() => document.querySelector('#triage-bar-0 .triage-summary')?.textContent === 'Nhận định lần 2.');
            const s = await snap(0);
            assert.deepStrictEqual([s.result.rationale, s.result.model.text, s.result.caveatsShown], [['Cơ sở của lần 2.'], 'mô hình 2', false]);
        });

        await t.test('nội dung độc hại (từ nhà cung cấp lẫn từ mô hình) chỉ là chữ: không có phần tử, thuộc tính hay script nào được tạo', async () => {
            const evil = '<img src=x onerror="window.__xss=1"><script>window.__xss=2</script><a href="javascript:window.__xss=3">x</a>';
            await fresh((a) => {
                a.plan = { over: {
                    summary: evil, model: evil, action: 'block', rationale: [evil, `"><svg onload=window.__xss=4>`], caveats: [evil],
                } };
            });
            await feed(0, IOC, 'ip', { virustotal: { data: { attributes: { last_analysis_stats: { malicious: 50, suspicious: 0, harmless: 1, undetected: 1, timeout: 0 } } } }, feodotracker: { source: 'Feodo Tracker', ip: IOC, found: true, malware: evil, status: 'online', port: 1, as_name: evil } });
            await run(0);
            await finished(0);
            await new Promise((resolve) => setTimeout(resolve, 100));
            const s = await snap(0);
            assert.strictEqual(s.result.summary.text, evil);
            assert.strictEqual(s.result.model.text, evil.slice(0, 80), 'tên mô hình bị cắt ở 80 ký tự và vẫn là chữ');
            assert.deepStrictEqual(s.result.rationale[0], evil);
            const intruders = await page.evaluate(() => document.querySelectorAll('#triage-bar-0 img, #triage-bar-0 script, #triage-bar-0 svg, #triage-bar-0 a, #triage-bar-0 [onerror], #triage-bar-0 [onload]').length);
            assert.strictEqual(intruders, 0);
            assert.strictEqual(await page.evaluate(() => window.__xss), undefined);
            assert.ok(JSON.stringify(api.triages()[0].body).includes('onerror'), 'văn bản của nhà cung cấp được gửi đi như dữ liệu (máy chủ làm sạch và nói rõ cho mô hình đó là dữ liệu không đáng tin)');
        });

        await t.test('màn hình hẹp 390px: không tràn ngang, chữ dài không có khoảng trắng tự xuống dòng', async () => {
            const longWord = 'A'.repeat(300);
            await fresh((a) => { a.plan = { over: { summary: longWord, rationale: [longWord], caveats: [longWord], model: longWord } }; });
            await page.setViewportSize({ width: 390, height: 800 });
            await feed(0, IOC);
            let box = await page.evaluate(() => {
                const bar = document.querySelector('#triage-bar-0');
                const rect = bar.getBoundingClientRect();
                return { left: rect.left, right: rect.right, scrollWidth: bar.scrollWidth, clientWidth: bar.clientWidth, page: document.documentElement.scrollWidth, view: window.innerWidth };
            });
            assert.ok(box.left >= 0 && box.right <= box.view + 0.5, JSON.stringify(box));
            assert.ok(box.page <= box.view, `trang tràn ngang trước khi bấm: ${JSON.stringify(box)}`);
            await run(0);
            await finished(0);
            box = await page.evaluate(() => {
                const bar = document.querySelector('#triage-bar-0');
                const rect = bar.getBoundingClientRect();
                return { left: rect.left, right: rect.right, scrollWidth: bar.scrollWidth, clientWidth: bar.clientWidth, page: document.documentElement.scrollWidth, view: window.innerWidth };
            });
            assert.ok(box.right <= box.view + 0.5, JSON.stringify(box));
            assert.ok(box.scrollWidth <= box.clientWidth + 1, `nội dung tràn khỏi thanh: ${JSON.stringify(box)}`);
            assert.ok(box.page <= box.view, `trang tràn ngang sau khi có kết quả: ${JSON.stringify(box)}`);
            const button = await page.evaluate(() => { const r = document.querySelector('#triage-bar-0 .triage-btn').getBoundingClientRect(); return [r.width, r.height]; });
            assert.ok(button[0] > 40 && button[1] > 16, 'nút vẫn thấy được và bấm được');
        });

        await t.test('màu theo hành động luôn kèm chữ, và chip hành động khác nhau có màu khác nhau', async () => {
            const colors = {};
            for (const action of ['block', 'investigate', 'monitor', 'dismiss']) {
                await fresh((a) => { a.plan = { over: { action, action_label: LABELS[action] } }; });
                await feed(0, IOC);
                await run(0);
                await finished(0);
                const s = await snap(0);
                assert.strictEqual(s.result.action.text, LABELS[action]);
                colors[action] = await page.evaluate(() => getComputedStyle(document.querySelector('#triage-bar-0 .triage-action')).color);
            }
            assert.strictEqual(new Set(Object.values(colors)).size, 4, JSON.stringify(colors));
        });

        assert.deepStrictEqual(pageErrors, [], 'trang không được có lỗi JavaScript chưa bắt');
    } finally {
        await browser.close();
    }
});
