'use strict';
// Giao diện "Nhiều IOC" (bulk-ioc.js) chạy trên Chromium THẬT qua Playwright: hộp thoại <dialog>, xem trước, tiến độ, hủy, bảng kết quả,
// xuất CSV/STIX, màn hẹp và nội dung độc hại đều là chuyện của DOM/CSS thật. Bộ phân loại IOC, hàm chuẩn hóa và MetisBridge là MÃ THẬT
// trích từ app.js (_app_extract.js); backend được thay bằng bản giả mô phỏng đúng hợp đồng API (từng nguồn một yêu cầu, lỗi HTTP, nguồn bị
// bỏ qua, warninglist, sighting, xuất STIX). Phần backend thật có test pytest riêng.
// Không có Playwright hay Chromium thì bài này tự bỏ qua; muốn chạy thì đặt NODE_PATH tới thư mục node_modules có `playwright`.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { CLASSIFIER_SRC, NORMALIZERS_SRC, BRIDGE_SRC } = require('./_app_extract.js');

const FRONTEND = path.join(__dirname, '..', '..', 'frontend');
const SERVED = new Set(['export-utils.js', 'verdict.js', 'warninglist.js', 'sighting.js', 'bulk-ioc.js', 'styles.css']);

// Cầu nối thật của app.js, chỉ thay các biến của closure (danh sách nguồn, quyền, khóa, chuyển tab, tìm kiếm) bằng bản cấu hình được.
const PAGE = `<!doctype html><meta charset="utf-8"><title>bulk</title><link rel="stylesheet" href="/styles.css">
<script>
window.__tabs = {
    ip: [
        { id: 'virustotal', label: 'VirusTotal', key: 'vt' }, { id: 'feodotracker', label: 'Feodo Tracker', key: null },
        { id: 'abuseipdb', label: 'AbuseIPDB', key: 'abuseipdb' }, { id: 'greynoise', label: 'GreyNoise', key: null },
        { id: 'threatfox', label: 'ThreatFox', key: 'abusech' }, { id: 'criminalip', label: 'Criminal IP', key: 'criminalip' },
        { id: 'shodan', label: 'Shodan', key: 'shodan' },
    ],
    domain: [
        { id: 'virustotal', label: 'VirusTotal', key: 'vt' }, { id: 'threatfox', label: 'ThreatFox', key: 'abusech' },
        { id: 'criminalip', label: 'Criminal IP', key: 'criminalip' }, { id: 'shodan', label: 'Shodan', key: 'shodan' },
    ],
    url: [
        { id: 'urlhaus', label: 'URLhaus', key: 'abusech' }, { id: 'threatfox', label: 'ThreatFox', key: 'abusech' },
        { id: 'virustotal', label: 'VirusTotal', key: 'vt' }, { id: 'urlscan', label: 'urlscan.io', key: 'urlscan' },
    ],
    hash: [
        { id: 'malwarebazaar', label: 'MalwareBazaar', key: 'abusech' }, { id: 'threatfox', label: 'ThreatFox', key: 'abusech' },
        { id: 'virustotal', label: 'VirusTotal', key: 'vt' },
    ],
};
window.__access = () => true;
window.__keys = () => ({ vt_key: 'VTKEY', abusech_key: 'ABKEY', github_repos: ['a/b'], misp_verify_ssl: true });
window.__opened = [];
</script>
<script src="/export-utils.js"></script>
<script src="/verdict.js"></script>
<script src="/warninglist.js"></script>
<script src="/sighting.js"></script>
<script>
(function () {
${CLASSIFIER_SRC}
${NORMALIZERS_SRC}
const SOURCES_BY_TAB = new Proxy({}, { get: (_, type) => window.__tabs[type] });
const hasSourceAccess = (src) => window.__access(src);
const collectQueryKeys = () => window.__keys();
function switchToIocSearch(type) { window.__opened.push({ step: 'switch', type }); }
const performSearch = () => { window.__opened.push({ step: 'search', value: document.getElementById('ioc-input').value }); };
${BRIDGE_SRC}
})();
</script>
<script src="/bulk-ioc.js"></script>
<main style="flex: 1; min-width: 0"><!-- body { display: flex } trong styles.css: không bọc thì các phần tử xếp thành cột ngang -->
<div class="search-box-actions"><button id="btn-bulk" class="btn-secondary btn-bulk" type="button" data-action="open-bulk" title="Tra cứu nhiều IOC cùng lúc">Nhiều IOC</button></div>
<input id="ioc-input" type="text"><div id="results"></div></main>`;

function loadPlaywright() {
    try { return require('playwright'); } catch (_) { return null; }
}

// ── Mẫu dữ liệu đúng hình dạng backend trả về (cùng mẫu của verdict.test.js) ──

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const vtp = (m, s = 0, h = 60, u = 10) => ({ data: { attributes: { last_analysis_stats: { malicious: m, suspicious: s, harmless: h, undetected: u, timeout: 0 } } } });
const FEODO_HIT = { source: 'Feodo Tracker', found: true, malware: 'Emotet', status: 'online', port: 8080 };
const TF_NONE = { query_status: 'no_result', data: 'Your search did not yield any results' };
const tfHit = (malware, confidence) => ({ query_status: 'ok', data: [{ ioc: '203.0.113.5:443', malware_printable: malware, threat_type: 'botnet_cc', confidence_level: confidence }] });
const CLEAN = {
    virustotal: vtp(0),
    feodotracker: { source: 'Feodo Tracker', found: false, message: 'IP not found' },
    threatfox: TF_NONE,
    greynoise: { source: 'GreyNoise', classification: 'unknown', noise: false, riot: false },
    abuseipdb: { normalized: { source: 'AbuseIPDB', score: 0, total_reports: 0, whitelist: false } },
    criminalip: { source: 'Criminal IP', risk_level: 'Safe' },
    urlhaus: { source: 'URLhaus', url: 'x', data: [], note: 'No URLhaus record' },
    malwarebazaar: { query_status: 'hash_not_found' },
};
const IP_SOURCES = ['virustotal', 'feodotracker', 'abuseipdb', 'greynoise', 'threatfox', 'criminalip'];
const failing = (sources, status, detail) => Object.fromEntries(sources.map((s) => [s, { __status: status, __detail: detail }]));

// Kết quả đầy đủ 6 nguồn của một IP: nguồn nào không nêu trong `plan` thì trả dữ liệu sạch mặc định.
const ipResults = (plan) => ({ type: 'ip', ...Object.fromEntries(IP_SOURCES.map((s) => [s, plan[s] === undefined ? CLEAN[s] : plan[s]])) });

// Bộ phân tích CSV tối thiểu theo RFC 4180 (ô có thể chứa dấu phẩy, nháy kép đôi, xuống dòng).
function parseCsv(csv) {
    const out = [];
    let row = [];
    let cell = '';
    let quoted = false;
    for (let i = 0; i < csv.length; i += 1) {
        const ch = csv[i];
        if (quoted) {
            if (ch === '"' && csv[i + 1] === '"') { cell += '"'; i += 1; } else if (ch === '"') { quoted = false; } else { cell += ch; }
        } else if (ch === '"') {
            quoted = true;
        } else if (ch === ',') {
            row.push(cell);
            cell = '';
        } else if (ch === '\r' && csv[i + 1] === '\n') {
            row.push(cell);
            out.push(row);
            row = [];
            cell = '';
            i += 1;
        } else {
            cell += ch;
        }
    }
    if (cell !== '' || row.length) { row.push(cell); out.push(row); }
    return out;
}

const MD5 = '44d88612fea8a8f36de82e1278abb02f';
const MD5_OTHER = '5d41402abc4b2a76b9719d911017c592';
const BOM = String.fromCharCode(0xfeff); // viết thế này để mã nguồn không chứa ký tự vô hình
const MIN = 60 * 1000;
const HOUR = 60 * MIN;
const iso = (ms) => new Date(ms).toISOString().replace(/\.\d+Z$/, 'Z');

// ── Backend giả ───────────────────────────────────────────────────────────────

function makeApi() {
    const api = {
        queries: [], warnCalls: [], sightCalls: [], exports: [],
        inflight: new Map(), peakIocs: 0,
        plans: {}, // giá trị -> { nguồn -> dữ liệu | {__status, __detail} | {__abort} | null (bị máy chủ bỏ qua) }
        delay: 0, gate: null, gateFor: null,
        warn: {}, sightings: {}, warnStatus: 200, sightStatus: 200, stixStatus: 200,
    };
    // Giữ mọi yêu cầu truy vấn (của các giá trị trong `values`, hoặc tất cả) cho tới khi api.release().
    api.hold = (values) => {
        api.gateFor = values ? new Set(values) : null;
        let release;
        api.gate = new Promise((resolve) => { release = resolve; });
        api.release = () => { api.gate = null; release(); };
    };
    api.handleQuery = async (route) => {
        const req = route.request();
        const type = new URL(req.url()).pathname.split('/').pop();
        const body = JSON.parse(req.postData() || '{}');
        const value = body.indicator;
        const source = (body.sources || [])[0];
        api.queries.push({ type, value, source, body, contentType: req.headers()['content-type'] || '' });
        api.inflight.set(value, (api.inflight.get(value) || 0) + 1);
        api.peakIocs = Math.max(api.peakIocs, [...api.inflight.values()].filter((n) => n > 0).length);
        try {
            if (api.delay) await sleep(api.delay);
            if (api.gate && (!api.gateFor || api.gateFor.has(value))) await api.gate;
            const plan = (api.plans[value] || {})[source];
            const reply = plan === undefined ? CLEAN[source] : plan;
            if (reply && reply.__abort) return await route.abort();
            if (reply && reply.__status) {
                const payload = reply.__body !== undefined ? reply.__body : { detail: reply.__detail || 'lỗi' };
                return await route.fulfill({ status: reply.__status, contentType: 'application/json', body: JSON.stringify(payload) });
            }
            const data = { indicator: value, type };
            if (reply !== null && reply !== undefined) data[source] = reply;
            return await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(data) });
        } catch (_) {
            return undefined; // trang đã hủy yêu cầu này
        } finally {
            api.inflight.set(value, api.inflight.get(value) - 1);
        }
    };
    api.handleWarninglist = (route) => {
        const body = JSON.parse(route.request().postData() || '{}');
        api.warnCalls.push(body.values);
        if (api.warnStatus !== 200) return route.fulfill({ status: api.warnStatus, contentType: 'application/json', body: '{"detail":"x"}' });
        const results = Object.fromEntries(body.values.map((v) => [v, api.warn[v] || { type: 'ip', matches: [], suppressed: [] }]));
        return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ results, loaded: 5, total: 5 }) });
    };
    api.handleSighting = (route) => {
        const body = JSON.parse(route.request().postData() || '{}');
        api.sightCalls.push(body.values);
        if (api.sightStatus !== 200) return route.fulfill({ status: api.sightStatus, contentType: 'application/json', body: '{"detail":"x"}' });
        const summaries = Object.fromEntries(body.values.map((v) => [v,
            api.sightings[v] || { value: v, type: 'ip', count: 0, first_seen: null, last_seen: null, recent: [] }]));
        return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ summaries }) });
    };
    api.handleStix = (route) => {
        api.exports.push(JSON.parse(route.request().postData() || '{}'));
        if (api.stixStatus !== 200) {
            return route.fulfill({ status: api.stixStatus, contentType: 'application/json', body: JSON.stringify({ detail: 'Máy chủ không tạo được tệp STIX.' }) });
        }
        return route.fulfill({
            status: 200, contentType: 'application/stix+json',
            headers: { 'Content-Disposition': 'attachment; filename="metis_export.stix2.json"' }, body: '{"objects":[]}',
        });
    };
    return api;
}

// ── Kịch bản thường dùng ──────────────────────────────────────────────────────

const MAL_IP = '203.0.113.66'; // Feodo (tín hiệu cứng) + VirusTotal 40/2
const SUS_IP = '203.0.113.77'; // chỉ VirusTotal 3 engine: điểm 0,475 → đáng ngờ
const CLEAR_IP = '203.0.113.5';
const DEAD_IP = '203.0.113.8'; // mọi nguồn lỗi 500
const PART_IP = '203.0.113.9'; // VirusTotal lỗi 429, các nguồn khác sạch
const BAD_URL = 'http://bad.example/p.exe';

function scenario(api) {
    api.plans[MAL_IP] = { virustotal: vtp(40, 2), feodotracker: FEODO_HIT };
    api.plans[SUS_IP] = { virustotal: vtp(3, 0) };
    api.plans[DEAD_IP] = failing(IP_SOURCES, 500, 'Hết hạn mức');
    api.plans[PART_IP] = { virustotal: { __status: 429, __detail: 'Hết hạn mức VirusTotal' } };
    api.plans[BAD_URL] = { urlhaus: { source: 'URLhaus', url: BAD_URL, status: 'online', threat: 'malware_download' } };
    api.plans[MD5] = { malwarebazaar: { query_status: 'ok', data: [{ signature: 'AgentTesla', sha256_hash: 'a' }] } };
}
const FULL_LIST = [CLEAR_IP, MAL_IP, DEAD_IP, SUS_IP, PART_IP, 'clean.example', BAD_URL, MD5].join('\n');

test('bulk-ioc.js trên Chromium thật', { timeout: 420000 }, async (t) => {
    const pw = loadPlaywright();
    if (!pw) return t.skip('chưa có Playwright (đặt NODE_PATH tới thư mục node_modules có playwright)');
    let browser;
    try {
        browser = await pw.chromium.launch({ args: ['--no-sandbox'] });
    } catch (err) {
        return t.skip(`không khởi chạy được Chromium: ${String(err.message).split('\n')[0]}`);
    }
    try {
        const context = await browser.newContext({ acceptDownloads: true });
        const page = await context.newPage();
        const pageErrors = [];
        page.on('pageerror', (e) => pageErrors.push(String(e)));
        let api = makeApi();
        await page.route('**/*', (route) => {
            const url = new URL(route.request().url());
            if (url.origin !== 'http://metis.test') return route.abort(); // không để trang chờ mạng thật (phông, CDN)
            if (url.pathname.startsWith('/api/query/')) return api.handleQuery(route);
            if (url.pathname === '/api/warninglist/check') return api.handleWarninglist(route);
            if (url.pathname === '/api/ioc/sightings/summary') return api.handleSighting(route);
            if (url.pathname === '/api/export/stix') return api.handleStix(route);
            const name = url.pathname.slice(1);
            if (url.pathname === '/') return route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', body: PAGE });
            if (SERVED.has(name)) {
                const type = name.endsWith('.css') ? 'text/css' : 'application/javascript';
                return route.fulfill({ status: 200, contentType: `${type}; charset=utf-8`, body: fs.readFileSync(path.join(FRONTEND, name), 'utf8') });
            }
            return route.fulfill({ status: 404, body: 'not found' });
        });

        // Mỗi kịch bản bắt đầu từ trang mới (mô-đun giữ trạng thái trong trang) và backend giả mới.
        const boot = async ({ viewport, mutate, setup } = {}) => {
            api = makeApi();
            if (mutate) mutate(api);
            await page.setViewportSize(viewport || { width: 1200, height: 900 });
            await page.goto('http://metis.test/');
            if (setup) await page.evaluate(setup);
        };
        const role = (name) => `[data-role="${name}"]`;
        const open = async () => {
            await page.click('#btn-bulk');
            await page.waitForSelector('dialog.bulk-dialog[open]');
        };
        const fill = async (text) => {
            await page.fill(role('text'), text);
            await page.waitForTimeout(260); // quá thời gian chờ gộp phím (150 ms)
        };
        const text = (name) => page.$eval(role(name), (node) => node.textContent);
        const start = () => page.click(role('start'));
        const finished = () => page.waitForFunction(
            () => /^(Xong|Đã hủy|Đã dừng)/.test((document.querySelector('[data-role="status"]') || {}).textContent || ''), null, { timeout: 20000 });
        const rows = () => page.$$eval(role('row'), (trs) => trs.map((tr) => ({
            index: tr.dataset.index,
            level: tr.dataset.level,
            status: tr.dataset.status,
            ioc: tr.querySelector('.bulk-ioc').textContent,
            type: tr.querySelector('.bulk-type').textContent,
            badge: tr.querySelector('.bulk-badge').textContent,
            summary: tr.querySelector('.bulk-summary').textContent,
            meta: (tr.querySelector('.bulk-meta') || {}).textContent || '',
            metaTitle: (tr.querySelector('.bulk-meta') || {}).title || '',
            net: tr.querySelector('.bulk-cell-net').textContent.trim(),
            netTitle: (tr.querySelector('.bulk-seen') || {}).title || '',
        })));
        const run = async (list, mutate) => {
            await boot({ mutate });
            await open();
            await fill(list);
            await start();
            await finished();
        };

        await t.test('mở bằng nút: ô nhập được focus, chưa nhập thì không chạy; Escape đóng; mở lại vẫn giữ nội dung', async () => {
            await boot();
            assert.strictEqual(await page.$('dialog.bulk-dialog'), null, 'hộp thoại chỉ được dựng khi mở lần đầu');
            await open();
            assert.strictEqual(await page.evaluate(() => document.activeElement && document.activeElement.dataset.role), 'text');
            assert.strictEqual(await text('preview'), 'Chưa có IOC nào. Dán danh sách vào ô trên.');
            assert.strictEqual(await page.$eval(role('output'), (n) => n.hidden), true);
            assert.strictEqual(await page.$eval(role('cancel'), (n) => n.hidden), true);
            assert.strictEqual(await page.$eval(role('notice'), (n) => n.hidden), true);
            assert.strictEqual(await page.$eval('dialog.bulk-dialog', (d) => d.getAttribute('aria-labelledby') && document.getElementById(d.getAttribute('aria-labelledby')).textContent), 'Tra cứu nhiều IOC');

            await start();
            assert.strictEqual(await page.$eval(role('notice'), (n) => n.hidden), false);
            assert.strictEqual(await text('notice'), 'Chưa có IOC hợp lệ nào để tra cứu.');
            assert.strictEqual(api.queries.length, 0);

            await fill(CLEAR_IP);
            await page.keyboard.press('Escape');
            await page.waitForSelector('dialog.bulk-dialog:not([open])', { state: 'attached' });
            await open();
            assert.strictEqual(await page.$eval(role('text'), (n) => n.value), CLEAR_IP, 'đóng hộp thoại không làm mất danh sách');

            // bấm ra ngoài hộp (vùng nền) cũng đóng
            await page.mouse.click(5, 5);
            await page.waitForSelector('dialog.bulk-dialog:not([open])', { state: 'attached' });
            await open();
            await page.click('.bulk-close');
            await page.waitForSelector('dialog.bulk-dialog:not([open])', { state: 'attached' });
            assert.deepStrictEqual(pageErrors, []);
        });

        await t.test('xem trước: đếm theo loại, trùng, bỏ qua; liệt kê mục bỏ qua và nguồn sẽ hỏi cho từng loại', async () => {
            await boot();
            await open();
            await fill([CLEAR_IP, CLEAR_IP, 'evil[.]example', 'hello', 'AS13335', 'hxxp://bad[.]example/x', MD5].join('\n'));
            assert.strictEqual(await text('preview'), '4 IOC hợp lệ: 1 ip · 1 tên miền · 1 url · 1 hash · 1 trùng (đã gộp) · 2 mục bị bỏ qua');
            assert.strictEqual(await page.$eval(role('skipped'), (n) => n.hidden), false);
            assert.strictEqual(await page.$eval(`${role('skipped')} summary`, (n) => n.textContent), 'Xem 2 mục bị bỏ qua');
            const skipped = await page.$$eval(`${role('skipped')} li`, (items) => items.map((li) => li.textContent));
            assert.deepStrictEqual(skipped, ['hello — không phải IP, tên miền, URL hay hash', 'AS13335 — ASN/CIDR/bộ lọc hạ tầng: chưa hỗ trợ ở đây']);
            // chỉ nguồn có tham gia đánh giá; Shodan/urlscan không có trong danh sách
            assert.strictEqual(await text('sources'),
                'Nguồn sẽ hỏi · IP: VirusTotal, Feodo Tracker, AbuseIPDB, GreyNoise, ThreatFox, Criminal IP'
                + ' · Tên miền: VirusTotal, ThreatFox, Criminal IP · URL: URLhaus, ThreatFox, VirusTotal · Hash: MalwareBazaar, ThreatFox, VirusTotal');
            assert.strictEqual(api.queries.length, 0, 'xem trước không gọi nguồn nào');

            await fill('');
            assert.strictEqual(await text('preview'), 'Chưa có IOC nào. Dán danh sách vào ô trên.');
            assert.strictEqual(await page.$eval(role('skipped'), (n) => n.hidden), true);
            assert.strictEqual(await text('sources'), '');

            const sixty = Array.from({ length: 60 }, (_, i) => `203.0.113.${i + 1}`).join(' ');
            await fill(sixty);
            assert.strictEqual(await text('preview'), '50 IOC hợp lệ: 50 ip · 10 IOC vượt giới hạn 50 nên sẽ không được tra cứu');
        });

        await t.test('tra cứu: mỗi nguồn một yêu cầu đúng dạng, tối đa 2 IOC cùng lúc, nhãn đúng, tự xếp theo mức độ khi xong', async () => {
            await boot({ mutate: (a) => { scenario(a); a.delay = 30; } });
            await open();
            await fill(FULL_LIST);
            assert.strictEqual(await text('preview'), '8 IOC hợp lệ: 5 ip · 1 tên miền · 1 url · 1 hash');
            await start();

            // đang chạy: ô nhập và nút làm mới khóa, nút hủy hiện, bảng theo thứ tự nhập
            assert.strictEqual(await page.$eval(role('text'), (n) => n.disabled), true);
            assert.strictEqual(await page.$eval(role('clear'), (n) => n.disabled), true);
            assert.strictEqual(await page.$eval(role('start'), (n) => n.disabled), true);
            assert.strictEqual(await page.$eval(role('cancel'), (n) => n.hidden), false);
            assert.strictEqual(await page.$eval(role('export-csv'), (n) => n.disabled), true, 'chưa xong thì chưa xuất');
            assert.deepStrictEqual((await rows()).map((r) => r.ioc), [CLEAR_IP, MAL_IP, DEAD_IP, SUS_IP, PART_IP, 'clean.example', BAD_URL, MD5]);
            assert.strictEqual(await text('sort'), 'Sắp xếp: theo thứ tự nhập');
            await finished();

            assert.strictEqual(api.peakIocs, 2, 'đúng 2 IOC được hỏi song song');
            assert.strictEqual(api.queries.length, 5 * 6 + 3 + 3 + 3);
            for (const q of api.queries) {
                assert.strictEqual(q.contentType, 'application/json');
                assert.strictEqual(q.body.sources.length, 1, 'mỗi yêu cầu chỉ một nguồn');
                assert.strictEqual(q.body.type, q.type);
                assert.strictEqual(q.body.vt_key, 'VTKEY');
                assert.strictEqual(q.body.abusech_key, 'ABKEY');
                assert.deepStrictEqual(q.body.github_repos, ['a/b']);
                assert.strictEqual(q.body.misp_verify_ssl, true);
            }
            const sourcesOf = (value) => api.queries.filter((q) => q.value === value).map((q) => q.source).sort();
            assert.deepStrictEqual(sourcesOf(CLEAR_IP), [...IP_SOURCES].sort());
            assert.deepStrictEqual(sourcesOf('clean.example'), ['criminalip', 'threatfox', 'virustotal']);
            assert.deepStrictEqual(sourcesOf(BAD_URL), ['threatfox', 'urlhaus', 'virustotal']);
            assert.deepStrictEqual(sourcesOf(MD5), ['malwarebazaar', 'threatfox', 'virustotal']);
            assert.ok(api.queries.every((q) => ['ip', 'domain', 'url', 'hash'].includes(q.type)));
            assert.strictEqual(api.queries.find((q) => q.value === BAD_URL).type, 'url');
            assert.strictEqual(api.queries.find((q) => q.value === MD5).type, 'hash');
            assert.strictEqual(api.warnCalls.length, 1, 'warninglist hỏi một request gộp cho cả danh sách');
            assert.strictEqual(api.warnCalls[0].length, 8);
            assert.strictEqual(api.sightCalls.length, 1, 'sighting cũng một request gộp');

            // xong: xếp theo mức độ; cùng mức thì điểm cao trước rồi theo thứ tự nhập
            const table = await rows();
            assert.deepStrictEqual(table.map((r) => r.ioc), [MAL_IP, MD5, BAD_URL, SUS_IP, DEAD_IP, CLEAR_IP, PART_IP, 'clean.example']);
            assert.deepStrictEqual(table.map((r) => r.level),
                ['malicious', 'malicious', 'malicious', 'suspicious', 'insufficient', 'clear', 'clear', 'clear']);
            assert.deepStrictEqual(table.map((r) => r.badge),
                ['Độc hại', 'Độc hại', 'Độc hại', 'Đáng ngờ', 'Không đủ dữ liệu', 'Chưa thấy dấu hiệu', 'Chưa thấy dấu hiệu', 'Chưa thấy dấu hiệu']);
            assert.deepStrictEqual(table.map((r) => r.type), ['IP', 'Hash', 'URL', 'IP', 'IP', 'IP', 'IP', 'Tên miền']);
            assert.ok(table[0].summary.includes('Feodo') && table[0].summary.includes('VirusTotal'), table[0].summary);
            assert.strictEqual(table[0].meta, '6/6 nguồn có dữ liệu');
            assert.strictEqual(table[4].summary, 'Chưa nguồn nào trả về dữ liệu dùng được');
            assert.strictEqual(table[4].meta, '0/6 nguồn có dữ liệu · 6 lỗi');
            assert.ok(table[4].metaTitle.includes('VirusTotal: Hết hạn mức'), table[4].metaTitle);
            assert.strictEqual(table[6].meta, '5/6 nguồn có dữ liệu · 1 lỗi');
            assert.strictEqual(table[6].metaTitle, 'VirusTotal: Hết hạn mức VirusTotal');
            assert.strictEqual(await text('status'), 'Xong 8/8 IOC. 3 độc hại · 1 đáng ngờ · 2 IOC có nguồn lỗi.');
            assert.strictEqual(await text('sort'), 'Sắp xếp: theo mức độ');
            assert.strictEqual(await page.$eval(role('progress'), (n) => `${n.value}/${n.max}`), '8/8');

            // sau khi xong: ô nhập mở lại, hủy ẩn, xuất bật
            assert.strictEqual(await page.$eval(role('text'), (n) => n.disabled), false);
            assert.strictEqual(await page.$eval(role('cancel'), (n) => n.hidden), true);
            assert.strictEqual(await page.$eval(role('export-csv'), (n) => n.disabled), false);
            assert.strictEqual(await page.$eval(role('export-stix'), (n) => n.disabled), false);

            // nút sắp xếp: đổi qua lại, và lựa chọn của người dùng được giữ
            await page.click(role('sort'));
            assert.strictEqual(await text('sort'), 'Sắp xếp: theo thứ tự nhập');
            assert.deepStrictEqual((await rows()).map((r) => r.ioc), [CLEAR_IP, MAL_IP, DEAD_IP, SUS_IP, PART_IP, 'clean.example', BAD_URL, MD5]);
            await page.click(role('sort'));
            assert.deepStrictEqual((await rows()).map((r) => r.ioc), [MAL_IP, MD5, BAD_URL, SUS_IP, DEAD_IP, CLEAR_IP, PART_IP, 'clean.example']);

            // tiêu đề bảng và vùng trạng thái hỗ trợ trình đọc màn hình
            assert.deepStrictEqual(await page.$$eval('.bulk-table th', (ths) => ths.map((th) => th.scope)), ['col', 'col', 'col', 'col', 'col', 'col']);
            assert.strictEqual(await page.$eval(role('status'), (n) => n.getAttribute('role')), 'status');
            assert.deepStrictEqual(pageErrors, []);
        });

        await t.test('nguồn bị máy chủ bỏ qua (thiếu khóa) không tính là đã trả lời; lỗi mạng đứt kết nối hiện như lỗi nguồn', async () => {
            await run(CLEAR_IP, (a) => {
                a.plans[CLEAR_IP] = { virustotal: null, abuseipdb: null, threatfox: { __abort: true } };
            });
            const [row] = await rows();
            assert.strictEqual(row.level, 'clear');
            assert.strictEqual(row.meta.split(' · ')[0], '3/4 nguồn có dữ liệu', 'VirusTotal và AbuseIPDB bị bỏ qua nên không tính; ThreatFox lỗi vẫn tính vào tổng');
            assert.ok(row.meta.endsWith('· 1 lỗi'), row.meta);
            assert.ok(row.metaTitle.startsWith('ThreatFox: '), row.metaTitle);
        });

        await t.test('hủy giữa chừng: yêu cầu đang bay bị ngắt, IOC chưa tới lượt thành "Đã hủy", IOC đã xong giữ kết quả', async () => {
            await boot({ mutate: (a) => { scenario(a); a.hold([SUS_IP, DEAD_IP, PART_IP, 'clean.example', BAD_URL, MD5]); } });
            await open();
            await fill([MAL_IP, SUS_IP, DEAD_IP, PART_IP, 'clean.example', BAD_URL, MD5].join('\n'));
            await start();
            await page.waitForFunction(() => /Đang tra cứu 1\/7/.test(document.querySelector('[data-role="status"]').textContent), null, { timeout: 10000 });
            const before = api.queries.length;
            await page.click(role('cancel'));
            await finished();
            assert.strictEqual(await text('status'), 'Đã hủy: 1/7 IOC đã có kết quả. 1 độc hại.');
            const table = await rows();
            assert.strictEqual(table.find((r) => r.ioc === MAL_IP).level, 'malicious', 'IOC đã xong giữ kết quả');
            assert.deepStrictEqual(table.filter((r) => r.ioc !== MAL_IP).map((r) => r.level), Array(6).fill('cancelled'));
            assert.deepStrictEqual(table.filter((r) => r.ioc !== MAL_IP).map((r) => r.badge), Array(6).fill('Đã hủy'));
            assert.strictEqual(table.find((r) => r.ioc === DEAD_IP).summary, 'Đã hủy trước khi xong.');
            await page.waitForTimeout(150);
            assert.ok(api.queries.length - before <= 12, 'sau khi hủy không bắt đầu IOC mới');
            api.release(); // nhả các yêu cầu đang giữ: không được làm đổi bảng
            await page.waitForTimeout(300);
            assert.deepStrictEqual((await rows()).map((r) => r.level), table.map((r) => r.level));
            assert.strictEqual(await page.$eval(role('text'), (n) => n.disabled), false);
            assert.strictEqual(await page.$eval(role('cancel'), (n) => n.hidden), true);
            assert.strictEqual(await page.$eval(role('export-csv'), (n) => n.disabled), false, 'kết quả đã có vẫn xuất được');
            assert.strictEqual(await page.$eval(role('progress'), (n) => `${n.value}/${n.max}`), '7/7');
        });

        await t.test('đóng hộp thoại không dừng tra cứu: nút mở báo đang chạy, mở lại thấy tiến độ và kết quả', async () => {
            await boot({ mutate: (a) => { scenario(a); a.hold(); } });
            await open();
            await fill([MAL_IP, CLEAR_IP, SUS_IP].join('\n'));
            await start();
            await page.keyboard.press('Escape');
            await page.waitForSelector('dialog.bulk-dialog:not([open])', { state: 'attached' });
            assert.strictEqual(await page.$eval('#btn-bulk', (b) => b.dataset.state), 'running');
            assert.match(await page.$eval('#btn-bulk', (b) => b.title), /^Đang tra cứu 0\/3 IOC: bấm để xem tiến độ$/);
            api.release();
            await page.waitForFunction(() => !document.querySelector('#btn-bulk').dataset.state, null, { timeout: 20000 });
            assert.strictEqual(await page.$eval('#btn-bulk', (b) => b.title), 'Tra cứu nhiều IOC cùng lúc');
            await open();
            assert.strictEqual(await text('status'), 'Xong 3/3 IOC. 1 độc hại · 1 đáng ngờ.');
            assert.deepStrictEqual((await rows()).map((r) => r.ioc), [MAL_IP, SUS_IP, CLEAR_IP]);
            assert.strictEqual(await page.evaluate(() => document.activeElement.dataset.role === 'text'), false, 'không giành tiêu điểm khi đang có kết quả');
        });

        await t.test('"Chi tiết" mở IOC trong màn tìm kiếm thường (chuyển tab, điền ô nhập, tra cứu) và đóng hộp thoại', async () => {
            await run([MAL_IP, 'clean.example', BAD_URL, MD5].join('\n'), scenario);
            await page.click(`${role('row')}[data-index="2"] ${role('open-row')}`);
            await page.waitForSelector('dialog.bulk-dialog:not([open])', { state: 'attached' });
            await page.waitForFunction(() => window.__opened.length >= 2, null, { timeout: 5000 });
            assert.deepStrictEqual(await page.evaluate(() => window.__opened), [
                { step: 'switch', type: 'url' },
                { step: 'search', value: BAD_URL },
            ]);
            assert.strictEqual(await page.$eval('#ioc-input', (n) => n.value), BAD_URL);
            assert.strictEqual(await page.$eval(`${role('row')}[data-index="2"] ${role('open-row')}`, (b) => b.getAttribute('aria-label')), `Mở ${BAD_URL} trong màn tìm kiếm`);
            await open();
            assert.strictEqual((await rows()).length, 4, 'bảng vẫn còn khi quay lại');
        });

        await t.test('xuất CSV: tệp có BOM và CRLF, tiêu đề cố định, theo thứ tự bảng, ô có dấu phẩy/nháy được trích dẫn, ô từ máy chủ bị chặn công thức', async () => {
            const lastSeen = iso(Date.now() - 3 * HOUR);
            const malPlan = { virustotal: vtp(40, 2), feodotracker: FEODO_HIT, threatfox: tfHit('Evil "Quote", Inc', 90) };
            await run([MAL_IP, CLEAR_IP, SUS_IP].join('\n'), (a) => {
                scenario(a);
                a.plans[MAL_IP] = malPlan;
                a.sightings[MAL_IP] = { value: MAL_IP, type: 'ip', count: 2, first_seen: iso(Date.now() - 48 * HOUR), last_seen: lastSeen, recent: [] };
                a.sightings[SUS_IP] = { value: SUS_IP, type: 'ip', count: 1, first_seen: null, last_seen: "=cmd|' /C calc'!A0", recent: [] };
            });
            const [download] = await Promise.all([page.waitForEvent('download'), page.click(role('export-csv'))]);
            assert.match(download.suggestedFilename(), /^metis_bulk_\d{8}-\d{6}\.csv$/);
            const raw = fs.readFileSync(await download.path(), 'utf8');
            assert.ok(raw.startsWith(`${BOM}ioc,type,verdict,`), 'BOM UTF-8 để Excel đọc đúng tiếng Việt');
            assert.ok(raw.endsWith('\r\n') && !/[^\r]\n/.test(raw.replace(/"[^"]*"/g, '')), 'mọi dòng kết thúc bằng CRLF');
            const table = parseCsv(raw.slice(1));
            assert.deepStrictEqual(table[0], ['ioc', 'type', 'verdict', 'verdict_label', 'score', 'sources_answered', 'sources_total',
                'sources_failed', 'seen_in_network', 'last_seen_in_network', 'summary']);
            assert.strictEqual(table.length, 4, 'tiêu đề và 3 dòng');
            assert.ok(table.every((cells) => cells.length === 11), 'mọi dòng đủ 11 cột dù ô có dấu phẩy và nháy kép');
            const [mal, sus, clear] = [1, 2, 3].map((i) => Object.fromEntries(table[0].map((name, c) => [name, table[i][c]])));
            assert.deepStrictEqual([mal.ioc, sus.ioc, clear.ioc], [MAL_IP, SUS_IP, CLEAR_IP], 'theo thứ tự đang hiển thị (độc hại trước)');
            assert.deepStrictEqual([mal.type, mal.verdict, mal.verdict_label], ['ip', 'malicious', 'Độc hại']);
            assert.deepStrictEqual([sus.type, sus.verdict, sus.verdict_label], ['ip', 'suspicious', 'Đáng ngờ']);
            assert.deepStrictEqual([clear.type, clear.verdict, clear.verdict_label], ['ip', 'clear', 'Chưa thấy dấu hiệu']);
            // Điểm lấy đúng từ MetisVerdict (thuật toán có test riêng ở verdict.test.js): ở đây chỉ kiểm tra đúng cột, đúng định dạng 2 chữ số
            const scoreOf = (plan) => page.evaluate((res) => window.MetisVerdict.compute(res, { type: 'ip' }).score.toFixed(2), ipResults(plan));
            assert.strictEqual(mal.score, await scoreOf(malPlan));
            assert.strictEqual(sus.score, await scoreOf({ virustotal: vtp(3, 0) }));
            assert.strictEqual(clear.score, await scoreOf({}));
            assert.ok(Number(mal.score) > Number(sus.score) && Number(sus.score) > Number(clear.score), 'điểm giảm dần theo mức độ');
            assert.deepStrictEqual([mal.sources_answered, mal.sources_total, mal.sources_failed], ['6', '6', '0']);
            assert.deepStrictEqual([mal.seen_in_network, mal.last_seen_in_network], ['2', lastSeen]);
            assert.deepStrictEqual([sus.seen_in_network, sus.last_seen_in_network], ['1', "'=cmd|' /C calc'!A0"], 'ô bắt đầu bằng = bị chặn chạy công thức');
            assert.deepStrictEqual([clear.seen_in_network, clear.last_seen_in_network], ['0', '']);
            assert.ok(mal.summary.includes('Evil "Quote", Inc'), `ô có dấu phẩy và nháy kép phải đọc lại đúng nguyên văn: ${mal.summary}`);
            assert.ok(table.slice(1).every((cells) => cells.every((cell) => !/^[=+\-@\t\r]/.test(cell))), 'không ô nào có thể bị coi là công thức');
            assert.match(await text('export-status'), /^Đã tạo metis_bulk_\d{8}-\d{6}\.csv \(3 dòng\)\.$/);
        });

        await t.test('phiên hết hạn (HTTP 401): dừng cả đợt ngay, báo rõ phải đăng nhập lại, không để lại bảng toàn lỗi; chạy lại thì thông báo biến mất', async () => {
            await boot({
                mutate: (a) => {
                    scenario(a);
                    a.plans[SUS_IP] = { virustotal: { __status: 401, __detail: 'Not authenticated' } };
                    a.hold(['clean.example']); // giữ hàng thứ 4 đang bay để nó không kịp xong trước khi lô bị dừng
                },
            });
            await open();
            await fill([CLEAR_IP, MAL_IP, SUS_IP, 'clean.example', BAD_URL].join('\n'));
            await start();
            await finished();
            assert.strictEqual(await text('status'), 'Đã dừng vì phiên đăng nhập hết hạn: 2/5 IOC đã có kết quả. 1 độc hại.');
            assert.strictEqual(await page.$eval(role('notice'), (n) => n.hidden), false);
            assert.strictEqual(await text('notice'), 'Phiên đăng nhập đã hết hạn (máy chủ trả HTTP 401). Hãy đăng nhập lại rồi chạy lại.');
            const table = Object.fromEntries((await rows()).map((r) => [r.ioc, r]));
            assert.strictEqual(table[MAL_IP].level, 'malicious', 'IOC đã xong trước khi hết hạn giữ nguyên kết quả');
            assert.strictEqual(table[CLEAR_IP].level, 'clear');
            for (const ioc of [SUS_IP, 'clean.example', BAD_URL]) assert.strictEqual(table[ioc].level, 'cancelled', ioc);
            assert.ok(Object.values(table).every((r) => !r.metaTitle.includes('Not authenticated')), 'không biến 401 thành lỗi của từng nguồn');
            assert.ok(!api.queries.some((q) => q.value === BAD_URL), 'IOC chưa tới lượt không bị hỏi');
            assert.strictEqual(await page.$eval(role('text'), (n) => n.disabled), false);
            api.release();

            await fill(CLEAR_IP);
            await start();
            await page.waitForFunction(() => /^Xong 1\/1/.test(document.querySelector('[data-role="status"]').textContent), null, { timeout: 15000 });
            assert.strictEqual(await page.$eval(role('notice'), (n) => n.hidden), true, 'chạy lại thì xóa thông báo cũ');
        });

        await t.test('xuất STIX: mặc định chỉ độc hại và đáng ngờ; "mọi IOC" kèm cả sạch (chưa xác định); TLP và sighting được gửi và nhớ', async () => {
            const sha384 = 'd'.repeat(96);
            await run([MAL_IP, SUS_IP, CLEAR_IP, '10.0.0.7', sha384].join('\n'), (a) => {
                scenario(a);
                a.warn['10.0.0.7'] = { type: 'ip', suppressed: [], matches: [{ list: 'rfc1918', label: 'Mạng riêng (RFC 1918)', kind: 'benign', text: 'Địa chỉ không định tuyến' }] };
            });
            const byValue = Object.fromEntries((await rows()).map((r) => [r.ioc, r.level]));
            assert.strictEqual(byValue['10.0.0.7'], 'benign_likely');
            assert.strictEqual(byValue[sha384], 'clear', 'hash 96 ký tự vẫn tra cứu được (3 nguồn sạch)');

            await page.selectOption(role('tlp'), 'amber');
            await page.click(role('export-stix'));
            await page.waitForFunction(() => /^Đã xuất/.test(document.querySelector('[data-role="export-status"]').textContent), null, { timeout: 10000 });
            assert.strictEqual(api.exports.length, 1);
            assert.deepStrictEqual(api.exports[0], {
                indicators: [{ value: MAL_IP, verdict: 'malicious' }, { value: SUS_IP, verdict: 'suspicious' }],
                tlp: 'amber', source_name: 'Metis bulk lookup',
            });
            assert.strictEqual(await text('export-status'), 'Đã xuất metis_export.stix2.json (2 IOC).');
            assert.strictEqual(await page.evaluate(() => window.MetisExport.getTlpPreference()), 'amber', 'TLP dùng chung và được nhớ cho lần sau');

            await page.selectOption(role('scope'), 'all');
            await page.check(role('sightings'));
            await page.click(role('export-stix'));
            await page.waitForFunction(() => /\(4 IOC, bỏ 1 IOC STIX không hỗ trợ\)/.test(document.querySelector('[data-role="export-status"]').textContent), null, { timeout: 10000 });
            assert.deepStrictEqual(api.exports[1], {
                indicators: [
                    { value: MAL_IP, verdict: 'malicious' }, { value: SUS_IP, verdict: 'suspicious' },
                    { value: CLEAR_IP, verdict: 'unknown' }, { value: '10.0.0.7', verdict: 'unknown' },
                ],
                tlp: 'amber', source_name: 'Metis bulk lookup', include_sightings: true,
            });
            assert.strictEqual(await page.evaluate(() => window.MetisExport.getSightingsPreference()), true);
        });

        await t.test('xuất STIX: không có IOC độc hại thì báo rõ và không gửi; lỗi máy chủ hiện ra và nút dùng lại được', async () => {
            await run([CLEAR_IP, 'clean.example'].join('\n'));
            await page.click(role('export-stix'));
            assert.strictEqual(await text('export-status'), 'Không có IOC độc hại hoặc đáng ngờ để xuất. Chọn "Mọi IOC đã tra cứu" nếu vẫn muốn xuất.');
            assert.strictEqual(await page.$eval(role('export-status'), (n) => n.dataset.state), 'error');
            assert.strictEqual(api.exports.length, 0);

            api.stixStatus = 500;
            await page.selectOption(role('scope'), 'all');
            await page.click(role('export-stix'));
            await page.waitForFunction(() => /^Xuất thất bại/.test(document.querySelector('[data-role="export-status"]').textContent), null, { timeout: 10000 });
            assert.strictEqual(await text('export-status'), 'Xuất thất bại: Máy chủ không tạo được tệp STIX.');
            assert.strictEqual(await page.$eval(role('export-stix'), (n) => n.disabled), false, 'bấm lại được sau lỗi');
            api.stixStatus = 200;
            await page.click(role('export-stix'));
            await page.waitForFunction(() => /^Đã xuất/.test(document.querySelector('[data-role="export-status"]').textContent), null, { timeout: 10000 });
            assert.deepStrictEqual(api.exports.at(-1).indicators, [{ value: CLEAR_IP, verdict: 'unknown' }, { value: 'clean.example', verdict: 'unknown' }]);
        });

        await t.test('dữ liệu độc hại từ máy chủ chỉ hiện như chữ: lỗi, tên mã độc, sighting chứa HTML không chạy được', async () => {
            const html = '<img src=x onerror="window.__xss=1">';
            await run([CLEAR_IP, MAL_IP].join('\n'), (a) => {
                a.plans[CLEAR_IP] = { virustotal: { __status: 500, __detail: html } };
                a.plans[MAL_IP] = { threatfox: tfHit('<svg onload=window.__xss=2>', 90) };
                a.sightings[MAL_IP] = { value: MAL_IP, type: 'ip', count: 1, first_seen: '<b>x</b>', last_seen: '<i onclick=window.__xss=3>y</i>', recent: [{ id: 1, username: '<u>bob</u>', note: html, seen_at: '', mine: false }] };
            });
            const table = await rows();
            const mal = table.find((r) => r.ioc === MAL_IP);
            assert.ok(mal.summary.includes('<svg onload=window.__xss=2>'), mal.summary);
            assert.strictEqual(table.find((r) => r.ioc === CLEAR_IP).metaTitle, `VirusTotal: ${html}`);
            assert.strictEqual(await page.evaluate(() => document.querySelectorAll('dialog.bulk-dialog img, dialog.bulk-dialog svg, dialog.bulk-dialog b, dialog.bulk-dialog i, dialog.bulk-dialog u').length), 0);
            assert.strictEqual(await page.evaluate(() => window.__xss), undefined);
            await page.hover(`${role('row')} .bulk-seen`);
            await page.click(`${role('row')} .bulk-summary`);
            assert.strictEqual(await page.evaluate(() => window.__xss), undefined);
            assert.deepStrictEqual(pageErrors, []);
        });

        await t.test('loại IOC không có nguồn khả dụng: "Không có nguồn" kèm gợi ý, không gọi nguồn nào, preview cảnh báo từ trước', async () => {
            await boot({ setup: () => { window.__access = (src) => !src.key; } }); // chỉ nguồn không cần khóa
            await open();
            await fill([CLEAR_IP, 'evil.example', BAD_URL].join('\n'));
            assert.strictEqual(await text('sources'),
                'Nguồn sẽ hỏi · IP: Feodo Tracker, GreyNoise · Tên miền: chưa có nguồn khả dụng (thêm khóa API trong Cài đặt)'
                + ' · URL: chưa có nguồn khả dụng (thêm khóa API trong Cài đặt)');
            await start();
            await finished();
            const table = await rows();
            assert.deepStrictEqual(table.map((r) => [r.ioc, r.level]), [[CLEAR_IP, 'clear'], ['evil.example', 'nosource'], [BAD_URL, 'nosource']]);
            const none = table[1];
            assert.strictEqual(none.badge, 'Không có nguồn');
            assert.ok(none.summary.startsWith('Không có nguồn đánh giá khả dụng cho loại này.'), none.summary);
            assert.deepStrictEqual([...new Set(api.queries.map((q) => q.type))], ['ip']);
            assert.strictEqual(api.queries.length, 2);
        });

        await t.test('thanh nguồn: nguồn đã bỏ chọn không được hỏi, kể cả trong tra cứu hàng loạt', async () => {
            await boot({
                setup: () => {
                    const box = document.createElement('div');
                    box.id = 'source-checkboxes';
                    for (const [id, checked] of [['virustotal', false], ['greynoise', true]]) {
                        const cb = document.createElement('input');
                        cb.type = 'checkbox';
                        cb.dataset.source = id;
                        cb.checked = checked;
                        box.append(cb);
                    }
                    document.body.append(box);
                },
            });
            await open();
            await fill(CLEAR_IP);
            await start();
            await finished();
            assert.deepStrictEqual(api.queries.map((q) => q.source).sort(), ['abuseipdb', 'criminalip', 'feodotracker', 'greynoise', 'threatfox']);
        });

        await t.test('warninglist và sighting: ngữ cảnh lành tính hạ nhãn, ngữ cảnh thông tin không đổi nhãn, cột Mạng hiện số lần; lỗi hai dịch vụ này không cản trở', async () => {
            await run([CLEAR_IP, '10.0.0.7', MAL_IP].join('\n'), (a) => {
                scenario(a);
                a.warn['10.0.0.7'] = { type: 'ip', suppressed: [], matches: [{ list: 'rfc1918', label: 'Mạng riêng (RFC 1918)', kind: 'benign', text: 'Địa chỉ không định tuyến' }] };
                a.warn[CLEAR_IP] = { type: 'ip', suppressed: [], matches: [{ list: 'tor', label: 'Tor exit node', kind: 'info', text: 'Nút thoát Tor' }] };
                a.sightings[MAL_IP] = { value: MAL_IP, type: 'ip', count: 2, first_seen: iso(Date.now() - 48 * HOUR), last_seen: iso(Date.now() - 3 * HOUR), recent: [] };
            });
            const byIoc = Object.fromEntries((await rows()).map((r) => [r.ioc, r]));
            assert.strictEqual(byIoc['10.0.0.7'].level, 'benign_likely');
            assert.strictEqual(byIoc['10.0.0.7'].badge, 'Có thể lành tính');
            assert.ok(byIoc['10.0.0.7'].summary.includes('Warninglist · Mạng riêng (RFC 1918)'), byIoc['10.0.0.7'].summary);
            assert.strictEqual(byIoc[CLEAR_IP].level, 'clear', 'ngữ cảnh Tor chỉ là thông tin');
            assert.strictEqual(byIoc[MAL_IP].net, '2 lần');
            assert.match(byIoc[MAL_IP].netTitle, /^Đã thấy trong mạng 2 lần · lần đầu 2 ngày trước · gần nhất 3 giờ trước$/);
            assert.strictEqual(byIoc[CLEAR_IP].net, '—');
            assert.strictEqual(byIoc['10.0.0.7'].net, '—');

            await run([CLEAR_IP, MAL_IP].join('\n'), (a) => { scenario(a); a.warnStatus = 500; a.sightStatus = 403; });
            const failed = await rows();
            assert.deepStrictEqual(failed.map((r) => [r.ioc, r.level, r.net]), [[MAL_IP, 'malicious', '—'], [CLEAR_IP, 'clear', '—']]);
            assert.strictEqual(await text('status'), 'Xong 2/2 IOC. 1 độc hại.');
        });

        await t.test('tối đa 50 IOC: 60 IOC chỉ tra cứu 50, phần dư báo trong xem trước', async () => {
            await boot({ setup: () => { window.__access = (src) => !src.key; } }); // 2 nguồn mỗi IP cho nhanh
            await open();
            await fill(Array.from({ length: 60 }, (_, i) => `203.0.113.${i + 1}`).join('\n'));
            await start();
            await finished();
            assert.strictEqual((await rows()).length, 50);
            assert.strictEqual(api.queries.length, 100);
            assert.strictEqual(await text('status'), 'Xong 50/50 IOC.');
            assert.ok(!api.queries.some((q) => q.value === '203.0.113.51'));
        });

        await t.test('làm mới xóa danh sách và kết quả; chạy lại thay thế bảng cũ; Ctrl+Enter bắt đầu từ ô nhập', async () => {
            await run([MAL_IP, CLEAR_IP].join('\n'), scenario);
            assert.strictEqual((await rows()).length, 2);
            await page.click(role('clear'));
            assert.strictEqual(await page.$eval(role('text'), (n) => n.value), '');
            assert.strictEqual(await page.$eval(role('output'), (n) => n.hidden), true);
            assert.strictEqual((await rows()).length, 0);
            assert.strictEqual(await text('preview'), 'Chưa có IOC nào. Dán danh sách vào ô trên.');
            assert.strictEqual(await page.evaluate(() => document.activeElement.dataset.role), 'text');

            await fill(SUS_IP);
            await page.focus(role('text'));
            await page.keyboard.press('Control+Enter');
            await finished();
            assert.deepStrictEqual((await rows()).map((r) => r.ioc), [SUS_IP]);

            // chạy lần hai ngay trên bảng cũ (không bấm làm mới): bảng được thay hẳn
            await fill([CLEAR_IP, 'clean.example'].join('\n'));
            await start();
            await page.waitForFunction(() => /^Xong 2\/2/.test(document.querySelector('[data-role="status"]').textContent), null, { timeout: 15000 });
            assert.deepStrictEqual((await rows()).map((r) => r.ioc).sort(), [CLEAR_IP, 'clean.example'].sort());
            assert.strictEqual(await text('sort'), 'Sắp xếp: theo mức độ');
        });

        await t.test('chạy lại sau khi hủy: phản hồi muộn của lần trước không làm đổi bảng mới', async () => {
            await boot({ mutate: (a) => { scenario(a); a.hold([MAL_IP]); } });
            await open();
            await fill([MAL_IP, SUS_IP].join('\n'));
            await start();
            await page.waitForFunction(() => /Đang tra cứu 1\/2/.test(document.querySelector('[data-role="status"]').textContent), null, { timeout: 10000 });
            await page.click(role('cancel'));
            await finished();
            await fill([CLEAR_IP].join('\n'));
            await start();
            await page.waitForFunction(() => /^Xong 1\/1/.test(document.querySelector('[data-role="status"]').textContent), null, { timeout: 15000 });
            api.release(); // trả lời muộn cho MAL_IP của lần trước
            await page.waitForTimeout(300);
            assert.deepStrictEqual((await rows()).map((r) => [r.ioc, r.level]), [[CLEAR_IP, 'clear']]);
            assert.strictEqual(await text('status'), 'Xong 1/1 IOC.');
        });

        await t.test('thiếu cầu nối hoặc mô-đun đánh giá: báo rõ, khóa nút bắt đầu, không ném lỗi', async () => {
            await boot({ setup: () => { delete window.MetisBridge; } });
            await open();
            await fill(CLEAR_IP);
            assert.strictEqual(await text('preview'), 'Chưa sẵn sàng: màn tìm kiếm chưa nạp xong. Hãy tải lại trang.');
            assert.strictEqual(await page.$eval(role('start'), (n) => n.disabled), true);
            await page.focus(role('text'));
            await page.keyboard.press('Control+Enter');
            await page.waitForTimeout(100);
            assert.strictEqual(api.queries.length, 0);

            await boot({ setup: () => { delete window.MetisVerdict; } });
            await open();
            await fill(CLEAR_IP);
            assert.strictEqual(await text('preview'), 'Chưa sẵn sàng: thiếu mô-đun đánh giá. Hãy tải lại trang.');
            assert.strictEqual(await page.$eval(role('start'), (n) => n.disabled), true);
            assert.deepStrictEqual(pageErrors, []);
        });

        await t.test('màn điện thoại 390 px: hộp thoại và bảng không tràn ngang, mỗi IOC thành một thẻ có nhãn cột', async () => {
            await boot({ viewport: { width: 390, height: 780 }, mutate: scenario });
            await open();
            await fill([MAL_IP, SUS_IP, CLEAR_IP, BAD_URL].join('\n'));
            await start();
            await finished();
            const layout = await page.evaluate(() => {
                const dialog = document.querySelector('dialog.bulk-dialog').getBoundingClientRect();
                const wrap = document.querySelector('.bulk-table-wrap');
                const row = document.querySelector('[data-role="row"]');
                const rect = (node) => { const r = node.getBoundingClientRect(); return { left: r.left, right: r.right }; };
                return {
                    page: document.documentElement.scrollWidth,
                    inner: window.innerWidth,
                    dialog: { left: dialog.left, right: dialog.right },
                    wrapOverflow: wrap.scrollWidth - wrap.clientWidth,
                    theadShown: getComputedStyle(document.querySelector('.bulk-table thead')).display !== 'none',
                    rowDisplay: getComputedStyle(row).display,
                    label: getComputedStyle(row.querySelector('.bulk-cell-verdict'), '::before').content,
                    cells: Array.from(row.children).map((c) => rect(c)),
                    buttons: Array.from(document.querySelectorAll('dialog.bulk-dialog button')).filter((b) => b.offsetParent).map((b) => { const r = b.getBoundingClientRect(); return { right: r.right, text: b.textContent }; }),
                };
            });
            assert.ok(layout.page <= layout.inner, `trang tràn ngang: ${layout.page} > ${layout.inner}`);
            assert.ok(layout.dialog.left >= 0 && layout.dialog.right <= layout.inner, JSON.stringify(layout.dialog));
            assert.strictEqual(layout.wrapOverflow, 0, 'bảng không có thanh cuộn ngang');
            assert.strictEqual(layout.theadShown, false);
            assert.strictEqual(layout.rowDisplay, 'block');
            assert.strictEqual(layout.label, '"Đánh giá"');
            for (const cell of layout.cells) assert.ok(cell.left >= 0 && cell.right <= layout.inner, 'ô tràn ra ngoài màn hình');
            for (const b of layout.buttons) assert.ok(b.right <= layout.inner, `nút "${b.text}" tràn ra ngoài`);
            assert.deepStrictEqual(pageErrors, []);
        });

        assert.deepStrictEqual(pageErrors, [], 'không có lỗi JavaScript nào trong toàn bộ phiên');
    } finally {
        await browser.close();
    }
});
