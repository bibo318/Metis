'use strict';
// Giao diện "Nhiều IOC" (bulk-ioc.js) chạy trên Chromium THẬT qua Playwright: hộp thoại <dialog>, xem trước, tiến độ, hủy, bảng kết quả,
// xuất CSV/STIX, màn hẹp và nội dung độc hại đều là chuyện của DOM/CSS thật. Bộ phân loại IOC, hàm chuẩn hóa và MetisBridge là MÃ THẬT
// trích từ app.js (_app_extract.js); backend được thay bằng bản giả mô phỏng đúng hợp đồng API (từng nguồn một yêu cầu, lỗi HTTP, nguồn bị
// bỏ qua, warninglist, sighting, xuất STIX). Phần backend thật có test pytest riêng.
// Mọi kiểm tra trạng thái "đang chạy" đều giữ phản hồi của backend giả bằng một cổng (api.hold) thay vì trông vào độ trễ, để kết quả không
// phụ thuộc tốc độ máy; chờ điều kiện (waitUntil/expectText) thay vì ngủ cố định.
// Không có Playwright hay Chromium thì bài này tự bỏ qua; muốn chạy thì đặt NODE_PATH tới thư mục node_modules có `playwright`.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { CLASSIFIER_SRC, NORMALIZERS_SRC, BRIDGE_SRC } = require('./_app_extract.js');

const FRONTEND = path.join(__dirname, '..', '..', 'frontend');
const SERVED = new Set(['export-utils.js', 'verdict.js', 'warninglist.js', 'sighting.js', 'bulk-ioc.js', 'styles.css']);

// Cầu nối thật của app.js, chỉ thay các biến của closure (danh sách nguồn, quyền, khóa, chuyển tab, tìm kiếm) bằng bản cấu hình được.
// Thẻ greynoise ở tab tên miền và abuseipdb ở tab URL cố ý đặt sai chỗ: chúng không đánh giá loại đó nên bulk-ioc.js không được hỏi.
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
        { id: 'greynoise', label: 'GreyNoise', key: null },
    ],
    url: [
        { id: 'urlhaus', label: 'URLhaus', key: 'abusech' }, { id: 'threatfox', label: 'ThreatFox', key: 'abusech' },
        { id: 'virustotal', label: 'VirusTotal', key: 'vt' }, { id: 'urlscan', label: 'urlscan.io', key: 'urlscan' },
        { id: 'abuseipdb', label: 'AbuseIPDB', key: 'abuseipdb' },
    ],
    hash: [
        { id: 'malwarebazaar', label: 'MalwareBazaar', key: 'abusech' }, { id: 'threatfox', label: 'ThreatFox', key: 'abusech' },
        { id: 'virustotal', label: 'VirusTotal', key: 'vt' },
    ],
};
window.__access = () => true;
window.__keys = () => ({ vt_key: 'VTKEY', abusech_key: 'ABKEY', github_repos: ['a/b'], misp_verify_ssl: true });
window.__opened = [];
window.__notes = [];
window.showNotification = (message) => window.__notes.push(message);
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
const omitted = (sources) => Object.fromEntries(sources.map((s) => [s, null]));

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
const BOM = String.fromCharCode(0xfeff); // viết thế này để mã nguồn không chứa ký tự vô hình
const MIN = 60 * 1000;
const HOUR = 60 * MIN;
const iso = (ms) => new Date(ms).toISOString().replace(/\.\d+Z$/, 'Z');

// ── Backend giả ───────────────────────────────────────────────────────────────

function makeApi() {
    const api = {
        queries: [], warnCalls: [], sightCalls: [], exports: [],
        inflight: new Map(), peakIocs: 0,
        plans: {}, // giá trị -> { nguồn -> dữ liệu | {__status, __detail|__body|__raw} | {__body200} | {__abort} | null (bị máy chủ bỏ qua) }
        gate: null, gateFor: null, stixGate: null, warnGate: null, sightGate: null, huntGate: null, hunts: [], huntStatus: 200, huntReply: null,
        warn: {}, sightings: {}, warnStatus: 200, sightStatus: 200, stixStatus: 200,
    };
    // Giữ mọi yêu cầu truy vấn (của các giá trị trong `values`, hoặc tất cả) cho tới khi api.release().
    api.hold = (values) => {
        api.gateFor = values ? new Set(values) : null;
        let release;
        api.gate = new Promise((resolve) => { release = resolve; });
        api.release = () => { api.gate = null; release(); };
    };
    api.holdStix = () => {
        let release;
        api.stixGate = new Promise((resolve) => { release = resolve; });
        api.releaseStix = () => { api.stixGate = null; release(); };
    };
    // Giữ phản hồi warninglist: nguồn đã trả lời nhưng IOC phải chờ ngữ cảnh (tối đa 1,5 giây) trước khi chấm điểm.
    api.holdWarn = () => {
        let release;
        api.warnGate = new Promise((resolve) => { release = resolve; });
        api.releaseWarn = () => { api.warnGate = null; release(); };
    };
    api.holdHunt = () => {
        let release;
        api.huntGate = new Promise((resolve) => { release = resolve; });
        api.releaseHunt = () => { api.huntGate = null; release(); };
    };
    // Giả lập POST /api/export/hunt: trả gói gồm văn bản có chứa chính các IOC nhận được để test đọc lại nội dung tệp tải về.
    api.handleHunt = async (route) => {
        const body = JSON.parse(route.request().postData() || '{}');
        api.hunts.push(body);
        try {
            if (api.huntGate) await api.huntGate;
            if (api.huntStatus !== 200) {
                return await route.fulfill({ status: api.huntStatus, contentType: 'application/json', body: JSON.stringify({ detail: 'Máy chủ không tạo được truy vấn.' }) });
            }
            const reply = api.huntReply || {
                format: body.format, accepted: body.indicators.length, skipped: [], queries: [{ id: 'ip-1' }],
                text: `## Metis - gói săn tìm: ${body.format}\n${body.indicators.join('\n')}\n`,
            };
            return await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(reply) });
        } catch (_) {
            return undefined; // trang đã chuyển đi khi yêu cầu còn bị giữ
        }
    };
    // Giữ phản hồi "đã thấy trong mạng": máy chủ này chậm hoặc treo thì bảng vẫn phải báo đúng trạng thái từng hàng.
    api.holdSight = () => {
        let release;
        api.sightGate = new Promise((resolve) => { release = resolve; });
        api.releaseSight = () => { api.sightGate = null; release(); };
    };
    api.handleQuery = async (route) => {
        const req = route.request();
        const type = new URL(req.url()).pathname.split('/').pop();
        const body = JSON.parse(req.postData() || '{}');
        const value = body.indicator;
        const source = (body.sources || [])[0];
        api.queries.push({ type, value, source, body, method: req.method(), contentType: req.headers()['content-type'] || '' });
        api.inflight.set(value, (api.inflight.get(value) || 0) + 1);
        api.peakIocs = Math.max(api.peakIocs, [...api.inflight.values()].filter((n) => n > 0).length);
        try {
            if (api.gate && (!api.gateFor || api.gateFor.has(value))) await api.gate;
            const plan = (api.plans[value] || {})[source];
            const reply = plan === undefined ? CLEAN[source] : plan;
            if (reply && reply.__abort) return await route.abort();
            if (reply && reply.__status) {
                if (reply.__raw !== undefined) return await route.fulfill({ status: reply.__status, contentType: 'text/html', body: reply.__raw });
                const payload = reply.__body !== undefined ? reply.__body : { detail: reply.__detail || 'lỗi' };
                return await route.fulfill({ status: reply.__status, contentType: 'application/json', body: JSON.stringify(payload) });
            }
            if (reply && Object.prototype.hasOwnProperty.call(reply, '__body200')) {
                return await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(reply.__body200) });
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
    api.handleWarninglist = async (route) => {
        const body = JSON.parse(route.request().postData() || '{}');
        api.warnCalls.push(body.values);
        try {
            if (api.warnGate) await api.warnGate;
            if (api.warnStatus !== 200) return await route.fulfill({ status: api.warnStatus, contentType: 'application/json', body: '{"detail":"x"}' });
            const results = Object.fromEntries(body.values.map((v) => [v, api.warn[v] || { type: 'ip', matches: [], suppressed: [] }]));
            return await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ results, loaded: 5, total: 5 }) });
        } catch (_) {
            return undefined; // trang đã chuyển đi khi yêu cầu còn bị giữ
        }
    };
    api.handleSighting = async (route) => {
        const body = JSON.parse(route.request().postData() || '{}');
        api.sightCalls.push(body.values);
        try {
            if (api.sightGate) await api.sightGate;
            if (api.sightStatus !== 200) return await route.fulfill({ status: api.sightStatus, contentType: 'application/json', body: '{"detail":"x"}' });
            const summaries = Object.fromEntries(body.values.map((v) => [v,
                api.sightings[v] || { value: v, type: 'ip', count: 0, first_seen: null, last_seen: null, recent: [] }]));
            return await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ summaries }) });
        } catch (_) {
            return undefined; // trang đã chuyển đi khi yêu cầu còn bị giữ
        }
    };
    api.handleStix = async (route) => {
        api.exports.push(JSON.parse(route.request().postData() || '{}'));
        try {
            if (api.stixGate) await api.stixGate;
            if (api.stixStatus !== 200) {
                return await route.fulfill({ status: api.stixStatus, contentType: 'application/json', body: JSON.stringify({ detail: 'Máy chủ không tạo được tệp STIX.' }) });
            }
            return await route.fulfill({
                status: 200, contentType: 'application/stix+json',
                headers: { 'Content-Disposition': 'attachment; filename="metis_export.stix2.json"' }, body: '{"objects":[]}',
            });
        } catch (_) {
            return undefined; // trang đã chuyển đi khi yêu cầu còn bị giữ
        }
    };
    return api;
}

// ── Kịch bản thường dùng ──────────────────────────────────────────────────────

const MAL_IP = '203.0.113.66'; // Feodo (tín hiệu cứng) + VirusTotal 40/2
const SUS_IP = '203.0.113.77'; // chỉ VirusTotal 3 engine: điểm 0,475 → đáng ngờ
const WEAK_IP = '203.0.113.88'; // chỉ VirusTotal 1 engine: tín hiệu yếu
const CLEAR_IP = '203.0.113.5';
const DEAD_IP = '203.0.113.8'; // mọi nguồn lỗi 500
const PART_IP = '203.0.113.9'; // VirusTotal lỗi 429, các nguồn khác sạch
const BAD_URL = 'http://bad.example/p.exe';
const SHA384 = 'd'.repeat(96); // STIX không có kiểu băm 384 bit
const PRIVATE_IP = '10.0.0.7';
const RFC1918 = { type: 'ip', suppressed: [], matches: [{ list: 'rfc1918', label: 'Mạng riêng (RFC 1918)', kind: 'benign', text: 'Địa chỉ không định tuyến' }] };

function scenario(api) {
    api.plans[MAL_IP] = { virustotal: vtp(40, 2), feodotracker: FEODO_HIT };
    api.plans[SUS_IP] = { virustotal: vtp(3, 0) };
    api.plans[WEAK_IP] = { virustotal: vtp(1, 0) };
    api.plans[DEAD_IP] = failing(IP_SOURCES, 500, 'Hết hạn mức');
    api.plans[PART_IP] = { virustotal: { __status: 429, __detail: 'Hết hạn mức VirusTotal' } };
    api.plans[BAD_URL] = { urlhaus: { source: 'URLhaus', url: BAD_URL, status: 'online', threat: 'malware_download' } };
    api.plans[MD5] = { malwarebazaar: { query_status: 'ok', data: [{ signature: 'AgentTesla', sha256_hash: 'a' }] } };
}
const FULL_LIST = [CLEAR_IP, MAL_IP, DEAD_IP, SUS_IP, PART_IP, 'clean.example', BAD_URL, MD5].join('\n');
const FULL_ORDER = [CLEAR_IP, MAL_IP, DEAD_IP, SUS_IP, PART_IP, 'clean.example', BAD_URL, MD5];

test('bulk-ioc.js trên Chromium thật', { timeout: 540000 }, async (t) => {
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
            if (url.pathname === '/api/export/hunt') return api.handleHunt(route);
            const name = url.pathname.slice(1);
            if (url.pathname === '/') return route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', body: PAGE });
            if (SERVED.has(name)) {
                const type = name.endsWith('.css') ? 'text/css' : 'application/javascript';
                return route.fulfill({ status: 200, contentType: `${type}; charset=utf-8`, body: fs.readFileSync(path.join(FRONTEND, name), 'utf8') });
            }
            return route.fulfill({ status: 404, body: 'not found' });
        });

        // Mỗi kịch bản bắt đầu từ trang mới (mô-đun giữ trạng thái trong trang), backend giả mới và localStorage trống.
        const boot = async ({ viewport, mutate, setup } = {}) => {
            api = makeApi();
            if (mutate) mutate(api);
            await page.setViewportSize(viewport || { width: 1200, height: 900 });
            await page.goto('http://metis.test/');
            // Gỡ lỗi theo phông: BULK_UI_FONT="'Liberation Sans'" ép phông giao diện (máy CI không có Inter nên rơi về phông hệ thống).
            if (process.env.BULK_UI_FONT) await page.addStyleTag({ content: `:root { --font-ui: ${process.env.BULK_UI_FONT}; }` });
            await page.evaluate(() => { try { localStorage.clear(); } catch (_) { /* bỏ qua */ } });
            if (setup) await page.evaluate(setup);
        };
        const role = (name) => `[data-role="${name}"]`;
        const open = async () => {
            await page.click('#btn-bulk');
            await page.waitForSelector('dialog.bulk-dialog[open]');
        };
        const waitUntil = async (predicate, message, timeout = 10000) => {
            const end = Date.now() + timeout;
            while (Date.now() < end) {
                if (await predicate()) return;
                await sleep(20);
            }
            assert.fail(`quá thời gian chờ: ${message}`);
        };
        const text = (name) => page.$eval(role(name), (node) => node.textContent);
        // Chờ nội dung đạt giá trị mong đợi (bộ đếm gõ phím gộp 150 ms) rồi mới khẳng định, để lỗi báo đúng giá trị thật.
        const expectText = async (name, expected, message) => {
            try {
                await page.waitForFunction(([sel, want]) => (document.querySelector(sel) || {}).textContent === want, [role(name), expected], { timeout: 5000 });
            } catch (_) { /* assert bên dưới báo giá trị thật */ }
            assert.strictEqual(await text(name), expected, message);
        };
        const fill = async (value) => {
            await page.fill(role('text'), value);
            await sleep(200); // qua thời gian gộp phím; chỗ nào cần đúng giá trị thì dùng expectText
        };
        // Ghi lại mọi chữ trạng thái từng được vẽ (đọc từ các nút văn bản được thêm vào, không đọc textContent lúc callback chạy: khi chữ đổi
        // liên tiếp trong một lượt xử lý thì callback chỉ còn thấy chữ cuối).
        const watchStatus = () => page.evaluate(() => {
            window.__statuses = [];
            const status = document.querySelector('[data-role="status"]');
            new MutationObserver((records) => {
                for (const record of records) window.__statuses.push(Array.from(record.addedNodes).map((node) => node.textContent).join(''));
            }).observe(status, { childList: true, characterData: true, subtree: true });
        });
        // Đặt thẳng một giá trị rất lớn rồi phát sự kiện input. page.fill dùng Input.insertText: với hàng chục nghìn dòng, Chromium chèn từng đoạn
        // văn bản một nên thời gian và bộ nhớ tăng theo bậc hai (hàng phút, hàng GB). Đó là chuyện của trình duyệt chứ không phải của mô-đun.
        const setValue = (value) => page.$eval(role('text'), (node, v) => {
            node.value = v;
            node.dispatchEvent(new Event('input', { bubbles: true }));
        }, value);
        const start = () => page.click(role('start'));
        const finished = () => page.waitForFunction(
            () => /^(Xong|Đã hủy|Đã dừng)/.test((document.querySelector('[data-role="status"]') || {}).textContent || ''), null, { timeout: 20000 });
        const rows = () => page.$$eval(role('row'), (trs) => trs.map((tr) => ({
            index: tr.dataset.index,
            level: tr.dataset.level,
            status: tr.dataset.status,
            ioc: tr.querySelector('.bulk-ioc').textContent,
            iocTitle: tr.querySelector('.bulk-ioc').title,
            type: tr.querySelector('.bulk-type').textContent,
            badge: tr.querySelector('.bulk-badge').textContent,
            badgeLevel: tr.querySelector('.bulk-badge').dataset.level,
            spinner: !!tr.querySelector('.bulk-spinner'),
            summary: tr.querySelector('.bulk-summary').textContent,
            summaryTitle: tr.querySelector('.bulk-summary').title,
            meta: (tr.querySelector('.bulk-meta') || {}).textContent || '',
            metaTitle: (tr.querySelector('.bulk-meta') || {}).title || '',
            net: tr.querySelector('.bulk-cell-net').textContent.trim(),
            netTitle: (tr.querySelector('.bulk-seen') || {}).title || '',
            cellLabels: Array.from(tr.children).map((td) => td.dataset.label),
        })));
        const run = async (list, mutate) => {
            await boot({ mutate });
            await open();
            await fill(list);
            await start();
            await finished();
        };
        const stixDone = () => page.waitForFunction(
            () => /^Đã xuất/.test((document.querySelector('[data-role="export-status"]') || {}).textContent || ''), null, { timeout: 10000 });
        const dialogClosed = () => page.waitForSelector('dialog.bulk-dialog:not([open])', { state: 'attached' });

        // Chạy riêng vài ca khi sửa test: BULK_UI_ONLY='phần tên ca' node --test tests/js/bulk_ui.test.js (không đặt thì chạy hết).
        if (process.env.BULK_UI_ONLY) {
            const only = new RegExp(process.env.BULK_UI_ONLY);
            const runSubtest = t.test.bind(t);
            t.test = (name, ...rest) => (only.test(name) ? runSubtest(name, ...rest) : Promise.resolve());
        }
        // Bọc MetisVerdict.compute để thấy chính xác bulk-ioc.js đưa gì vào bộ đánh giá (kết quả từng nguồn và ngữ cảnh warninglist).
        // Hàm này chạy trong trang (page.evaluate) nên không được dùng biến bên ngoài.
        const spyCompute = () => {
            window.__compute = [];
            const original = window.MetisVerdict.compute;
            window.MetisVerdict.compute = function (results, options) {
                window.__compute.push({ results: JSON.parse(JSON.stringify(results)), options: JSON.parse(JSON.stringify(options || {})) });
                return original.apply(this, arguments);
            };
        };
        const computeCalls = () => page.evaluate(() => window.__compute);
        // Ghi lại mọi hẹn giờ và mọi lần hủy hẹn giờ, để kiểm tra hẹn giờ chờ ngữ cảnh (1,5 giây) mà không dựa vào tốc độ máy.
        const spyTimers = () => {
            window.__timers = [];
            window.__cleared = [];
            const realSet = window.setTimeout;
            window.setTimeout = function (fn, ms) {
                const id = realSet.apply(this, arguments);
                window.__timers.push({ id, ms });
                return id;
            };
            const realClear = window.clearTimeout;
            window.clearTimeout = function (id) {
                window.__cleared.push(id);
                return realClear.apply(this, arguments);
            };
        };

        await t.test('mở bằng nút: ô nhập được focus, phần tử ẩn thật sự không hiện, thuộc tính trợ năng đủ; Escape và bấm ra ngoài đóng; mở lại vẫn giữ nội dung', async () => {
            await boot();
            assert.strictEqual(await page.$('dialog.bulk-dialog'), null, 'hộp thoại chỉ được dựng khi mở lần đầu');
            await open();
            assert.strictEqual(await page.evaluate(() => document.activeElement && document.activeElement.dataset.role), 'text');
            await expectText('preview', 'Chưa có IOC nào. Dán danh sách vào ô trên.');
            for (const name of ['output', 'cancel', 'notice', 'skipped']) {
                assert.strictEqual(await page.isVisible(role(name)), false, `${name} phải thật sự ẩn (CSS không được ghi đè thuộc tính hidden)`);
            }
            assert.strictEqual(await page.isVisible(role('start')), true);

            const aria = await page.evaluate(() => {
                const dialog = document.querySelector('dialog.bulk-dialog');
                const textarea = dialog.querySelector('[data-role="text"]');
                const described = document.getElementById(textarea.getAttribute('aria-describedby'));
                return {
                    title: document.getElementById(dialog.getAttribute('aria-labelledby')).textContent,
                    label: textarea.labels[0] && textarea.labels[0].textContent,
                    describedRole: described && described.getAttribute('role'),
                    closeLabel: dialog.querySelector('[data-role="close"]').getAttribute('aria-label'),
                    noticeRole: dialog.querySelector('[data-role="notice"]').getAttribute('role'),
                    buttonTypes: Array.from(dialog.querySelectorAll('button')).map((b) => b.type),
                    tlp: Array.from(dialog.querySelectorAll('[data-role="tlp"] option')).map((o) => o.value),
                    scope: dialog.querySelector('[data-role="scope"]').value,
                    sightingsType: dialog.querySelector('[data-role="sightings"]').type,
                    sightingsChecked: dialog.querySelector('[data-role="sightings"]').checked,
                    caption: dialog.querySelector('caption') && dialog.querySelector('caption').textContent,
                    lastHead: dialog.querySelector('thead th:last-child').getAttribute('aria-label'),
                    statusRole: dialog.querySelector('[data-role="status"]').getAttribute('role'),
                    exportStatusRole: dialog.querySelector('[data-role="export-status"]').getAttribute('role'),
                    rows: dialog.querySelector('[data-role="text"]').rows,
                };
            });
            assert.deepStrictEqual(aria, {
                title: 'Tra cứu nhiều IOC', label: 'Danh sách IOC', describedRole: 'status', closeLabel: 'Đóng', noticeRole: 'alert',
                buttonTypes: Array(aria.buttonTypes.length).fill('button'), tlp: ['', 'white', 'green', 'amber', 'red'], scope: 'flagged',
                sightingsType: 'checkbox', sightingsChecked: false, caption: 'Kết quả tra cứu nhiều IOC', lastHead: 'Hành động',
                statusRole: 'status', exportStatusRole: 'status', rows: 7,
            });
            assert.ok(aria.buttonTypes.length >= 6, `đủ các nút: ${aria.buttonTypes.length}`);

            // Chưa nhập gì thì Bắt đầu chỉ báo, không gọi nguồn nào.
            await start();
            assert.strictEqual(await page.isVisible(role('notice')), true);
            assert.strictEqual(await text('notice'), 'Chưa có IOC hợp lệ nào để tra cứu.');
            assert.strictEqual(api.queries.length, 0);

            // Enter thường chỉ xuống dòng; Ctrl/Cmd+Enter mới bắt đầu (kiểm tra ở ca "làm mới").
            await fill(CLEAR_IP);
            await page.focus(role('text'));
            await page.keyboard.press('Enter');
            assert.strictEqual(await page.$eval(role('text'), (n) => n.value), `${CLEAR_IP}\n`);
            await sleep(150);
            assert.strictEqual(api.queries.length, 0, 'Enter thường không bắt đầu tra cứu');

            // Gọi mở khi đã mở là không sao (không ném lỗi showModal).
            await page.evaluate(() => { window.MetisBulk.open(); window.MetisBulk.open(); });
            assert.strictEqual(await page.$$eval('dialog.bulk-dialog[open]', (d) => d.length), 1);

            await page.keyboard.press('Escape');
            await dialogClosed();
            await open();
            assert.strictEqual(await page.$eval(role('text'), (n) => n.value), `${CLEAR_IP}\n`, 'đóng hộp thoại không làm mất danh sách');

            // bấm ra ngoài hộp (vùng nền) cũng đóng; bấm trong hộp thì không
            await page.click(role('preview'));
            assert.strictEqual(await page.$eval('dialog.bulk-dialog', (d) => d.open), true, 'bấm trong hộp không đóng');
            await page.mouse.click(5, 5);
            await dialogClosed();
            await open();
            await page.click('.bulk-close');
            await dialogClosed();
            assert.deepStrictEqual(pageErrors, []);
        });

        await t.test('xem trước: đếm theo loại, trùng, bỏ qua; liệt kê mục bỏ qua và nguồn sẽ hỏi cho từng loại; báo vượt giới hạn và đầu vào quá dài', async () => {
            await boot();
            await open();
            await fill([CLEAR_IP, CLEAR_IP, 'evil[.]example', 'hello', 'AS13335', 'hxxp://bad[.]example/x', MD5].join('\n'));
            await expectText('preview', '4 IOC hợp lệ: 1 ip · 1 tên miền · 1 url · 1 hash · 1 trùng (đã gộp) · 2 mục bị bỏ qua');
            assert.strictEqual(await page.isVisible(role('skipped')), true);
            assert.strictEqual(await page.$eval(`${role('skipped')} summary`, (n) => n.textContent), 'Xem 2 mục bị bỏ qua');
            const skipped = await page.$$eval(`${role('skipped')} li`, (items) => items.map((li) => li.textContent));
            assert.deepStrictEqual(skipped, ['hello — không phải IP, tên miền, URL hay hash', 'AS13335 — ASN/CIDR/bộ lọc hạ tầng: chưa hỗ trợ ở đây']);
            // chỉ nguồn có tham gia đánh giá loại đó; Shodan/urlscan và các thẻ đặt sai chỗ (GreyNoise ở tên miền, AbuseIPDB ở URL) bị loại
            await expectText('sources',
                'Nguồn sẽ hỏi · IP: VirusTotal, Feodo Tracker, AbuseIPDB, GreyNoise, ThreatFox, Criminal IP'
                + ' · Tên miền: VirusTotal, ThreatFox, Criminal IP · URL: URLhaus, ThreatFox, VirusTotal · Hash: MalwareBazaar, ThreatFox, VirusTotal');
            assert.strictEqual(api.queries.length, 0, 'xem trước không gọi nguồn nào');

            await fill('');
            await expectText('preview', 'Chưa có IOC nào. Dán danh sách vào ô trên.');
            assert.strictEqual(await page.isVisible(role('skipped')), false);
            assert.strictEqual(await text('sources'), '');

            const sixty = Array.from({ length: 60 }, (_, i) => `203.0.113.${i + 1}`).join(' ');
            await fill(sixty);
            await expectText('preview', '50 IOC hợp lệ: 50 ip · 10 IOC vượt giới hạn 50 nên sẽ không được tra cứu');

            // Danh sách bỏ qua chỉ hiện 20 mục đầu, phần còn lại gộp thành một dòng.
            await fill(Array.from({ length: 25 }, (_, i) => `word${i + 1}`).join('\n'));
            await expectText('preview', '0 IOC hợp lệ · 25 mục bị bỏ qua');
            assert.strictEqual(await page.$eval(`${role('skipped')} summary`, (n) => n.textContent), 'Xem 25 mục bị bỏ qua');
            const items = await page.$$eval(`${role('skipped')} li`, (nodes) => nodes.map((li) => li.textContent));
            assert.strictEqual(items.length, 21);
            assert.strictEqual(items[19], 'word20 — không phải IP, tên miền, URL hay hash');
            assert.strictEqual(items[20], '… và 5 mục khác');

            // Dán cả một tệp lớn: chỉ đọc phần đầu và nói rõ.
            await setValue(`${CLEAR_IP}\n`.repeat(20000));
            await page.waitForFunction(() => /chỉ đọc phần đầu$/.test(document.querySelector('[data-role="preview"]').textContent), null, { timeout: 5000 });
            assert.match(await text('preview'), /^1 IOC hợp lệ: 1 ip · \d+ trùng \(đã gộp\) · danh sách quá dài, chỉ đọc phần đầu$/);
        });

        await t.test('tra cứu: trạng thái đang chạy rõ ràng, mỗi nguồn một yêu cầu đúng dạng, đúng 2 IOC cùng lúc, nhãn đúng, tự xếp theo mức độ khi xong', async () => {
            await boot({ mutate: (a) => { scenario(a); a.hold(); } }); // giữ mọi phản hồi để trạng thái "đang chạy" không phụ thuộc tốc độ máy
            await open();
            await fill(FULL_LIST);
            await expectText('preview', '8 IOC hợp lệ: 5 ip · 1 tên miền · 1 url · 1 hash');
            await start();
            await waitUntil(() => api.peakIocs >= 2, 'chưa có 2 IOC cùng được hỏi');
            await sleep(250); // nếu giới hạn song song bị nâng lên thì IOC thứ ba đã kịp bắt đầu
            assert.strictEqual(api.peakIocs, 2, 'đúng 2 IOC được hỏi song song');

            // đang chạy: ô nhập và nút làm mới khóa, nút hủy hiện, bảng theo thứ tự nhập, hàng chờ/đang chạy có chữ riêng
            assert.strictEqual(await page.$eval(role('text'), (n) => n.disabled), true);
            assert.strictEqual(await page.$eval(role('clear'), (n) => n.disabled), true);
            assert.strictEqual(await page.$eval(role('start'), (n) => n.disabled), true);
            assert.strictEqual(await page.isVisible(role('cancel')), true);
            assert.strictEqual(await page.$eval(role('cancel'), (n) => n.disabled), false);
            assert.strictEqual(await page.$eval(role('export-csv'), (n) => n.disabled), true, 'chưa xong thì chưa xuất');
            assert.strictEqual(await page.$eval(role('export-stix'), (n) => n.disabled), true);
            assert.strictEqual(await text('sort'), 'Sắp xếp: theo thứ tự nhập');
            assert.strictEqual(await text('status'), 'Đang tra cứu 0/8…');
            assert.strictEqual(await page.$eval(role('progress'), (n) => `${n.value}/${n.max}`), '0/8');
            assert.strictEqual(await page.$eval('#btn-bulk', (b) => b.dataset.state), 'running');
            assert.strictEqual(await page.$eval('#btn-bulk', (b) => b.title), 'Đang tra cứu 0/8 IOC: bấm để xem tiến độ');
            const during = await rows();
            assert.deepStrictEqual(during.map((r) => r.ioc), FULL_ORDER);
            assert.deepStrictEqual(during.map((r) => r.status), ['running', 'running', ...Array(6).fill('pending')]);
            assert.deepStrictEqual(during.map((r) => r.level), ['running', 'running', ...Array(6).fill('pending')]);
            assert.deepStrictEqual(during.map((r) => r.badge), ['Đang tra cứu…', 'Đang tra cứu…', ...Array(6).fill('Chờ')]);
            assert.deepStrictEqual(during.map((r) => r.spinner), [true, true, ...Array(6).fill(false)]);
            assert.deepStrictEqual(during.map((r) => r.summary), ['Đang hỏi các nguồn…', 'Đang hỏi các nguồn…', ...Array(6).fill('Đang chờ đến lượt.')]);
            assert.ok(during.every((r) => r.summaryTitle === r.summary && r.iocTitle === r.ioc), 'chữ bị cắt vẫn đọc được qua gợi ý');
            assert.deepStrictEqual(during[0].cellLabels, ['IOC', 'Loại', 'Đánh giá', 'Tín hiệu', 'Mạng', '']);
            api.release();
            await finished();

            assert.strictEqual(api.peakIocs, 2, 'đúng 2 IOC được hỏi song song');
            assert.strictEqual(api.queries.length, 5 * 6 + 3 + 3 + 3);
            for (const q of api.queries) {
                assert.strictEqual(q.method, 'POST');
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
            assert.deepStrictEqual(table.map((r) => r.badgeLevel), table.map((r) => r.level));
            assert.deepStrictEqual(table.map((r) => r.status), Array(8).fill('done'));
            assert.deepStrictEqual(table.map((r) => r.badge),
                ['Độc hại', 'Độc hại', 'Độc hại', 'Đáng ngờ', 'Không đủ dữ liệu', 'Chưa thấy dấu hiệu', 'Chưa thấy dấu hiệu', 'Chưa thấy dấu hiệu']);
            assert.deepStrictEqual(table.map((r) => r.type), ['IP', 'Hash', 'URL', 'IP', 'IP', 'IP', 'IP', 'Tên miền']);
            assert.ok(table.every((r) => !r.spinner));
            assert.ok(table[0].summary.includes('Feodo') && table[0].summary.includes('VirusTotal'), table[0].summary);
            assert.strictEqual(table[0].meta, '6/6 nguồn có dữ liệu');
            assert.strictEqual(table[4].summary, 'Chưa nguồn nào trả về dữ liệu dùng được');
            assert.strictEqual(table[4].meta, '0/6 nguồn có dữ liệu · 6 lỗi');
            assert.ok(table[4].metaTitle.includes('VirusTotal: Hết hạn mức'), table[4].metaTitle);
            assert.strictEqual(table[4].metaTitle.split('\n').length, 6, 'mỗi nguồn lỗi một dòng trong gợi ý');
            assert.strictEqual(table[6].meta, '5/6 nguồn có dữ liệu · 1 lỗi');
            assert.strictEqual(table[6].metaTitle, 'VirusTotal: Hết hạn mức VirusTotal');
            assert.strictEqual(await text('status'), 'Xong 8/8 IOC. 3 độc hại · 1 đáng ngờ · 2 IOC có nguồn lỗi.');
            assert.strictEqual(await text('sort'), 'Sắp xếp: theo mức độ');
            assert.strictEqual(await page.$eval(role('progress'), (n) => `${n.value}/${n.max}`), '8/8');
            assert.strictEqual(await page.$eval('#btn-bulk', (b) => b.dataset.state), undefined);

            // sau khi xong: ô nhập mở lại, hủy ẩn, xuất bật
            assert.strictEqual(await page.$eval(role('text'), (n) => n.disabled), false);
            assert.strictEqual(await page.$eval(role('clear'), (n) => n.disabled), false);
            assert.strictEqual(await page.$eval(role('start'), (n) => n.disabled), false);
            assert.strictEqual(await page.isVisible(role('cancel')), false);
            assert.strictEqual(await page.$eval(role('export-csv'), (n) => n.disabled), false);
            assert.strictEqual(await page.$eval(role('export-stix'), (n) => n.disabled), false);

            // nút sắp xếp: đổi qua lại, và lựa chọn của người dùng được giữ
            await page.click(role('sort'));
            assert.strictEqual(await text('sort'), 'Sắp xếp: theo thứ tự nhập');
            assert.deepStrictEqual((await rows()).map((r) => r.ioc), FULL_ORDER);
            await page.click(role('sort'));
            assert.deepStrictEqual((await rows()).map((r) => r.ioc), [MAL_IP, MD5, BAD_URL, SUS_IP, DEAD_IP, CLEAR_IP, PART_IP, 'clean.example']);

            // tiêu đề bảng và vùng trạng thái hỗ trợ trình đọc màn hình
            assert.deepStrictEqual(await page.$$eval('.bulk-table th', (ths) => ths.map((th) => th.scope)), ['col', 'col', 'col', 'col', 'col', 'col']);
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

        await t.test('lỗi nguồn: lý do lấy từ detail (cắt ngắn), dùng mã HTTP khi không có detail hợp lệ, phản hồi không phải đối tượng JSON không tính là lỗi', async () => {
            const ODD_IP = '203.0.113.10';
            await run([CLEAR_IP, ODD_IP].join('\n'), (a) => {
                a.plans[CLEAR_IP] = {
                    virustotal: null, // máy chủ bỏ qua: không có khóa trong phản hồi
                    abuseipdb: { __body200: null }, // phản hồi 200 nhưng thân là JSON null: không có dữ liệu, không phải lỗi
                    feodotracker: { __status: 502, __body: { detail: { msg: 'không phải chuỗi' } } }, // detail không phải chuỗi
                    greynoise: { __status: 503, __detail: 'y'.repeat(500) }, // detail quá dài
                    criminalip: { __status: 504, __raw: '<html>Bad gateway</html>' }, // thân không phải JSON
                    threatfox: { __status: 500, __detail: 'Hết hạn mức ThreatFox' },
                };
                a.plans[ODD_IP] = {
                    virustotal: { __body200: { virustotal: null } }, // khóa có mặt nhưng giá trị null
                    abuseipdb: { __body200: [] }, // thân là mảng, không phải đối tượng
                    threatfox: { __body200: { greynoise: CLEAN.greynoise } }, // thân đúng dạng nhưng không có khóa của chính nguồn đã hỏi
                };
            });
            const odd = (await rows()).find((r) => r.ioc === ODD_IP);
            assert.strictEqual(odd.level, 'clear');
            assert.strictEqual(odd.meta, '3/3 nguồn có dữ liệu', 'ba nguồn trả về dữ liệu không dùng được thì coi như vắng mặt, không tính là lỗi');
            assert.strictEqual(odd.metaTitle, '');
            const row = (await rows()).find((r) => r.ioc === CLEAR_IP);
            assert.strictEqual(row.level, 'insufficient');
            assert.strictEqual(row.meta, '0/4 nguồn có dữ liệu · 4 lỗi', 'VirusTotal và AbuseIPDB không có dữ liệu nhưng cũng không phải lỗi');
            const lines = row.metaTitle.split('\n');
            assert.strictEqual(lines.length, 4);
            const byName = Object.fromEntries(lines.map((l) => [l.slice(0, l.indexOf(': ')), l.slice(l.indexOf(': ') + 2)]));
            assert.strictEqual(byName['Feodo Tracker'], 'HTTP 502');
            assert.strictEqual(byName['Criminal IP'], 'HTTP 504');
            assert.strictEqual(byName.ThreatFox, 'Hết hạn mức ThreatFox');
            assert.ok(byName.GreyNoise.startsWith('yyyyyyyy') && byName.GreyNoise.length <= 200, `detail dài phải bị cắt: ${byName.GreyNoise.length}`);
            assert.ok(byName.GreyNoise.endsWith('…'), byName.GreyNoise.slice(-20));
        });

        await t.test('hủy giữa chừng: yêu cầu đang bay bị ngắt, IOC chưa tới lượt thành "Đã hủy", IOC đã xong giữ kết quả; xuất vẫn dùng được cho phần đã xong', async () => {
            await boot({ mutate: (a) => { scenario(a); a.hold([SUS_IP, DEAD_IP, PART_IP, 'clean.example', BAD_URL, MD5]); } });
            await open();
            await fill([MAL_IP, SUS_IP, DEAD_IP, PART_IP, 'clean.example', BAD_URL, MD5].join('\n'));
            await watchStatus();
            await start();
            await page.waitForFunction(() => /Đang tra cứu 1\/7/.test(document.querySelector('[data-role="status"]').textContent), null, { timeout: 10000 });
            const before = api.queries.length;
            await page.click(role('cancel'));
            await finished();
            // Hủy ngắt các yêu cầu đang bay nên mọi thứ dừng ngay trong cùng một lượt xử lý; chữ "Đang hủy…" vẫn phải được vẽ trước khi bảng chốt lại.
            assert.ok((await page.evaluate(() => window.__statuses)).includes('Đang hủy… 1 độc hại.'), 'đã từng báo "Đang hủy…" (kèm số IOC độc hại đã có) trong lúc chờ dừng');
            assert.strictEqual(await text('status'), 'Đã hủy: 1/7 IOC đã có kết quả. 1 độc hại.');
            const table = await rows();
            assert.strictEqual(table.find((r) => r.ioc === MAL_IP).level, 'malicious', 'IOC đã xong giữ kết quả');
            assert.deepStrictEqual(table.filter((r) => r.ioc !== MAL_IP).map((r) => r.level), Array(6).fill('cancelled'));
            assert.deepStrictEqual(table.filter((r) => r.ioc !== MAL_IP).map((r) => r.badge), Array(6).fill('Đã hủy'));
            assert.deepStrictEqual(table.filter((r) => r.ioc !== MAL_IP).map((r) => r.summary), Array(6).fill('Đã hủy trước khi xong.'));
            await sleep(150);
            assert.ok(api.queries.length - before <= 12, 'sau khi hủy không bắt đầu IOC mới');
            api.release(); // nhả các yêu cầu đang giữ: không được làm đổi bảng
            await sleep(300);
            assert.deepStrictEqual((await rows()).map((r) => r.level), table.map((r) => r.level));
            assert.strictEqual(await page.$eval(role('text'), (n) => n.disabled), false);
            assert.strictEqual(await page.isVisible(role('cancel')), false);
            assert.strictEqual(await page.$eval(role('progress'), (n) => `${n.value}/${n.max}`), '7/7');

            // kết quả đã có vẫn xuất được: CSV có đủ 7 dòng (hàng hủy để trống), STIX chỉ gồm IOC đã xong
            assert.strictEqual(await page.$eval(role('export-csv'), (n) => n.disabled), false);
            const [download] = await Promise.all([page.waitForEvent('download'), page.click(role('export-csv'))]);
            const csv = parseCsv(fs.readFileSync(await download.path(), 'utf8').slice(1));
            assert.strictEqual(csv.length, 8);
            const cancelledRows = csv.slice(1).filter((cells) => cells[2] === 'cancelled');
            assert.strictEqual(cancelledRows.length, 6);
            assert.ok(cancelledRows.every((cells) => cells[3] === 'Đã hủy' && cells[4] === '' && cells[10] === ''), 'hàng hủy không có điểm hay tóm tắt');
            await page.selectOption(role('scope'), 'all');
            await page.click(role('export-stix'));
            await stixDone();
            assert.deepStrictEqual(api.exports[0].indicators, [{ value: MAL_IP, verdict: 'malicious' }], 'IOC bị hủy không được đưa vào STIX');
        });

        await t.test('hủy khi IOC đang chờ ngữ cảnh warninglist: hiện "Đang hủy…" và khóa nút Hủy cho tới khi dừng hẳn; IOC đó thành "Đã hủy", không tự chuyển sang xong', async () => {
            // Nguồn trả lời ngay, còn warninglist bị giữ: mỗi IOC chờ ngữ cảnh tối đa 1,5 giây rồi mới chấm điểm. Đây là khoảng thời gian duy nhất
            // mà việc dừng không tức thời, nên cũng là lúc "Đang hủy…" và nút Hủy bị khóa thật sự nhìn thấy được.
            await boot({ mutate: (a) => { scenario(a); a.holdWarn(); } });
            await open();
            await fill([MAL_IP, SUS_IP, CLEAR_IP].join('\n'));
            await watchStatus();
            await start();
            await waitUntil(() => api.queries.length >= 12 && [...api.inflight.values()].every((n) => n === 0), 'nguồn của 2 IOC đầu chưa trả lời xong');
            await page.click(role('cancel'));
            assert.strictEqual(await text('status'), 'Đang hủy…');
            assert.strictEqual(await page.isVisible(role('cancel')), true, 'chưa dừng hẳn thì nút Hủy vẫn hiện');
            assert.strictEqual(await page.$eval(role('cancel'), (n) => n.disabled), true, 'bấm Hủy một lần là khóa nút');
            assert.strictEqual(await page.$eval(role('start'), (n) => n.disabled), true);
            assert.strictEqual(await page.$eval(role('text'), (n) => n.disabled), true);
            assert.strictEqual(await page.$eval(role('export-csv'), (n) => n.disabled), true, 'chưa dừng hẳn thì chưa xuất');
            await finished();
            assert.strictEqual(await text('status'), 'Đã hủy: 0/3 IOC đã có kết quả.');
            assert.deepStrictEqual((await rows()).map((r) => r.level), ['cancelled', 'cancelled', 'cancelled'], 'IOC chờ ngữ cảnh khi bị hủy không được tự chuyển sang xong');
            assert.strictEqual(await page.isVisible(role('cancel')), false);
            assert.strictEqual(await page.$eval(role('cancel'), (n) => n.disabled), false, 'lần chạy sau lại bấm Hủy được');
            assert.strictEqual(await page.$eval(role('export-csv'), (n) => n.disabled), false);
            assert.ok((await page.evaluate(() => window.__statuses)).includes('Đang hủy…'));
            assert.strictEqual(api.queries.length, 12, 'IOC thứ ba chưa tới lượt nên không bị hỏi');
            api.releaseWarn();
            await sleep(250);
            assert.deepStrictEqual((await rows()).map((r) => r.level), ['cancelled', 'cancelled', 'cancelled'], 'ngữ cảnh đến muộn không làm đổi bảng');
        });

        await t.test('hủy khi chưa IOC nào xong: không có gì để xuất STIX hay truy vấn săn tìm nhưng CSV vẫn bật', async () => {
            await boot({ mutate: (a) => { scenario(a); a.hold(); } });
            await open();
            await fill([MAL_IP, SUS_IP, CLEAR_IP].join('\n'));
            await start();
            await waitUntil(() => api.peakIocs >= 2, 'chưa có 2 IOC cùng được hỏi');
            await page.click(role('cancel'));
            await finished();
            assert.strictEqual(await text('status'), 'Đã hủy: 0/3 IOC đã có kết quả.');
            assert.deepStrictEqual((await rows()).map((r) => r.level), ['cancelled', 'cancelled', 'cancelled']);
            assert.strictEqual(await page.$eval(role('export-stix'), (n) => n.disabled), true);
            assert.strictEqual(await page.$eval(role('export-hunt'), (n) => n.disabled), true, 'đã dừng mà không dòng nào có kết quả thì chưa có gì để săn tìm');
            assert.strictEqual(await page.$eval(role('export-csv'), (n) => n.disabled), false);
            api.release();
        });

        await t.test('đóng hộp thoại không dừng tra cứu: nút mở báo đang chạy (kể cả màu), mở lại thấy tiến độ và kết quả', async () => {
            await boot({ mutate: (a) => { scenario(a); a.hold(); } });
            await open();
            await fill([MAL_IP, CLEAR_IP, SUS_IP].join('\n'));
            await start();
            await page.keyboard.press('Escape');
            await dialogClosed();
            assert.strictEqual(await page.$eval('#btn-bulk', (b) => b.dataset.state), 'running');
            assert.match(await page.$eval('#btn-bulk', (b) => b.title), /^Đang tra cứu 0\/3 IOC: bấm để xem tiến độ$/);
            const runningColor = await page.$eval('#btn-bulk', (b) => getComputedStyle(b).color);
            api.release();
            await page.waitForFunction(() => !document.querySelector('#btn-bulk').dataset.state, null, { timeout: 20000 });
            assert.strictEqual(await page.$eval('#btn-bulk', (b) => b.title), 'Tra cứu nhiều IOC cùng lúc');
            assert.notStrictEqual(await page.$eval('#btn-bulk', (b) => getComputedStyle(b).color), runningColor, 'đang chạy thì nút đổi màu');
            await open();
            await expectText('status', 'Xong 3/3 IOC. 1 độc hại · 1 đáng ngờ.');
            assert.deepStrictEqual((await rows()).map((r) => r.ioc), [MAL_IP, SUS_IP, CLEAR_IP]);
            assert.strictEqual(await page.evaluate(() => document.activeElement.dataset.role === 'text'), false, 'không giành tiêu điểm khi đang có kết quả');
        });

        await t.test('"Chi tiết" mở IOC trong màn tìm kiếm thường (chuyển tab, điền ô nhập, tra cứu) và đóng hộp thoại', async () => {
            await run([MAL_IP, 'clean.example', BAD_URL, MD5].join('\n'), scenario);
            await page.click(`${role('row')}[data-index="2"] ${role('open-row')}`);
            await dialogClosed();
            await page.waitForFunction(() => window.__opened.length >= 2, null, { timeout: 5000 });
            assert.deepStrictEqual(await page.evaluate(() => window.__opened), [
                { step: 'switch', type: 'url' },
                { step: 'search', value: BAD_URL },
            ]);
            assert.strictEqual(await page.$eval('#ioc-input', (n) => n.value), BAD_URL);
            assert.strictEqual(await page.$eval(`${role('row')}[data-index="2"] ${role('open-row')}`, (b) => b.getAttribute('aria-label')), `Mở ${BAD_URL} trong màn tìm kiếm`);
            assert.strictEqual(await page.$eval(`${role('row')}[data-index="2"] ${role('open-row')}`, (b) => b.dataset.index), '2');
            await open();
            assert.strictEqual((await rows()).length, 4, 'bảng vẫn còn khi quay lại');
        });

        await t.test('xuất CSV: tệp có BOM và CRLF, tiêu đề cố định, theo thứ tự bảng, tên tệp theo giờ hiện tại, ô có dấu phẩy/nháy được trích dẫn, ô từ máy chủ bị chặn công thức', async () => {
            const lastSeen = iso(Date.now() - 3 * HOUR);
            const malPlan = { virustotal: vtp(40, 2), feodotracker: FEODO_HIT, threatfox: tfHit('Evil "Quote", Inc', 90) };
            await run([MAL_IP, CLEAR_IP, SUS_IP].join('\n'), (a) => {
                scenario(a);
                a.plans[MAL_IP] = malPlan;
                a.sightings[MAL_IP] = { value: MAL_IP, type: 'ip', count: 2, first_seen: iso(Date.now() - 48 * HOUR), last_seen: lastSeen, recent: [] };
                a.sightings[SUS_IP] = { value: SUS_IP, type: 'ip', count: 1, first_seen: null, last_seen: "=cmd|' /C calc'!A0", recent: [] };
            });
            await page.evaluate(() => {
                window.__saved = [];
                const original = window.MetisExport.saveBlob;
                window.MetisExport.saveBlob = function (blob, name) {
                    window.__saved.push({ type: blob.type, name });
                    return original.apply(this, arguments);
                };
            });
            const clickedAt = Date.now();
            const [download] = await Promise.all([page.waitForEvent('download'), page.click(role('export-csv'))]);
            assert.deepStrictEqual((await page.evaluate(() => window.__saved)).map((s) => s.type), ['text/csv;charset=utf-8'], 'CSV được tạo với đúng kiểu MIME và bảng mã');
            const stamp = /^metis_bulk_(\d{4})(\d{2})(\d{2})-(\d{2})(\d{2})(\d{2})\.csv$/.exec(download.suggestedFilename());
            assert.ok(stamp, `tên tệp: ${download.suggestedFilename()}`);
            const named = new Date(Number(stamp[1]), Number(stamp[2]) - 1, Number(stamp[3]), Number(stamp[4]), Number(stamp[5]), Number(stamp[6])).getTime();
            assert.ok(Math.abs(named - clickedAt) < 30000, `tên tệp phải mang giờ hiện tại (giờ máy): ${download.suggestedFilename()}`);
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
            assert.strictEqual(await page.isVisible(role('notice')), true);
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
            assert.strictEqual(await page.isVisible(role('notice')), false, 'chạy lại thì xóa thông báo cũ');
        });

        await t.test('xuất STIX: mặc định chỉ độc hại và đáng ngờ (không có mức yếu); "mọi IOC" kèm cả sạch (chưa xác định); TLP, sighting và thông báo hệ thống', async () => {
            await run([MAL_IP, SUS_IP, WEAK_IP, CLEAR_IP, PRIVATE_IP, SHA384].join('\n'), (a) => {
                scenario(a);
                a.warn[PRIVATE_IP] = RFC1918;
            });
            const byValue = Object.fromEntries((await rows()).map((r) => [r.ioc, r.level]));
            assert.strictEqual(byValue[PRIVATE_IP], 'benign_likely');
            assert.strictEqual(byValue[WEAK_IP], 'weak');
            assert.strictEqual(byValue[SHA384], 'clear', 'hash 96 ký tự vẫn tra cứu được (3 nguồn sạch)');

            // Ghi lại đúng thứ bulk giao cho mô-đun xuất (trước khi mô-đun đó tự chuẩn hóa): chỉ ba giá trị malicious/suspicious/unknown,
            // không được lọt tên mức nội bộ như weak, clear, benign_likely.
            await page.evaluate(() => {
                const exporter = window.MetisExport;
                const real = exporter.exportStix;
                window.__stixItems = [];
                exporter.exportStix = function (items) { window.__stixItems.push(JSON.parse(JSON.stringify(items))); return real.apply(this, arguments); };
            });
            await page.selectOption(role('tlp'), 'amber');
            await page.click(role('export-stix'));
            await stixDone();
            assert.strictEqual(api.exports.length, 1);
            assert.deepStrictEqual(api.exports[0], {
                indicators: [{ value: MAL_IP, verdict: 'malicious' }, { value: SUS_IP, verdict: 'suspicious' }],
                tlp: 'amber', source_name: 'Metis bulk lookup',
            });
            assert.strictEqual(await text('export-status'), 'Đã xuất metis_export.stix2.json (2 IOC).');
            assert.strictEqual(await page.$eval(role('export-status'), (n) => n.dataset.state), 'ok');
            assert.deepStrictEqual(await page.evaluate(() => window.__notes), ['Đã xuất STIX: metis_export.stix2.json']);
            assert.strictEqual(await page.evaluate(() => window.MetisExport.getTlpPreference()), 'amber', 'TLP dùng chung và được nhớ cho lần sau');

            await page.selectOption(role('scope'), 'all');
            await page.check(role('sightings'));
            await page.click(role('export-stix'));
            await page.waitForFunction(() => /\(5 IOC, bỏ 1 IOC STIX không hỗ trợ\)/.test(document.querySelector('[data-role="export-status"]').textContent), null, { timeout: 10000 });
            assert.deepStrictEqual(api.exports[1], {
                indicators: [
                    { value: MAL_IP, verdict: 'malicious' }, { value: SUS_IP, verdict: 'suspicious' }, { value: WEAK_IP, verdict: 'unknown' },
                    { value: CLEAR_IP, verdict: 'unknown' }, { value: PRIVATE_IP, verdict: 'unknown' },
                ],
                tlp: 'amber', source_name: 'Metis bulk lookup', include_sightings: true,
            });
            assert.strictEqual(await page.evaluate(() => window.MetisExport.getSightingsPreference()), true);
            assert.deepStrictEqual(await page.evaluate(() => window.__stixItems), [
                [{ value: MAL_IP, verdict: 'malicious' }, { value: SUS_IP, verdict: 'suspicious' }],
                [
                    { value: MAL_IP, verdict: 'malicious' }, { value: SUS_IP, verdict: 'suspicious' }, { value: WEAK_IP, verdict: 'unknown' },
                    { value: CLEAR_IP, verdict: 'unknown' }, { value: PRIVATE_IP, verdict: 'unknown' },
                ],
            ], 'bulk chỉ giao ba giá trị đánh giá của STIX, không giao tên mức nội bộ');
        });

        await t.test('TLP và tùy chọn sighting được nhớ cho lần mở sau, kể cả sau khi tải lại trang', async () => {
            await run([MAL_IP].join('\n'), scenario);
            await page.selectOption(role('tlp'), 'red');
            await page.check(role('sightings'));
            await page.click(role('export-stix'));
            await stixDone();
            await page.goto('http://metis.test/'); // trang và mô-đun mới, localStorage còn nguyên
            await open();
            assert.strictEqual(await page.$eval(role('tlp'), (n) => n.value), 'red');
            assert.strictEqual(await page.$eval(role('sightings'), (n) => n.checked), true);
            assert.strictEqual(await page.$eval(role('scope'), (n) => n.value), 'flagged', 'phạm vi xuất luôn bắt đầu ở "độc hại và đáng ngờ"');
        });

        await t.test('xuất STIX: không có IOC độc hại thì báo rõ và không gửi; chỉ có hash STIX không hỗ trợ thì báo rõ; lỗi máy chủ hiện ra và nút dùng lại được', async () => {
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
            await stixDone();
            assert.deepStrictEqual(api.exports.at(-1).indicators, [{ value: CLEAR_IP, verdict: 'unknown' }, { value: 'clean.example', verdict: 'unknown' }]);
            assert.deepStrictEqual(await page.evaluate(() => window.__notes), ['Đã xuất STIX: metis_export.stix2.json'], 'chỉ thông báo khi thành công');

            // chỉ có hash 96 ký tự (STIX không có kiểu băm này)
            await fill(SHA384);
            await start();
            await finished();
            await page.selectOption(role('scope'), 'all');
            const sent = api.exports.length;
            await page.click(role('export-stix'));
            assert.strictEqual(await text('export-status'), 'Các IOC đã chọn không có loại nào STIX hỗ trợ (hash cần là MD5, SHA-1, SHA-256 hoặc SHA-512).');
            assert.strictEqual(api.exports.length, sent, 'không gửi yêu cầu rỗng');
        });

        await t.test('xuất STIX: trong lúc chờ máy chủ, nút bị khóa và hiện "Đang tạo tệp STIX…"; xong thì mở lại', async () => {
            await run([MAL_IP].join('\n'), scenario);
            api.holdStix();
            await page.click(role('export-stix'));
            await waitUntil(() => api.exports.length === 1, 'yêu cầu STIX chưa tới máy chủ');
            assert.strictEqual(await page.$eval(role('export-stix'), (n) => n.disabled), true, 'khóa nút khi đang xuất');
            assert.strictEqual(await text('export-status'), 'Đang tạo tệp STIX…');
            assert.strictEqual(await page.$eval(role('export-status'), (n) => n.dataset.state), 'busy');
            api.releaseStix();
            await stixDone();
            assert.strictEqual(await page.$eval(role('export-stix'), (n) => n.disabled), false);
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

        await t.test('loại IOC không có nguồn khả dụng: "Không có nguồn" kèm gợi ý, không gọi nguồn nào; xuất STIX không biến chúng thành độc hại', async () => {
            await boot({ setup: () => { window.__access = (src) => !src.key; } }); // chỉ nguồn không cần khóa
            await open();
            await fill([CLEAR_IP, 'evil.example', BAD_URL].join('\n'));
            await expectText('sources',
                'Nguồn sẽ hỏi · IP: Feodo Tracker, GreyNoise · Tên miền: chưa có nguồn khả dụng (thêm khóa API trong Cài đặt)'
                + ' · URL: chưa có nguồn khả dụng (thêm khóa API trong Cài đặt)');
            await start();
            await finished();
            const table = await rows();
            assert.deepStrictEqual(table.map((r) => [r.ioc, r.level]), [[CLEAR_IP, 'clear'], ['evil.example', 'nosource'], [BAD_URL, 'nosource']]);
            const none = table[1];
            assert.strictEqual(none.badge, 'Không có nguồn');
            assert.strictEqual(none.summary, 'Không có nguồn đánh giá khả dụng cho loại này. Thêm khóa API trong Cài đặt hoặc chọn nguồn ở màn tìm kiếm.');
            assert.deepStrictEqual([...new Set(api.queries.map((q) => q.type))], ['ip']);
            assert.strictEqual(api.queries.length, 2);

            await page.selectOption(role('scope'), 'all');
            await page.click(role('export-stix'));
            await stixDone();
            assert.deepStrictEqual(api.exports[0].indicators, [
                { value: CLEAR_IP, verdict: 'unknown' }, { value: 'evil.example', verdict: 'unknown' }, { value: BAD_URL, verdict: 'unknown' },
            ]);
        });

        await t.test('cầu nối báo lỗi khi hỏi nguồn khả dụng: coi như không có nguồn, không ném lỗi ra ngoài', async () => {
            await boot({ setup: () => { window.__access = () => { throw new Error('hỏng'); }; } });
            await open();
            await fill(CLEAR_IP);
            await expectText('sources', 'Nguồn sẽ hỏi · IP: chưa có nguồn khả dụng (thêm khóa API trong Cài đặt)');
            await start();
            await finished();
            assert.deepStrictEqual((await rows()).map((r) => r.level), ['nosource']);
            assert.strictEqual(api.queries.length, 0);
            assert.deepStrictEqual(pageErrors, []);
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

        await t.test('warninglist và sighting: ngữ cảnh lành tính hạ nhãn, ngữ cảnh thông tin không đổi nhãn nhưng giữ được hàng chỉ có thông tin, cột Mạng hiện số lần; lỗi hai dịch vụ này không cản trở', async () => {
            const INFO_ONLY = '203.0.113.99';
            await run([CLEAR_IP, PRIVATE_IP, MAL_IP, INFO_ONLY].join('\n'), (a) => {
                scenario(a);
                a.plans[INFO_ONLY] = omitted(IP_SOURCES); // máy chủ bỏ qua mọi nguồn (chưa có khóa nào)
                a.warn[PRIVATE_IP] = RFC1918;
                a.warn[CLEAR_IP] = { type: 'ip', suppressed: [], matches: [{ list: 'tor', label: 'Tor exit node', kind: 'info', text: 'Nút thoát Tor' }] };
                a.warn[INFO_ONLY] = { type: 'ip', suppressed: [], matches: [{ list: 'tor', label: 'Tor exit node', kind: 'info', text: 'Nút thoát Tor' }] };
                a.sightings[MAL_IP] = { value: MAL_IP, type: 'ip', count: 2, first_seen: iso(Date.now() - 48 * HOUR), last_seen: iso(Date.now() - 3 * HOUR), recent: [] };
            });
            const byIoc = Object.fromEntries((await rows()).map((r) => [r.ioc, r]));
            assert.strictEqual(byIoc[PRIVATE_IP].level, 'benign_likely');
            assert.strictEqual(byIoc[PRIVATE_IP].badge, 'Có thể lành tính');
            assert.ok(byIoc[PRIVATE_IP].summary.includes('Warninglist · Mạng riêng (RFC 1918)'), byIoc[PRIVATE_IP].summary);
            assert.strictEqual(byIoc[CLEAR_IP].level, 'clear', 'ngữ cảnh Tor chỉ là thông tin');
            assert.strictEqual(byIoc[INFO_ONLY].level, 'insufficient', 'chỉ có ngữ cảnh thông tin thì vẫn là "không đủ dữ liệu", không phải "không có dữ liệu"');
            assert.strictEqual(byIoc[MAL_IP].net, '2 lần');
            assert.match(byIoc[MAL_IP].netTitle, /^Đã thấy trong mạng 2 lần · lần đầu 2 ngày trước · gần nhất 3 giờ trước$/);
            assert.strictEqual(byIoc[CLEAR_IP].net, '—');
            assert.strictEqual(byIoc[PRIVATE_IP].net, '—');

            await run([CLEAR_IP, MAL_IP].join('\n'), (a) => { scenario(a); a.warnStatus = 500; a.sightStatus = 403; });
            const failed = await rows();
            assert.deepStrictEqual(failed.map((r) => [r.ioc, r.level, r.net]), [[MAL_IP, 'malicious', '—'], [CLEAR_IP, 'clear', '—']]);
            assert.strictEqual(await text('status'), 'Xong 2/2 IOC. 1 độc hại.');
        });

        await t.test('tối đa 50 IOC: 60 IOC chỉ tra cứu 50, phần dư báo trong xem trước; bảng dài cuộn được trong khung', async () => {
            await boot({ setup: () => { window.__access = (src) => !src.key; } }); // 2 nguồn mỗi IP cho nhanh
            await open();
            await fill(Array.from({ length: 60 }, (_, i) => `203.0.113.${i + 1}`).join('\n'));
            await start();
            await finished();
            assert.strictEqual((await rows()).length, 50);
            assert.strictEqual(api.queries.length, 100);
            assert.strictEqual(await text('status'), 'Xong 50/50 IOC.');
            assert.ok(!api.queries.some((q) => q.value === '203.0.113.51'));
            const wrap = await page.$eval('.bulk-table-wrap', (n) => ({ overflowY: getComputedStyle(n).overflowY, scrolls: n.scrollHeight > n.clientHeight }));
            assert.deepStrictEqual(wrap, { overflowY: 'auto', scrolls: true });
        });

        await t.test('sắp xếp: lựa chọn của người dùng khi đang chạy được giữ lúc xong; mỗi lần chạy mới bắt đầu theo thứ tự nhập rồi tự xếp theo mức độ', async () => {
            await boot({ mutate: scenario });
            await open();
            await fill([CLEAR_IP, MAL_IP].join('\n'));
            await start();
            await finished();
            assert.strictEqual(await text('sort'), 'Sắp xếp: theo mức độ');

            api.hold();
            await start();
            await waitUntil(() => api.peakIocs >= 2, 'chưa có 2 IOC cùng được hỏi');
            assert.strictEqual(await text('sort'), 'Sắp xếp: theo thứ tự nhập', 'chạy mới bắt đầu theo thứ tự nhập');
            await page.click(role('sort'));
            await page.click(role('sort')); // bật rồi tắt: vẫn là thứ tự nhập nhưng do người dùng chọn
            assert.strictEqual(await text('sort'), 'Sắp xếp: theo thứ tự nhập');
            api.release();
            await page.waitForFunction(() => /^Xong/.test(document.querySelector('[data-role="status"]').textContent), null, { timeout: 15000 });
            assert.strictEqual(await text('sort'), 'Sắp xếp: theo thứ tự nhập', 'lựa chọn của người dùng không bị ghi đè khi xong');
            assert.deepStrictEqual((await rows()).map((r) => r.ioc), [CLEAR_IP, MAL_IP]);

            await start(); // lần chạy mới: không còn dấu "người dùng đã chọn"
            await page.waitForFunction(() => /^Xong/.test(document.querySelector('[data-role="status"]').textContent), null, { timeout: 15000 });
            assert.strictEqual(await text('sort'), 'Sắp xếp: theo mức độ');
            assert.deepStrictEqual((await rows()).map((r) => r.ioc), [MAL_IP, CLEAR_IP]);
        });

        await t.test('làm mới xóa danh sách, kết quả, thông báo và trạng thái xuất; chạy lại thay thế bảng cũ; Ctrl+Enter và Cmd+Enter bắt đầu từ ô nhập', async () => {
            await run([MAL_IP, CLEAR_IP].join('\n'), scenario);
            assert.strictEqual((await rows()).length, 2);
            await page.evaluate(() => { document.querySelector('[data-role="export-status"]').textContent = 'cũ'; });
            await page.click(role('clear'));
            assert.strictEqual(await page.$eval(role('text'), (n) => n.value), '');
            assert.strictEqual(await page.isVisible(role('output')), false);
            assert.strictEqual((await rows()).length, 0);
            await expectText('preview', 'Chưa có IOC nào. Dán danh sách vào ô trên.');
            assert.strictEqual(await text('export-status'), '', 'trạng thái xuất cũ bị xóa');
            assert.strictEqual(await page.evaluate(() => document.activeElement.dataset.role), 'text');

            await start(); // danh sách rỗng: báo, rồi Làm mới xóa luôn thông báo
            assert.strictEqual(await page.isVisible(role('notice')), true);
            await page.click(role('clear'));
            assert.strictEqual(await page.isVisible(role('notice')), false);

            // sau khi làm mới, mở lại hộp thoại thì ô nhập được focus (không còn ở trạng thái "đã xong")
            await page.keyboard.press('Escape');
            await dialogClosed();
            await open();
            assert.strictEqual(await page.evaluate(() => document.activeElement.dataset.role), 'text');

            await fill(SUS_IP);
            await page.focus(role('text'));
            await page.keyboard.press('Control+Enter');
            await finished();
            assert.deepStrictEqual((await rows()).map((r) => r.ioc), [SUS_IP]);

            // chạy lần hai ngay trên bảng cũ (không bấm làm mới), bằng Cmd+Enter: bảng được thay hẳn và trạng thái xuất cũ bị xóa
            await page.evaluate(() => { document.querySelector('[data-role="export-status"]').textContent = 'cũ'; });
            await fill([CLEAR_IP, 'clean.example'].join('\n'));
            await page.focus(role('text'));
            await page.keyboard.press('Meta+Enter');
            await page.waitForFunction(() => /^Xong 2\/2/.test(document.querySelector('[data-role="status"]').textContent), null, { timeout: 15000 });
            assert.deepStrictEqual((await rows()).map((r) => r.ioc).sort(), [CLEAR_IP, 'clean.example'].sort());
            assert.strictEqual(await text('sort'), 'Sắp xếp: theo mức độ');
            assert.strictEqual(await text('export-status'), '', 'chạy mới xóa trạng thái xuất cũ');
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
            await sleep(300);
            assert.deepStrictEqual((await rows()).map((r) => [r.ioc, r.level]), [[CLEAR_IP, 'clear']]);
            assert.strictEqual(await text('status'), 'Xong 1/1 IOC.');
        });

        await t.test('thiếu cầu nối hoặc mô-đun đánh giá: báo rõ, khóa nút bắt đầu, xóa danh sách nguồn cũ, không ném lỗi', async () => {
            await boot({ setup: () => { delete window.MetisBridge; } });
            await open();
            await fill(CLEAR_IP);
            await expectText('preview', 'Chưa sẵn sàng: màn tìm kiếm chưa nạp xong. Hãy tải lại trang.');
            assert.strictEqual(await page.$eval(role('start'), (n) => n.disabled), true);
            await page.focus(role('text'));
            await page.keyboard.press('Control+Enter');
            await sleep(100);
            assert.strictEqual(api.queries.length, 0);
            assert.strictEqual(await page.isVisible(role('notice')), true);
            assert.strictEqual(await text('notice'), 'Chưa sẵn sàng: màn tìm kiếm chưa nạp xong. Hãy tải lại trang.', 'bắt đầu bằng phím tắt khi thiếu cầu nối phải nêu đúng lý do');

            // cầu nối biến mất sau khi đã có xem trước: danh sách nguồn cũ không được để lại
            await boot();
            await open();
            await fill(CLEAR_IP);
            await expectText('preview', '1 IOC hợp lệ: 1 ip');
            assert.ok((await text('sources')).startsWith('Nguồn sẽ hỏi · IP: '));
            await page.evaluate(() => { delete window.MetisBridge; });
            await fill(`${CLEAR_IP} `);
            await expectText('preview', 'Chưa sẵn sàng: màn tìm kiếm chưa nạp xong. Hãy tải lại trang.');
            assert.strictEqual(await text('sources'), '');

            // thiếu một hàm của cầu nối
            await boot({ setup: () => { delete window.MetisBridge.openInSearch; } });
            await open();
            await fill(CLEAR_IP);
            await expectText('preview', 'Chưa sẵn sàng: màn tìm kiếm chưa nạp xong. Hãy tải lại trang.');
            assert.strictEqual(await page.$eval(role('start'), (n) => n.disabled), true);

            await boot({ setup: () => { delete window.MetisVerdict; } });
            await open();
            await fill(CLEAR_IP);
            await expectText('preview', 'Chưa sẵn sàng: thiếu mô-đun đánh giá. Hãy tải lại trang.');
            assert.strictEqual(await page.$eval(role('start'), (n) => n.disabled), true);

            // mô-đun đánh giá bản cũ (chưa có bảng nhà cung cấp)
            await boot({ setup: () => { const v = window.MetisVerdict; window.MetisVerdict = { compute: v.compute, LEVELS: v.LEVELS }; } });
            await open();
            await fill(CLEAR_IP);
            await expectText('preview', 'Chưa sẵn sàng: thiếu mô-đun đánh giá. Hãy tải lại trang.');
            assert.strictEqual(await page.$eval(role('start'), (n) => n.disabled), true);
            assert.deepStrictEqual(pageErrors, []);
        });

        await t.test('thiếu mô-đun xuất tệp: báo khi tải CSV, nút STIX và săn tìm bị khóa (mở ép rồi bấm cũng không làm gì), phần còn lại vẫn chạy', async () => {
            await boot({ setup: () => { delete window.MetisExport; } });
            await open();
            assert.strictEqual(await page.$eval(role('hunt-format'), (n) => n.value), 'splunk', 'không có mô-đun nhớ tùy chọn thì mặc định là Splunk');
            await fill(CLEAR_IP);
            await start();
            await finished();
            assert.strictEqual(await page.$eval(role('export-stix'), (n) => n.disabled), true);
            assert.strictEqual(await page.$eval(role('export-hunt'), (n) => n.disabled), true);
            await page.evaluate(() => {
                const button = document.querySelector('[data-role="export-hunt"]');
                button.disabled = false; // giả lập mã khác mở khóa nút
                button.click();
            });
            await sleep(150);
            assert.strictEqual(await text('export-status'), '', 'thiếu mô-đun thì hàm xuất truy vấn thoát lặng lẽ: không thông báo, không gửi gì');
            assert.deepStrictEqual(api.hunts, []);
            assert.deepStrictEqual(pageErrors, []);
            await page.click(role('export-csv'));
            assert.strictEqual(await text('export-status'), 'Không xuất được CSV: thiếu mô-đun xuất tệp.');
            assert.strictEqual(await page.$eval(role('export-status'), (n) => n.dataset.state), 'error');
            assert.deepStrictEqual(pageErrors, []);
        });

        await t.test('mô-đun xuất tệp có nhưng thiếu hàm xuất truy vấn săn tìm: chỉ nút săn tìm bị khóa (STIX và CSV vẫn dùng được); mở ép rồi bấm cũng không làm gì', async () => {
            await boot({ mutate: scenario, setup: () => { window.MetisExport.exportHunt = undefined; } });
            await open();
            await fill(MAL_IP);
            await start();
            await finished();
            const locked = () => page.evaluate(() => ({
                hunt: document.querySelector('[data-role="export-hunt"]').disabled,
                stix: document.querySelector('[data-role="export-stix"]').disabled,
                csv: document.querySelector('[data-role="export-csv"]').disabled,
            }));
            assert.deepStrictEqual(await locked(), { hunt: true, stix: false, csv: false });
            await page.evaluate(() => {
                const button = document.querySelector('[data-role="export-hunt"]');
                button.disabled = false; // giả lập mã khác mở khóa nút
                button.click();
            });
            await sleep(150);
            assert.strictEqual(await text('export-status'), '', 'không có hàm xuất thì bấm ép cũng không báo lỗi hay gửi gì');
            assert.deepStrictEqual(api.hunts, []);
            assert.deepStrictEqual(pageErrors, []);
        });

        await t.test('bố cục máy tính: hộp thoại ở giữa màn hình, tóm tắt dài bị cắt 3 dòng, chuỗi dài không tràn, màu huy hiệu và viền theo mức, nền mờ phía sau', async () => {
            await boot({
                mutate: (a) => {
                    scenario(a);
                    // Cả ba tín hiệu đều mang chuỗi dài không có chỗ ngắt: tóm tắt đạt ~260 ký tự (trần là 320) nên cả phông hẹp như Liberation Sans
                    // (phông máy CI, không có Inter) cũng phải xuống quá 3 dòng. Với 140 ký tự ở riêng ThreatFox thì phông hẹp vẫn vừa 3 dòng.
                    a.plans[MAL_IP] = {
                        virustotal: vtp(40, 2),
                        feodotracker: { ...FEODO_HIT, malware: 'Y'.repeat(60), status: 'S'.repeat(30) },
                        threatfox: tfHit('X'.repeat(140), 90),
                    };
                },
            });
            await open();
            await fill([MAL_IP, CLEAR_IP].join('\n'));
            await start();
            await finished();
            const layout = await page.evaluate(() => {
                const dialog = document.querySelector('dialog.bulk-dialog');
                const rect = dialog.getBoundingClientRect();
                const style = getComputedStyle(dialog);
                const mal = document.querySelector('[data-role="row"][data-level="malicious"]');
                const summary = mal.querySelector('.bulk-summary');
                const caption = getComputedStyle(document.querySelector('.bulk-caption'));
                return {
                    gapLeft: Math.round(rect.left), gapRight: Math.round(window.innerWidth - rect.right),
                    gapTop: Math.round(rect.top), gapBottom: Math.round(window.innerHeight - rect.bottom),
                    width: Math.round(rect.width),
                    display: style.display, overflow: style.overflow,
                    backdrop: getComputedStyle(dialog, '::backdrop').backgroundColor,
                    summaryHeight: summary.clientHeight, summaryScrollHeight: summary.scrollHeight, summaryChars: summary.textContent.length,
                    summaryFont: getComputedStyle(summary).fontFamily,
                    lineHeight: parseFloat(getComputedStyle(summary).lineHeight), summaryOverflowX: summary.scrollWidth - summary.clientWidth,
                    badge: getComputedStyle(mal.querySelector('.bulk-badge')).getPropertyValue('--bulk-color').trim(),
                    edge: getComputedStyle(mal.querySelector('td')).boxShadow,
                    caption: { position: caption.position, width: caption.width },
                    thead: getComputedStyle(document.querySelector('.bulk-table thead')).display,
                };
            });
            assert.ok(layout.gapLeft > 0 && Math.abs(layout.gapLeft - layout.gapRight) <= 1, `căn giữa ngang: ${layout.gapLeft}/${layout.gapRight}`);
            assert.ok(layout.gapTop > 0 && Math.abs(layout.gapTop - layout.gapBottom) <= 1, `căn giữa dọc: ${layout.gapTop}/${layout.gapBottom}`);
            assert.strictEqual(layout.width, 1120);
            assert.strictEqual(layout.display, 'flex');
            assert.strictEqual(layout.overflow, 'hidden');
            assert.strictEqual(layout.backdrop, 'rgba(5, 8, 15, 0.72)');
            assert.ok(layout.summaryScrollHeight > layout.summaryHeight,
                `tóm tắt đủ dài để bị cắt: nội dung cao ${layout.summaryScrollHeight}px, khung ${layout.summaryHeight}px (${layout.summaryChars} ký tự, phông ${layout.summaryFont})`);
            assert.ok(layout.summaryHeight <= 3 * layout.lineHeight + 1, `tóm tắt tối đa 3 dòng: ${layout.summaryHeight}px / dòng ${layout.lineHeight}px`);
            assert.ok(layout.summaryOverflowX <= 1, `chuỗi dài không tràn ngang: ${layout.summaryOverflowX}px`);
            assert.strictEqual(layout.badge, '#ff4757');
            assert.ok(layout.edge.includes('rgb(255, 71, 87)'), `viền trái của hàng độc hại: ${layout.edge}`);
            assert.deepStrictEqual(layout.caption, { position: 'absolute', width: '1px' });
            assert.strictEqual(layout.thead, 'table-header-group');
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
                const wrapStyle = getComputedStyle(wrap);
                return {
                    page: document.documentElement.scrollWidth,
                    inner: window.innerWidth,
                    dialog: { left: dialog.left, right: dialog.right },
                    wrapOverflow: wrap.scrollWidth - wrap.clientWidth,
                    wrapOverflowY: wrapStyle.overflowY,
                    wrapMaxHeight: wrapStyle.maxHeight,
                    theadShown: getComputedStyle(document.querySelector('.bulk-table thead')).display !== 'none',
                    rowDisplay: getComputedStyle(row).display,
                    cellDisplay: getComputedStyle(row.querySelector('.bulk-cell-signal')).display,
                    label: getComputedStyle(row.querySelector('.bulk-cell-verdict'), '::before').content,
                    iocLabel: getComputedStyle(row.querySelector('.bulk-cell-ioc'), '::before').display,
                    edge: getComputedStyle(row).borderLeftColor,
                    cells: Array.from(row.children).map((c) => rect(c)),
                    buttons: Array.from(document.querySelectorAll('dialog.bulk-dialog button')).filter((b) => b.offsetParent).map((b) => { const r = b.getBoundingClientRect(); return { right: r.right, text: b.textContent }; }),
                };
            });
            assert.ok(layout.page <= layout.inner, `trang tràn ngang: ${layout.page} > ${layout.inner}`);
            assert.ok(layout.dialog.left >= 0 && layout.dialog.right <= layout.inner, JSON.stringify(layout.dialog));
            assert.ok(layout.dialog.right - layout.dialog.left >= layout.inner - 16, `hộp thoại phải rộng gần hết màn hình điện thoại để các thẻ không bị bó hẹp: ${JSON.stringify(layout.dialog)}`);
            assert.strictEqual(layout.wrapOverflow, 0, 'bảng không có thanh cuộn ngang');
            assert.strictEqual(layout.wrapOverflowY, 'visible');
            assert.strictEqual(layout.wrapMaxHeight, 'none');
            assert.strictEqual(layout.theadShown, false);
            assert.strictEqual(layout.rowDisplay, 'block');
            assert.strictEqual(layout.cellDisplay, 'block');
            assert.strictEqual(layout.label, '"Đánh giá"');
            assert.strictEqual(layout.iocLabel, 'none');
            assert.strictEqual(layout.edge, 'rgb(255, 71, 87)', 'hàng độc hại có viền trái đỏ');
            for (const cell of layout.cells) assert.ok(cell.left >= 0 && cell.right <= layout.inner, 'ô tràn ra ngoài màn hình');
            for (const b of layout.buttons) assert.ok(b.right <= layout.inner, `nút "${b.text}" tràn ra ngoài`);
            assert.deepStrictEqual(pageErrors, []);
        });

        // ── Bổ sung sau khi chạy kiểm thử đột biến: các nhánh lỗi mà các ca trên chưa phân biệt được ──────────────────

        await t.test('HTTP 403 của một nguồn chỉ là lỗi của nguồn đó, không dừng cả đợt (chỉ 401 mới dừng)', async () => {
            await run([SUS_IP, CLEAR_IP, MAL_IP, BAD_URL].join('\n'), (a) => {
                scenario(a);
                a.plans[SUS_IP] = { virustotal: { __status: 403, __detail: 'Tài khoản không có quyền' } };
            });
            assert.match(await text('status'), /^Xong 4\/4 IOC\./);
            assert.strictEqual(await page.isVisible(role('notice')), false, 'không có thông báo phải đăng nhập lại');
            const byIoc = Object.fromEntries((await rows()).map((r) => [r.ioc, r]));
            assert.ok(Object.values(byIoc).every((r) => r.status === 'done'), 'không IOC nào bị hủy');
            assert.strictEqual(byIoc[SUS_IP].metaTitle, 'VirusTotal: Tài khoản không có quyền');
            assert.strictEqual(byIoc[MAL_IP].level, 'malicious');
            assert.strictEqual(byIoc[BAD_URL].level, 'malicious', 'IOC xếp sau IOC bị 403 vẫn được tra cứu');
        });

        await t.test('lý do lỗi được gọn khoảng trắng và cắt ở 200 ký tự ngay khi nhận (chi tiết của máy chủ lẫn lỗi mạng), trước khi vào bộ đánh giá', async () => {
            await boot({
                mutate: (a) => {
                    a.plans[CLEAR_IP] = {
                        greynoise: { __status: 503, __detail: 'y'.repeat(500) },
                        virustotal: { __status: 500, __detail: 'a   b\n\t c' },
                    };
                },
                setup: () => {
                    window.__compute = [];
                    const original = window.MetisVerdict.compute;
                    window.MetisVerdict.compute = function (results, options) {
                        window.__compute.push({ results: JSON.parse(JSON.stringify(results)), options: JSON.parse(JSON.stringify(options || {})) });
                        return original.apply(this, arguments);
                    };
                    const realFetch = window.fetch;
                    window.fetch = function (url, init) {
                        const body = init && typeof init.body === 'string' ? JSON.parse(init.body) : {};
                        if (String(url).includes('/api/query/') && (body.sources || [])[0] === 'feodotracker') {
                            return Promise.reject(new Error(`mạng ${'z'.repeat(500)}`)); // lỗi mạng mang thông điệp rất dài
                        }
                        return realFetch.apply(this, arguments);
                    };
                },
            });
            await open();
            await fill(CLEAR_IP);
            await start();
            await finished();
            const [call] = await computeCalls();
            assert.strictEqual(call.results.greynoise.error, `${'y'.repeat(199)}…`, 'chi tiết dài bị cắt ở 200 ký tự, kết thúc bằng …');
            assert.strictEqual(call.results.virustotal.error, 'a b c', 'khoảng trắng và xuống dòng được gộp');
            assert.strictEqual(call.results.feodotracker.error.length, 200);
            assert.ok(call.results.feodotracker.error.startsWith('mạng zzz') && call.results.feodotracker.error.endsWith('…'));
        });

        await t.test('ngữ cảnh warninglist (lành tính, thông tin và danh sách bị gạt sang bên) được chuyển nguyên cho bộ đánh giá', async () => {
            await boot({
                mutate: (a) => {
                    a.warn[CLEAR_IP] = {
                        type: 'ip',
                        suppressed: ['tranco10k', 'danh-sach-la'],
                        matches: [
                            { list: 'rfc1918', label: 'Mạng riêng (RFC 1918)', kind: 'benign', text: 'Địa chỉ không định tuyến' },
                            { list: 'tor', label: 'Tor exit node', kind: 'info', text: 'Nút thoát Tor' },
                        ],
                    };
                },
                setup: spyCompute,
            });
            await open();
            await fill(CLEAR_IP);
            await start();
            await finished();
            const [call] = await computeCalls();
            assert.strictEqual(call.options.type, 'ip');
            assert.deepStrictEqual(call.options.benignContext, [{ id: 'warninglist:rfc1918', label: 'Warninglist · Mạng riêng (RFC 1918)', text: 'Địa chỉ không định tuyến' }]);
            assert.deepStrictEqual(call.options.infoContext, [{ id: 'warninglist:tor', label: 'Tor exit node', text: 'Nút thoát Tor' }]);
            assert.deepStrictEqual(call.options.suppressedContext, [
                { id: 'warninglist:tranco10k', label: 'Tranco top 10k' },
                { id: 'warninglist:danh-sach-la', label: 'danh-sach-la' },
            ]);
        });

        await t.test('bộ đánh giá hoặc bộ đọc ngữ cảnh ném lỗi: dòng đó thành "Không có dữ liệu" (hoặc vẫn có kết quả), cả đợt vẫn chạy tiếp', async () => {
            await boot({
                mutate: scenario,
                setup: () => {
                    const original = window.MetisVerdict.compute;
                    window.MetisVerdict.compute = function (results) {
                        if (results.feodotracker && results.feodotracker.found) throw new Error('đánh giá hỏng');
                        return original.apply(this, arguments);
                    };
                },
            });
            await open();
            await fill([MAL_IP, CLEAR_IP, SUS_IP].join('\n'));
            await start();
            await finished();
            const byIoc = Object.fromEntries((await rows()).map((r) => [r.ioc, r]));
            assert.deepStrictEqual([byIoc[MAL_IP].status, byIoc[MAL_IP].level, byIoc[MAL_IP].badge], ['done', 'nodata', 'Không có dữ liệu']);
            assert.strictEqual(byIoc[CLEAR_IP].level, 'clear');
            assert.strictEqual(byIoc[SUS_IP].level, 'suspicious');
            assert.match(await text('status'), /^Xong 3\/3 IOC\./);

            await boot({ setup: () => { window.MetisWarninglist.toContext = () => { throw new Error('ngữ cảnh hỏng'); }; } });
            await open();
            await fill(CLEAR_IP);
            await start();
            await finished();
            const [only] = await rows();
            assert.deepStrictEqual([only.status, only.level], ['done', 'clear'], 'ngữ cảnh chỉ là phần bổ sung: hỏng thì vẫn có kết quả');
            assert.deepStrictEqual(pageErrors, []);
        });

        await t.test('IOC tới lượt sau cũng hiện "Đang tra cứu…" ngay khi bắt đầu hỏi, không đợi tới khi xong', async () => {
            // Giữ cả phản hồi "đã thấy trong mạng": nếu không, lần vẽ lại khi phản hồi đó về sẽ che mất lỗi "quên báo trạng thái đang chạy".
            await boot({ mutate: (a) => { scenario(a); a.hold([SUS_IP]); a.holdSight(); } });
            await open();
            await fill([CLEAR_IP, PART_IP, SUS_IP].join('\n'));
            await start();
            await waitUntil(() => (api.inflight.get(SUS_IP) || 0) > 0, 'yêu cầu của IOC thứ ba chưa tới máy chủ');
            await waitUntil(async () => (await rows()).find((r) => r.ioc === SUS_IP).status === 'running', 'IOC thứ ba đã được hỏi nhưng bảng vẫn ghi "Chờ"');
            const during = Object.fromEntries((await rows()).map((r) => [r.ioc, r]));
            assert.deepStrictEqual([during[SUS_IP].badge, during[SUS_IP].spinner], ['Đang tra cứu…', true]);
            assert.strictEqual(during[CLEAR_IP].status, 'done');
            assert.strictEqual(api.sightGate !== null, true, 'phản hồi "đã thấy trong mạng" vẫn đang bị giữ');
            api.release();
            api.releaseSight();
            await finished();
        });

        await t.test('hai IOC đầu cũng báo "Đang tra cứu…" ngay khi bắt đầu, dù máy chủ "đã thấy trong mạng" chưa trả lời', async () => {
            await boot({ mutate: (a) => { scenario(a); a.hold(); a.holdSight(); } });
            await open();
            await fill([CLEAR_IP, PART_IP, SUS_IP].join('\n'));
            await start();
            await waitUntil(() => (api.inflight.get(CLEAR_IP) || 0) > 0 && (api.inflight.get(PART_IP) || 0) > 0, 'hai IOC đầu chưa tới máy chủ');
            await waitUntil(async () => (await rows()).filter((r) => r.status === 'running').length === 2, 'hai IOC đầu đã được hỏi nhưng bảng vẫn ghi "Chờ"');
            const during = await rows();
            assert.deepStrictEqual(during.map((r) => r.status), ['running', 'running', 'pending']);
            assert.deepStrictEqual(during.map((r) => r.spinner), [true, true, false]);
            api.release();
            api.releaseSight();
            await finished();
        });

        await t.test('hẹn giờ chờ ngữ cảnh 1,5 giây luôn được hủy khi xong, và không được tạo ra cho IOC đã bị hủy từ trước', async () => {
            await boot({ mutate: scenario, setup: spyTimers });
            await open();
            await fill([CLEAR_IP, MAL_IP].join('\n'));
            await start();
            await finished();
            const normal = await page.evaluate(() => ({ waits: window.__timers.filter((x) => x.ms === 1500).map((x) => x.id), cleared: window.__cleared }));
            assert.strictEqual(normal.waits.length, 2, 'mỗi IOC chờ ngữ cảnh đúng một lần');
            for (const id of normal.waits) assert.ok(normal.cleared.includes(id), `hẹn giờ ${id} chưa được hủy sau khi xong`);

            await boot({ mutate: (a) => { scenario(a); a.hold(); }, setup: spyTimers });
            await open();
            await fill([CLEAR_IP, MAL_IP].join('\n'));
            await start();
            await waitUntil(() => api.queries.length >= 2, 'chưa có yêu cầu nào tới máy chủ');
            await page.click(role('cancel'));
            api.release();
            await finished();
            assert.deepStrictEqual((await rows()).map((r) => r.level), ['cancelled', 'cancelled']);
            const waits = await page.evaluate(() => window.__timers.filter((x) => x.ms === 1500).length);
            assert.strictEqual(waits, 0, 'IOC đã bị hủy khi các nguồn đang trả lời thì không còn chờ ngữ cảnh warninglist');
        });

        await t.test('bắt đầu bằng phím tắt ngay sau khi gõ (xem trước chưa kịp cập nhật) vẫn tra cứu đúng nội dung ô nhập', async () => {
            await boot({ mutate: scenario });
            await open();
            await page.$eval(role('text'), (node, value) => { node.value = value; }, SUS_IP); // gán thẳng, không phát sự kiện input: xem trước chưa biết
            assert.strictEqual(await text('preview'), 'Chưa có IOC nào. Dán danh sách vào ô trên.');
            await page.focus(role('text'));
            await page.keyboard.press('Control+Enter');
            await finished();
            assert.deepStrictEqual((await rows()).map((r) => r.ioc), [SUS_IP]);
            assert.ok(api.queries.length > 0 && api.queries.every((q) => q.value === SUS_IP));
        });

        await t.test('đang chạy dở thì chưa xuất được dù đã có IOC xong: đổi cách sắp xếp hay đóng rồi mở lại hộp thoại giữa chừng không bật nút xuất', async () => {
            await boot({ mutate: (a) => { scenario(a); a.hold([SUS_IP]); } });
            await open();
            await fill([MAL_IP, SUS_IP].join('\n'));
            await start();
            await waitUntil(async () => (await rows()).find((r) => r.ioc === MAL_IP).status === 'done', 'IOC đầu chưa xong');
            const exportLocked = () => page.evaluate(() => ({
                csv: document.querySelector('[data-role="export-csv"]').disabled,
                stix: document.querySelector('[data-role="export-stix"]').disabled,
                hunt: document.querySelector('[data-role="export-hunt"]').disabled,
            }));
            assert.deepStrictEqual(await exportLocked(), { csv: true, stix: true, hunt: true }, 'đã có IOC xong nhưng cả đợt chưa xong');
            await page.click(role('sort'));
            assert.deepStrictEqual(await exportLocked(), { csv: true, stix: true, hunt: true });
            await page.keyboard.press('Escape');
            await dialogClosed();
            await open();
            assert.deepStrictEqual(await exportLocked(), { csv: true, stix: true, hunt: true });
            api.release();
            await finished();
            assert.deepStrictEqual(await exportLocked(), { csv: false, stix: false, hunt: false }, 'xong rồi thì xuất được');
        });

        await t.test('Ctrl+Enter và Cmd+Enter chặn hành vi mặc định của phím (không chèn dòng mới), Enter thường vẫn để ô nhập tự xuống dòng', async () => {
            await boot({ mutate: scenario });
            await open();
            // Chromium không tự chèn dòng mới khi nhấn Ctrl+Enter, nên chỉ có sự kiện cho phép hủy mới thấy được lỗi quên preventDefault.
            const keydown = (init) => page.$eval(role('text'), (node, opts) => {
                const ev = new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true, ...opts });
                node.dispatchEvent(ev);
                return ev.defaultPrevented;
            }, init);
            assert.strictEqual(await keydown({}), false, 'Enter thường không bị chặn: người dùng còn gõ được nhiều dòng');
            assert.strictEqual(await keydown({ shiftKey: true }), false);
            assert.strictEqual(await keydown({ altKey: true }), false);
            assert.strictEqual(await keydown({ ctrlKey: true, key: 'a' }), false, 'phím khác khi giữ Ctrl không bị chặn');
            assert.strictEqual(await keydown({ ctrlKey: true }), true);
            assert.strictEqual(await keydown({ metaKey: true }), true);
            assert.strictEqual(await text('notice'), 'Chưa có IOC hợp lệ nào để tra cứu.', 'phím tắt đã đi tới bước bắt đầu');
            assert.deepStrictEqual(pageErrors, []);
        });

        await t.test('IP kèm cổng được chuẩn hóa đúng như ô tìm kiếm thường trước khi hỏi máy chủ và trước khi hiện trong bảng', async () => {
            await boot({ mutate: scenario });
            await open();
            await fill(['203.0.113.77:8080', '198.51.100.8:443'].join('\n'));
            await start();
            await finished();
            assert.deepStrictEqual((await rows()).map((r) => [r.type, r.ioc]), [['IP', '203.0.113.77'], ['IP', '198.51.100.8']]);
            assert.ok(api.queries.length > 0 && api.queries.every((q) => q.value === '203.0.113.77' || q.value === '198.51.100.8'),
                `máy chủ nhận: ${JSON.stringify([...new Set(api.queries.map((q) => q.value))])}`);
            assert.deepStrictEqual(api.warnCalls.flat().sort(), ['198.51.100.8', '203.0.113.77']);
            assert.deepStrictEqual(api.sightCalls.flat().sort(), ['198.51.100.8', '203.0.113.77']);
            assert.deepStrictEqual(pageErrors, []);
        });

        await t.test('nút "Chi tiết" có chú thích giải thích nó mở IOC ở màn tìm kiếm thường', async () => {
            await run([CLEAR_IP].join('\n'), scenario);
            const button = await page.$eval(`${role('row')}[data-index="0"] ${role('open-row')}`, (b) => ({ title: b.title, label: b.getAttribute('aria-label'), text: b.textContent }));
            assert.deepStrictEqual(button, { title: 'Mở trong màn tìm kiếm để xem đầy đủ từng nguồn', label: `Mở ${CLEAR_IP} trong màn tìm kiếm`, text: 'Chi tiết' });
        });

        await t.test('nguồn không có nhãn: phần xem trước ghi mã nguồn thay cho nhãn, nguồn vẫn được hỏi như thường', async () => {
            await boot();
            await page.evaluate(() => {
                const real = window.MetisBridge.sourcesFor;
                window.MetisBridge.sourcesFor = (type) => real(type).map((s) => (s.id === 'virustotal' || s.id === 'threatfox' ? { id: s.id } : s));
            });
            await open();
            await fill(CLEAR_IP);
            await expectText('sources', 'Nguồn sẽ hỏi · IP: virustotal, Feodo Tracker, AbuseIPDB, GreyNoise, threatfox, Criminal IP');
            await start();
            await finished();
            assert.deepStrictEqual(api.queries.filter((q) => q.value === CLEAR_IP).map((q) => q.source).sort(), [...IP_SOURCES].sort(), 'hỏi theo mã nguồn, không phụ thuộc nhãn');
            assert.deepStrictEqual(pageErrors, []);
        });

        await t.test('đợt chưa xong: dù nút xuất bị mở khóa ngoài ý muốn, bấm vào cũng không xuất hay báo gì (hàm tự kiểm tra trạng thái)', async () => {
            await boot({ mutate: (a) => { scenario(a); a.hold(); } });
            await open();
            await fill(FULL_LIST);
            await start();
            await waitUntil(() => api.peakIocs >= 1, 'chưa có IOC nào được hỏi');
            const calls = await page.evaluate(() => {
                const exporter = window.MetisExport;
                const counts = { stix: 0, hunt: 0, file: 0 };
                const realStix = exporter.exportStix;
                const realHunt = exporter.exportHunt;
                const realSave = exporter.saveBlob;
                exporter.exportStix = function () { counts.stix += 1; return realStix.apply(this, arguments); };
                exporter.exportHunt = function () { counts.hunt += 1; return realHunt.apply(this, arguments); };
                exporter.saveBlob = function () { counts.file += 1; return realSave.apply(this, arguments); };
                for (const name of ['export-stix', 'export-hunt', 'export-csv']) {
                    const button = document.querySelector(`[data-role="${name}"]`);
                    button.disabled = false; // giả lập mã khác mở khóa nút (hoặc cuộc đua giữa hai lần vẽ lại thanh công cụ)
                    button.click();
                }
                return counts;
            });
            await sleep(150);
            assert.deepStrictEqual(calls, { stix: 0, hunt: 0, file: 0 });
            assert.strictEqual(api.exports.length, 0, 'không gửi yêu cầu xuất STIX');
            assert.strictEqual(api.hunts.length, 0, 'không gửi yêu cầu xuất truy vấn săn tìm');
            assert.strictEqual(await text('export-status'), '', 'không có thông báo xuất nào');
            api.release();
            await finished();
            assert.strictEqual(await page.$eval(role('export-stix'), (n) => n.disabled), false, 'xong đợt thì xuất được bình thường');
            assert.strictEqual(await page.$eval(role('export-hunt'), (n) => n.disabled), false);
            assert.deepStrictEqual(pageErrors, []);
        });

        await t.test('màn rất hẹp (320 px): tên mã độc dài không có chỗ ngắt được bẻ xuống dòng trong ô tóm tắt, không tràn ngang ra ngoài thẻ', async () => {
            const LONG = 'Z'.repeat(150);
            await boot({
                viewport: { width: 320, height: 700 },
                mutate: (a) => {
                    scenario(a);
                    a.plans[MAL_IP] = { ...a.plans[MAL_IP], threatfox: tfHit(LONG, 90), feodotracker: { ...FEODO_HIT, malware: LONG } };
                },
            });
            await open();
            await fill([MAL_IP].join('\n'));
            await start();
            await finished();
            const layout = await page.evaluate(() => {
                const row = document.querySelector('[data-role="row"]');
                const summary = row.querySelector('.bulk-summary');
                const dialog = document.querySelector('dialog.bulk-dialog');
                return {
                    text: summary.textContent, summaryScroll: summary.scrollWidth, summaryClient: summary.clientWidth,
                    rowRight: Math.round(row.getBoundingClientRect().right), dialogRight: Math.round(dialog.getBoundingClientRect().right),
                    pageScroll: document.documentElement.scrollWidth, pageWidth: window.innerWidth,
                };
            });
            assert.ok(layout.text.includes('ZZZZZZZZZZ'), `tóm tắt không chứa tên dài: ${layout.text}`);
            assert.ok(layout.summaryScroll <= layout.summaryClient + 1, `ô tóm tắt tràn ngang: ${layout.summaryScroll} > ${layout.summaryClient}`);
            assert.ok(layout.rowRight <= layout.dialogRight, `thẻ vượt khỏi hộp thoại: ${layout.rowRight} > ${layout.dialogRight}`);
            assert.ok(layout.pageScroll <= layout.pageWidth, `trang bị cuộn ngang: ${layout.pageScroll} > ${layout.pageWidth}`);
        });

        await t.test('xuất truy vấn săn tìm: gửi đúng IOC theo phạm vi và định dạng, tải tệp .txt đúng nội dung, báo kết quả và nhớ định dạng', async () => {
            await run([MAL_IP, SUS_IP, CLEAR_IP].join('\n'), scenario);
            assert.strictEqual(await page.$eval(role('export-hunt'), (n) => n.disabled), false, 'xong rồi thì xuất được');
            assert.strictEqual(await page.$eval(role('hunt-format'), (n) => n.value), 'splunk', 'mặc định là Splunk');
            assert.deepStrictEqual(await page.$$eval(`${role('hunt-format')} option`, (os) => os.map((o) => [o.value, o.textContent])),
                [['splunk', 'Splunk (SPL)'], ['kql', 'Microsoft KQL'], ['elastic', 'Elastic (KQL)']]);

            await page.selectOption(role('hunt-format'), 'kql');
            const [download] = await Promise.all([page.waitForEvent('download'), page.click(role('export-hunt'))]);
            assert.deepStrictEqual(api.hunts, [{ indicators: [MAL_IP, SUS_IP], format: 'kql' }], 'mặc định chỉ độc hại và đáng ngờ, theo thứ tự bảng');
            assert.match(download.suggestedFilename(), /^metis_hunt_kql_\d{8}-\d{6}\.txt$/);
            assert.strictEqual(fs.readFileSync(await download.path(), 'utf8'), `## Metis - gói săn tìm: kql\n${MAL_IP}\n${SUS_IP}\n`);
            await expectText('export-status', `Đã xuất ${download.suggestedFilename()} (2 IOC, 1 truy vấn).`);
            assert.strictEqual(await page.$eval(role('export-status'), (n) => n.dataset.state), 'ok');
            assert.deepStrictEqual(await page.evaluate(() => window.__notes), [`Đã xuất truy vấn săn tìm: ${download.suggestedFilename()}`]);
            assert.strictEqual(await page.evaluate(() => window.MetisExport.getHuntFormatPreference()), 'kql');

            await page.selectOption(role('scope'), 'all');
            await page.selectOption(role('hunt-format'), 'elastic');
            const [second] = await Promise.all([page.waitForEvent('download'), page.click(role('export-hunt'))]);
            assert.deepStrictEqual(api.hunts.at(-1), { indicators: [MAL_IP, SUS_IP, CLEAR_IP], format: 'elastic' }, 'mọi IOC đã có kết quả');
            assert.match(second.suggestedFilename(), /^metis_hunt_elastic_/);
            assert.strictEqual(api.exports.length, 0, 'xuất truy vấn không đụng tới STIX');

            await page.goto('http://metis.test/'); // trang và mô-đun mới, localStorage còn nguyên
            await open();
            assert.strictEqual(await page.$eval(role('hunt-format'), (n) => n.value), 'elastic', 'định dạng lần trước được nhớ');
            assert.strictEqual(await page.$eval(role('scope'), (n) => n.value), 'flagged', 'phạm vi luôn bắt đầu ở "độc hại và đáng ngờ"');
        });

        await t.test('xuất truy vấn săn tìm: chưa xong thì khóa; không có IOC độc hại thì báo rõ và không gửi; IOC bị bỏ được đếm; lỗi máy chủ hiện ra và nút dùng lại được', async () => {
            await boot({ mutate: (a) => { scenario(a); a.hold(); } });
            await open();
            await fill([MAL_IP, CLEAR_IP].join('\n'));
            await start();
            assert.strictEqual(await page.$eval(role('export-hunt'), (n) => n.disabled), true, 'chưa xong thì chưa xuất');
            api.release();
            await finished();
            assert.strictEqual(await page.$eval(role('export-hunt'), (n) => n.disabled), false);

            await run([CLEAR_IP, 'clean.example'].join('\n'));
            await page.click(role('export-hunt'));
            assert.strictEqual(await text('export-status'), 'Không có IOC độc hại hoặc đáng ngờ để xuất. Chọn "Mọi IOC đã tra cứu" nếu vẫn muốn xuất.');
            assert.strictEqual(await page.$eval(role('export-status'), (n) => n.dataset.state), 'error');
            assert.deepStrictEqual(api.hunts, [], 'không gửi yêu cầu rỗng');

            await page.selectOption(role('scope'), 'all');
            api.huntStatus = 500;
            await page.click(role('export-hunt'));
            await page.waitForFunction(() => /^Xuất thất bại/.test(document.querySelector('[data-role="export-status"]').textContent), null, { timeout: 10000 });
            assert.strictEqual(await text('export-status'), 'Xuất thất bại: Máy chủ không tạo được truy vấn.');
            assert.strictEqual(await page.$eval(role('export-hunt'), (n) => n.disabled), false, 'bấm lại được sau lỗi');
            assert.deepStrictEqual(await page.evaluate(() => window.__notes), [], 'chỉ thông báo khi thành công');

            api.huntStatus = 200;
            api.huntReply = { accepted: 1, skipped: [{ value: 'clean.example', reason: 'x' }], queries: [{ id: 'ip-1' }, { id: 'ip-2' }], text: '## gói\nq\n' };
            await page.click(role('export-hunt'));
            await stixDone();
            assert.match(await text('export-status'), /^Đã xuất metis_hunt_splunk_\d{8}-\d{6}\.txt \(1 IOC, 2 truy vấn, bỏ 1 IOC không dùng được\)\.$/);

            api.huntReply = { accepted: 0, skipped: [], queries: [], text: '' };
            await page.click(role('export-hunt'));
            await page.waitForFunction(() => /^Xuất thất bại/.test(document.querySelector('[data-role="export-status"]').textContent), null, { timeout: 10000 });
            assert.strictEqual(await text('export-status'), 'Xuất thất bại: Máy chủ không trả về truy vấn nào.');
        });

        await t.test('xuất truy vấn săn tìm: trong lúc chờ máy chủ, nút bị khóa và hiện "Đang tạo truy vấn săn tìm…"; xong thì mở lại; nút STIX không bị ảnh hưởng', async () => {
            await run([MAL_IP].join('\n'), scenario);
            api.holdHunt();
            await page.click(role('export-hunt'));
            await waitUntil(() => api.hunts.length === 1, 'yêu cầu truy vấn chưa tới máy chủ');
            assert.strictEqual(await page.$eval(role('export-hunt'), (n) => n.disabled), true, 'khóa nút khi đang xuất');
            assert.strictEqual(await page.$eval(role('export-stix'), (n) => n.disabled), false);
            assert.strictEqual(await text('export-status'), 'Đang tạo truy vấn săn tìm…');
            assert.strictEqual(await page.$eval(role('export-status'), (n) => n.dataset.state), 'busy');
            api.releaseHunt();
            await stixDone();
            assert.strictEqual(await page.$eval(role('export-hunt'), (n) => n.disabled), false);
            assert.strictEqual(api.hunts.length, 1);
        });

        await t.test('hàng xuất: phạm vi dùng chung cho STIX và truy vấn săn tìm (nhãn "Gồm" có chú thích), nút săn tìm có chú thích rõ nó không chạy gì', async () => {
            await run([MAL_IP].join('\n'), scenario);
            const info = await page.evaluate(() => ({
                scopeLabel: document.querySelector('[data-role="scope"]').closest('label').firstChild.textContent,
                scopeTitle: document.querySelector('[data-role="scope"]').title,
                huntLabel: document.querySelector('[data-role="hunt-format"]').closest('label').firstChild.textContent,
                huntTitle: document.querySelector('[data-role="export-hunt"]').title,
                huntText: document.querySelector('[data-role="export-hunt"]').textContent,
                // Thứ tự trên hàng: CSV, phạm vi, TLP, sighting, rồi STIX; ô chọn định dạng đi liền trước nút săn tìm của nó.
                order: Array.from(document.querySelector('.bulk-export').children).map((node) => node.dataset.role || node.querySelector('[data-role]').dataset.role),
            }));
            assert.deepStrictEqual(info, {
                scopeLabel: 'Gồm', scopeTitle: 'Áp dụng cho cả tệp STIX và truy vấn săn tìm.',
                huntLabel: 'Săn tìm trên',
                huntTitle: 'Tạo tệp truy vấn để tìm các IOC này trong SIEM/EDR của bạn. Chỉ tạo văn bản, không chạy gì.',
                huntText: 'Xuất truy vấn săn tìm',
                order: ['export-csv', 'scope', 'tlp', 'sightings', 'export-stix', 'hunt-format', 'export-hunt'],
            });
        });

        assert.deepStrictEqual(pageErrors, [], 'không có lỗi JavaScript nào trong toàn bộ phiên');
    } finally {
        await browser.close();
    }
});
