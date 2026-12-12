'use strict';
// Hai lỗi trong trang kết quả, cùng một nguồn gốc: một nguồn không trả thẻ nào (ví dụ Team Cymru MHR với hash SHA-256, mà MHR chỉ hỏi được MD5 và SHA-1)
// để lại khối giữ chỗ "<nguồn> - Không có dữ liệu". Khối đó (1) bị getResultStatusRank tính là "Có kết quả", nên tab nguồn và trạng thái tổng báo có kết quả
// dù mọi nguồn đều trống, và (2) hiện mã nguồn thô như "cymru_mhr" ở mọi lần tra SHA-256, dạng hash phổ biến nhất.
// Phần đầu trích hàm từ app.js để kiểm tra logic; phần sau chạy trang chính THẬT trên Chromium với backend giả (tự bỏ qua khi thiếu Playwright).
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..', '..');
const FRONTEND = path.join(ROOT, 'frontend');
const lines = fs.readFileSync(path.join(FRONTEND, 'app.js'), 'utf8').split('\n');

function extract(header, closing = '    };') {
    const start = lines.findIndex((l) => l === header);
    assert.ok(start > 0, `không thấy trong app.js: ${header}`);
    let end = start + 1;
    while (lines[end] !== closing) end++;
    return lines.slice(start, end + 1).join('\n');
}

const { getResultStatusRank, getWrapperResultStatus } = new Function(
    `${extract('    const getResultStatusRank = (card) => {')}\n${extract('    const getWrapperResultStatus = (wrapper) => {')}\nreturn { getResultStatusRank, getWrapperResultStatus };`)();
const { SOURCE_INPUT_LIMITS, splitSourcesForIndicator, describeSkippedSources } = new Function(
    `${extract('    const SOURCE_INPUT_LIMITS = {')}\n${extract('    const getSourceInputLimit = (source) => {')}\n${extract('    const splitSourcesForIndicator = (sources, indicator) => {')}\n${extract('    const describeSkippedSources = (skipped) => {')}\nreturn { SOURCE_INPUT_LIMITS, splitSourcesForIndicator, describeSkippedSources };`)();
const fallbackSources = new Function(`${extract('    const FALLBACK_SOURCES_BY_TAB = {')}\nreturn FALLBACK_SOURCES_BY_TAB;`)();

// Thẻ giả đủ cho getResultStatusRank: chỉ những gì hàm đó đọc (innerText, classList, vài bộ chọn).
const card = ({ classes = ['intel-card'], text = '', structured = false, spinner = false, empty = 0 } = {}) => ({
    innerText: text,
    classList: { contains: (name) => classes.includes(name) },
    querySelector: (selector) => {
        if (selector === '.mantis-spin, .spinner') return spinner ? {} : null;
        if (selector.startsWith('table tbody tr')) return structured ? {} : null;
        return null;
    },
    querySelectorAll: (selector) => (selector === '.hash-intel-empty' ? new Array(empty).fill({}) : []),
});
const noData = (id = 'cymru_mhr') => card({ classes: ['intel-card', 'pending-intel-card', 'no-data-placeholder'], text: `${id} - Không có dữ liệu` });
const failed = () => card({ classes: ['intel-card', 'pending-intel-card', 'error-placeholder'], text: 'circl_hashlookup - Lỗi Server returned 500' });
const loading = () => card({ classes: ['intel-card', 'pending-intel-card'], text: 'Đang tải cymru_mhr...', spinner: true });
const finding = () => card({ text: 'Team Cymru MHR 97% CSDL chống virus báo', structured: true });
const emptyHash = () => card({ text: 'Hash này không có trong CIRCL hashlookup.', empty: 1 });
const wrapperOf = (...children) => ({ children, querySelector: (selector) => (selector === '.error-card' ? null : null) });

test('khối giữ chỗ "Không có dữ liệu" là không có kết quả (hạng 2), không phải "Có kết quả" (hạng 0)', () => {
    assert.strictEqual(getResultStatusRank(noData()), 2);
    assert.strictEqual(getResultStatusRank(noData('ripe')), 2);
    // các trạng thái khác giữ nguyên
    assert.strictEqual(getResultStatusRank(finding()), 0);
    assert.strictEqual(getResultStatusRank(emptyHash()), 2);
    assert.strictEqual(getResultStatusRank(failed()), 3);
    assert.strictEqual(getResultStatusRank(loading()), 1);
    // đang xử lý và lỗi vẫn thắng nhãn "không có dữ liệu" nếu một khối mang cả hai
    assert.strictEqual(getResultStatusRank(card({ classes: ['intel-card', 'no-data-placeholder'], text: 'x', spinner: true })), 1);
    assert.strictEqual(getResultStatusRank(card({ classes: ['intel-card', 'no-data-placeholder', 'error-placeholder'], text: 'x' })), 3);
    // lớp CSS là thứ quyết định, không phải chữ: một thẻ thật tình cờ chứa chữ đó vẫn là "Có kết quả"
    assert.strictEqual(getResultStatusRank(card({ text: 'ghi chú: không có dữ liệu thêm', structured: true })), 0);
});

test('trạng thái tổng: mọi nguồn đều trống thì "Không tìm thấy kết quả", chỉ cần một nguồn có kết quả thì "Có kết quả"', () => {
    const key = (...children) => getWrapperResultStatus(wrapperOf(...children)).key;
    assert.strictEqual(key(emptyHash(), noData()), 'no-findings', 'CIRCL trống và MHR không áp dụng được');
    assert.strictEqual(key(noData()), 'no-findings');
    assert.strictEqual(key(noData('a'), noData('b')), 'no-findings');
    assert.strictEqual(key(finding(), noData()), 'findings');
    assert.strictEqual(key(noData(), finding()), 'findings');
    assert.strictEqual(key(failed(), noData()), 'error');
    assert.strictEqual(key(loading(), noData()), 'processing');
    assert.strictEqual(key(finding(), failed()), 'findings');
    // không có thẻ nào (chỉ banner, thanh sighting...) thì không có kết quả
    assert.strictEqual(key(), 'no-findings');
    assert.strictEqual(getWrapperResultStatus(wrapperOf({ classList: { contains: () => false } })).key, 'no-findings');
});

test('Team Cymru MHR chỉ được hỏi cho MD5 và SHA-1: đúng bằng các độ dài mà backend nhận', () => {
    const backend = fs.readFileSync(path.join(ROOT, 'backend', 'intel_query.py'), 'utf8');
    const kinds = backend.match(/_CYMRU_MHR_KINDS\s*=\s*\{([^}]*)\}/);
    assert.ok(kinds, 'không thấy _CYMRU_MHR_KINDS trong backend');
    const supported = new Set([...kinds[1].matchAll(/(\d+)\s*:/g)].map((m) => Number(m[1])));
    assert.deepStrictEqual([...supported].sort((a, b) => a - b), [32, 40]);
    const { accepts } = SOURCE_INPUT_LIMITS.cymru_mhr;
    for (let length = 0; length <= 130; length += 1) {
        assert.strictEqual(accepts('a'.repeat(length)), supported.has(length), `độ dài ${length}`);
    }
});

test('splitSourcesForIndicator: bỏ nguồn không áp dụng được, giữ thứ tự, không đụng nguồn khác', () => {
    const md5 = '44d88612fea8a8f36de82e1278abb02f';
    const sha1 = '3395856ce81f2b7382dee72602f798b642f14140';
    const sha256 = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f';
    const sources = ['virustotal', 'cymru_mhr', 'circl_hashlookup'];
    assert.deepStrictEqual(splitSourcesForIndicator(sources, md5), { kept: sources, skipped: [] });
    assert.deepStrictEqual(splitSourcesForIndicator(sources, sha1), { kept: sources, skipped: [] });
    assert.deepStrictEqual(splitSourcesForIndicator(sources, sha256), { kept: ['virustotal', 'circl_hashlookup'], skipped: ['cymru_mhr'] });
    assert.deepStrictEqual(splitSourcesForIndicator(sources, 'a'.repeat(128)), { kept: ['virustotal', 'circl_hashlookup'], skipped: ['cymru_mhr'] });
    // chữ hoa và khoảng trắng hai đầu vẫn là MD5/SHA-1 hợp lệ
    assert.deepStrictEqual(splitSourcesForIndicator(['cymru_mhr'], `  ${md5.toUpperCase()}\n`).kept, ['cymru_mhr']);
    // không phải hash: ký tự ngoài hex, chuỗi rỗng, giá trị không phải chuỗi
    for (const bad of ['g'.repeat(32), `${md5}.`, `${md5} ${md5}`, `${md5}\n${md5}`, '', '   ', null, undefined, 12345, ['a'.repeat(32)], {}, '8.8.8.8', 'example.com']) {
        assert.deepStrictEqual(splitSourcesForIndicator(['cymru_mhr'], bad), { kept: [], skipped: ['cymru_mhr'] }, JSON.stringify(bad));
    }
    // mục giữ chỗ khi chưa tick nguồn nào không phải một nguồn thật
    assert.deepStrictEqual(splitSourcesForIndicator(['__none__'], sha256), { kept: [], skipped: [] });
    assert.deepStrictEqual(splitSourcesForIndicator(['__none__', 'virustotal'], md5), { kept: ['virustotal'], skipped: [] });
    // đầu vào lạ không ném lỗi
    for (const bad of [null, undefined, 'cymru_mhr', 5, {}]) assert.deepStrictEqual(splitSourcesForIndicator(bad, md5), { kept: [], skipped: [] });
    // nguồn không có trong bảng giới hạn luôn được giữ, kể cả tên lạ hoặc tên trùng thuộc tính của Object
    assert.deepStrictEqual(splitSourcesForIndicator(['toString', 'constructor', '__proto__', 'hasOwnProperty', 'x'], sha256), { kept: ['toString', 'constructor', '__proto__', 'hasOwnProperty', 'x'], skipped: [] });
});

test('describeSkippedSources: mỗi lý do một lần, ngăn cách bằng "; ", bỏ qua mục lạ', () => {
    const mhr = SOURCE_INPUT_LIMITS.cymru_mhr.reason;
    assert.strictEqual(describeSkippedSources(['cymru_mhr']), mhr);
    assert.strictEqual(describeSkippedSources(['cymru_mhr', 'cymru_mhr']), mhr, 'cùng một nguồn hai lần chỉ nói một lần');
    assert.strictEqual(describeSkippedSources([]), '');
    for (const bad of [null, undefined, 'cymru_mhr', 5, {}]) assert.strictEqual(describeSkippedSources(bad), '');
    assert.strictEqual(describeSkippedSources(['unknown', 'toString', '__proto__', 'constructor']), '', 'nguồn không có trong bảng không có lý do');
    assert.strictEqual(describeSkippedSources(['unknown', 'cymru_mhr']), mhr);
    // hai nguồn có hai lý do khác nhau thì nối bằng "; "; hai nguồn cùng lý do thì chỉ nói một lần
    SOURCE_INPUT_LIMITS.fake_a = { accepts: () => false, reason: 'A chỉ nhận X' };
    SOURCE_INPUT_LIMITS.fake_b = { accepts: () => false, reason: 'A chỉ nhận X' };
    SOURCE_INPUT_LIMITS.fake_c = { accepts: () => false, reason: 'C chỉ nhận Y' };
    try {
        assert.strictEqual(describeSkippedSources(['cymru_mhr', 'fake_a', 'fake_b', 'fake_c']), `${mhr}; A chỉ nhận X; C chỉ nhận Y`);
        assert.strictEqual(describeSkippedSources(['fake_c', 'fake_a']), 'C chỉ nhận Y; A chỉ nhận X', 'giữ thứ tự gặp đầu tiên');
    } finally {
        delete SOURCE_INPUT_LIMITS.fake_a; delete SOURCE_INPUT_LIMITS.fake_b; delete SOURCE_INPUT_LIMITS.fake_c;
    }
});

test('bảng SOURCE_INPUT_LIMITS: mỗi mục trỏ tới một nguồn có thật ở tab hash và có lý do dễ đọc', () => {
    const ids = new Set(Object.values(fallbackSources).flat().map((s) => s.id));
    const hashIds = new Set(fallbackSources.hash.map((s) => s.id));
    for (const [id, limit] of Object.entries(SOURCE_INPUT_LIMITS)) {
        assert.ok(ids.has(id), `${id} không có trong danh sách nguồn`);
        assert.ok(hashIds.has(id), `${id} chỉ dành cho hash`);
        assert.strictEqual(typeof limit.accepts, 'function');
        assert.ok(typeof limit.reason === 'string' && limit.reason.length > 10, `${id} thiếu lý do`);
    }
    assert.ok(Object.keys(SOURCE_INPUT_LIMITS).includes('cymru_mhr'));
});

test('performSearch dùng bộ lọc và kết thúc đúng ở nhánh không còn nguồn nào', () => {
    const app = lines.join('\n');
    assert.match(app, /const \{ kept: sourcesToFetch, skipped: skippedSources \} = splitSourcesForIndicator\(cachedSources, requestIndicator\);/);
    const start = app.indexOf('if (sourcesToFetch.length === 0) {');
    assert.ok(start > 0, 'không thấy nhánh không có nguồn');
    // lấy đúng thân khối bằng cách đếm ngoặc nhọn (các `${...}` trong chuỗi mẫu đều cân), rồi bỏ dòng chú thích: chú thích có thể nhắc tên các cách làm đã bị loại
    const open = app.indexOf('{', start);
    let depth = 0;
    let close = -1;
    for (let k = open; k < app.length && close < 0; k += 1) {
        if (app[k] === '{') depth += 1;
        else if (app[k] === '}') { depth -= 1; if (depth === 0) close = k; }
    }
    assert.ok(close > open, 'khối không đóng');
    const branch = app.slice(open + 1, close).split('\n').filter((l) => !l.trim().startsWith('//')).join('\n');
    assert.ok(branch.length < 2500, `khối dài bất thường (${branch.length} ký tự): đếm ngoặc có thể sai`);
    assert.ok(branch.trimEnd().endsWith('continue;'), 'nhánh phải kết thúc bằng continue; để không chạy tiếp luồng tra cứu và lưu một bản ghi lịch sử rỗng');
    assert.ok(branch.includes('insertAdjacentHTML'), 'phải thêm thông báo bằng insertAdjacentHTML để không dựng lại các thanh đã gắn');
    assert.ok(!branch.includes('innerHTML +='), 'innerHTML += làm mất trình nghe sự kiện của các thanh đã gắn');
    assert.ok(branch.includes("ensureResultNavGroup(i, { indicator: requestIndicator, type: actualType }, 'success')"), 'thiếu đóng nhóm điều hướng');
    assert.ok(branch.includes('updateResultEntryStatus(i, wrapper);'), 'thiếu cập nhật trạng thái: đầu trang kẹt ở "Đang tải"');
    assert.ok(branch.includes('describeSkippedSources(skippedSources)'), 'lý do phải lấy từ describeSkippedSources');
    assert.ok(branch.includes('esc(skippedWhy)'), 'lý do phải được thoát');
});

// ── Trang chính thật trên Chromium, backend giả ────────────────────────────────────────────────────────────────

const ORIGIN = 'http://metis.test';
const TYPES = {
    '.html': 'text/html; charset=utf-8', '.js': 'application/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
    '.json': 'application/json', '.png': 'image/png', '.ico': 'image/x-icon', '.webmanifest': 'application/manifest+json',
};
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function loadPlaywright() {
    try { return require('playwright'); } catch (_) { return null; }
}

// Mỗi nguồn được hỏi bằng một yêu cầu riêng (`sources: [id]`). CIRCL: hash không có; MHR: có bản ghi nếu là MD5; mọi nguồn khác không trả thẻ nào.
function answer(body) {
    const id = (body.sources || [])[0];
    const out = { indicator: body.indicator, type: 'hash' };
    if (id === 'circl_hashlookup') out.circl_hashlookup = { source: 'CIRCL hashlookup', hash: body.indicator, found: false };
    if (id === 'cymru_mhr' && /^[0-9a-f]{32}$/i.test(body.indicator)) {
        out.cymru_mhr = { source: 'Team Cymru MHR', hash: body.indicator, hash_type: 'md5', found: true, detection_percent: 97, last_seen: '2026-12-08T19:44:25Z', resolver: 'Cloudflare' };
    }
    return out;
}

async function openHashSearch(t) {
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
        const errors = [];
        const asked = [];
        page.on('pageerror', (e) => errors.push(String(e).split('\n')[0]));
        await page.route('**/*', (route) => {
            const request = route.request();
            const url = new URL(request.url());
            if (url.origin !== ORIGIN) return route.abort();
            if (url.pathname.startsWith('/api/')) {
                let body = {};
                if (url.pathname === '/api/query/hash') {
                    const sent = JSON.parse(request.postData() || '{}');
                    asked.push(sent.sources);
                    body = answer(sent);
                } else if (url.pathname === '/api/auth/me') {
                    body = { id: 'workstation_user', username: 'local_analyst', role: 'admin' };
                } else if (url.pathname === '/api/meta/tags' || url.pathname === '/api/meta/malware') {
                    body = [];
                }
                return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
            }
            const file = path.join(FRONTEND, url.pathname === '/' ? 'index.html' : url.pathname.slice(1));
            if (!file.startsWith(FRONTEND) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) return route.fulfill({ status: 404, body: 'not found' });
            return route.fulfill({ status: 200, contentType: TYPES[path.extname(file)] || 'application/octet-stream', body: fs.readFileSync(file) });
        });
        await page.goto(`${ORIGIN}/`);
        await page.waitForLoadState('networkidle');
        await sleep(500);
        const click = (selector) => page.evaluate((sel) => { const el = document.querySelector(sel); if (el) el.click(); return !!el; }, selector);
        await click('.nav-item[data-tab="ioc-search"]');
        await page.waitForFunction(() => document.getElementById('ioc-tab-hash'), null, { timeout: 15000 });
        await click('#ioc-tab-hash');
        await sleep(400);

        // Chọn đúng các nguồn muốn, gõ hash, tìm, chờ mọi khối đang tải xong rồi đọc DOM.
        async function search(hash, ids) {
            asked.length = 0;
            await page.evaluate((want) => {
                document.querySelectorAll('#source-checkboxes input[type=checkbox]').forEach((cb) => {
                    const on = want.includes(cb.dataset.source);
                    if (cb.checked !== on) { cb.checked = on; cb.dispatchEvent(new Event('change', { bubbles: true })); }
                });
            }, ids);
            await page.evaluate((value) => { document.getElementById('ioc-input').value = value; }, hash);
            await click('#btn-search');
            await page.waitForFunction(() => document.querySelector('#results-container .result-block')
                && !document.querySelector('#results-container .pending-intel-card:not(.no-data-placeholder):not(.error-placeholder)'), null, { timeout: 15000 });
            await sleep(500);
            const dom = await page.evaluate(() => {
                const entry = document.querySelector('#results-container .result-block');
                return {
                    status: (entry.querySelector('.result-entry-status')?.innerText || '').trim(),
                    tabs: Array.from(entry.querySelectorAll('.result-source-tab')).map((b) => `${b.dataset.source}:${b.dataset.status}`),
                    placeholders: Array.from(entry.querySelectorAll('.no-data-placeholder')).map((e) => e.innerText.trim()),
                    empty: Array.from(entry.querySelectorAll('.empty-state')).map((e) => e.innerText.trim()),
                    text: entry.innerText.replace(/\s+/g, ' '),
                };
            });
            const result = { asked: asked.map((sources) => sources.join(',')).sort(), ...dom };
            await click('#btn-reset');
            await sleep(300);
            await click('#ioc-tab-hash');
            await sleep(300);
            return result;
        }
        return { browser, errors, search, ids: await page.evaluate(() => Array.from(document.querySelectorAll('#source-checkboxes input[type=checkbox]')).map((cb) => cb.dataset.source)) };
    } catch (err) {
        await browser.close();
        throw err;
    }
}

test('trang chính thật: SHA-256 không hỏi MHR, không hiện khối thừa và trạng thái tổng đúng', { timeout: 180000 }, async (t) => {
    const env = await openHashSearch(t);
    if (!env) return;
    const { browser, errors, search, ids } = env;
    try {
        assert.ok(ids.includes('cymru_mhr') && ids.includes('circl_hashlookup') && ids.includes('tweetfeed'), `thiếu nguồn ở tab hash: ${ids}`);
        const sha256 = 'a'.repeat(64);
        const md5 = 'c'.repeat(32);

        // SHA-256, MHR + CIRCL (CIRCL không có hash này): chỉ hỏi CIRCL, không có khối giữ chỗ, mọi nguồn trống nên "Không tìm thấy kết quả".
        let r = await search(sha256, ['cymru_mhr', 'circl_hashlookup']);
        assert.deepStrictEqual(r.asked, ['circl_hashlookup']);
        assert.deepStrictEqual(r.placeholders, []);
        assert.ok(!r.text.includes('cymru_mhr'), 'không được lộ mã nguồn thô');
        assert.deepStrictEqual(r.tabs, ['CIRCL hashlookup:no-findings']);
        assert.strictEqual(r.status, 'Không tìm thấy kết quả');

        // SHA-256 chỉ với MHR: không có yêu cầu nào, nói rõ vì sao, và đầu trang không kẹt ở "Đang tải".
        r = await search(sha256, ['cymru_mhr']);
        assert.deepStrictEqual(r.asked, []);
        assert.deepStrictEqual(r.empty, ['Không có nguồn nào đã chọn tra được IOC này: Team Cymru MHR chỉ nhận hash MD5 và SHA-1.']);
        assert.strictEqual(r.status, 'Không tìm thấy kết quả');
        assert.ok(!r.text.includes('Đang tải'), r.text);

        // MD5: cả hai nguồn được hỏi, MHR có kết quả nên tổng là "Có kết quả" và tab CIRCL (trống) vẫn là "không tìm thấy".
        r = await search(md5, ['cymru_mhr', 'circl_hashlookup']);
        assert.deepStrictEqual(r.asked, ['circl_hashlookup', 'cymru_mhr']);
        assert.deepStrictEqual(r.placeholders, []);
        assert.deepStrictEqual([...r.tabs].sort(), ['CIRCL hashlookup:no-findings', 'Team Cymru MHR:findings']);
        assert.strictEqual(r.status, 'Có kết quả');
        assert.ok(r.text.includes('97% CSDL chống virus báo'));

        // Chưa tick nguồn nào: nói đúng điều đó, không gửi yêu cầu nào và không hiện "__none__".
        r = await search(md5, []);
        assert.deepStrictEqual(r.asked, []);
        assert.deepStrictEqual(r.empty, ['Chưa chọn nguồn nào.']);
        assert.ok(!r.text.includes('__none__'), r.text);
        assert.strictEqual(r.status, 'Không tìm thấy kết quả');

        assert.deepStrictEqual(errors, [], `lỗi JavaScript:\n${errors.join('\n')}`);
    } finally {
        await browser.close();
    }
});

test('trang chính thật: nguồn trả về rỗng (khối giữ chỗ) không làm tab nguồn và trạng thái tổng báo "Có kết quả"', { timeout: 180000 }, async (t) => {
    const env = await openHashSearch(t);
    if (!env) return;
    const { browser, errors, search } = env;
    try {
        // TweetFeed trả `{}` (không thẻ nào): khối "tweetfeed - Không có dữ liệu". CIRCL cũng trống. Trước khi sửa, tổng báo "Có kết quả".
        let r = await search('b'.repeat(40), ['tweetfeed', 'circl_hashlookup']);
        assert.deepStrictEqual(r.asked, ['circl_hashlookup', 'tweetfeed']);
        assert.strictEqual(r.placeholders.length, 1, JSON.stringify(r.placeholders));
        assert.ok(r.tabs.length === 2 && r.tabs.every((tab) => tab.endsWith(':no-findings')), `mọi tab phải là "không tìm thấy": ${r.tabs}`);
        assert.strictEqual(r.status, 'Không tìm thấy kết quả');

        // Một nguồn có kết quả thật cùng một khối giữ chỗ: tổng vẫn là "Có kết quả", tab của khối giữ chỗ vẫn là "không tìm thấy".
        r = await search('c'.repeat(32), ['tweetfeed', 'cymru_mhr']);
        assert.strictEqual(r.status, 'Có kết quả');
        assert.ok(r.tabs.includes('Team Cymru MHR:findings'), r.tabs.join(' | '));
        assert.strictEqual(r.tabs.filter((tab) => tab.endsWith(':no-findings')).length, 1, r.tabs.join(' | '));

        assert.deepStrictEqual(errors, [], `lỗi JavaScript:\n${errors.join('\n')}`);
    } finally {
        await browser.close();
    }
});
