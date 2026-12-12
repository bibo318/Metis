'use strict';
// Giao diện Software Watch phải đi cùng hợp đồng của máy chủ: cùng danh sách định dạng webhook, cùng giới hạn
// SBOM, các cờ cài đặt mới thực sự được gửi đi, và danh sách không hiện dữ liệu cũ sau khi dữ liệu vừa đổi.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..', '..');
const read = (...parts) => fs.readFileSync(path.join(ROOT, ...parts), 'utf8');
const APP = read('frontend', 'app.js');
const SW_PY = read('backend', 'software_monitor.py');
const MAIN_PY = read('backend', 'main.py');

function between(src, start, end) {
    const i = src.indexOf(start);
    assert.notStrictEqual(i, -1, `không thấy: ${start}`);
    const j = src.indexOf(end, i + start.length);
    assert.notStrictEqual(j, -1, `không thấy: ${end}`);
    return src.slice(i, j);
}

test('settings form offers exactly the webhook formats the server accepts', () => {
    const serverList = SW_PY.match(/^WEBHOOK_FORMATS\s*=\s*\(([^)]*)\)/m);
    assert.ok(serverList, 'không đọc được WEBHOOK_FORMATS của máy chủ');
    const server = [...serverList[1].matchAll(/"([a-z]+)"/g)].map((m) => m[1]);
    const ui = [...between(APP, 'const SW_WEBHOOK_FORMATS = [', '];').matchAll(/\['([a-z]+)'/g)].map((m) => m[1]);
    assert.ok(server.length >= 5, 'danh sách định dạng của máy chủ trống bất thường');
    assert.deepStrictEqual([...ui].sort(), [...server].sort());
});

test('the SBOM size limit shown to the user matches the server limit', () => {
    const server = MAIN_PY.match(/MAX_SBOM_BYTES\s*=\s*(\d+)\s*\*\s*1024\s*\*\s*1024/);
    const ui = APP.match(/SW_SBOM_MAX_BYTES\s*=\s*(\d+)\s*\*\s*1024\s*\*\s*1024/);
    assert.ok(server && ui, 'không đọc được giới hạn SBOM');
    assert.strictEqual(ui[1], server[1]);
});

test('saving sends the webhook format and the auto-scan settings', () => {
    const save = between(APP, "byId('sw-webhook-save')?.addEventListener", "byId('sw-webhook-test')");
    for (const key of ['webhook_url', 'webhook_format', 'webhook_enabled', 'webhook_epss_threshold', 'auto_scan_enabled', 'auto_scan_interval_hours']) {
        assert.ok(save.includes(`${key}:`), `${key} không được gửi khi lưu`);
    }
});

test('the test button sends the chosen format along with the URL', () => {
    const body = between(APP, "byId('sw-webhook-test')?.addEventListener", '    function swGetEnvList');
    assert.match(body, /JSON\.stringify\(\{\s*url,\s*format:/);
});

test('Save and Test are wired with optional chaining: a viewer has neither button', () => {
    assert.match(APP, /byId\('sw-webhook-save'\)\?\.addEventListener/);
    assert.match(APP, /byId\('sw-webhook-test'\)\?\.addEventListener/);
});

test('reloading after a change bypasses the HTTP cache the server allows', () => {
    const body = between(APP, 'async function swLoadAndRender()', 'async function swScanAll()');
    for (const call of ['swFetchAssets(true)', 'swFetchAlerts(true)', 'swFetchSummary(true)']) {
        assert.ok(body.includes(call), `${call} thiếu trong swLoadAndRender`);
    }
});

test('scanning on open respects the role and the server-side auto-scan setting', () => {
    const body = between(APP, 'async function swWatchOpen()', '// Expose globally');
    assert.match(body, /auto_scan_enabled/);
    assert.match(body, /auto_scan_interval_hours/);
    assert.match(body, /swCanRole\('analyst'\)/);
});

test('the SBOM import button is offered to analysts only and opens the modal', () => {
    assert.match(APP, /swCanRole\('analyst'\)\s*\?\s*`<button id="sw-btn-import-sbom"/);
    assert.match(APP, /getElementById\('sw-btn-import-sbom'\)\?\.addEventListener\('click', swShowSbomImport\)/);
});
