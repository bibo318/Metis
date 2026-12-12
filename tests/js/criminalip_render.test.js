'use strict';
// renderCriminalIP nằm trong closure DOMContentLoaded của app.js nên được trích ra theo mốc dòng rồi chạy với stub.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const lines = fs.readFileSync(path.join(__dirname, '..', '..', 'frontend', 'app.js'), 'utf8').split('\n');
const start = lines.findIndex((l) => l === '    const renderCriminalIP = (data) => {');
assert.ok(start > 0, 'không thấy renderCriminalIP trong app.js');
let end = start + 1;
while (lines[end] !== '    };') end++;
const fnText = lines.slice(start, end + 1).join('\n');

// Giống esc() thật: innerHTML của text node, chỉ thoát & < > (KHÔNG thoát dấu nháy).
const esc = (s) => (s === undefined || s === null ? '' : String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'));
const render = new Function('esc', 'renderError', 'renderNoData',
    `${fnText}\nreturn renderCriminalIP;`)(esc, (e) => `[ERROR:${esc(e)}]`, (m) => `[NODATA:${esc(m)}]`);

const has = (html, needle) => assert.ok(html.includes(needle), `thiếu: ${needle}\n${html}`);
const lacks = (html, needle) => assert.ok(!html.includes(needle), `thừa: ${needle}\n${html}`);

const FULL_IP = {
    source: 'Criminal IP', ip: '198.51.100.7', risk_level: 'Dangerous', risk_level_inbound: 'Dangerous', risk_level_outbound: 'Low',
    inbound_score: 4, outbound_score: 2, issues: ['Tor', 'Scanner', 'Hosting'], categories: ['malware'],
    ids_count: 3, ids_alerts: ['Attempted Information Leak'], country: 'NL', city: 'Amsterdam', organization: 'Example Hosting BV',
    as_name: 'EXAMPLE-AS', as_number: 64500,
    open_ports: { count: 14, items: [
        { port: 22, transport: 'tcp', service: 'OpenSSH', version: '8.9', vulnerable: false },
        { port: 443, transport: 'tcp', service: 'nginx', version: '', vulnerable: true }] },
    vulnerability: { count: 2, items: [{ cve_id: 'CVE-2023-0001', cvss: 9.8, service: 'nginx' }, { cve_id: 'CVE-2022-9', cvss: null, service: '' }] },
};

test('lỗi và dữ liệu rỗng', () => {
    assert.strictEqual(render(null), '[NODATA:Không có dữ liệu Criminal IP]');
    assert.strictEqual(render({ error: 'Criminal IP: Invalid API key.' }), '[ERROR:Criminal IP: Invalid API key.]');
    assert.strictEqual(render({ source: 'Criminal IP' }), '[NODATA:Không có dữ liệu Criminal IP]');
});

test('báo cáo IP đầy đủ', () => {
    const html = render(FULL_IP);
    for (const s of ['198.51.100.7', 'Inbound Dangerous', 'Outbound Low', 'title="4/5"', 'title="2/5"', '>Tor<', '>Hosting<',
        'malware', 'Attempted Information Leak', 'NL · Amsterdam', 'Example Hosting BV', 'AS64500 · EXAMPLE-AS',
        '22/tcp OpenSSH 8.9', '443/tcp nginx', '+12 cổng khác', 'CVE-2023-0001 · CVSS 9.8', 'CVE-2022-9']) has(html, s);
    lacks(html, 'CVSS null');
    lacks(html, '/100');   // không còn "Score: 0/100" giả
});

test('cờ trung tính (Hosting/Cloud/Mobile) không bị tô như mối đe dọa', () => {
    const html = render(FULL_IP);
    assert.ok(html.match(/<span style="([^"]*)">Hosting<\/span>/)[1].includes('148,163,184'));
    assert.ok(html.match(/<span style="([^"]*)">Tor<\/span>/)[1].includes('239,68,68'));
});

test('IP chưa có dữ liệu: không hiện số 0 giả, nêu rõ chưa có dữ liệu', () => {
    const html = render({ source: 'Criminal IP', ip: '203.0.113.9', risk_level: '', issues: [], categories: [], ids_count: 0,
        ids_alerts: [], country: '', city: '', organization: '', as_name: '', as_number: null,
        open_ports: { count: 0, items: [] }, vulnerability: { count: 0, items: [] } });
    has(html, 'chưa có đánh giá rủi ro');
    lacks(html, 'Open ports');
    lacks(html, 'CVEs');
});

test('IP đã biết và sạch: số 0 là quan sát thật', () => {
    const html = render({ source: 'Criminal IP', ip: '203.0.113.10', risk_level: 'Safe', risk_level_inbound: 'Safe',
        risk_level_outbound: 'Safe', inbound_score: 1, outbound_score: 1, issues: [],
        open_ports: { count: 0, items: [] }, vulnerability: { count: 0, items: [] } });
    has(html, 'Safe');
    has(html, 'Open ports');
    has(html, 'CVEs');
    lacks(html, 'chưa có đánh giá');
});

test('domain: chuỗi do bên thứ ba kiểm soát không thoát được khỏi văn bản hay thuộc tính', () => {
    const html = render({ source: 'Criminal IP', domain: 'bad.example', report_count: 3, risk_level: 'Dangerous',
        issues: ['phishing_record'], countries: ['US', 'DE'], technologies: ['nginx'], connected_ip_count: 5,
        reports: [{ scan_id: 'a1', url: 'http://bad.example/" onmouseover="alert(1)', title: '<img src=x onerror=alert(1)>',
            risk_level: 'Dangerous', scanned_at: '2026-11-20 09:00:00' }] });
    for (const s of ['bad.example', 'Dangerous', 'phishing_record', 'US, DE', 'nginx', '2026-11-20 09:00:00',
        '&lt;img src=x onerror=alert(1)&gt;', '&quot; onmouseover=&quot;alert(1)']) has(html, s);
    lacks(html, '<img');
    lacks(html, '" onmouseover="');
});

test('domain chưa có báo cáo quét: không phải lỗi và không phải "an toàn"', () => {
    const html = render({ source: 'Criminal IP', domain: 'fresh.example', report_count: 0, risk_level: '', issues: [],
        countries: [], technologies: [], connected_ip_count: 0, reports: [] });
    has(html, 'chưa có báo cáo quét nào');
    has(html, 'không có nghĩa là an toàn');
});

test('dữ liệu sai hình dạng không làm thẻ bị lỗi', () => {
    for (const junk of [
        { ip: '1.1.1.1', issues: 'x', categories: null, open_ports: 5, vulnerability: [], reports: 3 },
        { ip: '1.1.1.1', open_ports: { count: 2, items: [null, 5, 'x'] }, vulnerability: { count: 1, items: [null] } },
        { domain: 'a.b', reports: [null], report_count: 'x' },
    ]) assert.doesNotThrow(() => render(junk));
});
