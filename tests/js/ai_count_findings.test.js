'use strict';
// AI case (giao diện): aiCountFindings quyết định một nguồn được gửi lên backend với trạng thái "findings_or_context" hay "no_obvious_findings" (frontend/app.js, đường
// "Phân tích bằng AI"). Hàm nằm trong closure DOMContentLoaded nên được trích NGUYÊN VĂN theo mốc dòng rồi chạy thật.
// Lỗi cần chặn: nguồn tự báo "không có bản ghi" (found: false) hay "bỏ qua" (skipped: true) vẫn mang các khóa siêu dữ liệu (tên nguồn, giá trị đã tra, địa chỉ dịch vụ,
// thông điệp) nên bị đếm thành "có kết quả" => vụ việc AI tưởng bảy nguồn mới (CIRCL, Cymru, RDAP, InternetDB, Mnemonic, Feodo, Criminal IP) đều có dữ liệu.
// Quy tắc khớp _count_result ở backend/ai_case_service.py (tests/test_ai_case_status.py): khóa danh sách được xét TRƯỚC found/skipped.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const lines = fs.readFileSync(path.join(__dirname, '..', '..', 'frontend', 'app.js'), 'utf8').split('\n');

function extract(header, closing) {
    const start = lines.findIndex((l) => l === header);
    assert.ok(start >= 0, `không thấy trong app.js: ${header}`);
    let end = start + 1;
    while (lines[end] !== closing) { end++; assert.ok(end < lines.length, `không thấy dòng đóng của: ${header}`); }
    return lines.slice(start, end + 1).join('\n');
}

const HEADER = '    const aiCountFindings = (value) => {';
assert.strictEqual(lines.filter((l) => l === HEADER).length, 1, 'phải có đúng một aiCountFindings trong app.js');
const aiCountFindings = new Function(`${extract(HEADER, '    };')}\nreturn aiCountFindings;`)();

const LIST_KEYS = ['results', 'data', 'records', 'matches', 'articles', 'tweets', 'posts', 'victims', 'pulses', 'detections', 'relationships'];

test('giá trị rỗng hoặc không phải đối tượng được tính là 0', () => {
    for (const value of [null, undefined, 0, 1, '', 'text', true, false, NaN]) {
        assert.strictEqual(aiCountFindings(value), 0, String(value));
    }
});

test('mảng được đếm theo độ dài', () => {
    assert.strictEqual(aiCountFindings([]), 0);
    assert.strictEqual(aiCountFindings([1, 2, 3]), 3);
});

test('mỗi khóa danh sách được đếm theo độ dài của nó', () => {
    for (const key of LIST_KEYS) {
        assert.strictEqual(aiCountFindings({ [key]: [1, 2] }), 2, key);
        assert.strictEqual(aiCountFindings({ [key]: [], other: 'x', more: 1 }), 0, `${key} rỗng thì không đếm khóa khác`);
    }
});

test('found: false là "không có bản ghi" dù còn nhiều khóa siêu dữ liệu', () => {
    const miss = {
        source: 'CIRCL hashlookup', hash: 'a'.repeat(64), hash_type: 'sha256', service_url: 'https://www.circl.lu/services/hashlookup/', found: false, message: 'Hash not found',
    };
    assert.strictEqual(aiCountFindings(miss), 0);
    assert.strictEqual(aiCountFindings({ source: 'Feodo Tracker', ip: '45.33.32.156', found: false, feed_size: 400, feed_updated: '2026-12-12' }), 0);
    assert.strictEqual(aiCountFindings({ source: 'Criminal IP', ip: '45.33.32.156', found: false, risk_level: '', issues: [] }), 0);
});

test('skipped: true là "bỏ qua, không gửi đi" nên không có kết quả', () => {
    assert.strictEqual(aiCountFindings({ source: 'Shodan InternetDB', ip: '10.0.0.1', found: false, skipped: true, message: 'Only public IP addresses are looked up' }), 0);
    assert.strictEqual(aiCountFindings({ found: true, skipped: true, ip: '10.0.0.1' }), 0);
});

test('found: true hoặc không có cờ found vẫn đếm các khóa như trước', () => {
    assert.strictEqual(aiCountFindings({ found: true, hash: 'a'.repeat(64), known_in: ['NSRL'], trust: 80 }), 4);
    assert.strictEqual(aiCountFindings({ a: 1, b: 2 }), 2);
    assert.strictEqual(aiCountFindings({ found: null, a: 1 }), 2, 'found khác false không phải "không có bản ghi"');
    assert.strictEqual(aiCountFindings({ found: 0, a: 1 }), 2, 'chỉ false đúng nghĩa mới là "không có bản ghi"');
    assert.strictEqual(aiCountFindings({ skipped: false, a: 1 }), 2);
});

test('raw, normalized và meta không được đếm', () => {
    assert.strictEqual(aiCountFindings({ raw: {}, normalized: {}, meta: {}, a: 1 }), 1);
    assert.strictEqual(aiCountFindings({ raw: { x: 1 } }), 0);
});

test('khóa danh sách được xét trước found/skipped (giống _count_result ở backend)', () => {
    assert.strictEqual(aiCountFindings({ found: false, records: [1, 2] }), 2);
    assert.strictEqual(aiCountFindings({ skipped: true, results: [1] }), 1);
});

test('đối tượng rỗng là 0', () => {
    assert.strictEqual(aiCountFindings({}), 0);
});
