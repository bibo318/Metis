'use strict';
// Chip EPSS của dòng kết quả PoC (tab Vulnerability Intelligence). Hàm dựng (pocEpssChipHtml, cveSignalPercent) nằm trong closure DOMContentLoaded của app.js nên được trích ra theo mốc dòng rồi chạy THẬT.
// Lỗi cũ cần chặn tái phát: backend không gắn `epss` vào dòng kết quả nên chip không bao giờ hiện; còn khi có thì giao diện in số thô "EPSS 0.97" (làm tròn hai chữ số, mọi CVE có xác suất thấp đều thành "0.00").
// Backend gắn `epss` và `epss_percentile` ở tests/test_poc_search_epss.py; bài này kiểm phía giao diện và đối chiếu tên trường với mã nguồn backend.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..', '..');
const lines = fs.readFileSync(path.join(ROOT, 'frontend', 'app.js'), 'utf8').split('\n');
const BACKEND = fs.readFileSync(path.join(ROOT, 'backend', 'pocindex_mod.py'), 'utf8');

function extract(header, closing) {
    const start = lines.findIndex((l) => l === header);
    assert.ok(start >= 0, `không thấy trong app.js: ${header}`);
    let end = start + 1;
    while (lines[end] !== closing) { end++; assert.ok(end < lines.length, `không thấy dòng đóng của: ${header}`); }
    return lines.slice(start, end + 1).join('\n');
}

const SOURCE = [
    extract('    function cveSignalPercent(value) {', '    }'),
    extract('    function pocEpssChipHtml(item) {', '    }'),
].join('\n');
const { pocEpssChipHtml } = new Function(`${SOURCE}\nreturn { pocEpssChipHtml };`)();

const TITLE = 'Xác suất bị khai thác trong 30 ngày tới theo EPSS (FIRST.org)';
const chip = (title, text) => `<span class="poc-chip is-epss" title="${title}">${text}</span>`;

test('điểm EPSS hiện dạng phần trăm, gợi ý nêu phân vị', () => {
    assert.strictEqual(pocEpssChipHtml({ epss: 0.97321, epss_percentile: 0.9871 }), chip(`${TITLE}; phân vị 99`, 'EPSS 97.321%'));
    assert.strictEqual(pocEpssChipHtml({ epss: 0.5, epss_percentile: 0.5 }), chip(`${TITLE}; phân vị 50`, 'EPSS 50%'));
});

test('CVE xác suất rất thấp không bị làm tròn thành 0', () => {
    assert.strictEqual(pocEpssChipHtml({ epss: 0.00043, epss_percentile: 0.05 }), chip(`${TITLE}; phân vị 5`, 'EPSS 0.043%'));
    assert.strictEqual(pocEpssChipHtml({ epss: 0.00002, epss_percentile: 0.001 }), chip(`${TITLE}; phân vị 0`, 'EPSS 0.002%'));
});

test('hai đầu khoảng [0, 1] là số hợp lệ', () => {
    assert.strictEqual(pocEpssChipHtml({ epss: 0, epss_percentile: 0 }), chip(`${TITLE}; phân vị 0`, 'EPSS 0%'));
    assert.strictEqual(pocEpssChipHtml({ epss: 1, epss_percentile: 1 }), chip(`${TITLE}; phân vị 100`, 'EPSS 100%'));
});

test('không có phân vị thì gợi ý chỉ nói về điểm', () => {
    assert.strictEqual(pocEpssChipHtml({ epss: 0.25 }), chip(TITLE, 'EPSS 25%'));
    assert.strictEqual(pocEpssChipHtml({ epss: 0.25, epss_percentile: null }), chip(TITLE, 'EPSS 25%'));
});

test('chỉ nhận số thật trong [0, 1]: chuỗi, âm, quá 1, NaN, kiểu khác đều không hiện chip', () => {
    for (const bad of ['0.5', '', 'abc', null, undefined, NaN, Infinity, -Infinity, -0.1, 1.0001, 7, true, false, [], [0.5], {}]) {
        assert.strictEqual(pocEpssChipHtml({ epss: bad, epss_percentile: 0.5 }), '', `epss=${JSON.stringify(bad)}`);
    }
    assert.strictEqual(pocEpssChipHtml({}), '');
    assert.strictEqual(pocEpssChipHtml({ epss_percentile: 0.5 }), '');
});

test('phân vị hỏng không làm mất chip và không lọt vào gợi ý', () => {
    for (const bad of ['99', '', 'x"><img src=x onerror=alert(1)>', NaN, -1, 1.5, true, [], {}]) {
        assert.strictEqual(pocEpssChipHtml({ epss: 0.25, epss_percentile: bad }), chip(TITLE, 'EPSS 25%'), `epss_percentile=${JSON.stringify(bad)}`);
    }
});

test('đầu vào không phải đối tượng thì không có chip và không nổ lỗi', () => {
    for (const bad of [null, undefined, '', 'epss', 5, true, []]) {
        assert.strictEqual(pocEpssChipHtml(bad), '', `item=${JSON.stringify(bad)}`);
    }
});

test('dòng kết quả PoC dùng pocEpssChipHtml, không còn chip viết tay', () => {
    const wired = lines.filter((l) => l === '        const epssChip = pocEpssChipHtml(item);');
    assert.strictEqual(wired.length, 1, 'phải có đúng một nơi gán epssChip bằng pocEpssChipHtml(item)');
    assert.ok(!lines.some((l) => l.includes('parseFloat(item.epss)')), 'không được quay lại cách in số thô parseFloat(item.epss).toFixed(2)');
});

test('các trường mà giao diện đọc có thật trong backend', () => {
    assert.ok(/row\["epss"\], row\["epss_percentile"\] = epss_for\(/.test(BACKEND), 'search_poc phải gắn cả hai trường từ epss_for()');
});
