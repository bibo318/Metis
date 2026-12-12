'use strict';
// Nhãn tab nguồn trong trang kết quả được dựng bởi formatResultSourceLabel: nguồn không có trong SOURCE_DISPLAY_NAMES bị viết hoa chữ đầu và hạ phần còn lại
// ("CIRCL hashlookup" thành "Circl Hashlookup", "Team Cymru MHR" thành "Team Cymru Mhr", "Criminal IP" thành "Criminal Ip"). Bài này buộc mọi nhãn mà
// getResultSourceName có thể trả về, và mọi mục của RESULT_SOURCE_ORDER, hoặc giữ nguyên qua hàm đó, hoặc có mục riêng trong bảng (bản dịch có chủ ý).
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const lines = fs.readFileSync(path.join(__dirname, '..', '..', 'frontend', 'app.js'), 'utf8').split('\n');

function extract(header, closing = '    };') {
    const start = lines.findIndex((l) => l === header);
    assert.ok(start > 0, `không thấy trong app.js: ${header}`);
    let end = start + 1;
    while (lines[end] !== closing) end++;
    return lines.slice(start, end + 1).join('\n');
}

const display = new Function(`${extract('    const SOURCE_DISPLAY_NAMES = {', '    };')}\nreturn SOURCE_DISPLAY_NAMES;`)();
const order = new Function(`${extract('    const RESULT_SOURCE_ORDER = [', '    ];')}\nreturn RESULT_SOURCE_ORDER;`)();
const format = new Function('SOURCE_DISPLAY_NAMES', `${extract('    const formatResultSourceLabel = (sourceName) => {')}\nreturn formatResultSourceLabel;`)(display);
const returned = [...new Set([...extract('    const getResultSourceName = (titleText) => {').matchAll(/return '([^']+)'/g)].map((m) => m[1]))];

test('đọc được bảng nhãn, thứ tự tab và các nhãn mà getResultSourceName trả về', () => {
    assert.ok(Object.keys(display).length > 30, 'bảng SOURCE_DISPLAY_NAMES quá ít mục: mốc trích sai?');
    assert.ok(order.length > 30 && returned.length > 30, `RESULT_SOURCE_ORDER ${order.length}, nhãn trả về ${returned.length}`);
});

test('nguồn có chữ viết tắt không bị hạ chữ thường ở nhãn tab', () => {
    for (const name of ['CIRCL hashlookup', 'Team Cymru MHR', 'Shodan InternetDB', 'Criminal IP', 'Ransomware Monitor YARA', 'AbuseIPDB', 'VirusTotal', 'MalwareBazaar']) {
        assert.strictEqual(format(name), name);
    }
});

test('mọi nhãn nguồn hoặc giữ nguyên qua formatResultSourceLabel hoặc có mục riêng trong SOURCE_DISPLAY_NAMES', () => {
    const broken = [...new Set([...order, ...returned])].filter((name) => !display[name] && format(name) !== name).map((name) => `${name} → ${format(name)}`);
    assert.deepStrictEqual(broken, [], 'thêm các nhãn này vào SOURCE_DISPLAY_NAMES');
});

test('mục dịch có chủ ý vẫn được dùng, nhãn lạ được viết hoa chữ đầu từng từ', () => {
    assert.strictEqual(format('Infrastructure'), 'Cơ sở hạ tầng');
    assert.strictEqual(format('cymru_mhr'), 'Cymru Mhr');
    assert.strictEqual(format(''), '');
    assert.strictEqual(format(undefined), '');
});
