'use strict';
// Trích NGUYÊN VĂN vài đoạn mã của app.js (chúng nằm trong closure DOMContentLoaded nên không import được) để các test chạy đúng mã
// thật thay vì bản viết lại: bộ phân loại IOC, các hàm chuẩn hóa domain/ip/url và cầu nối window.MetisBridge.
// Tệp này không phải test (tên không kết thúc bằng .test.js) nên `node --test tests/js/*.test.js` bỏ qua nó.
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const APP_JS = fs.readFileSync(path.join(__dirname, '..', '..', 'frontend', 'app.js'), 'utf8');
const appLines = APP_JS.split('\n');

// Từ dòng startLine tới dòng endLine đầu tiên đứng sau nó (bao gồm cả hai).
function block(startLine, endLine) {
    const start = appLines.indexOf(startLine);
    assert.ok(start >= 0, `không thấy trong app.js: ${startLine}`);
    const end = appLines.indexOf(endLine, start + 1);
    assert.ok(end > start, `không thấy dòng kết thúc ${endLine}`);
    return appLines.slice(start, end + 1).join('\n');
}

const CLASSIFIER_SRC = (() => {
    const start = appLines.indexOf('    const IOC_INFRA_FILTER_KEYS = new Set([');
    const end = appLines.indexOf('    function detectIndicatorType(val) {');
    assert.ok(start > 0 && end > start, 'không thấy khối phân loại IOC trong app.js');
    assert.strictEqual(appLines[end + 2], '    }');
    return appLines.slice(start, end + 3).join('\n');
})();

const NORMALIZERS_SRC = ['normalizeDomainInput', 'normalizeIpInput', 'normalizeUrlInput']
    .map((name) => block(`    const ${name} = (value) => {`, '    };')).join('\n');

const BRIDGE_SRC = block('    window.MetisBridge = {', '    }; // hết MetisBridge');

const REAL = new Function(`${CLASSIFIER_SRC}\n${NORMALIZERS_SRC}\n`
    + 'return { classify: classifyIocInput, domain: normalizeDomainInput, ip: normalizeIpInput, url: normalizeUrlInput };')();

module.exports = { APP_JS, block, CLASSIFIER_SRC, NORMALIZERS_SRC, BRIDGE_SRC, REAL };
