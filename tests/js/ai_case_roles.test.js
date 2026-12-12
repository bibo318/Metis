'use strict';
// app.js gọi mantisAI.syncCase() sau MỌI kết quả tra cứu. Đồng bộ case ghi dữ liệu và backend chỉ cho
// analyst trở lên, nên với viewer mỗi lần tra cứu lại sinh ra một lỗi 403 thừa (máy chủ và console).
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const read = (...parts) => fs.readFileSync(path.join(__dirname, '..', '..', ...parts), 'utf8');
const AI = read('frontend', 'ai.js');
const MAIN = read('backend', 'main.py');

test('the backend only lets analysts sync a case (the reason for the client-side guard)', () => {
    assert.match(MAIN, /@app\.post\("\/api\/ai\/case\/sync"\)\s*\ndef ai_case_sync\([^)]*require_role\("analyst"\)/);
});

test('canSyncCase asks for the analyst role and tolerates a missing auth.js', () => {
    const fn = AI.match(/function canSyncCase\(\)\s*\{([\s\S]*?)\n    \}/);
    assert.ok(fn, 'canSyncCase is missing');
    assert.match(fn[1], /typeof window\.authHasRole !== 'function'/);
    assert.match(fn[1], /window\.authHasRole\('analyst'\)/);
});

test('syncCase returns before any request when the role is too low', () => {
    assert.match(AI, /async function syncCase\([^)]*\)\s*\{\s*if \(!canSyncCase\(\)\) return state\.caseState;/);
});

test('the Sync Case button tells a viewer why nothing happens instead of failing silently', () => {
    const handler = AI.match(/const caseSync = e\.target\.closest\('#ai-case-sync'\);[\s\S]*?\n            \}\n/);
    assert.ok(handler, 'Sync Case click handler not found');
    assert.match(handler[0], /if \(!canSyncCase\(\)\) notify\(/);
    assert.match(handler[0], /else syncCase\(/);
});

test('every automatic sync in app.js goes through mantisAI.syncCase, which holds the guard', () => {
    const app = read('frontend', 'app.js');
    const calls = [...app.matchAll(/window\.mantisAI\??\.syncCase\(/g)];
    assert.ok(calls.length >= 2, 'expected the automatic callers in app.js');
    assert.doesNotMatch(app, /\/api\/ai\/case\/sync/, 'app.js must not POST to the sync route itself');
    assert.match(AI, /syncCase,/, 'ai.js exports syncCase on window.mantisAI');
});
