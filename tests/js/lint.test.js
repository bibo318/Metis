'use strict';
// Kiểm tra tĩnh bằng ESLint cho toàn bộ JavaScript của giao diện và của chính các bài kiểm tra, theo bộ luật ít nhiễu ở eslint.config.mjs: tên chưa khai báo (nổ ReferenceError lúc chạy,
// như lỗi tab VT LiveHunt từng gặp), khóa đối tượng hoặc hàm khai báo trùng, mã không bao giờ chạy tới... Tự bỏ qua khi thiếu `eslint` hoặc `globals` (job giao diện của CI cài sẵn cả hai;
// máy khác đặt NODE_PATH tới thư mục node_modules có chúng). Có thêm các bài "mồi" chứng minh cấu hình thật sự bắt lỗi, để bài chính không xanh giả khi cấu hình hỏng.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

const ROOT = path.join(__dirname, '..', '..');
const CONFIG = path.join(ROOT, 'eslint.config.mjs');
const FRONTEND = path.join(ROOT, 'frontend');
const SKIP = 'chưa có eslint hoặc globals (đặt NODE_PATH tới thư mục node_modules có cả hai: npm i eslint globals@13.24.0)';

// ESLint 10 chỉ hỗ trợ Node.js 20.19 trở lên: Node cũ hơn thì bỏ qua thay vì đỏ vì lý do không liên quan tới mã.
function loadEslint() {
    const [major, minor] = process.versions.node.split('.').map(Number);
    if (major < 20 || (major === 20 && minor < 19)) return null;
    try {
        require('globals');
        return require('eslint');
    } catch (_) {
        return null;
    }
}

let linter = null;
function getLinter(eslint) {
    if (!linter) linter = new eslint.ESLint({ cwd: ROOT, overrideConfigFile: CONFIG });
    return linter;
}

async function lintText(eslint, code, relPath) {
    const [result] = await getLinter(eslint).lintText(code, { filePath: path.join(ROOT, relPath) });
    return result.messages;
}

const ruleIds = (messages) => messages.map((m) => m.ruleId);

test('ESLint: frontend và tests/js không có lỗi thật', async (t) => {
    const eslint = loadEslint();
    if (!eslint) { t.skip(SKIP); return; }
    const results = await getLinter(eslint).lintFiles(['frontend/**/*.js', 'tests/js/**/*.js']);
    // Chặn cấu hình khớp nhầm ít tệp rồi báo xanh: frontend có hơn 20 tệp và tests/js có hơn 40 tệp.
    assert.ok(results.length >= 60, `chỉ quét được ${results.length} tệp`);
    assert.ok(results.some((r) => r.filePath === path.join(FRONTEND, 'app.js')), 'app.js phải được quét');
    const problems = results.flatMap((r) => r.messages.map((m) => `${path.relative(ROOT, r.filePath)}:${m.line}:${m.column}  ${m.ruleId || 'lỗi cú pháp'}  ${m.message}`));
    assert.deepStrictEqual(problems, [], `ESLint báo ${problems.length} vấn đề:\n${problems.join('\n')}`);
});

test('ESLint: bắt đúng các loại lỗi đã từng gặp (bài mồi)', async (t) => {
    const eslint = loadEslint();
    if (!eslint) { t.skip(SKIP); return; }
    const seeded = [
        'const o = { a: 1, a: 2 };',
        'function f() { return 1; }',
        'function f() { return 2; }',
        'function g() { return 1; unreachableCall(); }',
        'undefinedThing();',
        'let n = 0; if (n === NaN) n = 1;',
        'switch (n) { case 1: n = 2; case 2: n = 3; }',
    ].join('\n');
    const messages = await lintText(eslint, seeded, 'frontend/_probe.js');
    const ids = ruleIds(messages);
    for (const rule of ['no-dupe-keys', 'no-redeclare', 'no-unreachable', 'use-isnan', 'no-fallthrough']) {
        assert.ok(ids.includes(rule), `${rule} phải bắt được (có: ${ids})`);
    }
    // Cả hai lời gọi hàm chưa định nghĩa đều bị báo (một cái nằm sau return nên cũng là mã không chạy tới).
    assert.strictEqual(ids.filter((id) => id === 'no-undef').length, 2, `no-undef phải báo đúng hai tên (có: ${ids})`);
});

test('ESLint: tên dùng chung giữa các script chỉ hợp lệ ở đúng tệp đã khai báo', async (t) => {
    const eslint = loadEslint();
    if (!eslint) { t.skip(SKIP); return; }
    const call = "showNotification('xong');\n";
    assert.deepStrictEqual(await lintText(eslint, call, 'frontend/ai.js'), [], 'ai.js được dùng showNotification của app.js');
    const elsewhere = await lintText(eslint, call, 'frontend/verdict.js');
    assert.deepStrictEqual(ruleIds(elsewhere), ['no-undef'], 'verdict.js không khai báo tên này nên phải bị báo');
    // Tên mà không tệp nào khai báo vẫn bị báo ở mọi nơi, kể cả ở tệp có danh sách riêng.
    assert.deepStrictEqual(ruleIds(await lintText(eslint, 'tenGoSai();\n', 'frontend/binary-lab.js')), ['no-undef']);
});

test('ESLint: tên của trình duyệt và UMD ở frontend, tên của Node ở tests/js', async (t) => {
    const eslint = loadEslint();
    if (!eslint) { t.skip(SKIP); return; }
    const frontend = "window.x = fetch('/a'); document.title = 'x'; if (typeof module !== 'undefined') module.exports = {}; DOMPurify.sanitize('x');\n";
    assert.deepStrictEqual(await lintText(eslint, frontend, 'frontend/_probe.js'), []);
    // Trong frontend không có tên của Node (require không được gọi ở trang thật), trừ `module` cho phần xuất ra bài kiểm tra.
    assert.deepStrictEqual(ruleIds(await lintText(eslint, 'process.cwd();\n', 'frontend/_probe.js')), ['no-undef']);
    const node = "const fs = require('node:fs'); fs.existsSync(__dirname); process.cwd(); document.title; nopeNope();\n";
    const messages = await lintText(eslint, node, 'tests/js/_probe.test.js');
    assert.deepStrictEqual(ruleIds(messages), ['no-undef']);
    assert.match(messages[0].message, /nopeNope/);
});

// Danh sách tên dùng chung trong eslint.config.mjs phải khớp thực tế: mỗi tên được khai báo ở một script thật sự được index.html nạp (hàm hoặc hằng ở cấp cao nhất, hoặc gắn vào window).
// Nếu không, ai xóa hàm đi mà tệp khác còn gọi thì ESLint im lặng vì tên vẫn nằm trong danh sách.
test('eslint.config.mjs: mọi tên dùng chung đều có nơi định nghĩa trong script được nạp', async (t) => {
    const eslint = loadEslint();
    if (!eslint) { t.skip(SKIP); return; }
    const config = (await import(pathToFileURL(CONFIG).href)).default;
    const shared = config.filter((c) => Array.isArray(c.files) && c.files.length === 1 && /^frontend\/[\w.-]+\.js$/.test(c.files[0]) && c.languageOptions && c.languageOptions.globals);
    assert.ok(shared.length >= 5, 'không đọc được danh sách tên dùng chung');
    const html = fs.readFileSync(path.join(FRONTEND, 'index.html'), 'utf8');
    const loaded = [...html.matchAll(/<script\s+src="([\w.-]+\.js)"/g)].map((m) => m[1]);
    assert.ok(loaded.includes('app.js') && loaded.includes('ai.js'), `không đọc được các script của index.html: ${loaded}`);
    const sources = Object.fromEntries(loaded.map((name) => [name, fs.readFileSync(path.join(FRONTEND, name), 'utf8')]));
    const defines = (name) => {
        const patterns = [
            new RegExp(`^(?:async\\s+)?function\\s+${name}\\b`, 'm'),
            new RegExp(`^(?:const|let|var)\\s+${name}\\b`, 'm'),
            new RegExp(`window\\.${name}\\s*=[^=]`),
            new RegExp(`window\\[['"]${name}['"]\\]\\s*=[^=]`),
        ];
        return loaded.filter((file) => patterns.some((re) => re.test(sources[file])));
    };
    const missing = [];
    for (const entry of shared) {
        for (const name of Object.keys(entry.languageOptions.globals)) {
            const where = defines(name).filter((file) => `frontend/${file}` !== entry.files[0]);
            // Tên do chính tệp đó gắn vào window rồi dùng ở vùng kín khác của cùng tệp (swWatchOpen, vtLivehuntOpen của app.js) cũng chấp nhận.
            const own = defines(name).filter((file) => `frontend/${file}` === entry.files[0]);
            if (!where.length && !own.length) missing.push(`${entry.files[0]}: ${name}`);
        }
    }
    assert.deepStrictEqual(missing, [], `các tên này nằm trong danh sách dùng chung nhưng không script nào được nạp định nghĩa chúng:\n${missing.join('\n')}`);
});
