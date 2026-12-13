// Cấu hình ESLint của Metis: bộ luật "ít nhiễu", chỉ bắt lỗi thật (tên chưa khai báo sẽ nổ ReferenceError lúc chạy, khóa đối tượng hoặc hàm khai báo trùng,
// mã không bao giờ chạy tới, so sánh luôn sai...), không bắt phong cách. tests/js/lint.test.js dùng đúng tệp này (chạy ở job giao diện của CI) và trình soạn thảo cũng đọc nó.
//
// Cần nạp được `eslint` và `globals` (bản 13.x, CommonJS): `npm i -D eslint globals@13.24.0`, hoặc đặt NODE_PATH tới thư mục node_modules chứa chúng
// (createRequire bên dưới theo cách tìm của CommonJS nên đọc được NODE_PATH, còn `import` của ESM thì không).
//
// Chạy tay:  NODE_PATH=<node_modules có eslint và globals> npx eslint -c eslint.config.mjs frontend tests/js
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const globals = require('globals');

// Các tệp frontend là script cổ điển nạp lần lượt trong index.html và dùng chung phạm vi toàn cục. ESLint chỉ nhìn từng tệp nên không biết những tên do tệp KHÁC định nghĩa:
// app.js nạp trước nên hàm và hằng ở cấp cao nhất của nó là toàn cục với các tệp sau, và vài hàm khác được gắn vào window. Khai báo đúng từng tên ở đúng tệp dùng nó,
// để no-undef vẫn bắt được mọi tên gõ sai hoặc quên định nghĩa. Thêm một tên vào đây chỉ khi nó thật sự có mặt lúc chạy (tests/js/lint.test.js kiểm tra nơi định nghĩa).
const SHARED_GLOBALS = {
    'frontend/ai.js': ['showNotification'],
    'frontend/app.js': ['swWatchOpen', 'openSamplesDownloader', 'vtLivehuntOpen', 'openSimilarityPane', 'openBinaryLab', 'initKtipThreatActors'],
    'frontend/binary-lab.js': ['API_BASE', 'escapeHtml', 'showNotification'],
    'frontend/ktip-ta.js': ['KEY_STORE', 'esc'],
    'frontend/samples-downloader.js': ['showNotification', 'API_BASE'],
    'frontend/vt-monitoring.js': ['showNotification'],
};

const RULES = Object.fromEntries([
    'no-undef', 'no-redeclare', 'no-dupe-keys', 'no-dupe-else-if', 'no-dupe-args', 'no-duplicate-case', 'no-dupe-class-members',
    'no-unreachable', 'no-unsafe-finally', 'no-unused-labels', 'no-fallthrough', 'no-case-declarations',
    'no-func-assign', 'no-const-assign', 'no-class-assign', 'no-global-assign', 'no-delete-var', 'no-shadow-restricted-names',
    'no-self-assign', 'no-self-compare', 'no-compare-neg-zero', 'no-constant-binary-expression', 'no-cond-assign', 'no-extra-boolean-cast',
    'no-unsafe-negation', 'no-unsafe-optional-chaining', 'use-isnan', 'valid-typeof', 'no-obj-calls', 'no-new-native-nonconstructor',
    'no-empty-character-class', 'no-invalid-regexp', 'no-useless-backreference', 'no-loss-of-precision', 'no-sparse-arrays', 'no-octal',
    'getter-return', 'no-setter-return', 'no-async-promise-executor', 'require-yield', 'no-with',
].map((rule) => [rule, 'error']));

export default [
    {
        files: ['frontend/**/*.js'],
        languageOptions: {
            ecmaVersion: 2024,
            sourceType: 'script',
            globals: {
                ...globals.browser,
                DOMPurify: 'readonly',
                // Một số tệp (verdict.js, export-utils.js...) tự xuất mình cho bài kiểm tra Node bằng `if (typeof module ...) module.exports = ...`.
                module: 'writable',
                require: 'readonly',
            },
        },
    },
    ...Object.entries(SHARED_GLOBALS).map(([file, names]) => ({
        files: [file],
        languageOptions: { globals: Object.fromEntries(names.map((name) => [name, 'readonly'])) },
    })),
    {
        // Bài kiểm tra Node (CommonJS); đoạn chạy trong trang qua page.evaluate cần thêm tên của trình duyệt.
        files: ['tests/js/**/*.js'],
        languageOptions: {
            ecmaVersion: 2024,
            sourceType: 'commonjs',
            globals: { ...globals.node, ...globals.browser },
        },
    },
    {
        files: ['frontend/**/*.js', 'tests/js/**/*.js'],
        linterOptions: { reportUnusedDisableDirectives: 'off' },
        rules: RULES,
    },
];
