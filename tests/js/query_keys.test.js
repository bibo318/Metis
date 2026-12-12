'use strict';
// collectQueryKeys nằm trong closure DOMContentLoaded của app.js nên được trích ra theo mốc dòng rồi chạy với
// localStorage/document giả. Hàm này là phần khóa API dùng chung của performSearch và tra cứu hàng loạt: nếu
// tên trường lệch IntelRequest thì backend bỏ khóa mà không báo lỗi, nên test ghim cả tên trường lẫn nơi đọc.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..', '..');
const appText = fs.readFileSync(path.join(root, 'frontend', 'app.js'), 'utf8');
const lines = appText.split('\n');
const start = lines.findIndex((l) => l === '    const collectQueryKeys = () => {');
const end = lines.findIndex((l) => l === '    }; // hết collectQueryKeys');
assert.ok(start > 0 && end > start, 'không thấy collectQueryKeys trong app.js');
const fnText = lines.slice(start, end + 1).join('\n');

const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const make = ({ storage = {}, inputs = {} } = {}) => {
    const localStorage = { getItem: (k) => (has(storage, k) ? storage[k] : null) };
    const document = { getElementById: (id) => (has(inputs, id) ? { value: inputs[id] } : null) };
    return new Function('localStorage', 'document', `${fnText}\nreturn collectQueryKeys;`)(localStorage, document);
};

const KEY_FIELDS = ['vt_key', 'abusech_key', 'malshare_key', 'otx_key', 'triage_key', 'tip_key', 'rwlive_key', 'cb_key',
    'ransomlook_key', 'threatbook_key', 'silentpush_key', 'driftnet_key', 'urlscan_key', 'ha_key', 'shodan_key',
    'censys_key', 'netlas_key', 'etugen_key', 'fofa_key', 'zoomeye_key', 'validin_key', 'pulsedive_key',
    'dnsdumpster_key', 'twitter_key', 'github_key', 'abuseipdb_key', 'greynoise_key', 'leakix_key', 'criminalip_key',
    'phishstats_key', 'misp_key'];
// ô nhập trong Cài đặt (id) -> trường gửi đi; những khóa này ưu tiên giá trị đang gõ hơn giá trị đã lưu
const TYPED = { 'abusech-key': 'abusech_key', 'malshare-key': 'malshare_key', 'otx-key': 'otx_key', 'triage-key': 'triage_key',
    'tip-key': 'tip_key', 'rwlive-key': 'rwlive_key', 'cb-key': 'cb_key', 'ransomlook-key': 'ransomlook_key' };

test('tập trường gửi đi được ghim và mọi trường đều nằm trong IntelRequest của backend', () => {
    const out = make()();
    assert.deepStrictEqual(Object.keys(out).sort(),
        [...KEY_FIELDS, 'misp_url', 'misp_verify_ssl', 'github_repos'].sort());
    const main = fs.readFileSync(path.join(root, 'backend', 'main.py'), 'utf8');
    const block = main.match(/^class IntelRequest\(BaseModel\):\n([\s\S]*?)\n\nclass /m);
    assert.ok(block, 'không thấy IntelRequest trong backend/main.py');
    const model = new Set([...block[1].matchAll(/^ {4}(\w+)\s*:/gm)].map((m) => m[1]));
    assert.ok(model.size > 30, `đọc IntelRequest lỗi: ${[...model]}`);
    for (const field of Object.keys(out)) assert.ok(model.has(field), `IntelRequest không có trường ${field}: backend sẽ bỏ khóa này`);
});

test('mỗi khóa đọc đúng ô lưu trữ ioc_<tên>_key (giá trị riêng cho từng khóa nên đảo nhầm sẽ lộ ra)', () => {
    const storage = {};
    for (const f of KEY_FIELDS) storage[`ioc_${f.replace(/_key$/, '')}_key`] = `luu:${f}`;
    const out = make({ storage })();
    for (const f of KEY_FIELDS) assert.strictEqual(out[f], `luu:${f}`, f);
});

test('chưa lưu gì thì khóa là chuỗi rỗng, không phải null hay undefined', () => {
    const out = make()();
    for (const f of KEY_FIELDS) assert.strictEqual(out[f], '', f);
    assert.strictEqual(out.misp_url, '');
});

test('ô nhập trong Cài đặt thắng giá trị đã lưu và được cắt khoảng trắng', () => {
    const storage = {}, inputs = {};
    for (const f of KEY_FIELDS) storage[`ioc_${f.replace(/_key$/, '')}_key`] = `luu:${f}`;
    for (const id of Object.keys(TYPED)) inputs[id] = `  go:${id}\t `;
    const out = make({ storage, inputs })();
    for (const [id, f] of Object.entries(TYPED)) assert.strictEqual(out[f], `go:${id}`, f);
    // các khóa không có ô nhập vẫn lấy từ kho lưu
    for (const f of KEY_FIELDS.filter((x) => !Object.values(TYPED).includes(x))) assert.strictEqual(out[f], `luu:${f}`, f);
});

test('ô nhập có mặt nhưng để trống thì cho kết quả rỗng (người dùng đã xóa khóa), không quay về giá trị đã lưu', () => {
    const out = make({ storage: { ioc_otx_key: 'cu' }, inputs: { 'otx-key': '   ' } })();
    assert.strictEqual(out.otx_key, '');
});

test('chỉ khi không có ô nhập mới dùng giá trị đã lưu', () => {
    const out = make({ storage: { ioc_otx_key: 'cu' } })();
    assert.strictEqual(out.otx_key, 'cu');
});

test('misp_verify_ssl: mặc định bật, chỉ tắt khi lưu đúng chuỗi "false"', () => {
    assert.strictEqual(make()().misp_verify_ssl, true);
    assert.strictEqual(make({ storage: { ioc_misp_verify_ssl: 'true' } })().misp_verify_ssl, true);
    assert.strictEqual(make({ storage: { ioc_misp_verify_ssl: 'false' } })().misp_verify_ssl, false);
    assert.strictEqual(make({ storage: { ioc_misp_verify_ssl: 'no' } })().misp_verify_ssl, true);
});

test('misp_url được chuyển nguyên', () => {
    assert.strictEqual(make({ storage: { ioc_misp_url: 'https://misp.example.test' } })().misp_url, 'https://misp.example.test');
});

test('github_repos: mặc định 5 kho, tùy chỉnh được cắt dòng/khoảng trắng và bỏ dòng trống, chuỗi rỗng quay về mặc định', () => {
    const dflt = make()().github_repos;
    assert.deepStrictEqual(dflt, ['mthcht/ThreatHunting-Keywords', 'mthcht/ThreatIntel-Reports', 'alexander-hanel/APTnotes-md',
        'blackorbird/APT_REPORT', 'ThreatLabz/ransomware_notes']);
    assert.deepStrictEqual(make({ storage: { ioc_github_repos: ' org/a \n\n\torg/b \r\n' } })().github_repos, ['org/a', 'org/b']);
    assert.deepStrictEqual(make({ storage: { ioc_github_repos: '' } })().github_repos, dflt);
});

test('mỗi lần gọi trả về đối tượng mới (đổi cài đặt giữa hai lần tra cứu có hiệu lực ngay)', () => {
    const storage = { ioc_vt_key: 'a' };
    const collect = make({ storage });
    const first = collect();
    storage.ioc_vt_key = 'b';
    const second = collect();
    assert.notStrictEqual(first, second);
    assert.strictEqual(first.vt_key, 'a');
    assert.strictEqual(second.vt_key, 'b');
});

test('performSearch dùng collectQueryKeys và không còn đọc khóa lưu trữ trực tiếp', () => {
    const s = lines.findIndex((l) => l === '    const performSearch = async () => {');
    assert.ok(s > end, 'collectQueryKeys phải khai báo trước performSearch');
    let e = s + 1;
    while (lines[e] !== '    };') e++;
    const body = lines.slice(s, e + 1).join('\n');
    assert.ok(body.includes('const queryKeys = collectQueryKeys();'));
    assert.ok(/\.\.\.queryKeys,/.test(body), 'payload phải trải queryKeys');
    assert.ok(!/localStorage\.getItem\(/.test(body), 'performSearch không được đọc localStorage trực tiếp nữa');
    assert.ok(!/\bvt_key\b/.test(body), 'khối khóa không được chép lại trong performSearch');
});
