'use strict';
// bulk-ioc.js (tra cứu nhiều IOC): phần logic thuần (tách/phân loại/loại trùng, CSV, hàng đợi, sắp xếp), cầu nối MetisBridge
// trong app.js và việc nối dây tĩnh vào trang. Bộ phân loại, các hàm chuẩn hóa và chính MetisBridge được TRÍCH NGUYÊN VĂN từ app.js
// (không viết lại bản giả) nên test phản ánh đúng những gì người dùng nhập vào ô tìm kiếm. Phần giao diện chạy trên Chromium thật
// ở bulk_ui.test.js.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.join(__dirname, '..', '..');
const read = (...parts) => fs.readFileSync(path.join(ROOT, ...parts), 'utf8');
const BULK_JS = read('frontend', 'bulk-ioc.js');
const VERDICT_JS = read('frontend', 'verdict.js');
const INDEX_HTML = read('frontend', 'index.html');
const STYLES = read('frontend', 'styles.css');
const { APP_JS, BRIDGE_SRC, REAL } = require('./_app_extract.js');

// Dữ liệu đi qua ranh giới vm có prototype khác nên chuẩn hóa về JSON thuần trước khi so sánh.
const plain = (value) => JSON.parse(JSON.stringify(value));
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// Dựng MetisBridge bằng đúng mã trong app.js, với các biến của closure được thay bằng bản giả.
function makeBridge(env = {}) {
    const win = {};
    const timers = [];
    const calls = { switched: [], searched: 0, keys: 0 };
    const scope = {
        window: win,
        classifyIocInput: REAL.classify,
        normalizeDomainInput: REAL.domain,
        normalizeIpInput: REAL.ip,
        normalizeUrlInput: REAL.url,
        collectQueryKeys: () => { calls.keys += 1; return Object.assign({}, env.keys || { vt_key: 'k' }); },
        SOURCES_BY_TAB: env.tabs || {},
        hasSourceAccess: env.access || ((src) => !src.key),
        switchToIocSearch: (type) => { calls.switched.push(type); },
        performSearch: () => { calls.searched += 1; },
        document: env.document || { querySelectorAll: () => [], getElementById: () => null },
        setTimeout: (fn, ms) => { timers.push({ fn, ms }); return timers.length; },
    };
    new Function(...Object.keys(scope), BRIDGE_SRC)(...Object.values(scope));
    return { bridge: win.MetisBridge, timers, calls };
}

// ── Nạp bulk-ioc.js cùng verdict.js thật (nhãn mức lấy từ MetisVerdict.LEVELS) ──

function loadBulk() {
    const win = { location: { protocol: 'http:', origin: 'http://metis.test' } };
    const sandbox = {
        window: win, console, setTimeout, clearTimeout, Promise, Map, Set, WeakMap, Object, Array, String, Number, JSON, Math, Date, RegExp, Symbol,
        document: { createElement: () => ({}) },
    };
    delete sandbox.document; // bulk-ioc.js không được đụng tới document khi nạp (nó chỉ tồn tại trong trình duyệt)
    vm.createContext(sandbox);
    vm.runInContext(VERDICT_JS, sandbox);
    vm.runInContext(BULK_JS, sandbox);
    return { B: win.MetisBulk, V: win.MetisVerdict, win };
}

const { B, V } = loadBulk();
const { bridge: BRIDGE } = makeBridge();
const DEPS = { classify: (t) => BRIDGE.classify(t), normalize: (type, v) => BRIDGE.requestValue(type, v) };
const parse = (text, options) => plain(B.parseList(text, DEPS, options));
const values = (result) => result.items.map((i) => `${i.type}:${i.value}`);

const MD5 = '44d88612fea8a8f36de82e1278abb02f';
const SHA256 = 'a'.repeat(64);

// ── Tách và phân loại ─────────────────────────────────────────────────────────

test('mỗi dòng một IOC: IP, tên miền, URL, hash; thứ tự nhập được giữ', () => {
    const r = parse(`203.0.113.9\nevil.example\nhttp://bad.example/payload.bin\n${MD5}\n`);
    assert.deepStrictEqual(values(r), ['ip:203.0.113.9', 'domain:evil.example', 'url:http://bad.example/payload.bin', `hash:${MD5}`]);
    assert.deepStrictEqual(r.counts, { ip: 1, domain: 1, url: 1, hash: 1 });
    assert.strictEqual(r.duplicates, 0);
    assert.strictEqual(r.skippedCount, 0);
    assert.strictEqual(r.truncated, 0);
    assert.strictEqual(r.clipped, false);
});

test('IOC bị defang được khôi phục như ô tìm kiếm: hxxp, [.], [:]//', () => {
    const r = parse('hxxps://evil[.]example/payload.bin\nevil[.]example\n1[.]2[.]3[.]4\nhxxp[:]//a[.]example/c');
    assert.deepStrictEqual(values(r), [
        'url:https://evil.example/payload.bin', 'domain:evil.example', 'ip:1.2.3.4', 'url:http://a.example/c',
    ]);
});

test('phân tách bằng khoảng trắng, dấu phẩy, chấm phẩy và gạch đứng (CSV, bảng dán từ báo cáo)', () => {
    const r = parse('203.0.113.1, 203.0.113.2; evil.example | 203.0.113.3  foo.example\t203.0.113.4,,');
    assert.deepStrictEqual(values(r), [
        'ip:203.0.113.1', 'ip:203.0.113.2', 'domain:evil.example', 'ip:203.0.113.3', 'domain:foo.example', 'ip:203.0.113.4',
    ]);
});

test('dấu phẩy trong URL được giữ; chỉ tách khi ngay sau là một URL khác', () => {
    assert.deepStrictEqual(values(parse('http://a.example/x?v=1,2,3')), ['url:http://a.example/x?v=1,2,3']);
    assert.deepStrictEqual(values(parse('http://a.example/1,http://b.example/2')), ['url:http://a.example/1', 'url:http://b.example/2']);
    assert.deepStrictEqual(values(parse('"http://a.example/1","http://b.example/2"')), ['url:http://a.example/1', 'url:http://b.example/2']);
    assert.deepStrictEqual(values(parse('hxxp://a[.]example/1;hxxps://b[.]example/2')), ['url:http://a.example/1', 'url:https://b.example/2']);
});

test('loại trùng sau khi chuẩn hóa: hoa/thường, dấu chấm cuối, defang, dấu / cuối URL, hash hoa/thường', () => {
    const r = parse(`EVIL.example\nevil.example.\nevil[.]example\nhttp://evil.example\nhttp://evil.example/\n${MD5.toUpperCase()}\n${MD5}`);
    assert.deepStrictEqual(values(r), ['domain:evil.example', 'url:http://evil.example/', `hash:${MD5}`]);
    assert.strictEqual(r.duplicates, 4);
    // cùng một chuỗi nhưng khác loại thì không trùng: tên miền evil.example và URL của nó là hai IOC
    assert.strictEqual(r.items.length, 3);
});

test('hash luôn viết thường, nhận đủ MD5, SHA-1, SHA-256, SHA-512; độ dài lạ không phải hash', () => {
    const sha1 = 'b'.repeat(40);
    const sha512 = 'c'.repeat(128);
    const r = parse([MD5.toUpperCase(), sha1, SHA256, sha512, 'd'.repeat(33)].join('\n'));
    assert.deepStrictEqual(values(r), [`hash:${MD5}`, `hash:${sha1}`, `hash:${SHA256}`, `hash:${sha512}`]);
    assert.strictEqual(r.skippedCount, 1);
});

test('nhãn hash đứng trước giá trị (md5:, SHA256=) được bỏ; nhãn đứng riêng không bị tính là mục bỏ qua', () => {
    const r = parse(`md5:${MD5}\nSHA256=${SHA256}\nsha-1: ${'e'.repeat(40)}\nHash=${MD5}`);
    assert.deepStrictEqual(values(r), [`hash:${MD5}`, `hash:${SHA256}`, `hash:${'e'.repeat(40)}`]);
    assert.strictEqual(r.duplicates, 1);
    assert.strictEqual(r.skippedCount, 0);
});

test('chú thích: dòng bắt đầu bằng # hoặc //, và phần sau " #" / " //" ở cuối dòng; # trong URL không phải chú thích', () => {
    const r = parse('# danh sách C2\n// nguồn: báo cáo X\n203.0.113.1 # Cobalt Strike\n203.0.113.2 // beacon\nhttp://a.example/p#frag\n\n   \n');
    assert.deepStrictEqual(values(r), ['ip:203.0.113.1', 'ip:203.0.113.2', 'url:http://a.example/p#frag']);
    assert.strictEqual(r.skippedCount, 0, 'chú thích không bị tính là mục bỏ qua');
});

test('dấu nháy, ngoặc và dấu câu bao quanh được bỏ; IPv6 trong ngoặc vuông được nhận', () => {
    const r = parse('"203.0.113.1",\n(evil.example).\n<http://a.example/x>\n[2001:db8::1]\n\'foo.example\'\n[bar.example]\n- 203.0.113.2\n• baz.example');
    assert.deepStrictEqual(values(r), [
        'ip:203.0.113.1', 'domain:evil.example', 'url:http://a.example/x', 'ip:2001:db8::1', 'domain:foo.example',
        'domain:bar.example', 'ip:203.0.113.2', 'domain:baz.example',
    ]);
    assert.strictEqual(r.skippedCount, 0);
});

test('cổng sau IP bị bỏ như ô tìm kiếm; ngoặc đóng thừa ở cuối URL bị cắt nhưng ngoặc cân bằng được giữ', () => {
    assert.deepStrictEqual(values(parse('203.0.113.9:8443')), ['ip:203.0.113.9']);
    assert.deepStrictEqual(values(parse('(xem http://a.example/x)')), ['url:http://a.example/x']);
    assert.deepStrictEqual(values(parse('http://a.example/wiki/Foo_(bar)')), ['url:http://a.example/wiki/Foo_(bar)']);
});

test('mục không hỗ trợ được đếm kèm lý do: từ khóa, ASN/CIDR/bộ lọc hạ tầng, tên tệp, quá dài', () => {
    const r = parse(`hello\nAS13335\n203.0.113.0/24\nevil.exe\nport:80\n${'x'.repeat(3000)}\n203.0.113.5`);
    assert.deepStrictEqual(values(r), ['ip:203.0.113.5']);
    assert.strictEqual(r.skippedCount, 6);
    const reasons = Object.fromEntries(r.skipped.map((s) => [s.raw.slice(0, 12), s.reason]));
    assert.strictEqual(reasons.hello, 'unsupported');
    assert.strictEqual(reasons.AS13335, 'infra');
    assert.strictEqual(reasons['203.0.113.0/'], 'infra');
    assert.strictEqual(reasons['evil.exe'], 'unsupported');
    assert.strictEqual(reasons['port:80'], 'infra');
    assert.strictEqual(r.skipped.find((s) => s.reason === 'too_long').raw.length <= 80, true, 'mục quá dài bị cắt khi lưu để hiển thị');
});

test('ký tự rộng bằng không và BOM (hay lẫn khi sao chép từ web/CSV) không làm hỏng phân loại', () => {
    const r = parse('\ufeff203.0.113.1\n\u200bevil.example\n203.0.113.\u200b2');
    assert.deepStrictEqual(values(r), ['ip:203.0.113.1', 'domain:evil.example', 'ip:203.0.113.2']);
});

test('tối đa 50 IOC: phần vượt được đếm, bản trùng của mục bị cắt tính là trùng chứ không tính vượt hai lần', () => {
    const list = Array.from({ length: 60 }, (_, i) => `203.0.113.${i + 1}`);
    const r = parse(`${list.join('\n')}\n203.0.113.55`);
    assert.strictEqual(r.items.length, 50);
    assert.strictEqual(r.truncated, 10);
    assert.strictEqual(r.duplicates, 1);
    assert.strictEqual(r.counts.ip, 50);
    assert.strictEqual(r.items[49].value, '203.0.113.50');
    assert.strictEqual(B.MAX_ITEMS, 50);
    const small = parse('203.0.113.1\n203.0.113.2\n203.0.113.3\n203.0.113.4', { limit: 3 });
    assert.strictEqual(small.items.length, 3);
    assert.strictEqual(small.truncated, 1);
});

test('đầu vào khổng lồ không treo: dừng ở 5000 mục hoặc 200.000 ký tự và báo đã cắt', () => {
    const t0 = Date.now();
    const many = parse(Array(6000).fill('word').join(' '));
    assert.strictEqual(many.clipped, true);
    assert.ok(many.skippedCount <= 5000);
    assert.ok(many.skipped.length <= 100, 'chỉ giữ tối đa 100 mục bỏ qua để hiển thị');
    const long = parse('203.0.113.1\n'.repeat(40000));
    assert.strictEqual(long.clipped, true);
    assert.deepStrictEqual(values(long), ['ip:203.0.113.1']);
    assert.ok(Date.now() - t0 < 3000, 'phân tích phải nhanh');
});

test('đầu vào rỗng, null, không phải chuỗi, và bộ phân loại ném lỗi đều không làm hỏng', () => {
    for (const input of ['', '   \n\n', null, undefined]) {
        const r = parse(input);
        assert.deepStrictEqual(r.items, []);
        assert.strictEqual(r.skippedCount, 0);
    }
    assert.deepStrictEqual(values(parse(12345)), [], '12345 là số, không phải IOC');
    const boom = plain(B.parseList('203.0.113.1\n203.0.113.2', { classify: () => { throw new Error('x'); }, normalize: () => '' }));
    assert.strictEqual(boom.items.length, 0);
    assert.strictEqual(boom.skippedCount, 2);
    const noValue = plain(B.parseList('203.0.113.1', { classify: () => ({ type: 'ip', value: '203.0.113.1' }), normalize: () => { throw new Error('x'); } }));
    assert.strictEqual(noValue.skipped[0].reason, 'invalid');
});

// ── Nhánh biên của bộ tách (bổ sung sau khi chạy kiểm thử đột biến) ────────────────────────────────────────────

// Bộ phân loại "phản chiếu": giá trị trả về chính là mục đã được làm sạch, nên so sánh được từng bước của cleanToken.
const ECHO = { classify: (t) => ({ type: 'domain', value: t }), normalize: (type, v) => v };
const cleaned = (text) => plain(B.parseList(text, ECHO)).items.map((i) => i.value);
// Viết bằng mã ký tự để công cụ soạn thảo không thể chuyển chúng thành ký tự vô hình trong tệp.
const ZERO_WIDTH = [0x200b, 0x200c, 0x200d, 0x2060, 0xfeff].map((code) => String.fromCharCode(code));

test('tùy chọn limit chỉ nhận số nguyên dương; 0, số âm, số lẻ, chuỗi, NaN, vô cực hay null quay về mặc định', () => {
    const list = '203.0.113.1\n203.0.113.2\n203.0.113.3';
    for (const limit of [0, -1, 2.5, '2', NaN, Infinity, null]) {
        const r = parse(list, { limit });
        assert.strictEqual(r.items.length, 3, `limit=${String(limit)}`);
        assert.strictEqual(r.truncated, 0, `limit=${String(limit)}`);
    }
    const one = parse(list, { limit: 1 });
    assert.strictEqual(one.items.length, 1);
    assert.strictEqual(one.truncated, 2);
});

test('mọi ký tự rộng bằng không (U+200B, U+200C, U+200D, U+2060, BOM) nằm GIỮA mục đều bị bỏ trước khi phân loại', () => {
    for (const ch of ZERO_WIDTH) {
        const code = ch.charCodeAt(0).toString(16);
        const r = parse(`203.0.113.${ch}7\nevil${ch}.example`);
        assert.deepStrictEqual(values(r), ['ip:203.0.113.7', 'domain:evil.example'], `U+${code}`);
    }
});

test('đầu vào dài hơn 200.000 ký tự chỉ được đọc phần đầu và báo đã cắt; đúng 200.000 thì đọc hết, không báo', () => {
    const head = `203.0.113.1${' '.repeat(200000 - 11)}`;
    assert.strictEqual(head.length, 200000);
    const exact = parse(head);
    assert.strictEqual(exact.clipped, false, 'đúng bằng giới hạn thì chưa phải cắt');
    const over = parse(`${head}\n203.0.113.2`);
    assert.strictEqual(over.clipped, true);
    assert.deepStrictEqual(values(over), ['ip:203.0.113.1'], 'phần sau ký tự thứ 200.000 không được đọc');
    const lastChar = parse(`${head}x`);
    assert.strictEqual(lastChar.clipped, true, 'dài hơn giới hạn một ký tự cũng là đã cắt');
});

test('mọi kiểu xuống dòng (CRLF, CR cũ của Mac, LF) đều ngắt dòng: chú thích không nuốt dòng kế tiếp', () => {
    const r = parse('# danh sách\r203.0.113.1 # c2\r\n// ghi chú\r203.0.113.2\n203.0.113.3');
    assert.deepStrictEqual(values(r), ['ip:203.0.113.1', 'ip:203.0.113.2', 'ip:203.0.113.3']);
});

test('hash được viết thường sau chuẩn hóa kể cả khi hàm chuẩn hóa không làm việc đó', () => {
    const r = plain(B.parseList(MD5.toUpperCase(), { classify: (t) => ({ type: 'hash', value: t }), normalize: (type, v) => v }));
    assert.strictEqual(r.items[0].value, MD5);
});

test('khóa loại trùng gồm cả loại: cùng một giá trị nhưng khác loại là hai IOC khác nhau', () => {
    const deps = { classify: (t) => ({ type: t.startsWith('u') ? 'url' : 'domain', value: 'same.example' }), normalize: (type, v) => v };
    const r = plain(B.parseList('d1\nu1\nd2\nu2', deps));
    assert.deepStrictEqual(r.items.map((i) => i.type), ['domain', 'url']);
    assert.strictEqual(r.duplicates, 2);
});

test('làm sạch từng mục: bỏ lớp bao nhiều tầng, dấu câu cuối, ngoặc thừa; giữ ngoặc cân bằng và [.] ở giữa hay đầu mục', () => {
    const cases = [
        ['("evil.example")', 'evil.example'], // ngoặc rồi nháy: cần hai vòng
        ['(("evil.example"))', 'evil.example'], // ba vòng
        ['<"(evil.example)">.', 'evil.example'], // ba lớp và dấu chấm
        ['evil.example!', 'evil.example'],
        ['evil.example?!', 'evil.example'],
        ['evil.example.,;', 'evil.example'],
        ['(evil.example', 'evil.example'], // ngoặc mở thừa
        ['[evil.example', 'evil.example'],
        ['{evil.example', 'evil.example'],
        ['evil.example)', 'evil.example'], // ngoặc đóng thừa
        ['wiki/Foo_(bar)', 'wiki/Foo_(bar)'], // cặp ngoặc cân bằng được giữ
        ['[.]evil.example', '[.]evil.example'], // ngoặc mở ở đầu đã có ngoặc đóng: không phải ngoặc thừa
        ['evil[.]example', 'evil[.]example'],
        ['"quoted"', 'quoted'],
    ];
    for (const [input, expected] of cases) assert.deepStrictEqual(cleaned(input), [expected], input);
});

test('raw: mục hợp lệ giữ tối đa 200 ký tự, mục bị bỏ qua tối đa 80; bị cắt thì kết thúc bằng …, ngắn thì giữ nguyên', () => {
    const url = `http://a.example/${'p'.repeat(300)}`;
    const r = parse(`${url}\n${'x'.repeat(100)}\n203.0.113.1`);
    assert.strictEqual(r.items[0].raw, `${url.slice(0, 199)}…`);
    assert.strictEqual(r.skipped[0].raw, `${'x'.repeat(79)}…`);
    assert.strictEqual(r.items[1].raw, '203.0.113.1');
    const edge = parse('x'.repeat(80));
    assert.strictEqual(edge.skipped[0].raw, 'x'.repeat(80), 'đúng 80 ký tự thì không cắt');
});

// ── MetisBridge (mã thật trong app.js) ────────────────────────────────────────

test('MetisBridge.requestValue chuẩn hóa như performSearch: domain/ip/url qua hàm chuẩn hóa, hash viết thường', () => {
    const { bridge } = makeBridge();
    assert.strictEqual(bridge.requestValue('domain', ' EVIL.Example. '), 'evil.example');
    assert.strictEqual(bridge.requestValue('ip', ' 203.0.113.9 '), '203.0.113.9');
    assert.strictEqual(bridge.requestValue('url', 'HTTP://Evil.Example'), 'http://evil.example/');
    assert.strictEqual(bridge.requestValue('hash', MD5.toUpperCase()), MD5);
    assert.strictEqual(bridge.requestValue('keyword', '  x '), 'x');
    assert.strictEqual(bridge.requestValue('ip', null), '');
    assert.strictEqual(bridge.requestValue('domain', undefined), '');
});

test('MetisBridge.classify chuyển thẳng cho classifyIocInput và keys() lấy khóa mới ở mỗi lần gọi', () => {
    const { bridge, calls } = makeBridge({ keys: { vt_key: 'abc' } });
    assert.deepStrictEqual(plain(bridge.classify('hxxp://a[.]example/')), { type: 'url', value: 'http://a.example/' });
    assert.deepStrictEqual(plain(bridge.keys()), { vt_key: 'abc' });
    bridge.keys();
    assert.strictEqual(calls.keys, 2);
});

test('MetisBridge.sourcesFor: nguồn có quyền truy cập, trừ nguồn đã bỏ chọn hoặc bị khóa ở thanh nguồn; nguồn không có ô thì mặc định dùng', () => {
    const tabs = {
        ip: [
            { id: 'virustotal', label: 'VirusTotal', key: 'vt' }, // có khóa, ô đang chọn
            { id: 'feodotracker', label: 'Feodo Tracker', key: null }, // không cần khóa, không có ô chọn
            { id: 'abuseipdb', label: 'AbuseIPDB', key: 'abuseipdb' }, // chưa có khóa
            { id: 'greynoise', label: 'GreyNoise', key: 'greynoise' }, // có quyền, nhưng người dùng đã bỏ chọn
            { id: 'urlscan', label: 'urlscan.io', key: null }, // có quyền, nhưng ô bị khóa
            { id: 'shodan', key: null }, // thiếu nhãn thì lấy id
            null, // phần tử hỏng trong bảng nguồn không được làm cả cầu nối ném lỗi
            { label: 'Thiếu mã', key: null }, // không có id thì không thể hỏi nguồn này
        ],
    };
    const access = (src) => !src.key || src.key === 'vt' || src.key === 'greynoise';
    const checkbox = (source, checked, disabled = false) => ({ dataset: { source }, checked, disabled });
    const document = {
        querySelectorAll: (selector) => {
            assert.strictEqual(selector, '#source-checkboxes input[type=checkbox]');
            return [checkbox('virustotal', true), checkbox('greynoise', false), checkbox('abuseipdb', true, true), checkbox('urlscan', true, true)];
        },
        getElementById: () => null,
    };
    const { bridge } = makeBridge({ tabs, access, document });
    assert.deepStrictEqual(plain(bridge.sourcesFor('ip')), [
        { id: 'virustotal', label: 'VirusTotal' },
        { id: 'feodotracker', label: 'Feodo Tracker' },
        { id: 'shodan', label: 'shodan' },
    ]);
    assert.deepStrictEqual(plain(bridge.sourcesFor('domain')), [], 'loại không có trong SOURCES_BY_TAB');
    assert.deepStrictEqual(plain(bridge.sourcesFor('keyword')), []);
});

test('MetisBridge.openInSearch chuyển tab, điền ô nhập rồi tra cứu sau 150 ms; loại lạ hay giá trị rỗng thì không làm gì', () => {
    const input = { value: '' };
    const document = { querySelectorAll: () => [], getElementById: (id) => (id === 'ioc-input' ? input : null) };
    const { bridge, timers, calls } = makeBridge({ document });
    assert.strictEqual(bridge.openInSearch('infra', 'AS13335'), false);
    assert.strictEqual(bridge.openInSearch('keyword', 'x'), false);
    assert.strictEqual(bridge.openInSearch('ip', '   '), false);
    assert.strictEqual(bridge.openInSearch('ip', null), false);
    assert.deepStrictEqual(calls.switched, []);
    assert.strictEqual(timers.length, 0);

    assert.strictEqual(bridge.openInSearch('ip', ' 203.0.113.9 '), true);
    assert.deepStrictEqual(calls.switched, ['ip']);
    assert.strictEqual(calls.searched, 0, 'chưa tra cứu cho tới khi tab đã chuyển xong');
    assert.strictEqual(timers.length, 1);
    assert.strictEqual(timers[0].ms, 150);
    timers[0].fn();
    assert.strictEqual(input.value, '203.0.113.9');
    assert.strictEqual(calls.searched, 1);
});

// ── CSV ───────────────────────────────────────────────────────────────────────

test('csvCell: ô bắt đầu bằng = + - @ tab CR được thêm dấu \' để Excel không chạy thành công thức; trích dẫn đúng chuẩn', () => {
    for (const start of ['=', '+', '-', '@', '\t', '\r']) assert.ok(B.csvCell(`${start}1+1`).includes(`'${start}1+1`), JSON.stringify(start));
    assert.strictEqual(B.csvCell('=1+1'), "'=1+1");
    assert.strictEqual(B.csvCell('=HYPERLINK("http://x","y")'), '"\'=HYPERLINK(""http://x"",""y"")"');
    assert.strictEqual(B.csvCell('a,b'), '"a,b"');
    assert.strictEqual(B.csvCell('dòng 1\ndòng 2'), '"dòng 1\ndòng 2"');
    assert.strictEqual(B.csvCell('a\rb'), '"a\rb"', 'CR giữa ô cũng phải được trích dẫn, nếu không Excel tách thành hai dòng');
    assert.strictEqual(B.csvCell('a\r\nb'), '"a\r\nb"');
    assert.strictEqual(B.csvCell('nói "xin chào"'), '"nói ""xin chào"""');
    assert.strictEqual(B.csvCell('bình thường'), 'bình thường');
    assert.strictEqual(B.csvCell(0), '0');
    assert.strictEqual(B.csvCell(null), '');
    assert.strictEqual(B.csvCell(undefined), '');
    assert.strictEqual(B.csvCell('a=b'), 'a=b', 'chỉ ký tự đầu ô mới nguy hiểm');
});

const row = (over) => Object.assign({ index: 0, type: 'ip', value: '203.0.113.9', status: 'done', verdict: null, noSources: false, sighting: null }, over);
const verdict = (over) => Object.assign({
    level: 'malicious', score: 0.97, observed: 3, total: 4, summary: 'VirusTotal: 40/70 engine báo độc hại',
    signals: [{ id: 'virustotal', label: 'VirusTotal', state: 'hit', text: 'x' }, { id: 'abuseipdb', label: 'AbuseIPDB', state: 'error', text: 'HTTP 429' }],
    stixVerdict: 'malicious',
}, over);

test('toCsv: tiêu đề cố định, CRLF, không có BOM (nơi lưu tệp tự thêm), mỗi dòng đủ cột', () => {
    const csv = B.toCsv([
        row({ verdict: verdict(), sighting: { count: 2, last_seen: '2027-01-15T08:00:00Z' } }),
        row({ index: 1, type: 'domain', value: 'evil.example', status: 'pending' }),
        row({ index: 2, type: 'hash', value: MD5, noSources: true }),
    ]);
    assert.ok(!csv.startsWith('\ufeff'));
    assert.ok(csv.endsWith('\r\n'));
    const lines = csv.split('\r\n');
    assert.strictEqual(lines[0], 'ioc,type,verdict,verdict_label,score,sources_answered,sources_total,sources_failed,seen_in_network,last_seen_in_network,summary');
    assert.strictEqual(lines[1], '203.0.113.9,ip,malicious,Độc hại,0.97,3,4,1,2,2027-01-15T08:00:00Z,VirusTotal: 40/70 engine báo độc hại');
    assert.strictEqual(lines[2], 'evil.example,domain,pending,Chờ,,,,,,,');
    assert.strictEqual(lines[3], `${MD5},hash,nosource,Không có nguồn,,,,,,,`);
    assert.strictEqual(lines.length, 5, 'ba dòng dữ liệu + tiêu đề + dòng rỗng cuối');
});

test('toCsv: nội dung do nhà cung cấp trả về (tóm tắt) cũng bị chặn công thức', () => {
    const csv = B.toCsv([row({ verdict: verdict({ summary: '=HYPERLINK("http://evil","click")' }) })]);
    assert.ok(csv.includes('"\'=HYPERLINK(""http://evil"",""click"")"'), csv);
    assert.ok(!/(^|,)=HYPERLINK/m.test(csv));
});

// ── Sắp xếp, mức, thống kê ────────────────────────────────────────────────────

test('levelOf: mức của verdict khi đã xong, nếu không thì trạng thái; xong mà không có verdict phân biệt "không có nguồn" và "không có dữ liệu"', () => {
    assert.strictEqual(B.levelOf(row({ verdict: verdict({ level: 'suspicious' }) })), 'suspicious');
    assert.strictEqual(B.levelOf(row({ status: 'pending' })), 'pending');
    assert.strictEqual(B.levelOf(row({ status: 'running' })), 'running');
    assert.strictEqual(B.levelOf(row({ status: 'cancelled' })), 'cancelled');
    assert.strictEqual(B.levelOf(row({ noSources: true })), 'nosource');
    assert.strictEqual(B.levelOf(row({})), 'nodata');
    assert.strictEqual(B.levelOf(row({ status: 'pending', verdict: verdict() })), 'pending', 'chưa xong thì chưa có mức');
});

test('sortRows: theo mức độ (độc hại trước), cùng mức thì điểm cao trước rồi theo thứ tự nhập; không sửa mảng gốc', () => {
    const rows = [
        row({ index: 0, value: 'a', verdict: verdict({ level: 'clear', score: 0 }) }),
        row({ index: 1, value: 'b', status: 'pending' }),
        row({ index: 2, value: 'c', verdict: verdict({ level: 'malicious', score: 0.8 }) }),
        row({ index: 3, value: 'd', verdict: verdict({ level: 'suspicious', score: 0.5 }) }),
        row({ index: 4, value: 'e', verdict: verdict({ level: 'malicious', score: 0.95 }) }),
        row({ index: 5, value: 'f', verdict: verdict({ level: 'malicious', score: 0.95 }) }),
        row({ index: 6, value: 'g', status: 'cancelled' }),
        row({ index: 7, value: 'h', verdict: verdict({ level: 'insufficient', score: 0 }) }),
        row({ index: 8, value: 'i', verdict: verdict({ level: 'benign_likely', score: 0 }) }),
        row({ index: 9, value: 'j', verdict: verdict({ level: 'weak', score: 0.2 }) }),
        row({ index: 10, value: 'k' }),
        row({ index: 11, value: 'l', status: 'running' }),
    ];
    const names = (list) => list.map((r) => r.value).join('');
    assert.strictEqual(names(B.sortRows(rows, 'severity')), 'efcdjhaikgl' + 'b');
    assert.strictEqual(names(B.sortRows(rows, 'input')), 'abcdefghijkl');
    assert.strictEqual(names(rows), 'abcdefghijkl', 'mảng gốc giữ nguyên');
    assert.strictEqual(names(B.sortRows(rows.slice().reverse(), 'input')), 'abcdefghijkl');
    assert.strictEqual(names(B.sortRows(rows, 'khác')), 'abcdefghijkl', 'chế độ lạ về thứ tự nhập');
});

test('tally đếm theo trạng thái, độc hại, đáng ngờ và số IOC có nguồn lỗi', () => {
    const t = plain(B.tally([
        row({ verdict: verdict({ level: 'malicious' }) }),
        row({ verdict: verdict({ level: 'suspicious', signals: [] }) }),
        row({ verdict: verdict({ level: 'clear', signals: [] }) }),
        row({ status: 'pending' }), row({ status: 'running' }), row({ status: 'cancelled' }),
    ]));
    assert.deepStrictEqual(t, { total: 6, done: 3, cancelled: 1, running: 1, pending: 1, malicious: 1, suspicious: 1, withErrors: 1 });
});

test('sortRows: "không có nguồn" và "không có dữ liệu" cùng hạng; mức lạ xếp cuối; chưa có verdict tính điểm 0', () => {
    const names = (list) => list.map((r) => r.value).join('');
    const nosource = row({ index: 0, value: 'a', noSources: true });
    const nodata = row({ index: 1, value: 'b' });
    assert.strictEqual(names(B.sortRows([nodata, nosource], 'severity')), 'ab', 'cùng hạng thì theo thứ tự nhập, không phải theo loại');
    assert.strictEqual(names(B.sortRows([nosource, nodata], 'severity')), 'ab');

    const mystery = row({ index: 2, value: 'c', verdict: verdict({ level: 'mystery', score: 0.99 }) });
    const pending = row({ index: 3, value: 'd', status: 'pending' });
    assert.strictEqual(names(B.sortRows([mystery, pending, nodata, nosource], 'severity')), 'abdc', 'mức lạ xếp sau cả trạng thái chờ');

    const without = row({ index: 4, value: 'x', status: 'pending' });
    const withScore = row({ index: 5, value: 'y', status: 'pending', verdict: verdict({ score: 0.5 }) });
    assert.strictEqual(names(B.sortRows([without, withScore], 'severity')), 'yx', 'dòng chưa có verdict được tính điểm 0 nên đứng sau dòng có điểm');
});

test('sortRows: cùng mức, cùng điểm thì theo thứ tự nhập dù mảng đầu vào bị đảo ngược', () => {
    const rows = ['a', 'b', 'c', 'd'].map((value, index) => row({ index, value, verdict: verdict({ level: 'malicious', score: 0.9 }) }));
    const names = (list) => list.map((r) => r.value).join('');
    assert.strictEqual(names(B.sortRows(rows.slice().reverse(), 'severity')), 'abcd');
    assert.strictEqual(names(B.sortRows([rows[2], rows[0], rows[3], rows[1]], 'severity')), 'abcd');
});

test('tally bỏ qua trạng thái lạ: không tạo khóa mới, không đụng vào thuộc tính thừa kế của đối tượng', () => {
    const t = plain(B.tally([row({ status: 'weird' }), row({ status: 'toString' }), row({ status: 'constructor' }), row({ status: 'pending' })]));
    assert.deepStrictEqual(t, { total: 4, done: 0, cancelled: 0, running: 0, pending: 1, malicious: 0, suspicious: 0, withErrors: 0 });
});

test('toCsv: mức lạ giữ nguyên chữ của mức làm nhãn thay vì để trống', () => {
    const csv = B.toCsv([row({ verdict: verdict({ level: 'mystery' }) })]);
    assert.ok(csv.split('\r\n')[1].startsWith('203.0.113.9,ip,mystery,mystery,'), csv);
});

test('nhãn mức lấy từ MetisVerdict.LEVELS nên banner và bảng luôn dùng cùng một chữ', () => {
    const csv = B.toCsv([row({ verdict: verdict({ level: 'benign_likely' }) })]);
    assert.ok(csv.includes(`,benign_likely,${V.LEVELS.benign_likely},`), csv);
});

// ── Hàng đợi ──────────────────────────────────────────────────────────────────

test('runPool: tối đa N việc cùng lúc, bắt đầu theo thứ tự, gom lỗi và không dừng vì một việc lỗi', async () => {
    let running = 0;
    let peak = 0;
    const started = [];
    const errors = await B.runPool([10, 11, 12, 13, 14, 15], async (item, index) => {
        started.push(index);
        running += 1;
        peak = Math.max(peak, running);
        await sleep(8);
        running -= 1;
        if (item === 12) throw new Error('boom');
    }, { concurrency: 2 });
    assert.strictEqual(peak, 2);
    assert.deepStrictEqual(started, [0, 1, 2, 3, 4, 5]);
    assert.strictEqual(errors.length, 1);
    assert.strictEqual(errors[0].index, 2);
    assert.strictEqual(errors[0].error.message, 'boom');
});

test('runPool: signal bị hủy thì không bắt đầu việc mới; danh sách rỗng và concurrency lớn hơn số việc đều ổn', async () => {
    const signal = { aborted: false };
    const started = [];
    await B.runPool([0, 1, 2, 3, 4], async (item) => {
        started.push(item);
        if (item === 1) signal.aborted = true;
        await sleep(2);
    }, { concurrency: 1, signal });
    assert.deepStrictEqual(started, [0, 1]);

    assert.deepStrictEqual(plain(await B.runPool([], async () => { throw new Error('không được gọi'); }, { concurrency: 2 })), []);
    let peak = 0;
    let running = 0;
    await B.runPool([1, 2], async () => { running += 1; peak = Math.max(peak, running); await sleep(3); running -= 1; }, { concurrency: 9 });
    assert.strictEqual(peak, 2);
    const never = { aborted: true };
    await B.runPool([1], async () => { throw new Error('đã hủy từ đầu'); }, { concurrency: 1, signal: never });
    let one = 0;
    await B.runPool([1, 2, 3], async () => { one += 1; }, { concurrency: 0 });
    assert.strictEqual(one, 3, 'concurrency không hợp lệ về 1');
});

test('runPool: concurrency âm hay nhỏ hơn 1 vẫn chạy hết từng việc một; không truyền tùy chọn thì mặc định chạy tuần tự', async () => {
    const track = () => {
        const state = { done: 0, running: 0, peak: 0 };
        state.worker = async () => {
            state.running += 1;
            state.peak = Math.max(state.peak, state.running);
            await sleep(1);
            state.running -= 1;
            state.done += 1;
        };
        return state;
    };
    for (const concurrency of [-2, 0.5, NaN, undefined, null]) {
        const s = track();
        await B.runPool([1, 2, 3], s.worker, { concurrency });
        assert.strictEqual(s.done, 3, `concurrency=${String(concurrency)}`);
        assert.strictEqual(s.peak, 1, `concurrency=${String(concurrency)}`);
    }
    const bare = track();
    await B.runPool([1, 2, 3], bare.worker);
    assert.strictEqual(bare.done, 3);
    assert.strictEqual(bare.peak, 1, 'không có tùy chọn thì chỉ một việc mỗi lần');
    const empty = track();
    await B.runPool([1, 2, 3], empty.worker, {});
    assert.strictEqual(empty.peak, 1);
});

// ── Nối dây tĩnh ──────────────────────────────────────────────────────────────

test('index.html: nút "Nhiều IOC" nằm trong nhóm nút tìm kiếm; bulk-ioc.js nạp sau các mô-đun nó dùng và trước app.js', () => {
    const actions = INDEX_HTML.match(/<div class="search-box-actions">[\s\S]*?<\/div>/);
    assert.ok(actions, 'không thấy nhóm nút tìm kiếm');
    const button = actions[0].match(/<button id="btn-bulk"[^>]*>/);
    assert.ok(button, 'thiếu nút btn-bulk');
    assert.match(button[0], /data-action="open-bulk"/);
    assert.match(button[0], /type="button"/);
    const whole = actions[0].match(/<button id="btn-bulk"[^>]*>[\s\S]*?<\/button>/);
    assert.strictEqual(whole[0].replace(/<[^>]*>/g, '').trim(), 'Nhiều IOC', 'nút phải có chữ, không chỉ có biểu tượng');
    assert.match(button[0], /title="Tra cứu nhiều IOC cùng lúc"/);
    assert.ok(actions[0].indexOf('id="btn-search"') < actions[0].indexOf('id="btn-bulk"'));

    const at = (name) => INDEX_HTML.indexOf(`<script src="${name}"></script>`);
    for (const dep of ['export-utils.js', 'verdict.js', 'warninglist.js', 'sighting.js']) {
        assert.ok(at(dep) > 0 && at(dep) < at('bulk-ioc.js'), `${dep} phải nạp trước bulk-ioc.js`);
    }
    assert.ok(at('bulk-ioc.js') > 0 && at('bulk-ioc.js') < at('app.js'));
    assert.strictEqual(INDEX_HTML.split('src="bulk-ioc.js"').length, 2, 'chỉ nạp một lần');
});

test('bulk-ioc.js không bao giờ dựng HTML từ chuỗi và không chạy mã động; chuỗi từ máy chủ chỉ đi vào textContent', () => {
    for (const forbidden of ['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval(', 'new Function', 'srcdoc', 'DOMParser']) {
        assert.ok(!BULK_JS.includes(forbidden), `bulk-ioc.js không được dùng ${forbidden}`);
    }
    assert.ok(BULK_JS.includes('textContent'));
});

test('bulk-ioc.js gửi đúng dạng yêu cầu của performSearch: từng nguồn một, khóa dùng chung, cùng đường dẫn API', () => {
    assert.ok(BULK_JS.includes("Object.assign({ indicator: row.value, type: row.type }, run.keys, { sources: [sourceId] })"));
    assert.ok(BULK_JS.includes('`${API_BASE}/api/query/${row.type}`'));
    const search = APP_JS.slice(APP_JS.indexOf('const performSearch = async () => {'));
    assert.ok(search.includes('`${API_BASE}/api/query/${actualType}`'), 'đường dẫn của performSearch đổi thì bulk phải đổi theo');
    assert.ok(search.includes('const srcPayload = { ...payload, sources: [source] };'));
});

test('MetisBridge được dựng sau performSearch (để dùng được) và chỉ xuất năm hàm cần thiết', () => {
    assert.ok(APP_JS.indexOf('window.MetisBridge = {') > APP_JS.indexOf('const performSearch = async () => {'));
    const names = [...BRIDGE_SRC.matchAll(/^ {8}(\w+): /gm)].map((m) => m[1]);
    assert.deepStrictEqual(names, ['classify', 'requestValue', 'keys', 'sourcesFor', 'openInSearch']);
    assert.strictEqual(APP_JS.split('window.MetisBridge =').length, 2, 'chỉ định nghĩa một lần');
});

test('CSS: hộp thoại tự đặt margin: auto (vì "* { margin: 0 }" toàn cục), hidden thắng display, mỗi mức verdict có màu huy hiệu', () => {
    const dialog = STYLES.match(/\n\.bulk-dialog \{[^}]*\}/);
    assert.ok(dialog, 'thiếu quy tắc .bulk-dialog');
    assert.match(dialog[0], /margin:\s*auto/);
    assert.ok(STYLES.includes('.bulk-dialog [hidden]'));
    for (const level of Object.keys(plain(V.LEVELS)).filter((l) => l !== 'insufficient')) {
        assert.ok(STYLES.includes(`.bulk-badge[data-level="${level}"]`), `thiếu màu huy hiệu cho mức ${level}`);
    }
    assert.ok(STYLES.includes('.bulk-row[data-level="malicious"]'));
});
