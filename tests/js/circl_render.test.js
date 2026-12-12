'use strict';
// renderCirclHashlookup nằm trong closure DOMContentLoaded của app.js nên được trích ra theo mốc dòng rồi chạy với stub.
// CIRCL hashlookup là CSDL tệp đã biết: thẻ phải luôn nói rõ một lần khớp không phải kết luận lành tính hay độc hại,
// phải ghi công nguồn (CC-BY), và mọi chuỗi từ bên ngoài chỉ được vào trang dưới dạng văn bản đã thoát.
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

// Giống esc() thật: innerHTML của text node, chỉ thoát & < > (KHÔNG thoát dấu nháy).
const esc = (s) => (s === undefined || s === null ? '' : String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'));
const render = new Function('esc', 'renderError', 'renderNoData',
    `${extract('    const renderCirclHashlookup = (data) => {')}\nreturn renderCirclHashlookup;`)(esc, (e) => `[ERROR:${esc(e)}]`, (m) => `[NODATA:${esc(m)}]`);
// Hàm chấm trạng thái thẻ thật của app.js (dùng để chắc "có bản ghi" khác "không tìm thấy" ở chấm trạng thái tab nguồn).
const statusRank = new Function(`${extract('    const getResultStatusRank = (card) => {')}\nreturn getResultStatusRank;`)();
const fakeCard = (html) => ({
    innerText: html.replace(/<[^>]*>/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim(),
    classList: { contains: () => false },
    querySelector: () => null,
    querySelectorAll: (selector) => (selector === '.hash-intel-empty' ? (html.match(/class="hash-intel-empty"/g) || []) : []),
});

const has = (html, needle) => assert.ok(html.includes(needle), `thiếu: ${needle}\n${html}`);
const lacks = (html, needle) => assert.ok(!html.includes(needle), `thừa: ${needle}\n${html}`);

const KNOWN = {
    source: 'CIRCL hashlookup', hash: 'a'.repeat(64), hash_type: 'sha256', service_url: 'https://www.circl.lu/services/hashlookup/', found: true,
    trust: 100, file_name: 'kernel32.dll', file_size: 1048576, mime_type: 'application/x-dosexec', product: 'Windows 11',
    known_in: ['NSRL', 'CIRCL'], package_count: 12, known_malicious: '',
};
const NSRL_ONLY = { ...KNOWN, trust: 50, product: '', package_count: null, known_in: ['NSRL'] };

test('lỗi và dữ liệu rỗng', () => {
    assert.strictEqual(render(null), '[NODATA:Không có dữ liệu CIRCL hashlookup]');
    assert.strictEqual(render({ error: 'CIRCL hashlookup: timed out' }), '[ERROR:CIRCL hashlookup: timed out]');
    assert.strictEqual(render({ source: 'CIRCL hashlookup' }), '[NODATA:Không có dữ liệu CIRCL hashlookup]');
    assert.strictEqual(render({ found: 'true' }), '[NODATA:Không có dữ liệu CIRCL hashlookup]', 'found phải đúng là true');
});

test('không có bản ghi: nói rõ không có nghĩa là độc hại, và vẫn ghi công nguồn', () => {
    const html = render({ source: 'CIRCL hashlookup', hash: 'b'.repeat(32), hash_type: 'md5', found: false, message: 'Hash not found' });
    has(html, 'class="hash-intel-empty"');
    has(html, 'Hash này không có trong CIRCL hashlookup');
    has(html, 'không có nghĩa là tệp độc hại');
    has(html, 'href="https://www.circl.lu/services/hashlookup/" target="_blank" rel="noopener"');
    has(html, 'CC-BY');
    lacks(html, 'lành tính ·');
});

test('tệp có ở nhiều nguồn (trust > 50): nhãn xanh, đủ trường, và không hứa chắc chắn lành tính', () => {
    const html = render(KNOWN);
    for (const s of ['a'.repeat(64), '>SHA-256<', 'Tệp đã biết · có ở nhiều nguồn', 'fa-file-circle-check', '#34d399',
        'Tên tệp (ví dụ)', 'kernel32.dll', 'Kích thước', '1.0 MB', 'Loại MIME', 'application/x-dosexec', 'Sản phẩm (ví dụ)', 'Windows 11',
        'Nằm trong gói', '>12<', 'Độ tin cậy', '100/100', '>NSRL<', '>CIRCL<', 'Tệp hợp lệ bị lạm dụng',
        'Tên tệp và sản phẩm lấy từ một bản ghi trong CSDL; cùng một hash có thể nằm trong nhiều gói và sản phẩm khác nhau']) has(html, s);
    lacks(html, 'class="hash-intel-empty"');
    lacks(html, 'KnownMalicious');
    lacks(html, 'đánh dấu độc hại');
    has(html, 'Một lần khớp không cho biết tệp lành tính hay độc hại');
    has(html, 'href="https://www.circl.lu/services/hashlookup/" target="_blank" rel="noopener"');
});

test('chỉ có trong NSRL (trust 50): trung tính, nói rõ đây không phải bằng chứng lành tính', () => {
    const html = render(NSRL_ONLY);
    has(html, 'Tệp đã biết · chưa có ý kiến');
    has(html, 'Đây không phải bằng chứng lành tính');
    has(html, '#94a3b8');
    has(html, '50/100');
    lacks(html, '#34d399');
    lacks(html, 'Nằm trong gói');
    lacks(html, 'Sản phẩm');
    has(html, 'Tên tệp (ví dụ)');
    has(html, 'Tên tệp và sản phẩm lấy từ một bản ghi');
    const bare = render({ found: true, trust: 50, hash: 'c'.repeat(40), hash_type: 'sha1' });
    lacks(bare, 'ví dụ');
    lacks(bare, 'Tên tệp');
});

test('thiếu trust: coi như chưa có ý kiến, không hiện ô độ tin cậy', () => {
    for (const trust of [null, undefined, '', 'abc', NaN]) {
        const html = render({ ...KNOWN, trust });
        has(html, 'Tệp đã biết · chưa có ý kiến');
        lacks(html, 'Độ tin cậy');
        lacks(html, '#34d399');
    }
    has(render({ ...KNOWN, trust: 1e9 }), '100/100');
    has(render({ ...KNOWN, trust: -5 }), '0/100');
    has(render({ ...KNOWN, trust: '75' }), 'Tệp đã biết · có ở nhiều nguồn');
});

test('KnownMalicious: hiện như ghi chú màu hổ phách kèm giải thích, không phải nhãn độc hại', () => {
    // tệp phổ biến (265 gói, trust 100) mang cờ malshare.com, như ảnh 1x1.gif thật: vẫn là "tệp đã biết"
    const popular = render({ ...KNOWN, package_count: 265, known_malicious: 'malshare.com' });
    has(popular, 'Tệp đã biết · có ở nhiều nguồn');
    has(popular, '#34d399');
    has(popular, '<strong style="color:#f59e0b;">KnownMalicious:</strong> malshare.com');
    has(popular, 'Nhiều tệp phổ biến và lành tính cũng mang cờ này, nên đây không phải bằng chứng độc hại');
    lacks(popular, '#ef4444');
    lacks(popular, 'đánh dấu độc hại');

    // tệp hiếm (trust 30): nhãn hổ phách, vẫn không đỏ và không dùng chữ "độc hại" như một kết luận
    const rare = render({ found: true, hash: 'c'.repeat(40), hash_type: 'sha1', trust: 30, known_malicious: 'malshare.com' });
    has(rare, 'Tệp đã biết · có cờ KnownMalicious');
    has(rare, 'fa-triangle-exclamation');
    has(rare, '#f59e0b');
    has(rare, '30/100');
    lacks(rare, '#ef4444');
    lacks(rare, '#34d399');
    lacks(rare, 'Đây không phải bằng chứng lành tính', 'đã có ghi chú về cờ, không nói thêm "chưa có ý kiến"');

    // văn bản của cờ được thoát; chuỗi trắng hoặc kiểu lạ không tính là cờ
    const escaped = render({ ...KNOWN, known_malicious: 'Mirai <b>botnet</b>' });
    has(escaped, 'KnownMalicious:</strong> Mirai &lt;b&gt;botnet&lt;/b&gt;');
    lacks(escaped, '<b>botnet');
    for (const bad of ['   ', '', null, undefined, { a: 1 }, ['x'], 7, true]) {
        assert.strictEqual(render({ ...KNOWN, known_malicious: bad }).includes('KnownMalicious'), false, `cờ ${JSON.stringify(bad)}`);
    }
});

test('chuỗi do bên ngoài kiểm soát không thoát được khỏi văn bản', () => {
    const evil = '<img src=x onerror=alert(1)>';
    const html = render({ ...KNOWN, hash: `${evil}`, file_name: evil, mime_type: evil, product: evil, known_in: [evil, '<script>1</script>'], known_malicious: evil });
    lacks(html, '<img');
    lacks(html, '<script');
    lacks(html, 'onerror=alert(1)>');
    has(html, '&lt;img src=x onerror=alert(1)&gt;');
    // Chỉ có thẻ do chính hàm dựng: không thẻ nào có thuộc tính nào chứa dữ liệu đầu vào.
    const attrs = [...html.matchAll(/<(\w+)([^>]*)>/g)].filter((m) => /onerror|alert/.test(m[2]));
    assert.deepStrictEqual(attrs, []);
});

test('kích thước tệp: nhiều đơn vị, kiểu lạ thì bỏ ô', () => {
    const size = (n) => { const m = render({ ...KNOWN, file_size: n }).match(/Kích thước<\/div><div[^>]*>([^<]*)</); return m ? m[1] : null; };
    assert.strictEqual(size(0), '0 B');
    assert.strictEqual(size(1023), '1023 B');
    assert.strictEqual(size(1536), '1.5 KB');
    assert.strictEqual(size(5 * 1024 * 1024), '5.0 MB');
    assert.strictEqual(size(200 * 1024 ** 3), '200 GB');
    assert.strictEqual(size(3 * 1024 ** 4), '3.0 TB');
    assert.strictEqual(size(5000 * 1024 ** 4), '5000 TB', 'không có đơn vị lớn hơn TB');
    for (const bad of [null, undefined, '', 'abc', -1, NaN]) assert.strictEqual(size(bad), null, `file_size ${String(bad)}`);
});

test('dữ liệu sai hình dạng không làm thẻ bị lỗi', () => {
    for (const raw of [
        { found: true }, { found: true, known_in: 'NSRL' }, { found: true, known_in: [1, null, {}, '', '  '] },
        { found: true, package_count: 'x' }, { found: true, hash_type: 'sha3' }, { found: true, hash: undefined },
        { found: true, file_name: { a: 1 } }, { found: true, trust: [] },
    ]) {
        let html;
        assert.doesNotThrow(() => { html = render(raw); }, JSON.stringify(raw));
        assert.strictEqual(typeof html, 'string');
        has(html, 'CIRCL hashlookup');
    }
    lacks(render({ found: true, hash_type: 'sha3' }), '>SHA');
    lacks(render({ found: true, known_in: [1, null, {}, '', '  '] }), 'border-radius:12px');
    assert.strictEqual((render({ found: true, known_in: Array.from({ length: 20 }, (_, i) => `n${i}`) }).match(/border-radius:12px/g) || []).length, 6, 'tối đa 6 nguồn');
});

test('chấm trạng thái tab nguồn: có bản ghi → "Có kết quả" (0), không có bản ghi → "Không tìm thấy" (2)', () => {
    for (const raw of [KNOWN, NSRL_ONLY, { ...KNOWN, known_malicious: 'Mirai' }, { found: true, trust: 30, known_malicious: 'malshare.com' }, { found: true }]) {
        assert.strictEqual(statusRank(fakeCard(render(raw))), 0, JSON.stringify(raw));
    }
    assert.strictEqual(statusRank(fakeCard(render({ found: false, hash: 'b'.repeat(32), hash_type: 'md5' }))), 2);
});

test('đấu nối trong app.js: nguồn dự phòng, tiêu đề thẻ → nhãn tab → khóa dữ liệu cho tóm tắt AI, thứ tự tab và dựng thẻ', () => {
    const app = lines.join('\n');
    // 1) danh sách nguồn dự phòng của tab hash (nguồn chính đến từ /api/meta/sources)
    const hashList = app.slice(app.indexOf('        hash: ['), app.indexOf('        domain: ['));
    assert.match(hashList, /\{ id: 'circl_hashlookup', label: 'CIRCL hashlookup', icon: 'fa-solid fa-file-circle-check', key: null \}/);
    for (const other of ['domain: [', 'ip: [', 'url: [']) {
        const list = app.slice(app.indexOf(`        ${other}`), app.indexOf(`        ${other}`) + 200000).split('\n        ],')[0];
        assert.ok(!list.includes("id: 'circl_hashlookup'"), `CIRCL chỉ dành cho hash, không thuộc ${other}`);
    }
    // 2) dựng thẻ: tiêu đề của thẻ phải được getResultSourceName đổi thành đúng nhãn mà hai bảng kia dùng
    const card = app.match(/if \(data\.circl_hashlookup\) \{\s+hasData = true;\s+wrapper\.appendChild\(createIntelCard\('([^']+)', '([^']+)', renderCirclHashlookup\(data\.circl_hashlookup\)\)\);\s+\}/);
    assert.ok(card, 'không thấy khối dựng thẻ CIRCL');
    const [, title, cardIcon] = card;
    assert.strictEqual(cardIcon, 'fa-solid fa-file-circle-check');
    const nameOf = new Function(`${extract('    const getResultSourceName = (titleText) => {')}\nreturn getResultSourceName;`)();
    const label = nameOf(title);
    assert.strictEqual(label, 'CIRCL hashlookup', 'nhãn tab nguồn trùng nhãn ở bộ chọn nguồn');
    const keys = new Function(`${extract('    const PROVIDER_AI_SOURCE_KEYS = {')}\nreturn PROVIDER_AI_SOURCE_KEYS;`)();
    assert.deepStrictEqual(keys[label], ['circl_hashlookup'], 'tóm tắt AI từng thẻ lấy đúng khóa dữ liệu');
    const order = new Function(`${extract('    const RESULT_SOURCE_ORDER = [', '    ];')}\nreturn RESULT_SOURCE_ORDER;`)();
    assert.ok(order.includes(label), 'thẻ có chỗ trong thứ tự tab nguồn');
    assert.strictEqual(order.filter((x) => x === label).length, 1);
    // 3) không nguồn nào khác bị bắt nhầm sang nhãn này
    for (const other of ['VirusTotal Report', 'MalShare', 'Passive DNS', 'CIRCL passive DNS', 'GreyNoise']) assert.notStrictEqual(nameOf(other), label, other);
});
