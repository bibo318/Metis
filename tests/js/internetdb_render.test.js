'use strict';
// renderInternetDB nằm trong closure DOMContentLoaded của app.js nên được trích ra theo mốc dòng rồi chạy với stub.
// Shodan InternetDB là dữ liệu phơi bày dịch vụ (cổng mở, phần mềm, CVE suy từ banner), KHÔNG phải đánh giá độc hại: thẻ phải nói rõ điều đó,
// ghi giấy phép (miễn phí cho mục đích phi thương mại), và mọi chuỗi từ bên ngoài chỉ được vào trang dưới dạng văn bản đã thoát.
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
    `${extract('    const renderInternetDB = (data) => {')}\nreturn renderInternetDB;`)(esc, (e) => `[ERROR:${esc(e)}]`, (m) => `[NODATA:${esc(m)}]`);
const statusRank = new Function(`${extract('    const getResultStatusRank = (card) => {')}\nreturn getResultStatusRank;`)();
const fakeCard = (html) => ({
    innerText: html.replace(/<[^>]*>/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim(),
    classList: { contains: () => false },
    querySelector: () => null,
    querySelectorAll: (selector) => (selector === '.hash-intel-empty' ? (html.match(/class="hash-intel-empty"/g) || []) : []),
});

const has = (html, needle) => assert.ok(html.includes(needle), `thiếu: ${needle}\n${html}`);
const lacks = (html, needle) => assert.ok(!html.includes(needle), `thừa: ${needle}\n${html}`);
const count = (html, needle) => html.split(needle).length - 1;

const vuln = (id, extra = {}) => ({ id, kev: false, ransomware: false, epss: null, ...extra });
const FULL = {
    source: 'Shodan InternetDB', ip: '178.32.243.162', found: true, service_url: 'https://internetdb.shodan.io/', host_url: 'https://www.shodan.io/host/178.32.243.162',
    ports: [22, 80, 443, 3389], ports_total: 4,
    cpes: [{ part: 'a', vendor: 'f5', product: 'nginx', version: '1.30.6' }, { part: 'o', vendor: 'canonical', product: 'ubuntu_linux', version: '' }], cpes_total: 2,
    hostnames: ['ispconfigws.worldskate.org', 'www.example.it'], hostnames_total: 2,
    tags: ['self-signed', 'starttls'],
    vulns: [vuln('CVE-2021-41617', { kev: true, ransomware: true, epss: 0.93547 }), vuln('CVE-2023-48795', { epss: 0.0214 }), vuln('CVE-2026-106552')], vulns_total: 3,
    kev_count: 1, kev_catalog_loaded: true,
};

test('lỗi và dữ liệu rỗng', () => {
    assert.strictEqual(render(null), '[NODATA:Không có dữ liệu Shodan InternetDB]');
    assert.strictEqual(render({ error: 'Shodan InternetDB: timed out' }), '[ERROR:Shodan InternetDB: timed out]');
    assert.strictEqual(render({ source: 'Shodan InternetDB' }), '[NODATA:Không có dữ liệu Shodan InternetDB]');
    assert.strictEqual(render({ found: 'true' }), '[NODATA:Không có dữ liệu Shodan InternetDB]', 'found phải đúng là true');
});

test('IP không công khai: nói rõ Metis không gửi đi, đánh dấu như "không có kết quả"', () => {
    const html = render({ source: 'Shodan InternetDB', ip: '10.0.0.1', found: false, skipped: true });
    has(html, 'class="hash-intel-empty"');
    has(html, 'Metis không gửi những địa chỉ này tới Shodan InternetDB');
    has(html, 'phi thương mại');
});

test('không có thông tin: không có nghĩa là an toàn, vẫn ghi công và giấy phép', () => {
    const html = render({ source: 'Shodan InternetDB', ip: '93.184.216.34', found: false });
    has(html, 'class="hash-intel-empty"');
    has(html, 'chưa có thông tin về IP này');
    has(html, 'không có nghĩa là IP an toàn');
    has(html, 'href="https://internetdb.shodan.io/" target="_blank" rel="noopener"');
    has(html, 'miễn phí cho mục đích phi thương mại'.replace('miễn', 'Miễn'));
    has(html, 'giấy phép doanh nghiệp');
    has(html, 'cập nhật mỗi tuần một lần');
});

test('có dữ liệu: IP, số cổng, thẻ, cổng, phần mềm, tên máy chủ và CVE; nói rõ đây không phải đánh giá độc hại', () => {
    const html = render(FULL);
    for (const s of ['178.32.243.162', '4 cổng mở', 'Thẻ do Shodan gắn', '>self-signed<', '>starttls<', 'Cổng đang mở', '>22<', '>443<',
        'Phần mềm nhận diện được', '>f5 nginx 1.30.6<', '>canonical ubuntu_linux<', 'Tên máy chủ liên quan', 'ispconfigws.worldskate.org',
        '3 CVE suy ra từ phiên bản phần mềm', 'Xem IP này trên Shodan', 'href="https://www.shodan.io/host/178.32.243.162" target="_blank" rel="noopener"',
        'không phải đánh giá độc hại']) has(html, s);
    lacks(html, 'class="hash-intel-empty"');
    lacks(html, '#ef4444;border-radius:12px');
});

test('CVE: liên kết NVD, KEV và ransomware màu đỏ, EPSS làm tròn theo độ lớn, tiêu đề nói rõ đã đối chiếu KEV', () => {
    const html = render(FULL);
    has(html, 'href="https://nvd.nist.gov/vuln/detail/CVE-2021-41617" target="_blank" rel="noopener"');
    has(html, '>KEV<');
    has(html, '>ransomware<');
    has(html, 'EPSS 94%');
    has(html, 'EPSS 2.1%');
    assert.strictEqual(count(html, '>KEV<'), 1, 'chỉ CVE thuộc KEV mới có nhãn KEV');
    has(html, '1 thuộc danh mục KEV của CISA');
    has(html, '1 CVE thuộc KEV');
    has(html, 'chưa xác nhận khai thác được');
    has(html, 'bản đã vá ngược');
    // thứ tự hiển thị là thứ tự backend đã xếp (KEV trước)
    assert.ok(html.indexOf('CVE-2021-41617') < html.indexOf('CVE-2023-48795') && html.indexOf('CVE-2023-48795') < html.indexOf('CVE-2026-106552'));
});

test('danh mục KEV chưa nạp: nói rõ chưa đối chiếu thay vì khẳng định không có CVE nào bị khai thác', () => {
    const html = render({ ...FULL, vulns: [vuln('CVE-2023-48795')], vulns_total: 1, kev_count: 0, kev_catalog_loaded: false });
    has(html, 'chưa đối chiếu KEV và EPSS');
    lacks(html, 'không có CVE nào thuộc danh mục KEV');
    lacks(html, 'CVE thuộc KEV</span>');
    const loaded = render({ ...FULL, vulns: [vuln('CVE-2023-48795')], vulns_total: 1, kev_count: 0, kev_catalog_loaded: true });
    has(loaded, 'không có CVE nào thuộc danh mục KEV của CISA');
});

test('không có CVE thì không hiện mục CVE', () => {
    const html = render({ ...FULL, vulns: [], vulns_total: 0, kev_count: 0 });
    lacks(html, 'CVE suy ra');
    lacks(html, 'nvd.nist.gov');
});

test('cổng quản trị hoặc cơ sở dữ liệu tô vàng kèm giải thích; cổng thường thì trung tính', () => {
    const html = render(FULL);
    has(html, 'Cổng tô vàng là dịch vụ quản trị hoặc cơ sở dữ liệu');
    has(html, 'title="Cổng thường dùng cho RDP: dịch vụ quản trị hoặc cơ sở dữ liệu, thường không nên mở ra Internet"');
    has(html, 'title="Cổng thường dùng cho SSH"');
    const plain = render({ ...FULL, ports: [80, 443], ports_total: 2 });
    lacks(plain, 'Cổng tô vàng');
});

test('thẻ: giải thích chỉ những thẻ đã gặp, thẻ lạ vẫn hiện, thẻ báo xâm nhập tô vàng', () => {
    const html = render({ ...FULL, tags: ['tor', 'vpn', 'cdn', 'cloud', 'scanner', 'database', 'eol-os', 'pqc', 'compromised', 'weird-new-tag'] });
    has(html, 'title="IP là nút của mạng Tor"');
    has(html, 'title="Hạ tầng đám mây"');
    has(html, '>pqc<');
    has(html, '>weird-new-tag<');
    assert.ok(!/title="[^"]*"[^>]*>pqc</.test(html), 'thẻ chưa rõ nghĩa thì không có chú thích');
    assert.ok(/color:#f59e0b;[^>]*>compromised</.test(html), 'compromised phải tô vàng');
    assert.ok(!/color:#f59e0b;[^>]*>tor</.test(html), 'tor là thông tin ngữ cảnh, không tô vàng');
    has(render({ ...FULL, tags: [] }), 'Cổng đang mở');
    lacks(render({ ...FULL, tags: [] }), 'Thẻ do Shodan gắn');
});

test('tên máy chủ là liên kết pivot kèm cảnh báo có thể không liên quan', () => {
    const html = render(FULL);
    has(html, '<a href="#" class="pivot-link" data-indicator="ispconfigws.worldskate.org" data-type="domain"');
    has(html, 'có thể không liên quan tới chủ sở hữu hiện tại');
    lacks(render({ ...FULL, hostnames: [], hostnames_total: 0 }), 'Tên máy chủ liên quan');
});

test('danh sách dài bị cắt gọn nhưng tổng được nêu đúng', () => {
    const many = {
        ...FULL,
        ports: Array.from({ length: 40 }, (_, i) => 1000 + i), ports_total: 500,
        cpes: Array.from({ length: 20 }, (_, i) => ({ part: 'a', vendor: `v${i}`, product: `p${i}`, version: '1' })), cpes_total: 60,
        hostnames: Array.from({ length: 20 }, (_, i) => `h${i}.example.com`), hostnames_total: 70,
        vulns: Array.from({ length: 25 }, (_, i) => vuln(`CVE-2020-${1000 + i}`)), vulns_total: 41,
    };
    const html = render(many);
    has(html, '500 cổng mở');
    has(html, '+476 cổng khác');
    assert.strictEqual(count(html, 'Cổng thường dùng'), 0);
    has(html, '+50 mục khác');
    has(html, '+62 tên khác');
    has(html, '41 CVE suy ra từ phiên bản phần mềm');
    has(html, '+31 CVE khác (xem đầy đủ trên Shodan)');
    assert.strictEqual(count(html, 'nvd.nist.gov/vuln/detail/'), 10, 'tối đa 10 CVE');
    assert.strictEqual(count(html, 'class="pivot-link"'), 8, 'tối đa 8 tên máy chủ');
    lacks(render({ ...many, host_url: '' }), '(xem đầy đủ trên Shodan)');
});

test('chuỗi do bên ngoài kiểm soát không thoát được khỏi văn bản hay thuộc tính', () => {
    const evil = '<img src=x onerror=alert(1)>';
    const html = render({
        ...FULL, ip: evil, tags: [evil, '"><script>1</script>'], host_url: `https://www.shodan.io/host/1.1.1.1"${evil}`,
        cpes: [{ part: 'a', vendor: evil, product: '"><svg onload=1>', version: evil }],
        hostnames: [evil, 'a"onmouseover="alert(1)', 'ok.example.com'],
        vulns: [vuln(`CVE-2020-1234${evil}`), vuln('CVE-2020-9999"><script>')],
        vulns_total: 2, kev_count: 0,
    });
    lacks(html, '<img');
    lacks(html, '<script');
    lacks(html, '<svg');
    lacks(html, 'onerror=alert(1)>');
    lacks(html, 'onmouseover=');
    has(html, '&lt;img src=x onerror=alert(1)&gt;');
    has(html, 'ok.example.com');
    lacks(html, 'Xem IP này trên Shodan');                     // host_url không đúng dạng nên không thành liên kết
    lacks(html, 'nvd.nist.gov');                               // id CVE sai dạng bị bỏ
    const attrs = [...html.matchAll(/<(\w+)([^>]*)>/g)].filter((m) => /onerror|alert|onload|onmouseover/.test(m[2]));
    assert.deepStrictEqual(attrs, []);
});

test('dữ liệu sai hình dạng không làm thẻ bị lỗi', () => {
    for (const raw of [
        { found: true }, { found: true, ports: 'x', cpes: 5, hostnames: {}, tags: 'vpn', vulns: null },
        { found: true, ports: [1, null, 'a', -5, 70000, 1.5, {}], vulns: [null, 5, 'CVE-2020-1', { id: 7 }] },
        { found: true, cpes: [null, 5, {}, { vendor: '' }, { vendor: 'a' }], hostnames: [1, null, 'a b'], tags: [1, null, '', '  '] },
        { found: true, ports_total: 'x', cpes_total: -1, hostnames_total: null, vulns_total: NaN, kev_count: 'x' },
        { found: true, vulns: [{ id: 'CVE-2020-1234', epss: 'abc' }, { id: 'CVE-2020-1235', epss: 7 }, { id: 'CVE-2020-1236', epss: -1 }] },
    ]) {
        let html;
        assert.doesNotThrow(() => { html = render(raw); }, JSON.stringify(raw));
        assert.strictEqual(typeof html, 'string');
        has(html, 'cổng mở');
    }
    const bad = render({ found: true, vulns: [{ id: 'CVE-2020-1234', epss: 'abc' }, { id: 'CVE-2020-1235', epss: 7 }, { id: 'CVE-2020-1236', epss: -1 }] });
    assert.ok(!/>EPSS \d/.test(bad), 'EPSS ngoài khoảng 0..1 hoặc không phải số thì không hiện nhãn');
    assert.strictEqual(count(render({ found: true, ports: [1, null, 'a', -5, 70000, 1.5, {}] }), 'Cổng thường dùng'), 0);
    has(render({ found: true, ports: [1, null, 'a', -5, 70000, 1.5, {}] }), '>1<');
});

test('cổng sai kiểu hoặc ngoài 1..65535 bị bỏ, không hiện "NaN", "0" hay "70000"; chuỗi số hợp lệ vẫn nhận', () => {
    const html = render({ found: true, ports: [1, null, 'a', -5, 70000, 1.5, {}, '443', 0, 65535, 65536, true, '', '1e2', '0x50', ' 80 ', '+22', [53]] });
    for (const good of ['>1<', '>443<', '>65535<']) has(html, good);
    for (const bad of ['>NaN<', '>0<', '>-5<', '>70000<', '>1.5<', '>65536<', '>true<', '>null<', '>[object Object]<', '>100<', '>80<', '>22<', '>53<']) lacks(html, bad);
    // Chuỗi chỉ được nhận khi toàn chữ số: '1e2' (=100), '0x50' (=80), ' 80 ' và '+22' đều bị Number() ép thành số nhưng không phải cổng do Shodan trả về.
    has(html, '3 cổng mở');                       // tổng không được tính cả giá trị rác
    // Tổng do máy chủ báo thấp hơn số cổng thật thì lấy số cổng thật; cao hơn thì hiện phần còn thiếu.
    has(render({ found: true, ports: [80, 443, 22], ports_total: 1 }), '3 cổng mở');
    has(render({ found: true, ports: [80], ports_total: 50 }), '+49 cổng khác');
});

test('chấm trạng thái tab nguồn: có dữ liệu → "Có kết quả" (0), không có hoặc bị bỏ qua → "Không tìm thấy" (2)', () => {
    for (const raw of [FULL, { found: true }, { ...FULL, ports: [], ports_total: 0, tags: [], vulns: [], vulns_total: 0 }]) {
        assert.strictEqual(statusRank(fakeCard(render(raw))), 0, JSON.stringify(raw));
    }
    assert.strictEqual(statusRank(fakeCard(render({ found: false, ip: '93.184.216.34' }))), 2);
    assert.strictEqual(statusRank(fakeCard(render({ found: false, skipped: true, ip: '10.0.0.1' }))), 2);
});

test('đấu nối trong app.js: nguồn dự phòng chỉ ở tab IP, nhãn không bị nhánh "Shodan" nuốt, tóm tắt AI, thứ tự tab và dựng thẻ', () => {
    const app = lines.join('\n');
    // 1) danh sách nguồn dự phòng: chỉ tab IP
    const ipList = app.slice(app.indexOf('        ip: ['), app.indexOf('        ip: [') + 200000).split('\n        ],')[0];
    assert.match(ipList, /\{ id: 'internetdb', label: 'Shodan InternetDB', icon: 'fa-solid fa-door-open', key: null \}/);
    for (const other of ['hash: [', 'domain: [', 'url: [']) {
        const list = app.slice(app.indexOf(`        ${other}`), app.indexOf(`        ${other}`) + 200000).split('\n        ],')[0];
        assert.ok(!list.includes("id: 'internetdb'"), `InternetDB chỉ dành cho IP, không thuộc ${other}`);
    }
    // 2) dựng thẻ → tiêu đề phải được getResultSourceName đổi thành đúng nhãn mà các bảng kia dùng
    const card = app.match(/if \(data\.internetdb\) \{\s+hasData = true;\s+wrapper\.appendChild\(createIntelCard\('([^']+)', '([^']+)', renderInternetDB\(data\.internetdb\)\)\);\s+\}/);
    assert.ok(card, 'không thấy khối dựng thẻ InternetDB');
    const [, title, cardIcon] = card;
    assert.strictEqual(cardIcon, 'fa-solid fa-door-open');
    const nameOf = new Function(`${extract('    const getResultSourceName = (titleText) => {')}\nreturn getResultSourceName;`)();
    const label = nameOf(title);
    assert.strictEqual(label, 'Shodan InternetDB', 'nhãn tab nguồn trùng nhãn ở bộ chọn nguồn');
    assert.strictEqual(nameOf('Shodan'), 'Shodan', 'thẻ Shodan có khóa vẫn giữ nhãn cũ');
    assert.strictEqual(nameOf('Shodan Host'), 'Shodan');
    const keys = new Function(`${extract('    const PROVIDER_AI_SOURCE_KEYS = {')}\nreturn PROVIDER_AI_SOURCE_KEYS;`)();
    assert.deepStrictEqual(keys[label], ['internetdb'], 'tóm tắt AI từng thẻ lấy đúng khóa dữ liệu');
    assert.deepStrictEqual(keys.Shodan, ['shodan']);
    const order = new Function(`${extract('    const RESULT_SOURCE_ORDER = [', '    ];')}\nreturn RESULT_SOURCE_ORDER;`)();
    assert.strictEqual(order.filter((x) => x === label).length, 1);
    assert.strictEqual(order.indexOf(label), order.indexOf('Shodan') + 1, 'đứng ngay sau thẻ Shodan');
    // 3) danh mục nguồn
    assert.match(app, /\n        internetdb: 'infrastructure',\n/);
    // 4) không nguồn nào khác bị bắt nhầm sang nhãn này
    for (const other of ['VirusTotal Report', 'Censys', 'Passive DNS', 'GreyNoise', 'Feodo Tracker']) assert.notStrictEqual(nameOf(other), label, other);
});
