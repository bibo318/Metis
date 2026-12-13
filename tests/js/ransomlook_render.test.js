'use strict';
// renderRansomLookIP nằm trong closure DOMContentLoaded của app.js nên được trích ra theo mốc dòng rồi chạy với stub.
// Thẻ này hiển thị telemetry torrent của RansomLook.io: IP từng xuất hiện trong swarm của các torrent chứa dữ liệu bị nhóm ransomware rò rỉ. Seeder (bên giữ và chia sẻ
// đủ dữ liệu) mới là tín hiệu đáng chú ý; chỉ thấy ở vai trò leecher thì chưa chứng minh gì. Tên torrent, nhóm, tổ chức ASN và PTR đều là dữ liệu của bên thứ ba nên chỉ vào trang
// dưới dạng văn bản đã thoát; chỉ tên máy chủ PTR đúng dạng chặt mới thành liên kết pivot (và pivot chỉ nạp vào ô tìm kiếm), tên torrent và infohash không bao giờ thành liên kết.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..', '..');
const lines = fs.readFileSync(path.join(ROOT, 'frontend', 'app.js'), 'utf8').split('\n');

function extract(header, closing = '    };') {
    const start = lines.findIndex((l) => l === header);
    assert.ok(start > 0, `không thấy trong app.js: ${header}`);
    let end = start + 1;
    while (lines[end] !== closing) end++;
    return lines.slice(start, end + 1).join('\n');
}
function grabLine(prefix) {
    const line = lines.find((l) => l.startsWith(prefix));
    assert.ok(line, `không thấy trong app.js: ${prefix}`);
    return line;
}

// Giống esc() thật: innerHTML của text node, chỉ thoát & < > (KHÔNG thoát dấu nháy).
const esc = (s) => (s === undefined || s === null ? '' : String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'));
const code = [
    extract('    const scanText = (value, max = 200, depth = 0) => {'),
    grabLine('    const scanDim = '),
    grabLine('    const scanTable = '),
    grabLine('    const scanRecords = '),
    grabLine('    const isNotFoundMessage = '),
    grabLine('    const isQuotaMessage = '),
    extract('    const isEmptyResultError = (data) => {'),
    extract('    const renderSourceFailure = (data, emptyMessage) => {'),
    grabLine('    const RANSOMLOOK_MAX_GROUPS = '),
    grabLine('    const RANSOMLOOK_MAX_TORRENTS = '),
    extract('    const renderRansomLookIP = (data) => {'),
    'return { renderRansomLookIP, RANSOMLOOK_MAX_GROUPS, RANSOMLOOK_MAX_TORRENTS };',
].join('\n');
const { renderRansomLookIP: render, RANSOMLOOK_MAX_GROUPS, RANSOMLOOK_MAX_TORRENTS } = new Function('esc', 'renderError', 'renderNoData', code)(
    esc, (e) => `[ERROR:${esc(e)}]`, (m) => `[NODATA:${esc(m)}]`);

const statusRank = new Function(`${extract('    const getResultStatusRank = (card) => {')}\nreturn getResultStatusRank;`)();
const fakeCard = (html) => ({
    innerText: html.replace(/<[^>]*>/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim(),
    classList: { contains: () => false },
    querySelector: () => null,
    querySelectorAll: (selector) => (selector === '.hash-intel-empty' ? (html.match(/class="hash-intel-empty"/g) || []) : []),
});

const has = (html, needle) => assert.ok(html.includes(needle), `thiếu: ${needle}\n${html}`);
const lacks = (html, needle) => assert.ok(!html.includes(needle), `thừa: ${needle}\n${html}`);
// Thẻ HTML nào mang thuộc tính sự kiện (onerror=, onmouseover=...): phải rỗng. Giá trị nằm trong dấu nháy kép (đã thoát) chỉ là văn bản nên được bỏ trước khi so.
const activeTags = (html) => (html.match(/<[^>]+>/g) || []).filter((tag) => /\son[a-z]+\s*=/i.test(tag.replace(/"[^"]*"/g, '""')));
const tags = (html) => [...new Set((html.match(/<([a-z][a-z0-9]*)/gi) || []).map((t) => t.slice(1).toLowerCase()))].sort();
const SAFE_TAGS = ['a', 'b', 'details', 'div', 'i', 'span', 'summary', 'table', 'tbody', 'td', 'th', 'thead', 'tr'];
const plain = (s) => s.replace(/<[^>]*>/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').trim();
// Mọi bảng trong thẻ: {headers, rows: [[ô thô]]}.
const tablesOf = (html) => [...html.matchAll(/<table[^>]*>([\s\S]*?)<\/table>/g)].map((m) => ({
    headers: [...m[1].matchAll(/<th>([\s\S]*?)<\/th>/g)].map((h) => h[1]),
    rows: ((m[1].match(/<tbody>([\s\S]*?)<\/tbody>/) || ['', ''])[1]).split('<tr>').slice(1).map((r) => [...r.matchAll(/<td>([\s\S]*?)<\/td>/g)].map((c) => c[1])),
}));
const tableWith = (html, header) => tablesOf(html).find((t) => t.headers[0] === header);
const pivots = (html) => [...html.matchAll(/<a href="#" class="pivot-link" data-type="([a-z]+)" data-indicator="([^"]*)"/g)].map((m) => [m[1], m[2]]);
const columnsOf = (html) => [...html.matchAll(/<div title="([^"]*)" aria-label="([^"]*)" role="img"/g)].map((m) => ({ title: m[1], label: m[2] }));
const barsOf = (html) => [...html.matchAll(/height:(\d+)px;border-radius:4px 4px 0 0;background:([^;]+);opacity:([\d.]+);/g)].map((m) => ({ height: Number(m[1]), color: m[2], opacity: Number(m[3]) }));
const dotsOf = (html) => [...html.matchAll(/width:8px;height:8px;border-radius:50%;background:([^;]+);/g)].map((m) => m[1]);

const IP = '31.200.249.244';
const SERVICE = `https://www.ransomlook.io/api/torrent/ip/${IP}`;
const AMBER = '#f59e0b';
const SLATE = 'rgba(148,163,184,0.7)';
// Infohash mẫu: một ký tự hex lặp lại, khác nhau ngay từ ký tự đầu để kiểm tra phần cắt còn 12 ký tự.
const hashOf = (i) => i.toString(16).repeat(40).slice(0, 40);
const tor = (i, name, groups, seeder, peers, scan) => ({ name, infohash: hashOf(i), groups, seeder, peers, last_scan: scan });
// Các chip và dòng meta có chữ giống chú giải biểu đồ, tiêu đề cột và hộp cảnh báo, nên đọc giá trị bằng mẫu đủ cụ thể.
const seedingChip = (html) => (html.match(/Đang chia sẻ ([\d.]+) torrent/) || [])[1] || '';
const everSeederChip = (html) => (html.match(/<b>([\d.]+)<\/b> lần là seeder/) || [])[1] || '';
const metaScan = (html) => (html.match(/lần quét gần nhất (\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC)/) || [])[1] || '';
const FULL = {
    source: 'RansomLook.io', ip: IP, found: true, service_url: SERVICE,
    seen_count: 2516, seed_count: 651, torrent_total: 530, seeding_torrents: 219, group_total: 11, sampled: true,
    latest_scan: '2026-12-13T02:45:35Z', asn: '216158', asn_org: 'TeleportMedia-AS - Teleport Rus LLC', country: 'RU', ptr: 'ns5037159.ip-15-235-117.net',
    groups: [
        { group: 'akira', torrents: 209, seeding: 149, last_scan: '2026-12-13T02:45:35Z' },
        { group: 'clop', torrents: 84, seeding: 33, last_scan: '2026-12-13T02:45:35Z' },
        { group: 'n0n', torrents: 11, seeding: 10, last_scan: '2026-12-13T02:40:35Z' },
        { group: 'exfilsquad', torrents: 4, seeding: 0, last_scan: '2026-12-06T02:25:34Z' },
    ],
    torrents: [
        tor(2, 'xinos-leak.zip', ['n0n'], true, 1, '2026-12-13T02:45:35Z'),
        tor(3, 'vectorengineering.net', ['akira', 'clop'], true, 0, '2026-12-13T02:40:35Z'),
        tor(1, 'wrightmw', ['akira'], false, 0, '2026-12-13T02:45:35Z'),
    ],
    timeline: [{ day: '2026-11-13', seen: 18, seed: 3 }, { day: '2026-11-14', seen: 26, seed: 0 }, { day: '2026-11-15', seen: 0, seed: 0 }],
    timeline_failed: false,
};
const LEECHER = { ...FULL, seed_count: 0, seeding_torrents: 0, torrent_total: 1, group_total: 1, sampled: false, ptr: '',
    groups: [{ group: 'akira', torrents: 3, seeding: 0, last_scan: '2026-12-13T02:45:35Z' }], torrents: [tor(1, 'wrightmw', ['akira'], false, 0, '2026-12-13T02:45:35Z')], timeline: [{ day: '2026-12-13', seen: 1, seed: 0 }] };

test('lỗi và dữ liệu rỗng', () => {
    const none = '[NODATA:Không có dữ liệu Torrent Telemetry của RansomLook.io]';
    assert.strictEqual(render(null), none);
    assert.strictEqual(render({ source: 'RansomLook.io' }), none);
    assert.strictEqual(render({ found: 'true', groups: FULL.groups }), none, 'found phải đúng là true');
    assert.strictEqual(render({ torrent: [{ group: 'akira' }], timeline: [{ event: 'x' }] }), none, 'dạng cũ (không có found) không còn được dựng');
    assert.strictEqual(render({ error: 'RansomLook.io: timed out' }), '[ERROR:RansomLook.io: timed out]');
    assert.strictEqual(render({ error: 'RansomLook.io: provider error (503)' }), '[ERROR:RansomLook.io: provider error (503)]');
    const quota = render({ error: 'RansomLook.io: rate limited (429)', rate_limited: true });
    has(quota, 'Giới hạn quota: RansomLook.io: rate limited (429)');
    lacks(quota, '[ERROR');
    const gone = render({ error: 'RansomLook.io: not found (404)' });
    has(gone, 'class="hash-intel-empty"');
    lacks(gone, '[ERROR');
});

test('chưa thấy IP và IP không công khai: khối trống trung tính, nói rõ không có nghĩa là an toàn', () => {
    const unseen = render({ source: 'RansomLook.io', ip: '8.8.8.8', found: false, service_url: 'https://www.ransomlook.io/api/torrent/ip/8.8.8.8' });
    has(unseen, 'class="hash-intel-empty"');
    has(unseen, 'RansomLook.io chưa thấy IP này trong swarm của các torrent rò rỉ dữ liệu mà họ theo dõi');
    has(unseen, 'không có nghĩa là IP an toàn');
    has(unseen, '<a href="https://www.ransomlook.io/api/torrent/ip/8.8.8.8" target="_blank" rel="noopener noreferrer"');
    const skipped = render({ source: 'RansomLook.io', ip: '10.0.0.1', found: false, skipped: true });
    has(skipped, 'class="hash-intel-empty"');
    has(skipped, 'Metis không gửi những địa chỉ này tới RansomLook.io');
    lacks(skipped, 'chưa thấy IP này');
});

test('một IP seeder: chip tổng quan, dòng định danh mạng, nhóm xếp theo dữ liệu backend, hộp cảnh báo seeder', () => {
    const html = render(FULL);
    has(html, 'Thấy 2.516 lần trong swarm');
    has(html, 'Đang chia sẻ 219 torrent');
    has(html, '<b>651</b> lần là seeder');
    has(html, '<b>530</b> torrent · <b>11</b> nhóm');
    has(html, 'AS216158 · TeleportMedia-AS - Teleport Rus LLC · RU');
    has(html, 'lần quét gần nhất 2026-12-13 02:45 UTC');
    has(html, 'Ở lần quét gần nhất IP này đang là <b>seeder</b> của 219 torrent rò rỉ (akira, clop, n0n)');
    has(html, 'chưa phải bằng chứng');
    lacks(html, 'chỉ thấy ở vai trò leecher');
    const groups = tableWith(html, 'Nhóm ransomware');
    assert.deepStrictEqual(groups.headers, ['Nhóm ransomware', 'Torrent', 'Đang chia sẻ', 'Lần quét gần nhất']);
    assert.deepStrictEqual(groups.rows.map((r) => r.map(plain)), [
        ['akira', '209', '149', '2026-12-13 02:45 UTC'], ['clop', '84', '33', '2026-12-13 02:45 UTC'],
        ['n0n', '11', '10', '2026-12-13 02:40 UTC'], ['exfilsquad', '4', '0', '2026-12-06 02:25 UTC'],
    ]);
});

test('bảng torrent: seeder và leecher, peer, nhóm, lần quét, infohash cắt ngắn kèm đầy đủ trong title', () => {
    const html = render(FULL);
    const table = tableWith(html, 'Torrent');
    assert.deepStrictEqual(table.headers, ['Torrent', 'Nhóm', 'Vai trò', 'Peer', 'Lần quét', 'InfoHash']);
    assert.deepStrictEqual(table.rows.map((r) => r.map(plain)), [
        ['xinos-leak.zip', 'n0n', 'Seeder', '1', '2026-12-13 02:45 UTC', '222222222222…'],
        ['vectorengineering.net', 'akira, clop', 'Seeder', '0', '2026-12-13 02:40 UTC', '333333333333…'],
        ['wrightmw', 'akira', 'Leecher', '0', '2026-12-13 02:45 UTC', '111111111111…'],
    ]);
    has(html, `title="${hashOf(2)}"`);
    assert.strictEqual(hashOf(2).length, 40);
    has(html, 'title="Đang giữ đủ dữ liệu và chia sẻ cho các peer khác"');
});

test('IP chỉ tải xuống: không có cảnh báo seeder, không có chip "đang chia sẻ", nói rõ leecher chưa chứng minh gì', () => {
    const html = render(LEECHER);
    has(html, 'IP này chỉ thấy ở vai trò leecher (đang tải xuống).');
    has(html, 'chưa cho thấy IP liên quan tới nhóm nào');
    assert.strictEqual(seedingChip(html), '', 'không có chip "Đang chia sẻ N torrent"');
    assert.strictEqual(everSeederChip(html), '', 'không có chip "N lần là seeder"');
    lacks(html, 'đang là <b>seeder</b>');
    lacks(html, 'fa-triangle-exclamation');
    lacks(html, 'có lần là seeder', 'chuỗi ngày không có lần seeder nào nên chú giải không liệt kê màu hổ phách');
    has(html, 'có thấy IP');
    assert.strictEqual(tableWith(html, 'Torrent').rows[0].map(plain)[2], 'Leecher');
});

test('IP từng là seeder nhưng không còn chia sẻ: nói đúng như vậy', () => {
    const html = render({ ...LEECHER, seed_count: 12 });
    has(html, 'IP này từng là seeder nhưng ở lần quét gần nhất không còn chia sẻ torrent nào.');
    assert.strictEqual(everSeederChip(html), '12');
    lacks(html, 'chỉ thấy ở vai trò leecher');
    assert.strictEqual(seedingChip(html), '', 'hiện không còn torrent nào đang chia sẻ');
});

test('hộp cảnh báo seeder chỉ liệt kê tối đa 4 nhóm đang được seed, theo thứ tự backend', () => {
    // Bảy nhóm, trong đó "b" không còn chia sẻ: sáu nhóm đang được seed nhưng hộp chỉ nêu bốn nhóm đầu theo thứ tự backend.
    const groups = ['a', 'b', 'c', 'd', 'e', 'f', 'g'].map((g, i) => ({ group: g, torrents: 5, seeding: i === 1 ? 0 : 2, last_scan: '2026-12-13T02:45:35Z' }));
    const html = render({ ...FULL, groups });
    has(html, 'của 219 torrent rò rỉ (a, c, d, e)');
    lacks(html, '(a, b');
    lacks(html, 'e, f');
});

test('biểu đồ 30 ngày: cột xám cho ngày có thấy IP, hổ phách kèm chấm cho ngày là seeder, ngày 0 chỉ là vạch mờ', () => {
    const html = render(FULL);
    assert.deepStrictEqual(columnsOf(html).map((c) => c.label), [
        '2026-11-13: 18 lần thấy, 3 lần ở vai trò seeder', '2026-11-14: 26 lần thấy', '2026-11-15: 0 lần thấy']);
    assert.deepStrictEqual(columnsOf(html).map((c) => c.title), columnsOf(html).map((c) => c.label), 'tooltip và nhãn truy cập cùng nội dung');
    assert.deepStrictEqual(barsOf(html), [
        { height: 30, color: AMBER, opacity: 1 },      // 18/26 của ngày đỉnh, có seeder
        { height: 44, color: SLATE, opacity: 1 },      // ngày đỉnh
        { height: 2, color: SLATE, opacity: 0.45 },    // 0 lần: chỉ là vạch mờ
    ]);
    assert.deepStrictEqual(dotsOf(html), [AMBER, 'transparent', 'transparent'], 'ngày seeder có chấm tròn nên không chỉ dựa vào màu');
    has(html, '3 ngày gần nhất: số lần thấy IP mỗi ngày (cao nhất 26)');
    has(html, 'có thấy IP');
    has(html, 'có lần là seeder');
    has(html, '<span>2026-11-13</span><span>2026-11-15</span>');
    // Khung biểu đồ hẹp theo số cột (26px mỗi cột, tối thiểu 260px) để nhãn ngày thẳng hàng với cột đầu và cuối.
    has(html, 'gap:6px;max-width:260px;');
    // Chỉ một ngày: một nhãn duy nhất, không lặp lại cùng ngày hai lần.
    const single = render(LEECHER);
    has(single, '<span>2026-12-13</span></div>');
    lacks(single, '<span>2026-12-13</span><span>2026-12-13</span>');
});

test('bảng số liệu thay thế cho biểu đồ: đủ ngày, mới nhất trước', () => {
    const html = render(FULL);
    has(html, '<summary style="cursor:pointer;color:var(--text-muted);">Xem dạng bảng</summary>');
    const day = tableWith(html, 'Ngày');
    assert.deepStrictEqual(day.headers, ['Ngày', 'Lần thấy', 'Lần ở vai trò seeder']);
    assert.deepStrictEqual(day.rows.map((r) => r.map(plain)), [['2026-11-15', '0', '0'], ['2026-11-14', '26', '0'], ['2026-11-13', '18', '3']]);
});

test('độ cao cột theo ngày đỉnh, tối thiểu 3px cho ngày có thấy, 2px cho ngày 0; chỉ lấy tối đa 31 ngày gần nhất', () => {
    const series = [{ day: '2026-12-01', seen: 1000, seed: 0 }, { day: '2026-12-02', seen: 1, seed: 0 }, { day: '2026-12-03', seen: 500, seed: 0 }, { day: '2026-12-04', seen: 0, seed: 0 }];
    assert.deepStrictEqual(barsOf(render({ ...FULL, timeline: series })).map((b) => b.height), [44, 3, 22, 2]);
    const many = Array.from({ length: 40 }, (_, i) => ({ day: `2026-11-${String(i % 28 + 1).padStart(2, '0')}`, seen: i + 1, seed: 0 }));
    const html = render({ ...FULL, timeline: many });
    assert.strictEqual(columnsOf(html).length, 31);
    has(html, '31 ngày gần nhất');
    has(html, '(cao nhất 40)');
    has(html, 'gap:6px;max-width:806px;');
});

test('chuỗi ngày hỏng bị bỏ từng mục; không còn ngày nào thì không vẽ biểu đồ', () => {
    const bad = [{ day: '13/11/2026', seen: 1, seed: 0 }, { day: '2026-11-14', seen: -1, seed: 0 }, { day: '2026-11-15', seen: 1.5, seed: 0 }, { day: '2026-11-16', seen: 3, seed: '1' },
        { day: '2026-11-17', seen: 3 }, null, 'x', 5, { day: '2026-11-18', seen: 2, seed: 1 }];
    const html = render({ ...FULL, timeline: bad });
    assert.deepStrictEqual(columnsOf(html).map((c) => c.label), ['2026-11-18: 2 lần thấy, 1 lần ở vai trò seeder']);
    for (const empty of [[], null, undefined, 'x', { day: '2026-11-18', seen: 1, seed: 0 }, bad.slice(0, 8)]) {
        const out = render({ ...FULL, timeline: empty });
        assert.strictEqual(columnsOf(out).length, 0);
        lacks(out, 'ngày gần nhất');
        lacks(out, 'Xem dạng bảng');
        lacks(out, 'Chưa lấy được biểu đồ');
    }
});

test('backend không lấy được biểu đồ: ghi chú nhẹ, phần còn lại của thẻ vẫn đầy đủ', () => {
    const html = render({ ...FULL, timeline: [], timeline_failed: true });
    has(html, 'Chưa lấy được biểu đồ hoạt động 30 ngày của IP này; tra lại sau ít phút để thử lại.');
    has(html, 'Thấy 2.516 lần trong swarm');
    assert.ok(tableWith(html, 'Torrent'));
    lacks(render(FULL), 'Chưa lấy được biểu đồ');
    lacks(render({ ...FULL, timeline_failed: 'true', timeline: [] }), 'Chưa lấy được biểu đồ');
});

test('liên kết pivot: chỉ tên máy chủ PTR đúng dạng chặt, và chỉ nạp vào ô tìm kiếm', () => {
    assert.deepStrictEqual(pivots(render(FULL)), [['domain', 'ns5037159.ip-15-235-117.net']]);
    has(render(FULL), 'title="Nạp vào ô tìm kiếm"');
    for (const bad of ['bad_host.example.com', 'host name.example.com', 'javascript:alert(1)', 'a.b', 'localhost', 'x.y.z-', '-x.example.com', 'a'.repeat(64) + '.example.com', 'ex ample.com', '1.2.3.4']) {
        const html = render({ ...FULL, ptr: bad });
        assert.deepStrictEqual(pivots(html), [], `không được pivot: ${bad}`);
        if (bad === 'javascript:alert(1)') has(html, 'javascript:alert(1)');
    }
    assert.deepStrictEqual(pivots(render({ ...FULL, ptr: 'Host.Example.COM' })), [['domain', 'host.example.com']], 'PTR được đưa về chữ thường');
    assert.deepStrictEqual(pivots(render({ ...FULL, ptr: '' })), []);
    assert.deepStrictEqual(pivots(render({ ...FULL, ptr: null })), []);
});

test('tên torrent, nhóm và infohash không bao giờ thành liên kết', () => {
    const html = render(FULL);
    lacks(html, 'data-type="hash"');
    lacks(html, 'data-type="url"');
    assert.deepStrictEqual(pivots(html).map((p) => p[0]), ['domain']);
    const links = [...html.matchAll(/<a [^>]*href="([^"]*)"/g)].map((m) => m[1]);
    assert.deepStrictEqual(links, ['#', 'https://www.ransomlook.io/', SERVICE]);
});

test('số lớn có dấu chấm ngăn nghìn; số sai kiểu coi là 0', () => {
    const html = render({ ...FULL, seen_count: 61803, seed_count: 1234567, torrent_total: 1000, seeding_torrents: 999, group_total: 1 });
    has(html, 'Thấy 61.803 lần trong swarm');
    has(html, '<b>1.234.567</b> lần là seeder');
    has(html, '<b>1.000</b> torrent · <b>1</b> nhóm');
    assert.strictEqual(seedingChip(html), '999');
    const junk = render({ ...FULL, seen_count: -5, seed_count: '9', torrent_total: 2.5, seeding_torrents: true, group_total: null });
    has(junk, 'Thấy 0 lần trong swarm');
    has(junk, '<b>0</b> torrent · <b>0</b> nhóm');
    assert.strictEqual(everSeederChip(junk), '');
    assert.strictEqual(seedingChip(junk), '');
    lacks(junk, 'đang là <b>seeder</b>');
});

test('chỉ hiển thị tối đa số nhóm và torrent đã định, kèm ghi chú số liệu thật', () => {
    assert.strictEqual(RANSOMLOOK_MAX_GROUPS, 15);
    assert.strictEqual(RANSOMLOOK_MAX_TORRENTS, 25);
    const groups = Array.from({ length: 20 }, (_, i) => ({ group: `g${i}`, torrents: 1, seeding: 0, last_scan: '2026-12-13T02:45:35Z' }));
    const torrents = Array.from({ length: 30 }, (_, i) => tor(i + 1, `t${i}`, ['g0'], false, 0, '2026-12-13T02:45:35Z'));
    const html = render({ ...FULL, groups, torrents, group_total: 40, torrent_total: 600, seeding_torrents: 0 });
    assert.strictEqual(tableWith(html, 'Nhóm ransomware').rows.length, 15);
    assert.strictEqual(tableWith(html, 'Torrent').rows.length, 25);
    has(html, 'Hiển thị 15 trên 40 nhóm và 25 trên 600 torrent (torrent đang chia sẻ xếp trước, rồi theo lần quét mới nhất). Dữ liệu đầy đủ nằm ở liên kết JSON thô bên dưới.');
    // Chỉ nhắc phần thật sự bị cắt: không nói "4 trên 4 nhóm" khi nhóm hiển thị đủ.
    const onlyTorrents = render({ ...FULL, groups: FULL.groups, torrents, group_total: 4, torrent_total: 600 });
    has(onlyTorrents, 'Hiển thị 25 trên 600 torrent (torrent đang chia sẻ xếp trước, rồi theo lần quét mới nhất). Dữ liệu đầy đủ');
    lacks(onlyTorrents, 'nhóm và');
    lacks(onlyTorrents, ' trên 4 nhóm');
    const onlyGroups = render({ ...FULL, groups, torrents: FULL.torrents, group_total: 40, torrent_total: 3 });
    has(onlyGroups, 'Hiển thị 15 trên 40 nhóm. Dữ liệu đầy đủ');
    lacks(onlyGroups, 'torrent đang chia sẻ xếp trước');
    lacks(render(LEECHER), 'Hiển thị ');
    lacks(render({ ...FULL, groups: FULL.groups, torrents: FULL.torrents, group_total: 4, torrent_total: 3 }), 'Hiển thị ');
});

test('nhóm không có tên hiện "không rõ nhóm"; torrent thiếu cả tên lẫn infohash bị bỏ', () => {
    const html = render({ ...FULL, groups: [{ group: '', torrents: 2, seeding: 0, last_scan: '' }, { torrents: 1 }],
        torrents: [{ name: '', infohash: '', groups: ['akira'], seeder: false }, { name: 'ok.example', infohash: 'ZZ', groups: [], seeder: false, peers: -1, last_scan: 'x' }] });
    const groups = tableWith(html, 'Nhóm ransomware').rows.map((r) => r.map(plain));
    assert.deepStrictEqual(groups, [['không rõ nhóm', '2', '0', '—'], ['không rõ nhóm', '1', '0', '—']]);
    assert.deepStrictEqual(tableWith(html, 'Torrent').rows.map((r) => r.map(plain)), [['ok.example', '—', 'Leecher', '—', '—', '—']]);
});

test('chỉ seeder === true mới được gắn nhãn Seeder; infohash viết hoa hay sai độ dài không được hiện', () => {
    const rows = ['true', 1, null, undefined, 'yes'].map((v, i) => ({ ...tor(i + 1, `n${i}`, ['x'], v, 0, '2026-12-13T02:45:35Z') }));
    rows.push({ ...tor(9, 'upper', ['x'], true, 0, ''), infohash: 'A'.repeat(40) }, { ...tor(10, 'long', ['x'], false, 0, ''), infohash: 'a'.repeat(41) }, { ...tor(11, 'v2', ['x'], false, 0, ''), infohash: 'b'.repeat(64) });
    const cells = tableWith(render({ ...FULL, torrents: rows }), 'Torrent').rows.map((r) => r.map(plain));
    assert.deepStrictEqual(cells.map((r) => r[2]), ['Leecher', 'Leecher', 'Leecher', 'Leecher', 'Leecher', 'Seeder', 'Leecher', 'Leecher']);
    assert.deepStrictEqual(cells.slice(5).map((r) => [r[0], r[5]]), [['upper', '—'], ['long', '—'], ['v2', 'bbbbbbbbbbbb…']]);
});

test('peer chỉ hiện khi là số nguyên không âm', () => {
    const rows = [0, 7, -1, 1.5, '3', null, true].map((p, i) => ({ ...tor(i + 1, `n${i}`, ['x'], false, p, '') }));
    assert.deepStrictEqual(tableWith(render({ ...FULL, torrents: rows }), 'Torrent').rows.map((r) => plain(r[3])), ['0', '7', '—', '—', '—', '—', '—']);
});

test('thời điểm quét chỉ nhận ISO UTC (…Z); dạng khác bị bỏ', () => {
    assert.strictEqual(metaScan(render({ ...FULL, latest_scan: '2026-12-13T02:45:35Z' })), '2026-12-13 02:45 UTC');
    for (const bad of ['2026-12-13 02:45:35', '2026-12-13T02:45:35+07:00', '2026-12-13T02:45:35.123Z', '2026-12-13T02:45Z', '2026-12-13', '<b>x</b>', '', null, 20261213, {}]) {
        assert.strictEqual(metaScan(render({ ...FULL, latest_scan: bad })), '', `không được hiện: ${JSON.stringify(bad)}`);
    }
});

test('ASN, quốc gia và tổ chức chỉ hiện khi đúng dạng; bỏ phần nào thiếu phần đó', () => {
    const part = (extra) => render({ ...FULL, ptr: '', latest_scan: '', ...extra });
    has(part({}), 'AS216158 · TeleportMedia-AS - Teleport Rus LLC · RU');
    has(part({ asn_org: '' }), '<div style="font-size:0.78rem;color:var(--text-muted);">AS216158 · RU</div>');
    has(part({ asn: '' }), '<div style="font-size:0.78rem;color:var(--text-muted);">TeleportMedia-AS - Teleport Rus LLC · RU</div>');
    has(part({ country: 'ru' }), 'AS216158 · TeleportMedia-AS - Teleport Rus LLC · RU');
    lacks(part({ country: 'RUS' }), ' · RU');
    lacks(part({ country: 'R1' }), ' · R1');
    lacks(part({ asn: 'AS216158' }), 'AS216158');
    lacks(part({ asn: '12345678901' }), 'AS12345678901');
    const nothing = part({ asn: '', asn_org: '', country: '' });
    lacks(nothing, 'font-size:0.78rem;color:var(--text-muted);"></div>');
});

test('dữ liệu độc: không có thẻ nào mang thuộc tính sự kiện, không có thẻ lạ, không liên kết nguy hiểm', () => {
    const evil = '<img src=x onerror=alert(1)>';
    const attack = '"><script>alert(1)</script><x onmouseover=alert(1) a="';
    const html = render({
        ...FULL, service_url: 'javascript:alert(1)', asn_org: evil, ptr: attack, country: 'R"', asn: attack,
        groups: [{ group: evil, torrents: 1, seeding: 1, last_scan: attack }, { group: attack, torrents: 1, seeding: 1, last_scan: '' }],
        torrents: [{ name: evil, infohash: attack, groups: [evil, attack], seeder: true, peers: 1, last_scan: attack }, { name: attack, infohash: '', groups: [], seeder: false }],
        timeline: [{ day: attack, seen: 1, seed: 0 }, { day: '2026-11-13', seen: 1, seed: 0 }],
    });
    assert.deepStrictEqual(activeTags(html), []);
    lacks(html, '<img');
    lacks(html, '<script');
    lacks(html, 'javascript:alert(1)"');
    lacks(html, 'href="javascript');
    assert.deepStrictEqual(tags(html).filter((t) => !SAFE_TAGS.includes(t)), []);
    has(html, '&lt;img src=x onerror=alert(1)&gt;');
    assert.deepStrictEqual(pivots(html), []);
    lacks(html, `href="${SERVICE}"`, 'service_url sai dạng thì không được dựng liên kết JSON thô');
});

test('service_url chỉ được nhận đúng dạng backend tự dựng (IPv4 hoặc IPv6 trên đúng máy chủ)', () => {
    const link = (url) => render({ ...FULL, service_url: url }).includes(`href="${url}"`);
    assert.ok(link(SERVICE));
    assert.ok(link('https://www.ransomlook.io/api/torrent/ip/2606:4700:4700::1111'));
    for (const bad of ['http://www.ransomlook.io/api/torrent/ip/1.2.3.4', 'https://evil.example/api/torrent/ip/1.2.3.4', 'https://www.ransomlook.io.evil.example/api/torrent/ip/1.2.3.4',
        'https://www.ransomlook.io/api/torrent/ip/1.2.3.4/timeline', 'https://www.ransomlook.io/api/torrent/ip/1.2.3.4?x=1', 'https://www.ransomlook.io/api/torrent/ip/"><x', 'https://www.ransomlook.io/api/torrent/ip/', '',
        null, 5, 'https://www.ransomlook.io/api/torrent/ip/' + '1'.repeat(60)]) {
        const html = render({ ...FULL, service_url: bad });
        lacks(html, 'Xem dữ liệu thô (JSON)');
    }
    has(render(FULL), 'Xem dữ liệu thô (JSON)');
});

test('chấm trạng thái tab nguồn: có dữ liệu → "Có kết quả" (0); chưa thấy hay bị bỏ qua → "Không tìm thấy" (2)', () => {
    for (const raw of [FULL, LEECHER, { ...FULL, timeline: [], timeline_failed: true }]) assert.strictEqual(statusRank(fakeCard(render(raw))), 0);
    assert.strictEqual(statusRank(fakeCard(render({ found: false, ip: '8.8.8.8' }))), 2);
    assert.strictEqual(statusRank(fakeCard(render({ found: false, skipped: true, ip: '10.0.0.1' }))), 2);
});

test('mọi bảng nằm trong khung cuộn ngang; bảng torrent có khung cuộn dọc', () => {
    const html = render(FULL);
    has(html, '<div style="max-height:420px;overflow-y:auto;"><div style="overflow-x:auto;"><table class="vt-table"');
    assert.strictEqual(tablesOf(html).length, 3);
});

test('lời nhắc ngữ nghĩa: không tải hay liên kết torrent, thiếu IP không có nghĩa là sạch', () => {
    const html = render(FULL);
    has(html, 'Metis không tải, không mở và không liên kết tới các torrent này');
    has(html, 'không thấy IP cũng không có nghĩa là IP sạch');
    has(html, 'API công khai không cần khóa');
});
