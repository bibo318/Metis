'use strict';
// RansomLook.io Torrent Telemetry trên trang chính THẬT (Chromium + Playwright, backend giả): dữ liệu torrent của một IP phải thành thẻ nằm đúng tab "RansomLook.io" ở tab IP,
// trạng thái từng tab nguồn và trạng thái tổng phải đúng (có dữ liệu, chưa thấy, IP nội bộ, hết hạn mức, lỗi), biểu đồ 30 ngày hiển thị đúng kích thước và màu khi trình duyệt
// thật dựng, tên torrent/nhóm/PTR thù địch không chạy trong trang, và liên kết PTR chỉ NẠP tên miền vào ô tìm kiếm. Tự bỏ qua khi thiếu Playwright hoặc Chromium.
const test = require('node:test');
const assert = require('node:assert');
const { searchPage: search, sleep } = require('./_page_harness');

const IP = '31.200.249.244';
const SERVICE = `https://www.ransomlook.io/api/torrent/ip/${IP}`;
const HOSTILE = '<img src=x onerror=window.__pwned=1>';
const tor = (c, name, groups, seeder, peers, scan) => ({ name, infohash: c.repeat(40), groups, seeder, peers, last_scan: scan });

const FULL = {
    source: 'RansomLook.io', ip: IP, found: true, service_url: SERVICE,
    seen_count: 2516, seed_count: 651, torrent_total: 530, seeding_torrents: 219, group_total: 11, sampled: true,
    latest_scan: '2026-12-13T02:45:35Z', asn: '216158', asn_org: 'TeleportMedia-AS - Teleport Rus LLC', country: 'RU', ptr: 'ns5037159.ip-15-235-117.net',
    groups: [
        { group: 'akira', torrents: 209, seeding: 149, last_scan: '2026-12-13T02:45:35Z' },
        { group: 'clop', torrents: 84, seeding: 33, last_scan: '2026-12-13T02:45:35Z' },
        { group: 'exfilsquad', torrents: 4, seeding: 0, last_scan: '2026-12-06T02:25:34Z' },
    ],
    torrents: [
        tor('2', 'xinos-leak.zip', ['clop'], true, 1, '2026-12-13T02:45:35Z'),
        tor('3', 'vectorengineering.net', ['akira', 'clop'], true, 0, '2026-12-13T02:40:35Z'),
        tor('1', 'wrightmw', ['akira'], false, 0, '2026-12-13T02:45:35Z'),
    ],
    timeline: [{ day: '2026-11-13', seen: 18, seed: 3 }, { day: '2026-11-14', seen: 26, seed: 0 }, { day: '2026-11-15', seen: 0, seed: 0 }],
    timeline_failed: false,
};
const LEECHER = {
    ...FULL, seed_count: 0, seeding_torrents: 0, torrent_total: 1, group_total: 1, sampled: false, ptr: '', timeline: [], timeline_failed: true,
    groups: [{ group: 'akira', torrents: 1, seeding: 0, last_scan: '2026-12-13T02:45:35Z' }], torrents: [tor('1', 'wrightmw', ['akira'], false, 0, '2026-12-13T02:45:35Z')],
};
const NONE = (ip) => ({ source: 'RansomLook.io', ip, found: false, service_url: `https://www.ransomlook.io/api/torrent/ip/${ip}` });

const tabsOf = (dom) => dom.tabs.map((x) => [x.source, x.status]);
const cardOf = (dom) => { const c = dom.cards.find((x) => x.title === 'RansomLook.io Torrent Telemetry'); assert.ok(c, `thiếu thẻ Torrent Telemetry: ${JSON.stringify(dom.cards.map((x) => x.title))}`); return c; };
const state = (page) => page.evaluate(() => ({
    activeTab: (document.querySelector('.ioc-tab.active') || {}).dataset?.iocTab || null,
    input: document.getElementById('ioc-input').value,
    focused: document.activeElement === document.getElementById('ioc-input'),
    blocks: document.querySelectorAll('#results-container .result-block').length,
    pwned: window.__pwned === 1,
}));
const banner = (page) => page.evaluate(() => { const b = document.querySelector('#results-container .verdict-banner'); return b ? { level: b.dataset.level, text: String(b.innerText || '').replace(/\s+/g, ' ').trim() } : null; });

async function scenario(t, opts, check) {
    const res = await search(t, { sources: ['ransomlook'], tab: 'ip', value: IP, ...opts });
    if (!res) return;
    try {
        assert.deepStrictEqual(res.errors, [], 'trang không được nổ lỗi JavaScript');
        assert.deepStrictEqual(res.asked, ['ransomlook'], 'mỗi nguồn được hỏi đúng một lần');
        await check(res.dom, res);
    } finally {
        await res.browser.close();
    }
}

test('IP đang seed: thẻ nằm đúng tab, biểu đồ dựng đúng trên trình duyệt thật, bảng thay thế mở được, banner chỉ là tín hiệu yếu', { timeout: 120000 }, async (t) => {
    await scenario(t, { respond: () => ({ ransomlook: FULL }) }, async (dom, res) => {
        assert.deepStrictEqual(dom.placeholders, [], `khối giữ chỗ phải biến mất khi thẻ thật về: ${JSON.stringify(dom.placeholders)}`);
        assert.deepStrictEqual(tabsOf(dom), [['RansomLook.io', 'findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Có kết quả');
        const card = cardOf(dom);
        for (const want of ['Thấy 2.516 lần trong swarm', 'Đang chia sẻ 219 torrent', '651 lần là seeder', '530 torrent · 11 nhóm', 'AS216158 · TeleportMedia-AS - Teleport Rus LLC · RU',
            'lần quét gần nhất 2026-12-13 02:45 UTC', 'đang là seeder của 219 torrent rò rỉ (akira, clop)', 'chưa phải bằng chứng', 'akira', 'exfilsquad', 'xinos-leak.zip',
            'vectorengineering.net', 'akira, clop', 'Seeder', 'Leecher', '222222222222…', 'Hiển thị 3 trên 11 nhóm và 3 trên 530 torrent', '3 ngày gần nhất', 'Xem dữ liệu thô (JSON)',
            'Metis không tải, không mở và không liên kết tới các torrent này']) {
            assert.ok(card.text.includes(want), `thiếu "${want}": ${card.text}`);
        }
        assert.strictEqual(card.images, 0);
        assert.strictEqual(card.scripts, 0);
        assert.strictEqual(dom.pwned, false);
        // Biểu đồ: kích thước và màu tính bởi trình duyệt thật (cột ngày có seeder là hổ phách kèm chấm; ngày 0 là vạch mờ 2px).
        const bars = await res.page.evaluate(() => Array.from(document.querySelectorAll('#results-container .intel-card [role="img"]')).map((column) => {
            const bar = column.firstElementChild.firstElementChild;
            const dot = column.lastElementChild.firstElementChild;
            const box = bar.getBoundingClientRect();
            return {
                label: column.getAttribute('aria-label'), title: column.getAttribute('title'), height: Math.round(box.height), wide: box.width >= 4 && box.width <= 24,
                bg: getComputedStyle(bar).backgroundColor, opacity: getComputedStyle(bar).opacity, dot: getComputedStyle(dot).backgroundColor,
            };
        }));
        assert.deepStrictEqual(bars, [
            { label: '2026-11-13: 18 lần thấy, 3 lần ở vai trò seeder', title: '2026-11-13: 18 lần thấy, 3 lần ở vai trò seeder', height: 30, wide: true, bg: 'rgb(245, 158, 11)', opacity: '1', dot: 'rgb(245, 158, 11)' },
            { label: '2026-11-14: 26 lần thấy', title: '2026-11-14: 26 lần thấy', height: 44, wide: true, bg: 'rgba(148, 163, 184, 0.7)', opacity: '1', dot: 'rgba(0, 0, 0, 0)' },
            { label: '2026-11-15: 0 lần thấy', title: '2026-11-15: 0 lần thấy', height: 2, wide: true, bg: 'rgba(148, 163, 184, 0.7)', opacity: '0.45', dot: 'rgba(0, 0, 0, 0)' },
        ]);
        // Bảng thay thế nằm trong <details> đóng sẵn, mở được bằng cách bấm tiêu đề, mới nhất trước.
        const table = await res.page.evaluate(() => {
            const details = document.querySelector('#results-container .intel-card details');
            const before = details.open;
            details.querySelector('summary').click();
            return { before, after: details.open, rows: Array.from(details.querySelectorAll('tbody tr')).map((tr) => Array.from(tr.children).map((td) => td.textContent)) };
        });
        assert.strictEqual(table.before, false);
        assert.strictEqual(table.after, true);
        assert.deepStrictEqual(table.rows, [['2026-11-15', '0', '0'], ['2026-11-14', '26', '0'], ['2026-11-13', '18', '3']]);
        // Liên kết dữ liệu thô mở tab mới và không gửi Referer/opener.
        const raw = await res.page.evaluate(() => Array.from(document.querySelectorAll('#results-container .intel-card a[href^="https://"]')).map((a) => [a.getAttribute('href'), a.target, a.rel]));
        assert.deepStrictEqual(raw, [['https://www.ransomlook.io/', '_blank', 'noopener noreferrer'], [SERVICE, '_blank', 'noopener noreferrer']]);
        // Banner verdict đọc được telemetry nhưng không kết luận: một mình RansomLook chỉ là "tín hiệu yếu".
        const b = await banner(res.page);
        assert.ok(b, 'thiếu banner verdict');
        assert.strictEqual(b.level, 'weak', JSON.stringify(b));
        assert.ok(b.text.includes('RansomLook.io') && b.text.includes('seeder'), b.text);
    });
});

test('biểu đồ 31 ngày ôm sát các cột: nhãn ngày cuối thẳng hàng với cột cuối, không tràn khung thẻ', { timeout: 120000 }, async (t) => {
    const days = Array.from({ length: 31 }, (_, i) => ({ day: new Date(Date.UTC(2026, 10, 13 + i)).toISOString().slice(0, 10), seen: i % 7 + 1, seed: i % 3 === 0 ? 1 : 0 }));
    await scenario(t, { respond: () => ({ ransomlook: { ...FULL, timeline: days } }) }, async (dom, res) => {
        const geometry = await res.page.evaluate(() => {
            const card = document.querySelector('#results-container .intel-card:not(.pending-intel-card)');
            const columns = Array.from(card.querySelectorAll('[role="img"]'));
            const labels = columns[0].parentElement.parentElement.nextElementSibling;
            const cardBox = card.getBoundingClientRect();
            const first = columns[0].getBoundingClientRect();
            const last = columns[columns.length - 1].getBoundingClientRect();
            const labelBox = labels.getBoundingClientRect();
            return { count: columns.length, first: Math.round(first.left), last: Math.round(last.right), labelLeft: Math.round(labelBox.left), labelRight: Math.round(labelBox.right), cardRight: Math.round(cardBox.right), labels: labels.textContent };
        });
        assert.strictEqual(geometry.count, 31);
        assert.ok(Math.abs(geometry.first - geometry.labelLeft) <= 2, `nhãn đầu lệch cột đầu: ${JSON.stringify(geometry)}`);
        assert.ok(Math.abs(geometry.last - geometry.labelRight) <= 3, `nhãn cuối lệch cột cuối: ${JSON.stringify(geometry)}`);
        assert.ok(geometry.labelRight < geometry.cardRight - 100, `biểu đồ phải hẹp hơn thẻ rộng: ${JSON.stringify(geometry)}`);
        assert.strictEqual(geometry.labels, '2026-11-132026-12-13');
    });
});

test('liên kết PTR trong thẻ chỉ nạp tên miền vào ô tìm kiếm; nhấn Enter mới tra', { timeout: 120000 }, async (t) => {
    await scenario(t, { respond: () => ({ ransomlook: FULL }) }, async (dom, res) => {
        const links = await res.page.evaluate(() => Array.from(document.querySelectorAll('#results-container .pivot-link')).map((a) => [a.dataset.type, a.dataset.indicator]));
        assert.deepStrictEqual(links, [['domain', 'ns5037159.ip-15-235-117.net']], 'chỉ PTR là liên kết; tên torrent, nhóm và infohash thì không');
        const before = await state(res.page);
        assert.strictEqual(before.activeTab, 'ip');
        assert.strictEqual(res.queries.length, 1);
        await res.page.evaluate(() => document.querySelector('#results-container .pivot-link').click());
        await sleep(500);
        const after = await state(res.page);
        assert.strictEqual(after.activeTab, 'domain', 'phải chuyển sang tab tên miền');
        assert.strictEqual(after.input, 'ns5037159.ip-15-235-117.net');
        assert.strictEqual(after.focused, true);
        assert.strictEqual(after.blocks, 1, 'kết quả đang xem không được bị thay');
        assert.strictEqual(res.queries.length, 1, `bấm liên kết không được tự tra: ${JSON.stringify(res.queries)}`);
        await res.page.keyboard.press('Enter');
        const t0 = Date.now();
        while (res.queries.length < 2 && Date.now() - t0 < 10000) await sleep(50);
        assert.ok(res.queries.length >= 2, 'nhấn Enter phải chạy tra cứu');
        assert.strictEqual(res.queries[1].tab, 'domain');
        assert.strictEqual(res.queries[1].indicator, 'ns5037159.ip-15-235-117.net');
    });
});

test('IP chỉ tải xuống và biểu đồ không lấy được: thẻ vẫn là "Có kết quả", ghi chú nhẹ, banner chưa đủ dữ liệu', { timeout: 120000 }, async (t) => {
    await scenario(t, { respond: () => ({ ransomlook: LEECHER }) }, async (dom, res) => {
        assert.deepStrictEqual(tabsOf(dom), [['RansomLook.io', 'findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Có kết quả');
        const card = cardOf(dom);
        for (const want of ['chỉ thấy ở vai trò leecher', 'chưa cho thấy IP liên quan tới nhóm nào', 'Chưa lấy được biểu đồ hoạt động 30 ngày', 'wrightmw']) {
            assert.ok(card.text.includes(want), `thiếu "${want}": ${card.text}`);
        }
        for (const unwanted of ['Đang chia sẻ 0', 'lần là seeder', 'Xem dạng bảng', 'Hiển thị ']) assert.ok(!card.text.includes(unwanted), `thừa "${unwanted}": ${card.text}`);
        assert.strictEqual(await res.page.evaluate(() => document.querySelectorAll('#results-container .intel-card [role="img"]').length), 0);
        const b = await banner(res.page);
        assert.ok(b);
        assert.strictEqual(b.level, 'insufficient', JSON.stringify(b));
    });
});

test('chưa thấy IP: "Không tìm thấy kết quả" kèm lời nhắc không có nghĩa là an toàn, không phải lỗi', { timeout: 120000 }, async (t) => {
    await scenario(t, { value: '8.8.8.8', respond: () => ({ ransomlook: NONE('8.8.8.8') }) }, async (dom, res) => {
        assert.deepStrictEqual(tabsOf(dom), [['RansomLook.io', 'no-findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Không tìm thấy kết quả');
        const card = cardOf(dom);
        assert.ok(card.text.includes('RansomLook.io chưa thấy IP này trong swarm'), card.text);
        assert.ok(card.text.includes('không có nghĩa là IP an toàn'), card.text);
        assert.ok(!card.text.includes('Lỗi tra cứu'), card.text);
        assert.strictEqual(card.rows, 0);
        const b = await banner(res.page);
        assert.ok(b && b.level === 'insufficient', JSON.stringify(b));
    });
});

test('IP nội bộ: Metis không gửi đi, tab nguồn là "không có kết quả" (không phải lỗi)', { timeout: 120000 }, async (t) => {
    await scenario(t, { value: '10.0.0.1', respond: () => ({ ransomlook: { source: 'RansomLook.io', ip: '10.0.0.1', found: false, skipped: true, message: 'skipped' } }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['RansomLook.io', 'no-findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Không tìm thấy kết quả');
        assert.ok(cardOf(dom).text.includes('Metis không gửi những địa chỉ này tới RansomLook.io'), cardOf(dom).text);
    });
});

test('lỗi thật là "Lỗi tra cứu"; hết hạn mức và "không tìm thấy (404)" thì không tính là lỗi', { timeout: 180000 }, async (t) => {
    await scenario(t, { respond: () => ({ ransomlook: { error: 'RansomLook.io: timed out' } }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['RansomLook.io', 'error']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Lỗi tra cứu');
        assert.ok(cardOf(dom).text.includes('Lỗi tra cứu: RansomLook.io: timed out'), cardOf(dom).text);
        assert.strictEqual(cardOf(dom).rows, 0);
    });
    await scenario(t, { respond: () => ({ ransomlook: { error: 'RansomLook.io: rate limited (429)', rate_limited: true } }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['RansomLook.io', 'no-findings']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Không tìm thấy kết quả');
        assert.ok(cardOf(dom).text.includes('Giới hạn quota: RansomLook.io: rate limited (429)'), cardOf(dom).text);
        assert.ok(!cardOf(dom).text.includes('Lỗi tra cứu'), cardOf(dom).text);
    });
    await scenario(t, { respond: () => ({ ransomlook: { error: 'RansomLook.io: not found (404)' } }) }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['RansomLook.io', 'no-findings']], JSON.stringify(dom.tabs));
        assert.ok(!cardOf(dom).text.includes('Lỗi tra cứu'), cardOf(dom).text);
    });
    // Lỗi cấp mạng (HTTP 500 từ chính Metis) cho cùng trạng thái với lỗi cấp dữ liệu.
    await scenario(t, { respond: () => ({}), status: () => 500 }, (dom) => {
        assert.deepStrictEqual(tabsOf(dom), [['RansomLook.io', 'error']], JSON.stringify(dom.tabs));
        assert.strictEqual(dom.overall, 'Lỗi tra cứu');
    });
});

test('dữ liệu thù địch (tên torrent, nhóm, tổ chức, PTR, địa chỉ dữ liệu thô) không chạy mã và không làm nổ trang', { timeout: 120000 }, async (t) => {
    const evil = {
        ...FULL, service_url: 'javascript:window.__pwned=1', asn_org: HOSTILE, ptr: `${HOSTILE}.evil.test`, country: '<b>', asn: HOSTILE,
        groups: [{ group: HOSTILE, torrents: 1, seeding: 1, last_scan: HOSTILE }, null, 'x', 5, { torrents: 2 }],
        torrents: [
            { name: HOSTILE, infohash: HOSTILE, groups: [HOSTILE, 5, null], seeder: true, peers: 'nhieu', last_scan: '<script>window.__pwned=1</script>' },
            null, 7, 'x', tor('f', 'ok.example', ['akira'], false, 2, '2026-12-13T02:45:35Z'),
        ],
        timeline: [{ day: HOSTILE, seen: 1, seed: 0 }, { day: '2026-11-13', seen: 3, seed: 1 }, null, 'x'],
    };
    await scenario(t, { respond: () => ({ ransomlook: evil }) }, async (dom, res) => {
        assert.deepStrictEqual(tabsOf(dom), [['RansomLook.io', 'findings']], JSON.stringify(dom.tabs));
        const card = cardOf(dom);
        assert.ok(card.text.includes(HOSTILE), 'chuỗi thù địch phải hiện thành chữ');
        assert.ok(card.text.includes('ok.example'), card.text);
        assert.ok(!card.text.includes('Xem dữ liệu thô'), 'địa chỉ dữ liệu thô sai dạng không được thành liên kết');
        assert.strictEqual(card.images, 0);
        assert.strictEqual(card.scripts, 0);
        assert.strictEqual(dom.pwned, false, 'giá trị độc hại đã chạy trong trang');
        const links = await res.page.evaluate(() => Array.from(document.querySelectorAll('#results-container .pivot-link')).map((a) => a.dataset.indicator));
        assert.deepStrictEqual(links, [], 'PTR thù địch không phải tên máy chủ hợp lệ nên không được thành liên kết');
        const tables = await res.page.evaluate(() => Array.from(document.querySelectorAll('#results-container .intel-card table')).map((tb) => [tb.querySelector('th').textContent, tb.querySelectorAll('tbody tr').length]));
        assert.deepStrictEqual(tables, [['Nhóm ransomware', 2], ['Ngày', 1], ['Torrent', 2]], 'chỉ các dòng đủ dạng mới được vẽ');
        const hooks = await res.page.evaluate(() => Array.from(document.querySelectorAll('#results-container *')).filter((el) => Array.from(el.attributes).some((a) => /^on/i.test(a.name))).length);
        assert.strictEqual(hooks, 0, 'không phần tử nào được mang thuộc tính sự kiện');
    });
});
