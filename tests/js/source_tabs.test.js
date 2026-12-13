'use strict';
// Khối giữ chỗ "Đang tải / Lỗi / Không có dữ liệu" của từng nguồn phải nằm CHUNG TAB với thẻ kết quả thật của nguồn đó và gọi nguồn bằng tên dễ đọc.
// Trước đây tab của khối giữ chỗ được suy từ chữ trên khối, mà chữ đó mang id thô ("tip", "rdap", "crtsh"...): 14 trong 61 nguồn không khớp luật nào của
// getResultSourceName nên mỗi trạng thái nở thành một tab riêng ("Đang tải tip...", "tip - Lỗi", "tip - Không có dữ liệu"), và khi thẻ thật về thì thẻ nằm ở
// tab khác. Bài này buộc bảng RESULT_TAB_BY_SOURCE_ID đủ mọi nguồn của backend và khớp tab của thẻ thật, rồi kiểm các chỗ dùng nó.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..', '..');
const APP = fs.readFileSync(path.join(ROOT, 'frontend', 'app.js'), 'utf8');
const lines = APP.split('\n');
const BACKEND = fs.readFileSync(path.join(ROOT, 'backend', 'intel_query.py'), 'utf8');

function extract(header, closing = '    };') {
    const start = lines.findIndex((l) => l === header);
    assert.ok(start > 0, `không thấy trong app.js: ${header}`);
    let end = start + 1;
    while (lines[end] !== closing) end++;
    return lines.slice(start, end + 1).join('\n');
}

const built = new Function(`${extract('    const RESULT_SOURCE_ORDER = [', '    ];')}
${extract('    const SOURCE_DISPLAY_NAMES = {')}
${extract('    const formatResultSourceLabel = (sourceName) => {')}
${extract('    const getResultSourceName = (titleText) => {')}
${extract('    const RESULT_TAB_BY_SOURCE_ID = {')}
${extract('    const resultTabForSource = (sourceId) => (', '    );')}
${extract('    const getResultSourceRank = (titleText, tabName = \'\') => {')}
${extract('    const FALLBACK_SOURCES_BY_TAB = {')}
${extract('    const PROVIDER_AI_SOURCE_KEYS = {')}
return { RESULT_SOURCE_ORDER, SOURCE_DISPLAY_NAMES, formatResultSourceLabel, getResultSourceName, RESULT_TAB_BY_SOURCE_ID, resultTabForSource, getResultSourceRank, FALLBACK_SOURCES_BY_TAB, PROVIDER_AI_SOURCE_KEYS };`)();
const { RESULT_SOURCE_ORDER, SOURCE_DISPLAY_NAMES, formatResultSourceLabel: format, getResultSourceName: nameOf, RESULT_TAB_BY_SOURCE_ID: table, resultTabForSource: tabFor,
    getResultSourceRank: rank, FALLBACK_SOURCES_BY_TAB: fallback, PROVIDER_AI_SOURCE_KEYS: aiKeys } = built;

// Mọi id nguồn mà backend công bố (SOURCE_CAPABILITIES, mỗi mục một dòng).
const backendIds = (() => {
    const start = BACKEND.search(/^SOURCE_CAPABILITIES[^=\n]*=\s*\{\n/m);
    assert.ok(start >= 0, 'không thấy SOURCE_CAPABILITIES trong backend');
    const open = BACKEND.indexOf('{\n', start) + 2;
    const close = BACKEND.indexOf('\n}\n', open);
    return [...BACKEND.slice(open, close).matchAll(/^ {4}"([A-Za-z0-9_-]+)":\s*\{"label":/gm)].map((m) => m[1]);
})();
const fallbackIds = [...new Set(Object.values(fallback).flat().map((s) => s.id))];

// Tiêu đề thẻ thật của từng nguồn (đối chiếu từ các khối `if (data.<khóa>)` của renderResults). Mỗi tiêu đề phải còn đúng một chỗ gọi createIntelCard trong app.js:
// đổi tên thẻ mà không cập nhật đây thì bài đỏ, để bảng tab không lệch âm thầm.
const REAL_CARD_TITLES = {
    abuseipdb: ['AbuseIPDB'], alienvault: ['AlienVault OTX'], archive: ['Internet Archive'], cb: ['CyberBriefing'], censys: ['Censys'], circl_hashlookup: ['CIRCL hashlookup'],
    commoncrawl: ['Common Crawl'], criminalip: ['Criminal IP'], crtsh: ['crt.sh Certificates'], cti_articles: ['CTI Articles'], cymru_mhr: ['Team Cymru MHR'], dns_email: ['DNS & Email Auth'], dnsdumpster: ['DNSDumpster'],
    driftnet: ['Tình báo Driftnet'], etugen: ['Etugen'], feodotracker: ['Feodo Tracker'], fofa: ['FOFA Results'], github: ['GitHub Code Search'], github_repos: ['GitHub Threat Intel Repos'],
    greynoise: ['GreyNoise'], 'hybrid-analysis': ['Hybrid Analysis'], internetdb: ['Shodan InternetDB'], leakix: ['LeakIX'], malshare: ['MalShare'], malware_news: ['Malware.News Mentions'],
    malware_tools_knowledge: ['Malware & Tools'], malwarebazaar: ['MalwareBazaar Details'], misp: ['MISP Intelligence'], misp_galaxy: ['MISP Galaxy'], mnemonic_pdns: ['Mnemonic Passive DNS'], openphish: ['OpenPhish'],
    orkl: ['ORKL CTI Library'], phishstats: ['PhishStats'], protective_dns: ['Protective DNS'], pulsedive: ['Pulsedive Intelligence'], ransom_yara_explorer: ['Ransomware Monitor YARA'], ransomlook: ['RansomLook.io Feed', 'RansomLook.io Torrent Telemetry'],
    rdap: ['RDAP · Đăng ký tên miền'], reputation_feeds: ['Reputation Feeds'], ripe: ['Tình báo mạng'], rss_intel: ['Đề cập RSS cục bộ'], rwlive: ['Ransomware.live Feed'], sans: ['SANS ISC'],
    shodan: ['Shodan'], silentpush: ['Tình báo Silent Push'], threat_actor_knowledge: ['Threat Actor'], threatbook: ['ThreatBook Community'], threatfox: ['ThreatFox IOC Data'],
    threatminer: ['ThreatMiner'], tip: ['Kaspersky TIP'], triage: ['Triage Sandbox Intel'], tweetfeed: ['TweetFeed Social IOC Context'], twitter: ['OSINT Twitter'], urlhaus: ['URLhaus'],
    urlscan: ['URLScan.io'], validin: ['Kết quả Validin'], virustotal: ['VirusTotal Information'], vulnerability_intel: ['Tình báo lỗ hổng'], x_monitor: ['X Monitor'],
    yara_forge: ['Local Yara Rules'], yaraify: ['YARAify Intel'], netlas: ['Netlas'], threatactorusernames: ['ThreatActorUsernames'], zoomeye: ['ZoomEye'],
};

test('đọc được id nguồn của backend, danh sách dự phòng và bảng tab', () => {
    assert.ok(backendIds.length >= 55, `chỉ đọc được ${backendIds.length} id nguồn của backend: regex hỏng?`);
    assert.strictEqual(new Set(backendIds).size, backendIds.length, 'id nguồn trùng trong backend');
    assert.ok(backendIds.includes('cymru_mhr') && backendIds.includes('hybrid-analysis') && backendIds.includes('rdap'));
    assert.ok(fallbackIds.length >= 55, `danh sách dự phòng chỉ có ${fallbackIds.length} id`);
    assert.ok(Object.keys(table).length >= 55);
});

test('bảng id → tab phủ đủ mọi nguồn của backend và danh sách dự phòng, không thừa mục', () => {
    const tableIds = Object.keys(table);
    assert.deepStrictEqual(backendIds.filter((id) => !tableIds.includes(id)), [], 'nguồn của backend chưa có trong RESULT_TAB_BY_SOURCE_ID (khối giữ chỗ sẽ thành tab lạ)');
    assert.deepStrictEqual(fallbackIds.filter((id) => !tableIds.includes(id)), [], 'nguồn của danh sách dự phòng chưa có trong RESULT_TAB_BY_SOURCE_ID');
    assert.deepStrictEqual(tableIds.filter((id) => !backendIds.includes(id)), [], 'mục thừa: nguồn không còn ở backend');
    assert.deepStrictEqual(fallbackIds.filter((id) => !backendIds.includes(id)), [], 'danh sách dự phòng có nguồn backend không biết');
    assert.deepStrictEqual(backendIds.filter((id) => !fallbackIds.includes(id)), [], 'nguồn của backend chưa có trong danh sách dự phòng: khi /api/meta/sources lỗi, người dùng không chọn được nguồn đó');
});

test('mỗi tab trong bảng là điểm bất động của getResultSourceName và có nhãn hiển thị không bị hạ chữ', () => {
    for (const [id, tab] of Object.entries(table)) {
        assert.strictEqual(typeof tab, 'string', id);
        assert.ok(tab.trim() === tab && tab.length > 0, `${id}: tab rỗng hoặc thừa khoảng trắng`);
        // Dùng tên tab làm tiêu đề thì phải ra lại chính nó: nếu không, dataset.tabName và tab suy từ tiêu đề sẽ lệch nhau.
        assert.strictEqual(nameOf(tab), tab, `${id}: getResultSourceName('${tab}') = '${nameOf(tab)}'`);
        assert.ok(SOURCE_DISPLAY_NAMES[tab] || format(tab) === tab, `${id}: nhãn '${tab}' bị formatResultSourceLabel đổi thành '${format(tab)}'; thêm vào SOURCE_DISPLAY_NAMES`);
    }
});

test('tab của khối giữ chỗ trùng tab của thẻ thật (mọi tiêu đề thẻ của nguồn)', () => {
    const mismatches = [];
    for (const [id, titles] of Object.entries(REAL_CARD_TITLES)) {
        assert.ok(Object.prototype.hasOwnProperty.call(table, id), `${id} không có trong bảng`);
        for (const title of titles) {
            assert.ok(APP.includes(`createIntelCard('${title}'`), `${id}: app.js không còn createIntelCard('${title}'...) — cập nhật REAL_CARD_TITLES`);
            if (nameOf(title) !== tabFor(id)) mismatches.push(`${id}: thẻ '${title}' → tab '${nameOf(title)}', khối giữ chỗ → tab '${tabFor(id)}'`);
        }
    }
    assert.deepStrictEqual(mismatches, []);
});

test('mọi nguồn của backend có thẻ thật đã đối chiếu tiêu đề và app.js có đọc khóa kết quả của nó (không bỏ rơi dữ liệu)', () => {
    const unknown = backendIds.filter((id) => !(id in REAL_CARD_TITLES));
    assert.deepStrictEqual(unknown, [], 'nguồn mới chưa có thẻ đối chiếu: viết bộ dựng thẻ rồi thêm tiêu đề thẻ vào REAL_CARD_TITLES');
    const stale = Object.keys(REAL_CARD_TITLES).filter((id) => !backendIds.includes(id));
    assert.deepStrictEqual(stale, [], 'REAL_CARD_TITLES có nguồn backend không còn');
    // Backend truy vấn mà app.js không đọc `data.<id>` thì dữ liệu bị bỏ rơi: khối giữ chỗ luôn thành "Không có dữ liệu" dù nguồn có trả lời.
    const abandoned = backendIds.filter((id) => !new RegExp(`data(?:\\.${id}\\b|\\['${id}'\\])`).test(APP));
    assert.deepStrictEqual(abandoned, [], 'nguồn có truy vấn ở backend nhưng app.js không có bộ dựng đọc data.<id>');
});

test('id trùng tên thuộc tính của Object và id lạ không làm hỏng việc tra bảng', () => {
    for (const bad of ['toString', 'constructor', '__proto__', 'hasOwnProperty', 'valueOf']) {
        assert.strictEqual(typeof tabFor(bad), 'string', bad);
        assert.strictEqual(tabFor(bad), nameOf(bad), `${bad} phải rơi về getResultSourceName`);
    }
    assert.strictEqual(tabFor('foo_bar'), 'foo_bar');
    assert.strictEqual(format(tabFor('foo_bar')), 'Foo Bar');
    assert.strictEqual(tabFor('tip'), 'Kaspersky TIP');
    assert.strictEqual(tabFor('hybrid-analysis'), 'Hybrid Analysis');
});

test('tên hiển thị của khối giữ chỗ là nhãn tab, không phải id thô', () => {
    // Các id từng hiện nguyên văn trong khối giữ chỗ ("Đang tải circl_hashlookup...", "cymru_mhr - Lỗi").
    const shown = Object.fromEntries(['tip', 'cb', 'circl_hashlookup', 'cymru_mhr', 'hybrid-analysis', 'internetdb', 'reputation_feeds', 'rss_intel', 'crtsh', 'ripe', 'rdap',
        'tweetfeed', 'misp', 'vulnerability_intel', 'threat_actor_knowledge'].map((id) => [id, format(tabFor(id))]));
    assert.deepStrictEqual(shown, {
        tip: 'Kaspersky TIP', cb: 'CyberBriefing', circl_hashlookup: 'CIRCL hashlookup', cymru_mhr: 'Team Cymru MHR', 'hybrid-analysis': 'Hybrid Analysis',
        internetdb: 'Shodan InternetDB', reputation_feeds: 'Nguồn danh tiếng', rss_intel: 'RSS cục bộ', crtsh: 'crt.sh', ripe: 'RIPEstat', rdap: 'RDAP',
        tweetfeed: 'TweetFeed', misp: 'MISP Intelligence', vulnerability_intel: 'Tình báo lỗ hổng', threat_actor_knowledge: 'Threat Actor',
    });
    for (const id of backendIds) {
        const label = format(tabFor(id));
        assert.ok(label && !/[_]/.test(label) && label === label.trim(), `${id}: nhãn '${label}' còn dấu gạch dưới hoặc rỗng`);
    }
});

test('luật tab cho tiêu đề tiếng Việt của thẻ thật; luật mới không hút nhầm tiêu đề khác', () => {
    // Bản dịch tiêu đề thẻ sang tiếng Việt không kéo theo luật nên các thẻ này nằm ở tab riêng mang tên tiêu đề, và các mục 'RIPEstat' / 'Phishing Intelligence'
    // của RESULT_SOURCE_ORDER và PROVIDER_AI_SOURCE_KEYS không bao giờ khớp.
    assert.strictEqual(nameOf('Tình báo mạng'), 'RIPEstat');
    assert.strictEqual(nameOf('Tình báo Phishing'), 'Phishing Intelligence');
    assert.strictEqual(nameOf('Tình báo lỗ hổng'), 'Vulnerability Intelligence');
    assert.strictEqual(nameOf('crt.sh Certificates'), 'crt.sh');
    assert.strictEqual(nameOf('crt.sh'), 'crt.sh');
    assert.strictEqual(nameOf('TweetFeed Social IOC Context'), 'TweetFeed');
    // Công cụ quét Internet và ThreatActorUsernames: tiêu đề thẻ trùng tên tab, và các biến thể có thêm chữ vẫn về đúng tab.
    for (const [title, tab] of [['Netlas', 'Netlas'], ['Netlas · Bản ghi', 'Netlas'], ['ZoomEye', 'ZoomEye'], ['ZoomEye Hosts', 'ZoomEye'],
        ['ThreatActorUsernames', 'ThreatActorUsernames'], ['ThreatActorUsernames Matches', 'ThreatActorUsernames']]) assert.strictEqual(nameOf(title), tab, title);
    // Tiêu đề lân cận vẫn về đúng tab cũ.
    assert.strictEqual(nameOf('Tình báo Silent Push'), 'Silent Push');
    assert.strictEqual(nameOf('Tình báo Driftnet'), 'Driftnet');
    assert.strictEqual(nameOf('Network Intelligence'), 'RIPEstat');
    assert.strictEqual(nameOf('Phishing Intelligence'), 'Phishing Intelligence');
    assert.strictEqual(nameOf('Vulnerability Intelligence'), 'Vulnerability Intelligence');
    assert.strictEqual(nameOf('Tình báo'), 'Tình báo');
    assert.strictEqual(nameOf('Tình báo khác'), 'Tình báo khác');
    assert.strictEqual(nameOf('OSINT Twitter'), 'Twitter');
    assert.strictEqual(nameOf('Local RSS Mentions'), 'Local RSS');
    assert.strictEqual(nameOf('Đề cập RSS cục bộ'), 'Local RSS');
    // Nhãn hiển thị của các tab này.
    assert.strictEqual(format('RIPEstat'), 'RIPEstat');
    assert.strictEqual(format('Phishing Intelligence'), 'Tình báo Phishing');
    assert.strictEqual(format('Vulnerability Intelligence'), 'Tình báo lỗ hổng');
    assert.strictEqual(format('crt.sh'), 'crt.sh');
    assert.strictEqual(format('TweetFeed'), 'TweetFeed');
    assert.strictEqual(format('MISP Intelligence'), 'MISP Intelligence');
});

test('dữ liệu AI theo nguồn: thẻ Netlas, ZoomEye và ThreatActorUsernames gửi đúng khóa kết quả của mình cho các nút AI của thẻ', () => {
    // providerAiPayloadForCard tra PROVIDER_AI_SOURCE_KEYS[tab]: tab không có mục thì nút AI chỉ nhận chữ hiển thị chứ không có dữ liệu có cấu trúc.
    assert.deepStrictEqual(aiKeys.Netlas, ['netlas']);
    assert.deepStrictEqual(aiKeys.ZoomEye, ['zoomeye']);
    assert.deepStrictEqual(aiKeys.ThreatActorUsernames, ['threatactorusernames']);
    for (const id of ['netlas', 'zoomeye', 'threatactorusernames']) assert.ok(aiKeys[tabFor(id)].includes(id), id);
});

test('getResultSourceRank: tên tab của khối giữ chỗ được ưu tiên hơn chữ trên khối', () => {
    const order = RESULT_SOURCE_ORDER;
    // Chữ trên khối giữ chỗ không khớp luật nào: không có tabName thì rơi xuống cuối, có tabName thì đúng thứ hạng của tab.
    assert.strictEqual(rank('Đang tải tip...'), order.length);
    assert.strictEqual(rank('Đang tải tip...', 'Kaspersky TIP'), order.indexOf('Kaspersky TIP'));
    assert.ok(order.indexOf('Kaspersky TIP') >= 0 && order.indexOf('Kaspersky TIP') < order.length);
    // Thẻ thật vẫn xếp theo tiêu đề; tabName rỗng hoặc thiếu không đổi hành vi.
    assert.strictEqual(rank('VirusTotal Information'), order.indexOf('VirusTotal'));
    assert.strictEqual(rank('VirusTotal Information', ''), order.indexOf('VirusTotal'));
    assert.strictEqual(rank('VirusTotal Information', undefined), order.indexOf('VirusTotal'));
    // Tab mới đổi tên nay có thứ hạng trong RESULT_SOURCE_ORDER.
    assert.strictEqual(rank('Tình báo mạng'), order.indexOf('RIPEstat'));
    assert.ok(order.indexOf('RIPEstat') >= 0);
    assert.strictEqual(rank('Tình báo Phishing'), order.indexOf('Phishing Intelligence'));
    // Tab không có trong RESULT_SOURCE_ORDER xếp cuối, dù tab đến từ tiêu đề hay từ tabName.
    assert.strictEqual(rank('crt.sh Certificates'), order.length);
    assert.strictEqual(rank('x', 'crt.sh'), order.length);
});

test('performSearch và các hàm sắp xếp dùng tab của khối giữ chỗ, không còn id thô trong tiêu đề', () => {
    // Khối giữ chỗ mang sẵn tab và hiện nhãn tab.
    assert.match(APP, /ph\.dataset\.tabName = resultTabForSource\(source\);/);
    assert.match(APP, /Đang tải \$\{esc\(formatResultSourceLabel\(ph\.dataset\.tabName\)\)\}\.\.\./);
    assert.match(APP, /const sourceTitle = esc\(formatResultSourceLabel\(sourcePlaceholders\[source\]\.dataset\.tabName\)\);/);
    // Ba trạng thái dùng sourceTitle (đã thoát), không còn dựng tiêu đề từ id thô.
    const start = APP.indexOf('const sourcePlaceholders = {};');
    const end = APP.indexOf('await Promise.allSettled(fetchPromises);', start);
    assert.ok(start > 0 && end > start, 'không thấy khối giữ chỗ của performSearch');
    const body = APP.slice(start, end).split('\n').filter((l) => !l.trim().startsWith('//')).join('\n');
    assert.ok(!/\$\{source\} - /.test(body), 'tiêu đề khối giữ chỗ còn dùng id thô: ${source} - ...');
    assert.ok(!/Đang tải \$\{source\}/.test(body), 'tiêu đề đang tải còn dùng id thô');
    assert.strictEqual((body.match(/\$\{sourceTitle\} - Lỗi/g) || []).length, 2, 'hai chỗ báo lỗi (HTTP lỗi và ngoại lệ) phải dùng sourceTitle');
    assert.strictEqual((body.match(/\$\{sourceTitle\} - Không có dữ liệu/g) || []).length, 1);
    // Tab của thẻ được chọn từ dataset.tabName trước, rồi mới từ tiêu đề; thứ hạng và việc sắp xếp cũng vậy.
    assert.match(APP, /const sourceName = card\.dataset\.tabName \|\| getResultSourceName\(titleText\);/);
    assert.match(APP, /sourceRank: getResultSourceRank\(titleText, card\.dataset\.tabName\),/);
    assert.match(APP, /getResultSourceRank\(titleA, a\.dataset\.tabName\) - getResultSourceRank\(titleB, b\.dataset\.tabName\)/);
});
