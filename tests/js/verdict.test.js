'use strict';
// verdict.js tóm tắt đánh giá một IOC từ các nguồn đã trả lời. Dự án vốn không kết luận ngầm "độc hại/lành tính",
// nên các test ở đây khóa chặt: mỗi tín hiệu đọc đúng trường thật của backend, nguồn im lặng không kéo điểm xuống,
// "chưa thấy dấu hiệu" không bao giờ thành "lành tính", và mọi dữ liệu lạ đều không làm hỏng trang kết quả.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.join(__dirname, '..', '..');
const read = (...parts) => fs.readFileSync(path.join(ROOT, ...parts), 'utf8');
const VERDICT_JS = read('frontend', 'verdict.js');

// ── DOM giả đủ dùng cho phần banner ───────────────────────────────────────────
class FakeNode {
    constructor(tag) {
        this.tagName = String(tag).toUpperCase();
        this.children = [];
        this.parentNode = null;
        this.className = '';
        this.dataset = {};
        this.attrs = {};
        this.id = '';
        this.open = false;
        this._text = '';
    }
    get textContent() { return this._text + this.children.map((c) => c.textContent).join(''); }
    set textContent(v) { this._text = String(v); this.children = []; }
    get nextSibling() {
        if (!this.parentNode) return null;
        const siblings = this.parentNode.children;
        return siblings[siblings.indexOf(this) + 1] || null;
    }
    _take(node) { node.remove(); node.parentNode = this; }
    append(...nodes) { for (const n of nodes) { this._take(n); this.children.push(n); } }
    prepend(node) { this._take(node); this.children.unshift(node); }
    insertBefore(node, ref) {
        this._take(node);
        const at = ref ? this.children.indexOf(ref) : -1;
        if (at < 0) this.children.push(node); else this.children.splice(at, 0, node);
    }
    replaceChildren(...nodes) {
        this.children.forEach((c) => { c.parentNode = null; });
        this.children = [];
        this._text = '';
        this.append(...nodes);
    }
    remove() {
        if (!this.parentNode) return;
        const siblings = this.parentNode.children;
        siblings.splice(siblings.indexOf(this), 1);
        this.parentNode = null;
    }
    setAttribute(name, value) { this.attrs[name] = String(value); }
    querySelector(selector) {
        const m = selector.match(/^\[data-action="([^"]+)"\]$/);
        const wanted = m && m[1];
        const walk = (node) => {
            for (const child of node.children) {
                if (wanted && child.attrs['data-action'] === wanted) return child;
                const found = walk(child);
                if (found) return found;
            }
            return null;
        };
        return walk(this);
    }
}

function load() {
    const document = { createElement: (tag) => new FakeNode(tag) };
    const win = {};
    const sandbox = { window: win, document, Object, Array, Number, String, JSON, Math, WeakMap, Promise };
    vm.createContext(sandbox);
    vm.runInContext(VERDICT_JS, sandbox);
    return { V: win.MetisVerdict, document };
}

const { V } = load();
const near = (actual, expected, msg) => assert.ok(Math.abs(actual - expected) < 1e-9, `${msg || ''} ${actual} != ${expected}`);
const signalOf = (verdict, id) => verdict.signals.find((s) => s.id === id);
// verdict.js chạy trong một realm vm riêng nên mảng nó trả về có prototype khác; Array.from tạo mảng ở realm của test.
const ids = (verdict) => Array.from(verdict.signals, (s) => s.id);

// ── Mẫu dữ liệu đúng hình dạng backend trả về ─────────────────────────────────
const vt = (m, s = 0, h = 60, u = 10) => ({ data: { attributes: { last_analysis_stats: { malicious: m, suspicious: s, harmless: h, undetected: u, timeout: 0 } } } });
const feodo = { source: 'Feodo Tracker', ip: '203.0.113.9', found: true, malware: 'Emotet', status: 'online', port: 8080, as_name: 'EXAMPLE' };
const feodoMiss = { source: 'Feodo Tracker', ip: '203.0.113.9', found: false, message: 'IP not found in Feodo Tracker C2 blocklist.' };
const tf = (confidence, extra = {}) => ({ query_status: 'ok', data: [Object.assign({ ioc: '203.0.113.9:443', malware_printable: 'Cobalt Strike', threat_type: 'botnet_cc', confidence_level: confidence }, extra)] });
const tfNone = { query_status: 'no_result', data: 'Your search did not yield any results' };
const abuse = (score, reports = 10, whitelist = false) => ({ data: {}, normalized: { source: 'AbuseIPDB', score, total_reports: reports, whitelist } });
const gn = (over = {}) => Object.assign({ source: 'GreyNoise', ip: '203.0.113.9', noise: false, riot: false, classification: 'unknown', name: '' }, over);
const cip = (level) => ({ source: 'Criminal IP', ip: '203.0.113.9', risk_level: level });
const ip = (extra) => Object.assign({ indicator: '203.0.113.9', type: 'ip' }, extra);

// ── Phạm vi áp dụng ───────────────────────────────────────────────────────────

test('chỉ IP, domain, URL và hash có verdict; chưa có nguồn nào thì không có banner', () => {
    assert.strictEqual(V.compute(ip({}), {}), null);
    assert.strictEqual(V.compute({ type: 'ip' }), null);
    for (const type of ['keyword', 'infra', 'ransomware', '', 'IP6']) {
        assert.strictEqual(V.compute({ type, virustotal: vt(9) }), null, `type ${type}`);
    }
    assert.strictEqual(V.compute(null), null);
    assert.strictEqual(V.compute('ip'), null);
    assert.ok(V.compute({ type: 'ip', virustotal: vt(9) }));
    assert.ok(V.compute({ virustotal: vt(9) }, { type: 'hash' }), 'type lấy từ options khi kết quả không có');
    // Ngữ cảnh lành tính không bị lọc theo nhà cung cấp, nên chính cổng loại IOC phải chặn: infra/keyword không bao giờ có verdict.
    const context = [{ id: 'warninglist:x', label: 'Danh sách X', text: 'khớp' }];
    for (const type of ['infra', 'keyword', 'ransomware']) assert.strictEqual(V.compute({ type }, { benignContext: context }), null, type);
    assert.ok(V.compute({ type: 'domain' }, { benignContext: context }), 'domain có ngữ cảnh thì có verdict');
});

test('mỗi nhà cung cấp chỉ được đọc với loại IOC mà nó hỗ trợ', () => {
    const domain = V.compute({ type: 'domain', feodotracker: feodo, abuseipdb: abuse(100), greynoise: gn({ classification: 'malicious' }), virustotal: vt(0) });
    assert.deepStrictEqual(ids(domain), ['virustotal'], 'Feodo, AbuseIPDB, GreyNoise chỉ dành cho IP');
    const hash = V.compute({ type: 'hash', malwarebazaar: { query_status: 'ok', data: [{ signature: 'Emotet' }] }, urlhaus: { status: 'online', threat: 'malware_download' }, criminalip: cip('Critical') });
    assert.deepStrictEqual(ids(hash), ['malwarebazaar'], 'URLhaus chỉ cho URL, Criminal IP chỉ cho IP/domain');
    const url = V.compute({ type: 'url', urlhaus: { status: 'online', threat: 'malware_download' }, malwarebazaar: { query_status: 'ok', data: [{}] } });
    assert.deepStrictEqual(ids(url), ['urlhaus']);
});

// ── Từng nhà cung cấp ─────────────────────────────────────────────────────────

test('VirusTotal: tỉ lệ engine báo độc hại → mức p, và ít engine thì không kết luận', () => {
    const read = (r) => signalOf(V.compute(ip({ virustotal: r })), 'virustotal');
    assert.strictEqual(read(vt(0)).state, 'clean');
    assert.strictEqual(read(vt(0)).text, '0/70 engine báo độc hại');
    near(read(vt(1)).p, 0.95 / 6);
    near(read(vt(3)).p, 0.475);
    near(read(vt(5)).p, 0.95 * 5 / 6);
    near(read(vt(2, 2)).p, 0.475, 'đáng ngờ tính nửa điểm');
    near(read(vt(12, 3)).p, 0.95, 'đạt trần 0,95');
    assert.strictEqual(read(vt(5)).text, '5/75 engine báo độc hại');
    assert.strictEqual(read(vt(2, 1)).text, '2/73 engine báo độc hại, 1 đáng ngờ');
    assert.strictEqual(read(vt(1, 0, 2, 1)).state, 'unknown', 'chỉ 4 engine phản hồi');
    assert.strictEqual(read({ data: { attributes: {} } }).state, 'unknown');
    assert.strictEqual(read({ data: {} }).state, 'unknown');
    assert.strictEqual(read({ error: 'Not Found' }).state, 'unknown', 'chưa từng thấy IOC không phải lỗi');
    assert.strictEqual(read({ error: 'No API Key provided' }).state, 'error');
    assert.strictEqual(read({ error: 'Status 429' }).text, 'Status 429');
});

test('Feodo Tracker: có trong blocklist C2 là tín hiệu cứng, vắng mặt thì không nói lên điều gì', () => {
    const hit = V.compute(ip({ feodotracker: feodo }));
    assert.strictEqual(hit.level, 'malicious', 'một mình Feodo đã đủ');
    assert.strictEqual(hit.hard, true);
    assert.strictEqual(signalOf(hit, 'feodotracker').text, 'Có trong blocklist C2 Feodo: Emotet, online, cổng 8080');
    const miss = V.compute(ip({ feodotracker: feodoMiss }));
    assert.strictEqual(signalOf(miss, 'feodotracker').state, 'nohit');
    assert.strictEqual(miss.level, 'insufficient');
    assert.strictEqual(V.compute(ip({ feodotracker: { error: 'Feodo Tracker: blocklist feed unavailable, try again later.' } })).signals[0].state, 'error');
    assert.strictEqual(signalOf(V.compute(ip({ feodotracker: { found: 'yes' } })), 'feodotracker').state, 'unknown');
});

test('ThreatFox: độ tin cậy quyết định p; từ 75 trở lên là tín hiệu cứng; không có IOC khớp thì vắng mặt', () => {
    const read = (r) => V.compute(ip({ threatfox: r }));
    const high = read(tf(100));
    near(signalOf(high, 'threatfox').p, 0.9);
    assert.strictEqual(high.hard, true);
    assert.strictEqual(high.level, 'malicious');
    assert.strictEqual(signalOf(high, 'threatfox').text, '1 IOC khớp: Cobalt Strike, tin cậy 100%');
    const mid = read(tf(50));
    near(signalOf(mid, 'threatfox').p, 0.45);
    assert.strictEqual(mid.hard, false);
    assert.strictEqual(mid.level, 'suspicious');
    assert.strictEqual(read(tf('75')).hard, true, 'confidence_level dạng chuỗi vẫn đọc được');
    const unknownConfidence = read({ query_status: 'ok', data: [{ ioc: 'x', malware: 'Foo' }] });
    near(signalOf(unknownConfidence, 'threatfox').p, 0.675, 'thiếu độ tin cậy: giả định 75% nhưng không cứng');
    assert.strictEqual(unknownConfidence.hard, false);
    const best = read({ query_status: 'ok', data: [{ confidence_level: 30, malware_printable: 'Low' }, { confidence_level: 90, malware_printable: 'High' }, { malware_printable: 'None' }] });
    assert.match(signalOf(best, 'threatfox').text, /^3 IOC khớp: High, tin cậy 90%$/);
    assert.strictEqual(signalOf(read(tfNone), 'threatfox').state, 'nohit', 'data là chuỗi thông báo, không phải danh sách');
    assert.strictEqual(signalOf(read({ query_status: 'illegal_search_term', data: 'bad' }), 'threatfox').state, 'unknown');
    assert.strictEqual(signalOf(read({ error: 'ThreatFox: Auth-Key required in Settings' }), 'threatfox').state, 'error');
});

test('AbuseIPDB: điểm abuse confidence của riêng nó, whitelist là ngữ cảnh lành tính', () => {
    const read = (r) => V.compute(ip({ abuseipdb: r }));
    near(signalOf(read(abuse(100)), 'abuseipdb').p, 0.8);
    assert.strictEqual(read(abuse(100)).level, 'malicious');
    near(signalOf(read(abuse(50)), 'abuseipdb').p, 0.4);
    assert.strictEqual(read(abuse(50)).level, 'suspicious');
    assert.strictEqual(signalOf(read(abuse(0, 0)), 'abuseipdb').text, 'Chưa có báo cáo lạm dụng');
    assert.strictEqual(signalOf(read(abuse(0, 4)), 'abuseipdb').state, 'clean');
    assert.strictEqual(signalOf(read(abuse(87, 120)), 'abuseipdb').text, 'Điểm lạm dụng 87%, 120 báo cáo');
    const white = read(abuse(0, 0, true));
    assert.strictEqual(signalOf(white, 'abuseipdb').state, 'benign');
    assert.strictEqual(white.level, 'benign_likely');
    assert.strictEqual(signalOf(read({ data: {} }), 'abuseipdb').state, 'unknown');
    assert.strictEqual(signalOf(read({ normalized: 5 }), 'abuseipdb').state, 'unknown');
    near(signalOf(read(abuse(900)), 'abuseipdb').p, 0.8, 'điểm ngoài khoảng được kẹp');
});

test('GreyNoise: classification malicious, benign/riot, noise và trường hợp không có bản ghi', () => {
    const read = (r) => V.compute(ip({ greynoise: r }));
    const bad = read(gn({ classification: 'malicious', name: 'Mirai' }));
    near(signalOf(bad, 'greynoise').p, 0.6);
    assert.strictEqual(bad.level, 'suspicious', 'một mình GreyNoise chưa đủ để kết luận độc hại');
    assert.strictEqual(signalOf(bad, 'greynoise').text, 'Phân loại "malicious" (Mirai)');
    assert.strictEqual(signalOf(read(gn({ classification: 'benign', name: 'Shodan' })), 'greynoise').state, 'benign');
    const riot = read(gn({ riot: true, name: 'Google Public DNS' }));
    assert.strictEqual(signalOf(riot, 'greynoise').state, 'benign');
    assert.strictEqual(riot.level, 'benign_likely');
    assert.strictEqual(signalOf(riot, 'greynoise').text, 'RIOT: dịch vụ đã biết (Google Public DNS)');
    const noise = read(gn({ noise: true }));
    near(signalOf(noise, 'greynoise').p, 0.15);
    assert.strictEqual(noise.level, 'weak');
    assert.strictEqual(signalOf(read(gn()), 'greynoise').state, 'nohit');
    assert.strictEqual(signalOf(read({ source: 'GreyNoise', ip: '203.0.113.9', data: [], note: 'IP not observed scanning the internet' }), 'greynoise').state, 'nohit');
    assert.match(signalOf(read(gn({ classification: 'malicious', riot: true })), 'greynoise').text, /nhưng nằm trong RIOT/);
});

test('Criminal IP: ánh xạ năm mức rủi ro, không phân biệt hoa thường và an toàn với tên thuộc tính của Object', () => {
    const read = (level) => signalOf(V.compute(ip({ criminalip: cip(level) })), 'criminalip');
    assert.strictEqual(read('Safe').state, 'clean');
    assert.strictEqual(read('Low').state, 'clean');
    near(read('Moderate').p, 0.35);
    near(read('Dangerous').p, 0.595);
    near(read('critical').p, 0.7);
    assert.strictEqual(read('Moderate').text, 'Mức rủi ro Moderate');
    for (const level of ['', 'Unknown', 'constructor', 'toString', '__proto__', null, 7]) {
        assert.strictEqual(read(level).state, 'unknown', `risk_level ${String(level)}`);
    }
    assert.strictEqual(V.compute(ip({ criminalip: cip('Critical') })).level, 'malicious');
    assert.strictEqual(V.compute(ip({ criminalip: cip('Moderate') })).level, 'suspicious');
});

test('RansomLook.io (IP): đang là seeder chỉ là tín hiệu yếu và không bao giờ cứng; chưa thấy, chỉ tải xuống, bị bỏ qua hay lỗi đều không phải bằng chứng', () => {
    const rl = (extra = {}) => Object.assign({ source: 'RansomLook.io', ip: '203.0.113.9', found: true, seen_count: 40, seed_count: 6, torrent_total: 12, seeding_torrents: 3, group_total: 2,
        groups: [{ group: 'akira', torrents: 9, seeding: 3 }, { group: 'clop', torrents: 3, seeding: 0 }] }, extra);
    const read = (raw) => signalOf(V.compute(ip({ ransomlook: raw })), 'ransomlook');
    const seeding = V.compute(ip({ ransomlook: rl() }));
    assert.strictEqual(signalOf(seeding, 'ransomlook').state, 'hit');
    near(signalOf(seeding, 'ransomlook').p, 0.3);
    assert.strictEqual(signalOf(seeding, 'ransomlook').hard, false);
    assert.strictEqual(signalOf(seeding, 'ransomlook').text, 'Đang là seeder của 3 torrent rò rỉ (2 nhóm ransomware: akira)', 'chỉ nêu nhóm đang được seed');
    assert.strictEqual(seeding.level, 'weak', 'một mình RansomLook không bao giờ kết luận độc hại hay đáng ngờ');
    assert.strictEqual(seeding.hard, false);
    near(seeding.score, 0.3);
    const past = read(rl({ seeding_torrents: 0 }));
    assert.strictEqual(past.state, 'hit');
    near(past.p, 0.15);
    assert.strictEqual(past.text, 'Từng là seeder 6 lần trong swarm torrent rò rỉ (2 nhóm ransomware)');
    const leecher = read(rl({ seeding_torrents: 0, seed_count: 0, groups: [{ group: 'akira', torrents: 9, seeding: 0 }] }));
    assert.strictEqual(leecher.state, 'unknown', 'chỉ tải xuống có thể là nhà nghiên cứu hay nhà báo');
    assert.strictEqual(leecher.text, 'Thấy trong swarm của 12 torrent rò rỉ (2 nhóm ransomware), chỉ ở vai trò tải xuống');
    for (const raw of [{ source: 'RansomLook.io', ip: '8.8.8.8', found: false }, { found: false, skipped: true }, { found: 'true', seeding_torrents: 5 }, { found: 1, seeding_torrents: 5 }, {}, { seeding_torrents: 5 }]) {
        assert.strictEqual(read(raw).state, 'unknown', JSON.stringify(raw));
    }
    assert.strictEqual(read({ error: 'RansomLook.io: timed out' }).state, 'error');
    assert.strictEqual(read({ error: 'RansomLook.io: rate limited (429)', rate_limited: true }).state, 'error');
    // Số đếm âm hay không phải số về 0 nên không tạo tín hiệu; chuỗi số vẫn đọc được như ở các nguồn khác (ThreatFox).
    for (const bad of [-2, 'abc', '', null, NaN, Infinity, {}, [], true]) assert.strictEqual(read(rl({ seeding_torrents: bad, seed_count: bad })).state, 'unknown', String(bad));
    assert.strictEqual(read(rl({ seeding_torrents: '3' })).state, 'hit');
    assert.strictEqual(read(rl({ seeding_torrents: 2.6 })).text, 'Đang là seeder của 3 torrent rò rỉ (2 nhóm ransomware: akira)', 'số lẻ được làm tròn');
});

test('RansomLook.io (IP): kết hợp với tín hiệu khác, không làm loãng nguồn sạch và chỉ áp dụng cho IP', () => {
    const rl = { source: 'RansomLook.io', found: true, seed_count: 6, torrent_total: 12, seeding_torrents: 3, group_total: 2, groups: [{ group: 'akira', torrents: 9, seeding: 3 }] };
    assert.strictEqual(V.compute(ip({ threatfox: tf(30) })).level, 'weak');
    const both = V.compute(ip({ ransomlook: rl, threatfox: tf(30) }));
    assert.strictEqual(both.level, 'suspicious', 'hai tín hiệu yếu cộng lại thành đáng ngờ');
    near(both.score, 0.49);
    assert.strictEqual(both.hard, false);
    const strong = V.compute(ip({ ransomlook: rl, threatfox: tf(100) }));
    assert.strictEqual(strong.level, 'malicious');
    assert.strictEqual(strong.hard, true, 'tín hiệu cứng đến từ ThreatFox');
    assert.strictEqual(signalOf(strong, 'ransomlook').hard, false);
    // Không thấy IP không tính là nguồn đã quan sát, nên không đẩy kết quả sang "chưa thấy dấu hiệu" cũng không làm loãng.
    const base = V.compute(ip({ threatfox: tfNone, virustotal: vt(0) }));
    const withRl = V.compute(ip({ threatfox: tfNone, virustotal: vt(0), ransomlook: { source: 'RansomLook.io', found: false } }));
    assert.strictEqual(withRl.observed, base.observed);
    assert.strictEqual(withRl.level, base.level);
    assert.strictEqual(withRl.score, base.score);
    assert.strictEqual(V.compute(ip({ ransomlook: { found: false } })).level, 'insufficient');
    for (const type of ['domain', 'url', 'hash']) assert.deepStrictEqual(ids(V.compute({ type, virustotal: vt(0), ransomlook: rl })), ['virustotal'], `${type}: RansomLook chỉ cho IP`);
    // Tên nhóm là dữ liệu của bên thứ ba: tối đa 3 nhóm, mỗi tên cắt ngắn, cả câu không vượt giới hạn.
    const many = V.compute(ip({ ransomlook: { ...rl, group_total: 9, groups: ['a', 'b', 'c', 'd', 'e'].map((g) => ({ group: g.repeat(60), torrents: 1, seeding: 1 })) } }));
    const text = signalOf(many, 'ransomlook').text;
    assert.ok(text.length <= 140, text.length);
    assert.ok(!text.includes('d'.repeat(10)), 'chỉ lấy tối đa 3 nhóm');
    const named = V.compute(ip({ ransomlook: { ...rl, group_total: 5, groups: ['g1', 'g2', 'g3', 'g4', 'g5'].map((g) => ({ group: g, torrents: 1, seeding: 1 })) } }));
    assert.strictEqual(signalOf(named, 'ransomlook').text, 'Đang là seeder của 3 torrent rò rỉ (5 nhóm ransomware: g1, g2, g3)', 'ba nhóm đầu, tên không bị cắt');
    for (const raw of [{ found: true, groups: 'x', seeding_torrents: 2 }, { found: true, groups: [null, 5, 'x', { group: { a: 1 }, seeding: 2 }], seeding_torrents: 2 }, { found: true, seeding_torrents: 2, group_total: {} }]) {
        assert.doesNotThrow(() => V.compute(ip({ ransomlook: raw })), JSON.stringify(raw));
        assert.strictEqual(signalOf(V.compute(ip({ ransomlook: raw })), 'ransomlook').state, 'hit', JSON.stringify(raw));
    }
});

test('MalwareBazaar và URLhaus: có trong kho mã độc là tín hiệu cứng khi đang hoạt động', () => {
    const mb = (r) => signalOf(V.compute({ type: 'hash', malwarebazaar: r }), 'malwarebazaar');
    const found = V.compute({ type: 'hash', malwarebazaar: { query_status: 'ok', data: [{ signature: 'AgentTesla', sha256_hash: 'a' }] } });
    assert.strictEqual(found.level, 'malicious');
    assert.strictEqual(found.hard, true);
    assert.strictEqual(signalOf(found, 'malwarebazaar').text, 'Mẫu có trong MalwareBazaar: AgentTesla');
    assert.strictEqual(mb({ query_status: 'hash_not_found' }).state, 'nohit');
    assert.strictEqual(mb({ query_status: 'illegal_hash' }).state, 'unknown');
    const online = V.compute({ type: 'url', urlhaus: { source: 'URLhaus', url: 'http://x.test/a', status: 'online', threat: 'malware_download' } });
    assert.strictEqual(online.level, 'malicious');
    assert.strictEqual(online.hard, true);
    assert.strictEqual(signalOf(online, 'urlhaus').text, 'malware_download (online)');
    const offline = V.compute({ type: 'url', urlhaus: { status: 'offline', threat: 'malware_download' } });
    assert.strictEqual(offline.hard, false);
    near(signalOf(offline, 'urlhaus').p, 0.75);
    assert.strictEqual(offline.level, 'malicious', '0,75 ≥ ngưỡng độc hại');
    assert.strictEqual(signalOf(V.compute({ type: 'url', urlhaus: { source: 'URLhaus', url: 'x', data: [], note: 'No URLhaus record' } }), 'urlhaus').state, 'nohit');
});

test('CIRCL hashlookup: chỉ trust > 50 là tín hiệu lành tính; vắng mặt, trust 50 và lỗi không phải bằng chứng gì', () => {
    const known = (extra = {}) => Object.assign({ source: 'CIRCL hashlookup', hash: 'a'.repeat(64), hash_type: 'sha256', found: true, trust: 100,
        file_name: 'kernel32.dll', file_size: 1024, mime_type: 'application/x-dosexec', product: 'Windows 11', known_in: ['NSRL'], package_count: 12, known_malicious: '' }, extra);
    const circl = (raw, more = {}) => V.compute(Object.assign({ type: 'hash', circl_hashlookup: raw }, more));
    const read = (raw) => signalOf(circl(raw), 'circl_hashlookup');

    // nhiều nguồn tệp đã biết → lành tính; tóm tắt nêu độ tin cậy và số gói, KHÔNG nêu tên tệp hay sản phẩm (CIRCL chỉ trả một bản ghi ví dụ)
    const benign = read(known());
    assert.strictEqual(benign.state, 'benign');
    assert.strictEqual(benign.p, 0);
    assert.strictEqual(benign.text, 'Tệp đã biết, có ở nhiều nguồn, độ tin cậy 100/100, nằm trong 12 gói');
    for (const leaked of ['kernel32', 'Windows 11']) assert.ok(!benign.text.includes(leaked), `tên ví dụ không được vào tóm tắt: ${leaked}`);
    assert.strictEqual(circl(known()).level, 'benign_likely', 'một mình CIRCL trust 100 → "có thể lành tính", không phải "lành tính"');
    assert.strictEqual(read(known({ package_count: 1 })).text, 'Tệp đã biết, có ở nhiều nguồn, độ tin cậy 100/100', 'một gói thì không cần nêu');
    assert.strictEqual(read(known({ package_count: null })).text, 'Tệp đã biết, có ở nhiều nguồn, độ tin cậy 100/100');
    assert.strictEqual(read(known({ trust: 51 })).state, 'benign', 'ranh giới: 51 > 50');

    // trust 50 (NSRL chưa có ý kiến), thiếu trust, trust rác: không phải bằng chứng, không tính vào số nguồn đã quan sát
    for (const trust of [50, 0, 30, null, undefined, 'abc', {}, [], true]) {
        const verdict = circl(known({ trust }));
        assert.strictEqual(signalOf(verdict, 'circl_hashlookup').state, 'unknown', `trust ${JSON.stringify(trust)}`);
        assert.strictEqual(verdict.observed, 0, 'tệp đã biết nhưng chưa có ý kiến không phải một nguồn đã trả lời');
        assert.strictEqual(verdict.level, 'insufficient');
    }
    assert.match(read(known({ trust: 50 })).text, /chưa có ý kiến/);
    assert.strictEqual(read(known({ trust: '75' })).state, 'benign', 'backend có thể trả số dạng chuỗi');
    assert.match(read(known({ trust: 1e9 })).text, /100\/100/, 'kẹp trong 0-100');

    // không có bản ghi: im lặng, không phải "sạch" cũng không phải "độc hại"
    const miss = circl({ source: 'CIRCL hashlookup', hash: 'b'.repeat(32), hash_type: 'md5', found: false, message: 'Hash not found' });
    assert.strictEqual(signalOf(miss, 'circl_hashlookup').state, 'unknown');
    assert.strictEqual(miss.observed, 0);
    assert.strictEqual(miss.level, 'insufficient');
    assert.strictEqual(read({ source: 'CIRCL hashlookup' }).state, 'unknown', 'thiếu found');
    assert.strictEqual(read({ found: 'yes', trust: 100 }).state, 'unknown', 'found phải đúng là true');

    // KnownMalicious (ví dụ "malshare.com") chỉ cho biết hash cũng có trong nguồn đó và gắn cả vào tệp phổ biến lành tính:
    // tệp phổ biến (trust > 50) vẫn là "đã biết", cờ chỉ được nêu trong tóm tắt; tệp hiếm thì chỉ là tín hiệu yếu, không bao giờ "đáng ngờ" một mình.
    const popular = read(known({ known_malicious: 'malshare.com' }));
    assert.strictEqual(popular.state, 'benign', 'ảnh 1x1.gif: 265 gói, trust 100, vẫn mang cờ malshare.com');
    assert.match(popular.text, /CIRCL ghi KnownMalicious: malshare\.com \(chỉ là tham chiếu\)$/);
    assert.strictEqual(circl(known({ known_malicious: 'malshare.com' })).level, 'benign_likely');
    const rare = circl(known({ trust: 30, known_malicious: 'malshare.com', package_count: null }));
    assert.strictEqual(signalOf(rare, 'circl_hashlookup').state, 'hit');
    near(signalOf(rare, 'circl_hashlookup').p, 0.1);
    assert.strictEqual(signalOf(rare, 'circl_hashlookup').hard, false);
    assert.match(signalOf(rare, 'circl_hashlookup').text, /KnownMalicious: malshare\.com \(chỉ là tham chiếu tới nguồn đó\)/);
    assert.strictEqual(rare.level, 'weak', '0,10: tín hiệu yếu, không phải đáng ngờ');
    assert.strictEqual(rare.score, 0.1);
    assert.strictEqual(V.compute({ type: 'hash', circl_hashlookup: known({ trust: 30, known_malicious: 'x' }), virustotal: vt(12) }).level, 'malicious', 'VirusTotal quyết định, CIRCL không làm loãng');
    for (const flag of ['', '   ', null, undefined, {}, [], 7, true]) {
        assert.strictEqual(read(known({ trust: 30, known_malicious: flag })).state, 'unknown', `cờ ${JSON.stringify(flag)} không phải KnownMalicious`);
    }

    // kết hợp với các nguồn khác
    const withClean = V.compute({ type: 'hash', virustotal: vt(0), circl_hashlookup: known() });
    assert.strictEqual(withClean.level, 'benign_likely');
    assert.strictEqual(withClean.observed, 2);
    const conflicted = V.compute({ type: 'hash', virustotal: vt(12), circl_hashlookup: known() });
    assert.strictEqual(conflicted.level, 'suspicious', 'nhiều engine báo độc hại: ngữ cảnh lành tính không che được');
    assert.strictEqual(conflicted.conflict, true);
    assert.match(conflicted.summary, /Trái chiều: CIRCL hashlookup: Tệp đã biết/);
    const hard = V.compute({ type: 'hash', malwarebazaar: { query_status: 'ok', data: [{ signature: 'AgentTesla' }] }, circl_hashlookup: known() });
    assert.strictEqual(hard.level, 'malicious', 'tín hiệu cứng của MalwareBazaar thắng');
    assert.strictEqual(hard.conflict, true);

    // lỗi hạ tầng của nguồn không phải tín hiệu; chỉ dành cho hash
    assert.strictEqual(read({ error: 'CIRCL hashlookup: timed out' }).state, 'error');
    assert.strictEqual(circl({ error: 'CIRCL hashlookup: timed out' }).observed, 0);
    assert.strictEqual(read({ error: 'CIRCL hashlookup: only MD5, SHA-1 and SHA-256 hashes are supported.' }).state, 'error');
    for (const type of ['ip', 'domain', 'url']) {
        assert.deepStrictEqual(ids(V.compute({ type, virustotal: vt(0), circl_hashlookup: known() })), ['virustotal'], `${type}: CIRCL chỉ cho hash`);
    }
});

test('CIRCL hashlookup: văn bản từ nguồn bị cắt ngắn và dữ liệu sai hình dạng không làm compute ném lỗi', () => {
    const long = 'x'.repeat(5000);
    const flagged = V.compute({ type: 'hash', circl_hashlookup: { found: true, trust: 30, known_malicious: long } });
    assert.ok(signalOf(flagged, 'circl_hashlookup').text.length <= 140);
    assert.ok(!signalOf(flagged, 'circl_hashlookup').text.includes('x'.repeat(60)), 'cờ bị cắt ở 40 ký tự');
    const popular = V.compute({ type: 'hash', circl_hashlookup: { found: true, trust: 100, package_count: 7, known_malicious: long } });
    assert.ok(signalOf(popular, 'circl_hashlookup').text.length <= 140);
    for (const raw of [[], 'x', 7, true, { found: true, known_malicious: { a: 1 } }, { found: true, product: { a: 1 }, trust: 90 },
        { found: true, trust: Infinity }, { found: true, trust: 90, package_count: {} }, { found: true, trust: 90, package_count: 'x' }]) {
        assert.doesNotThrow(() => V.compute({ type: 'hash', circl_hashlookup: raw }), JSON.stringify(raw));
    }
});

test('Team Cymru MHR: mức p tăng theo % CSDL chống virus báo, không bao giờ là tín hiệu cứng; chưa có bản ghi chỉ là "chưa thấy"', () => {
    const mhr = (pct, extra = {}) => Object.assign({ source: 'Team Cymru MHR', hash: 'a'.repeat(32), hash_type: 'md5', found: true, detection_percent: pct,
        last_seen: '2026-12-08T19:44:25Z', resolver: 'Cloudflare' }, extra);
    const verdictOf = (raw, more = {}) => V.compute(Object.assign({ type: 'hash', cymru_mhr: raw }, more));
    const read = (raw) => signalOf(verdictOf(raw), 'cymru_mhr');

    // 97% (WannaCry trên dữ liệu thật): tín hiệu mạnh nhưng không "hard"
    const strong = verdictOf(mhr(97));
    assert.strictEqual(signalOf(strong, 'cymru_mhr').state, 'hit');
    near(signalOf(strong, 'cymru_mhr').p, 0.9);
    assert.strictEqual(signalOf(strong, 'cymru_mhr').hard, false);
    assert.strictEqual(signalOf(strong, 'cymru_mhr').text, '97% CSDL chống virus báo, thấy lần cuối 2026-12-08');
    assert.strictEqual(strong.level, 'malicious');
    assert.strictEqual(strong.hard, false);

    // thang điểm: 20% (khoảng 6 engine) là đầy đủ; dưới đó tăng tuyến tính; ranh giới "đáng ngờ" nằm giữa 7% và 8%
    near(read(mhr(20)).p, 0.9);
    near(read(mhr(100)).p, 0.9, 'kẹp ở 0,9');
    near(read(mhr(10)).p, 0.45);
    near(read(mhr(5)).p, 0.225);
    assert.strictEqual(verdictOf(mhr(10)).level, 'suspicious');
    assert.strictEqual(verdictOf(mhr(8)).level, 'suspicious', '8% × 0,9 / 20 = 0,36 ≥ 0,35');
    assert.strictEqual(verdictOf(mhr(7)).level, 'weak', '7% → 0,315 < 0,35: chỉ là tín hiệu yếu');
    assert.strictEqual(verdictOf(mhr(3)).level, 'weak', '1 engine trong 30 thường là cảnh báo sai');
    assert.strictEqual(verdictOf(mhr(19)).level, 'malicious');
    assert.strictEqual(read(mhr(1e9)).text.startsWith('100% '), true, 'kẹp trong 0-100');
    assert.strictEqual(read(mhr('55')).state, 'hit', 'backend có thể trả số dạng chuỗi');

    // 0%: có bản ghi nhưng chưa ai báo → "sạch" và tính vào số nguồn đã quan sát
    const zero = verdictOf(mhr(0));
    assert.strictEqual(signalOf(zero, 'cymru_mhr').state, 'clean');
    assert.strictEqual(zero.observed, 1);
    assert.match(signalOf(zero, 'cymru_mhr').text, /^Có bản ghi nhưng 0% CSDL chống virus báo/);

    // chưa có bản ghi: kết quả hẹp, không phải "sạch" và không phải "độc hại"; hai nguồn im lặng mới đủ "chưa thấy dấu hiệu"
    const miss = verdictOf({ source: 'Team Cymru MHR', hash: 'b'.repeat(40), hash_type: 'sha1', found: false, resolver: 'Google', message: 'x' });
    assert.strictEqual(signalOf(miss, 'cymru_mhr').state, 'nohit');
    assert.strictEqual(miss.observed, 1);
    assert.strictEqual(miss.level, 'insufficient');
    assert.strictEqual(verdictOf({ found: false }, { virustotal: vt(0) }).level, 'clear');

    // hash tệp rỗng trên dữ liệu thật: MD5 có bản ghi 91% (từ 2015) nhưng SHA-1 thì không → tỷ lệ cao có thể là cảnh báo sai, nên ngữ cảnh lành tính
    // (CIRCL: tệp đã biết, trust 100) phải hạ nhãn xuống "đáng ngờ, trái chiều" thay vì để MHR khẳng định "độc hại".
    const knownFile = { source: 'CIRCL hashlookup', hash: 'd41d8cd98f00b204e9800998ecf8427e', hash_type: 'md5', found: true, trust: 100, package_count: 600000, known_malicious: '' };
    const emptyFile = verdictOf(mhr(91, { last_seen: '2015-10-16T18:06:29Z' }), { circl_hashlookup: knownFile });
    assert.strictEqual(emptyFile.level, 'suspicious');
    assert.strictEqual(emptyFile.conflict, true);
    assert.match(emptyFile.summary, /Trái chiều: CIRCL hashlookup: Tệp đã biết/);
    assert.match(signalOf(emptyFile, 'cymru_mhr').text, /thấy lần cuối 2015-10-16$/);
    // …nhưng tín hiệu cứng của nguồn khác vẫn thắng
    assert.strictEqual(V.compute({ type: 'hash', cymru_mhr: mhr(91), circl_hashlookup: knownFile,
        malwarebazaar: { query_status: 'ok', data: [{ signature: 'AgentTesla' }] } }).level, 'malicious');
    // độc lập với VirusTotal: hai nguồn cùng báo thì điểm tăng dần
    const both = V.compute({ type: 'hash', cymru_mhr: mhr(10), virustotal: vt(3) });
    assert.ok(both.score > signalOf(both, 'cymru_mhr').p && both.score > signalOf(both, 'virustotal').p, 'noisy-OR');

    // thời điểm thấy gần nhất chỉ hiện khi đúng dạng ngày; lỗi hạ tầng không phải tín hiệu
    for (const seen of ['', null, undefined, 'abc', 20261208, {}, '12/08/2026', ['2026-12-08T19:44:25Z'], { toString: () => '2026-12-08T19:44:25Z' }]) {
        assert.strictEqual(read(mhr(50, { last_seen: seen })).text, '50% CSDL chống virus báo', `last_seen ${JSON.stringify(seen)}`);
    }
    assert.strictEqual(read({ error: 'Team Cymru MHR: DNS lookup failed (Cloudflare timed out; Google HTTP 500)' }).state, 'error');
    assert.strictEqual(verdictOf({ error: 'Team Cymru MHR: DNS lookup failed (x)' }).observed, 0);
    assert.strictEqual(read({ error: 'Team Cymru MHR: only MD5 and SHA-1 hashes are supported (a SHA-256 hash does not fit in a DNS label).' }).state, 'error');

    // thiếu hay sai dữ liệu: không ném lỗi, không bịa tín hiệu
    for (const raw of [{ found: true }, { found: true, detection_percent: null }, { found: true, detection_percent: '' }, { found: true, detection_percent: 'abc' },
        { found: true, detection_percent: {} }, { found: true, detection_percent: [] }, { found: true, detection_percent: Infinity }, { found: 'yes', detection_percent: 90 }, { source: 'x' }]) {
        assert.strictEqual(read(raw).state, 'unknown', JSON.stringify(raw));
    }
    for (const raw of [[], 'x', 7, true, { found: true, detection_percent: 50, last_seen: { a: 1 } }]) {
        assert.doesNotThrow(() => V.compute({ type: 'hash', cymru_mhr: raw }), JSON.stringify(raw));
    }
    // chỉ dành cho hash
    for (const type of ['ip', 'domain', 'url']) {
        assert.deepStrictEqual(ids(V.compute({ type, virustotal: vt(0), cymru_mhr: mhr(90) })), ['virustotal'], `${type}: MHR chỉ cho hash`);
    }
});

// verdict.js tính tuổi tên miền từ Date.now(): nạp bản riêng với đồng hồ cố định để bài không phụ thuộc ngày chạy.
function loadAt(nowIso) {
    const FixedDate = class extends Date { static now() { return Date.parse(nowIso); } };
    const sandbox = { window: {}, document: { createElement: (tag) => new FakeNode(tag) }, Object, Array, Number, String, JSON, Math, WeakMap, Promise, Date: FixedDate };
    vm.createContext(sandbox);
    vm.runInContext(VERDICT_JS, sandbox);
    return sandbox.window.MetisVerdict;
}

test('RDAP: tên miền mới đăng ký chỉ là tín hiệu yếu, không bao giờ cứng; tên miền cũ hay chưa có dữ liệu không là bằng chứng lành tính', () => {
    const NOW = '2026-12-12T18:00:00Z';
    const W = loadAt(NOW);
    const ago = (days, hours = 0) => new Date(Date.parse(NOW) - days * 86400000 - hours * 3600000).toISOString().replace(/\.\d{3}Z$/, 'Z');
    const rdap = (created, extra = {}) => Object.assign({ source: 'RDAP', domain: 'example.test', registered_domain: 'example.test', found: true, created, status: ['client transfer prohibited'] }, extra);
    const verdictOf = (raw, more = {}) => W.compute(Object.assign({ type: 'domain', indicator: 'example.test', rdap: raw }, more));
    const read = (raw) => signalOf(verdictOf(raw), 'rdap');

    // bậc theo tuổi: dưới 7 ngày 0,30; dưới 30 ngày 0,20; dưới 90 ngày 0,10; từ 90 ngày trở đi không còn là tín hiệu
    const tiers = [[0, 0.3], [1, 0.3], [3, 0.3], [6, 0.3], [7, 0.2], [20, 0.2], [29, 0.2], [30, 0.1], [60, 0.1], [89, 0.1]];
    for (const [days, p] of tiers) {
        const signal = read(rdap(ago(days, 1)));
        assert.strictEqual(signal.state, 'hit', `${days} ngày`);
        near(signal.p, p, `${days} ngày`);
        assert.strictEqual(signal.hard, false, `${days} ngày: không bao giờ là tín hiệu cứng`);
    }
    assert.strictEqual(read(rdap(ago(90, 1))).state, 'unknown');
    // ranh giới theo ngày tròn, không theo giờ: 6 ngày 23 giờ vẫn là 6 ngày
    assert.strictEqual(read(rdap(ago(6, 23))).p, 0.3);
    assert.strictEqual(read(rdap(ago(7, 0))).p, 0.2);
    assert.strictEqual(read(rdap(ago(89, 23))).p, 0.1);
    assert.strictEqual(read(rdap(ago(90, 0))).state, 'unknown');

    // câu chữ
    assert.strictEqual(read(rdap(ago(3))).text, 'Tên miền mới đăng ký 2026-12-09 (3 ngày trước)');
    assert.strictEqual(read(rdap('2026-12-12T17:00:00Z')).text, 'Tên miền mới đăng ký 2026-12-12 (hôm nay)');
    assert.strictEqual(read(rdap(ago(45))).text, 'Tên miền mới đăng ký 2026-10-28 (45 ngày trước)');
    assert.strictEqual(read(rdap(ago(1))).text, 'Tên miền mới đăng ký 2026-12-11 (1 ngày trước)');
    assert.strictEqual(read(rdap(ago(2))).text, 'Tên miền mới đăng ký 2026-12-10 (2 ngày trước)');
    assert.strictEqual(read(rdap(ago(0, 5))).text, 'Tên miền mới đăng ký 2026-12-12 (hôm nay)');
    // đến từng mili giây: đúng 7 ngày thì sang bậc 0,2; thiếu 1 mili giây vẫn là 6 ngày (bậc 0,3)
    const atEdge = (nowIso) => signalOf(loadAt(nowIso).compute({ type: 'domain', rdap: rdap('2026-12-05T18:00:00Z') }), 'rdap');
    assert.strictEqual(atEdge('2026-12-12T18:00:00.000Z').p, 0.2);
    assert.strictEqual(atEdge('2026-12-12T17:59:59.999Z').p, 0.3);

    // một mình thì chỉ là "tín hiệu yếu"; cần nguồn khác đồng tình mới thành "đáng ngờ"
    const alone = verdictOf(rdap(ago(2)));
    assert.strictEqual(alone.level, 'weak');
    assert.strictEqual(alone.hard, false);
    assert.strictEqual(alone.observed, 1);
    const both = verdictOf(rdap(ago(2)), { virustotal: vt(3) });
    assert.strictEqual(both.level, 'suspicious');
    assert.strictEqual(both.score, 0.63, 'điểm hiển thị làm tròn 2 chữ số: 1 - 0,7 × 0,525 = 0,6325');
    assert.strictEqual(verdictOf(rdap(ago(2)), { virustotal: vt(0) }).level, 'weak', 'VirusTotal im lặng không xóa tín hiệu tuổi');
    assert.strictEqual(verdictOf(rdap(ago(50))).level, 'weak', '0,10 < 0,35 nên vẫn chỉ là tín hiệu yếu');

    // tên miền cũ: hiện trong chi tiết nhưng không tính là nguồn đã quan sát, nên không bao giờ góp vào "Chưa thấy dấu hiệu"
    const old = verdictOf(rdap(ago(800)));
    assert.strictEqual(signalOf(old, 'rdap').state, 'unknown');
    assert.strictEqual(signalOf(old, 'rdap').text, 'Đăng ký 2024-10-03 (2 năm tuổi); tuổi tên miền không phải bằng chứng lành tính');
    assert.strictEqual(old.observed, 0);
    assert.strictEqual(old.level, 'insufficient');
    assert.strictEqual(read(rdap(ago(400))).text, 'Đăng ký 2025-11-07 (400 ngày tuổi); tuổi tên miền không phải bằng chứng lành tính');
    for (const [days, age] of [[729, '729 ngày tuổi'], [730, '2 năm tuổi'], [1094, '2 năm tuổi'], [1095, '3 năm tuổi']]) {
        assert.strictEqual(read(rdap(ago(days))).text, `Đăng ký ${ago(days).slice(0, 10)} (${age}); tuổi tên miền không phải bằng chứng lành tính`, `${days} ngày`);
    }
    assert.strictEqual(verdictOf(rdap(ago(4000)), { virustotal: vt(0) }).level, 'insufficient', 'một nguồn sạch + RDAP cũ vẫn chưa đủ hai nguồn đã quan sát');
    const twoClean = verdictOf(rdap(ago(4000)), { virustotal: vt(0), threatfox: tfNone });
    assert.strictEqual(twoClean.level, 'clear');
    assert.strictEqual(twoClean.observed, 2, 'RDAP không được đếm vào số nguồn đã quan sát');

    // bị tạm ngưng (hold) chỉ là ghi chú trong lời, không đổi điểm
    for (const hold of ['client hold', 'server hold']) {
        assert.strictEqual(read(rdap(ago(2), { status: ['ok', hold] })).text, 'Tên miền mới đăng ký 2026-12-10 (2 ngày trước); đang bị tạm ngưng (hold)');
        near(read(rdap(ago(2), { status: [hold] })).p, 0.3);
        assert.match(read(rdap(ago(900), { status: [hold] })).text, /; đang bị tạm ngưng \(hold\)$/);
    }
    for (const status of [['ok'], ['pending delete'], 'client hold', null, [5, {}], []]) assert.ok(!/tạm ngưng/.test(read(rdap(ago(2), { status })).text), JSON.stringify(status));

    // không có ngày đăng ký hợp lệ thì không có tuổi, kể cả khi có age_days
    for (const created of ['', null, undefined, 'abc', '2026-12-09', '2026-12-09T00:00:00', '2026-12-09T00:00:00+01:00', 20261209, {}, [], ['2026-12-09T00:00:00Z']]) {
        const signal = read(rdap(created, { age_days: 3 }));
        assert.strictEqual(signal.state, 'unknown', JSON.stringify(created));
        assert.strictEqual(signal.text, 'Registry không công bố ngày đăng ký', JSON.stringify(created));
    }
    assert.strictEqual(read({ source: 'RDAP', found: true }).state, 'unknown');

    // đồng hồ máy khách lệch (đang trước ngày đăng ký): tin age_days mà backend tính lúc trả lời
    const skewed = loadAt('2020-01-01T00:00:00Z');
    const skewRead = (raw) => signalOf(skewed.compute({ type: 'domain', rdap: raw }), 'rdap');
    assert.strictEqual(skewRead(rdap('2026-12-09T12:00:00Z', { age_days: 3 })).p, 0.3);
    assert.strictEqual(skewRead(rdap('2026-12-09T12:00:00Z', { age_days: 3 })).text, 'Tên miền mới đăng ký 2026-12-09 (3 ngày trước)');
    assert.strictEqual(skewRead(rdap('2026-12-09T12:00:00Z', { age_days: '45' })).p, 0.1, 'số dạng chuỗi vẫn đọc được');
    assert.strictEqual(skewRead(rdap('2026-12-09T12:00:00Z', { age_days: 0 })).p, 0.3, 'age_days 0 là hợp lệ');
    assert.strictEqual(skewRead(rdap('2026-12-09T12:00:00Z', { age_days: 0 })).text, 'Tên miền mới đăng ký 2026-12-09 (hôm nay)');
    for (const bad of [undefined, null, -1, 2.5, 'x', {}, [], NaN, Infinity]) {
        const signal = skewRead(rdap('2026-12-09T12:00:00Z', { age_days: bad }));
        assert.strictEqual(signal.state, 'unknown', `age_days ${String(bad)}`);
        assert.strictEqual(signal.text, 'Registry không công bố ngày đăng ký', `age_days ${String(bad)}`);
    }

    // không có dữ liệu: đều là 'unknown', không phải "sạch" và không phải lỗi
    const reasons = {
        not_registered: 'Registry không có bản ghi: tên chưa đăng ký hoặc đã bị xóa',
        no_rdap_service: 'Đuôi tên miền này chưa có dịch vụ RDAP công khai',
        not_a_domain: 'Giá trị này không phải tên miền',
    };
    for (const [reason, text] of Object.entries(reasons)) {
        const miss = verdictOf({ source: 'RDAP', found: false, reason, message: 'x' });
        assert.strictEqual(signalOf(miss, 'rdap').state, 'unknown', reason);
        assert.strictEqual(signalOf(miss, 'rdap').text, text, reason);
        assert.strictEqual(miss.observed, 0, reason);
    }
    for (const reason of [undefined, null, 'other', 5, 'constructor', '__proto__', 'toString', {}]) {
        assert.strictEqual(read({ found: false, reason }).text, 'Không có thông tin đăng ký', String(reason));
    }
    for (const found of [undefined, null, 'true', 1, 'yes', {}, []]) assert.strictEqual(read({ found, created: ago(2) }).text, 'Phản hồi không rõ', JSON.stringify(found));

    // lỗi hạ tầng không phải tín hiệu
    assert.strictEqual(read({ error: 'RDAP: provider error (500)' }).state, 'error');
    assert.strictEqual(read({ error: 'RDAP: rate limited (429)', rate_limited: true }).state, 'error');
    assert.strictEqual(verdictOf({ error: 'RDAP: the IANA RDAP list is unavailable (HTTP 503)' }).observed, 0);

    // dữ liệu sai hình dạng không làm compute ném lỗi
    for (const raw of [[], 'x', 7, true, null, { found: true, created: ago(2), status: 'client hold' }, { found: true, created: ago(2), status: { a: 1 } },
        { found: true, created: { a: 1 } }, { found: true, created: ago(2), age_days: {} }, { found: false, reason: { a: 1 } }]) {
        assert.doesNotThrow(() => verdictOf(raw), JSON.stringify(raw));
    }
    // văn bản bị cắt ngắn
    assert.ok(read(rdap(ago(2), { status: ['client hold'] })).text.length <= 140);

    // chỉ dành cho tên miền
    for (const type of ['ip', 'url', 'hash']) {
        assert.deepStrictEqual(ids(W.compute({ type, virustotal: vt(0), rdap: rdap(ago(1)) })), ['virustotal'], `${type}: RDAP chỉ cho tên miền`);
    }
    assert.deepStrictEqual(ids(W.compute({ type: 'domain', virustotal: vt(0), rdap: rdap(ago(1)) })).sort(), ['rdap', 'virustotal']);
});

// ── Kết hợp tín hiệu ──────────────────────────────────────────────────────────

test('noisy-OR: nhiều nguồn cùng báo thì tăng, nguồn im lặng hay bị lỗi không kéo điểm xuống', () => {
    const base = V.compute(ip({ virustotal: vt(3), abuseipdb: abuse(50) }));
    assert.strictEqual(base.score, 0.69, '1 - (1 - 0,475)(1 - 0,4) = 0,685');
    assert.strictEqual(base.level, 'suspicious');
    const withSilence = V.compute(ip({ virustotal: vt(3), abuseipdb: abuse(50), greynoise: gn(), feodotracker: feodoMiss, threatfox: tfNone, criminalip: cip('Safe') }));
    assert.strictEqual(withSilence.score, base.score, 'nguồn "không có gì" không làm loãng điểm');
    const withErrors = V.compute(ip({ virustotal: vt(3), abuseipdb: abuse(50), threatfox: { error: 'Status 500' } }));
    assert.strictEqual(withErrors.score, base.score);
    const reversed = V.compute(ip({ abuseipdb: abuse(50), virustotal: vt(3) }));
    assert.strictEqual(reversed.score, base.score, 'thứ tự khóa không ảnh hưởng');
    assert.strictEqual(V.compute(ip({ virustotal: vt(5), abuseipdb: abuse(50) })).level, 'malicious');
    const many = V.compute(ip({ virustotal: vt(40), feodotracker: feodo, threatfox: tf(100), abuseipdb: abuse(100), greynoise: gn({ classification: 'malicious' }), criminalip: cip('Critical') }));
    assert.strictEqual(many.score, 0.99, 'nhiều nguồn cùng báo thì điểm tiến sát nhưng không bao giờ hiện 1.00');
    assert.strictEqual(V.compute(ip({ feodotracker: feodo })).score, 0.95, 'giới hạn 0,99 không đụng tới điểm thấp hơn');
});

test('thang nhãn: tín hiệu yếu, đáng ngờ, độc hại và ranh giới 0,35 / 0,70', () => {
    assert.strictEqual(V.compute(ip({ virustotal: vt(1) })).level, 'weak');
    assert.strictEqual(V.compute(ip({ virustotal: vt(2) })).level, 'weak', '2 engine: 0,317 < 0,35');
    assert.strictEqual(V.compute(ip({ virustotal: vt(3) })).level, 'suspicious');
    assert.strictEqual(V.compute(ip({ virustotal: vt(4) })).level, 'suspicious');
    assert.strictEqual(V.compute(ip({ virustotal: vt(5) })).level, 'malicious');
    assert.strictEqual(V.compute(ip({ criminalip: cip('Moderate') })).score, 0.35);
    assert.strictEqual(V.compute(ip({ criminalip: cip('Moderate') })).level, 'suspicious', 'đúng 0,35 là đáng ngờ');
    assert.strictEqual(V.compute(ip({ criminalip: cip('Critical') })).score, 0.7);
    assert.strictEqual(V.compute(ip({ criminalip: cip('Critical') })).level, 'malicious', 'đúng 0,70 là độc hại');
    assert.deepStrictEqual(JSON.parse(JSON.stringify(V.thresholds)), { malicious: 0.7, suspicious: 0.35, minObservedForClear: 2 });
});

test('"chưa thấy dấu hiệu" cần ít nhất hai nguồn đã trả lời và không bao giờ thành "lành tính"', () => {
    const one = V.compute(ip({ virustotal: vt(0) }));
    assert.strictEqual(one.level, 'insufficient');
    assert.match(one.summary, /Mới có 1 nguồn trả lời/);
    const two = V.compute(ip({ virustotal: vt(0), abuseipdb: abuse(0, 0) }));
    assert.strictEqual(two.level, 'clear');
    assert.strictEqual(two.label, 'Chưa thấy dấu hiệu');
    assert.strictEqual(two.stixVerdict, 'unknown');
    assert.strictEqual(two.observed, 2);
    const narrow = V.compute(ip({ feodotracker: feodoMiss, threatfox: tfNone }));
    assert.strictEqual(narrow.level, 'clear', 'hai blocklist hẹp cùng không thấy gì vẫn chỉ là "chưa thấy dấu hiệu"');
    const failing = V.compute(ip({ virustotal: { error: 'Status 500' }, abuseipdb: { error: 'Status 500' } }));
    assert.strictEqual(failing.level, 'insufficient');
    assert.strictEqual(failing.observed, 0);
    assert.match(failing.summary, /Chưa nguồn nào trả về dữ liệu dùng được/);
    for (const level of Object.keys(V.LEVELS)) assert.notStrictEqual(V.LEVELS[level], 'Lành tính', 'không có nhãn "Lành tính" khẳng định');
    assert.strictEqual(V.LEVELS.benign_likely, 'Có thể lành tính');
});

test('ngữ cảnh lành tính chặn nhãn, chỉ tín hiệu cứng mới vượt qua, và mâu thuẫn được báo rõ', () => {
    const riot = gn({ riot: true, name: 'Cloudflare' });
    const quiet = V.compute(ip({ greynoise: riot, abuseipdb: abuse(20, 3) }));
    assert.strictEqual(quiet.level, 'benign_likely');
    assert.strictEqual(quiet.conflict, false, 'tín hiệu xấu quá yếu để gọi là trái chiều');
    const loud = V.compute(ip({ greynoise: riot, virustotal: vt(12) }));
    assert.strictEqual(loud.level, 'suspicious', 'bằng chứng xấu mạnh: không để ngữ cảnh lành tính che mất');
    assert.strictEqual(loud.conflict, true);
    assert.match(loud.summary, /Trái chiều: GreyNoise: RIOT/);
    const hard = V.compute(ip({ greynoise: riot, feodotracker: feodo }));
    assert.strictEqual(hard.level, 'malicious', 'tín hiệu cứng thắng ngữ cảnh lành tính');
    assert.strictEqual(hard.conflict, true);
    const warn = V.compute({ type: 'domain', virustotal: vt(0) }, { benignContext: [{ id: 'warninglist:tranco', label: 'Tranco top 10k', text: 'Có trong danh sách tên miền phổ biến' }] });
    assert.strictEqual(warn.level, 'benign_likely');
    assert.strictEqual(signalOf(warn, 'warninglist:tranco').state, 'benign');
    assert.match(warn.summary, /Tranco top 10k: Có trong danh sách tên miền phổ biến/);
    const ignored = V.compute({ type: 'domain', virustotal: vt(0) }, { benignContext: [null, 7, { id: 'x' }, { label: '' }] });
    assert.strictEqual(ignored.signals.length, 1, 'mục thiếu nhãn bị bỏ qua');
    const mixed = V.compute({ type: 'domain', virustotal: vt(12) }, { benignContext: [{ label: 'CDN' }] });
    assert.strictEqual(mixed.level, 'suspicious');
    assert.strictEqual(mixed.conflict, true);
});

test('stixVerdict chỉ khẳng định độc hại/đáng ngờ khi chính nhãn là vậy', () => {
    const level = (results, opts) => V.compute(results, opts);
    assert.strictEqual(level(ip({ feodotracker: feodo })).stixVerdict, 'malicious');
    assert.strictEqual(level(ip({ virustotal: vt(3) })).stixVerdict, 'suspicious');
    for (const results of [ip({ virustotal: vt(1) }), ip({ virustotal: vt(0), abuseipdb: abuse(0, 0) }), ip({ greynoise: gn({ riot: true }) }), ip({ feodotracker: feodoMiss })]) {
        assert.strictEqual(level(results).stixVerdict, 'unknown');
    }
});

test('sắp xếp tín hiệu: bằng chứng xấu mạnh nhất lên đầu, lỗi xuống cuối; tóm tắt nêu tối đa ba nguồn', () => {
    const v = V.compute(ip({
        virustotal: vt(3), feodotracker: feodo, abuseipdb: abuse(50), greynoise: gn(), threatfox: { error: 'Status 500' }, criminalip: cip('Moderate'),
    }));
    assert.deepStrictEqual(ids(v), ['feodotracker', 'virustotal', 'abuseipdb', 'criminalip', 'greynoise', 'threatfox']);
    assert.strictEqual(v.summary.split(' · ').length, 3, 'tóm tắt giữ ba nguồn mạnh nhất');
    assert.match(v.summary, /^Feodo Tracker: Có trong blocklist C2 Feodo: Emotet/);
    assert.strictEqual(v.observed, 5);
    assert.strictEqual(v.total, 6);
});

// ── Độ bền với dữ liệu lạ ─────────────────────────────────────────────────────

test('dữ liệu sai hình dạng không bao giờ làm compute ném lỗi', () => {
    const junk = [null, undefined, 0, 7, 'text', true, [], [1, 2], {}, { error: 5 }, { error: { nested: 1 } }, { data: 'x' }, { data: [null, 1, 'a'] },
        { normalized: null }, { found: {} }, { classification: [] }, { risk_level: {} }, { query_status: {} }, { data: { attributes: { last_analysis_stats: 'x' } } },
        { data: { attributes: { last_analysis_stats: { malicious: 'abc', harmless: -4, undetected: Infinity } } } }];
    for (const type of ['ip', 'domain', 'url', 'hash']) {
        for (const value of junk) {
            const results = { type };
            for (const id of ['virustotal', 'feodotracker', 'threatfox', 'abuseipdb', 'greynoise', 'criminalip', 'malwarebazaar', 'urlhaus']) results[id] = value;
            assert.doesNotThrow(() => V.compute(results), `${type} / ${JSON.stringify(value)}`);
        }
    }
    // Bộ đọc của một nguồn ném lỗi (getter ném, đối tượng không chuyển được sang chuỗi) chỉ làm nguồn đó thành "unknown".
    const boom = Object.defineProperty({}, 'found', { enumerable: true, get() { throw new Error('boom'); } });
    const noPrototype = Object.create(null);
    const hostile = V.compute(ip({ feodotracker: boom, threatfox: { data: [{ malware_printable: noPrototype, confidence_level: 90 }] }, virustotal: vt(0) }));
    assert.strictEqual(signalOf(hostile, 'feodotracker').state, 'unknown');
    assert.strictEqual(signalOf(hostile, 'feodotracker').text, 'Phản hồi không đọc được');
    assert.strictEqual(signalOf(hostile, 'threatfox').state, 'unknown');
    assert.strictEqual(signalOf(hostile, 'virustotal').state, 'clean', 'nguồn khác vẫn đọc bình thường');
    const nasty = V.compute({ type: 'ip', virustotal: { data: { attributes: { last_analysis_stats: { malicious: 'abc', suspicious: null, harmless: -4, undetected: Infinity } } } } });
    assert.strictEqual(nasty.signals[0].state, 'unknown');
    assert.ok(Number.isFinite(nasty.score));
});

test('văn bản từ nhà cung cấp được cắt ngắn và giữ nguyên là văn bản thường', () => {
    const long = 'x'.repeat(500);
    const v = V.compute(ip({ threatfox: tf(90, { malware_printable: `<img src=x onerror=alert(1)>${long}` }), abuseipdb: { error: long } }));
    for (const s of v.signals) assert.ok(s.text.length <= 140, `${s.id}: ${s.text.length}`);
    assert.ok(v.summary.length <= 320);
    assert.match(signalOf(v, 'threatfox').text, /<img src=x onerror=alert\(1\)>/, 'không bị diễn giải, chỉ là chuỗi');
    assert.strictEqual(signalOf(V.compute(ip({ greynoise: gn({ classification: 'malicious', name: 'a\n\n  b\tc' }) })), 'greynoise').text, 'Phân loại "malicious" (a b c)');
});

// ── Banner ────────────────────────────────────────────────────────────────────

function makeWrapper(document) {
    const wrapper = document.createElement('div');
    const header = document.createElement('div');
    header.className = 'result-entry-header';
    const stix = document.createElement('button');
    stix.attrs['data-action'] = 'export-stix';
    header.append(stix);
    const tabs = document.createElement('div');
    tabs.className = 'result-source-tabs dark-scroll';
    const card = document.createElement('div');
    card.className = 'intel-card';
    wrapper.append(header, tabs, card);
    return { wrapper, header, stix, tabs, card };
}

test('banner nằm giữa tiêu đề và thanh tab nguồn, dùng textContent và gắn đánh giá cho nút STIX', () => {
    const { V: v, document } = load();
    const { wrapper, header, stix, tabs } = makeWrapper(document);
    v.record(wrapper, ip({ feodotracker: feodo }));
    const verdict = v.update(wrapper, 0);
    assert.strictEqual(verdict.level, 'malicious');
    assert.deepStrictEqual(wrapper.children.map((c) => c.className.split(' ')[0]), ['result-entry-header', 'verdict-banner', 'result-source-tabs', 'intel-card']);
    const banner = wrapper.children[1];
    assert.strictEqual(banner.id, 'verdict-banner-0');
    assert.strictEqual(banner.dataset.level, 'malicious');
    assert.strictEqual(banner.attrs['aria-label'], 'Tóm tắt đánh giá IOC');
    assert.match(banner.textContent, /Độc hại/);
    assert.match(banner.textContent, /Tóm tắt heuristic · 1\/1 nguồn có dữ liệu/);
    assert.match(banner.textContent, /Feodo Tracker/);
    assert.match(banner.textContent, /không phải kết luận của nhà cung cấp/);
    assert.match(banner.textContent, /Chưa thấy dấu hiệu" không có nghĩa là lành tính/);
    assert.strictEqual(stix.dataset.verdict, 'malicious');
    assert.strictEqual(header.nextSibling, banner);
    assert.strictEqual(banner.nextSibling, tabs);
});

test('banner không dựng lại khi nội dung không đổi và giữ trạng thái mở của phần chi tiết', () => {
    const { V: v, document } = load();
    const { wrapper } = makeWrapper(document);
    v.record(wrapper, ip({ virustotal: vt(3) }));
    v.update(wrapper, 0);
    const banner = wrapper.children[1];
    const firstMain = banner.children[0];
    v.update(wrapper, 0);
    v.update(wrapper, 0);
    assert.strictEqual(banner.children[0], firstMain, 'cùng dữ liệu thì không thay phần tử (rebuildResultSubNav gọi rất thường)');
    assert.strictEqual(wrapper.children.filter((c) => c.className === 'verdict-banner').length, 1);
    banner.children[1].open = true; // người dùng mở "Chi tiết tín hiệu"
    v.record(wrapper, { abuseipdb: abuse(50) }); // một nguồn nữa về
    v.update(wrapper, 0);
    assert.notStrictEqual(banner.children[0], firstMain, 'có nguồn mới thì banner được cập nhật');
    assert.strictEqual(wrapper.children[1], banner, 'vẫn là cùng một banner');
    assert.strictEqual(banner.children[1].open, true, 'trạng thái mở được giữ');
    assert.match(banner.textContent, /Điểm kết hợp 0\.69/);
    assert.strictEqual(wrapper.children.filter((c) => c.className === 'verdict-banner').length, 1);
});

test('banner biến mất khi không còn verdict (loại IOC khác) và nút STIX quay về "unknown"', () => {
    const { V: v, document } = load();
    const { wrapper, stix } = makeWrapper(document);
    v.record(wrapper, ip({ virustotal: vt(9) }));
    v.update(wrapper, 0);
    assert.strictEqual(stix.dataset.verdict, 'malicious');
    v.record(wrapper, { type: 'keyword' });
    assert.strictEqual(v.update(wrapper, 0), null);
    assert.strictEqual(wrapper.children.some((c) => String(c.className).includes('verdict-banner')), false);
    assert.strictEqual(stix.dataset.verdict, 'unknown');
    const other = makeWrapper(document);
    assert.strictEqual(v.update(other.wrapper, 1), null, 'chưa ghi nhận dữ liệu nào');
    assert.strictEqual(v.update(null, 0), null);
});

test('nguồn lỗi hiện trong banner như tín hiệu lỗi nhưng không được tính là đã trả lời', () => {
    const { V: v, document } = load();
    const { wrapper, stix } = makeWrapper(document);
    // performSearch ghi nhận lỗi HTTP/mạng của từng nguồn bằng { type, [nguồn]: { error } } vì renderResults không được gọi cho nguồn đó.
    v.record(wrapper, { type: 'ip', indicator: '203.0.113.9', feodotracker: feodoMiss });
    v.record(wrapper, { type: 'ip', threatfox: { error: 'Status 401', error_source: 'threatfox' } });
    v.record(wrapper, { type: 'ip', virustotal: { error: 'Server returned 500', error_source: 'virustotal' } });
    const verdict = v.update(wrapper, 0);
    assert.strictEqual(verdict.level, 'insufficient', 'một nguồn trả lời + hai nguồn lỗi chưa đủ để nói "chưa thấy dấu hiệu"');
    assert.strictEqual(verdict.observed, 1);
    assert.strictEqual(verdict.total, 3);
    assert.strictEqual(stix.dataset.verdict, 'unknown');
    const banner = wrapper.children[1];
    assert.match(banner.textContent, /1\/3 nguồn có dữ liệu/);
    assert.match(banner.textContent, /Status 401/);
    assert.match(banner.textContent, /Server returned 500/);
    // Chỉ có nguồn lỗi (type có trong bản ghi lỗi) vẫn dựng được banner "Không đủ dữ liệu" thay vì im lặng.
    const only = makeWrapper(document);
    v.record(only.wrapper, { type: 'domain', virustotal: { error: 'Failed to fetch', error_source: 'virustotal' } });
    assert.strictEqual(v.update(only.wrapper, 1).level, 'insufficient');
    assert.match(only.wrapper.children[1].textContent, /0\/1 nguồn có dữ liệu/);
    // Nguồn lỗi về sau không xóa kết quả tốt của nguồn khác, và kết quả tốt về sau thay thế lỗi cũ của cùng nguồn.
    v.record(wrapper, { type: 'ip', threatfox: tfNone });
    assert.strictEqual(v.update(wrapper, 0).level, 'clear');
    assert.strictEqual(signalOf(v.update(wrapper, 0), 'threatfox').state, 'nohit');
});

test('dữ liệu độc hại trong kết quả không bao giờ trở thành HTML của banner', () => {
    const { V: v, document } = load();
    const { wrapper } = makeWrapper(document);
    v.record(wrapper, ip({ threatfox: tf(95, { malware_printable: '<script>alert(1)</script>' }) }));
    v.update(wrapper, 0);
    const banner = wrapper.children[1];
    assert.match(banner.textContent, /<script>alert\(1\)<\/script>/);
    const tags = [];
    const walk = (n) => { tags.push(n.tagName); n.children.forEach(walk); };
    walk(banner);
    assert.ok(!tags.includes('SCRIPT'), 'không có phần tử <script> nào được tạo');
    assert.doesNotMatch(VERDICT_JS, /innerHTML|insertAdjacentHTML|outerHTML|document\.write/);
});

test('benign context từ warninglist được truyền qua setBenignContext', () => {
    const { V: v, document } = load();
    const { wrapper } = makeWrapper(document);
    v.record(wrapper, { type: 'domain', indicator: 'example.com', virustotal: vt(0) });
    v.setBenignContext(wrapper, [{ id: 'warninglist:tranco', label: 'Tranco top 10k', text: 'Tên miền phổ biến' }]);
    assert.strictEqual(v.update(wrapper, 0).level, 'benign_likely');
    assert.match(wrapper.children[1].textContent, /Có thể lành tính/);
});

// ── Ngữ cảnh warninglist: benign vào tín hiệu, info chỉ là chip, suppressed là lời giải thích ──────────────

const infoItems = [
    { id: 'warninglist:tor-exit-nodes', label: 'Tor exit node', text: 'IP là nút thoát của mạng Tor.' },
    { id: 'warninglist:amazon-aws', label: 'AWS', text: 'IP thuộc dải AWS.' },
];

test('ngữ cảnh info không bao giờ làm đổi điểm, nhãn, số nguồn hay STIX', () => {
    const bare = V.compute(ip({ virustotal: vt(3), abuseipdb: abuse(40) }));
    const withInfo = V.compute(ip({ virustotal: vt(3), abuseipdb: abuse(40) }), { infoContext: infoItems });
    for (const key of ['level', 'score', 'observed', 'total', 'hard', 'conflict', 'summary', 'stixVerdict']) {
        assert.strictEqual(withInfo[key], bare[key], key);
    }
    assert.deepStrictEqual(ids(withInfo), ids(bare), 'info không thành tín hiệu');
    assert.deepStrictEqual(JSON.parse(JSON.stringify(withInfo.info)), infoItems);
    assert.deepStrictEqual(Array.from(bare.info), [], 'không có ngữ cảnh thì info rỗng');
    const hard = V.compute(ip({ feodotracker: feodo }), { infoContext: infoItems });
    assert.strictEqual(hard.level, 'malicious', 'tín hiệu cứng vẫn thắng dù IP nằm trong dải cloud');
});

test('chỉ có ngữ cảnh info (chưa nguồn nào trả lời) vẫn dựng verdict "không đủ dữ liệu", nhưng loại IOC lạ thì không', () => {
    const verdict = V.compute({ type: 'ip' }, { infoContext: infoItems });
    assert.ok(verdict);
    assert.strictEqual(verdict.level, 'insufficient');
    assert.strictEqual(verdict.score, 0);
    assert.strictEqual(verdict.observed, 0);
    assert.strictEqual(verdict.total, 0);
    assert.strictEqual(verdict.signals.length, 0);
    assert.strictEqual(verdict.info.length, 2);
    for (const type of ['keyword', 'infra', 'ransomware', '']) assert.strictEqual(V.compute({ type }, { infoContext: infoItems }), null, `type "${type}"`);
    assert.strictEqual(V.compute({ type: 'ip' }, { infoContext: [] }), null);
    assert.strictEqual(V.compute({ type: 'ip' }, { infoContext: [{ id: 'x' }, { label: '' }, null, 3] }), null, 'mục thiếu nhãn bị bỏ');
});

test('mục ngữ cảnh được lọc, giới hạn số lượng và cắt ngắn', () => {
    const many = Array.from({ length: 20 }, (_, i) => ({ id: `warninglist:l${i}`, label: `Danh sách ${i}`, text: 'x' }));
    assert.strictEqual(V.compute({ type: 'ip' }, { infoContext: many }).info.length, 8);
    const long = V.compute({ type: 'ip' }, { infoContext: [{ id: 'i'.repeat(200), label: 'L'.repeat(200), text: 'T'.repeat(500) }] }).info[0];
    assert.ok(long.id.length <= 60 && long.label.length <= 60 && long.text.length <= 200, JSON.stringify([long.id.length, long.label.length, long.text.length]));
    assert.strictEqual(V.compute({ type: 'ip' }, { infoContext: 'AWS' }), null, 'không phải mảng');
    const noText = V.compute({ type: 'ip' }, { infoContext: [{ label: 'VPN' }] }).info[0];
    assert.deepStrictEqual(JSON.parse(JSON.stringify(noText)), { id: 'context', label: 'VPN', text: '' });
});

test('mục bị bỏ qua (suppressed) được trả về nhưng không ảnh hưởng đánh giá', () => {
    const verdict = V.compute({ type: 'domain', virustotal: vt(0) }, {
        infoContext: [{ id: 'warninglist:lots-project', label: 'Nền tảng hay bị lạm dụng', text: 'x' }],
        suppressedContext: [{ id: 'warninglist:tranco10k', label: 'Tranco top 10k' }],
    });
    assert.deepStrictEqual(JSON.parse(JSON.stringify(verdict.suppressed)), [{ id: 'warninglist:tranco10k', label: 'Tranco top 10k', text: '' }]);
    assert.strictEqual(verdict.level, 'insufficient', 'một nguồn sạch + không có bằng chứng lành tính: chưa đủ');
    assert.strictEqual(V.compute({ type: 'domain', virustotal: vt(0) }).suppressed.length, 0);
});

test('setContext đưa ngữ cảnh vào banner: tín hiệu benign, hàng chip info và ghi chú mục bị bỏ qua', () => {
    const { V: v, document } = load();
    const { wrapper } = makeWrapper(document);
    v.record(wrapper, ip({ virustotal: vt(0) }));
    v.setContext(wrapper, {
        type: 'ip',
        benign: [{ id: 'warninglist:builtin:public-dns', label: 'Warninglist · DNS công cộng nổi tiếng', text: 'Google Public DNS.' }],
        info: infoItems,
        suppressed: [{ id: 'warninglist:tranco10k', label: 'Tranco top 10k' }],
    });
    const verdict = v.update(wrapper, 0);
    assert.strictEqual(verdict.level, 'benign_likely');
    assert.strictEqual(signalOf(verdict, 'warninglist:builtin:public-dns').state, 'benign');
    const banner = wrapper.children[1];
    assert.deepStrictEqual(banner.children.map((c) => c.className), ['verdict-main', 'verdict-context', 'verdict-details']);
    const row = banner.children[1];
    assert.strictEqual(row.children[0].className, 'verdict-context-title');
    const chips = row.children.filter((c) => c.className === 'verdict-chip');
    assert.deepStrictEqual(chips.map((c) => c.textContent), ['Tor exit node', 'AWS']);
    assert.deepStrictEqual(chips.map((c) => c.attrs.title), ['IP là nút thoát của mạng Tor.', 'IP thuộc dải AWS.']);
    assert.match(banner.textContent, /Đã bỏ qua Tranco top 10k: giá trị này thuộc nhóm nền tảng hay bị lạm dụng/);
    assert.match(banner.textContent, /Warninglist · DNS công cộng nổi tiếng/);
    assert.match(banner.textContent, /Tóm tắt heuristic · 2\/2 nguồn có dữ liệu/, 'info không được tính là nguồn');
});

test('không có ngữ cảnh info thì không có hàng chip, và chip không có text thì không có tooltip', () => {
    const { V: v, document } = load();
    const { wrapper } = makeWrapper(document);
    v.record(wrapper, ip({ virustotal: vt(3) }));
    v.update(wrapper, 0);
    assert.deepStrictEqual(wrapper.children[1].children.map((c) => c.className), ['verdict-main', 'verdict-details']);
    v.setContext(wrapper, { type: 'ip', info: [{ id: 'warninglist:vpn-ipv4', label: 'VPN' }] });
    v.update(wrapper, 0);
    const chip = wrapper.children[1].children[1].children[1];
    assert.strictEqual(chip.textContent, 'VPN');
    assert.strictEqual(chip.attrs.title, undefined);
});

test('có thể dựng banner chỉ từ ngữ cảnh (type lấy từ setContext) và nguồn trả lời sau đó vẫn cập nhật cùng banner', () => {
    const { V: v, document } = load();
    const { wrapper, stix } = makeWrapper(document);
    v.setContext(wrapper, { type: 'ip', info: infoItems });
    assert.strictEqual(v.update(wrapper, 2).level, 'insufficient');
    const banner = wrapper.children[1];
    assert.strictEqual(banner.id, 'verdict-banner-2');
    assert.match(banner.textContent, /0\/0 nguồn có dữ liệu/);
    assert.strictEqual(stix.dataset.verdict, 'unknown');
    banner.children[2].open = true;
    v.record(wrapper, ip({ feodotracker: feodo }));
    assert.strictEqual(v.update(wrapper, 2).level, 'malicious');
    assert.strictEqual(wrapper.children[1], banner, 'vẫn là một banner');
    assert.strictEqual(banner.children[2].open, true, 'trạng thái mở của chi tiết được giữ');
    assert.strictEqual(stix.dataset.verdict, 'malicious');
    assert.strictEqual(banner.children.filter((c) => c.className === 'verdict-context').length, 1, 'ngữ cảnh vẫn còn');
});

test('ngữ cảnh đến sau làm banner dựng lại (chữ ký đổi) và ngữ cảnh rỗng làm hàng chip biến mất', () => {
    const { V: v, document } = load();
    const { wrapper } = makeWrapper(document);
    v.record(wrapper, ip({ virustotal: vt(3) }));
    v.update(wrapper, 0);
    const banner = wrapper.children[1];
    const before = banner.children[0];
    v.setContext(wrapper, { type: 'ip', info: infoItems });
    v.update(wrapper, 0);
    assert.notStrictEqual(banner.children[0], before);
    assert.ok(banner.children.some((c) => c.className === 'verdict-context'));
    const withChips = banner.children[0];
    v.update(wrapper, 0);
    assert.strictEqual(banner.children[0], withChips, 'cùng ngữ cảnh thì không dựng lại');
    v.setContext(wrapper, { type: 'ip', info: [] });
    v.update(wrapper, 0);
    assert.ok(!banner.children.some((c) => c.className === 'verdict-context'));
});

test('chỉ phần "đã bỏ qua" đổi cũng làm banner dựng lại', () => {
    const { V: v, document } = load();
    const { wrapper } = makeWrapper(document);
    v.record(wrapper, { type: 'domain', virustotal: vt(0) });
    v.setContext(wrapper, { type: 'domain', info: [{ id: 'warninglist:lots-project', label: 'Nền tảng hay bị lạm dụng' }] });
    v.update(wrapper, 0);
    assert.doesNotMatch(wrapper.children[1].textContent, /Đã bỏ qua/);
    v.setContext(wrapper, { type: 'domain', info: [{ id: 'warninglist:lots-project', label: 'Nền tảng hay bị lạm dụng' }], suppressed: [{ id: 'warninglist:tranco10k', label: 'Tranco top 10k' }] });
    v.update(wrapper, 0);
    assert.match(wrapper.children[1].textContent, /Đã bỏ qua Tranco top 10k/);
});

test('setContext và setBenignContext: thay thế toàn bộ, hoặc chỉ thay phần benign', () => {
    const { V: v, document } = load();
    const { wrapper } = makeWrapper(document);
    v.record(wrapper, { type: 'domain', virustotal: vt(0) });
    v.setContext(wrapper, { type: 'domain', info: infoItems, benign: [{ label: 'A' }] });
    v.setBenignContext(wrapper, [{ label: 'B' }]);
    const merged = v.update(wrapper, 0);
    assert.deepStrictEqual(Array.from(merged.signals, (s) => s.label).sort(), ['B', 'VirusTotal']);
    assert.strictEqual(merged.info.length, 2, 'setBenignContext giữ phần info');
    v.setContext(wrapper, { type: 'domain' });
    const cleared = v.update(wrapper, 0);
    assert.deepStrictEqual(Array.from(cleared.signals, (s) => s.label), ['VirusTotal']);
    assert.strictEqual(cleared.info.length, 0);
    v.setContext(null, { info: infoItems });
    v.setContext(wrapper, null);
    v.setContext(wrapper, { type: 7, benign: 'x', info: [null, 3, 'a', []], suppressed: {} });
    assert.strictEqual(v.update(wrapper, 0).signals.length, 1, 'dữ liệu sai kiểu bị bỏ qua');
});

test('type: kết quả đã ghi nhận được ưu tiên hơn type của ngữ cảnh, và loại IOC lạ vẫn không có banner', () => {
    const { V: v, document } = load();
    const { wrapper } = makeWrapper(document);
    v.record(wrapper, { type: 'hash', virustotal: vt(9) });
    v.setContext(wrapper, { type: 'ip', info: infoItems });
    assert.strictEqual(v.update(wrapper, 0).type, 'hash');
    const other = makeWrapper(document);
    v.setContext(other.wrapper, { type: 'keyword', info: infoItems });
    assert.strictEqual(v.update(other.wrapper, 0), null);
    assert.ok(!other.wrapper.children.some((c) => String(c.className).includes('verdict-banner')));
    assert.strictEqual(v.update(wrapper, 0, { type: 'domain' }).type, 'domain', 'options.type ưu tiên nhất');
});

test('nhãn và chú thích ngữ cảnh chỉ hiện bằng textContent', () => {
    const { V: v, document } = load();
    const { wrapper } = makeWrapper(document);
    const evil = '<img src=x onerror=alert(1)><script>alert(2)</script>';
    v.setContext(wrapper, { type: 'ip', info: [{ id: 'x', label: evil, text: evil }], suppressed: [{ id: 'y', label: evil }] });
    v.update(wrapper, 0);
    const banner = wrapper.children[1];
    assert.match(banner.textContent, /<img src=x onerror=alert\(1\)>/);
    const tags = [];
    const walk = (n) => { tags.push(n.tagName); n.children.forEach(walk); };
    walk(banner);
    assert.ok(!tags.includes('SCRIPT') && !tags.includes('IMG'));
});

// ── Khớp với backend và nối vào giao diện ─────────────────────────────────────

test('tên trường đọc ở verdict.js có thật trong backend (chống lệch khi backend đổi)', () => {
    const py = read('backend', 'intel_query.py');
    const fn = (name) => {
        const m = py.match(new RegExp(`^def ${name}\\([\\s\\S]*?(?=^def |^class |^[A-Z_]+ = )`, 'm'));
        assert.ok(m, `không thấy ${name}`);
        return m[0];
    };
    const feodoSrc = fn('query_feodotracker_ip');
    for (const field of ['"found": True', '"found": False', '"malware"', '"status"', '"port"']) assert.ok(feodoSrc.includes(field), `Feodo thiếu ${field}`);
    const circlSrc = fn('query_circl_hashlookup');
    for (const field of ['"found": True', '"found": False', '"trust"', '"known_malicious"', '"file_name"', '"product"']) assert.ok(circlSrc.includes(field), `CIRCL hashlookup thiếu ${field}`);
    const mhrSrc = fn('query_cymru_mhr');
    for (const field of ['"found": True', '"found": False', '"detection_percent"', '"last_seen"']) assert.ok(mhrSrc.includes(field), `Team Cymru MHR thiếu ${field}`);
    const rdapParse = fn('_rdap_parse');
    for (const field of ['"created"', '"expires"', '"updated"', '"status"', '"registrar"', '"abuse_email"', '"nameservers"', '"dnssec"']) assert.ok(rdapParse.includes(field), `RDAP thiếu ${field}`);
    const rdapLookup = fn('query_rdap_domain');
    for (const field of ['"found": True', '"found": False', '"reason": "not_registered"', '"reason": "no_rdap_service"', '"reason": "not_a_domain"']) assert.ok(rdapLookup.includes(field), `RDAP thiếu ${field}`);
    assert.ok(fn('_rdap_present').includes('"age_days"'), 'RDAP: tuổi tính lúc trả lời');
    const gnSrc = fn('query_greynoise');
    for (const field of ['"noise"', '"riot"', '"classification"', '"name"', '"note"']) assert.ok(gnSrc.includes(field), `GreyNoise thiếu ${field}`);
    const abuseSrc = fn('normalize_abuseipdb_check');
    for (const field of ['"score"', '"whitelist"', '"total_reports"']) assert.ok(abuseSrc.includes(field), `AbuseIPDB thiếu ${field}`);
    assert.ok(fn('query_abuseipdb').includes('"normalized"'));
    const tfSrc = fn('query_threatfox');
    assert.ok(tfSrc.includes('"query_status": "no_result"') && tfSrc.includes('"data"'));
    assert.ok(read('frontend', 'app.js').includes('confidence_level'), 'thẻ ThreatFox đọc confidence_level');
    assert.ok(fn('query_malwarebazaar').includes('"query_status") == "ok"'));
    const uh = fn('query_urlhaus_url');
    for (const field of ['"status"', '"threat"', '"data": []']) assert.ok(uh.includes(field), `URLhaus thiếu ${field}`);
    assert.ok(read('frontend', 'app.js').includes('last_analysis_stats'), 'VirusTotal: last_analysis_stats');
    // Năm mức rủi ro của Criminal IP đúng bằng bảng ở backend.
    const levels = py.match(/^_CIP_LEVELS = \(([^)]*)\)/m);
    assert.ok(levels, 'không thấy _CIP_LEVELS');
    const names = [...levels[1].matchAll(/"(\w+)"/g)].map((m) => m[1]);
    assert.deepStrictEqual(names, ['Safe', 'Low', 'Moderate', 'Dangerous', 'Critical']);
    for (const name of names) assert.notStrictEqual(signalOf(V.compute(ip({ criminalip: cip(name) })), 'criminalip').state, 'unknown', name);
    assert.ok(py.includes('"risk_level": max((inbound, outbound), key=_cip_rank)'));
});

test('khóa nhà cung cấp trong verdict.js trùng với khóa mà do_*_intel đặt trong kết quả', () => {
    const py = read('backend', 'intel_query.py');
    const expected = {
        ip: ['feodotracker', 'threatfox', 'virustotal', 'abuseipdb', 'greynoise', 'criminalip', 'reputation_feeds', 'ransomlook'],
        domain: ['threatfox', 'virustotal', 'criminalip', 'protective_dns', 'reputation_feeds', 'rdap'],
        url: ['urlhaus', 'threatfox', 'virustotal'],
        hash: ['malwarebazaar', 'threatfox', 'virustotal', 'circl_hashlookup', 'cymru_mhr'],
    };
    for (const [type, providers] of Object.entries(expected)) {
        const results = { type };
        for (const id of providers) results[id] = { error: 'x' };
        assert.deepStrictEqual(ids(V.compute(results)).sort(), [...providers].sort(), `${type}: verdict.js bỏ sót nguồn`);
        for (const id of providers) assert.ok(py.includes(`futures["${id}"]`), `backend không đặt khóa ${id}`);
    }
});

test('providers: bảng nhà cung cấp công khai khớp với những gì compute thật sự đọc và không sửa được từ bên ngoài', () => {
    // Tra cứu hàng loạt chỉ hỏi các nguồn này; lệch bảng thì nó hỏi thừa hoặc bỏ sót nguồn mà banner sẽ đọc.
    assert.ok(Array.isArray(V.providers) || Object.isFrozen(V.providers));
    const expected = {
        ip: ['feodotracker', 'threatfox', 'virustotal', 'abuseipdb', 'greynoise', 'criminalip', 'reputation_feeds', 'ransomlook'],
        domain: ['threatfox', 'virustotal', 'criminalip', 'protective_dns', 'reputation_feeds', 'rdap'],
        url: ['urlhaus', 'threatfox', 'virustotal'],
        hash: ['malwarebazaar', 'threatfox', 'virustotal', 'circl_hashlookup', 'cymru_mhr'],
    };
    const table = Array.from(V.providers);
    for (const [type, list] of Object.entries(expected)) {
        assert.deepStrictEqual(table.filter((p) => p.types.includes(type)).map((p) => p.id).sort(), [...list].sort(), type);
        const results = { type };
        for (const id of table.map((p) => p.id)) results[id] = { error: 'x' }; // đưa mọi khóa vào: compute chỉ đọc những khóa hợp loại
        assert.deepStrictEqual(ids(V.compute(results)).sort(), [...list].sort(), `${type}: bảng và compute lệch nhau`);
    }
    assert.ok(Object.isFrozen(V.providers), 'danh sách phải đóng băng');
    for (const p of table) {
        assert.ok(Object.isFrozen(p) && Object.isFrozen(p.types), `${p.id} phải đóng băng`);
        assert.ok(typeof p.label === 'string' && p.label.length > 0, `${p.id} thiếu nhãn`);
    }
    assert.strictEqual(new Set(table.map((p) => p.id)).size, table.length, 'id nhà cung cấp phải duy nhất');
    assert.deepStrictEqual(Object.fromEntries(table.map((p) => [p.id, p.label])), {
        feodotracker: 'Feodo Tracker', malwarebazaar: 'MalwareBazaar', urlhaus: 'URLhaus', threatfox: 'ThreatFox',
        virustotal: 'VirusTotal', abuseipdb: 'AbuseIPDB', greynoise: 'GreyNoise', criminalip: 'Criminal IP',
        circl_hashlookup: 'CIRCL hashlookup', cymru_mhr: 'Team Cymru MHR', rdap: 'RDAP', ransomlook: 'RansomLook.io', protective_dns: 'Protective DNS', reputation_feeds: 'Nguồn uy tín',
    }, 'nhãn hiển thị là tên nguồn, không phải mã nội bộ');
});

test('Protective DNS: bị chặn là tín hiệu vừa phải (0,6, không cứng); không bị chặn chỉ là "chưa thấy" và không bao giờ thành lành tính', () => {
    // Đúng hình dạng query_protective_dns trả về (xem backend/intel_query.py).
    const pdns = (extra = {}) => Object.assign({ source: 'Protective DNS', domain: 'example.test', found: false, blocked: false, verdict: 'not_blocked', resolver: 'Cloudflare Security (1.1.1.2)', basis: '', status: 'NOERROR', answers: ['203.0.113.7'], unfiltered: { resolver: 'Cloudflare', state: 'resolves', addresses: ['203.0.113.7'] } }, extra);
    const blocked = (extra = {}) => pdns(Object.assign({ found: true, blocked: true, verdict: 'blocked', basis: 'extended_dns_error', resolver_note: 'EDE(16): Censored', answers: ['0.0.0.0'] }, extra));
    const dom = (extra) => Object.assign({ type: 'domain', indicator: 'example.test' }, extra);
    const read = (raw) => signalOf(V.compute(dom({ protective_dns: raw })), 'protective_dns');

    // bị chặn: hit, p = 0,6, không cứng
    const hit = read(blocked());
    assert.strictEqual(hit.state, 'hit');
    near(hit.p, 0.6);
    assert.strictEqual(hit.hard, false, 'danh sách có thể báo nhầm nên không bao giờ là tín hiệu cứng');
    assert.strictEqual(hit.text, 'Bộ giải DNS lọc mã độc của Cloudflare chặn tên miền này (Extended DNS Error)');
    assert.strictEqual(read(blocked({ basis: 'null_address' })).text, 'Bộ giải DNS lọc mã độc của Cloudflare chặn tên miền này', 'suy ra từ 0.0.0.0: không nhắc Extended DNS Error');
    // một mình chỉ "Đáng ngờ"; cần nguồn khác đồng tình mới lên "Độc hại"; nguồn khác im lặng không xóa tín hiệu
    assert.strictEqual(V.compute(dom({ protective_dns: blocked() })).level, 'suspicious');
    assert.strictEqual(V.compute(dom({ protective_dns: blocked(), virustotal: vt(8) })).level, 'malicious');
    assert.strictEqual(V.compute(dom({ protective_dns: blocked(), virustotal: vt(0) })).level, 'suspicious');

    // không bị chặn: 'nohit' (đã hỏi, danh sách không có), KHÔNG phải sạch hay lành tính
    const miss = read(pdns());
    assert.strictEqual(miss.state, 'nohit');
    assert.strictEqual(miss.text, 'Bộ giải DNS lọc mã độc của Cloudflare không chặn tên miền này');
    assert.strictEqual(V.compute(dom({ protective_dns: pdns() })).level, 'insufficient', 'một nguồn chưa đủ để nói "chưa thấy dấu hiệu"');
    assert.strictEqual(V.compute(dom({ protective_dns: pdns(), virustotal: vt(0) })).level, 'clear', 'hai nguồn đã trả lời mà không báo gì');

    // các trường hợp không kết luận được là 'unknown': hiện trong chi tiết nhưng không tính vào số nguồn đã quan sát
    const unknowns = {
        nxdomain: pdns({ status: 'NXDOMAIN', answers: [], unfiltered: { resolver: 'Cloudflare', state: 'nxdomain', addresses: [] } }),
        inconclusive: pdns({ verdict: 'inconclusive', answers: ['0.0.0.0'], unfiltered: { resolver: '', state: 'unavailable', addresses: [] } }),
        internal: { source: 'Protective DNS', domain: 'printer.local', found: false, blocked: false, skipped: true, reason: 'internal_name' },
        notDomain: { source: 'Protective DNS', domain: '192.0.2.1', found: false, blocked: false, reason: 'not_a_domain' },
    };
    for (const [name, raw] of Object.entries(unknowns)) {
        assert.strictEqual(read(raw).state, 'unknown', name);
        assert.strictEqual(V.compute(dom({ protective_dns: raw, virustotal: vt(0) })).level, 'insufficient', `${name}: không được góp vào số nguồn đã quan sát`);
    }
    assert.match(read(unknowns.nxdomain).text, /NXDOMAIN/);

    // đòi đủ cả hai cờ: chỉ một trong hai (hay giá trị lạ) không đủ để kết tội
    for (const raw of [{ blocked: true }, { verdict: 'blocked' }, pdns({ blocked: 'true', verdict: 'blocked' }), pdns({ blocked: 1, verdict: 'blocked' }), { verdict: 'blocked', blocked: false }, {}, { verdict: 'khong-biet' }]) {
        assert.notStrictEqual(read(raw).state, 'hit', JSON.stringify(raw));
    }
    // lỗi của nguồn là 'error', không phải "không bị chặn"
    assert.strictEqual(read({ error: 'Protective DNS: the malware-blocking resolver did not answer (Cloudflare Security timed out).' }).state, 'error');
    // chỉ áp dụng cho tên miền: ở loại khác thì khóa này bị bỏ qua (không có nguồn nào khác thì không có banner)
    for (const type of ['ip', 'url', 'hash']) {
        assert.strictEqual(V.compute({ type, indicator: 'x', protective_dns: blocked() }), null, `${type}: Protective DNS chỉ cho tên miền`);
        assert.ok(!ids(V.compute({ type, indicator: 'x', protective_dns: blocked(), virustotal: vt(0) })).includes('protective_dns'), `${type}: không đọc khóa protective_dns`);
    }
});

// ── Nguồn uy tín (feed cục bộ) ────────────────────────────────────────────────

// Đúng hình dạng _reputation_feed_card trả về (backend/intel_query.py): mỗi khớp một khối, khóa là "<nguồn> (<nhóm>)", không khớp thì { matches: [], note }.
const feedRow = (extra = {}) => Object.assign({ Value: '203.0.113.9', Network: null, ASN: null, Confidence: 'high', 'First Seen': '', 'Last Seen': '' }, extra);
const feedMiss = { matches: [], note: 'No local feed intelligence found.' };
const feeds = (...entries) => Object.fromEntries(entries.map((e) => (Array.isArray(e) ? e : [e, feedRow()])));
const feedResult = (card, type = 'ip', extra = {}) => V.compute(Object.assign({ type, indicator: 'x', reputation_feeds: card }, extra));
const feedSignal = (card, type = 'ip') => signalOf(feedResult(card, type), 'reputation_feeds');

test('Nguồn uy tín: mỗi lớp feed có trọng số riêng và không lớp nào là tín hiệu cứng', () => {
    const table = [
        // C2 / botnet
        ['c2intel (c2)', 0.65], ['threatbook_artex (c2)', 0.65], ['threatbook_csai (c2)', 0.65],
        ['et_open (emerging-botcc)', 0.65], ['et_open (emerging-botcc.portgrouped)', 0.65],
        // mạng bị chiếm dụng
        ['spamhaus (drop_v4)', 0.6], ['spamhaus (drop_v6)', 0.6], ['spamhaus (asndrop)', 0.6], ['et_open (emerging-drop)', 0.6],
        // phishing
        ['destroylist (phishing)', 0.55], ['et_open (emerging-phishing)', 0.55],
        // mã độc / máy bị xâm nhập
        ['et_open (emerging-compromised)', 0.5], ['et_open (emerging-malware)', 0.5], ['et_open (emerging-mobile_malware)', 0.5],
        ['et_open (emerging-exploit_kit)', 0.5], ['et_open (emerging-coinminer)', 0.5],
        // nguồn tấn công
        ['cins (CINS Army)', 0.4], ['blocklist (ssh)', 0.4], ['blocklist (mail)', 0.4], ['blocklist (apache)', 0.4],
        ['et_open (emerging-dshield)', 0.4], ['et_open (emerging-ciarmy)', 0.4],
        // luật IDS chung chỉ ngầm chỉ ra một địa chỉ, và quảng cáo / theo dõi không phải mã độc
        ['et_open (emerging-scan)', 0.2], ['et_open (emerging-info)', 0.2], ['et_open (emerging-policy)', 0.2], ['et_open (emerging-exploit)', 0.2],
        ['et_open (emerging-dns)', 0.2], ['et_open', 0.2], ['stevenblack (adware/malware aggregate)', 0.2],
        // feed lấy từ danh mục cộng đồng (id dạng dyn_<hãng>_<loại>, không có nhóm): xếp theo từ khóa trong tên, không nhận ra thì 0,3
        ['dyn_openphish_url', 0.55], ['dyn_phishing.database_domain', 0.55], ['dyn_somebotnet_ip', 0.65], ['dyn_ransomwaretracker_domain', 0.5],
        ['dyn_bambenekconsulting_domain', 0.3], ['my_feed (whatever)', 0.3], ['my_feed', 0.3], ['my_feed (Spam sources)', 0.3], ['my_feed (Botnet C2)', 0.65], ['my_feed (Malware)', 0.5],
        // từ khóa của từng lớp trong tên nhóm (feed người dùng tự thêm), không phân biệt hoa thường và dấu phân cách
        ['my_feed (CnC servers)', 0.65], ['my_feed (Command and Control)', 0.65], ['my_feed (C2-IPs)', 0.65], ['my_feed (c2)', 0.65],
        ['my_feed (hijacked netblocks)', 0.6], ['my_feed (ASNDROP)', 0.6], ['my_feed (DROP list)', 0.6],
        ['my_feed (scam sites)', 0.55], ['my_feed (fraud)', 0.55], ['my_feed (Phishing URLs)', 0.55],
        ['my_feed (trojan)', 0.5], ['my_feed (info stealer)', 0.5], ['my_feed (malware loader)', 0.5], ['my_feed (worm)', 0.5], ['my_feed (backdoor)', 0.5],
        ['my_feed (ransomware)', 0.5], ['my_feed (exploit kit)', 0.5], ['my_feed (coinminer)', 0.5], ['my_feed (compromised hosts)', 0.5],
        ['my_feed (attackers)', 0.4], ['my_feed (brute force)', 0.4], ['my_feed (honeypot hits)', 0.4], ['my_feed (ciarmy)', 0.4], ['my_feed (dshield)', 0.4],
        ['my_feed (adware)', 0.2], ['my_feed (trackers)', 0.2], ['my_feed (advertising)', 0.2],
        ['my_feed (loader)', 0.5], ['my_feed (Bazar loader)', 0.5],
        // từ khóa chồng nhau: lớp mạnh hơn thắng (c2 > mạng bị chiếm dụng > phishing > mã độc > nguồn tấn công > quảng cáo), đúng thứ tự trọng số
        ['my_feed (botnet drop)', 0.65], ['my_feed (drop phishing)', 0.6], ['my_feed (phishing malware)', 0.55], ['my_feed (malware attack)', 0.5], ['my_feed (attack adware)', 0.4],
    ];
    for (const [key, expected] of table) {
        const signal = feedSignal(feeds(key));
        assert.strictEqual(signal.state, 'hit', key);
        near(signal.p, expected, key);
        assert.strictEqual(signal.hard, false, `${key}: feed công khai có thể báo nhầm nên không bao giờ cứng`);
        assert.ok(signal.text.includes(key.trim()), `${key}: văn bản phải nêu tên feed (${signal.text})`);
        assert.strictEqual(signal.label, 'Nguồn uy tín');
    }
    // một mình lớp mạnh nhất cũng chỉ "Đáng ngờ"; lớp yếu chỉ là "Tín hiệu yếu"
    assert.strictEqual(feedResult(feeds('c2intel (c2)')).level, 'suspicious');
    assert.strictEqual(feedResult(feeds('spamhaus (drop_v4)')).level, 'suspicious');
    assert.strictEqual(feedResult(feeds('blocklist (ssh)')).level, 'suspicious');
    assert.strictEqual(feedResult(feeds('stevenblack (adware/malware aggregate)'), 'domain').level, 'weak');
    assert.strictEqual(feedResult(feeds('et_open (emerging-info)')).level, 'weak');
    assert.strictEqual(feedResult(feeds('my_feed')).level, 'weak');
    assert.strictEqual(feedResult(feeds('c2intel (c2)')).hard, false);
});

test('Nguồn uy tín: nhiều nguồn độc lập cùng báo thì điểm tăng, cùng một nguồn nhiều nhóm chỉ tính một lần, có trần', () => {
    // hai nguồn khác nhau: 1 - (1 - 0,65)(1 - 0,6) = 0,86 → Độc hại nhưng không cứng
    const two = feedResult(feeds('c2intel (c2)', 'spamhaus (drop_v4)'));
    near(feedSignal(feeds('c2intel (c2)', 'spamhaus (drop_v4)')).p, 0.86);
    assert.strictEqual(two.level, 'malicious');
    assert.strictEqual(two.hard, false);
    assert.strictEqual(feedSignal(feeds('c2intel (c2)', 'spamhaus (drop_v4)')).text, 'Khớp 2 feed cục bộ: c2intel (c2), spamhaus (drop_v4)');
    // cùng một nguồn nhiều nhóm = cùng một quan sát: lấy khớp mạnh nhất, không nhân dồn
    const same = feedSignal(feeds('blocklist (ssh)', 'blocklist (mail)', 'blocklist (apache)', 'blocklist (imap)'));
    near(same.p, 0.4);
    assert.strictEqual(same.text, 'Khớp 1 feed cục bộ: blocklist (ssh)');
    // id nguồn không phân biệt hoa thường: cùng một nguồn viết khác hoa thường vẫn chỉ tính một lần và vẫn theo bảng nguồn dựng sẵn
    const mixedCase = feedSignal(feeds('blocklist (ssh)', 'Blocklist (mail)'));
    near(mixedCase.p, 0.4);
    assert.strictEqual(mixedCase.text, 'Khớp 1 feed cục bộ: blocklist (ssh)');
    near(feedSignal(feeds('STEVENBLACK (adware/malware aggregate)')).p, 0.2, 'bảng nguồn dựng sẵn thắng từ khóa "malware" trong tên nhóm');
    // ET Open có nhiều tệp luật cùng một nguồn: cũng chỉ một lần, lấy tệp mạnh nhất
    const et = feedSignal(feeds('et_open (emerging-info)', 'et_open (emerging-botcc)', 'et_open (emerging-scan)'));
    near(et.p, 0.65);
    assert.strictEqual(et.text, 'Khớp 1 feed cục bộ: et_open (emerging-botcc)');
    // trần 0,9 và chỉ nêu ba feed đầu (mạnh nhất trước), phần còn lại gộp thành "và N feed khác"
    const many = feedSignal(feeds('c2intel (c2)', 'spamhaus (drop_v4)', 'destroylist (phishing)', 'et_open (emerging-botcc)', 'blocklist (ssh)', 'cins (CINS Army)'));
    near(many.p, 0.9, 'trần của feed cục bộ');
    assert.strictEqual(many.text, 'Khớp 6 feed cục bộ: c2intel (c2), et_open (emerging-botcc), spamhaus (drop_v4) và 3 feed khác');
    // nguồn khác im lặng không kéo điểm xuống; nguồn khác đồng tình thì cộng dồn
    assert.strictEqual(feedResult(feeds('c2intel (c2)'), 'ip', { virustotal: vt(0) }).level, 'suspicious');
    assert.strictEqual(feedResult(feeds('c2intel (c2)'), 'ip', { virustotal: vt(8) }).level, 'malicious');
    assert.strictEqual(feedResult(feeds('c2intel (c2)'), 'domain', { threatfox: tf(40) }).level, 'malicious', 'domain: 1 - 0,35 * 0,64 = 0,78');
    // chỉ áp dụng cho IP và tên miền: loại khác thì khóa bị bỏ qua
    for (const type of ['url', 'hash']) {
        assert.strictEqual(V.compute({ type, indicator: 'x', reputation_feeds: feeds('c2intel (c2)') }), null, `${type}: không có nhà cung cấp nào đọc khóa này`);
        assert.ok(!ids(feedResult(feeds('c2intel (c2)'), type, { virustotal: vt(0) })).includes('reputation_feeds'), type);
    }
});

test('Nguồn uy tín: suy giảm theo thời gian và dữ liệu quá hạn làm giảm trọng số nhưng không xóa tín hiệu', () => {
    const card = (extra) => feeds(['c2intel (c2)', feedRow(extra)]);
    const p = (extra) => feedSignal(card(extra)).p;
    near(p({}), 0.65, 'thiếu cả hai dòng: không suy giảm');
    near(p({ 'Effective Confidence': '70/100' }), 0.65, 'chưa suy giảm');
    near(p({ 'Effective Confidence': '40/100 (base 80, decayed over 7 days, half-life 7 days)' }), 0.325, 'một nửa đời: nhân 0,5');
    near(p({ 'Effective Confidence': '60/100 (base 80, decayed over 3 days, half-life 7 days)' }), 0.65 * 0.75);
    near(p({ 'Effective Confidence': '20/100 (base 80, decayed over 14 days, half-life 7 days)' }), 0.65 * 0.25, 'hai nửa đời đúng bằng sàn');
    near(p({ 'Effective Confidence': '0/100 (base 80, decayed over 400 days, half-life 7 days)' }), 0.65 * 0.25, 'sàn 0,25: lịch sử không về 0');
    near(p({ 'Effective Confidence': '80/100 (base 80)' }), 0.65, 'bằng mức gốc: không giảm');
    near(p({ 'Effective Confidence': '90/100 (base 80)' }), 0.65, 'cao hơn mức gốc cũng không tăng');
    for (const junk of ['', 'abc', '/100', '40 (base 80)', '40/100 (base 0, decayed over 5 days)', null, 5, ['40/100 (base 80)']]) {
        near(p({ 'Effective Confidence': junk }), 0.65, `giá trị lạ ${JSON.stringify(junk)}: không suy giảm`);
    }
    // dữ liệu quá hạn: nhân 0,5; không phải "Stale" thì bỏ qua
    near(p({ 'Data Freshness': 'Stale: this local feed was not refreshed before its expiry 3 days ago. The listing may be outdated.' }), 0.325);
    near(p({ 'Data Freshness': 'stale' }), 0.325, 'không phân biệt hoa thường');
    near(p({ 'Data Freshness': 'Fresh' }), 0.65);
    near(p({ 'Data Freshness': 'Not stale' }), 0.65, 'chỉ khi mở đầu bằng "Stale"');
    near(p({ 'Data Freshness': true }), 0.65);
    near(p({ 'Data Freshness': 'Stalemate' }), 0.65, 'phải là từ "Stale" trọn vẹn');
    near(p({ 'Data Freshness': '  Stale: x  ' }), 0.325, 'khoảng trắng thừa không che cờ quá hạn');
    near(p({ 'Effective Confidence': '  40/100 (base 80, decayed over 7 days, half-life 7 days)  ' }), 0.325, 'khoảng trắng thừa không che mức suy giảm');
    near(p({ 'Effective Confidence': '40/100 (base 80, decayed over 7 days, half-life 7 days)', 'Data Freshness': 'Stale: x' }), 0.1625, 'suy giảm và quá hạn nhân với nhau');
    // văn bản nói rõ vì sao điểm thấp
    assert.strictEqual(feedSignal(card({ 'Effective Confidence': '40/100 (base 80, decayed over 7 days, half-life 7 days)' })).text, 'Khớp 1 feed cục bộ: c2intel (c2) (đã suy giảm theo thời gian)');
    assert.strictEqual(feedSignal(card({ 'Data Freshness': 'Stale: x' })).text, 'Khớp 1 feed cục bộ: c2intel (c2) (dữ liệu cục bộ đã quá hạn)');
    assert.strictEqual(feedSignal(card({ 'Effective Confidence': '40/100 (base 80, decayed over 7 days, half-life 7 days)', 'Data Freshness': 'Stale: x' })).text,
        'Khớp 1 feed cục bộ: c2intel (c2) (đã suy giảm theo thời gian; dữ liệu cục bộ đã quá hạn)');
    // một feed cũ không che mất feed còn mới: mỗi nguồn tự giảm riêng
    const mixed = feeds(['c2intel (c2)', feedRow({ 'Effective Confidence': '0/100 (base 80, decayed over 400 days, half-life 7 days)' })], 'spamhaus (drop_v4)');
    near(feedSignal(mixed).p, 1 - (1 - 0.1625) * (1 - 0.6));
    // đã suy giảm nhiều thì tụt khỏi "Đáng ngờ" nhưng vẫn là tín hiệu yếu
    assert.strictEqual(feedResult(card({ 'Effective Confidence': '20/100 (base 80, decayed over 14 days, half-life 7 days)' })).level, 'weak');
});

test('Nguồn uy tín: không khớp, nút thoát Tor và dữ liệu lạ không phải bằng chứng và không đưa nhãn tới "Chưa thấy dấu hiệu"', () => {
    // không khớp: bản sao cục bộ có thể chưa đồng bộ, nên là 'unknown' chứ không phải 'nohit'
    const miss = feedSignal(feedMiss);
    assert.strictEqual(miss.state, 'unknown');
    assert.match(miss.text, /chưa đồng bộ nên không coi là sạch/);
    assert.strictEqual(feedResult(feedMiss).level, 'insufficient');
    assert.strictEqual(feedResult(feedMiss, 'ip', { virustotal: vt(0) }).level, 'insufficient', 'một nguồn trả lời + feed không khớp vẫn chưa đủ');
    assert.strictEqual(feedResult(feedMiss, 'ip', { virustotal: vt(0), feodotracker: feodoMiss }).level, 'clear', 'feed không khớp không được tính vào số nguồn đã quan sát');
    assert.strictEqual(feedResult(feedMiss, 'ip', { virustotal: vt(0), feodotracker: feodoMiss }).observed, 2);
    // Tor chỉ là ngữ cảnh: ghi nhận nhưng không có trọng số
    const tor = feedSignal(feeds('tor (tor_exit)'));
    assert.strictEqual(tor.state, 'unknown');
    assert.match(tor.text, /không phải chỉ báo độc hại/);
    assert.ok(tor.text.includes('tor (tor_exit)'));
    assert.strictEqual(feedResult(feeds('tor (tor_exit)')).level, 'insufficient');
    assert.strictEqual(feedResult(feeds('my_feed (Tor exit nodes)')).level, 'insufficient', 'feed tự thêm cũng được nhận ra qua tên nhóm');
    assert.strictEqual(feedResult(feeds('my_feed (VPN)')).level, 'insufficient');
    for (const category of ['Tor', 'TOR relays', 'tor-nodes', 'Exit Nodes', 'vpn providers', 'Anonymizers', 'anonymiser proxies']) {
        const contextSignal = feedSignal(feeds(`my_feed (${category})`));
        assert.strictEqual(contextSignal.state, 'unknown', category);
        assert.match(contextSignal.text, /không phải chỉ báo độc hại/, category);
    }
    // từ khóa ngữ cảnh chỉ tính khi đứng trọn từ: "operator", "history", "mentors" chứa "tor" nhưng không phải Tor
    for (const category of ['operator list', 'history', 'mentors', 'divpn']) near(feedSignal(feeds(`my_feed (${category})`)).p, 0.3, category);
    // Tor đi cùng một feed thật: chỉ feed thật có trọng số, Tor không được nêu như một khớp
    const withTor = feedSignal(feeds('tor (tor_exit)', 'c2intel (c2)'));
    near(withTor.p, 0.65);
    assert.strictEqual(withTor.text, 'Khớp 1 feed cục bộ: c2intel (c2)');
    // một mục ngữ cảnh cùng nguồn không được che khớp thật, kể cả khi khớp thật đã suy giảm và quá hạn tới mức thấp nhất
    const hidden = feedSignal(feeds(['my_feed (Tor exit nodes)', feedRow()],
        ['my_feed (adware)', feedRow({ 'Effective Confidence': '0/100 (base 80, decayed over 400 days, half-life 7 days)', 'Data Freshness': 'Stale: x' })]));
    assert.strictEqual(hidden.state, 'hit');
    near(hidden.p, 0.2 * 0.25 * 0.5);
    // lỗi của nguồn là 'error', không phải "không khớp"
    assert.strictEqual(feedSignal({ error: 'Local feed query failed: database is locked' }).state, 'error');
    // dữ liệu lạ không làm hỏng và không tạo ra khớp
    const garbage = { x: 5, y: 'chuỗi', z: null, w: [], matches: [{ feed: 'dạng cũ' }], note: 'ghi chú', '': feedRow() };
    assert.strictEqual(feedSignal(garbage).state, 'unknown');
    // cạnh một khớp thật, giá trị không phải đối tượng bị bỏ qua (không thành feed "chưa phân loại" và không làm hỏng cả thẻ)
    const withJunk = feedSignal(Object.assign({ x: 5, y: 'chuỗi', z: null, w: [], v: true }, feeds('c2intel (c2)')));
    assert.strictEqual(withJunk.state, 'hit');
    near(withJunk.p, 0.65);
    assert.strictEqual(withJunk.text, 'Khớp 1 feed cục bộ: c2intel (c2)');
    for (const odd of [[], 'chuỗi', 42, true]) {
        const signal = feedSignal(odd);
        assert.strictEqual(signal.state, 'unknown', JSON.stringify(odd));
    }
    // khóa đặc biệt của đối tượng không được đọc nhầm từ nguyên mẫu
    const proto = JSON.parse('{"__proto__": {"Value": "x"}, "constructor": {"Value": "x"}, "toString (c2)": {"Value": "x"}, "hasOwnProperty": {"Value": "x"}}');
    const protoSignal = feedSignal(proto);
    assert.strictEqual(protoSignal.state, 'hit');
    near(protoSignal.p, 1 - (1 - 0.65) * (1 - 0.3) * (1 - 0.3) * (1 - 0.3), 'toString (c2) là C2, ba khóa còn lại là feed chưa phân loại');
    // tên feed dài hoặc chứa HTML bị cắt (banner chỉ dùng textContent)
    const long = feedSignal(feeds(`<img src=x onerror=alert(1)>${'a'.repeat(400)} (c2)`));
    assert.strictEqual(long.state, 'hit');
    assert.ok(long.text.length <= 140, `văn bản tóm tắt phải ngắn: ${long.text.length}`);
    // tên dài vừa phải (chưa chạm giới hạn 140 của cả dòng) vẫn bị cắt ở 48 ký tự: 47 ký tự + dấu "…"
    assert.strictEqual(feedSignal(feeds(`${'a'.repeat(60)} (c2)`)).text, `Khớp 1 feed cục bộ: ${'a'.repeat(47)}…`);
    // chuỗi bidi trong tên feed chỉ là dữ liệu, không làm đổi lớp
    near(feedSignal(feeds(`c2intel${String.fromCharCode(0x202e)} (c2)`)).p, 0.65);
});

test('Nguồn uy tín: bảng lớp phủ mọi feed dựng sẵn của feed_intel.py và khớp định dạng khóa của thẻ', () => {
    const feedPy = read('backend', 'feed_intel.py');
    const jobs = feedPy.match(/jobs = \[([\s\S]*?)\n    \]/);
    assert.ok(jobs, 'không thấy danh sách jobs trong refresh_due');
    const builtIn = [...jobs[1].matchAll(/\("(\w+)", lambda/g)].map((m) => m[1]);
    // Mỗi feed dựng sẵn phải được quyết định trọng số một cách có chủ ý; thêm feed mới mà quên bảng này sẽ làm bài test đỏ.
    const decided = {
        et_open: ['emerging-botcc', 0.65], spamhaus: ['drop_v4', 0.6], cins: ['CINS Army', 0.4], blocklist: ['ssh', 0.4], tor: ['tor_exit', 0],
        stevenblack: ['adware/malware aggregate', 0.2], destroylist: ['phishing', 0.55], c2intel: ['c2', 0.65],
        threatbook_artex: ['c2', 0.65], threatbook_csai: ['c2', 0.65],
    };
    assert.deepStrictEqual([...builtIn].sort(), Object.keys(decided).sort(), 'feed dựng sẵn và bảng trọng số lệch nhau');
    for (const [id, [category, expected]] of Object.entries(decided)) {
        const signal = feedSignal(feeds(`${id} (${category})`));
        if (expected === 0) assert.strictEqual(signal.state, 'unknown', id);
        else { assert.strictEqual(signal.state, 'hit', id); near(signal.p, expected, id); }
    }
    // định dạng khóa và tên các dòng mà verdict.js đọc đúng là thứ backend sinh ra
    const query = read('backend', 'intel_query.py');
    assert.ok(query.includes('src = f"{src} ({cat})"'), 'khóa thẻ phải là "<nguồn> (<nhóm>)"');
    assert.ok(feedPy.includes('rows["Effective Confidence"]') && feedPy.includes('rows["Data Freshness"]'), 'tên dòng Effective Confidence / Data Freshness');
    assert.ok(feedPy.includes('f"{effective}/100 (base {base}, decayed over {age:g} days, half-life {half:g} days)"'), 'định dạng dòng suy giảm');
    assert.ok(feedPy.includes('"Stale: this local feed was not refreshed'), 'dòng quá hạn bắt đầu bằng "Stale"');
    assert.ok(query.includes('return {"matches": [], "note": "No local feed intelligence found."}'), 'dạng không khớp');
    for (const type of ['ip', 'domain']) assert.ok(query.includes(`futures["reputation_feeds"] = executor.submit(_query_reputation_feeds_${type}`), `backend phải đặt khóa reputation_feeds cho ${type}`);
});

test('app.js ghi nhận kết quả vào banner và index.html nạp verdict.js trước app.js', () => {
    const app = read('frontend', 'app.js');
    const render = app.match(/const renderResults = \(data, index = 0, existingWrapper = null\) => \{[\s\S]{0,900}/);
    assert.ok(render, 'không thấy renderResults');
    assert.match(render[0], /window\.MetisVerdict\?\.record\(wrapper, data\);/);
    assert.ok(render[0].indexOf('document.createElement(\'div\')') < render[0].indexOf('MetisVerdict'), 'record phải đứng sau khi wrapper đã có');
    const sub = app.match(/const rebuildResultSubNav = \(index, wrapper\) => \{[\s\S]*?\n    \};/);
    assert.ok(sub, 'không thấy rebuildResultSubNav');
    assert.match(sub[0], /inlineTabs\.style\.display = [^\n]*\n\s*updateVerdictBanner\(index, wrapper\);/, 'banner cập nhật ngay sau khi thanh tab đã dựng xong, trước khi kích hoạt tab');
    assert.match(app, /function updateVerdictBanner\(index, wrapper\) \{\s*try \{\s*const verdict = window\.MetisVerdict\?\.update\(wrapper, index\);\s*window\.MetisTriage\?\.sync\(wrapper, index, verdict\);\s*\} catch/, 'lỗi banner (hay phân tích AI) không được làm hỏng trang kết quả');
    const search = app.slice(app.indexOf('const fetchPromises = sourcesToFetch.map'));
    assert.ok(search.length > 100, 'không thấy fetchPromises của performSearch');
    assert.match(search, /window\.MetisVerdict\?\.record\(wrapper, \{ type: actualType, \[source\]: partialResult \}\);/, 'nguồn trả lỗi HTTP vẫn được ghi nhận');
    assert.match(search, /window\.MetisVerdict\?\.record\(wrapper, \{ type: actualType, \[source\]: \{ error: String\(\(e && e\.message\) \|\| e\) \} \}\);/, 'nguồn lỗi mạng vẫn được ghi nhận');
    const html = read('frontend', 'index.html');
    const at = html.indexOf('<script src="verdict.js"></script>');
    assert.ok(at > 0 && at < html.indexOf('<script src="app.js"></script>'));
    const css = read('frontend', 'styles.css');
    for (const level of Object.keys(V.LEVELS).filter((l) => l !== 'insufficient')) {
        assert.ok(css.includes(`.verdict-banner[data-level="${level}"]`), `CSS thiếu mức ${level}`);
    }
    assert.ok(css.includes('.verdict-signal[data-state="error"]'));
});

test('export-utils.js dùng data-verdict mà banner điền sẵn cho nút STIX', () => {
    const exportJs = read('frontend', 'export-utils.js');
    assert.match(exportJs, /normalizeVerdict\(anchor\.dataset && anchor\.dataset\.verdict\)/);
    for (const verdict of ['unknown', 'suspicious', 'malicious']) {
        assert.ok(exportJs.includes(`'${verdict}'`), `export-utils.js không nhận ${verdict}`);
    }
});
