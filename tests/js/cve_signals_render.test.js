'use strict';
// Khung "Tín hiệu khai thác" của tab PoC/KEV: renderCveSignals và các hàm phụ nằm trong closure DOMContentLoaded của app.js nên được trích ra theo mốc dòng
// rồi chạy với escapeHtml THẬT (thoát cả dấu nháy). Dạng dữ liệu lấy từ GET /api/cve/signals/<CVE> (backend/cve_signals.py, test ở tests/test_cve_signals.py).
// Điều cần giữ: nói đúng giai đoạn, không bao giờ biến "chưa hỏi được" thành "không có tín hiệu", không bao giờ để chuỗi từ nguồn ngoài thoát khỏi văn bản.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..', '..');
const lines = fs.readFileSync(path.join(ROOT, 'frontend', 'app.js'), 'utf8').split('\n');
const BACKEND = fs.readFileSync(path.join(ROOT, 'backend', 'cve_signals.py'), 'utf8');

function extract(header, closing) {
    const start = lines.findIndex((l) => l === header);
    assert.ok(start >= 0, `không thấy trong app.js: ${header}`);
    let end = start + 1;
    while (lines[end] !== closing) { end++; assert.ok(end < lines.length, `không thấy dòng đóng của: ${header}`); }
    return lines.slice(start, end + 1).join('\n');
}
const oneLine = (prefix) => {
    const found = lines.filter((l) => l.startsWith(prefix));
    assert.strictEqual(found.length, 1, `phải có đúng một dòng bắt đầu bằng: ${prefix}`);
    return found[0];
};

const SOURCE = [
    extract('function escapeHtml(str) {', '}'),
    extract('    const CVE_SIGNAL_STAGES = {', '    };'),
    extract('    const CVE_SIGNAL_EVIDENCE_LEVEL = {', '    };'),
    oneLine('    const cveSignalObj = '),
    oneLine('    const cveSignalCount = '),
    oneLine('    const cveSignalOwn = '),
    extract('    function cveSignalPercent(value) {', '    }'),
    extract('    function cveSignalLink(url, label) {', '    }'),
    extract('    function cveSignalEvidenceText(code, d) {', '    }'),
    extract('    function cveSignalSourceRows(d) {', '    }'),
    extract('    function renderCveSignals(data) {', '    }'),
].join('\n');
const api = new Function(`${SOURCE}\nreturn { renderCveSignals, cveSignalPercent, cveSignalLink, cveSignalEvidenceText, CVE_SIGNAL_STAGES, CVE_SIGNAL_EVIDENCE_LEVEL, escapeHtml };`)();
const render = api.renderCveSignals;

const has = (html, needle) => assert.ok(html.includes(needle), `thiếu: ${needle}\n${html}`);
const lacks = (html, needle) => assert.ok(!html.includes(needle), `thừa: ${needle}\n${html}`);
// Mỗi dòng nguồn: { label, state, text } đọc lại từ HTML.
const sourceRows = (html) => [...html.matchAll(/<div class="poc-signal-source is-(\w+)"><b>([^<]*)<\/b><span>(.*?)<\/span><\/div>/g)]
    .map((m) => ({ state: m[1], label: m[2], html: m[3], text: m[3].replace(/<[^>]*>/g, '') }));
const evidenceItems = (html) => [...html.matchAll(/<li class="is-(\w+)"><i class="[^"]*"><\/i><span>(.*?)<\/span><\/li>/g)].map((m) => ({ level: m[1], text: m[2].replace(/<[^>]*>/g, '') }));

const FULL = {
    cve: 'CVE-2024-3400', stage: 'zero_day_suspected', kev_lag_days: 0,
    evidence: ['kev', 'kev_at_disclosure', 'ransomware', 'ssvc_active', 'honeypot', 'poc_public', 'poc_sighting', 'vendor_exploit_note'],
    local: {
        loaded: true,
        kev: { date_added: '2024-04-12', due_date: '2024-04-19', ransomware: true, vendor: 'Palo Alto Networks', product: 'PAN-OS', name: 'PAN-OS Command Injection' },
        epss: { score: 0.99999, percentile: 1 }, pocs: { github: 40, nuclei: 2, metasploit: 1, exploit_db: 2, vulhub: 0, total: 45 }, published: '2024-04-12',
    },
    cve_services: {
        source: 'CVE Services', cve: 'CVE-2024-3400', url: 'https://www.cve.org/CVERecord?id=CVE-2024-3400', found: true, state: 'PUBLISHED', published: '2024-04-12', public: '2024-04-12',
        updated: '2025-10-21', ssvc: { exploitation: 'active', automatable: 'yes', technical_impact: 'total', assessed: '2024-04-17', version: '2.0.3' }, kev_added: '2024-04-12', vendor_exploit_notes: 1,
    },
    msrc: { source: 'Microsoft MSRC', cve: 'CVE-2024-3400', url: 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-3400', found: false, message: 'not a Microsoft-issued CVE' },
    circl: {
        source: 'CIRCL Vulnerability-Lookup', cve: 'CVE-2024-3400', url: 'https://vulnerability.circl.lu/vuln/CVE-2024-3400', found: true,
        exploited: { count: 160, latest: '2026-12-08', honeypot: true, latest_honeypot: '2026-12-08' }, proof_of_concept: { count: 77, latest: '2026-11-13' }, seen: { count: 175, latest: '2026-11-13' },
    },
    errors: {}, generated_at: '2026-12-13T08:00:00Z',
};
const clone = (value) => JSON.parse(JSON.stringify(value));
const NOTHING = {
    cve: 'CVE-2099-0001', stage: 'no_signal', kev_lag_days: null, evidence: [],
    local: { loaded: true, kev: null, epss: null, pocs: { github: 0, nuclei: 0, metasploit: 0, exploit_db: 0, vulhub: 0, total: 0 }, published: '' },
    cve_services: { found: false }, msrc: { found: false }, circl: { found: false }, errors: {}, generated_at: '2026-12-13T08:00:00Z',
};

// ── Giai đoạn ───────────────────────────────────────────────────────────────────

test('năm giai đoạn có tiêu đề, lớp màu, biểu tượng và lời giải thích riêng', () => {
    const stages = api.CVE_SIGNAL_STAGES;
    assert.deepStrictEqual(Object.keys(stages).sort(), ['n_day_exploited', 'n_day_poc', 'no_signal', 'unknown', 'zero_day_suspected']);
    assert.strictEqual(new Set(Object.values(stages).map((s) => s.cls)).size, 5, 'mỗi giai đoạn một lớp màu riêng');
    assert.strictEqual(new Set(Object.values(stages).map((s) => s.title)).size, 5);
    for (const [stage, meta] of Object.entries(stages)) {
        const html = render({ stage });
        has(html, `<div class="poc-signal-banner ${meta.cls}"><i class="${meta.icon}"></i>`);
        has(html, `<strong>${meta.title}</strong>`);
        has(html, `<span>${meta.hint}</span>`);
    }
});

// Bảng giai đoạn được ghim nguyên văn: lớp màu, biểu tượng và lời giải thích là thông điệp chính gửi tới người phân tích, nên đổi chúng phải là chủ ý (test trên so khớp với chính bảng nên không bắt được).
const EXPECTED_STAGES = {
    zero_day_suspected: {
        cls: 'is-zero-day', icon: 'fa-solid fa-skull-crossbones', title: 'Nghi zero-day: bị khai thác ngay khi công bố',
        hint: 'Bằng chứng khai thác xuất hiện cùng ngày công bố, trước đó hoặc trong vòng 7 ngày sau, nên nhiều khả năng kẻ tấn công đã biết lỗ hổng từ trước hoặc khai thác ngay khi có thông tin.',
    },
    n_day_exploited: {
        cls: 'is-exploited', icon: 'fa-solid fa-fire', title: 'n-day đang bị khai thác',
        hint: 'Lỗ hổng đã công bố và có bằng chứng bị khai thác ngoài thực tế. Cần vá hoặc giảm thiểu sớm.',
    },
    n_day_poc: {
        cls: 'is-poc', icon: 'fa-solid fa-bug', title: 'n-day có mã khai thác công khai',
        hint: 'Có mã khai thác công khai nhưng chưa nguồn nào xác nhận đã bị khai thác. Rủi ro tăng nhanh khi mã này được đưa vào công cụ tấn công.',
    },
    no_signal: {
        cls: 'is-none', icon: 'fa-regular fa-circle-check', title: 'Chưa thấy tín hiệu khai thác',
        hint: 'Các nguồn đã trả lời nhưng không thấy dấu hiệu khai thác hay mã khai thác công khai. Điều này không có nghĩa là an toàn.',
    },
    unknown: {
        cls: 'is-unknown', icon: 'fa-solid fa-circle-question', title: 'Không đủ dữ liệu để kết luận',
        hint: 'Không nguồn nào trả lời được và CVE này cũng không có trong dữ liệu cục bộ.',
    },
};

test('bảng giai đoạn đúng nguyên văn: lớp màu, biểu tượng, tiêu đề và lời giải thích', () => {
    assert.deepStrictEqual(api.CVE_SIGNAL_STAGES, EXPECTED_STAGES);
    assert.deepStrictEqual(api.CVE_SIGNAL_EVIDENCE_LEVEL, {
        kev: 'strong', kev_at_disclosure: 'strong', ransomware: 'strong', ssvc_active: 'strong', msrc_exploited: 'strong', msrc_at_release: 'strong', honeypot: 'strong',
        ssvc_poc: 'medium', msrc_disclosed: 'medium', poc_public: 'medium', vendor_exploit_note: 'medium', chatter_exploited: 'weak', poc_sighting: 'weak',
    });
});

test('mỗi giai đoạn, mức tin cậy và trạng thái nguồn đều có luật CSS riêng', () => {
    const css = fs.readFileSync(path.join(ROOT, 'frontend', 'styles.css'), 'utf8');
    for (const meta of Object.values(EXPECTED_STAGES)) assert.ok(css.includes(`.poc-signal-banner.${meta.cls} {`), `thiếu luật CSS của ${meta.cls}`);
    // strong dùng màu mặc định của dòng bằng chứng; medium và weak có luật riêng.
    for (const level of ['medium', 'weak']) assert.ok(css.includes(`.poc-signal-evidence li.is-${level}`), `thiếu luật CSS của mức ${level}`);
    for (const state of ['empty', 'error']) assert.ok(css.includes(`.poc-signal-source.is-${state} > span {`), `thiếu luật CSS của nguồn ${state}`);
    for (const rule of ['.poc-signals-bar {', '.poc-signals {', '.poc-signals[hidden] {', '.poc-signal-loading,', '.poc-signal-error {', '.poc-signal-banner {', '.poc-signal-evidence {', '.poc-signal-sources {', '.poc-signal-source {', '.poc-signal-note {']) {
        assert.ok(css.includes(rule), `thiếu luật CSS: ${rule}`);
    }
});

test('màu của từng giai đoạn: nghi zero-day màu nguy hiểm, không giai đoạn nào dùng màu xanh trấn an', () => {
    const css = fs.readFileSync(path.join(ROOT, 'frontend', 'styles.css'), 'utf8');
    const COLORS = { 'is-zero-day': 'var(--danger)', 'is-exploited': '#ff8c00', 'is-poc': 'var(--highlight)', 'is-none': 'var(--text-main)', 'is-unknown': 'var(--text-muted)' };
    assert.deepStrictEqual(Object.keys(COLORS).sort(), Object.values(EXPECTED_STAGES).map((meta) => meta.cls).sort(), 'bảng màu phải phủ đủ mọi giai đoạn');
    for (const [cls, color] of Object.entries(COLORS)) {
        const rule = css.match(new RegExp(`\\.poc-signal-banner\\.${cls} \\{([^}]*)\\}`));
        assert.ok(rule, `thiếu luật CSS của ${cls}`);
        assert.ok(rule[1].includes(` color: ${color};`), `${cls} phải dùng màu chữ ${color}`);
        assert.ok(!/46,\s*213,\s*115|var\(--success\)/.test(rule[1]), `${cls} không được tô xanh`);
    }
});

test('khóa trùng tên thuộc tính của Object (constructor, __proto__, toString...) không bị coi là giai đoạn hay mức bằng chứng', () => {
    for (const key of ['constructor', '__proto__', 'toString', 'hasOwnProperty', 'valueOf', 'isPrototypeOf']) {
        const html = render({ stage: key, evidence: [key], local: { loaded: true } });
        has(html, 'poc-signal-banner is-unknown');
        has(html, 'Không đủ dữ liệu để kết luận');
        has(html, '<li class="is-weak">');
        lacks(html, 'undefined');
        lacks(html, 'native code');
    }
});

test('tiêu đề nói đúng bản chất từng giai đoạn', () => {
    const title = (stage) => api.CVE_SIGNAL_STAGES[stage].title;
    assert.match(title('zero_day_suspected'), /^Nghi zero-day/);
    assert.match(title('n_day_exploited'), /^n-day đang bị khai thác/);
    assert.match(title('n_day_poc'), /mã khai thác công khai/);
    assert.match(title('no_signal'), /^Chưa thấy/);
    assert.match(api.CVE_SIGNAL_STAGES.zero_day_suspected.hint, /nhiều khả năng/, 'zero-day chỉ là nghi ngờ, không khẳng định');
});

test('"chưa thấy tín hiệu" nói rõ không có nghĩa là an toàn và không dùng màu xanh trấn an', () => {
    const html = render(NOTHING);
    has(html, 'Chưa thấy tín hiệu khai thác');
    has(html, 'không có nghĩa là an toàn');
    has(html, 'poc-signal-banner is-none');
    lacks(html, 'poc-signal-evidence');
    const css = fs.readFileSync(path.join(ROOT, 'frontend', 'styles.css'), 'utf8');
    const rule = css.match(/\.poc-signal-banner\.is-none \{([^}]*)\}/);
    assert.ok(rule, 'thiếu luật CSS của giai đoạn no_signal');
    assert.ok(!/46,\s*213,\s*115|var\(--success\)/.test(rule[1]), 'no_signal không được tô xanh (dễ hiểu nhầm là an toàn)');
});

test('giai đoạn lạ, thiếu hay dữ liệu hỏng đều rơi về "Không đủ dữ liệu" mà không ném lỗi', () => {
    for (const bad of [{ stage: 'bogus' }, { stage: '' }, { stage: 5 }, { stage: null }, { stage: ['zero_day_suspected'] }, {}, null, undefined, [], 'text', 5, true]) {
        const html = render(bad);
        has(html, 'Không đủ dữ liệu để kết luận');
        has(html, 'poc-signal-banner is-unknown');
    }
});

test('mọi mã giai đoạn và mã bằng chứng mà backend có thể trả đều có mặt trong giao diện', () => {
    const stages = new Set([...BACKEND.matchAll(/stage = "([a-z_]+)"/g)].map((m) => m[1]));
    assert.deepStrictEqual([...stages].sort(), Object.keys(api.CVE_SIGNAL_STAGES).sort(), 'giai đoạn của backend và giao diện lệch nhau');
    const codes = new Set([...BACKEND.matchAll(/evidence\.append\("([a-z_]+)"\)/g)].map((m) => m[1]));
    assert.ok(codes.size >= 13, `chỉ tìm thấy ${codes.size} mã bằng chứng trong backend`);
    assert.deepStrictEqual([...codes].sort(), Object.keys(api.CVE_SIGNAL_EVIDENCE_LEVEL).sort(), 'mã bằng chứng của backend và giao diện lệch nhau');
    for (const code of codes) {
        const text = api.cveSignalEvidenceText(code, FULL);
        assert.ok(text && text !== code, `mã ${code} chưa có câu mô tả`);
    }
});

// ── Bằng chứng ──────────────────────────────────────────────────────────────────

test('zero-day: mỗi dòng bằng chứng mang số liệu lấy từ chính tờ tín hiệu', () => {
    const items = evidenceItems(render(FULL));
    assert.strictEqual(items.length, 8);
    const text = items.map((i) => i.text);
    assert.strictEqual(text[0], 'Có trong danh mục KEV của CISA, thêm ngày 2024-04-12, hạn xử lý 2024-04-19 (Palo Alto Networks PAN-OS)');
    assert.strictEqual(text[1], 'KEV ghi nhận ngay trong ngày công bố');
    assert.strictEqual(text[2], 'CISA ghi nhận đã được dùng trong chiến dịch ransomware');
    assert.strictEqual(text[3], 'CISA SSVC: Exploitation = active (đang bị khai thác), Automatable = yes, Technical Impact = total');
    assert.strictEqual(text[4], 'Honeypot của Shadowserver đã thấy khai thác (qua CIRCL, gần nhất 2026-12-08)');
    assert.strictEqual(text[5], '45 liên kết mã khai thác công khai trong chỉ mục (GitHub 40, Nuclei 2, Metasploit 1, Exploit-DB 2)');
    assert.strictEqual(text[6], 'CIRCL có 77 báo cáo về PoC công khai (chưa kiểm chứng)');
    assert.strictEqual(text[7], 'Bản ghi CVE có ghi chú về khai thác của nhà cung cấp');
});

test('độ tin cậy của dòng bằng chứng: đã xác nhận, có cơ sở, lời đồn', () => {
    const level = (codes) => evidenceItems(render({ ...FULL, evidence: codes })).map((i) => i.level);
    assert.deepStrictEqual(level(['kev', 'honeypot', 'ssvc_active']), ['strong', 'strong', 'strong']);
    assert.deepStrictEqual(level(['poc_public', 'ssvc_poc', 'msrc_disclosed', 'vendor_exploit_note']), ['medium', 'medium', 'medium', 'medium']);
    assert.deepStrictEqual(level(['chatter_exploited', 'poc_sighting']), ['weak', 'weak']);
    const html = render({ ...FULL, evidence: ['chatter_exploited'], circl: { ...FULL.circl, exploited: { count: 500, latest: '2026-12-01', honeypot: false, latest_honeypot: '' } } });
    has(html, 'CIRCL có 500 báo cáo khai thác từ mạng xã hội hoặc kênh chat nhưng chưa có honeypot xác nhận (lời đồn, chưa kiểm chứng)');
    has(html, '<li class="is-weak"><i class="fa-regular fa-circle"></i>');
});

test('CISA SSVC mức poc và biểu tượng của từng mức tin cậy', () => {
    assert.strictEqual(api.cveSignalEvidenceText('ssvc_poc', FULL), 'CISA SSVC: Exploitation = poc (có mã khai thác công khai)');
    const html = render({ ...FULL, evidence: ['kev', 'ssvc_poc', 'poc_sighting'] });
    has(html, '<li class="is-strong"><i class="fa-solid fa-circle-check"></i>');
    has(html, '<li class="is-medium"><i class="fa-solid fa-circle-check"></i>');
    has(html, '<li class="is-weak"><i class="fa-regular fa-circle"></i>');
});

test('khoảng cách ngày vào KEV: cùng ngày, trước ngày công bố, sau vài ngày, không phải số nguyên', () => {
    const text = (lag) => api.cveSignalEvidenceText('kev_at_disclosure', { kev_lag_days: lag });
    assert.strictEqual(text(0), 'KEV ghi nhận ngay trong ngày công bố');
    assert.strictEqual(text(-3), 'KEV ghi nhận trước ngày công bố 3 ngày');
    assert.strictEqual(text(5), 'KEV ghi nhận chỉ 5 ngày sau khi công bố');
    for (const bad of [null, undefined, '5', 1.5, NaN, [], {}]) assert.strictEqual(text(bad), 'KEV được thêm sát ngày công bố');
});

test('KEV: lấy ngày từ CISA ADP khi danh mục cục bộ không có CVE này, và không in dấu phẩy thừa', () => {
    const d = clone(FULL);
    d.local.kev = null;
    d.cve_services.kev_added = '2024-04-13';
    assert.strictEqual(api.cveSignalEvidenceText('kev', d), 'Có trong danh mục KEV của CISA, thêm ngày 2024-04-13');
    d.cve_services.kev_added = '';
    assert.strictEqual(api.cveSignalEvidenceText('kev', d), 'Có trong danh mục KEV của CISA');
});

test('Microsoft: cờ khai thác, công bố công khai và cờ có từ bản phát hành đầu tiên', () => {
    const d = { msrc: { found: true, exploited: 'yes', publicly_disclosed: 'no', exploitability: 'Exploitation Detected', released: '2024-08-13', revised: '2024-08-13' } };
    assert.strictEqual(api.cveSignalEvidenceText('msrc_exploited', d), 'Microsoft ghi lỗ hổng đã bị khai thác (Exploitation Detected)');
    assert.strictEqual(api.cveSignalEvidenceText('msrc_at_release', d), 'Cờ của Microsoft đã có từ bản phát hành đầu tiên (2024-08-13) và chưa từng bị sửa');
    assert.strictEqual(api.cveSignalEvidenceText('msrc_disclosed', d), 'Microsoft ghi lỗ hổng đã được công bố công khai');
    assert.strictEqual(api.cveSignalEvidenceText('msrc_exploited', { msrc: { exploited: 'yes' } }), 'Microsoft ghi lỗ hổng đã bị khai thác');
});

test('PoC công khai: chỉ liệt kê nguồn có số lượng dương', () => {
    const text = (pocs) => api.cveSignalEvidenceText('poc_public', { local: { pocs } });
    assert.strictEqual(text({ github: 3, nuclei: 0, metasploit: 0, exploit_db: 0, vulhub: 0, total: 3 }), '3 liên kết mã khai thác công khai trong chỉ mục (GitHub 3)');
    assert.strictEqual(text({ total: 4, vulhub: 4 }), '4 liên kết mã khai thác công khai trong chỉ mục (Vulhub 4)');
    assert.strictEqual(text({ total: 2 }), '2 liên kết mã khai thác công khai trong chỉ mục');
});

test('số đếm và cờ sai kiểu về 0 hoặc "không", không bao giờ hiện chuỗi lạ', () => {
    const d = { local: { pocs: { github: '9', total: -4 } }, circl: { exploited: { count: '9', honeypot: 'yes' }, proof_of_concept: { count: 1.5 } } };
    assert.strictEqual(api.cveSignalEvidenceText('poc_public', d), '0 liên kết mã khai thác công khai trong chỉ mục');
    assert.match(api.cveSignalEvidenceText('chatter_exploited', d), /^CIRCL có 0 báo cáo/);
    assert.match(api.cveSignalEvidenceText('poc_sighting', d), /^CIRCL có 0 báo cáo/);
    const rows = sourceRows(render({ stage: 'no_signal', circl: { found: true, exploited: { count: '9', honeypot: 'yes' }, proof_of_concept: { count: -1 }, seen: { count: null } } }));
    assert.match(rows.find((r) => r.label === 'CIRCL').text, /^Khai thác 0 · PoC 0 · đã thấy 0$/);
});

test('tối đa 20 dòng bằng chứng; mã không phải chuỗi bị bỏ; mã lạ hiện nguyên văn đã thoát ở mức yếu', () => {
    const many = Array.from({ length: 30 }, () => 'kev');
    assert.strictEqual(evidenceItems(render({ ...FULL, evidence: many })).length, 20);
    assert.strictEqual(evidenceItems(render({ ...FULL, evidence: ['kev', 5, null, {}, ['x'], 'honeypot'] })).length, 2);
    const html = render({ ...FULL, evidence: ['<script>alert(1)</script>'] });
    has(html, '<li class="is-weak"><i class="fa-regular fa-circle"></i><span>&lt;script&gt;alert(1)&lt;/script&gt;</span></li>');
    for (const notList of ['kev', { 0: 'kev' }, 5, null]) lacks(render({ ...FULL, evidence: notList }), 'poc-signal-evidence');
});

// ── Nguồn ───────────────────────────────────────────────────────────────────────

test('bốn dòng nguồn: dữ liệu cục bộ, CISA, Microsoft, CIRCL, kèm liên kết https', () => {
    const rows = sourceRows(render(FULL));
    assert.deepStrictEqual(rows.map((r) => [r.label, r.state]), [['Dữ liệu cục bộ', 'ok'], ['CISA Vulnrichment', 'ok'], ['Microsoft MSRC', 'empty'], ['CIRCL', 'ok']]);
    assert.strictEqual(rows[0].text, 'Có trong KEV · EPSS 99.999% (phân vị 100) · 45 liên kết PoC');
    assert.strictEqual(rows[1].text, 'SSVC: Exploitation = active, Automatable = yes, Technical Impact = total · công bố 2024-04-12 · CVE.org');
    assert.strictEqual(rows[2].text, 'Không phải CVE do Microsoft phát hành.');
    assert.strictEqual(rows[3].text, 'Khai thác 160 (có honeypot), gần nhất 2026-12-08 · PoC 77 · đã thấy 175 · Vulnerability-Lookup');
    has(rows[1].html, '<a href="https://www.cve.org/CVERecord?id=CVE-2024-3400" target="_blank" rel="noopener noreferrer">CVE.org</a>');
    has(rows[3].html, '<a href="https://vulnerability.circl.lu/vuln/CVE-2024-3400" target="_blank" rel="noopener noreferrer">Vulnerability-Lookup</a>');
});

test('Microsoft có bản ghi: cờ có/không/chưa rõ, ngày phát hành, tiêu đề và liên kết', () => {
    const d = clone(NOTHING);
    d.msrc = { found: true, url: 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-38193', exploited: 'yes', publicly_disclosed: 'no', released: '2024-08-13', title: 'Windows AFD EoP' };
    const row = sourceRows(render(d)).find((r) => r.label === 'Microsoft MSRC');
    assert.strictEqual(row.state, 'ok');
    assert.strictEqual(row.text, 'Đã bị khai thác: có · đã công bố công khai: không · phát hành 2024-08-13 · Windows AFD EoP · Update Guide');
    d.msrc = { found: true, exploited: '', publicly_disclosed: 'maybe' };
    assert.strictEqual(sourceRows(render(d)).find((r) => r.label === 'Microsoft MSRC').text, 'Đã bị khai thác: chưa rõ · đã công bố công khai: chưa rõ');
});

test('nguồn đã trả lời nhưng không có bản ghi: trạng thái "trống", không phải lỗi', () => {
    const rows = sourceRows(render(NOTHING));
    assert.deepStrictEqual(rows.map((r) => [r.label, r.state, r.text]), [
        ['Dữ liệu cục bộ', 'ok', 'Không có trong KEV · chưa có EPSS · 0 liên kết PoC'],
        ['CISA Vulnrichment', 'empty', 'CVE này chưa có bản ghi công khai.'],
        ['Microsoft MSRC', 'empty', 'Không phải CVE do Microsoft phát hành.'],
        ['CIRCL', 'empty', 'Chưa có sighting nào.'],
    ]);
});

test('CISA có bản ghi nhưng chưa đánh giá SSVC', () => {
    const d = clone(NOTHING);
    d.cve_services = { found: true, ssvc: null, published: '2024-05-01', url: 'https://www.cve.org/CVERecord?id=CVE-2099-0001' };
    assert.strictEqual(sourceRows(render(d))[1].text, 'CISA chưa đánh giá SSVC cho CVE này · công bố 2024-05-01 · CVE.org');
});

test('SSVC thiếu một quyết định thì hiện dấu hỏi đúng chỗ thay vì để trống', () => {
    const text = (ssvc) => {
        const d = clone(NOTHING);
        d.cve_services = { found: true, ssvc, published: '', url: '' };
        return sourceRows(render(d))[1].text;
    };
    assert.strictEqual(text({ exploitation: 'none', automatable: 'no', technical_impact: 'partial' }), 'SSVC: Exploitation = none, Automatable = no, Technical Impact = partial');
    assert.strictEqual(text({ exploitation: '', automatable: 'no', technical_impact: 'partial' }), 'SSVC: Exploitation = ?, Automatable = no, Technical Impact = partial');
    assert.strictEqual(text({ exploitation: 'none', automatable: '', technical_impact: 'partial' }), 'SSVC: Exploitation = none, Automatable = ?, Technical Impact = partial');
    assert.strictEqual(text({ exploitation: 'none', automatable: 'no', technical_impact: '' }), 'SSVC: Exploitation = none, Automatable = no, Technical Impact = ?');
});

test('nguồn không hỏi được hiện là LỖI kèm lý do, không bị ghi nhầm thành "không có tín hiệu"', () => {
    const d = clone(NOTHING);
    d.cve_services = null; d.msrc = null; d.circl = null;
    d.errors = { cve_services: 'CVE Services: timed out', msrc: 'Microsoft MSRC: provider error (503)', circl: 'CIRCL Vulnerability-Lookup: rate limited (429)' };
    d.stage = 'unknown';
    const html = render(d);
    const rows = sourceRows(html);
    assert.deepStrictEqual(rows.map((r) => [r.label, r.state, r.text]), [
        ['Dữ liệu cục bộ', 'ok', 'Không có trong KEV · chưa có EPSS · 0 liên kết PoC'],
        ['CISA Vulnrichment', 'error', 'CVE Services: timed out'],
        ['Microsoft MSRC', 'error', 'Microsoft MSRC: provider error (503)'],
        ['CIRCL', 'error', 'CIRCL Vulnerability-Lookup: rate limited (429)'],
    ]);
    lacks(html, 'Chưa có sighting nào');
    lacks(html, 'Không phải CVE do Microsoft phát hành');
    has(html, 'Không đủ dữ liệu để kết luận');
});

test('nguồn vắng mặt mà không có lỗi đi kèm: "Không có dữ liệu", không ném lỗi', () => {
    const rows = sourceRows(render({ stage: 'unknown', local: { loaded: true, pocs: {} } }));
    assert.deepStrictEqual(rows.slice(1).map((r) => [r.label, r.state, r.text]),
        [['CISA Vulnrichment', 'empty', 'Không có dữ liệu.'], ['Microsoft MSRC', 'empty', 'Không có dữ liệu.'], ['CIRCL', 'empty', 'Không có dữ liệu.']]);
});

test('chỉ mục PoC/KEV cục bộ chưa nạp thì nói rõ, không in "Không có trong KEV"', () => {
    const rows = sourceRows(render({ stage: 'unknown', local: { loaded: false, kev: null, epss: null, pocs: {} } }));
    assert.deepStrictEqual([rows[0].label, rows[0].state, rows[0].text], ['Dữ liệu cục bộ', 'empty', 'Chỉ mục PoC và KEV chưa được nạp.']);
    const none = sourceRows(render({ stage: 'unknown' }))[0];
    assert.deepStrictEqual([none.state, none.text], ['empty', 'Chỉ mục PoC và KEV chưa được nạp.']);
});

test('EPSS hiển thị bằng phần trăm, số ngoài [0, 1] hoặc sai kiểu bị bỏ', () => {
    const pct = api.cveSignalPercent;
    assert.strictEqual(pct(0.99999), '99.999%');
    assert.strictEqual(pct(1), '100%');
    assert.strictEqual(pct(0.5), '50%');
    assert.strictEqual(pct(0), '0%');
    assert.strictEqual(pct(0.00043), '0.043%');
    assert.strictEqual(pct(0.123456), '12.346%', 'làm tròn đến 3 chữ số thập phân');
    assert.strictEqual(pct(0.000004), '0%', 'nhỏ hơn 0.001% thì không in số 0 thừa');
    assert.strictEqual(pct(0.2), '20%');
    assert.strictEqual(pct(0.1), '10%');
    for (const bad of [-0.1, 1.5, NaN, Infinity, '0.5', null, undefined, true, [], {}]) assert.strictEqual(pct(bad), '', String(bad));
    const row = (epss) => sourceRows(render({ stage: 'no_signal', local: { loaded: true, kev: null, epss, pocs: { total: 0 } } }))[0].text;
    assert.strictEqual(row({ score: 0.25, percentile: 0.9 }), 'Không có trong KEV · EPSS 25% (phân vị 90) · 0 liên kết PoC');
    assert.strictEqual(row({ score: 0.25, percentile: 7 }), 'Không có trong KEV · EPSS 25% · 0 liên kết PoC');
    assert.strictEqual(row({ score: 7 }), 'Không có trong KEV · chưa có EPSS · 0 liên kết PoC');
});

// ── An toàn ─────────────────────────────────────────────────────────────────────

const EVIL = '<img src=x onerror="window.__pwned=1">"\'&<script>alert(1)</script>';

test('mọi chuỗi từ nguồn ngoài đều bị thoát, không có thẻ HTML lạ lọt vào', () => {
    const d = clone(FULL);
    Object.assign(d.local.kev, { vendor: EVIL, product: EVIL, due_date: EVIL, date_added: EVIL });
    Object.assign(d.cve_services, { published: EVIL, kev_added: EVIL, url: `https://www.cve.org/x?q="${EVIL}` });
    Object.assign(d.cve_services.ssvc, { exploitation: EVIL, automatable: EVIL, technical_impact: EVIL });
    d.msrc = { found: true, exploited: 'yes', publicly_disclosed: 'yes', exploitability: EVIL, released: EVIL, title: EVIL, url: 'https://msrc.microsoft.com/x' };
    Object.assign(d.circl.exploited, { latest: EVIL, latest_honeypot: EVIL });
    d.errors = { circl: EVIL };
    d.generated_at = EVIL;
    d.error = EVIL;
    d.evidence = [...d.evidence, 'msrc_exploited', 'msrc_at_release', EVIL];
    const html = render(d);
    assert.ok(!/<img|<script|<svg|<iframe/i.test(html), `thẻ lạ lọt vào:\n${html}`);
    assert.ok(!/onerror="/.test(html), 'dấu nháy kép chưa được thoát');
    has(html, '&lt;img src=x onerror=&quot;window.__pwned=1&quot;&gt;');
    // Mọi thẻ <a> chỉ có đúng ba thuộc tính cố định.
    for (const tag of html.match(/<a\b[^>]*>/g) || []) assert.match(tag, /^<a href="https:\/\/[^"]*" target="_blank" rel="noopener noreferrer">$/, tag);
});

test('liên kết chỉ nhận https; scheme khác, địa chỉ tương đối và kiểu sai bị bỏ cả liên kết', () => {
    const link = api.cveSignalLink;
    assert.strictEqual(link('https://www.cve.org/CVERecord?id=CVE-2024-3400', 'CVE.org'), '<a href="https://www.cve.org/CVERecord?id=CVE-2024-3400" target="_blank" rel="noopener noreferrer">CVE.org</a>');
    for (const bad of ['javascript:alert(1)', 'JAVASCRIPT:alert(1)', 'http://www.cve.org/x', 'data:text/html,x', '//evil.example/x', '/api/x', 'ftp://x/y', ' https://x', '', null, undefined, 5, {}, ['https://x']]) {
        assert.strictEqual(link(bad, 'x'), '', String(bad));
    }
});

test('dấu nháy trong địa chỉ không thoát khỏi thuộc tính href', () => {
    const html = api.cveSignalLink('https://x.example/" onmouseover="alert(1)', 'x');
    has(html, 'href="https://x.example/&quot; onmouseover=&quot;alert(1)"');
    assert.strictEqual((html.match(/"/g) || []).length, 6, 'ba thuộc tính cố định, không có dấu nháy thừa');
});

test('không bao giờ in undefined, null, NaN hay [object Object], kể cả khi dữ liệu thiếu từng phần', () => {
    const partials = [
        {}, { stage: 'zero_day_suspected', evidence: ['kev', 'kev_at_disclosure', 'ssvc_active', 'msrc_exploited', 'msrc_at_release', 'honeypot', 'poc_public', 'poc_sighting', 'chatter_exploited'] },
        { stage: 'n_day_exploited', evidence: ['kev'], local: { loaded: true, kev: {} }, cve_services: { found: true }, msrc: { found: true }, circl: { found: true } },
        { stage: 'n_day_poc', evidence: ['poc_public'], local: { loaded: true, pocs: null, epss: 'x' }, errors: { msrc: null } },
        { stage: 'no_signal', local: null, cve_services: [], msrc: 'x', circl: 5, errors: [] },
        { ...FULL, kev_lag_days: 'abc', generated_at: null, error: null },
    ];
    for (const payload of partials) {
        const html = render(payload);
        for (const bad of ['undefined', 'null', 'NaN', '[object', 'Infinity']) lacks(html, bad);
    }
});

test('luôn có lời nhắc đây là suy luận; ngày cập nhật chỉ hiện khi có', () => {
    const note = 'Kết luận là suy luận từ ngày tháng và dữ liệu công khai, không phải đánh giá rủi ro cho môi trường của bạn.';
    has(render({}), `<div class="poc-signal-note">${note}</div>`);
    has(render(FULL), `${note} Cập nhật 2026-12-13T08:00:00Z.</div>`);
});

test('lỗi cấp tờ tín hiệu hiện đầu khung nhưng giao diện vẫn dựng đủ', () => {
    const html = render({ error: 'A valid CVE id such as CVE-2024-3400 is required.' });
    assert.ok(html.startsWith('<div class="poc-signal-error"><i class="fa-solid fa-triangle-exclamation"></i> A valid CVE id'), html.slice(0, 160));
    has(html, 'poc-signal-banner is-unknown');
});

test('khối lỗi cấp tờ chỉ hiện khi có một chuỗi không rỗng', () => {
    for (const notAMessage of ['', 0, 5, true, {}, ['x'], null, undefined]) lacks(render({ error: notAMessage }), 'poc-signal-error');
    has(render({ error: 'x' }), '<div class="poc-signal-error">');
});
