/*
 * Tra cứu nhiều IOC cùng lúc.
 *
 * Nút "Nhiều IOC" cạnh ô tìm kiếm mở một hộp thoại: dán danh sách (mỗi dòng một giá trị, hoặc phân tách bằng dấu phẩy/khoảng trắng),
 * Metis tách, khôi phục IOC bị "defang" (hxxp://evil[.]com), loại trùng, phân loại (IP, tên miền, URL, hash) rồi tra cứu từng IOC và
 * hiện một bảng đánh giá. Đây là bước sàng lọc: muốn đọc chi tiết một IOC thì mở nó trong màn tìm kiếm thường.
 *
 * Mỗi IOC chỉ được hỏi những nguồn mà tóm tắt đánh giá (verdict.js) hiểu được, qua cùng API `POST /api/query/{loại}` như tra cứu đơn lẻ,
 * mỗi nguồn một yêu cầu để một nguồn chậm hay lỗi không chặn các nguồn khác. Chỉ dùng nguồn có khóa/truy cập và còn được chọn ở màn tìm kiếm.
 * Kết quả đi qua cùng MetisVerdict.compute (kèm ngữ cảnh warninglist) nên nhãn giống banner của tra cứu đơn lẻ; cột "Mạng" là sighting.
 *
 * Giới hạn: tối đa 50 IOC mỗi lần, 2 IOC tra cứu song song, hủy được giữa chừng. Đóng hộp thoại không dừng tra cứu: mở lại sẽ thấy tiến độ.
 * Mọi chuỗi do người dùng hay máy chủ cung cấp chỉ đi vào textContent/thuộc tính, không bao giờ vào HTML.
 * Xuất CSV (chống chèn công thức) và STIX 2.1 (qua MetisExport) cho các dòng đã có kết quả.
 *
 * Phần logic thuần (parseList, toCsv, sortRows, runPool...) được kiểm thử bằng `node --test`; phần DOM chạy trên Chromium thật.
 * Phụ thuộc lúc chạy: window.MetisBridge (app.js: phân loại, chuẩn hóa, khóa API, danh sách nguồn), MetisVerdict, MetisWarninglist,
 * MetisSighting và MetisExport; ba mô-đun sau chỉ là phần bổ sung, thiếu thì cột/ngữ cảnh tương ứng bị bỏ qua.
 */
(function () {
    'use strict';

    const API_BASE = window.location.protocol === 'file:' ? 'http://127.0.0.1:9999' : window.location.origin;
    const TYPES = ['ip', 'domain', 'url', 'hash'];
    const TYPE_LABELS = { ip: 'IP', domain: 'Tên miền', url: 'URL', hash: 'Hash' };
    const MAX_ITEMS = 50;
    const MAX_INPUT_CHARS = 200000; // dán quá dài thì chỉ đọc phần đầu
    const MAX_TOKENS = 5000; // số mục tối đa được phân loại, chặn treo trình duyệt khi dán cả một tệp lớn
    const MAX_TOKEN_LENGTH = 2048;
    const MAX_SKIPPED_KEPT = 100;
    const SKIPPED_SHOWN = 20;
    const CONCURRENCY = 2; // số IOC tra cứu cùng lúc; mỗi IOC lại hỏi song song các nguồn của nó
    const CONTEXT_WAIT_MS = 1500; // chờ warninglist tối đa từng này trước khi chấm điểm mà không có ngữ cảnh
    const PREVIEW_DELAY_MS = 150;
    const JSON_HEADERS = { 'Content-Type': 'application/json' };
    const STIX_SOURCE_NAME = 'Metis bulk lookup';

    const hasOwn = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);
    const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

    function clip(value, max) {
        const s = String(value === null || value === undefined ? '' : value).replace(/\s+/g, ' ').trim();
        return s.length > max ? `${s.slice(0, max - 1)}…` : s;
    }

    // ── Tách và phân loại ─────────────────────────────────────────────────────

    const OPENERS = { '<': '>', '(': ')', '[': ']', '{': '}' };
    const CLOSERS = { '>': '<', ')': '(', ']': '[', '}': '{' };
    const SCHEME = '(?:hxxps?|https?|ftp)(?::|\\[:\\])\\/\\/';
    const URL_AT_START = new RegExp(`^[^A-Za-z0-9]{0,3}${SCHEME}`, 'i');
    // URL có thể chứa dấu phẩy/chấm phẩy/gạch đứng nên chỉ tách ở dấu đó khi ngay sau là một URL khác.
    const URL_BEFORE_NEXT_URL = new RegExp(`[,;|]+(?=[^A-Za-z0-9]{0,3}${SCHEME})`, 'i');
    const HASH_LABEL = /^(?:md5|sha-?1|sha-?256|sha-?384|sha-?512|hash)\s*[:=]\s*/i;

    const countOf = (text, ch) => text.split(ch).length - 1;

    // Một dòng là danh sách phân tách bằng khoảng trắng, dấu phẩy, chấm phẩy hay gạch đứng (CSV, bảng dán từ báo cáo).
    function splitLine(line) {
        const pieces = [];
        for (const word of String(line).split(/\s+/)) {
            if (!word) continue;
            const parts = URL_AT_START.test(word) ? word.split(URL_BEFORE_NEXT_URL) : word.split(/[,;|]+/);
            for (const part of parts) if (part) pieces.push(part);
        }
        return pieces;
    }

    // Bỏ dấu nháy, cặp ngoặc bao ngoài, ngoặc thừa và dấu câu ở hai đầu ("(evil.com)." -> evil.com); giữ nguyên [.] nằm giữa mục.
    function cleanToken(piece) {
        let t = String(piece).trim();
        for (let i = 0; i < 8 && t; i++) {
            const before = t;
            t = t.replace(/^[,;|"'`]+/, '').replace(/[.,;|!?"'`]+$/, '');
            const first = t[0];
            const last = t[t.length - 1];
            if (t.length > 1 && OPENERS[first] && OPENERS[first] === last) t = t.slice(1, -1);
            else if (CLOSERS[last] && countOf(t, last) > countOf(t, CLOSERS[last])) t = t.slice(0, -1);
            else if (OPENERS[first] && countOf(t, first) > countOf(t, OPENERS[first])) t = t.slice(1);
            t = t.trim();
            if (t === before) break;
        }
        return t.replace(HASH_LABEL, '');
    }

    /**
     * Tách danh sách dán vào thành các IOC hợp lệ, không trùng, theo thứ tự xuất hiện.
     * @param {string} text
     * @param {{classify: function(string): {type: string, value: string}, normalize: function(string, string): string}} deps
     *        classify/normalize là MetisBridge.classify/requestValue: cùng cách phân loại và chuẩn hóa như ô tìm kiếm.
     * @param {{limit?: number}} [options]
     */
    function parseList(text, deps, options) {
        const limit = options && Number.isInteger(options.limit) && options.limit > 0 ? options.limit : MAX_ITEMS;
        // Ký tự rộng bằng không (và BOM) hay đi kèm khi sao chép từ trang web hay tệp CSV, làm hỏng việc phân loại mà không nhìn thấy được.
        const source = String(text === null || text === undefined ? '' : text).replace(/[\u200b-\u200d\u2060\ufeff]/g, '');
        const out = {
            items: [], counts: { ip: 0, domain: 0, url: 0, hash: 0 }, duplicates: 0,
            skipped: [], skippedCount: 0, truncated: 0, clipped: source.length > MAX_INPUT_CHARS,
        };
        const seen = new Set();
        const skip = (raw, reason) => {
            out.skippedCount += 1;
            if (out.skipped.length < MAX_SKIPPED_KEPT) out.skipped.push({ raw: clip(raw, 80), reason });
        };

        let tokens = 0;
        let stop = false;
        const lines = (out.clipped ? source.slice(0, MAX_INPUT_CHARS) : source).split(/\r\n|\r|\n/);
        for (const line of lines) {
            if (stop) break;
            // Chú thích: cả dòng bắt đầu bằng # hoặc //, hoặc phần sau " #" / " //" ở cuối dòng ("1.2.3.4 # máy chủ C2").
            // Dấu # hay // dính liền với giá trị (URL, fragment) không bị coi là chú thích.
            const trimmed = line.replace(/\s(?:#|\/\/).*$/, '').trim();
            if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) continue;
            for (const piece of splitLine(trimmed)) {
                const token = cleanToken(piece);
                if (!token || !/[A-Za-z0-9]/.test(token)) continue; // gạch đầu dòng, dấu phân cách trần...
                if (++tokens > MAX_TOKENS) { out.clipped = true; stop = true; break; }
                if (token.length > MAX_TOKEN_LENGTH) { skip(token, 'too_long'); continue; }

                let classified = null;
                try { classified = deps.classify(token); } catch (_) { classified = null; }
                const type = classified && typeof classified.type === 'string' ? classified.type : '';
                if (!TYPES.includes(type)) { skip(token, type === 'infra' ? 'infra' : 'unsupported'); continue; }

                let value = '';
                try { value = String(deps.normalize(type, classified.value) || '').trim(); } catch (_) { value = ''; }
                if (type === 'hash') value = value.toLowerCase();
                if (!value) { skip(token, 'invalid'); continue; }

                const key = `${type}\u0000${value}`;
                if (seen.has(key)) { out.duplicates += 1; continue; }
                seen.add(key);
                if (out.items.length >= limit) { out.truncated += 1; continue; }
                out.items.push({ type, value, raw: clip(token, 200) });
                out.counts[type] += 1;
            }
        }
        return out;
    }

    // ── Nhãn, thứ hạng, sắp xếp ───────────────────────────────────────────────

    const EXTRA_LABELS = { pending: 'Chờ', running: 'Đang tra cứu…', cancelled: 'Đã hủy', nosource: 'Không có nguồn', nodata: 'Không có dữ liệu' };
    const SKIP_REASONS = {
        unsupported: 'không phải IP, tên miền, URL hay hash',
        infra: 'ASN/CIDR/bộ lọc hạ tầng: chưa hỗ trợ ở đây',
        invalid: 'không chuẩn hóa được',
        too_long: 'quá dài',
    };
    // Từ nguy hiểm nhất tới ít cần chú ý nhất; "không đủ dữ liệu" đứng trước "chưa thấy dấu hiệu" vì cần người xem lại.
    const RANK = {
        malicious: 0, suspicious: 1, weak: 2, insufficient: 3, clear: 4, benign_likely: 5,
        nodata: 6, nosource: 6, cancelled: 7, running: 8, pending: 9,
    };

    // Mức hiển thị của một dòng: mức của verdict khi đã xong, nếu không thì trạng thái xử lý.
    function levelOf(row) {
        if (row.status === 'done') return row.verdict ? row.verdict.level : (row.noSources ? 'nosource' : 'nodata');
        return row.status;
    }

    function labelOf(level) {
        const levels = window.MetisVerdict && window.MetisVerdict.LEVELS;
        if (levels && hasOwn(levels, level)) return levels[level];
        return hasOwn(EXTRA_LABELS, level) ? EXTRA_LABELS[level] : String(level);
    }

    // 'input': thứ tự nhập; 'severity': độc hại trước, cùng mức thì điểm cao trước, rồi theo thứ tự nhập.
    function sortRows(rows, mode) {
        const list = rows.slice();
        if (mode !== 'severity') return list.sort((a, b) => a.index - b.index);
        const rank = (row) => (hasOwn(RANK, levelOf(row)) ? RANK[levelOf(row)] : 99);
        const score = (row) => (row.verdict ? row.verdict.score : 0);
        return list.sort((a, b) => (rank(a) - rank(b)) || (score(b) - score(a)) || (a.index - b.index));
    }

    function failedSources(row) {
        return row.verdict ? row.verdict.signals.filter((s) => s.state === 'error') : [];
    }

    function tally(rows) {
        const t = { total: rows.length, done: 0, cancelled: 0, running: 0, pending: 0, malicious: 0, suspicious: 0, withErrors: 0 };
        for (const row of rows) {
            if (row.status === 'done') {
                t.done += 1;
                const level = levelOf(row);
                if (level === 'malicious') t.malicious += 1;
                if (level === 'suspicious') t.suspicious += 1;
                if (failedSources(row).length) t.withErrors += 1;
            } else if (hasOwn(t, row.status)) {
                t[row.status] += 1;
            }
        }
        return t;
    }

    // ── CSV ───────────────────────────────────────────────────────────────────

    const CSV_COLUMNS = ['ioc', 'type', 'verdict', 'verdict_label', 'score', 'sources_answered', 'sources_total', 'sources_failed',
        'seen_in_network', 'last_seen_in_network', 'summary'];

    // Excel/Sheets chạy ô bắt đầu bằng = + - @ (hoặc tab/CR) như công thức: thêm dấu ' phía trước để nó chỉ là chữ.
    function csvCell(value) {
        let s = value === null || value === undefined ? '' : String(value);
        if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
        return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
    }

    function recordOf(row) {
        const v = row.verdict;
        const seen = row.sighting;
        const level = levelOf(row);
        return {
            ioc: row.value,
            type: row.type,
            verdict: level,
            verdict_label: labelOf(level),
            score: v ? v.score.toFixed(2) : '',
            sources_answered: v ? v.observed : '',
            sources_total: v ? v.total : '',
            sources_failed: v ? failedSources(row).length : '',
            seen_in_network: seen ? seen.count : '',
            last_seen_in_network: seen && seen.last_seen ? seen.last_seen : '',
            summary: v ? v.summary : '',
        };
    }

    // Dòng ngăn cách CRLF theo RFC 4180; BOM UTF-8 do nơi lưu tệp thêm vào để Excel đọc đúng tiếng Việt.
    function toCsv(rows) {
        const lines = [CSV_COLUMNS.join(',')];
        for (const row of rows) {
            const record = recordOf(row);
            lines.push(CSV_COLUMNS.map((name) => csvCell(record[name])).join(','));
        }
        return `${lines.join('\r\n')}\r\n`;
    }

    // ── Hàng đợi ──────────────────────────────────────────────────────────────

    /**
     * Chạy worker(item, index) cho từng phần tử, tối đa `concurrency` việc cùng lúc, theo thứ tự. Khi signal bị hủy thì không bắt đầu
     * việc mới (việc đang chạy tự xử lý signal). Một worker ném lỗi không dừng các việc còn lại: lỗi được gom và trả về.
     * @returns {Promise<Array<{index: number, error: *}>>}
     */
    async function runPool(items, worker, options) {
        const concurrency = Math.max(1, Math.floor((options && options.concurrency) || 1));
        const signal = options && options.signal;
        const errors = [];
        let next = 0;
        const runner = async () => {
            while (next < items.length && !(signal && signal.aborted)) {
                const index = next;
                next += 1;
                try {
                    await worker(items[index], index);
                } catch (error) {
                    errors.push({ index, error });
                }
            }
        };
        await Promise.all(Array.from({ length: Math.min(concurrency, items.length) }, runner));
        return errors;
    }

    function withTimeout(promise, ms) {
        let timer = null;
        const timeout = new Promise((resolve) => { timer = setTimeout(() => resolve(null), ms); });
        return Promise.race([Promise.resolve(promise).catch(() => null), timeout]).then((value) => {
            clearTimeout(timer);
            return value;
        });
    }

    // ── Tra cứu một IOC ───────────────────────────────────────────────────────

    async function readDetail(resp) {
        try {
            const data = await resp.json();
            return data && typeof data.detail === 'string' ? clip(data.detail, 200) : '';
        } catch (_) {
            return '';
        }
    }

    // Kết quả của một nguồn: dữ liệu của nguồn, {error} khi lỗi, hoặc null khi bị hủy hay máy chủ bỏ qua nguồn (ví dụ thiếu khóa).
    async function querySource(row, sourceId, run) {
        const body = Object.assign({ indicator: row.value, type: row.type }, run.keys, { sources: [sourceId] });
        try {
            const resp = await fetch(`${API_BASE}/api/query/${row.type}`, {
                method: 'POST', headers: JSON_HEADERS, body: JSON.stringify(body), signal: run.controller.signal,
            });
            if (resp.status === 401) {
                // Phiên đăng nhập hết hạn thì mọi yêu cầu sau cũng 401: tra tiếp chỉ tạo ra bảng toàn lỗi, nên dừng cả đợt và báo rõ.
                run.authExpired = true;
                run.controller.abort();
                return null;
            }
            if (!resp.ok) return { error: (await readDetail(resp)) || `HTTP ${resp.status}` };
            const data = await resp.json();
            if (isObject(data) && hasOwn(data, sourceId) && data[sourceId] !== null && data[sourceId] !== undefined) return data[sourceId];
            return null;
        } catch (err) {
            if (run.controller.signal.aborted) return null;
            return { error: clip(err && err.message ? err.message : err, 200) };
        }
    }

    function computeVerdict(type, results, entry) {
        const verdict = window.MetisVerdict;
        if (!verdict || typeof verdict.compute !== 'function') return null;
        let context = { benign: [], info: [], suppressed: [] };
        const warninglist = window.MetisWarninglist;
        if (entry && warninglist && typeof warninglist.toContext === 'function') {
            try { context = warninglist.toContext(entry); } catch (_) { /* ngữ cảnh chỉ là phần bổ sung */ }
        }
        try {
            return verdict.compute(results, {
                type, benignContext: context.benign, infoContext: context.info, suppressedContext: context.suppressed,
            });
        } catch (_) {
            return null;
        }
    }

    async function lookupOne(row, run) {
        row.status = 'running';
        run.onChange(row);
        const sources = run.sources[row.type] || [];
        row.noSources = sources.length === 0;
        const results = { type: row.type };
        await Promise.all(sources.map(async (source) => {
            const data = await querySource(row, source.id, run);
            if (data !== null) results[source.id] = data;
        }));
        if (run.controller.signal.aborted) {
            row.status = 'cancelled';
            run.onChange(row);
            return;
        }
        const entry = await withTimeout(run.contexts.get(row.index), CONTEXT_WAIT_MS);
        if (run.controller.signal.aborted) {
            row.status = 'cancelled';
            run.onChange(row);
            return;
        }
        row.verdict = computeVerdict(row.type, results, entry);
        row.status = 'done';
        run.onChange(row);
    }

    // ── Trạng thái và giao diện ───────────────────────────────────────────────

    const state = {
        phase: 'idle', // idle | running | finished
        rows: [],
        run: null,
        sort: 'input',
        userSorted: false,
    };
    let ui = null;
    let previewTimer = null;
    let lastParse = null;

    function bridge() {
        return window.MetisBridge || null;
    }

    // Lý do chưa thể tra cứu, hoặc '' nếu đủ điều kiện.
    function dependencyProblem() {
        const b = bridge();
        if (!b || typeof b.classify !== 'function' || typeof b.requestValue !== 'function' || typeof b.keys !== 'function'
            || typeof b.sourcesFor !== 'function' || typeof b.openInSearch !== 'function') {
            return 'Chưa sẵn sàng: màn tìm kiếm chưa nạp xong. Hãy tải lại trang.';
        }
        const v = window.MetisVerdict;
        if (!v || typeof v.compute !== 'function' || !Array.isArray(v.providers)) {
            return 'Chưa sẵn sàng: thiếu mô-đun đánh giá. Hãy tải lại trang.';
        }
        return '';
    }

    // Nguồn dùng cho một loại IOC: nguồn dùng được ở màn tìm kiếm ∩ nguồn tham gia đánh giá của loại đó.
    function usableSources(type) {
        const v = window.MetisVerdict;
        const providerIds = new Set((v && Array.isArray(v.providers) ? v.providers : [])
            .filter((p) => Array.isArray(p.types) && p.types.includes(type)).map((p) => p.id));
        let available = [];
        try { available = bridge().sourcesFor(type) || []; } catch (_) { available = []; }
        return available.filter((src) => src && providerIds.has(src.id)).map((src) => ({ id: src.id, label: src.label || src.id }));
    }

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = text;
        return node;
    }

    function control(tag, role, text, className) {
        const node = el(tag, className || '', text);
        node.dataset.role = role;
        if (tag === 'button') node.type = 'button';
        return node;
    }

    function selectOf(role, options, selected) {
        const select = control('select', role, null, 'bulk-select');
        for (const [value, label] of options) {
            const option = document.createElement('option');
            option.value = value;
            option.textContent = label;
            select.appendChild(option);
        }
        select.value = selected;
        return select;
    }

    function field(label, node) {
        const wrap = el('label', 'bulk-field');
        wrap.append(el('span', null, label), node);
        return wrap;
    }

    function buildDialog() {
        const dialog = el('dialog', 'bulk-dialog');
        dialog.setAttribute('aria-labelledby', 'bulk-title');

        const title = el('h2', 'bulk-title', 'Tra cứu nhiều IOC');
        title.id = 'bulk-title';
        const close = control('button', 'close', '×', 'bulk-close');
        close.setAttribute('aria-label', 'Đóng');
        const header = el('div', 'bulk-header');
        header.append(title, close);

        const intro = el('p', 'bulk-intro',
            `Dán tối đa ${MAX_ITEMS} IOC: IP, tên miền, URL hoặc hash. Mỗi dòng một giá trị hoặc phân tách bằng dấu phẩy/khoảng trắng; `
            + 'dạng hxxp://evil[.]com được tự khôi phục, giá trị trùng được gộp.');
        const label = el('label', 'bulk-label', 'Danh sách IOC');
        label.htmlFor = 'bulk-text';
        const text = control('textarea', 'text', null, 'bulk-text');
        text.id = 'bulk-text';
        text.rows = 7;
        text.spellcheck = false;
        text.setAttribute('autocomplete', 'off');
        text.setAttribute('autocapitalize', 'off');
        text.placeholder = '203.0.113.9\nevil[.]example\nhxxps://bad[.]example/payload.bin\n44d88612fea8a8f36de82e1278abb02f';
        text.setAttribute('aria-describedby', 'bulk-preview');
        const preview = control('div', 'preview', null, 'bulk-preview');
        preview.id = 'bulk-preview';
        preview.setAttribute('role', 'status');
        preview.setAttribute('aria-live', 'polite');
        const skippedBox = control('details', 'skipped', null, 'bulk-skipped');
        skippedBox.hidden = true;
        const sources = control('div', 'sources', null, 'bulk-sources');

        const start = control('button', 'start', 'Bắt đầu tra cứu', 'bulk-btn bulk-btn-primary');
        const cancel = control('button', 'cancel', 'Hủy', 'bulk-btn');
        cancel.hidden = true;
        const clear = control('button', 'clear', 'Làm mới', 'bulk-btn');
        const hint = el('span', 'bulk-hint', 'Ctrl+Enter để bắt đầu');
        const actions = el('div', 'bulk-actions');
        actions.append(start, cancel, clear, hint);
        const notice = control('div', 'notice', null, 'bulk-notice');
        notice.setAttribute('role', 'alert');
        notice.hidden = true;

        const input = el('section', 'bulk-input');
        input.append(intro, label, text, preview, skippedBox, sources, actions, notice);

        // Kết quả
        const progress = control('progress', 'progress', null, 'bulk-progress');
        progress.max = 1;
        progress.value = 0;
        const status = control('span', 'status', null, 'bulk-status');
        status.setAttribute('role', 'status');
        status.setAttribute('aria-live', 'polite');
        const progressRow = el('div', 'bulk-progress-row');
        progressRow.append(progress, status);

        const sort = control('button', 'sort', null, 'bulk-btn');
        const csv = control('button', 'export-csv', 'Tải CSV', 'bulk-btn');
        const exporter = window.MetisExport;
        const tlpSelect = selectOf('tlp', [['', 'Không gắn TLP'], ['white', 'TLP:CLEAR'], ['green', 'TLP:GREEN'], ['amber', 'TLP:AMBER'], ['red', 'TLP:RED']],
            exporter && typeof exporter.getTlpPreference === 'function' ? exporter.getTlpPreference() : '');
        const scopeSelect = selectOf('scope', [['flagged', 'Độc hại và đáng ngờ'], ['all', 'Mọi IOC đã tra cứu']], 'flagged');
        const sightingBox = control('input', 'sightings', null, 'bulk-check-box');
        sightingBox.type = 'checkbox';
        sightingBox.checked = !!(exporter && typeof exporter.getSightingsPreference === 'function' && exporter.getSightingsPreference());
        const sightingLabel = el('label', 'bulk-check');
        sightingLabel.title = 'Chỉ xuất số lần và mốc đầu/cuối của IOC đã được ghi nhận trong Metis; không kèm người ghi nhận hay ghi chú.';
        sightingLabel.append(sightingBox, el('span', null, 'Kèm sighting'));
        const stix = control('button', 'export-stix', 'Xuất STIX', 'bulk-btn');
        scopeSelect.title = 'Áp dụng cho cả tệp STIX và truy vấn săn tìm.';
        const huntSelect = selectOf('hunt-format', [['splunk', 'Splunk (SPL)'], ['kql', 'Microsoft KQL'], ['elastic', 'Elastic (KQL)']],
            exporter && typeof exporter.getHuntFormatPreference === 'function' ? exporter.getHuntFormatPreference() : 'splunk');
        const hunt = control('button', 'export-hunt', 'Xuất truy vấn săn tìm', 'bulk-btn');
        hunt.title = 'Tạo tệp truy vấn để tìm các IOC này trong SIEM/EDR của bạn. Chỉ tạo văn bản, không chạy gì.';
        const exportRow = el('div', 'bulk-export');
        exportRow.append(csv, field('Gồm', scopeSelect), field('TLP', tlpSelect), sightingLabel, stix, field('Săn tìm trên', huntSelect), hunt);
        const toolbar = el('div', 'bulk-toolbar');
        toolbar.append(sort, exportRow);
        const exportStatus = control('div', 'export-status', null, 'bulk-export-status');
        exportStatus.setAttribute('role', 'status');

        const table = control('table', 'table', null, 'bulk-table');
        const caption = el('caption', 'bulk-caption', 'Kết quả tra cứu nhiều IOC');
        const head = document.createElement('thead');
        const headRow = document.createElement('tr');
        for (const name of ['IOC', 'Loại', 'Đánh giá', 'Tín hiệu', 'Mạng', '']) {
            const th = document.createElement('th');
            th.scope = 'col';
            th.textContent = name;
            if (!name) th.setAttribute('aria-label', 'Hành động');
            headRow.appendChild(th);
        }
        head.appendChild(headRow);
        const tbody = control('tbody', 'rows');
        table.append(caption, head, tbody);
        const wrap = el('div', 'bulk-table-wrap');
        wrap.appendChild(table);

        const output = control('section', 'output', null, 'bulk-output');
        output.hidden = true;
        output.append(progressRow, toolbar, exportStatus, wrap);

        const body = el('div', 'bulk-body');
        body.append(input, output);
        dialog.append(header, body);
        document.body.appendChild(dialog);

        return {
            dialog, close, text, preview, skippedBox, sources, start, cancel, clear, notice,
            output, progress, status, sort, csv, stix, hunt, huntSelect, tlpSelect, scopeSelect, sightingBox, exportStatus, tbody,
        };
    }

    function ensureUi() {
        if (ui) return ui;
        ui = buildDialog();

        ui.text.addEventListener('input', () => {
            clearTimeout(previewTimer);
            previewTimer = setTimeout(refreshPreview, PREVIEW_DELAY_MS);
        });
        ui.text.addEventListener('keydown', (ev) => {
            if ((ev.ctrlKey || ev.metaKey) && ev.key === 'Enter') {
                ev.preventDefault();
                start();
            }
        });
        ui.close.addEventListener('click', closeDialog);
        ui.dialog.addEventListener('click', (ev) => { if (ev.target === ui.dialog) closeDialog(); }); // bấm ra ngoài hộp
        ui.start.addEventListener('click', start);
        ui.cancel.addEventListener('click', cancel);
        ui.clear.addEventListener('click', clearAll);
        ui.sort.addEventListener('click', () => {
            state.sort = state.sort === 'severity' ? 'input' : 'severity';
            state.userSorted = true;
            renderTable();
            renderToolbar();
        });
        ui.csv.addEventListener('click', exportCsv);
        ui.stix.addEventListener('click', exportStix);
        ui.hunt.addEventListener('click', exportHunt);
        ui.tbody.addEventListener('click', (ev) => {
            const target = ev.target && typeof ev.target.closest === 'function' ? ev.target.closest('[data-role="open-row"]') : null;
            if (!target) return;
            const row = state.rows.find((r) => String(r.index) === target.dataset.index);
            if (row) openRow(row);
        });
        return ui;
    }

    function setNotice(message) {
        if (!ui) return;
        ui.notice.textContent = message || '';
        ui.notice.hidden = !message;
    }

    // ── Xem trước danh sách ───────────────────────────────────────────────────

    function refreshPreview() {
        if (!ui) return;
        const problem = dependencyProblem();
        ui.start.disabled = state.phase === 'running' || !!problem;
        if (problem) {
            ui.preview.textContent = problem;
            ui.skippedBox.hidden = true;
            ui.sources.replaceChildren();
            lastParse = null;
            return;
        }
        const b = bridge();
        const parsed = parseList(ui.text.value, { classify: (t) => b.classify(t), normalize: (type, v) => b.requestValue(type, v) });
        lastParse = parsed;

        if (!parsed.items.length && !parsed.skippedCount && !parsed.duplicates) {
            ui.preview.textContent = 'Chưa có IOC nào. Dán danh sách vào ô trên.';
        } else {
            const byType = TYPES.filter((t) => parsed.counts[t]).map((t) => `${parsed.counts[t]} ${TYPE_LABELS[t].toLowerCase()}`);
            const parts = [`${parsed.items.length} IOC hợp lệ${byType.length ? `: ${byType.join(' · ')}` : ''}`];
            if (parsed.duplicates) parts.push(`${parsed.duplicates} trùng (đã gộp)`);
            if (parsed.skippedCount) parts.push(`${parsed.skippedCount} mục bị bỏ qua`);
            if (parsed.truncated) parts.push(`${parsed.truncated} IOC vượt giới hạn ${MAX_ITEMS} nên sẽ không được tra cứu`);
            if (parsed.clipped) parts.push('danh sách quá dài, chỉ đọc phần đầu');
            ui.preview.textContent = parts.join(' · ');
        }

        // Danh sách mục bị bỏ qua, để người dùng biết vì sao một dòng không có trong bảng.
        ui.skippedBox.replaceChildren();
        ui.skippedBox.hidden = parsed.skipped.length === 0;
        if (parsed.skipped.length) {
            ui.skippedBox.appendChild(el('summary', null, `Xem ${parsed.skippedCount} mục bị bỏ qua`));
            const list = el('ul', 'bulk-skipped-list');
            for (const item of parsed.skipped.slice(0, SKIPPED_SHOWN)) {
                const li = el('li');
                li.append(el('code', null, item.raw), ` — ${SKIP_REASONS[item.reason] || item.reason}`);
                list.appendChild(li);
            }
            if (parsed.skippedCount > SKIPPED_SHOWN) list.appendChild(el('li', null, `… và ${parsed.skippedCount - SKIPPED_SHOWN} mục khác`));
            ui.skippedBox.appendChild(list);
        }

        // Nguồn sẽ được hỏi cho từng loại có mặt trong danh sách.
        const lines = [];
        for (const type of TYPES) {
            if (!parsed.counts[type]) continue;
            const names = usableSources(type).map((s) => s.label);
            lines.push(`${TYPE_LABELS[type]}: ${names.length ? names.join(', ') : 'chưa có nguồn khả dụng (thêm khóa API trong Cài đặt)'}`);
        }
        ui.sources.textContent = lines.length ? `Nguồn sẽ hỏi · ${lines.join(' · ')}` : '';
        ui.sources.title = 'Chỉ các nguồn tham gia đánh giá, có khóa API hoặc truy cập, và còn được chọn ở thanh nguồn của màn tìm kiếm.';
    }

    // ── Tra cứu ───────────────────────────────────────────────────────────────

    function createRow(item, index) {
        return {
            index, type: item.type, value: item.value, status: 'pending', verdict: null, noSources: false, sighting: null, tr: null,
        };
    }

    function start() {
        if (state.phase === 'running') return;
        ensureUi();
        const problem = dependencyProblem();
        if (problem) { setNotice(problem); return; }
        refreshPreview();
        const parsed = lastParse;
        if (!parsed || !parsed.items.length) { setNotice('Chưa có IOC hợp lệ nào để tra cứu.'); return; }
        setNotice('');

        const b = bridge();
        const sources = {};
        for (const type of TYPES) if (parsed.counts[type]) sources[type] = usableSources(type);
        const rows = parsed.items.map(createRow);
        const run = {
            controller: new AbortController(),
            keys: b.keys(),
            sources,
            contexts: new Map(),
            onChange: (row) => {
                if (state.run !== run) return;
                renderRow(row);
                renderProgress();
            },
        };

        // Warninglist và sighting hỏi một lần cho cả danh sách (mỗi loại một request gộp).
        const warninglist = window.MetisWarninglist;
        const sighting = window.MetisSighting;
        for (const row of rows) {
            if (warninglist && typeof warninglist.lookup === 'function') {
                try { run.contexts.set(row.index, Promise.resolve(warninglist.lookup(row.value)).catch(() => null)); } catch (_) { /* bỏ qua */ }
            }
            if (sighting && typeof sighting.lookup === 'function') {
                try {
                    Promise.resolve(sighting.lookup(row.value)).then((summary) => {
                        row.sighting = summary || null;
                        if (state.run === run) renderRow(row);
                    }).catch(() => null);
                } catch (_) { /* bỏ qua */ }
            }
        }

        state.rows = rows;
        state.run = run;
        state.phase = 'running';
        state.sort = 'input';
        state.userSorted = false;
        ui.exportStatus.textContent = '';
        renderAll();

        runPool(rows, (row) => lookupOne(row, run), { concurrency: CONCURRENCY, signal: run.controller.signal })
            .then(() => finish(run));
    }

    function finish(run) {
        if (state.run !== run) return;
        for (const row of state.rows) {
            if (row.status !== 'pending' && row.status !== 'running') continue;
            row.status = 'cancelled';
            renderRow(row); // hàng chưa tới lượt đã có <tr> "Chờ": phải vẽ lại, renderTable chỉ vẽ hàng chưa có <tr>
        }
        state.phase = 'finished';
        if (!state.userSorted) state.sort = 'severity';
        if (run.authExpired) setNotice('Phiên đăng nhập đã hết hạn (máy chủ trả HTTP 401). Hãy đăng nhập lại rồi chạy lại.');
        renderAll();
    }

    function cancel() {
        if (state.phase !== 'running' || !state.run) return;
        state.run.controller.abort();
        renderProgress(); // hiện "Đang hủy…" ngay; bảng chốt lại khi hàng đợi dừng hẳn
        if (ui) ui.cancel.disabled = true;
    }

    function clearAll() {
        if (state.phase === 'running') return;
        state.rows = [];
        state.run = null;
        state.phase = 'idle';
        state.sort = 'input';
        state.userSorted = false;
        if (ui) {
            ui.text.value = '';
            ui.exportStatus.textContent = '';
            setNotice('');
            renderAll();
            refreshPreview();
            ui.text.focus();
        }
    }

    function openRow(row) {
        const b = bridge();
        if (!b || typeof b.openInSearch !== 'function') return;
        if (b.openInSearch(row.type, row.value)) closeDialog();
    }

    // ── Vẽ ────────────────────────────────────────────────────────────────────

    function cell(label, className) {
        const td = el('td', className);
        td.dataset.label = label;
        return td;
    }

    function signalText(row) {
        const v = row.verdict;
        if (row.status === 'pending') return { text: 'Đang chờ đến lượt.' };
        if (row.status === 'running') return { text: 'Đang hỏi các nguồn…' };
        if (row.status === 'cancelled') return { text: 'Đã hủy trước khi xong.' };
        if (!v) {
            return { text: row.noSources
                ? 'Không có nguồn đánh giá khả dụng cho loại này. Thêm khóa API trong Cài đặt hoặc chọn nguồn ở màn tìm kiếm.'
                : 'Không có dữ liệu.' };
        }
        const failed = failedSources(row);
        return {
            text: v.summary,
            meta: `${v.observed}/${v.total} nguồn có dữ liệu${failed.length ? ` · ${failed.length} lỗi` : ''}`,
            metaTitle: failed.map((s) => `${s.label}: ${s.text}`).join('\n'),
        };
    }

    function renderRow(row) {
        if (!ui) return;
        if (!row.tr) {
            row.tr = el('tr', 'bulk-row');
            row.tr.dataset.role = 'row';
            row.tr.dataset.index = String(row.index);
        }
        const level = levelOf(row);
        row.tr.dataset.level = level;
        row.tr.dataset.status = row.status;

        const ioc = cell('IOC', 'bulk-cell-ioc');
        const code = el('span', 'bulk-ioc', row.value);
        code.title = row.value;
        ioc.appendChild(code);

        const type = cell('Loại', 'bulk-cell-type');
        type.appendChild(el('span', 'bulk-type', TYPE_LABELS[row.type] || row.type));

        const verdictCell = cell('Đánh giá', 'bulk-cell-verdict');
        const badge = el('span', 'bulk-badge', labelOf(level));
        badge.dataset.level = level;
        if (row.status === 'running') badge.prepend(el('span', 'bulk-spinner'));
        verdictCell.appendChild(badge);

        const signal = cell('Tín hiệu', 'bulk-cell-signal');
        const info = signalText(row);
        const summary = el('div', 'bulk-summary', info.text);
        summary.title = info.text;
        signal.appendChild(summary);
        if (info.meta) {
            const meta = el('div', 'bulk-meta', info.meta);
            if (info.metaTitle) meta.title = info.metaTitle;
            signal.appendChild(meta);
        }

        const net = cell('Mạng', 'bulk-cell-net');
        const seen = row.sighting;
        if (seen && seen.count > 0) {
            const chip = el('span', 'bulk-seen', `${seen.count} lần`);
            const sightingApi = window.MetisSighting;
            chip.title = sightingApi && typeof sightingApi.describe === 'function' ? sightingApi.describe(seen) : `Đã thấy ${seen.count} lần`;
            net.appendChild(chip);
        } else {
            net.appendChild(el('span', 'bulk-none', '—'));
        }

        const action = cell('', 'bulk-cell-action');
        const open = control('button', 'open-row', 'Chi tiết', 'bulk-btn bulk-btn-small');
        open.dataset.index = String(row.index);
        open.setAttribute('aria-label', `Mở ${row.value} trong màn tìm kiếm`);
        open.title = 'Mở trong màn tìm kiếm để xem đầy đủ từng nguồn';
        action.appendChild(open);

        row.tr.replaceChildren(ioc, type, verdictCell, signal, net, action);
    }

    function renderTable() {
        if (!ui) return;
        for (const row of state.rows) if (!row.tr) renderRow(row);
        ui.tbody.replaceChildren(...sortRows(state.rows, state.sort).map((row) => row.tr));
    }

    function renderProgress() {
        if (!ui) return;
        const t = tally(state.rows);
        const finished = t.done + t.cancelled;
        ui.progress.max = Math.max(1, t.total);
        ui.progress.value = finished;
        let text;
        if (state.phase === 'running') {
            text = state.run && state.run.controller.signal.aborted ? 'Đang hủy…' : `Đang tra cứu ${finished}/${t.total}…`;
        } else if (t.cancelled) {
            text = state.run && state.run.authExpired
                ? `Đã dừng vì phiên đăng nhập hết hạn: ${t.done}/${t.total} IOC đã có kết quả.`
                : `Đã hủy: ${t.done}/${t.total} IOC đã có kết quả.`;
        } else {
            text = `Xong ${t.done}/${t.total} IOC.`;
        }
        const notes = [];
        if (t.malicious) notes.push(`${t.malicious} độc hại`);
        if (t.suspicious) notes.push(`${t.suspicious} đáng ngờ`);
        if (t.withErrors) notes.push(`${t.withErrors} IOC có nguồn lỗi`);
        ui.status.textContent = notes.length ? `${text} ${notes.join(' · ')}.` : text;
        updateLaunchers(t);
    }

    function renderToolbar() {
        if (!ui) return;
        const done = state.rows.filter((r) => r.status === 'done').length;
        const finished = state.phase === 'finished';
        ui.sort.textContent = state.sort === 'severity' ? 'Sắp xếp: theo mức độ' : 'Sắp xếp: theo thứ tự nhập';
        ui.sort.disabled = !state.rows.length;
        ui.csv.disabled = !finished || !state.rows.length;
        ui.stix.disabled = !finished || !done || !window.MetisExport || typeof window.MetisExport.exportStix !== 'function';
        ui.hunt.disabled = !finished || !done || !window.MetisExport || typeof window.MetisExport.exportHunt !== 'function';
    }

    function renderAll() {
        if (!ui) return;
        const running = state.phase === 'running';
        ui.output.hidden = !state.rows.length;
        ui.text.disabled = running;
        ui.start.disabled = running || !!dependencyProblem();
        ui.cancel.hidden = !running;
        ui.cancel.disabled = false;
        ui.clear.disabled = running;
        renderTable();
        renderProgress();
        renderToolbar();
    }

    // Nút mở hộp thoại cho biết đang chạy dở, vì đóng hộp thoại không dừng tra cứu.
    function updateLaunchers(t) {
        if (typeof document === 'undefined') return;
        const running = state.phase === 'running';
        const finished = t ? t.done + t.cancelled : 0;
        for (const button of document.querySelectorAll('[data-action="open-bulk"]')) {
            if (running) {
                button.dataset.state = 'running';
                button.title = `Đang tra cứu ${finished}/${t.total} IOC: bấm để xem tiến độ`;
            } else {
                delete button.dataset.state;
                button.title = 'Tra cứu nhiều IOC cùng lúc';
            }
        }
    }

    // ── Xuất ──────────────────────────────────────────────────────────────────

    function exportMessage(text, kind) {
        if (!ui) return;
        ui.exportStatus.textContent = text;
        ui.exportStatus.dataset.state = kind || '';
    }

    function stamp() {
        const d = new Date();
        const p = (n) => String(n).padStart(2, '0');
        return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
    }

    function exportCsv() {
        const exporter = window.MetisExport;
        if (!state.rows.length || state.phase !== 'finished') return;
        if (!exporter || typeof exporter.saveBlob !== 'function') { exportMessage('Không xuất được CSV: thiếu mô-đun xuất tệp.', 'error'); return; }
        const name = `metis_bulk_${stamp()}.csv`;
        exporter.saveBlob(new Blob([`\ufeff${toCsv(sortRows(state.rows, state.sort))}`], { type: 'text/csv;charset=utf-8' }), name);
        exportMessage(`Đã tạo ${name} (${state.rows.length} dòng).`, 'ok');
    }

    // Các dòng đã có kết quả thuộc phạm vi đang chọn ("độc hại và đáng ngờ" hoặc mọi IOC); báo lý do ra dòng trạng thái nếu rỗng.
    function rowsToExport() {
        const scope = ui.scopeSelect.value;
        const flagged = (row) => row.verdict && (row.verdict.level === 'malicious' || row.verdict.level === 'suspicious');
        const chosen = state.rows.filter((row) => row.status === 'done' && (scope === 'all' || flagged(row)));
        if (!chosen.length) {
            exportMessage(scope === 'all'
                ? 'Chưa có IOC nào có kết quả để xuất.'
                : 'Không có IOC độc hại hoặc đáng ngờ để xuất. Chọn "Mọi IOC đã tra cứu" nếu vẫn muốn xuất.', 'error');
        }
        return chosen;
    }

    async function exportHunt() {
        const exporter = window.MetisExport;
        if (state.phase !== 'finished' || !exporter || typeof exporter.exportHunt !== 'function') return;
        const chosen = rowsToExport();
        if (!chosen.length) return;
        const format = exporter.normalizeHuntFormat(ui.huntSelect.value);
        if (typeof exporter.setHuntFormatPreference === 'function') exporter.setHuntFormatPreference(format);

        ui.hunt.disabled = true;
        exportMessage('Đang tạo truy vấn săn tìm…', 'busy');
        try {
            const result = await exporter.exportHunt(chosen.map((row) => row.value), { format });
            const skipped = result.skipped ? `, bỏ ${result.skipped} IOC không dùng được` : '';
            exportMessage(`Đã xuất ${result.filename} (${result.accepted} IOC, ${result.queries} truy vấn${skipped}).`, 'ok');
            if (typeof window.showNotification === 'function') window.showNotification(`Đã xuất truy vấn săn tìm: ${result.filename}`);
        } catch (err) {
            exportMessage(`Xuất thất bại: ${err && err.message ? err.message : err}`, 'error');
        } finally {
            renderToolbar();
        }
    }

    async function exportStix() {
        const exporter = window.MetisExport;
        if (state.phase !== 'finished' || !exporter || typeof exporter.exportStix !== 'function') return;
        const chosen = rowsToExport();
        if (!chosen.length) return;
        const supported = chosen.filter((row) => exporter.stixSupports(row.type, row.value));
        const unsupported = chosen.length - supported.length;
        if (!supported.length) { exportMessage('Các IOC đã chọn không có loại nào STIX hỗ trợ (hash cần là MD5, SHA-1, SHA-256 hoặc SHA-512).', 'error'); return; }

        const tlp = exporter.normalizeTlp(ui.tlpSelect.value);
        const includeSightings = ui.sightingBox.checked === true;
        if (typeof exporter.setTlpPreference === 'function') exporter.setTlpPreference(tlp);
        if (typeof exporter.setSightingsPreference === 'function') exporter.setSightingsPreference(includeSightings);

        ui.stix.disabled = true;
        exportMessage('Đang tạo tệp STIX…', 'busy');
        try {
            // Metis không tự kết luận độc hại: chỉ "độc hại"/"đáng ngờ" khi tóm tắt đánh giá đã nói vậy, còn lại là "chưa xác định".
            const items = supported.map((row) => ({ value: row.value, verdict: row.verdict ? row.verdict.stixVerdict : 'unknown' }));
            const name = await exporter.exportStix(items, { tlp, includeSightings, sourceName: STIX_SOURCE_NAME });
            exportMessage(`Đã xuất ${name} (${supported.length} IOC${unsupported ? `, bỏ ${unsupported} IOC STIX không hỗ trợ` : ''}).`, 'ok');
            if (typeof window.showNotification === 'function') window.showNotification(`Đã xuất STIX: ${name}`);
        } catch (err) {
            exportMessage(`Xuất thất bại: ${err && err.message ? err.message : err}`, 'error');
        } finally {
            renderToolbar();
        }
    }

    // ── Mở/đóng ───────────────────────────────────────────────────────────────

    function openDialog() {
        ensureUi();
        refreshPreview();
        renderAll();
        if (!ui.dialog.open) {
            if (typeof ui.dialog.showModal === 'function') ui.dialog.showModal();
            else ui.dialog.setAttribute('open', '');
        }
        if (state.phase === 'idle' && !ui.text.disabled) ui.text.focus();
    }

    function closeDialog() {
        if (!ui || !ui.dialog.open) return;
        if (typeof ui.dialog.close === 'function') ui.dialog.close();
        else ui.dialog.removeAttribute('open');
    }

    // Ủy quyền ở document: nút nằm trong ô tìm kiếm mà app.js có thể dựng lại bất cứ lúc nào.
    if (typeof document !== 'undefined' && document && typeof document.addEventListener === 'function') {
        document.addEventListener('click', (ev) => {
            const target = ev.target && typeof ev.target.closest === 'function' ? ev.target.closest('[data-action="open-bulk"]') : null;
            if (!target) return;
            ev.preventDefault();
            openDialog();
        });
    }

    window.MetisBulk = {
        open: openDialog,
        close: closeDialog,
        parseList,
        toCsv,
        csvCell,
        sortRows,
        runPool,
        levelOf,
        tally,
        MAX_ITEMS,
    };
})();
