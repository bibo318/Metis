/*
 * "Phân tích AI" cho một IOC, nằm dưới banner verdict (và dưới thanh "đã thấy trong mạng" nếu có).
 *
 * Banner cho biết heuristic của Metis nghĩ gì; nút này hỏi mô hình AI đã cấu hình (mục Metis AI) một nhận định ngắn từ chính
 * bản tóm tắt đó: điểm đáng chú ý, nên làm gì tiếp (chặn / điều tra thêm / theo dõi / bỏ qua) và còn thiếu gì. Kết quả chỉ là
 * GỢI Ý ĐỌC THÊM: không đổi điểm hay mức đánh giá, không đi vào xuất STIX, và máy chủ ép hành động vào đúng những gì mức đánh
 * giá cho phép (một IOC "độc hại" không thể bị gợi ý "bỏ qua", một IOC "sạch" không thể bị gợi ý "chặn").
 *
 * Gửi đi (POST /api/ioc/triage): IOC, loại, mức/điểm, từng tín hiệu (tên nguồn, trạng thái, xác suất, dòng chữ banner đang in),
 * ngữ cảnh và số lần cùng mốc đầu/cuối "đã thấy trong mạng". Không gửi kết quả thô của nhà cung cấp, tên người ghi nhận hay khóa API.
 * Chỉ phân tích viên trở lên thấy nút (máy chủ vẫn kiểm tra quyền). Mọi nội dung nhận về chỉ đi vào textContent.
 * Mọi lỗi đều hiện ngay tại thanh này; trang kết quả không bao giờ phụ thuộc vào phần này.
 *
 * Nối dây trong app.js: attach() cạnh MetisSighting.attach (biết IOC và loại), sync() ngay sau MetisVerdict.update
 * (biết đánh giá hiện tại để hiện/ẩn nút và đánh dấu kết quả cũ khi đánh giá đã đổi).
 */
(function () {
    'use strict';

    const API_BASE = window.location.protocol === 'file:' ? 'http://127.0.0.1:9999' : window.location.origin;
    const SUPPORTED_TYPES = ['ip', 'domain', 'url', 'hash'];
    const JSON_HEADERS = { 'Content-Type': 'application/json' };
    const ACTIONS = Object.freeze({ block: 'Chặn', investigate: 'Điều tra thêm', monitor: 'Theo dõi', dismiss: 'Bỏ qua' });
    const MAX_SIGNALS = 20;
    const MAX_ITEMS = 8;
    const MAX_SUMMARY = 800;
    const MAX_LINE = 500;
    const MAX_RATIONALE = 6;
    const MAX_CAVEATS = 4;
    const SENDS = 'Gửi IOC và bản tóm tắt đánh giá (không gửi khóa API) tới AI đã cấu hình.';
    const NOTE = 'Gợi ý của AI: không thay đổi điểm hay đánh giá. Hãy kiểm chứng trước khi hành động.';
    const ADJUSTED_HINT = 'Mô hình đề xuất một hành động không hợp với mức đánh giá, nên Metis dùng hành động phù hợp nhất (xem Lưu ý).';

    const hasOwn = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);
    const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
    const finite = (value) => (typeof value === 'number' && Number.isFinite(value) ? value : 0);

    // ── Hàm thuần ─────────────────────────────────────────────────────────────

    // Một dòng chữ: chuỗi hoặc số hữu hạn, gộp khoảng trắng, cắt theo `max`; mọi thứ khác thành rỗng.
    function text(value, max) {
        const raw = typeof value === 'string' ? value : (typeof value === 'number' && Number.isFinite(value) ? String(value) : '');
        return raw.replace(/\s+/g, ' ').trim().slice(0, max);
    }

    const objects = (list, max) => (Array.isArray(list) ? list.filter(isObject).slice(0, max) : []);

    // Dấu vân tay của những gì banner đang hiển thị: đổi thì kết quả AI đã lấy không còn ứng với đánh giá hiện tại.
    function fingerprint(verdict) {
        if (!isObject(verdict)) return '';
        return JSON.stringify([verdict.level, verdict.score, verdict.summary, verdict.observed, verdict.total,
            objects(verdict.signals, 100).map((s) => [s.id, s.state, s.p, s.text]),
            objects(verdict.info, 100).map((i) => [i.id, i.label, i.text]),
            objects(verdict.suppressed, 100).map((i) => [i.id, i.label])]);
    }

    // Đúng những trường máy chủ đọc (backend/ai_triage.py), có giới hạn độ dài; không kèm gì khác của đối tượng đánh giá.
    function slimVerdict(verdict) {
        const v = isObject(verdict) ? verdict : {};
        return {
            level: text(v.level, 20),
            score: finite(v.score),
            observed: finite(v.observed),
            total: finite(v.total),
            hard: v.hard === true,
            conflict: v.conflict === true,
            summary: text(v.summary, 400),
            signals: objects(v.signals, MAX_SIGNALS).map((s) => ({
                id: text(s.id, 40), label: text(s.label, 60), state: text(s.state, 12), p: finite(s.p), hard: s.hard === true, text: text(s.text, 240),
            })),
            info: objects(v.info, MAX_ITEMS).map((i) => ({ id: text(i.id, 40), label: text(i.label, 60), text: text(i.text, 200) })),
            suppressed: objects(v.suppressed, MAX_ITEMS).map((i) => ({ id: text(i.id, 40), label: text(i.label, 60) })),
        };
    }

    // Thân yêu cầu; phần "đã thấy trong mạng" chỉ có số lần và hai mốc thời gian, và chỉ khi đã có ghi nhận.
    function buildRequest(value, type, verdict, sightings) {
        const body = { indicator: String(value), type: String(type), verdict: slimVerdict(verdict) };
        if (isObject(sightings) && Number.isInteger(sightings.count) && sightings.count > 0) {
            body.sightings = { count: sightings.count, first_seen: text(sightings.first_seen, 40), last_seen: text(sightings.last_seen, 40) };
        }
        return body;
    }

    const lines = (list, limit) => (Array.isArray(list) ? list : []).map((item) => text(item, MAX_LINE)).filter(Boolean).slice(0, limit);

    // Chấp nhận câu trả lời của máy chủ ở dạng đã biết; mọi thứ khác (máy chủ cũ/mới, dữ liệu lạ) thành null.
    function cleanResult(raw) {
        if (!isObject(raw)) return null;
        const summary = text(raw.summary, MAX_SUMMARY);
        const rationale = lines(raw.rationale, MAX_RATIONALE);
        if (!summary && !rationale.length) return null;
        const action = typeof raw.action === 'string' && hasOwn(ACTIONS, raw.action) ? raw.action : '';
        return {
            summary,
            rationale,
            caveats: lines(raw.caveats, MAX_CAVEATS),
            action,
            actionLabel: action ? ACTIONS[action] : text(raw.action_label, 40),
            adjusted: raw.action_adjusted === true,
            model: text(raw.model, 80),
        };
    }

    function describeFailure(status, detail) {
        const extra = text(detail, 200);
        switch (status) {
            case 0: return 'Không kết nối được máy chủ.';
            case 401: return 'Phiên đăng nhập đã hết hạn. Hãy đăng nhập lại.';
            case 403: return 'Chỉ phân tích viên hoặc quản trị viên mới dùng được phân tích AI.';
            case 409: return 'Chưa cấu hình Metis AI: nhập endpoint, model và API key trong mục Metis AI rồi thử lại.';
            case 504: return 'AI trả lời quá lâu. Hãy thử lại sau.';
            case 502: return extra ? `AI không trả được kết quả dùng được (${extra}).` : 'AI không trả được kết quả dùng được. Hãy thử lại.';
            case 400:
            case 422: return extra || 'Yêu cầu phân tích không hợp lệ.';
            default: return `Không phân tích được (lỗi ${status})${extra ? `: ${extra}` : '.'}`;
        }
    }

    function hasRole(role) {
        try {
            return typeof window.authHasRole === 'function' && !!window.authHasRole(role);
        } catch (_) {
            return false;
        }
    }

    // ── Mạng ──────────────────────────────────────────────────────────────────

    // {ok, data} hoặc {ok:false, status, detail}; không bao giờ ném.
    async function call(path, init) {
        try {
            const resp = await fetch(`${API_BASE}${path}`, init);
            let data = null;
            try { data = await resp.json(); } catch (_) { /* thân không phải JSON */ }
            if (resp.ok) return { ok: true, data };
            return { ok: false, status: resp.status, detail: data && typeof data.detail === 'string' ? data.detail : '' };
        } catch (err) {
            console.debug('Metis triage: lỗi mạng', err);
            return { ok: false, status: 0, detail: '' };
        }
    }

    // Số lần "đã thấy trong mạng" mới nhất của IOC (nếu có mô-đun sighting); không bao giờ ném và không bao giờ chặn việc phân tích.
    async function lookupSightings(value) {
        try {
            const api = window.MetisSighting;
            return api && typeof api.lookup === 'function' ? await api.lookup(value) : null;
        } catch (err) {
            console.debug('Metis triage: bỏ qua sighting', err);
            return null;
        }
    }

    // ── Trạng thái và giao diện ───────────────────────────────────────────────

    const states = new WeakMap(); // wrapper → trạng thái (một cho mỗi khối kết quả, dùng lại khi wrapper đổi IOC)

    function el(tag, className, content) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (content !== undefined) node.textContent = content;
        return node;
    }

    function childWithClass(parent, name) {
        return Array.from(parent.children || []).find((c) => String(c.className || '').split(/\s+/).includes(name)) || null;
    }

    function peekVerdict(wrapper) {
        try {
            return (window.MetisVerdict && window.MetisVerdict.peek(wrapper)) || null;
        } catch (_) {
            return null;
        }
    }

    // Chỉ hiện khi người dùng được phép và có ít nhất một nguồn đã trả lời (không có gì để phân tích thì không mời bấm).
    function eligible(state) {
        const verdict = state.verdict;
        return hasRole('analyst') && isObject(verdict) && Number.isFinite(verdict.observed) && verdict.observed > 0;
    }

    function setStatus(state, tone, message) {
        const node = state.refs && state.refs.status;
        if (!node) return;
        node.textContent = message || '';
        node.dataset.tone = tone || '';
        node.hidden = !message;
    }

    function list(node, items) {
        node.replaceChildren(...items.map((item) => el('li', '', item)));
    }

    function buildBar(state) {
        const bar = el('section', 'triage-bar');
        bar.id = `triage-bar-${state.index}`;
        bar.setAttribute('aria-label', 'Phân tích AI');

        const main = el('div', 'triage-main');
        const run = el('button', 'triage-btn', 'Phân tích AI');
        run.type = 'button';
        run.title = SENDS;
        const hint = el('span', 'triage-text', SENDS);
        main.append(run, hint);

        const status = el('p', 'triage-status');
        status.setAttribute('role', 'status');
        status.hidden = true;

        const result = el('div', 'triage-result');
        result.hidden = true;
        const head = el('div', 'triage-head');
        const action = el('span', 'triage-action');
        const adjusted = el('span', 'triage-tag triage-adjusted', 'đã điều chỉnh theo mức đánh giá');
        adjusted.title = ADJUSTED_HINT;
        const stale = el('span', 'triage-tag triage-stale', 'đánh giá đã đổi, nên phân tích lại');
        const model = el('span', 'triage-model');
        head.append(el('span', 'triage-label', 'Khuyến nghị:'), action, adjusted, stale, model);
        const summary = el('p', 'triage-summary');
        const rationaleTitle = el('p', 'triage-subtitle', 'Cơ sở');
        const rationale = el('ul', 'triage-list triage-rationale');
        const caveatsTitle = el('p', 'triage-subtitle', 'Lưu ý');
        const caveats = el('ul', 'triage-list triage-caveats');
        result.append(head, summary, rationaleTitle, rationale, caveatsTitle, caveats, el('p', 'triage-note', NOTE));

        bar.append(main, status, result);
        state.bar = bar;
        state.refs = { run, hint, status, result, action, adjusted, stale, model, summary, rationaleTitle, rationale, caveatsTitle, caveats };
        run.addEventListener('click', () => start(state));
        return bar;
    }

    // Ngay dưới thanh "đã thấy trong mạng" (nếu có), nếu không thì dưới banner, nếu không thì dưới tiêu đề; thanh tab nguồn đứng sau.
    function place(state) {
        const wrapper = state.wrapper;
        const anchor = childWithClass(wrapper, 'sighting-bar') || childWithClass(wrapper, 'verdict-banner') || childWithClass(wrapper, 'result-entry-header');
        if (state.bar.parentNode === wrapper && (!anchor || state.bar.previousElementSibling === anchor)) return;
        if (anchor) wrapper.insertBefore(state.bar, anchor.nextSibling);
        else wrapper.prepend(state.bar);
    }

    function fillResult(state) {
        const refs = state.refs;
        const result = state.result;
        refs.action.textContent = result.actionLabel;
        refs.action.dataset.action = result.action || 'unknown';
        refs.action.hidden = !result.actionLabel;
        refs.adjusted.hidden = !result.adjusted;
        refs.model.textContent = result.model;
        refs.model.hidden = !result.model;
        refs.summary.textContent = result.summary;
        refs.summary.hidden = !result.summary;
        list(refs.rationale, result.rationale);
        refs.rationale.hidden = refs.rationaleTitle.hidden = !result.rationale.length;
        list(refs.caveats, result.caveats);
        refs.caveats.hidden = refs.caveatsTitle.hidden = !result.caveats.length;
        state.shown = result;
    }

    function render(state) {
        if (!eligible(state)) {
            if (state.bar) state.bar.remove();
            return;
        }
        if (!state.bar) buildBar(state);
        place(state);
        const refs = state.refs;
        const done = !!state.result;
        if (done && state.shown !== state.result) fillResult(state);
        const stale = done && state.resultSig !== fingerprint(state.verdict);
        state.bar.dataset.state = state.busy ? 'busy' : (done ? 'done' : 'idle');
        state.bar.dataset.stale = stale ? 'true' : 'false';
        state.bar.setAttribute('aria-busy', state.busy ? 'true' : 'false');
        refs.run.setAttribute('aria-disabled', state.busy ? 'true' : 'false'); // không dùng disabled: nút giữ tiêu điểm bàn phím
        refs.run.textContent = state.busy ? 'Đang phân tích…' : (done ? 'Phân tích lại' : 'Phân tích AI');
        refs.hint.hidden = done;
        refs.result.hidden = !done;
        refs.stale.hidden = !stale;
    }

    async function start(state) {
        if (state.busy || !eligible(state)) return;
        const rev = state.rev;
        const verdict = state.verdict; // đúng bản đã hiển thị lúc bấm; những gì gửi đi và dấu vân tay đều lấy từ đây
        const sig = fingerprint(verdict);
        state.busy = true;
        setStatus(state, '', '');
        render(state);
        const seen = await lookupSightings(state.value);
        if (state.rev !== rev) return; // trong lúc chờ, khối này đã sang IOC khác
        const reply = await call('/api/ioc/triage', {
            method: 'POST',
            headers: JSON_HEADERS,
            body: JSON.stringify(buildRequest(state.value, state.kind, verdict, seen)),
        });
        if (state.rev !== rev) return;
        state.busy = false;
        if (!reply.ok) {
            setStatus(state, 'error', describeFailure(reply.status, reply.detail));
            render(state);
            return;
        }
        const result = cleanResult(reply.data);
        if (!result) {
            setStatus(state, 'error', 'AI trả lời không đúng định dạng. Hãy thử lại.');
            render(state);
            return;
        }
        state.result = result;
        state.resultSig = sig;
        setStatus(state, 'ok', 'Đã phân tích xong.');
        render(state);
    }

    /**
     * Cho biết IOC và loại của một khối kết quả. Gọi lại với cùng wrapper và cùng giá trị là không làm gì (renderResults chạy
     * một lần cho mỗi nguồn); wrapper được dùng lại cho IOC khác thì kết quả cũ và câu trả lời đang chờ đều bị bỏ.
     * Loại không hỗ trợ (từ khóa, CVE...) thì bỏ qua.
     */
    function attach(wrapper, index, value, type) {
        const kind = String(type || '').toLowerCase();
        const clean = typeof value === 'string' ? value.trim() : '';
        if (!wrapper || !clean || !SUPPORTED_TYPES.includes(kind)) return;
        let state = states.get(wrapper);
        if (state && state.value === clean) return;
        if (!state) {
            state = { wrapper, index, value: clean, kind, rev: 0, verdict: null, result: null, resultSig: '', shown: null, busy: false, bar: null, refs: null };
            states.set(wrapper, state);
        } else {
            state.rev += 1;
            state.value = clean;
            state.kind = kind;
            state.index = index;
            state.result = null;
            state.resultSig = '';
            state.shown = null;
            state.busy = false;
            if (state.refs) setStatus(state, '', '');
        }
        state.verdict = peekVerdict(wrapper);
        render(state);
    }

    /**
     * Cho biết đánh giá hiện tại của khối kết quả (app.js gọi ngay sau MetisVerdict.update, rất thường xuyên): hiện/ẩn thanh và
     * đánh dấu kết quả AI đã cũ khi đánh giá đã đổi. Khối chưa được attach (không phải IOC hỗ trợ) thì bỏ qua.
     */
    function sync(wrapper, index, verdict) {
        const state = wrapper ? states.get(wrapper) : null;
        if (!state) return;
        state.index = index;
        state.verdict = isObject(verdict) ? verdict : null;
        render(state);
    }

    window.MetisTriage = { attach, sync, fingerprint, slimVerdict, buildRequest, cleanResult, describeFailure, ACTIONS };
})();
