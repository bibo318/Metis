/*
 * Thanh "đã thấy trong mạng" dưới banner verdict.
 *
 * Metis chỉ hỏi các nguồn bên ngoài; điều nó không tự biết là IOC có xuất hiện trong chính mạng của tổ chức hay không.
 * Phân tích viên bấm "Ghi nhận đã thấy" (kèm ghi chú tùy chọn) sau khi tìm thấy IOC trong log/EDR/mail gateway; số lần
 * cùng mốc đầu/cuối hiện ở đây để người sau khỏi hỏi lại. Đây là tín hiệu "liên quan tới chúng ta", KHÔNG phải bằng
 * chứng độc hại nên không tham gia điểm verdict.
 *
 * Đọc: /api/ioc/sightings/summary (viewer, các lời gọi cùng nhịp gộp thành một request, tối đa 200 giá trị).
 * Ghi/xóa: POST/DELETE /api/ioc/sightings (analyst trở lên; nút ghi nhận ẩn với người chỉ có quyền xem). Mọi lỗi khi
 * đọc đều bị nuốt (console.debug) và thanh đơn giản không hiện: trang kết quả không được phụ thuộc vào phần này.
 * Mọi nội dung từ máy chủ (tên người, ghi chú) chỉ đi vào textContent/thuộc tính, không bao giờ vào HTML.
 */
(function () {
    'use strict';

    const API_BASE = window.location.protocol === 'file:' ? 'http://127.0.0.1:9999' : window.location.origin;
    const SUPPORTED_TYPES = ['ip', 'domain', 'url', 'hash'];
    const MAX_BATCH = 200; // đúng giới hạn của backend
    const MAX_NOTE = 500;
    const PEER_PRUNE_AT = 200;
    const JSON_HEADERS = { 'Content-Type': 'application/json' };
    const HINT = 'Ghi nhận thủ công của phân tích viên trong Metis; không ảnh hưởng điểm đánh giá.';

    const hasOwn = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);

    // ── Hàm thuần ─────────────────────────────────────────────────────────────

    // "2 giờ trước", "vừa xong"; quá 30 ngày thì ngày tuyệt đối (UTC, dạng YYYY-MM-DD). Rỗng nếu không đọc được mốc thời gian.
    function formatAgo(iso, nowMs) {
        const at = typeof iso === 'string' ? Date.parse(iso) : NaN;
        if (!Number.isFinite(at)) return '';
        const now = Number.isFinite(nowMs) ? nowMs : Date.now();
        const delta = now - at;
        if (delta < -5 * 60 * 1000) return new Date(at).toISOString().slice(0, 10); // đồng hồ lệch quá xa
        const minutes = Math.floor(Math.max(delta, 0) / 60000);
        if (minutes < 1) return 'vừa xong';
        if (minutes < 60) return `${minutes} phút trước`;
        const hours = Math.floor(minutes / 60);
        if (hours < 24) return `${hours} giờ trước`;
        const days = Math.floor(hours / 24);
        if (days < 30) return `${days} ngày trước`;
        return new Date(at).toISOString().slice(0, 10);
    }

    function exactTime(iso) {
        const at = typeof iso === 'string' ? Date.parse(iso) : NaN;
        return Number.isFinite(at) ? new Date(at).toLocaleString() : String(iso || '');
    }

    // Câu mô tả trên thanh.
    function describe(summary, nowMs) {
        const count = summary && Number.isInteger(summary.count) ? summary.count : 0;
        if (count <= 0) return 'Chưa ghi nhận thấy trong mạng của bạn.';
        const last = formatAgo(summary.last_seen, nowMs);
        if (count === 1) return `Đã thấy trong mạng 1 lần${last ? ` · ${last}` : ''}`;
        const first = formatAgo(summary.first_seen, nowMs);
        return `Đã thấy trong mạng ${count} lần` + (first ? ` · lần đầu ${first}` : '') + (last ? ` · gần nhất ${last}` : '');
    }

    function cleanRow(raw) {
        if (!raw || typeof raw !== 'object' || !Number.isInteger(raw.id)) return null;
        return {
            id: raw.id,
            username: typeof raw.username === 'string' ? raw.username : '',
            note: typeof raw.note === 'string' ? raw.note : '',
            seen_at: typeof raw.seen_at === 'string' ? raw.seen_at : '',
            mine: raw.mine === true,
        };
    }

    // Chấp nhận tóm tắt của máy chủ ở dạng đã biết; mọi thứ khác (máy chủ cũ/mới, dữ liệu lạ) thành null.
    function clean(raw) {
        if (!raw || typeof raw !== 'object' || typeof raw.value !== 'string' || !raw.value) return null;
        if (!Number.isInteger(raw.count) || raw.count < 0) return null;
        return {
            value: raw.value,
            type: typeof raw.type === 'string' ? raw.type : '',
            count: raw.count,
            first_seen: typeof raw.first_seen === 'string' ? raw.first_seen : null,
            last_seen: typeof raw.last_seen === 'string' ? raw.last_seen : null,
            recent: (Array.isArray(raw.recent) ? raw.recent : []).map(cleanRow).filter(Boolean),
        };
    }

    function hasRole(role) {
        try {
            return typeof window.authHasRole === 'function' && !!window.authHasRole(role);
        } catch (_) {
            return false;
        }
    }

    // ── Mạng ──────────────────────────────────────────────────────────────────

    const queue = new Map(); // giá trị → [resolve, ...] đang chờ gộp thành một request
    let timer = null;

    async function flush() {
        timer = null;
        const batch = Array.from(queue.entries()).slice(0, MAX_BATCH);
        if (!batch.length) return;
        batch.forEach(([value]) => queue.delete(value));
        if (queue.size) timer = setTimeout(flush, 0);

        let summaries = null;
        try {
            const resp = await fetch(`${API_BASE}/api/ioc/sightings/summary`, {
                method: 'POST',
                headers: JSON_HEADERS,
                body: JSON.stringify({ values: batch.map(([value]) => value) }),
            });
            if (resp.ok) {
                const data = await resp.json();
                if (data && typeof data.summaries === 'object' && data.summaries) summaries = data.summaries;
            } else {
                console.debug('Metis sighting: bỏ qua, HTTP', resp.status);
            }
        } catch (err) {
            console.debug('Metis sighting: bỏ qua', err);
        }
        for (const [value, resolvers] of batch) {
            const summary = summaries && hasOwn(summaries, value) ? clean(summaries[value]) : null;
            resolvers.forEach((resolve) => resolve(summary));
        }
    }

    // Promise<tóm tắt | null>; không bao giờ reject. Không nhớ lại giữa các lần gọi vì dữ liệu đổi mỗi khi có người ghi nhận.
    function lookup(value) {
        return new Promise((resolve) => {
            if (queue.has(value)) queue.get(value).push(resolve);
            else queue.set(value, [resolve]);
            if (!timer) timer = setTimeout(flush, 0);
        });
    }

    // {ok, data} hoặc {ok:false, status, detail}; không bao giờ ném.
    async function call(path, init) {
        try {
            const resp = await fetch(`${API_BASE}${path}`, init);
            let data = null;
            try { data = await resp.json(); } catch (_) { /* thân không phải JSON */ }
            if (resp.ok) return { ok: true, data };
            return { ok: false, status: resp.status, detail: data && typeof data.detail === 'string' ? data.detail : '' };
        } catch (err) {
            console.debug('Metis sighting: lỗi mạng', err);
            return { ok: false, status: 0, detail: '' };
        }
    }

    const reason = (result) => result.detail || (result.status ? `lỗi ${result.status}` : 'không kết nối được máy chủ');

    // ── Trạng thái và giao diện ───────────────────────────────────────────────

    const states = new WeakMap(); // wrapper → trạng thái (một cho mỗi khối kết quả, dùng lại khi wrapper đổi IOC)
    const peers = new Map(); // giá trị chuẩn hóa → Set<trạng thái>: cùng một IOC hiện ở nhiều khối thì cùng được làm mới

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined) node.textContent = text;
        return node;
    }

    function childWithClass(parent, name) {
        return Array.from(parent.children || []).find((c) => String(c.className || '').split(/\s+/).includes(name)) || null;
    }

    function pruneDetached() {
        for (const [value, set] of peers) {
            for (const peer of set) if (!peer.wrapper.isConnected) set.delete(peer);
            if (!set.size) peers.delete(value);
        }
    }

    function track(state, canonical) {
        if (state.canon && state.canon !== canonical && peers.has(state.canon)) peers.get(state.canon).delete(state);
        state.canon = canonical;
        if (!peers.has(canonical)) peers.set(canonical, new Set());
        peers.get(canonical).add(state);
        if (peers.size > PEER_PRUNE_AT) pruneDetached();
    }

    function setStatus(state, tone, text) {
        const node = state.refs && state.refs.status;
        if (!node) return;
        node.textContent = text || '';
        node.dataset.tone = tone || '';
        node.hidden = !text;
    }

    function setBusy(state, busy) {
        state.busy = busy;
        const refs = state.refs;
        if (!refs) return;
        refs.save.disabled = busy;
        refs.cancel.disabled = busy;
        refs.add.disabled = busy;
        refs.note.disabled = busy;
        refs.list.querySelectorAll('button').forEach((button) => { button.disabled = busy; });
    }

    function closeForm(state, options) {
        const refs = state.refs;
        if (!refs) return;
        refs.form.hidden = true;
        if (options && options.clear) refs.note.value = '';
        refs.add.setAttribute('aria-expanded', 'false');
        if (options && options.focus && typeof refs.add.focus === 'function') refs.add.focus();
    }

    function openForm(state) {
        const refs = state.refs;
        setStatus(state, '', '');
        refs.form.hidden = false;
        refs.add.setAttribute('aria-expanded', 'true');
        if (typeof refs.note.focus === 'function') refs.note.focus();
    }

    // Cùng một giá trị chuẩn hóa ở khối nào cũng thấy bản tóm tắt mới nhất; khối đã rời khỏi trang thì bỏ.
    function publish(state, summary) {
        track(state, summary.value);
        for (const peer of Array.from(peers.get(summary.value))) {
            if (peer !== state && !peer.wrapper.isConnected) {
                peers.get(summary.value).delete(peer);
                continue;
            }
            peer.summary = summary;
            render(peer);
        }
    }

    async function submit(state) {
        if (state.busy) return;
        const rev = state.rev;
        const note = state.refs.note.value.trim();
        setBusy(state, true);
        setStatus(state, '', '');
        const result = await call('/api/ioc/sightings', {
            method: 'POST',
            headers: JSON_HEADERS,
            body: JSON.stringify({ value: state.value, note }),
        });
        if (state.rev !== rev) return; // trong lúc chờ, khối này đã sang IOC khác
        setBusy(state, false);
        if (!result.ok) {
            setStatus(state, 'error', `Không ghi nhận được: ${reason(result)}`);
            return;
        }
        const summary = clean(result.data && result.data.summary);
        if (summary) publish(state, summary);
        closeForm(state, { clear: true, focus: true });
        setStatus(state, 'ok', result.data && result.data.created === false
            ? 'Bạn vừa ghi nhận giống hệt, không tính thêm.' : 'Đã ghi nhận.');
    }

    async function remove(state, id) {
        if (state.busy) return;
        const rev = state.rev;
        setBusy(state, true);
        setStatus(state, '', '');
        const result = await call(`/api/ioc/sightings/${encodeURIComponent(id)}`, { method: 'DELETE' });
        if (state.rev !== rev) return;
        setBusy(state, false);
        if (!result.ok) {
            setStatus(state, 'error', `Không xóa được: ${reason(result)}`);
            return;
        }
        const summary = clean(result.data && result.data.summary);
        if (summary) publish(state, summary);
        setStatus(state, 'ok', 'Đã xóa bản ghi.');
    }

    function buildRow(state, row, canDelete, now) {
        const item = el('li', 'sighting-row');
        const when = el('span', 'sighting-when', formatAgo(row.seen_at, now) || row.seen_at);
        when.title = exactTime(row.seen_at);
        item.append(when, el('span', 'sighting-who', row.username || '—'));
        if (row.note) item.append(el('span', 'sighting-row-note', row.note));
        if (canDelete && (row.mine || hasRole('admin'))) {
            const button = el('button', 'sighting-btn sighting-del', 'Xóa');
            button.type = 'button';
            button.setAttribute('aria-label', `Xóa bản ghi của ${row.username || 'người dùng'} lúc ${exactTime(row.seen_at)}`);
            button.addEventListener('click', () => remove(state, row.id));
            item.append(button);
        }
        return item;
    }

    function buildBar(state) {
        const bar = el('section', 'sighting-bar');
        bar.id = `sighting-bar-${state.index}`;
        bar.setAttribute('aria-label', 'Đã thấy trong mạng');

        const main = el('div', 'sighting-main');
        const text = el('span', 'sighting-text');
        text.title = HINT;
        const add = el('button', 'sighting-btn sighting-add');
        add.type = 'button';
        add.setAttribute('aria-expanded', 'false');
        main.append(text, add);

        const form = el('form', 'sighting-form');
        form.hidden = true;
        form.setAttribute('aria-label', 'Ghi nhận đã thấy trong mạng');
        const note = el('input', 'sighting-input');
        note.type = 'text';
        note.maxLength = MAX_NOTE;
        note.autocomplete = 'off';
        note.placeholder = 'Ghi chú (tuỳ chọn): máy, log hoặc hệ thống đã phát hiện';
        note.setAttribute('aria-label', 'Ghi chú cho lần ghi nhận này');
        const save = el('button', 'sighting-btn sighting-save', 'Lưu');
        save.type = 'submit';
        const cancel = el('button', 'sighting-btn sighting-cancel', 'Hủy');
        cancel.type = 'button';
        form.append(note, save, cancel);

        const status = el('p', 'sighting-status');
        status.setAttribute('role', 'status');
        status.hidden = true;

        const details = el('details', 'sighting-details');
        details.hidden = true;
        const toggle = el('summary', 'sighting-toggle');
        const list = el('ul', 'sighting-list');
        details.append(toggle, list, el('p', 'sighting-hint', HINT));

        bar.append(main, form, status, details);
        state.bar = bar;
        state.refs = { text, add, form, note, save, cancel, status, details, toggle, list };

        add.addEventListener('click', () => (form.hidden ? openForm(state) : closeForm(state, { focus: true })));
        cancel.addEventListener('click', () => closeForm(state, { clear: true, focus: true }));
        form.addEventListener('submit', (event) => {
            event.preventDefault();
            submit(state);
        });
        note.addEventListener('keydown', (event) => {
            if (event.key === 'Escape' && !state.busy) {
                event.stopPropagation();
                closeForm(state, { clear: true, focus: true });
            }
        });
        return bar;
    }

    // Thanh nằm ngay dưới banner verdict; chưa có banner thì ngay dưới tiêu đề (banner chèn sau tiêu đề nên sẽ đứng trên thanh này).
    function place(state) {
        const wrapper = state.wrapper;
        if (state.bar.parentNode === wrapper) return;
        const anchor = childWithClass(wrapper, 'verdict-banner') || childWithClass(wrapper, 'result-entry-header');
        if (anchor) wrapper.insertBefore(state.bar, anchor.nextSibling);
        else wrapper.prepend(state.bar);
    }

    function render(state) {
        const summary = state.summary;
        const canRecord = hasRole('analyst');
        if (!summary || (summary.count === 0 && !canRecord)) {
            if (state.bar) state.bar.remove();
            return;
        }
        if (!state.bar) buildBar(state);
        place(state);
        const refs = state.refs;
        const now = Date.now();
        state.bar.dataset.state = summary.count > 0 ? 'seen' : 'none';
        refs.text.textContent = describe(summary, now);
        refs.add.hidden = !canRecord;
        refs.add.textContent = summary.count > 0 ? 'Ghi nhận thêm' : 'Ghi nhận đã thấy';
        if (!canRecord) closeForm(state, { clear: true });

        refs.details.hidden = summary.count === 0;
        const shown = summary.recent.length;
        refs.toggle.textContent = shown < summary.count
            ? `Lần ghi nhận gần đây (${shown} trong ${summary.count})` : `Lần ghi nhận gần đây (${summary.count})`;
        refs.list.replaceChildren(...summary.recent.map((row) => buildRow(state, row, canRecord, now)));
        if (state.busy) setBusy(state, true); // danh sách vừa dựng lại: các nút xóa mới cũng phải bị khóa
    }

    /**
     * Hỏi số lần "đã thấy trong mạng" của IOC trong một khối kết quả rồi dựng thanh dưới banner.
     * Gọi lại với cùng wrapper và cùng giá trị là không làm gì (renderResults chạy một lần cho mỗi nguồn);
     * wrapper được dùng lại cho IOC khác thì trả lời cũ bị bỏ. Trả Promise<tóm tắt | null>, không bao giờ reject.
     */
    function attach(wrapper, index, value, type) {
        const kind = String(type || '').toLowerCase();
        const text = typeof value === 'string' ? value.trim() : '';
        if (!wrapper || !text || !SUPPORTED_TYPES.includes(kind)) return Promise.resolve(null);
        let state = states.get(wrapper);
        if (state && state.value === text) return state.ready;
        if (!state) {
            state = { wrapper, index, value: text, kind, rev: 0, summary: null, canon: '', bar: null, refs: null, busy: false, ready: null };
            states.set(wrapper, state);
        } else {
            state.rev += 1;
            state.value = text;
            state.kind = kind;
            state.index = index;
            state.summary = null;
            if (state.busy) setBusy(state, false);
            if (state.refs) {
                closeForm(state, { clear: true });
                setStatus(state, '', '');
            }
            render(state); // ẩn thanh cũ cho tới khi có câu trả lời cho IOC mới
        }
        const rev = state.rev;
        const current = state;
        current.ready = lookup(text).then((summary) => {
            if (current.rev !== rev || !summary) return null;
            track(current, summary.value);
            current.summary = summary;
            render(current);
            return summary;
        }).catch((err) => {
            console.debug('Metis sighting: bỏ qua', err);
            return null;
        });
        return current.ready;
    }

    // Số IOC đang được theo dõi để làm mới đồng loạt; test dùng để chắc các khối kết quả đã gỡ khỏi trang được dọn (không rò rỉ bộ nhớ).
    function stats() {
        return { tracked: peers.size };
    }

    window.MetisSighting = { attach, lookup, formatAgo, describe, clean, stats };
})();
