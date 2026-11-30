// Hiển thị thanh tiến trình tải dữ liệu lần đầu (YARA rules, MISP galaxies, PoC index, ...).
// Độc lập — hoạt động ngay cả khi app.js chưa tải. Có thể đóng; không chặn app.
(function () {
    'use strict';

    const API_BASE = window.location.protocol === 'file:' ? 'http://127.0.0.1:9999' : window.location.origin;
    const POLL_MS = 1500;
    const AUTO_COLLAPSE_MS = 20000;
    const STATE_LABEL = {
        waiting: 'Chờ',
        running: 'Đang tải',
        done: 'Sẵn sàng',
        skipped: 'Đã cache',
        error: 'Lỗi',
    };

    let overlay = null;
    let timer = null;
    let collapseTimer = null;
    let dismissed = false;
    let collapsed = false;
    let lastSnapshot = null;

    function el(tag, cls, text) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text != null) node.textContent = text;
        return node;
    }

    function fmtBytes(n) {
        if (n == null) return '';
        if (n < 1024) return n + ' B';
        if (n < 1024 * 1024) return (n / 1024).toFixed(0) + ' KB';
        return (n / (1024 * 1024)).toFixed(1) + ' MB';
    }

    function ensureOverlay() {
        if (overlay) return overlay;
        overlay = el('div', 'startup-loader');
        overlay.setAttribute('role', 'status');
        overlay.setAttribute('aria-live', 'polite');

        const pill = el('button', 'startup-loader-pill');
        pill.type = 'button';
        pill.hidden = true;
        pill.addEventListener('click', function () { setCollapsed(false); });
        overlay.appendChild(pill);

        const card = el('div', 'startup-loader-card');
        const head = el('div', 'startup-loader-head');
        head.appendChild(el('h2', null, 'Đang chuẩn bị dữ liệu tình báo'));
        const close = el('button', 'startup-loader-close', 'Tiếp tục');
        close.type = 'button';
        close.addEventListener('click', dismiss);
        head.appendChild(close);
        card.appendChild(head);

        card.appendChild(el('p', 'startup-loader-note',
            'Khởi động lần đầu tải xuống dữ liệu tham chiếu. Tìm kiếm hoạt động ngay; kết quả sẽ tăng dần khi mỗi bộ dữ liệu hoàn tất.'));

        const list = el('div', 'startup-loader-list');
        card.appendChild(list);
        card.appendChild(el('p', 'startup-loader-detail',
            'Bạn có thể tiếp tục làm việc — bảng này sẽ thu gọn vào góc màn hình trong giây lát.'));
        overlay.appendChild(card);
        overlay._list = list;
        overlay._card = card;
        overlay._pill = pill;
        document.body.appendChild(overlay);
        return overlay;
    }

    function setCollapsed(state) {
        collapsed = state;
        if (!overlay) return;
        overlay._card.hidden = state;
        overlay._pill.hidden = !state;
        if (state) updatePill();
    }

    function updatePill() {
        if (!overlay || !overlay._pill) return;
        var tasks = (lastSnapshot && lastSnapshot.tasks) || [];
        var finished = tasks.filter(function (t) {
            return t.state === 'done' || t.state === 'skipped' || t.state === 'error';
        }).length;
        var text = 'Đang chuẩn bị dữ liệu tình báo';
        if (tasks.length) text += ' — ' + finished + '/' + tasks.length + ' sẵn sàng';
        overlay._pill.replaceChildren(
            el('i', 'fa-solid fa-circle-notch fa-spin'),
            el('span', null, text));
    }

    function renderTask(task) {
        const row = el('div', 'startup-loader-row state-' + task.state);
        const top = el('div', 'startup-loader-top');
        top.appendChild(el('span', 'startup-loader-label', task.label));
        top.appendChild(el('span', 'startup-loader-badge', STATE_LABEL[task.state] || task.state));
        row.appendChild(top);

        const bar = el('div', 'startup-loader-bar');
        const fill = el('div', 'startup-loader-fill');
        let pct;
        if (task.state === 'done' || task.state === 'skipped') pct = 100;
        else if (task.state === 'error') pct = 100;
        else if (task.state === 'waiting') pct = 0;
        else if (task.total && task.total > 0) pct = Math.min(100, Math.round((task.done / task.total) * 100));
        else pct = null;
        if (pct == null) {
            fill.classList.add('indeterminate');
        } else {
            fill.style.width = pct + '%';
        }
        bar.appendChild(fill);
        row.appendChild(bar);

        let detail = task.message || '';
        if (task.state === 'running' && task.total) {
            const counts = task.unit === 'bytes'
                ? fmtBytes(task.done) + ' / ' + fmtBytes(task.total)
                : task.done + ' / ' + task.total;
            detail = counts + (task.message ? ' · ' + task.message : '');
        }
        row.appendChild(el('div', 'startup-loader-detail', detail));
        return row;
    }

    function render(snapshot) {
        lastSnapshot = snapshot;
        const ov = ensureOverlay();
        const list = ov._list;
        list.replaceChildren(...snapshot.tasks.map(renderTask));
    }

    function dismiss() {
        dismissed = true;
        if (timer) clearInterval(timer);
        if (collapseTimer) clearTimeout(collapseTimer);
        timer = null;
        collapseTimer = null;
        if (overlay) overlay.remove();
        overlay = null;
    }

    async function poll() {
        try {
            const res = await fetch(API_BASE + '/api/meta/startup-progress', { cache: 'no-store' });
            if (!res.ok) return;
            const data = await res.json();
            const tasks = data.tasks || [];
            if (data.ready) {
                if (overlay) render(data);
                setTimeout(dismiss, collapsed ? 400 : 1500);
                if (timer) clearInterval(timer);
                timer = null;
                return;
            }
            if (!tasks.length) return;
            render(data);
        } catch (_) {
            // Server đang khởi động; thử lại ở lần poll tiếp theo.
        }
    }

    function start() {
        poll();
        if (timer) clearInterval(timer);
        timer = setInterval(() => { if (!dismissed) poll(); }, POLL_MS);
        if (collapseTimer) clearTimeout(collapseTimer);
        collapseTimer = setTimeout(function () {
            if (!dismissed) setCollapsed(true);
        }, AUTO_COLLAPSE_MS);
    }

    window.showStartupProgress = function () {
        dismissed = false;
        setCollapsed(false);
        start();
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', start);
    } else {
        start();
    }
})();
