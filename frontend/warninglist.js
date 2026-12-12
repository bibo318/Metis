/*
 * Ngữ cảnh warninglist cho banner verdict.
 *
 * Hỏi /api/warninglist/check (chạy offline trên dữ liệu MISP đã tải về máy chủ) xem một IOC là nhiễu đã biết
 * ("benign": IP không định tuyến, DNS công cộng, tên miền rất phổ biến...) hay hạ tầng đã biết ("info": Tor, VPN,
 * cloud/CDN, máy quét Internet, DNS động...), rồi đưa kết quả cho MetisVerdict.setContext.
 *
 * Đây chỉ là phần bổ sung: mọi lỗi (mạng, 401/403, máy chủ cũ chưa có API) đều bị nuốt và chỉ ghi console.debug,
 * trang kết quả không bao giờ được phụ thuộc vào nó. Các lời gọi trong cùng một nhịp được gộp thành một request
 * (tối đa 200 giá trị, đúng giới hạn của backend), kết quả được nhớ trong trang nhưng chỉ khi backend đã nạp đủ danh sách.
 */
(function () {
    'use strict';

    const API_BASE = window.location.protocol === 'file:' ? 'http://127.0.0.1:9999' : window.location.origin;
    const SUPPORTED_TYPES = ['ip', 'domain', 'url', 'hash'];
    const MAX_BATCH = 200;
    const CACHE_LIMIT = 500;
    // Backend chỉ trả tên danh sách bị bỏ qua; nhãn dễ đọc nằm ở đây. Tên lạ thì hiện nguyên tên.
    const SUPPRESSED_LABELS = { tranco10k: 'Tranco top 10k' };

    const cache = new Map(); // giá trị → Promise<kết quả | null>
    const queue = new Map(); // giá trị → resolve, đang chờ gộp thành một request
    const asked = new WeakMap(); // wrapper → IOC đã hỏi gần nhất
    let timer = null;

    function remember(value, promise) {
        cache.set(value, promise);
        if (cache.size > CACHE_LIMIT) cache.delete(cache.keys().next().value);
    }

    async function flush() {
        timer = null;
        const batch = Array.from(queue.entries()).slice(0, MAX_BATCH);
        if (!batch.length) return;
        batch.forEach(([value]) => queue.delete(value));
        if (queue.size) timer = setTimeout(flush, 0);

        let results = null;
        let complete = false;
        try {
            const resp = await fetch(`${API_BASE}/api/warninglist/check`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ values: batch.map(([value]) => value) }),
            });
            if (resp.ok) {
                const data = await resp.json();
                if (data && typeof data.results === 'object' && data.results) {
                    results = data.results;
                    // Backend đang tải dở (hoặc có danh sách lỗi) thì kết quả có thể thiếu: dùng được nhưng không nhớ lại.
                    complete = Number(data.loaded) >= Number(data.total);
                }
            } else {
                console.debug('Metis warninglist: bỏ qua, HTTP', resp.status);
            }
        } catch (err) {
            console.debug('Metis warninglist: bỏ qua', err);
        }

        for (const [value, resolve] of batch) {
            const raw = results && Object.prototype.hasOwnProperty.call(results, value) ? results[value] : null;
            const entry = raw && typeof raw === 'object' ? raw : null;
            if (!entry || !complete) cache.delete(value); // không nhớ lỗi hay kết quả có thể thiếu
            resolve(entry);
        }
    }

    // Trả Promise<{type, matches, suppressed} | null>; không bao giờ reject.
    function lookup(value) {
        if (cache.has(value)) return cache.get(value);
        const promise = new Promise((resolve) => {
            queue.set(value, resolve);
            if (!timer) timer = setTimeout(flush, 0);
        });
        remember(value, promise);
        return promise;
    }

    // Tách kết quả khớp theo loại. Chỉ benign và info được dùng; mọi loại khác (nếu backend thêm sau) bị bỏ qua.
    function toContext(entry) {
        const benign = [];
        const info = [];
        for (const match of Array.isArray(entry.matches) ? entry.matches : []) {
            if (!match || typeof match !== 'object' || !match.label) continue;
            const item = { id: `warninglist:${match.list}`, label: String(match.label), text: String(match.text || '') };
            if (match.kind === 'benign') benign.push(Object.assign({}, item, { label: `Warninglist · ${item.label}` }));
            else if (match.kind === 'info') info.push(item);
        }
        const suppressed = (Array.isArray(entry.suppressed) ? entry.suppressed : []).map((name) => ({
            id: `warninglist:${name}`,
            label: SUPPRESSED_LABELS[name] || String(name),
        }));
        return { benign, info, suppressed };
    }

    /**
     * Hỏi warninglist cho IOC của một khối kết quả rồi cập nhật banner.
     * Gọi lại với cùng wrapper và cùng giá trị là không làm gì (renderResults chạy một lần cho mỗi nguồn);
     * nếu wrapper được dùng lại cho IOC khác thì trả lời cũ bị bỏ.
     */
    function attach(wrapper, index, value, type) {
        const kind = String(type || '').toLowerCase();
        const text = typeof value === 'string' ? value.trim() : '';
        if (!wrapper || !text || !SUPPORTED_TYPES.includes(kind)) return Promise.resolve(null);
        if (asked.get(wrapper) === text) return Promise.resolve(null);
        asked.set(wrapper, text);
        return lookup(text).then((entry) => {
            if (!entry || asked.get(wrapper) !== text) return null;
            const verdict = window.MetisVerdict;
            if (!verdict || typeof verdict.setContext !== 'function') return null;
            const context = toContext(entry);
            verdict.setContext(wrapper, Object.assign({ type: kind }, context));
            verdict.update(wrapper, index);
            return context;
        }).catch((err) => {
            console.debug('Metis warninglist: bỏ qua', err);
            return null;
        });
    }

    window.MetisWarninglist = { attach, lookup, toContext };
})();
