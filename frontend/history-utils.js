/*
 * Tiện ích thuần cho pane Lịch sử tra cứu. IndexedDB và DOM nằm ở app.js; file này chỉ chứa hàm thuần (kiểm thử bằng
 * `node --test`): giới hạn số bản ghi mỗi loại, tóm tắt verdict lưu kèm bản ghi, lọc theo chuỗi và theo mức đánh giá.
 */
(function () {
    'use strict';

    const MAX_PER_TYPE = 200;
    // Ước lượng theo độ dài JSON của kết quả. Kết quả rất lớn (ví dụ quan hệ VirusTotal) đẩy bản cũ nhất ra trước khi chạm trần số lượng,
    // để 200 mục không thể chiếm quá nhiều chỗ của kho IndexedDB.
    const MAX_BYTES_PER_TYPE = 64 * 1024 * 1024;
    const LEVELS = ['malicious', 'suspicious', 'weak', 'benign_likely', 'clear', 'insufficient'];

    const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
    const num = (v) => (Number.isFinite(Number(v)) ? Number(v) : 0);

    /**
     * Id các bản ghi cần xóa để mỗi loại chỉ giữ tối đa `max` bản mới nhất (tính cả bản sắp thêm) và tổng kích thước ước tính
     * không vượt `maxBytes`. Giữ một đoạn liên tục của các lần tra cứu gần nhất: đã chạm giới hạn thì mọi bản cũ hơn đều bị xóa,
     * không giữ lại bản nhỏ cũ hơn chỉ vì nó vừa chỗ.
     * @param {Array<{id?: *, t?: number, size?: number}>} records Bản ghi đã có trong kho.
     * @param {{max?: number, maxBytes?: number, reserve?: number, reserveBytes?: number}} [options]
     *        reserve: số chỗ dành cho bản sắp thêm (mặc định 1); reserveBytes: kích thước của nó.
     */
    function excessIds(records, options) {
        const o = options || {};
        const max = Math.max(1, Math.floor(num(o.max)) || MAX_PER_TYPE);
        const maxBytes = Math.max(1, num(o.maxBytes) || MAX_BYTES_PER_TYPE);
        const reserve = o.reserve === undefined ? 1 : Math.max(0, Math.floor(num(o.reserve)));
        const sorted = (Array.isArray(records) ? records : []).filter(isObject).slice().sort((a, b) => num(b.t) - num(a.t));
        const doomed = [];
        let kept = 0;
        let bytes = Math.max(0, num(o.reserveBytes));
        let cut = false;
        for (const record of sorted) {
            const size = Math.max(0, num(record.size));
            if (!cut && kept + reserve < max && bytes + size <= maxBytes) {
                kept += 1;
                bytes += size;
            } else {
                cut = true;
                if (record.id !== undefined && record.id !== null) doomed.push(record.id);
            }
        }
        return doomed;
    }

    /**
     * Id các bản ghi phải xóa khi lưu một bản mới: bản cũ của CÙNG IOC (được thay thế) và các bản vượt giới hạn số lượng/dung lượng.
     * Bản cùng IOC không được tính vào số bản giữ lại, vì nó sắp bị xóa; nếu tính thì tra cứu lại một IOC ở mức đầy sẽ làm mất thêm một mục.
     * @param {Array<{id?: *, q?: string, t?: number, size?: number}>} existing Bản ghi đã có của đúng loại đang lưu.
     * @param {string} query IOC của bản mới.
     * @param {{size?: number, max?: number, maxBytes?: number}} [options] size: kích thước ước tính của bản mới.
     */
    function planSave(existing, query, options) {
        const o = options || {};
        const list = (Array.isArray(existing) ? existing : []).filter(isObject);
        const hasId = (r) => r.id !== undefined && r.id !== null;
        const replaced = list.filter((r) => r.q === query && hasId(r)).map((r) => r.id);
        const rest = list.filter((r) => r.q !== query);
        return replaced.concat(excessIds(rest, { max: o.max, maxBytes: o.maxBytes, reserveBytes: o.size }));
    }

    /** Bản tóm tắt gọn của kết quả MetisVerdict.compute để lưu kèm bản ghi; null khi không có đánh giá hợp lệ. */
    function snapshot(verdict) {
        if (!isObject(verdict) || !LEVELS.includes(verdict.level)) return null;
        return {
            level: verdict.level,
            score: Math.round(Math.min(1, Math.max(0, num(verdict.score))) * 100) / 100,
            observed: Math.max(0, Math.floor(num(verdict.observed))),
            total: Math.max(0, Math.floor(num(verdict.total))),
        };
    }

    /**
     * Đánh giá hiển thị cho một mục lịch sử: bản đã lưu lúc tra cứu (đã tính cả ngữ cảnh warninglist); bản ghi cũ chưa có thì
     * tính lại từ dữ liệu bằng `compute` (không có ngữ cảnh warninglist). null cho loại không hỗ trợ (keyword, infra).
     */
    function verdictOf(item, compute) {
        if (!isObject(item)) return null;
        const stored = snapshot(item.verdict);
        if (stored) return stored;
        if (typeof compute !== 'function') return null;
        const data = Array.isArray(item.data) ? item.data[0] : item.data;
        if (!isObject(data)) return null;
        try {
            return snapshot(compute(data, { type: item.type }));
        } catch (_) {
            return null;
        }
    }

    // Người dùng hay dán IOC đã defang (evil[.]com, hxxp://...): so khớp theo dạng đã refang, không phân biệt hoa thường.
    function normalize(text) {
        return String(text === undefined || text === null ? '' : text)
            .trim()
            .toLowerCase()
            .replace(/\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]|\(dot\)/g, '.')
            .replace(/\[:\]/g, ':')
            .replace(/^hxxp/, 'http');
    }

    /**
     * Lọc theo chuỗi (mọi từ cách nhau bằng khoảng trắng phải có mặt) và theo mức đánh giá. Giữ nguyên thứ tự.
     * @param {Array} items
     * @param {{query?: string, level?: string, text?: function(*): string, verdict?: function(*): ({level: string}|null)}} [opts]
     *        text: lấy chuỗi để so khớp từ một mục (mặc định `item.q`); verdict: lấy đánh giá của một mục (cần khi lọc theo mức).
     */
    function filterItems(items, opts) {
        const o = opts || {};
        const tokens = normalize(o.query).split(/\s+/).filter(Boolean);
        const level = LEVELS.includes(o.level) || o.level === 'none' ? o.level : ''; // 'none': mục chưa có đánh giá
        const text = typeof o.text === 'function' ? o.text : (item) => (isObject(item) ? item.q : '');
        const verdict = typeof o.verdict === 'function' ? o.verdict : null;
        return (Array.isArray(items) ? items : []).filter((item) => {
            if (tokens.length) {
                const haystack = normalize(text(item));
                if (!tokens.every((token) => haystack.includes(token))) return false;
            }
            if (level) {
                const v = verdict ? verdict(item) : null;
                if (level === 'none' ? v : (!v || v.level !== level)) return false;
            }
            return true;
        });
    }

    /** Chuỗi để lọc một báo cáo AI: đích, mã case, kết luận và tên tệp (thiếu trường nào thì bỏ qua). */
    function reportText(report) {
        if (!isObject(report)) return '';
        return [report.target, report.case_id, report.verdict, report.filename].join(' ');
    }

    /** Đếm số mục theo từng mức đánh giá (`none`: không có đánh giá). */
    function countLevels(items, verdict) {
        const counts = { none: 0 };
        LEVELS.forEach((level) => { counts[level] = 0; });
        (Array.isArray(items) ? items : []).forEach((item) => {
            const v = typeof verdict === 'function' ? verdict(item) : null;
            if (v && LEVELS.includes(v.level)) counts[v.level] += 1;
            else counts.none += 1;
        });
        return counts;
    }

    window.MetisHistory = {
        MAX_PER_TYPE,
        MAX_BYTES_PER_TYPE,
        LEVELS,
        excessIds,
        planSave,
        snapshot,
        verdictOf,
        normalize,
        filterItems,
        reportText,
        countLevels,
    };
})();
