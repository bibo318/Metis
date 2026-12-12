/*
 * Lớp lưu trữ IndexedDB của Lịch sử tra cứu (store `history` trong `MantisHistoryDB`). Tách khỏi app.js để kiểm thử bằng trình duyệt thật
 * (tests/js/history_store.test.js): nâng cấp v1 → v2 là bước di trú dữ liệu của người dùng nên không thể chỉ kiểm bằng đọc mã.
 *
 * Bản ghi: { id, type, q, t, data, size, vlevel, vscore, verdict? }. `data` là kết quả đầy đủ của mọi nguồn (có thể hàng trăm KB mỗi mục),
 * nên chỉ mục `list` có khóa kép [loại, thời điểm, IOC, kích thước, mức đánh giá, điểm]: con trỏ khóa của nó đủ để liệt kê, xác định bản trùng
 * và cắt bớt mà KHÔNG nạp `data`. Bản ghi thiếu một thành phần khóa thì không nằm trong chỉ mục, nên bản ghi v1 được bù các trường này
 * khi nâng cấp lên v2 (cập nhật tại chỗ, không xóa gì).
 */
(function () {
    'use strict';

    const DB_NAME = 'MantisHistoryDB';
    const DB_VERSION = 2;
    const TYPES = ['hash', 'domain', 'ip', 'url', 'keyword', 'infra'];
    const LIST_KEY = ['type', 't', 'q', 'size', 'vlevel', 'vscore'];

    /**
     * @param {object} [deps] Chỉ dùng khi kiểm thử: indexedDB, IDBKeyRange, history (MetisHistory), verdict (MetisVerdict), now,
     *        dbName (tên CSDL riêng cho từng kịch bản), maxPerType, maxBytes (giới hạn nhỏ để thử việc cắt bớt).
     */
    function create(deps) {
        const d = deps || {};
        const idb = d.indexedDB || window.indexedDB;
        const KeyRange = d.IDBKeyRange || window.IDBKeyRange;
        const hist = d.history || window.MetisHistory;
        const verdictApi = d.verdict || window.MetisVerdict;
        const now = d.now || Date.now;
        const dbName = d.dbName || DB_NAME;
        let db = null;
        let opening = null;

        // Mọi khóa của một loại: [loại] < [loại, ...] < [loại, []] (mảng luôn xếp sau số và chuỗi trong thứ tự khóa của IndexedDB).
        const typeRange = (type) => KeyRange.bound([type], [type, []]);

        // Đánh giá lưu kèm bản ghi: bản chụp lúc tra cứu (có cả ngữ cảnh warninglist) nếu có, không thì tính lại từ dữ liệu.
        function verdictFor(record, snapshotSource) {
            if (!hist) return null;
            return hist.snapshot(snapshotSource) || hist.verdictOf(record, verdictApi && verdictApi.compute);
        }

        function upgrade(e) {
            const conn = e.target.result;
            const store = conn.objectStoreNames.contains('history')
                ? e.target.transaction.objectStore('history')
                : conn.createObjectStore('history', { keyPath: 'id', autoIncrement: true });
            if (!store.indexNames.contains('type')) store.createIndex('type', 'type', { unique: false });
            if (!store.indexNames.contains('t')) store.createIndex('t', 't', { unique: false });
            if (!store.indexNames.contains('list')) store.createIndex('list', LIST_KEY, { unique: false });
            if (e.oldVersion >= 1 && e.oldVersion < 2) {
                // Chỉ có tối đa 10 bản ghi mỗi loại ở v1 nên việc nạp từng bản để bù trường phụ là rẻ.
                const cursorRequest = store.openCursor();
                cursorRequest.onsuccess = (ev) => {
                    const cursor = ev.target.result;
                    if (!cursor) return;
                    const record = cursor.value;
                    let size = 0;
                    try { size = JSON.stringify(record.data).length; } catch (_) { size = 0; }
                    const verdict = verdictFor(record, null);
                    const upgraded = Object.assign({}, record, { size: size, vlevel: verdict ? verdict.level : '', vscore: verdict ? verdict.score : 0 });
                    if (verdict) upgraded.verdict = verdict;
                    cursor.update(upgraded);
                    cursor.continue();
                };
            }
        }

        function open() {
            if (db) return Promise.resolve(db);
            if (opening) return opening;
            opening = new Promise((resolve, reject) => {
                const request = idb.open(dbName, DB_VERSION);
                request.onerror = () => { opening = null; reject(request.error); };
                request.onblocked = () => console.warn('Lịch sử: đang chờ đóng các tab Metis khác để nâng cấp cơ sở dữ liệu');
                request.onupgradeneeded = upgrade;
                request.onsuccess = () => {
                    const conn = request.result;
                    // Tab khác nâng cấp lên phiên bản mới: đóng kết nối này để không chặn việc nâng cấp; lần dùng sau sẽ mở lại.
                    conn.onversionchange = () => { conn.close(); if (db === conn) db = null; };
                    db = conn;
                    opening = null;
                    resolve(conn);
                };
            });
            return opening;
        }

        // Liệt kê một loại (mới nhất trước) bằng con trỏ khóa trên chỉ mục `list`: không nạp `data`.
        async function list(type) {
            const conn = await open();
            return new Promise((resolve, reject) => {
                const items = [];
                const request = conn.transaction(['history'], 'readonly').objectStore('history').index('list').openKeyCursor(typeRange(type), 'prev');
                request.onsuccess = (e) => {
                    const cursor = e.target.result;
                    if (!cursor) {
                        resolve(items);
                        return;
                    }
                    const [, t, q, size, vlevel, vscore] = cursor.key;
                    items.push({ id: cursor.primaryKey, type: type, t: t, q: q, size: size, verdict: vlevel ? { level: vlevel, score: vscore } : null });
                    cursor.continue();
                };
                request.onerror = (e) => reject(e.target.error);
            });
        }

        // Nạp đầy đủ MỘT bản ghi (kèm `data`) khi người dùng bấm "Xem".
        async function get(id) {
            const conn = await open();
            return new Promise((resolve, reject) => {
                const request = conn.transaction(['history'], 'readonly').objectStore('history').get(id);
                request.onsuccess = (e) => resolve(e.target.result || null);
                request.onerror = (e) => reject(e.target.error);
            });
        }

        /**
         * Lưu một lần tra cứu. Tra cứu lại cùng IOC thì thay bản cũ; mỗi loại chỉ giữ các lần gần nhất, trong giới hạn số lượng và dung lượng.
         * @param {{verdict?: object}} [meta] verdict: kết quả MetisVerdict.peek lúc tra cứu (có cả ngữ cảnh warninglist).
         */
        async function save(type, query, data, meta) {
            if (!TYPES.includes(type) || typeof query !== 'string' || !query) return;
            // Bản sao sâu để không lưu phần tử DOM hay đối tượng không clone được vào IndexedDB (kết quả tình báo vốn là JSON thuần).
            // Độ dài chuỗi JSON cũng là ước tính kích thước bản ghi, dùng để giới hạn dung lượng mỗi loại.
            let clean;
            let size = 0;
            try {
                const json = JSON.stringify(data);
                size = json.length;
                clean = JSON.parse(json);
            } catch (err) {
                console.error('Could not clone history data', err);
                return;
            }
            const record = { type: type, q: query, t: now(), data: clean, size: size };
            const verdict = verdictFor(record, meta && meta.verdict);
            record.vlevel = verdict ? verdict.level : '';
            record.vscore = verdict ? verdict.score : 0;
            if (verdict) record.verdict = verdict;
            const conn = await open();
            return new Promise((resolve, reject) => {
                const tx = conn.transaction(['history'], 'readwrite');
                const store = tx.objectStore('history');
                const existing = [];
                const request = store.index('list').openKeyCursor(typeRange(type));
                request.onsuccess = (e) => {
                    const cursor = e.target.result;
                    if (cursor) {
                        const [, t, q, recordSize] = cursor.key;
                        existing.push({ id: cursor.primaryKey, t: t, q: q, size: recordSize });
                        cursor.continue();
                        return;
                    }
                    hist.planSave(existing, query, { size: size, max: d.maxPerType, maxBytes: d.maxBytes }).forEach((id) => store.delete(id));
                    store.add(record);
                };
                tx.oncomplete = () => resolve();
                // Lỗi của một yêu cầu làm cả giao dịch bị hủy nên chỉ cần lắng nghe `abort`; không có nó, lời hứa sẽ treo mãi.
                tx.onabort = () => reject(tx.error || new Error('Giao dịch lưu Lịch sử bị hủy'));
            });
        }

        /** Xóa toàn bộ lịch sử tra cứu (mọi loại). */
        async function clear() {
            const conn = await open();
            return new Promise((resolve, reject) => {
                const tx = conn.transaction(['history'], 'readwrite');
                tx.objectStore('history').clear();
                tx.oncomplete = () => resolve();
                tx.onabort = () => reject(tx.error || new Error('Giao dịch xóa Lịch sử bị hủy'));
            });
        }

        /** Đóng kết nối (kiểm thử cần đóng trước khi xóa hoặc nâng cấp CSDL). */
        function close() {
            if (db) db.close();
            db = null;
            opening = null;
        }

        return { open, list, get, save, clear, close };
    }

    window.MetisHistoryStore = { create, DB_NAME, DB_VERSION, TYPES, LIST_KEY };
})();
