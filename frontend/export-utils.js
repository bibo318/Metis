/*
 * Tải tệp xuất (STIX, Markdown, JSON...) kèm token đăng nhập.
 *
 * window.open() mở một tab mới mà không đi qua window.fetch đã được auth.js bọc, nên ở server mode
 * yêu cầu không có token và nhận 401. Mọi lần xuất đều phải đi qua fetch rồi lưu Blob thành tệp.
 * Trang HTML của API (báo cáo AI) mở ở tab mới cũng vậy: openHtml() tải bằng fetch rồi mở Blob, nhưng bọc trong iframe
 * sandbox không có allow-same-origin: dữ liệu trong báo cáo không tin cậy, script của nó không được đọc token của Metis.
 * Các hàm thuần (filenameFrom, errorText, buildStixRequest...) được kiểm thử bằng `node --test`.
 */
(function () {
    'use strict';

    const API_BASE = window.location.protocol === 'file:' ? 'http://127.0.0.1:9999' : window.location.origin;
    const TLP_KEY = 'metis_stix_tlp';
    const SIGHTINGS_KEY = 'metis_stix_sightings';
    const VERDICTS = ['unknown', 'suspicious', 'malicious', 'benign'];
    const TLP_LEVELS = ['', 'white', 'green', 'amber', 'red'];
    const STIX_MAX_ITEMS = 500; // backend cắt danh sách ở 500 mục
    const STIX_HASH_LENGTHS = [32, 40, 64, 128]; // MD5, SHA-1, SHA-256, SHA-512
    const STIX_TYPES = ['ip', 'domain', 'url', 'hash'];
    const HUNT_KEY = 'metis_hunt_format';
    const HUNT_FORMATS = ['splunk', 'kql', 'elastic'];
    const HUNT_MAX_ITEMS = 1000; // backend từ chối danh sách dài hơn
    const URL_REVOKE_MS = 30000;

    // ── Thuần: không đụng DOM, kiểm thử được ────────────────────────────────

    function safeFilename(name) {
        return String(name || '')
            .replace(/[\u0000-\u001f\u007f]/g, '')
            .split(/[\\/]/).pop()
            .replace(/^\.+/, '')
            .trim()
            .slice(0, 150);
    }

    // Tên tệp theo Content-Disposition: ưu tiên filename*= (RFC 5987), rồi filename="...". Luôn bỏ đường dẫn.
    function filenameFrom(disposition, fallback) {
        const header = String(disposition || '');
        let name = '';
        const encoded = header.match(/(?:^|;)\s*filename\*\s*=\s*([^;]+)/i);
        if (encoded) {
            const raw = encoded[1].trim().replace(/^"(.*)"$/, '$1');
            const parts = raw.match(/^[^']*'[^']*'(.*)$/);
            try { name = decodeURIComponent(parts ? parts[1] : raw); } catch (_) { name = ''; }
        }
        if (!safeFilename(name)) {
            const plain = header.match(/(?:^|;)\s*filename\s*=\s*("(?:[^"\\]|\\.)*"|[^;]*)/i);
            if (plain) name = plain[1].trim().replace(/^"(.*)"$/, '$1').replace(/\\(.)/g, '$1');
        }
        return safeFilename(name) || safeFilename(fallback) || 'metis_export';
    }

    // Thông báo lỗi từ phản hồi của backend: `detail` dạng chuỗi, hoặc ghép `msg` của lỗi 422.
    async function errorText(resp) {
        let detail = '';
        try {
            const body = await resp.json();
            const d = body && body.detail;
            if (typeof d === 'string') detail = d;
            else if (Array.isArray(d)) detail = d.map((x) => (x && (x.msg || x.message)) || '').filter(Boolean).join('; ');
            else if (body && typeof body.error === 'string') detail = body.error;
        } catch (_) { /* phản hồi không phải JSON */ }
        return detail.trim() || `HTTP ${resp.status}`;
    }

    function normalizeVerdict(value) {
        const v = String(value || '').trim().toLowerCase();
        return VERDICTS.includes(v) ? v : 'unknown';
    }

    function normalizeTlp(value) {
        const v = String(value || '').trim().toLowerCase();
        if (v === 'clear') return 'white';
        return TLP_LEVELS.includes(v) ? v : '';
    }

    // IOC mà backend dựng được STIX pattern: IP, domain, URL và hash MD5/SHA-1/SHA-256/SHA-512.
    function stixSupports(type, value) {
        const v = String(value || '').trim();
        if (!v || !STIX_TYPES.includes(type)) return false;
        if (type === 'hash') return STIX_HASH_LENGTHS.includes(v.length);
        return true;
    }

    // Thân yêu cầu cho POST /api/export/stix. Chuỗi trần và đối tượng {value, verdict, confidence, description}
    // đều được nhận; verdict lạ về "unknown" để Metis không tự kết luận độc hại thay người dùng.
    function buildStixRequest(indicators, options) {
        const opts = options || {};
        const list = Array.isArray(indicators) ? indicators : [indicators];
        const items = [];
        for (const raw of list) {
            const isObject = raw !== null && typeof raw === 'object';
            const value = String(isObject ? (raw.value ?? '') : (raw ?? '')).trim();
            if (!value) continue;
            const item = { value, verdict: normalizeVerdict(isObject ? raw.verdict : '') };
            if (isObject && raw.confidence !== null && raw.confidence !== undefined && raw.confidence !== '') {
                const confidence = Number(raw.confidence);
                if (Number.isFinite(confidence)) item.confidence = Math.max(0, Math.min(100, Math.round(confidence)));
            }
            if (isObject && typeof raw.description === 'string' && raw.description.trim()) {
                item.description = raw.description.trim().slice(0, 500);
            }
            items.push(item);
            if (items.length >= STIX_MAX_ITEMS) break;
        }
        const body = { indicators: items, tlp: normalizeTlp(opts.tlp) };
        if (opts.sourceName) body.source_name = String(opts.sourceName).slice(0, 120);
        // Dữ liệu "đã thấy trong mạng" là của riêng tổ chức nên chỉ kèm khi được yêu cầu rõ ràng.
        if (opts.includeSightings === true) body.include_sightings = true;
        return body;
    }

    function normalizeHuntFormat(value) {
        const v = String(value || '').trim().toLowerCase();
        return HUNT_FORMATS.includes(v) ? v : 'splunk';
    }

    // Thân yêu cầu cho POST /api/export/hunt: chuỗi trần hoặc đối tượng {value}; giá trị trống bị bỏ, việc loại trùng và phân loại là của backend.
    function buildHuntRequest(values, options) {
        const opts = options || {};
        const list = Array.isArray(values) ? values : [values];
        const indicators = [];
        for (const raw of list) {
            const value = String(raw !== null && typeof raw === 'object' ? (raw.value ?? '') : (raw ?? '')).trim();
            if (!value) continue;
            indicators.push(value);
            if (indicators.length >= HUNT_MAX_ITEMS) break;
        }
        return { indicators, format: normalizeHuntFormat(opts.format) };
    }

    // 20270115-083000 theo giờ địa phương, dùng cho tên tệp.
    function fileStamp(date) {
        const d = date && typeof date.getFullYear === 'function' ? date : new Date();
        const p = (n) => String(n).padStart(2, '0');
        return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
    }

    // ── Tải tệp ──────────────────────────────────────────────────────────────

    function saveBlob(blob, filename) {
        const href = URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.href = href;
        link.download = filename;
        link.rel = 'noopener';
        link.style.display = 'none';
        document.body.appendChild(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(href), URL_REVOKE_MS);
    }

    // Gọi API (window.fetch đã được auth.js gắn token), rồi lưu phản hồi thành tệp. Trả về tên tệp.
    async function download(url, init, fallbackName) {
        const target = /^https?:\/\//i.test(url) ? url : API_BASE + url;
        const resp = await window.fetch(target, init || {});
        if (!resp.ok) throw new Error(await errorText(resp));
        const blob = await resp.blob();
        const disposition = resp.headers && typeof resp.headers.get === 'function' ? resp.headers.get('Content-Disposition') : '';
        const filename = filenameFrom(disposition, fallbackName);
        saveBlob(blob, filename);
        return filename;
    }

    // ── Mở nội dung do API trả về trong tab mới ──────────────────────────────

    const OPENED_LIMIT = 20;
    const openedUrls = [];

    // Không thu hồi sớm: người dùng có thể tải lại tab (F5). Chỉ bỏ các Blob cũ nhất để không giữ bộ nhớ mãi.
    function rememberOpened(href) {
        openedUrls.push(href);
        while (openedUrls.length > OPENED_LIMIT) URL.revokeObjectURL(openedUrls.shift());
    }

    // <a target="_blank" href=API> và window.open(API) mở tab mới không gửi Authorization, nên ở server mode bị 401.
    // Cách làm: tải bằng fetch (đã có token) rồi mở Blob. Tab phải được mở ngay lúc người dùng bấm (mở sau khi chờ
    // mạng thì trình duyệt dễ coi là cửa sổ bật lên và chặn), rồi trỏ sang Blob khi nội dung đã về.
    function openBlankTab() {
        let tab = null;
        try {
            tab = window.open('', '_blank');
            if (tab) {
                tab.opener = null; // tab mới không được giữ tham chiếu ngược về Metis
                tab.document.title = 'Metis';
                tab.document.body.textContent = 'Đang tải…';
            }
        } catch (_) { /* không trang trí được tab trống: vẫn dùng tiếp */ }
        return tab;
    }

    function closeTab(tab) {
        if (!tab || tab.closed) return;
        try { tab.close(); } catch (_) { /* tab đã đóng */ }
    }

    function showInTab(tab, href) {
        if (tab && !tab.closed) tab.location.replace(href);
        else if (!window.open(href, '_blank', 'noopener')) {
            throw new Error('Trình duyệt đã chặn tab mới. Hãy cho phép cửa sổ bật lên cho Metis rồi thử lại.');
        }
    }

    function apiUrl(url) {
        return /^https?:\/\//i.test(url) ? url : API_BASE + url;
    }

    function lastSegment(value) {
        const part = String(value || '').split(/[?#]/)[0].split('/').filter(Boolean).pop() || '';
        try { return decodeURIComponent(part); } catch (_) { return part; }
    }

    // Báo cáo AI: HTML do Metis sinh nhưng dữ liệu bên trong (case, kết quả mô hình AI, nhà cung cấp) không tin cậy, và báo cáo
    // cần script của chính nó (sao chép, bật/tắt defang, tải về). Mở thẳng bằng Blob URL thì script chạy với origin của Metis và
    // đọc được token trong localStorage, nên báo cáo chạy trong iframe sandbox KHÔNG có allow-same-origin (origin mờ) cùng CSP chặn
    // mọi kết nối ra ngoài. Giữ đồng bộ với AI_REPORT_HEADERS trong backend/main.py (có test so sánh hai bên).
    const REPORT_SANDBOX = 'allow-scripts allow-modals allow-downloads allow-popups allow-popups-to-escape-sandbox';
    const REPORT_CSP = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline' https://cdnjs.cloudflare.com; "
        + "font-src https://cdnjs.cloudflare.com data:; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'";

    // Blob URL không có tiêu đề Content-Type của máy chủ: thiếu charset thì tiếng Việt bị đọc sai.
    function reportPage(html, title) {
        const wrapper = buildIsolatedPage(String(html), REPORT_CSP, title, REPORT_SANDBOX);
        return new Blob([wrapper], { type: 'text/html;charset=utf-8' });
    }

    // Chèn CSP của báo cáo vào đầu <head> (cho iframe srcdoc trong hộp xem: srcdoc chỉ kế thừa CSP của trang cha).
    function withReportCsp(html) {
        const text = String(html);
        const tag = `<meta http-equiv="Content-Security-Policy" content="${REPORT_CSP}">`;
        const head = /<head[^>]*>/i.exec(text);
        return head ? text.slice(0, head.index + head[0].length) + tag + text.slice(head.index + head[0].length) : tag + text;
    }

    function openReportIn(tab, html, title) {
        try {
            const href = URL.createObjectURL(reportPage(html, title));
            rememberOpened(href);
            showInTab(tab, href);
            return href;
        } catch (err) {
            closeTab(tab);
            throw err;
        }
    }

    // Báo cáo đã có sẵn trong bộ nhớ (hộp xem báo cáo): mở ở tab mới, đồng bộ trong cú bấm.
    function openReport(html, title) {
        return openReportIn(openBlankTab(), html, title);
    }

    // Tải báo cáo từ API bằng fetch có token rồi mở ở tab mới (cách ly như trên). Không dùng cho nội dung khác: openPage().
    async function openHtml(url, init) {
        const tab = openBlankTab();
        try {
            const resp = await window.fetch(apiUrl(url), init || { method: 'GET' });
            if (!resp.ok) throw new Error(await errorText(resp));
            return openReportIn(tab, await resp.text(), lastSegment(url));
        } catch (err) {
            closeTab(tab);
            throw err;
        }
    }

    // ── Mở tài nguyên không tin cậy (artifact của Binary Lab: báo cáo sinh từ mẫu mã độc) ────

    // Chỉ các loại này được hiển thị thẳng trong tab. HTML được bọc cách ly (buildIsolatedPage); mọi loại khác
    // (zip, svg, xml, tệp thực thi...) được tải về, vì SVG/XML mở bằng Blob URL sẽ chạy script với origin của Metis.
    const INLINE_TYPES = ['application/pdf', 'application/json', 'text/plain', 'image/png', 'image/jpeg', 'image/gif', 'image/webp'];
    const DEFAULT_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:";
    const META_CSP_UNSUPPORTED = ['sandbox', 'frame-ancestors', 'report-uri', 'report-to']; // thẻ <meta> bỏ qua các directive này

    // Loại có thể hiển thị trong tab. PDF cần bộ xem PDF của trình duyệt: không có thì Blob bị tải về với tên là UUID
    // và để lại một tab trống, nên coi như tệp tải về (tên đúng, đóng tab).
    function canShow(mime) {
        if (mime === 'text/html') return true;
        if (!INLINE_TYPES.includes(mime)) return false;
        if (mime === 'application/pdf' && typeof navigator !== 'undefined' && navigator && navigator.pdfViewerEnabled === false) return false;
        return true;
    }

    function mimeOf(contentType) {
        return String(contentType || '').split(';')[0].trim().toLowerCase();
    }

    // CSP của máy chủ dùng được trong thẻ <meta>: bỏ các directive mà <meta> không hỗ trợ. Thiếu thì dùng mặc định chặt.
    function cspForMeta(header) {
        const kept = String(header || '').split(';').map((part) => part.trim()).filter(Boolean)
            .filter((part) => !META_CSP_UNSUPPORTED.includes(part.split(/\s+/)[0].toLowerCase()));
        return kept.length ? kept.join('; ') : DEFAULT_CSP;
    }

    // Trang bọc: iframe sandbox (mặc định rỗng: không script, không form, không popup, origin mờ không đọc được token) cộng với
    // CSP của máy chủ; iframe srcdoc kế thừa CSP này. Dựng bằng DOM để trình duyệt tự escape nội dung srcdoc.
    // `sandbox` chỉ nới thêm quyền cần thiết (báo cáo AI cần script) và không bao giờ gồm allow-same-origin.
    function buildIsolatedPage(html, csp, title, sandbox) {
        const doc = document.implementation.createHTMLDocument(String(title || 'Metis'));
        const charset = doc.createElement('meta');
        charset.setAttribute('charset', 'utf-8');
        const policy = doc.createElement('meta');
        policy.setAttribute('http-equiv', 'Content-Security-Policy');
        policy.setAttribute('content', csp);
        const style = doc.createElement('style');
        style.textContent = 'html,body{margin:0;height:100%}iframe{display:block;border:0;width:100%;height:100%}';
        doc.head.appendChild(charset);
        doc.head.appendChild(policy);
        doc.head.appendChild(style);
        const frame = doc.createElement('iframe');
        frame.setAttribute('sandbox', String(sandbox || '').split(/\s+/).filter((t) => t && t !== 'allow-same-origin').join(' '));
        frame.setAttribute('referrerpolicy', 'no-referrer');
        if (/\ballow-scripts\b/.test(sandbox || '')) frame.setAttribute('allow', 'clipboard-write'); // nút sao chép của báo cáo
        frame.setAttribute('srcdoc', html);
        doc.body.appendChild(frame);
        return '<!doctype html>' + doc.documentElement.outerHTML;
    }

    // Tải bằng fetch có token rồi hiển thị an toàn trong tab mới, hoặc tải về nếu loại tệp không hiển thị được.
    // Trả về { action: 'open', href } hoặc { action: 'download', name }.
    async function openPage(url, init) {
        const target = apiUrl(url);
        const tab = openBlankTab();
        try {
            const resp = await window.fetch(target, init || { method: 'GET' });
            if (!resp.ok) throw new Error(await errorText(resp));
            const header = (name) => (resp.headers && typeof resp.headers.get === 'function' ? resp.headers.get(name) : null) || '';
            const disposition = header('Content-Disposition');
            const mime = mimeOf(header('Content-Type'));
            const blob = await resp.blob();
            if (/^\s*attachment/i.test(disposition) || !canShow(mime)) {
                const name = filenameFrom(disposition, lastSegment(target));
                closeTab(tab);
                saveBlob(blob, name);
                return { action: 'download', name };
            }
            let page;
            if (mime === 'text/html') {
                const title = filenameFrom(disposition, lastSegment(target));
                page = new Blob([buildIsolatedPage(await blob.text(), cspForMeta(header('Content-Security-Policy')), title)], { type: 'text/html;charset=utf-8' });
            } else {
                page = new Blob([blob], { type: mime.startsWith('text/') ? `${mime};charset=utf-8` : mime });
            }
            const href = URL.createObjectURL(page);
            rememberOpened(href);
            showInTab(tab, href);
            return { action: 'open', href };
        } catch (err) {
            closeTab(tab);
            throw err;
        }
    }

    // ── Liên kết <a> trỏ vào API ──────────────────────────────────────────────

    const API_ORIGIN = (() => { try { return new URL(API_BASE).origin; } catch (_) { return ''; } })();

    // <a target="_blank" href=API> hoặc <a download href=API> cần token mà trình duyệt không gửi. Trả về cách xử lý,
    // hoặc null nếu không phải liên kết như vậy (liên kết ra ngoài, liên kết cùng tab, blob:, javascript:...).
    function apiLinkSpec(anchor) {
        if (!anchor || typeof anchor.getAttribute !== 'function') return null;
        let url;
        try { url = new URL(anchor.getAttribute('href') || '', API_BASE + '/'); } catch (_) { return null; }
        if (url.origin !== API_ORIGIN || !url.pathname.startsWith('/api/')) return null;
        const download = anchor.hasAttribute('download') || /\/download$/.test(url.pathname) || url.searchParams.get('download') === 'true';
        if (!download && anchor.getAttribute('target') !== '_blank') return null;
        return { url: url.href, download, name: lastSegment(url.pathname) };
    }

    function onApiLinkClick(ev) {
        if (!ev || ev.defaultPrevented) return;
        if (ev.type === 'click' ? ev.button !== 0 : ev.button !== 1) return; // chuột trái hoặc chuột giữa
        const anchor = ev.target && typeof ev.target.closest === 'function' ? ev.target.closest('a[href]') : null;
        const spec = apiLinkSpec(anchor);
        if (!spec) return;
        ev.preventDefault();
        const job = spec.download ? download(spec.url, { method: 'GET' }, spec.name) : openPage(spec.url);
        job.catch((err) => notify(`Không mở được tệp: ${err && err.message ? err.message : err}`));
    }

    function exportStix(indicators, options) {
        const body = buildStixRequest(indicators, options);
        if (!body.indicators.length) return Promise.reject(new Error('Không có IOC nào để xuất.'));
        return download('/api/export/stix', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
        }, 'metis_export.stix2.json');
    }

    // Gọi API rồi lưu cả gói truy vấn (văn bản) thành tệp .txt. Trả về {filename, accepted, queries, skipped}.
    // Backend trả JSON (kèm danh sách IOC bị bỏ qua) chứ không phải tệp, nên không dùng được download().
    async function exportHunt(values, options) {
        const body = buildHuntRequest(values, options);
        if (!body.indicators.length) throw new Error('Không có IOC nào để xuất.');
        const resp = await window.fetch(apiUrl('/api/export/hunt'), {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
        });
        if (!resp.ok) throw new Error(await errorText(resp));
        let pack = null;
        try { pack = await resp.json(); } catch (_) { pack = null; }
        const text = pack && typeof pack.text === 'string' ? pack.text : '';
        if (!text.trim()) throw new Error('Máy chủ không trả về truy vấn nào.');
        const filename = `metis_hunt_${body.format}_${fileStamp(options && options.now)}.txt`;
        saveBlob(new Blob([text], { type: 'text/plain;charset=utf-8' }), filename);
        return {
            filename,
            accepted: Number(pack.accepted) || 0,
            queries: Array.isArray(pack.queries) ? pack.queries.length : 0,
            skipped: Array.isArray(pack.skipped) ? pack.skipped.length : 0,
        };
    }

    function exportCaseStix(caseId, options) {
        const id = String(caseId || '').trim();
        if (!id) return Promise.reject(new Error('Chưa có case để xuất.'));
        const query = options && options.includeSightings === true ? '?include_sightings=true' : '';
        return download(`/api/ai/case/${encodeURIComponent(id)}/export/stix${query}`, { method: 'GET' }, `metis_case_${id}.stix2.json`);
    }

    // ── Hộp chọn xuất STIX cho một IOC ───────────────────────────────────────

    function notify(message) {
        if (typeof window.showNotification === 'function') window.showNotification(message);
    }

    function getTlpPreference() {
        try { return normalizeTlp(localStorage.getItem(TLP_KEY)); } catch (_) { return ''; }
    }

    function setTlpPreference(value) {
        try { localStorage.setItem(TLP_KEY, normalizeTlp(value)); } catch (_) { /* trình duyệt chặn lưu trữ */ }
    }

    function getHuntFormatPreference() {
        try { return normalizeHuntFormat(localStorage.getItem(HUNT_KEY)); } catch (_) { return 'splunk'; }
    }

    function setHuntFormatPreference(value) {
        try { localStorage.setItem(HUNT_KEY, normalizeHuntFormat(value)); } catch (_) { /* trình duyệt chặn lưu trữ */ }
    }

    function getSightingsPreference() {
        try { return localStorage.getItem(SIGHTINGS_KEY) === '1'; } catch (_) { return false; }
    }

    function setSightingsPreference(on) {
        try { localStorage.setItem(SIGHTINGS_KEY, on ? '1' : '0'); } catch (_) { /* trình duyệt chặn lưu trữ */ }
    }

    let openMenu = null; // { el, anchor, off }

    function closeStixMenu() {
        if (!openMenu) return;
        const { el, anchor, off } = openMenu;
        openMenu = null;
        off();
        el.remove();
        if (anchor && typeof anchor.setAttribute === 'function') anchor.setAttribute('aria-expanded', 'false');
    }

    function makeSelect(options, selected) {
        const select = document.createElement('select');
        select.className = 'stix-menu-select';
        for (const [value, label] of options) {
            const option = document.createElement('option');
            option.value = value;
            option.textContent = label;
            select.appendChild(option);
        }
        select.value = selected;
        return select;
    }

    function makeCheck(label, checked, hint) {
        const wrap = document.createElement('label');
        wrap.className = 'stix-menu-check';
        const box = document.createElement('input');
        box.type = 'checkbox';
        box.checked = !!checked;
        const text = document.createElement('span');
        text.textContent = label;
        wrap.title = hint;
        wrap.append(box, text);
        return { wrap, box };
    }

    function makeField(label, control) {
        const wrap = document.createElement('label');
        wrap.className = 'stix-menu-field';
        const text = document.createElement('span');
        text.textContent = label;
        wrap.append(text, control);
        return wrap;
    }

    function openStixMenu(anchor) {
        closeStixMenu();
        const value = String((anchor.dataset && anchor.dataset.value) || '').trim();
        if (!value) return;

        const menu = document.createElement('div');
        menu.className = 'stix-menu';
        menu.setAttribute('role', 'dialog');
        menu.setAttribute('aria-label', 'Xuất STIX 2.1');

        const title = document.createElement('div');
        title.className = 'stix-menu-title';
        title.textContent = 'Xuất STIX 2.1';
        const valueLine = document.createElement('div');
        valueLine.className = 'stix-menu-value';
        valueLine.textContent = value; // textContent: giá trị IOC có thể chứa ký tự HTML
        valueLine.title = value;

        const verdictSelect = makeSelect([
            ['unknown', 'Chưa xác định'],
            ['suspicious', 'Đáng ngờ'],
            ['malicious', 'Độc hại'],
            ['benign', 'Lành tính'],
        ], normalizeVerdict(anchor.dataset && anchor.dataset.verdict));
        const tlpSelect = makeSelect([
            ['', 'Không gắn TLP'],
            ['white', 'TLP:CLEAR'],
            ['green', 'TLP:GREEN'],
            ['amber', 'TLP:AMBER'],
            ['red', 'TLP:RED'],
        ], getTlpPreference());

        const sightings = makeCheck(
            'Kèm sighting "đã thấy trong mạng"', getSightingsPreference(),
            'Chỉ xuất số lần và mốc đầu/cuối của IOC đã được ghi nhận trong Metis; không kèm người ghi nhận hay ghi chú.');

        const hint = document.createElement('p');
        hint.className = 'stix-menu-hint';
        hint.textContent = 'Metis không tự kết luận độc hại thay bạn: mặc định là "Chưa xác định". '
            + 'Sighting là dữ liệu nội bộ của tổ chức nên mặc định tắt.';
        const status = document.createElement('div');
        status.className = 'stix-menu-status';
        status.setAttribute('role', 'status');

        const cancel = document.createElement('button');
        cancel.type = 'button';
        cancel.className = 'stix-menu-btn';
        cancel.textContent = 'Hủy';
        const submit = document.createElement('button');
        submit.type = 'button';
        submit.className = 'stix-menu-btn stix-menu-btn-primary';
        submit.textContent = 'Tải về';
        const buttons = document.createElement('div');
        buttons.className = 'stix-menu-buttons';
        buttons.append(cancel, submit);

        menu.append(title, valueLine, makeField('Đánh giá', verdictSelect), makeField('TLP', tlpSelect), sightings.wrap, hint, status, buttons);

        const host = (anchor.closest && anchor.closest('.result-entry-actions')) || anchor.parentElement || document.body;
        host.appendChild(menu);
        anchor.setAttribute('aria-expanded', 'true');

        const onPointer = (ev) => {
            if (!menu.contains(ev.target) && !anchor.contains(ev.target)) closeStixMenu();
        };
        const onKey = (ev) => {
            if (ev.key === 'Escape') {
                closeStixMenu();
                if (typeof anchor.focus === 'function') anchor.focus();
            }
        };
        document.addEventListener('mousedown', onPointer, true);
        document.addEventListener('keydown', onKey, true);
        openMenu = {
            el: menu,
            anchor,
            off: () => {
                document.removeEventListener('mousedown', onPointer, true);
                document.removeEventListener('keydown', onKey, true);
            },
        };

        cancel.addEventListener('click', closeStixMenu);
        submit.addEventListener('click', async () => {
            submit.disabled = true;
            status.dataset.state = 'busy';
            status.textContent = 'Đang tạo tệp STIX…';
            const tlp = normalizeTlp(tlpSelect.value);
            const includeSightings = sightings.box.checked === true;
            setTlpPreference(tlp);
            setSightingsPreference(includeSightings);
            try {
                const name = await exportStix([{ value, verdict: verdictSelect.value }], { tlp, includeSightings });
                if (openMenu && openMenu.el === menu) closeStixMenu();
                notify(`Đã xuất STIX: ${name}`);
            } catch (err) {
                status.dataset.state = 'error';
                status.textContent = `Xuất thất bại: ${err && err.message ? err.message : err}`;
                submit.disabled = false;
            }
        });
        if (typeof verdictSelect.focus === 'function') verdictSelect.focus();
    }

    function toggleStixMenu(anchor) {
        if (openMenu && openMenu.anchor === anchor) closeStixMenu();
        else openStixMenu(anchor);
    }

    // Ủy quyền ở document: nút được app.js dựng lại bất cứ lúc nào, không cần gắn từng nút.
    document.addEventListener('click', (ev) => {
        const target = ev.target && typeof ev.target.closest === 'function' ? ev.target.closest('[data-action="export-stix"]') : null;
        if (!target) return;
        ev.preventDefault();
        toggleStixMenu(target);
    });

    // Ủy quyền ở document: mọi <a> trỏ vào API (kể cả liên kết app.js/binary-lab.js dựng lại bất cứ lúc nào) đều có token.
    document.addEventListener('click', onApiLinkClick);
    document.addEventListener('auxclick', onApiLinkClick);

    window.MetisExport = {
        filenameFrom,
        safeFilename,
        errorText,
        normalizeVerdict,
        normalizeTlp,
        stixSupports,
        buildStixRequest,
        normalizeHuntFormat,
        buildHuntRequest,
        exportHunt,
        saveBlob,
        download,
        openHtml,
        openReport,
        withReportCsp,
        REPORT_SANDBOX,
        REPORT_CSP,
        openPage,
        mimeOf,
        cspForMeta,
        buildIsolatedPage,
        apiLinkSpec,
        exportStix,
        exportCaseStix,
        // Lựa chọn TLP và sighting của lần xuất trước, dùng chung với hộp xuất của tra cứu hàng loạt.
        getTlpPreference,
        setTlpPreference,
        getSightingsPreference,
        setSightingsPreference,
        getHuntFormatPreference,
        setHuntFormatPreference,
        openStixMenu,
        closeStixMenu,
    };
})();
