/* ============================================================
   Metis Auth — Xác thực và phân quyền frontend
   ============================================================ */
(function () {
    'use strict';

    const TOKEN_KEY = 'metis_session_token';
    const USER_KEY = 'metis_session_user';
    const API_BASE = '/api/auth';

    let _currentUser = null;
    let _menuOpen = false;

    // --- Token storage ---

    function saveSession(token, user) {
        try {
            sessionStorage.setItem(TOKEN_KEY, token);
            sessionStorage.setItem(USER_KEY, JSON.stringify(user));
        } catch (_) {}
        try {
            localStorage.setItem(TOKEN_KEY, token);
            localStorage.setItem(USER_KEY, JSON.stringify(user));
        } catch (_) {}
        _currentUser = user;
    }

    function clearSession() {
        try { sessionStorage.removeItem(TOKEN_KEY); sessionStorage.removeItem(USER_KEY); } catch (_) {}
        try { localStorage.removeItem(TOKEN_KEY); localStorage.removeItem(USER_KEY); } catch (_) {}
        // Xóa API keys đã sync từ server để tránh rò rỉ sang user khác trên cùng browser
        try {
            for (let i = localStorage.length - 1; i >= 0; i--) {
                const k = localStorage.key(i);
                if (k && k.startsWith('ioc_') && k.endsWith('_key')) {
                    localStorage.removeItem(k);
                }
            }
        } catch (_) {}
        _currentUser = null;
    }

    function getToken() {
        try { const t = sessionStorage.getItem(TOKEN_KEY); if (t) return t; } catch (_) {}
        try { return localStorage.getItem(TOKEN_KEY); } catch (_) { return null; }
    }

    function getSavedUser() {
        try {
            const raw = sessionStorage.getItem(USER_KEY) || localStorage.getItem(USER_KEY);
            return raw ? JSON.parse(raw) : null;
        } catch (_) { return null; }
    }

    // --- Sync API keys từ server về localStorage sau login ---

    async function _syncKeysFromServer(token) {
        // Khóa API lưu trên máy chủ chỉ có với phân tích viên trở lên; với quyền xem máy chủ trả 403.
        if (!window.authHasRole('analyst')) return;
        try {
            const resp = await fetch('/api/user/api-keys/bulk-decrypt', {
                headers: { 'Authorization': 'Bearer ' + token }
            });
            if (!resp.ok) return;
            const data = await resp.json();
            for (const [provider, key] of Object.entries(data.keys || {})) {
                if (key) {
                    try { localStorage.setItem('ioc_' + provider + '_key', key); } catch (_) {}
                }
            }
        } catch (_) {}
    }

    // --- Expose globally ---

    window.authGetToken = getToken;
    window.authGetUser = () => _currentUser || getSavedUser();
    window.authIsLoggedIn = () => !!getToken();
    window.authHasRole = function (minRole) {
        const weights = { viewer: 1, analyst: 2, admin: 3 };
        const user = window.authGetUser();
        if (!user) return false;
        return (weights[user.role] || 0) >= (weights[minRole] || 1);
    };

    // Chỉ gắn token vào request cùng origin: không để lộ token phiên cho máy chủ bên thứ ba.
    function _isSameOrigin(input) {
        try {
            const raw = (typeof input === 'string' || input instanceof URL) ? String(input) : ((input && input.url) || '');
            return new URL(raw, window.location.href).origin === window.location.origin;
        } catch (_) { return false; }
    }

    // Phiên hết hạn hoặc bị thu hồi giữa chừng. Chỉ lỗi 401 của chính việc xác thực phiên (require_role ở backend/main.py) mới kèm thử
    // thách "WWW-Authenticate: Bearer"; 401 do khóa nhà cung cấp sai (VirusTotal từ chối key, tải mẫu Triage...) không có dấu này nên
    // không được làm người dùng bị đăng xuất.
    function _isSessionChallenge(resp) {
        try {
            return !!resp && resp.status === 401 && !!resp.headers && typeof resp.headers.get === 'function'
                && /\bbearer\b/i.test(resp.headers.get('WWW-Authenticate') || '');
        } catch (_) { return false; }
    }

    function _handleSessionExpired(usedToken) {
        // Đã đăng xuất, hoặc đây là phản hồi muộn của phiên cũ trong khi đã đăng nhập lại: không động tới phiên hiện tại.
        if (!usedToken || usedToken !== getToken()) return;
        clearSession();
        _removeUserMenu();
        // Hộp thoại modal nằm ở lớp trên cùng và làm phần còn lại của trang không thao tác được: đóng đi để dùng được biểu mẫu đăng nhập.
        document.querySelectorAll('dialog[open]').forEach((dialog) => {
            try { dialog.close(); } catch (_) { /* một hộp thoại không đóng được thì trang đăng nhập bên dưới vẫn phải hiện ra */ }
        });
        if (!document.getElementById('auth-login-overlay')) renderLoginPage('Phiên đăng nhập đã hết hạn. Hãy đăng nhập lại.');
        window.dispatchEvent(new CustomEvent('metis:session-expired'));
    }

    // Inject Authorization header vào mọi fetch cùng origin; phiên hết hạn giữa chừng thì đưa người dùng về trang đăng nhập.
    const _origFetch = window.fetch;
    window.fetch = function (input, init) {
        const token = getToken();
        let sentOurs = false;
        if (token && _isSameOrigin(input)) {
            init = init || {};
            init.headers = new Headers(init.headers || {});
            if (!init.headers.has('Authorization')) {
                init.headers.set('Authorization', 'Bearer ' + token);
            }
            sentOurs = init.headers.get('Authorization') === 'Bearer ' + token; // không phải Authorization do nơi gọi tự đặt cho việc khác
        }
        const pending = _origFetch(input, init);
        if (!sentOurs || !pending || typeof pending.then !== 'function') return pending;
        return pending.then((resp) => {
            if (_isSessionChallenge(resp)) {
                try { _handleSessionExpired(token); } catch (_) { /* lỗi xử lý phiên không được làm hỏng lời gọi gốc */ }
            }
            return resp;
        });
    };

    // --- Login page ---

    // `message` (tùy chọn): thông báo hiện sẵn trên trang, ví dụ lý do phải đăng nhập lại.
    function renderLoginPage(message) {
        // Luôn chỉ có một trang đăng nhập: bản thứ hai làm trùng id biểu mẫu, và sau khi đăng nhập chỉ gỡ được bản trên cùng, bản dưới ở lại che trang.
        const previous = document.getElementById('auth-login-overlay');
        if (previous) previous.remove();
        const overlay = document.createElement('div');
        overlay.id = 'auth-login-overlay';
        overlay.className = 'auth-overlay';
        overlay.innerHTML = `
<div class="auth-card">
  <div class="auth-logo">
    <img class="auth-logo-icon" src="favicon.svg" alt="" width="38" height="38">
    <div>
      <div class="auth-logo-name">Metis</div>
      <div class="auth-logo-sub">Nền tảng Tình báo Mối đe dọa</div>
    </div>
  </div>
  <div class="auth-title">Đăng nhập</div>
  <div class="auth-form-group">
    <label class="auth-label" for="auth-username">Tên đăng nhập</label>
    <input class="auth-input" id="auth-username" type="text" autocomplete="username" placeholder="Nhập tên đăng nhập">
  </div>
  <div class="auth-form-group">
    <label class="auth-label" for="auth-password">Mật khẩu</label>
    <input class="auth-input" id="auth-password" type="password" autocomplete="current-password" placeholder="Nhập mật khẩu">
  </div>
  <button class="auth-btn" id="auth-submit-btn">Đăng nhập</button>
  <div class="auth-error" id="auth-error-msg"></div>
</div>`;
        document.body.appendChild(overlay);

        const userInput = overlay.querySelector('#auth-username');
        const passInput = overlay.querySelector('#auth-password');
        const btn = overlay.querySelector('#auth-submit-btn');
        const errDiv = overlay.querySelector('#auth-error-msg');

        function showErr(msg) {
            errDiv.textContent = msg;
            errDiv.classList.add('visible');
        }
        if (message) showErr(message);

        async function doLogin() {
            const username = userInput.value.trim();
            const password = passInput.value;
            if (!username || !password) { showErr('Vui lòng nhập đầy đủ tên đăng nhập và mật khẩu.'); return; }
            btn.disabled = true;
            btn.textContent = 'Đang đăng nhập…';
            errDiv.classList.remove('visible');
            try {
                const resp = await _origFetch(API_BASE + '/login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username, password }),
                });
                const data = await resp.json();
                if (!resp.ok) {
                    showErr(data.detail || 'Đăng nhập thất bại.');
                    btn.disabled = false;
                    btn.textContent = 'Đăng nhập';
                    return;
                }
                saveSession(data.token, data.user);
                _syncKeysFromServer(data.token);
                overlay.remove();
                _renderUserMenu();
                // Các route dữ liệu giờ cần đăng nhập: cho app nạp lại những gì đã bị 401 trước khi đăng nhập.
                window.dispatchEvent(new CustomEvent('metis:login'));
            } catch (e) {
                showErr('Lỗi kết nối đến máy chủ.');
                btn.disabled = false;
                btn.textContent = 'Đăng nhập';
            }
        }

        btn.addEventListener('click', doLogin);
        passInput.addEventListener('keydown', e => { if (e.key === 'Enter') doLogin(); });
        userInput.addEventListener('keydown', e => { if (e.key === 'Enter') passInput.focus(); });
        setTimeout(() => userInput.focus(), 100);
    }

    // --- User menu ---

    let _menuClickHandler = null;

    // Gỡ menu người dùng cùng dải trống chừa cho nó (lớp has-user-menu, xem auth.css) và trình nghe bấm-ra-ngoài của nó.
    function _removeUserMenu() {
        const menu = document.getElementById('auth-user-menu');
        if (menu) menu.remove();
        document.body.classList.remove('has-user-menu');
        _menuOpen = false;
        if (_menuClickHandler) {
            document.removeEventListener('click', _menuClickHandler);
            _menuClickHandler = null;
        }
    }

    function _renderUserMenu() {
        const user = window.authGetUser();
        if (!user) return;

        const existing = document.getElementById('auth-user-menu');
        if (existing) existing.remove();

        const roleClass = `auth-role-${user.role || 'viewer'}`;
        const roleLabel = { admin: 'Admin', analyst: 'Phân tích viên', viewer: 'Xem' }[user.role] || user.role;
        const initials = (user.username || '?').slice(0, 2).toUpperCase();

        const wrap = document.createElement('div');
        wrap.id = 'auth-user-menu';
        wrap.className = 'auth-user-menu';
        wrap.innerHTML = `
<div class="auth-user-badge" id="auth-badge-btn" title="Tài khoản của bạn">
  <div class="auth-user-avatar">${initials}</div>
  <span>${escHtml(user.username)}</span>
  <span class="auth-role-badge ${roleClass}">${escHtml(roleLabel)}</span>
  <span style="font-size:0.65rem;margin-left:2px;">▾</span>
</div>
<div class="auth-dropdown" id="auth-dropdown">
  <button class="auth-dropdown-item" id="auth-chpw-btn">🔑 Đổi mật khẩu</button>
  ${user.role === 'admin' ? '<button class="auth-dropdown-item" id="auth-users-btn">👥 Quản lý người dùng</button>' : ''}
  ${user.role === 'admin' ? '<button class="auth-dropdown-item" id="auth-audit-btn">📜 Nhật ký kiểm toán</button>' : ''}
  <hr class="auth-dropdown-sep">
  <button class="auth-dropdown-item danger" id="auth-logout-btn">↩ Đăng xuất</button>
</div>`;
        document.body.appendChild(wrap);
        document.body.classList.add('has-user-menu'); // chừa dải trống ở đầu vùng nội dung để menu cố định không đè lên tiêu đề (xem auth.css)

        const badge = wrap.querySelector('#auth-badge-btn');
        const dropdown = wrap.querySelector('#auth-dropdown');
        badge.addEventListener('click', e => {
            e.stopPropagation();
            _menuOpen = !_menuOpen;
            dropdown.classList.toggle('open', _menuOpen);
        });
        if (_menuClickHandler) document.removeEventListener('click', _menuClickHandler);
        _menuClickHandler = () => { _menuOpen = false; dropdown.classList.remove('open'); };
        document.addEventListener('click', _menuClickHandler);

        wrap.querySelector('#auth-logout-btn').addEventListener('click', async () => {
            await doLogout();
        });

        const chpwBtn = wrap.querySelector('#auth-chpw-btn');
        if (chpwBtn) chpwBtn.addEventListener('click', () => { dropdown.classList.remove('open'); _menuOpen = false; showChangePasswordModal(); });

        const usersBtn = wrap.querySelector('#auth-users-btn');
        if (usersBtn) usersBtn.addEventListener('click', () => { dropdown.classList.remove('open'); _menuOpen = false; showUsersModal(); });

        const auditBtn = wrap.querySelector('#auth-audit-btn');
        if (auditBtn) auditBtn.addEventListener('click', () => { dropdown.classList.remove('open'); _menuOpen = false; showAuditModal(); });
    }

    async function doLogout() {
        const token = getToken();
        if (token) {
            try {
                // Gọi thẳng fetch gốc kèm token: nếu token đã hết hạn thì máy chủ trả 401 kèm Bearer, và việc người dùng chủ động đăng xuất
                // không được bị coi là "phiên hết hạn" (không dựng trang đăng nhập kèm lý do, không bắn metis:session-expired).
                await _origFetch(API_BASE + '/logout', { method: 'POST', headers: { 'Authorization': 'Bearer ' + token } });
            } catch (_) {}
        }
        clearSession();
        _removeUserMenu();
        renderLoginPage();
    }

    // --- Change password modal ---

    function showChangePasswordModal() {
        const ov = document.createElement('div');
        ov.className = 'auth-modal-overlay';
        ov.innerHTML = `
<div class="auth-modal">
  <div class="auth-modal-title">Đổi mật khẩu</div>
  <div class="auth-form-group">
    <label class="auth-label">Mật khẩu hiện tại</label>
    <input class="auth-input" id="chpw-old" type="password" placeholder="Mật khẩu hiện tại">
  </div>
  <div class="auth-form-group">
    <label class="auth-label">Mật khẩu mới</label>
    <input class="auth-input" id="chpw-new" type="password" placeholder="Ít nhất 8 ký tự">
  </div>
  <div class="auth-error" id="chpw-err"></div>
  <div class="auth-modal-actions">
    <button class="auth-btn-cancel" id="chpw-cancel">Hủy</button>
    <button class="auth-btn" id="chpw-save" style="width:auto;margin-top:0;padding:9px 20px;">Lưu</button>
  </div>
</div>`;
        document.body.appendChild(ov);
        const oldInput = ov.querySelector('#chpw-old');
        const newInput = ov.querySelector('#chpw-new');
        const errDiv = ov.querySelector('#chpw-err');
        const saveBtn = ov.querySelector('#chpw-save');

        ov.querySelector('#chpw-cancel').addEventListener('click', () => ov.remove());
        ov.addEventListener('click', e => { if (e.target === ov) ov.remove(); });

        saveBtn.addEventListener('click', async () => {
            const old_password = oldInput.value;
            const new_password = newInput.value;
            if (!old_password || !new_password) { errDiv.textContent = 'Vui lòng điền đầy đủ.'; errDiv.classList.add('visible'); return; }
            saveBtn.disabled = true;
            try {
                const resp = await fetch(API_BASE + '/change-password', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ old_password, new_password }),
                });
                const data = await resp.json();
                if (!resp.ok) { errDiv.textContent = data.detail || 'Thất bại.'; errDiv.classList.add('visible'); saveBtn.disabled = false; return; }
                ov.remove();
                clearSession();
                _removeUserMenu(); // phiên cũ đã bị xóa: menu của nó không được ở lại trên trang đăng nhập
                renderLoginPage();
            } catch (e) {
                errDiv.textContent = 'Lỗi kết nối.'; errDiv.classList.add('visible'); saveBtn.disabled = false;
            }
        });
        setTimeout(() => oldInput.focus(), 50);
    }

    // --- Users management modal (admin only) ---

    async function showUsersModal() {
        const ov = document.createElement('div');
        ov.className = 'auth-modal-overlay';
        ov.id = 'auth-users-modal';
        ov.innerHTML = `
<div class="auth-modal" style="max-width:520px;width:95vw;">
  <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:16px;">
    <div class="auth-modal-title" style="margin:0;">Quản lý người dùng</div>
    <button class="auth-btn-cancel" id="users-modal-close">✕</button>
  </div>
  <div id="users-list-wrap" style="max-height:280px;overflow-y:auto;margin-bottom:16px;"></div>
  <hr style="border-color:rgba(255,255,255,0.08);margin:12px 0;">
  <div style="font-weight:600;font-size:0.85rem;color:#94a3b8;margin-bottom:12px;">Thêm người dùng mới</div>
  <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
    <div class="auth-form-group" style="margin:0"><input class="auth-input" id="nu-username" placeholder="Tên đăng nhập"></div>
    <div class="auth-form-group" style="margin:0"><input class="auth-input" id="nu-password" type="password" placeholder="Mật khẩu"></div>
  </div>
  <div class="auth-form-group" style="margin-top:10px;">
    <select class="auth-input" id="nu-role" style="cursor:pointer;">
      <option value="viewer">Xem (viewer)</option>
      <option value="analyst" selected>Phân tích viên (analyst)</option>
      <option value="admin">Quản trị (admin)</option>
    </select>
  </div>
  <div class="auth-error" id="nu-err"></div>
  <div class="auth-modal-actions">
    <button class="auth-btn" id="nu-create-btn" style="width:auto;margin-top:0;padding:9px 20px;">Tạo tài khoản</button>
  </div>
</div>`;
        document.body.appendChild(ov);
        ov.querySelector('#users-modal-close').addEventListener('click', () => ov.remove());
        ov.addEventListener('click', e => { if (e.target === ov) ov.remove(); });

        async function editUser(userId, username, currentRole) {
            const eOv = document.createElement('div');
            eOv.className = 'auth-modal-overlay';
            eOv.innerHTML = `
<div class="auth-modal" style="max-width:380px;width:90vw;">
  <div class="auth-modal-title">Sửa tài khoản: ${escHtml(username)}</div>
  <div class="auth-form-group">
    <label style="font-size:0.8rem;color:#94a3b8;">Vai trò</label>
    <select class="auth-input" id="eu-role" style="cursor:pointer;">
      <option value="viewer" ${currentRole==='viewer'?'selected':''}>Xem (viewer)</option>
      <option value="analyst" ${currentRole==='analyst'?'selected':''}>Phân tích viên (analyst)</option>
      <option value="admin" ${currentRole==='admin'?'selected':''}>Quản trị (admin)</option>
    </select>
  </div>
  <div class="auth-form-group">
    <label style="font-size:0.8rem;color:#94a3b8;">Đặt lại mật khẩu (để trống = không đổi)</label>
    <input class="auth-input" id="eu-password" type="password" placeholder="Mật khẩu mới (≥ 8 ký tự)">
  </div>
  <div class="auth-error" id="eu-err"></div>
  <div class="auth-modal-actions">
    <button class="auth-btn-cancel" id="eu-cancel">Hủy</button>
    <button class="auth-btn" id="eu-save" style="width:auto;margin:0;padding:9px 20px;">Lưu</button>
  </div>
</div>`;
            document.body.appendChild(eOv);
            eOv.querySelector('#eu-cancel').addEventListener('click', () => eOv.remove());
            eOv.addEventListener('click', e => { if (e.target === eOv) eOv.remove(); });
            const errDiv = eOv.querySelector('#eu-err');
            eOv.querySelector('#eu-save').addEventListener('click', async () => {
                const role = eOv.querySelector('#eu-role').value;
                const newPw = eOv.querySelector('#eu-password').value;
                errDiv.classList.remove('visible');
                const saveBtn = eOv.querySelector('#eu-save');
                saveBtn.disabled = true;
                const payload = { role };
                if (newPw) payload.new_password = newPw;
                try {
                    const r = await fetch('/api/admin/users/' + userId, {
                        method: 'PATCH',
                        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + (getToken() || '') },
                        body: JSON.stringify(payload)
                    });
                    const d = await r.json().catch(() => ({}));
                    if (!r.ok) { errDiv.textContent = d.detail || 'Lỗi.'; errDiv.classList.add('visible'); saveBtn.disabled = false; return; }
                    eOv.remove();
                    await loadUsers();
                } catch (e) {
                    errDiv.textContent = 'Lỗi kết nối.'; errDiv.classList.add('visible'); saveBtn.disabled = false;
                }
            });
        }

        async function loadUsers() {
            const wrap = ov.querySelector('#users-list-wrap');
            wrap.innerHTML = '<div style="color:#64748b;font-size:0.82rem;padding:8px 0;">Đang tải…</div>';
            try {
                const resp = await fetch('/api/admin/users', {
                    headers: { 'Authorization': 'Bearer ' + (getToken() || '') }
                });
                if (!resp.ok) { wrap.innerHTML = '<div style="color:#f87171;font-size:0.82rem;">Lỗi tải danh sách.</div>'; return; }
                const data = await resp.json();
                const me = window.authGetUser();
                wrap.innerHTML = data.users.map(u => `
<div style="display:flex;align-items:center;justify-content:space-between;padding:8px 0;border-bottom:1px solid rgba(255,255,255,0.06);">
  <div style="display:flex;align-items:center;gap:8px;">
    <div class="auth-user-avatar" style="width:26px;height:26px;font-size:0.7rem;">${escHtml((u.username||'?').slice(0,2).toUpperCase())}</div>
    <div>
      <div style="font-size:0.85rem;color:#f8fafc;">${escHtml(u.username)}</div>
      <div style="font-size:0.72rem;color:#64748b;">${u.last_login ? new Date(u.last_login*1000).toLocaleDateString('vi-VN') : 'Chưa đăng nhập'}</div>
    </div>
  </div>
  <div style="display:flex;align-items:center;gap:8px;">
    <span class="auth-role-badge auth-role-${u.role}">${escHtml(u.role)}</span>
    ${u.id !== me?.id ? `<button class="auth-dropdown-item" data-edit-uid="${escHtml(u.id)}" data-edit-role="${escHtml(u.role)}" data-edit-name="${escHtml(u.username)}" style="padding:3px 8px;border-radius:4px;font-size:0.76rem;" title="Sửa">✏</button><button class="auth-dropdown-item danger" data-uid="${escHtml(u.id)}" style="padding:3px 8px;border-radius:4px;font-size:0.76rem;" title="Xóa">🗑</button>` : '<span style="font-size:0.72rem;color:#64748b;">(bạn)</span>'}
  </div>
</div>`).join('');
                wrap.querySelectorAll('button[data-uid]').forEach(btn => {
                    btn.addEventListener('click', async () => {
                        if (!confirm(`Xóa người dùng "${btn.closest('div').querySelector('.auth-user-avatar').nextElementSibling?.querySelector('div')?.textContent}"?`)) return;
                        btn.disabled = true;
                        const resp2 = await fetch('/api/admin/users/' + btn.dataset.uid, {
                            method: 'DELETE',
                            headers: { 'Authorization': 'Bearer ' + (getToken() || '') }
                        });
                        if (resp2.ok) await loadUsers();
                        else btn.disabled = false;
                    });
                });
                wrap.querySelectorAll('button[data-edit-uid]').forEach(btn => {
                    btn.addEventListener('click', () => editUser(btn.dataset.editUid, btn.dataset.editName, btn.dataset.editRole));
                });
            } catch (e) {
                wrap.innerHTML = '<div style="color:#f87171;font-size:0.82rem;">Lỗi kết nối.</div>';
            }
        }

        await loadUsers();

        const nuErrDiv = ov.querySelector('#nu-err');
        ov.querySelector('#nu-create-btn').addEventListener('click', async () => {
            const username = ov.querySelector('#nu-username').value.trim();
            const password = ov.querySelector('#nu-password').value;
            const role = ov.querySelector('#nu-role').value;
            nuErrDiv.classList.remove('visible');
            if (!username || !password) { nuErrDiv.textContent = 'Điền đủ thông tin.'; nuErrDiv.classList.add('visible'); return; }
            const btn = ov.querySelector('#nu-create-btn');
            btn.disabled = true;
            try {
                const resp = await fetch('/api/admin/users', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + (getToken() || '') },
                    body: JSON.stringify({ username, password, role }),
                });
                const data = await resp.json();
                if (!resp.ok) { nuErrDiv.textContent = data.detail || 'Lỗi.'; nuErrDiv.classList.add('visible'); btn.disabled = false; return; }
                ov.querySelector('#nu-username').value = '';
                ov.querySelector('#nu-password').value = '';
                await loadUsers();
                btn.disabled = false;
            } catch (e) {
                nuErrDiv.textContent = 'Lỗi kết nối.'; nuErrDiv.classList.add('visible'); btn.disabled = false;
            }
        });
    }

    // --- Nhật ký kiểm toán (chỉ admin) ---
    // Đọc GET /api/admin/audit (mới nhất trước). Mọi giá trị lấy từ nhật ký (tên người dùng, đường dẫn, chi tiết) đều do người ngoài quyết định một
    // phần (tên đăng nhập thử, đường dẫn bị dò), nên chỉ được đưa vào trang qua escHtml, trong thuộc tính thì luôn dùng dấu nháy kép.

    const AUDIT_PAGE_SIZE = 50;
    const AUDIT_CATEGORIES = { auth: 'Đăng nhập', change: 'Thay đổi', read: 'Đọc nhạy cảm', denied: 'Bị từ chối' };
    const AUDIT_DETAIL_SHOWN = 140;

    // Chi tiết thường là một đối tượng nhỏ ({"target": ..., "role": ...}): hiện dạng khóa=giá trị cho dễ đọc.
    function auditDetailText(detail) {
        if (detail === null || detail === undefined || detail === '') return '';
        if (typeof detail !== 'object') return String(detail);
        return Object.entries(detail)
            .map(([key, value]) => `${key}=${value !== null && typeof value === 'object' ? JSON.stringify(value) : value}`)
            .join(' · ');
    }

    function auditRowHtml(ev) {
        const when = Number(ev.ts) ? new Date(Number(ev.ts) * 1000).toLocaleString('vi-VN') : '';
        const known = Object.prototype.hasOwnProperty.call(AUDIT_CATEGORIES, ev.category) ? ev.category : 'other';
        const code = Number(ev.status) || 0;
        const statusClass = code >= 500 ? 'err' : (code >= 400 ? 'warn' : 'ok');
        const detail = auditDetailText(ev.detail);
        const shown = detail.length > AUDIT_DETAIL_SHOWN ? detail.slice(0, AUDIT_DETAIL_SHOWN) + '…' : detail;
        const request = [ev.method, ev.path].filter(Boolean).join(' ');
        const who = ev.username
            ? `${escHtml(ev.username)}${ev.role ? `<div class="auth-audit-sub">${escHtml(ev.role)}</div>` : ''}`
            : '<span class="auth-audit-muted">(ẩn danh)</span>';
        return `<tr>
  <td class="auth-audit-nowrap">${escHtml(when)}</td>
  <td><span class="auth-audit-cat auth-audit-cat-${known}">${escHtml(AUDIT_CATEGORIES[ev.category] || ev.category || '')}</span></td>
  <td>${who}</td>
  <td class="auth-audit-mono" title="${escHtml(request)}">${escHtml(ev.action)}</td>
  <td><span class="auth-audit-status ${statusClass}">${escHtml(String(ev.status ?? ''))}</span></td>
  <td class="auth-audit-mono auth-audit-nowrap">${escHtml(ev.ip)}</td>
  <td class="auth-audit-mono auth-audit-detail" title="${escHtml(detail)}">${escHtml(shown)}</td>
</tr>`;
    }

    function auditTableHtml(items) {
        if (!items.length) return '<div class="auth-audit-empty">Không có sự kiện nào khớp.</div>';
        return `<table class="auth-audit-table"><thead><tr><th>Thời gian</th><th>Loại</th><th>Người dùng</th><th>Hành động</th><th>Mã</th><th>IP</th><th>Chi tiết</th></tr></thead><tbody>${items.map(auditRowHtml).join('')}</tbody></table>`;
    }

    function showAuditModal() {
        const old = document.getElementById('auth-audit-modal');
        if (old) old.remove();
        const ov = document.createElement('div');
        ov.className = 'auth-modal-overlay';
        ov.id = 'auth-audit-modal';
        ov.innerHTML = `
<div class="auth-modal auth-audit-modal">
  <div class="auth-audit-head">
    <div class="auth-modal-title" style="margin:0;">Nhật ký kiểm toán</div>
    <button class="auth-btn-cancel" id="audit-close" title="Đóng">✕</button>
  </div>
  <div class="auth-audit-filters">
    <input class="auth-input" id="audit-username" placeholder="Tên đăng nhập (đầu chuỗi)" maxlength="64" autocomplete="off">
    <input class="auth-input" id="audit-action" placeholder="Hành động (đầu chuỗi), ví dụ auth.login" maxlength="120" autocomplete="off">
    <select class="auth-input" id="audit-category" style="cursor:pointer;">
      <option value="">Mọi loại</option>
      <option value="auth">Đăng nhập</option>
      <option value="change">Thay đổi</option>
      <option value="read">Đọc nhạy cảm</option>
      <option value="denied">Bị từ chối</option>
    </select>
    <button class="auth-btn" id="audit-refresh">Lọc</button>
  </div>
  <div class="auth-audit-scroll" id="audit-table-wrap"></div>
  <div class="auth-audit-pager">
    <span class="auth-audit-muted" id="audit-range"></span>
    <span>
      <button class="auth-btn-cancel" id="audit-newer">‹ Mới hơn</button>
      <button class="auth-btn-cancel" id="audit-older">Cũ hơn ›</button>
    </span>
  </div>
  <div class="auth-audit-note" id="audit-note"></div>
</div>`;
        document.body.appendChild(ov);

        const tableWrap = ov.querySelector('#audit-table-wrap');
        const rangeEl = ov.querySelector('#audit-range');
        const noteEl = ov.querySelector('#audit-note');
        const newerBtn = ov.querySelector('#audit-newer');
        const olderBtn = ov.querySelector('#audit-older');
        let offset = 0;
        let seq = 0; // chỉ phản hồi của lần tải mới nhất được hiện (đổi bộ lọc nhanh thì phản hồi chậm của lần trước không được ghi đè)

        function close() {
            seq += 1;
            window.removeEventListener('metis:session-expired', close);
            ov.remove();
        }
        // Phiên hết hạn thì trang đăng nhập hiện ra (xem _handleSessionExpired): hộp thoại cũ không được ở lại sau khi đăng nhập lại.
        window.addEventListener('metis:session-expired', close);
        ov.querySelector('#audit-close').addEventListener('click', close);
        ov.addEventListener('click', e => { if (e.target === ov) close(); });

        async function load() {
            const mine = ++seq;
            const params = new URLSearchParams({ limit: String(AUDIT_PAGE_SIZE), offset: String(offset) });
            const username = ov.querySelector('#audit-username').value.trim();
            const action = ov.querySelector('#audit-action').value.trim();
            const category = ov.querySelector('#audit-category').value;
            if (username) params.set('username', username);
            if (action) params.set('action', action);
            if (category) params.set('category', category);
            tableWrap.innerHTML = '<div class="auth-audit-empty">Đang tải…</div>';
            newerBtn.disabled = true;
            olderBtn.disabled = true;
            let data = null;
            let failure = '';
            try {
                const resp = await fetch('/api/admin/audit?' + params.toString(), { headers: { 'Authorization': 'Bearer ' + (getToken() || '') } });
                if (resp.ok) {
                    data = await resp.json();
                } else {
                    const body = await resp.json().catch(() => ({}));
                    failure = typeof body.detail === 'string' && body.detail ? body.detail : `Lỗi tải nhật ký (${resp.status}).`;
                }
            } catch (_) {
                failure = 'Lỗi kết nối.';
            }
            if (mine !== seq) return; // có lần tải mới hơn, hoặc hộp thoại đã đóng
            if (!data || !Array.isArray(data.items)) {
                tableWrap.innerHTML = `<div class="auth-audit-empty auth-audit-fail">${escHtml(failure || 'Phản hồi không hợp lệ.')}</div>`;
                rangeEl.textContent = '';
                return;
            }
            const total = Number(data.total) || 0;
            if (!data.items.length && offset > 0) { // bản ghi cũ đã bị dọn trong lúc xem: quay về trang đầu
                offset = 0;
                return load();
            }
            tableWrap.innerHTML = auditTableHtml(data.items);
            rangeEl.textContent = total ? `${offset + 1}–${offset + data.items.length} / ${total}` : '0 sự kiện';
            newerBtn.disabled = offset <= 0;
            olderBtn.disabled = offset + data.items.length >= total;
            const keep = data.retention || {};
            const days = Number(keep.days) > 0 ? `${Number(keep.days)} ngày` : 'không giới hạn thời gian';
            noteEl.textContent = `Chỉ đọc: không có thao tác sửa hay xóa bản ghi. Giữ tối đa ${Number(keep.max_rows) || '?'} dòng, ${days}.`;
        }

        const reload = () => { offset = 0; load(); };
        ov.querySelector('#audit-refresh').addEventListener('click', reload);
        ov.querySelector('#audit-category').addEventListener('change', reload);
        for (const id of ['#audit-username', '#audit-action']) {
            ov.querySelector(id).addEventListener('keydown', e => { if (e.key === 'Enter') reload(); });
        }
        newerBtn.addEventListener('click', () => { offset = Math.max(0, offset - AUDIT_PAGE_SIZE); load(); });
        olderBtn.addEventListener('click', () => { offset += AUDIT_PAGE_SIZE; load(); });

        load();
    }

    // --- Helpers ---

    function escHtml(s) {
        return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
    }

    // --- Server mode check & init ---

    async function checkServerMode() {
        try {
            const resp = await _origFetch('/api/auth/me', {
                headers: { 'Authorization': 'Bearer ' + (getToken() || '') }
            });
            if (resp.ok) {
                const user = await resp.json();
                _currentUser = user;
                try { sessionStorage.setItem(USER_KEY, JSON.stringify(user)); } catch (_) {}
                return { serverMode: true, authenticated: true, user };
            }
            if (resp.status === 401) {
                return { serverMode: true, authenticated: false };
            }
            return { serverMode: false, authenticated: true };
        } catch (_) {
            return { serverMode: false, authenticated: true };
        }
    }

    async function init() {
        const { serverMode, authenticated, user } = await checkServerMode();
        if (!serverMode) {
            return;
        }
        if (!authenticated) {
            renderLoginPage();
            return;
        }
        _currentUser = user || getSavedUser();
        _renderUserMenu();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

    window.authInit = init;
    window.authLogout = doLogout;
    window.authShowUsersModal = showUsersModal;
    window.authShowAuditModal = showAuditModal;

})();
