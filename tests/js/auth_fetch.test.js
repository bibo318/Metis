'use strict';
// auth.js bọc window.fetch để gắn token phiên. Token chỉ được gửi tới chính máy chủ Metis.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const AUTH_JS = fs.readFileSync(path.join(__dirname, '..', '..', 'frontend', 'auth.js'), 'utf8');
const ORIGIN = 'http://metis.test';

function loadAuth({ token = 'tok-123' } = {}) {
    const calls = [];
    const store = new Map(token ? [['metis_session_token', token]] : []);
    const storage = {
        getItem: (k) => (store.has(k) ? store.get(k) : null),
        setItem: (k, v) => { store.set(k, String(v)); },
        removeItem: (k) => { store.delete(k); },
        key: (i) => [...store.keys()][i] ?? null,
        get length() { return store.size; },
    };
    const win = {
        location: { origin: ORIGIN, href: `${ORIGIN}/` },
        fetch: (input, init) => { calls.push({ input, init }); return Promise.resolve({ ok: true }); },
        addEventListener() {},
        dispatchEvent() {},
    };
    const sandbox = {
        window: win,
        // readyState "loading" => auth.js only registers init(); nothing touches the DOM or the network.
        document: { readyState: 'loading', addEventListener() {} },
        sessionStorage: storage, localStorage: storage,
        URL, Headers, console, CustomEvent: class {}, setTimeout,
    };
    vm.createContext(sandbox);
    vm.runInContext(AUTH_JS, sandbox);
    return { win, calls };
}

const authHeader = (call) => (call.init && call.init.headers ? call.init.headers.get('Authorization') : null);

test('same-origin requests carry the session token', async () => {
    const { win, calls } = loadAuth();
    await win.fetch('/api/meta/sources');
    await win.fetch(`${ORIGIN}/api/orkl/sources`);
    await win.fetch(new URL('/api/poc/stats', ORIGIN));
    await win.fetch(new Request(`${ORIGIN}/api/osv/recent`));
    assert.strictEqual(calls.length, 4);
    for (const call of calls) assert.strictEqual(authHeader(call), 'Bearer tok-123');
});

test('requests to other origins never get the token', async () => {
    const { win, calls } = loadAuth();
    const foreign = [
        'https://third-party.example/collect',
        '//third-party.example/x',
        'http://metis.test.evil.example/',
        'http://metis.test:8080/api/x',   // other port = other origin
        'https://metis.test/api/x',       // other scheme = other origin
        new URL('https://third-party.example/y'),
        new Request('https://third-party.example/z'),
    ];
    for (const url of foreign) await win.fetch(url);
    assert.strictEqual(calls.length, foreign.length);
    for (const call of calls) assert.strictEqual(authHeader(call), null, String(call.input && call.input.url || call.input));
});

test('a caller-supplied Authorization header is left alone', async () => {
    const { win, calls } = loadAuth();
    await win.fetch('/api/x', { headers: { Authorization: 'Bearer other' } });
    assert.strictEqual(authHeader(calls[0]), 'Bearer other');
});

test('no token, no header', async () => {
    const { win, calls } = loadAuth({ token: null });
    await win.fetch('/api/x');
    assert.strictEqual(authHeader(calls[0]), null);
});

test('unparseable input is treated as foreign instead of throwing', async () => {
    const { win, calls } = loadAuth();
    await win.fetch({ url: 'http://[bad' });
    await win.fetch(undefined);
    assert.strictEqual(authHeader(calls[0]), null);
});
