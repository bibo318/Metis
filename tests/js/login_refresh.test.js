'use strict';
// In server mode the first page load happens behind the login screen, so every startup call to a
// login-guarded route gets a 401. The app has to repeat those calls when auth.js announces
// `metis:login`, and it must not fire any of them while app.js is still being parsed: auth.js loads
// last and is what adds the session token to fetch, so a parse-time call never carries the token.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const FRONTEND = path.join(__dirname, '..', '..', 'frontend');
const read = (name) => fs.readFileSync(path.join(FRONTEND, name), 'utf8');
const APP = read('app.js');
const AI = read('ai.js');
const AUTH = read('auth.js');

const reloadsOnLogin = (src, handler) =>
    new RegExp(`addEventListener\\(\\s*['"]metis:login['"]\\s*,\\s*${handler}\\s*\\)`).test(src);

test('auth.js announces a successful sign-in with the metis:login event', () => {
    assert.match(AUTH, /new CustomEvent\(\s*['"]metis:login['"]\s*\)/);
});

for (const handler of ['loadSourceMetadata', 'loadAutocompleteMeta', 'swFetchSummary']) {
    test(`app.js loads ${handler} again after sign-in`, () => {
        assert.ok(reloadsOnLogin(APP, handler), `${handler} must run again on metis:login`);
    });
}

test('app.js redraws the home dashboard after sign-in', () => {
    const blocks = APP.match(/addEventListener\(\s*['"]metis:login['"]\s*,\s*\(\)\s*=>\s*\{[\s\S]*?\}\s*\)\s*;/g) || [];
    assert.ok(blocks.some((b) => /renderHomeDashboard\(\)/.test(b)), 'no metis:login listener redraws the dashboard');
});

test('ai.js loads its settings again after sign-in', () => {
    assert.ok(reloadsOnLogin(AI, 'loadSettings'));
});

test('the Software Watch badge is not fetched while app.js is still being parsed', () => {
    // Only a call nested in the DOM-ready check may exist; a bare statement at the end of the closure
    // runs before auth.js has patched fetch, so it goes out without the session token.
    assert.doesNotMatch(APP, /^ {4}swFetchSummary\(\);\s*$/m);
});
