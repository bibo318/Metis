# Maintainer notes

How the code is organised, how it is tested and the rules that the less obvious parts depend on. Read it before you change the verdict logic, the audit log, the history store or the way HTML reports are opened.

- [Architecture](#architecture)
- [Project layout](#project-layout)
- [Backend modules](#backend-modules)
- [Development](#development)
- [Notes for maintainers](#notes-for-maintainers)

## Architecture

```mermaid
flowchart LR
    classDef ui fill:#172033,stroke:#5b8cff,color:#ffffff
    classDef api fill:#332612,stroke:#f2b84b,color:#fff3d1
    classDef ai fill:#311547,stroke:#b76cff,color:#ffffff
    classDef data fill:#12332c,stroke:#2bd4a3,color:#dfffee
    classDef ext fill:#291b1b,stroke:#f87171,color:#ffe5e5

    User["Analyst"]:::ui --> UI["Frontend SPA<br/>index.html, app.js, ai.js, similarity.js, binary-lab.js, infra-hunt.js"]:::ui
    UI --> Search["IOC Search<br/>auto, hash, domain, IP, URL, keyword, infra"]:::ui
    UI --> Modules["Workbenches<br/>Threat Knowledge, Infra Hunt, Binary Lab, YARA, Similarity, CTI, Ransomware, Telegram, Breach, PoC, Downloader"]:::ui
    UI --> AIPanel["Metis AI Panel<br/>chat, pivots, agent, report, attribution"]:::ai

    Search --> API["FastAPI backend<br/>backend/main.py"]:::api
    Modules --> API
    AIPanel --> API

    API --> Intel["intel_query.py<br/>provider adapters and normalizers"]:::api
    API --> LocalEngines["Local engines<br/>Infra Hunt, Binary Lab, YARA, CTI DB, PoC index, Similarity, Ransomware, Telegram"]:::api
    API --> AIServices["AI services<br/>ai_service, ai_case_service, ai_case_agent"]:::ai

    Intel --> Providers["External passive providers<br/>VT, OTX, MISP, ThreatFox, URLScan, Shodan, Censys, GitHub, Twitter/X, RansomLook, Ransomware.live, ORKL, etc."]:::ext
    LocalEngines --> Stores["Local data<br/>SQLite, JSON catalogs, C2 playbooks, YARA repos, RSS cache, reports"]:::data
    AIServices --> AIStores["AI memory and cases<br/>case DB, audit trail, report files"]:::data

    Providers --> API
    Stores --> API
    AIStores --> API
    API --> UI
```

## Project layout

```text
.
|-- backend/                  FastAPI application and all services (see Backend modules)
|   |-- main.py               Routes, start-up tasks, static frontend
|   |-- agent_tools/          Agent bridge routes and tool registry (/api/agent/*)
|   |-- omni_idb/             Binary analysis engine modules
|   |-- omni_runtime/scripts/ Vendored IDAPython and Ghidra scripts
|   `-- data/                 Bundled rules and catalogues; runtime databases are created here (git-ignored)
|-- frontend/                 The single-page interface, served by the backend
|   |-- index.html, styles.css, translations.js
|   |-- app.js                Main controller (most non-AI page wiring)
|   |-- ai.js, similarity.js, binary-lab.js, infra-hunt.js, samples-downloader.js, vt-monitoring.js, ktip-ta.js
|   |-- verdict.js, warninglist.js, sighting.js, ioc-triage.js, bulk-ioc.js
|   |-- history-store.js, history-utils.js, export-utils.js, auth.js, startup-loader.js
|   `-- favicon.*, *.png, metis-mark.svg, site.webmanifest
|-- tests/                    pytest suite; tests/js holds the Node and Playwright tests
|-- docs/                     Guides, screenshots (docs/screenshots) and the brand kit (docs/brand)
|-- scripts/                  render_brand_assets.js, hermes_bridge_smoke.py
|-- website/                  Astro landing page inherited from MANTIS (still carries the MANTIS text)
|-- .github/workflows/        ci.yml (lint and tests), deploy-website.yml (landing page)
|-- .env.example              Documented settings, copied to .env
|-- eslint.config.mjs         ESLint settings (not run by CI)
|-- pyproject.toml            ruff and pytest settings
|-- requirements.txt, requirements-dev.txt
|-- run.bat, start_linux.sh   Launchers
|-- plan.md                   Plan for the Hermes Bridge agent integration
`-- NOTICE.md, LICENSE        Attribution and MIT licence
```

## Backend modules

| Module | Purpose |
| --- | --- |
| `backend/main.py` | FastAPI app, route registration, startup tasks, static frontend serving. |
| `backend/intel_query.py` | IOC provider adapters, source metadata, normalization, lazy provider helpers. |
| `backend/ai_service.py` | AI settings, chat, summaries, pivots, agent runs, audit, attribution/correlation wrappers, YARA AI wrappers. |
| `backend/ai_case_service.py` | AI case DB, evidence extraction, source execution, AEAD run, reports, exports, related cases. |
| `backend/ai_case_agent.py` | Case hypothesis analysis and next-step planning. |
| `backend/ai_pivot_registry.py` | Passive pivot archetype registry. |
| `backend/ai_pivot_policy.py` | Pivot validation, duplicate/noise rejection, safety bounds. |
| `backend/ai_source_router.py` | Source inventory, source priority, source role, next-source planning. |
| `backend/ai_correlation.py` | Entity feature extraction, overlap evidence, contradiction handling, relationship classification. |
| `backend/ai_attribution.py` | Candidate normalization, evidence scoring, contradiction severity, confidence bands. |
| `backend/ai_yara_assistant.py` | YARA parsing, explain, error analysis, safe fix suggestions, auto-fix validation. |
| `backend/yara_*.py` | YARA repo discovery, engine compilation, scanning, workbench validation/save/test support. |
| `backend/similarity_service.py` | Entity store, sample extraction, feature comparison, IDA/Hex-Rays integration support. |
| `backend/binary_lab.py` | Binary Lab job adapter, dual IDA/Ghidra headless dispatch, GoReSym, ILSpy, progress events, artifacts, and case bridge. |
| `backend/infra_hunt_service.py` | Infrastructure hunt engine, seed feature extraction, candidate correlation/scoring, graph generation, persistent hunts. |
| `backend/c2_hunting_catalog.py` | Curated C2 framework hunting playbook catalog and multi-engine query generator. |
| `backend/omni_idb/` | Binary analysis engine modules. |
| `backend/omni_runtime/scripts/` | Vendored IDAPython, authentication, workspace, and report scripts. |
| `backend/todays_intelligence.py` | Daily intelligence aggregation and health/source rollups. |
| `backend/ransomware_monitor.py` | Ransomware victim/group/trend/region/note/crypto aggregation and watchlist. |
| `backend/cti_*.py` | CTI feed configuration, collection, extraction, DB access, and query helpers. |
| `backend/tg_*.py` | Telegram bot investigation, MTProto auth, channel monitor, stealer log parsing, exposure matching. |
| `backend/x_monitor.py` | X/Twitter account monitor and post categorization. |
| `backend/breach_watcher.py` | Breach RSS, HIBP, Infostealers Stats, and Leak-Lookup integration. |
| `backend/pocindex_mod.py` | CVE/PoC/KEV/OSV vulnerability intelligence helpers. |
| `backend/auth_service.py`, `backend/login_throttle.py` | Server-mode users, roles, session tokens, AES-GCM encrypted per-user API keys, and failed-login throttling. |
| `backend/audit_log.py` | Server-mode audit log: a pure ASGI middleware writes who did what, from where, when and with what result into `backend/data/audit.db` (logins, changes, refused requests, a few sensitive reads), with age and size limits and a read-only query for administrators. |
| `backend/stix_export.py` | STIX 2.1 bundles for IOC lists and AI cases (indicator type from verdict, confidence, TLP marking, de-duplication). |
| `backend/taxii_client.py` | TAXII 2.1 client for MITRE ATT&CK and custom servers. |
| `backend/hunt_export.py` | Hunt packs: turns an IOC list into Splunk SPL, Microsoft KQL or Elastic KQL queries (normalised, de-duplicated, chunked, every value escaped as a quoted string). |
| `backend/ioc_store.py` | Sightings: a small SQLite store (`backend/data/ioc_store.db`) of "seen in our network" records per IOC, with IOC normalisation, double-press protection and a per-IOC cap. |
| `backend/ai_triage.py` | AI triage of one IOC: builds a bounded, redacted evidence summary from the verdict banner, asks the configured model, rebuilds the answer from scratch and clamps the proposed action to what the verdict level allows. |
| `backend/warninglists.py` | Local warninglists (MISP, CC0) plus built-in reserved-address checks: tells whether an IOC is known noise (benign) or known infrastructure (info). |
| `backend/software_monitor.py` | Software Watch: asset and CycloneDX SBOM inventory, CVE matching with KEV/EPSS, scheduled scans, webhook alerts. |
| `backend/feed_intel.py` | Local threat-feed IOC database with per-source confidence and expiry, plus read-time confidence decay and staleness flags. |
| `backend/agent_*.py`, `backend/agent_tools/` | Agent bridge: token authentication, permission policy, rate limit, redaction and audit trail for `/api/agent/*`, the MCP server and the command-line tool. |
| `backend/mantis_mcp_server.py`, `backend/mantis_agent_cli.py` | Stdio MCP server and command-line wrapper over the agent tools (the file names are inherited from MANTIS). |
| `backend/vt_hunting_service.py` | VirusTotal Livehunt rulesets and notifications, Retrohunt jobs and the hunting account status. |
| `backend/tweetfeed_service.py` | TweetFeed IOC feed helpers. |
| `backend/misp_galaxy.py`, `backend/misp_query.py`, `backend/misp_updater.py` | MISP Galaxy clusters (downloaded at start-up) and the optional connector to a MISP instance. |
| `backend/net_safety.py` | Outbound URL checks for addresses a user chooses (webhooks, MISP, CTI feeds): public addresses only, re-checked when the connection is made. |
| `backend/param_guard.py`, `backend/unicode_guard.py`, `backend/secret_scrub.py` | Edge guards: integer parameters that fit SQLite, lone UTF-16 surrogates in JSON bodies, API keys removed from error text. |
| `backend/env_loader.py`, `backend/http_defaults.py`, `backend/startup_progress.py` | `.env` loading, the default outbound HTTP timeout and the first-run download progress shown by the start-up screen. |

## Development

```bash
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest
ruff check .
```

- `python -m pytest` runs the unit, API, documentation and frontend tests in `tests/`. The JavaScript tests need Node.js 20 or newer and are skipped without it; API tests are skipped when FastAPI/httpx are not installed. `tests/js/history_store.test.js`, `tests/js/sighting_ui.test.js`, `tests/js/triage_ui.test.js`, `tests/js/auth_menu_ui.test.js`, `tests/js/auth_session_ui.test.js`, `tests/js/auth_audit_ui.test.js`, `tests/js/app_tabs_smoke.test.js`, `tests/js/binary_lab_roles_ui.test.js` and `tests/js/bulk_ui.test.js` also need Playwright with Chromium and skip themselves without them (run one on its own with `NODE_PATH` pointing at a `node_modules` that has `playwright`).
- Tests never read your `.env` (`tests/conftest.py` sets `METIS_SKIP_DOTENV=1`). Importing `backend/main.py` creates SQLite files under `backend/data/`, which git ignores.
- `ruff check .` uses the rules in `pyproject.toml`: syntax errors, undefined names and redefined imports only. `tests/test_lint.py` runs it too, so a new `NameError` fails the test suite.
- `tests/js/lint.test.js` is the JavaScript counterpart: it runs ESLint over `frontend/*.js` and `tests/js/*.js` with the low-noise rules in `eslint.config.mjs` (undeclared names, duplicate object keys, redeclared functions, unreachable code, comparisons with `NaN`), so a typo that would throw `ReferenceError` in the browser fails the suite. It needs `eslint` (10.x, which wants Node.js 20.19 or newer) and `globals@13` where `NODE_PATH` can find them (`npm i eslint globals@13.24.0`) and skips itself without them; CI installs both. The frontend scripts share one global scope and ESLint reads one file at a time, so a name that another script defines (for example `showNotification` from `app.js`) is listed for the file that uses it in `SHARED_GLOBALS` of `eslint.config.mjs`; the same test checks that every listed name is really defined in a script that `index.html` loads.
- Provider adapters are tested with fake HTTP responses; the TAXII client is tested against a local TAXII 2.1 mock server.
- `.github/workflows/ci.yml` runs on every push and pull request: one job installs the Python packages (without the ones that need a compiler or IDA Pro, which the tests do not use), then runs `ruff check .` and `pytest`; a second job installs Playwright with Chromium and ESLint and runs `node --test tests/js/*.test.js`, after checking that Chromium really launches and ESLint really loads so the browser and lint tests cannot be skipped silently.

## Notes for maintainers

- `frontend/app.js` is the main SPA controller and contains most non-AI page wiring.
- `frontend/ai.js` owns AI panel, case controls, agent controls, report controls, and AI rendering.
- `frontend/similarity.js` owns the Similarity module.
- `frontend/history-store.js` is the IndexedDB layer of History Lookups (`MantisHistoryDB`, store `history`, version 2). Its `list` index has the compound key `[type, t, q, size, vlevel, vscore]`, so listing, duplicate detection and trimming run on a key cursor and never load `data` (the full result of every source, often hundreds of KB per entry); only *Xem* reads one full record. Records from version 1 lack some of those key parts and would be invisible to the index, so the upgrade fills in `size`, `vlevel`, `vscore` and `verdict` in place and never deletes anything. `frontend/history-utils.js` holds the pure parts (the 200-entry and size limits, `planSave`, the verdict snapshot, the filter) and is unit-tested in `tests/js/history_utils.test.js`; `tests/js/history_store.test.js` runs the store against the real IndexedDB of Chromium, including an upgrade of legacy v1 records. `MetisVerdict.peek()` gives the same verdict as the banner without touching the DOM, which is what `performSearch` saves with the entry.
- `frontend/verdict.js` builds the IOC verdict banner: `compute()` is a pure function (unit-tested in `tests/js/verdict.test.js`, which also checks the field names it reads against `backend/intel_query.py`) and the DOM part only uses `textContent`. `frontend/warninglist.js` asks `POST /api/warninglist/check` for the indicator of every result (calls are batched per tick, answers are cached for the page session, every failure is swallowed) and hands the answer to the banner through `MetisVerdict.setContext()`; its tests live in `tests/js/warninglist_client.test.js`. `frontend/export-utils.js` owns the STIX export box, the token-aware file downloads and the opening of API content in a new tab. A new tab sends no `Authorization` header, so a plain link to an `/api/` route gets a 401 in server mode; a document-level click handler therefore takes every `<a target="_blank">` or `<a download>` that points at `/api/` and fetches it with the token (`window.open()` on an `/api/` route is still wrong). `MetisExport.openPage()` shows untrusted artifacts (Binary Lab reports built from malware samples) safely: HTML goes into an iframe with an empty `sandbox` (no scripts, opaque origin, no token) under the CSP the server sent, PDF, plain text, JSON and raster images open as Blobs with their own MIME type, and every other type (ZIP, SVG, binaries) is downloaded, because a Blob URL shares Metis's origin. `MetisExport.openHtml()` and `MetisExport.openReport()` open AI reports, which need their own script, so they are not given the empty sandbox: the report goes into an iframe whose `sandbox` has `allow-scripts` but never `allow-same-origin` (opaque origin, so the script cannot read the login token or the API keys in `localStorage`, nor reach the Metis page), under a CSP that blocks every outgoing connection (`connect-src 'none'`, images from `data:` only, stylesheets and fonts only from cdnjs). The backend sends the same policy as a header when an AI report is opened directly (`AI_REPORT_HEADERS` in `backend/main.py`, kept in step with `REPORT_SANDBOX` / `REPORT_CSP` in `frontend/export-utils.js`; a test compares the two). Never open the HTML of a report straight from a Blob URL.
- `frontend/sighting.js` builds the seen-in-your-network bar. It follows `warninglist.js` (`attach()` returns a promise that never rejects, the calls of one tick are batched into one `POST /api/ioc/sightings/summary`, every failure is swallowed) but never caches an answer, because the numbers change whenever someone records a sighting. The bar sits directly under the verdict banner (or under the result header when there is no banner yet), so `rebuildResultSubNav()` in `app.js` puts the source tabs after the bar as well. The same indicator shown in several result blocks is refreshed together through a registry keyed by the normalised value (blocks that left the page are dropped); a result block that is reused for another indicator ignores late answers for the old one. Server text only ever goes through `textContent`. The role checks (`window.authHasRole`) only decide what is drawn; the API enforces the roles. Tests: `tests/js/sighting_client.test.js` (pure functions, batching, wiring) and `tests/js/sighting_ui.test.js` (a real Chromium against a fake backend, including a narrow screen and the STIX export box).
- `frontend/ioc-triage.js` builds the *Phân tích AI* bar (`window.MetisTriage`). Like `sighting.js` it needs two hooks in `app.js`: `attach()` sits next to `MetisSighting.attach` (the only place that knows the indicator and its type; asking again with the same value does nothing, and a result block reused for another indicator drops the old answer and ignores a reply that is still in flight) and `sync()` runs right after `MetisVerdict.update` with the verdict that was just drawn (it shows or hides the bar for the current role and marks an answer as outdated when the fingerprint of the verdict has changed). The request body is rebuilt by `slimVerdict()` from exactly the fields that `backend/ai_triage.py` reads, with length caps, and the sighting numbers come from `MetisSighting.lookup()`; the answer is accepted only in the known shape (`cleanResult()`). The button uses `aria-disabled` while the request runs so that it keeps keyboard focus, server and model text only goes through `textContent`, every failure ends in the status line of the bar, and the result page never depends on this module. Tests: `tests/js/triage_client.test.js` (pure functions, the request body, the contract with the backend and the wiring in `app.js`/`index.html`) and `tests/js/triage_ui.test.js` (a real Chromium against a fake backend: roles, the running state, every error status, the outdated marker, a reused result block, a 390 px screen and hostile text).
- `frontend/bulk-ioc.js` is the *Nhiều IOC* dialog (`window.MetisBulk`). It cannot see the closure of `app.js`, so it reaches the search screen only through `window.MetisBridge` (`classify`, `requestValue`, `keys`, `sourcesFor`, `openInSearch`, defined right after `performSearch`); the API keys come from the same `collectQueryKeys()` that `performSearch` uses, and `MetisVerdict.providers` decides which sources count for which type. The dialog is built with DOM calls only (server text goes through `textContent`), the queue is `runPool()` with two workers, and a run owns one `AbortController`, so *Hủy* and an HTTP 401 stop it the same way; a late answer from a cancelled or replaced run is ignored (`state.run !== run`). Tests: `tests/js/bulk_ioc.test.js` (parsing, ordering, CSV, the queue, and the real classifier and bridge that `tests/js/_app_extract.js` cuts out of `app.js`) and `tests/js/bulk_ui.test.js` (a real Chromium against a fake backend: the running state, cancel, a 401, the CSV and STIX files, hostile server text and a 390 px screen). Hold the fake backend's answers with `api.hold()` instead of relying on delays, so the running-state checks do not depend on how fast the machine is.
- The AI case HTML report (`generate_case_html_report` in `backend/ai_case_service.py`) opens on the same origin as the app, and everything in it comes from the case database, the AI model or external providers, so every value is untrusted. Escape each one with `html_lib.escape()` where it is interpolated, and never build JavaScript from data: the Copy button reads the `data-raw` attribute of its cell instead of `onclick="copyText('...')"`, because the browser decodes `&#x27;` back to a quote before it runs the handler. The per-source summaries in `_build_source_breakdown_html` also go through `_sanitize_summary_html()`, which keeps only the exact formatting tags the code itself emits. `tests/test_ai_report_xss.py` fills every column, typed row, AI JSON field and provider key with attack strings and checks the parsed HTML for foreign tags, `on*` attributes and script text; run it after touching either function. Escaping is the first layer; the browser isolation above is the second, so a missed escape cannot steal the login token. `tests/test_ai_report_headers.py` checks the headers of the three report routes and `tests/js/export_utils.test.js` checks the sandbox and CSP on the frontend.
- The audit log (`backend/audit_log.py`) is an ASGI middleware, not a decorator on each route, so a route added later is covered without anyone registering it, and it also sees the requests that never reach a handler (the `401` and `403` that `require_role` raises, a body that fails validation). It learns who called from `request.state.metis_user`, which `require_role` sets before it checks the role, so a refused request still names the caller. A route adds meaning with `audit_log.annotate(request, action="...", user=..., detail={...})`; never put a secret or a raw body in `detail`. By default every `POST`, `PUT`, `PATCH` and `DELETE` is logged, and the read-only lookups that use `POST` are listed in `LOOKUP_RULES` (first matching prefix wins), so a new write route is logged without anyone remembering to register it. `tests/test_audit_log.py` keeps that list in step with the real routes, fails when a rule no longer matches any route, and fails when a sensitive route (users, keys, settings, deletes) would stop being logged. Tests run with the log redirected to a temporary file (`_isolated_audit_log` in `tests/conftest.py`), so they never write `backend/data/audit.db`. The admin dialog in `frontend/auth.js` (`showAuditModal`) puts every logged value into the page through `escHtml` because user names and paths in the log are chosen by whoever sent the request; `tests/js/auth_audit_ui.test.js` checks that with hostile values, together with filtering, paging and the layout on a desktop and a 390 px screen.
- A fresh install has no database files, and the first request may be *any* route (or a background loop), not the one that happens to call `init_db()` first. A function that opens its own connection without creating the tables first fails with `no such table` (a 500 for a route; for a background loop, one log line and then a wait until the next round, so the feed never loads). `cti_db.connect()` and `tg_intel.connect()` therefore create the schema on the first default connection (once per file, again if the file was deleted while the app ran; `init_db()` calls `connect(path)` with an explicit path, so there is no recursion), and `feed_manager` and `feed_intel.refresh_due()` call `init_db()` before touching `feed_sources`. Do the same in a new module with its own SQLite file. `tests/test_cti_fresh_install.py`, `tests/test_tg_fresh_install.py`, `tests/test_feed_manager.py` and `tests/test_feed_refresh.py` use a temporary database that does not exist yet. To look for the same bug elsewhere, call every route as the first request against a copy of `backend/` with no `data/*.db` files (one process per request) and treat any 5xx other than the deliberate 501 (Windows-only file pickers), 502 (an upstream host is unreachable) and 503 (agent tools need `MANTIS_AGENT_TOKEN`) as a bug. `tests/test_route_status_codes.py` keeps a few routes honest about their status codes: a malformed or unknown id is a 404, an unreachable upstream is a 502, and neither carries the text of a library exception.
- A JSON body can carry half of a UTF-16 surrogate pair: an escape such as `\ud800` with no partner (a browser produces one when it cuts a string in the middle of an emoji, for example `text.slice(0, 200)`, because `JSON.stringify` writes the orphan out as an escape). Python accepts it, but the string cannot be encoded as UTF-8: SQLite refuses to store it and Starlette cannot build the 422/400 answer that echoes it back, so more than half of the write routes answered 500. `backend/unicode_guard.py` handles this once, at the edge. `JsonSurrogateMiddleware` (outermost, pure ASGI) replaces every lone surrogate in a JSON request body with U+FFFD, the way a browser treats broken UTF-8: a valid pair is kept, the replacement has the same length so `Content-Length` stays right, only the candidates are examined (a body of several MB with many `\n` escapes costs about 15 ms), and a body over 16 MiB is passed on untouched. The rule for what counts as JSON is the same as FastAPI's (no `Content-Type`, `application/json`, `application/*+json`). `install_safe_json_response()` gives `JSONResponse.render` a fallback that writes a lone surrogate from an outside source (a VirusTotal file name that is valid on NTFS) as an escape instead of failing. A route that parses JSON itself must call `unicode_guard.sanitize_json_bytes()` first, because uploads and form fields do not pass through the middleware (the SBOM import and the `config` field of a Binary Lab upload do). `tests/test_unicode_guard.py` compares the sanitiser with the real JSON parser on random text. To look for the same bug elsewhere, post a body with a lone surrogate in every field of every write route and treat any 5xx other than the deliberate 502 and 503 as a bug.
- An integer parameter must fit what the code behind it can take. SQLite stores only 64-bit integers, so `LIMIT ? OFFSET ?` or `WHERE id = ?` with `99999999999999999999` raises `OverflowError` and the route answers `500`. `backend/param_guard.py` is a global dependency (`FastAPI(dependencies=[...])`), so it also covers routers included later and every HTTP method: a path or query parameter declared as `int` (also `Optional[int]`, `list[int]`, `Annotated` and parameters of nested dependencies; not `bool`, `float`, `str` or `Union[int, str]`) must stay within ±(2**53 − 1), the largest integer JavaScript can send exactly, otherwise the answer is a `422` of type `int_range`. The bound does not cover arithmetic done on the value, so clamp it in the route: `hours` of `/api/cti/articles` is limited to `cti_query.MAX_WINDOW_HOURS` because `time.time() - hours * 3600` overflows. `tests/test_numeric_params.py` reads every integer parameter of every `GET /api` route from the route table itself and calls it with twenty nines and with `2**53 - 1` (both signs), so a new route is covered without anyone registering it. To find the same kind of bug elsewhere, sweep all routes with hostile values: huge numbers, NUL bytes, `../`, 6000-character strings.
- `backend/main.py` is intentionally large because it exposes the API surface directly.
- For new intelligence sources, update `SOURCE_CAPABILITIES`, add adapter/normalizer logic, expose lazy detail routes if needed, and wire frontend source rendering. A source the AI case should use also needs a place in `SOURCE_PRIORITY` (`backend/ai_source_router.py`) for every lookup type it supports, and, when its data shape is known, an entry in `_STRUCTURED_NORMALIZERS` (`backend/ai_provider_normalizers.py`): the generic text scan would turn the provider's own links, sample file names and MIME types into pivot candidates. A source that always answers, even for harmless indicators, belongs in `CONTEXT_ONLY_SOURCES` so it does not raise the case's confidence. `tests/test_ai_source_router.py` fails when a key-less passive source of the known-file, malware, botnet C2, DNS or internet-infrastructure categories is missing from `SOURCE_PRIORITY`.
- For new AI pivots, add a registry entry, map preferred passive sources, ensure policy validation can classify the artifact, and add frontend action handling only if it needs a new action type.
