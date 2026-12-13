# Server mode, access control and data

Metis runs in one of two modes. **Workstation mode** (the default) is a single-user tool on your own machine: there is no login and every request is treated as a local administrator. **Server mode** is for a shared host: every request needs a login, roles decide what a user may do and an audit log is kept. This page describes the differences, the settings that control them, where Metis keeps its data and the safety assumptions the code makes.

- [Workstation and server mode](#workstation-and-server-mode)
- [Environment variables](#environment-variables)
- [Runtime data](#runtime-data)
- [Safety notes](#safety-notes)

## Workstation and server mode

By default Metis runs as a single-user workstation: there is no login and every API call is treated as a local administrator. Use that mode on `127.0.0.1` only.

For a shared host set `METIS_SERVER_MODE=1` (see `.env.example`). In server mode:

- Every API route needs a session token (`Authorization: Bearer <token>` from `POST /api/auth/login`), except the page itself, the login route, and the two startup-status endpoints. The browser attaches the token automatically, and only to requests for its own origin.
- A session token lasts 7 days. When one expires or is revoked while the page is open (an administrator disabled the account, the secret key changed), the API answers `401` with `WWW-Authenticate: Bearer`, which only the session check sends. `frontend/auth.js` recognises exactly that answer, and only for a request that carried the current token: it clears the session, removes the user menu, closes any open dialog, shows the login page with the reason, and fires a `metis:session-expired` event on `window`. A `401` without that challenge (a wrong VirusTotal key, a rejected Triage sample download) never logs anyone out, and neither does an answer that arrives after a new login. After the next login `metis:login` fires so the app can reload what failed.
- Roles are `viewer` (read data and run lookups), `analyst` (also change data, import, scan and poll TAXII) and `admin` (users, feed toggles and TAXII servers).
- Anything that reads the server's own disk or makes the server run a program is administrator-only: the folder and tool pickers (`/api/yara/browse-path`, `/api/similarity/browse-path`, `/api/similarity/select-ida`, `/api/binary-lab/select-*`), testing a YARA rule against a server path (`/api/yara/workbench/test-path`) and saving Binary Lab settings. An analyst can still start Binary Lab jobs and tune the options of a single run, but a job or a provider test may not change the IDA, Ghidra, GoReSym or ILSpy path, a CLI executable or an API base URL: it can only send back the saved value or, after switching provider, that provider's public default. `/api/ai/test` works the same way for the AI provider and endpoint, so the stored AI key cannot be aimed at another host. The Binary Lab settings page tells non-administrators why *Save Settings* is disabled.
- The server never calls into an internal network on behalf of a user-chosen URL. A MISP URL typed in a lookup (any role), a CTI feed URL added by an analyst and the URL of a custom TAXII server added by an administrator (checked when it is added and again on every poll, so a server saved earlier is covered too), plus every redirect, feed auto-discovery link and article link they lead to, must resolve to public addresses only; that blocks `127.0.0.1`, private ranges and the cloud metadata address `169.254.169.254`. The MISP URL set by the administrator in `MISP_URL` is trusted even when it is internal, and the server's MISP key (`MISP_API_KEY`) is only ever sent to that URL: a user-chosen MISP URL is used with the user's own key, without following redirects. Set `METIS_ALLOW_PRIVATE_URLS=1` to let users reach internal MISP or feed hosts. Requests that go through an HTTP(S) proxy are resolved by the proxy, so only literal internal IP addresses can be refused there. In every mode, including the workstation, a feed or article link is only opened over `http://` or `https://`: a `<link href="file:///...">` on a page, or an `ftp://` or `data:` URL, is refused instead of reading a local file. The address is checked again at the moment the connection is made, on every redirect hop, so a domain that answers with a public address for the check and `127.0.0.1` or `169.254.169.254` for the connection (DNS rebinding) is refused too; outgoing webhooks, which may only ever reach public addresses, get the same guard in every mode. Known limit: behind an HTTP(S) proxy the proxy makes the connection, so that guard stays off for those requests. Workstation mode otherwise keeps reaching internal hosts.
- The first administrator is created at startup. Set `METIS_ADMIN_USER` and `METIS_ADMIN_PASSWORD` (at least 8 characters) to choose the credentials. Without a password a random one is printed once in the server console.
- Repeated failed logins are throttled per user and per IP address (`METIS_LOGIN_MAX_FAILURES`, `METIS_LOGIN_WINDOW_S`). A login for a name that does not exist (or whose account is disabled) does the same password hashing work as a wrong password, so the response time does not reveal which accounts exist; a password stored with the older, cheaper hash is rewritten with the current one at its next successful login. Creating a user whose name is taken answers `400` with a clear message.
- The interactive API docs (`/docs`, `/redoc`, `/openapi.json`) are off unless `METIS_ENABLE_DOCS=1`.
- Server mode keeps an audit log in `backend/data/audit.db`. It records logins (success, failure, throttled), every change (`POST`, `PUT`, `PATCH`, `DELETE`) except the read-only lookups that happen to use `POST` (IOC lookups, `/api/warninglist/check`, `/api/ioc/triage`, the ransomware and X monitor reads and similar), every refused request (`401`, `403`, `429`) and a few sensitive reads (decrypted provider keys, anything under `/api/admin/`, which includes the log itself). Each entry has the time, a category, an action, the method and the path with ids replaced by `{id}`, the status, the user and role, the client address and a short detail such as the target account of a user change. It never stores request or response bodies, query strings (a token can sit there) or keys. A failed login keeps the user name only when that account exists; an unknown name is kept as a short keyed hash, enough to see the same name tried again, because people often type a password into the user-name box. The address is the one uvicorn reports for the connection: behind a reverse proxy set uvicorn's `--forwarded-allow-ips` so it is the real client rather than the proxy. Administrators open it from the user menu (*Nhật ký kiểm toán*) or with `GET /api/admin/audit`; there is no route that edits or deletes an entry. The newest `METIS_AUDIT_MAX_ROWS` entries (default 200000, at least 1000) and the last `METIS_AUDIT_RETENTION_DAYS` days (default 365, `0` for no age limit) are kept, oldest first out; `METIS_AUDIT=0` switches it off. Workstation mode has one local user and writes no log. Writing the log never fails a request: an error is only logged.
- Provider keys saved on a user account (`/api/user/api-keys`) are encrypted at rest with AES-GCM and fill in lookups, and the sources an AI case runs, when the browser sends no key. A key set as a server environment variable, for example `CRIMINALIP_API_KEY`, is used for every user.
- `METIS_SECRET_KEY` signs sessions and encrypts those keys. It is generated and appended to `.env` on first start; back it up together with `backend/data/`, because stored keys cannot be decrypted without it.
- When the server is reachable from other machines, terminate HTTPS in front of it and restrict `MANTIS_ALLOWED_ORIGINS`.

## Environment variables

Copy `.env.example` to `.env` in the project root for a documented starting point. The server reads that file at start-up; a variable that is already set in the shell wins over the file, and empty values are ignored. `METIS_SKIP_DOTENV=1` ignores the file completely (the tests do this).

Settings that belong to Metis use the `METIS_` prefix. Settings inherited from MANTIS keep their `MANTIS_` names, and some also accept an older `IOCINTEL_` spelling. Both prefixes work side by side.

**Access control and server mode**

| Variable | Default | Meaning |
|---|---|---|
| `METIS_SERVER_MODE` | empty (workstation) | `1` turns on login, roles, the audit log and hides the API docs. |
| `METIS_ADMIN_USER` | `admin` | Name of the first administrator, created at start-up. |
| `METIS_ADMIN_PASSWORD` | random | At least 8 characters. When empty, a random password is printed once in the server console. |
| `METIS_SECRET_KEY` | generated | 64 hex characters that sign sessions and encrypt stored API keys. Generated and appended to `.env` on first start; back it up with `backend/data/`. |
| `METIS_ENABLE_DOCS` | off in server mode | `1` keeps `/docs`, `/redoc` and `/openapi.json` available in server mode. |
| `METIS_FRAME_ANCESTORS` | empty | Origins, separated by spaces or commas, that may embed the Metis page in a frame (for example an iframe in a SOC portal): `https://portal.example.com`. Empty means only Metis itself may frame its pages. |
| `METIS_ALLOW_PRIVATE_URLS` | off | `1` lets users in server mode point MISP lookups, CTI feeds and custom TAXII servers at internal hosts. |
| `METIS_LOGIN_MAX_FAILURES`, `METIS_LOGIN_WINDOW_S` | `5`, `600` | Failed logins allowed per user and per address within the window (seconds). |
| `METIS_AUDIT`, `METIS_AUDIT_MAX_ROWS`, `METIS_AUDIT_RETENTION_DAYS` | on, `200000`, `365` | The server-mode audit log: `METIS_AUDIT=0` switches it off; the newest rows and the last days that are kept (`0` days means no age limit). |
| `MANTIS_ALLOWED_ORIGINS`, `MANTIS_ALLOW_ALL_CORS` | localhost, `false` | Browser origins that may call the API from another origin. Same-origin use needs no setting. |

**Behaviour**

| Variable | Default | Meaning |
|---|---|---|
| `METIS_HTTP_TIMEOUT` | `10,60` | Outbound HTTP timeout in seconds, `connect,read` or a single value. `METIS_HTTP_DEFAULTS=0` removes the default. |
| `METIS_WARNINGLISTS_AUTOUPDATE` | `1` | `0` skips the background download of the MISP warninglists at start-up. |
| `METIS_WARNINGLISTS_MAX_AGE_SECONDS` | `604800` | Seconds a downloaded list is reused (seven days). |
| `METIS_WARNINGLISTS_BASE_URL` | MISP on GitHub | Internal mirror of the MISP `lists/` folder. |
| `MANTIS_HEAVY_STARTUP_DELAY_S` | `120` | Seconds before the large YARA rule bundles are downloaded after start-up. |
| `MANTIS_YARA_STARTUP_BUILD` | `0` | `1` compiles the local YARA repositories during start-up instead of on first use. |
| `MANTIS_INFRA_MONITOR_ENABLED`, `MANTIS_INFRA_MONITOR_INTERVAL_S` | `true`, `900` | The scheduler for saved Infrastructure Hunts. |

**Agent bridge** (`/api/agent/*`, the MCP server and the command-line tool; see the [Hermes Bridge contract](hermes_bridge/README.md))

| Variable | Default | Meaning |
|---|---|---|
| `MANTIS_AGENT_TOKEN` | empty | Bearer token the agent tools require. Without one they answer `503`. |
| `MANTIS_AGENT_PERMISSIONS` | `read_only` | What the agent token may do. |
| `MANTIS_AGENT_RATE_WINDOW_SECONDS`, `MANTIS_AGENT_RATE_MAX_CALLS` | `60`, `60` | Rate limit per window. |
| `MANTIS_AGENT_AUDIT_PATH` | `backend/data/agent_audit.jsonl` | Where the agent audit trail is written. |
| `MANTIS_AGENT_DEV_ALLOW_NO_TOKEN` | `false` | Local testing only. Never enable it on a shared system. |

**Provider keys.** A key saved in **Settings → API Keys** stays in your browser. A key set as a server environment variable is used for every user: for example `CRIMINALIP_API_KEY`, `SHODAN_API_KEY`, `CENSYS_PAT`, `NETLAS_API_KEY`, `ZOOMEYE_API_KEY`, `SILENT_PUSH_API_KEY`, `DRIFTNET_API_TOKEN`, `VALIDIN_API_KEY`, `ETUGEN_API_KEY`, `GREYNOISE_API_KEY`, `PULSEDIVE_API_KEY`, `RANSOMWARE_LIVE_API_KEY`, `GITHUB_TOKEN`, `MISP_URL` and `MISP_API_KEY`. `.env.example` lists them with comments.

## Runtime data

Metis writes runtime data under `backend/data/`, including local databases, downloaded YARA rules, CTI feed data, PoC indexes, Telegram intelligence, temporary acquisition files, and generated AI reports.

Important generated paths:

- `backend/data/reports/`: Saved AI HTML reports.
- `backend/data/temp/`: Temporary acquisition/export helpers.
- `backend/data/yara-rules/`: Local and synced YARA rule sets.
- `backend/data/misp/`: MISP Galaxy data.
- `backend/data/pocindex/`: Vulnerability intelligence cache.
- `backend/data/warninglists/`: Downloaded MISP warninglists (about 4 MB) and their manifest.
- `backend/data/*.db`: Runtime SQLite databases for AI cases, CTI, Telegram, similarity, sightings, the server-mode audit log (`audit.db`), and related features.

Do not commit runtime databases or downloaded/generated feeds unless you intentionally want to snapshot them.

## Safety notes

- Metis is designed around passive/read-only intelligence collection.
- Some actions still contact external services, including Telegram validation/collection, provider API lookups, URLScan lookups, and AI provider calls.
- The server's MISP key (`MISP_API_KEY`) is only sent to the server's own MISP URL (`MISP_URL`), in every mode. The agent tools (`/api/agent/*`, MCP, CLI) may name another MISP only together with their own key, so an agent that read hostile text cannot aim the organisation's key at an address of its choosing. See the [Hermes Bridge contract](hermes_bridge/README.md).
- The AI pivot policy suppresses placeholders, overly broad pivots, noisy shared infrastructure, duplicates, and over-budget autonomous pivoting.
- API keys are stored locally by the browser or backend settings depending on the setting path used. In server mode, keys saved to a user account are encrypted at rest.
- Every response carries `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer` (so the address of your Metis server is not sent to the font and icon CDNs or to the sites a result links to), and every `/api/` response is `Cache-Control: no-store`, so keys, sessions and reports stay out of browser and proxy caches. HTML pages also get `X-Frame-Options: SAMEORIGIN`, a content security policy limited to `frame-ancestors`, `base-uri`, `object-src` and `form-action`, and a `Permissions-Policy` that closes camera, microphone, location, payment and USB (`backend/security_headers.py`). A header a route sets itself, such as the sandbox policy of AI reports, is never overridden. The page policy deliberately has no `script-src`: the interface relies on inline handlers and styles, so a policy that blocks them would break it. Metis does not send `Strict-Transport-Security`; let the HTTPS proxy in front of it add that header.
- The interface files are served gzip-compressed (about 0.6 MB instead of 3 MB for the whole page, `app.js` alone goes from 1.7 MB to 0.33 MB), and `index.html` tags every local script and stylesheet with `?v=<hash of its content>`. A URL with the current hash is cached for a year, any other request is revalidated with its ETag (answered `304` when nothing changed), so a browser never keeps running a script from before an upgrade (`backend/static_assets.py`). The API is not compressed.
- Providers that take their key in the URL query string (ThreatBook, Pulsedive, MalShare, FOFA, Shodan) never show it in an error: a failed connection is reported with the key and any `key=`, `token=` or `api_key=` value removed (`backend/secret_scrub.py`), because the HTTP library puts the full URL in its exception text and a server-wide key must not reach the browser.
- Uploaded files for scans/comparison are handled by the backend services; review local operational policy before scanning sensitive samples.
- AI Binary Analysis Lab performs static analysis through IDA/Hex-Rays or ILSpy tooling; it does not execute submitted malware. Uploaded binaries persist until their Binary Lab job is deleted.
