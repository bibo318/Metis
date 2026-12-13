<p align="center">
  <img src="docs/brand/metis-banner.svg" alt="Metis, threat intelligence workbench" width="100%">
</p>

<p align="center">
  <a href="https://github.com/bibo318/Metis/actions/workflows/ci.yml"><img src="https://github.com/bibo318/Metis/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
</p>

<p align="center"><b>English</b> · <a href="README.vi.md">Tiếng Việt</a></p>

# Metis

**Metis** is a threat intelligence workbench that runs on your own machine. Paste an IP address, a domain, a URL or a file hash and Metis asks more than fifty sources at once, then gives you **one verdict with the reasons behind it** instead of a pile of separate lookups. From the same page you can go on to hunt adversary infrastructure, write and test YARA rules, compare malware samples, take a binary apart, follow ransomware and breaches, and hand the result to your SIEM as STIX 2.1 or as search queries.

> **Fork notice.** Metis is a fork of [MANTIS](https://github.com/fareedfauzi/MANTIS) by [fareedfauzi](https://github.com/fareedfauzi), released under the MIT licence. The fork renames the product, adds a Vietnamese interface (the default; English is one click away) and extends the lookup, export and security features. See [Credits and licence](#credits-and-licence) and [NOTICE.md](NOTICE.md).

![A Metis lookup: the verdict banner, the seen-in-your-network bar, the AI analysis bar and the source cards](docs/screenshots/ioc-verdict.png)

*A lookup of a documentation address with sample provider answers: the verdict banner lists every signal behind it.*

[Highlights](#highlights) · [A look around](#a-look-around) · [Quick start](#quick-start) · [Configuration](#configuration) · [Intelligence sources](#intelligence-sources) · [Server mode and security](#server-mode-and-security) · [API](#api) · [Documentation](#documentation) · [Development](#development) · [Credits and licence](#credits-and-licence)

## The name

**Μῆτις (Mêtis)** is the Greek goddess of wisdom and cunning counsel, an Oceanid, the **first wife of Zeus** and the **mother of Athena**. The Greeks used *mêtis* for practical intelligence: seeing the whole situation, finding the thread through it and acting at the right moment. That is the job of a threat intelligence workbench, and the mark says it too: an eye whose iris is a spiral, the thread followed inward. The [brand kit](docs/brand/README.md) has the story, the colours and the files.

## Highlights

### Investigate an indicator

- **One lookup, many sources.** Hashes, domains, IPs, URLs, keywords and infrastructure queries, detected automatically or chosen by hand. Metis asks the sources you select in parallel and shows each answer on its own card, so you always see what each provider actually said.
- **A verdict you can audit.** The banner above the cards summarises the answers as malicious, suspicious, a weak signal, likely benign, no sign found or not enough data, and lists every signal with its weight. It is a transparent heuristic, not a provider's conclusion: independent sources combine as `1 - Π(1 - p)`, a failed source never counts as a clean answer, and "no sign found" needs at least two sources that answered.
- **Context from your own side.** Local [warninglists](docs/ioc-lookup.md#warninglists-known-noise-context) separate known noise (resolvers, CDN ranges, popular domains) from real signal; [sightings](docs/ioc-lookup.md#sightings-seen-in-your-network) record that an indicator turned up in your network; [AI triage](docs/ioc-lookup.md#ai-triage-of-one-indicator) adds a short second opinion whose proposed action is clamped to what the verdict allows.
- **Many indicators at once.** [Bulk lookup](docs/ioc-lookup.md#bulk-lookup) takes up to 50 indicators and gives one verdict per row, with CSV, STIX and SIEM-query export.
- **Hand the result on.** STIX 2.1 bundles that carry the verdict, confidence and TLP; search queries for Splunk (SPL), Microsoft Defender XDR and Sentinel (KQL) and Elastic (KQL); TAXII 2.1 pulls such as MITRE ATT&CK; CycloneDX SBOM import. See [Intelligence exchange](docs/ioc-lookup.md#intelligence-exchange-stix-taxii-sbom).

### Hunt and analyse

- **Infrastructure Hunt.** Pivot from a seed (IP, domain, ASN, CIDR or certificate SHA-256) using JA4/JARM, TLS certificates, favicon hashes and HTTP headers, matched against more than 1,000 curated C2 hunting playbooks (Cobalt Strike, Sliver, Havoc, Metasploit and more) across Shodan, Censys, FOFA, Netlas, URLScan, Silent Push, Driftnet, Validin and Etugen. GreyNoise filters out scanners; candidates are scored, graphed and can be monitored on a schedule. [Guide](docs/infra_hunting.md).
- **YARA.** Explore more than 20,000 rules in the bundled repositories, scan samples, and write, validate and test rules in a workbench, with AI help for explaining rules and fixing errors.
- **Similarity.** Compare samples with entities you define, using strings, imports, functions, basic blocks and optional IDA/Hex-Rays features.
- **AI Binary Analysis Lab.** Static analysis of PE, ELF, Mach-O and .NET samples through headless IDA Pro or Ghidra, GoReSym and ILSpy, with AI renaming, an optional autonomous investigation, an offline AI workspace and HTML, Markdown and PDF reports. Submitted samples are never executed. [Guide](docs/ai_binary_lab.md).
- **Samples.** The VirusTotal Samples Downloader fetches up to 50 hashes into a folder or an AES-256 ZIP (`infected`); VT LiveHunt manages Livehunt rulesets and Retrohunt jobs. [Guide](docs/vt_bulk_downloader.md).

### Follow the threat landscape

- **Today's Intelligence** rolls up the day's CTI articles, exploited vulnerabilities, PoCs, ransomware activity and social signals, with an optional AI brief.
- **Threat Actor** and **Malware & Tools** browse MISP Galaxy, Microsoft, Tidal, surveillance-vendor, Malpedia and Kaspersky TIP profiles.
- **Ransomware Monitor** tracks victims, groups, trends, ransom notes and crypto addresses from RansomLook, Ransomware.live and ThreatLabz.
- **CTI Articles**, **Vulnerability Intelligence** (PoCs, CISA KEV, OSV malicious packages and an *Exploitation signals* panel that separates zero-days from n-days), **X Monitor**, **Breach Watcher** and the **Telegram Toolkit** collect the rest.
- **Software Watch** keeps an inventory of the software you run (CSV or CycloneDX SBOM), matches it against CVE, KEV and EPSS data and sends alerts to Slack, Teams, Discord, ntfy or a webhook.

### Run it your way

- **Metis AI** works on the evidence you already collected: chat, summaries, pivot recommendations, a bounded agent, attribution review and case reports, with the underlying provider results always in view. Bring your own model: OpenAI and compatible APIs, Anthropic, Gemini, Azure OpenAI, Ollama and more. [Guide](docs/metis-ai.md).
- **Workstation or server.** A single-user tool with no login by default; with `METIS_SERVER_MODE=1` a shared service with roles, encrypted per-user keys, an audit log and SSRF guards. [Details](docs/server-mode.md).
- **Agent bridge.** Read-only HTTP tools, an MCP server and a command-line tool let an external AI agent use Metis without the interface. [Contract](docs/hermes_bridge/README.md).

```mermaid
flowchart LR
    classDef ui fill:#172033,stroke:#5b8cff,color:#ffffff
    classDef api fill:#332612,stroke:#f2b84b,color:#fff3d1
    classDef ai fill:#311547,stroke:#b76cff,color:#ffffff
    classDef data fill:#12332c,stroke:#2bd4a3,color:#dfffee
    classDef ext fill:#291b1b,stroke:#f87171,color:#ffe5e5

    Analyst["Analyst"]:::ui --> UI["Browser interface<br/>frontend/"]:::ui
    UI --> API["FastAPI backend<br/>backend/main.py"]:::api
    API --> Intel["Provider adapters<br/>intel_query.py"]:::api
    API --> Engines["Local engines<br/>Infra Hunt, Binary Lab, YARA, Similarity, CTI, PoC, Ransomware, Telegram"]:::api
    API --> AI["Metis AI<br/>ai_service, ai_case_service, ai_triage"]:::ai
    Intel --> Providers["Passive providers<br/>VirusTotal, abuse.ch, OTX, Shodan, Censys, MISP and more"]:::ext
    AI --> Model["Your AI provider"]:::ext
    Engines --> Data["Local data<br/>backend/data: SQLite, rules, catalogues, reports"]:::data
    AI --> Data
```

## A look around

<table>
  <tr>
    <td width="50%" valign="top"><a href="docs/screenshots/home.png"><img src="docs/screenshots/home.png" alt="Home page"></a><br><sub><b>Home.</b> Click to enter; the sidebar opens the workbenches.</sub></td>
    <td width="50%" valign="top"><a href="docs/screenshots/bulk-ioc.png"><img src="docs/screenshots/bulk-ioc.png" alt="Bulk lookup"></a><br><sub><b>Bulk lookup.</b> One verdict per row, with the number of sightings in your network.</sub></td>
  </tr>
  <tr>
    <td width="50%" valign="top"><a href="docs/screenshots/history.png"><img src="docs/screenshots/history.png" alt="Lookup history"></a><br><sub><b>History.</b> Earlier lookups with a verdict chip, a filter box and re-lookup.</sub></td>
    <td width="50%" valign="top"><a href="docs/screenshots/threat-actor.png"><img src="docs/screenshots/threat-actor.png" alt="Threat Actor"></a><br><sub><b>Threat Actor.</b> MISP, Microsoft, Tidal, surveillance-vendor and Kaspersky profiles.</sub></td>
  </tr>
  <tr>
    <td width="50%" valign="top"><a href="docs/screenshots/yara-explorer.png"><img src="docs/screenshots/yara-explorer.png" alt="YARA Rule Explorer"></a><br><sub><b>YARA Rule Explorer.</b> 20,175 rules from five repositories.</sub></td>
    <td width="50%" valign="top"><a href="docs/screenshots/infra-hunt.png"><img src="docs/screenshots/infra-hunt.png" alt="Infrastructure Hunt"></a><br><sub><b>Infrastructure Hunt.</b> Seed, engines and the C2 playbook catalogue.</sub></td>
  </tr>
</table>

The screenshots show the Vietnamese interface, which is the default; the language button in the header switches to English. Indicators are documentation values (RFC 5737 addresses and `example` domains) and the provider and AI answers on the lookup pages are sample data, so no real indicator or key appears. The Threat Actor, YARA and Infrastructure Hunt pages show data that ships with the repository. The [interface tour](docs/features.md) walks through every page.

## Quick start

### Requirements

- Python 3.10 or newer (CI runs 3.12) and a current browser. Chromium-based browsers can also write sample downloads straight into a folder.
- Nothing else is needed to start: the free and local sources work without keys. Add provider keys, IDA Pro or Ghidra, GoReSym, ILSpy or Telegram API credentials only for the features that use them.
- A few packages in `requirements.txt` (`yara-x`, `yara-python`, `py-tlsh`, `cryptg`, `headless-ida`) need a prebuilt wheel, a compiler or IDA Pro. If `pip` stops at one of them, install the rest and come back to it: YARA features need `yara-x` or `yara-python`, TLSH similarity needs `py-tlsh`, `cryptg` only speeds up Telegram downloads and `headless-ida` serves IDA-based similarity extraction.

### Windows

```cmd
run.bat
```

`run.bat` checks that Python is on the `PATH`, installs the dependencies when they are missing, starts Metis at `http://127.0.0.1:9999` and opens your browser. Set `MANTIS_PORT` first to use another port:

```cmd
set MANTIS_PORT=8000
run.bat
```

Optional flags: `MANTIS_SKIP_DEPS=1` skips the dependency check, `MANTIS_FORCE_DEPS=1` forces `pip install -r requirements.txt`, `MANTIS_RELOAD=1` starts Uvicorn with reload for development and `MANTIS_YARA_STARTUP_BUILD=1` compiles the local YARA repositories during start-up.

### Linux

```bash
chmod +x start_linux.sh
./start_linux.sh
```

The script creates and uses `backend/venv`, installs the dependencies when `requirements.txt` has changed and starts Metis at `http://127.0.0.1:8000`. FastAPI serves both the API and the interface, so there is one process and one port. `METIS_HOST` and `METIS_PORT` (or `MANTIS_HOST` and `MANTIS_PORT`) change the address; bind to a non-local address only on a trusted network or in [server mode](#server-mode-and-security).

### Any system

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m uvicorn main:app --app-dir backend --host 127.0.0.1 --port 9999
```

Then open `http://127.0.0.1:9999`.

### The first start

Metis downloads reference data in the background: the MISP Galaxy clusters and the PoC/KEV index right away, the warninglists after a few seconds and the large YARA Forge and Elastic rule bundles after about two minutes. A start-up screen shows the progress and the interface is usable meanwhile; the rules and catalogues that ship with the repository serve until the downloads finish. Click the start prompt on the home page to open IOC Search.

## Configuration

Most settings live in the interface, under **Settings**: **API Keys** (provider keys, kept in your browser), **Threat Feeds** (the threat-feed catalogue and source toggles), **GitHub Repos** (repositories for GitHub threat-intel searches) and **Metis AI** (provider, model, timeout and a connection test).

Settings for the server itself are environment variables, read from the shell or from a `.env` file in the project root (copy `.env.example`; a variable already set in the shell wins over the file, and empty values are ignored). The ones you are most likely to need:

| Variable | Purpose |
|---|---|
| `MANTIS_PORT` | Port for `run.bat` (default 9999) and `start_linux.sh` (default 8000). |
| `METIS_HOST`, `METIS_PORT` | Address and port for `start_linux.sh`; they win over `MANTIS_HOST` and `MANTIS_PORT`. |
| `METIS_SERVER_MODE` | `1` turns on login, roles and the audit log. |
| `METIS_ADMIN_USER`, `METIS_ADMIN_PASSWORD` | The first administrator in server mode. Without a password a random one is printed once in the server console. |
| `METIS_SECRET_KEY` | Signs sessions and encrypts stored keys. Generated and saved to `.env` on first start; back it up together with `backend/data/`. |
| `MANTIS_ALLOWED_ORIGINS` | Browser origins allowed to call the API from another origin. |
| `METIS_HTTP_TIMEOUT` | Outbound HTTP timeout in seconds, `connect,read` (default `10,60`). |
| `CRIMINALIP_API_KEY`, `SHODAN_API_KEY`, `GREYNOISE_API_KEY`, … | Provider keys that apply to every user; the full list is in `.env.example`. |

The complete table, with defaults, is in [Server mode, access control and data](docs/server-mode.md#environment-variables). Settings inherited from MANTIS keep their `MANTIS_` names; settings that belong to Metis use `METIS_`.

## Intelligence sources

Metis mixes data that ships with the repository, public lookups that need no key and providers that need one. You choose the sources for each lookup on the search page. The sources that take part in the verdict banner, and what each contributes, are described in the [IOC lookup guide](docs/ioc-lookup.md#the-result-page).

**Free or local (no key):** the CTI Articles corpus, MISP Galaxy, local YARA rules (YARA Forge, Elastic, Malpedia, YARAify and your own), crt.sh, RIPEstat, SANS ISC, OpenPhish, PhishStats, ThreatMiner, ORKL, Malware.News, RansomLook.io (the ransomware leak feed, and the torrent telemetry that shows whether an IP address is sharing leaked data), ThreatLabz ransomware notes, Common Crawl and the Internet Archive, the Feodo Tracker botnet C2 blocklist, the CIRCL hashlookup known-file database, the Team Cymru MHR known-bad hash lookup (non-commercial use), the Shodan InternetDB open-port and CVE lookup (non-commercial use), the RDAP domain-registration lookup (registrar, age and status of a domain), the Mnemonic Passive DNS resolution history (the names that pointed at an address and where a domain has resolved), the DNS & Email Auth lookup (the current DNS records of a domain and its SPF, DMARC and MTA-STS posture, read through public DNS-over-HTTPS resolvers), the Protective DNS lookup (whether Cloudflare's malware-blocking DNS resolver refuses to resolve a domain), the CVE exploitation signals (CISA SSVC through CVE Services, Microsoft's exploited flag and CIRCL sightings, read together with the local KEV, EPSS and PoC data to tell a zero-day from an n-day), and the local PoC, KEV and OSV indexes, breach feeds, Telegram databases and X Monitor cache.

**With a key:** VirusTotal, abuse.ch (ThreatFox, MalwareBazaar, URLhaus, YARAify), AlienVault OTX, AbuseIPDB, Criminal IP, URLScan.io, Hatching Triage, Hybrid Analysis, MalShare, Kaspersky TIP, CyberBriefing, Shodan, Censys, Silent Push, Driftnet, Netlas, ZoomEye, Validin, Pulsedive, FOFA, DNSDumpster, GreyNoise, LeakIX, ThreatBook, Etugen, Ransomware.live PRO, GitHub, Twitter/X through TwitterAPI.io, RecentBreaches, DataBreach.watch, Leak-Lookup and your own MISP instance.

## Server mode and security

- **Workstation mode** (the default) has no login: every request is treated as a local administrator. Keep it on `127.0.0.1`.
- **Server mode** (`METIS_SERVER_MODE=1`) is for a shared host. Every API route needs a session token (valid for 7 days) except the page itself, the login route and the two start-up status routes. The roles are `viewer` (read and look up), `analyst` (also change data, import, scan) and `admin` (users, feed toggles, TAXII servers, the audit log). Failed logins are throttled per user and per address, provider keys saved on an account are encrypted at rest with AES-GCM, and the interactive API docs are off unless `METIS_ENABLE_DOCS=1`.
- **The server never reaches into your network on a user's behalf.** A MISP URL or a CTI feed URL chosen by a user must resolve to public addresses, redirects included, and the address is checked again when the connection is made (DNS rebinding). Anything that reads the server's disk or runs a program is administrator-only.
- **Audit log.** Server mode records logins, every change, refused requests and a few sensitive reads in `backend/data/audit.db`, never request bodies or keys. Administrators read it from the user menu or at `GET /api/admin/audit`.
- **Passive by design.** Lookups read public and provider data; the AI pivot policy rejects noisy and over-broad pivots; the Binary Lab analyses statically and never executes a sample. Some features still contact external services, such as provider APIs, Telegram and the AI provider you configure.
- Put a shared deployment behind HTTPS and set `MANTIS_ALLOWED_ORIGINS`.

The full rules, including every environment variable, are in [Server mode, access control and data](docs/server-mode.md).

## API

Every feature of the interface is an HTTP route under `/api/`. In workstation mode no credentials are needed:

```bash
curl -s -X POST http://127.0.0.1:9999/api/query/ip \
  -H "Content-Type: application/json" \
  -d '{"indicator": "203.0.113.66", "sources": ["feodotracker"]}'
```

FastAPI serves an interactive reference at `/docs` (in server mode only with `METIS_ENABLE_DOCS=1`). The [API reference](docs/api.md) lists the route families and shows how to log in and send the token in server mode.

## Documentation

| Guide | What it covers |
|---|---|
| [Interface tour](docs/features.md) | Every page of the sidebar, in order. |
| [IOC lookup guide](docs/ioc-lookup.md) | The verdict banner, warninglists, sightings, bulk lookup, AI triage, history, STIX 2.1, SIEM hunt queries, TAXII and SBOM import. |
| [Metis AI](docs/metis-ai.md) | Setting up a model, the capabilities, the AEAD case workflow, the AI workspace export and the pivot registry. |
| [Server mode, access control and data](docs/server-mode.md) | Roles, the audit log, SSRF guards, every environment variable, runtime data and safety notes. |
| [API reference](docs/api.md) | Route families and how to call them. |
| [Infrastructure Hunting](docs/infra_hunting.md) | Seed features, the C2 playbook catalogue, correlation, scoring, the graph and scheduled monitoring. |
| [AI Binary Analysis Lab](docs/ai_binary_lab.md) | Native and .NET reverse engineering, IDA Pro and Ghidra backends, GoReSym, ILSpy and the AI workspace. |
| [VirusTotal Bulk Samples Downloader](docs/vt_bulk_downloader.md) | Batch downloads by hash, folder streaming and encrypted ZIPs. |
| [Hermes Bridge contract](docs/hermes_bridge/README.md) | The agent integration: HTTP tools, MCP server and command-line tool. |
| [Brand kit](docs/brand/README.md) | The story of the name, the mark, the colours and how to regenerate the images. |
| [Maintainer notes](docs/maintainers.md) | Architecture, project layout, backend modules, testing and the rules the less obvious parts depend on. |

## Development

```bash
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest
ruff check .
```

- `python -m pytest` runs the unit, API, documentation and frontend tests in `tests/`. The JavaScript tests need Node.js 20 or newer and skip themselves without it; the tests that drive a real browser also need Playwright with Chromium.
- Tests never read your `.env`, and importing `backend/main.py` creates SQLite files under `backend/data/`, which git ignores.
- `ruff check .` reports syntax errors, undefined names and redefined imports only, and a test runs it too, so a new `NameError` fails the suite.
- `tests/js/lint.test.js` runs ESLint over the frontend scripts and the JavaScript tests (undeclared names, duplicate keys, redeclared functions, unreachable code); it skips itself unless `eslint` and `globals@13` are installed, as in CI.
- `.github/workflows/ci.yml` runs on every push and pull request: one job installs the Python packages and runs `ruff check .` and `pytest`; a second job runs the browser tests on Chromium and the ESLint check.

The [maintainer notes](docs/maintainers.md) describe the project layout, the backend modules and the rules to keep when you change the verdict logic, the audit log, the history store or the way reports are opened.

## Credits and licence

Metis is a fork of **[MANTIS](https://github.com/fareedfauzi/MANTIS)** (Multi-source Analysis and Threat Intelligence Search) by **[fareedfauzi](https://github.com/fareedfauzi)**. The upstream work is the foundation of everything above, and its copyright and attribution are kept as the licence requires; see [NOTICE.md](NOTICE.md). Changes in this fork: the Metis name and identity, the Vietnamese interface, and the lookup, security and export work described in this README.

Metis is released under the [MIT licence](LICENSE).

Metis builds on public data and services: MISP galaxies and warninglists, YARA Forge, Elastic and Malpedia rules, abuse.ch, ORKL, RansomLook, Ransomware.live and many others. Each keeps its own terms of use, which also apply to the data you query through Metis. The lettering of the logo uses Cinzel, GFS Didot and Inter under the SIL Open Font License; see the [brand kit](docs/brand/README.md).
