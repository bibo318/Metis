# Interface tour

The sidebar is the analyst's workflow map. Each item opens a focused workbench and keeps pivots, history, settings and Metis AI close to the current evidence. The interface is Vietnamese by default; the language button in the header switches it to English and the choice is remembered in the browser.

Screenshots show the Vietnamese interface. Indicators in them are documentation values (RFC 5737 addresses, `example` domains) with sample provider answers; the Threat Actor, YARA and Infrastructure Hunt pages show data that ships with the repository.

```mermaid
flowchart TB
    classDef ai fill:#311547,stroke:#b76cff,color:#ffffff
    classDef nav fill:#172033,stroke:#5b8cff,color:#ffffff
    classDef src fill:#12332c,stroke:#2bd4a3,color:#dfffee

    Home["Home HUD"]:::nav --> IOC["IOC Search"]:::nav
    IOC --> Results["Results, pivots, history, imports, exports"]:::nav
    Results --> AI["Metis AI"]:::ai

    IOC --> Sources["Source Selector"]:::src
    Sources --> Free["Free/local sources<br/>crt.sh, RIPEstat, ISC, OpenPhish, PhishStats, ThreatMiner, ORKL, CTI DB, MISP Galaxy"]:::src
    Sources --> Keyed["API-backed sources<br/>VT, OTX, MISP, Abuse.ch, URLScan, Shodan, Censys, Silent Push, Driftnet, Validin, Pulsedive, GitHub, Twitter/X, Kaspersky TIP, Ransomware.live"]:::src

    Home --> Knowledge["Threat Knowledge"]:::nav
    Knowledge --> TA["Threat Actor<br/>MISP, Microsoft, Tidal, Surveillance, Kaspersky"]:::nav
    Knowledge --> MW["Malware and Tools<br/>MISP categories and Malpedia"]:::nav
    Knowledge --> Ransom["Ransomware Monitor"]:::nav

    Home --> Infra["Infrastructure Hunt<br/>C2 Playbooks, Fingerprints, Engines, Graph, Monitor"]:::nav
    Home --> Lab["AI Binary Analysis Lab<br/>IDA Pro, Ghidra, GoReSym, ILSpy, AI Workspace"]:::nav
    Home --> Downloader["Samples Downloader<br/>VT Bulk Hash Download, Direct / Encrypted ZIP"]:::nav

    Home --> YARA["YARA<br/>Explorer, Scanner, Workbench"]:::nav
    Home --> Sim["Similarity<br/>Dashboard, Entities, Create, Compare, Settings"]:::nav
    Home --> CTI["CTI Articles<br/>feeds, categories, search, AI summary"]:::nav
    Home --> Vuln["Vulnerability Intelligence<br/>PoC index, KEV, OSV"]:::nav
    Home --> Social["Social and Underground<br/>X Monitor, Telegram Toolkit"]:::nav
    Home --> Breach["Breach Watcher"]:::nav
    Home --> Today["Today's Intelligence"]:::nav
```

## Home

![The Home page: the start prompt opens IOC Search](screenshots/home.png)

The Home page is the entry point to Metis. From here, the start prompt (**NHẤN ĐỂ BẮT ĐẦU** in the Vietnamese interface) opens IOC Search and starts the main investigation workflow.

Returning Home also closes the active workspace and brings the interface back to its initial state.

### Intelligence dashboard

Under the start prompt, Home shows a strip of nine tiles and a table of the five CVEs that matter most today (*Bảng Điều Khiển Tình Báo* in the Vietnamese interface). The numbers come from [Today's Intelligence](#todays-intelligence) and from Software Watch. They are refreshed every five minutes while Home is on screen: the timer does nothing while another page or another browser tab is in front, so an idle Metis does not keep asking a dozen outside sources. The button next to the status line refreshes them at once and asks the server for a freshly built answer, and pressing it again while a refresh is running does not start another one. The status line shows when the data was built, not when the browser asked. Each tile has a tooltip that says what it counts.

| Tile | What it counts |
|---|---|
| **CVE P1**, **CVE P2** | Today's [priority CVEs](#priority-cves) with that label. |
| **Nghi zero-day** (suspected zero-day) | Today's priority CVEs whose `exploit_stage` is `zero_day_suspected`. |
| **KEV 7 ngày** (KEV, last 7 days) | CVEs that CISA added to KEV in the last 7 days, counted over the whole local catalog and not only over the rows Today's Intelligence displays. |
| **PoC xu hướng** (trending PoCs) | Trending exploit repositories in the local PoC index. |
| **SW Critical**, **SW High** | New Software Watch alerts of that severity. The Critical tile turns red as soon as there is one. |
| **Nạn nhân RW** (ransomware victims) | Victims reported by the ransomware feeds in the Today's Intelligence window. |
| **Nguồn OK** (sources OK) | Sources that answered, out of the sources Today's Intelligence checks. The tile turns amber below 70 %. |

Building Today's Intelligence queries a dozen outside sources, so the server may answer Home with a copy built less than four minutes ago (the `max_age` field of the request; see the [API reference](api.md)). People who share one server therefore share one build, while the five-minute timer and the refresh button always get a new one. Home sends none of your API keys, so refreshing it never spends provider quota; sources that need a key, such as ransomware.live, show as not OK in **Nguồn OK**. Open Today's Intelligence for a run with your own keys.

A tile shows **—** when its data could not be loaded, never 0: 0 means "asked, and there is none". Today's Intelligence and Software Watch are requested separately, so when one of them is down the tiles of the other stay filled, and the status line reads *Không tải được dữ liệu tình báo* while Today's Intelligence is unavailable. In the table, a **KEV**, **Nghi zero-day** or **PoC** chip explains the label, and the EPSS column is **—** when the local index has no score for the CVE.

## IOC Search

IOC Search is where most investigations start. It accepts **hashes, domains, IP addresses, URLs, keywords, and infrastructure queries**, with Auto-Detect available when the indicator type is not specified.

The result page, the verdict banner, the warninglists, sightings, the bulk dialog and AI triage are described in the [IOC lookup guide](ioc-lookup.md).

## History Lookups

Every lookup is kept in your own browser, with a verdict chip, a filter box and a re-lookup button. Details are in the [IOC lookup guide](ioc-lookup.md#history-lookups). The same section holds **AI Reports**, where reports generated by Metis AI can be reopened or removed.

## Today's Intelligence

Today's Intelligence provides a consolidated view of recent security activity collected by Metis.

The page brings together **CTI articles, exploited vulnerabilities, newly published PoCs, ransomware activity, regional signals, and social intelligence**. Results can be filtered by source, severity, country, ransomware group, and collection period.

For a faster review, Metis AI can summarize the collected items into a daily brief or generate a more structured intelligence report.

### Priority CVEs

Today's Intelligence merges the CVEs it finds in KEV, in the PoC index and in the advisory lanes, scores them, and gives each one a priority label computed from data it already holds:

| Label | Rule |
|---|---|
| **P1** | In KEV, and at least one more reason to hurry: a public PoC, a ransomware campaign that CISA marks as *Known*, or a suspected zero-day. |
| **P2** | In KEV: exploitation has been observed. |
| **P3** | A public PoC exists but exploitation has not been seen. |
| **P4** | Advisories only. |

Each row also has an `exploit_stage` (`zero_day_suspected`, `n_day_exploited`, `n_day_poc` or an empty string) and the two dates it is derived from, `cve_published` and `kev_date_added`. The stage follows the rules of the [exploitation signals](#exploitation-signals-zero-day-or-n-day) panel but uses local data only, so treat it as a first-pass hint and open the panel for the full answer. A CVE without a known publication date is never called a zero-day, because the date it entered KEV is not a substitute for the date it was published. A suspected zero-day also gets 10 extra points in the ranking. `stats.kev_last_7d` counts the CVEs that CISA added to KEV in the last seven days over the whole catalog.

## Threat Actor

![Threat Actor: the MISP actor list with search and source tabs](screenshots/threat-actor.png)

Threat Actor provides a searchable reference for known threat actors and activity clusters.

The dataset currently includes information from **MISP, Microsoft Activity Groups, Tidal, surveillance-vendor datasets, and Kaspersky TIP**. Profiles may contain aliases, descriptions, references, associated malware or tools, and other names that can be pivoted back into Metis searches.

This view is mainly intended for attribution research and for adding actor context while investigating a campaign.

## Malware & Tools

Malware & Tools is a searchable reference for malware families and tooling seen in threat activity.

Entries are grouped into categories such as **RATs, ransomware, botnets, Android malware, RMM tools, stalkerware, exploit kits, cryptominers, and TDS**, with additional data from MISP Galaxy and Malpedia.

An entry can be used as a starting point for further research into related reports, indicators, samples, YARA rules, and infrastructure.

## Ransomware Monitor

Ransomware Monitor tracks ransomware and extortion activity from several public intelligence sources.

It covers **recent victims, ransomware groups, activity trends, affected countries and sectors, ransom notes, cryptocurrency addresses, infrastructure, detection IOCs, and watchlist matches**.

Data is collected from sources including **RansomLook, Ransomware.live, and ThreatLabz ransomware notes**, then exposed through a common interface for monitoring and investigation.

## YARA

![YARA Rule Explorer: 20,175 rules from five repositories, with search, validity filters and paging](screenshots/yara-explorer.png)

The YARA section provides three separate workflows:

- **Rule Explorer** — search and browse rules from local and synchronized YARA repositories.
- **Sample Scanner** — scan a sample against selected rule collections.
- **Rule Workbench** — write, validate, test, and save YARA rules.

The workbench supports individual files, paths, uploaded samples, and local corpora for testing. Metis AI can also explain existing rules, inspect validation errors, and suggest fixes while developing a rule.

## Similarity

Similarity is used to compare malware samples against previously defined malware or threat-actor entities.

Analysts can create entities, attach reference samples, extract static features, and compare new samples against the stored dataset. Features can include **strings, imports/APIs, functions, basic blocks, and other static characteristics**, with optional IDA/Hex-Rays-derived data when available.

The goal is not to automatically attribute a sample. The comparison exposes shared characteristics and similarity evidence that can support manual malware clustering and attribution analysis.

## CTI Articles

CTI Articles is Metis's local library of threat-intelligence reporting.

Configured RSS feeds are periodically collected and stored locally together with article metadata and extracted indicators. Analysts can search the archive, filter by source or category, enable or disable feeds, and manually trigger feed synchronization.

Articles can be opened directly inside Metis, and Metis AI can summarize longer reports into shorter investigation notes.

The default feed list is `backend/data/cti_feeds.txt` (one address per line, `##` lines name a category). Under *Vulnerability / Exploitation Research* it includes Cloudflare Radar's **Zero Wire**, a bulletin of critical vulnerabilities in Internet-facing software that Cloudflare started in November 2026. The address (`https://radar.cloudflare.com/security/zero-wire/rss`) comes from Cloudflare's changelog; it could not be fetched while the entry was written, so if that feed stays empty, check the address first. Cloudflare publishes Radar data under CC BY-NC 4.0, so check the terms before using Zero Wire in a commercial setting.

## Vulnerability Intelligence

Vulnerability Intelligence focuses on the information around a vulnerability rather than just the CVE record.

It combines **PoC availability, trending exploit repositories, CISA KEV data, severity information, references, and OSV malicious-package intelligence**.

This makes it easier to answer practical triage questions such as whether public exploit code exists, whether exploitation has been observed, and what technical references are available for further analysis.

Every result with a score from the local EPSS index also carries an **EPSS** chip: the probability, from FIRST.org's EPSS model, that the CVE will be exploited in the next 30 days. Its tooltip gives the percentile, the share of scored CVEs at or below this one (*phân vị 99* in the Vietnamese interface). A CVE the index has no score for shows no chip, rather than a zero. The same two numbers are returned as `epss` and `epss_percentile` (fractions between 0 and 1, or `null`) on every row of `/api/poc/search`.

### Exploitation signals: zero-day or n-day

Every result in the PoC search that has a CVE number carries an **Exploitation signals** button (*Tín hiệu khai thác* in the Vietnamese interface). It answers a question the rest of the page cannot: was the flaw exploited before a fix existed (a *zero-day*), after it (an *n-day*, called a *1-day* in its first days), or is there only public exploit code? Nothing is requested until the button is pressed. The panel then opens under the result; pressing the button again hides or shows the same answer without asking again, and a lookup that failed is repeated on the next press.

```bash
curl http://127.0.0.1:9999/api/cve/signals/CVE-2024-3400
```

The answer has a `stage`, the `evidence` codes behind it, `kev_lag_days` (days from the earliest known public date to the day CISA added the CVE to KEV, negative when KEV was first; `null` when either date is missing) and one block per source: `local`, `cve_services`, `msrc` and `circl`. A source that could not be asked is `null` there and appears in `errors` with the reason, so a failed lookup is never mistaken for an empty one. A malformed CVE id returns 400.

| `stage` | Shown as | Meaning |
|---|---|---|
| `zero_day_suspected` | *Nghi zero-day* | KEV listed the CVE within 7 days of the earliest known public date (or before it), or Microsoft's exploited or publicly-disclosed flag has been there since the first release and was never changed. |
| `n_day_exploited` | *n-day đang bị khai thác* | There is evidence of exploitation (KEV, CISA SSVC `active`, Microsoft's exploited flag, or a Shadowserver honeypot sighting) but none of it dates from the disclosure. |
| `n_day_poc` | *n-day có mã khai thác công khai* | Public exploit code exists (links in the local PoC index, CISA SSVC `poc`, or a vendor note about exploits) and nothing shows exploitation. |
| `no_signal` | *Chưa thấy tín hiệu khai thác* | The sources answered and show nothing. This is not a statement that the flaw is safe. |
| `unknown` | *Không đủ dữ liệu để kết luận* | No remote source answered and the local index has nothing on the CVE. |

The sources need no key and are free:

- **Local PoC/KEV index** (no request is made): KEV date added, due date and ransomware flag, EPSS score and percentile, and the number of exploit links per source (GitHub, Nuclei, Metasploit, Exploit-DB, Vulhub). Until the index has loaded, the panel says so instead of reporting "not in KEV".
- **CVE Services** (`cveawg.mitre.org`): the CVE record. CISA's *Vulnrichment* container supplies the SSVC decision points (Exploitation `none`, `poc` or `active`, Automatable, Technical Impact) and the date CISA added the CVE to KEV; the vendor's own exploit notes are counted but never shown. CISA has not enriched every CVE, and a missing SSVC says nothing about exploitation.
- **Microsoft Security Update Guide** (`api.msrc.microsoft.com`): the *exploited* and *publicly disclosed* flags of a CVE that Microsoft issued. A CVE from another vendor is reported as "not a Microsoft-issued CVE", which is not an error.
- **CIRCL Vulnerability-Lookup** (`vulnerability.circl.lu`): how many sightings the community and sensors recorded as exploited, as public proof of concept and as merely seen. A sighting that comes from the Shadowserver honeypot feed is hard evidence of exploitation; anyone else's report is chatter, listed in the evidence but never enough to raise the stage. The text of a sighting is written by third parties and is neither stored nor shown, only counted.

What to keep in mind when reading the panel:

- **It is an inference, not a risk assessment.** The stage follows from dates and public data, and the panel says so. It does not know whether your systems run the affected software; for that, use Software Watch.
- **The clock starts at the earliest public date** among the CVE record's publication date, the date the vendor made the details public and the date of the local entry. The seven-day window is a rule of thumb: KEV is filled in by people and sometimes lags the first attacks, so a late KEV entry can hide a real zero-day, and a quick one is no proof of one.
- **Microsoft's flags are only proof of a zero-day when they were set at the first release.** A flag that was added in a later revision means the exploitation was seen after the patch, which is an n-day.
- **Privacy.** Only the CVE number is sent, to the three hosts above and only when the button is pressed. Redirects are not followed and every answer is size-limited.
- **Caching.** An answer is kept in memory for an hour (30 minutes when the source has no record of the CVE); an error is never cached, so pressing the button again asks again.

## X Monitor

X Monitor follows selected security researchers, threat-intelligence accounts, and other monitored X/Twitter sources.

Accounts can be added, edited, removed, categorized, and refreshed from the interface. Collected posts can then be reviewed for indicators and investigation context.

The monitor is mainly used to catch information that often appears on social media before it reaches a formal CTI report: **new vulnerabilities, PoCs, malware campaigns, infrastructure, threat-actor activity, and researcher findings**.

## Breach Watcher

Breach Watcher collects information about publicly reported breaches, leaks, and credential exposure.

It combines breach feeds with **RecentBreaches, DataBreach.watch, Have I Been Pwned breach metadata, Infostealers Stats, and Leak-Lookup**. Depending on the source, analysts can review breach names, affected domains, dates, exposed data types, and other available metadata.

Search functions are also available for supported identifiers such as domains, email addresses, usernames, and IP addresses.

## Software Watch

Software Watch keeps an inventory of the software and libraries you run and tells you when a new vulnerability affects one of them.

- **Inventory.** Add assets by hand (system, environment, software, vendor, version), import them from a CSV file (with a preview before anything is written) or from a CycloneDX JSON SBOM (up to 10 MB), and keep a separate list of libraries with import and export.
- **Alerts.** A scan matches each asset (software name, vendor, version and an optional CVE search term) against the local vulnerability index. An alert shows the severity, the EPSS score, whether the CVE is in the CISA KEV catalogue and how many public PoCs exist; fixed versions come from OSV.dev. Alerts can be acknowledged, deleted and exported, and the list puts KEV and high-EPSS entries first.
- **Scans and notifications.** An automatic scan runs every 24 hours by default (from 1 hour to 7 days). An optional webhook (Slack, Teams, Discord, ntfy or a generic JSON endpoint) is called for alerts above an EPSS threshold, with a test button in the settings.

## AI Binary Analysis Lab

Metis vendors the complete binary analysis engine and exposes it as a first-class web workbench under **Reverse Engineering -> AI Binary Analysis Lab**. The original engine modules and IDAPython runner remain intact; `backend/binary_lab.py` adapts them to persistent Metis jobs, progress events, artifacts, settings, and case evidence.

The **AI Binary Analysis Lab** provides an integrated reverse-engineering workbench within Metis. It supports native binaries (PE, ELF, Mach-O), disassembler databases (IDA `.idb`/`.i64`, Ghidra `.gzf`/`.gpr`), and managed .NET assemblies (`EXE`/`DLL`).

- **Dual Disassembler Backends**: Runs native binaries through headless **IDA Pro** (`idat64`) or headless **Ghidra** (`analyzeHeadless`) with automatic engine detection and backend selection under Engine Settings.
- **Go and .NET Support**: Integrated **GoReSym** restores stripped Go function names, package paths, and types; **ILSpy** (`ilspycmd`) decompiles .NET assemblies into clean C# source trees, metadata, and resources.
- **AI Semantic Renaming**: Renames functions and local variables into meaningful descriptive identifiers while preserving original virtual addresses for easy disassembler correlation.
- **Autonomous Investigation**: Optional multi-pass autonomous analysis loop investigates capabilities (persistence, anti-analysis, C2 beacons, credential dumping) and traces data flow between functions.
- **AI Workspace Bundle**: Generates offline workspaces containing decompiled code, CFGs, linear disassembly, structured JSON catalogs (functions, variables, strings, imports, exports), and agent instruction prompts (`AGENTS.md`).
- **Multi-Format Reporting**: Generates interactive HTML, Markdown, and downloadable PDF reports with executive summaries, MITRE ATT&CK taxonomy mapping, and YARA signature recommendations.
- **Job Navigation**: Multi-tab job inspector features `Queue`, `Analysis`, `Functions`, `Variables`, live streaming `Disassembler Log` (with noise filtering and auto-scroll), `Reports`, `Events`, and an interactive `Artifacts` tree.
- **CTI Case Handoff**: A single click on **Create Case** bridges the analyzed sample's cryptographic hashes and extracted network IOCs directly into a Metis CTI Case for external intelligence enrichment.

Detailed guide: [AI Binary Analysis Lab Documentation](ai_binary_lab.md).

Install `requirements.txt`, confirm the IDA or Ghidra path under **Engine Settings**, and keep **Use Metis AI settings** enabled to reuse the configured Metis provider securely. Generated files are stored under `backend/data/binary_lab/output/<job_id>/`; uploaded samples remain under `backend/data/binary_lab/uploads/` until the job is deleted.

## Infrastructure Hunt

![Infrastructure Hunt: seed input, engines and the C2 playbook catalogue](screenshots/infra-hunt.png)

The **Infrastructure Hunt Engine** enables proactive adversary infrastructure tracking, C2 discovery, and network asset correlation:

- **Hunter Deck Feature Extraction**: Ingests seed indicators (IP, domain, ASN, CIDR, or certificate SHA-256) and extracts high-fidelity fingerprints including JA4/JA4X, JARM, SSL/TLS certificate attributes, HTTP server banners, Favicon MurmurHash3 (MMH3), HTML `<title>` tags, and open port profiles.
- **Shared Infrastructure Suppression**: Automatically filters multi-tenant CDN/Cloud edge proxies (Cloudflare, Akamai, Fastly, AWS CloudFront, Azure Front Door) to avoid false-positive cluster expansion.
- **Curated C2 Hunting Playbook Catalog**: Ingests over 1,000 proven hunting queries for major C2 frameworks (**Cobalt Strike**, **Sliver**, **Havoc**, **Metasploit**, **Mythic**, **PoshC2**, **Brute Ratel**, **ShadowPad**, **AsyncRAT**, **Redline Stealer**) across Shodan, Censys, FOFA, Netlas, URLScan, and Etugen.
- **Multi-Engine Correlation & Preview**: Generates composite multi-signal queries and executes parallel searches across configured engines.
- **Scoring & GreyNoise Verification**: Evaluates candidate infrastructure nodes with multi-signal corroboration scoring (High, Medium, Low confidence) and verifies IPs against GreyNoise to filter out benign internet scanners.
- **Interactive Graph & Monitor**: Visualizes the seed-to-signal-to-infrastructure graph, exports candidates to CSV/JSON, and saves persistent hunts in `backend/data/infra_hunts.db` for automated scheduled monitoring and infrastructure drift alerts.

Detailed guide: [Infrastructure Hunting Guide](infra_hunting.md).

## VirusTotal Bulk Samples Downloader

The **Samples Downloader** provides high-throughput malware sample acquisition directly from VirusTotal by cryptographic hash:

- **Batch Ingestion**: Accepts up to **50 hashes per execution** (MD5, SHA-1, SHA-256) separated by spaces, commas, semicolons, or newlines.
- **Dual Download Modes**:
  - **Direct to Local Folder**: Uses the modern browser File System Access API (`showDirectoryPicker()`) to stream binaries directly into a chosen folder on disk as `<hash>.bin`, bypassing browser RAM buffering.
  - **Encrypted ZIP Archive**: Packages acquired samples into an AES-256 encrypted archive (`vt_samples_<timestamp>.zip`) with standard security password `infected` to prevent accidental execution.
- **Live Diagnostics & Feedback**: Real-time progress bar, summary counters, and explicit diagnostic error reporting (e.g., 404 Not Found, 401/403 Forbidden, 429 Quota Exceeded, 504 Timeout).
- **Clipboard Helpers**: One-click **Copy Failed** and **Copy Success** buttons for rapid re-querying or incident documentation.
- **Safety Consent Guardrail**: Requires mandatory analyst confirmation before initiating downloads to prevent accidental handling of live malware on non-sandbox workstations.
- **Workflow Integration**: Integrates directly with **VT Monitoring** via one-click "Send to Downloader" buttons, and allows immediate sample handoff into the **AI Binary Analysis Lab**.

Detailed guide: [VirusTotal Bulk Samples Downloader Guide](vt_bulk_downloader.md).

## VT LiveHunt

VT LiveHunt is the interface for VirusTotal's hunting features. It needs a VirusTotal key that has Intelligence access.

- **Livehunt.** Create, edit and delete YARA rulesets, read the notifications they produce, inspect the matching files and clear notifications one by one or in batches.
- **Retrohunt.** Start a historical YARA search, follow its progress, abort it and list the files it matched.
- **Account status.** Shows what the key may do and how much quota is left.
- **Hand-off.** Matching hashes can be sent to the [Samples Downloader](vt_bulk_downloader.md) with one click.

## Telegram Toolkit

Telegram Toolkit provides several utilities for collecting and reviewing threat intelligence from Telegram.

**Channel Monitor** uses an authenticated MTProto session to follow configured channels, including sources related to threat actors, hacktivism, ransomware leaks, stealer logs, malware distribution, and CTI.

**Telegram Auth Settings** manages the MTProto session used by the monitor.

**Bot Info** retrieves available information about a Telegram bot from a supplied bot token.

**Dump Messages** collects messages available to a bot and exposes the returned messages and artifacts for analysis.

Where applicable, collected content can be parsed for **IOCs, credentials, archives, victim or target references, and other Telegram artifacts**.

## Metis AI

Metis AI works on top of the intelligence already collected during an investigation: it summarises findings, suggests passive pivots, reviews attribution evidence, runs a bounded agent and writes reports, while the analyst keeps the underlying provider results in view. See [Metis AI](metis-ai.md).

## Settings

Settings centralizes operational configuration. **API Keys** manages provider credentials. **Threat Feeds** controls feed catalog sync and source toggles. **GitHub Repos** stores repositories used by GitHub threat-intel searches. **Metis AI** configures the AI provider, model, timeout, and connection test. Settings lets analysts enable richer sources without changing code.
