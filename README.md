<img width="2172" height="724" alt="659156792-55b2de1d-68a3-478e-8df6-129f78aafa63" src="https://github.com/user-attachments/assets/76e554d2-e1c0-44dd-b45d-bc6b9d8d79a6" />

# Metis

> **Fork của / Fork of:** [MANTIS](https://github.com/fareedfauzi/MANTIS) bởi [fareedfauzi](https://github.com/fareedfauzi)  
> **Thay đổi:** Đổi tên thương hiệu → Metis + Thêm ngôn ngữ tiếng Việt  
> Xem [NOTICE.md](NOTICE.md) để biết chi tiết attribution.

**Metis** là phiên bản tiếng Việt của MANTIS (Multi-source Analysis and Threat Intelligence Search). Metis is a threat intelligence workbench for IOC enrichment, OSINT CTI collection, ransomware and breach monitoring, YARA operations, malware similarity analysis, and AI-assisted investigations.

## Highlights

- **IOC Search**: Auto-detect or manually search hashes, domains, IPs, URLs, keywords, and infrastructure targets, or paste up to 50 indicators into **Nhiều IOC** for one verdict per row with CSV and STIX export.
- **MANTIS AI**: Evidence-aware chat, summaries, pivot recommendations, autonomous agent mode, AEAD case workflow, attribution scoring, correlation analysis, YARA assistance, CTI summaries, and report exports.
- **Infrastructure Hunting (Infra Hunt & C2 Catalog)**: Pivot from any seed (IP, domain, ASN, CIDR, cert SHA-256) into adversary infrastructure. Extracts JA4/JARM, TLS certificates, favicon MMH3, and HTTP headers; cross-references 1,000+ curated C2 playbooks (Cobalt Strike, Sliver, Havoc, Metasploit, etc.); correlates across Shodan, Censys, FOFA, Netlas, URLScan, Silent Push, Driftnet, Validin, and Etugen; scores candidates with GreyNoise anti-noise verification, interactive graph visualization, and scheduled recurrence.
- **AI Binary Analysis Lab**: Native (PE, ELF, Mach-O) and managed .NET reverse engineering, dual headless IDA Pro and Ghidra backends, GoReSym symbol recovery, automated function/variable renaming, offline AI workspace export, autonomous in-database investigation, multi-format reporting (HTML, MD, PDF), and 1-click MANTIS case creation.
- **VirusTotal Bulk Samples Downloader**: Batch download malware binaries by MD5, SHA-1, or SHA-256 (up to 50 hashes) directly to local folders via browser File System Access API or create password-protected AES-256 encrypted ZIPs (`infected`), integrated with VT Live Hunt monitoring.
- **Threat Knowledge**: Browse MISP Galaxy threat actors, malware/tools, ransomware, Microsoft Activity Groups, Tidal groups, surveillance vendors, Malpedia families, and Kaspersky TIP actor profiles.
- **MISP Intelligence**: Query a configured MISP instance as a passive, read-only contextual correlation source for IOC events, tags, galaxies, sightings, warning lists, reports, and related indicators.
- **Ransomware Monitor**: Track recent victims, groups, trends, countries, ransom notes, crypto addresses, infrastructure, and watchlists from RansomLook, Ransomware.live, and ThreatLabz notes.
- **YARA Ecosystem**: Explore local YARA repositories, scan samples, validate rules, run corpus/path/upload tests, save workbench rules, and use AI to explain or fix rules.
- **Similarity Engine**: Build entities from samples, extract static and optional IDA/Hex-Rays features, compare samples, inspect functions/blocks/API patterns, and tune thresholds.
- **CTI Articles**: Ingest RSS/CTI feeds, extract IOCs, manage categories and sources, search the local article corpus, and request AI article summaries.
- **Vulnerability Intelligence**: Track CVE/PoC data, CISA KEV context, trending public exploits, and OSV malicious package intelligence.
- **Telegram Toolkit**: Monitor Telegram channels with MTProto, parse stealer logs, track target exposure, manage bot-token investigations, and validate artifacts.
- **X Monitor**: Collect and filter monitored X/Twitter accounts and infosec chatter for emerging IOC and vulnerability leads.
- **Breach Watcher**: Aggregate DailyDarkWeb, RecentBreaches, DataBreach.watch, HaveIBeenPwned, DataBreaches.net, Infostealers Stats, and Leak-Lookup data.
- **Today's Intelligence**: Daily rollup of CTI articles, exploited vulnerabilities, PoCs, ransomware activity, social signals, and optional AI brief/report output.
- **Intelligence Exchange**: Export IOC lists and AI cases as STIX 2.1 bundles (verdict, confidence and TLP aware), pull STIX objects from TAXII 2.1 servers such as MITRE ATT&CK, import CycloneDX SBOMs into Software Watch, and send CVE/KEV alerts to Slack, Teams, Discord, ntfy or a generic webhook.
- **Botnet and Risk Enrichment**: Feodo Tracker botnet C2 blocklist (keyless) and Criminal IP IP/domain risk scoring join the normal IOC lookup flow.

## Open-Source Landscape and Differentiation

MANTIS acknowledges the strong open-source projects that already address important parts of cyber threat intelligence, OSINT, sharing, and enrichment. The comparison below is intended to show differences in product scope rather than make an absolute quality ranking.

**Legend:** ✅ Built-in · ◐ Partial / integration · — Not included

| Project | Primary focus | IOC and OSINT enrichment | CTI knowledge | Continuous monitoring | YARA and malware analysis | Social / Telegram | AI and reporting |
|---|---|---:|---:|---:|---:|---:|---:|
| **[MANTIS](https://github.com/fareedfauzi/MANTIS)** | Unified analyst workbench | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| [IntelOwl](https://github.com/intelowlproject/IntelOwl) | IOC and file enrichment | ✅ | ◐ | ◐ | ✅ | — | ◐ |
| [OpenCTI](https://github.com/OpenCTI-Platform/opencti) | STIX knowledge graph | ◐ | ✅ | ◐ | — | ◐ | ◐ |
| [MISP](https://github.com/MISP/MISP) | Intelligence sharing | ✅ | ✅ | ✅ | ◐ | ◐ | ◐ |
| [YETI](https://github.com/yeti-platform/yeti) | CTI and DFIR enrichment | ✅ | ✅ | ◐ | ◐ | — | — |
| [SpiderFoot](https://github.com/smicallef/spiderfoot) | OSINT and attack-surface mapping | ✅ | ◐ | ◐ | — | ◐ | — |
| [OpenOSINT](https://github.com/OpenOSINT/OpenOSINT) | AI-assisted passive OSINT | ✅ | ◐ | — | — | ◐ | ✅ |
| [Watcher](https://github.com/thalesgroup-cert/Watcher) | AI-powered CTI monitoring | ◐ | ◐ | ✅ | — | — | ✅ |

Based on publicly documented open-source capabilities as of **November 2026**. Integrations and available features may change.

### What MANTIS Adds

- **One investigation surface**: MANTIS combines IOC enrichment, threat knowledge, daily intelligence, ransomware and vulnerability intelligence, breach monitoring, X monitoring, and Telegram collection in one local workspace.
- **Built-in analyst workbenches**: YARA exploration, scanning, authoring, validation and testing; malware similarity; and IDA Pro or Ghidra-backed binary analysis are first-class workflows rather than external handoffs.
- **Evidence-aware AI**: MANTIS AI works over collected provider evidence, supports bounded passive pivots and attribution review, and keeps the underlying source results visible to the analyst.
- **Integrated reporting**: Daily briefs, CTI summaries, case reports, Markdown and JSON exports, saved HTML reports, Binary Lab Markdown/HTML/PDF output, and portable AI workspace bundles are available within the same investigation flow.
- **Local-first analyst experience**: MANTIS is designed as a focused research environment that can be operated locally while still connecting to optional external intelligence providers.

The main differentiator is therefore **workflow consolidation**. IntelOwl provides deeper analyzer orchestration, OpenCTI specializes in structured knowledge graphs, MISP excels at intelligence sharing, YETI focuses on CTI/DFIR enrichment, SpiderFoot and OpenOSINT emphasize OSINT investigation, and Watcher specializes in continuous AI-assisted monitoring. MANTIS brings these normally separated investigation stages together with malware-focused workbenches and evidence-aware reporting.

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
    UI --> AIPanel["MANTIS AI Panel<br/>chat, pivots, agent, report, attribution"]:::ai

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

## MANTIS AI

MANTIS AI is not a generic chatbot bolted onto the UI. It reads compact page context, provider findings, current results, visible text, case state, and analyst-selected evidence. It can then reason about the active investigation while preserving passive/read-only guardrails.

### AI capabilities

- **Assist**: Ask questions about the current result set or investigation page.
- **Summarize Findings**: Convert raw provider cards into concise analyst notes.
- **Recommend Pivots**: Rank passive follow-up actions and suppress noisy pivots.
- **Compare Relationship**: Correlate entities and evidence with overlap/contradiction handling.
- **Attribution**: Score candidate actor/group attribution with evidence categories, contradictions, missing evidence, and confidence bands.
- **Agent Investigation**: Run bounded autonomous next-step selection through approved frontend actions.
- **AEAD Case Run**: Execute Acquire, Enrich, Discover/Pivot, Analyze, and Deliver against case evidence.
- **Report Drafting**: Build case reports, Markdown exports, JSON exports, saved HTML reports, and portable AI workspace ZIPs.
- **YARA Assistant**: Explain rules, analyze validation errors, suggest fixes, auto-fix safe syntax issues, and review test results.
- **CTI AI**: Summarize CTI articles and produce Today's Intelligence AI briefs/reports.
- **IOC Triage**: A short second opinion on one indicator, built from the summary the verdict banner already shows; the proposed action is clamped to what the verdict level allows (see [AI triage of one indicator](#ai-triage-of-one-indicator)).
- **Audit and Safety**: Store tool decisions, approval state, operation metadata, and suppressed pivots.

### AEAD workflow

```mermaid
flowchart TD
    classDef ai fill:#311547,stroke:#b76cff,color:#ffffff
    classDef data fill:#12332c,stroke:#2bd4a3,color:#dfffee
    classDef guard fill:#332612,stroke:#f2b84b,color:#fff3d1
    classDef out fill:#172033,stroke:#5b8cff,color:#ffffff

    Start["Current page context<br/>indicator, visible results, provider cards"]:::out
    Start --> Acquire["Acquire<br/>sync case, store source snapshots, root artifact"]:::ai
    Acquire --> Enrich["Enrich<br/>normalize observations, claims, relationships, source health"]:::ai
    Enrich --> Discover["Discover<br/>candidate pivots from case evidence"]:::ai
    Discover --> Policy["Pivot policy<br/>reject placeholders, noisy infrastructure, over-depth, duplicates"]:::guard
    Policy -->|approved| Route["Resolve passive sources<br/>pivot registry + selected providers"]:::guard
    Policy -->|rejected| Audit["Pivot audit trail<br/>decision and reason"]:::data
    Route --> Execute["Execute source lookup<br/>_run_single_source"]:::ai
    Execute --> Store["Store evidence<br/>observations, timeline, normalized artifacts"]:::data
    Store --> Discover
    Store --> Analyze["Analyze<br/>contradictions, attribution support, confidence, gaps"]:::ai
    Analyze --> Deliver["Deliver<br/>assessment, report, JSON, HTML, AI workspace"]:::out
```

### AI workspace export

**Export AI Workspace** downloads an offline case bundle designed for coding agents and human review. Each ZIP includes `AGENTS.md`, a `CLAUDE.md` pointer, the full normalized `case.json`, focused JSON catalogs, the Markdown report, and portable workflows under `skills/*/SKILL.md` for investigation, evidence review, pivot planning, threat attribution, and report writing. The attribution workflow implements a structured 6-category threat attribution evidence model and adapts its evidence categories and caution rules to MANTIS case data. The export contains no API credentials and its skills prohibit active indicator contact or unsupported enrichment claims.

### Passive pivot registry

The deterministic registry in `backend/ai_pivot_registry.py` maps verified pivot archetypes to existing provider adapters. Current pivot families include:

- Hash pivots: similar samples, network IOCs, YARA matches, family context, behavioral signatures, execution parents.
- Domain pivots: passive DNS, current IPs, certificates, sibling domains, web reputation, threat pulses.
- IP pivots: domains, ASN/BGP, certificates, services/ports, abuse/noise, threat pulses.
- URL pivots: URL telemetry, payload hashes, redirect chains.
- Infrastructure pivots: ASN infrastructure, CIDR exposed hosts, certificate-linked infrastructure.
- Infrastructure Hunt Engine: preview reusable TLS/HTTP/DNS fingerprints before execution; search with Shodan, Censys, FOFA, Netlas, Silent Push, and Driftnet; pivot through Validin and Etugen; validate candidate IPs with GreyNoise; then score, graph, export, and monitor clusters.
- Threat actor pivots: campaigns, infrastructure, ransomware victims.
- Vulnerability pivots: exploits/PoCs and in-the-wild exploitation.
- Malware/social pivots: family samples, social mentions, ThreatFox and MalwareBazaar checks.

## AI Binary Analysis Lab

MANTIS vendors the complete binary analysis engine and exposes it as a first-class web workbench under **Reverse Engineering -> AI Binary Analysis Lab**. The original engine modules and IDAPython runner remain intact; `backend/binary_lab.py` adapts them to persistent MANTIS jobs, progress events, artifacts, settings, and case evidence.

- Discover and queue PE, ELF, Mach-O, IDB/I64, Ghidra projects (GZF/GPR), and managed .NET samples.
- Run native samples through **IDA Pro (headless)** or **Ghidra (headless)** with automatic tool detection and backend selection.
- Rename functions and local variables with address-preserving options.
- Decompile managed assemblies into C#, CIL, metadata, strings, and resources.
- Export AI workspaces with decompiled code, disassembly, headers, catalogs, CFGs, xrefs, globals, imports, strings, and agent instructions.
- Run exported-workspace analysis or in-database autonomous investigation.
- Generate Markdown, HTML, and PDF reports with token budgets and fallback-provider controls.
- Monitor, stop, resume, delete, inspect, and download jobs, then create MANTIS cases from analyzed hashes.

Install `requirements.txt`, confirm the IDA or Ghidra path under **Engine Settings**, and keep **Use MANTIS AI settings** enabled to reuse the configured MANTIS provider securely. Generated files are stored under `backend/data/binary_lab/output/<job_id>/`; uploaded samples remain under `backend/data/binary_lab/uploads/` until the job is deleted.

## Feature Map

```mermaid
flowchart TB
    classDef ai fill:#311547,stroke:#b76cff,color:#ffffff
    classDef nav fill:#172033,stroke:#5b8cff,color:#ffffff
    classDef src fill:#12332c,stroke:#2bd4a3,color:#dfffee

    Home["Home HUD"]:::nav --> IOC["IOC Search"]:::nav
    IOC --> Results["Results, pivots, history, imports, exports"]:::nav
    Results --> AI["MANTIS AI"]:::ai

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

## Frontend Navigation

The sidebar is the analyst's main workflow map. Each item opens a focused workbench while keeping pivots, history, settings, and MANTIS AI close to the current evidence.

### Home

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/db7e8888-0226-40f5-a19e-2ccc4a8e8c0d" />

The Home page is the entry point to MANTIS. From here, **Click to Enter** opens IOC Search and starts the main investigation workflow.

Returning Home also closes the active workspace and brings the interface back to its initial state.

### IOC Search

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/5450c8eb-acba-4d8c-9610-0bfdcc2f82d7" />

IOC Search is where most investigations start. It accepts **hashes, domains, IP addresses, URLs, keywords, and infrastructure queries**, with Auto-Detect available when the indicator type is not specified.

Before running a lookup, analysts can choose which intelligence providers to query. MANTIS collects the results and presents them as provider-specific cards; every card keeps showing only what its own provider said.

For IPs, domains, URLs and hashes, a **verdict banner** above the cards summarises what the answering sources reported (Feodo Tracker, ThreatFox, VirusTotal, AbuseIPDB, GreyNoise, Criminal IP, MalwareBazaar and URLhaus, each only for the indicator types it supports). It is a transparent heuristic, not a provider conclusion: every signal is listed under *Chi tiết tín hiệu* with its own weight, independent sources combine as `1 - Π(1 - p)` so a silent or failed source never dilutes a strong hit, and a listing on a hard source (a Feodo C2, a ThreatFox match at 75% confidence or more, MalwareBazaar, an online URLhaus entry) is enough for *Độc hại*. *Chưa thấy dấu hiệu* needs at least two answering sources and is never presented as benign. The score is capped at 0.99, failed sources are shown but not counted, and the banner pre-selects the verdict in the STIX export box (you can still change it).

The banner also uses the local [warninglists](#warninglists-known-noise-context) as context, asked from your own Metis backend only (the indicator is never sent to a third party). A `benign` match (a private address, a public DNS resolver, a top-10k domain, an empty-file hash) is added as a signal called *Warninglist · …* and lets the banner read *Có thể lành tính*; it never overrides a hard hit and a strong score is capped at *Đáng ngờ*. `info` matches (Tor exit node, AWS or DigitalOcean range, Shodan scanner, abusable platform and similar) appear as chips on a separate *Ngữ cảnh* row and never change the score or the verdict. A match that was set aside because the value sits on an abusable platform (`github.io`, `pastebin.com`) is explained under *Chi tiết tín hiệu*. If the lookup fails or the lists are not downloaded yet, the banner is built from the sources alone.

Below the banner, a **seen-in-your-network bar** shows how many times analysts have recorded that the indicator turned up in your own environment (a log, an EDR alert, the mail gateway), with the first and the last time and the most recent entries. Analysts and admins press *Ghi nhận đã thấy* (optionally with a short note such as the host or the log source); viewers only read, and an indicator nobody recorded shows no bar to a viewer. Pressing the same note twice within 30 seconds counts once, an indicator keeps at most 500 entries, and you can delete your own entry (an admin can delete any). This is context about your organisation, not evidence that the indicator is malicious, so it never changes the score or the verdict. See [Sightings](#sightings-seen-in-your-network).

When the AI is configured, analysts and admins also get an **AI analysis bar** (*Phân tích AI*) under the banner, once at least one source has answered. The button sends the indicator and the summary the banner already shows (never the raw provider answers or an API key) to the model you configured and prints a short summary, a proposed action (*Chặn*, *Điều tra thêm*, *Theo dõi*, *Bỏ qua*), the reasons and the caveats. It is a reading aid: it never changes the score, the verdict or the STIX export, and the result is marked as outdated when the banner changes afterwards. See [AI triage of one indicator](#ai-triage-of-one-indicator).

**Several indicators at once.** *Nhiều IOC*, the button next to the search box, takes a pasted list of up to 50 IPs, domains, URLs and hashes and gives each one a verdict in a single table, with CSV and STIX export. See [Bulk lookup](#bulk-lookup).

Depending on the indicator and available sources, results may include reputation, detections, MISP event context, passive DNS, certificates, related infrastructure, malware families, sandbox observations, sightings, and other provider context. Values returned by providers can also be used as pivots for follow-up searches inside MANTIS.

### History Lookups

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/e7c7e072-4b55-4b86-8a0c-c961b90339c1" />

History Lookups keeps a local record of previous MANTIS searches, in the IndexedDB of your own browser (nothing is stored on the server). It is useful when returning to an IOC investigated earlier or checking what information was available during a previous lookup.

Each indicator type (Hash, Domain, IP, URL, Keyword, Infra) keeps its **200 most recent lookups**, also capped at about 64 MB of stored results per type; looking up the same indicator again replaces the older entry instead of adding a second one. Every entry carries a small **verdict chip**: the summary the verdict banner showed at lookup time, warninglist context included (the lookup waits up to 1.5 seconds for the warninglist answer so that the chip matches the banner). It is a Metis heuristic, not a provider conclusion; entries saved by older versions get a chip computed from their stored results, without warninglist context. A **filter box** above the list matches the indicator as you type (defanged values such as `evil[.]com` or `hxxp://` are understood, and several words must all match), a drop-down narrows the list by verdict level with a count for each level, and the line next to it shows how many entries are visible. *Xem* opens the stored results without querying again; *Re-lookup* runs a fresh query. AI Reports can be filtered the same way, by target, case, verdict or file name.

The same section also contains **AI Reports**, where reports generated by MANTIS AI can be reopened or removed.

### Today's Intelligence

Today's Intelligence provides a consolidated view of recent security activity collected by MANTIS.

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/4632db8c-6992-4746-adc8-63db7018cf7a" />

The page brings together **CTI articles, exploited vulnerabilities, newly published PoCs, ransomware activity, regional signals, and social intelligence**. Results can be filtered by source, severity, country, ransomware group, and collection period.

For a faster review, MANTIS AI can summarize the collected items into a daily brief or generate a more structured intelligence report.

### Threat Actor

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/c56f570c-b76e-40e8-aed9-54cf0aa186e4" />

Threat Actor provides a searchable reference for known threat actors and activity clusters.

The dataset currently includes information from **MISP, Microsoft Activity Groups, Tidal, surveillance-vendor datasets, and Kaspersky TIP**. Profiles may contain aliases, descriptions, references, associated malware or tools, and other names that can be pivoted back into MANTIS searches.

This view is mainly intended for attribution research and for adding actor context while investigating a campaign.

### Malware & Tools

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/65fc8d27-778d-42b2-825d-f7046181ad16" />

Malware & Tools is a searchable reference for malware families and tooling seen in threat activity.

Entries are grouped into categories such as **RATs, ransomware, botnets, Android malware, RMM tools, stalkerware, exploit kits, cryptominers, and TDS**, with additional data from MISP Galaxy and Malpedia.

An entry can be used as a starting point for further research into related reports, indicators, samples, YARA rules, and infrastructure.

### Ransomware Monitor

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/4a209609-18cf-42cd-99a1-ddde4fb798da" />

Ransomware Monitor tracks ransomware and extortion activity from several public intelligence sources.

It covers **recent victims, ransomware groups, activity trends, affected countries and sectors, ransom notes, cryptocurrency addresses, infrastructure, detection IOCs, and watchlist matches**.

Data is collected from sources including **RansomLook, Ransomware.live, and ThreatLabz ransomware notes**, then exposed through a common interface for monitoring and investigation.

### YARA

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/d6596c9e-75fe-4287-b610-af862ebe71fc" />

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/ce3b1be4-b074-4957-8f42-a494ecb6c542" />

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/46463e46-0574-4ac2-911d-561042873abc" />

The YARA section provides three separate workflows:

- **Rule Explorer** — search and browse rules from local and synchronized YARA repositories.
- **Sample Scanner** — scan a sample against selected rule collections.
- **Rule Workbench** — write, validate, test, and save YARA rules.

The workbench supports individual files, paths, uploaded samples, and local corpora for testing. MANTIS AI can also explain existing rules, inspect validation errors, and suggest fixes while developing a rule.

### Similarity

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/213f9cc3-11f5-42a1-a8cf-4ab9546faa6b" />

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/03bf6b4f-30d5-4aae-ab5c-8fbd9d291fc8" />

Similarity is used to compare malware samples against previously defined malware or threat-actor entities.

Analysts can create entities, attach reference samples, extract static features, and compare new samples against the stored dataset. Features can include **strings, imports/APIs, functions, basic blocks, and other static characteristics**, with optional IDA/Hex-Rays-derived data when available.

The goal is not to automatically attribute a sample. The comparison exposes shared characteristics and similarity evidence that can support manual malware clustering and attribution analysis.

### AI Binary Analysis Lab

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/08a698fb-f2ca-4767-868a-88371cc04737" />

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/484c2337-0c7b-4e43-a455-20047c46ed8a" />


The **AI Binary Analysis Lab** provides an integrated reverse-engineering workbench within MANTIS. It supports native binaries (PE, ELF, Mach-O), disassembler databases (IDA `.idb`/`.i64`, Ghidra `.gzf`/`.gpr`), and managed .NET assemblies (`EXE`/`DLL`).

- **Dual Disassembler Backends**: Runs native binaries through headless **IDA Pro** (`idat64`) or headless **Ghidra** (`analyzeHeadless`) with automatic engine detection and backend selection under Engine Settings.
- **Go and .NET Support**: Integrated **GoReSym** restores stripped Go function names, package paths, and types; **ILSpy** (`ilspycmd`) decompiles .NET assemblies into clean C# source trees, metadata, and resources.
- **AI Semantic Renaming**: Renames functions and local variables into meaningful descriptive identifiers while preserving original virtual addresses for easy disassembler correlation.
- **Autonomous Investigation**: Optional multi-pass autonomous analysis loop investigates capabilities (persistence, anti-analysis, C2 beacons, credential dumping) and traces data flow between functions.
- **AI Workspace Bundle**: Generates offline workspaces containing decompiled code, CFGs, linear disassembly, structured JSON catalogs (functions, variables, strings, imports, exports), and agent instruction prompts (`AGENTS.md`).
- **Multi-Format Reporting**: Generates interactive HTML, Markdown, and downloadable PDF reports with executive summaries, MITRE ATT&CK taxonomy mapping, and YARA signature recommendations.
- **Job Navigation**: Multi-tab job inspector features `Queue`, `Analysis`, `Functions`, `Variables`, live streaming `Disassembler Log` (with noise filtering and auto-scroll), `Reports`, `Events`, and an interactive `Artifacts` tree.
- **CTI Case Handoff**: A single click on **Create Case** bridges the analyzed sample's cryptographic hashes and extracted network IOCs directly into a MANTIS CTI Case for external intelligence enrichment.

Detailed guide: [AI Binary Analysis Lab Documentation](docs/ai_binary_lab.md).

### Infrastructure Hunt

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/15a0509c-9185-43c0-b6a1-eeec3ee17041" />

The **Infrastructure Hunt Engine** enables proactive adversary infrastructure tracking, C2 discovery, and network asset correlation:

- **Hunter Deck Feature Extraction**: Ingests seed indicators (IP, domain, ASN, CIDR, or certificate SHA-256) and extracts high-fidelity fingerprints including JA4/JA4X, JARM, SSL/TLS certificate attributes, HTTP server banners, Favicon MurmurHash3 (MMH3), HTML `<title>` tags, and open port profiles.
- **Shared Infrastructure Suppression**: Automatically filters multi-tenant CDN/Cloud edge proxies (Cloudflare, Akamai, Fastly, AWS CloudFront, Azure Front Door) to avoid false-positive cluster expansion.
- **Curated C2 Hunting Playbook Catalog**: Ingests over 1,000 proven hunting queries for major C2 frameworks (**Cobalt Strike**, **Sliver**, **Havoc**, **Metasploit**, **Mythic**, **PoshC2**, **Brute Ratel**, **ShadowPad**, **AsyncRAT**, **Redline Stealer**) across Shodan, Censys, FOFA, Netlas, URLScan, and Etugen.
- **Multi-Engine Correlation & Preview**: Generates composite multi-signal queries and executes parallel searches across configured engines.
- **Scoring & GreyNoise Verification**: Evaluates candidate infrastructure nodes with multi-signal corroboration scoring (High, Medium, Low confidence) and verifies IPs against GreyNoise to filter out benign internet scanners.
- **Interactive Graph & Monitor**: Visualizes the seed-to-signal-to-infrastructure graph, exports candidates to CSV/JSON, and saves persistent hunts in `backend/data/infra_hunts.db` for automated scheduled monitoring and infrastructure drift alerts.

Detailed guide: [Infrastructure Hunting Guide](docs/infra_hunting.md).

### VirusTotal Bulk Samples Downloader

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/66a5d09b-c73b-4306-ac75-1614d830bc5d" />

The **Samples Downloader** provides high-throughput malware sample acquisition directly from VirusTotal by cryptographic hash:

- **Batch Ingestion**: Accepts up to **50 hashes per execution** (MD5, SHA-1, SHA-256) separated by spaces, commas, semicolons, or newlines.
- **Dual Download Modes**:
  - **Direct to Local Folder**: Uses the modern browser File System Access API (`showDirectoryPicker()`) to stream binaries directly into a chosen folder on disk as `<hash>.bin`, bypassing browser RAM buffering.
  - **Encrypted ZIP Archive**: Packages acquired samples into an AES-256 encrypted archive (`vt_samples_<timestamp>.zip`) with standard security password `infected` to prevent accidental execution.
- **Live Diagnostics & Feedback**: Real-time progress bar, summary counters, and explicit diagnostic error reporting (e.g., 404 Not Found, 401/403 Forbidden, 429 Quota Exceeded, 504 Timeout).
- **Clipboard Helpers**: One-click **Copy Failed** and **Copy Success** buttons for rapid re-querying or incident documentation.
- **Safety Consent Guardrail**: Requires mandatory analyst confirmation before initiating downloads to prevent accidental handling of live malware on non-sandbox workstations.
- **Workflow Integration**: Integrates directly with **VT Monitoring** via one-click "Send to Downloader" buttons, and allows immediate sample handoff into the **AI Binary Analysis Lab**.

Detailed guide: [VirusTotal Bulk Samples Downloader Guide](docs/vt_bulk_downloader.md).

### CTI Articles

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/e81a1c54-d96b-4a64-868f-080235f6b544" />

CTI Articles is MANTIS's local library of threat-intelligence reporting.

Configured RSS feeds are periodically collected and stored locally together with article metadata and extracted indicators. Analysts can search the archive, filter by source or category, enable or disable feeds, and manually trigger feed synchronization.

Articles can be opened directly inside MANTIS, and MANTIS AI can summarize longer reports into shorter investigation notes.

### Vulnerability Intelligence

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/302b9b57-d03e-473e-94e1-1391bffad457" />

Vulnerability Intelligence focuses on the information around a vulnerability rather than just the CVE record.

It combines **PoC availability, trending exploit repositories, CISA KEV data, severity information, references, and OSV malicious-package intelligence**.

This makes it easier to answer practical triage questions such as whether public exploit code exists, whether exploitation has been observed, and what technical references are available for further analysis.

### X Monitor

<img width="1920" height="945" alt="659167119-d70952d4-c06c-4e0e-b2fa-50a58d2134bb" src="https://github.com/user-attachments/assets/118f81d9-9615-46a6-83ac-7343b6b18869" />

X Monitor follows selected security researchers, threat-intelligence accounts, and other monitored X/Twitter sources.

Accounts can be added, edited, removed, categorized, and refreshed from the interface. Collected posts can then be reviewed for indicators and investigation context.

The monitor is mainly used to catch information that often appears on social media before it reaches a formal CTI report: **new vulnerabilities, PoCs, malware campaigns, infrastructure, threat-actor activity, and researcher findings**.

### Breach Watcher

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/ff6c5981-82cf-458d-acdd-8133ac38fb85" />

Breach Watcher collects information about publicly reported breaches, leaks, and credential exposure.

It combines breach feeds with **RecentBreaches, DataBreach.watch, Have I Been Pwned breach metadata, Infostealers Stats, and Leak-Lookup**. Depending on the source, analysts can review breach names, affected domains, dates, exposed data types, and other available metadata.

Search functions are also available for supported identifiers such as domains, email addresses, usernames, and IP addresses.

### Telegram Toolkit

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/7e3aa027-fce2-4ef5-b10a-72423fc9b270" />

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/d3fc148a-0898-4c0f-8fba-589434ced32b" />

Telegram Toolkit provides several utilities for collecting and reviewing threat intelligence from Telegram.

**Channel Monitor** uses an authenticated MTProto session to follow configured channels, including sources related to threat actors, hacktivism, ransomware leaks, stealer logs, malware distribution, and CTI.

**Telegram Auth Settings** manages the MTProto session used by the monitor.

**Bot Info** retrieves available information about a Telegram bot from a supplied bot token.

**Dump Messages** collects messages available to a bot and exposes the returned messages and artifacts for analysis.

Where applicable, collected content can be parsed for **IOCs, credentials, archives, victim or target references, and other Telegram artifacts**.

### MANTIS AI

<img width="1920" height="945" alt="659169086-0a017494-4629-4b68-8050-9812a6d7930e (1)" src="https://github.com/user-attachments/assets/540d7f2c-b30c-4a28-9c7c-4d105cee756c" />

<img width="1053" height="911" alt="659319873-6c1e7c4b-2485-49e5-bf77-5e5d291eb99c" src="https://github.com/user-attachments/assets/138a061a-5004-4f63-9e1e-34d5253c8485" />


MANTIS AI works on top of the intelligence already collected during an investigation.

Instead of treating the AI panel as a standalone chatbot, MANTIS passes the current investigation context and available source evidence to the model. It can summarize findings, identify relationships, suggest useful passive pivots, review attribution evidence, and generate investigation reports.

For agent-based investigations, the model can also decide which available passive sources are worth querying next and continue the investigation within defined limits.

The analyst still gets the underlying provider results, so AI output can be checked against the evidence it was derived from.

<img width="1231" height="894" alt="image" src="https://github.com/user-attachments/assets/229322ea-ef96-424b-b95a-6accec541cf6" />

<img width="1055" height="926" alt="image" src="https://github.com/user-attachments/assets/0c8eb04d-945d-4df1-b2eb-8a4e0eaaccdb" />

### Settings

Settings centralizes operational configuration. **API Keys** manages provider credentials. **Feeds** controls feed catalog sync and source toggles. **GitHub** stores repositories used by GitHub threat-intel searches. **MANTIS AI** configures the AI provider, model, timeout, and connection test. Settings lets analysts enable richer sources without changing code.

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/b5c1d752-0ec9-46af-8755-eaac33befc2b" />


## Backend Modules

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

## API Surface

The backend exposes these main API families:

- `/api/query/{hash,domain,ip,url,keyword,infra}`: Core IOC lookups.
- `/api/meta/*`: Source metadata, startup status, tags, malware names.
- `/api/ai/*`: AI settings, chat, tools, audit, agent, cases, reports, correlation, attribution, YARA AI, Today's Intelligence AI.
- `/api/infra-hunts/*`: Infrastructure hunt preview, execution, C2 playbooks, Etugen templates, provider readiness, persistent hunts CRUD, run history, signature packs, run-due.
- `/api/binary-lab/*`: Engine status, settings, tool file selection, job management (upload/path), cancel/resume/delete, catalogs, disassembler logs, artifacts, ZIP export, CTI case bridge.
- `/api/vt/download` and `/api/vt/download/zip`: Single binary stream and AES-encrypted ZIP batch sample downloads.
- `/api/misp-galaxy/*` and `/api/ktip/*`: Threat actor, malware/tool, and Kaspersky TIP knowledge.
- `/api/yara/*`: Rule search, rule source, scan, validate, workbench save, corpus tests, upload/path tests.
- `/api/similarity/*`: Dashboard, entities, samples, compare, progress, settings, IDA path selection.
- `/api/cti/*`: Articles, search, article detail, AI summary, source/category CRUD, sync.
- `/api/poc/*` and `/api/osv/*`: PoC/KEV stats, trends, search, OSV recent/query/package data.
- `/api/ransomware-monitor/*`, `/api/rwlive/*`, `/api/ransomlook-*`: Ransomware activity and provider-specific details.
- `/api/tg/*`: Telegram bots, messages, discovery, artifacts, stream, channel monitoring, targets, exposure stats.
- `/api/x-monitor/*`: X/Twitter monitor dashboard, accounts, refresh.
- `/api/breach-watcher/*`: Breach feed, HIBP, Leak-Lookup, stats.
- `/api/feeds/*`: Threat feed catalog and source toggles.
- `/api/auth/*`, `/api/admin/users*`, `/api/user/api-keys*`: Login, logout, password change, user administration, and per-user encrypted provider keys (see [Access Control And Server Mode](#access-control-and-server-mode)).
- `/api/admin/audit`: The server-mode audit log, newest first, filtered by `username` and `action` (prefix match), `category` (`auth`, `change`, `read`, `denied`), `status`, `ip`, `since` and `until` (epoch seconds) and paged with `limit` (up to 500) and `offset`. Administrator only, read only.
- `/api/export/stix` and `/api/ai/case/{id}/export/stix`: STIX 2.1 bundle export for an IOC list or an AI case.
- `/api/export/hunt`: Search queries for your own SIEM or EDR (Splunk, Microsoft KQL, Elastic) built from an IOC list; text only, nothing is run.
- `/api/taxii/*`: TAXII 2.1 server list, collection polling, and MITRE ATT&CK techniques.
- `/api/warninglist/{status,check,refresh}`: Local warninglist lookups for up to 200 IOCs at a time, list status, and a forced background re-download.
- `/api/ioc/sightings`, `/api/ioc/sightings/summary`, `/api/ioc/sightings/{id}`: Record (analyst), list, summarise (up to 200 IOCs at a time) and delete "seen in our network" sightings.
- `/api/ioc/triage`: AI second opinion on one indicator from its verdict summary (analyst; 409 when the AI is not configured).
- `/api/software-watch/*`: Asset and library inventory, CycloneDX SBOM import, CVE alerts, scans, and webhook settings.
- `/api/criminalip/{ip,domain}`: Direct Criminal IP lookups (the same data is also used by `/api/query/{ip,domain}`).

## Intelligence Sources

MANTIS mixes built-in local datasets, keyless public lookups, and optional API-backed providers. Configure keys in **Settings -> API Keys** or environment variables where supported.

### Free or local sources

- CTI Articles local corpus
- MISP Galaxy and local galaxy JSON
- YARA local rules, YARA Forge, Elastic YARA
- crt.sh certificate transparency
- RIPEstat
- SANS ISC
- OpenPhish and PhishStats
- ThreatMiner
- ORKL CTI
- Malware.News
- RansomLook.io
- ThreatLabz ransomware notes
- Common Crawl and Internet Archive/Wayback lookups
- Telegram local databases
- X Monitor local cache
- Breach RSS sources
- PoC/KEV/OSV local indexes
- Feodo Tracker botnet C2 IP blocklist (abuse.ch, public download, cached for 5 minutes)

### Local reputation feeds: age and confidence

The **Reputation Feeds** card of an IP or domain lookup reads the local threat-feed database (`backend/feed_intel.py`). Each listing now shows how current it is, so a months-old entry no longer looks as trustworthy as a fresh one:

- **Effective Confidence** is the stored confidence of the entry (0-100, set per source) halved every *half-life* days since the source last confirmed it, for example `38/100 (base 85, decayed over 70 days, half-life 60 days)`. Fast-rotating lists have a short half-life (blocklist.de 7 days, Tor exit nodes 3 days, CINS 14 days, Emerging Threats 21 days, Feodo Tracker 30 days, ThreatFox 60 days) and slow ones a long one (Spamhaus DROP and StevenBlack 180 days); any other source uses 90 days.
- The age used is the older of the entry's own last-seen (or first-seen) time, when the feed records one, and the source's last successful refresh. A feed that has not been refreshed for a long time therefore counts as old even when it carries no per-entry dates. When neither time is known nothing is decayed and no age is invented.
- **Data Freshness** appears only when the local copy is past its expiry (the source's retention after its last refresh): `Stale: this local feed was not refreshed before its expiry...`. It says the data is old, not that the indicator is clean. Refresh the feed in **Settings -> Feeds**.
- Network listings also show the matched `Network` (CIDR) and `ASN`.
- Everything is computed when the card is read from data that is already stored: there is no cron job and nothing extra is written to the database.

### Optional API-backed sources

- VirusTotal
- Abuse.ch: ThreatFox, MalwareBazaar, URLhaus, YARAify
- AlienVault OTX
- AbuseIPDB
- Criminal IP (IP and domain risk; key in **Settings -> API Keys** or `CRIMINALIP_API_KEY`)
- URLScan.io
- Hatching Triage
- Hybrid Analysis
- MalShare
- Kaspersky TIP
- CyberBriefing
- Shodan
- Censys
- Silent Push
- Driftnet
- Validin
- Pulsedive
- FOFA
- DNSDumpster
- GreyNoise
- LeakIX
- ThreatBook
- Ransomware.live PRO
- GitHub
- Twitter/X via TwitterAPI.io
- RecentBreaches
- DataBreach.watch
- Leak-Lookup

## Setup

### Requirements

- Python 3.10 or newer is recommended.
- A modern browser.
- Optional native dependencies for some features:
  - `ssdeep` requires libfuzzy headers and is not installed by default.
  - IDA/Hex-Rays is optional for richer similarity extraction.
  - Telegram MTProto monitoring requires Telegram API credentials.

### Windows

```cmd
run.bat
```

By default, `run.bat` starts FastAPI at:

```text
http://127.0.0.1:9999
```

You can override the port:

```cmd
set MANTIS_PORT=8000
run.bat
```

Useful launch flags:

- `MANTIS_SKIP_DEPS=1`: Skip dependency checks.
- `MANTIS_FORCE_DEPS=1`: Force `pip install -r requirements.txt`.
- `MANTIS_RELOAD=1`: Start Uvicorn with reload for development.
- `MANTIS_YARA_STARTUP_BUILD=1`: Build YARA repos during backend startup.

### Linux

```bash
chmod +x start_linux.sh
./start_linux.sh
```

The Linux script creates/uses `backend/venv`, installs dependencies, starts the backend on port `8000`, and starts a static frontend server on port `8080`.

### Manual development run

```bash
pip install -r requirements.txt
python -m uvicorn main:app --app-dir backend --host 127.0.0.1 --port 9999
```

## Configuration

Most analyst-facing settings are available in the web UI:

- **API Keys**: Provider keys for IOC and enrichment sources.
- **Feeds**: Threat feed catalog sync/toggle.
- **GitHub**: Repository list used by GitHub Threat Intel Repo searches.
- **MANTIS AI**: AI provider settings, model, timeout, and connectivity test.

Server-side environment variables are also supported for many providers, including `GITHUB_TOKEN`, `GITHUB_API_TOKEN`, `RANSOMWARE_LIVE_API_KEY`, `SHODAN_API_KEY`, `CENSYS_PAT`, `CENSYS_API_KEY`, `DRIFTNET_API_TOKEN`, `SILENT_PUSH_API_KEY`, `VALIDIN_API_KEY`, `ETUGEN_API_KEY`, `GREYNOISE_API_KEY`, `NETLAS_API_KEY`, `ZOOMEYE_API_KEY`, `PULSEDIVE_API_KEY`, `CRIMINALIP_API_KEY`, and related `MANTIS_*` or `IOCINTEL_*` variants used by `intel_query.py`. Copy `.env.example` to `.env` for a documented list: the server reads that file from the project root at startup, a variable already set in the shell wins over the file, and empty values are ignored.

## Access Control And Server Mode

By default MANTIS runs as a single-user workstation: there is no login and every API call is treated as a local administrator. Use that mode on `127.0.0.1` only.

For a shared host set `METIS_SERVER_MODE=1` (see `.env.example`). In server mode:

- Every API route needs a session token (`Authorization: Bearer <token>` from `POST /api/auth/login`), except the page itself, the login route, and the two startup-status endpoints. The browser attaches the token automatically, and only to requests for its own origin.
- A session token lasts 7 days. When one expires or is revoked while the page is open (an administrator disabled the account, the secret key changed), the API answers `401` with `WWW-Authenticate: Bearer`, which only the session check sends. `frontend/auth.js` recognises exactly that answer, and only for a request that carried the current token: it clears the session, removes the user menu, closes any open dialog, shows the login page with the reason, and fires a `metis:session-expired` event on `window`. A `401` without that challenge (a wrong VirusTotal key, a rejected Triage sample download) never logs anyone out, and neither does an answer that arrives after a new login. After the next login `metis:login` fires so the app can reload what failed.
- Roles are `viewer` (read data and run lookups), `analyst` (also change data, import, scan and poll TAXII) and `admin` (users, feed toggles and TAXII servers).
- Anything that reads the server's own disk or makes the server run a program is administrator-only: the folder and tool pickers (`/api/yara/browse-path`, `/api/similarity/browse-path`, `/api/similarity/select-ida`, `/api/binary-lab/select-*`), testing a YARA rule against a server path (`/api/yara/workbench/test-path`) and saving Binary Lab settings. An analyst can still start Binary Lab jobs and tune the options of a single run, but a job or a provider test may not change the IDA, Ghidra, GoReSym or ILSpy path, a CLI executable or an API base URL: it can only send back the saved value or, after switching provider, that provider's public default. `/api/ai/test` works the same way for the AI provider and endpoint, so the stored AI key cannot be aimed at another host. The Binary Lab settings page tells non-administrators why *Save Settings* is disabled.
- The server never calls into an internal network on behalf of a user-chosen URL. A MISP URL typed in a lookup (any role) and a CTI feed URL added by an analyst, plus every redirect, feed auto-discovery link and article link they lead to, must resolve to public addresses only; that blocks `127.0.0.1`, private ranges and the cloud metadata address `169.254.169.254`. The MISP URL set by the administrator in `MISP_URL` is trusted even when it is internal, and the server's MISP key (`MISP_API_KEY`) is only ever sent to that URL: a user-chosen MISP URL is used with the user's own key, without following redirects. Set `METIS_ALLOW_PRIVATE_URLS=1` to let users reach internal MISP or feed hosts. Requests that go through an HTTP(S) proxy are resolved by the proxy, so only literal internal IP addresses can be refused there. In every mode, including the workstation, a feed or article link is only opened over `http://` or `https://`: a `<link href="file:///...">` on a page, or an `ftp://` or `data:` URL, is refused instead of reading a local file. The address is checked again at the moment the connection is made, on every redirect hop, so a domain that answers with a public address for the check and `127.0.0.1` or `169.254.169.254` for the connection (DNS rebinding) is refused too; outgoing webhooks, which may only ever reach public addresses, get the same guard in every mode. Known limit: behind an HTTP(S) proxy the proxy makes the connection, so that guard stays off for those requests. Workstation mode otherwise keeps reaching internal hosts.
- The first administrator is created at startup. Set `METIS_ADMIN_USER` and `METIS_ADMIN_PASSWORD` (at least 8 characters) to choose the credentials. Without a password a random one is printed once in the server console.
- Repeated failed logins are throttled per user and per IP address (`METIS_LOGIN_MAX_FAILURES`, `METIS_LOGIN_WINDOW_S`). A login for a name that does not exist (or whose account is disabled) does the same password hashing work as a wrong password, so the response time does not reveal which accounts exist; a password stored with the older, cheaper hash is rewritten with the current one at its next successful login. Creating a user whose name is taken answers `400` with a clear message.
- The interactive API docs (`/docs`, `/redoc`, `/openapi.json`) are off unless `METIS_ENABLE_DOCS=1`.
- Server mode keeps an audit log in `backend/data/audit.db`. It records logins (success, failure, throttled), every change (`POST`, `PUT`, `PATCH`, `DELETE`) except the read-only lookups that happen to use `POST` (IOC lookups, `/api/warninglist/check`, `/api/ioc/triage`, the ransomware and X monitor reads and similar), every refused request (`401`, `403`, `429`) and a few sensitive reads (decrypted provider keys, anything under `/api/admin/`, which includes the log itself). Each entry has the time, a category, an action, the method and the path with ids replaced by `{id}`, the status, the user and role, the client address and a short detail such as the target account of a user change. It never stores request or response bodies, query strings (a token can sit there) or keys. A failed login keeps the user name only when that account exists; an unknown name is kept as a short keyed hash, enough to see the same name tried again, because people often type a password into the user-name box. The address is the one uvicorn reports for the connection: behind a reverse proxy set uvicorn's `--forwarded-allow-ips` so it is the real client rather than the proxy. Administrators open it from the user menu (*Nhật ký kiểm toán*) or with `GET /api/admin/audit`; there is no route that edits or deletes an entry. The newest `METIS_AUDIT_MAX_ROWS` entries (default 200000, at least 1000) and the last `METIS_AUDIT_RETENTION_DAYS` days (default 365, `0` for no age limit) are kept, oldest first out; `METIS_AUDIT=0` switches it off. Workstation mode has one local user and writes no log. Writing the log never fails a request: an error is only logged.
- Provider keys saved on a user account (`/api/user/api-keys`) are encrypted at rest with AES-GCM and fill in lookups when the browser sends no key. A key set as a server environment variable, for example `CRIMINALIP_API_KEY`, is used for every user.
- `METIS_SECRET_KEY` signs sessions and encrypts those keys. It is generated and appended to `.env` on first start; back it up together with `backend/data/`, because stored keys cannot be decrypted without it.
- When the server is reachable from other machines, terminate HTTPS in front of it and restrict `MANTIS_ALLOWED_ORIGINS`.

## Data And Generated Artifacts

MANTIS writes runtime data under `backend/data/`, including local databases, downloaded YARA rules, CTI feed data, PoC indexes, Telegram intelligence, temporary acquisition files, and generated AI reports.

Important generated paths:

- `backend/data/reports/`: Saved AI HTML reports.
- `backend/data/temp/`: Temporary acquisition/export helpers.
- `backend/data/yara-rules/`: Local and synced YARA rule sets.
- `backend/data/misp/`: MISP Galaxy data.
- `backend/data/pocindex/`: Vulnerability intelligence cache.
- `backend/data/warninglists/`: Downloaded MISP warninglists (about 4 MB) and their manifest.
- `backend/data/*.db`: Runtime SQLite databases for AI cases, CTI, Telegram, similarity, sightings, the server-mode audit log (`audit.db`), and related features.

Do not commit runtime databases or downloaded/generated feeds unless you intentionally want to snapshot them.

## Typical Workflows

### IOC enrichment

1. Open **IOC Search**.
2. Choose Auto-Detect or a specific type.
3. Select sources.
4. Run the lookup.
5. Review normalized cards, source-specific drawers, and lazy details.
6. Pivot manually or ask **MANTIS AI -> Recommend Pivots**.

### Intelligence exchange (STIX, TAXII, SBOM)

- **Export IOCs as STIX 2.1**: `POST /api/export/stix` takes plain strings or objects with a verdict. The verdict decides the indicator type (`malicious` becomes `malicious-activity`, `suspicious` becomes `anomalous-activity`, `benign` stays `benign`, anything else is `unknown`, which is also the default for a bare string). `confidence` is 0-100 and `tlp` is `white`, `green`, `amber` or `red`. IOCs that cannot be expressed as a STIX pattern are listed under `x_metis_skipped` instead of being dropped silently.

  ```bash
  curl -X POST http://127.0.0.1:9999/api/export/stix \
    -H "Content-Type: application/json" \
    -d '{"indicators":[{"value":"198.51.100.7","verdict":"malicious","confidence":85},"example.org"],"tlp":"amber"}' \
    -o metis_export.stix2.json
  ```

  In server mode add `-H "Authorization: Bearer <token>"`. An AI case exports through `GET /api/ai/case/{id}/export/stix`. Add `"include_sightings": true` (for a case: `?include_sightings=true`) to append one summary `sighting` object for every indicator that was recorded as seen in your network (count plus first and last time; the analyst names and notes stay in Metis). Sightings are internal data, so they are off by default; the STIX export box has a checkbox for it that remembers your choice.
- **Export a hunt pack**: `POST /api/export/hunt` turns an IOC list into search queries for your own SIEM or EDR, so "did we see it?" is one paste away from "is it bad?". `format` is `splunk` (SPL with CIM field names such as `src_ip`, `dest_ip`, `query`, `url`, `file_hash`), `kql` (Microsoft Defender XDR advanced hunting and Sentinel, `Device*` tables) or `elastic` (Kibana KQL with ECS fields such as `source.ip`, `dns.question.name`, `url.full`, `file.hash.sha256`). IOCs are refanged, normalised with the same rules as sightings, de-duplicated and grouped (IP, domain, URL, MD5, SHA-1, SHA-256); each group is split into queries of `chunk_size` values (default 100, 1 to 500), and a domain also matches its subdomains. Anything else (a SHA-512, a free-text string) is listed under `skipped` with the reason instead of failing the pack, and a request may carry up to 1000 IOCs. The answer holds `queries[]` (`id`, `kind`, `title`, `count`, `query`, `note`) and a `text` field with the whole pack, ready to save. The field names are common defaults: adjust them to your log sources. Every value enters a query only as a quoted, escaped string (SPL also gets its `*` escaped), so a hostile URL cannot break out of it and add commands, and IOCs with whitespace or control characters never reach a query. The *Nhiều IOC* dialog has a button for it (see [Bulk lookup](#bulk-lookup)).

  ```bash
  curl -X POST http://127.0.0.1:9999/api/export/hunt \
    -H "Content-Type: application/json" \
    -d '{"indicators":["198.51.100.7","evil.example","http://evil.example/a.exe"],"format":"kql"}'
  ```

  In server mode add `-H "Authorization: Bearer <token>"`; a viewer may use it.
- **Pull from TAXII 2.1**: `GET /api/taxii/servers` lists the built-in MITRE ATT&CK server (`attack-taxii.mitre.org`) and any custom ones. Admins add or update a server with `POST /api/taxii/servers` and remove it with `DELETE /api/taxii/servers/{id}`; servers are saved in `backend/data/taxii_servers.json` and the auth token is encrypted with `METIS_SECRET_KEY`. `POST /api/taxii/poll` reads a collection page by page and accepts `types` (for example `["attack-pattern"]`), `added_after` and `limit` (up to 500). `GET /api/taxii/mitre-attack/techniques?domain=enterprise-attack` (or `mobile-attack`, `ics-attack`) returns techniques plus a compact `summary` with ATT&CK ID, tactics and platforms; revoked and deprecated techniques are hidden unless `include_inactive=true`.
- **Watch software from an SBOM**: `POST /api/software-watch/import/sbom` accepts a CycloneDX JSON file (up to 10 MB) and creates Software Watch assets. Alerts add KEV and EPSS context, and `/api/software-watch/settings` controls the webhook (`webhook_format`: `generic`, `slack`, `teams`, `discord`), the EPSS threshold, and the automatic scan interval.

### Warninglists (known-noise context)

Metis checks every IOC against a local copy of selected [MISP warninglists](https://github.com/MISP/misp-warninglists) (CC0) plus a few built-in lists that need no download. A match is context, not a verdict, and comes in two kinds:

- `benign`: evidence that the IOC is noise. Private and documentation addresses (RFC 1918, CGNAT, loopback, TEST-NET, multicast), the best-known public DNS resolvers, reserved test domains (`.test`, `.invalid`, `example.com`), the 10,000 most popular domains (Tranco), and the hashes of empty files, the EICAR test file or known false positives.
- `info`: neutral context only. Tor exit nodes, sinkholes, internet scanners (Shodan, Censys, Shadowserver and others), VPN ranges, cloud and CDN ranges (AWS, Azure, Google Cloud, Cloudflare and others), dynamic DNS, URL shorteners, public IPFS gateways and other platforms that attackers often abuse.

Popularity is not safety, so the lists are applied conservatively. The Tranco list matches the exact domain only (`google.com`, not `evil.google.com`). A domain on a commonly abused platform (`github.io`, `pastebin.com`, `duckdns.org`, `bit.ly` and the like) never gets a `benign` result from popularity alone; the list that was set aside is reported under `suppressed`. A URL never gets a `benign` result, because a clean domain can still host a malicious path. Hashes and IP addresses are matched exactly.

```bash
curl -X POST http://127.0.0.1:9999/api/warninglist/check \
  -H "Content-Type: application/json" \
  -d '{"values":["8.8.8.8","10.1.2.3","google.com","https://evil.duckdns.org/a.exe"]}'
```

Every result is keyed by the exact string you sent: `{"type": "ip|domain|hash|url|unknown", "matches": [{"list", "kind", "label", "text", "source"}], "suppressed": [...]}`, where `source` is `builtin` or `misp`. `GET /api/warninglist/status` lists each warninglist with its entry count, version, download time and last error, and `POST /api/warninglist/refresh` (analyst) re-downloads everything in the background (409 while another download runs).

The lists are fetched in the background a few seconds after start-up and reused for seven days from `backend/data/warninglists/`. Lookups run offline from that cache; until it exists only the built-in checks answer. A failed or malformed download never replaces a good cached copy. Optional settings: `METIS_WARNINGLISTS_AUTOUPDATE=0` skips the start-up download, `METIS_WARNINGLISTS_MAX_AGE_SECONDS` changes the cache age and `METIS_WARNINGLISTS_BASE_URL` points to an internal mirror of the MISP `lists/` folder.

### Sightings (seen in your network)

Metis asks outside sources about an indicator; what it cannot know by itself is whether the indicator also showed up inside your own systems. A sighting is an analyst's manual record of that (a proxy log, an EDR detection, the mail gateway), kept in `backend/data/ioc_store.db` (git-ignored, separate from `users.db`). Every record holds the normalised indicator, who recorded it, when and an optional one-line note (up to 500 characters; control and formatting characters are dropped).

- IPs, domains, URLs and hashes are supported. The stored value is normalised so that every spelling of an indicator shares one counter: IPs in their canonical form (zone ids such as `fe80::1%eth0` are not indicators), hashes and domains in lower case (a trailing dot on a domain is dropped), and URLs with only the scheme and host lower-cased. These keys match the indicator names of the STIX export.
- Pressing *Ghi nhận đã thấy* twice with the same note within 30 seconds, or retrying after a network error, counts once (the API answers `200` with `created: false` instead of `201`). An indicator keeps at most 500 records (`409` after that); delete old ones to add more.
- `POST /api/ioc/sightings` (analyst) records one, `DELETE /api/ioc/sightings/{id}` (analyst) removes your own record, or any record for an admin, `POST /api/ioc/sightings/summary` (viewer) answers for up to 200 values at once, and `GET /api/ioc/sightings?value=…&limit=…` (viewer) lists one indicator, newest first. Summaries carry the count, the first and last time and the five most recent records; they never reveal user ids, only a `mine` flag.

```bash
curl -X POST http://127.0.0.1:9999/api/ioc/sightings \
  -H "Content-Type: application/json" \
  -d '{"value":"203.0.113.9","note":"proxy log, host FIN-LAPTOP-12"}'
```

A sighting is context about your organisation, not evidence of malice: it is shown under the verdict banner and never changes the score or the verdict. In server mode the analyst names and notes are visible to everyone who can log in; the STIX export leaves them out and, unless asked (`include_sightings`), leaves the sightings out as well.

### Bulk lookup

*Nhiều IOC* (the button next to the IOC search box) checks a whole list in one go: paste the indicators from a report, a ticket or a log, press *Bắt đầu* (or Ctrl/Cmd+Enter) and read one verdict per row. It is a front-end feature built on the same sources, keys and verdict as the single lookup; no new API route is involved.

- **Input.** Up to 50 indicators, one per line or separated by spaces, commas, semicolons or `|`. Each item is classified exactly like the search box does it, so defanged values (`hxxp://evil[.]example`), quotes, brackets and trailing punctuation are cleaned, hashes of 32, 40, 64, 96 or 128 hex characters are recognised and lower-cased, and duplicates are merged. Lines that start with `#` or `//`, and text after ` #` or ` //`, are comments. Anything that is not an IP, a domain, a URL or a hash (a keyword, an ASN, a CIDR range) is listed under the box with the reason it was skipped. The preview shows the counts and, for each type, which sources will be asked. A list beyond 50 indicators, 5,000 items or 200,000 characters is cut and says so.
- **Sources.** Only the sources that take part in the verdict for that type, that you can use (the API key is saved where one is needed) and that are still ticked in the source bar of the search screen. Every source is its own `POST /api/query/{type}` with `sources: [id]` and the same API keys as a normal search, so a failing provider only marks its own signal as failed. The warninglists and the sightings are asked once for the whole list (one `POST /api/warninglist/check`, one `POST /api/ioc/sightings/summary`); a row waits at most 1.5 seconds for the warninglists, and if either service fails the rows are still scored from the sources alone. A type with no usable source shows *Không có nguồn* and is never reported as clean.
- **While it runs.** Two indicators are looked up at a time, each asking its own sources in parallel, and the table fills in as the answers arrive. A provider that refuses a request (a rate limit such as the 4 requests a minute of a free VirusTotal key, an expired key) shows as a failed source on the rows it could not answer, with the reason in a tooltip; it is never counted as a clean answer. *Hủy* aborts the requests in flight: finished rows keep their result and the others become *Đã hủy*. Closing the dialog does not stop the run (the button changes colour and its tooltip shows the progress), and an HTTP 401 stops the whole batch with a message to sign in again instead of filling the table with errors. Results live only on the page; they are not written to History Lookups.
- **Reading the table.** Rows follow the order of entry while the run is going and are sorted by severity once it is done (the sort button switches between the two and your choice is kept). *Tín hiệu* summarises what the sources said and how many answered (`4/6 nguồn có dữ liệu · 1 lỗi`, with the failed sources in the tooltip), *Mạng* is the number of [sightings](#sightings-seen-in-your-network), and *Chi tiết* opens the indicator in the normal search screen. As everywhere else, the verdict is a heuristic summary, not a provider conclusion.
- **CSV.** `metis_bulk_YYYYMMDD-HHMMSS.csv` (local time) in the order of the table, UTF-8 with a BOM so that Excel reads the accents, CRLF line ends, columns `ioc,type,verdict,verdict_label,score,sources_answered,sources_total,sources_failed,seen_in_network,last_seen_in_network,summary`. A cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return gets a leading `'`, so text that came from a provider is never run as a spreadsheet formula.
- **STIX.** The same export box as the single lookup: a scope of *Độc hại và đáng ngờ* (the default) or *Mọi IOC đã tra cứu*, an optional TLP marking and a checkbox that appends the sightings; the TLP and the checkbox are remembered for next time. It posts to `POST /api/export/stix` with `source_name` set to `Metis bulk lookup`. An indicator is exported as malicious or suspicious only when its verdict says so (every other row, weak or clear ones included, is `unknown`), and hashes that STIX cannot express (anything other than MD5, SHA-1, SHA-256 or SHA-512) are left out and counted in the status line.
- **Hunt queries.** *Xuất truy vấn săn tìm* turns the same list into search queries for your own SIEM or EDR (the API behind it is described under [Export a hunt pack](#intelligence-exchange-stix-taxii-sbom)). Pick *Splunk (SPL)*, *Microsoft KQL* or *Elastic (KQL)* in *Săn tìm trên* and press the button. It uses the scope chosen in *Gồm* (the same box as the STIX export: *Độc hại và đáng ngờ* by default, or *Mọi IOC đã tra cứu*), posts the values to `POST /api/export/hunt` and saves everything the server returns as one text file, `metis_hunt_<format>_YYYYMMDD-HHMMSS.txt` (local time, UTF-8, no BOM): one `##` header per query, so each block can be pasted on its own. The format is remembered for next time. The status line gives the number of indicators and queries and how many values the server left out (a hash that is not MD5, SHA-1 or SHA-256, for example). The file only contains text; nothing is run against your systems.

### AI triage of one indicator

`POST /api/ioc/triage` (analyst, admin) asks the model configured under *Settings → Metis AI* for a short second opinion on one indicator. It is a reading aid: the heuristic verdict, the score and the exported STIX never change because of it.

```bash
curl -X POST http://127.0.0.1:9999/api/ioc/triage \
  -H "Content-Type: application/json" \
  -d '{"indicator": "203.0.113.66", "type": "ip",
       "verdict": {"level": "malicious", "score": 0.97, "observed": 2, "total": 3, "hard": true,
                   "summary": "Feodo Tracker: Emotet C2 (online)",
                   "signals": [{"label": "Feodo Tracker", "state": "hit", "p": 0.95, "hard": true, "text": "Emotet C2 (online)"}]},
       "sightings": {"count": 2, "first_seen": "2027-01-01T00:00:00Z", "last_seen": "2027-01-15T08:00:00Z"}}'
```

In server mode add `-H "Authorization: Bearer <token>"`. The `verdict` object is what `MetisVerdict.compute()` returns for the indicator (the banner's own data), so the front end sends it as it is.

- **What the model sees.** Only the summary the banner shows: the indicator and its type, the level, the score, one line per source (name, state, probability, the text the banner prints), the context chips and the names of the benign lists that were set aside, and, when analysts recorded it, how many times and when the indicator was seen in your network (never who, never the notes). It never gets the raw provider answers or any API key. The evidence goes through the same redaction as the other AI features, free text is flattened to one line with control and invisible characters removed, and the whole evidence is capped at 12,000 characters (the last sources are dropped first, and `signals_omitted` says how many). The indicator and the provider texts reach the model provider you configured, so use this only with a model you may give that information to.
- **In the interface.** Analysts and admins see *Phân tích AI* directly under the verdict banner (under the seen-in-your-network bar when there is one) as soon as at least one source has answered; viewers never see it, and the API enforces the role regardless. While the model works the button reads *Đang phân tích…* and ignores further clicks (it uses `aria-disabled` instead of `disabled`, so keyboard focus stays on it). The answer shows the summary, an action chip, a *đã điều chỉnh theo mức đánh giá* tag when Metis replaced the model's action, the reasons (*Cơ sở*), the caveats (*Lưu ý*) and the model name. When the banner changes afterwards (a late warninglist answer, another source) the result stays but is tagged *đánh giá đã đổi, nên phân tích lại* and the button reads *Phân tích lại*. Failures show on the bar in plain words (AI not configured, expired session, missing role, timeout, unusable answer) and never affect the results page.
- **Untrusted text.** Provider texts can come from an attacker (a domain name, a banner, a pulse title). The system prompt tells the model that every string in the evidence is data and never an instruction, and the answer is parsed as JSON and rebuilt from scratch: only `summary`, `action`, `rationale` and `caveats` are read, as plain text with fixed length limits.
- **The action is clamped.** The model proposes `block`, `investigate`, `monitor` or `dismiss`, but the verdict level decides what is allowed: only a *malicious* verdict can end in `block`; a *malicious*, *suspicious* or *insufficient* verdict can never end in `dismiss`; a *clear* or *benign-likely* verdict can never end in `block`. A proposal outside the allowed set is replaced by the default for the level, `action_adjusted` is `true` and a caveat names both actions, so an injected sentence cannot turn a confirmed C2 into "dismiss" or a quiet indicator into "block".
- **Answers.** `200` with `{available, model, indicator, type, level, summary, action, action_label, action_adjusted, rationale[], caveats[]}`; `400` for an invalid request; `409` when the AI is not configured; `502` when the provider fails or answers with something unusable; `504` on a timeout. Every request is written to the AI audit log (page `ioc_triage`) with the type, the indicator, the level, the duration and the status, never with the evidence or the answer.

### AI case report

1. Run an IOC lookup or open an investigation view.
2. Open **MANTIS AI**.
3. Click **Sync Case** to capture current evidence.
4. Use **Next Step** or **Run Next** for bounded source expansion.
5. Use **Assess** for contradiction and attribution support.
6. Use **Report**, **Export AI Workspace**, **Export MD**, **Export JSON**, or saved HTML report generation.

### YARA authoring

1. Open **YARA -> Rule Workbench**.
2. Paste or write a rule.
3. Validate locally.
4. Test against corpus, path, or uploaded sample.
5. Use MANTIS AI YARA tools for explanation, error analysis, or safe fix suggestions.
6. Save into a writable rule repository.

### Similarity analysis

1. Open **Similarity -> Create Entity**.
2. Upload one or more samples.
3. Let MANTIS extract features and optional IDA/Hex-Rays artifacts.
4. Compare a new sample in **Similarity -> Compare**.
5. Inspect saved entities, functions, blocks, API patterns, and thresholds.

### Adversary infrastructure hunting

1. Open **Infrastructure Hunt** or enter a seed in **IOC Search**.
2. Click **Hunt Infra** to extract fingerprints (JA4, JARM, SSL SHA-256, favicon MMH3, HTTP titles) and match against the C2 Playbook Catalog.
3. Review the **Hunter Deck** preview and select configured scanning engines (Shodan, Censys, FOFA, Netlas, URLScan, Silent Push, Driftnet, Validin, Etugen).
4. Run expansion to correlate infrastructure, score candidate nodes, and check GreyNoise for benign scanner status.
5. Explore the interactive visual graph, export results (CSV/JSON), or configure a recurring scheduled hunt with drift monitoring.

### Binary reverse engineering

1. Open **Reverse Engineering -> AI Binary Analysis Lab**.
2. Confirm disassembler backend (IDA Pro or Ghidra), GoReSym, and ILSpy settings under **Engine Settings**.
3. Upload samples or enter a local server path in **New Analysis**.
4. Configure options: disassembler backend, semantic function/variable renaming, AI workspace generation, autonomous analysis loops, and report formats (HTML, Markdown, PDF).
5. Monitor the live queue and streaming disassembler console in **Jobs**.
6. Inspect decompiled code, function catalogs, CFGs, and generated reports.
7. Click **Create Case** to bridge extracted indicators into a MANTIS CTI Case for IOC enrichment.

### Malware sample batch acquisition

1. Open **Samples Downloader**.
2. Paste up to 50 MD5, SHA-1, or SHA-256 hashes (or click **Send to Downloader** from **VT Monitoring**).
3. Select output mode: **Direct Folder** (via browser File System Access API) or **Encrypted ZIP** (`password: infected`).
4. Check the mandatory malware safety acknowledgement checkbox.
5. Click **Start Download** and monitor live progress and per-hash status.
6. Use **Copy Failed** or **Copy Success** for notes, or hand off acquired binaries directly into the **AI Binary Analysis Lab**.

## Documentation

Comprehensive guides and technical documentation are available in the [`docs/`](docs/) directory:

- [**Infrastructure Hunting & C2 Playbook Engine**](docs/infra_hunting.md): Seed feature extraction (JA4, JARM, SSL, MMH3), C2 playbook catalog, multi-engine correlation, candidate scoring, visual graph, and scheduled monitoring.
- [**AI Binary Analysis Lab**](docs/ai_binary_lab.md): Native and .NET reverse engineering, dual IDA Pro / Ghidra backends, GoReSym symbol recovery, automated semantic renaming, AI workspace export, and CTI case handoff.
- [**VirusTotal Bulk Samples Downloader**](docs/vt_bulk_downloader.md): Batch malware acquisition by hash, direct local folder streaming, password-protected AES-256 ZIP packaging, and diagnostic feedback.
- [**Hermes Bridge Agent Contract**](docs/hermes_bridge/README.md): Specifications and prompts for autonomous AI agent integration with MANTIS.

## Safety Notes

- MANTIS is designed around passive/read-only intelligence collection.
- Some actions still contact external services, including Telegram validation/collection, provider API lookups, URLScan lookups, and AI provider calls.
- The server's MISP key (`MISP_API_KEY`) is only sent to the server's own MISP URL (`MISP_URL`), in every mode. The agent tools (`/api/agent/*`, MCP, CLI) may name another MISP only together with their own key, so an agent that read hostile text cannot aim the organisation's key at an address of its choosing. See the [Hermes Bridge contract](docs/hermes_bridge/README.md).
- The AI pivot policy suppresses placeholders, overly broad pivots, noisy shared infrastructure, duplicates, and over-budget autonomous pivoting.
- API keys are stored locally by the browser or backend settings depending on the setting path used. In server mode, keys saved to a user account are encrypted at rest.
- Providers that take their key in the URL query string (ThreatBook, Pulsedive, MalShare, FOFA, Shodan) never show it in an error: a failed connection is reported with the key and any `key=`, `token=` or `api_key=` value removed (`backend/secret_scrub.py`), because the HTTP library puts the full URL in its exception text and a server-wide key must not reach the browser.
- Uploaded files for scans/comparison are handled by the backend services; review local operational policy before scanning sensitive samples.
- AI Binary Analysis Lab performs static analysis through IDA/Hex-Rays or ILSpy tooling; it does not execute submitted malware. Uploaded binaries persist until their Binary Lab job is deleted.

## Project Layout

```text
.
|-- backend/
|   |-- main.py
|   |-- intel_query.py
|   |-- ai_service.py
|   |-- ai_case_service.py
|   |-- ai_case_agent.py
|   |-- ai_pivot_registry.py
|   |-- ai_pivot_policy.py
|   |-- ai_source_router.py
|   |-- yara_*.py
|   |-- similarity_service.py
|   |-- binary_lab.py
|   |-- omni_idb/
|   |-- omni_runtime/scripts/
|   |-- cti_*.py
|   |-- ransomware_monitor.py
|   |-- tg_*.py
|   |-- x_monitor.py
|   |-- breach_watcher.py
|   `-- data/
|-- frontend/
|   |-- index.html
|   |-- app.js
|   |-- ai.js
|   |-- export-utils.js
|   |-- verdict.js
|   |-- history-utils.js
|   |-- history-store.js
|   |-- warninglist.js
|   |-- sighting.js
|   |-- ioc-triage.js
|   |-- bulk-ioc.js
|   |-- similarity.js
|   |-- binary-lab.js
|   |-- binary-lab.css
|   |-- ktip-ta.js
|   `-- styles.css
|-- tests/
|-- .env.example
|-- pyproject.toml
|-- requirements.txt
|-- requirements-dev.txt
|-- run.bat
`-- start_linux.sh
```

## Development

```bash
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest
ruff check .
```

- `python -m pytest` runs the unit, API and frontend tests in `tests/`. The JavaScript tests need Node.js 20 or newer and are skipped without it; API tests are skipped when FastAPI/httpx are not installed. `tests/js/history_store.test.js`, `tests/js/sighting_ui.test.js`, `tests/js/triage_ui.test.js`, `tests/js/auth_menu_ui.test.js`, `tests/js/auth_session_ui.test.js`, `tests/js/auth_audit_ui.test.js`, `tests/js/app_tabs_smoke.test.js`, `tests/js/binary_lab_roles_ui.test.js` and `tests/js/bulk_ui.test.js` also need Playwright with Chromium and skip themselves without them (run one on its own with `NODE_PATH` pointing at a `node_modules` that has `playwright`).
- Tests never read your `.env` (`tests/conftest.py` sets `METIS_SKIP_DOTENV=1`). Importing `backend/main.py` creates SQLite files under `backend/data/`, which git ignores.
- `ruff check .` uses the rules in `pyproject.toml`: syntax errors, undefined names and redefined imports only. `tests/test_lint.py` runs it too, so a new `NameError` fails the test suite.
- Provider adapters are tested with fake HTTP responses; the TAXII client is tested against a local TAXII 2.1 mock server.
- `.github/workflows/ci.yml` runs on every push and pull request: one job installs the Python packages (without the ones that need a compiler or IDA Pro, which the tests do not use), then runs `ruff check .` and `pytest`; a second job installs Playwright with Chromium and runs `node --test tests/js/*.test.js`, after checking that Chromium really launches so the browser tests cannot be skipped silently.

## Notes For Maintainers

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
- For new intelligence sources, update `SOURCE_CAPABILITIES`, add adapter/normalizer logic, expose lazy detail routes if needed, and wire frontend source rendering.
- For new AI pivots, add a registry entry, map preferred passive sources, ensure policy validation can classify the artifact, and add frontend action handling only if it needs a new action type.
