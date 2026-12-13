# Metis AI

Metis AI is the assistant panel and the set of AI services behind it: chat over the current results, summaries, pivot recommendations, a bounded autonomous agent, the AEAD case workflow, attribution scoring, YARA assistance, CTI summaries and report export. This page explains what it reads, what it may do and how to set it up. A short second opinion on a single indicator is described separately in [AI triage of one indicator](ioc-lookup.md#ai-triage-of-one-indicator).

- [How it works](#how-it-works)
- [Setting it up](#setting-it-up)
- [AI capabilities](#ai-capabilities)
- [AEAD workflow](#aead-workflow)
- [AI case report](#ai-case-report)
- [What a case records from each source](#what-a-case-records-from-each-source)
- [AI workspace export](#ai-workspace-export)
- [Passive pivot registry](#passive-pivot-registry)

## How it works

Metis AI is not a generic chatbot bolted onto the UI. It reads compact page context, provider findings, current results, visible text, case state, and analyst-selected evidence. It can then reason about the active investigation while preserving passive/read-only guardrails.

Instead of treating the AI panel as a standalone chatbot, Metis passes the current investigation context and available source evidence to the model. It can summarize findings, identify relationships, suggest useful passive pivots, review attribution evidence, and generate investigation reports.

For agent-based investigations, the model can also decide which available passive sources are worth querying next and continue the investigation within defined limits.

The analyst still gets the underlying provider results, so AI output can be checked against the evidence it was derived from.

## Setting it up

Open **Settings → Metis AI**, choose a provider, enter the endpoint, model and API key, and press the connection test.

- **Providers.** OpenAI and OpenAI-compatible endpoints (OpenRouter, Groq, Together AI, DeepSeek, Mistral, xAI, LM Studio, LiteLLM or any custom endpoint), Anthropic Claude, Google Gemini, Azure OpenAI, Ollama for local models, and a few desktop or command-line sign-ins (Claude Code, ChatGPT account, GitHub Copilot CLI, OpenCode, Antigravity).
- **Where the settings live.** On the server, in the local AI database `backend/data/mantis_ai.db` (the file name is inherited from MANTIS). The interface only receives the key masked.
- **Who may change them.** In server mode only an administrator can save the provider and endpoint. An analyst can still run the connection test, but it always uses the saved provider and endpoint, so the stored key cannot be aimed at another host.
- **Not configured.** The AI features answer `409` with a plain message and the rest of Metis works as before.
- **What leaves your machine.** The indicator, the provider texts and the case evidence you ask about go to the provider you configured, after the same redaction the other AI features use. Use a model you may give that information to.

## AI capabilities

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
- **IOC Triage**: A short second opinion on one indicator, built from the summary the verdict banner already shows; the proposed action is clamped to what the verdict level allows (see [AI triage of one indicator](ioc-lookup.md#ai-triage-of-one-indicator)).
- **Audit and Safety**: Store tool decisions, approval state, operation metadata, and suppressed pivots.

## AEAD workflow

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

## AI case report

1. Run an IOC lookup or open an investigation view.
2. Open **Metis AI**.
3. Click **Sync Case** to capture current evidence.
4. Use **Next Step** or **Run Next** for bounded source expansion.
5. Use **Assess** for contradiction and attribution support.
6. Use **Report**, **Export AI Workspace**, **Export MD**, **Export JSON**, or saved HTML report generation.

## What a case records from each source

**Run Next** asks the next few passive sources that fit the indicator, in a fixed priority order, and keeps only a handful of evidence rows from each one, because the agent sees just the first few dozen. A negative answer ("not found", skipped, or an error) is shown in the source table but never becomes evidence (the one exception is DNS itself saying NXDOMAIN or "no records", which is a direct answer), and a source that could not run (no API key) is reported as an error rather than as a result.

| Source | Looks up | Evidence it adds |
| --- | --- | --- |
| CIRCL hashlookup | MD5, SHA-1, SHA-256 | `known_file`: which known-file sets list the hash and how much they trust it. |
| Team Cymru MHR | MD5, SHA-1 | `av_detection_percent`. |
| RDAP | domain | `domain_age_days`, `registrar`, `domain_status` (only hold, pending delete and similar), unusual `nameserver`. |
| Shodan InternetDB | public IP | `open_port`, `cve` or `known_exploited_cve` (inferred from service banners, matched against the local CISA KEV catalog), `tag`, hostnames. |
| Mnemonic Passive DNS | domain, IP | `passive_dns_summary` plus a few `resolves_to` and `cname_to` links. |
| DNS & Email Auth | domain | Current `ip` (with `resolves_to`), `nameserver`, `mail_server`, `cname_to`, `mail_flow`, `spf_policy` and `dmarc_policy`. `dns_status` when DNS itself answers NXDOMAIN or says the name has no records. |
| Protective DNS | domain | `protective_dns_block` only when Cloudflare's malware-blocking resolver refuses the name, plus the real `ip` addresses the unfiltered resolver returns (with `resolves_to`). Not blocked, inconclusive, skipped and errors add nothing. |
| Feodo Tracker | IP | `botnet_c2_listing` and the botnet family as a claim. |
| Criminal IP (needs a key) | IP, domain | `risk_level`, flags, open ports and CVEs. Skipped until a key is saved. |

- **Context only.** CIRCL, RDAP, InternetDB, Mnemonic and DNS & Email Auth answer for almost every indicator, harmless ones included, and a known file is not a clean file. They are shown as sources with data but do not count towards the case's own confidence, so several of them agreeing never produces a "Well-Founded Malicious Finding". That label needs three of the other sources plus a relationship; two of them give only "50-50 Result / Suspicious".
- **Contradictions.** A known-file hit or a GreyNoise benign flag next to a real bad signal (VirusTotal detections, a non-zero AbuseIPDB score, a Cymru detection rate, a Feodo listing, a Protective DNS block, a Dangerous or Critical Criminal IP rating) is reported. A clean score such as VirusTotal 0/70 or AbuseIPDB 0 is not a bad signal.
- **Evidence ids.** Ids look like `ev-3fa91c0b` and come from the source, the type and the value, so the same fact keeps its id between runs and two sources never share one. The agent cites them in hypotheses and pivots, and the report resolves them back to the evidence.

## AI workspace export

**Export AI Workspace** downloads an offline case bundle designed for coding agents and human review. Each ZIP includes `AGENTS.md`, a `CLAUDE.md` pointer, the full normalized `case.json`, focused JSON catalogs, the Markdown report, and portable workflows under `skills/*/SKILL.md` for investigation, evidence review, pivot planning, threat attribution, and report writing. The attribution workflow implements a structured 6-category threat attribution evidence model and adapts its evidence categories and caution rules to Metis case data. The export contains no API credentials and its skills prohibit active indicator contact or unsupported enrichment claims.

## Passive pivot registry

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
