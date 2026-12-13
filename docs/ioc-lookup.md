# IOC lookup guide

What happens after you press **Search** in Metis: which sources are asked, how the verdict banner is built, what the local warninglists and the sightings add, how the bulk dialog and AI triage work, how earlier lookups are kept, and how results leave Metis as STIX 2.1, SIEM queries, TAXII pulls or SBOM imports.

Where a feature has an API route, the route is named so that you can call it without the interface. In server mode add `-H "Authorization: Bearer <token>"` to the examples (see [Server mode](server-mode.md)).

- [The result page](#the-result-page)
- [Enrichment workflow](#enrichment-workflow)
- [History lookups](#history-lookups)
- [Local reputation feeds: age and confidence](#local-reputation-feeds-age-and-confidence)
- [Warninglists (known-noise context)](#warninglists-known-noise-context)
- [Known files (CIRCL hashlookup)](#known-files-circl-hashlookup)
- [Known-bad hashes (Team Cymru MHR)](#known-bad-hashes-team-cymru-mhr)
- [Internet exposure (Shodan InternetDB)](#internet-exposure-shodan-internetdb)
- [Domain registration (RDAP)](#domain-registration-rdap)
- [Name and address history (Mnemonic Passive DNS)](#name-and-address-history-mnemonic-passive-dns)
- [DNS records and email authentication (DNS & Email Auth)](#dns-records-and-email-authentication-dns--email-auth)
- [Malware-blocking DNS (Protective DNS)](#malware-blocking-dns-protective-dns)
- [Ransomware leak torrents (RansomLook.io)](#ransomware-leak-torrents-ransomlookio)
- [Sightings (seen in your network)](#sightings-seen-in-your-network)
- [Bulk lookup](#bulk-lookup)
- [AI triage of one indicator](#ai-triage-of-one-indicator)
- [Intelligence exchange (STIX, TAXII, SBOM)](#intelligence-exchange-stix-taxii-sbom)

## The result page

IOC Search is where most investigations start. It accepts **hashes, domains, IP addresses, URLs, keywords, and infrastructure queries**, with Auto-Detect available when the indicator type is not specified.

Before running a lookup, analysts can choose which intelligence providers to query. Metis collects the results and presents them as provider-specific cards; every card keeps showing only what its own provider said.

![IOC Search: indicator type tabs, source selector and the lookup box](screenshots/ioc-search.png)

For IPs, domains, URLs and hashes, a **verdict banner** above the cards summarises what the answering sources reported (Feodo Tracker, ThreatFox, VirusTotal, AbuseIPDB, GreyNoise, Criminal IP, RansomLook.io, MalwareBazaar, URLhaus, CIRCL hashlookup, Team Cymru MHR, Protective DNS, the local [reputation feeds](#local-reputation-feeds-age-and-confidence) and RDAP, each only for the indicator types it supports). It is a transparent heuristic, not a provider conclusion: every signal is listed under *Chi tiết tín hiệu* with its own weight, independent sources combine as `1 - Π(1 - p)` so a silent or failed source never dilutes a strong hit, and a listing on a hard source (a Feodo C2, a ThreatFox match at 75% confidence or more, MalwareBazaar, an online URLhaus entry) is enough for *Độc hại*. *Chưa thấy dấu hiệu* needs at least two answering sources and is never presented as benign. The score is capped at 0.99, failed sources are shown but not counted, and the banner pre-selects the verdict in the STIX export box (you can still change it).

![Verdict banner, seen-in-your-network bar and AI analysis bar for a documentation IP address](screenshots/ioc-verdict.png)

*The indicators in these screenshots are documentation values (RFC 5737 addresses, `example` domains). The provider answers and the AI answer are sample data, so no real indicator or key appears.*

The banner also uses the local [warninglists](#warninglists-known-noise-context) as context, asked from your own Metis backend only (the indicator is never sent to a third party). A `benign` match (a private address, a public DNS resolver, a top-10k domain, an empty-file hash) is added as a signal called *Warninglist · …* and lets the banner read *Có thể lành tính*; it never overrides a hard hit and a strong score is capped at *Đáng ngờ*. `info` matches (Tor exit node, AWS or DigitalOcean range, Shodan scanner, abusable platform and similar) appear as chips on a separate *Ngữ cảnh* row and never change the score or the verdict. A match that was set aside because the value sits on an abusable platform (`github.io`, `pastebin.com`) is explained under *Chi tiết tín hiệu*. If the lookup fails or the lists are not downloaded yet, the banner is built from the sources alone.

Below the banner, a **seen-in-your-network bar** shows how many times analysts have recorded that the indicator turned up in your own environment (a log, an EDR alert, the mail gateway), with the first and the last time and the most recent entries. Analysts and admins press *Ghi nhận đã thấy* (optionally with a short note such as the host or the log source); viewers only read, and an indicator nobody recorded shows no bar to a viewer. Pressing the same note twice within 30 seconds counts once, an indicator keeps at most 500 entries, and you can delete your own entry (an admin can delete any). This is context about your organisation, not evidence that the indicator is malicious, so it never changes the score or the verdict. See [Sightings](#sightings-seen-in-your-network).

When the AI is configured, analysts and admins also get an **AI analysis bar** (*Phân tích AI*) under the banner, once at least one source has answered. The button sends the indicator and the summary the banner already shows (never the raw provider answers or an API key) to the model you configured and prints a short summary, a proposed action (*Chặn*, *Điều tra thêm*, *Theo dõi*, *Bỏ qua*), the reasons and the caveats. It is a reading aid: it never changes the score, the verdict or the STIX export, and the result is marked as outdated when the banner changes afterwards. See [AI triage of one indicator](#ai-triage-of-one-indicator).

**Several indicators at once.** *Nhiều IOC*, the button next to the search box, takes a pasted list of up to 50 IPs, domains, URLs and hashes and gives each one a verdict in a single table, with CSV and STIX export. See [Bulk lookup](#bulk-lookup).

Depending on the indicator and available sources, results may include reputation, detections, MISP event context, passive DNS, certificates, related infrastructure, malware families, sandbox observations, sightings, and other provider context. Values returned by providers can also be used as pivots for follow-up searches inside Metis: click an underlined indicator in a card (a related host name, IP address, hash or URL) and Metis opens the matching tab and puts the value in the search box. It does not run the lookup for you, so a stray click never replaces the results you are reading or spends provider quota; press **Enter** to look it up.

**No record is not an error.** When a source has simply never seen the indicator (most often VirusTotal, AlienVault OTX, URLScan, ThreatFox, Malware.News, GitHub or CyberBriefing answering `Not Found`, HTTP 404), its card says *Không tìm thấy kết quả* followed by the source name, its tab reads *Không tìm thấy kết quả*, and the verdict banner shows *Chưa có bản ghi* as a signal that counts for nothing. Only a real failure (a rejected key, an exhausted quota, a timeout, a server error, a source that cannot be used) turns the card red and the tab and the overall status into *Lỗi tra cứu*. Silence is not safety either: an indicator nobody has reported yet is unknown, not clean.

## Enrichment workflow

1. Open **IOC Search**.
2. Choose Auto-Detect or a specific type.
3. Select sources.
4. Run the lookup.
5. Review normalized cards, source-specific drawers, and lazy details.
6. Pivot manually or ask **Metis AI -> Recommend Pivots**.

## History lookups

![History Lookups on the IP tab, with a verdict chip on every entry](screenshots/history.png)

History Lookups keeps a local record of previous Metis searches, in the IndexedDB of your own browser (nothing is stored on the server). It is useful when returning to an IOC investigated earlier or checking what information was available during a previous lookup.

Each indicator type (Hash, Domain, IP, URL, Keyword, Infra) keeps its **200 most recent lookups**, also capped at about 64 MB of stored results per type; looking up the same indicator again replaces the older entry instead of adding a second one. Every entry carries a small **verdict chip**: the summary the verdict banner showed at lookup time, warninglist context included (the lookup waits up to 1.5 seconds for the warninglist answer so that the chip matches the banner). It is a Metis heuristic, not a provider conclusion; entries saved by older versions get a chip computed from their stored results, without warninglist context. A **filter box** above the list matches the indicator as you type (defanged values such as `evil[.]com` or `hxxp://` are understood, and several words must all match), a drop-down narrows the list by verdict level with a count for each level, and the line next to it shows how many entries are visible. *Xem* opens the stored results without querying again; *Re-lookup* runs a fresh query. AI Reports can be filtered the same way, by target, case, verdict or file name.

The same section also contains **AI Reports**, where reports generated by Metis AI can be reopened or removed.

## Local reputation feeds: age and confidence

The **Reputation Feeds** card of an IP or domain lookup (*Nguồn uy tín* in the source bar, the source tab and the verdict banner) reads the local threat-feed database (`backend/feed_intel.py`). One block per matching feed, titled `<source> (<category>)`; when nothing matches, the card says *Không tìm thấy thông tin feed cục bộ* and the tab reads *Không tìm thấy kết quả*. Each listing shows how current it is, so a months-old entry no longer looks as trustworthy as a fresh one:

- **Effective Confidence** is the stored confidence of the entry (0-100, set per source) halved every *half-life* days since the source last confirmed it, for example `38/100 (base 85, decayed over 70 days, half-life 60 days)`. Fast-rotating lists have a short half-life (blocklist.de 7 days, Tor exit nodes 3 days, CINS 14 days, Emerging Threats 21 days, Feodo Tracker 30 days, ThreatFox 60 days) and slow ones a long one (Spamhaus DROP and StevenBlack 180 days); any other source uses 90 days.
- The age used is the older of the entry's own last-seen (or first-seen) time, when the feed records one, and the source's last successful refresh. A feed that has not been refreshed for a long time therefore counts as old even when it carries no per-entry dates. When neither time is known nothing is decayed and no age is invented.
- **Data Freshness** appears only when the local copy is past its expiry (the source's retention after its last refresh): `Stale: this local feed was not refreshed before its expiry...`. It says the data is old, not that the indicator is clean. Refresh the feed in **Settings -> Feeds**.
- Network listings also show the matched `Network` (CIDR) and `ASN`.
- Everything is computed when the card is read from data that is already stored: there is no cron job and nothing extra is written to the database.
- **In the verdict banner.** For IPs and domains the whole card is read as one signal, *Nguồn uy tín*, so a match in the local feeds counts even when no API key is saved. Each listing is weighted by the kind of list it comes from: command-and-control and botnet lists 0.65 (C2IntelFeeds, ThreatBook, the ET Open `botcc` rules), hijacked networks 0.60 (Spamhaus DROP and ASNDROP), phishing 0.55 (DestroyList), malware and compromised hosts 0.50, attack sources 0.40 (blocklist.de, CINS Army, the DShield rules), a feed that no rule can place 0.30, and the generic ET Open rules and advertising lists 0.20. A feed that is not built in is placed by the words in its name and category (`botnet`, `phish`, `ransom`, `brute`, ...).
- **Older listings count for less.** The weight is multiplied by the decay shown on the card (the factor never goes below 0.25, because an old listing is still history worth noting) and halved again when the card says the local copy is stale. Each source counts once, with its strongest listing (the many blocklist.de categories are one observation); sources combine as `1 - Π(1 - p)` and the signal is capped at 0.90. It is never a *hard* signal, because public blocklists do report innocent addresses: a C2 list alone reads *Đáng ngờ*, and a C2 list plus a second source (Spamhaus DROP, for example: 0.65 and 0.60 give 0.86) reads *Độc hại*.
- **No listing is not "clean".** An empty answer says nothing, because the local copy may not be synced yet or may not cover the indicator. The banner shows it as unknown and does not count it among the sources that answered, so it never helps a lookup reach *Chưa thấy dấu hiệu*. A Tor exit node or VPN list is context only: it is shown on the card and carries no weight. The *Nhiều IOC* dialog uses the same provider list, so the feeds count there too when the source is ticked.

## Warninglists (known-noise context)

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

## Known files (CIRCL hashlookup)

For MD5, SHA-1 and SHA-256 hashes, the *CIRCL hashlookup* source asks the public [CIRCL hashlookup](https://www.circl.lu/services/hashlookup/) service whether the file is a known one (NSRL, operating-system and package databases, CDNJS and others). It needs no API key and is listed with the other hash sources, so you pick it on the search page like any of them. SHA-512 and SHA3-384 hashes are skipped because the service does not index them. Only the hash is sent (never a file), to `hashlookup.circl.lu`; the data is published under CC-BY, and the card links to the service as attribution. Answers are cached in memory for a day (a missing record for 30 minutes) and errors are never cached.

A match is context, not a verdict: CIRCL itself says that a match does not tell you whether a file is malicious. The card shows an example file name and product, the size, the MIME type, how many packages contain the hash, the databases that know it and CIRCL's own trust value (0-100). The file name and the product come from a single record: the hash of an empty file sits in hundreds of thousands of packages, so they are labelled *(ví dụ)* and never used in the banner. The verdict banner reads the answer conservatively:

- **Trust above 50** (several sources know the file): a `benign` signal, so the banner can read *Có thể lành tính*. Strong bad evidence still wins: a hard hit stays *Độc hại*, and a high score from other sources caps the label at *Đáng ngờ* and is reported as conflicting.
- **Trust of 50 or less, or missing** (typically a file that only NSRL lists): CIRCL has no opinion. The card says so, and the banner does not count the source as having answered.
- **No record**: the hash is not in the known-file databases. It is never read as malicious, and never as clean.
- **A `KnownMalicious` entry** (for example `malshare.com`): it only says the hash also appears in that source, and ordinary files carry it too (a 1x1 GIF, a plain text file). On a file with trust above 50 it is shown on the card and in the signal text, and the file still counts as known. On a file with lower trust it is a weak signal of weight 0.1 (*Tín hiệu yếu*); it never makes *Đáng ngờ* or *Độc hại* on its own.

Legitimate tools that attackers abuse (administration and penetration-testing tools) can also sit in known-file databases, so treat a known file as a reason to look at the other sources, not as a green light.

## Known-bad hashes (Team Cymru MHR)

For MD5 and SHA-1 hashes, the *Team Cymru MHR* source asks the [Team Cymru Malware Hash Registry](https://team-cymru.com/community-services/mhr/) whether antivirus engines already flag the file, and how many of them do. It needs no API key and is listed with the other hash sources, so you pick it on the search page like any of them (untick *Team Cymru MHR* to leave it out). The registry answers over DNS, so Metis asks it through DNS-over-HTTPS at two fixed addresses: `cloudflare-dns.com`, and `dns.google` if the first one fails. The hash travels to that resolver and to Team Cymru as part of a DNS name (never a file), and the address of the resolver never comes from user input. A SHA-256 hash is skipped without a card, because a DNS label holds at most 63 characters and a SHA-256 hash has 64; SHA-512 and SHA3-384 hashes are skipped as well. The search page does not even send the request for those hashes, and when every source you ticked is one that cannot answer for the indicator, it says so instead of leaving an empty card. Metis keeps a record in memory for 6 hours (the detection rate climbs as vendors add signatures), a hash with no record for 30 minutes, and never caches an error.

```bash
curl -X POST http://127.0.0.1:9999/api/query/hash \
  -H "Content-Type: application/json" \
  -d '{"indicator": "44d88612fea8a8f36de82e1278abb02f", "sources": ["cymru_mhr"]}'
```

The answer is under the `cymru_mhr` key: `found`, `detection_percent` (0-100, the share of more than 30 antivirus engines that flag the hash), `last_seen` (UTC, ISO 8601; empty when the registry returns an implausible time) and `resolver` (which DNS-over-HTTPS service answered). A hash without a record returns `found: false`, which means only that the registry has not seen it: new samples are often not detected yet.

The verdict banner reads the answer with care:

- **A record with a rate above 0%**: a signal of weight `0.9 × min(1, rate / 20)`, so 20% of the engines (about six) count as a full detection. In the banner that reads *Độc hại* from 16%, *Đáng ngờ* from 8% to 15% and a weak signal below 8%. It is never a *hard* signal: one registry cannot name a file malicious on its own.
- **0%**: the hash has a record but no engine flags it. The source counts as having answered with no sign.
- **No record**: it counts as an answering source that found nothing. It is never read as malicious, and never as proof that the file is clean.
- **An old high rate can be wrong.** The MD5 of an empty file (`d41d8cd98f00b204e9800998ecf8427e`) carries a 91% record from 2015, while its SHA-1 has none. The card shows the date last seen for that reason, and a known-file match from CIRCL hashlookup holds such a hash at *Đáng ngờ* with a conflict note instead of *Độc hại*.
- **Licence.** Team Cymru offers the registry free for non-commercial use, with no query quota on the community tier. The card says so; if your organisation falls on the commercial side, leave the source unticked or ask Team Cymru for a licence.

## Internet exposure (Shodan InternetDB)

For public IP addresses, the *Shodan InternetDB* source asks the free [Shodan InternetDB](https://internetdb.shodan.io/) service what Shodan last saw on that address: open ports, recognised software (CPE), host names, Shodan's own tags and the CVEs that follow from the software versions. It needs no API key and is listed with the other IP sources, so you pick it on the search page like any of them (untick *Shodan InternetDB* to leave it out). Only the IP address is sent, to `internetdb.shodan.io`. Private, loopback, link-local and other reserved addresses are never sent: the card says so and no request is made. Shodan refreshes the data about once a week; Metis keeps an answer in memory for a day (an address Shodan does not know for 30 minutes) and never caches an error.

```bash
curl -X POST http://127.0.0.1:9999/api/query/ip \
  -H "Content-Type: application/json" \
  -d '{"indicator": "8.8.8.8", "sources": ["internetdb"]}'
```

The answer is under the `internetdb` key: `found`, `ports`, `cpes`, `hostnames`, `tags`, `vulns` (each with a `*_total` count, because long lists are cut at 200 ports, 60 software entries, 50 host names, 30 tags and 300 CVEs) and a `host_url` that opens the address on shodan.io. An address Shodan has nothing on returns `found: false`, which means no open port was seen, not that the address is safe.

What to keep in mind when reading the card:

- **It describes exposure, not intent.** The verdict banner does not use this source. In a check against 105 addresses that Feodo Tracker, Emerging Threats and CINS list as malicious, none carried a `malware`, `compromised` or `c2` tag, so a missing tag proves nothing, and open ports on their own say nothing about who runs the machine. Ports for administration or databases (RDP, SMB, Telnet, MySQL, Redis, MongoDB and similar) are highlighted because they are rarely meant to face the Internet, and a `compromised`, `malware` or `c2` tag is highlighted if Shodan ever sets one.
- **The CVE list is a guess from banners.** Shodan matches the software version it saw against known CVEs; a distribution that back-ports fixes (most Linux distributions do) can still be listed, so a CVE here is a lead to verify, not proof that the host is exploitable. Metis sorts the list with data it already has locally and makes no extra request: CVEs in the CISA Known Exploited Vulnerabilities catalogue first (with a *ransomware* label when CISA records ransomware use), then by EPSS score, then newest first. Until that local data has loaded, the card says it has not cross-checked instead of claiming that no CVE is exploited.
- **Host names can belong to someone else.** They come from DNS records that point at the address, and a domain can point at an address it does not own (or an address can move between customers and keep old names), so the card lists the names with a reminder instead of presenting them as the owner of the address.
- **Licence.** InternetDB is free for non-commercial use; Shodan asks for an enterprise licence from anyone who uses it to make money. The card says so, and the data is attributed to Shodan. If your organisation falls on the commercial side, leave the source unticked or get the licence.

## Domain registration (RDAP)

For domains, the *RDAP (domain registration)* source asks the registry of the domain's top-level domain when the name was registered, through which registrar, and in what state it is now. It needs no API key and is listed with the other domain sources, so you pick it on the search page like any of them (untick *RDAP (domain registration)* to leave it out). RDAP is the successor of WHOIS: every registry runs its own public server, and Metis finds the right one in the [IANA RDAP bootstrap file](https://data.iana.org/rdap/dns.json), fetched over HTTPS and kept for 24 hours. The domain name is sent to that registry server (for example `rdap.verisign.com` for `.com`) and nowhere else. A subdomain is looked up as the domain that was registered: `www.example.com` asks for `example.com`, and `www.bbc.co.uk` for `bbc.co.uk`.

```bash
curl -X POST http://127.0.0.1:9999/api/query/domain \
  -H "Content-Type: application/json" \
  -d '{"indicator": "example.com", "sources": ["rdap"]}'
```

The answer is under the `rdap` key: `found`, `registered_domain`, `rdap_server`, `created`, `expires` and `updated` (UTC, ISO 8601; empty when the registry publishes none), `age_days` (counted when the answer is given, not when it was cached), `status` (EPP status codes such as `client transfer prohibited`), `registrar` with its `registrar_iana_id`, the registrar's `abuse_email` and `abuse_phone`, `nameservers`, `dnssec`, and a `service_url` that opens the name on ICANN Lookup. A name the registry has no record for returns `found: false` with `reason: "not_registered"`; a top-level domain without a public RDAP service returns `reason: "no_rdap_service"`; a value that is not a domain name returns `reason: "not_a_domain"`. None of these is an error: `error` is kept for a registry that fails or answers something that is not a registration record.

What to keep in mind when reading the card:

- **A young domain is a hint, not a verdict.** Newly registered domains are common in phishing and command-and-control infrastructure, but plenty of legitimate domains are young too. In the verdict banner a domain under 7 days old is a signal of weight 0.30, under 30 days 0.20 and under 90 days 0.10. It is never a *hard* signal, so on its own it reads *Tín hiệu yếu*; another source has to agree before the banner reaches *Đáng ngờ*. The card's age badge uses the same three limits.
- **An old domain proves nothing.** Attackers buy aged domains, or take over a legitimate site, precisely to get past new-domain filters, so a source that shows an old date is listed in the details but never counted as one that found nothing: RDAP cannot move the banner towards *Chưa thấy dấu hiệu*. A name that expired and was registered again shows the date of the new registration. A name the registry does not know can be an unused, algorithmically generated name, so it counts for nothing either way.
- **Not every top-level domain has RDAP.** At the time of writing the IANA list has no entry for many country-code domains (`.ru`, `.cn`, `.io`, `.de` and `.vn`, among others); the card says so instead of showing an empty result. Some registries publish no registration date for a name (the suffix `co.uk` itself, `.de`), in which case there is no age.
- **The owner is not shown.** Registries redact the registrant under data-protection rules, and Metis does not read that part of the record. The only contact on the card is the registrar's abuse contact, as plain text.
- **Status codes worth reading.** `client hold` and `server hold` mean the name was suspended and no longer resolves (registrars do this after abuse reports, but also for non-payment); `pending delete` and `redemption period` mean it is about to be released; `add period` appears in the first days after registration. Locks against transfer, update and deletion are normal on healthy domains and are shown dimmed. The banner mentions a hold in the text of the signal but does not score it.
- **Limits.** Some registries limit or refuse automated requests; the card then shows the HTTP status as an error, and an error is never cached. A found record is kept for 6 hours and a *no record* answer for 30 minutes. Metis does not follow redirects, only talks to `https` servers listed by IANA, and refuses a registry address that points to a private network.

## Name and address history (Mnemonic Passive DNS)

For domains and IP addresses, the *Mnemonic Passive DNS* source asks [mnemonic](https://www.mnemonic.no/), a Norwegian security company, which names have pointed at an address and where a name has pointed. Passive DNS is a record of past DNS answers collected from many resolvers: it shows infrastructure that is no longer in DNS today and the other names that share an address. It needs no API key and is listed with the domain and IP sources, so you pick it on the search page like any of them (untick *Mnemonic Passive DNS* to leave it out). Only the name or the IP address is sent, to `api.mnemonic.no`, and the data is marked TLP:WHITE. Private, loopback and other reserved addresses are never sent, and neither are internal names (`.local`, `.corp`, `.internal`, `.lan`, `.home`, `.onion`, `.test`, `.example` and similar): the card says so and no request is made. `*.example.com` is read as `example.com`.

```bash
curl -X POST http://127.0.0.1:9999/api/query/ip \
  -H "Content-Type: application/json" \
  -d '{"indicator": "93.184.216.34", "sources": ["mnemonic_pdns"]}'
```

The same source answers `/api/query/domain`. The answer is under the `mnemonic_pdns` key: `found`, `kind` (`domain` or `ip`), `total` (what Mnemonic reports, never below the rows Metis holds), `total_capped` (Mnemonic's count stops at 1000, so a total of 1000 means "1000 or more"), `truncated`, `sampled` (the page Metis fetched does not cover everything Mnemonic counts, so the newest rows may be missing), `degraded` (Mnemonic only returned a reduced copy, see below), `types` (rows per record type, up to 12), `first_seen` and `last_seen` (UTC, ISO 8601, over the rows Metis holds) and `records`: up to 100 rows, newest sighting first, each with `query`, `type`, `answer`, `count` (how many times Mnemonic saw that answer), `first_seen` and `last_seen`. `service_url` opens the first 100 rows as raw JSON (for a large result, a repeated request may be answered with the reduced copy described below). A name or address with no record returns `found: false`, which is not an error; a private address or an internal name returns `skipped: true`, and a value that is not a domain name returns `reason: "not_a_domain"`. `error` is kept for a service that fails, is rate limited or answers something that is not a passive DNS record.

What to keep in mind when reading the card:

- **A sample when the result is large.** Metis asks for one page of 800 to 1000 rows (the public maximum is 1000; the exact size varies from request to request, see below). The API cannot filter or sort by date, so when Mnemonic counts more rows than the page holds, the page is whatever Mnemonic returned first. Metis sorts it by last sighting and shows the first 100. When the page covers everything (`sampled: false`) the card says all the records were fetched and the 100 shown are the newest; otherwise it says *N trên T bản ghi* (*T+* when Mnemonic's count reached its cap of 1000) and warns that the newest rows may be missing. The raw JSON link opens a page of the 100 rows.
- **Which way to read a row.** For a domain, a row with the name in the *Truy vấn* (query) column shows where it resolves (A, AAAA), and a row with the name in the *Trả lời* (answer) column (CNAME, PTR) is another name that points at it. For an IP address every row is a name that resolved to it. A PTR row is shown the way people think of it, with the address instead of the reversed `in-addr.arpa` name.
- **Record types are re-checked.** Metis checks each row against its own data: an A row must answer with an IPv4 address and an AAAA row with an IPv6 address. An answer that is a name can be neither, so it is shown as PTR when the question was a reverse name and as `?` otherwise (it may be a CNAME, an NS or another type); the tooltip on the badge says so.
- **Reduced copies.** Mnemonic's server remembers the answer to each exact request. For a large result (hundreds of rows, such as `example.com` or `1.1.1.1`) only the first request with a given set of parameters gets the full data: an identical request later gets a reduced copy in which every row is labelled `A` and the first and last sighting are zero (small results are not affected, and neither a cache header nor an unknown parameter changes this). Metis therefore picks a different page size for every request and, when the copy it gets is reduced (no row has a sighting date), asks again with another page size, up to three requests in all. If every copy is reduced the card still lists the rows, but it says so (`degraded: true`): the dates are an estimate taken from when Mnemonic created and last updated the record and are marked `~`, and rows whose type cannot be told stay `?`. A reduced answer is kept for one minute only, so asking again shortly after can return the full data.
- **Shared addresses.** A CDN, a large hosting provider or a public DNS service has hundreds of unrelated names behind one address, so a long list for an IP address does not mean one owner or one campaign.
- **Not a verdict.** A name that once pointed at an address says nothing about whether it is malicious, and no record does not make a name new or safe, because the sensors cover only part of the Internet. The source has no score and takes no part in the verdict banner.
- **Names and addresses are pivots, not lookups.** A value in the table that is a valid host name or IP address is a link. Clicking it only loads the value into the search box on the matching tab; you press Enter to look it up. The click never searches by itself, because a lookup replaces the results on screen and sends the value to every selected source. The name you searched for is shown in bold and is not a link, and anything that is not a plain host name or address (a name with odd characters, for instance) is shown as text.
- **Limits.** The service is public and keyless. Metis asks once per lookup (up to three times when Mnemonic returns a reduced copy), waits 5 seconds to connect and 20 to read for each request, does not follow redirects, never caches an error, and keeps a full answer for 6 hours and a *no record* answer for 30 minutes. When the service rate limits, the card shows a quota warning rather than a failure.

## DNS records and email authentication (DNS & Email Auth)

For domains, the *DNS & Email Auth (SPF/DMARC)* source asks public resolvers what a name publishes in DNS right now: its addresses, name servers, mail servers, aliases, certificate rules (CAA) and text records, and whether the domain is set up so that others cannot easily send mail in its name (SPF, DMARC, MTA-STS). Where the Mnemonic source above shows the past, this one shows the present. It needs no API key and is listed with the other domain sources, so you pick it on the search page like any of them (untick *DNS & Email Auth (SPF/DMARC)* to leave it out). The questions go out as DNS-over-HTTPS requests (the JSON API) to Cloudflare (`cloudflare-dns.com`), with Google (`dns.google`) as the fallback for any single question Cloudflare cannot answer. The domain name is therefore sent to those two public resolvers, which is no more than any DNS lookup does, and nowhere else. Reserved and internal names (`.local`, `.corp`, `.internal`, `.lan`, `.home`, `.onion`, `.test`, `.example` and similar) are never sent: the card says so and no request is made. `*.example.com` is read as `example.com`. A subdomain is asked as itself: `www.example.com` returns the records of `www.example.com`, and its DMARC policy is looked up at `_dmarc.www.example.com` and, when that has none, at `_dmarc.example.com`, the domain that was registered.

```bash
curl -X POST http://127.0.0.1:9999/api/query/domain \
  -H "Content-Type: application/json" \
  -d '{"indicator": "example.com", "sources": ["dns_email"]}'
```

The answer is under the `dns_email` key: `found`, `registered_domain`, `resolver` (the resolver or resolvers that answered), `status` (`NOERROR` or `NXDOMAIN`), `dnssec` (`true`, `false` or `null`), `records` (`A`, `AAAA`, `CNAME`, `NS`, `MX`, `CAA` and `TXT` as lists, `SOA` as one object, every row with its `ttl`), `truncated` (the record types that had more rows than are kept: 10 addresses of each family, 5 `CNAME`, 13 `NS`, 10 `MX`, 10 `CAA` and 20 `TXT`), `incomplete` (the questions that failed, see below) and `email`: `mail_flow` (`receives`, `null_mx`, `no_mx` or `unknown`), `spf`, `dmarc` and `mta_sts`, each with a `state` (`present`, `absent`, `multiple`, `unknown`, and `invalid` for DMARC) and the parsed fields. For SPF these are the `policy` (`-all`, `~all`, `?all`, `+all`, `redirect` or `none`), `includes`, `lookups`, `ips` and `issues`; for DMARC the `policy`, `subdomain_policy`, `pct`, `rua`, `ruf`, `enforcement` (`enforced`, `partial`, `monitoring` or `none`) and `inherited_from`. A name that does not exist returns `found: false` with `nxdomain: true`; a name that exists but publishes none of the records above returns `reason: "no_records"`; an internal name returns `skipped: true`, and a value that is not a domain name returns `reason: "not_a_domain"`. None of these is an error: `error` is kept for the case where no resolver answered and there is nothing to show.

What to keep in mind when reading the card:

- **Context, not a verdict.** A malicious domain and a harmless one both have addresses and name servers, and many harmless domains have no SPF or DMARC because they never send mail (parked names, sites that only serve web pages). The source has no score and takes no part in the verdict banner. It is useful for seeing where a name points today, which name servers and mail servers stand behind it, and whether the domain could be spoofed in a phishing mail.
- **Unknown is not absent.** When a question fails (a timeout, a resolver error), the part that depends on it reads *Không xác định* (unknown) and never *Chưa có* (absent): not seeing a record because the question failed is not the same as the record not existing. If some questions fail and others answer, the card shows what it has and lists the missing parts as an incomplete answer. A name with nothing to show and a failed question is an error, not "no records". An incomplete answer is kept for one minute only.
- **SPF.** The card shows the record, the final policy (`-all` rejects mail from servers that are not listed, `~all` marks it as suspicious, `?all` says nothing and `+all` lets anyone send), the `include` names (up to 10) and the addresses of single hosts that `ip4:` and `ip6:` authorise (up to 10; address ranges are counted but not listed). It flags `+all`, `?all`, a record without an `all` clause, the discouraged `ptr` mechanism, a syntax Metis does not know, **more than 10 DNS lookups** (RFC 7208 makes such a record fail for good, so receivers ignore it) and **more than one SPF record** (the same permanent error). Metis counts only the top-level clauses and does not follow `include` names, so a record that looks fine can still be over the limit once expanded. Anything after `all` is ignored, as the RFC says, and `redirect=` only counts when there is no `all`.
- **DMARC.** A policy of `none` only asks receivers to send reports, not to act, so it does not stop spoofing. The card tells `enforced` (`quarantine` or `reject` on every message), `partial` (`pct` below 100, so only a share of the failing mail is acted on) and `monitoring` (`p=none`), and flags a subdomain policy that is weaker than the main one (`sp=`), a record with no aggregate-report address (`rua`), more than one DMARC record (receivers then ignore all of them) and a record without a valid `p=`. A subdomain with no DMARC of its own is covered by the policy of the registered domain (RFC 7489), so Metis asks for that one too and says which name the policy came from.
- **MTA-STS.** Only the `_mta-sts` text record and its `id` are read. The policy file on the domain's `mta-sts` web host is not fetched, so the card cannot say whether the policy is in `enforce` mode.
- **DKIM is not checked.** A DKIM key lives at `<selector>._domainkey.<domain>`, and the selector is known only to whoever sends the mail, so there is nothing to ask without guessing. The card says so instead of leaving a line empty.
- **DNSSEC.** *DNSSEC đã xác thực* means the resolver validated the signatures of every main record set that answered (the AD flag of the answer). *DNSSEC chưa ký* means at least one did not validate: the domain is unsigned or the resolver could not check it, and Metis cannot tell which. The validation is the resolver's work; Metis does not verify signatures itself.
- **Addresses that cannot be reached.** An `A` or `AAAA` record that points to a loopback, private, link-local, reserved or otherwise non-public address is marked, and a warning is shown. A public name that resolves to `127.0.0.1` or `0.0.0.0` is a common way to park or sinkhole a domain, and a name pointing into a private range deserves a second look, but neither proves anything.
- **Text records.** A text record is labelled when it is a known kind: SPF, DMARC, DKIM, BIMI, MTA-STS, TLS-RPT, or the verification code of a service such as Google, Microsoft 365, Meta or Atlassian. The same verification code on several domains usually means the same account owner, which makes it worth searching for elsewhere. Records are read up to 2048 characters, so that the last clause of a long SPF record is not cut off.
- **Names and addresses are pivots, not lookups.** A value in the table that is a valid host name or IP address is a link. Clicking it only loads the value into the search box on the matching tab; you press Enter to look it up. The click never searches by itself, because a lookup replaces the results on screen and sends the value to every selected source. The name you searched for is not a link, and anything that is not a plain host name or address is shown as text.
- **Limits.** The resolvers are shared public services. Metis asks nine questions in parallel for each name (`A`, `AAAA`, `NS`, `MX`, `TXT`, `CAA` and `SOA` of the name itself, then the DMARC and MTA-STS records under `_dmarc.` and `_mta-sts.`), plus one more when the DMARC of the registered domain is needed. It waits 5 seconds to connect and 10 to read for each request, never caches an error, and keeps a complete answer for 10 minutes, because DNS changes faster than the data of the other sources.

## Malware-blocking DNS (Protective DNS)

For domains, the *Protective DNS (malware-blocking resolver)* source asks whether Cloudflare's malware-blocking DNS resolver (`security.cloudflare-dns.com`, the service behind `1.1.1.2`) refuses to resolve the name. That resolver does not return the real address of a domain that is on Cloudflare's malware or phishing list: it answers `0.0.0.0` and says why in an Extended DNS Error (RFC 8914), for example `EDE(16): Censored`. Metis asks the same question of Cloudflare's unfiltered resolver (`cloudflare-dns.com`) at the same time, so the card can also say whether the name still resolves. It needs no API key and is listed with the other domain sources, so you pick it on the search page like any of them (untick *Protective DNS (malware-blocking resolver)* to leave it out). The domain name is therefore sent to those two Cloudflare resolvers, as in any DNS lookup, and nowhere else. Reserved and internal names (`.local`, `.corp`, `.internal`, `.lan`, `.home`, `.onion`, `.test`, `.example` and similar) are never sent: the card says so and no request is made. `*.example.com` is read as `example.com`.

```bash
curl -X POST http://127.0.0.1:9999/api/query/domain \
  -H "Content-Type: application/json" \
  -d '{"indicator": "malware.testcategory.com", "sources": ["protective_dns"]}'
```

`malware.testcategory.com` is a name Cloudflare publishes so that anyone can check that a filtering resolver works, so it makes a good first test of this source.

The answer is under the `protective_dns` key: `found` (`true` only when the name is blocked), `blocked`, `verdict` (`blocked`, `not_blocked` or `inconclusive`), `basis` (`extended_dns_error` when the answer carries a block marker, `null_address` when the block is inferred from the two resolvers disagreeing; empty when the name is not blocked), `resolver_note` (the Extended DNS Error text), `status` (`NOERROR` or `NXDOMAIN`), `answers` (the IPv4 addresses the filtering resolver returned), `unfiltered` (`state`: `resolves`, `nxdomain`, `no_address`, `null_address` or `unavailable`, and the real `addresses` it returned, up to 10) and `message`. An internal name returns `skipped: true` and a value that is not a domain name returns `reason: "not_a_domain"`. Neither is an error: `error` is kept for the case where the filtering resolver did not answer and there is nothing to show.

What to keep in mind when reading the card:

- **A block is one vendor's opinion.** A name is *blocked* when the filtering resolver answers only `0.0.0.0` and either the answer carries a block marker (Extended DNS Error 15, 16 or 17) or the unfiltered resolver returns real addresses for the same name. Cloudflare's list can be wrong, and a domain that researchers have sinkholed or that was cleaned up may stay on it for a while, so check the card against other sources. In the verdict banner a block is a signal of weight 0.60 and never a *hard* one: on its own it reads *Đáng ngờ*, and another source that agrees takes it to *Độc hại*.
- **No block is not proof of safety.** The list covers what one vendor has seen, and a new domain is often not on it yet. The card says so, and the verdict banner counts the answer as "nothing seen" (so, like any source, it needs a second answering source before the banner reads *Chưa thấy dấu hiệu*), never as benign.
- **`0.0.0.0` alone is not a block.** Domain owners also park names at `0.0.0.0`. When the filtering resolver answers `0.0.0.0` with no block marker and the unfiltered resolver does not return real addresses (or cannot be asked), the result is `inconclusive`: the card shows it, and it counts for nothing in the verdict.
- **A name that does not exist.** An `NXDOMAIN` answer means there is nothing to block. The card says that, and it is not counted either way, because a name can have been used for something bad before it was taken down.
- **No fallback.** If the filtering resolver cannot be asked (a timeout, an error), the result is an error. Metis does not fall back to the unfiltered resolver, because that would turn an outage into a false "not blocked".
- **Limits.** Metis asks each resolver once per lookup, waits 5 seconds to connect and 10 to read, keeps a complete answer for 10 minutes and one that the unfiltered resolver could not confirm for 1 minute, and never caches an error.
- **Addresses are pivots, not lookups.** An IPv4 address the unfiltered resolver returned is a link. Clicking it only loads the value into the search box on the IP tab; you press Enter to look it up.

## Ransomware leak torrents (RansomLook.io)

For public IP addresses, the *RansomLook.io* source also asks [RansomLook.io](https://www.ransomlook.io/) whether the address has been seen in the torrent swarms that share data leaked by ransomware groups. RansomLook watches those swarms and records which IP addresses take part and whether each one only downloads (a *leecher*) or holds the whole leak and shares it (a *seeder*). The source needs no API key and is the same one that feeds the leak-feed card for keyword, threat actor, group and victim searches, so you pick it on the search page like any other (untick *RansomLook.io* to leave it out). Only the address is sent, to `www.ransomlook.io`; private, loopback and other reserved addresses are never sent, and the card says so.

```bash
curl -X POST http://127.0.0.1:9999/api/query/ip \
  -H "Content-Type: application/json" \
  -d '{"indicator": "87.249.139.163", "sources": ["ransomlook"]}'
```

The answer is under the `ransomlook` key: `found`, `seen_count` (how many times the scans saw the address in a swarm, added up over time), `seed_count` (how many of those times it was a seeder), `torrent_total`, `group_total` and `seeding_torrents` (the torrents it was sharing at the latest scan), `latest_scan` (UTC), the network identity RansomLook keeps for the address (`asn`, `asn_org`, `country`, `ptr`), `groups` (up to 15, each with `group`, `torrents`, `seeding` and `last_scan`; groups whose torrents the address is sharing come first), `torrents` (up to 25, those being shared first and then the most recently scanned; each with `name`, `groups`, `seeder`, `peers`, `last_scan` and `infohash`), `sampled` (more torrents exist than are listed), `timeline` (one `{day, seen, seed}` per day over the last 30 days, 31 points) and `timeline_failed`. Text from the service is stripped of control and formatting characters and cut to a safe length, and an infohash that is not lower-case hex of the right length is dropped.

What to keep in mind when reading the card:

- **A seeder is the signal, a leecher is not.** A seeder holds the whole leak and hands it to others, which is what a group's own servers and rented seedboxes do. A leecher only downloads, and researchers, journalists and monitoring bots do that too, so appearing in a swarm as a leecher says nothing about the address. The card states which case it is (*Đang chia sẻ N torrent* at the latest scan, *từng là seeder* in the past, or *chỉ thấy ở vai trò leecher*) and the amber warning appears only for an address that is sharing right now. Even then it is an observation to check against the provider, the ASN and other sources, not proof.
- **A weak signal in the verdict banner.** An address that is seeding counts as a signal of weight 0.30 and one that seeded earlier 0.15; neither is *hard*. On its own it reads *Tín hiệu yếu*, and another source has to agree before the banner reaches *Đáng ngờ*. A leecher-only address, an address the service has not seen and a private address are not counted at all, so they never move the banner towards *Chưa thấy dấu hiệu*.
- **Not seen is not clean.** For an address it has never seen, RansomLook answers `HTTP 404` with an empty result in the body. Metis reads that as *no data* (`found: false`, shown as *Không tìm thấy kết quả*), not as a failure, and the card reminds you that the crawler covers only part of the Internet. A `404` whose body is not that JSON (a changed path, for instance) is reported as an error.
- **The 30-day chart.** One bar per day shows how many times that day's scans saw the address (the busiest day sets the height). A day on which it was also a seeder is amber and has a dot under the bar, so the difference does not depend on colour alone, and a day with nothing is a thin faint line. Every bar has a tooltip and *Xem dạng bảng* lists the same numbers. The chart comes from a second request; if only that request fails the card still shows everything else with a note, and that answer is cached for one minute so the next lookup asks again.
- **Torrent names are victims' names.** A leak torrent is usually named after the company the group attacked. Metis does not download, open or link to these torrents. Names, groups, organisation and reverse-DNS name are third-party text and are shown as plain text; only a reverse-DNS name that is a valid host name becomes a pivot link, and clicking it only loads the name into the search box on the *Tên miền* tab (press Enter to look it up).
- **Limits.** The service is public and keyless. Metis makes one request for the address and one for the chart, waits 5 seconds to connect and 20 to read for each, does not follow redirects, never caches an error, and keeps a full answer for 1 hour and a *not seen* answer for 30 minutes. When the service rate limits, the card shows a quota warning rather than a failure. The data belongs to RansomLook.io, which asks for attribution: the card links to the service and to the raw JSON.

## Sightings (seen in your network)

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

## Bulk lookup

![The Nhiều IOC dialog: one verdict per row, with the number of sightings in the network column](screenshots/bulk-ioc.png)

*The indicators in these screenshots are documentation values (RFC 5737 addresses, `example` domains). The provider answers and the AI answer are sample data, so no real indicator or key appears.*

*Nhiều IOC* (the button next to the IOC search box) checks a whole list in one go: paste the indicators from a report, a ticket or a log, press *Bắt đầu* (or Ctrl/Cmd+Enter) and read one verdict per row. It is a front-end feature built on the same sources, keys and verdict as the single lookup; no new API route is involved.

- **Input.** Up to 50 indicators, one per line or separated by spaces, commas, semicolons or `|`. Each item is classified exactly like the search box does it, so defanged values (`hxxp://evil[.]example`), quotes, brackets and trailing punctuation are cleaned, hashes of 32, 40, 64, 96 or 128 hex characters are recognised and lower-cased, and duplicates are merged. Lines that start with `#` or `//`, and text after ` #` or ` //`, are comments. Anything that is not an IP, a domain, a URL or a hash (a keyword, an ASN, a CIDR range) is listed under the box with the reason it was skipped. The preview shows the counts and, for each type, which sources will be asked. A list beyond 50 indicators, 5,000 items or 200,000 characters is cut and says so.
- **Sources.** Only the sources that take part in the verdict for that type, that you can use (the API key is saved where one is needed) and that are still ticked in the source bar of the search screen. Every source is its own lookup request (`POST /api/query/ip`, `/api/query/domain` and so on, with `sources: [id]`) with the same API keys as a normal search, so a failing provider only marks its own signal as failed. The warninglists and the sightings are asked once for the whole list (one `POST /api/warninglist/check`, one `POST /api/ioc/sightings/summary`); a row waits at most 1.5 seconds for the warninglists, and if either service fails the rows are still scored from the sources alone. A type with no usable source shows *Không có nguồn* and is never reported as clean.
- **While it runs.** Two indicators are looked up at a time, each asking its own sources in parallel, and the table fills in as the answers arrive. A provider that refuses a request (a rate limit such as the 4 requests a minute of a free VirusTotal key, an expired key) shows as a failed source on the rows it could not answer, with the reason in a tooltip; it is never counted as a clean answer. *Hủy* aborts the requests in flight: finished rows keep their result and the others become *Đã hủy*. Closing the dialog does not stop the run (the button changes colour and its tooltip shows the progress), and an HTTP 401 stops the whole batch with a message to sign in again instead of filling the table with errors. Results live only on the page; they are not written to History Lookups.
- **Reading the table.** Rows follow the order of entry while the run is going and are sorted by severity once it is done (the sort button switches between the two and your choice is kept). *Tín hiệu* summarises what the sources said and how many answered (`4/6 nguồn có dữ liệu · 1 lỗi`, with the failed sources in the tooltip), *Mạng* is the number of [sightings](#sightings-seen-in-your-network), and *Chi tiết* opens the indicator in the normal search screen. As everywhere else, the verdict is a heuristic summary, not a provider conclusion.
- **CSV.** `metis_bulk_YYYYMMDD-HHMMSS.csv` (local time) in the order of the table, UTF-8 with a BOM so that Excel reads the accents, CRLF line ends, columns `ioc,type,verdict,verdict_label,score,sources_answered,sources_total,sources_failed,seen_in_network,last_seen_in_network,summary`. A cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return gets a leading `'`, so text that came from a provider is never run as a spreadsheet formula.
- **STIX.** The same export box as the single lookup: a scope of *Độc hại và đáng ngờ* (the default) or *Mọi IOC đã tra cứu*, an optional TLP marking and a checkbox that appends the sightings; the TLP and the checkbox are remembered for next time. It posts to `POST /api/export/stix` with `source_name` set to `Metis bulk lookup`. An indicator is exported as malicious or suspicious only when its verdict says so (every other row, weak or clear ones included, is `unknown`), and hashes that STIX cannot express (anything other than MD5, SHA-1, SHA-256 or SHA-512) are left out and counted in the status line.
- **Hunt queries.** *Xuất truy vấn săn tìm* turns the same list into search queries for your own SIEM or EDR (the API behind it is described under [Export a hunt pack](#intelligence-exchange-stix-taxii-sbom)). Pick *Splunk (SPL)*, *Microsoft KQL* or *Elastic (KQL)* in *Săn tìm trên* and press the button. It uses the scope chosen in *Gồm* (the same box as the STIX export: *Độc hại và đáng ngờ* by default, or *Mọi IOC đã tra cứu*), posts the values to `POST /api/export/hunt` and saves everything the server returns as one text file, `metis_hunt_<format>_YYYYMMDD-HHMMSS.txt` (local time, UTF-8, no BOM): one `##` header per query, so each block can be pasted on its own. The format is remembered for next time. The status line gives the number of indicators and queries and how many values the server left out (a hash that is not MD5, SHA-1 or SHA-256, for example). The file only contains text; nothing is run against your systems.

## AI triage of one indicator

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

## Intelligence exchange (STIX, TAXII, SBOM)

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
