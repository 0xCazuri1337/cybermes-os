---
name: performing-osint-with-spiderfoot
description: Automate OSINT collection with the SpiderFoot REST API and CLI (sf.py / spiderfoot-cli) across 200+ modules, selecting scan modes (footprint, investigate, passive), and parsing results into a target intelligence profile. Use when mapping an organization's attack surface or profiling a target for threat intelligence.
domain: cybersecurity
subdomain: threat-intelligence
tags:
  - osint
  - spiderfoot
  - reconnaissance
  - threat-intelligence
  - attack-surface
  - target-profiling
version: '1.1'
author: mahipal
license: Apache-2.0
nist_csf:
  - ID.RA-01
  - ID.RA-05
  - DE.CM-01
  - DE.AE-02
mitre_attack:
  - T1591
  - T1592
  - T1593
  - T1589
  - T1595
---

# Performing OSINT with SpiderFoot

## Overview

SpiderFoot is an open-source OSINT automation engine (Python 3, FastAPI backend) with **309 modules** and **36 external-tool integrations** for active reconnaissance. It collects, enriches, and correlates data from a huge variety of sources (DNS, WHOIS, certificate transparency, Shodan, Censys, VirusTotal, breach/paste archives, social platforms, search engines) and presents it as a publisher/subscriber event graph, plus a correlation engine with 37 pre-defined rules. It is run as a web service (API on **8001**, frontend separately) and is fully scriptable over REST, GraphQL, the Python API, and the `sf.py` CLI.

SpiderFoot is used **both defensively** (map what an organization exposes, find leaked credentials, broad attack-surface recon) and **offensively** (red-team / penetration-test reconnaissance). Every scan crosses the public Internet, so:

- Only scan targets you own or have explicit written authorisation to test.
- Treat active (`sfp_tool_*` / `sfp_subfinder` / port scanners) modules as intrusive - they can trip WAFs, rate-limiters, and anti-abuse systems.
- Keep scans scoped and time-boxed; SpiderFoot does not itself enforce authorisation or rate limits.

## Prerequisites

- **SpiderFoot 6.x** installed (v4/v5-era shipped on port `5001` with a SQLite backend; v6+ runs the API on **8001**, the frontend on **3000**, and persists to PostgreSQL). Check with a health endpoint before scripting: `GET /api/health`.
- **Python 3.8+** with `requests` installed for the client-side script (or use `spiderfoot-cli` / `sf.py`).
- The SpiderFoot **API server reachable** from the script host. By default the API is open on `localhost` for convenience - in any non-local deployment front it with a reverse proxy or firewall and enable JWT auth (`api_security_jwt_secret`, `api_security_jwt_expiry` in `.env`).
- **API keys for the data-source modules you need.** Modules such as Shodan, Censys, VirusTotal, HaveIBeenPwned, Hunter.io, AlienVault OTX, SecurityTrails, and others return empty or a warning when unconfigured; keys are set in the UI under **Settings to Module Settings** (today via env vars like `SHODAN_API_KEY`, `VIRUSTOTAL_API_KEY`, `HUNTER_API_KEY`, `SECURITYTRAILS_API_KEY`, `HIBP_API_KEY`).
- A **target** whose type SpiderFoot accepts: domain, subdomain, hostname, IPv4/IPv6 address, CIDR/netblock, ASN, email address, phone number, username, person name, Bitcoin/Ethereum address, or organisation name.


## Signals (what the skill extracts)

Every module emits typed "events". The skill key on these signals, each with a source module you can audit:

| Signal | Typical `event_type` | Representative modules | Why it matters |
|---|---|---|---|
| Discovered names / hostnames | `INTERNET_NAME`, `DOMAIN_NAME` | `sfp_dnsresolve`, `sfp_subfinder`, `sfp_tool_amass`, `sfp_dnsbrute`, `sfp_crt` | Attack-surface inventory; subdomain takeover probes |
| IP addresses / netblocks | `IP_ADDRESS`, `CO_HOSTED_SITE`, `AFFILIATE_INTERNET_NAME` | `sfp_whois`, `sfp_arin`, `sfp_shodan`, `sfp_censys`, `sfp_bgpview` | Network adjacency, co-hosted customers, ASN context |
| SSL/TLS facts | `SSL_CERTIFICATE_ISSUED`, `DNS_TEXT` | `sfp_sslcert`, `sfp_ssl`, `sfp_tool_tlsx` | Names on a cert = all hosts you must test; issuer/expiry drift |
| Email addresses | `EMAILADDR`, `EMAILADDR_GENERIC` | `sfp_email`, `sfp_hunter`, `sfp_emailrep`, `sfp_pastebin` | Phishing targets, account enumeration, credential triage |
| Leaked credentials / breach content | `LEAKSITE_CONTENT` | `sfp_haveibeenpwned`, `sfp_dehashed`, `sfp_pastebin` | Stolen secrets to rotate and hunt for reuse |
| Malicious / reputation indicators | `MALICIOUS_INTERNET_NAME`, `MALICIOUS_IP_ADDRESS` | `sfp_virustotal`, `sfp_abuseipdb`, `sfp_threatcrowd`, `sfp_alienvault` | Confirmed IOCs, malware-hosting, phishing infrastructure |
| Technology / exposure | `WEBSERVER_TECHNOLOGY`, `PORT`, `SERVICE_BANNER` | `sfp_httpx`, `sfp_tool_whatweb`, `sfp_nuclei`, `sfp_tool_nikto` | Vulnerability scan targeting, exposed management interfaces |
| Human names / phones | `PHONE_NUMBER`, `NAME` | `sfp_phoneinfoga`, `sfp_social` | Phishing, vishing, social engineering prep |
| Blockchain activity | `BITCOIN_ADDRESS`, `BLOCKCHAIN_TRANSACTION` | `sfp_bitcoin`, `sfp_blockchain_analytics` | Payment links, ransomware funding, impersonated wallets |

Scan summaries, correlations (`GET /api/scans/{id}/correlations`), the live SSE feed (`/events/stream`), and JSONL export (`/export/stream`) give you the connection-level and risk-level views that raw events do not.

## Techniques

1. **Confirm the service is up** - `GET /api/health`; read the version from the startup banner or `/api/health` payload. Script against the version you verified.
2. **Pick a scan profile by risk**, not by default:
   - `passive` - lowest footprint; start here for reconnaissance and on third parties.
   - `footprint` - broad attack-surface mapping (subdomains, IPs, ports, certs).
   - `investigate` - adds WHOIS, reputation, and enrichment analysis.
   - `all` - slowest; use only on owned targets.
   - `tools-only` - the 36 active-tool modules for deep technical recon.
3. **Send `POST /api/scans`** with `{ "name": "...", "target": "...", "modules": [...], "useCase": "...", "profile": "...", "type_filter": [...], "engine": "...", "stealth_level": 0-3 }`.
   - The `type_filter` constrains which `event_type`s the scan collects; `engine` selects the search engine (e.g. Shodan). `stealth_level` throttles active probing.
4. **Poll for completion** via `GET /api/scans/{id}` (status field: `NOT_STARTED`, `RUNNING`, `FINISHED`, `ABORTED`, `ERROR-FAILED`) or stream with `GET /api/scans/{id}/events/stream` (SSE).
5. **Pull results** with `GET /api/scans/{id}/events?event_type=INTERNET_NAME` (filter by type) and ingest the `{ "events": [...], "total": N }` payload. Each event carries `event_type`, `event_data`, `module`, `source`, plus parent/child links.
6. **Correlate** - `GET /api/scans/{id}/correlations` applies the built-in rule set; `sfp_advanced_correlation` resolves cross-platform identities (domain <-> email <-> IP) and temporal/geospatial clusters.
7. **Export** for downstream use - `/export?format=json|csv|stix|sarif`, or the streaming JSONL `/export/stream`.
8. **Record FP decisions** - mark questionable events so they are excluded from correlation and exports: `POST /api/scans/{id}/false-positive` (body `{ "event_ids": [...] }`; a `false_positive: true` flag is written to each event). GraphQL exposes `setFalsePositive`.


## Validation

- **One signal not equal to one fact.** SpiderFoot modules are heuristics over third-party APIs; a subdomain found by `sfp_dnsresolve` may be stale, a `CO_HOSTED_SITE` may be noise, and a `MALICIOUS_*` flag may be a false alert from a generic scanner.
- **Triangulate before acting.** Cross-reference at least two independent signals for anything you plan to report or remediate:
  - DNS record vs. certificate Transparency log (names on a cert for a domain you trust).
  - WHOIS / RIR data vs. a threat-intel reputation result.
  - `sfp_httpx` technology header vs. `sfp_tool_whatweb` (same stack = more confidence).
- **Contain scope.** Use `type_filter` and per-module enable/disable so the scan cannot fan out into unrelated targets (e.g., on a netblock, limit to `IP_ADDRESS` + `PORT` + `SSL_CERTIFICATE_ISSUED` only).
- **Rate-limit and retry.** Respecting module rate limits prevents IP-based blocks; run long scans in the background and use the SSE stream so you see failures and early completion.
- **Do not export credentials in the clear.** `LEAKSITE_CONTENT` rows are raw secrets; handle as secrets, redact before storage/sharing, and rotate any confirmed exposure.
- **Log everything.** Record scan name, target, module set, date, author, and authorisation scope. On the server, security logging is on by default (`security_logging_enabled`), and the audit log (`/api/scans/{id}/logs`) is a tamper-evident trail.

## FP rules (false-positive control)

1. **Default to review, not auto-accept.** `null` = unreviewed and still eligible for correlation/export. Only mark an event as a confirmed finding (`false_positive: false`) after independent verification.
2. **Mark junk early.** Events that are known-noise for this target (e.g., infra domains you own and manage, honeypot TLDs, third-party SaaS subdomains, misconfigured delegation) should be marked `true` **before** the scan finishes so they stop polluting correlation and exports.
3. **Parent/child validation is automatic.** SpiderFoot tracks parent/child relationships when you mark a parent false positive - the engine warns if a child is still "live" data that contradicts the parent FP. Resolve those conflicts explicitly.
4. **Do not silently drop evidence.** `true` FP flagging is a curation decision, not deletion. Keep the raw export; only the analysed view excludes the flag.
5. **Risk-aware review.** Low-risk events (`INFO`/`LOW`, e.g. `INTERNET_NAME`, `IP_ADDRESS`, `EMAILADDR`) are less likely to be truly harmful; re-review anything tagged `HIGH` by modules such as VirusTotal/`sfp_threatcrowd` before you treat it as an IOC.
6. **Follow the audit trail.** Every FP change is recorded in the scan log. In a formal assessment, attach the FP rationale (why that result was doubted, what checked it) to the scan notes via `GET/PATCH /api/scans/{id}/notes`.


## Edge cases

- **API port/version drift.** v4/v5 used port `5001` and different endpoint paths; v6+ uses `8001` (and the frontend on `3000`), a PostgreSQL backend, and a different REST surface. Always `GET /api/health` and version-check before hard-coding paths.
- **Module keys missing.** Unconfigured key modules emit a warning and produce no results, or fall back to scraped/limited data. Read the scan log for `ERROR` lines about missing API keys and re-run after configuring keys.
- **Rate limiting / blocking.** Third-party data sources (Shodan, VirusTotal, security feeds) throttle; active-tool modules can trigger WAF/anti-bot controls. Add delays, use `stealth_level`, and split large scans across runs.
- **Stale / dynamic DNS.** Resolved hostnames may point to ephemeral infrastructure; treat them as leads to recrawl, not as permanent asset records.
- **Wildcard / DNS hijacking.** `sfp_dnsresolve` can surface sub-resources under wildcard DNS; verify with certificate data before assuming ownership.
- **Target type mismatches.** SpiderFoot auto-detects target type, but a bare IP that is actually a domain, or an email that resolves to an org, will be scanned differently. Use `type_filter` carefully and sanity-check the first batch of results.
- **Active recon legality.** Port scans, vulnerability scanners (`sfp_nuclei`, `sfp_tool_nikto`, `sfp_tool_ffuf`...), and web crawlers are intrusive. Run them only on authorised targets and only after checking the scope limits.
- **Error handling.** Polling loops must handle `ERROR-FAILED` and `ABORTED` statuses, null/empty result arrays, and slow API responses. Never assume `FINISHED` after a single poll.
- **Large scans.** 309 modules can generate tens of thousands of events and strain the API. Use `profile`/`useCase` to narrow modules, paginate with the result pagination input, and stream instead of buffering.
- **Frontend vs API auth.** The web UI may have separate session/JWT rules from the API key/JWT rules; mirror `api_security_*` settings if you expose the API beyond localhost.


## Examples

### 1. Start a low-footprint scan of a domain (REST)
```bash
curl -X POST http://127.0.0.1:8001/api/scans \
  -H "Content-Type: application/json" \
  -d '{"name":"eng-domain-recon","target":"example.com",
       "modules":["sfp_dnsresolve","sfp_sslcert","sfp_whois","sfp_threatcrowd"],
       "useCase":"footprint","stealth_level":1}'
```
Response: `{"id":"<scan_id>", ..., "status":"NOT_STARTED"}`.

### 2. Stream live results (SSE)
```bash
curl -N http://127.0.0.1:8001/api/scans/{scan_id}/events/stream
```
Events arrive as Server-Sent Events; the scan is effectively "live" until `FINISHED`.

### 3. Get filtered results (JSON)
```bash
curl http://127.0.0.1:8001/api/scans/{scan_id}/events?event_type=INTERNET_NAME
```
Returns `{"events":[{"event_type":"INTERNET_NAME","event_data":"sub.example.com",
"module":"sfp_dnsresolve","source":"example.com",...}],"total":12}}`.

### 4. Mark a questionable result as false positive
```bash
curl -X POST http://127.0.0.1:8001/api/scans/{scan_id}/false-positive \
  -H "Content-Type: application/json" \
  -d '{"event_ids":["evt_12345"],"false_positive":true}'
```

### 5. Export a CSV report
```bash
curl -o report.csv "http://127.0.0.1:8001/api/scans/{scan_id}/export?format=csv"
```

### 6. Query the GraphQL API (semantic search + mutations)
```bash
curl -X POST http://127.0.0.1:8001/api/graphql \
  -H "Content-Type: application/json" \
  -d '{"query":"{ semanticSearch(query:\"malicious domain\", limit:5) { hits { id score data eventType } totalFound } }"}'
```
(Full GraphiQL IDE at `/api/docs` when the UI is running.)

### 7. Python client (current API)
```python
import requests

BASE = "http://127.0.0.1:8001"

def start(target, modules, use_case="passive"):
    r = requests.post(f"{BASE}/api/scans", json={
        "name": "agent-scan", "target": target,
        "modules": modules, "useCase": use_case, "stealth_level": 1,
    }, timeout=30)
    r.raise_for_status()
    return r.json()["id"]

def collect(scan_id, event_type=None):
    params = {"event_type": event_type} if event_type else {}
    r = requests.get(f"{BASE}/api/scans/{scan_id}/events", params=params, timeout=60)
    r.raise_for_status()
    return r.json()["events"]

def flag_false_positive(scan_id, event_ids):
    requests.post(f"{BASE}/api/scans/{scan_id}/false-positive",
                  json={"event_ids": event_ids, "false_positive": True}, timeout=30)
```

### 8. `sf.py` CLI (one-shot, the v4-era command still understood today)
```bash
python3 sf.py -s example.com -t INTERNET_NAME,IP_ADDRESS,SSL_CERTIFICATE_ISSUED \
  -u footprint -o json -q
# -u choices: all | footprint | investigate | passive
# -t event types to collect; -f filter to those types; -o tab|csv|json
```

## Sources

Primary / authoritative:
- [SpiderFoot repository (poppopjmp)](https://github.com/poppopjmp/spiderfoot) - current v6 source, docs, and CI.
- [SpiderFoot API Reference (wiki)](https://github.com/poppopjmp/spiderfoot/wiki/api_reference) - REST + GraphQL endpoints, scan input, module categories, Python API example.
- [SpiderFoot Modules (wiki)](https://github.com/poppopjmp/spiderfoot/wiki/modules) + [documentation/modules.md](https://github.com/poppopjmp/spiderfoot/blob/master/documentation/modules.md) - the full 309-module index and module categories.
- [SpiderFoot configuration (wiki)](https://github.com/poppopjmp/spiderfoot/wiki/configuration) - API keys, JWT/auth, `.env` variable names, rate limiting.
- [SpiderFoot active-scan-worker / scan profiles](https://github.com/poppopjmp/spiderfoot/blob/master/documentation/active-scan-worker.md) - `tools-only`, `full`, `passive`, `web-audit` profiles and external tools.
- [SpiderFoot website](https://spiderfoot.xyz/) - product overview, licensing, and release notes.
- [Kali Linux tools page - SpiderFoot](https://www.kali.org/tools/spiderfoot/) - canonical `sf.py` CLI flags.
- [DeepWiki - Understanding Scan Results](https://deepwiki.com/poppopjmp/spiderfoot/2.3-understanding-scan-results) - event data model, event types, false-positive states, export formats.
- [DeepWiki - Database Schema](https://deepwiki.com/poppopjmp/spiderfoot/5.2-database-schema) - `tbl_scan_results` columns and `false_positive` field states.
- [SpiderFoot REST API Reference (mirror)](https://github.com/kolezka/spiderfoottoe/blob/master/documentation/api_reference.md) - legacy v4-style endpoint surface (for transition reference only).
