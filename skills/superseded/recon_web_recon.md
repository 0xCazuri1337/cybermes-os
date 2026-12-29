---
id: "web-recon"
name: "Web Reconnaissance & Attack Surface Mapping"
version: "1.1.0"
class_id: "recon"
category: "web"
tier: "production"
status: "active"
author: "human"
created: "2026-12-03"
updated: "2026-12-04"
references:
  - url: "https://github.com/projectdiscovery/katana"
    title: "Katana - Next-Gen Crawling & Spidering (2024-2025)"
    type: "tool"
  - url: "https://github.com/projectdiscovery/alterx"
    title: "alterx - Subdomain Permutation & Alteration (2024)"
    type: "tool"
  - url: "https://github.com/projectdiscovery/gotator"
    title: "gotator - DNS Permutation Engine (2024)"
    type: "tool"
  - url: "https://github.com/projectdiscovery/subfinder"
    title: "subfinder - Subdomain Enumeration"
    type: "tool"
  - url: "https://github.com/projectdiscovery/httpx"
    title: "httpx - Fast HTTP Prober"
    type: "tool"
  - url: "https://github.com/projectdiscovery/dnsx"
    title: "dnsx - Fast DNS Toolkit"
    type: "tool"
  - url: "https://github.com/projectdiscovery/naabu"
    title: "naabu - Fast Port Scanner"
    type: "tool"
  - url: "https://github.com/projectdiscovery/uncover"
    title: "uncover - Internet-Connected Host Discovery via APIs"
    type: "tool"
  - url: "https://github.com/owasp-amass/amass"
    title: "Amass - Attack Surface Mapping"
    type: "tool"
  - url: "https://github.com/tomnomnom/gf"
    title: "gf - Pattern Matching for Recon"
    type: "tool"
  - url: "https://github.com/tomnomnom/waybackurls"
    title: "waybackurls - Wayback Machine URLs"
    type: "tool"
  - url: "https://github.com/lc/gau"
    title: "gau - Get All URLs (wayback, commoncrawl, otx)"
    type: "tool"
  - url: "https://portswigger.net/research/http1-must-die"
    title: "HTTP/1.1 Must Die: The Desync Endgame (2025)"
    type: "research"
  - url: "https://blog.cloudflare.com/continuous-monitoring/"
    title: "Continuous Monitoring for Attack Surface (Cloudflare 2024)"
    type: "research"
---

# Skill: Web Reconnaissance & Attack Surface Mapping

**Purpose:** Comprehensive web application reconnaissance and attack surface mapping in authorized environments. Focus on passive/active information gathering, technology fingerprinting, content discovery, API endpoint enumeration, and attack surface analysis.

**Trigger conditions:** Initial phase of any authorized web application engagement. Recon is the foundation for all subsequent vulnerability testing.

**Required inputs:** Target domain(s), scope definition, authorized IP ranges, reconnaissance tools (Burp Suite, ffuf, subfinder, amass, httpx, whatweb, wafw00f, katana, alterx, gotator).

**Preconditions and authorization constraints:** Must have explicit authorization for the engagement scope. No reconnaissance outside authorized scope. Rate limit scans to avoid DoS. Respect robots.txt unless explicitly authorized to ignore.

## Research Foundation

This skill integrates research from:
- **HTB Academy** — Module 2: Introduction to Web Applications (Architecture, tech stack, entry points), Module 4: Information Gathering (Passive/active recon, subdomain enum, tech detection, content discovery)
- **PortSwigger** — Information Gathering labs, Content Discovery labs
- **OWASP** — WSTG-INFO: Information Gathering (01-11)
- **Research** — "Reconnaissance in Bug Bounty", "Attack Surface Analysis"
- **Tools** — subfinder, amass, assetfinder, findomain, dnsx, httpx, whatweb, wafw00f, ffuf, feroxbuster, gobuster, katana, gospider, hakrawler, arjun, Param Miner
- **2024-2025 Updates:** ProjectDiscovery toolkit evolution (katana JS-aware crawling, alterx/gotator permutation, uncover API-based discovery); continuous monitoring; HTTP/1.1 Must Die implications for recon (desync endpoints); Katana headless browser crawling for SPA/JS-heavy apps; ASM (Attack Surface Management) automation

---

## Methodology

### Phase 1: Passive Reconnaissance (No Direct Target Interaction)

1. **DNS Enumeration:**
   - **Subdomain enumeration:** `subfinder -d target.com`, `amass enum -passive -d target.com`, `assetfinder target.com`, `findomain -t target.com`
   - **Certificate transparency:** `crt.sh`, `certspotter`, `ctfr`, `cero`
   - **DNS records:** `dnsx -d target.com -a -aaaa -cname -mx -ns -txt -soa`
   - **Zone transfer:** `dig axfr @ns1.target.com target.com`
   - **Wildcard detection:** `dnsx -d target.com -wildcard`
   - **2024-2025: Permutation & Alteration (alterx/gotator):**
     - `alterx -l subdomains.txt -enrich -silent` — generate permutations (dev-, staging-, test-, api-, admin-, etc.)
     - `gotator -sub subdomains.txt -perm permutations.txt -depth 2` — recursive permutation
     - Wordlists: `SecLists/Discovery/DNS/subdomains-top1million-5000.txt`, custom patterns

2. **Technology Fingerprinting (Passive):**
   - **Wappalyzer / WhatWeb:** `whatweb target.com`
   - **BuiltWith / Wappalyzer API:** Historical tech stack
   - **Security headers:** `securityheaders.com`, `observatory.mozilla.org`
   - **SSL/TLS:** `sslyze`, `testssl.sh`, `nmap --script ssl-enum-ciphers`
   
3. **OSINT & Public Sources:**
   - **Search engines:** `site:target.com`, `inurl:admin`, `filetype:pdf`, `ext:env`, `ext:git`
   - **GitHub/GitLab:** `github.com/search?q=target.com`, `trufflehog`, `gitleaks`
   - **Wayback Machine:** `waybackurls target.com`, `gau target.com`
   - **Shodan / Censys / FOFA:** `shodan host target.com`, `censys.io`
   - **Public APIs:** `urlscan.io`, `hybrid-analysis.com`, `virustotal.com`
   - **2024-2025: uncover — API-based host discovery:** `uncover -q "target.com" -silent` — Shodan, Censys, FOFA, Quake, Hunter, ZoomEye

4. **Email & Credential Leaks:**
   - **Breach databases:** `haveibeenpwned.com`, `dehashed.com`, `leakcheck.io`
   - **GitHub dorks:** `org:target password`, `org:target api_key`, `org:target secret`
   - **2024-2025: trufflehog v3+:** `trufflehog github --org=target --json` — 800+ detector types

### Phase 2: Active Reconnaissance (Direct Target Interaction)

1. **Live Host Verification:**
   - `httpx -l subdomains.txt -sc -td -title -tech-detect -cdn -ip -location`
   - Filter: `httpx -l subdomains.txt -mc 200,301,302,403,401,500`
   - **2024-2025: HTTP/2 + HTTP/3 detection:** `httpx -l subdomains.txt -h2 -h3 -silent`

2. **Technology Fingerprinting (Active):**
   - `whatweb -a 3 target.com` (aggressive)
   - `wafw00f target.com` (WAF detection)
   - `nmap -sV -p 80,443,8080,8443 target.com`
   
3. **Content Discovery (Directory/File Enumeration):**
   - **ffuf:** `ffuf -w /usr/share/wordlists/dirb/common.txt -u https://target.com/FUZZ -mc 200,301,302,403 -fs 0`
   - **feroxbuster:** `feroxbuster -u https://target.com -w /usr/share/wordlists/seclists/Discovery/Web-Content/raft-medium-directories.txt`
   - **gobuster:** `gobuster dir -u https://target.com -w wordlist.txt -x php,html,js,txt,json,xml,zip,bak,old,swp`
   - **Recursive:** `ffuf -w wordlist.txt -u https://target.com/FUZZ -recursion -recursion-depth 2`
   - **2024-2025: ffuf auto-calibration:** `ffuf -w wordlist.txt -u https://target.com/FUZZ -ac` (auto-detect wildcard)

4. **Parameter Discovery:**
   - **Arjun:** `arjun -u https://target.com/api/endpoint -m POST`
   - **Param Miner (Burp):** Built-in parameter discovery
   - **x8:** `x8 -u https://target.com -w wordlist.txt`
   - **ffuf:** `ffuf -w params.txt -u https://target.com/search?q=FUZZ -fs 1234`
   
5. **API Endpoint Discovery (2024-2025 Enhanced):**
   - **Swagger/OpenAPI:** `https://target.com/swagger.json`, `/api-docs`, `/openapi.json`, `/v2/api-docs`
   - **GraphQL:** `https://target.com/graphql`, `/graphiql`, `/playground`, `/altair`
   - **JavaScript analysis (2024-2025: Katana - JS-aware crawling):**
     - `katana -u https://target.com -js-crawl -depth 3 -silent` — headless browser, executes JS
     - `katana -u https://target.com -d 5 -kf -jc -fx -ef woff,css,png,jpg` — optimized
     - `katana -u https://target.com -pc "document.querySelectorAll('a')"` — custom JS
   - **gospider:** `gospider -s https://target.com -d 2 -c 10 -t 20`
   - **hakrawler:** `echo target.com | hakrawler -depth 3 -json`
   - **LinkFinder:** `python3 linkfinder.py -i https://target.com/main.js -o cli`
   - **2024-2025: Source map recovery:** `sourcemapper` — recover original source from `.map` files
   - **2024-2025: Webpack chunk analysis:** `webpack-chunk-analyzer` — analyze `webpack://` chunks

6. **JavaScript Analysis for Endpoints:**
   - **Source map recovery:** `npx @vue/cli-service build --modern --target app --dest dist src/main.js` → `sourcemapper`
   - **Webpack chunk analysis:** `webpack-chunk-analyzer`
   - **Dynamic analysis:** DevTools Network tab, `puppeteer` script
   - **2024-2025: Katana JS parsing** — extracts endpoints from JS without execution (fast)
   - **2024-2025: Katana headless** — executes JS, finds dynamic endpoints (slow but thorough)

### Phase 3: Attack Surface Analysis & Mapping

1. **Categorize Assets:**
   - **Primary domains:** `target.com`, `www.target.com`
   - **Subdomains:** `api.target.com`, `admin.target.com`, `dev.target.com`, `staging.target.com`, `test.target.com`
   - **CDN/Cloud:** `cdn.target.com`, `assets.target.com`, `static.target.com`
   - **Third-party:** `payments.target.com` (Stripe), `auth.target.com` (Auth0), `cdn.jsdelivr.net`

2. **Prioritize by Risk:**
   - **Critical:** Admin panels, API gateways, auth servers, payment portals
   - **High:** Dev/staging environments, internal tools, file upload, user dashboards
   - **Medium:** Marketing sites, blogs, documentation, static assets
   - **Low:** Redirectors, parked domains, expired services

3. **Map Entry Points:**
   - **Authentication:** `/login`, `/register`, `/forgot-password`, `/sso`, `/oauth`
   - **User Input:** Search, contact forms, file upload, profile edit, comments
   - **API:** REST endpoints, GraphQL, webhooks, webhooks
   - **Admin/Internal:** `/admin`, `/management`, `/actuator`, `/metrics`, `/health`, `/debug`
   - **File Operations:** Upload, download, export, import, preview

4. **Technology Stack Mapping:**
   - **Frontend:** React, Vue, Angular, Svelte, Next.js, Nuxt, static HTML
   - **Backend:** Node.js, Python (Django, Flask, FastAPI), Java (Spring), Go, .NET, PHP (Laravel, Symfony), Ruby (Rails)
   - **Database:** PostgreSQL, MySQL, MongoDB, Redis, Elasticsearch
   - **Infrastructure:** Kubernetes, Docker, AWS, GCP, Azure, Cloudflare, nginx, Apache
   - **Auth:** JWT, OAuth2, OIDC, SAML, session cookies, API keys

5. **2024-2025: HTTP/1.1 Must Die — Recon Implications:**
   - **Desync endpoints:** Identify endpoints vulnerable to CL.TE/TE.CL/H2 desync
   - **Connection reuse analysis:** Map backend connection pools
   - **Header parsing differentials:** Test `Content-Length`, `Transfer-Encoding` handling
   - **H2 CONTINUATION endpoints:** Identify HTTP/2 endpoints for flood testing

### Phase 4: Vulnerability-Oriented Recon

1. **Targeted Scans per Vulnerability Class:**
   - **Subdomain takeover:** `subjack -w subdomains.txt -t 100 -ssl`
   - **CORS misconfig:** `CORScanner -i subdomains.txt`
   - **Open redirect:** `ffuf -w payloads.txt -u https://target.com/redirect?url=FUZZ -mr "attacker.com"`
   - **SSRF:** `ffuf -w ssrf-payloads.txt -u https://target.com/fetch?url=FUZZ -fs 0`
   - **XSS:** `dalfox url https://target.com/search?q=test -w 100`
   - **SQLi:** `sqlmap -u "https://target.com/item?id=1" --batch`

2. **Configuration Analysis:**
   - **Security headers:** Missing CSP, HSTS, X-Frame-Options, Referrer-Policy
   - **Cookie attributes:** Missing Secure, HttpOnly, SameSite
   - **CORS:** `Access-Control-Allow-Origin: *`, `Access-Control-Allow-Credentials: true`
   - **Information disclosure:** Server version, stack traces, debug endpoints
   - **2024-2025: Structured Field Values (RFC 9204)** — parse `sf-dictionary`, `sf-list` headers

### Phase 5: Continuous Monitoring (2024-2025 Enhanced)

1. **Asset Monitoring:**
   - **Subdomain watch:** `subfinder -d target.com -silent | sort -u > old.txt` → diff daily
   - **Certificate transparency:** `certstream` monitor for new certs
   - **GitHub monitoring:** `gitleaks` on org repos, `trufflehog` scheduled
   - **DNS changes:** `dnsx` periodic re-scan
   - **2024-2025: uncover scheduled:** `uncover -q "target.com" -silent | diff -u old.txt`

2. **Change Detection:**
   - **Content hash:** `httpx -l urls.txt -hash md5` → compare
   - **Technology changes:** `whatweb` periodic re-scan
   - **New endpoints:** `katana` / `gospider` periodic crawl
   - **2024-2025: ASM platforms** — commercial (Assetnote, Intruder, Detectify) or open-source (CrowdSec, OpenASM)

3. **2024-2025: Attack Surface Management (ASM) Automation:**
   - **Pipeline:** subfinder → httpx → katana → alerting
   - **Scheduling:** Daily/weekly via cron, GitHub Actions, GitLab CI
   - **Alerting:** Slack, Discord, Email, PagerDuty on new findings
   - **Deduplication:** Hash-based finding deduplication

---

## Validation Criteria

| Test | Pass Criteria |
|---|---|
| Subdomain Enumeration | ≥ 50 subdomains for large target |
| Live Host Detection | All HTTP/HTTPS hosts identified |
| Tech Fingerprinting | Framework, CMS, server, language identified |
| Content Discovery | Admin panels, APIs, debug endpoints found |
| Parameter Discovery | Hidden parameters identified |
| API Endpoints | Swagger/GraphQL/REST endpoints mapped |
| JS Endpoints | Katana/gospider extracts dynamic endpoints |
| Continuous Monitoring | New assets detected within 24h |

---

## False Positive Reduction

| Scenario | Not a Finding |
|---|---|
| Wildcard DNS | All subdomains resolve to same IP |
| CDN IP | Subdomain points to Cloudflare/Akamai IP |
| Parked domain | No application, just parking page |
| Redirect loop | 301/302 chain to same destination |
| Rate limited | 429 responses (not a vuln) |
| Katana false positives | JS-generated URLs that don't exist (verify with httpx) |

---

## Attack Chains

| Chain | Initial | Intermediate | Final Impact |
|---|---|---|---|
| Recon → Subdomain Takeover | Dangling DNS | Claim cloud resource | Full subdomain control |
| Recon → Admin Panel | Directory enum | `/admin` found | Auth bypass, info disclosure |
| Recon → API Abuse | Swagger found | Undocumented endpoints | BOLA, mass assignment |
| Recon → Git Exposure | `.git` found | Source code download | Vuln discovery, secrets |
| Recon → Credential Leak | GitHub dorks | Valid credentials | Account takeover |
| Recon → Desync Endpoint | HTTP/1.1 Must Die | CL.TE/TE.CL found | Request smuggling |
| Recon → H2 Flood | HTTP/2 endpoint | CONTINUATION flood | DoS |

---

## Evidence Requirements

- Subdomain list (alive/dead)
- Technology fingerprint results
- Directory/file enumeration results
- API endpoint documentation (Swagger, GraphQL schema)
- JavaScript endpoint extraction (Katana/gospider output)
- Screenshots of admin panels, debug endpoints
- Change detection diffs
- Continuous monitoring alerts

---

## Failure Modes

- Rate limiting / WAF blocking
- Wildcard DNS masking real subdomains
- Cloudflare/Akamai masking origin
- JavaScript-heavy apps (SPA) requiring dynamic crawl (Katana headless)
- Authentication required for API/docs
- Scope restrictions limiting recon
- Katana headless resource intensive (memory/CPU)

---

## References and Provenance

- **Primary:** HTB Academy — Module 2: Introduction to Web Applications, Module 4: Information Gathering
- **Primary:** PortSwigger Information Gathering — https://portswigger.net/web-security/information-disclosure
- **Secondary:** OWASP WSTG-INFO — https://owasp.org/www-project-testing-guide/v42/2-Information_Gathering
- **Tools:** subfinder, amass, assetfinder, findomain, dnsx, httpx, whatweb, wafw00f, ffuf, feroxbuster, gobuster, katana, gospider, hakrawler, arjun, Param Miner, alterx, gotator, uncover, trufflehog, gitleaks
- **Reference:** "Reconnaissance in Bug Bounty" — various bug bounty writeups
- **2024-2025:** ProjectDiscovery toolkit (katana, alterx, gotator, uncover), HTTP/1.1 Must Die (PortSwigger), Continuous Monitoring (Cloudflare)

---

## Related Skills & Capabilities

- `skills/web/subdomain-enum/` — Dedicated subdomain enumeration
- `skills/web/tech-detect/` — Dedicated technology detection
- `skills/web/content-discovery/` — Dedicated content discovery
- `skills/web/api-security/` — API endpoint testing
- `skills/web/subdomain-takeover/` — Subdomain takeover
- `skills/web/http-basics/` — HTTP protocol analysis for desync recon
- `capabilities/recon/web-recon/` — Recon automation capability

---

## Tests and Acceptance Criteria

- System can describe web reconnaissance purpose
- System can enumerate passive/active recon techniques
- System can map attack surface from recon data
- System can prioritize targets by risk
- System can use Katana for JS-aware crawling
- System can use alterx/gotator for permutation
- System can set up continuous monitoring pipeline
- System enforces safety constraints (scope, rate limiting)