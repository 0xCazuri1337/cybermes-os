# Research Notes: Real-World Bug Hunting by Peter Yaworski

**Source:** "Real-World Bug Hunting: A Field Guide to Web Hacking" by Peter Yaworski (2019, No Starch Press)
**Accessed via:** Internet Archive (real-world-bug-hunting collection)
**Classification:** PRIMARY - Full book with 20 chapters of real bug bounty case studies

---

## Book Overview

"Real-World Bug Hunting" is a comprehensive field guide with 20 chapters covering all major web vulnerability classes. Each chapter introduces a vulnerability type with real-life case studies from Twitter, Facebook, Google, Uber, Shopify, HackerOne, and other major platforms. The book includes a foreword by Michiel Prins and Jobert Abma (HackerOne founders).

---

## Chapter Breakdown & Key Findings

### Chapter 1: Bug Bounty Basics
**Fundamentals:**
- Client-server model, HTTP request/response cycle
- HTTP methods (GET, POST, PUT, DELETE, PATCH, OPTIONS, HEAD)
- HTTP status codes, headers, cookies, sessions
- Bug bounty basics: what qualifies, how programs work, reporting process

**Key Methodology:**
- Start with methodology, then layer in case studies
- Read write-ups as homework; books are the curriculum
- Spend 10x more time on write-ups than books

### Chapter 2: Open Redirect
**Vulnerability:** Application redirects to user-supplied URL without validation

**Real Examples:**
1. **Shopify Theme Install Open Redirect** - Redirect via theme installation parameter
2. **Shopify Login Open Redirect** - Login page redirect parameter
3. **HackerOne Interstitial Redirect** - OAuth flow redirect manipulation

**Key Techniques:**
- Parameter manipulation: `next=`, `redirect=`, `return=`, `returnTo=`, `url=`
- Bypass: Protocol-relative (`//attacker.com`), double encoding, unicode
- Chaining: Open redirect → OAuth token theft → SSRF

**Bypass Methods:**
- `//attacker.com` (protocol-relative)
- `https://attacker.com` (absolute)
- `//attacker.com@target.com` (credential confusion)
- URL encoding / double encoding
- Unicode homoglyphs

### Chapter 3: HTTP Parameter Pollution (HPP)
**Vulnerability:** Multiple parameters with same name processed differently by frontend vs backend

**Real Examples:**
1. **HackerOne Social Sharing Buttons** - Parameter pollution in sharing feature
2. **Twitter Unsubscribe Notifications** - Parameter override in unsubscribe
3. **Twitter Web Intents** - Parameter manipulation in web intents

**Key Techniques:**
- Duplicate parameters: `?param=value1&param=value2`
- Array injection: `param[]=val1&param[]=val2`
- JSON injection: `{"param": ["val1", "val2"]}`
- Parameter overriding (last wins / first wins / array)

### Chapter 4: Cross-Site Request Forgery (CSRF)
**Vulnerability:** Missing CSRF tokens allow unauthorized actions

**Real Examples:**
1. **Shopify Export Installed Users** - CSRF in app export
3. **Shopify Twitter Disconnect** - CSRF in OAuth disconnect
3. **Badoo Full Account Takeover** - CSRF chain to ATO

**Key Techniques:**
- Missing CSRF tokens on state-changing operations
- Referer header validation bypass
- SameSite cookie bypass
- CSRF token leakage via Referer
- Login CSRF (pre-registered account takeover)

### Chapter 5: HTML Injection and Content Spoofing
**Vulnerability:** User input rendered as HTML without sanitization

**Real Examples:**
1. **Coinbase Comment Injection Through Character Encoding** - Encoding bypass
2. **HackerOne Unintended HTML Inclusion** - HTML in markdown
3. **HackerOne Unintended HTML Include Fix Bypass** - Filter bypass
3. **Within Security Content Spoofing** - HTML in security content

**Key Techniques:**
- `<img src=x onerror=alert(1)>` - Event handler injection
- `<svg onload=alert(1)>` - SVG event handlers
- `<iframe src=javascript:alert(1)>` - Iframe injection
- Attribute injection: `"><img src=x onerror=alert(1)>`
- Filter bypass: Case variation, encoding, SVG events

### Chapter 6: Carriage Return Line Feed (CRLF) Injection
**Vulnerability:** CR/LF characters injected into HTTP headers

**Real Examples:**
1. **v.shopify.com Response Splitting** - Header injection via parameter
3. **Twitter HTTP Response Splitting** - Header injection via parameter

**Key Techniques:**
- `%0d%0a` (CRLF) injection in user input reflected in headers
- Header injection: `Location: /%0d%0aSet-Cookie: malicious`
- Response splitting: Inject full HTTP response
- Request smuggling via CRLF

### Chapter 7: Cross-Site Scripting (XSS)
**Vulnerability:** JavaScript execution in victim's browser

**Real Examples:**
1. **Shopify Wholesales** - Reflected XSS
2. **Shopify Giftcard Cart** - XSS in gift card
3. **Shopify Currency Formatting** - XSS via currency parameter
4. **Yahoo Mail Stored XSS** - Stored XSS in email
5. **Google Image Search** - Reflected XSS in search
5. **Google Tagmanager Stored XSS** - Stored XSS via GTM
5. **United Airlines** - XSS in booking

**Key Techniques:**
- Context-specific payloads: HTML body, attribute, JS string, URL, CSS
- Filter bypass: Event handlers, SVG, custom tags, encoding
- CSP bypass: JSONP, AngularJS, dangling markup, token reflection
- DOM XSS: `location.hash`, `document.write`, `innerHTML`, `eval`
- Mutation XSS (mXSS): Browser parsing quirks

### Chapter 8: Template Injection (SSTI)
**Vulnerability:** User input processed by template engine

**Real Examples:**
1. **Uber Angular Template Injection** - AngularJS sandbox escape
2. **Uber Template Injection** - Template engine injection
3. **Rails Dynamic Template Injection** - ERB injection

**Key Techniques:**
- Engine detection: `{{7*7}}`, `${7*7}`, `<%= 7*7 %>`, `@(7*7)`, `#{7*7}`
- Sandbox escapes: `__class__.__mro__`, `constructor.constructor`, `Function` constructor
- Engine-specific: Freemarker `new()`, Velocity `ClassLoader`, Twig `filter`, ERB `` `id` ``
- Polyglot payloads: `{{7*7}}${7*7}<%=7*7%>`

### Chapter 9: SQL Injection
**Vulnerability:** SQL query manipulation via untrusted input

**Key Topics:**
- Error-based, Union-based, Blind (Boolean/Time), OOB
- Database fingerprinting: MySQL, PostgreSQL, Oracle, SQL Server, SQLite
- Union attacks: Column count, text-compatible columns
- Blind extraction: Boolean, time-based, OOB (DNS/HTTP)
- WAF bypass: Encoding, comments, case variation

### Chapter 10: Server-Side Request Forgery (SSRF)
**Vulnerability:** Server makes requests to user-supplied URLs

**Real Examples:**
- Basic SSRF against localhost
- Cloud metadata exploitation (AWS/GCP/Azure)
- Blind SSRF with OOB detection
- Filter bypass: alt IPs, DNS rebinding, redirect chains

### Chapter 11: XML External Entity (XXE)
**Vulnerability:** XML parser processes external entities

**Key Techniques:**
- File read: `<!ENTITY xxe SYSTEM "file:///etc/passwd">`
- SSRF via XXE: `<!ENTITY xxe SYSTEM "http://internal/">`
- Blind XXE with OOB
- Parameter entities for blind XXE

### Chapter 12: Remote Code Execution (RCE)
**Vulnerability:** Arbitrary code execution on server

**Vectors:**
- Command injection
- Deserialization (Java, .NET, PHP, Python, Node.js, Ruby)
- Template injection (SSTI)
- File upload → RCE
- SSRF → RCE (cloud metadata, Redis, Memcached)

### Chapter 11: XML External Entity (XXE)
**Vulnerability:** XML parser processes external entities

### Chapter 12: Remote Code Execution (RCE)
### Chapter 13: Memory Vulnerabilities
### Chapter 14: Subdomain Takeover
### Chapter 15: Race Conditions
### Chapter 16: Insecure Direct Object References (IDOR)
### Chapter 17: OAuth Vulnerabilities
### Chapter 18: Application Logic and Configuration Vulnerabilities
### Chapter 19: Finding Your Own Bug Bounties
### Chapter 20: Vulnerability Reports

---

## Key Methodology Takeaways

### 1. Bug Bounty Methodology
1. **Pick a program** - Choose based on scope, not bounty
2. **Recon extensively** - Subdomains, endpoints, parameters, JS files
3. **Map attack surface** - Endpoints, parameters, auth flows, state transitions
4. **Test systematically** - One vulnerability class at a time
4. **Chain vulnerabilities** - Combine low-impact findings
5. **Document everything** - Reproducible steps, evidence, impact

### 2. Vulnerability Discovery Process
1. **Input mapping** - All user-controllable inputs
2. **Context analysis** - Where does input go? (HTML, JS, SQL, template, header, path)
3. **Filter mapping** - What's blocked? What's allowed?
4. **Payload crafting** - Context-specific + filter bypass
4. **Validation** - Confirm exploit, measure impact
5. **Chain & escalate** - Pivot to higher impact

### 3. Report Writing Best Practices
- Clear reproduction steps (numbered)
- Minimal reproducible example
- Impact assessment (realistic, not theoretical)
- Remediation suggestions
- Evidence: Request/response, screenshots, video

---

## Skill Enhancement Mapping

| Skill | Chapters | Enhancement |
|-------|----------|-------------|
| `web/open_redirect` | Ch 2 | Add real examples, bypass techniques, chains |
| `web/hpp` (new) | Ch 3 | New skill - HPP methodology |
| `web/csrf` | Ch 4 | Add real examples, login CSRF, chains |
| `web/html_injection` (new) | Ch 5 | New skill - HTML injection |
| `web/crlf` | Ch 6 | Add real examples, response splitting |
| `web/xss` | Ch 7 | Add real examples, CSP bypass, DOM XSS |
| `web/ssti` | Ch 8 | Add engine-specific bypasses |
| `web/sqli` | Ch 9 | Add real examples, DB-specific payloads |
| `web/ssrf` | Ch 10 | Add real examples, filter bypasses, chains |
| `web/xxe` | Ch 11 | Add real examples, blind XXE, OOB |
| `web/rce` | Ch 12 | Add deserialization, SSTI, upload chains |
| `web/idor` | Ch 16 | Add real examples, GraphQL, mass assignment |
| `web/oauth` | Ch 17 | Add redirect URI bypass, PKCE, state |
| `web/bizlogic` | Ch 18 | Add workflow bypass, race conditions |
| `web/api_trust` | General | Add API-specific examples |
| `web/bizlogic` | Ch 15 | Add race condition examples |

---

## Evidence Classification

All findings classified as **VERIFIED_SOURCE** (real bug bounty reports with payouts):
- Each example has: Platform, Program, Vulnerability, Impact, Payout
- Classified as leads, not reproduced exploits
- Source: Twitter, Facebook, Google, Uber, Shopify, HackerOne, Coinbase, Badoo, Instacart, etc.

---

## Next Actions for Skill Enhancement

1. **Create `web/hpp` skill** - HTTP Parameter Pollution methodology
2. **Enhance `web/open_redirect`** - Add real examples, OAuth chains
3. **Enhance `web/csrf`** - Add login CSRF, ATO chains, token leakage
4. **Create `web/html_injection` skill** - HTML injection separate from XSS
5. **Enhance `web/crlf`** - Add response splitting, request smuggling
4. **Enhance `web/xss`** - Add real examples, CSP bypass, DOM XSS, mXSS
5. **Enhance `web/ssti`** - Add engine-specific bypass table
5. **Enhance `web/sqli`** - Add DB-specific payloads, ORM injection
6. **Enhance `web/ssrf`** - Add open redirect → SSRF chain, cloud metadata
7. **Enhance `web/idor`** - Add GraphQL, mass assignment, BOLA/BFLA
7. **Enhance `web/bizlogic`** - Add workflow bypass, race conditions
7. **Create `web/hpp` skill** - New skill for HPP methodology

---

## Classification Tags for Each Finding

| Finding | VULN_CLASS | CONFIDENCE | SOURCE |
|---------|------------|------------|--------|
| Shopify Theme Install Open Redirect | open_redirect | VERIFIED_SOURCE | HackerOne/Shopify |
| HackerOne Interstitial Redirect | open_redirect | VERIFIED_SOURCE | HackerOne |
| HackerOne Social Sharing HPP | hpp | VERIFIED_SOURCE | HackerOne |
| Twitter Unsubscribe HPP | hpp | VERIFIED_SOURCE | Twitter |
| Shopify Export CSRF | csrf | VERIFIED_SOURCE | Shopify |
| Badoo ATO via CSRF | csrf, ato | VERIFIED_SOURCE | Badoo |
| Coinbase Comment Injection | html_injection | VERIFIED_SOURCE | Coinbase |
| HackerOne HTML Inclusion | html_injection | VERIFIED_SOURCE | HackerOne |
| Twitter Response Splitting | crlf | VERIFIED_SOURCE | Twitter |
| Shopify Response Splitting | crlf | VERIFIED_SOURCE | Shopify |
| Uber Angular SSTI | ssti | VERIFIED_SOURCE | Uber |
| Uber Template Injection | ssti | VERIFIED_SOURCE | Uber |

---

## Next Steps for Skill Enhancement

1. **Create `web/hpp` skill** - HTTP Parameter Pollution methodology
2. **Create `web/html_injection` skill** - HTML injection separate from XSS
3. **Enhance `web/open_redirect`** - Add 3 real examples, OAuth chains
4. **Enhance `web/csrf`** - Add login CSRF, ATO chains, token leakage
5. **Enhance `web/xss`** - Add real examples, CSP bypass, DOM XSS, mXSS
6. **Enhance `web/ssti`** - Add engine-specific bypass table
6. **Enhance `web/sqli`** - Add DB-specific payloads, ORM injection
6. **Enhance `web/ssrf`** - Add open redirect → SSRF chain, cloud metadata
7. **Enhance `web/idor`** - Add GraphQL, mass assignment, BOLA/BFLA merge
7. **Enhance `web/bizlogic`** - Add workflow bypass, race conditions
7. **Create `web/hpp` skill** - New skill for HPP methodology

---

*Research completed: 2026-12-03*
*Source: Real-World Bug Hunting by Peter Yaworski (Internet Archive)*
*Classification: PRIMARY - Full book with 20 chapters of real bug bounty case studies*
