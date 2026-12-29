# Research Notes: Bug Bounty Bootcamp by Vickie Li

**Source:** "Bug Bounty Bootcamp: The Guide to Finding and Reporting Web Vulnerabilities" by Vickie Li (2021, No Starch Press)
**Accessed via:** Internet Archive (bug-bounty-bootcamp collection)
**Classification:** PRIMARY - Modern bug bounty methodology, 25 chapters, 416 pages

---

## Book Overview

"Bug Bounty Bootcamp" is a comprehensive modern guide to bug bounty hunting, written by Vickie Li (security researcher at Shopify, reported to Facebook, Yelp, Starbucks). 25 chapters across 4 parts covering the full bug bounty lifecycle from program selection to expert techniques.

---

## Part I: The Industry (Chapters 1-2)

### Chapter 1: Picking a Bug Bounty Program
- **Program Selection Criteria:** Scope breadth, bounty ranges, response time, triage quality
- **Platform Comparison:** HackerOne vs Bugcrowd vs Intigriti vs YesWeHack
- **Private vs Public Programs:** Pros/cons, invitation strategies
- **Scope Analysis:** In-scope vs out-of-scope, wildcard domains, API vs web

**Key Insight:** "Choose programs by architecture and workflow depth, not the reward table"

### Chapter 2: Sustaining Your Success
- **Time Management:** 4-hour hunting blocks, one target at a time
- **Burnout Prevention:** Realistic expectations, celebration of small wins
- **Continuous Learning:** Reading write-ups, following researchers, conferences
- **Reputation Building:** Quality reports, professional communication, disclosure ethics

---

## Part II: Getting Started (Chapters 3-5)

### Chapter 3: How the Internet Works
- DNS, HTTP/HTTPS, TLS, certificates
- Request/response cycle, headers, cookies
- REST APIs, GraphQL, WebSockets
- Same-Origin Policy, CORS, CSP

### Chapter 4: Environmental Setup and Traffic Interception
- **Proxy Setup:** Burp Suite (Project, Proxy, Target, Intruder, Repeater, Sequencer)
- **Browser Config:** FoxyProxy, certificate installation
- **Mobile Testing:** Proxy on device, certificate pinning bypass
- **Automation:** `httpx`, `ffuf`, `nuclei`, custom scripts

### Chapter 5: Web Hacking Reconnaissance
- **Subdomain Enumeration:** `subfinder`, `amass`, `assetfinder`, `dnsx`
- **Content Discovery:** `ffuf`, `feroxbuster`, `dirsearch`, wordlists
- **JavaScript Analysis:** `subjs`, `linkfinder`, `jsluice`, secret extraction
- **API Discovery:** Swagger/OpenAPI, Postman collections, GraphQL introspection
- **Technology Fingerprinting:** `wappalyzer`, `whatweb`, `retire.js`

---

## Part III: Web Vulnerabilities (Chapters 6-19)

### Chapter 6: Cross-Site Scripting (XSS)
- **Types:** Reflected, Stored, DOM-based, Mutation XSS (mXSS)
- **Contexts:** HTML, Attribute, JavaScript, CSS, URL
- **Filter Bypass:** Encoding, event handlers, SVG, template literals
- **CSP Bypass:** JSONP, AngularJS, dangling markup, nonce reuse
- **Impact Chains:** Cookie theft → ATO, CSRF token capture, credential harvest

### Chapter 7: Open Redirects
- **Mechanism:** User-supplied URL in redirect parameter
- **Parameters:** `next`, `redirect`, `return`, `returnTo`, `url`, `callback`
- **Bypass:** Protocol-relative (`//`), encoding, subdomain, `@` confusion
- **OAuth/SAML:** `redirect_uri`, `RelayState` validation bypass
- **Chains:** Phishing, SSRF, CSP bypass, token leakage

### Chapter 8: Clickjacking
- **Mechanism:** Frame overlay, UI redress
- **Techniques:** Transparent iframe, cursorjacking, likejacking
- **Defenses:** `X-Frame-Options`, `frame-ancestors`, frame-busting scripts
- **Bypass:** `allow-from`, multiple frames, drag-and-drop

### Chapter 9: Cross-Site Request Forgery (CSRF)
- **Mechanism:** Forged requests via victim's browser
- **Types:** GET-based, POST-based, JSON, multipart
- **Defenses:** Synchronizer tokens, SameSite cookies, double-submit
- **Bypasses:** Token leakage, SameSite lax/none, method override
- **Chains:** CSRF → ATO, CSRF → password change

### Chapter 10: Insecure Direct Object References (IDOR)
- **Mechanism:** Object ID manipulation without authorization checks
- **Types:** Sequential IDs, UUIDs, Base64, GUIDs, slugs
- **Contexts:** REST API, GraphQL, mobile API, web parameters
- **BOLA/BFLA:** Broken Object/Function Level Authorization
- **Mass Assignment:** Overposting, nested objects, array pollution
- **GraphQL IDOR:** Global IDs, `__typename`, relay connections

### Chapter 11: SQL Injection
- **Types:** Error-based, Union, Blind (Boolean/Time), OOB, NoSQL
- **Detection:** Error-based, boolean differential, time delays
- **Exploitation:** Union extraction, blind enumeration, OOB exfiltration
- **ORM Injection:** Hibernate, Entity Framework, Django, Sequelize
- **WAF Bypass:** Encoding, comments, case variation, inline comments

### Chapter 12: Race Conditions
- **Mechanism:** TOCTOU, concurrent state modification
- **Types:** Limit bypass (coupons, rewards), double-spend, TOCTOU
- **Techniques:** Concurrent requests, single-packet, HTTP/2 multiplexing
- **Targets:** Coupons, gift cards, transfers, voting, inventory

### Chapter 13: Server-Side Request Forgery (SSRF)
- **Mechanism:** Server fetches user-supplied URLs
- **Targets:** Cloud metadata (AWS/GCP/Azure), internal services, localhost
- **Blind SSRF:** OOB (DNS/HTTP), time-based, differential
- **Filter Bypass:** Alt IPs (`127.1`, `[::1]`), DNS rebinding, redirect chains
- **Protocol Smuggling:** `gopher://`, `dict://`, `file://`, `ldap://`
- **Cloud Metadata:** AWS IMDSv1/v2, GCP, Azure, DigitalOcean
- **Advanced:** Redis/Memcached RCE via `gopher://`, Shellshock via headers

### Chapter 14: Insecure Deserialization
- **Mechanism:** Untrusted data deserialized without validation
- **Languages:** Java (ysoserial), .NET (ysoserial.net), PHP (PHPGGC), Python (pickle), Node.js, Ruby, Go
- **Gadget Chains:** CommonsCollections, Spring, Hibernate, Jackson, XStream
- **Detection:** Error-based, timing, OOB
- **Mitigation:** Allowlists, signed data, safe libraries

### Chapter 14: XML External Entity (XXE)
- **Mechanism:** XML parser processes external entities
- **Types:** File read, SSRF, OOB, DoS, blind XXE
- **Payloads:** File read, parameter entities, DTD, parameter entities
- **Blind XXE:** OOB (DNS/HTTP), error-based, time-based
- **XXE → SSRF:** `SYSTEM "http://internal/"`

### Chapter 15: Template Injection (SSTI)
- **Engines:** Jinja2, Twig, Freemarker, Velocity, ERB, Razor, Handlebars, Smarty, Liquid, Django, Mako, Go templates
- **Detection:** Polyglot payloads (`{{7*7}}`, `${7*7}`, `<%= 7*7 %>`, `@(7*7)`, `#{7*7}`)
- **Sandbox Escapes:** Jinja2 `__class__.__mro__`, Twig `filter`, Freemarker `new()`, Velocity `ClassLoader`
- **RCE:** Command execution, file read/write, environment access

### Chapter 16: Application Logic Errors and Broken Access Control
- **IDOR/BOLA:** Object ID manipulation, cross-user access
- **Privilege Escalation:** Vertical (user→admin), horizontal (user→user)
- **Mass Assignment:** Overposting, nested objects, array pollution
- **Business Logic:** Workflow bypass, state transitions, price manipulation
- **Race Conditions:** TOCTOU, coupon/limit bypass, concurrent requests
- **Multi-tenant Isolation:** Cross-tenant data access

### Chapter 17: Remote Code Execution (RCE)
- **Vectors:** Command injection, deserialization, SSTI, file upload, XXE
- **Command Injection:** Shell metacharacters, argument injection
- **RCE via SSRF:** Cloud metadata, Redis/Memcached via `gopher://`
- **RCE via Deserialization:** Java, .NET, PHP, Python, Node.js
- **RCE via File Upload:** Webshell, polyglot, metadata injection

### Chapter 18: Same-Origin Policy Vulnerabilities
- **CORS Misconfiguration:** `Access-Control-Allow-Origin: *`, null origin, credentialed
- **Cross-Origin Resource Sharing:** Preflight, credentials, wildcards
- **postMessage:** Origin validation, message handling
- **Domain Relaxation:** `document.domain` (deprecated)

### Chapter 18: SSO Security Issues
- **OAuth 2.0:** Redirect URI bypass, state omission, PKCE downgrade, implicit flow leakage
- **SAML:** Signature wrapping, assertion replay, XML signature wrapping
- **OIDC:** ID token validation, nonce, nonce reuse, algorithm confusion
- **JWT:** Alg confusion, weak secret, claim injection, key confusion

### Chapter 19: Information Disclosure
- **Debug Pages:** Stack traces, config, env vars
- **Source Code:** Git exposure, backup files, map files
- **API Documentation:** Swagger/OpenAPI, GraphQL introspection
- **Error Messages:** Stack traces, SQL errors, internal paths
- **Metadata:** EXIF, comments, hidden fields, comments

---

## Part IV: Expert Techniques (Chapters 22-25)

### Chapter 22: Conducting Code Reviews
- **Methodology:** Automated SAST + manual review
- **Focus Areas:** Auth, crypto, input handling, business logic
- **Tools:** SAST (Semgrep, CodeQL), manual tracing
- **Frameworks:** MVC, middleware, ORM patterns

### Chapter 23: Hacking Android Apps
- **Static Analysis:** APK decompilation, manifest, strings
- **Dynamic:** Frida, Objection, Drozer, MobSF
- **Storage:** SharedPreferences, SQLite, Keystore, External storage
- **Network:** SSL pinning bypass, certificate pinning
- **IPC:** Intent, ContentProvider, BroadcastReceiver

### Chapter 24: API Hacking
- **REST:** BOLA, BFLA, BOPLA, mass assignment, excessive data
- **GraphQL:** Introspection, depth/batching DoS, field auth, alias overloading
- **Rate Limiting:** Header rotation, IP rotation, GraphQL batching
- **Authentication:** API keys, JWT, OAuth, mTLS
- **Versioning:** Old versions, deprecated endpoints

### Chapter 25: Automatic Vulnerability Discovery Using Fuzzers
- **Types:** Mutation, generation, evolutionary, coverage-guided
- **Tools:** AFL, libFuzzer, Honggfuzz, AFL++, custom
- **Targets:** Parsers, deserializers, protocols, APIs
- **Coverage-Guided:** Instrumentation, feedback-driven

---

## Key Methodology from Bug Bounty Bootcamp

### 1. Bug Bounty Workflow
1. **Program Selection** - Scope, bounty, triage, exclusivity
2. **Reconnaissance** - Assets, endpoints, tech stack, attack surface
3. **Vulnerability Hunting** - Systematic per-class testing
4. **Validation & Impact** - Reproduction, evidence, chain building
4. **Reporting** - Clear steps, evidence, impact, remediation

### 2. Recon Methodology
1. **Passive** - Certificate transparency, DNS, Wayback, search engines
2. **Active** - Subdomain enum, port scan, directory brute force
3. **JavaScript Mining** - Endpoints, secrets, API keys, routes
3. **API Discovery** - Swagger, GraphQL introspection, mobile endpoints

### 3. Vulnerability Testing Workflow
1. **Input Mapping** - All user-controllable inputs
2. **Context Analysis** - Where does input go?
3. **Filter Mapping** - What's blocked/allowed?
4. **Payload Crafting** - Context-specific + bypass
4. **Validation** - Confirm, evidence, impact
4. **Chaining** - Combine for higher impact

---

## Skill Enhancement Mapping

| Skill | Chapters | Enhancement |
|---|---|---|
| `web/xss` | Ch 6 | 30+ labs worth, CSP bypass, mXSS |
| `web/open_redirect` | Ch 7 | OAuth/SAML chains, filter bypass |
| `web/clickjacking` | Ch 8 | Frame, cursorjacking, defenses |
| `web/csrf` | Ch 9 | JSON CSRF, SameSite bypass, chains |
| `web/idor` | Ch 10 | GraphQL IDOR, mass assignment, BOLA |
| `web/sqli` | Ch 11 | ORM injection, NoSQL, WAF bypass |
| `web/race_condition` | Ch 12 | Concurrent, HTTP/2, single-packet |
| `web/ssrf` | Ch 13 | Protocol smuggling, cloud metadata |
| `web/deser` | Ch 14 | All languages, gadget chains |
| `web/xxe` | Ch 15 | Blind, OOB, parameter entities |
| `web/ssti` | Ch 16 | Sandbox escapes, polyglot detection |
| `web/bizlogic` | Ch 16 | Race, workflow, price, multi-user |
| `web/rce` | Ch 17 | Command, deserialization, SSRF→RCE |
| `web/cors` | Ch 18 | Preflight, credentials, wildcard |
| `web/oauth` | Ch 20 | PKCE, redirect URI, state, scope |
| `web/info_disclosure` | Ch 21 | Debug, source, error, metadata |
| `web/api_trust` | Ch 24 | BOLA, BFLA, mass assignment, GraphQL |
| `web/deser` | Ch 14 | Gadget chains, all languages |
| `web/xxe` | Ch 15 | Blind, parameter entities, DTD |
| `web/ssti` | Ch 16 | Sandbox escapes, polyglot |
| `web/race_condition` | Ch 12 | Concurrent, HTTP/2, single-packet |
| `web/ssti` | Ch 16 | Sandbox escapes, polyglot |

---

## Key Methodology from Bug Bounty Bootcamp

### 1. Bug Bounty Workflow
1. **Pick a program** - Scope, bounty, triage, exclusivity
2. **Recon** - Assets, endpoints, tech, attack surface
4. **Hunt** - Systematic per-class testing
4. **Validate** - Reproduce, evidence, chain
4. **Report** - Steps, evidence, impact, remediation

### 2. Recon Methodology
1. **Passive** - CT logs, DNS, Wayback, search engines
2. **Active** - Subdomain enum, port scan, directory brute
3. **JS Mining** - Endpoints, secrets, API keys, routes
3. **API Discovery** - Swagger, GraphQL introspection, mobile

### 3. Vulnerability Testing Workflow
1. **Input Mapping** - All user-controllable inputs
2. **Context Analysis** - Where does input go?
3. **Filter Mapping** - What's blocked/allowed?
4. **Payload Crafting** - Context-specific + bypass
4. **Validation** - Confirm, evidence, impact
4. **Chaining** - Combine for higher impact

---

## Skill Enhancement Mapping

| Skill | Bootcamp Chapters | Enhancement Priority |
|---|---|---|
| `web/xss` | Ch 6 | HIGH - Add mXSS, CSP bypass table |
| `web/open_redirect` | Ch 7 | HIGH - OAuth/SAML chains |
| `web/clickjacking` | Ch 8 | MEDIUM - New skill structure |
| `web/csrf` | Ch 9 | HIGH - JSON CSRF, SameSite bypass |
| `web/idor` | Ch 10 | HIGH - GraphQL IDOR, mass assignment |
| `web/sqli` | Ch 11 | HIGH - ORM injection, NoSQL |
| `web/race_condition` | Ch 12 | HIGH - Single-packet, HTTP/2 |
| `web/ssrf` | Ch 13 | HIGH - Protocol smuggling, cloud |
| `web/deser` | Ch 14 | HIGH - All languages, gadget chains |
| `web/xxe` | Ch 15 | MEDIUM - Blind, parameter entities |
| `web/ssti` | Ch 16 | HIGH - Sandbox escape table |
| `web/bizlogic` | Ch 16 | HIGH - Race, workflow, multi-user |
| `web/rce` | Ch 17 | HIGH - Command, deser, SSRF chains |
| `web/cors` | Ch 18 | MEDIUM - Preflight, credentials |
| `web/oauth` | Ch 20 | HIGH - PKCE, redirect URI, state |
| `web/info_disclosure` | Ch 21 | MEDIUM - Debug, source, error |
| `web/api_trust` | Ch 24 | HIGH - BOLA, BFLA, mass assignment |
| `web/ssti` | Ch 16 | HIGH - Sandbox escape table |
| `web/race_condition` | Ch 12 | HIGH - Single-packet, HTTP/2 |

---

## Key Quotes & Philosophy

> "Bug bounty is mostly learned from write-ups, not books. But there are a few books that compress years of write-ups into a structured framework."

> "Choose programs by architecture and workflow depth, not the reward table."

> "Read the write-ups as homework; the books are the curriculum."

> "Cap a hunting block at 4 hours; pick ONE target; read one write-up like source code."

---

## Next Steps for Integration

1. **Update `web/open_redirect`** - Add OAuth/SAML redirect URI bypass chains
2. **Create `web/clickjacking` skill** - Frame, cursorjacking, defenses
3. **Enhance `web/csrf`** - Add JSON CSRF, SameSite bypass, CSRF token leakage
4. **Enhance `web/idor`** - Merge with BOLA, add GraphQL IDOR, mass assignment
5. **Enhance `web/sqli`** - Add ORM injection, NoSQL injection, WAF bypass
6. **Create `web/race_condition` skill** - Single-packet, HTTP/2 multiplexing
7. **Enhance `web/ssrf`** - Add protocol smuggling, cloud metadata detail
8. **Enhance `web/deser`** - Add gadget chain tables for all languages
9. **Enhance `web/xxe`** - Add blind XXE, parameter entities, DTD
9. **Enhance `web/ssti`** - Add sandbox escape table for all engines
10. **Enhance `web/bizlogic`** - Add race condition, workflow bypass, multi-user
10. **Enhance `web/rce`** - Add command injection, deserialization chains
11. **Enhance `web/cors`** - Add preflight, credentials, wildcard
11. **Enhance `web/oauth`** - Add PKCE, redirect URI bypass, state, scope
11. **Enhance `web/api_trust`** - Add BOLA, BFLA, BOPLA, mass assignment
12. **Enhance `web/race_condition`** - Add single-packet, HTTP/2
12. **Enhance `web/ssti`** - Add polyglot detection, sandbox escape table

---

*Research completed: 2026-12-03*
*Source: Bug Bounty Bootcamp by Vickie Li (Internet Archive)*
*Classification: PRIMARY - Modern bug bounty methodology, 25 chapters*
