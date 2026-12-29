# Methodology — CORS Misconfiguration

> Derived from 9 verified items. Regenerate with `python -m wks.methodgen --class cors --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** The cross-origin policy grants a foreign origin more access than intended.

**References.** CWE-942 · A05:2021

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Reconnaissance signals

_What to look for while mapping the surface, and where each signal tells you the rest of the procedure is worth running._

**Detection methodology: scan all endpoints for ACAO reflection, ACAC: true, null origin trust, wildcard subdomains; test credentialed cross-origin access**

Systematic CORS detection: 1) Crawl API endpoints (OpenAPI, manual, JS analysis). 2) For each endpoint, send OPTIONS and GET with test origins: https://evil.com, null, https://sub.example.com (wildcard test). 3) Check response headers: ACAO, ACAC, ACAM (Max-Age), ACAH (Allow-Headers), ACAM (Allow-Methods). 4) If ACAO reflects test origin AND ACAC: true -> vulnerable. 5) If ACAO: null AND ACAC: true -> vulnerable. 6) If ACAO: *.example.com -> check subdomain takeover. 7) For vulnerable endpoints, test actual credentialed fetch from attacker origin. Tools: corscanner, corsy, nuclei cors templates, custom scripts.

- *Disproof:* False positives: ACAO reflection without ACAC: true, ACAO: * without ACAC: true, endpoints returning no sensitive data. Must verify credentialed access and data sensitivity.
- *Evidence:* high_confidence — [cors-scanner](local://cors-scanner); [cors-testing-methodology](local://cors-testing-methodology); [nuclei-cors](local://nuclei-cors)

## 2. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**CORS misconfiguration reflecting arbitrary Origin header with Access-Control-Allow-Credentials: true enables cross-origin data theft**

Classic CORS misconfiguration: server reflects request Origin header in Access-Control-Allow-Origin response header AND sets Access-Control-Allow-Credentials: true. Attacker hosts malicious page, makes credentialed request to victim's API (with victim's cookies), reads response via JavaScript. Requirements: 1) ACAO reflects Origin (not *). 2) ACAC: true. 3) Sensitive endpoint returns user data. 4) Victim authenticated. Testing: send request with Origin: https://evil.com, check response for ACAO: https://evil.com and ACAC: true. Make credentialed fetch from evil.com, verify response readable. Tools: corscanner, nuclei cors templates, custom curl.

- *Disproof:* ACAO: * with ACAC: true is invalid (browsers reject). ACAO: specific origin without ACAC: true prevents credentialed access. Proper allowlist of trusted origins. Vary: Origin header prevents cache issues.
- *Evidence:* high_confidence — [mdn-cors-credentials](local://mdn-cors-credentials); [owasp-cors-testing](local://owasp-cors-testing); [portswigger-cors](local://portswigger-cors)

**CORS policy trusting 'null' Origin allows exploitation via sandboxed iframes or local files**

Some CORS implementations allow Origin: null in allowlist. Origin: null occurs in: sandboxed iframes (sandbox attribute without allow-same-origin), local file:// URLs, redirects from data: URLs, opaque origins. Attacker creates sandboxed iframe (<iframe sandbox='allow-scripts' srcdoc='...'>), makes credentialed request to target, Origin sent as 'null'. If server allows null, response readable. Testing: send request with Origin: null header (via curl -H 'Origin: null'), check ACAO: null and ACAC: true. Create sandboxed iframe test page, verify data theft.

- *Disproof:* Modern browsers restrict null origin in many contexts. Server should not include null in allowlist. ACAC: false prevents credentialed access even with null allow.
- *Evidence:* high_confidence — [cors-null-origin-vuln](local://cors-null-origin-vuln); [mdn-origin-header](local://mdn-origin-header); [null-origin-cors](local://null-origin-cors)

**Overpermissive subdomain wildcard (e.g., *.example.com) allows compromise via subdomain takeover**

CORS policy allowing *.example.com trusts all subdomains. If any subdomain is vulnerable to takeover (dangling DNS, expired cloud service), attacker takes over subdomain, hosts malicious page, makes credentialed requests to main API. Chain: subdomain takeover -> CORS trust -> data theft. Testing: check CORS policy for wildcard subdomain, enumerate subdomains for takeover, verify credentialed access from taken-over subdomain. Impact: Single subdomain takeover = full API access.

- *Disproof:* Explicit allowlist of specific subdomains only. No wildcard for credentialed endpoints. Regular subdomain enumeration and monitoring.
- *Evidence:* high_confidence — [cors-subdomain-wildcard](local://cors-subdomain-wildcard); [subdomain-cors-chain](local://subdomain-cors-chain); [subdomain-takeover-api](local://subdomain-takeover-api)

**Preflight response caching (Access-Control-Max-Age) can be poisoned to allow future malicious origins**

Preflight responses (OPTIONS) can be cached via Access-Control-Max-Age. If attacker can influence preflight response (e.g., via cache poisoning on OPTIONS endpoint), they can cache permissive CORS headers. Subsequent requests from malicious origin use cached preflight, bypassing same-origin check. Requires: OPTIONS endpoint cacheable, attacker can poison cache, victim makes request during cache lifetime. Rare but theoretical.

- *Disproof:* OPTIONS responses typically not cached by browsers for cross-origin. Cache-Control: no-store on OPTIONS. Short Max-Age. Cache key includes Origin.
- *Evidence:* high_confidence — [cors-preflight-cache](local://cors-preflight-cache); [options-caching](local://options-caching); [preflight-cache-security](local://preflight-cache-security)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 3. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**False positive: ACAO reflects Origin but Access-Control-Allow-Credentials is false or absent**

Reflecting Origin in ACAO without ACAC: true only allows unauthenticated cross-origin reads. No cookies/credentials sent, so no user-specific data accessible. Verification: check ACAC header. If false/absent, only public data at risk. Not a vulnerability unless endpoint returns sensitive data without authentication (separate issue).

- *Disproof:* N/A - false positive rule.
- *Evidence:* high_confidence — [acac-false-positive](local://acac-false-positive); [cors-cred-req](local://cors-cred-req); [cors-without-credentials](local://cors-without-credentials)

**False positive: Public API intentionally allows cross-origin access (ACAO: *, ACAC: false)**

Public APIs (weather, maps, CDN, public data) intentionally set ACAO: * and ACAC: false. This is correct configuration for public resources. Verification: confirm endpoint requires no authentication, returns only public data, no user-specific content. If authenticated/user-specific, ACAO: * is misconfiguration.

- *Disproof:* N/A - false positive rule.
- *Evidence:* high_confidence — [intentional-cors-permissive](local://intentional-cors-permissive); [public-api-cors](local://public-api-cors); [public-api-security](local://public-api-security)

## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 4. Chaining

_How this class escalates when combined with others. Each step is anchored to a promoted item._

**CORS misconfiguration chains with CSRF when credentialed requests allowed but state-changing endpoints lack CSRF tokens**

CORS + CSRF chain: 1) CORS misconfiguration allows credentialed cross-origin reads (ACAO reflects origin, ACAC: true). 2) State-changing endpoint (POST/PUT/DELETE) lacks CSRF token. 3) Attacker reads CSRF token via CORS (if in response body) OR forges request directly (no token needed). 4) Victim visits attacker page, forged request sent with victim's cookies. Impact: Account takeover, data modification. Note: CORS alone doesn't enable CSRF (browser sends cookies anyway), but CORS allows READING response to extract tokens.

- *Disproof:* CSRF tokens on all state-changing endpoints break chain. SameSite cookies (Lax/Strict) prevent cross-site request sending. CORS misconfiguration alone doesn't create CSRF.
- *Evidence:* high_confidence — [cors-csrf-chain](local://cors-csrf-chain); [cors-enabled-csrf](local://cors-enabled-csrf); [csrf-token-extraction-cors](local://csrf-token-extraction-cors)

**CORS misconfiguration chains with XSS when attacker can read responses containing XSS payloads or inject via allowed headers**

CORS + XSS chain: 1) CORS allows credentialed cross-origin read. 2) Endpoint reflects user input (XSS) in response body. 3) Attacker reads victim's personalized response via CORS, extracts XSS payload or session data. 4) Or: CORS allows custom headers (Access-Control-Allow-Headers: *) enabling header-based XSS injection. Chain: CORS read -> data exfiltration or XSS delivery. Requires: CORS misconfig + XSS vector in same endpoint.

- *Disproof:* CSP blocking inline scripts prevents XSS execution. Sanitization breaks XSS. Proper CORS breaks read capability.
- *Evidence:* high_confidence — [cors-xss-chain](local://cors-xss-chain); [cors-xss-exfil](local://cors-xss-exfil); [xss-cors-header](local://xss-cors-header)

## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Validation, Known bypasses, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
