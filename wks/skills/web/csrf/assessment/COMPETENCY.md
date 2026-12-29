# Methodology — Cross-Site Request Forgery

> Derived from 18 verified items. Regenerate with `python -m wks.methodgen --class csrf --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** A state-changing request is accepted from another origin because the server never proves the request was intentionally initiated.

**References.** CWE-352 · A01:2021

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Reconnaissance signals

_What to look for while mapping the surface, and where each signal tells you the rest of the procedure is worth running._

**Detection methodology: enumerate state-changing endpoints, verify CSRF token presence and validation, test SameSite cookie configuration, attempt CSRF exploit**

Systematic CSRF detection: 1) Crawl application, identify all state-changing endpoints (POST/PUT/DELETE/PATCH). 2) For each, check: CSRF token in form/header, token validation server-side (submit without token), SameSite cookie attribute (Lax/Strict/None). 3) Test exploit: create PoC page auto-submitting request, verify action executes. 4) Check token quality: entropy, per-request vs per-session, tied to session. 5) Check Referrer-Policy. 6) Test JSON endpoints with fetch(). Tools: Burp CSRF scanner, custom scripts, OWASP CSRFTester.

- *Disproof:* False positives: endpoints with CSRF token but scanner misses it, endpoints requiring re-auth, GET requests (should not be state-changing). Must verify actual exploitability.
- *Evidence:* high_confidence — [csrf-testing](local://csrf-testing); [owasp-csrf-testing](local://owasp-csrf-testing); [portswigger-csrf-testing](local://portswigger-csrf-testing)

**Detection methodology: enumerate state-changing endpoints, verify CSRF token presence and validation, test SameSite cookie configuration, attempt CSRF exploit**

Systematic CSRF detection: 1) Crawl application, identify all state-changing endpoints (POST/PUT/DELETE/PATCH). 2) For each, check: CSRF token in form/header, token validation server-side (submit without token), SameSite cookie attribute (Lax/Strict/None). 3) Test exploit: create PoC page auto-submitting request, verify action executes. 4) Check token quality: entropy, per-request vs per-session, tied to session. 5) Check Referrer-Policy. 6) Test JSON endpoints with fetch(). Tools: Burp CSRF scanner, custom scripts, OWASP CSRFTester.

- *Disproof:* False positives: endpoints with CSRF token but scanner misses it, endpoints requiring re-auth, GET requests (should not be state-changing). Must verify actual exploitability.
- *Evidence:* high_confidence — [csrf-testing](local://csrf-testing); [owasp-csrf-testing](local://owasp-csrf-testing); [portswigger-csrf-testing](local://portswigger-csrf-testing)

## 2. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Cross-Site Request Forgery forces authenticated user to execute unwanted state-changing action**

Classic CSRF: attacker crafts malicious page with auto-submitting form or fetch() to victim's application. Victim visits page while authenticated, browser sends request with victim's cookies, application processes as legitimate user action. Target actions: change password, change email, transfer funds, delete account, add admin user, change settings. Requirements: 1) State-changing action (POST/PUT/DELETE). 2) No CSRF token or token not validated. 3) Predictable parameters. 4) Victim authenticated. Testing: identify state-changing endpoints, check for CSRF token in form/header, create test page auto-submitting request, verify action executes. Tools: CSRF PoC generator, Burp CSRF PoC.

- *Disproof:* CSRF tokens (synchronizer pattern) validated server-side. SameSite cookies (Lax/Strict) prevent cross-site sends. Double-submit cookie pattern. Custom request headers (X-Requested-With) validated. Re-authentication for sensitive actions.
- *Evidence:* high_confidence — [mitre-t1556-002](local://mitre-t1556-002); [owasp-csrf](local://owasp-csrf); [portswigger-csrf](local://portswigger-csrf)

**Cross-Site Request Forgery forces authenticated user to execute unwanted state-changing action**

Classic CSRF: attacker crafts malicious page with auto-submitting form or fetch() to victim's application. Victim visits page while authenticated, browser sends request with victim's cookies, application processes as legitimate user action. Target actions: change password, change email, transfer funds, delete account, add admin user, change settings. Requirements: 1) State-changing action (POST/PUT/DELETE). 2) No CSRF token or token not validated. 3) Predictable parameters. 4) Victim authenticated. Testing: identify state-changing endpoints, check for CSRF token in form/header, create test page auto-submitting request, verify action executes. Tools: CSRF PoC generator, Burp CSRF PoC.

- *Disproof:* CSRF tokens (synchronizer pattern) validated server-side. SameSite cookies (Lax/Strict) prevent cross-site sends. Double-submit cookie pattern. Custom request headers (X-Requested-With) validated. Re-authentication for sensitive actions.
- *Evidence:* high_confidence — [mitre-t1556-002](local://mitre-t1556-002); [owasp-csrf](local://owasp-csrf); [portswigger-csrf](local://portswigger-csrf)

**CSRF token leakage via Referer header, URL parameters, or CORS misconfiguration enables CSRF bypass**

CSRF token exposure vectors: 1) Referer header: token in URL query string leaked to external links/resources. 2) URL parameters: token in GET request URL logged in server logs, browser history, Referer. 3) CORS misconfiguration: attacker reads token via cross-origin read (ACAO reflects origin, ACAC: true). 4) XSS: attacker reads token from DOM. 5) Predictable tokens: weak generation (timestamp, user ID). Testing: check token transmission method, verify not in URL, check Referer policy, test CORS on token endpoint, assess entropy.

- *Disproof:* Token in POST body or custom header (not URL). Referrer-Policy: strict-origin-when-cross-origin. CORS properly configured. High-entropy tokens. Token rotation per request/session.
- *Evidence:* high_confidence — [cors-csrf-token-leak](local://cors-csrf-token-leak); [csrf-token-leak](local://csrf-token-leak); [owasp-csrf-token-exposure](local://owasp-csrf-token-exposure)

**CSRF token leakage via Referer header, URL parameters, or CORS misconfiguration enables CSRF bypass**

CSRF token exposure vectors: 1) Referer header: token in URL query string leaked to external links/resources. 2) URL parameters: token in GET request URL logged in server logs, browser history, Referer. 3) CORS misconfiguration: attacker reads token via cross-origin read (ACAO reflects origin, ACAC: true). 4) XSS: attacker reads token from DOM. 5) Predictable tokens: weak generation (timestamp, user ID). Testing: check token transmission method, verify not in URL, check Referer policy, test CORS on token endpoint, assess entropy.

- *Disproof:* Token in POST body or custom header (not URL). Referrer-Policy: strict-origin-when-cross-origin. CORS properly configured. High-entropy tokens. Token rotation per request/session.
- *Evidence:* high_confidence — [cors-csrf-token-leak](local://cors-csrf-token-leak); [csrf-token-leak](local://csrf-token-leak); [owasp-csrf-token-exposure](local://owasp-csrf-token-exposure)

**CSRF via JSON content-type (application/json) using fetch() with credentials: include**

Modern CSRF: APIs accepting application/json. fetch() with credentials: 'include' sends cookies cross-origin. Preflight (OPTIONS) required for non-simple requests (application/json). If server allows Origin and doesn't validate CSRF token, vulnerable. Bypass: text/plain content-type (simple request, no preflight) with JSON body. Testing: find API endpoints accepting JSON, check CORS + CSRF token, craft fetch() with credentials:include, verify execution. Content-Type: text/plain;charset=UTF-8 bypasses preflight.

- *Disproof:* CSRF token in JSON body or custom header. SameSite cookies. CORS not allowing credentials from arbitrary origins. Preflight validation (but text/plain bypasses).
- *Evidence:* high_confidence — [json-csrf](local://json-csrf); [owasp-csrf-json](local://owasp-csrf-json); [portswigger-json-csrf](local://portswigger-json-csrf)

**CSRF via JSON content-type (application/json) using fetch() with credentials: include**

Modern CSRF: APIs accepting application/json. fetch() with credentials: 'include' sends cookies cross-origin. Preflight (OPTIONS) required for non-simple requests (application/json). If server allows Origin and doesn't validate CSRF token, vulnerable. Bypass: text/plain content-type (simple request, no preflight) with JSON body. Testing: find API endpoints accepting JSON, check CORS + CSRF token, craft fetch() with credentials:include, verify execution. Content-Type: text/plain;charset=UTF-8 bypasses preflight.

- *Disproof:* CSRF token in JSON body or custom header. SameSite cookies. CORS not allowing credentials from arbitrary origins. Preflight validation (but text/plain bypasses).
- *Evidence:* high_confidence — [json-csrf](local://json-csrf); [owasp-csrf-json](local://owasp-csrf-json); [portswigger-json-csrf](local://portswigger-json-csrf)

**Login CSRF forces victim to log into attacker's account, enabling session fixation and data disclosure**

Login CSRF: attacker crafts form submitting to /login with attacker's credentials. Victim submits, logs in as attacker. Attacker then: 1) Knows victim's activity in attacker's account (search history, saved items). 2) If application stores sensitive data per-user, attacker accesses victim's data via shared account. 3) Chain with stored XSS in account. Testing: create form with attacker's username/password, auto-submit, verify victim logged in as attacker. Requirements: login form lacks CSRF token, attacker has valid account.

- *Disproof:* CSRF token on login form. SameSite=Lax on session cookie (blocks cross-site POST but not top-level navigation). Re-authentication for sensitive actions.
- *Evidence:* high_confidence — [login-csrf](local://login-csrf); [owasp-login-csrf](local://owasp-login-csrf); [portswigger-login-csrf](local://portswigger-login-csrf)

**Login CSRF forces victim to log into attacker's account, enabling session fixation and data disclosure**

Login CSRF: attacker crafts form submitting to /login with attacker's credentials. Victim submits, logs in as attacker. Attacker then: 1) Knows victim's activity in attacker's account (search history, saved items). 2) If application stores sensitive data per-user, attacker accesses victim's data via shared account. 3) Chain with stored XSS in account. Testing: create form with attacker's username/password, auto-submit, verify victim logged in as attacker. Requirements: login form lacks CSRF token, attacker has valid account.

- *Disproof:* CSRF token on login form. SameSite=Lax on session cookie (blocks cross-site POST but not top-level navigation). Re-authentication for sensitive actions.
- *Evidence:* high_confidence — [login-csrf](local://login-csrf); [owasp-login-csrf](local://owasp-login-csrf); [portswigger-login-csrf](local://portswigger-login-csrf)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 3. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**False positive: SameSite=Lax cookies provide CSRF protection for most cross-site requests**

SameSite=Lax (default in modern browsers) blocks cookies on cross-site POST requests (subresource, form submit). Allows cookies on top-level navigation (link click). CSRF via form submit/fetch blocked. Only vulnerable: top-level navigation to state-changing endpoint (rare) or SameSite=None. Verification: check cookie SameSite attribute. If Lax/Strict and no SameSite=None, cross-site CSRF via form/fetch blocked.

- *Disproof:* N/A - false positive rule.
- *Evidence:* high_confidence — [mdn-samesite](local://mdn-samesite); [samesite-lax-default](local://samesite-lax-default); [samesite-protection](local://samesite-protection)

**False positive: SameSite=Lax cookies provide CSRF protection for most cross-site requests**

SameSite=Lax (default in modern browsers) blocks cookies on cross-site POST requests (subresource, form submit). Allows cookies on top-level navigation (link click). CSRF via form submit/fetch blocked. Only vulnerable: top-level navigation to state-changing endpoint (rare) or SameSite=None. Verification: check cookie SameSite attribute. If Lax/Strict and no SameSite=None, cross-site CSRF via form/fetch blocked.

- *Disproof:* N/A - false positive rule.
- *Evidence:* high_confidence — [mdn-samesite](local://mdn-samesite); [samesite-lax-default](local://samesite-lax-default); [samesite-protection](local://samesite-protection)

**False positive: GET request used for state-changing action - violates HTTP semantics but not CSRF per se**

GET requests with side effects (delete, modify) are HTTP semantic violations. They are trivially exploitable via <img src=...> but the root cause is using GET for state change, not missing CSRF token. CSRF tokens are for POST/PUT/DELETE. Verification: check if state-changing action uses GET. If so, fix HTTP method, not add CSRF token to GET.

- *Disproof:* N/A - false positive rule.
- *Evidence:* high_confidence — [get-state-change-fp](local://get-state-change-fp); [http-method-semantics](local://http-method-semantics); [rfc7231-safe](local://rfc7231-safe)

**False positive: GET request used for state-changing action - violates HTTP semantics but not CSRF per se**

GET requests with side effects (delete, modify) are HTTP semantic violations. They are trivially exploitable via <img src=...> but the root cause is using GET for state change, not missing CSRF token. CSRF tokens are for POST/PUT/DELETE. Verification: check if state-changing action uses GET. If so, fix HTTP method, not add CSRF token to GET.

- *Disproof:* N/A - false positive rule.
- *Evidence:* high_confidence — [get-state-change-fp](local://get-state-change-fp); [http-method-semantics](local://http-method-semantics); [rfc7231-safe](local://rfc7231-safe)

## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 4. Chaining

_How this class escalates when combined with others. Each step is anchored to a promoted item._

**CSRF chains with XSS when XSS can read CSRF token or perform action directly**

CSRF + XSS chain: 1) XSS on any page -> read CSRF token from DOM/meta/form -> use in forged request. 2) XSS -> direct fetch() to state-changing endpoint (same origin, cookies sent automatically). 3) Stored XSS on high-traffic page -> mass CSRF. 4) Self-XSS + CSRF -> escalate self-XSS to account takeover. XSS bypasses all CSRF defenses (SameSite, tokens, custom headers) because it executes in victim's origin.

- *Disproof:* CSP preventing XSS execution. HttpOnly cookies (but XSS can still fetch). XSS fix breaks chain at source.
- *Evidence:* high_confidence — [owasp-xss-csrf-chain](local://owasp-xss-csrf-chain); [portswigger-xss-csrf](local://portswigger-xss-csrf); [xss-bypass-csrf](local://xss-bypass-csrf)

**CSRF chains with XSS when XSS can read CSRF token or perform action directly**

CSRF + XSS chain: 1) XSS on any page -> read CSRF token from DOM/meta/form -> use in forged request. 2) XSS -> direct fetch() to state-changing endpoint (same origin, cookies sent automatically). 3) Stored XSS on high-traffic page -> mass CSRF. 4) Self-XSS + CSRF -> escalate self-XSS to account takeover. XSS bypasses all CSRF defenses (SameSite, tokens, custom headers) because it executes in victim's origin.

- *Disproof:* CSP preventing XSS execution. HttpOnly cookies (but XSS can still fetch). XSS fix breaks chain at source.
- *Evidence:* high_confidence — [owasp-xss-csrf-chain](local://owasp-xss-csrf-chain); [portswigger-xss-csrf](local://portswigger-xss-csrf); [xss-bypass-csrf](local://xss-bypass-csrf)

**CSRF chains with clickjacking when action requires single click and page is framable**

CSRF + Clickjacking chain: 1) State-changing action lacks CSRF token. 2) Page allows framing (no X-Frame-Options, permissive CSP). 3) Attacker frames page, overlays transparent button on sensitive action. 4) Victim clicks, action executes with victim's cookies. Clickjacking provides visual deception; missing CSRF token allows execution. If CSRF token present but page framable, clickjacking still works (token included in victim's request).

- *Disproof:* CSRF token breaks CSRF but not clickjacking. X-Frame-Options breaks clickjacking but not CSRF. Both needed.
- *Evidence:* high_confidence — [csrf-clickjacking](local://csrf-clickjacking); [owasp-clickjacking-csrf](local://owasp-clickjacking-csrf); [portswigger-clickjacking-csrf](local://portswigger-clickjacking-csrf)

**CSRF chains with clickjacking when action requires single click and page is framable**

CSRF + Clickjacking chain: 1) State-changing action lacks CSRF token. 2) Page allows framing (no X-Frame-Options, permissive CSP). 3) Attacker frames page, overlays transparent button on sensitive action. 4) Victim clicks, action executes with victim's cookies. Clickjacking provides visual deception; missing CSRF token allows execution. If CSRF token present but page framable, clickjacking still works (token included in victim's request).

- *Disproof:* CSRF token breaks CSRF but not clickjacking. X-Frame-Options breaks clickjacking but not CSRF. Both needed.
- *Evidence:* high_confidence — [csrf-clickjacking](local://csrf-clickjacking); [owasp-clickjacking-csrf](local://owasp-clickjacking-csrf); [portswigger-clickjacking-csrf](local://portswigger-clickjacking-csrf)

## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Validation, Known bypasses, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
