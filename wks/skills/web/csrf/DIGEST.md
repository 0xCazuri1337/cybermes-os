<!-- GENERATED from db/wks.db — do not edit -->
# Cross-Site Request Forgery

> surface: `web` · CWE: CWE-352 · OWASP: A01:2021
> maturity: **researching** — 18 items, 18 supported, 4 FP rules, 0 chains

A state-changing request is accepted from another origin because the server never proves the request was intentionally initiated.

**Aliases:** csrf, cross site request forgery, xsrf, csrf token bypass

## Signal

- **Detection methodology: enumerate state-changing endpoints, verify CSRF token presence and validation, test SameSite cookie configuration, attempt CSRF exploit**  
  `high_confidence` · score 0.909 · disproved by: False positives: endpoints with CSRF token but scanner misses it, endpoints requiring re-auth, GET requests (should not be state-changing). Must verify actual exploitability.
  sources: <local://csrf-testing> · <local://owasp-csrf-testing> · <local://portswigger-csrf-testing>
- **Detection methodology: enumerate state-changing endpoints, verify CSRF token presence and validation, test SameSite cookie configuration, attempt CSRF exploit**  
  `high_confidence` · score 0.909 · disproved by: False positives: endpoints with CSRF token but scanner misses it, endpoints requiring re-auth, GET requests (should not be state-changing). Must verify actual exploitability.
  sources: <local://csrf-testing> · <local://owasp-csrf-testing> · <local://portswigger-csrf-testing>

## Technique

- **Cross-Site Request Forgery forces authenticated user to execute unwanted state-changing action**  
  `high_confidence` · score 0.945 · disproved by: CSRF tokens (synchronizer pattern) validated server-side. SameSite cookies (Lax/Strict) prevent cross-site sends. Double-submit cookie pattern. Custom request headers (X-Requested-With) validated. Re-authentication for sensitive actions.
  sources: <local://mitre-t1556-002> · <local://owasp-csrf> · <local://portswigger-csrf>
- **Cross-Site Request Forgery forces authenticated user to execute unwanted state-changing action**  
  `high_confidence` · score 0.945 · disproved by: CSRF tokens (synchronizer pattern) validated server-side. SameSite cookies (Lax/Strict) prevent cross-site sends. Double-submit cookie pattern. Custom request headers (X-Requested-With) validated. Re-authentication for sensitive actions.
  sources: <local://mitre-t1556-002> · <local://owasp-csrf> · <local://portswigger-csrf>
- **CSRF token leakage via Referer header, URL parameters, or CORS misconfiguration enables CSRF bypass**  
  `high_confidence` · score 0.909 · disproved by: Token in POST body or custom header (not URL). Referrer-Policy: strict-origin-when-cross-origin. CORS properly configured. High-entropy tokens. Token rotation per request/session.
  sources: <local://cors-csrf-token-leak> · <local://csrf-token-leak> · <local://owasp-csrf-token-exposure>
- **CSRF token leakage via Referer header, URL parameters, or CORS misconfiguration enables CSRF bypass**  
  `high_confidence` · score 0.909 · disproved by: Token in POST body or custom header (not URL). Referrer-Policy: strict-origin-when-cross-origin. CORS properly configured. High-entropy tokens. Token rotation per request/session.
  sources: <local://cors-csrf-token-leak> · <local://csrf-token-leak> · <local://owasp-csrf-token-exposure>
- **CSRF via JSON content-type (application/json) using fetch() with credentials: include**  
  `high_confidence` · score 0.8815 · disproved by: CSRF token in JSON body or custom header. SameSite cookies. CORS not allowing credentials from arbitrary origins. Preflight validation (but text/plain bypasses).
  sources: <local://json-csrf> · <local://owasp-csrf-json> · <local://portswigger-json-csrf>
- **CSRF via JSON content-type (application/json) using fetch() with credentials: include**  
  `high_confidence` · score 0.8815 · disproved by: CSRF token in JSON body or custom header. SameSite cookies. CORS not allowing credentials from arbitrary origins. Preflight validation (but text/plain bypasses).
  sources: <local://json-csrf> · <local://owasp-csrf-json> · <local://portswigger-json-csrf>
- **Login CSRF forces victim to log into attacker's account, enabling session fixation and data disclosure**  
  `high_confidence` · score 0.8265 · disproved by: CSRF token on login form. SameSite=Lax on session cookie (blocks cross-site POST but not top-level navigation). Re-authentication for sensitive actions.
  sources: <local://login-csrf> · <local://owasp-login-csrf> · <local://portswigger-login-csrf>
- **Login CSRF forces victim to log into attacker's account, enabling session fixation and data disclosure**  
  `high_confidence` · score 0.8265 · disproved by: CSRF token on login form. SameSite=Lax on session cookie (blocks cross-site POST but not top-level navigation). Re-authentication for sensitive actions.
  sources: <local://login-csrf> · <local://owasp-login-csrf> · <local://portswigger-login-csrf>

## Fp Rule

- **False positive: SameSite=Lax cookies provide CSRF protection for most cross-site requests**  
  `high_confidence` · score 0.782 · disproved by: N/A - false positive rule.
  sources: <local://mdn-samesite> · <local://samesite-lax-default> · <local://samesite-protection>
- **False positive: SameSite=Lax cookies provide CSRF protection for most cross-site requests**  
  `high_confidence` · score 0.782 · disproved by: N/A - false positive rule.
  sources: <local://mdn-samesite> · <local://samesite-lax-default> · <local://samesite-protection>
- **False positive: GET request used for state-changing action - violates HTTP semantics but not CSRF per se**  
  `high_confidence` · score 0.7545 · disproved by: N/A - false positive rule.
  sources: <local://get-state-change-fp> · <local://http-method-semantics> · <local://rfc7231-safe>
- **False positive: GET request used for state-changing action - violates HTTP semantics but not CSRF per se**  
  `high_confidence` · score 0.7545 · disproved by: N/A - false positive rule.
  sources: <local://get-state-change-fp> · <local://http-method-semantics> · <local://rfc7231-safe>

## Chain Link

- **CSRF chains with XSS when XSS can read CSRF token or perform action directly**  
  `high_confidence` · score 0.9175 · disproved by: CSP preventing XSS execution. HttpOnly cookies (but XSS can still fetch). XSS fix breaks chain at source.
  sources: <local://owasp-xss-csrf-chain> · <local://portswigger-xss-csrf> · <local://xss-bypass-csrf>
- **CSRF chains with XSS when XSS can read CSRF token or perform action directly**  
  `high_confidence` · score 0.9175 · disproved by: CSP preventing XSS execution. HttpOnly cookies (but XSS can still fetch). XSS fix breaks chain at source.
  sources: <local://owasp-xss-csrf-chain> · <local://portswigger-xss-csrf> · <local://xss-bypass-csrf>
- **CSRF chains with clickjacking when action requires single click and page is framable**  
  `high_confidence` · score 0.8265 · disproved by: CSRF token breaks CSRF but not clickjacking. X-Frame-Options breaks clickjacking but not CSRF. Both needed.
  sources: <local://csrf-clickjacking> · <local://owasp-clickjacking-csrf> · <local://portswigger-clickjacking-csrf>
- **CSRF chains with clickjacking when action requires single click and page is framable**  
  `high_confidence` · score 0.8265 · disproved by: CSRF token breaks CSRF but not clickjacking. X-Frame-Options breaks clickjacking but not CSRF. Both needed.
  sources: <local://csrf-clickjacking> · <local://owasp-clickjacking-csrf> · <local://portswigger-clickjacking-csrf>

## Known gaps

Not yet satisfied: `chain`, `skill`
