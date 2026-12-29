<!-- GENERATED from db/wks.db — do not edit -->
# Open Redirect

> surface: `web` · CWE: 601 · OWASP: A01:2021
> maturity: **researching** — 14 items, 14 supported, 0 FP rules, 0 chains

A redirect target is not constrained to a trusted destination.

**Aliases:** open redirect, unvalidated redirect, redirect uri validation

## Technique

- **OAuth/OIDC flows with open redirect in authorization endpoint enable authorization code theft via redirect_uri manipulation to attacker-controlled domain**  
  `high_confidence` · score 0.9175 · disproved by: No open redirects on authorization endpoint, strict allowlist validation before any redirect, code never lands in attacker domain
  sources: <local://auth-server-redirect-validation> · <local://cve-2023-oauth-auth-redirect> · <local://oauth-auth-server-open-redirect> · <local://oauth-fragment-code-theft> · <local://portswigger-oauth-auth-endpoint>
- **Open redirect chaining with SSRF, XSS, and OAuth token theft for higher impact**  
  `high_confidence` · score 0.89 · disproved by: Block internal IPs, CSP blocks javascript:/data:, strict redirect_uri validation, SameSite cookies, Referrer-Policy
  sources: <local://csp-referrer> · <local://cve-2021-34527> · <local://oauth-token-theft-redirect> · <local://portswigger-redirect-chain> · <local://ssrf-open-redirect>
- **Open redirect chaining with SSRF, XSS, and OAuth token theft for higher impact**  
  `high_confidence` · score 0.89 · disproved by: Block internal IPs, CSP blocks javascript:/data:, strict redirect_uri validation, SameSite cookies, Referrer-Policy
  sources: <local://csp-referrer> · <local://cve-2021-34527> · <local://oauth-token-theft-redirect> · <local://portswigger-redirect-chain> · <local://ssrf-open-redirect>
- **OAuth/OIDC redirect_uri validation flaws: wildcard matching, subdomain matching, path traversal in redirect_uri parameter**  
  `high_confidence` · score 0.89 · disproved by: Exact redirect URI match, pre-registered allowlist, no wildcards, validate state, PKCE mandatory
  sources: <local://auth-server-redirect-validation> · <local://cve-2020-11065> · <local://cve-2023-oauth-auth-redirect> · <local://oauth-auth-server-open-redirect> · <local://oauth-fragment-code-theft> · <local://oauth-security-bcp> · <local://portswigger-oauth-auth-endpoint> · <local://portswigger-oauth-redirect> · <local://rfc6749> · <local://rfc6819>
- **Open Redirect vulnerability allows attackers to redirect users to arbitrary external domains via user-controlled redirect parameters**  
  `high_confidence` · score 0.854 · disproved by: Redirect allowlist enforced with exact matching, relative redirects only, user-supplied redirect parameters validated against allowlist
  sources: <local://hackerone-open-redirect> · <local://mitre-t1566-002> · <local://owasp-open-redirect> · <local://owasp-redirect-cheatsheet> · <local://portswigger-open-redirect>
- **Open Redirect vulnerability allows attackers to redirect users to arbitrary external domains via user-controlled redirect parameters**  
  `high_confidence` · score 0.854 · disproved by: Redirect allowlist enforced with exact matching, relative redirects only, user-supplied redirect parameters validated against allowlist
  sources: <local://hackerone-open-redirect> · <local://mitre-t1566-002> · <local://owasp-open-redirect> · <local://owasp-redirect-cheatsheet> · <local://portswigger-open-redirect>
- **Open Redirect technique from www.bugbountyhunter.com**  
  `high_confidence` · score 0.854 · disproved by: Redirect allowlist enforced, relative redirects only, user-supplied redirect parameters validated
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html> · <https://owasp.org/www-community/attacks/Open_redirect> · <https://owasp.org/www-community/attacks/open_redirect> · <https://portswigger.net/web-security/open-redirection> · <https://www.bugbountyhunter.com/> · <local://tool_output>
- **Open Redirect whitelist bypass: substring matching, subdomain matching, and path traversal in redirect destination**  
  `high_confidence` · score 0.835 · disproved by: Exact host match enforced, no wildcards, validate parsed URL host, reject encoded/relative URLs
  sources: <local://cve-2020-11065> · <local://hackerone-whitelist> · <local://owasp-redirect-cheatsheet> · <local://portswigger-whitelist> · <local://rfc3986>
- **Open Redirect whitelist bypass: substring matching, subdomain matching, and path traversal in redirect destination**  
  `high_confidence` · score 0.835 · disproved by: Exact host match enforced, no wildcards, validate parsed URL host, reject encoded/relative URLs
  sources: <local://cve-2020-11065> · <local://hackerone-whitelist> · <local://owasp-redirect-cheatsheet> · <local://portswigger-whitelist> · <local://rfc3986>
- **Open Redirect technique from biscuitsecurity.gitbook.io**  
  `high_confidence` · score 0.8265 · disproved by: Redirect allowlist enforced, relative redirects only, user-supplied redirect parameters validated
  sources: <https://biscuitsecurity.gitbook.io/> · <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html> · <https://datatracker.ietf.org/doc/html/rfc6749#section-3.1.2> · <local://tool_output>
- **Header-based open redirects: Location, Refresh, and other HTTP response headers with user-controlled values**  
  `high_confidence` · score 0.818 · disproved by: Never use user-controlled headers for redirect destinations, validate Host header, static redirect targets
  sources: <local://cve-2021-41773> · <local://header-redirect> · <local://host-header-poisoning> · <local://portswigger-header-redirect> · <local://referer-redirect>
- **Header-based open redirects: Location, Refresh, and other HTTP response headers with user-controlled values**  
  `high_confidence` · score 0.818 · disproved by: Never use user-controlled headers for redirect destinations, validate Host header, static redirect targets
  sources: <local://cve-2021-41773> · <local://header-redirect> · <local://host-header-poisoning> · <local://portswigger-header-redirect> · <local://referer-redirect>
- **JavaScript-based open redirects: DOM sinks (location.href, location.assign, window.open) with user-controlled input**  
  `high_confidence` · score 0.799 · disproved by: Client-side allowlist validation, no user input in navigation sinks, CSP frame-ancestors
  sources: <local://dom-xss-redirect> · <local://google-csp-report> · <local://meta-refresh> · <local://owasp-dom-xss> · <local://portswigger-dom-redirect>
- **JavaScript-based open redirects: DOM sinks (location.href, location.assign, window.open) with user-controlled input**  
  `high_confidence` · score 0.799 · disproved by: Client-side allowlist validation, no user input in navigation sinks, CSP frame-ancestors
  sources: <local://dom-xss-redirect> · <local://google-csp-report> · <local://meta-refresh> · <local://owasp-dom-xss> · <local://portswigger-dom-redirect>

## Known gaps

Not yet satisfied: `fp_rules`, `chain`, `skill`
