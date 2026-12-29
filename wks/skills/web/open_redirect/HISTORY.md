# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 182 (supported 38), FP rules 12, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-05 20:33 — 39 diff lines
- items: 188 (supported 43), FP rules 12, chains 1, state mature

```diff
--- open_redirect@current
+++ open_redirect@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 601 · OWASP A01:2021
-> evidence: 182 items, 38 supported, 12 FP rules, 1 chains
+> evidence: 188 items, 43 supported, 12 FP rules, 1 chains
 > maturity: **mature**
 
 A redirect target is not constrained to a trusted destination.
@@ -37,12 +37,27 @@
 - CVE-2016-9224 : A vulnerability in the Cisco Jabber Guest Server could allow an unauthenticated, remote attacker to initiate connections to arbitrary hosts.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“CVE-2016-9224 : A vulnerability in the Cisco Jabber Guest Server could allow an ”) does not occur under a test that isolates that control.
   - Sources: <https://httpwg.org/specs/rfc7231.html> · <https://bishopfox.com/blog/cisco-jabber-server-http-url-redirection-advisory>
+- DNS Rebinding via Open Redirect: Bypass allowlists using DNS rebinding with open redirect as entry point  _(merged 1 duplicate row(s))_
+  - **Disproof:** Redirect URLs validated against allowlist, DNS pinning enforced, short TTL prevents rebinding
+  - Sources: <https://dnsrebinding.com/> · <https://owasp.org/www-community/attacks/DNS_Rebinding>
 - Gateway decodes `redirect_uri` once (sees trusted host) while downstream handler decodes twice (`%252f`→`%2f`→`/`), so `trusted.tld%252f@attacker.tld` passes allowlist validation but resolves to `attacker.tld` in the browser. Documented 2024 production OAuth defeat; defeats exact-match checks that look hardened. Distinct from DIGEST's tenant-registered-redirect_uri FP rule.  _(merged 1 duplicate row(s))_
   - **Disproof:** ** Submit single- and double-encoded `redirect_uri` variants (`%2f`, `%252f`, userinfo forms). If the downstream `Location` never resolves to the attacker host (exact-match after full decode, or double-decode normalisation before validation), the bypass does not reproduce.
   - Sources: <https://community.owasp.org/attacks/open_redirect> · <https://www.vulnsy.com/cheat-sheets/open-redirect> · <https://github.com/dmbs335/the-map/blob/main/06-encoding-parser/url-confusion.md>
+- Host Header Parameter Manipulation: Inject arbitrary Host header via open redirect parameter to manipulate proxy cache or server logic  _(merged 1 duplicate row(s))_
+  - **Disproof:** Host header validation is enforced by the application or proxy layer
+  - Sources: <https://aws.amazon.com/blogs/networking-and-content-delivery/http-header-injection/> · <https://blog.cloudflare.com/http-request-smuggling/> · <https://owasp.org/www-community/attacks/Host_Header_Manipulation>
+- Referer Leakage via Open Redirect: Exfiltrate victim's Referer header through open redirect chain to track browsing patterns  _(merged 1 duplicate row(s))_
+  - **Disproof:** Referer policy is set to no-referrer or same-origin, or redirect does not pass Referer
+  - Sources: <https://datatracker.ietf.org/doc/html/rfc7231#section-5.5.2> · <https://owasp.org/www-community/attacks/Referer_Information_Disclosure>
+- SSRF via Open Redirect Chain: Use open redirect to perform Server-Side Request Forgery against internal services  _(merged 1 duplicate row(s))_
+  - **Disproof:** Redirect URLs are validated against an allowlist, SSRF protections block internal metadata endpoints
+  - Sources: <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://cloud.google.com/docs/security/metadata-endpoint>
 - Spring `UriComponentsBuilder` (CVE-2024-22262) and AutoGPT (CVE-2025-0454) parser confusion via `localhost:\@evil.com` — colon read as port separator by validator but ignored/path by fetcher, plus tab/newline stripping differentials — yields open redirect (and SSRF) where a host allowlist passes but the browser navigates off-domain. Not in DIGEST's backslash/userinfo notes.  _(merged 1 duplicate row(s))_
   - **Disproof:** ** Submit colon-@ and control-char variants (`\t`, `\n`, `%09`, `%0A` prefixes, `:\@`) to the endpoint. If all variants are rejected or resolve to the trusted host under the browser's WHATWG parser, the trick does not reproduce.
   - Sources: <https://community.owasp.org/attacks/open_redirect> · <https://github.com/dmbs335/the-map/blob/main/06-encoding-parser/url-confusion.md> · <https://breachvex.com/learn/open-redirect>
+- User-Agent Redirect Bypass: Use open redirect to exfiltrate User-Agent or fingerprint browser characteristics  _(merged 1 duplicate row(s))_
+  - **Disproof:** Redirect parameters do not include User-Agent or redirect does not expose headers
+  - Sources: <https://blog.cloudflare.com/user-agent-insights/> · <https://owasp.org/www-community/controls/User_Input_Validation>
 - Validator and browser disagree on backslash, tab/newline and userinfo parsing: `\\evil.com` and `%09https://evil.com` have empty `netloc` in Python `urlparse` ("safe") but normalize to `//evil.com` / `https://evil.com` in WHATWG browsers; `https:\\attacker.com`, `https:////attacker.com`, `https://trusted.com@evil.com` similarly split. This is the dominant 2023-2026 bypass class (Black Hat Asia "Make Redirection Evil Again" lineage), not DIGEST's simple prefix/suffix string checks.  _(merged 1 duplicate row(s))_
   - **Disproof:** ** Submit the differential payload set (`\\evil.com`, `%09https://evil.com`, backslash, multi-slash, userinfo) to the validator. If every payload either fails validation or the emitted `Location` resolves (via a real browser parser) to the trusted origin, the differential does not reproduce on that endpoint.
   - Sources: <https:////attacker.com`> · <https://evil.com`> · <https://trusted.com@evil.com`>
```

## 2026-12-06 01:03 — 195 diff lines
- items: 2 (supported 1), FP rules 0, chains 0, state researching
- still missing: items, supported_items, fp_rules, chain, skill

```diff
--- open_redirect@current
+++ open_redirect@new
@@ -15,187 +15,19 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 601 · OWASP A01:2021
-> evidence: 188 items, 43 supported, 12 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 2 items, 1 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, supported_items, fp_rules, chain, skill
 
 A redirect target is not constrained to a trusted destination.
 
 **Also called:** open redirect, unvalidated redirect, redirect uri validation
 
 
-## Recon signals (where to look)
-
-- An open redirect is only present when user-supplied input reaches the destination of a redirect without validation, as distinct from any redirect that exists.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If no supplied parameter alters the Location host, or the destination is always a fixed internal route, there is no open redirect to pursue.
-  - Sources: <https://snyk.io/blog/how-to-prevent-open-redirect-vulnerabilities-in-laravel/> · <https://bishopfox.com/blog/cisco-jabber-server-http-url-redirection-advisory>
-
 ## Techniques (what to change)
 
-- A vulnerability in the Cisco Jabber Guest Server could allow an unauthenticated, remote attacker to initiate connections to arbitrary hosts.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“A vulnerability in the Cisco Jabber Guest Server could allow an unauthenticated,”) does not occur under a test that isolates that control.
-  - Sources: <https://httpwg.org/specs/rfc7231.html> · <https://bishopfox.com/blog/cisco-jabber-server-http-url-redirection-advisory>
-- CVE-2016-9224 : A vulnerability in the Cisco Jabber Guest Server could allow an unauthenticated, remote attacker to initiate connections to arbitrary hosts.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“CVE-2016-9224 : A vulnerability in the Cisco Jabber Guest Server could allow an ”) does not occur under a test that isolates that control.
-  - Sources: <https://httpwg.org/specs/rfc7231.html> · <https://bishopfox.com/blog/cisco-jabber-server-http-url-redirection-advisory>
-- DNS Rebinding via Open Redirect: Bypass allowlists using DNS rebinding with open redirect as entry point  _(merged 1 duplicate row(s))_
-  - **Disproof:** Redirect URLs validated against allowlist, DNS pinning enforced, short TTL prevents rebinding
-  - Sources: <https://dnsrebinding.com/> · <https://owasp.org/www-community/attacks/DNS_Rebinding>
-- Gateway decodes `redirect_uri` once (sees trusted host) while downstream handler decodes twice (`%252f`→`%2f`→`/`), so `trusted.tld%252f@attacker.tld` passes allowlist validation but resolves to `attacker.tld` in the browser. Documented 2024 production OAuth defeat; defeats exact-match checks that look hardened. Distinct from DIGEST's tenant-registered-redirect_uri FP rule.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** Submit single- and double-encoded `redirect_uri` variants (`%2f`, `%252f`, userinfo forms). If the downstream `Location` never resolves to the attacker host (exact-match after full decode, or double-decode normalisation before validation), the bypass does not reproduce.
-  - Sources: <https://community.owasp.org/attacks/open_redirect> · <https://www.vulnsy.com/cheat-sheets/open-redirect> · <https://github.com/dmbs335/the-map/blob/main/06-encoding-parser/url-confusion.md>
-- Host Header Parameter Manipulation: Inject arbitrary Host header via open redirect parameter to manipulate proxy cache or server logic  _(merged 1 duplicate row(s))_
-  - **Disproof:** Host header validation is enforced by the application or proxy layer
-  - Sources: <https://aws.amazon.com/blogs/networking-and-content-delivery/http-header-injection/> · <https://blog.cloudflare.com/http-request-smuggling/> · <https://owasp.org/www-community/attacks/Host_Header_Manipulation>
-- Referer Leakage via Open Redirect: Exfiltrate victim's Referer header through open redirect chain to track browsing patterns  _(merged 1 duplicate row(s))_
-  - **Disproof:** Referer policy is set to no-referrer or same-origin, or redirect does not pass Referer
-  - Sources: <https://datatracker.ietf.org/doc/html/rfc7231#section-5.5.2> · <https://owasp.org/www-community/attacks/Referer_Information_Disclosure>
-- SSRF via Open Redirect Chain: Use open redirect to perform Server-Side Request Forgery against internal services  _(merged 1 duplicate row(s))_
-  - **Disproof:** Redirect URLs are validated against an allowlist, SSRF protections block internal metadata endpoints
-  - Sources: <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://cloud.google.com/docs/security/metadata-endpoint>
-- Spring `UriComponentsBuilder` (CVE-2024-22262) and AutoGPT (CVE-2025-0454) parser confusion via `localhost:\@evil.com` — colon read as port separator by validator but ignored/path by fetcher, plus tab/newline stripping differentials — yields open redirect (and SSRF) where a host allowlist passes but the browser navigates off-domain. Not in DIGEST's backslash/userinfo notes.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** Submit colon-@ and control-char variants (`\t`, `\n`, `%09`, `%0A` prefixes, `:\@`) to the endpoint. If all variants are rejected or resolve to the trusted host under the browser's WHATWG parser, the trick does not reproduce.
-  - Sources: <https://community.owasp.org/attacks/open_redirect> · <https://github.com/dmbs335/the-map/blob/main/06-encoding-parser/url-confusion.md> · <https://breachvex.com/learn/open-redirect>
-- User-Agent Redirect Bypass: Use open redirect to exfiltrate User-Agent or fingerprint browser characteristics  _(merged 1 duplicate row(s))_
-  - **Disproof:** Redirect parameters do not include User-Agent or redirect does not expose headers
-  - Sources: <https://blog.cloudflare.com/user-agent-insights/> · <https://owasp.org/www-community/controls/User_Input_Validation>
-- Validator and browser disagree on backslash, tab/newline and userinfo parsing: `\\evil.com` and `%09https://evil.com` have empty `netloc` in Python `urlparse` ("safe") but normalize to `//evil.com` / `https://evil.com` in WHATWG browsers; `https:\\attacker.com`, `https:////attacker.com`, `https://trusted.com@evil.com` similarly split. This is the dominant 2023-2026 bypass class (Black Hat Asia "Make Redirection Evil Again" lineage), not DIGEST's simple prefix/suffix string checks.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** Submit the differential payload set (`\\evil.com`, `%09https://evil.com`, backslash, multi-slash, userinfo) to the validator. If every payload either fails validation or the emitted `Location` resolves (via a real browser parser) to the trusted origin, the differential does not reproduce on that endpoint.
-  - Sources: <https:////attacker.com`> · <https://evil.com`> · <https://trusted.com@evil.com`>
-- When a site bounces the browser to a login prompt, the redirect parameter carried in that login URL (next, retUrl) is the post-login destination the user influences, so it is the parameter to fuzz.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The redirect parameter refuses external hosts or ignores off-site values and always resolves to a fixed internal path.
-  - Sources: <https://httpwg.org/specs/rfc7231.html> · <https://snyk.io/blog/how-to-prevent-open-redirect-vulnerabilities-in-laravel/> · <https://kathan19.gitbook.io/howtohunt/open-redirection/find_openredirect_trick.md>
-
-## Tests
-
-- A protocol-relative redirect target proves an open redirect when //attacker resolves off-origin, so the test compares a same-origin /login value against a //attacker value on the same endpoint.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the protocol-relative value is rewritten to a same-origin path, when the endpoint rejects values without a scheme check, or when the response carries no Location at all; in each case the browser cannot be landed off-origin, so the open redirect claim fails.
-  - Sources: <https://cwe.mitre.org/data/definitions/601.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html>
-- An open redirect is proved when a redirect parameter driven to an attacker-controlled origin lands the browser on that origin, tracked by changing the destination across two distinct authorities while the link stays on the trusted host.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the same parameter rejects off-origin values with an allowlist error, fixes the scheme and authority from server-side configuration, or the browser resolves every crafted value back onto the application origin; in each case the destination never leaves the trusted site, so the finding is an unvalidated-input note rather than an open redirect.
-  - Sources: <https://cwe.mitre.org/data/definitions/601.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html>
-- An open redirect test is proven when the application accepts user-controlled input specifying an external link and redirects to it, because the supplied URL is used in the redirect response.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the untrusted URL is not redirected to and the result matches the blocked control, so the input did not control the redirect. The distinguishing check is the redirect location versus the baseline.
-  - Sources: <https://cwe.mitre.org/data/definitions/601.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html>
-- Redirect sinks fed by cookies or hidden form fields are tested by replaying the stored value, because an open redirect often enters through storage rather than a query parameter.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when values arriving via cookie or hidden field are never used as the redirect target, or are mapped server-side to a fixed target before the Location header is written; a replayed cross-origin value then fails to move the browser, so no open redirect exists at that sink.
-  - Sources: <https://cwe.mitre.org/data/definitions/601.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html>
-
-## Validation bar (how to prove it)
-
-- An open redirect is proved by a 3xx response whose Location header resolves to an attacker-controlled origin, captured with the redirect not followed; the presence of a `next`, `returnUrl` or `redirect` parameter on a request that returned 200 proves nothing.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false when the response cannot be observed with its headers intact — a fetch-based client, a proxy that rewrites 3xx, or a headless browser configured to follow redirects — in which case the Location must be captured from a raw exchange or from the browser's network log, and a screenshot of the final page is insufficient evidence.
-  - Sources: <https://expressjs.com/en/advanced/best-practice-security.html> · <https://developers.google.com/identity/protocols/oauth2/web-server>
-- An open redirect is validated by pinning scheme and authority: the same redirect endpoint that accepts a same-origin target must reject, rewrite, or resolve inline a cross-origin target, and the validation verdict rests on the resolved final URL rather than the parameter echo.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted by a negative control in which a cross-origin value is mapped onto the application origin before the Location is written, or where the framework's local-redirect helper returns an error for any non-local destination; both produce a same-origin final URL for every off-origin input, which separates a hardened endpoint from an open redirect.
-  - Sources: <https://cwe.mitre.org/data/definitions/601.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html>
-- An open redirect is validated by reaching a controlled host through the parameter with the Location header captured, not by the presence of a 302 alone.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the controlled host never appears in any Location header across absolute, relative and near-miss variants, the redirect is not user-controllable and validation fails.
-  - Sources: <https://snyk.io/blog/how-to-prevent-open-redirect-vulnerabilities-in-laravel/> · <https://blog.qualys.com/vulnerabilities-threat-research/2016/01/07/open-redirection-a-simple-vulnerability-threatens-your-web-applications>
-
-## False-positive rules (when to reject it)
-
-- A 301/302 whose Location is a relative path, a protocol-relative same-origin path, or an absolute URL whose authority equals the request Host is not an open redirect: the browser cannot be moved off the origin, so there is no phishing pivot and no token or credential leakage to a foreign authority.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The redirect IS open if the authority differs after full parsing - userinfo tricks that put an attacker host in the userinfo field, backslash or tab/CR injection that browsers normalise into an authority, punycode/IDN homographs, an open redirector the app itself chains to, or a relative path the front-end router resolves against an attacker-controlled protocol/host. Resolve the Location through a real browser parser before accepting it as same-origin.
-  - Sources: <https://www.zaproxy.org/docs/alerts/10028/> · <https://www.zscaler.com/blogs/security-research/unchecked-redirection-url-shortener-spam>
-- A 3xx response whose Location value is a relative reference (/login, ~/folder/Login.aspx, ../dashboard) or an absolute URL on the request's own origin is not an open redirect, because URL resolution against the current base keeps the navigation on the same origin, so no untrusted site ever receives the victim.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The rule fails if the resolved value's authority differs from the request origin in any way the browser honours: a protocol-relative //evil.example, a backslash form \evil.example that some clients normalise to //, an absolute URL with a userinfo part (https://app.example.com@evil.example), a same-origin-looking host that is actually a subdomain of an attacker domain, or a value that the framework rewrites (for example a Rails redirect_to that expands a model attribute, or a 307 that replays the body to another origin). Any of those means the string after resolution is off-origin and the finding is real.
-  - Sources: <https://cwe.mitre.org/data/definitions/601.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html>
-- A next=/returnUrl= parameter whose reflected value only occupies the path, query or fragment of a Location value whose scheme and authority are fixed in code is not an open redirect, because the browser resolves the authority from the code and only a same-origin path segment is attacker-controlled.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The rule stops being true the moment the attacker can reach the scheme or authority: a Location value that is the bare parameter (Location: <user>), a value concatenated without a separator after the host so that user input supplies userinfo or a new authority (https://app.example.com@evil.example, //evil.example, \evil.example, or a value beginning with a scheme), a prefix assembled by string concatenation from a configurable base, or a second redirect hop where the stored off-domain string is itself used as the next Location. Any of those makes the same reflected string the actual navigation target and the finding real.
-  - Sources: <https://cwe.mitre.org/data/definitions/601.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html>
-- A redirect parameter whose value must resolve to a path on the application's own origin is not an open redirect; the finding requires the attacker to control the destination origin, not merely the path or the query string that follows the application's own host.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The rule is wrong when the value is resolved by a client rather than the server — a protocol-relative value, a scheme-relative or backslash-normalised form, or a value that a downstream client (email client, chat renderer, mobile deep-link handler) reinterprets as absolute — because the server-side check passes while the user agent still leaves the origin.
-  - Sources: <https://expressjs.com/en/advanced/best-practice-security.html> · <https://openid.net/specs/openid-connect-core-1_0.html>
-- A tenant's OAuth authorize endpoint redirecting to an arbitrary external origin is the third-party application's registered redirect_uri, not an open redirect in the tenant's own web application.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The arbitrary external destination is reachable with a client id the tenant never registered, or with a registered client id whose redirect_uri is fixed to the application's own origin, which shows the redirection value is attacker-supplied in the request rather than tenant-configured.
-  - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2020-1178> · <https://www.proofpoint.com/us/blog/cloud-security/microsoft-and-github-oauth-implementation-vulnerabilities-lead-redirection>
-- An authorization server answering with a `redirect_uri_mismatch` error has refused the unregistered destination, so that exchange is the authorisation server's defence working and must not be reported as an open redirect on the client.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The rule is wrong when the client is the component at fault — it holds a pre-registered wildcard or prefix pattern that the server honours, so an attacker's host matches a registered pattern and the code is returned to it — or when the mismatch is only for the tested variant while a weaker registered form still accepts the malicious origin, in which case the server's exact-match rule is not what stopped the attack.
-  - Sources: <https://openid.net/specs/openid-connect-core-1_0.html> · <https://developers.google.com/identity/protocols/oauth2/web-server>
-
-## Evidence requirements
-
-- A convincing observation for this class is: A server that receives an Expect field-value other than 100-continue MAY respond with a 417 (Expectation Failed) status code to indicate that the unexpected expectation cannot be met.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (open_redirect.auto.t.852c145c) states the full boundary.
-  - Sources: <https://httpwg.org/specs/rfc7231.html> · <https://www.proofpoint.com/us/blog/cloud-security/microsoft-and-github-oauth-implementation-vulnerabilities-lead-redirection>
-- A convincing observation for this class is: HEAD The HEAD method is identical to GET except that the server MUST NOT send a message body in the response (i.e., the response terminates at the end of the header section).  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (open_redirect.auto.t.77f2d9a5) states the full boundary.
-  - Sources: <https://httpwg.org/specs/rfc7231.html> · <https://www.proofpoint.com/us/blog/cloud-security/microsoft-and-github-oauth-implementation-vulnerabilities-lead-redirection>
-- A convincing observation for this class is: If the request method is GET or HEAD and the response status code is 203 (Non-Authoritative Information) , the payload is a potentially modified or enhanced representation of the target resource as provided by an intermediary.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (open_redirect.auto.t.1fb211f8) states the full boundary.
-  - Sources: <https://httpwg.org/specs/rfc7231.html> · <https://www.proofpoint.com/us/blog/cloud-security/microsoft-and-github-oauth-implementation-vulnerabilities-lead-redirection>
-- A convincing observation for this class is: Redirection 3xx The 3xx (Redirection) class of status code indicates that further action needs to be taken by the user agent in order to fulfill the request.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (open_redirect.auto.t.44375ffe) states the full boundary.
-  - Sources: <https://httpwg.org/specs/rfc7231.html> · <https://www.proofpoint.com/us/blog/cloud-security/microsoft-and-github-oauth-implementation-vulnerabilities-lead-redirection>
... (truncated)
```

## 2026-12-06 01:48 — 25 diff lines
- items: 2 (supported 2), FP rules 0, chains 0, state researching
- still missing: items, supported_items, fp_rules, chain, skill

```diff
--- open_redirect@current
+++ open_redirect@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 601 · OWASP A01:2021
-> evidence: 2 items, 1 supported, 0 FP rules, 0 chains
+> evidence: 2 items, 2 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: items, supported_items, fp_rules, chain, skill
 
 A redirect target is not constrained to a trusted destination.
@@ -25,9 +25,12 @@
 
 ## Techniques (what to change)
 
+- Open Redirect technique from biscuitsecurity.gitbook.io  _(merged 1 duplicate row(s))_
+  - **Disproof:** Redirect allowlist enforced, relative redirects only, user-supplied redirect parameters validated
+  - Sources: <https://biscuitsecurity.gitbook.io/> · <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html> · <https://datatracker.ietf.org/doc/html/rfc6749#section-3.1.2>
 - Open Redirect technique from www.bugbountyhunter.com  _(merged 1 duplicate row(s))_
   - **Disproof:** Redirect allowlist enforced, relative redirects only, user-supplied redirect parameters validated
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html> · <https://owasp.org/www-community/attacks/Open_redirect> · <https://portswigger.net/web-security/open-redirection>
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html> · <https://owasp.org/www-community/attacks/Open_redirect> · <https://owasp.org/www-community/attacks/open_redirect>
 
 
 ## Hunt procedure
```

## 2026-12-06 04:09 — 41 diff lines
- items: 8 (supported 7), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- open_redirect@current
+++ open_redirect@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 601 · OWASP A01:2021
-> evidence: 2 items, 2 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, supported_items, fp_rules, chain, skill
+> evidence: 8 items, 7 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
 A redirect target is not constrained to a trusted destination.
 
@@ -25,12 +25,27 @@
 
 ## Techniques (what to change)
 
+- Header-based open redirects: Location, Refresh, and other HTTP response headers with user-controlled values  _(merged 1 duplicate row(s))_
+  - **Disproof:** Never use user-controlled headers for redirect destinations, validate Host header, static redirect targets
+  - Sources: <local://cve-2021-41773> · <local://header-redirect> · <local://host-header-poisoning>
+- JavaScript-based open redirects: DOM sinks (location.href, location.assign, window.open) with user-controlled input  _(merged 1 duplicate row(s))_
+  - **Disproof:** Client-side allowlist validation, no user input in navigation sinks, CSP frame-ancestors
+  - Sources: <local://dom-xss-redirect> · <local://google-csp-report> · <local://meta-refresh>
 - Open Redirect technique from biscuitsecurity.gitbook.io  _(merged 1 duplicate row(s))_
   - **Disproof:** Redirect allowlist enforced, relative redirects only, user-supplied redirect parameters validated
   - Sources: <https://biscuitsecurity.gitbook.io/> · <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html> · <https://datatracker.ietf.org/doc/html/rfc6749#section-3.1.2>
 - Open Redirect technique from www.bugbountyhunter.com  _(merged 1 duplicate row(s))_
   - **Disproof:** Redirect allowlist enforced, relative redirects only, user-supplied redirect parameters validated
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html> · <https://owasp.org/www-community/attacks/Open_redirect> · <https://owasp.org/www-community/attacks/open_redirect>
+- Open Redirect vulnerability allows attackers to redirect users to arbitrary external domains via user-controlled redirect parameters  _(merged 1 duplicate row(s))_
+  - **Disproof:** Redirect allowlist enforced with exact matching, relative redirects only, user-supplied redirect parameters validated against allowlist
+  - Sources: <local://hackerone-open-redirect> · <local://mitre-t1566-002> · <local://owasp-open-redirect>
+- Open Redirect whitelist bypass: substring matching, subdomain matching, and path traversal in redirect destination  _(merged 1 duplicate row(s))_
+  - **Disproof:** Exact host match enforced, no wildcards, validate parsed URL host, reject encoded/relative URLs
+  - Sources: <local://cve-2020-11065> · <local://hackerone-whitelist> · <local://owasp-redirect-cheatsheet>
+- Open redirect chaining with SSRF, XSS, and OAuth token theft for higher impact  _(merged 1 duplicate row(s))_
+  - **Disproof:** Block internal IPs, CSP blocks javascript:/data:, strict redirect_uri validation, SameSite cookies, Referrer-Policy
+  - Sources: <local://csp-referrer> · <local://cve-2021-34527> · <local://oauth-token-theft-redirect>
 
 
 ## Hunt procedure
```

## 2026-12-06 09:36 — 21 diff lines
- items: 8 (supported 8), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- open_redirect@current
+++ open_redirect@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 601 · OWASP A01:2021
-> evidence: 8 items, 7 supported, 0 FP rules, 0 chains
+> evidence: 8 items, 8 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: items, fp_rules, chain, skill
 
 A redirect target is not constrained to a trusted destination.
@@ -31,6 +31,9 @@
 - JavaScript-based open redirects: DOM sinks (location.href, location.assign, window.open) with user-controlled input  _(merged 1 duplicate row(s))_
   - **Disproof:** Client-side allowlist validation, no user input in navigation sinks, CSP frame-ancestors
   - Sources: <local://dom-xss-redirect> · <local://google-csp-report> · <local://meta-refresh>
+- OAuth/OIDC redirect_uri validation flaws: wildcard matching, subdomain matching, path traversal in redirect_uri parameter  _(merged 1 duplicate row(s))_
+  - **Disproof:** Exact redirect URI match, pre-registered allowlist, no wildcards, validate state, PKCE mandatory
+  - Sources: <local://auth-server-redirect-validation> · <local://cve-2020-11065> · <local://cve-2023-oauth-auth-redirect>
 - Open Redirect technique from biscuitsecurity.gitbook.io  _(merged 1 duplicate row(s))_
   - **Disproof:** Redirect allowlist enforced, relative redirects only, user-supplied redirect parameters validated
   - Sources: <https://biscuitsecurity.gitbook.io/> · <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html> · <https://datatracker.ietf.org/doc/html/rfc6749#section-3.1.2>
```

## 2026-12-06 17:39 — 48 diff lines
- items: 14 (supported 14), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- open_redirect@current
+++ open_redirect@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 601 · OWASP A01:2021
-> evidence: 8 items, 8 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, fp_rules, chain, skill
+> evidence: 14 items, 14 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: fp_rules, chain, skill
 
 A redirect target is not constrained to a trusted destination.
 
@@ -25,12 +25,15 @@
 
 ## Techniques (what to change)
 
-- Header-based open redirects: Location, Refresh, and other HTTP response headers with user-controlled values  _(merged 1 duplicate row(s))_
+- Header-based open redirects: Location, Refresh, and other HTTP response headers with user-controlled values  _(merged 2 duplicate row(s))_
   - **Disproof:** Never use user-controlled headers for redirect destinations, validate Host header, static redirect targets
   - Sources: <local://cve-2021-41773> · <local://header-redirect> · <local://host-header-poisoning>
-- JavaScript-based open redirects: DOM sinks (location.href, location.assign, window.open) with user-controlled input  _(merged 1 duplicate row(s))_
+- JavaScript-based open redirects: DOM sinks (location.href, location.assign, window.open) with user-controlled input  _(merged 2 duplicate row(s))_
   - **Disproof:** Client-side allowlist validation, no user input in navigation sinks, CSP frame-ancestors
   - Sources: <local://dom-xss-redirect> · <local://google-csp-report> · <local://meta-refresh>
+- OAuth/OIDC flows with open redirect in authorization endpoint enable authorization code theft via redirect_uri manipulation to attacker-controlled domain  _(merged 1 duplicate row(s))_
+  - **Disproof:** No open redirects on authorization endpoint, strict allowlist validation before any redirect, code never lands in attacker domain
+  - Sources: <local://auth-server-redirect-validation> · <local://cve-2023-oauth-auth-redirect> · <local://oauth-auth-server-open-redirect>
 - OAuth/OIDC redirect_uri validation flaws: wildcard matching, subdomain matching, path traversal in redirect_uri parameter  _(merged 1 duplicate row(s))_
   - **Disproof:** Exact redirect URI match, pre-registered allowlist, no wildcards, validate state, PKCE mandatory
   - Sources: <local://auth-server-redirect-validation> · <local://cve-2020-11065> · <local://cve-2023-oauth-auth-redirect>
@@ -40,13 +43,13 @@
 - Open Redirect technique from www.bugbountyhunter.com  _(merged 1 duplicate row(s))_
   - **Disproof:** Redirect allowlist enforced, relative redirects only, user-supplied redirect parameters validated
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html> · <https://owasp.org/www-community/attacks/Open_redirect> · <https://owasp.org/www-community/attacks/open_redirect>
-- Open Redirect vulnerability allows attackers to redirect users to arbitrary external domains via user-controlled redirect parameters  _(merged 1 duplicate row(s))_
+- Open Redirect vulnerability allows attackers to redirect users to arbitrary external domains via user-controlled redirect parameters  _(merged 2 duplicate row(s))_
   - **Disproof:** Redirect allowlist enforced with exact matching, relative redirects only, user-supplied redirect parameters validated against allowlist
   - Sources: <local://hackerone-open-redirect> · <local://mitre-t1566-002> · <local://owasp-open-redirect>
-- Open Redirect whitelist bypass: substring matching, subdomain matching, and path traversal in redirect destination  _(merged 1 duplicate row(s))_
+- Open Redirect whitelist bypass: substring matching, subdomain matching, and path traversal in redirect destination  _(merged 2 duplicate row(s))_
   - **Disproof:** Exact host match enforced, no wildcards, validate parsed URL host, reject encoded/relative URLs
   - Sources: <local://cve-2020-11065> · <local://hackerone-whitelist> · <local://owasp-redirect-cheatsheet>
-- Open redirect chaining with SSRF, XSS, and OAuth token theft for higher impact  _(merged 1 duplicate row(s))_
+- Open redirect chaining with SSRF, XSS, and OAuth token theft for higher impact  _(merged 2 duplicate row(s))_
   - **Disproof:** Block internal IPs, CSP blocks javascript:/data:, strict redirect_uri validation, SameSite cookies, Referrer-Policy
   - Sources: <local://csp-referrer> · <local://cve-2021-34527> · <local://oauth-token-theft-redirect>
 
```
