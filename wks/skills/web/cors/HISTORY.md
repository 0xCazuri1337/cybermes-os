# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 49 (supported 49), FP rules 11, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-06 15:08 — 216 diff lines
- items: 9 (supported 1), FP rules 0, chains 0, state researching
- still missing: items, supported_items, fp_rules, chain, skill

```diff
--- cors@current
+++ cors@new
@@ -15,208 +15,19 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 942 · OWASP A05:2021
-> evidence: 49 items, 49 supported, 11 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 9 items, 1 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, supported_items, fp_rules, chain, skill
 
 The cross-origin policy grants a foreign origin more access than intended.
 
 **Also called:** cors, cross origin resource sharing, cors misconfiguration
 
 
-## Prerequisites (do not start without these)
-
-- A CORS misconfiguration is only exploitable when the attacker's cross-origin request is CORS-safelisted in method, so no preflight fires and no custom header can be required.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the endpoint answers a bare foreign-origin GET with 4xx, or the body is only obtainable after an OPTIONS preflight, the simple-request precondition does not hold.
-  - Sources: <https://www.w3.org/TR/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
-- CORS-safelisted methods (GET, HEAD, POST) trigger no preflight, so a CORS misconfiguration is only reachable for those methods; any protection that depends on the preflight is defeated for them.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is wrong when the endpoint answers a bare foreign-origin GET with 4xx, or the body is only obtainable after an OPTIONS preflight; then the simple-request precondition does not hold and the misconfiguration is not exploitable for that method.
-  - Sources: <https://developer.chrome.com/blog/private-network-access-preflight> · <https://fetch.spec.whatwg.org/>
-
-## Recon signals (where to look)
-
-- An Access-Control-Allow-Origin value equal to the exact attacker Origin supplied, rather than a fixed allowlisted host, indicates server-side origin reflection.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If ACAO is constant across all three probes, or the near-miss origin is rejected while only the exact trusted origin passes, the header is a fixed allowlist and not reflection.
-  - Sources: <https://www.w3.org/TR/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
-
 ## Techniques (what to change)
 
-- 5 app . get ( '/books' , cors ( corsOptions ), passport . authenticate ( 'jwt' , { session: false }), ( req , res ) => { /* ... */ }); In this code, setting the value of credentials to true allows cross-origin requests to include credentials.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“5 app . get ( '/books' , cors ( corsOptions ), passport . authenticate ( 'jwt' ,”) does not occur under a test that isolates that control.
-  - Sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
-- An Access-Control-Allow-Origin: null allowlist entry is exploitable when any attacker-reachable document can legitimately run in a null origin, because sandboxed iframes and local files send Origin: null and the reflection becomes indistinguishable from a trusted origin.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is wrong, and the null allowlist is not reachable, if the response never carries Access-Control-Allow-Credentials: true, so a credentialed cross-origin read returns nothing a logged-out caller lacks; no attacker-controlled document can be made to issue requests in a null origin against the target (no upload-and-render path, no PDF or HTML preview, no sandboxed viewer); the server varies its response on something other than Origin so the null response is a generic error page; or the endpoint returns identical bodies for authenticated and anonymous callers. A reflected header with no credentialed read from a null-origin document is a hardening note, not a finding.
-  - Sources: <https://portswigger.net/web-security/cors/> · <https://www.w3.org/TR/cors/>
-- As helpful as CORS is, improper implementation can expose your Node.js applications to security risks, such as data breaches and unauthorized access from third-party websites.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the response is byte-identical to the baseline when the same request is made without the crafted input. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“As helpful as CORS is, improper implementation can expose your Node.js applicati”) does not occur under a test that isolates that control.
-  - Sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
-- Browsers treated `0.0.0.0` as non-private, so `fetch('http://0.0.0.0:port/')` from a public web page reached localhost services on macOS/Linux, bypassing PNA and Chrome localhost blocking (18-year bug, Oligo Aug 2024; Chrome block from v128/v133, WebKit/Firefox hardening after). Distinct from DIGEST's null-origin/sandboxed-iframe trust.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** On a patched browser (Chrome ≥133 / patched WebKit / Firefox with PNA), load a public page that fetches `http://0.0.0.0:<local-port>/`. If the fetch is blocked as a private-network request and no local service response is received, the bypass does not reproduce on that browser.
-  - Sources: <https://github.com/dmbs335/the-map/blob/main/05-client-side/browser-security-model.md> · <http://0.0.0.0:<local-port>/`> · <http://0.0.0.0:port/'>
-- CORS candidates are harvested from collected endpoint data by running meg and filtering the results through gf cors, so CORS testing is driven from scan or proxy output rather than manual browsing.  _(merged 1 duplicate row(s))_
-  - **Disproof:** gf cors returns no candidates from the collected data and manual review finds no endpoint reflecting an arbitrary Origin in access-control-allow-origin.
-  - Sources: <https://bishopfox.com/blog/is-cors-obsolete> · <https://www.w3.org/TR/cors/> · <https://kathan19.gitbook.io/howtohunt/cors/cors.md>
-- CORS lets web applications bypass SOP limitations, enabling communication between various web services and allowing cross-origin requests.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“CORS lets web applications bypass SOP limitations, enabling communication betwee”) does not occur under a test that isolates that control.
-  - Sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
-- CORS security implications and best practices If we don't configure CORS correctly, we risk triggering the security vulnerabilities mentioned earlier.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“CORS security implications and best practices If we don't configure CORS correct”) does not occur under a test that isolates that control.
-  - Sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
-- CORS, or Cross Origin Resource Sharing is a mechanism that allows the sharing of restricted resources between websites in a manner that would normally be disallowed by the Same-Origin Policy (SOP).  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“CORS, or Cross Origin Resource Sharing is a mechanism that allows the sharing of”) does not occur under a test that isolates that control.
-  - Sources: <https://bishopfox.com/blog/is-cors-obsolete> · <https://portswigger.net/web-security/cors/>
-- CORS/PNA now requires a preflight (`Access-Control-Request-Private-Network: true` / `Access-Control-Allow-Private-Network: true`) before a public origin may reach private/local endpoints, including same-origin requests to a *more private* address space. A server that answers the PNA preflight permissively (or a public page that can reach a local server via a local→private lateral hop) re-opens CSRF/LAN attacks that plain CORS reflection checks miss. DIGEST covers standard preflight but not PNA address-space preflights.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** From a public origin, issue a fetch to a private/local target. If the browser sends a PNA preflight and the target does not return `Access-Control-Allow-Private-Network: true`, and the real request is blocked (no response body / failed fetch), PNA holds and there is no bypass on that target.
-  - Sources: <https://developer.chrome.com/blog/private-network-access-preflight> · <https://wicg.github.io/private-network-access/> · <https://link.springer.com/article/10.1007/s12095-024-00750-x?error=cookies_not_supported&code=d192444f-f1ec-4b48-bd09-5c41ed628b10>
-- Cross-origin data theft is demonstrated by reading an authenticated response body from a controlled origin with credentials included, not by observing the ACAO header alone.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the controlled-origin page receives an opaque or empty body while the header is present, the browser enforced the CORS check and no data crossed origins.
-  - Sources: <https://bishopfox.com/blog/is-cors-obsolete> · <https://www.w3.org/TR/cors/>
-- Enable CORS for specific origins You can set the origin option in your CORS settings to configure allowed origins.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Enable CORS for specific origins You can set the origin option in your CORS sett”) does not occur under a test that isolates that control.
-  - Sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
-- Firefox 141 preflight cache (CVE-2025-8036) did not invalidate on network/IP change, so a cached permissive preflight could be reused after the target's address changed; separately, WebRTC STUN/TURN with SDP munging to `127.0.0.1` on UDP 12580–12585 sent data to localhost without CORS read access (send-only, so CORS never blocked it). Neither is in DIGEST's preflight-caching note (which only covers `Access-Control-Max-Age` reuse).  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** For CVE-2025-8036: on a patched Firefox, obtain a cached preflight, change network/IP, and re-issue the request — if a fresh preflight is sent and the cached permissive decision is not reused, the cache bug does not reproduce. For WebRTC: if the browser blocks STUN/TURN to loopback/private addresses under PNA, no localhost data is exfiltrated.
-  - Sources: <https://developer.chrome.com/blog/private-network-access-preflight> · <https://github.com/dmbs335/the-map/blob/main/05-client-side/browser-security-model.md> · <https://shlomishabat.github.io/talks/localhost-tracking.html>
-- However, it requires some content security policy (CSP) configuration to enable the functionality that the CORS configuration defines.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“However, it requires some content security policy (CSP) configuration to enable ”) does not occur under a test that isolates that control.
-  - Sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
-- Misconfigurations may reveal sensitive data to unintended origins or allow malicious websites to bypass same-origin policy (SOP) protections.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Misconfigurations may reveal sensitive data to unintended origins or allow malic”) does not occur under a test that isolates that control.
-  - Sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
-- Server-side origin reflection is detected when the ACAO response value equals the request Origin for an arbitrary foreign Origin, rather than a fixed allowlisted host.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is wrong when ACAO is constant across all three probes (no Origin, near-miss origin, trusted origin), or the near-miss origin is rejected while only the exact trusted origin passes; the header is then a fixed allowlist.
-  - Sources: <https://portswigger.net/web-security/cors/> · <https://www.w3.org/TR/cors/>
-- This CORS configuration permits any origin to interact with your application, opening the door to potential vulnerability.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This CORS configuration permits any origin to interact with your application, op”) does not occur under a test that isolates that control.
-  - Sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
-- This approach allows the client to cache the server’s CORS policy information for a specified time.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This approach allows the client to cache the server’s CORS policy information fo”) does not occur under a test that isolates that control.
-  - Sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
-- corsOptions . exposedHeaders = [ 'X-Custom-Header' ] ; Configure preflight requests and caching Finally, you can enable preflight requests ( OPTIONS ) caching by setting the cache duration via the maxAge setting.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the response is byte-identical to the baseline when the same request is made without the crafted input. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“corsOptions . exposedHeaders = [ 'X-Custom-Header' ] ; Configure preflight reque”) does not occur under a test that isolates that control.
-  - Sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
-- corsOptions . methods = [ 'GET' , 'POST' ] ; Set custom headers and exposed headers Another option is configuring the Access-Control-Allow-Headers CORS header using the allowedHeaders option and Access-Control-Expose-Headers with the exposedHeaders option.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the response is byte-identical to the baseline when the same request is made without the crafted input. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“corsOptions . methods = [ 'GET' , 'POST' ] ; Set custom headers and exposed head”) does not occur under a test that isolates that control.
-  - Sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
-
-## Tests
-
-- A CORS test is proven when the server reflects a client-specified Origin header into the Access-Control-Allow-Origin response header, because the reflected origin lets a malicious site read cross-origin responses.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the malicious Origin is not reflected and the response matches the baseline trusted-origin value, so CORS did not reflect the origin. The distinguishing check is the reflected header versus the baseline.
-  - Sources: <https://cwe.mitre.org/data/definitions/942.html> · <https://portswigger.net/web-security/cors>
-- A poorly configured CORS policy enables cross-domain attacks, proven when a cross-origin request from an untrusted site succeeds and returns data, because the policy permits the untrusted origin.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the untrusted cross-origin request is denied and differs from the trusted baseline, so the policy did not enable the attack. The distinguishing check is the untrusted response versus the baseline.
-  - Sources: <https://cwe.mitre.org/data/definitions/942.html> · <https://portswigger.net/web-security/cors>
-- CORS Origin reflection with credentials is proved by requesting with a non-whitelisted Origin and receiving Access-Control-Allow-Origin echoing that Origin with Allow-Credentials true.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when a non-whitelisted Origin receives no Access-Control-Allow-Origin header or a fixed whitelisted value, and the response is not readable cross-origin.
-  - Sources: <https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS> · <https://portswigger.net/web-security/cors>
-- CORS null Origin trust is proved by sending Origin: null and receiving Access-Control-Allow-Origin: null with credentials allowed.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when Origin: null receives no allow header or a whitelisted value different from null, so null is not trusted.
-  - Sources: <https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS> · <https://portswigger.net/web-security/cors>
-
-## Validation bar (how to prove it)
-
-- A CORS validation is proven when an overly permissive policy file lets an attacker bypass the same-origin policy, because the permissive cross-domain policy authorizes requests from any origin.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the permissive policy still denies the cross-origin request and matches the restrictive baseline, so the policy did not bypass same-origin protection. The distinguishing check is the cross-origin result versus the baseline.
-  - Sources: <https://cwe.mitre.org/data/definitions/942.html> · <https://portswigger.net/web-security/cors>
-- Origin reflection becomes a proven CORS data leak only when a controlled foreign origin receives a readable body on a request made with credentials mode "include"; the ACAO header value alone never demonstrates that data crossed origins, because the browser re-runs the CORS check on the response before exposing it.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false when the endpoint's body is byte-identical for anonymous and credentialed callers, or when the response is blocked by a cross-origin resource policy / CORP check the attacker page cannot satisfy, in either case the header is present but no differing data reached the attacker script.
-  - Sources: <https://developer.chrome.com/blog/private-network-access-preflight> · <https://fetch.spec.whatwg.org/>
-
-## False-positive rules (when to reject it)
-
-- A response carrying the literal `Access-Control-Allow-Origin: *` together with `Access-Control-Allow-Credentials: true` cannot leak credentialed data cross-origin, because the CORS check only short-circuits to success on the wildcard when the request's credentials mode is not "include"; a credentialed request falls through to the exact byte-serialization comparison against `*` and fails.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The rule is wrong and the finding is real when the server does NOT send a literal `*` but instead reflects or allowlists the requesting origin in ACAO (frameworks commonly special-case the `*` + credentials combination and emit the attacker's origin instead), or when the endpoint varies on an unauthenticated-but-per-user identifier such as a session-free profile id; then the credentialed CORS check succeeds and the body crosses origins.
-  - Sources: <https://expressjs.com/en/resources/middleware/cors.html> · <https://fetch.spec.whatwg.org/>
... (truncated)
```

## 2026-12-06 16:11 — 58 diff lines
- items: 9 (supported 9), FP rules 2, chains 0, state researching
- still missing: items, chain, skill

```diff
--- cors@current
+++ cors@new
@@ -15,19 +15,52 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 942 · OWASP A05:2021
-> evidence: 9 items, 1 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, supported_items, fp_rules, chain, skill
+> evidence: 9 items, 9 supported, 2 FP rules, 0 chains
+> maturity: **researching** — missing: items, chain, skill
 
 The cross-origin policy grants a foreign origin more access than intended.
 
 **Also called:** cors, cross origin resource sharing, cors misconfiguration
 
 
+## Recon signals (where to look)
+
+- Detection methodology: scan all endpoints for ACAO reflection, ACAC: true, null origin trust, wildcard subdomains; test credentialed cross-origin access  _(merged 1 duplicate row(s))_
+  - **Disproof:** False positives: ACAO reflection without ACAC: true, ACAO: * without ACAC: true, endpoints returning no sensitive data. Must verify credentialed access and data sensitivity.
+  - Sources: <local://cors-scanner> · <local://cors-testing-methodology> · <local://nuclei-cors>
+
 ## Techniques (what to change)
 
 - CORS misconfiguration reflecting arbitrary Origin header with Access-Control-Allow-Credentials: true enables cross-origin data theft  _(merged 1 duplicate row(s))_
   - **Disproof:** ACAO: * with ACAC: true is invalid (browsers reject). ACAO: specific origin without ACAC: true prevents credentialed access. Proper allowlist of trusted origins. Vary: Origin header prevents cache issues.
-  - Sources: <local://mdn-cors-credentials> · <local://portswigger-cors>
+  - Sources: <local://mdn-cors-credentials> · <local://owasp-cors-testing> · <local://portswigger-cors>
+- CORS policy trusting 'null' Origin allows exploitation via sandboxed iframes or local files  _(merged 1 duplicate row(s))_
+  - **Disproof:** Modern browsers restrict null origin in many contexts. Server should not include null in allowlist. ACAC: false prevents credentialed access even with null allow.
+  - Sources: <local://cors-null-origin-vuln> · <local://mdn-origin-header> · <local://null-origin-cors>
+- Overpermissive subdomain wildcard (e.g., *.example.com) allows compromise via subdomain takeover  _(merged 1 duplicate row(s))_
+  - **Disproof:** Explicit allowlist of specific subdomains only. No wildcard for credentialed endpoints. Regular subdomain enumeration and monitoring.
+  - Sources: <local://cors-subdomain-wildcard> · <local://subdomain-cors-chain> · <local://subdomain-takeover-api>
+- Preflight response caching (Access-Control-Max-Age) can be poisoned to allow future malicious origins  _(merged 1 duplicate row(s))_
+  - **Disproof:** OPTIONS responses typically not cached by browsers for cross-origin. Cache-Control: no-store on OPTIONS. Short Max-Age. Cache key includes Origin.
+  - Sources: <local://cors-preflight-cache> · <local://options-caching> · <local://preflight-cache-security>
+
+## False-positive rules (when to reject it)
+
+- False positive: ACAO reflects Origin but Access-Control-Allow-Credentials is false or absent  _(merged 1 duplicate row(s))_
+  - **Disproof:** N/A - false positive rule.
+  - Sources: <local://acac-false-positive> · <local://cors-cred-req> · <local://cors-without-credentials>
+- False positive: Public API intentionally allows cross-origin access (ACAO: *, ACAC: false)  _(merged 1 duplicate row(s))_
+  - **Disproof:** N/A - false positive rule.
+  - Sources: <local://intentional-cors-permissive> · <local://public-api-cors> · <local://public-api-security>
+
+## Chaining opportunities
+
+- CORS misconfiguration chains with CSRF when credentialed requests allowed but state-changing endpoints lack CSRF tokens  _(merged 1 duplicate row(s))_
+  - **Disproof:** CSRF tokens on all state-changing endpoints break chain. SameSite cookies (Lax/Strict) prevent cross-site request sending. CORS misconfiguration alone doesn't create CSRF.
+  - Sources: <local://cors-csrf-chain> · <local://cors-enabled-csrf> · <local://csrf-token-extraction-cors>
+- CORS misconfiguration chains with XSS when attacker can read responses containing XSS payloads or inject via allowed headers  _(merged 1 duplicate row(s))_
+  - **Disproof:** CSP blocking inline scripts prevents XSS execution. Sanitization breaks XSS. Proper CORS breaks read capability.
+  - Sources: <local://cors-xss-chain> · <local://cors-xss-exfil> · <local://xss-cors-header>
 
 
 ## Hunt procedure
```
