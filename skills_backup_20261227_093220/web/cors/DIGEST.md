<!-- GENERATED from db/wks.db — do not edit -->
# CORS Misconfiguration

> surface: `web` · CWE: 942 · OWASP: A05:2021
> maturity: **mature** — 49 items, 49 supported, 11 FP rules, 1 chains

The cross-origin policy grants a foreign origin more access than intended.

**Aliases:** cors, cross origin resource sharing, cors misconfiguration

## Prerequisite

- **A CORS misconfiguration is only exploitable when the attacker's cross-origin request is CORS-safelisted in method, so no preflight fires and no custom header can be required.**  
  `high_confidence` · score 0.9265 · disproved by: If the endpoint answers a bare foreign-origin GET with 4xx, or the body is only obtainable after an OPTIONS preflight, the simple-request precondition does not hold.
  sources: <https://www.w3.org/TR/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
- **CORS-safelisted methods (GET, HEAD, POST) trigger no preflight, so a CORS misconfiguration is only reachable for those methods; any protection that depends on the preflight is defeated for them.**  
  `high_confidence` · score 0.8545 · disproved by: The claim is wrong when the endpoint answers a bare foreign-origin GET with 4xx, or the body is only obtainable after an OPTIONS preflight; then the simple-request precondition does not hold and the misconfiguration is not exploitable for that method.
  sources: <https://developer.chrome.com/blog/private-network-access-preflight> · <https://fetch.spec.whatwg.org/>

## Signal

- **An Access-Control-Allow-Origin value equal to the exact attacker Origin supplied, rather than a fixed allowlisted host, indicates server-side origin reflection.**  
  `high_confidence` · score 0.8715 · disproved by: If ACAO is constant across all three probes, or the near-miss origin is rejected while only the exact trusted origin passes, the header is a fixed allowlist and not reflection.
  sources: <https://www.w3.org/TR/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>

## Technique

- **Cross-origin data theft is demonstrated by reading an authenticated response body from a controlled origin with credentials included, not by observing the ACAO header alone.**  
  `high_confidence` · score 0.899 · disproved by: If the controlled-origin page receives an opaque or empty body while the header is present, the browser enforced the CORS check and no data crossed origins.
  sources: <https://bishopfox.com/blog/is-cors-obsolete> · <https://www.w3.org/TR/cors/>
- **Server-side origin reflection is detected when the ACAO response value equals the request Origin for an arbitrary foreign Origin, rather than a fixed allowlisted host.**  
  `high_confidence` · score 0.894 · disproved by: The claim is wrong when ACAO is constant across all three probes (no Origin, near-miss origin, trusted origin), or the near-miss origin is rejected while only the exact trusted origin passes; the header is then a fixed allowlist.
  sources: <https://portswigger.net/web-security/cors/> · <https://www.w3.org/TR/cors/>
- **An Access-Control-Allow-Origin: null allowlist entry is exploitable when any attacker-reachable document can legitimately run in a null origin, because sandboxed iframes and local files send Origin: null and the reflection becomes indistinguishable from a trusted origin.**  
  `high_confidence` · score 0.8665 · disproved by: The claim is wrong, and the null allowlist is not reachable, if the response never carries Access-Control-Allow-Credentials: true, so a credentialed cross-origin read returns nothing a logged-out caller lacks; no attacker-controlled document can be made to issue requests in a null origin against the target (no upload-and-render path, no PDF or HTML preview, no sandboxed viewer); the server varies its response on something other than Origin so the null response is a generic error page; or the endpoint returns identical bodies for authenticated and anonymous callers. A reflected header with no credentialed read from a null-origin document is a hardening note, not a finding.
  sources: <https://portswigger.net/web-security/cors/> · <https://www.w3.org/TR/cors/>
- **corsOptions . exposedHeaders = [ 'X-Custom-Header' ] ; Configure preflight requests and caching Finally, you can enable preflight requests ( OPTIONS ) caching by setting the cache duration via the maxAge setting.**  
  `high_confidence` · score 0.8545 · disproved by: Refuted when: the response is byte-identical to the baseline when the same request is made without the crafted input. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“corsOptions . exposedHeaders = [ 'X-Custom-Header' ] ; Configure preflight reque”) does not occur under a test that isolates that control.
  sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
- **This approach allows the client to cache the server’s CORS policy information for a specified time.**  
  `high_confidence` · score 0.8545 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This approach allows the client to cache the server’s CORS policy information fo”) does not occur under a test that isolates that control.
  sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
- **CORS candidates are harvested from collected endpoint data by running meg and filtering the results through gf cors, so CORS testing is driven from scan or proxy output rather than manual browsing.**  
  `high_confidence` · score 0.8515 · disproved by: gf cors returns no candidates from the collected data and manual review finds no endpoint reflecting an arbitrary Origin in access-control-allow-origin.
  sources: <https://bishopfox.com/blog/is-cors-obsolete> · <https://www.w3.org/TR/cors/> · <https://kathan19.gitbook.io/howtohunt/cors/cors.md>
- **CORS/PNA now requires a preflight (`Access-Control-Request-Private-Network: true` / `Access-Control-Allow-Private-Network: true`) before a public origin may reach private/local endpoints, including same-origin requests to a *more private* address space. A server that answers the PNA preflight permissively (or a public page that can reach a local server via a local→private lateral hop) re-opens CSRF/LAN attacks that plain CORS reflection checks miss. DIGEST covers standard preflight but not PNA address-space preflights.**  
  `high_confidence` · score 0.8335 · disproved by: ** From a public origin, issue a fetch to a private/local target. If the browser sends a PNA preflight and the target does not return `Access-Control-Allow-Private-Network: true`, and the real request is blocked (no response body / failed fetch), PNA holds and there is no bypass on that target.
  sources: <https://developer.chrome.com/blog/private-network-access-preflight> · <https://wicg.github.io/private-network-access/> · <https://link.springer.com/article/10.1007/s12095-024-00750-x?error=cookies_not_supported&code=d192444f-f1ec-4b48-bd09-5c41ed628b10>
- **5 app . get ( '/books' , cors ( corsOptions ), passport . authenticate ( 'jwt' , { session: false }), ( req , res ) => { /* ... */ }); In this code, setting the value of credentials to true allows cross-origin requests to include credentials.**  
  `high_confidence` · score 0.827 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“5 app . get ( '/books' , cors ( corsOptions ), passport . authenticate ( 'jwt' ,”) does not occur under a test that isolates that control.
  sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
- **CORS, or Cross Origin Resource Sharing is a mechanism that allows the sharing of restricted resources between websites in a manner that would normally be disallowed by the Same-Origin Policy (SOP).**  
  `high_confidence` · score 0.7995 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“CORS, or Cross Origin Resource Sharing is a mechanism that allows the sharing of”) does not occur under a test that isolates that control.
  sources: <https://bishopfox.com/blog/is-cors-obsolete> · <https://portswigger.net/web-security/cors/>
- **This CORS configuration permits any origin to interact with your application, opening the door to potential vulnerability.**  
  `high_confidence` · score 0.7995 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This CORS configuration permits any origin to interact with your application, op”) does not occur under a test that isolates that control.
  sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
- **corsOptions . methods = [ 'GET' , 'POST' ] ; Set custom headers and exposed headers Another option is configuring the Access-Control-Allow-Headers CORS header using the allowedHeaders option and Access-Control-Expose-Headers with the exposedHeaders option.**  
  `high_confidence` · score 0.7995 · disproved by: Refuted when: the response is byte-identical to the baseline when the same request is made without the crafted input. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“corsOptions . methods = [ 'GET' , 'POST' ] ; Set custom headers and exposed head”) does not occur under a test that isolates that control.
  sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
- **CORS lets web applications bypass SOP limitations, enabling communication between various web services and allowing cross-origin requests.**  
  `high_confidence` · score 0.7995 · disproved by: Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“CORS lets web applications bypass SOP limitations, enabling communication betwee”) does not occur under a test that isolates that control.
  sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
- **Enable CORS for specific origins You can set the origin option in your CORS settings to configure allowed origins.**  
  `high_confidence` · score 0.7995 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Enable CORS for specific origins You can set the origin option in your CORS sett”) does not occur under a test that isolates that control.
  sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
- **However, it requires some content security policy (CSP) configuration to enable the functionality that the CORS configuration defines.**  
  `high_confidence` · score 0.7995 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“However, it requires some content security policy (CSP) configuration to enable ”) does not occur under a test that isolates that control.
  sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
- **Firefox 141 preflight cache (CVE-2025-8036) did not invalidate on network/IP change, so a cached permissive preflight could be reused after the target's address changed; separately, WebRTC STUN/TURN with SDP munging to `127.0.0.1` on UDP 12580–12585 sent data to localhost without CORS read access (send-only, so CORS never blocked it). Neither is in DIGEST's preflight-caching note (which only covers `Access-Control-Max-Age` reuse).**  
  `high_confidence` · score 0.7785 · disproved by: ** For CVE-2025-8036: on a patched Firefox, obtain a cached preflight, change network/IP, and re-issue the request — if a fresh preflight is sent and the cached permissive decision is not reused, the cache bug does not reproduce. For WebRTC: if the browser blocks STUN/TURN to loopback/private addresses under PNA, no localhost data is exfiltrated.
  sources: <https://developer.chrome.com/blog/private-network-access-preflight> · <https://github.com/dmbs335/the-map/blob/main/05-client-side/browser-security-model.md> · <https://shlomishabat.github.io/talks/localhost-tracking.html>
- **As helpful as CORS is, improper implementation can expose your Node.js applications to security risks, such as data breaches and unauthorized access from third-party websites.**  
  `high_confidence` · score 0.772 · disproved by: Refuted when: the response is byte-identical to the baseline when the same request is made without the crafted input. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“As helpful as CORS is, improper implementation can expose your Node.js applicati”) does not occur under a test that isolates that control.
  sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
- **CORS security implications and best practices If we don't configure CORS correctly, we risk triggering the security vulnerabilities mentioned earlier.**  
  `high_confidence` · score 0.772 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“CORS security implications and best practices If we don't configure CORS correct”) does not occur under a test that isolates that control.
  sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
- **Misconfigurations may reveal sensitive data to unintended origins or allow malicious websites to bypass same-origin policy (SOP) protections.**  
  `high_confidence` · score 0.772 · disproved by: Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Misconfigurations may reveal sensitive data to unintended origins or allow malic”) does not occur under a test that isolates that control.
  sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
- **Browsers treated `0.0.0.0` as non-private, so `fetch('http://0.0.0.0:port/')` from a public web page reached localhost services on macOS/Linux, bypassing PNA and Chrome localhost blocking (18-year bug, Oligo Aug 2024; Chrome block from v128/v133, WebKit/Firefox hardening after). Distinct from DIGEST's null-origin/sandboxed-iframe trust.**  
  `high_confidence` · score 0.7535 · disproved by: ** On a patched browser (Chrome ≥133 / patched WebKit / Firefox with PNA), load a public page that fetches `http://0.0.0.0:<local-port>/`. If the fetch is blocked as a private-network request and no local service response is received, the bypass does not reproduce on that browser.
  sources: <https://github.com/dmbs335/the-map/blob/main/05-client-side/browser-security-model.md> · <http://0.0.0.0:<local-port>/`> · <http://0.0.0.0:port/'> · <https://accuknox.com/blog/fix-18-year-old-security-hole>

## Test

- **A poorly configured CORS policy enables cross-domain attacks, proven when a cross-origin request from an untrusted site succeeds and returns data, because the policy permits the untrusted origin.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when the untrusted cross-origin request is denied and differs from the trusted baseline, so the policy did not enable the attack. The distinguishing check is the untrusted response versus the baseline.
  sources: <https://cwe.mitre.org/data/definitions/942.html> · <https://portswigger.net/web-security/cors>
- **A CORS test is proven when the server reflects a client-specified Origin header into the Access-Control-Allow-Origin response header, because the reflected origin lets a malicious site read cross-origin responses.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when the malicious Origin is not reflected and the response matches the baseline trusted-origin value, so CORS did not reflect the origin. The distinguishing check is the reflected header versus the baseline.
  sources: <https://cwe.mitre.org/data/definitions/942.html> · <https://portswigger.net/web-security/cors>
- **CORS null Origin trust is proved by sending Origin: null and receiving Access-Control-Allow-Origin: null with credentials allowed.**  
  `high_confidence` · score 0.893 · disproved by: Refuted when Origin: null receives no allow header or a whitelisted value different from null, so null is not trusted.
  sources: <https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS> · <https://portswigger.net/web-security/cors>
- **CORS Origin reflection with credentials is proved by requesting with a non-whitelisted Origin and receiving Access-Control-Allow-Origin echoing that Origin with Allow-Credentials true.**  
  `high_confidence` · score 0.893 · disproved by: Refuted when a non-whitelisted Origin receives no Access-Control-Allow-Origin header or a fixed whitelisted value, and the response is not readable cross-origin.
  sources: <https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS> · <https://portswigger.net/web-security/cors>

## Validation

- **A CORS validation is proven when an overly permissive policy file lets an attacker bypass the same-origin policy, because the permissive cross-domain policy authorizes requests from any origin.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when the permissive policy still denies the cross-origin request and matches the restrictive baseline, so the policy did not bypass same-origin protection. The distinguishing check is the cross-origin result versus the baseline.
  sources: <https://cwe.mitre.org/data/definitions/942.html> · <https://portswigger.net/web-security/cors>
- **Origin reflection becomes a proven CORS data leak only when a controlled foreign origin receives a readable body on a request made with credentials mode "include"; the ACAO header value alone never demonstrates that data crossed origins, because the browser re-runs the CORS check on the response before exposing it.**  
  `high_confidence` · score 0.918 · disproved by: The claim is false when the endpoint's body is byte-identical for anonymous and credentialed callers, or when the response is blocked by a cross-origin resource policy / CORP check the attacker page cannot satisfy, in either case the header is present but no differing data reached the attacker script.
  sources: <https://developer.chrome.com/blog/private-network-access-preflight> · <https://fetch.spec.whatwg.org/>

## Fp Rule

- **Access-Control-Allow-Origin: * with NO Access-Control-Allow-Credentials: true header is not a CORS data-leak finding on an endpoint whose responses are identical for authenticated and anonymous callers: the browser will not attach cookies, TLS client certs or the Authorization header, so the attacker page reads the same public body a logged-out visitor already gets.**  
  `high_confidence` · score 0.918 · disproved by: The rule is wrong, and the CORS finding is real, if ANY of: (a) Access-Control-Allow-Credentials: true is also present; (b) ACAO is not a literal wildcard but an allowlisted or echoed origin; (c) the endpoint varies on Authorization, Cookie or mTLS state, proven by diffing the anonymous body against the authenticated one; (d) the response is intranet-only or otherwise not retrievable by the attacker without credentials. Any one of those turns the wildcard header into credentialed data exposure.
  sources: <https://www.zaproxy.org/docs/alerts/40040-3/> · <https://www.sonarsource.com/blog/never-underestimate-csrf-why-origin-reflection-is-a-bad-idea/>
- **An endpoint that answers a foreign-origin request with no `Access-Control-Allow-Origin` header at all is not a CORS finding: the CORS check returns failure immediately when the header is absent, so the attacker script never receives a readable body.**  
  `high_confidence` · score 0.918 · disproved by: The rule is wrong when the absent header is a symptom of the CORS layer failing only for that one case — for example a framework emits ACAO on the same route for `Origin: https://evil.example` but 500s or falls through to a handler branch that omits it for `Origin: null`, or the header is added by a CDN/proxy layer that only rewrites responses above a size threshold or cache status; the route is then genuinely misconfigured for the affected origins and the omission is the bug, not the policy.
  sources: <https://expressjs.com/en/resources/middleware/cors.html> · <https://fetch.spec.whatwg.org/>
- **An endpoint whose response is already public without a session is a CORS false positive and must not be reported as cross-origin data theft.**  
  `high_confidence` · score 0.899 · disproved by: A CORS finding survives only if the unauthenticated body differs from the credentialed cross-origin body; otherwise the exposure is pre-existing public access.
  sources: <https://bishopfox.com/blog/is-cors-obsolete> · <https://www.w3.org/TR/cors/>
- **A response carrying the literal `Access-Control-Allow-Origin: *` together with `Access-Control-Allow-Credentials: true` cannot leak credentialed data cross-origin, because the CORS check only short-circuits to success on the wildcard when the request's credentials mode is not "include"; a credentialed request falls through to the exact byte-serialization comparison against `*` and fails.**  
  `high_confidence` · score 0.8905 · disproved by: The rule is wrong and the finding is real when the server does NOT send a literal `*` but instead reflects or allowlists the requesting origin in ACAO (frameworks commonly special-case the `*` + credentials combination and emit the attacker's origin instead), or when the endpoint varies on an unauthenticated-but-per-user identifier such as a session-free profile id; then the credentialed CORS check succeeds and the body crosses origins.
  sources: <https://expressjs.com/en/resources/middleware/cors.html> · <https://fetch.spec.whatwg.org/>

## Evidence

- **A single hand-sent OPTIONS probe is not valid evidence of what a browser will do, because the browser caches the preflight decision for the number of seconds given by `Access-Control-Max-Age` (5 by default) and will answer the real request from that cache without re-probing the server.**  
  `high_confidence` · score 0.8905 · disproved by: The claim is false if the evidence set includes two independent observations: the raw OPTIONS exchange itself plus a browser-side trace (DevTools network panel or HAR) showing the subsequent cross-origin request either issuing a fresh preflight or reusing a cached one, which establishes what the user agent actually did rather than what the server would have answered.
  sources: <https://expressjs.com/en/resources/middleware/cors.html> · <https://fetch.spec.whatwg.org/>
- **A cross-origin write shaped like an HTML form submission is delivered by the browser with no CORS preflight and no Access-Control-Allow-Origin opt-in from the target, so a 200 on that request is a same-origin action taken on the victim's behalf, not a read the browser blocked.**  
  `high_confidence` · score 0.8905 · disproved by: The claim is false when the request is in fact preflighted - a custom header, a non-simple Content-Type such as application/json, or a DELETE - and the server's OPTIONS response withholds the Access-Control-Allow-Origin value, in which case the browser never sends the write and no state change is reachable cross-origin. It is also false when the endpoint validates an anti-CSRF token, a custom header or the Origin value, and false when the durable effect is not attacker-meaningful.
  sources: <https://cwe.mitre.org/data/definitions/1275.html> · <https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS>
- **An Access-Control-Allow-Origin: null allowlist entry is exploitable when any attacker-reachable document can issue requests in a null origin, because sandboxed iframes and local files send Origin: null and the reflection becomes indistinguishable from a trusted origin.**  
  `high_confidence` · score 0.8665 · disproved by: The claim is wrong when the response never carries ACAO with the null origin, when no attacker-controlled document can be made to run in a null origin (no upload-and-render path, PDF or HTML preview, or sandboxed viewer), or when the endpoint varies its response on something other than Origin so the null response is a generic error page.
  sources: <https://developer.chrome.com/blog/private-network-access-preflight> · <https://portswigger.net/web-security/cors/>

## Variant

- **CORS regex Origin bypass is a variant where a regex whitelist for Origin can be bypassed by an Origin that matches the pattern but is not a trusted host.**  
  `high_confidence` · score 0.893 · disproved by: Refuted when attacker Origins containing a trusted string as a substring receive no reflection and only exact whitelisted Origins are echoed.
  sources: <https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS> · <https://portswigger.net/web-security/cors>
- **CORS subdomain trust is a variant where a trusted subdomain Origin is reflected, and a subdomain an attacker can obtain is used to read the API response.**  
  `high_confidence` · score 0.893 · disproved by: Refuted when a subdomain Origin that is not explicitly whitelisted receives no reflection and the response carries no allow header for that Origin.
  sources: <https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS> · <https://portswigger.net/web-security/cors>
- **Reflecting the request Origin in Access-Control-Allow-Origin without validation, or using prefix or suffix whitelist matching, allows any attacker-controlled origin to read credentials-bearing responses when Access-Control-Allow-Credentials is true.**  
  `high_confidence` · score 0.8905 · disproved by: CORS is never a replacement for server-side protection of sensitive data; the API must still apply authentication and server-side access control. If the API enforces authorization on the resource, a CORS misconfiguration alone does not leak data to an attacker origin. Wildcard origins and Access-Control-Allow-Origin: null should also be avoided.
  sources: <https://www.w3.org/TR/cors/> · <https://portswigger.net/web-security/cors>
- **Failing to send Vary: Origin on a dynamically generated CORS response lets a shared cache serve a response allowed for one origin to a different, untrusted origin.**  
  `high_confidence` · score 0.8445 · disproved by: The claim does not hold if the caching layer explicitly includes the Origin request header in its cache key, or if the Access-Control-Allow-Origin value is a static, hardcoded allowlist stored outside the dynamic response path.
  sources: <https://cwe.mitre.org/data/definitions/942.html> · <https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/>
- **Configuring Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true is invalid and browser-blocked; but a standalone wildcard on authenticated APIs is still a serious data-exposure risk.**  
  `high_confidence` · score 0.8445 · disproved by: The claim does not hold if ACAC is false and the affected endpoint is genuinely public with no authentication, so no session data is at risk; and if the endpoint is unauthenticated, the wildcard only affects browsers rendering the response, which is the least-privileged scenario.
  sources: <https://cwe.mitre.org/data/definitions/942.html> · <https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/>
- **A server that accepts Origin: null (sandboxed iframe origins) in its CORS policy and echoes or allows it grants trust to an origin that sandboxed contexts can obtain without any user interaction.**  
  `high_confidence` · score 0.8255 · disproved by: The claim does not apply when the API never receives a null Origin in practice (only browser-navigated requests and sandboxed iframes set Origin), or when null is explicitly rejected and not echoed into Access-Control-Allow-Origin.
  sources: <https://cwe.mitre.org/data/definitions/942.html> · <https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/>

## Bypass

- **An Access-Control-Allow-Origin header that echoes the raw request Origin instead of a fixed allowlisted host is a misconfiguration: any attacker-controlled origin is accepted and its cross-origin reads are permitted.**  
  `high_confidence` · score 0.894 · disproved by: The claim is wrong when ACAO is a constant that differs from the request Origin, or when the server validates the origin against an allowlist and only the exact trusted origin passes; then the header is a fixed allowlist, not reflection.
  sources: <https://portswigger.net/web-security/cors/> · <https://www.w3.org/TR/cors/>
- **When a cross-origin request carries a non-safelisted method or header, the protective control is the CORS preflight, not the absence of ACAO on the final response: the browser asks permission first, so a server that answers the preflight permissively (or fails to distinguish OPTIONS from other methods) is the bypass point even if the eventual response omits ACAO.**  
  `high_confidence` · score 0.8905 · disproved by: The claim is false when the attacker request is CORS-safelisted in method, headers and content type, in which case no preflight is sent at all and the only control is the CORS check on the single response; conversely a server that rejects the preflight with a 4xx still blocks the real request, so permissiveness in the preflight alone is only a bypass if the real request also fires.
  sources: <https://developer.chrome.com/blog/private-network-access-preflight> · <https://fetch.spec.whatwg.org/>
- **The combination Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true is not always blocked: server frameworks that special-case the wildcard + credentials pair can emit the requesting origin, making credentialed cross-origin reads possible. The browser rejection is conditional on the server actually sending a literal *.**  
  `high_confidence` · score 0.8355 · disproved by: The claim is wrong when the server sends a literal * and does not reflect the origin, because the browser short-circuits the credentialed check against * and fails; the bypass only fires when the server instead reflects the requester's origin for that origin.
  sources: <https://expressjs.com/en/resources/middleware/cors.html> · <https://fetch.spec.whatwg.org/>
- **Allowlists that use substring, suffix, prefix, or unescaped-regex matching (for example 'example.com' matching 'evil-example.com') let an attacker craft an allowed origin and read responses.**  
  `high_confidence` · score 0.8255 · disproved by: The claim does not hold when the allowlist uses exact string equality against a fixed list, and the response sets Vary: Origin so that CDNs and proxies do not cache a response across different origins.
  sources: <https://cwe.mitre.org/data/definitions/942.html> · <https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/>

## Chain Link

- **A CORS misconfiguration chains with XSS: if an origin is allowed to read a target's responses, a stored or reflected XSS in that origin can exfiltrate data from any origin the target trusts, widening the XSS reach beyond its own origin.**  
  `high_confidence` · score 0.803 · disproved by: The claim is wrong when the targeted endpoint returns identical bodies for anonymous and credentialed callers, or the response is blocked by a cross-origin resource policy (CORP) the attacker page cannot satisfy, so no differing data reaches the attacker script.
  sources: <https://portswigger.net/web-security/cors/> · <https://www.w3.org/TR/cors/>
- **A CORS misconfiguration is an effective chain link for XSS: if an origin is allowed to read a target's responses, a stored or reflected XSS in that origin can exfiltrate data from any origin the target trusts, widening the reach of the XSS beyond its own origin.**  
  `high_confidence` · score 0.803 · disproved by: The claim is wrong when the targeted endpoint returns identical bodies for anonymous and credentialed callers, or the response is blocked by a cross-origin resource policy (CORP) the attacker page cannot satisfy, so no differing data reaches the attacker script.
  sources: <https://portswigger.net/web-security/cors/> · <https://www.w3.org/TR/cors/>

## Misconfiguration

- **Echoing the incoming Origin header verbatim into Access-Control-Allow-Origin, combined with Access-Control-Allow-Credentials: true, completely nullifies the Same-Origin Policy for any third-party origin.**  
  `high_confidence` · score 0.9165 · disproved by: The claim does not hold when the server validates the Origin against an exact, fixed allowlist before echoing it, or when the ACAC flag is absent on unauthenticated endpoints only. A verified exact-match allowlist means only the configured origins are echoed, so no arbitrary third-party is trusted.
  sources: <https://cwe.mitre.org/data/definitions/942.html> · <https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/>

## Vulnerability

- **A CORS misconfiguration (e.g., reflecting an arbitrary Origin or trusting a permissive cross-domain whitelist) disables the same-origin policy, letting a malicious site read authenticated responses from the victim's browser.**  
  `high_confidence` · score 0.8965 · disproved by: If Access-Control-Allow-Origin is absent or set to a fixed, allowlisted origin; if Access-Control-Allow-Credentials is absent or set to false; or if the server rejects the attacker-controlled Origin with a non-200 refusal, the misconfiguration is neutralized and cross-origin reads are blocked.
  sources: <https://cwe.mitre.org/data/definitions/942.html> · <https://blog.yunolay.com/cors-misconfiguration-and-exploitation/> · <https://portswigger.net/kb/issues/00200600_cross-origin-resource-sharing>

## False-positive rules

- **Hypothesis:** A CORS endpoint reflects an arbitrary attacker Origin with Access-Control-Allow-Credentials:true, therefore an attacker's page can steal the victim's data
  - **Invalidated by:** The cited paths returned a byte-identical application shell rather than JSON and appear nowhere in the bundle; the application keys every data call on an Authorization or caller-supplied token, so the browser never attaches a credential cross-origin; zero Set-Cookie on any path, so there is nothing for the attacker's page to read; and the client never uses credentials:'include'
  - **Rule:** Reflection plus ACAC:true is only credential theft when a secret is keyed on something the browser attaches automatically. Prove a cookie-keyed or ambient-credential read exists on the SAME path: a Set-Cookie, a cookie-backed data call, or credentials:'include' actually used in the client. If the data is Authorization-keyed, there is no cross-origin read to perform

- **Hypothesis:** CORS reflection on one host and session cookies on another host means the account family is vulnerable to cross-origin credential theft
  - **Invalidated by:** No host in the family had all three. Reflect-only hosts issued no cookie and their canonical data paths 404'd; cookie-only hosts emitted no CORS headers at all; one host pinned ACAO to a fixed developer origin with no reflection
  - **Rule:** The exploitable condition is CONJUNCTIVE and lives on a single path: arbitrary-Origin reflection AND ACAC:true AND a cookie on that same path. Reflection on host A with cookies on host B is two harmless facts, not a finding - probe for the combination before reporting it

- **Hypothesis:** A hardcoded Access-Control-Allow-Origin value in the response plus Access-Control-Allow-Credentials:true is an exploitable CORS misconfiguration
  - **Invalidated by:** The ACAO value was byte-identical regardless of the Origin sent - the server pinned it rather than reflecting. A pinned ACAO cannot be matched by an attacker origin, so the browser blocks the credentialed read
  - **Rule:** CORS reflection requires the ACAO value to CHANGE with the Origin header. Send an attacker Origin and a second arbitrary Origin and compare: identical values are a pinned allowlist, and pinned-plus-ACAC is not exploitable. Word the finding as 'reflects' only after you have observed it vary

- **Hypothesis:** Access-Control-Allow-Origin: * with NO Access-Control-Allow-Credentials: true header is not a CORS data-leak finding on an endpoint whose responses are identical for authenticated and anonymous callers: the browser will not attach cookies, TLS client certs or the Authorization header, so the attacker page reads the same public body a logged-out visitor already gets.
  - **Invalidated by:** The rule is wrong, and the CORS finding is real, if ANY of: (a) Access-Control-Allow-Credentials: true is also present; (b) ACAO is not a literal wildcard but an allowlisted or echoed origin; (c) the endpoint varies on Authorization, Cookie or mTLS state, proven by diffing the anonymous body against the authenticated one; (d) the response is intranet-only or otherwise not retrievable by the attacker without credentials. Any one of those turns the wildcard header into credentialed data exposure.
  - **Rule:** Access-Control-Allow-Origin: * with NO Access-Control-Allow-Credentials: true header is not a CORS data-leak finding on an endpoint whose responses are identical for authenticated and anonymous callers: the browser will not attach cookies, TLS client certs or the Authorization header, so the attacker page reads the same public body a logged-out visitor already gets.

- **Hypothesis:** An endpoint whose response is already public without a session is a CORS false positive and must not be reported as cross-origin data theft.
  - **Invalidated by:** A CORS finding survives only if the unauthenticated body differs from the credentialed cross-origin body; otherwise the exposure is pre-existing public access.
  - **Rule:** An endpoint whose response is already public without a session is a CORS false positive and must not be reported as cross-origin data theft.

- **Hypothesis:** An endpoint that answers a foreign-origin request with no `Access-Control-Allow-Origin` header at all is not a CORS finding: the CORS check returns failure immediately when the header is absent, so the attacker script never receives a readable body.
  - **Invalidated by:** The rule is wrong when the absent header is a symptom of the CORS layer failing only for that one case — for example a framework emits ACAO on the same route for `Origin: https://evil.example` but 500s or falls through to a handler branch that omits it for `Origin: null`, or the header is added by a CDN/proxy layer that only rewrites responses above a size threshold or cache status; the route is then genuinely misconfigured for the affected origins and the omission is the bug, not the policy.
  - **Rule:** An endpoint that answers a foreign-origin request with no `Access-Control-Allow-Origin` header at all is not a CORS finding: the CORS check returns failure immediately when the header is absent, so the attacker script never receives a readable body.

- **Hypothesis:** A response carrying the literal `Access-Control-Allow-Origin: *` together with `Access-Control-Allow-Credentials: true` cannot leak credentialed data cross-origin, because the CORS check only short-circuits to success on the wildcard when the request's credentials mode is not "include"; a credentialed request falls through to the exact byte-serialization comparison against `*` and fails.
  - **Invalidated by:** The rule is wrong and the finding is real when the server does NOT send a literal `*` but instead reflects or allowlists the requesting origin in ACAO (frameworks commonly special-case the `*` + credentials combination and emit the attacker's origin instead), or when the endpoint varies on an unauthenticated-but-per-user identifier such as a session-free profile id; then the credentialed CORS check succeeds and the body crosses origins.
  - **Rule:** A response carrying the literal `Access-Control-Allow-Origin: *` together with `Access-Control-Allow-Credentials: true` cannot leak credentialed data cross-origin, because the CORS check only short-circuits to success on the wildcard when the request's credentials mode is not "include"; a credentialed request falls through to the exact byte-serialization comparison against `*` and fails.
