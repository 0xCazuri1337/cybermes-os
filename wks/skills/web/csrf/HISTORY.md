# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 45 (supported 44), FP rules 12, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-06 15:08 — 204 diff lines
- items: 9 (supported 1), FP rules 0, chains 0, state researching
- still missing: items, supported_items, fp_rules, chain, skill

```diff
--- csrf@current
+++ csrf@new
@@ -15,196 +15,19 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-352 · OWASP A01:2021
-> evidence: 45 items, 44 supported, 12 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 9 items, 1 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, supported_items, fp_rules, chain, skill
 
 A state-changing request is accepted from another origin because the server never proves the request was intentionally initiated.
 
 **Also called:** csrf, cross site request forgery, xsrf, csrf token bypass
 
 
-## Prerequisites (do not start without these)
-
-- A cross-site request forgery finding is only actionable if the target exposes a relevant state-changing action; without one there is nothing to forge and the report does not stand.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If every request reachable at the endpoint is read-only and produces no state change for the victim, the cross-site request forgery claim is refuted.
-  - Sources: <https://portswigger.net/web-security/csrf> · <https://www.rfc-editor.org/rfc/rfc9110.txt> · <https://kathan19.gitbook.io/howtohunt/csrf/csrf.md>
-- CSRF is exploitable only when all three conditions hold together: a relevant attacker-interesting action, session identification relying only on cookies the browser auto-attaches, and no unpredictable request parameter the attacker would have to know.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Any one of the three conditions is absent at the endpoint: there is no attacker-interesting state change, the session is bound to something the browser will not auto-send cross-site (a custom header the SOP blocks), or the request requires a parameter value the attacker cannot read or guess (a current password, a server-stored one-time code, a fresh synchronizer token bound to the victim session).
-  - Sources: <https://cwe.mitre.org/data/definitions/352.html> · <https://portswigger.net/web-security/csrf>
-
 ## Techniques (what to change)
 
-- A GraphQL endpoint that enforces CSRF only on POST is open to state-changing mutations triggered by a self-submitted form with method=GET in a logged-in victim's browser.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Enforce a CSRF token for every HTTP method including GET, or reject GET requests to the GraphQL endpoint entirely.
-  - Sources: <https://portswigger.net/web-security/csrf> · <https://hackerone.com/reports/1122408>
-- A WebSocket handshake that relies on the session cookie is a CSRF target, so cross-site WebSocket hijacking is the same request-forgery class aimed at a different handshake.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The server rejects the upgrade when the Origin is not on an allowlist, or requires a per-connection token in the query or subprotocol that the attacker's page cannot read.
-  - Sources: <https://cwe.mitre.org/data/definitions/352.html> · <https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions>
-- A cross-site request forgery proof-of-concept can be a standalone auto-submitting HTML form placed on an attacker page, so the evidence reproduces with no session scripting and shows the forged request originates cross-origin.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Opening the generated auto-submit page from an origin the target does not trust produces no state change in the victim account, so the page proves nothing.
-  - Sources: <https://portswigger.net/web-security/csrf> · <https://www.rfc-editor.org/rfc/rfc9110.txt> · <https://kathan19.gitbook.io/howtohunt/csrf/csrf.md>
-- A hunter can break anti-forgery defences without ever forging a token value, by changing the request shape itself: switching the request method POST to GET, dropping the token parameter, blanking it, replaying an unused valid token, feeding the victim the attacker's own token, matching only the token's length, mutating one character, or switching Content-Type to a multipart form instead of json/x-www-form-urlencoded.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the endpoint rejects every one of those mutations (method switch, removed/blanked/altered token, replayed or attacker-supplied token, Content-Type change, stripped referer) with the same consistent rejection, the anti-forgery control is holding.
-  - Sources: <https://cwe.mitre.org/data/definitions/1275.html> · <https://www.rfc-editor.org/rfc/rfc9110.txt> · <https://kathan19.gitbook.io/howtohunt/csrf/cross_site_request_forgery_bypass.md>
-- A state-changing request replayed from an attacker origin without an anti-CSRF token succeeds when the session cookie carries no effective SameSite restriction.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the browser withholds the session cookie cross-site, or the server rejects the tokenless replay with 4xx and no state change, the CSRF replay does not reproduce.
-  - Sources: <https://bishopfox.com/blog/the-growing-concern-of-api-security> · <https://snyk.io/blog/how-to-protect-node-js-apps-from-csrf-attacks/>
-- CMS allows modification of configuration via CSRF attack against the administrator.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“CMS allows modification of configuration via CSRF attack against the administrat”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/352.html> · <https://owasp.org/www-community/attacks/csrf>
-- Ensure that the application is free of cross-site scripting issues ( CWE-79 ), because most CSRF defenses can be bypassed using attacker-controlled script.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Ensure that the application is free of cross-site scripting issues ( CWE-79 ), b”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/352.html> · <https://owasp.org/www-community/attacks/csrf>
-- Even where the directly reachable sink is a GET (non-state-changing), chaining two CSPT primitives — GET CSPT2CSRF fetching attacker-uploaded JSON with a crafted `id`, feeding a second POST CSPT2CSRF — reaches state-changing POST endpoints. This GET-to-POST chaining (incl. file upload/download gadgets, Jan 2025 follow-up) is a distinct sub-technique from the direct POST sink in CSRF-1 and not in DIGEST.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** Upload JSON with a traversal-crafted `id` and point the GET sink at the uploaded file's download URL. If the second request is not issued, or the POST endpoint enforces step-up/re-auth/per-endpoint authz independent of the front-end token, the chain does not complete.
-  - Sources: <https://portswigger.net/web-security/csrf> · <https://blog.doyensec.com/2024/07/02/cspt2csrf.html> · <https://blog.doyensec.com/2024/12/03/cspt-with-eval-villain.html>
-- Rejecting unsafe methods when Sec-Fetch-Site is cross-site, with a mandatory fallback to Origin verification on browsers that omit the headers, blocks CSRF without any token and no client change.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The server accepts unsafe methods with Sec-Fetch-Site: cross-site, or the check is present but there is no Origin/Referer fallback so any client omitting the headers is admitted by default.
-  - Sources: <https://www.w3.org/TR/fetch-metadata/> · <https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html>
-- When attacker-controlled input (query/fragment/path param) is concatenated into a URL path that the page's own JS passes to `fetch()`, `../` traversal re-points a same-origin, credentialed, token-carrying request to an unintended admin endpoint. Every classic CSRF defence passes it: `SameSite=Strict` (victim navigated to legit origin), `Origin/Referer` allowlist (legit's own origin), Fetch Metadata `Sec-Fetch-Site: same-origin`, and a *valid* anti-CSRF token attached by the front-end. Named/systematised by Maxence Schmitt, OWASP Global AppSec Lisbon 2024; confirmed in Rocket.Chat, Mattermost.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** Supply a `../` traversal payload in the suspected source parameter. If the resulting request goes to the intended endpoint only (no path re-pointing), or the re-pointed endpoint rejects the request / enforces per-endpoint authorization + re-auth, CSPT2CSRF does not reproduce on that sink.
-  - Sources: <https://github.com/armourinfosec/Offensive-Web-Application-Security/blob/main/Client-Side-Attacks/Client-Side-Path-Traversal.md> · <https://blog.doyensec.com/2024/07/02/cspt2csrf.html> · <https://www.doyensec.com/resources/Doyensec_CSPT2CSRF_Whitepaper.pdf>
-- web interface allows password changes or stopping a virtual machine via CSRF.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“web interface allows password changes or stopping a virtual machine via CSRF”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/352.html> · <https://owasp.org/www-community/attacks/csrf>
-
-## Tests
-
-- A CSRF flaw is proven when a state-changing request succeeds with no CSRF token when delivered cross-site, because the server relies only on the automatically included session cookie.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the no-token cross-site request is rejected and the state is unchanged, while the legitimate request with a valid token succeeds, so the token is enforced The distinguishing check is the resulting state after the no-token cross-site request versus the resulting state after the valid-token baseline request If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://owasp.org/www-community/attacks/csrf> · <https://portswigger.net/web-security/csrf>
-- A CSRF flaw is supported when session cookies are included in cross-site requests because no SameSite restriction is set, allowing the browser to attach credentials to a forged request.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the session cookie is not attached to the cross-site request and the action is not performed, so SameSite or equivalent restrictions prevent the forgery The distinguishing check is whether the session cookie was attached to the cross-site request and the resulting state change versus the same-site baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://owasp.org/www-community/attacks/csrf> · <https://portswigger.net/web-security/csrf>
-- CSRF without token is proved by performing a state-changing request without a CSRF token from a cross-origin site and observing the change applied.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when a cross-origin state-changing request without a token is rejected and the state remains unchanged.
-  - Sources: <https://cwe.mitre.org/data/definitions/352.html> · <https://owasp.org/www-community/attacks/csrf>
-
-## Validation bar (how to prove it)
-
-- A CSRF defense that relies only on Referer header validation is bypassable, because the Referer header can be suppressed or forged and the server then accepts the forged request.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when requests with a missing or forged Referer header are rejected and the state is unchanged, so the validation fails closed The distinguishing check is the resulting state after the missing-Referer request versus the resulting state after the legitimate-Referer baseline request If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://owasp.org/www-community/attacks/csrf> · <https://portswigger.net/web-security/csrf>
-- A cross-site POST that changes server state while carrying the victim's ambient cookie and no anti-CSRF token proves CSRF rather than a same-origin caller.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the replayed cross-site request is rejected with 401 or 403, or if the state change is absent when compared against the same-origin baseline, then no CSRF exists and the observation is a same-origin authorization control doing its job.
-  - Sources: <https://www.w3.org/TR/fetch-metadata/> · <https://blog.qualys.com/product-tech/2017/01/26/cross-site-request-forgery-what-happened-to-the-sleeping-giant>
-- CSRF is only reportable on an endpoint whose effect survives being reached without the victim's intent, so the decisive evidence is a state change caused by a cross-site request, not a 200 on a hand-rolled POST.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The rule is void when the effect is not observable and not attacker-meaningful - a GET that only increments a counter nobody can read, writes a cache entry, or logs a hit is not a reportable CSRF even though it technically mutates. It also fails if the endpoint's state change requires an anti-CSRF artefact the attacker cannot obtain even cross-site, such as a one-time code delivered out of band. And a cross-origin delivery is not achievable for every endpoint class: a request that requires a preflighted custom header, a non-simple Content-Type, or a fetch with credentials omitted never leaves the attacker page, so 'no cross-origin vector' is a real and reportable negative, not an excuse.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc9110.txt> · <https://docs.djangoproject.com/en/5.0/ref/csrf/>
-
-## False-positive rules (when to reject it)
-
-- A CSRF finding against a low-privilege victim is still a real finding; the privileged-role case raises impact but must not be reported as a distinct or additional vulnerability.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The endpoint enforces a server-side proof of intentional user action, such as a synchronizer token validated on every unsafe method, a re-authentication challenge, or a same-origin header check with fallback, in which case the role of the victim changes the impact of a compromise but cannot create the forgery.
-  - Sources: <https://cwe.mitre.org/data/definitions/352.html> · <https://portswigger.net/web-security/csrf>
-- A CSRF validation failure that occurs only after a fresh login is token rotation working as designed, not a control failure - the pre-login form legitimately holds a stale token.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The rule is wrong if the failure persists after the page is reloaded post-login, which means the mismatch is structural rather than temporal - a session-rotation bug, a token stored in the session while the form reads a cookie, a per-request mask the server never unmasks, or a multi-tab token cache serving a value from a different session. It is also wrong if the secret does not actually rotate but the failure still correlates with login, which points at a login handler that rewrites the cookie without updating the stored secret. And rotation at login is a genuine weakness in one specific case: an endpoint that accepts the previous secret as well as the current one, so a token captured before the victim's login still validates afterwards.
-  - Sources: <https://docs.djangoproject.com/en/5.0/ref/csrf/> · <https://guides.rubyonrails.org/security.html>
-- A state-changing POST that succeeds from an attacker page is not CSRF when the session cookie is SameSite=Strict or SameSite=Lax, because the browser withholds it on cross-site subresource requests.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A SameSite=Lax cookie is still sent on a cross-site top-level GET navigation, so any state change reachable by GET, or any endpoint that also honours a cookie-less cross-site POST because the session is re-established from another channel, is genuinely exploitable despite the attribute.
-  - Sources: <https://httpwg.org/http-extensions/draft-ietf-httpbis-rfc6265bis.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught>
-- An API endpoint authenticated only by an Authorization header and no ambient cookie is not CSRF-exploitable, because no cross-origin page can make the browser attach the credential.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A permissive Access-Control-Allow-Origin with Allow-Credentials makes the credential attachable cross-origin, and an API that mirrors the Authorization value into a cookie, or accepts a token in a query string that a cross-site img or form can carry, restores the vector with no cookie present at all.
-  - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught>
-- An attacker who supplies both halves of a synchroniser-token pair - a CSRF cookie they choose plus a POST field containing the same value - has not demonstrated CSRF, because a cross-origin attacker has no channel to write the victim's cookie.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The rule breaks down in two real situations. First, subdomain or sibling-origin cookie injection: if any attacker-reachable host can set a cookie on the parent domain - via a cookie-tossing endpoint, an open redirect onto the parent, a permissive Domain attribute, or XSS on a subdomain - then the attacker does have a channel to plant the cookie half of the pair and the synchroniser token collapses. Second, if the application accepts the token from a header or query parameter that a simple cross-origin request can set, or compares only a substring or a truncated value, the pair is forgeable without cookie write at all. A finding backed by either of those is genuine CSRF despite the pairing.
-  - Sources: <https://docs.djangoproject.com/en/5.0/ref/csrf/> · <https://www.rfc-editor.org/rfc/rfc6265.txt>
-- An endpoint that answers only safe methods (GET/HEAD) and only reads state is not a CSRF finding for having no anti-CSRF token: the CSRF precondition is that the victim sends a request that triggers a state change, and a GET that changes nothing cannot be ridden.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It IS CSRF if the same GET (a) mutates state - deletes, archives, toggles, subscribes, confirms, transfers - (b) triggers a state change through a redirect or JS handler the GET returns, or (c) the endpoint accepts POST as an alias for the same action. Prove it by replaying the cross-site GET with a victim cookie and observing a server-side state delta, not by reading the HTML form for a token.
-  - Sources: <https://capec.mitre.org/data/definitions/62.html> · <https://www.zaproxy.org/docs/alerts/10202/>
-
-## Evidence requirements
-
-- A code change deployed on 2022-02-14 disabled the CSRF protection on all Stripe Dashboard endpoints, letting a cross-site form POST change the victim's email subscription settings without a token; the flaw was fixed on 2022-03-03.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Retain CSRF middleware globally, restrict the disabled actions to non-sensitive operations requiring step-up authentication, or ensure no state-changing action is reachable cross-origin.
-  - Sources: <https://cwe.mitre.org/data/definitions/352.html> · <https://hackerone.com/reports/1483327>
-- A convincing observation for this class is: The captured data is whatever followed the injection point in the response: CSRF tokens, email content, financial data.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (xss.technique.dangling_markup.exfiltrates_without_script_execution) states the full boundary.
-  - Sources: <https://cwe.mitre.org/data/definitions/79.html> · <https://portswigger.net/web-security/cross-site-scripting/dangling-markup>
-- A web application that identifies the user only through a session cookie, with no anti-CSRF token, custom request header, or origin check, lets an attacker forge state-changing requests that execute as the victim.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The state-changing endpoint requires a secret, unpredictable CSRF token per session, issues a custom request header the attacker cannot set cross-origin, verifies Origin or Referer against its own domain, or the session cookie is set with SameSite=Strict and no sibling-subdomain bypass is available.
-  - Sources: <https://cwe.mitre.org/data/definitions/352.html> · <https://portswigger.net/web-security/csrf>
-- An endpoint that derives its CSRF decision from the Origin header it receives proves nothing when the header can be made to carry the victim's own origin, because the check and the forgery then agree by construction and the forged request is accepted with a 200 and the state change applied.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false when the server rejects the request whenever Origin is absent or differs from its own host, when the header cannot be reflected or overridden by any reachable path, or when an independent anti-CSRF token is still required. It is likewise false if the forged-Origin request is refused with 403, and false when the endpoint's effect is not attacker-meaningful or is undone before an attacker could use it.
-  - Sources: <https://cwe.mitre.org/data/definitions/1275.html> · <https://www.rfc-editor.org/rfc/rfc6454.html>
... (truncated)
```

## 2026-12-06 16:25 — 58 diff lines
- items: 9 (supported 9), FP rules 2, chains 0, state researching
- still missing: items, chain, skill

```diff
--- csrf@current
+++ csrf@new
@@ -15,19 +15,52 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-352 · OWASP A01:2021
-> evidence: 9 items, 1 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, supported_items, fp_rules, chain, skill
+> evidence: 9 items, 9 supported, 2 FP rules, 0 chains
+> maturity: **researching** — missing: items, chain, skill
 
 A state-changing request is accepted from another origin because the server never proves the request was intentionally initiated.
 
 **Also called:** csrf, cross site request forgery, xsrf, csrf token bypass
 
 
+## Recon signals (where to look)
+
+- Detection methodology: enumerate state-changing endpoints, verify CSRF token presence and validation, test SameSite cookie configuration, attempt CSRF exploit  _(merged 1 duplicate row(s))_
+  - **Disproof:** False positives: endpoints with CSRF token but scanner misses it, endpoints requiring re-auth, GET requests (should not be state-changing). Must verify actual exploitability.
+  - Sources: <local://csrf-testing> · <local://owasp-csrf-testing> · <local://portswigger-csrf-testing>
+
 ## Techniques (what to change)
 
+- CSRF token leakage via Referer header, URL parameters, or CORS misconfiguration enables CSRF bypass  _(merged 1 duplicate row(s))_
+  - **Disproof:** Token in POST body or custom header (not URL). Referrer-Policy: strict-origin-when-cross-origin. CORS properly configured. High-entropy tokens. Token rotation per request/session.
+  - Sources: <local://cors-csrf-token-leak> · <local://csrf-token-leak> · <local://owasp-csrf-token-exposure>
+- CSRF via JSON content-type (application/json) using fetch() with credentials: include  _(merged 1 duplicate row(s))_
+  - **Disproof:** CSRF token in JSON body or custom header. SameSite cookies. CORS not allowing credentials from arbitrary origins. Preflight validation (but text/plain bypasses).
+  - Sources: <local://json-csrf> · <local://owasp-csrf-json> · <local://portswigger-json-csrf>
 - Cross-Site Request Forgery forces authenticated user to execute unwanted state-changing action  _(merged 1 duplicate row(s))_
   - **Disproof:** CSRF tokens (synchronizer pattern) validated server-side. SameSite cookies (Lax/Strict) prevent cross-site sends. Double-submit cookie pattern. Custom request headers (X-Requested-With) validated. Re-authentication for sensitive actions.
-  - Sources: <local://owasp-csrf> · <local://portswigger-csrf>
+  - Sources: <local://mitre-t1556-002> · <local://owasp-csrf> · <local://portswigger-csrf>
+- Login CSRF forces victim to log into attacker's account, enabling session fixation and data disclosure  _(merged 1 duplicate row(s))_
+  - **Disproof:** CSRF token on login form. SameSite=Lax on session cookie (blocks cross-site POST but not top-level navigation). Re-authentication for sensitive actions.
+  - Sources: <local://login-csrf> · <local://owasp-login-csrf> · <local://portswigger-login-csrf>
+
+## False-positive rules (when to reject it)
+
+- False positive: GET request used for state-changing action - violates HTTP semantics but not CSRF per se  _(merged 1 duplicate row(s))_
+  - **Disproof:** N/A - false positive rule.
+  - Sources: <local://get-state-change-fp> · <local://http-method-semantics> · <local://rfc7231-safe>
+- False positive: SameSite=Lax cookies provide CSRF protection for most cross-site requests  _(merged 1 duplicate row(s))_
+  - **Disproof:** N/A - false positive rule.
+  - Sources: <local://mdn-samesite> · <local://samesite-lax-default> · <local://samesite-protection>
+
+## Chaining opportunities
+
+- CSRF chains with XSS when XSS can read CSRF token or perform action directly  _(merged 1 duplicate row(s))_
+  - **Disproof:** CSP preventing XSS execution. HttpOnly cookies (but XSS can still fetch). XSS fix breaks chain at source.
+  - Sources: <local://owasp-xss-csrf-chain> · <local://portswigger-xss-csrf> · <local://xss-bypass-csrf>
+- CSRF chains with clickjacking when action requires single click and page is framable  _(merged 1 duplicate row(s))_
+  - **Disproof:** CSRF token breaks CSRF but not clickjacking. X-Frame-Options breaks clickjacking but not CSRF. Both needed.
+  - Sources: <local://csrf-clickjacking> · <local://owasp-clickjacking-csrf> · <local://portswigger-clickjacking-csrf>
 
 
 ## Hunt procedure
```

## 2026-12-06 17:41 — 63 diff lines
- items: 18 (supported 18), FP rules 4, chains 0, state researching
- still missing: chain, skill

```diff
--- csrf@current
+++ csrf@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-352 · OWASP A01:2021
-> evidence: 9 items, 9 supported, 2 FP rules, 0 chains
-> maturity: **researching** — missing: items, chain, skill
+> evidence: 18 items, 18 supported, 4 FP rules, 0 chains
+> maturity: **researching** — missing: chain, skill
 
 A state-changing request is accepted from another origin because the server never proves the request was intentionally initiated.
 
@@ -25,40 +25,40 @@
 
 ## Recon signals (where to look)
 
-- Detection methodology: enumerate state-changing endpoints, verify CSRF token presence and validation, test SameSite cookie configuration, attempt CSRF exploit  _(merged 1 duplicate row(s))_
+- Detection methodology: enumerate state-changing endpoints, verify CSRF token presence and validation, test SameSite cookie configuration, attempt CSRF exploit  _(merged 2 duplicate row(s))_
   - **Disproof:** False positives: endpoints with CSRF token but scanner misses it, endpoints requiring re-auth, GET requests (should not be state-changing). Must verify actual exploitability.
   - Sources: <local://csrf-testing> · <local://owasp-csrf-testing> · <local://portswigger-csrf-testing>
 
 ## Techniques (what to change)
 
-- CSRF token leakage via Referer header, URL parameters, or CORS misconfiguration enables CSRF bypass  _(merged 1 duplicate row(s))_
+- CSRF token leakage via Referer header, URL parameters, or CORS misconfiguration enables CSRF bypass  _(merged 2 duplicate row(s))_
   - **Disproof:** Token in POST body or custom header (not URL). Referrer-Policy: strict-origin-when-cross-origin. CORS properly configured. High-entropy tokens. Token rotation per request/session.
   - Sources: <local://cors-csrf-token-leak> · <local://csrf-token-leak> · <local://owasp-csrf-token-exposure>
-- CSRF via JSON content-type (application/json) using fetch() with credentials: include  _(merged 1 duplicate row(s))_
+- CSRF via JSON content-type (application/json) using fetch() with credentials: include  _(merged 2 duplicate row(s))_
   - **Disproof:** CSRF token in JSON body or custom header. SameSite cookies. CORS not allowing credentials from arbitrary origins. Preflight validation (but text/plain bypasses).
   - Sources: <local://json-csrf> · <local://owasp-csrf-json> · <local://portswigger-json-csrf>
-- Cross-Site Request Forgery forces authenticated user to execute unwanted state-changing action  _(merged 1 duplicate row(s))_
+- Cross-Site Request Forgery forces authenticated user to execute unwanted state-changing action  _(merged 2 duplicate row(s))_
   - **Disproof:** CSRF tokens (synchronizer pattern) validated server-side. SameSite cookies (Lax/Strict) prevent cross-site sends. Double-submit cookie pattern. Custom request headers (X-Requested-With) validated. Re-authentication for sensitive actions.
   - Sources: <local://mitre-t1556-002> · <local://owasp-csrf> · <local://portswigger-csrf>
-- Login CSRF forces victim to log into attacker's account, enabling session fixation and data disclosure  _(merged 1 duplicate row(s))_
+- Login CSRF forces victim to log into attacker's account, enabling session fixation and data disclosure  _(merged 2 duplicate row(s))_
   - **Disproof:** CSRF token on login form. SameSite=Lax on session cookie (blocks cross-site POST but not top-level navigation). Re-authentication for sensitive actions.
   - Sources: <local://login-csrf> · <local://owasp-login-csrf> · <local://portswigger-login-csrf>
 
 ## False-positive rules (when to reject it)
 
-- False positive: GET request used for state-changing action - violates HTTP semantics but not CSRF per se  _(merged 1 duplicate row(s))_
+- False positive: GET request used for state-changing action - violates HTTP semantics but not CSRF per se  _(merged 2 duplicate row(s))_
   - **Disproof:** N/A - false positive rule.
   - Sources: <local://get-state-change-fp> · <local://http-method-semantics> · <local://rfc7231-safe>
-- False positive: SameSite=Lax cookies provide CSRF protection for most cross-site requests  _(merged 1 duplicate row(s))_
+- False positive: SameSite=Lax cookies provide CSRF protection for most cross-site requests  _(merged 2 duplicate row(s))_
   - **Disproof:** N/A - false positive rule.
   - Sources: <local://mdn-samesite> · <local://samesite-lax-default> · <local://samesite-protection>
 
 ## Chaining opportunities
 
-- CSRF chains with XSS when XSS can read CSRF token or perform action directly  _(merged 1 duplicate row(s))_
+- CSRF chains with XSS when XSS can read CSRF token or perform action directly  _(merged 2 duplicate row(s))_
   - **Disproof:** CSP preventing XSS execution. HttpOnly cookies (but XSS can still fetch). XSS fix breaks chain at source.
   - Sources: <local://owasp-xss-csrf-chain> · <local://portswigger-xss-csrf> · <local://xss-bypass-csrf>
-- CSRF chains with clickjacking when action requires single click and page is framable  _(merged 1 duplicate row(s))_
+- CSRF chains with clickjacking when action requires single click and page is framable  _(merged 2 duplicate row(s))_
   - **Disproof:** CSRF token breaks CSRF but not clickjacking. X-Frame-Options breaks clickjacking but not CSRF. Both needed.
   - Sources: <local://csrf-clickjacking> · <local://owasp-clickjacking-csrf> · <local://portswigger-clickjacking-csrf>
 
```
