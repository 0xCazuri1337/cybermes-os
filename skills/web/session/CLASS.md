<!-- GENERATED from db/wks.db — do not edit -->
# Session Management Flaws

## Definition

Session identity, lifetime or binding is weaker than the operation's risk requires.

- **CWE:** 384
- **OWASP:** A07:2021
- **Surface:** identity
- **Aliases:** ["session fixation", "session management", "cookie flags", "session hijacking"]

Canonical home for `session`. Rendered from `db/wks.db` by `tools/taxonomy/build_taxonomy.py` — edit the rows, not this file.

## Root Cause

Not yet researched.

## Preconditions

**A session cookie must be revalidated server-side on every request that relies on it, so any endpoint that acts on the cookie without a lookup or signature check sits outside the session boundary and is a session-trust defect on its own.**

Take the captured session cookie and hit one authenticated endpoint twice: once with the cookie, once with the cookie header removed entirely, and compare status codes and bodies byte-for-byte. A correct deployment returns 200 then a 401 or a 302 to login, because validation happens per request and a failed cookie sends the client back to the authorization endpoint. Okta's own session guidance states the server should validate the cookie before processing any request on it, and Auth0's cookie flow shows the 302 raised specifically on unsuccessful cookie validation, which is the observable to look for. Record the exact status code and Location header in both cases.

*Disproof:* The claim fails if a cached or CDN-fronted response returns the same 200 body with no cookie because it was served from cache rather than a session lookup, or if the endpoint is deliberately public and returns identical bytes to an authenticated user. Both are artefacts of the test, not a missing validation.

## Attack Surface

Surface: **identity**.

The entry points and enabling conditions for this surface are enumerated under **Preconditions**; the observable signals are under **Detection**.

## Detection

**A session identifier that is a self-contained JWT keeps serving the claims captured at issuance, so a role or entitlement revoked server-side is still honoured in the session until the token expires; staleness shows up as a user retaining access they were demonstrably stripped of.**

Sign in as a test user and capture the session or access token, then decode the payload and note every authorization claim (roles, groups, plan, tenant). Have an administrator revoke the user's role or disable the account, confirm the revocation landed in the admin or IdP view, then replay the exact original request with the original token untouched. If it still returns 200 with the revoked privilege reflected in the response body, the session is carrying stale authorization. Okta's guidance that the information inside a JWT is a snapshot in time, and that a JWT cannot be revoked, is the mechanism you are testing for rather than assuming.

*Disproof:* The finding collapses if the replayed request was rejected, if the server re-derives authorization from live server-side session state rather than from the token claims, or if the revocation never actually took effect and the account is still enabled server-side, leaving no staleness to observe.

**A convincing observation for this class is: Step: with a valid session cookie, request the private endpoint and capture the response body as a baseline, then replay the same request with the cookie removed and a path suffix such as /x.css appended, comparing the two responses and the Age or X-Cache headers on both.**

Derived from cache_deception.validation.uri_keyed_cache_serves_another_identity, which states the boundary for this class. The observation above is what a report must contain to be believed: an artifact the reviewer can re-check, not a claim the hunter asserts. A finding without it is an assertion.

*Disproof:* Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (cache_deception.validation.uri_keyed_cache_serves_another_identity) states the full boundary.

**A convincing observation for this class is: Define acceptance before testing: HTTP 200, a redirect into an authenticated area, a Set-Cookie establishing a session, or an API response body containing another user's data.**

Derived from jwt.validation.rejection_is_not_a_finding, which states the boundary for this class. The observation above is what a report must contain to be believed: an artifact the reviewer can re-check, not a claim the hunter asserts. A finding without it is an assertion.

*Disproof:* Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (jwt.validation.rejection_is_not_a_finding) states the full boundary.

**Comparing a session token or secret with a plain string equality operator is a distinct defect from a missing cookie attribute, because it is a server-side timing oracle over attacker-chosen bytes, so a report must quote the comparison site rather than the Set-Cookie header.**

Mechanism: Comparing a session token or secret with a plain string equality operator is a distinct defect from a missing cookie attribute, because it is a server-side timing oracle over attacker-chosen bytes, so a report must quote the comparison site rather than the Set-Cookie header. How to apply it in the field: treat this as the evidence it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: If the comparison is inside a hash function, a constant-time primitive, or is against a value the attacker cannot vary incrementally (for example a fixed HMAC of a request the attacker cannot modify), there is no timing oracle and the finding collapses to a hardening note.

*Disproof:* If the comparison is inside a hash function, a constant-time primitive, or is against a value the attacker cannot vary incrementally (for example a fixed HMAC of a request the attacker cannot modify), there is no timing oracle and the finding collapses to a hardening note.

## Exploitation

**Attacker popup prompts a double-click (fake CAPTCHA/cookie banner), then `window.opener.location` navigates the parent to a sensitive page (OAuth authorize, payment, settings) while the popup covers it; first `mousedown` closes the popup, second click lands on the exposed sensitive button. No framing, so framing headers do not apply; top-level navigation carries `SameSite=Lax` cookies. Reported to affect major OAuth platforms; OWASP Cheat Sheet added a DoubleClickjacking section (server-side transaction authorization as primary defence). Not in DIGEST (which is entirely frame-based).**

2026 web-improve research (A2A/OpenCode cross-checked). Title: CJ-1. DoubleClickjacking (Yibelo, Dec 2024) — no iframe, bypasses X-Frame-Options / frame-ancestors / SameSite

*Disproof:* ** Reproduce the PoC against the target. If the sensitive button is disabled until a mouse-move/keyboard-Tab gesture, or requires transaction authorization / re-auth, or the second click does not dispatch to the target control, DoubleClickjacking does not reproduce.

**Session IDs and credentials exposed via URLs, logs, and Referer headers.**

When the session ID is sent in a URL parameter, it is written to browser history, bookmarks, referring sites, proxy and web server logs, and may be leaked through the Referer header.

*Disproof:* Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.

**The 302 occurs because, upon unsuccessful validation of the cookie, the server tries to redirect to the Authorization endpoint of the authorization server and sends this response to the client.**

ases where the authentication cookie is invalid or missing. The API call to the backend from the client happens in the background, so the client has to deal with any response from the server indicating the user should reauthenticate. 
 In the following sample application, this case is handled in a naive way by prompting the user to re-authenticate if the API call results in a 302 Redirect result. The 302 occurs because, upon unsuccessful validation of the cookie, the server tries to redirect to the Authorization endpoint of the authorization server and sends this response to the client. 
 ​ Example 
 The example application uses Node.js and Express to demonstrate the concepts covered above. 
 ​ Prerequisites 
 
 
 To follow along, make sure you have the  latest version of Node  installed. 
 
 
 Once Node is installed,  download or clone the source code  and open the project folder inside a terminal window. 
 # Clone the tutorial respository using SSH 
 git clone git@github.com:a

*Disproof:* Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The 302 occurs because, upon unsuccessful validation of the cookie, the server t”) does not occur under a test that isolates that control.

**The 302 occurs because, upon unsuccessful validation of the cookie, the server tries to redirect to the Authorization endpoint of the authorization server and sends this response to the client.**

ases where the authentication cookie is invalid or missing. The API call to the backend from the client happens in the background, so the client has to deal with any response from the server indicating the user should reauthenticate. 
 In the following sample application, this case is handled in a naive way by prompting the user to re-authenticate if the API call results in a 302 Redirect result. The 302 occurs because, upon unsuccessful validation of the cookie, the server tries to redirect to the Authorization endpoint of the authorization server and sends this response to the client. 
 ​ Example 
 The example application uses Node.js and Express to demonstrate the concepts covered above. 
 ​ Prerequisites 
 
 
 To follow along, make sure you have the  latest version of Node  installed. 
 
 
 Once Node is installed,  download or clone the source code  and open the project folder inside a terminal window. 
 # Clone the tutorial respository using SSH 
 git clone git@github.com:a

*Disproof:* Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The 302 occurs because, upon unsuccessful validation of the cookie, the server t”) does not occur under a test that isolates that control.

**For the application to work with authentication, express-openid-connect requires some environment variables to be present.**

etects any file changes. 
 ​ Explore the application 
 With the application open at  http://localhost:3000 , click the  Call API  button. You should see a message displayed on the screen. 
 
 Note that you were able to make the API call without being logged in. Let’s fix that by adding some middleware that requires the user to authenticate before the API call can be made. 
 ​ Set up environment 
 For the application to work with authentication, express-openid-connect requires some environment variables to be present. For this application, these variables can be specified in a .env file. Create a .env file in the root of the project directory and populate it with the following: 
 .env ISSUER_BASE_URL = " " 
 CLIENT_ID = " " 
 BASE_URL = "http://localhost:3000" 
 APP_SESSION_SECRET = " " 
 
 ​ Set up app in Auth0 
 
 
 Go to Dashboard > Applications > Applications and click Create Application . 
 
 
 Name your

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "For the application to work with authentication, express-openid-connect requires some envi".

**The authorization server POSTs the tokens to the redirect URI as a URL-encoded form post.**

nitiated (such as clicking on a Login button) 
 The browser client redirects to a /login route on the backend, or to the protected route depending on what the user did 
 The backend constructs a request to the authorization server’s /authorize endpoint and redirects the browser client there 
 The user is prompted to authenticate themselves using whatever method the authorization server presents 
 The authorization server POSTs the tokens to the redirect URI as a URL-encoded form post. The backend is able to retrieve those tokens by parsing the body data. 
 
 At this point, the user is authenticated and the backend has the required tokens. A cookie can now be created to represent this state on the client. The client browser is then redirected to a route that serves the SPA and also receives the authentication cookie. 
 From now on, this cookie is traded between the client and b

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The authorization server POSTs the tokens to the redirect URI as a URL-encoded form post.".

**Session termination is only proven by replaying the pre-logout session value against a protected endpoint after logout and observing that it no longer authenticates; a redirect to a login page in the UI is not evidence that the server-side record was destroyed.**

Two-phase test. Phase one: sign in, copy the exact Cookie header, and confirm it authenticates by replaying it and recording a 200. Phase two: sign out through the UI in the same browser, capture the new cookie value the server set, then replay the OLD pre-logout Cookie value in a request carrying no other credential. Interpret the result strictly: a 200 with authenticated content means logout cleared the browser jar but left the server-side session alive, so any captured or stolen value still works. Auth0's cookie flow makes the failure mode concrete because the cookie is the sole credential traded on each API call, so nothing else in the request can have saved the deployment.

*Disproof:* The test is invalid if the replayed request was sent from a browser whose own cookie jar the server could read implicitly, if a CDN served a cached authenticated body, or if logout in this deployment is by design client-side only with a short session lifetime you have not accounted for.

**Pre-deletion JWT accepted as post-recreation same-id user with new user's data.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: Deleted-account JWT id-reuse hijack (CVE-2025-4644 Payload CMS)

*Disproof:* Deletion revokes all JWTs / secret rotation invalidates; tokens bound to password-change epoch.

**Attacker-set `__Host-session` without Secure accepted and used as session.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: `__Host-` / `__Secure-` prefix bypass via `$Version` on Java servers (PortSwigger Cookie Chaos 2025)

*Disproof:* Cookie rejected unless prefix rules (Secure, Path=/, no Domain) enforced server-side.

**State-changing GET from `*.evil-sibling` carries session cookie under Lax.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: SameSite=Lax bypass via sibling-subdomain top-level navigation (CVE-2024-22424 Argo CD class)

*Disproof:* Session cookie uses `Strict`, or state changes require POST+CSRF token; sibling subdomains untrusted noted.

## Variations

**A JSON API that only enforces Content-Type: application/json can be bypassed by posting a text/plain body whose input names are JSON fragments; the browser sends it cross-origin without a CORS preflight, so SameSite session cookies attach and the server parses the form body as valid JSON.**

PortSwigger notes that a JSON endpoint is CSRF-resistant only if it rejects simple request types; if it also accepts a text/plain body (common), a text/plain payload that parses as valid JSON slips through. Because text/plain is a simple request, no CORS preflight is issued and the cross-site POST carries the SameSite session cookie. A server that checks only the Content-Type header, rather than validating JSON through the preflighted application/json path, is exposed.

*Disproof:* Reject application/x-www-form-urlencoded and text/plain for JSON APIs, require a custom header that forces a CORS preflight, or only read JSON through the application/json route.

**The defence against session-token guessing is the unpredictability of the token rather than any lockout on the identifier, so the bypass question is whether the token space is large enough that online guessing is infeasible, and the way to defeat it is to find a generator that produces guessable or low-entropy identifiers.**

Mechanism: The defence against session-token guessing is the unpredictability of the token rather than any lockout on the identifier, so the bypass question is whether the token space is large enough that online guessing is infeasible, and the way to defeat it is to find a generator that produces guessable or low-entropy identifiers. How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: If the identifier is derived from a cryptographically strong generator with at least 128 bits of entropy, guessing is computationally infeasible regardless of lockout absence; if the identifier is a monotonically increasing counter, a visible timestamp, or a hash of user-controlled public data, the entropy claim fails and the class is exploitable.

*Disproof:* If the identifier is derived from a cryptographically strong generator with at least 128 bits of entropy, guessing is computationally infeasible regardless of lockout absence; if the identifier is a monotonically increasing counter, a visible timestamp, or a hash of user-controlled public data, the entropy claim fails and the class is exploitable.

**An attacker who can renew a session identifier they guessed gains the victim session, because the server accepts a newly generated identifier without proving ownership of the guessed one.**

Test procedure: record the response with an unknown session identifier as the baseline, then present a guessed identifier as RENEW and compare the authenticated response against the baseline and against a random identifier as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A guessed identifier that becomes authenticated after RENEW shows the variant.

*Disproof:* Refuted when a guessed identifier presented as RENEW is treated as unknown and the response matches the baseline, so the attacker did not gain the session. The distinguishing check is the RENEW response for the guessed identifier versus the baseline.

**Regenerating the session cookie after an authentication state change creates a session variant where the old identifier is invalidated and a new one is issued, because the server replaces the cookie on privilege change.**

Test procedure: record the session identifier before authentication as the baseline, then authenticate and compare the identifier after against the baseline and against an unauthenticated request as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A new identifier after authentication with the old one rejected shows the regeneration variant.

*Disproof:* Refuted when the session identifier after authentication is identical to the pre-authentication identifier and the old one still works, so no regeneration occurred. The distinguishing check is the identifier before versus after authentication.

**A session fixation variant supplies the session identifier in the URL rather than a cookie, so a victim who follows the crafted link authenticates against the attacker's known session identifier.**

The sub-form is URL-based fixation: less secure session management allows session identifiers normally expected in a cookie to be specified on the URL, so emailing a malicious URL fixes the victim's session. The probe records a session identifier, then replays it in the URL of a fresh request and compares the session state with a cookie-only baseline, verifying the variant when the URL-supplied identifier is accepted as the session. Probe procedure: send a baseline request for an object the caller owns and record the response, then replay the same endpoint with one parameter changed and compare the response bodies, status codes and headers against the baseline. A differential that returns another identity's data on the changed request but not on the baseline verifies the variant; a response that matches the baseline refutes it for that endpoint. Verify each candidate with a second account so the comparison is between two real principals, not between a request and an assumption.

*Disproof:* Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the URL-supplied identifier is ignored and a fresh cookie session is issued, matching the baseline, showing the application only accepts cookie sessions.

**URL session identifier is a variant where the session id is carried in the URL query string instead of a cookie, leaking the session in logs and referers.**

Mechanism: a session identifier in the URL is copied into browser history, logs and Referer headers, so session fixation and theft follow from the URL-carried session id. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when the session identifier appears only in Set-Cookie and never in a URL query string in any response or redirect.

## Technology / Framework Considerations

Not yet researched.

## API Considerations

Not yet researched.

## Attack Chains

- `chain.session.auto.01` — session: observe, exercise, confirm (goal: `Establish, exercise and confirm a session condition on an authorised target without relying on anyone else's data.`)

## Real-World Examples

Not yet researched.

## Common False Positives

**A filename you supplied appearing in a traversal error page or a session cookie is not a file read; the finding needs file CONTENT returned as the response body.**

Discard the report when the only artefact is your own filename echoed back in an error message, a stack trace, a directory listing of the web root, or a session cookie dropped on a custom 404 page, because none of those read a file outside the intended root. The finding survives when the response body contains data from the targeted file and that content differs from anything served by the same route with a legitimate name.

*Disproof:* If the same route serves a fixed placeholder body for every nonexistent path including your traversal form, the identical-response rule applies and the report is a false positive; if any one form returns real file bytes, the finding is real regardless of what the other forms did.

**A session handler that silently adopts an arbitrary client-supplied session identifier is only vulnerable to fixation if that adopted identifier is still honoured after the victim authenticates; a handler in strict mode instead mints a fresh identifier for an unrecognised value and is not vulnerable regardless of what the attacker seeds.**

Mechanism: A session handler that silently adopts an arbitrary client-supplied session identifier is only vulnerable to fixation if that adopted identifier is still honoured after the victim authenticates; a handler in strict mode instead mints a fresh identifier for an unrecognised value and is not vulnerable regardless of what the attacker seeds. How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It IS fixation when the adopted pre-auth identifier is replayed post-auth and returns a 200 on an authenticated-only page; it is NOT vulnerable when strict mode is on and the server issues a new ID for an uninitialized incoming ID, because the attacker's value never becomes the authenticated session.

*Disproof:* It IS fixation when the adopted pre-auth identifier is replayed post-auth and returns a 200 on an authenticated-only page; it is NOT vulnerable when strict mode is on and the server issues a new ID for an uninitialized incoming ID, because the attacker's value never becomes the authenticated session.

**A session cookie missing Secure, HttpOnly or SameSite is not itself an exploitable session defect; the finding only survives when a test demonstrates an attacker-reachable path that actually uses the weakness, such as script on the same origin reading the value or a cross-site request that still attaches it.**

Before reporting, run three separate checks and record each result. One: read the cookie back with document.cookie on the origin; a null result means HttpOnly is genuinely enforced and the exfiltration chain does not exist. Two: issue a cross-site form POST or fetch from an attacker page and inspect the Cookie header the browser attached; a withheld cookie means SameSite is doing its job for that request type. Three: request the same path over plain http:// and see whether the cookie is sent at all. Okta's reference configuration sets HttpOnly and a Secure policy explicitly and documents what each attribute buys, which is the baseline to compare against, not a finding in itself.

*Disproof:* It becomes exploitable when document.cookie on a same-origin XSS returns the session value and that value replays into an authenticated request, when the app serves any HTTP endpoint that receives the cookie, or when a SameSite=None cookie without Secure is accepted so a cross-site request still carries it. If none of those hold, downgrade the report to hardening.

**A session identifier appearing in a URL or response on a non-login, unauthenticated page is not session fixation or session hijack: fixation requires the identifier to survive privilege elevation and remain usable for an authenticated resource, otherwise it is at most anonymous session tracking.**

ZAP's session-fixation guidance states the two cases explicitly, and only one of them is a vulnerability: on a login URL the attacker can hand the victim a fixed session id and later assume their identity, while on a non-login page the same URL and fixed id let the attacker track an unauthenticated user's actions. Take the identifier from the flag, drive it through a real login, and then fetch a resource that requires authentication. CAPEC-61 frames the precondition the same way: the attack works because the target either relies on client-generated session identifiers or keeps the same identifier after privilege elevation. If the identifier is rejected at the login boundary, or the page never authenticates anyone, the hunt ends there.

*Disproof:* It IS fixation if the identifier still authenticates after login (issue it pre-auth, complete a real login with it, then fetch a page that requires authentication and show 200), or if it is set on a login page and accepted unchanged at privilege elevation. The test is reuse-after-login, not presence in the URL.

**Seeing a session identifier in server logs, a referrer, or an unauthenticated page does not constitute session hijack; the finding only exists once the identifier is shown to still authenticate a request for a protected resource when replayed.**

Mechanism: Seeing a session identifier in server logs, a referrer, or an unauthenticated page does not constitute session hijack; the finding only exists once the identifier is shown to still authenticate a request for a protected resource when replayed. How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It becomes hijack when the leaked identifier is replayed in a Cookie header and returns 200 on an authenticated page; it is not hijack when the identifier has already expired server-side, was rotated at login, or the leaked page was never behind authentication, in which case the exposure is at most an information-disclosure or logging-hygiene issue.

*Disproof:* It becomes hijack when the leaked identifier is replayed in a Cookie header and returns 200 on an authenticated page; it is not hijack when the identifier has already expired server-side, was rotated at login, or the leaked page was never behind authentication, in which case the exposure is at most an information-disclosure or logging-hygiene issue.

**Reject a report's 'steals session cookies' impact claim when the session cookie carries the HttpOnly attribute, and restate the impact as in-origin action on behalf of the victim instead.**

Why it looks vulnerable: the XSS itself may be completely real and the boilerplate impact section reaches for cookie exfiltration out of habit - 'document.cookie' to the attacker's endpoint, replay the cookie, done. Reporting impact you have not verified is the most common way a genuine finding gets downgraded to 'unvalidated/invalid' by triage.
The mechanism: HttpOnly tells the browser to keep the cookie out of the document.cookie API. Script running in the page cannot read it, so the exfiltration payload has nothing to send - the chain terminates at the sink. Note the scope of that protection precisely: it protects the cookie's CONFIDENTIALITY, not the ability of the injected script to act. The session cookie is still automatically attached by the browser to every request the injected script makes to the origin, so the attacker keeps full request capability under the victim's session - they can read and write data, change settings, recover stored credentials, or issue privileged same-origin requests. The finding is not dead; only the stated impact is wrong.
Exactly what observation kills it: look at the Set-Cookie header on the response that establishes the session and check for HttpOnly. Then, inside your own injected script, print document.cookie - if the session cookie name is absent from that output, the theft chain is broken. Restate the report: 'arbitrary JavaScript in the victim's authenticated origin' with the specific same-origin actions available, and note the residual confidentiality path - a session-fixation or password-reset token, or a password-manager autofill value, is still reachable even when the cookie itself is not.

*Disproof:* The rule is wrong if the session cookie lacks HttpOnly and document.cookie returns it to injected script, in which case full session replay IS achievable and the original impact claim stands. It is also wrong when the sensitive credential is not the cookie at all - a JWT or API token in localStorage or sessionStorage, or a CSRF token readable from the DOM, is unaffected by HttpOnly. Read the Session Management cheat sheet's own warning before assuming HttpOnly helps: it only protects the confidentiality of that one cookie.
**Hypothesis:** A session handler that silently adopts an arbitrary client-supplied session identifier is only vulnerable to fixation if that adopted identifier is still honoured after the victim authenticates; a handler in strict mode instead mints a fresh identifier for an unrecognised value and is not vulnerable regardless of what the attacker seeds.
- Invalidated by: It IS fixation when the adopted pre-auth identifier is replayed post-auth and returns a 200 on an authenticated-only page; it is NOT vulnerable when strict mode is on and the server issues a new ID for an uninitialized incoming ID, because the attacker's value never becomes the authenticated session.
- **Rejection rule:** A session handler that silently adopts an arbitrary client-supplied session identifier is only vulnerable to fixation if that adopted identifier is still honoured after the victim authenticates; a handler in strict mode instead mints a fresh identifier for an unrecognised value and is not vulnerable regardless of what the attacker seeds.

**Hypothesis:** A session cookie missing Secure, HttpOnly or SameSite is not itself an exploitable session defect; the finding only survives when a test demonstrates an attacker-reachable path that actually uses the weakness, such as script on the same origin reading the value or a cross-site request that still attaches it.
- Invalidated by: It becomes exploitable when document.cookie on a same-origin XSS returns the session value and that value replays into an authenticated request, when the app serves any HTTP endpoint that receives the cookie, or when a SameSite=None cookie without Secure is accepted so a cross-site request still carries it. If none of those hold, downgrade the report to hardening.
- **Rejection rule:** A session cookie missing Secure, HttpOnly or SameSite is not itself an exploitable session defect; the finding only survives when a test demonstrates an attacker-reachable path that actually uses the weakness, such as script on the same origin reading the value or a cross-site request that still attaches it.

**Hypothesis:** A session identifier appearing in a URL or response on a non-login, unauthenticated page is not session fixation or session hijack: fixation requires the identifier to survive privilege elevation and remain usable for an authenticated resource, otherwise it is at most anonymous session tracking.
- Invalidated by: It IS fixation if the identifier still authenticates after login (issue it pre-auth, complete a real login with it, then fetch a page that requires authentication and show 200), or if it is set on a login page and accepted unchanged at privilege elevation. The test is reuse-after-login, not presence in the URL.
- **Rejection rule:** A session identifier appearing in a URL or response on a non-login, unauthenticated page is not session fixation or session hijack: fixation requires the identifier to survive privilege elevation and remain usable for an authenticated resource, otherwise it is at most anonymous session tracking.

**Hypothesis:** Seeing a session identifier in server logs, a referrer, or an unauthenticated page does not constitute session hijack; the finding only exists once the identifier is shown to still authenticate a request for a protected resource when replayed.
- Invalidated by: It becomes hijack when the leaked identifier is replayed in a Cookie header and returns 200 on an authenticated page; it is not hijack when the identifier has already expired server-side, was rotated at login, or the leaked page was never behind authentication, in which case the exposure is at most an information-disclosure or logging-hygiene issue.
- **Rejection rule:** Seeing a session identifier in server logs, a referrer, or an unauthenticated page does not constitute session hijack; the finding only exists once the identifier is shown to still authenticate a request for a protected resource when replayed.

**Hypothesis:** A session cookie without the Secure flag proves session hijacking is possible
- Invalidated by: the plain-HTTP request received a redirect to HTTPS and never carried the session cookie, so the flag absence did not expose the session on the wire
- **Rejection rule:** a missing Secure flag is not hijacking until the cookie is shown to travel over an insecure channel; test the actual transport, not just the flag

**Hypothesis:** Two different session IDs for one user prove session fixation
- Invalidated by: the session ID rotated on every login and the pre-login ID was invalidated, so each authentication issued a fresh session and no fixation occurred
- **Rejection rule:** a changing session ID is rotation, not fixation; fixation requires a pre-login ID to remain valid after authentication

**Hypothesis:** A long-lived session cookie proves sessions never expire
- Invalidated by: the post-timeout request was rejected as unauthenticated and required a new login, so the session did expire despite the long cookie lifetime
- **Rejection rule:** cookie lifetime is not session lifetime; require a request after the timeout to succeed before claiming sessions never expire

**Hypothesis:** A session cookie set over plain HTTP proves the session token is unprotected
- Invalidated by: the HTTP response set no session cookie and redirected to HTTPS, so no session token was ever issued over an insecure channel
- **Rejection rule:** a cookie observed on an HTTP redirect is not an unprotected token; require a session cookie actually issued over plain HTTP before reporting

## Validation

**Replay of an identity token is only defeated when the client compares the token's nonce claim against the value it persisted for the request it initiated and rejects the response when they differ; identical nonce values across two distinct authentication requests prove the check is absent.**

Drive two separate authentication requests (two fresh login attempts, or two authorize round-trips) and record the nonce parameter sent on each. Decode the returned ID tokens and compare each token's nonce claim to what you sent. The negative control matters: capture one token from request A and submit it in place of request B's response. Auth0's procedure is explicit that the nonce claim must contain the exact value sent and that a mismatch means authentication should be rejected, so a server that accepts the substituted token has no replay defence. Record both nonce values and the token that was accepted to prove the substitution.

*Disproof:* The claim fails if the server rejects the substituted token, if the token carries no nonce claim because the flow never used one (the defence is then absent but a one-time authorization code or PKCE may protect the flow), or if the two observed nonces were genuinely distinct and each token matched its own request.

**Fixation is proved by a two-step pair: capture an unauthenticated session identifier, complete a real login carrying that identifier, then replay that exact same identifier against an authenticated-only endpoint and record a 200 rather than a redirect to login.**

Mechanism: Fixation is proved by a two-step pair: capture an unauthenticated session identifier, complete a real login carrying that identifier, then replay that exact same identifier against an authenticated-only endpoint and record a 200 rather than a redirect to login. How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: If the post-login replay returns 302 to the login page or a 401, the identifier was rotated at privilege elevation and no fixation exists; if the identifier could not be planted at all (the server issued it server-side and never echoed a chosen value), there is nothing to replay and the technique does not apply.

*Disproof:* If the post-login replay returns 302 to the login page or a 401, the identifier was rotated at privilege elevation and no fixation exists; if the identifier could not be planted at all (the server issued it server-side and never echoed a chosen value), there is nothing to replay and the technique does not apply.

**An HttpOnly session cookie removes the cookie-exfiltration chain, so impact must be restated as in-origin actions rather than session theft.**

Inspect Set-Cookie for the session identifier and check the HttpOnly attribute. If present, document.cookie cannot read it, so a steal-the-cookie-and-replay proof of concept is impossible. Rescope the finding to what injected script can still do in-origin: read the DOM, call authenticated APIs, capture auto-filled credentials, and report that reduced chain honestly rather than claiming account takeover.

*Disproof:* The session cookie lacks HttpOnly and document.cookie returns it inside the injected script, so full session replay is achievable.

**To decide this case, observe: Step: with a valid session cookie, request the private endpoint and capture the response body as a baseline, then replay the same request with the cookie removed and a path suffix such as /x.css appended, comparing the two responses and the Age or X-Cache headers on both.**

Derived from cache_deception.validation.uri_keyed_cache_serves_another_identity, which states the false-positive boundary for this class. The observable above is what separates a real finding from the pattern that only looks like one. A hunter who cannot produce this observation in a request/response pair does not have a finding yet.

*Disproof:* This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (cache_deception.validation.uri_keyed_cache_serves_another_identity) states the full boundary.

**To decide this case, observe: Discard the finding when the auth cookie you captured in the replay carries SameSite=Strict or SameSite=Lax, or the Set-Cookie on login sets it without a SameSite=None; Secure pair, because the browser then has no credential to attach to the forged request and the forged request is anonymous.**

Derived from csrf.fprule.samesite_cookie_blocks_cross_site_credential, which states the false-positive boundary for this class. The observable above is what separates a real finding from the pattern that only looks like one. A hunter who cannot produce this observation in a request/response pair does not have a finding yet.

*Disproof:* This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (csrf.fprule.samesite_cookie_blocks_cross_site_credential) states the full boundary.

**To decide this case, observe: Define acceptance before testing: HTTP 200, a redirect into an authenticated area, a Set-Cookie establishing a session, or an API response body containing another user's data.**

Derived from jwt.validation.rejection_is_not_a_finding, which states the false-positive boundary for this class. The observable above is what separates a real finding from the pattern that only looks like one. A hunter who cannot produce this observation in a request/response pair does not have a finding yet.

*Disproof:* This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (jwt.validation.rejection_is_not_a_finding) states the full boundary.

**To decide this case, observe: Triage rule: before calling repeated interactive logons lateral movement, check whether the sessions share a session id or reconnect marker, and whether the earlier session was disconnected rather than logged off.**

Derived from rdp.fp_rule.reconnect_after_abandoned_session_is_not_lateral_movement, which states the false-positive boundary for this class. The observable above is what separates a real finding from the pattern that only looks like one. A hunter who cannot produce this observation in a request/response pair does not have a finding yet.

*Disproof:* This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (rdp.fp_rule.reconnect_after_abandoned_session_is_not_lateral_movement) states the full boundary.

**A session cookie that is not regenerated after authentication proves session fixation when an attacker-set cookie becomes the authenticated session, because the server accepts the pre-authentication identifier.**

Test procedure: record the authenticated response with a fresh cookie as the baseline, then authenticate with an attacker-set cookie and compare the session identity against the baseline and against a random cookie as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. An attacker cookie that becomes authenticated shows fixation.

*Disproof:* Refuted when an attacker-set cookie is not accepted after authentication and the session identity matches the baseline with a fresh cookie, so fixation did not occur. The distinguishing check is the authenticated session identity for the attacker cookie versus the baseline.

**A session enforced server-side that validates the identifier on every state-changing request proves session management when a tampered identifier is rejected.**

Test procedure: record the response for a valid session as the baseline, then submit a state-changing request with a tampered identifier and compare the response against the baseline and against a request with no cookie as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A tampered identifier that is rejected while a valid one succeeds shows server-side enforcement.

*Disproof:* Refuted when a tampered session identifier is accepted the same as a valid one and the response matches the baseline, so the server does not enforce the session. The distinguishing check is the response for the tampered identifier versus the baseline.

**To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.**

Derived from session.fp_rule.accepting_a_client_supplied_unknown_id_is_not_fixation_until_it_survives_login, which states the false-positive boundary for this class. The observable above is what separates a real finding from the pattern that only looks like one. A hunter who cannot produce this observation in a request/response pair does not have a finding yet.

*Disproof:* This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (session.fp_rule.accepting_a_client_supplied_unknown_id_is_not_fixation_until_it_survives_login) states the full boundary.

**Session cookie flag differential is proved by comparing Set-Cookie attributes for HttpOnly, Secure and SameSite across session cookies in login and logout responses.**

Mechanism: session cookie flags are set in Set-Cookie headers, so comparing the session cookie attributes in authenticated and unauthenticated responses shows whether HttpOnly, Secure and SameSite flags are applied to the session cookie. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when every session cookie carries HttpOnly, Secure and SameSite attributes identical to the authenticated baseline, so no flag differential exists.

**To decide this case, observe: How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.**

Derived from session.validation.prove_fixation_by_replaying_the_preauth_id_after_login, which states the false-positive boundary for this class. The observable above is what separates a real finding from the pattern that only looks like one. A hunter who cannot produce this observation in a request/response pair does not have a finding yet.

*Disproof:* This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (session.validation.prove_fixation_by_replaying_the_preauth_id_after_login) states the full boundary.

**Session logout invalidation is proved by replaying the session cookie after logout and receiving a redirect to login rather than authenticated content.**

Mechanism: after logout the server should invalidate the session identifier, so replaying the same session cookie must return an unauthenticated response if session management is correct. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when the replayed session cookie after logout returns a redirect to login for every replay, showing the session was invalidated and no authenticated content was served.

**To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.**

Derived from session.fp_rule.session_id_visible_in_logs_or_a_nonauth_page_is_never_by_itself_a_takeover, which states the false-positive boundary for this class. The observable above is what separates a real finding from the pattern that only looks like one. A hunter who cannot produce this observation in a request/response pair does not have a finding yet.

*Disproof:* This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (session.fp_rule.session_id_visible_in_logs_or_a_nonauth_page_is_never_by_itself_a_takeover) states the full boundary.

**To decide this case, observe: How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.**

Derived from session.bypass.random_token_entropy_is_the_control_and_guessing_is_the_bypass, which states the false-positive boundary for this class. The observable above is what separates a real finding from the pattern that only looks like one. A hunter who cannot produce this observation in a request/response pair does not have a finding yet.

*Disproof:* This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (session.bypass.random_token_entropy_is_the_control_and_guessing_is_the_bypass) states the full boundary.

## Impact

Not yet researched.

## Related Bug Classes

Not yet researched.

## References

- **attack.mitre.org** (taxonomy)
  - <https://attack.mitre.org/techniques/T1021/001/>
- **auth0.com** (blog)
  - <https://auth0.com/blog/confused-deputy-the-old-bug-that-ai-agents-keep-reintroducing/>
  - <https://auth0.com/blog/cross-site-request-forgery-csrf/>
  - <https://auth0.com/docs/get-started/authentication-and-authorization-flow/implicit-flow-with-form-post/mitigate-replay-attacks-when-using-the-implicit-flow>
  - <https://auth0.com/docs/manage-users/cookies/samesite-cookie-attribute-changes>
  - <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies>
- **blog.qualys.com** (research)
  - <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013>
- **breachvex.com** (research)
  - <https://breachvex.com/learn/session-cookie>
- **capec.mitre.org** (standard)
  - <https://capec.mitre.org/data/definitions/61.html>
- **cheatsheetseries.owasp.org** (cwe)
  - <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html>
- **clickjacktest.com** (research)
  - <https://clickjacktest.com/blog/double-clickjacking>
- **cwe.mitre.org** (weakness_db)
  - <https://cwe.mitre.org/data/definitions/347.html>
  - <https://cwe.mitre.org/data/definitions/352.html>
  - <https://cwe.mitre.org/data/definitions/384.html>
- **developer.okta.com** (blog)
  - <https://developer.okta.com/blog/2021/06/16/session-mgmt-react>
  - <https://developer.okta.com/blog/2022/02/08/cookies-vs-tokens>
  - <https://developer.okta.com/blog/2022/07/19/angular-security-csrf>
  - <https://developer.okta.com/docs/concepts/session/>
  - <https://developer.okta.com/docs/guides/sign-into-web-app-redirect/main/>
- **docs.python.org** (writeup)
  - <https://docs.python.org/3/library/hmac.html>
  - <https://docs.python.org/3/library/http.server.html>
  - <https://docs.python.org/3/library/secrets.html>
- **github.com** (writeup)
  - <https://github.com/OWASP/CheatSheetSeries/blob/f64984ef/cheatsheets/Session_Management_Cheat_Sheet.md>
  - <https://github.com/dmbs335/the-map/blob/main/05-client-side/cookie.md>
  - <https://github.com/rcha0s/awesome-appsec-interview/blob/main/docs/72-session-management.md>
- **httpwg.org** (docs)
  - <https://httpwg.org/http-extensions/draft-ietf-httpbis-rfc6265bis.html>
  - <https://httpwg.org/specs/rfc9111.html>
- **learn.microsoft.com** (docs)
  - <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>
- **php.net** (writeup)
  - <https://www.php.net/manual/en/function.hash-equals.php>
  - <https://www.php.net/manual/en/session.configuration.php>
- **portswigger.net** (taxonomy)
  - <https://portswigger.net/web-security/cross-site-scripting/exploiting>
  - <https://portswigger.net/web-security/csrf>
  - <https://portswigger.net/web-security/jwt>
- **projectdiscovery.io** (research)
  - <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught>
  - <https://projectdiscovery.io/blog/nuclei-templates-april-2026>
- **turingpoint.de** (research)
  - <https://turingpoint.de/en/vulnerability-database/CWE-384/>
- **w3.org** (standard)
  - <https://www.w3.org/TR/fetch-metadata/>
- **www.bankinfosecurity.com** (research)
  - <https://www.bankinfosecurity.com/doubleclickjacking-threatens-major-websites-security-a-27203>
- **www.evil.blog** (research)
  - <https://www.evil.blog/2024/12/doubleclickjacking-what.html>
- **www.skillsdirectory.com** (research)
  - <https://www.skillsdirectory.com/skills/sickn33-hunt-session-0b7fde78>
- **zaproxy.org** (docs)
  - <https://www.zaproxy.org/docs/alerts/40013-4/>

Every item above is gated on >= 2 distinct publisher hosts (`wks/quality.py`, rule R1). Publisher diversity, not citation count, is what makes these corroborated.
