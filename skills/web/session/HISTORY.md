# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-27 09:34 — 1 diff lines
- items: 32 (supported 32), FP rules 14, chains 1, state mature

```diff
(initial generation, 2026-12-27)
```

## 2026-12-27 09:47 — 118 diff lines
- items: 32 (supported 32), FP rules 14, chains 1, state mature

```diff
--- session@current
+++ session@new
@@ -198,3 +198,115 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `skills/web/session/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id session`
+
+
+## Purpose & Scope
+
+Hunting skill for **Session Management Flaws** (class `session`, surface `identity`, CWE 384, OWASP A07:2021). Scope: detect and validate this weakness class against in-scope targets only. 32 curated items (32 supported), 14 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+
+
+## Trigger Conditions
+
+- A session identifier that is a self-contained JWT keeps serving the claims captured at issuance, so a role or entitlement revoked server-side is still honoured in the session until the token expires; staleness shows up as a user retaining access they were demonstrably stripped of.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The finding collapses if the replayed request was rejected, if the server re-derives authorization from live server-side session state rather than from the token claims, or if the revocation never actually took effect and the account is still enabled server-side, leaving no staleness to observe.
+  - Sources: <https://auth0.com/blog/confused-deputy-the-old-bug-that-ai-agents-keep-reintroducing/> · <https://developer.okta.com/blog/2022/02/08/cookies-vs-tokens>
+
+
+## Prerequisites & Inputs
+
+- A session cookie must be revalidated server-side on every request that relies on it, so any endpoint that acts on the cookie without a lookup or signature check sits outside the session boundary and is a session-trust defect on its own.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The claim fails if a cached or CDN-fronted response returns the same 200 body with no cookie because it was served from cache rather than a session lookup, or if the endpoint is deliberately public and returns identical bytes to an authenticated user. Both are artefacts of the test, not a missing validation.
+  - Sources: <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies> · <https://developer.okta.com/blog/2021/06/16/session-mgmt-react>
+
+
+## Authorization Requirements
+
+Explicit, written authorization for the engagement scope is required before any request leaves the lab. This skill carries `can_authorize: false` and `execution_allowed: false`; it may only be run against targets present in an approved allowlist. Stop immediately if scope or authorization is ambiguous.
+
+
+## Methodology
+
+- Attacker popup prompts a double-click (fake CAPTCHA/cookie banner), then `window.opener.location` navigates the parent to a sensitive page (OAuth authorize, payment, settings) while the popup covers it; first `mousedown` closes the popup, second click lands on the exposed sensitive button. No framing, so framing headers do not apply; top-level navigation carries `SameSite=Lax` cookies. Reported to affect major OAuth platforms; OWASP Cheat Sheet added a DoubleClickjacking section (server-side transaction authorization as primary defence). Not in DIGEST (which is entirely frame-based).  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** Reproduce the PoC against the target. If the sensitive button is disabled until a mouse-move/keyboard-Tab gesture, or requires transaction authorization / re-auth, or the second click does not dispatch to the target control, DoubleClickjacking does not reproduce.
+  - Sources: <https://clickjacktest.com/blog/double-clickjacking> · <https://www.bankinfosecurity.com/doubleclickjacking-threatens-major-websites-security-a-27203> · <https://www.evil.blog/2024/12/doubleclickjacking-what.html>
+- Attacker-set `__Host-session` without Secure accepted and used as session.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Cookie rejected unless prefix rules (Secure, Path=/, no Domain) enforced server-side.
+  - Sources: <https://github.com/dmbs335/the-map/blob/main/05-client-side/cookie.md> · <https://breachvex.com/learn/session-cookie>
+- Pre-deletion JWT accepted as post-recreation same-id user with new user's data.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Deletion revokes all JWTs / secret rotation invalidates; tokens bound to password-change epoch.
+  - Sources: <https://breachvex.com/learn/session-cookie> · <https://turingpoint.de/en/vulnerability-database/CWE-384/>
+- Session IDs and credentials exposed via URLs, logs, and Referer headers.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://github.com/OWASP/CheatSheetSeries/blob/f64984ef/cheatsheets/Session_Management_Cheat_Sheet.md>
+- Session termination is only proven by replaying the pre-logout session value against a protected endpoint after logout and observing that it no longer authenticates; a redirect to a login page in the UI is not evidence that the server-side record was destroyed.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The test is invalid if the replayed request was sent from a browser whose own cookie jar the server could read implicitly, if a CDN served a cached authenticated body, or if logout in this deployment is by design client-side only with a short session lifetime you have not accounted for.
+  - Sources: <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies> · <https://developer.okta.com/blog/2021/06/16/session-mgmt-react>
+- State-changing GET from `*.evil-sibling` carries session cookie under Lax.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Session cookie uses `Strict`, or state changes require POST+CSRF token; sibling subdomains untrusted noted.
+  - Sources: <https://github.com/rcha0s/awesome-appsec-interview/blob/main/docs/72-session-management.md> · <https://www.skillsdirectory.com/skills/sickn33-hunt-session-0b7fde78>
+- The 302 occurs because, upon unsuccessful validation of the cookie, the server tries to redirect to the Authorization endpoint of the authorization server and sends this response to the client.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The 302 occurs because, upon unsuccessful validation of the cookie, the server t”) does not occur under a test that isolates that control.
+  - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies>
+
+
+## Tool Requirements
+
+Use the tools named in the technique list (httpx, nuclei, ffuf, burp, curl or equivalents as appropriate). Record the exact tool, version and invocation in the evidence bundle so every result is reproducible.
+
+
+## Evidence Collection
+
+- A convincing observation for this class is: Define acceptance before testing: HTTP 200, a redirect into an authenticated area, a Set-Cookie establishing a session, or an API response body containing another user's data.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (jwt.validation.rejection_is_not_a_finding) states the full boundary.
+  - Sources: <https://cwe.mitre.org/data/definitions/347.html> · <https://portswigger.net/web-security/jwt>
+- A convincing observation for this class is: Step: with a valid session cookie, request the private endpoint and capture the response body as a baseline, then replay the same request with the cookie removed and a path suffix such as /x.css appended, comparing the two responses and the Age or X-Cache headers on both.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (cache_deception.validation.uri_keyed_cache_serves_another_identity) states the full boundary.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://httpwg.org/specs/rfc9111.html> · <https://www.w3.org/TR/fetch-metadata/>
+- Comparing a session token or secret with a plain string equality operator is a distinct defect from a missing cookie attribute, because it is a server-side timing oracle over attacker-chosen bytes, so a report must quote the comparison site rather than the Set-Cookie header.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the comparison is inside a hash function, a constant-time primitive, or is against a value the attacker cannot vary incrementally (for example a fixed HMAC of a request the attacker cannot modify), there is no timing oracle and the finding collapses to a hardening note.
+  - Sources: <https://docs.python.org/3/library/hmac.html> · <https://www.php.net/manual/en/function.hash-equals.php>
+
+
+## Validation & False-Positive Rejection
+
+- An HttpOnly session cookie removes the cookie-exfiltration chain, so impact must be restated as in-origin actions rather than session theft.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The session cookie lacks HttpOnly and document.cookie returns it inside the injected script, so full session replay is achievable.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://portswigger.net/web-security/cross-site-scripting/exploiting>
+- Fixation is proved by a two-step pair: capture an unauthenticated session identifier, complete a real login carrying that identifier, then replay that exact same identifier against an authenticated-only endpoint and record a 200 rather than a redirect to login.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the post-login replay returns 302 to the login page or a 401, the identifier was rotated at privilege elevation and no fixation exists; if the identifier could not be planted at all (the server issued it server-side and never echoed a chosen value), there is nothing to replay and the technique does not apply.
+  - Sources: <https://cwe.mitre.org/data/definitions/384.html> · <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
+- Replay of an identity token is only defeated when the client compares the token's nonce claim against the value it persisted for the request it initiated and rejects the response when they differ; identical nonce values across two distinct authentication requests prove the check is absent.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The claim fails if the server rejects the substituted token, if the token carries no nonce claim because the flow never used one (the defence is then absent but a one-time authorization code or PKCE may protect the flow), or if the two observed nonces were genuinely distinct and each token matched its own request.
+  - Sources: <https://auth0.com/docs/get-started/authentication-and-authorization-flow/implicit-flow-with-form-post/mitigate-replay-attacks-when-using-the-implicit-flow> · <https://developer.okta.com/blog/2022/07/19/angular-security-csrf>
+
+Reject a candidate unless it survives the validation bar above and none of the false-positive rules below apply. A finding that cannot be reproduced deterministically is not a finding.
+- **A session cookie without the Secure flag proves session hijacking is possible** — killed by: the plain-HTTP request received a redirect to HTTPS and never carried the session cookie, so the flag absence did not expose the session on the wire
+- **Two different session IDs for one user prove session fixation** — killed by: the session ID rotated on every login and the pre-login ID was invalidated, so each authentication issued a fresh session and no fixation occurred
+- **A long-lived session cookie proves sessions never expire** — killed by: the post-timeout request was rejected as unauthenticated and required a new login, so the session did expire despite the long cookie lifetime
+- **A session cookie set over plain HTTP proves the session token is unprotected** — killed by: the HTTP response set no session cookie and redirected to HTTPS, so no session token was ever issued over an insecure channel
+- **A session handler that silently adopts an arbitrary client-supplied session identifier is only vulnerable to fixation if that adopted identifier is still honoured after the victim authenticates; a handler in strict mode instead mints a fresh identifier for an unrecognised value and is not vulnerable regardless of what the attacker seeds.** — killed by: It IS fixation when the adopted pre-auth identifier is replayed post-auth and returns a 200 on an authenticated-only page; it is NOT vulnerable when strict mode is on and the server issues a new ID for an uninitialized incoming ID, because the attacker's value never becomes the authenticated session.
+- **A session cookie missing Secure, HttpOnly or SameSite is not itself an exploitable session defect; the finding only survives when a test demonstrates an attacker-reachable path that actually uses the weakness, such as script on the same origin reading the value or a cross-site request that still attaches it.** — killed by: It becomes exploitable when document.cookie on a same-origin XSS returns the session value and that value replays into an authenticated request, when the app serves any HTTP endpoint that receives the cookie, or when a SameSite=None cookie without Secure is accepted so a cross-site request still carries it. If none of those hold, downgrade the report to hardening.
+- **A session identifier appearing in a URL or response on a non-login, unauthenticated page is not session fixation or session hijack: fixation requires the identifier to survive privilege elevation and remain usable for an authenticated resource, otherwise it is at most anonymous session tracking.** — killed by: It IS fixation if the identifier still authenticates after login (issue it pre-auth, complete a real login with it, then fetch a page that requires authentication and show 200), or if it is set on a login page and accepted unchanged at privilege elevation. The test is reuse-after-login, not presence in the URL.
+- **Seeing a session identifier in server logs, a referrer, or an unauthenticated page does not constitute session hijack; the finding only exists once the identifier is shown to still authenticate a request for a protected resource when replayed.** — killed by: It becomes hijack when the leaked identifier is replayed in a Cookie header and returns 200 on an authenticated page; it is not hijack when the identifier has already expired server-side, was rotated at login, or the leaked page was never behind authentication, in which case the exposure is at most an information-disclosure or logging-hygiene issue.
+
+
+## Output Format
+
+Emit a structured finding: title, class_id, target, endpoint, severity, hypothesis, reproduction steps, evidence ids, impact and remediation. Link every claim to the evidence rows that support it.
+
+
+## Failure & Stop Conditions
+
+Stop when the target is out of scope, authorization is ambiguous, the technique is destructive without permission, or the validation bar cannot be met. Record the stop reason in the evidence bundle.
+
+
+## References & Provenance
+
+- CWE: 384
+- OWASP: A07:2021
+- Full class document and provenance: see the digest linked below.
+
+
+## Version History
+
+- 1.0.0: regenerated from the canonical store by wks/skillgen.py; content derived from gated, cited items only.
```
