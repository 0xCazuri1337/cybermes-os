# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 38 (supported 37), FP rules 14, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-06 05:20 — 198 diff lines
- items: 5 (supported 4), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- session@current
+++ session@new
@@ -15,181 +15,28 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE 384 · OWASP A07:2021
-> evidence: 38 items, 37 supported, 14 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 5 items, 4 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
 Session identity, lifetime or binding is weaker than the operation's risk requires.
 
 **Also called:** session fixation, session management, cookie flags, session hijacking
 
 
-## Prerequisites (do not start without these)
-
-- A session cookie must be revalidated server-side on every request that relies on it, so any endpoint that acts on the cookie without a lookup or signature check sits outside the session boundary and is a session-trust defect on its own.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim fails if a cached or CDN-fronted response returns the same 200 body with no cookie because it was served from cache rather than a session lookup, or if the endpoint is deliberately public and returns identical bytes to an authenticated user. Both are artefacts of the test, not a missing validation.
-  - Sources: <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies> · <https://developer.okta.com/blog/2021/06/16/session-mgmt-react>
-
-## Recon signals (where to look)
-
-- A session identifier that is a self-contained JWT keeps serving the claims captured at issuance, so a role or entitlement revoked server-side is still honoured in the session until the token expires; staleness shows up as a user retaining access they were demonstrably stripped of.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The finding collapses if the replayed request was rejected, if the server re-derives authorization from live server-side session state rather than from the token claims, or if the revocation never actually took effect and the account is still enabled server-side, leaving no staleness to observe.
-  - Sources: <https://auth0.com/blog/confused-deputy-the-old-bug-that-ai-agents-keep-reintroducing/> · <https://developer.okta.com/blog/2022/02/08/cookies-vs-tokens>
-
 ## Techniques (what to change)
 
-- Attacker popup prompts a double-click (fake CAPTCHA/cookie banner), then `window.opener.location` navigates the parent to a sensitive page (OAuth authorize, payment, settings) while the popup covers it; first `mousedown` closes the popup, second click lands on the exposed sensitive button. No framing, so framing headers do not apply; top-level navigation carries `SameSite=Lax` cookies. Reported to affect major OAuth platforms; OWASP Cheat Sheet added a DoubleClickjacking section (server-side transaction authorization as primary defence). Not in DIGEST (which is entirely frame-based).  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** Reproduce the PoC against the target. If the sensitive button is disabled until a mouse-move/keyboard-Tab gesture, or requires transaction authorization / re-auth, or the second click does not dispatch to the target control, DoubleClickjacking does not reproduce.
-  - Sources: <https://clickjacktest.com/blog/double-clickjacking> · <https://www.bankinfosecurity.com/doubleclickjacking-threatens-major-websites-security-a-27203> · <https://www.evil.blog/2024/12/doubleclickjacking-what.html>
-- Attacker-set `__Host-session` without Secure accepted and used as session.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Cookie rejected unless prefix rules (Secure, Path=/, no Domain) enforced server-side.
-  - Sources: <https://github.com/dmbs335/the-map/blob/main/05-client-side/cookie.md> · <https://breachvex.com/learn/session-cookie>
-- Pre-deletion JWT accepted as post-recreation same-id user with new user's data.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Deletion revokes all JWTs / secret rotation invalidates; tokens bound to password-change epoch.
-  - Sources: <https://breachvex.com/learn/session-cookie> · <https://turingpoint.de/en/vulnerability-database/CWE-384/>
-- Session IDs and credentials exposed via URLs, logs, and Referer headers.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://github.com/OWASP/CheatSheetSeries/blob/f64984ef/cheatsheets/Session_Management_Cheat_Sheet.md>
-- Session termination is only proven by replaying the pre-logout session value against a protected endpoint after logout and observing that it no longer authenticates; a redirect to a login page in the UI is not evidence that the server-side record was destroyed.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The test is invalid if the replayed request was sent from a browser whose own cookie jar the server could read implicitly, if a CDN served a cached authenticated body, or if logout in this deployment is by design client-side only with a short session lifetime you have not accounted for.
-  - Sources: <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies> · <https://developer.okta.com/blog/2021/06/16/session-mgmt-react>
-- State-changing GET from `*.evil-sibling` carries session cookie under Lax.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Session cookie uses `Strict`, or state changes require POST+CSRF token; sibling subdomains untrusted noted.
-  - Sources: <https://github.com/rcha0s/awesome-appsec-interview/blob/main/docs/72-session-management.md> · <https://www.skillsdirectory.com/skills/sickn33-hunt-session-0b7fde78>
-- The 302 occurs because, upon unsuccessful validation of the cookie, the server tries to redirect to the Authorization endpoint of the authorization server and sends this response to the client.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The 302 occurs because, upon unsuccessful validation of the cookie, the server t”) does not occur under a test that isolates that control.
-  - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies>
-
-## Tests
-
-- A session cookie that is not regenerated after authentication proves session fixation when an attacker-set cookie becomes the authenticated session, because the server accepts the pre-authentication identifier.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when an attacker-set cookie is not accepted after authentication and the session identity matches the baseline with a fresh cookie, so fixation did not occur. The distinguishing check is the authenticated session identity for the attacker cookie versus the baseline.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://cwe.mitre.org/data/definitions/384.html>
-- A session enforced server-side that validates the identifier on every state-changing request proves session management when a tampered identifier is rejected.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when a tampered session identifier is accepted the same as a valid one and the response matches the baseline, so the server does not enforce the session. The distinguishing check is the response for the tampered identifier versus the baseline.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://cwe.mitre.org/data/definitions/384.html>
-- Session cookie flag differential is proved by comparing Set-Cookie attributes for HttpOnly, Secure and SameSite across session cookies in login and logout responses.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when every session cookie carries HttpOnly, Secure and SameSite attributes identical to the authenticated baseline, so no flag differential exists.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://cwe.mitre.org/data/definitions/384.html>
-- Session logout invalidation is proved by replaying the session cookie after logout and receiving a redirect to login rather than authenticated content.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the replayed session cookie after logout returns a redirect to login for every replay, showing the session was invalidated and no authenticated content was served.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://cwe.mitre.org/data/definitions/384.html>
-- To decide this case, observe: Define acceptance before testing: HTTP 200, a redirect into an authenticated area, a Set-Cookie establishing a session, or an API response body containing another user's data.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (jwt.validation.rejection_is_not_a_finding) states the full boundary.
-  - Sources: <https://cwe.mitre.org/data/definitions/347.html> · <https://portswigger.net/web-security/jwt>
-- To decide this case, observe: Discard the finding when the auth cookie you captured in the replay carries SameSite=Strict or SameSite=Lax, or the Set-Cookie on login sets it without a SameSite=None; Secure pair, because the browser then has no credential to attach to the forged request and the forged request is anonymous.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (csrf.fprule.samesite_cookie_blocks_cross_site_credential) states the full boundary.
-  - Sources: <https://httpwg.org/http-extensions/draft-ietf-httpbis-rfc6265bis.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught>
-- To decide this case, observe: How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (session.validation.prove_fixation_by_replaying_the_preauth_id_after_login) states the full boundary.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
-- To decide this case, observe: Step: with a valid session cookie, request the private endpoint and capture the response body as a baseline, then replay the same request with the cookie removed and a path suffix such as /x.css appended, comparing the two responses and the Age or X-Cache headers on both.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (cache_deception.validation.uri_keyed_cache_serves_another_identity) states the full boundary.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://httpwg.org/specs/rfc9111.html> · <https://www.w3.org/TR/fetch-metadata/>
-- To decide this case, observe: Triage rule: before calling repeated interactive logons lateral movement, check whether the sessions share a session id or reconnect marker, and whether the earlier session was disconnected rather than logged off.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (rdp.fp_rule.reconnect_after_abandoned_session_is_not_lateral_movement) states the full boundary.
-  - Sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>
-
-## Validation bar (how to prove it)
-
-- An HttpOnly session cookie removes the cookie-exfiltration chain, so impact must be restated as in-origin actions rather than session theft.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The session cookie lacks HttpOnly and document.cookie returns it inside the injected script, so full session replay is achievable.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://portswigger.net/web-security/cross-site-scripting/exploiting>
-- Fixation is proved by a two-step pair: capture an unauthenticated session identifier, complete a real login carrying that identifier, then replay that exact same identifier against an authenticated-only endpoint and record a 200 rather than a redirect to login.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the post-login replay returns 302 to the login page or a 401, the identifier was rotated at privilege elevation and no fixation exists; if the identifier could not be planted at all (the server issued it server-side and never echoed a chosen value), there is nothing to replay and the technique does not apply.
-  - Sources: <https://cwe.mitre.org/data/definitions/384.html> · <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
-- Replay of an identity token is only defeated when the client compares the token's nonce claim against the value it persisted for the request it initiated and rejects the response when they differ; identical nonce values across two distinct authentication requests prove the check is absent.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim fails if the server rejects the substituted token, if the token carries no nonce claim because the flow never used one (the defence is then absent but a one-time authorization code or PKCE may protect the flow), or if the two observed nonces were genuinely distinct and each token matched its own request.
-  - Sources: <https://auth0.com/docs/get-started/authentication-and-authorization-flow/implicit-flow-with-form-post/mitigate-replay-attacks-when-using-the-implicit-flow> · <https://developer.okta.com/blog/2022/07/19/angular-security-csrf>
-
-## False-positive rules (when to reject it)
-
-- A filename you supplied appearing in a traversal error page or a session cookie is not a file read; the finding needs file CONTENT returned as the response body.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the same route serves a fixed placeholder body for every nonexistent path including your traversal form, the identical-response rule applies and the report is a false positive; if any one form returns real file bytes, the finding is real regardless of what the other forms did.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013> · <https://projectdiscovery.io/blog/nuclei-templates-april-2026>
-- A session cookie missing Secure, HttpOnly or SameSite is not itself an exploitable session defect; the finding only survives when a test demonstrates an attacker-reachable path that actually uses the weakness, such as script on the same origin reading the value or a cross-site request that still attaches it.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It becomes exploitable when document.cookie on a same-origin XSS returns the session value and that value replays into an authenticated request, when the app serves any HTTP endpoint that receives the cookie, or when a SameSite=None cookie without Secure is accepted so a cross-site request still carries it. If none of those hold, downgrade the report to hardening.
-  - Sources: <https://auth0.com/docs/manage-users/cookies/samesite-cookie-attribute-changes> · <https://developer.okta.com/docs/guides/sign-into-web-app-redirect/main/> · <https://developer.okta.com/blog/2022/02/08/cookies-vs-tokens>
-- A session handler that silently adopts an arbitrary client-supplied session identifier is only vulnerable to fixation if that adopted identifier is still honoured after the victim authenticates; a handler in strict mode instead mints a fresh identifier for an unrecognised value and is not vulnerable regardless of what the attacker seeds.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It IS fixation when the adopted pre-auth identifier is replayed post-auth and returns a 200 on an authenticated-only page; it is NOT vulnerable when strict mode is on and the server issues a new ID for an uninitialized incoming ID, because the attacker's value never becomes the authenticated session.
-  - Sources: <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
-- A session identifier appearing in a URL or response on a non-login, unauthenticated page is not session fixation or session hijack: fixation requires the identifier to survive privilege elevation and remain usable for an authenticated resource, otherwise it is at most anonymous session tracking.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It IS fixation if the identifier still authenticates after login (issue it pre-auth, complete a real login with it, then fetch a page that requires authentication and show 200), or if it is set on a login page and accepted unchanged at privilege elevation. The test is reuse-after-login, not presence in the URL.
-  - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://www.zaproxy.org/docs/alerts/40013-4/>
-- Reject a report's 'steals session cookies' impact claim when the session cookie carries the HttpOnly attribute, and restate the impact as in-origin action on behalf of the victim instead.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The rule is wrong if the session cookie lacks HttpOnly and document.cookie returns it to injected script, in which case full session replay IS achievable and the original impact claim stands. It is also wrong when the sensitive credential is not the cookie at all - a JWT or API token in localStorage or sessionStorage, or a CSRF token readable from the DOM, is unaffected by HttpOnly. Read the Session Management cheat sheet's own warning before assuming HttpOnly helps: it only protects the confidentiality of that one cookie.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://portswigger.net/web-security/cross-site-scripting/exploiting>
-- Seeing a session identifier in server logs, a referrer, or an unauthenticated page does not constitute session hijack; the finding only exists once the identifier is shown to still authenticate a request for a protected resource when replayed.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It becomes hijack when the leaked identifier is replayed in a Cookie header and returns 200 on an authenticated page; it is not hijack when the identifier has already expired server-side, was rotated at login, or the leaked page was never behind authentication, in which case the exposure is at most an information-disclosure or logging-hygiene issue.
-  - Sources: <https://docs.python.org/3/library/http.server.html> · <https://www.php.net/manual/en/session.configuration.php>
-
-## Evidence requirements
-
-- A convincing observation for this class is: Define acceptance before testing: HTTP 200, a redirect into an authenticated area, a Set-Cookie establishing a session, or an API response body containing another user's data.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (jwt.validation.rejection_is_not_a_finding) states the full boundary.
-  - Sources: <https://cwe.mitre.org/data/definitions/347.html> · <https://portswigger.net/web-security/jwt>
... (truncated)
```
