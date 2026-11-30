# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-10-02 15:57 — 1 diff lines
- items: 12 (supported 12), FP rules 2, chains 1, state mature

```diff
(initial generation, 2026-10-02)
```

## 2026-10-02 16:07 — 8 diff lines
- items: 12 (supported 12), FP rules 2, chains 1, state mature

```diff
--- session@current
+++ session@new
@@ -70,4 +70,4 @@
   - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://www.zaproxy.org/docs/alerts/40013-4/>
 
 ---
-Full class document: `domains/web/session/EVIDENCE.md` · retrieve more with `python -m wks.cli search "<query>" --class-id session`
+Full class document: `domains/web/session/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id session`
```

## 2026-10-02 19:37 — 96 diff lines
- items: 21 (supported 12), FP rules 4, chains 1, state mature

```diff
--- session@current
+++ session@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE 384 · OWASP A07:2021
-> evidence: 12 items, 12 supported, 2 FP rules, 1 chains
+> evidence: 21 items, 12 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 Session identity, lifetime or binding is weaker than the operation's risk requires.
@@ -32,42 +32,78 @@
 
 ## Techniques (what to change)
 
-- The authorization server POSTs the tokens to the redirect URI as a URL-encoded form post.
+- The authorization server POSTs the tokens to the redirect URI as a URL-encoded form post. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The authorization server POSTs the tokens to the redirect URI as a URL-encoded form post.".
   - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies>
-- The 302 occurs because, upon unsuccessful validation of the cookie, the server tries to redirect to the Authorization endpoint of the authorization server and sends this response to the client.
+- The 302 occurs because, upon unsuccessful validation of the cookie, the server tries to redirect to the Authorization endpoint of the authorization server and sends this response to the client. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The 302 occurs because, upon unsuccessful validation of the cookie, the server tries to re".
   - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies>
-- For the application to work with authentication, express-openid-connect requires some environment variables to be present.
+- For the application to work with authentication, express-openid-connect requires some environment variables to be present. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "For the application to work with authentication, express-openid-connect requires some envi".
   - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies>
-- The 302 occurs because, upon unsuccessful validation of the cookie, the server tries to redirect to the Authorization endpoint of the authorization server and sends this response to the client.
+- The 302 occurs because, upon unsuccessful validation of the cookie, the server tries to redirect to the Authorization endpoint of the authorization server and sends this response to the client. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The 302 occurs because, upon unsuccessful validation of the cookie, the server tries to re".
   - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies>
-- For the application to work with authentication, express-openid-connect requires some environment variables to be present.
+- For the application to work with authentication, express-openid-connect requires some environment variables to be present. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "For the application to work with authentication, express-openid-connect requires some envi".
   - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies>
-- The authorization server POSTs the tokens to the redirect URI as a URL-encoded form post.
+- The authorization server POSTs the tokens to the redirect URI as a URL-encoded form post. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The authorization server POSTs the tokens to the redirect URI as a URL-encoded form post.".
   - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies>
 - Session termination is only proven by replaying the pre-logout session value against a protected endpoint after logout and observing that it no longer authenticates; a redirect to a login page in the UI is not evidence that the server-side record was destroyed.
   - **Disproof:** The test is invalid if the replayed request was sent from a browser whose own cookie jar the server could read implicitly, if a CDN served a cached authenticated body, or if logout in this deployment is by design client-side only with a short session lifetime you have not accounted for.
   - Sources: <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies> · <https://developer.okta.com/blog/2021/06/16/session-mgmt-react>
 
+## Tests
+
+- To decide this case, observe: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It IS fixation when the adopted pre-auth identifier is replayed post-auth and returns a 200 on an authenticated-only page; it is NOT vulnerable when strict mode is on and the _(unverified)_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (session.fp_rule.accepting_a_client_supplied_unknown_id_is_not_fixation_until_it_survives_login) states the full boundary.
+  - Sources: <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
+- To decide this case, observe: eat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: If the post-login replay returns 302 to the login page or a 401, the identifier was rotated at privilege elevation and no fixation exists; if the identifier could not be plan _(unverified)_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (session.validation.prove_fixation_by_replaying_the_preauth_id_after_login) states the full boundary.
+  - Sources: <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
+- To decide this case, observe: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It becomes hijack when the leaked identifier is replayed in a Cookie header and returns 200 on an authenticated page; it is not hijack when the identifier has already expired
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (session.fp_rule.session_id_visible_in_logs_or_a_nonauth_page_is_never_by_itself_a_takeover) states the full boundary.
+  - Sources: <https://docs.python.org/3/library/http.server.html> · <https://www.php.net/manual/en/session.configuration.php>
+- To decide this case, observe: : treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: If the identifier is derived from a cryptographically strong generator with at least 128 bits of entropy, guessing is computationally infeasible regardless of lockout absence _(unverified)_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (session.bypass.random_token_entropy_is_the_control_and_guessing_is_the_bypass) states the full boundary.
+  - Sources: <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
+
 ## Validation bar (how to prove it)
 
 - Replay of an identity token is only defeated when the client compares the token's nonce claim against the value it persisted for the request it initiated and rejects the response when they differ; identical nonce values across two distinct authentication requests prove the check is absent.
   - **Disproof:** The claim fails if the server rejects the substituted token, if the token carries no nonce claim because the flow never used one (the defence is then absent but a one-time authorization code or PKCE may protect the flow), or if the two observed nonces were genuinely distinct and each token matched its own request.
   - Sources: <https://auth0.com/docs/get-started/authentication-and-authorization-flow/implicit-flow-with-form-post/mitigate-replay-attacks-when-using-the-implicit-flow> · <https://developer.okta.com/blog/2022/07/19/angular-security-csrf>
+- Fixation is proved by a two-step pair: capture an unauthenticated session identifier, complete a real login carrying that identifier, then replay that exact same identifier against an authenticated-only endpoint and record a 200 rather than a redirect to login.
+  - **Disproof:** If the post-login replay returns 302 to the login page or a 401, the identifier was rotated at privilege elevation and no fixation exists; if the identifier could not be planted at all (the server issued it server-side and never echoed a chosen value), there is nothing to replay and the technique does not apply.
+  - Sources: <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
 
 ## False-positive rules (when to reject it)
 
+- A session handler that silently adopts an arbitrary client-supplied session identifier is only vulnerable to fixation if that adopted identifier is still honoured after the victim authenticates; a handler in strict mode instead mints a fresh identifier for an unrecognised value and is not vulnerable regardless of what the attacker seeds.
+  - **Disproof:** It IS fixation when the adopted pre-auth identifier is replayed post-auth and returns a 200 on an authenticated-only page; it is NOT vulnerable when strict mode is on and the server issues a new ID for an uninitialized incoming ID, because the attacker's value never becomes the authenticated session.
+  - Sources: <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
 - A session cookie missing Secure, HttpOnly or SameSite is not itself an exploitable session defect; the finding only survives when a test demonstrates an attacker-reachable path that actually uses the weakness, such as script on the same origin reading the value or a cross-site request that still attaches it.
   - **Disproof:** It becomes exploitable when document.cookie on a same-origin XSS returns the session value and that value replays into an authenticated request, when the app serves any HTTP endpoint that receives the cookie, or when a SameSite=None cookie without Secure is accepted so a cross-site request still carries it. If none of those hold, downgrade the report to hardening.
   - Sources: <https://auth0.com/docs/manage-users/cookies/samesite-cookie-attribute-changes> · <https://developer.okta.com/docs/guides/sign-into-web-app-redirect/main/> · <https://developer.okta.com/blog/2022/02/08/cookies-vs-tokens>
 - A session identifier appearing in a URL or response on a non-login, unauthenticated page is not session fixation or session hijack: fixation requires the identifier to survive privilege elevation and remain usable for an authenticated resource, otherwise it is at most anonymous session tracking.
   - **Disproof:** It IS fixation if the identifier still authenticates after login (issue it pre-auth, complete a real login with it, then fetch a page that requires authentication and show 200), or if it is set on a login page and accepted unchanged at privilege elevation. The test is reuse-after-login, not presence in the URL.
   - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://www.zaproxy.org/docs/alerts/40013-4/>
+- Seeing a session identifier in server logs, a referrer, or an unauthenticated page does not constitute session hijack; the finding only exists once the identifier is shown to still authenticate a request for a protected resource when replayed.
+  - **Disproof:** It becomes hijack when the leaked identifier is replayed in a Cookie header and returns 200 on an authenticated page; it is not hijack when the identifier has already expired server-side, was rotated at login, or the leaked page was never behind authentication, in which case the exposure is at most an information-disclosure or logging-hygiene issue.
+  - Sources: <https://docs.python.org/3/library/http.server.html> · <https://www.php.net/manual/en/session.configuration.php>
+
+## Evidence requirements
+
+- Comparing a session token or secret with a plain string equality operator is a distinct defect from a missing cookie attribute, because it is a server-side timing oracle over attacker-chosen bytes, so a report must quote the comparison site rather than the Set-Cookie header.
+  - **Disproof:** If the comparison is inside a hash function, a constant-time primitive, or is against a value the attacker cannot vary incrementally (for example a fixed HMAC of a request the attacker cannot modify), there is no timing oracle and the finding collapses to a hardening note.
+  - Sources: <https://docs.python.org/3/library/hmac.html> · <https://www.php.net/manual/en/function.hash-equals.php>
+
+## Defence bypasses
+
+- The defence against session-token guessing is the unpredictability of the token rather than any lockout on the identifier, so the bypass question is whether the token space is large enough that online guessing is infeasible, and the way to defeat it is to find a generator that produces guessable or low-entropy identifiers.
+  - **Disproof:** If the identifier is derived from a cryptographically strong generator with at least 128 bits of entropy, guessing is computationally infeasible regardless of lockout absence; if the identifier is a monotonically increasing counter, a visible timestamp, or a hash of user-controlled public data, the entropy claim fails and the class is exploitable.
+  - Sources: <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
 
 ---
 Full class document: `domains/web/session/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id session`
```

## 2026-10-03 01:46 — 32 diff lines
- items: 21 (supported 15), FP rules 4, chains 1, state mature

```diff
--- session@current
+++ session@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE 384 · OWASP A07:2021
-> evidence: 21 items, 12 supported, 4 FP rules, 1 chains
+> evidence: 21 items, 15 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 Session identity, lifetime or binding is weaker than the operation's risk requires.
@@ -56,16 +56,16 @@
 
 ## Tests
 
-- To decide this case, observe: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It IS fixation when the adopted pre-auth identifier is replayed post-auth and returns a 200 on an authenticated-only page; it is NOT vulnerable when strict mode is on and the _(unverified)_
+- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (session.fp_rule.accepting_a_client_supplied_unknown_id_is_not_fixation_until_it_survives_login) states the full boundary.
   - Sources: <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
-- To decide this case, observe: eat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: If the post-login replay returns 302 to the login page or a 401, the identifier was rotated at privilege elevation and no fixation exists; if the identifier could not be plan _(unverified)_
+- To decide this case, observe: How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (session.validation.prove_fixation_by_replaying_the_preauth_id_after_login) states the full boundary.
   - Sources: <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
-- To decide this case, observe: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It becomes hijack when the leaked identifier is replayed in a Cookie header and returns 200 on an authenticated page; it is not hijack when the identifier has already expired
+- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (session.fp_rule.session_id_visible_in_logs_or_a_nonauth_page_is_never_by_itself_a_takeover) states the full boundary.
   - Sources: <https://docs.python.org/3/library/http.server.html> · <https://www.php.net/manual/en/session.configuration.php>
-- To decide this case, observe: : treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: If the identifier is derived from a cryptographically strong generator with at least 128 bits of entropy, guessing is computationally infeasible regardless of lockout absence _(unverified)_
+- To decide this case, observe: How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (session.bypass.random_token_entropy_is_the_control_and_guessing_is_the_bypass) states the full boundary.
   - Sources: <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
 
```

## 2026-10-04 00:43 — 138 diff lines
- items: 21 (supported 15), FP rules 4, chains 1, state mature

```diff
--- session@current
+++ session@new
@@ -20,90 +20,93 @@
 
 ## Prerequisites (do not start without these)
 
-- A session cookie must be revalidated server-side on every request that relies on it, so any endpoint that acts on the cookie without a lookup or signature check sits outside the session boundary and is a session-trust defect on its own.
+- A session cookie must be revalidated server-side on every request that relies on it, so any endpoint that acts on the cookie without a lookup or signature check sits outside the session boundary and is a session-trust defect on its own.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim fails if a cached or CDN-fronted response returns the same 200 body with no cookie because it was served from cache rather than a session lookup, or if the endpoint is deliberately public and returns identical bytes to an authenticated user. Both are artefacts of the test, not a missing validation.
   - Sources: <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies> · <https://developer.okta.com/blog/2021/06/16/session-mgmt-react>
 
 ## Recon signals (where to look)
 
-- A session identifier that is a self-contained JWT keeps serving the claims captured at issuance, so a role or entitlement revoked server-side is still honoured in the session until the token expires; staleness shows up as a user retaining access they were demonstrably stripped of.
+- A session identifier that is a self-contained JWT keeps serving the claims captured at issuance, so a role or entitlement revoked server-side is still honoured in the session until the token expires; staleness shows up as a user retaining access they were demonstrably stripped of.  _(merged 1 duplicate row(s))_
   - **Disproof:** The finding collapses if the replayed request was rejected, if the server re-derives authorization from live server-side session state rather than from the token claims, or if the revocation never actually took effect and the account is still enabled server-side, leaving no staleness to observe.
   - Sources: <https://auth0.com/blog/confused-deputy-the-old-bug-that-ai-agents-keep-reintroducing/> · <https://developer.okta.com/blog/2022/02/08/cookies-vs-tokens>
 
 ## Techniques (what to change)
 
-- The authorization server POSTs the tokens to the redirect URI as a URL-encoded form post. _(unverified)_
+- For the application to work with authentication, express-openid-connect requires some environment variables to be present.  _(merged 2 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "For the application to work with authentication, express-openid-connect requires some envi".
+  - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies>
+- Session termination is only proven by replaying the pre-logout session value against a protected endpoint after logout and observing that it no longer authenticates; a redirect to a login page in the UI is not evidence that the server-side record was destroyed.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The test is invalid if the replayed request was sent from a browser whose own cookie jar the server could read implicitly, if a CDN served a cached authenticated body, or if logout in this deployment is by design client-side only with a short session lifetime you have not accounted for.
+  - Sources: <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies> · <https://developer.okta.com/blog/2021/06/16/session-mgmt-react>
+- The 302 occurs because, upon unsuccessful validation of the cookie, the server tries to redirect to the Authorization endpoint of the authorization server and sends this response to the client.  _(merged 2 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The 302 occurs because, upon unsuccessful validation of the cookie, the server tries to re".
+  - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies>
+- The authorization server POSTs the tokens to the redirect URI as a URL-encoded form post.  _(merged 2 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The authorization server POSTs the tokens to the redirect URI as a URL-encoded form post.".
   - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies>
-- The 302 occurs because, upon unsuccessful validation of the cookie, the server tries to redirect to the Authorization endpoint of the authorization server and sends this response to the client. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The 302 occurs because, upon unsuccessful validation of the cookie, the server tries to re".
-  - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies>
-- For the application to work with authentication, express-openid-connect requires some environment variables to be present. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "For the application to work with authentication, express-openid-connect requires some envi".
-  - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies>
-- The 302 occurs because, upon unsuccessful validation of the cookie, the server tries to redirect to the Authorization endpoint of the authorization server and sends this response to the client. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The 302 occurs because, upon unsuccessful validation of the cookie, the server tries to re".
-  - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies>
-- For the application to work with authentication, express-openid-connect requires some environment variables to be present. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "For the application to work with authentication, express-openid-connect requires some envi".
-  - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies>
-- The authorization server POSTs the tokens to the redirect URI as a URL-encoded form post. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The authorization server POSTs the tokens to the redirect URI as a URL-encoded form post.".
-  - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies>
-- Session termination is only proven by replaying the pre-logout session value against a protected endpoint after logout and observing that it no longer authenticates; a redirect to a login page in the UI is not evidence that the server-side record was destroyed.
-  - **Disproof:** The test is invalid if the replayed request was sent from a browser whose own cookie jar the server could read implicitly, if a CDN served a cached authenticated body, or if logout in this deployment is by design client-side only with a short session lifetime you have not accounted for.
-  - Sources: <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies> · <https://developer.okta.com/blog/2021/06/16/session-mgmt-react>
 
 ## Tests
 
-- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
+- To decide this case, observe: How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (session.bypass.random_token_entropy_is_the_control_and_guessing_is_the_bypass) states the full boundary.
+  - Sources: <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
+- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 2 duplicate row(s))_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (session.fp_rule.accepting_a_client_supplied_unknown_id_is_not_fixation_until_it_survives_login) states the full boundary.
-  - Sources: <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
-- To decide this case, observe: How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
+  - Sources: <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php> · <https://docs.python.org/3/library/http.server.html>
+- To decide this case, observe: How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 1 duplicate row(s))_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (session.validation.prove_fixation_by_replaying_the_preauth_id_after_login) states the full boundary.
-  - Sources: <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
-- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (session.fp_rule.session_id_visible_in_logs_or_a_nonauth_page_is_never_by_itself_a_takeover) states the full boundary.
-  - Sources: <https://docs.python.org/3/library/http.server.html> · <https://www.php.net/manual/en/session.configuration.php>
-- To decide this case, observe: How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (session.bypass.random_token_entropy_is_the_control_and_guessing_is_the_bypass) states the full boundary.
   - Sources: <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
 
 ## Validation bar (how to prove it)
 
-- Replay of an identity token is only defeated when the client compares the token's nonce claim against the value it persisted for the request it initiated and rejects the response when they differ; identical nonce values across two distinct authentication requests prove the check is absent.
+- Fixation is proved by a two-step pair: capture an unauthenticated session identifier, complete a real login carrying that identifier, then replay that exact same identifier against an authenticated-only endpoint and record a 200 rather than a redirect to login.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the post-login replay returns 302 to the login page or a 401, the identifier was rotated at privilege elevation and no fixation exists; if the identifier could not be planted at all (the server issued it server-side and never echoed a chosen value), there is nothing to replay and the technique does not apply.
+  - Sources: <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
+- Replay of an identity token is only defeated when the client compares the token's nonce claim against the value it persisted for the request it initiated and rejects the response when they differ; identical nonce values across two distinct authentication requests prove the check is absent.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim fails if the server rejects the substituted token, if the token carries no nonce claim because the flow never used one (the defence is then absent but a one-time authorization code or PKCE may protect the flow), or if the two observed nonces were genuinely distinct and each token matched its own request.
   - Sources: <https://auth0.com/docs/get-started/authentication-and-authorization-flow/implicit-flow-with-form-post/mitigate-replay-attacks-when-using-the-implicit-flow> · <https://developer.okta.com/blog/2022/07/19/angular-security-csrf>
-- Fixation is proved by a two-step pair: capture an unauthenticated session identifier, complete a real login carrying that identifier, then replay that exact same identifier against an authenticated-only endpoint and record a 200 rather than a redirect to login.
-  - **Disproof:** If the post-login replay returns 302 to the login page or a 401, the identifier was rotated at privilege elevation and no fixation exists; if the identifier could not be planted at all (the server issued it server-side and never echoed a chosen value), there is nothing to replay and the technique does not apply.
-  - Sources: <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
 
 ## False-positive rules (when to reject it)
 
-- A session handler that silently adopts an arbitrary client-supplied session identifier is only vulnerable to fixation if that adopted identifier is still honoured after the victim authenticates; a handler in strict mode instead mints a fresh identifier for an unrecognised value and is not vulnerable regardless of what the attacker seeds.
+- A session cookie missing Secure, HttpOnly or SameSite is not itself an exploitable session defect; the finding only survives when a test demonstrates an attacker-reachable path that actually uses the weakness, such as script on the same origin reading the value or a cross-site request that still attaches it.  _(merged 1 duplicate row(s))_
+  - **Disproof:** It becomes exploitable when document.cookie on a same-origin XSS returns the session value and that value replays into an authenticated request, when the app serves any HTTP endpoint that receives the cookie, or when a SameSite=None cookie without Secure is accepted so a cross-site request still carries it. If none of those hold, downgrade the report to hardening.
+  - Sources: <https://auth0.com/docs/manage-users/cookies/samesite-cookie-attribute-changes> · <https://developer.okta.com/docs/guides/sign-into-web-app-redirect/main/> · <https://developer.okta.com/blog/2022/02/08/cookies-vs-tokens>
+- A session handler that silently adopts an arbitrary client-supplied session identifier is only vulnerable to fixation if that adopted identifier is still honoured after the victim authenticates; a handler in strict mode instead mints a fresh identifier for an unrecognised value and is not vulnerable regardless of what the attacker seeds.  _(merged 1 duplicate row(s))_
   - **Disproof:** It IS fixation when the adopted pre-auth identifier is replayed post-auth and returns a 200 on an authenticated-only page; it is NOT vulnerable when strict mode is on and the server issues a new ID for an uninitialized incoming ID, because the attacker's value never becomes the authenticated session.
   - Sources: <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
-- A session cookie missing Secure, HttpOnly or SameSite is not itself an exploitable session defect; the finding only survives when a test demonstrates an attacker-reachable path that actually uses the weakness, such as script on the same origin reading the value or a cross-site request that still attaches it.
-  - **Disproof:** It becomes exploitable when document.cookie on a same-origin XSS returns the session value and that value replays into an authenticated request, when the app serves any HTTP endpoint that receives the cookie, or when a SameSite=None cookie without Secure is accepted so a cross-site request still carries it. If none of those hold, downgrade the report to hardening.
-  - Sources: <https://auth0.com/docs/manage-users/cookies/samesite-cookie-attribute-changes> · <https://developer.okta.com/docs/guides/sign-into-web-app-redirect/main/> · <https://developer.okta.com/blog/2022/02/08/cookies-vs-tokens>
-- A session identifier appearing in a URL or response on a non-login, unauthenticated page is not session fixation or session hijack: fixation requires the identifier to survive privilege elevation and remain usable for an authenticated resource, otherwise it is at most anonymous session tracking.
+- A session identifier appearing in a URL or response on a non-login, unauthenticated page is not session fixation or session hijack: fixation requires the identifier to survive privilege elevation and remain usable for an authenticated resource, otherwise it is at most anonymous session tracking.  _(merged 1 duplicate row(s))_
   - **Disproof:** It IS fixation if the identifier still authenticates after login (issue it pre-auth, complete a real login with it, then fetch a page that requires authentication and show 200), or if it is set on a login page and accepted unchanged at privilege elevation. The test is reuse-after-login, not presence in the URL.
   - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://www.zaproxy.org/docs/alerts/40013-4/>
-- Seeing a session identifier in server logs, a referrer, or an unauthenticated page does not constitute session hijack; the finding only exists once the identifier is shown to still authenticate a request for a protected resource when replayed.
+- Seeing a session identifier in server logs, a referrer, or an unauthenticated page does not constitute session hijack; the finding only exists once the identifier is shown to still authenticate a request for a protected resource when replayed.  _(merged 1 duplicate row(s))_
   - **Disproof:** It becomes hijack when the leaked identifier is replayed in a Cookie header and returns 200 on an authenticated page; it is not hijack when the identifier has already expired server-side, was rotated at login, or the leaked page was never behind authentication, in which case the exposure is at most an information-disclosure or logging-hygiene issue.
   - Sources: <https://docs.python.org/3/library/http.server.html> · <https://www.php.net/manual/en/session.configuration.php>
 
 ## Evidence requirements
 
-- Comparing a session token or secret with a plain string equality operator is a distinct defect from a missing cookie attribute, because it is a server-side timing oracle over attacker-chosen bytes, so a report must quote the comparison site rather than the Set-Cookie header.
+- Comparing a session token or secret with a plain string equality operator is a distinct defect from a missing cookie attribute, because it is a server-side timing oracle over attacker-chosen bytes, so a report must quote the comparison site rather than the Set-Cookie header.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the comparison is inside a hash function, a constant-time primitive, or is against a value the attacker cannot vary incrementally (for example a fixed HMAC of a request the attacker cannot modify), there is no timing oracle and the finding collapses to a hardening note.
   - Sources: <https://docs.python.org/3/library/hmac.html> · <https://www.php.net/manual/en/function.hash-equals.php>
 
 ## Defence bypasses
 
-- The defence against session-token guessing is the unpredictability of the token rather than any lockout on the identifier, so the bypass question is whether the token space is large enough that online guessing is infeasible, and the way to defeat it is to find a generator that produces guessable or low-entropy identifiers.
+- The defence against session-token guessing is the unpredictability of the token rather than any lockout on the identifier, so the bypass question is whether the token space is large enough that online guessing is infeasible, and the way to defeat it is to find a generator that produces guessable or low-entropy identifiers.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the identifier is derived from a cryptographically strong generator with at least 128 bits of entropy, guessing is computationally infeasible regardless of lockout absence; if the identifier is a monotonically increasing counter, a visible timestamp, or a hash of user-controlled public data, the entropy claim fails and the class is exploitable.
   - Sources: <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
... (truncated)
```

## 2026-10-04 19:46 — 9 diff lines
- items: 21 (supported 15), FP rules 4, chains 1, state mature

```diff
--- session@current
+++ session@new
@@ -110,6 +110,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/web/session/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id session`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-04 21:29 — 22 diff lines
- items: 21 (supported 17), FP rules 4, chains 1, state mature

```diff
--- session@current
+++ session@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE 384 · OWASP A07:2021
-> evidence: 21 items, 15 supported, 4 FP rules, 1 chains
+> evidence: 21 items, 17 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 Session identity, lifetime or binding is weaker than the operation's risk requires.
@@ -38,8 +38,8 @@
 - Session termination is only proven by replaying the pre-logout session value against a protected endpoint after logout and observing that it no longer authenticates; a redirect to a login page in the UI is not evidence that the server-side record was destroyed.  _(merged 1 duplicate row(s))_
   - **Disproof:** The test is invalid if the replayed request was sent from a browser whose own cookie jar the server could read implicitly, if a CDN served a cached authenticated body, or if logout in this deployment is by design client-side only with a short session lifetime you have not accounted for.
   - Sources: <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies> · <https://developer.okta.com/blog/2021/06/16/session-mgmt-react>
-- The 302 occurs because, upon unsuccessful validation of the cookie, the server tries to redirect to the Authorization endpoint of the authorization server and sends this response to the client.  _(merged 2 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The 302 occurs because, upon unsuccessful validation of the cookie, the server tries to re".
+- The 302 occurs because, upon unsuccessful validation of the cookie, the server tries to redirect to the Authorization endpoint of the authorization server and sends this response to the client.  _(merged 2 duplicate row(s))_
+  - **Disproof:** Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The 302 occurs because, upon unsuccessful validation of the cookie, the server t”) does not occur under a test that isolates that control.
   - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies>
 - The authorization server POSTs the tokens to the redirect URI as a URL-encoded form post.  _(merged 2 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The authorization server POSTs the tokens to the redirect URI as a URL-encoded form post.".
```

## 2026-10-07 00:43 — 1 DoD-session rule (pre-gate, no skillgen run)
- items: unchanged; 1 FP-kill rule filed in `research/pending/fp/fp-dod-session-2026-10-03.json` (source: `/mnt/e/bugbounty/DOD/sessions/2026-10-03-kh/findings/TRUST-BOUNDARY-REHUNT.md`)

```diff
--- session@current
+++ session@pending
+- session.fprule.sessionstorage_is_framework_default: sessionStorage tokens are origin-scoped and restart-safe-fail; reportable only with a same-origin script-execution primitive — filing the storage site alone is an MSAL/framework default.
```

## 2026-10-28 14:45 — 42 diff lines
- items: 15 (supported 13), FP rules 4, chains 1, state mature

```diff
--- session@current
+++ session@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE 384 · OWASP A07:2021
-> evidence: 21 items, 17 supported, 4 FP rules, 1 chains
+> evidence: 15 items, 13 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 Session identity, lifetime or binding is weaker than the operation's risk requires.
@@ -32,27 +32,21 @@
 
 ## Techniques (what to change)
 
-- For the application to work with authentication, express-openid-connect requires some environment variables to be present.  _(merged 2 duplicate row(s))_ _(unverified)_
+- For the application to work with authentication, express-openid-connect requires some environment variables to be present.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "For the application to work with authentication, express-openid-connect requires some envi".
   - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies>
 - Session termination is only proven by replaying the pre-logout session value against a protected endpoint after logout and observing that it no longer authenticates; a redirect to a login page in the UI is not evidence that the server-side record was destroyed.  _(merged 1 duplicate row(s))_
   - **Disproof:** The test is invalid if the replayed request was sent from a browser whose own cookie jar the server could read implicitly, if a CDN served a cached authenticated body, or if logout in this deployment is by design client-side only with a short session lifetime you have not accounted for.
   - Sources: <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies> · <https://developer.okta.com/blog/2021/06/16/session-mgmt-react>
-- The 302 occurs because, upon unsuccessful validation of the cookie, the server tries to redirect to the Authorization endpoint of the authorization server and sends this response to the client.  _(merged 2 duplicate row(s))_
+- The 302 occurs because, upon unsuccessful validation of the cookie, the server tries to redirect to the Authorization endpoint of the authorization server and sends this response to the client.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The 302 occurs because, upon unsuccessful validation of the cookie, the server t”) does not occur under a test that isolates that control.
   - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies>
-- The authorization server POSTs the tokens to the redirect URI as a URL-encoded form post.  _(merged 2 duplicate row(s))_ _(unverified)_
+- The authorization server POSTs the tokens to the redirect URI as a URL-encoded form post.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The authorization server POSTs the tokens to the redirect URI as a URL-encoded form post.".
   - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies>
 
 ## Tests
 
-- To decide this case, observe: How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (session.bypass.random_token_entropy_is_the_control_and_guessing_is_the_bypass) states the full boundary.
-  - Sources: <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
-- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 2 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (session.fp_rule.accepting_a_client_supplied_unknown_id_is_not_fixation_until_it_survives_login) states the full boundary.
-  - Sources: <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php> · <https://docs.python.org/3/library/http.server.html>
 - To decide this case, observe: How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 1 duplicate row(s))_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (session.validation.prove_fixation_by_replaying_the_preauth_id_after_login) states the full boundary.
   - Sources: <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
```

## 2026-10-31 06:41 — 27 diff lines
- items: 15 (supported 11), FP rules 4, chains 1, state mature

```diff
--- session@current
+++ session@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE 384 · OWASP A07:2021
-> evidence: 15 items, 13 supported, 4 FP rules, 1 chains
+> evidence: 15 items, 11 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 Session identity, lifetime or binding is weaker than the operation's risk requires.
@@ -47,13 +47,13 @@
 
 ## Tests
 
-- To decide this case, observe: How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 1 duplicate row(s))_
+- To decide this case, observe: How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (session.validation.prove_fixation_by_replaying_the_preauth_id_after_login) states the full boundary.
   - Sources: <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
 
 ## Validation bar (how to prove it)
 
-- Fixation is proved by a two-step pair: capture an unauthenticated session identifier, complete a real login carrying that identifier, then replay that exact same identifier against an authenticated-only endpoint and record a 200 rather than a redirect to login.  _(merged 1 duplicate row(s))_
+- Fixation is proved by a two-step pair: capture an unauthenticated session identifier, complete a real login carrying that identifier, then replay that exact same identifier against an authenticated-only endpoint and record a 200 rather than a redirect to login.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** If the post-login replay returns 302 to the login page or a 401, the identifier was rotated at privilege elevation and no fixation exists; if the identifier could not be planted at all (the server issued it server-side and never echoed a chosen value), there is nothing to replay and the technique does not apply.
   - Sources: <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
 - Replay of an identity token is only defeated when the client compares the token's nonce claim against the value it persisted for the request it initiated and rejects the response when they differ; identical nonce values across two distinct authentication requests prove the check is absent.  _(merged 1 duplicate row(s))_
```

## 2026-11-02 23:13 — 11 diff lines
- items: 15 (supported 11), FP rules 4, chains 1, state mature

```diff
--- session@current
+++ session@new
@@ -103,7 +103,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/web/session/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id session`
+Full class document: `skills/web/session/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id session`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 15 (supported 11), FP rules 4, chains 1, state mature

```diff
--- session@current
+++ session@new
@@ -5,7 +5,8 @@
 
 # Session Management Flaws — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 00:46 — 33 diff lines
- items: 15 (supported 11), FP rules 8, chains 1, state mature

```diff
--- session@current
+++ session@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE 384 · OWASP A07:2021
-> evidence: 15 items, 11 supported, 4 FP rules, 1 chains
+> evidence: 15 items, 11 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 Session identity, lifetime or binding is weaker than the operation's risk requires.
@@ -73,6 +73,21 @@
   - **Disproof:** If the identifier is derived from a cryptographically strong generator with at least 128 bits of entropy, guessing is computationally infeasible regardless of lockout absence; if the identifier is a monotonically increasing counter, a visible timestamp, or a hash of user-controlled public data, the entropy claim fails and the class is exploitable.
   - Sources: <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
 
+## Rejected before you report
+
+- **A session cookie without the Secure flag proves session hijacking is possible**
+  - Killed by: the plain-HTTP request received a redirect to HTTPS and never carried the session cookie, so the flag absence did not expose the session on the wire
+  - Rule: a missing Secure flag is not hijacking until the cookie is shown to travel over an insecure channel; test the actual transport, not just the flag
+- **Two different session IDs for one user prove session fixation**
+  - Killed by: the session ID rotated on every login and the pre-login ID was invalidated, so each authentication issued a fresh session and no fixation occurred
+  - Rule: a changing session ID is rotation, not fixation; fixation requires a pre-login ID to remain valid after authentication
+- **A long-lived session cookie proves sessions never expire**
+  - Killed by: the post-timeout request was rejected as unauthenticated and required a new login, so the session did expire despite the long cookie lifetime
+  - Rule: cookie lifetime is not session lifetime; require a request after the timeout to succeed before claiming sessions never expire
+- **A session cookie set over plain HTTP proves the session token is unprotected**
+  - Killed by: the HTTP response set no session cookie and redirected to HTTPS, so no session token was ever issued over an insecure channel
+  - Rule: a cookie observed on an HTTP redirect is not an unprotected token; require a session cookie actually issued over plain HTTP before reporting
+
 
 ## Hunt procedure
 
```

## 2026-11-04 00:50 — 24 diff lines
- items: 16 (supported 12), FP rules 8, chains 1, state mature

```diff
--- session@current
+++ session@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE 384 · OWASP A07:2021
-> evidence: 15 items, 11 supported, 8 FP rules, 1 chains
+> evidence: 16 items, 12 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 Session identity, lifetime or binding is weaker than the operation's risk requires.
@@ -67,6 +67,12 @@
   - **Disproof:** If the comparison is inside a hash function, a constant-time primitive, or is against a value the attacker cannot vary incrementally (for example a fixed HMAC of a request the attacker cannot modify), there is no timing oracle and the finding collapses to a hardening note.
   - Sources: <https://docs.python.org/3/library/hmac.html> · <https://www.php.net/manual/en/function.hash-equals.php>
 
+## Variants
+
+- A session fixation variant supplies the session identifier in the URL rather than a cookie, so a victim who follows the crafted link authenticates against the attacker's known session identifier.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the URL-supplied identifier is ignored and a fresh cookie session is issued, matching the baseline, showing the application only accepts cookie sessions.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://cwe.mitre.org/data/definitions/384.html>
+
 ## Defence bypasses
 
 - The defence against session-token guessing is the unpredictability of the token rather than any lockout on the identifier, so the bypass question is whether the token space is large enough that online guessing is infeasible, and the way to defeat it is to find a generator that produces guessable or low-entropy identifiers.  _(merged 1 duplicate row(s))_
```

## 2026-11-04 03:21 — 48 diff lines
- items: 16 (supported 14), FP rules 12, chains 1, state mature

```diff
--- session@current
+++ session@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE 384 · OWASP A07:2021
-> evidence: 16 items, 12 supported, 8 FP rules, 1 chains
+> evidence: 16 items, 14 supported, 12 FP rules, 1 chains
 > maturity: **mature**
 
 Session identity, lifetime or binding is weaker than the operation's risk requires.
@@ -40,8 +40,17 @@
   - **Disproof:** Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The 302 occurs because, upon unsuccessful validation of the cookie, the server t”) does not occur under a test that isolates that control.
   - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies>
 
+## Tests
+
+- To decide this case, observe: How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (session.validation.prove_fixation_by_replaying_the_preauth_id_after_login) states the full boundary.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
+
 ## Validation bar (how to prove it)
 
+- Fixation is proved by a two-step pair: capture an unauthenticated session identifier, complete a real login carrying that identifier, then replay that exact same identifier against an authenticated-only endpoint and record a 200 rather than a redirect to login.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the post-login replay returns 302 to the login page or a 401, the identifier was rotated at privilege elevation and no fixation exists; if the identifier could not be planted at all (the server issued it server-side and never echoed a chosen value), there is nothing to replay and the technique does not apply.
+  - Sources: <https://cwe.mitre.org/data/definitions/384.html> · <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
 - Replay of an identity token is only defeated when the client compares the token's nonce claim against the value it persisted for the request it initiated and rejects the response when they differ; identical nonce values across two distinct authentication requests prove the check is absent.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim fails if the server rejects the substituted token, if the token carries no nonce claim because the flow never used one (the defence is then absent but a one-time authorization code or PKCE may protect the flow), or if the two observed nonces were genuinely distinct and each token matched its own request.
   - Sources: <https://auth0.com/docs/get-started/authentication-and-authorization-flow/implicit-flow-with-form-post/mitigate-replay-attacks-when-using-the-implicit-flow> · <https://developer.okta.com/blog/2022/07/19/angular-security-csrf>
@@ -93,6 +102,18 @@
 - **A session cookie set over plain HTTP proves the session token is unprotected**
   - Killed by: the HTTP response set no session cookie and redirected to HTTPS, so no session token was ever issued over an insecure channel
   - Rule: a cookie observed on an HTTP redirect is not an unprotected token; require a session cookie actually issued over plain HTTP before reporting
+- **A session handler that silently adopts an arbitrary client-supplied session identifier is only vulnerable to fixation if that adopted identifier is still honoured after the victim authenticates; a handler in strict mode instead mints a fresh identifier for an unrecognised value and is not vulnerable regardless of what the attacker seeds.**
+  - Killed by: It IS fixation when the adopted pre-auth identifier is replayed post-auth and returns a 200 on an authenticated-only page; it is NOT vulnerable when strict mode is on and the server issues a new ID for an uninitialized incoming ID, because the attacker's value never becomes the authenticated session.
+  - Rule: A session handler that silently adopts an arbitrary client-supplied session identifier is only vulnerable to fixation if that adopted identifier is still honoured after the victim authenticates; a handler in strict mode instead mints a fresh identifier for an unrecognised value and is not vulnerable regardless of what the attacker seeds.
+- **A session cookie missing Secure, HttpOnly or SameSite is not itself an exploitable session defect; the finding only survives when a test demonstrates an attacker-reachable path that actually uses the weakness, such as script on the same origin reading the value or a cross-site request that still attaches it.**
+  - Killed by: It becomes exploitable when document.cookie on a same-origin XSS returns the session value and that value replays into an authenticated request, when the app serves any HTTP endpoint that receives the cookie, or when a SameSite=None cookie without Secure is accepted so a cross-site request still carries it. If none of those hold, downgrade the report to hardening.
+  - Rule: A session cookie missing Secure, HttpOnly or SameSite is not itself an exploitable session defect; the finding only survives when a test demonstrates an attacker-reachable path that actually uses the weakness, such as script on the same origin reading the value or a cross-site request that still attaches it.
+- **A session identifier appearing in a URL or response on a non-login, unauthenticated page is not session fixation or session hijack: fixation requires the identifier to survive privilege elevation and remain usable for an authenticated resource, otherwise it is at most anonymous session tracking.**
+  - Killed by: It IS fixation if the identifier still authenticates after login (issue it pre-auth, complete a real login with it, then fetch a page that requires authentication and show 200), or if it is set on a login page and accepted unchanged at privilege elevation. The test is reuse-after-login, not presence in the URL.
+  - Rule: A session identifier appearing in a URL or response on a non-login, unauthenticated page is not session fixation or session hijack: fixation requires the identifier to survive privilege elevation and remain usable for an authenticated resource, otherwise it is at most anonymous session tracking.
+- **Seeing a session identifier in server logs, a referrer, or an unauthenticated page does not constitute session hijack; the finding only exists once the identifier is shown to still authenticate a request for a protected resource when replayed.**
+  - Killed by: It becomes hijack when the leaked identifier is replayed in a Cookie header and returns 200 on an authenticated page; it is not hijack when the identifier has already expired server-side, was rotated at login, or the leaked page was never behind authentication, in which case the exposure is at most an information-disclosure or logging-hygiene issue.
+  - Rule: Seeing a session identifier in server logs, a referrer, or an unauthenticated page does not constitute session hijack; the finding only exists once the identifier is shown to still authenticate a request for a protected resource when replayed.
 
 
 ## Hunt procedure
```

## 2026-11-04 03:29 — 34 diff lines
- items: 19 (supported 17), FP rules 12, chains 1, state mature

```diff
--- session@current
+++ session@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE 384 · OWASP A07:2021
-> evidence: 16 items, 14 supported, 12 FP rules, 1 chains
+> evidence: 19 items, 17 supported, 12 FP rules, 1 chains
 > maturity: **mature**
 
 Session identity, lifetime or binding is weaker than the operation's risk requires.
@@ -42,6 +42,12 @@
 
 ## Tests
 
+- Session cookie flag differential is proved by comparing Set-Cookie attributes for HttpOnly, Secure and SameSite across session cookies in login and logout responses.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when every session cookie carries HttpOnly, Secure and SameSite attributes identical to the authenticated baseline, so no flag differential exists.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://cwe.mitre.org/data/definitions/384.html>
+- Session logout invalidation is proved by replaying the session cookie after logout and receiving a redirect to login rather than authenticated content.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the replayed session cookie after logout returns a redirect to login for every replay, showing the session was invalidated and no authenticated content was served.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://cwe.mitre.org/data/definitions/384.html>
 - To decide this case, observe: How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 1 duplicate row(s))_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (session.validation.prove_fixation_by_replaying_the_preauth_id_after_login) states the full boundary.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
@@ -80,6 +86,9 @@
 
 - A session fixation variant supplies the session identifier in the URL rather than a cookie, so a victim who follows the crafted link authenticates against the attacker's known session identifier.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the URL-supplied identifier is ignored and a fresh cookie session is issued, matching the baseline, showing the application only accepts cookie sessions.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://cwe.mitre.org/data/definitions/384.html>
+- URL session identifier is a variant where the session id is carried in the URL query string instead of a cookie, leaking the session in logs and referers.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the session identifier appears only in Set-Cookie and never in a URL query string in any response or redirect.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://cwe.mitre.org/data/definitions/384.html>
 
 ## Defence bypasses
```

## 2026-11-04 04:46 — 37 diff lines
- items: 23 (supported 21), FP rules 12, chains 1, state mature

```diff
--- session@current
+++ session@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE 384 · OWASP A07:2021
-> evidence: 19 items, 17 supported, 12 FP rules, 1 chains
+> evidence: 23 items, 21 supported, 12 FP rules, 1 chains
 > maturity: **mature**
 
 Session identity, lifetime or binding is weaker than the operation's risk requires.
@@ -42,6 +42,12 @@
 
 ## Tests
 
+- A session cookie that is not regenerated after authentication proves session fixation when an attacker-set cookie becomes the authenticated session, because the server accepts the pre-authentication identifier.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when an attacker-set cookie is not accepted after authentication and the session identity matches the baseline with a fresh cookie, so fixation did not occur. The distinguishing check is the authenticated session identity for the attacker cookie versus the baseline.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://cwe.mitre.org/data/definitions/384.html>
+- A session enforced server-side that validates the identifier on every state-changing request proves session management when a tampered identifier is rejected.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a tampered session identifier is accepted the same as a valid one and the response matches the baseline, so the server does not enforce the session. The distinguishing check is the response for the tampered identifier versus the baseline.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://cwe.mitre.org/data/definitions/384.html>
 - Session cookie flag differential is proved by comparing Set-Cookie attributes for HttpOnly, Secure and SameSite across session cookies in login and logout responses.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when every session cookie carries HttpOnly, Secure and SameSite attributes identical to the authenticated baseline, so no flag differential exists.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://cwe.mitre.org/data/definitions/384.html>
@@ -86,6 +92,12 @@
 
 - A session fixation variant supplies the session identifier in the URL rather than a cookie, so a victim who follows the crafted link authenticates against the attacker's known session identifier.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the URL-supplied identifier is ignored and a fresh cookie session is issued, matching the baseline, showing the application only accepts cookie sessions.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://cwe.mitre.org/data/definitions/384.html>
+- An attacker who can renew a session identifier they guessed gains the victim session, because the server accepts a newly generated identifier without proving ownership of the guessed one.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a guessed identifier presented as RENEW is treated as unknown and the response matches the baseline, so the attacker did not gain the session. The distinguishing check is the RENEW response for the guessed identifier versus the baseline.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://cwe.mitre.org/data/definitions/384.html>
+- Regenerating the session cookie after an authentication state change creates a session variant where the old identifier is invalidated and a new one is issued, because the server replaces the cookie on privilege change.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the session identifier after authentication is identical to the pre-authentication identifier and the old one still works, so no regeneration occurred. The distinguishing check is the identifier before versus after authentication.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://cwe.mitre.org/data/definitions/384.html>
 - URL session identifier is a variant where the session id is carried in the URL query string instead of a cookie, leaking the session in logs and referers.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the session identifier appears only in Set-Cookie and never in a URL query string in any response or redirect.
```

## 2026-11-04 16:26 — 11 diff lines
- items: 26 (supported 21), FP rules 12, chains 1, state mature

```diff
--- session@current
+++ session@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE 384 · OWASP A07:2021
-> evidence: 23 items, 21 supported, 12 FP rules, 1 chains
+> evidence: 26 items, 21 supported, 12 FP rules, 1 chains
 > maturity: **mature**
 
 Session identity, lifetime or binding is weaker than the operation's risk requires.
```

## 2026-11-05 00:27 — 30 diff lines
- items: 26 (supported 24), FP rules 12, chains 1, state mature

```diff
--- session@current
+++ session@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE 384 · OWASP A07:2021
-> evidence: 26 items, 21 supported, 12 FP rules, 1 chains
+> evidence: 26 items, 24 supported, 12 FP rules, 1 chains
 > maturity: **mature**
 
 Session identity, lifetime or binding is weaker than the operation's risk requires.
@@ -33,9 +33,18 @@
 
 ## Techniques (what to change)
 
+- Attacker-set `__Host-session` without Secure accepted and used as session.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Cookie rejected unless prefix rules (Secure, Path=/, no Domain) enforced server-side.
+  - Sources: <https://github.com/dmbs335/the-map/blob/main/05-client-side/cookie.md> · <https://breachvex.com/learn/session-cookie>
+- Pre-deletion JWT accepted as post-recreation same-id user with new user's data.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Deletion revokes all JWTs / secret rotation invalidates; tokens bound to password-change epoch.
+  - Sources: <https://breachvex.com/learn/session-cookie> · <https://turingpoint.de/en/vulnerability-database/CWE-384/>
 - Session termination is only proven by replaying the pre-logout session value against a protected endpoint after logout and observing that it no longer authenticates; a redirect to a login page in the UI is not evidence that the server-side record was destroyed.  _(merged 1 duplicate row(s))_
   - **Disproof:** The test is invalid if the replayed request was sent from a browser whose own cookie jar the server could read implicitly, if a CDN served a cached authenticated body, or if logout in this deployment is by design client-side only with a short session lifetime you have not accounted for.
   - Sources: <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies> · <https://developer.okta.com/blog/2021/06/16/session-mgmt-react>
+- State-changing GET from `*.evil-sibling` carries session cookie under Lax.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Session cookie uses `Strict`, or state changes require POST+CSRF token; sibling subdomains untrusted noted.
+  - Sources: <https://github.com/rcha0s/awesome-appsec-interview/blob/main/docs/72-session-management.md> · <https://www.skillsdirectory.com/skills/sickn33-hunt-session-0b7fde78>
 - The 302 occurs because, upon unsuccessful validation of the cookie, the server tries to redirect to the Authorization endpoint of the authorization server and sends this response to the client.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The 302 occurs because, upon unsuccessful validation of the cookie, the server t”) does not occur under a test that isolates that control.
   - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies>
```

## 2026-11-05 15:22 — 109 diff lines
- items: 37 (supported 37), FP rules 14, chains 1, state mature

```diff
--- session@current
+++ session@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE 384 · OWASP A07:2021
-> evidence: 26 items, 24 supported, 12 FP rules, 1 chains
+> evidence: 37 items, 37 supported, 14 FP rules, 1 chains
 > maturity: **mature**
 
 Session identity, lifetime or binding is weaker than the operation's risk requires.
@@ -33,12 +33,18 @@
 
 ## Techniques (what to change)
 
+- Attacker popup prompts a double-click (fake CAPTCHA/cookie banner), then `window.opener.location` navigates the parent to a sensitive page (OAuth authorize, payment, settings) while the popup covers it; first `mousedown` closes the popup, second click lands on the exposed sensitive button. No framing, so framing headers do not apply; top-level navigation carries `SameSite=Lax` cookies. Reported to affect major OAuth platforms; OWASP Cheat Sheet added a DoubleClickjacking section (server-side transaction authorization as primary defence). Not in DIGEST (which is entirely frame-based).  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** Reproduce the PoC against the target. If the sensitive button is disabled until a mouse-move/keyboard-Tab gesture, or requires transaction authorization / re-auth, or the second click does not dispatch to the target control, DoubleClickjacking does not reproduce.
+  - Sources: <https://clickjacktest.com/blog/double-clickjacking> · <https://www.bankinfosecurity.com/doubleclickjacking-threatens-major-websites-security-a-27203> · <https://www.evil.blog/2024/12/doubleclickjacking-what.html>
 - Attacker-set `__Host-session` without Secure accepted and used as session.  _(merged 1 duplicate row(s))_
   - **Disproof:** Cookie rejected unless prefix rules (Secure, Path=/, no Domain) enforced server-side.
   - Sources: <https://github.com/dmbs335/the-map/blob/main/05-client-side/cookie.md> · <https://breachvex.com/learn/session-cookie>
 - Pre-deletion JWT accepted as post-recreation same-id user with new user's data.  _(merged 1 duplicate row(s))_
   - **Disproof:** Deletion revokes all JWTs / secret rotation invalidates; tokens bound to password-change epoch.
   - Sources: <https://breachvex.com/learn/session-cookie> · <https://turingpoint.de/en/vulnerability-database/CWE-384/>
+- Session IDs and credentials exposed via URLs, logs, and Referer headers.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://github.com/OWASP/CheatSheetSeries/blob/f64984ef/cheatsheets/Session_Management_Cheat_Sheet.md>
 - Session termination is only proven by replaying the pre-logout session value against a protected endpoint after logout and observing that it no longer authenticates; a redirect to a login page in the UI is not evidence that the server-side record was destroyed.  _(merged 1 duplicate row(s))_
   - **Disproof:** The test is invalid if the replayed request was sent from a browser whose own cookie jar the server could read implicitly, if a CDN served a cached authenticated body, or if logout in this deployment is by design client-side only with a short session lifetime you have not accounted for.
   - Sources: <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies> · <https://developer.okta.com/blog/2021/06/16/session-mgmt-react>
@@ -63,12 +69,27 @@
 - Session logout invalidation is proved by replaying the session cookie after logout and receiving a redirect to login rather than authenticated content.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the replayed session cookie after logout returns a redirect to login for every replay, showing the session was invalidated and no authenticated content was served.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://cwe.mitre.org/data/definitions/384.html>
+- To decide this case, observe: Define acceptance before testing: HTTP 200, a redirect into an authenticated area, a Set-Cookie establishing a session, or an API response body containing another user's data.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (jwt.validation.rejection_is_not_a_finding) states the full boundary.
+  - Sources: <https://cwe.mitre.org/data/definitions/347.html> · <https://portswigger.net/web-security/jwt>
+- To decide this case, observe: Discard the finding when the auth cookie you captured in the replay carries SameSite=Strict or SameSite=Lax, or the Set-Cookie on login sets it without a SameSite=None; Secure pair, because the browser then has no credential to attach to the forged request and the forged request is anonymous.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (csrf.fprule.samesite_cookie_blocks_cross_site_credential) states the full boundary.
+  - Sources: <https://httpwg.org/http-extensions/draft-ietf-httpbis-rfc6265bis.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught>
 - To decide this case, observe: How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 1 duplicate row(s))_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (session.validation.prove_fixation_by_replaying_the_preauth_id_after_login) states the full boundary.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
+- To decide this case, observe: Step: with a valid session cookie, request the private endpoint and capture the response body as a baseline, then replay the same request with the cookie removed and a path suffix such as /x.css appended, comparing the two responses and the Age or X-Cache headers on both.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (cache_deception.validation.uri_keyed_cache_serves_another_identity) states the full boundary.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://httpwg.org/specs/rfc9111.html> · <https://www.w3.org/TR/fetch-metadata/>
+- To decide this case, observe: Triage rule: before calling repeated interactive logons lateral movement, check whether the sessions share a session id or reconnect marker, and whether the earlier session was disconnected rather than logged off.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (rdp.fp_rule.reconnect_after_abandoned_session_is_not_lateral_movement) states the full boundary.
+  - Sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>
 
 ## Validation bar (how to prove it)
 
+- An HttpOnly session cookie removes the cookie-exfiltration chain, so impact must be restated as in-origin actions rather than session theft.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The session cookie lacks HttpOnly and document.cookie returns it inside the injected script, so full session replay is achievable.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://portswigger.net/web-security/cross-site-scripting/exploiting>
 - Fixation is proved by a two-step pair: capture an unauthenticated session identifier, complete a real login carrying that identifier, then replay that exact same identifier against an authenticated-only endpoint and record a 200 rather than a redirect to login.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the post-login replay returns 302 to the login page or a 401, the identifier was rotated at privilege elevation and no fixation exists; if the identifier could not be planted at all (the server issued it server-side and never echoed a chosen value), there is nothing to replay and the technique does not apply.
   - Sources: <https://cwe.mitre.org/data/definitions/384.html> · <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
@@ -78,6 +99,9 @@
 
 ## False-positive rules (when to reject it)
 
+- A filename you supplied appearing in a traversal error page or a session cookie is not a file read; the finding needs file CONTENT returned as the response body.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the same route serves a fixed placeholder body for every nonexistent path including your traversal form, the identical-response rule applies and the report is a false positive; if any one form returns real file bytes, the finding is real regardless of what the other forms did.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013> · <https://projectdiscovery.io/blog/nuclei-templates-april-2026>
 - A session cookie missing Secure, HttpOnly or SameSite is not itself an exploitable session defect; the finding only survives when a test demonstrates an attacker-reachable path that actually uses the weakness, such as script on the same origin reading the value or a cross-site request that still attaches it.  _(merged 1 duplicate row(s))_
   - **Disproof:** It becomes exploitable when document.cookie on a same-origin XSS returns the session value and that value replays into an authenticated request, when the app serves any HTTP endpoint that receives the cookie, or when a SameSite=None cookie without Secure is accepted so a cross-site request still carries it. If none of those hold, downgrade the report to hardening.
   - Sources: <https://auth0.com/docs/manage-users/cookies/samesite-cookie-attribute-changes> · <https://developer.okta.com/docs/guides/sign-into-web-app-redirect/main/> · <https://developer.okta.com/blog/2022/02/08/cookies-vs-tokens>
@@ -87,12 +111,21 @@
 - A session identifier appearing in a URL or response on a non-login, unauthenticated page is not session fixation or session hijack: fixation requires the identifier to survive privilege elevation and remain usable for an authenticated resource, otherwise it is at most anonymous session tracking.  _(merged 1 duplicate row(s))_
   - **Disproof:** It IS fixation if the identifier still authenticates after login (issue it pre-auth, complete a real login with it, then fetch a page that requires authentication and show 200), or if it is set on a login page and accepted unchanged at privilege elevation. The test is reuse-after-login, not presence in the URL.
   - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://www.zaproxy.org/docs/alerts/40013-4/>
+- Reject a report's 'steals session cookies' impact claim when the session cookie carries the HttpOnly attribute, and restate the impact as in-origin action on behalf of the victim instead.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The rule is wrong if the session cookie lacks HttpOnly and document.cookie returns it to injected script, in which case full session replay IS achievable and the original impact claim stands. It is also wrong when the sensitive credential is not the cookie at all - a JWT or API token in localStorage or sessionStorage, or a CSRF token readable from the DOM, is unaffected by HttpOnly. Read the Session Management cheat sheet's own warning before assuming HttpOnly helps: it only protects the confidentiality of that one cookie.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://portswigger.net/web-security/cross-site-scripting/exploiting>
 - Seeing a session identifier in server logs, a referrer, or an unauthenticated page does not constitute session hijack; the finding only exists once the identifier is shown to still authenticate a request for a protected resource when replayed.  _(merged 1 duplicate row(s))_
   - **Disproof:** It becomes hijack when the leaked identifier is replayed in a Cookie header and returns 200 on an authenticated page; it is not hijack when the identifier has already expired server-side, was rotated at login, or the leaked page was never behind authentication, in which case the exposure is at most an information-disclosure or logging-hygiene issue.
   - Sources: <https://docs.python.org/3/library/http.server.html> · <https://www.php.net/manual/en/session.configuration.php>
 
 ## Evidence requirements
 
+- A convincing observation for this class is: Define acceptance before testing: HTTP 200, a redirect into an authenticated area, a Set-Cookie establishing a session, or an API response body containing another user's data.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (jwt.validation.rejection_is_not_a_finding) states the full boundary.
+  - Sources: <https://cwe.mitre.org/data/definitions/347.html> · <https://portswigger.net/web-security/jwt>
+- A convincing observation for this class is: Step: with a valid session cookie, request the private endpoint and capture the response body as a baseline, then replay the same request with the cookie removed and a path suffix such as /x.css appended, comparing the two responses and the Age or X-Cache headers on both.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (cache_deception.validation.uri_keyed_cache_serves_another_identity) states the full boundary.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://httpwg.org/specs/rfc9111.html> · <https://www.w3.org/TR/fetch-metadata/>
 - Comparing a session token or secret with a plain string equality operator is a distinct defect from a missing cookie attribute, because it is a server-side timing oracle over attacker-chosen bytes, so a report must quote the comparison site rather than the Set-Cookie header.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the comparison is inside a hash function, a constant-time primitive, or is against a value the attacker cannot vary incrementally (for example a fixed HMAC of a request the attacker cannot modify), there is no timing oracle and the finding collapses to a hardening note.
   - Sources: <https://docs.python.org/3/library/hmac.html> · <https://www.php.net/manual/en/function.hash-equals.php>
@@ -114,9 +147,18 @@
 
 ## Defence bypasses
 
+- A JSON API that only enforces Content-Type: application/json can be bypassed by posting a text/plain body whose input names are JSON fragments; the browser sends it cross-origin without a CORS preflight, so SameSite session cookies attach and the server parses the form body as valid JSON.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Reject application/x-www-form-urlencoded and text/plain for JSON APIs, require a custom header that forces a CORS preflight, or only read JSON through the application/json route.
+  - Sources: <https://cwe.mitre.org/data/definitions/352.html> · <https://portswigger.net/web-security/csrf>
 - The defence against session-token guessing is the unpredictability of the token rather than any lockout on the identifier, so the bypass question is whether the token space is large enough that online guessing is infeasible, and the way to defeat it is to find a generator that produces guessable or low-entropy identifiers.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the identifier is derived from a cryptographically strong generator with at least 128 bits of entropy, guessing is computationally infeasible regardless of lockout absence; if the identifier is a monotonically increasing counter, a visible timestamp, or a hash of user-controlled public data, the entropy claim fails and the class is exploitable.
   - Sources: <https://docs.python.org/3/library/secrets.html> · <https://www.php.net/manual/en/session.configuration.php>
+
+## Chaining opportunities
+
+- A replayed session cookie becomes a live push channel the moment a socket upgrade accepts that cookie, so session-theft impact must be restated as continuous unauthorized data reception rather than only what the stolen session could fetch on demand.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The chain does not hold if the socket upgrade independently requires a fresh proof the stolen cookie does not supply, if the server binds the session to a device or connection attribute the attacker did not capture, or if the pushed stream carries no data the attacker was not already entitled to. Absent a standing channel, the impact stays at the level session theft alone justifies.
+  - Sources: <https://developer.okta.com/docs/concepts/session/> · <https://auth0.com/blog/confused-deputy-the-old-bug-that-ai-agents-keep-reintroducing/> · <https://auth0.com/blog/cross-site-request-forgery-csrf/>
 
 ## Rejected before you report
 
```

## 2026-11-29 04:15 — 11 diff lines
- items: 37 (supported 37), FP rules 14, chains 1, state mature

```diff
--- session@current
+++ session@new
@@ -1,6 +1,8 @@
 ---
 name: session-hunting
 description: Use when hunting Session Management Flaws in a identity target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
