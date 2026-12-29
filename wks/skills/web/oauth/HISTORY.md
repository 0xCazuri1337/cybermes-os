# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 40 (supported 37), FP rules 7, chains 3, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-06 04:08 — 218 diff lines
- items: 11 (supported 11), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- oauth@current
+++ oauth@new
@@ -14,177 +14,50 @@
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
-> surface `identity` · CWE CWE-346 · OWASP API8:2023
-> evidence: 40 items, 37 supported, 7 FP rules, 3 chains
-> maturity: **mature**
+> surface `identity` · CWE 346 · OWASP API8:2023
+> evidence: 11 items, 11 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
-The authorization server or client accepts a redirect, scope, token audience or PKCE flow that it should reject.
+The authorization server or client accepts a redirect, scope, audience or flow it should reject.
 
-**Also called:** oauth, oidc, oauth misconfiguration, redirect_uri validation, open redirect in oauth, sso open redirect
+**Also called:** oauth, oidc, redirect uri validation, sso open redirect
 
-
-## Prerequisites (do not start without these)
-
-- Code interception is only exploitable when the client is public (SPA/mobile) or PKCE is not enforced; a confidential client with client_secret + PKCE blocks redemption of a stolen code.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Authorization request always sends code_challenge=S256 and the token endpoint rejects a redemption without the matching code_verifier.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html> · <https://portswigger.net/web-security/oauth> · <https://www.rfc-editor.org/rfc/rfc9700.html>
-- OAuth is only attackable where a live authorization endpoint accepts client_id, redirect_uri and response_type; nothing to hunt if that first hop never appears.  _(merged 1 duplicate row(s))_
-  - **Disproof:** No authorization request with OAuth-specific query parameters appears anywhere in the flow; login is plain password/OIDC-less form auth.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html> · <https://portswigger.net/web-security/oauth> · <https://www.rfc-editor.org/rfc/rfc9700.html>
-
-## Recon signals (where to look)
-
-- A front-channel GET to the /authorization endpoint carrying response_type=code, followed by a redirect of the user to the registered redirect_uri after consent, is how a hunter confirms the client is using the authorization code grant and captures the endpoints to attack.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the authorization request uses a different response_type, or no /authorization request and provider redirect are captured at all, this flow signature does not identify the grant in use.
-  - Sources: <https://cwe.mitre.org/data/definitions/565.html> · <https://www.rfc-editor.org/rfc/rfc9700.txt> · <https://kathan19.gitbook.io/howtohunt/oauth/oauth-2.0-hunting-methodology.md>
-- In the authorization code grant the credential is handed over in the front-channel redirect, arriving as a query parameter on the redirect_uri, so it is visible in proxy history and server logs rather than kept server-side.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A callback that delivers the code outside the query string means the code is not exposed in the captured GET request.
-  - Sources: <https://cwe.mitre.org/data/definitions/565.html> · <https://www.rfc-editor.org/rfc/rfc9700.txt> · <https://kathan19.gitbook.io/howtohunt/oauth/oauth-2.0-hunting-methodology.md>
-- Only the front-channel legs of the authorization code flow appear in the proxy: the code-for-access-token exchange and the subsequent API calls run back-end and are never observed, so the flow must be identified from response_type=code plus an authorization code parameter on the /callback request.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Seeing the token request or the API calls in captured traffic shows they are front-channel and refutes the assumption that this leg is server-side only.
-  - Sources: <https://cwe.mitre.org/data/definitions/565.html> · <https://www.rfc-editor.org/rfc/rfc9700.txt> · <https://kathan19.gitbook.io/howtohunt/oauth/oauth-2.0-hunting-methodology.md>
-- The authorization request URL itself is the recon artifact: its parameters reveal client_id, redirect_uri, response_type, scope and whether state/nonce are used.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The authorization request is a POST-only or fully server-side flow with no browser-visible query parameters and no third-party AS.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html> · <https://portswigger.net/web-security/oauth>
-- response_type=token still being honoured, or a client_secret shipped inside an SPA/mobile bundle, means tokens and client credentials are exposed by design.  _(merged 1 duplicate row(s))_
-  - **Disproof:** response_type=token is rejected with unsupported_response_type, and no client_secret exists in any client-side artifact.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html> · <https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html> · <https://www.rfc-editor.org/rfc/rfc9700.html>
 
 ## Techniques (what to change)
 
-- Adding scope= to the /token exchange or to /userinfo returns a token with more privilege than the user ever consented to.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Both exchanges return invalid_scope, or the issued token's scope claim equals exactly the consented scope.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html> · <https://portswigger.net/web-security/oauth>
-- An authorization request with no state/nonce lets an attacker pre-initiate the flow and bind the victim's client-side session to the attacker's AS identity.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A random, single-use state bound to the user agent is present and the callback rejects any state the client did not issue for that browser session.
-  - Sources: <https://cwe.mitre.org/data/definitions/346.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html> · <https://portswigger.net/web-security/oauth>
-- Base64 in a SAML message is an encoding and not a protection, so a captured assertion decodes in one step and exposes the identity claims it carries for tampering analysis.  _(merged 1 duplicate row(s))_
-  - **Disproof:** An assertion that is genuinely encrypted rather than base64-encoded, or a capture that never exposes the message, cannot be read by decoding it.
-  - Sources: <https://cwe.mitre.org/data/definitions/565.html> · <https://www.rfc-editor.org/rfc/rfc7636.html> · <https://kathan19.gitbook.io/howtohunt/saml/saml.md>
-- For the application to work with authentication, express-openid-connect requires some environment variables to be present.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the application starts and serves authenticated routes with the environment variables unset or with a different configuration source. Settle it by removing ISSUER_BASE_URL, CLIENT_ID, BASE_URL and APP_SESSION_SECRET and restarting the app; if authentication still works and the API gate is enforced without them, the requirement does not hold.
-  - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies>
-- Leaked token accepted at RS from any sender (no proof-of-possession) and refresh token replayable from foreign key.  _(merged 1 duplicate row(s))_
-  - **Disproof:** RS requires DPoP/mTLS proof matching `cnf.jkt`/cert thumbprint; no-proof request → invalid_request.
-  - Sources: <https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/> · <https://datatracker.ietf.org/doc/rfc9700/> · <https://phasetwo.io/docs/security/oauth-security-bcp/>
-- Modified/deleted request_uri achieves code issuance to attacker redirect.  _(merged 1 duplicate row(s))_
-  - **Disproof:** AS rejects unsigned/tampered request objects; PAR request_uri is single-use, short-lived, bound to session.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc9700.html> · <https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/> · <https://datatracker.ietf.org/doc/rfc9700/>
-- Redirect URI allowlists are bypassable via prefix/duplicate/localhost tricks, path traversal on the callback path, or a dangling wildcard subdomain.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Every mutated redirect_uri outside the exact registered string is rejected (invalid_redirect_uri / 400), Location always stays on the registered host, and no dangling subdomain exists.
-  - Sources: <https://cwe.mitre.org/data/definitions/346.html> · <https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html> · <https://portswigger.net/web-security/oauth>
-- The authorization server POSTs the tokens to the redirect URI as a URL-encoded form post.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the authorization server returns tokens via query fragment or code exchange instead of POSTing a form body to the redirect URI. Settle it by intercepting the redirect response and inspecting Content-Type and body parsing; if no URL-encoded form post carries the tokens, this flow is not in use.
-  - Sources: <https://capec.mitre.org/data/definitions/61.html> · <https://auth0.com/docs/manage-users/cookies/spa-authenticate-with-cookies>
-- Token exchanged for Agent/Service B is accepted as User A token at API B.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Downstream checks `act` chain + audience; exchanged token scoped only to intended resource.
-  - Sources: <https://corsair.dev/blog/connect-ai-agents-internal-apis-private-systems> · <https://frontegg-7f203039.mintlify.app/frontmcp/v/1.4/plugins/skilled-openapi/security> · <https://mnemoverse.com/docs/library/how-ai-agents-trust-each-other>
-
-## Tests
-
-- A callback CSRF finding requires replaying an authorization response carrying a state value that the receiving browser session never issued, and observing that the client completes the code exchange and binds the resulting session anyway.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false when the client rejects every state it did not itself issue for the current browser session, including the copied-from-another-client value, since the binding value is supposed to let the client verify the request by matching it to the user-agent's authenticated state. It is also false when a state parameter was never present in the authorization request and the client never expected one, because the server's obligation to echo state is conditional on the client having sent it. And it is false as an account-takeover claim on a flow where the attacker would also need the victim's credentials to complete the AS-side authentication step, or where the AS displays the real client name on a genuine consent screen so the user aborts - consent is a mitigating layer, not a control to assume away.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://cwe.mitre.org/data/definitions/565.html> · <https://www.rfc-editor.org/rfc/rfc6749.html>
-- A mix-up finding is proved only when the authorization response carries an iss value that is not the issuer of the authorization server the client sent the request to, and the resulting code is then accepted by a token endpoint belonging to that other issuer.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false when the callback's iss value is identical to the issuer of the authorization server the request was actually sent to, or when the single-AS client never receives a response from a server other than the one it addressed - RFC 9207 states plainly that a client talking to only one authorization server is not vulnerable to mix-up attacks. It is also false if the client rejects the response on mismatch, which is the required behaviour: comparison by simple string comparison, and rejection of the authorization response with no further grant processing when it does not match. A third disproof is a rediscovery: if the iss the client compares against came from a discovery document an attacker also controls, the comparison is worthless, so an impersonating discovery document whose issuer Claim is the honest OP's issuer but whose endpoints and signing keys are the attacker's is itself the finding, not a mitigation.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc7636.html> · <https://openid.net/specs/openid-connect-discovery-1_0.html> · <https://www.rfc-editor.org/rfc/rfc9207.html>
-- Code interception is only proved when an authorization code obtained without ever seeing the victim's code_verifier is successfully exchanged at the token endpoint, which happens if and only if the server either recorded no code_challenge or silently accepted a plain or substituted one.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false whenever the redemption fails with invalid_grant or an equivalent error, which is the required behaviour when the values are not equal. It is also false where the client is confidential and its code is bound to a client_secret, since an interceptor holding only the code cannot authenticate the redemption at all, and where the code is single-use and invalidated on first redemption, so the interception race is closed independently of PKCE. Native clients are explicitly required to implement PKCE and servers to support it, so on a native-app flow a redemption that succeeds without the verifier is a real server-side defect, whereas on a legacy implicit or resource-owner-password flow the absence of a code_challenge is by design and is not this finding.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html> · <https://www.rfc-editor.org/rfc/rfc7636.html> · <https://www.rfc-editor.org/rfc/rfc8252.html>
-- Cross-tenant token confusion is proved when a token whose aud names resource A is presented to the resource server for resource B and B returns the protected data instead of rejecting it, which can only happen if B skipped the aud check entirely rather than merely checking it loosely.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false if B rejects the token, and it is also false if the aud claim in T1 in fact names both resources - a token whose audience legitimately includes B is a correctly scoped token, not a confused one, and the multi-audience case is exactly what the resource indicator mechanism produces when a client requests several resources in one authorization. It is further false when the successful B response returns only data B would serve to any authenticated principal with no per-tenant content in it, since that is an authorization gap in B rather than a token-validation failure, and belongs to a different class. Finally, if B's boundary is enforced downstream of the API by a gateway that does check aud, an API-layer 200 does not demonstrate attacker-reachable confusion and must be re-tested at the layer that actually makes the authorization decision.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html> · <https://www.rfc-editor.org/rfc/rfc9068.html>
-
-## Validation bar (how to prove it)
-
-- A client that sends code_challenge proves nothing on its own: PKCE defeats code injection only if the authorization server enforced the challenge and the client supplied the matching code_verifier at the token endpoint.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false when the challenge cannot be substituted because the client generates it inside the flow and signs or encrypts the authorization request, or where the authorization server binds the challenge to a value the attacker cannot influence. It is also false when the server rejects a code_challenge_method it does not support rather than silently downgrading to plain, which is the classic downgrade to a challenge the verifier trivially satisfies. And PKCE is not the only valid defence - a confidential client whose code is bound to a client secret, or a single-use code invalidated immediately after first redemption, breaks the attack independently, so the absence of PKCE is not itself the finding.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html> · <https://www.rfc-editor.org/rfc/rfc9700.txt> · <https://www.rfc-editor.org/rfc/rfc7636.txt>
-- Account takeover is proven only when the victim's browser session is bound to the attacker's AS identity, not merely when a code was observed.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The victim's session resolves to their own pre-existing identity, or the client rejects the callback and never issues a session cookie.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html> · <https://portswigger.net/web-security/oauth> · <https://www.rfc-editor.org/rfc/rfc9700.html>
-- Reporting a missing mix-up defence on a single-issuer client is a false positive, because RFC 9700 states the defence is only required when the client interacts with two or more authorization servers.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false when the client does federate even if only one server is reachable during the test - a mobile or multi-tenant app with a configurable issuer list, an aggregator that brokers several identity providers, or a client whose issuer list is set from configuration the tester cannot see, all require the defence and can be misreported as single-issuer. It also fails as an assessment where the issuer identifier is unavailable: RFC 9700 contemplates that and points to alternative binding strategies, so the absence of an iss response parameter alone is not proof the client is unprotected. And a client that sends the issuer as an extra parameter and pins the response to it satisfies the requirement even without RFC 9207.
-  - Sources: <https://openid.net/specs/openid-connect-core-1_0.html> · <https://www.rfc-editor.org/rfc/rfc9700.txt>
-- Scope escalation is proven by replaying the upgraded token against a resource you were never granted, not by observing a wider scope string in the response.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Every out-of-scope field and every secondary audience returns 403/invalid_scope, or the response scope equals the consented scope exactly.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html> · <https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html> · <https://portswigger.net/web-security/oauth>
-
-## False-positive rules (when to reject it)
-
-- A 'successful' takeover that only reproduces because your own session was already logged in, or tokens in localStorage without demonstrable XSS, is not a finding.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The same result reproduces in an incognito session with no cookies, or no script-execution primitive exists on the origin holding the token.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html> · <https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html> · <https://portswigger.net/web-security/oauth>
-- A redirect_uri allowlist entry must match the host EXACTLY: example.com does not permit evil-example.com, example.com.evil.tld, or example.com@evil.tld.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A victim-simulated authorization request returns Location pointing to an attacker-controlled domain carrying code= or access_token=.
-  - Sources: <https://cwe.mitre.org/data/definitions/346.html> · <https://portswigger.net/web-security/oauth> · <https://www.rfc-editor.org/rfc/rfc9700.html>
-- Registering a wildcard redirection URI pattern is a configuration weakness worth reporting once, but it is not proof of account takeover - the pattern has to actually match an attacker-controlled origin and the authorization server has to honour the match.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false when the wildcard is scoped to a domain the attacker cannot obtain an origin under, or when the pattern syntax the tester assumes is not the syntax the server implements - a regex-based matcher, a strict host-suffix check, or a literal-string comparison that happens to contain an asterisk. It is also false as an account-takeover claim when the authorization server detects the mismatch and shows the user rather than redirecting, which RFC 9700 describes as a legitimate response: it SHOULD only automatically redirect if it trusts the redirection URI, and MAY inform the user otherwise. And a third-party consent screen showing the real client name to the user is a mitigating layer, not a control the attacker can be assumed to defeat.
-  - Sources: <https://openid.net/specs/openid-connect-core-1_0.html> · <https://www.rfc-editor.org/rfc/rfc9700.txt>
-
-## Evidence requirements
... (truncated)
```

## 2026-12-06 05:20 — 50 diff lines
- items: 17 (supported 17), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- oauth@current
+++ oauth@new
@@ -14,17 +14,20 @@
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
-> surface `identity` · CWE 346 · OWASP API8:2023
-> evidence: 11 items, 11 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, fp_rules, chain, skill
+> surface `identity` · CWE CWE-346 · OWASP API8:2023
+> evidence: 17 items, 17 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: fp_rules, chain, skill
 
-The authorization server or client accepts a redirect, scope, audience or flow it should reject.
+The authorization server or client accepts a redirect, scope, token audience or PKCE flow that it should reject.
 
-**Also called:** oauth, oidc, redirect uri validation, sso open redirect
+**Also called:** oauth, oidc, oauth misconfiguration, redirect_uri validation, open redirect in oauth, sso open redirect
 
 
 ## Techniques (what to change)
 
+- IdP-initiated SSO vulnerabilities: missing InResponseTo validation, assertion reuse, and RelayState manipulation  _(merged 1 duplicate row(s))_
+  - **Disproof:** Require InResponseTo validation, ReplayCache, validate RelayState, short lifetime, prefer SP-initiated
+  - Sources: <local://idp-initiated-sso> · <local://relaystate-security> · <local://saml2-profiles>
 - OAuth JWT access tokens: Missing validation, algorithm confusion, and cross-service token reuse  _(merged 1 duplicate row(s))_
   - **Disproof:** Validate signature, algorithm allowlist, validate aud per service, validate scopes, key rotation with overlap
   - Sources: <local://cve-2020-11068> · <local://microsoft-jwt-validation> · <local://oauth-jwt-access>
@@ -58,6 +61,21 @@
 - OAuth token exchange (RFC 8693) attacks: Subject token theft, actor token confusion, and audience restriction bypass  _(merged 1 duplicate row(s))_
   - **Disproof:** Validate subject_token ownership, enforce may_act, restrict audience, short TTL, audit logs
   - Sources: <local://cve-2022-23529> · <local://microsoft-token-exchange> · <local://oauth-token-exchange>
+- SAML Assertion Replay: valid assertions reused within validity window due to missing ReplayCache or NotBefore/NotOnOrAfter validation  _(merged 1 duplicate row(s))_
+  - **Disproof:** Enforce TLS, implement ReplayCache, validate time windows, require OneTimeUse, short lifetimes, audit logs
+  - Sources: <local://saml-assertion-replay> · <local://saml-onetimeuse> · <local://saml2-spec>
+- SAML Encryption Oracle: padding oracle or error-based decryption of encrypted assertions  _(merged 1 duplicate row(s))_
+  - **Disproof:** Uniform error messages, constant-time decryption, RSA-OAEP, TLS transport encryption
+  - Sources: <local://cve-saml-enc> · <local://rsa-pkcs1-oracle> · <local://saml-encryption>
+- SAML Metadata Spoofing: unauthenticated metadata allows attacker to register malicious IdP/SP endpoints  _(merged 1 duplicate row(s))_
+  - **Disproof:** Sign metadata, HTTPS with cert pinning, validate signatures, monitor EntityID, MDQ with auth
+  - Sources: <local://cve-metadata-spoof> · <local://incommon-metadata> · <local://mdq-metadata>
+- SAML Signature Wrapping: attacker modifies SAML assertion while preserving valid signature via XML wrapping attacks  _(merged 1 duplicate row(s))_
+  - **Disproof:** Strict schema validation, ID reference validation, disable XPath transforms, use library-provided validation
+  - Sources: <local://cve-2014-6067> · <local://owasp-saml> · <local://saml-raider>
+- SAML XXE: XML External Entity injection in SAML metadata, assertions, or ArtifactResolve requests  _(merged 1 duplicate row(s))_
+  - **Disproof:** Disable external entities, safe parser config, validate XML against schema, avoid DOCTYPE
+  - Sources: <local://opensaml-xxe> · <local://owasp-xxe> · <local://saml-xxe>
 
 
 ## Hunt procedure
```

## 2026-12-06 09:40 — 21 diff lines
- items: 17 (supported 16), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- oauth@current
+++ oauth@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE CWE-346 · OWASP API8:2023
-> evidence: 17 items, 17 supported, 0 FP rules, 0 chains
+> evidence: 17 items, 16 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: fp_rules, chain, skill
 
 The authorization server or client accepts a redirect, scope, token audience or PKCE flow that it should reject.
@@ -49,9 +49,6 @@
 - OAuth implicit flow vulnerabilities: Token in URL fragment, no PKCE, token leakage via referrer and history  _(merged 1 duplicate row(s))_
   - **Disproof:** Use authorization code flow with PKCE, short TTL, no sensitive data in fragment, secure redirect URIs
   - Sources: <local://auth0-implicit> · <local://cve-2019-11071> · <local://oauth-bcp-implicit>
-- OAuth redirect_uri validation bypass: Open redirect, wildcard matching, subdomain takeover, and path traversal in redirect_uri  _(merged 1 duplicate row(s))_
-  - **Disproof:** Exact redirect URI match, pre-registered allowlist, no wildcards, validate state, PKCE mandatory
-  - Sources: <local://cve-2020-11065> · <local://hackerone-oauth> · <local://oauth-security-bcp>
 - OAuth state parameter CSRF: Missing, predictable, or reusable state enables cross-site request forgery  _(merged 1 duplicate row(s))_
   - **Disproof:** Cryptographically random state, bind to session, single-use, validate on callback, SameSite cookies
   - Sources: <local://auth0-state> · <local://cve-2018-1000007> · <local://oauth-csrf-state>
```

## 2026-12-06 11:07 — 21 diff lines
- items: 17 (supported 17), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- oauth@current
+++ oauth@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE CWE-346 · OWASP API8:2023
-> evidence: 17 items, 16 supported, 0 FP rules, 0 chains
+> evidence: 17 items, 17 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: fp_rules, chain, skill
 
 The authorization server or client accepts a redirect, scope, token audience or PKCE flow that it should reject.
@@ -49,6 +49,9 @@
 - OAuth implicit flow vulnerabilities: Token in URL fragment, no PKCE, token leakage via referrer and history  _(merged 1 duplicate row(s))_
   - **Disproof:** Use authorization code flow with PKCE, short TTL, no sensitive data in fragment, secure redirect URIs
   - Sources: <local://auth0-implicit> · <local://cve-2019-11071> · <local://oauth-bcp-implicit>
+- OAuth redirect_uri validation bypass: Open redirect, wildcard matching, subdomain takeover, and path traversal in redirect_uri  _(merged 1 duplicate row(s))_
+  - **Disproof:** Exact redirect URI match, pre-registered allowlist, no wildcards, validate state, PKCE mandatory
+  - Sources: <local://cve-2020-11065> · <local://hackerone-oauth> · <local://oauth-security-bcp>
 - OAuth state parameter CSRF: Missing, predictable, or reusable state enables cross-site request forgery  _(merged 1 duplicate row(s))_
   - **Disproof:** Cryptographically random state, bind to session, single-use, validate on callback, SameSite cookies
   - Sources: <local://auth0-state> · <local://cve-2018-1000007> · <local://oauth-csrf-state>
```
