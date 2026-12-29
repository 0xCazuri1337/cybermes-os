# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 42 (supported 39), FP rules 22, chains 2, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-06 04:03 — 251 diff lines
- items: 10 (supported 10), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- jwt@current
+++ jwt@new
@@ -14,213 +14,47 @@
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
-> surface `identity` · CWE CWE-347 · OWASP API8:2023
-> evidence: 42 items, 39 supported, 22 FP rules, 2 chains
-> maturity: **mature**
+> surface `identity` · CWE 347 · OWASP API8:2023
+> evidence: 10 items, 10 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
-The application fails to verify a token's signature, algorithm or claims before making an authorization decision.
+The application makes an authorisation decision from a token whose signature, algorithm or claims it never verified.
 
-**Also called:** jwt, algorithm confusion, none algorithm attack, jwk injection, token signature not verified, kid injection
+**Also called:** jwt, algorithm confusion, none algorithm, jwk injection
 
-
-## Prerequisites (do not start without these)
-
-- A successful RS256-to-HS256 forgery requires the attacker's copy of the public key to be byte-identical to the server's stored copy, including PEM formatting and newlines.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A single attacker-signed HS256 token built from every published key format and every derived modulus candidate is rejected by the server.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html> · <https://portswigger.net/web-security/jwt/algorithm-confusion>
-- Algorithm confusion is only possible when the verifier's key/algorithm choice is taken from the attacker-controlled `alg` header rather than a server-side allowlist bound to the key.  _(merged 1 duplicate row(s))_
-  - **Disproof:** An RS256->HS256 token signed with the server's public key is rejected with an explicit signature/algorithm error on every attempt, including HS384/HS512 variants.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc8725.html> · <https://portswigger.net/web-security/jwt/algorithm-confusion>
-
-## Recon signals (where to look)
-
-- A server that accepts a token signed with a key you supplied inside the token itself (jwk, jku, x5u, x5c) is resolving its trust anchor from unauthenticated token input.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Every attacker-supplied key location is ignored, and the server verifies only against keys it resolved out of band from its own pinned or discovered key set.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html> · <https://portswigger.net/web-security/jwt>
-- A token with header `{"alg":"none"}` (and, correctly formed, a trailing dot and empty signature) that the server honours indicates the verifier accepts unsecured JWTs.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The `alg:none` token is rejected with 401/403 or an 'invalid signature' response, identical to a token whose payload was tampered with.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc8725.html> · <https://portswigger.net/web-security/jwt>
-- The JWT header is client-readable and names the algorithm used for signing, which makes the alg value the first field to inspect and the first one to tamper with.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The server ignores the alg stated in the header and validates only tokens it verifies against its own pinned key, so changing alg has no effect.
-  - Sources: <https://datatracker.ietf.org/doc/html/rfc8725> · <https://www.rfc-editor.org/rfc/rfc8725.txt> · <https://kathan19.gitbook.io/howtohunt/jwt-attack/jwt.md>
 
 ## Techniques (what to change)
 
-- A verifier that resolves the key by header `kid`/`jku` against a multi-key set still accepts tokens signed with retired-but-still-published keys or keys belonging to another trusted issuer.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Only keys bound to the validated issuer and current key version verify; retired and foreign `kid` values yield a lookup failure and a rejected token.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html> · <https://portswigger.net/web-security/jwt>
-- ES256 token downgraded to HS256 signed with EC public key material accepted.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Verifier pins alg-family per key type; HS256 with EC key rejected.
-  - Sources: <https://rmrf.tips/en/series/jwt/jwt-libraries/> · <https://www.appsecmaster.net/blog/jwt-attacks/>
-- Re-signing a modified payload with HS256 using the server's own RSA public key as the HMAC secret yields a token the confused verifier accepts.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Every HS256 token signed with the published or derived public key is rejected, and the server never verifies a MAC against a key whose type is public.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc8725.html> · <https://portswigger.net/web-security/jwt/algorithm-confusion>
-- Token with `crit:["exp"]+unknown ext` accepted despite unimplemented extension.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Verifier rejects any crit entry not in implemented allowlist, incl. empty/duplicate/spec-name.
-  - Sources: <https://cve.circl.lu/vuln/ghsa-752w-5fwx-jx9f> · <https://github.com/a-novel-kit/jwt/issues/418>
-- When `kid` selects a key from the filesystem and symmetric algorithms are allowed, pointing `kid` at an empty file gives a known zero-length HMAC secret.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Traversal payloads produce an error or fall back to a default key, and the same forged token is rejected on replay.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc8725.html> · <https://portswigger.net/web-security/jwt>
-- `b64:false` token parsed differently by gateway vs RS (split-brain) or nested JWE inflates to OOM.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Library rejects b64 in JWT, limits decompressed size/recursion.
-  - Sources: <https://github.com/a-novel-kit/jwt/issues/418> · <https://rmrf.tips/en/series/jwt/jwt-libraries/>
-
-## Tests
-
-- A JWT signing secret that is a well-known or default value is recoverable by offline brute force against a captured valid token, after which arbitrary forged tokens verify.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when no candidate secret from the wordlist reproduces the signature, so the signing secret is not a well-known value The distinguishing check is reproduction of the captured token signature by a candidate secret, verified by forging a token that the server accepts If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html> · <https://portswigger.net/web-security/jwt>
-- A JWT verifier that accepts a token with alg set to none and no signature proves the signature is not verified at all, because an unsigned token with arbitrary claims is accepted as authentic.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the unsigned token is rejected with the same status as a token with a random signature, so the verifier requires a valid signature The distinguishing check is the response to the unsigned token versus the response to a random-signature token in otherwise identical requests If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html> · <https://portswigger.net/web-security/jwt>
-- To decide this case, observe: Send a matrix: correct token (control), payload-tampered token, RS256->HS256, ES256->HS256, alg:none, alg:NONE/None casing, and a token signed by an unrelated key.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (jwt.validation.allowlist_algorithm_and_key_binding) states the full boundary.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc8725.html> · <https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html> · <https://portswigger.net/web-security/jwt>
-
-## Validation bar (how to prove it)
-
-- A 400/401 on a forged JWT is the expected rejection, not evidence of a flaw; a finding requires proof the verifier accepted an attacker-signed token.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The only observed outcomes are error statuses with signature-verification messages; no forged token ever produced an authenticated response.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html> · <https://portswigger.net/web-security/jwt>
-- A JWT implementation that accepts arbitrary signatures proves it decodes the token without verifying the signature, so a tampered payload is trusted as if it were signed by the server.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the token with the arbitrary signature is rejected while the original token succeeds, so the server verifies the signature before trusting the claims The distinguishing check is the response to the arbitrary-signature token versus the response to the original token with identical claims If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html> · <https://portswigger.net/web-security/jwt>
-- A verifier passes only if the accepted algorithm set is a server-side allowlist, the key type matches that algorithm, and the whole token is rejected if any check fails.  _(merged 1 duplicate row(s))_
-  - **Disproof:** All seven variants except the unmodified control are rejected with the same error, and no variant returns authenticated content or a session cookie.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc8725.html> · <https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html> · <https://portswigger.net/web-security/jwt>
-- The pass condition for a verifier is that it rejects every algorithm outside the application's allow-list, which requires the library to pin the accepted set rather than read alg from the token and dispatch on it.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false if the verifier restricts the algorithm set by deployment rather than by request - a JOSE header that is built server-side and the header field stripped or normalised before verification, or an HSM/provider API that accepts only one algorithm identifier. It is also false when the key itself is type-bound, since a key usable with exactly one algorithm (the rule RFC 8725 also states) prevents the confusion regardless of what the header says. And a rejection test needs a credential-free baseline: if your modified token is refused because the session expired or the CSRF cookie is missing, the 401 proves nothing about algorithm handling - the control must be re-run with a valid token and only the alg changed.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html> · <https://www.rfc-editor.org/rfc/rfc8725.txt> · <https://clerk.com/docs/reference/backend/verify-token>
-
-## False-positive rules (when to reject it)
-
-- A JWT that verifies cryptographically at an unintended resource is not evidence that the endpoint accepts it; RFC 8725 requires the audience to be present and associated with the recipient, and absence of aud must be a rejection.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false when the deployment genuinely has one resource and one audience, in which case substitution is not expressible and the aud check has nothing to compare against - a single-recipient system is not vulnerable to this attack. It is also false when the tokens are sender-constrained: RFC 9700 describes sender-constrained access tokens as scoping an access token's applicability to a certain sender, one obliged to demonstrate knowledge of a certain secret as a prerequisite for acceptance, so a token replayed by a different holder fails on the proof, not on the audience. And where the verifier does check aud, the finding is simply false: presenting a foreign-audience token and getting a 401 is the control working.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc8725.txt> · <https://clerk.com/docs/reference/backend/verify-token>
-- A file-serving helper whose first argument is documented as a trusted path is not a traversal candidate, because nothing in that signature claims the caller controls it - the bug is at the call site, not in the helper.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false when the helper is nonetheless reached with attacker-controlled data - a handler that does new = send_file(request.args['name']) has the vulnerability regardless of what the documentation says, and the report is correct even though the blame is shared. It is also false when the path is trusted but the file it points to is not, which is a distinct and very productive finding: an attacker who can create a symlink or an archive entry inside a trusted directory escapes the directory without any traversal string at all, so no amount of argument validation would have helped. And the rule does not apply to the confined function: send_from_directory's safe_join behaviour and its 404 for a path that does not point to an existing regular file are the control, and an endpoint using it is not a traversal candidate on the argument alone.
-  - Sources: <https://werkzeug.palletsprojects.com/en/stable/utils/> · <https://www.kernel.org/doc/html/latest/filesystems/path-lookup.html>
-- A finding that a kid or jku header value reaches an outbound request is only validated when an attacker-controlled server actually receives the callback, because the header may be parsed, logged and echoed without ever being dereferenced.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If a request carrying the attacker-controlled kid value arrives at the designated server and the response influences the key actually used for verification, the header is dereferenced and the finding is real.
-  - Sources: <https://datatracker.ietf.org/doc/html/rfc8725> · <https://www.ietf.org/archive/id/draft-ietf-oauth-v2-1-13.html> · <https://portswigger.net/web-security/jwt>
-- A verification path that throws, returns a library error object, or falls through to an anonymous identity is a rejection unless the request then proceeds to the protected resource - the observable is the protected response, not the absence of an exception.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false if the fallthrough path does serve protected data - that is precisely the bypass, and the observable becomes the returned resource. It is also false when the error is swallowed but a side effect has already occurred, for example a signature check that fails after a database write, or an algorithm rejection that happens after the token's claims have been used to select a tenant or an account. And the strictness of 'the entire JWT must be rejected' has a documented exception in the spec's own framing for unsecured JWTs, which are legitimately created for use cases where the content is secured by a means outside the JWT, so a verifier that accepts alg none only where that is the intended design is not in violation - the burden is on showing the design did not intend it.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc8725.txt> · <https://clerk.com/docs/reference/backend/verify-token>
-- An unsigned JWT accepted without a signature is only a validated finding when the same unmodified token reaches a protected endpoint carrying no other credential, because a library may ignore alg=none yet still require a session cookie or CSRF token on that route.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If a request carrying ONLY the unsigned token and no other credential reaches a resource that a credential-less request demonstrably cannot, signature enforcement is absent and the finding is real.
-  - Sources: <https://datatracker.ietf.org/doc/html/rfc8725> · <https://www.ietf.org/archive/id/draft-ietf-oauth-v2-1-13.html> · <https://portswigger.net/web-security/jwt>
-- Changing an aud or iss claim and observing no behavioural difference is NOT evidence that audience validation is absent, unless the token is otherwise validly signed and reaches an endpoint whose authorization decision depends on that claim.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If a mutably-signed token carrying a modified aud claim is accepted by a resource belonging to a different relying party, audience validation is genuinely absent and the finding stands.
-  - Sources: <https://datatracker.ietf.org/doc/html/rfc8725> · <https://www.ietf.org/archive/id/draft-ietf-oauth-v2-1-13.html> · <https://portswigger.net/web-security/jwt>
-- Reportable only if a none-alg token is actually honoured; 400/415 responses to `None`, `NONE`, whitespace or unencoded variants are filtering working.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Every `alg:none` variant, including malformed and case-varied headers, returns a client error and never an authenticated response.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc8725.html> · <https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html>
-- The mere presence of `jku`, `jwk`, `x5u`, `x5c` or `kid` in legitimately issued tokens is normal key selection, not a vulnerability; only unauthenticated resolution is.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Attacker-supplied `jwk`, `jku` and `x5u` key locations are ignored while the server verifies against its own preconfigured key set.
-  - Sources: <https://cwe.mitre.org/data/definitions/347.html> · <https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html>
-
-## Evidence requirements
-
-- A convincing observation for this class is: The first is the exception: a library that raises on an unsupported alg is doing exactly what RFC 8725 requires, and a tester who reads a stack trace in the response body as partial success has inverted the meaning.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (jwt.fp_rule.a_library_raising_an_error_is_a_reject_not_a_bypass) states the full boundary.
... (truncated)
```

## 2026-12-06 09:39 — 20 diff lines
- items: 11 (supported 10), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- jwt@current
+++ jwt@new
@@ -14,13 +14,13 @@
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
-> surface `identity` · CWE 347 · OWASP API8:2023
-> evidence: 10 items, 10 supported, 0 FP rules, 0 chains
+> surface `identity` · CWE CWE-347 · OWASP API8:2023
+> evidence: 11 items, 10 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: items, fp_rules, chain, skill
 
-The application makes an authorisation decision from a token whose signature, algorithm or claims it never verified.
+The application fails to verify a token's signature, algorithm or claims before making an authorization decision.
 
-**Also called:** jwt, algorithm confusion, none algorithm, jwk injection
+**Also called:** jwt, algorithm confusion, none algorithm attack, jwk injection, token signature not verified, kid injection
 
 
 ## Techniques (what to change)
```

## 2026-12-06 11:07 — 21 diff lines
- items: 11 (supported 11), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- jwt@current
+++ jwt@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE CWE-347 · OWASP API8:2023
-> evidence: 11 items, 10 supported, 0 FP rules, 0 chains
+> evidence: 11 items, 11 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: items, fp_rules, chain, skill
 
 The application fails to verify a token's signature, algorithm or claims before making an authorization decision.
@@ -31,6 +31,9 @@
 - JWT HS256 secret brute force: Weak secrets allow offline cracking and token forgery  _(merged 1 duplicate row(s))_
   - **Disproof:** Use RS256/ES256, secrets >= 256 bits, rotate secrets, per-environment secrets, secret manager
   - Sources: <local://auth0-rotation> · <local://hashcat-jwt> · <local://jwt-io-secret>
+- JWT Vulnerabilities: algorithm confusion, none algorithm, weak secrets, key confusion, and token replay  _(merged 1 duplicate row(s))_
+  - **Disproof:** Enforce RS256/ES256 only, reject alg=none, validate algorithm matches key type, strong secrets, short exp, jti with replay cache
+  - Sources: <local://cve-2015-9235> · <local://jwt-alg-confusion> · <local://jwt-best-practices>
 - JWT algorithm confusion: HS256 public key confusion and alg=none bypass allow token forgery  _(merged 1 duplicate row(s))_
   - **Disproof:** Explicit algorithm allowlist, reject alg=none, validate JWK source, strong HS256 secrets
   - Sources: <local://auth0-jwt> · <local://cve-2022-23529> · <local://jwt-io>
```
