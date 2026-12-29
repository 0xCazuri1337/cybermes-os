# Methodology — JWT / Token Validation Failures

> Derived from 11 verified items. Regenerate with `python -m wks.methodgen --class jwt --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** The application fails to verify a token's signature, algorithm or claims before making an authorization decision.

**References.** CWE-347 · API8:2023

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**JWT Vulnerabilities: algorithm confusion, none algorithm, weak secrets, key confusion, and token replay**

JWT implementation flaws enable token forgery and privilege escalation. Attack vectors: (1) alg=none: accept unsigned tokens (CVE-2015-9235); (2) Algorithm confusion: RS256 public key used as HS256 secret; (3) Weak secrets: brute force HS256 secret (jwt_tool, hashcat); (4) Key confusion: JWKS injection, x5c header manipulation; (5) kid parameter injection: path traversal in key lookup; (6) Token replay: no jti/nonce validation; (7) Expiration bypass: manipulate exp/nbf/iat; (8) Claim injection: add admin=true, roles=[admin]; (9) RSA key confusion: sign with public key as HMAC secret. Detection: test alg=none, weak secret brute force, key confusion payloads, claim manipulation. Tools: jwt_tool, jwt_hacker, custom scripts. Mitigation: enforce RS256/ES256 only, reject alg=none, validate algorithm matches key type, strong secrets (256-bit), short exp, jti with replay cache, validate all claims, use JWKS with caching.

- *Disproof:* Enforce RS256/ES256 only, reject alg=none, validate algorithm matches key type, strong secrets, short exp, jti with replay cache
- *Evidence:* high_confidence — [cve-2015-9235](local://cve-2015-9235); [jwt-alg-confusion](local://jwt-alg-confusion); [jwt-best-practices](local://jwt-best-practices)

**JWT verification bypass: Signature verification skipped, library vulnerabilities, and timing attacks**

JWT verification bypass techniques: (1) Signature verification skipped: Library returns payload without verifying (jwt.decode vs jwt.verify). (2) Timing attacks: Early return on signature mismatch reveals key bytes. (3) Type confusion: JWE treated as JWS, or vice versa. (4) Critical header not understood (crit): Library ignores unknown critical headers. (5) Duplicate headers: Multiple alg/kid headers, library picks wrong one. (6) Empty signature: alg=none accepted. Detection: Test jwt.decode without verify, timing analysis, header confusion. Tools: jwt_tool, custom timing tests, library fuzzing. Mitigation: Always use verify() not decode(), constant-time verification, explicit algorithm allowlist, reject unknown critical headers, single header enforcement, library updates.

- *Disproof:* Always use verify(), constant-time verification, algorithm allowlist, reject unknown crit headers, update libraries
- *Evidence:* high_confidence — [auth0-lib-guide](local://auth0-lib-guide); [cve-2020-28090](local://cve-2020-28090); [cve-2022-23529](local://cve-2022-23529)

**JWT algorithm confusion: HS256 public key confusion and alg=none bypass allow token forgery**

JWT algorithm confusion attacks exploit the trust between symmetric and asymmetric algorithms. (1) HS256 public key confusion: Server uses RS256 public key to verify HS256-signed tokens (treating public key as HMAC secret). Attacker signs token with RS256 public key using HS256. (2) alg=none: Server accepts tokens with "alg": "none" and empty signature. (3) Algorithm confusion via JWK header: Attacker injects malicious JWK via jku/jwk headers. (4) Key confusion: RS256 public key used as HS256 secret. Detection: Test alg=none, send HS256 token signed with public key, inject jwk header. Tools: jwt_tool, jwt_hack, custom scripts. Mitigation: Explicit algorithm allowlist, reject alg=none, validate JWK source, use strong secrets for HS256.

- *Disproof:* Explicit algorithm allowlist, reject alg=none, validate JWK source, strong HS256 secrets
- *Evidence:* high_confidence — [auth0-jwt](local://auth0-jwt); [cve-2022-23529](local://cve-2022-23529); [jwt-io](local://jwt-io)

**JWT jku/x5u header injection: Malicious JWKS URL or X.509 certificate URL enables key substitution**

JWT header injection via jku and x5u: (1) jku (JWK Set URL): Attacker controls JWKS endpoint, serves malicious key. Server fetches and uses attacker key for verification. (2) x5u (X.509 URL): Attacker hosts malicious certificate, server fetches and extracts public key. (3) x5c (X.509 Certificate Chain): Attacker embeds certificate chain in header. (4) SSRF via jku/x5u: Internal network access via malicious URLs. (5) Open redirect in JWKS endpoint. Detection: Inject jku/x5u pointing to attacker server, test SSRF, check certificate validation. Tools: jwt_tool, custom JWKS hosting, SSRF testing. Mitigation: Ignore jku/x5u/x5c headers, pin JWKS endpoint, validate TLS certificates, disable external key fetching, use local key store only.

- *Disproof:* Ignore jku/x5u/x5c headers, pin JWKS endpoint, validate TLS, disable external key fetching
- *Evidence:* high_confidence — [hackerone-jku](local://hackerone-jku); [jwt-header-injection](local://jwt-header-injection); [microsoft-jwks](local://microsoft-jwks)

**JWT key confusion: JWK header injection and jku manipulation enable token forgery**

JWT key confusion via JWK headers: (1) jku (JWK Set URL) injection: Attacker hosts malicious JWK set, server fetches and uses attacker's key. (2) jwk (JSON Web Key) header injection: Attacker embeds public key directly in token header. (3) x5u/x5c header injection: X.509 URL or certificate chain injection. (4) Kid (Key ID) manipulation: Reference arbitrary keys in key store. Detection: Inject jku/jwk headers, test key fetch from attacker domain, test kid traversal. Tools: jwt_tool, jwt_hack, custom JWK hosting. Mitigation: Ignore jku/jwk headers, use local key store, validate kid against allowlist, pin JWKS endpoint.

- *Disproof:* Ignore jku/jwk headers, use local key store, validate kid against allowlist, pin JWKS endpoint
- *Evidence:* high_confidence — [hackerone-jwt](local://hackerone-jwt); [jwt-key-confusion](local://jwt-key-confusion); [microsoft-jwt](local://microsoft-jwt)

**JWT in OAuth/OIDC flows: ID token validation, access token JWT, hybrid flow attacks, and PKCE bypass**

JWT in OAuth/OIDC: (1) ID token validation: Verify signature, aud (client_id), iss (provider), exp, nonce, at_hash, c_hash. (2) Access token as JWT: Validate resource server accepts JWT access tokens, check scopes, aud. (3) Hybrid flow: Response type code id_token, code token - validate both fragments. (4) PKCE bypass: code_verifier not validated, code_challenge_method=none. (5) Implicit flow token leakage: ID token in URL fragment. (6) Refresh token as JWT: Long-lived JWT refresh tokens. (7) Token exchange: JWT assertion grants (RFC 7523). Detection: Test ID token validation gaps, PKCE bypass, hybrid flow fragment leakage. Tools: OAuth/OIDC test suites, custom scripts. Mitigation: Full ID token validation per OIDC spec, enforce PKCE, use authorization code flow, short token TTL, validate nonce, secure redirect URIs.

- *Disproof:* Full ID token validation, enforce PKCE, authorization code flow, short TTL, validate nonce, secure redirect URIs
- *Evidence:* high_confidence — [hackerone-oidc](local://hackerone-oidc); [oidc-core](local://oidc-core); [portswigger-oauth-jwt](local://portswigger-oauth-jwt)

**JWT kid (Key ID) manipulation: Directory traversal, SQL injection, and key store enumeration via kid parameter**

JWT kid parameter attacks: (1) Directory traversal: kid=../../../etc/passwd or kid=..\..\windows\system32. (2) SQL injection: kid=' UNION SELECT key FROM keys--. (3) Key store enumeration: Iterate kid values to discover valid keys. (4) Default kid values: kid=default, kid=1, kid=admin. (5) Key confusion via kid: Reference symmetric key when asymmetric expected. (6) Kid injection in JWKS: Malicious kid in JWKS response. Detection: Fuzz kid parameter with traversal, SQLi, enumeration payloads. Tools: jwt_tool, custom kid fuzzing scripts. Mitigation: Validate kid against allowlist, sanitize kid input, use key store with fixed keys, reject traversal sequences, parameterize key lookups.

- *Disproof:* Validate kid against allowlist, sanitize input, fixed key store, reject traversal, parameterized lookups
- *Evidence:* high_confidence — [cve-2021-33503](local://cve-2021-33503); [hackerone-kid](local://hackerone-kid); [jwt-kid-traversal](local://jwt-kid-traversal)

**JWT claim manipulation: aud/iss/sub tampering, exp/nbf bypass, custom claim injection for privilege escalation**

JWT claim manipulation techniques: (1) aud (audience) tampering: Change audience to target different resource server. (2) iss (issuer) tampering: Spoof trusted issuer. (3) sub (subject) tampering: Impersonate another user. (4) exp (expiration) bypass: Extend token lifetime. (5) nbf (not before) manipulation: Use token before valid. (6) iat (issued at) manipulation. (7) Custom privilege claims: Add "role": "admin", "permissions": ["*"], "is_admin": true. (8) Scope/claim injection in OAuth/OIDC tokens. Detection: Modify claims in token, test with forged signatures, check claim validation. Tools: jwt_tool, jwt.io debugger, custom scripts. Mitigation: Validate all standard claims (aud, iss, sub, exp, nbf, iat), use allowlist for custom claims, enforce short expiration, validate signature before claim processing.

- *Disproof:* Validate all standard claims, allowlist custom claims, enforce short expiration, verify signature first
- *Evidence:* high_confidence — [auth0-claims](local://auth0-claims); [cve-2020-28090](local://cve-2020-28090); [owasp-jwt-claims](local://owasp-jwt-claims)

**JWT token substitution: Replay, cross-service token reuse, and token forwarding attacks**

JWT token substitution attacks: (1) Replay attacks: Capture valid token, reuse within expiration window. (2) Cross-service reuse: Token issued for Service A accepted by Service B (missing aud validation). (3) Token forwarding: Attacker forwards victim's token to target service. (4) Session fixation: Pre-generate token, force victim to use it. (5) Token sidejacking: Steal token via XSS, MITM, log leakage. (6) Refresh token theft: Steal long-lived refresh token for persistent access. Detection: Test token replay across services, check aud validation, test refresh token rotation. Tools: Burp Suite, custom replay scripts. Mitigation: Short access token TTL (5-15 min), refresh token rotation, bind tokens to client (fingerprint, IP), secure storage (HttpOnly, Secure, SameSite), token binding (RFC 8471), audit log token usage.

- *Disproof:* Short TTL, refresh token rotation, client binding, secure storage, token binding, audit logging
- *Evidence:* high_confidence — [auth0-refresh](local://auth0-refresh); [cve-2019-11239](local://cve-2019-11239); [owasp-replay](local://owasp-replay)

**JWT HS256 secret brute force: Weak secrets allow offline cracking and token forgery**

HS256 secret brute force: (1) Offline cracking: Capture valid JWT, brute force HMAC secret using wordlists (rockyou, common secrets). (2) Weak secret patterns: "secret", "key", "jwt_secret", app name, default framework secrets. (3) Key length: Short secrets (<32 chars) vulnerable to GPU cracking. (4) Algorithm downgrade: Force HS256 then crack secret. (5) Shared secrets across environments. Detection: jwt_tool crack mode, hashcat -m 16500, John the Ripper JWT mode. Tools: jwt_tool, hashcat, John the Ripper, custom wordlists. Mitigation: Use RS256/ES256 instead of HS256, secrets >= 256 bits entropy, rotate secrets, per-environment secrets, use secret manager.

- *Disproof:* Use RS256/ES256, secrets >= 256 bits, rotate secrets, per-environment secrets, secret manager
- *Evidence:* high_confidence — [auth0-rotation](local://auth0-rotation); [hashcat-jwt](local://hashcat-jwt); [jwt-io-secret](local://jwt-io-secret)

**JWE (JSON Web Encryption) attacks: Algorithm confusion, key wrapping attacks, and encryption bypass**

JWE attacks: (1) Algorithm confusion: dir (direct encryption) vs key wrapping algorithms. (2) Key wrapping attacks: RSA-OAEP vs RSA1_5, ECDH-ES vs ECDH-ES+A128KW. (3) Encryption algorithm downgrade: Force A128CBC-HS256 instead of A256GCM. (4) PBES2 key derivation brute force. (5) Compression oracle: JWE with compression leaks plaintext length. (6) Invalid curve attacks on ECDH. Detection: Test algorithm downgrade, invalid curve points, compression oracle. Tools: jwt_tool, custom JWE testing. Mitigation: Allowlist encryption algorithms, use AEAD (A256GCM), validate key wrapping algorithm, disable compression, validate ECDH parameters.

- *Disproof:* Allowlist algorithms, use AEAD, validate key wrapping, disable compression, validate ECDH
- *Evidence:* high_confidence — [cve-2020-28091](local://cve-2020-28091); [invalid-curve](local://invalid-curve); [jwe-confusion](local://jwe-confusion)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## False-positive rejection

_No verified fp_rule items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Reconnaissance signals, Validation, False-positive rejection, Known bypasses, Chaining, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
