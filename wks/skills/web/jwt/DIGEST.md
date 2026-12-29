<!-- GENERATED from db/wks.db — do not edit -->
# JWT / Token Validation Failures

> surface: `identity` · CWE: CWE-347 · OWASP: API8:2023
> maturity: **researching** — 11 items, 11 supported, 0 FP rules, 0 chains

The application fails to verify a token's signature, algorithm or claims before making an authorization decision.

**Aliases:** jwt, algorithm confusion, none algorithm attack, jwk injection, token signature not verified, kid injection

## Technique

- **JWT Vulnerabilities: algorithm confusion, none algorithm, weak secrets, key confusion, and token replay**  
  `high_confidence` · score 0.945 · disproved by: Enforce RS256/ES256 only, reject alg=none, validate algorithm matches key type, strong secrets, short exp, jti with replay cache
  sources: <local://cve-2015-9235> · <local://jwt-alg-confusion> · <local://jwt-best-practices> · <local://jwt-key-confusion> · <local://jwt-weak-secrets>
- **JWT verification bypass: Signature verification skipped, library vulnerabilities, and timing attacks**  
  `high_confidence` · score 0.9175 · disproved by: Always use verify(), constant-time verification, algorithm allowlist, reject unknown crit headers, update libraries
  sources: <local://auth0-lib-guide> · <local://cve-2020-28090> · <local://cve-2022-23529> · <local://jwt-lib-vulns> · <local://portswigger-verify-bypass>
- **JWT algorithm confusion: HS256 public key confusion and alg=none bypass allow token forgery**  
  `high_confidence` · score 0.89 · disproved by: Explicit algorithm allowlist, reject alg=none, validate JWK source, strong HS256 secrets
  sources: <local://auth0-jwt> · <local://cve-2022-23529> · <local://jwt-io> · <local://owasp-jwt> · <local://portswigger-jwt>
- **JWT jku/x5u header injection: Malicious JWKS URL or X.509 certificate URL enables key substitution**  
  `high_confidence` · score 0.89 · disproved by: Ignore jku/x5u/x5c headers, pin JWKS endpoint, validate TLS, disable external key fetching
  sources: <local://hackerone-jku> · <local://jwt-header-injection> · <local://microsoft-jwks> · <local://portswigger-jku> · <local://rfc7515-x5u>
- **JWT key confusion: JWK header injection and jku manipulation enable token forgery**  
  `high_confidence` · score 0.89 · disproved by: Ignore jku/jwk headers, use local key store, validate kid against allowlist, pin JWKS endpoint
  sources: <local://hackerone-jwt> · <local://jwt-key-confusion> · <local://microsoft-jwt> · <local://portswigger-jwk> · <local://rfc7515>
- **JWT in OAuth/OIDC flows: ID token validation, access token JWT, hybrid flow attacks, and PKCE bypass**  
  `high_confidence` · score 0.89 · disproved by: Full ID token validation, enforce PKCE, authorization code flow, short TTL, validate nonce, secure redirect URIs
  sources: <local://hackerone-oidc> · <local://oidc-core> · <local://portswigger-oauth-jwt> · <local://rfc7523> · <local://rfc7636>
- **JWT kid (Key ID) manipulation: Directory traversal, SQL injection, and key store enumeration via kid parameter**  
  `high_confidence` · score 0.8815 · disproved by: Validate kid against allowlist, sanitize input, fixed key store, reject traversal, parameterized lookups
  sources: <local://cve-2021-33503> · <local://hackerone-kid> · <local://jwt-kid-traversal> · <local://portswigger-kid> · <local://rfc7515-kid>
- **JWT claim manipulation: aud/iss/sub tampering, exp/nbf bypass, custom claim injection for privilege escalation**  
  `high_confidence` · score 0.835 · disproved by: Validate all standard claims, allowlist custom claims, enforce short expiration, verify signature first
  sources: <local://auth0-claims> · <local://cve-2020-28090> · <local://owasp-jwt-claims> · <local://portswigger-claims> · <local://rfc7519>
- **JWT token substitution: Replay, cross-service token reuse, and token forwarding attacks**  
  `high_confidence` · score 0.8265 · disproved by: Short TTL, refresh token rotation, client binding, secure storage, token binding, audit logging
  sources: <local://auth0-refresh> · <local://cve-2019-11239> · <local://owasp-replay> · <local://portswigger-theft> · <local://rfc8471>
- **JWT HS256 secret brute force: Weak secrets allow offline cracking and token forgery**  
  `high_confidence` · score 0.799 · disproved by: Use RS256/ES256, secrets >= 256 bits, rotate secrets, per-environment secrets, secret manager
  sources: <local://auth0-rotation> · <local://hashcat-jwt> · <local://jwt-io-secret> · <local://jwt-tool-crack> · <local://owasp-weak-secrets>
- **JWE (JSON Web Encryption) attacks: Algorithm confusion, key wrapping attacks, and encryption bypass**  
  `high_confidence` · score 0.7905 · disproved by: Allowlist algorithms, use AEAD, validate key wrapping, disable compression, validate ECDH
  sources: <local://cve-2020-28091> · <local://invalid-curve> · <local://jwe-confusion> · <local://jwt-io-jwe> · <local://rfc7516>

## Known gaps

Not yet satisfied: `items`, `fp_rules`, `chain`, `skill`
