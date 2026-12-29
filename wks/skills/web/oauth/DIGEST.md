<!-- GENERATED from db/wks.db — do not edit -->
# OAuth 2.0 / OIDC Misconfiguration

> surface: `identity` · CWE: CWE-346 · OWASP: API8:2023
> maturity: **researching** — 17 items, 17 supported, 0 FP rules, 0 chains

The authorization server or client accepts a redirect, scope, token audience or PKCE flow that it should reject.

**Aliases:** oauth, oidc, oauth misconfiguration, redirect_uri validation, open redirect in oauth, sso open redirect

## Technique

- **SAML XXE: XML External Entity injection in SAML metadata, assertions, or ArtifactResolve requests**  
  `high_confidence` · score 0.945 · disproved by: Disable external entities, safe parser config, validate XML against schema, avoid DOCTYPE
  sources: <local://opensaml-xxe> · <local://owasp-xxe> · <local://saml-xxe> · <local://simplesamlphp-xxe> · <local://xml-parser-security>
- **OAuth token endpoint attacks: Client credential leakage, token replay, grant type confusion, and refresh token theft**  
  `high_confidence` · score 0.945 · disproved by: client_secret_basic, confidential clients only, validate grant type, refresh token rotation, scope validation
  sources: <local://cve-2019-11072> · <local://oauth-token-attacks> · <local://portswigger-token> · <local://rfc6749-token> · <local://rfc7636-token>
- **IdP-initiated SSO vulnerabilities: missing InResponseTo validation, assertion reuse, and RelayState manipulation**  
  `high_confidence` · score 0.909 · disproved by: Require InResponseTo validation, ReplayCache, validate RelayState, short lifetime, prefer SP-initiated
  sources: <local://idp-initiated-sso> · <local://relaystate-security> · <local://saml2-profiles> · <local://shibboleth-idp-initiated> · <local://simplesamlphp-idp-initiated>
- **OAuth state parameter CSRF: Missing, predictable, or reusable state enables cross-site request forgery**  
  `high_confidence` · score 0.909 · disproved by: Cryptographically random state, bind to session, single-use, validate on callback, SameSite cookies
  sources: <local://auth0-state> · <local://cve-2018-1000007> · <local://oauth-csrf-state> · <local://portswigger-oauth-csrf> · <local://rfc6749-state>
- **SAML Metadata Spoofing: unauthenticated metadata allows attacker to register malicious IdP/SP endpoints**  
  `high_confidence` · score 0.89 · disproved by: Sign metadata, HTTPS with cert pinning, validate signatures, monitor EntityID, MDQ with auth
  sources: <local://cve-metadata-spoof> · <local://incommon-metadata> · <local://mdq-metadata> · <local://saml-metadata-security> · <local://saml2-metadata>
- **OAuth implicit flow vulnerabilities: Token in URL fragment, no PKCE, token leakage via referrer and history**  
  `high_confidence` · score 0.8815 · disproved by: Use authorization code flow with PKCE, short TTL, no sensitive data in fragment, secure redirect URIs
  sources: <local://auth0-implicit> · <local://cve-2019-11071> · <local://oauth-bcp-implicit> · <local://portswigger-implicit> · <local://rfc6749-implicit>
- **OAuth PKCE bypass: code_challenge_method=none, missing code_verifier validation, and downgrade attacks**  
  `high_confidence` · score 0.8625 · disproved by: Mandate PKCE for all clients, require S256, validate code_verifier, reject plain method
  sources: <local://auth0-pkce> · <local://cve-2020-7691> · <local://oauth-bcp-pkce> · <local://portswigger-pkce> · <local://rfc7636>
- **OAuth redirect_uri validation bypass: Open redirect, wildcard matching, subdomain takeover, and path traversal in redirect_uri**  
  `high_confidence` · score 0.8625 · disproved by: Exact redirect URI match, pre-registered allowlist, no wildcards, validate state, PKCE mandatory
  sources: <local://cve-2020-11065> · <local://hackerone-oauth> · <local://oauth-security-bcp> · <local://portswigger-oauth-redirect> · <local://rfc6749>
- **SAML Signature Wrapping: attacker modifies SAML assertion while preserving valid signature via XML wrapping attacks**  
  `high_confidence` · score 0.8625 · disproved by: Strict schema validation, ID reference validation, disable XPath transforms, use library-provided validation
  sources: <local://cve-2014-6067> · <local://owasp-saml> · <local://saml-raider> · <local://saml-signature-wrapping> · <local://xml-signature-spec>
- **SAML Assertion Replay: valid assertions reused within validity window due to missing ReplayCache or NotBefore/NotOnOrAfter validation**  
  `high_confidence` · score 0.854 · disproved by: Enforce TLS, implement ReplayCache, validate time windows, require OneTimeUse, short lifetimes, audit logs
  sources: <local://saml-assertion-replay> · <local://saml-onetimeuse> · <local://saml2-spec> · <local://shibboleth-replaycache> · <local://simplesamlphp-replaycache>
- **OAuth dynamic client registration attacks: Unauthenticated registration, redirect_uri injection, and scope escalation**  
  `high_confidence` · score 0.8265 · disproved by: Require auth for registration, validate redirect_uri, enforce scope policies, validate metadata URIs, sign software statements
  sources: <local://auth0-dynamic> · <local://cve-2020-11066> · <local://oauth-dynamic-attacks> · <local://portswigger-dynamic> · <local://rfc7591>
- **OAuth device code flow attacks: User code phishing, device code polling abuse, and interval manipulation**  
  `high_confidence` · score 0.818 · disproved by: User code verification page, device_code binding, rate limiting, prompt expiration, scope validation
  sources: <local://cve-2021-33503> · <local://microsoft-device> · <local://oauth-device-phishing> · <local://okta-device> · <local://rfc8628>
- **OAuth token exchange (RFC 8693) attacks: Subject token theft, actor token confusion, and audience restriction bypass**  
  `high_confidence` · score 0.818 · disproved by: Validate subject_token ownership, enforce may_act, restrict audience, short TTL, audit logs
  sources: <local://cve-2022-23529> · <local://microsoft-token-exchange> · <local://oauth-token-exchange> · <local://okta-token-exchange> · <local://rfc8693>
- **OAuth cross-tenant attacks: Tenant confusion, audience confusion, and multi-tenant token reuse**  
  `high_confidence` · score 0.799 · disproved by: Per-tenant audience validation, distinct issuers, validate tenant_id, HRD enforcement, tenant isolation
  sources: <local://cve-2021-34527> · <local://microsoft-multitenant> · <local://oauth-cross-tenant> · <local://okta-multitenant> · <local://portswigger-multitenant>
- **OAuth JWT access tokens: Missing validation, algorithm confusion, and cross-service token reuse**  
  `high_confidence` · score 0.799 · disproved by: Validate signature, algorithm allowlist, validate aud per service, validate scopes, key rotation with overlap
  sources: <local://cve-2020-11068> · <local://microsoft-jwt-validation> · <local://oauth-jwt-access> · <local://portswigger-jwt-access> · <local://rfc9068>
- **SAML Encryption Oracle: padding oracle or error-based decryption of encrypted assertions**  
  `high_confidence` · score 0.799 · disproved by: Uniform error messages, constant-time decryption, RSA-OAEP, TLS transport encryption
  sources: <local://cve-saml-enc> · <local://rsa-pkcs1-oracle> · <local://saml-encryption> · <local://xml-enc-padding-oracle> · <local://xml-enc-spec>
- **OAuth consent bypass: Auto-approval, consent phishing, and scopes not re-validated on refresh**  
  `high_confidence` · score 0.7905 · disproved by: Require consent for all scopes, re-validate on refresh, limit offline_access, branded consent screens
  sources: <local://cve-2020-11067> · <local://google-consent> · <local://microsoft-consent> · <local://oauth-consent-phishing> · <local://portswigger-consent>

## Known gaps

Not yet satisfied: `fp_rules`, `chain`, `skill`
