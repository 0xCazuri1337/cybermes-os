# Methodology — OAuth 2.0 / OIDC Misconfiguration

> Derived from 17 verified items. Regenerate with `python -m wks.methodgen --class oauth --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** The authorization server or client accepts a redirect, scope, token audience or PKCE flow that it should reject.

**References.** CWE-346 · API8:2023

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**SAML XXE: XML External Entity injection in SAML metadata, assertions, or ArtifactResolve requests**

XXE in SAML processing occurs when XML parsers process external entities in SAML documents. Attack vectors: (1) SAML Metadata: <!ENTITY xxe SYSTEM "file:///etc/passwd"> in metadata XML; (2) SAML Assertion: entity in AttributeValue or NameID; (3) ArtifactResolve: entity in SOAP request; (4) SingleLogout: entity in LogoutRequest; (5) EncryptedAssertion: entity in EncryptedData. Bypass techniques: (1) Parameter entities for blind XXE; (2) External DTD fetching; (3) FTP/HTTP entities for SSRF. Detection: test all SAML endpoints with XXE payloads, check parser configuration. Tools: XXE payloads, custom SAML XXE testing. Mitigation: Disable external entities (FEATURE_SECURE_PROCESSING, setFeature), use safe parser config, validate XML against schema before parsing, avoid DOCTYPE.

- *Disproof:* Disable external entities, safe parser config, validate XML against schema, avoid DOCTYPE
- *Evidence:* high_confidence — [opensaml-xxe](local://opensaml-xxe); [owasp-xxe](local://owasp-xxe); [saml-xxe](local://saml-xxe)

**OAuth token endpoint attacks: Client credential leakage, token replay, grant type confusion, and refresh token theft**

Token endpoint attacks: (1) Client secret in URL: Client credentials passed in query string, leaked in logs. (2) Client secret in Referer: POST to token endpoint leaks secret via Referer header. (3) Grant type confusion: Attacker uses authorization_code grant with client_credentials client. (4) Refresh token replay: Long-lived refresh tokens reused after rotation failure. (5) Token endpoint metadata leakage: /oauth/token endpoint reveals supported grants. (6) Client authentication bypass: Public client uses client_secret_post instead of client_secret_basic. (7) Scope escalation: Request broader scopes than granted. Detection: Test client credential transmission, grant type confusion, refresh token rotation. Tools: OAuth test suites, custom token endpoint testing. Mitigation: client_secret_basic (Authorization header), confidential clients only, validate grant type matches client, refresh token rotation, scope validation, token endpoint rate limiting.

- *Disproof:* client_secret_basic, confidential clients only, validate grant type, refresh token rotation, scope validation
- *Evidence:* high_confidence — [cve-2019-11072](local://cve-2019-11072); [oauth-token-attacks](local://oauth-token-attacks); [portswigger-token](local://portswigger-token)

**IdP-initiated SSO vulnerabilities: missing InResponseTo validation, assertion reuse, and RelayState manipulation**

IdP-initiated SSO introduces specific vulnerabilities. Attack vectors: (1) Missing InResponseTo: SP accepts unsolicited assertions (no AuthnRequest correlation); (2) Assertion reuse: IdP-initiated assertions lack OneTimeUse, replayable; (3) RelayState manipulation: attacker controls RelayState to redirect victim post-auth; (4) No RequestID validation: SP doesn't verify RequestID matches; (5) Session fixation: IdP-initiated flow fixes session. Detection: test IdP-initiated flow with replayed assertions, manipulate RelayState, check InResponseTo validation. Tools: SAML Raider, custom IdP-initiated testing. Mitigation: Require InResponseTo validation (correlate with AuthnRequest), implement ReplayCache, validate RelayState against allowlist, short assertion lifetime, prefer SP-initiated flow.

- *Disproof:* Require InResponseTo validation, ReplayCache, validate RelayState, short lifetime, prefer SP-initiated
- *Evidence:* high_confidence — [idp-initiated-sso](local://idp-initiated-sso); [relaystate-security](local://relaystate-security); [saml2-profiles](local://saml2-profiles)

**OAuth state parameter CSRF: Missing, predictable, or reusable state enables cross-site request forgery**

OAuth state parameter CSRF: (1) Missing state: No state parameter in authorization request. (2) Predictable state: Static or low-entropy state value. (3) Reusable state: Same state accepted multiple times. (4) State not bound to session: State validated but not tied to user session. (5) State leakage: State in Referer header, logs, or URL. (6) State confusion: Different OAuth flows sharing state. Detection: Test authorization request without state, replay state, check state entropy. Tools: Custom OAuth CSRF testing scripts. Mitigation: Cryptographically random state per request, bind state to user session, single-use state, validate state on callback, SameSite cookies for session.

- *Disproof:* Cryptographically random state, bind to session, single-use, validate on callback, SameSite cookies
- *Evidence:* high_confidence — [auth0-state](local://auth0-state); [cve-2018-1000007](local://cve-2018-1000007); [oauth-csrf-state](local://oauth-csrf-state)

**SAML Metadata Spoofing: unauthenticated metadata allows attacker to register malicious IdP/SP endpoints**

SAML Metadata Spoofing occurs when metadata exchange lacks authentication/integrity. Attack vectors: (1) Unsigned metadata: attacker modifies IdP metadata to point to malicious SSO endpoint; (2) HTTP metadata fetch: MITM modifies metadata in transit; (3) Metadata refresh: attacker controls refresh interval/content; (4) Key rollover: attacker injects malicious certificate; (5) EntityID confusion: similar EntityIDs for impersonation. Detection: check metadata signing, verify HTTPS for metadata fetch, monitor metadata changes. Tools: metadata validators, custom monitoring. Mitigation: Sign metadata with trusted keys, fetch metadata over HTTPS with certificate pinning, validate metadata signatures, monitor EntityID changes, use MDQ (Metadata Query) with authentication.

- *Disproof:* Sign metadata, HTTPS with cert pinning, validate signatures, monitor EntityID, MDQ with auth
- *Evidence:* high_confidence — [cve-metadata-spoof](local://cve-metadata-spoof); [incommon-metadata](local://incommon-metadata); [mdq-metadata](local://mdq-metadata)

**OAuth implicit flow vulnerabilities: Token in URL fragment, no PKCE, token leakage via referrer and history**

Implicit flow (deprecated) vulnerabilities: (1) Access token in URL fragment: Leaked via Referer header, browser history, logs. (2) No PKCE support: Authorization code interception not prevented. (3) Token replay: Fragment token replayed by attacker. (4) No client authentication: Public clients cannot authenticate at token endpoint. (5) Fragment injection: Attacker injects token into victim's fragment via open redirect. (6) Long-lived tokens: Implicit flow often returns long-lived access tokens. Detection: Test token leakage via Referer, fragment injection, token replay. Tools: Custom implicit flow testing. Mitigation: Use authorization code flow with PKCE instead, short token TTL, no sensitive data in fragment, SameSite cookies, secure redirect URIs.

- *Disproof:* Use authorization code flow with PKCE, short TTL, no sensitive data in fragment, secure redirect URIs
- *Evidence:* high_confidence — [auth0-implicit](local://auth0-implicit); [cve-2019-11071](local://cve-2019-11071); [oauth-bcp-implicit](local://oauth-bcp-implicit)

**OAuth PKCE bypass: code_challenge_method=none, missing code_verifier validation, and downgrade attacks**

PKCE (RFC 7636) bypass techniques: (1) code_challenge_method=none: Attacker omits challenge, server accepts plain code. (2) Missing code_verifier validation: Server doesn't verify code_verifier against stored challenge. (3) Downgrade attack: Force S256 to plain by sending code_challenge_method=plain. (4) Weak code_challenge: Predictable or static code_challenge. (5) Code verifier leakage: code_verifier in logs, referrer, or URL. (6) PKCE not enforced for confidential clients. Detection: Test code_challenge_method=none, omit code_verifier, test downgrade to plain. Tools: OAuth test suites, custom PKCE testing. Mitigation: Mandate PKCE for all clients, require S256, validate code_verifier, reject plain method, enforce PKCE in authorization server config.

- *Disproof:* Mandate PKCE for all clients, require S256, validate code_verifier, reject plain method
- *Evidence:* high_confidence — [auth0-pkce](local://auth0-pkce); [cve-2020-7691](local://cve-2020-7691); [oauth-bcp-pkce](local://oauth-bcp-pkce)

**OAuth redirect_uri validation bypass: Open redirect, wildcard matching, subdomain takeover, and path traversal in redirect_uri**

OAuth redirect_uri validation bypasses: (1) Open redirect on authorization server: redirect_uri=https://evil.com@auth.example.com/callback. (2) Wildcard matching: redirect_uri=https://*.example.com/callback matches attacker subdomain. (3) Subdomain takeover: Dangling CNAME on allowed subdomain. (4) Path traversal: redirect_uri=https://example.com/../evil.com/callback. (5) Case sensitivity bypass: redirect_uri=https://EXAMPLE.COM/callback. (6) URL encoding: Double-encoded redirect_uri, mixed encoding. (7) State parameter omission: CSRF via missing state. Detection: Test redirect_uri variations, check for exact match vs prefix match, test open redirects on auth server. Tools: OAuth testing scripts, custom redirect_uri fuzzing. Mitigation: Exact string match for redirect_uri, pre-registered allowlist, no wildcards, validate state parameter, use PKCE.

- *Disproof:* Exact redirect URI match, pre-registered allowlist, no wildcards, validate state, PKCE mandatory
- *Evidence:* high_confidence — [cve-2020-11065](local://cve-2020-11065); [hackerone-oauth](local://hackerone-oauth); [oauth-security-bcp](local://oauth-security-bcp)

**SAML Signature Wrapping: attacker modifies SAML assertion while preserving valid signature via XML wrapping attacks**

SAML Signature Wrapping (XML Signature Wrapping) exploits the gap between what is signed and what is validated. The signature covers the original assertion, but the validation logic processes a different (wrapped) element. Attack vectors: (1) Element wrapping: <Assertion><Assertion ID="original">...</Assertion></Assertion>; (2) Sibling wrapping: <Assertion ID="original">...</Assertion><Assertion ID="evil">...</Assertion>; (3) Comment wrapping: <!--<Assertion ID="original">...--><Assertion ID="evil">...; (4) Namespace wrapping: exploit namespace differences in validation vs signature. Affected libraries: OpenSAML, SimpleSAMLphp, Shibboleth, ADFS (historical), PingFederate (historical). Detection: test SAML responses with wrapped assertions, check XML canonicalization consistency. Tools: SAML Raider (Burp), samltool.io, custom XML manipulation. Mitigation: Strict schema validation, ID reference validation (ensure signed element is the one processed), disable XPath transforms, use library-provided validation (not custom).

- *Disproof:* Strict schema validation, ID reference validation, disable XPath transforms, use library-provided validation
- *Evidence:* high_confidence — [cve-2014-6067](local://cve-2014-6067); [owasp-saml](local://owasp-saml); [saml-raider](local://saml-raider)

**SAML Assertion Replay: valid assertions reused within validity window due to missing ReplayCache or NotBefore/NotOnOrAfter validation**

SAML Assertion Replay occurs when a valid assertion is captured and reused to authenticate as the victim. Attack vectors: (1) MITM captures assertion in transit (no TLS); (2) XSS steals assertion from victim browser; (3) Log files contain assertions; (4) Browser history/cache contains assertions; (5) Assertion missing OneTimeUse condition; (6) SP lacks ReplayCache implementation; (7) NotBefore/NotOnOrAfter validation missing or loose. Detection: replay captured assertions to SP, check ReplayCache, verify time window validation. Tools: SAML tracer, custom replay scripts. Mitigation: Enforce TLS for all SAML flows, implement ReplayCache at SP, validate NotBefore/NotOnOrAfter strictly, require OneTimeUse, short assertion lifetimes (5 min), audit logs for assertions.

- *Disproof:* Enforce TLS, implement ReplayCache, validate time windows, require OneTimeUse, short lifetimes, audit logs
- *Evidence:* high_confidence — [saml-assertion-replay](local://saml-assertion-replay); [saml-onetimeuse](local://saml-onetimeuse); [saml2-spec](local://saml2-spec)

**OAuth dynamic client registration attacks: Unauthenticated registration, redirect_uri injection, and scope escalation**

Dynamic client registration (RFC 7591) attacks: (1) Unauthenticated registration: Anyone can register clients without authentication. (2) Redirect URI injection: Register client with attacker-controlled redirect_uri. (3) Scope escalation: Request scopes beyond policy during registration. (4) Client metadata pollution: Inject malicious logo_uri, policy_uri, tos_uri for SSRF/XSS. (5) Software statement abuse: Forge software statement JWT for registration. (6) Registration access token reuse: Use registration token to modify other clients. Detection: Test unauthenticated registration, inject redirect_uri, test scope escalation. Tools: Custom registration testing scripts. Mitigation: Require authentication for registration, validate redirect_uri against allowlist, enforce scope policies, validate metadata URIs, sign software statements, short registration token TTL.

- *Disproof:* Require auth for registration, validate redirect_uri, enforce scope policies, validate metadata URIs, sign software statements
- *Evidence:* high_confidence — [auth0-dynamic](local://auth0-dynamic); [cve-2020-11066](local://cve-2020-11066); [oauth-dynamic-attacks](local://oauth-dynamic-attacks)

**OAuth device code flow attacks: User code phishing, device code polling abuse, and interval manipulation**

Device code flow (RFC 8628) attacks: (1) User code phishing: Attacker tricks user into entering attacker's user_code on legitimate auth server. (2) Device code polling abuse: Attacker polls token endpoint with victim's device_code. (3) Interval manipulation: Short polling interval causes rate limit bypass. (4) Expired device_code reuse: Server accepts expired device_code. (5) Scope escalation in device flow: Request additional scopes at token endpoint. Detection: Test user code phishing flow, poll with stolen device_code, manipulate interval. Tools: Custom device flow testing scripts. Mitigation: User code verification page with clear origin display, device_code binding to client, rate limiting on token endpoint, expire device_code promptly, validate requested scopes match authorized scopes.

- *Disproof:* User code verification page, device_code binding, rate limiting, prompt expiration, scope validation
- *Evidence:* high_confidence — [cve-2021-33503](local://cve-2021-33503); [microsoft-device](local://microsoft-device); [oauth-device-phishing](local://oauth-device-phishing)

**OAuth token exchange (RFC 8693) attacks: Subject token theft, actor token confusion, and audience restriction bypass**

Token exchange attacks: (1) Subject token theft: Steal subject_token (user token) for impersonation. (2) Actor token confusion: Use actor_token to act on behalf of different subject. (3) Audience restriction bypass: Request token for unauthorized audience. (4) Grant type confusion: Use urn:ietf:params:oauth:grant-type:token-exchange with wrong token types. (5) Impersonation vs delegation confusion: Missing may_act claim allows full impersonation. (6) Token exchange replay: Replay exchanged token. Detection: Test subject token theft, actor token misuse, audience bypass. Tools: Custom token exchange testing. Mitigation: Validate subject_token ownership, enforce may_act for delegation, restrict audience, short exchanged token TTL, audit token exchange logs.

- *Disproof:* Validate subject_token ownership, enforce may_act, restrict audience, short TTL, audit logs
- *Evidence:* high_confidence — [cve-2022-23529](local://cve-2022-23529); [microsoft-token-exchange](local://microsoft-token-exchange); [oauth-token-exchange](local://oauth-token-exchange)

**OAuth cross-tenant attacks: Tenant confusion, audience confusion, and multi-tenant token reuse**

Cross-tenant OAuth attacks: (1) Tenant confusion: Token issued for Tenant A accepted by Tenant B resource server. (2) Audience confusion: aud claim not validated per-tenant. (3) Common issuer: Shared issuer across tenants enables token reuse. (4) Home realm discovery bypass: Bypass HRD to target specific tenant. (5) Guest user token reuse: Guest tokens from Tenant A used in Tenant B. (6) Multi-tenant application token leakage: Token issued for App in Tenant A used in Tenant B. Detection: Test token reuse across tenants, validate aud per-tenant, test HRD bypass. Tools: Multi-tenant OAuth testing scripts. Mitigation: Per-tenant audience validation, distinct issuers per tenant, validate tenant_id in token, HRD enforcement, tenant isolation in resource servers.

- *Disproof:* Per-tenant audience validation, distinct issuers, validate tenant_id, HRD enforcement, tenant isolation
- *Evidence:* high_confidence — [cve-2021-34527](local://cve-2021-34527); [microsoft-multitenant](local://microsoft-multitenant); [oauth-cross-tenant](local://oauth-cross-tenant)

**OAuth JWT access tokens: Missing validation, algorithm confusion, and cross-service token reuse**

JWT access token vulnerabilities: (1) Resource server skips JWT validation: Accepts any token with valid signature. (2) Algorithm confusion: RS256 public key used as HS256 secret. (3) Cross-service reuse: Token for Service A accepted by Service B (missing aud validation). (4) Missing scope validation: Resource server doesn't check token scopes. (5) Key rotation not handled: Old keys accepted after rotation. (6) JWKS caching: Stale JWKS used for validation. Detection: Test algorithm confusion, cross-service reuse, scope validation, key rotation. Tools: jwt_tool, custom JWT validation testing. Mitigation: Validate signature, algorithm allowlist, validate aud per service, validate scopes, key rotation with overlap, JWKS cache TTL.

- *Disproof:* Validate signature, algorithm allowlist, validate aud per service, validate scopes, key rotation with overlap
- *Evidence:* high_confidence — [cve-2020-11068](local://cve-2020-11068); [microsoft-jwt-validation](local://microsoft-jwt-validation); [oauth-jwt-access](local://oauth-jwt-access)

**SAML Encryption Oracle: padding oracle or error-based decryption of encrypted assertions**

SAML Encryption Oracle attacks exploit error messages or timing differences during encrypted assertion decryption. Attack vectors: (1) Padding oracle: CBC mode padding errors reveal plaintext; (2) Error oracle: different errors for decrypt vs validation failure; (3) Timing oracle: decryption time reveals padding validity; (4) Key transport: RSA-OAEP vs RSA-PKCS1v1.5 vulnerabilities. Affected: implementations with detailed error messages, older XML encryption libraries. Detection: send manipulated EncryptedAssertion, observe error differences, measure timing. Tools: custom encryption oracle testing. Mitigation: Uniform error messages (always "decryption failed"), constant-time decryption, use RSA-OAEP, avoid XML encryption if possible, use TLS for transport encryption instead.

- *Disproof:* Uniform error messages, constant-time decryption, RSA-OAEP, TLS transport encryption
- *Evidence:* high_confidence — [cve-saml-enc](local://cve-saml-enc); [rsa-pkcs1-oracle](local://rsa-pkcs1-oracle); [saml-encryption](local://saml-encryption)

**OAuth consent bypass: Auto-approval, consent phishing, and scopes not re-validated on refresh**

OAuth consent bypass: (1) Auto-approval for first-party apps: Internal apps auto-approved without user consent. (2) Consent phishing: Malicious app requests broad scopes, user tricked into consenting. (3) Scopes not re-validated on refresh: Refresh token grants new access token with scopes not re-checked. (4) Incremental consent bypass: Request minimal scopes first, then escalate. (5) Offline access scope: offline_access grants long-lived refresh tokens without re-consent. (6) Consent screen spoofing: Fake consent screen captures credentials. Detection: Test auto-approval, scope escalation via incremental consent, refresh token scope validation. Tools: Custom consent flow testing. Mitigation: Require consent for all scopes, re-validate scopes on refresh, limit offline_access, user education on consent phishing, branded consent screens.

- *Disproof:* Require consent for all scopes, re-validate on refresh, limit offline_access, branded consent screens
- *Evidence:* high_confidence — [cve-2020-11067](local://cve-2020-11067); [google-consent](local://google-consent); [microsoft-consent](local://microsoft-consent)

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
