# Methodology — Authentication Failures

> Derived from 9 verified items. Regenerate with `python -m wks.methodgen --class authn --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** The mechanism that establishes identity can be bypassed, reused, or subverted end to end.

**References.** CWE-287 · A07:2021

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**OAuth 2.0 PKCE Bypass and Authorization Code Interception**

OAuth attacks: 1) PKCE bypass - missing code_verifier validation, weak code_challenge_method (plain); 2) Redirect URI manipulation - open redirect in redirect_uri, wildcard matching; 3) Authorization code interception - via referer header, browser history, logs; 4) PKCE downgrade - forcing plain method; 5) State parameter omission - CSRF on authorization request. Tools: Custom OAuth clients, redirect URI validators. Mitigation: Strict redirect URI matching (exact), enforce S256 code_challenge_method, require state parameter, PKCE mandatory for public clients, short code lifetime.

- *Disproof:* MFA, rate limiting, account lockout, secure password reset, session management
- *Evidence:* high_confidence — [datatracker.ietf.org](https://datatracker.ietf.org/doc/html/rfc7636); [owasp-oauth-attacks](local://owasp-oauth-attacks); [owasp.org](https://owasp.org/www-community/attacks/OAuth_2.0_Authorization_Code_Grant)

**JWT Algorithm Confusion (none, HS256/RS256)**

JWT vulnerabilities: 1) 'none' algorithm - server accepts unsigned tokens; 2) Algorithm confusion - RS256 public key used as HS256 secret; 3) Key confusion - JWKS endpoint manipulation; 4) Kid header injection - path traversal in key lookup; 5) Weak secrets - brute-forced HS256 keys. Tools: jwt_tool, jwt_hack, custom scripts. Detection: Algorithm in token header differs from expected. Mitigation: Enforce algorithm allowlist (RS256/ES256 only), never accept 'none', validate kid against allowlist, use strong secrets, rotate keys.

- *Disproof:* MFA, rate limiting, account lockout, secure password reset, session management
- *Evidence:* high_confidence — [auth0-jwt-vulns](local://auth0-jwt-vulns); [auth0.com](https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries/); [github.com](https://github.com/ticarpi/jwt_tool)

**MFA Bypass via SMS Interception (SIM Swapping, SS7)**

SMS-based MFA is vulnerable to interception via: 1) SIM swapping - social engineering carrier to port victim's number; 2) SS7 attacks - exploiting Signaling System 7 to intercept SMS globally; 3) Malware on device reading SMS; 4) Malicious apps with SMS permission. Tools: Social engineering toolkits, SS7 access (typically nation-state). Impact: Full account takeover despite MFA. Mitigation: Use authenticator apps (TOTP), hardware keys (FIDO2/WebAuthn), push notifications instead of SMS.

- *Disproof:* MFA, rate limiting, account lockout, secure password reset, session management
- *Evidence:* high_confidence — [nist.gov](https://www.nist.gov/publications/draft-nist-special-publication-800-63-3-digital-identity-guidelines); [owasp.org](https://owasp.org/www-community/attacks/SMS_Interception); [pages.nist.gov](https://pages.nist.gov/800-63-3/sp800-63b.html)

**SMS-based MFA is vulnerable to SIM swapping and SS7 interception attacks**

SMS-based MFA interception via: 1) SIM swapping - social engineering carrier to port victim's number; 2) SS7 attacks - exploiting Signaling System 7 to intercept SMS globally; 3) Malware on device reading SMS; 4) Malicious apps with SMS permission. Impact: Full account takeover despite MFA. Mitigation: Use authenticator apps (TOTP), hardware keys (FIDO2/WebAuthn), push notifications instead of SMS.

- *Disproof:* FIDO2/WebAuthn hardware keys, TOTP authenticator apps, push-based MFA, no SMS fallback
- *Evidence:* high_confidence — [fido2-webauthn](local://fido2-webauthn); [nist-800-63-3](local://nist-800-63-3); [owasp-sms-interception](local://owasp-sms-interception)

**Session Hijacking - Cookie Theft and Replay**

Session hijacking vectors: 1) XSS - document.cookie exfiltration (mitigated by HttpOnly); 2) MITM - unencrypted traffic capture (mitigated by HTTPS/HSTS); 3) Sidejacking - Firesheep-style on open WiFi; 4) Malware - cookie stealers (RedLine, Raccoon); 5) Session prediction - weak session ID entropy. Tools: Burp Suite, Firesheep, cookie stealer malware. Detection: Impossible travel, concurrent sessions, user agent/IP mismatch. Mitigation: HttpOnly/Secure/SameSite cookies, short session TTL, rotation on privilege change, device fingerprinting, concurrent session limits.

- *Disproof:* MFA, rate limiting, account lockout, secure password reset, session management
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html); [firesheep-sidejacking](local://firesheep-sidejacking); [owasp-session-cheatsheet](local://owasp-session-cheatsheet)

**Credential Stuffing at Scale**

Credential stuffing leverages billions of credentials from prior breaches (Collections #1-5, COMB, etc.). Modern tooling (Sentry MBA, SNIPR, OpenBullet) enables distributed attacks with CAPTCHA bypass, header rotation, and residential proxy integration. Detection evasion includes rate limit distribution across IP ranges, JA3 fingerprint randomization, and behavioral mimicry. Mitigation requires MFA, device fingerprinting, and credential screening against known breaches (HIBP API).

- *Disproof:* MFA, rate limiting, account lockout, secure password reset, session management
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html); [hibp-api](local://hibp-api); [ja3-fingerprinting](local://ja3-fingerprinting)

**MFA Bypass via TOTP Phishing (Evilginx2, Modlishka)**

Tools like Evilginx2, Modlishka, and Muraena act as reverse proxies between victim and legitimate site. They capture credentials, TOTP codes, and session cookies in real-time. The proxy maintains the legitimate TLS connection to the target site while presenting a phishing page to the victim. Session cookies captured allow immediate session hijacking without needing credentials again. Mitigation: FIDO2/WebAuthn (phishing-resistant), domain-bound credentials, client certificates, device attestation.

- *Disproof:* MFA, rate limiting, account lockout, secure password reset, session management
- *Evidence:* high_confidence — [evilginx2](local://evilginx2); [fido2-phishing-resistant](local://fido2-phishing-resistant); [github.com](https://github.com/kgretzky/evilginx2)

**Password Spraying Against Active Directory**

Password spraying tries few common passwords (Password1, Welcome1, Company2024!) against many valid usernames. AD default lockout threshold is typically 5-10 failed attempts with 30-min observation window. Tools: Spray365 (O365), Kerbrute (Kerberos), Ruler (Exchange/Autodiscover), MSOLSpray (Azure AD). Critical: enumerate valid usernames first via Kerberos pre-auth (AS-REQ), LDAP bind, or O365 user enumeration. Optimal spray: 1 password per 30-60 min per account.

- *Disproof:* MFA, rate limiting, account lockout, secure password reset, session management
- *Evidence:* high_confidence — [azure-smart-lockout](local://azure-smart-lockout); [github.com](https://github.com/ROPnOP/kerbrute); [kerbrute](local://kerbrute)

**Session Fixation - Pre-set Session Identifier**

Session fixation: 1) Attacker obtains valid session ID from target application; 2) Forces victim to use this session ID (via link, cookie injection, subdomain cookie); 3) Victim authenticates, elevating the session; 4) Attacker uses same session ID for authenticated access. Vulnerable when: application accepts session ID from URL/cookie without regeneration on login, subdomain can set parent domain cookies. Mitigation: Regenerate session ID on authentication (session_regenerate_id), use secure/HttpOnly/SameSite cookies, validate session binding to user agent/IP.

- *Disproof:* MFA, rate limiting, account lockout, secure password reset, session management
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html); [owasp-session-cheatsheet](local://owasp-session-cheatsheet); [owasp-session-fixation](local://owasp-session-fixation)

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
