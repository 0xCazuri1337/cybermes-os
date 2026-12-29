<!-- GENERATED from db/wks.db — do not edit -->
# Session Management Flaws

> surface: `identity` · CWE: 384 · OWASP: A07:2021
> maturity: **researching** — 5 items, 4 supported, 0 FP rules, 0 chains

Session identity, lifetime or binding is weaker than the operation's risk requires.

**Aliases:** session fixation, session management, cookie flags, session hijacking

## Technique

- **Session Hijacking: attacker steals valid session token via MITM, XSS, or side-channel to impersonate victim**  
  `high_confidence` · score 0.945 · disproved by: Enforce HTTPS/TLS, HttpOnly/Secure/SameSite cookies, strong random tokens (256-bit), short expiration, CSRF tokens, HSTS
  sources: <local://csrf-protection> · <local://firesheep> · <local://hsts> · <local://owasp-session-hijacking> · <local://session-token-entropy>
- **Session Fixation: attacker forces victim to use known session ID, then hijacks authenticated session**  
  `high_confidence` · score 0.8625 · disproved by: Regenerate session ID on authentication, reject user-supplied session IDs, secure/HttpOnly/SameSite cookies, short timeouts
  sources: <local://cwe-384> · <local://owasp-session-fixation> · <local://portswigger-session-fixation> · <local://samesite-cookie> · <local://session-regeneration>
- **Insecure Cookie Attributes: missing Secure, HttpOnly, SameSite, Domain, Path flags enabling theft and CSRF**  
  `high_confidence` · score 0.854 · disproved by: Secure; HttpOnly; SameSite=Strict/Lax; Domain=exact host; Path=minimal; __Host- prefix; short Max-Age
  sources: <local://cookie-prefixes> · <local://owasp-cookie-security> · <local://portswigger-cookie-security> · <local://rfc6265bis> · <local://samesite-cookie>
- **Concurrent Session Management: lack of session limits, invalidation on password change, and anomaly detection**  
  `high_confidence` · score 0.763 · disproved by: Limit concurrent sessions, invalidate on password/privilege change, device fingerprinting, user-facing revocation, anomaly alerts
  sources: <local://device-fingerprinting> · <local://nist-session-guidelines> · <local://owasp-session-management> · <local://risk-based-auth> · <local://session-revocation-ui>

## Known gaps

Not yet satisfied: `items`, `fp_rules`, `chain`, `skill`
