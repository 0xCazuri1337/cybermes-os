# Methodology — Session Management Flaws

> Derived from 4 verified items. Regenerate with `python -m wks.methodgen --class session --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** Session identity, lifetime or binding is weaker than the operation's risk requires.

**References.** CWE-384 · A07:2021

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Session Hijacking: attacker steals valid session token via MITM, XSS, or side-channel to impersonate victim**

Session hijacking steals active session tokens. Attack vectors: (1) MITM: sniff unencrypted traffic (HTTP, non-TLS WebSocket); (2) XSS: document.cookie theft via injected JavaScript; (3) Session sidejacking: Firesheep-style capture on open WiFi; (4) Predictable tokens: weak entropy, time-based, sequential IDs; (5) Session replay: reuse captured tokens; (6) Cross-site request forgery: CSRF forces victim to perform actions; (7) Token leakage: Referer header, logs, browser history. Detection: monitor for concurrent sessions from different IPs, geolocation anomalies, token entropy analysis. Tools: Wireshark, Firesheep, custom XSS payloads, session analyzers. Mitigation: enforce HTTPS/TLS everywhere, HttpOnly/Secure/SameSite cookies, strong random tokens (256-bit), short expiration, IP binding (with caveats), CSRF tokens, HSTS.

- *Disproof:* Enforce HTTPS/TLS, HttpOnly/Secure/SameSite cookies, strong random tokens (256-bit), short expiration, CSRF tokens, HSTS
- *Evidence:* high_confidence — [csrf-protection](local://csrf-protection); [firesheep](local://firesheep); [hsts](local://hsts)

**Session Fixation: attacker forces victim to use known session ID, then hijacks authenticated session**

Session fixation allows attacker to set victim's session ID before authentication. Attack vectors: (1) URL parameter: ?sessionid=ATTACKER_ID; (2) Cookie: Set-Cookie: sessionid=ATTACKER_ID; (3) Hidden form field: <input type=hidden name=sessionid value=ATTACKER_ID>; (4) Cross-subdomain cookie: attacker.example.com sets cookie for .example.com. Flow: attacker creates session, forces victim to use it, victim authenticates, attacker uses same session. Detection: check if session ID changes after login, test session acceptance before auth. Tools: custom scripts, session fixation testers. Mitigation: regenerate session ID on authentication (session_regenerate_id), reject user-supplied session IDs, use secure/HttpOnly/SameSite cookies, short session timeouts.

- *Disproof:* Regenerate session ID on authentication, reject user-supplied session IDs, secure/HttpOnly/SameSite cookies, short timeouts
- *Evidence:* high_confidence — [cwe-384](local://cwe-384); [owasp-session-fixation](local://owasp-session-fixation); [portswigger-session-fixation](local://portswigger-session-fixation)

**Insecure Cookie Attributes: missing Secure, HttpOnly, SameSite, Domain, Path flags enabling theft and CSRF**

Missing cookie security attributes expose sessions to theft and abuse. Vulnerable configurations: (1) Missing Secure: cookie sent over HTTP, MITM theft; (2) Missing HttpOnly: JavaScript access via document.cookie, XSS theft; (3) Missing SameSite: CSRF, cross-site leakage; (4) Overly broad Domain: .example.com leaks to subdomains; (5) Missing Path: / leaks to all paths; (6) No __Host-/__Secure- prefix: allows overwriting; (7) Long Expires/Max-Age: persistent sessions. Detection: inspect Set-Cookie headers, test cross-site requests, check JavaScript access. Tools: browser dev tools, cookie scanners, custom scripts. Mitigation: Secure; HttpOnly; SameSite=Strict/Lax; Domain=exact host; Path=minimal; __Host- prefix for session cookies; short Max-Age.

- *Disproof:* Secure; HttpOnly; SameSite=Strict/Lax; Domain=exact host; Path=minimal; __Host- prefix; short Max-Age
- *Evidence:* high_confidence — [cookie-prefixes](local://cookie-prefixes); [owasp-cookie-security](local://owasp-cookie-security); [portswigger-cookie-security](local://portswigger-cookie-security)

**Concurrent Session Management: lack of session limits, invalidation on password change, and anomaly detection**

Poor concurrent session management enables account sharing and persistence. Issues: (1) No session limit: unlimited simultaneous logins; (2) No invalidation on password change: old sessions remain valid; (3) No invalidation on privilege change: elevated sessions persist; (4) No anomaly detection: concurrent logins from different geo/IP; (5) No user-facing session management: users cannot revoke sessions; (6) No device fingerprinting: unknown devices not flagged. Detection: test multiple logins, change password without logout, check session listing. Tools: custom scripts, session management testers. Mitigation: limit concurrent sessions (3-5), invalidate all on password/privilege change, implement device fingerprinting, user-facing session revocation UI, anomaly alerts (email/SMS), risk-based auth (step-up for new device).

- *Disproof:* Limit concurrent sessions, invalidate on password/privilege change, device fingerprinting, user-facing revocation, anomaly alerts
- *Evidence:* high_confidence — [device-fingerprinting](local://device-fingerprinting); [nist-session-guidelines](local://nist-session-guidelines); [owasp-session-management](local://owasp-session-management)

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
