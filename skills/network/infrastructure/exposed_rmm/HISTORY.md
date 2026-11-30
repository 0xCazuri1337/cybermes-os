# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-10-02 15:57 — 1 diff lines
- items: 23 (supported 23), FP rules 4, chains 1, state mature

```diff
(initial generation, 2026-10-02)
```

## 2026-10-02 16:07 — 8 diff lines
- items: 23 (supported 23), FP rules 4, chains 1, state mature

```diff
--- exposed_rmm@current
+++ exposed_rmm@new
@@ -107,4 +107,4 @@
 - `supply_chain` (3 shared chain(s))
 
 ---
-Full class document: `domains/network/infrastructure/exposed_rmm/EVIDENCE.md` · retrieve more with `python -m wks.cli search "<query>" --class-id exposed_rmm`
+Full class document: `domains/network/infrastructure/exposed_rmm/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id exposed_rmm`
```

## 2026-10-02 19:37 — 83 diff lines
- items: 6 (supported 6), FP rules 4, chains 1, state researching
- still missing: items

```diff
--- exposed_rmm@current
+++ exposed_rmm@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 23 items, 23 supported, 4 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 6 items, 6 supported, 4 FP rules, 1 chains
+> maturity: **researching** — missing: items
 
 RMM agents are installed to bypass network controls, so their reachability and credential handling determine their risk.
 
@@ -26,63 +26,15 @@
 
 ## Techniques (what to change)
 
-- Alternatively, a single sign-on solution may authenticate the user and allow them to remain logged in for a day but require a reauthentication if they try to access their profile page.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Alternatively, a single sign-on solution may authenticate the user and allow them to remai".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://netlas.io/blog/weaponized_rmm/>
-- Indeed, depending on the implementation, the processing time can be significantly different according to the case (success vs failure) allowing an attacker to mount a time-based attack (delta of some seconds for example).
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Indeed, depending on the implementation, the processing time can be significantly differen".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
-- Avoid requiring periodic password changes; instead, encourage users to pick strong passwords and enable Multifactor Authentication Cheat Sheet (MFA) .
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Avoid requiring periodic password changes; instead, encourage users to pick strong passwor".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
-- Failure to utilize TLS or other strong transport for authenticated pages after login enables an attacker to view the unencrypted session ID and compromise the user's authenticated session.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Failure to utilize TLS or other strong transport for authenticated pages after login enabl".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
-- Failure to utilize TLS or other strong transport for the login page allows an attacker to modify the login form action, causing the user's credentials to be posted to an arbitrary location.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Failure to utilize TLS or other strong transport for the login page allows an attacker to ".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/> · <https://netlas.io/blog/weaponized_rmm/>
-- Incorrectly implemented error messages in the case of authentication functionality can be used for the purposes of user ID and password enumeration.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Incorrectly implemented error messages in the case of authentication functionality can be ".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
-- While UAF focuses on passwordless authentication, U2F allows the addition of a second factor to existing password-based authentication.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "While UAF focuses on passwordless authentication, U2F allows the addition of a second fact".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://netlas.io/blog/weaponized_rmm/>
-- A feature of more advanced applications is the ability to require different authentication stages depending on various environmental and contextual attributes (including but not limited to, the sensitivity of the data for which access is being requested, time of day, user location, IP address, or device fingerprint).
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "A feature of more advanced applications is the ability to require different authentication".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
-- Screening passwords against blocklists helps prevent users from selecting passwords that are commonly used or already known to attackers, as recommended by NIST SP 800-63B – Passwords .
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Screening passwords against blocklists helps prevent users from selecting passwords that a".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/> · <https://netlas.io/blog/weaponized_rmm/>
-- While this technique can prevent the user from having to type a password (thus protecting against an average keylogger from stealing it), it is still considered a good idea to consider using both a password and TLS client authentication combined.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "While this technique can prevent the user from having to type a password (thus protecting ".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
-- Ideally, User IDs should be randomly generated to prevent the creation of predictable or sequential IDs, which could pose a security risk, especially in systems where User IDs might be exposed or inferred from external sources.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Ideally, User IDs should be randomly generated to prevent the creation of predictable or s".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
-- The application may return a different HTTP Error code depending on the authentication attempt response.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The application may return a different HTTP Error code depending on the authentication att".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://netlas.io/blog/weaponized_rmm/>
-- The counter of failed logins should be associated with the account itself, rather than the source IP address, in order to prevent an attacker from making login attempts from a large number of different IP addresses.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The counter of failed logins should be associated with the account itself, rather than the".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
-- The objective is to prevent the creation of a discrepancy factor , allowing an attacker to mount a user enumeration action against the application.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The objective is to prevent the creation of a discrepancy factor , allowing an attacker to".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://netlas.io/blog/weaponized_rmm/>
-- This section outlines when and how to trigger re-authentication to protect users and prevent unauthorized access.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This section outlines when and how to trigger re-authentication to protect users and preve".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://netlas.io/blog/weaponized_rmm/>
-- Additionally, if the client is behind an enterprise proxy that performs SSL/TLS decryption, this will break certificate authentication unless the site is allowed on the proxy.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Additionally, if the client is behind an enterprise proxy that performs SSL/TLS decryption".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://netlas.io/blog/weaponized_rmm/>
-- Regarding the user enumeration itself, protection against brute-force attacks is also effective because it prevents an attacker from applying the enumeration at scale.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Regarding the user enumeration itself, protection against brute-force attacks is also effe".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
-- In return, the response time will be different for the same error, allowing the attacker to differentiate between a wrong username and a wrong password.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In return, the response time will be different for the same error, allowing the attacker t".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://netlas.io/blog/weaponized_rmm/>
 - Remote monitoring and management agents control a host as if local, inheriting the user or software permissions of the session they run in, so an RMM console is a privileged interface whose exposure is governed by its own authentication.
   - **Disproof:** If the RMM management interface is reachable only from an authorized administrative segment and enforces multi-factor authentication, then console compromise requires a pre-existing privileged foothold and the exposure is correspondingly reduced.
   - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
+
+## Tests
+
+- To decide this case, observe: isory describes abuse of legitimate RMM software, and RMM agents are persistent by design, so installation alone cannot distinguish an administrator's tool from an attacker's. It survives when the agent was installed during the engagement window, or connects to attacker-controlled relay infrastructure.
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (exposed_rmm.fprule.presence_is_not_compromise) states the full boundary.
+  - Sources: <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a> · <https://netlas.io/blog/weaponized_rmm/>
 
 ## False-positive rules (when to reject it)
 
```

## 2026-10-03 01:46 — 11 diff lines
- items: 6 (supported 6), FP rules 4, chains 1, state researching
- still missing: items

```diff
--- exposed_rmm@current
+++ exposed_rmm@new
@@ -32,7 +32,7 @@
 
 ## Tests
 
-- To decide this case, observe: isory describes abuse of legitimate RMM software, and RMM agents are persistent by design, so installation alone cannot distinguish an administrator's tool from an attacker's. It survives when the agent was installed during the engagement window, or connects to attacker-controlled relay infrastructure.
+- To decide this case, observe: Discard when the report rests on the tool being present and running: the joint advisory describes abuse of legitimate RMM software, and RMM agents are persistent by design, so installation alone cannot distinguish an administrator's tool from an attacker's.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (exposed_rmm.fprule.presence_is_not_compromise) states the full boundary.
   - Sources: <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a> · <https://netlas.io/blog/weaponized_rmm/>
 
```

## 2026-10-04 00:43 — 67 diff lines
- items: 6 (supported 6), FP rules 4, chains 1, state researching
- still missing: items

```diff
--- exposed_rmm@current
+++ exposed_rmm@new
@@ -20,33 +20,33 @@
 
 ## Prerequisites (do not start without these)
 
-- An exposed RMM or remote-management interface is the precondition for the class, because CISA's directive is specifically about getting networked management interfaces off the internet, so exposure of the listener, not the presence of the tool, is what makes the product remotely usable.
+- An exposed RMM or remote-management interface is the precondition for the class, because CISA's directive is specifically about getting networked management interfaces off the internet, so exposure of the listener, not the presence of the tool, is what makes the product remotely usable.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the listener binds only to loopback or a management VLAN and refuses connections from untrusted networks, the interface is not exposed and the RMM agent running on the host is not a finding; the mere presence of the agent, without a reachable listener, disproves this precondition.
   - Sources: <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/> · <https://www.tenable.com/blog/using-the-service-location-protocol-slp-to-find-exposed-management-interfaces>
 
 ## Techniques (what to change)
 
-- Remote monitoring and management agents control a host as if local, inheriting the user or software permissions of the session they run in, so an RMM console is a privileged interface whose exposure is governed by its own authentication.
+- Remote monitoring and management agents control a host as if local, inheriting the user or software permissions of the session they run in, so an RMM console is a privileged interface whose exposure is governed by its own authentication.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the RMM management interface is reachable only from an authorized administrative segment and enforces multi-factor authentication, then console compromise requires a pre-existing privileged foothold and the exposure is correspondingly reduced.
   - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
 
 ## Tests
 
-- To decide this case, observe: Discard when the report rests on the tool being present and running: the joint advisory describes abuse of legitimate RMM software, and RMM agents are persistent by design, so installation alone cannot distinguish an administrator's tool from an attacker's.
+- To decide this case, observe: Discard when the report rests on the tool being present and running: the joint advisory describes abuse of legitimate RMM software, and RMM agents are persistent by design, so installation alone cannot distinguish an administrator's tool from an attacker's.  _(merged 1 duplicate row(s))_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (exposed_rmm.fprule.presence_is_not_compromise) states the full boundary.
   - Sources: <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a> · <https://netlas.io/blog/weaponized_rmm/>
 
 ## False-positive rules (when to reject it)
 
-- Finding an RMM or remote-management agent running on a host is not an exposed-RMM finding unless the management listener is reachable from an untrusted network, because software installed by the defender's own deployment is the normal case and the exposure lives at the network edge.
+- A legitimately installed RMM agent on a host is not compromise; discard the finding when no unauthorised deployment was shown.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Would be wrong where the installed agent version is one of the known-vulnerable builds and is internet-reachable, since that is an exposure in itself.
+  - Sources: <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a> · <https://netlas.io/blog/weaponized_rmm/>
+- An internet-exposed ScreenConnect instance is only exploitable below 23.9.8; a patched instance with MFA is not a finding.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Would be wrong where an unpatched build sits behind an MFA-enforced control plane, since the bypass then needs the second factor.
+  - Sources: <https://netlas.io/blog/weaponized_rmm/> · <https://www.rapid7.com/blog/post/2024/02/20/etr-high-risk-vulnerabilities-in-connectwise-screenconnect/>
+- Finding an RMM or remote-management agent running on a host is not an exposed-RMM finding unless the management listener is reachable from an untrusted network, because software installed by the defender's own deployment is the normal case and the exposure lives at the network edge.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the management port answers a handshake from an untrusted network, the agent is genuinely exposed and this rule does not apply; conversely a host whose agent is installed, running, and management-tenant-enrolled but whose listener is not reachable is a false positive for this class.
   - Sources: <https://www.microsoft.com/en-us/security/blog/2026/09/29/phishing-abuses-rmm-tools-persistent-access/> · <https://www.tenable.com/blog/using-the-service-location-protocol-slp-to-find-exposed-management-interfaces>
-- A legitimately installed RMM agent on a host is not compromise; discard the finding when no unauthorised deployment was shown.
-  - **Disproof:** Would be wrong where the installed agent version is one of the known-vulnerable builds and is internet-reachable, since that is an exposure in itself.
-  - Sources: <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a> · <https://netlas.io/blog/weaponized_rmm/>
-- An internet-exposed ScreenConnect instance is only exploitable below 23.9.8; a patched instance with MFA is not a finding.
-  - **Disproof:** Would be wrong where an unpatched build sits behind an MFA-enforced control plane, since the bypass then needs the second factor.
-  - Sources: <https://netlas.io/blog/weaponized_rmm/> · <https://www.rapid7.com/blog/post/2024/02/20/etr-high-risk-vulnerabilities-in-connectwise-screenconnect/>
 
 ## Rejected before you report
 
@@ -58,5 +58,20 @@
 
 - `supply_chain` (3 shared chain(s))
 
+
+## Hunt procedure
+
+1. Enumerate the surface before probing: collect every endpoint, parameter and object id the class could plausibly sit on.
+2. Establish a CONTROLLED BASELINE first — one unauthenticated and one authenticated low-privilege request per candidate — and diff against the probe. A difference with no baseline proves nothing.
+3. Change exactly ONE variable per probe. Two changes produce a difference you cannot attribute.
+4. Record raw request and response pairs verbatim, including headers, before you interpret anything.
+
+### What counts as proof
+
+- Two responses that differ in a way the CONTROL did not, produced by a single changed variable.
+- An invariant the application is supposed to hold, observed broken.
+- A second independent confirmation, or an explicit statement that this is single-account evidence only.
+
+> Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/network/infrastructure/exposed_rmm/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id exposed_rmm`
```

## 2026-10-04 19:46 — 9 diff lines
- items: 6 (supported 6), FP rules 4, chains 1, state researching
- still missing: items

```diff
--- exposed_rmm@current
+++ exposed_rmm@new
@@ -75,6 +75,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/network/infrastructure/exposed_rmm/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id exposed_rmm`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-29 14:12 — 71 diff lines
- items: 22 (supported 6), FP rules 4, chains 1, state mature

```diff
--- exposed_rmm@current
+++ exposed_rmm@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 6 items, 6 supported, 4 FP rules, 1 chains
-> maturity: **researching** — missing: items
+> evidence: 22 items, 6 supported, 4 FP rules, 1 chains
+> maturity: **mature**
 
 RMM agents are installed to bypass network controls, so their reachability and credential handling determine their risk.
 
@@ -26,9 +26,57 @@
 
 ## Techniques (what to change)
 
+- A feature of more advanced applications is the ability to require different authentication stages depending on various environmental and contextual attributes (including but not limited to, the sensitivity of the data for which access is being requested, time of day, user location, IP address, or device fingerprint).  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "A feature of more advanced applications is the ability to require different authentication".
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
+- Additionally, if the client is behind an enterprise proxy that performs SSL/TLS decryption, this will break certificate authentication unless the site is allowed on the proxy.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Additionally, if the client is behind an enterprise proxy that performs SSL/TLS decryption".
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://netlas.io/blog/weaponized_rmm/>
+- Alternatively, a single sign-on solution may authenticate the user and allow them to remain logged in for a day but require a reauthentication if they try to access their profile page.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Alternatively, a single sign-on solution may authenticate the user and allow them to remai".
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://netlas.io/blog/weaponized_rmm/>
+- Avoid requiring periodic password changes; instead, encourage users to pick strong passwords and enable Multifactor Authentication Cheat Sheet (MFA) .  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Avoid requiring periodic password changes; instead, encourage users to pick strong passwor".
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
+- Failure to utilize TLS or other strong transport for authenticated pages after login enables an attacker to view the unencrypted session ID and compromise the user's authenticated session.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Failure to utilize TLS or other strong transport for authenticated pages after login enabl".
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
+- Ideally, User IDs should be randomly generated to prevent the creation of predictable or sequential IDs, which could pose a security risk, especially in systems where User IDs might be exposed or inferred from external sources.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Ideally, User IDs should be randomly generated to prevent the creation of predictable or s".
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
+- In return, the response time will be different for the same error, allowing the attacker to differentiate between a wrong username and a wrong password.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In return, the response time will be different for the same error, allowing the attacker t".
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://netlas.io/blog/weaponized_rmm/>
+- Incorrectly implemented error messages in the case of authentication functionality can be used for the purposes of user ID and password enumeration.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Incorrectly implemented error messages in the case of authentication functionality can be ".
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
+- Indeed, depending on the implementation, the processing time can be significantly different according to the case (success vs failure) allowing an attacker to mount a time-based attack (delta of some seconds for example).  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Indeed, depending on the implementation, the processing time can be significantly differen".
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
+- Regarding the user enumeration itself, protection against brute-force attacks is also effective because it prevents an attacker from applying the enumeration at scale.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Regarding the user enumeration itself, protection against brute-force attacks is also effe".
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
 - Remote monitoring and management agents control a host as if local, inheriting the user or software permissions of the session they run in, so an RMM console is a privileged interface whose exposure is governed by its own authentication.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the RMM management interface is reachable only from an authorized administrative segment and enforces multi-factor authentication, then console compromise requires a pre-existing privileged foothold and the exposure is correspondingly reduced.
   - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
+- Screening passwords against blocklists helps prevent users from selecting passwords that are commonly used or already known to attackers, as recommended by NIST SP 800-63B – Passwords .  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Screening passwords against blocklists helps prevent users from selecting passwords that a".
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://netlas.io/blog/weaponized_rmm/>
+- The application may return a different HTTP Error code depending on the authentication attempt response.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The application may return a different HTTP Error code depending on the authentication att".
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://netlas.io/blog/weaponized_rmm/>
+- The counter of failed logins should be associated with the account itself, rather than the source IP address, in order to prevent an attacker from making login attempts from a large number of different IP addresses.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The counter of failed logins should be associated with the account itself, rather than the".
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
+- The objective is to prevent the creation of a discrepancy factor , allowing an attacker to mount a user enumeration action against the application.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The objective is to prevent the creation of a discrepancy factor , allowing an attacker to".
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://netlas.io/blog/weaponized_rmm/>
+- While UAF focuses on passwordless authentication, U2F allows the addition of a second factor to existing password-based authentication.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "While UAF focuses on passwordless authentication, U2F allows the addition of a second fact".
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://netlas.io/blog/weaponized_rmm/>
+- While this technique can prevent the user from having to type a password (thus protecting against an average keylogger from stealing it), it is still considered a good idea to consider using both a password and TLS client authentication combined.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "While this technique can prevent the user from having to type a password (thus protecting ".
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
 
 ## Tests
 
```

## 2026-10-31 06:41 — 27 diff lines
- items: 22 (supported 4), FP rules 3, chains 1, state mature

```diff
--- exposed_rmm@current
+++ exposed_rmm@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 22 items, 6 supported, 4 FP rules, 1 chains
+> evidence: 22 items, 4 supported, 3 FP rules, 1 chains
 > maturity: **mature**
 
 RMM agents are installed to bypass network controls, so their reachability and credential handling determine their risk.
@@ -80,13 +80,13 @@
 
 ## Tests
 
-- To decide this case, observe: Discard when the report rests on the tool being present and running: the joint advisory describes abuse of legitimate RMM software, and RMM agents are persistent by design, so installation alone cannot distinguish an administrator's tool from an attacker's.  _(merged 1 duplicate row(s))_
+- To decide this case, observe: Discard when the report rests on the tool being present and running: the joint advisory describes abuse of legitimate RMM software, and RMM agents are persistent by design, so installation alone cannot distinguish an administrator's tool from an attacker's.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (exposed_rmm.fprule.presence_is_not_compromise) states the full boundary.
   - Sources: <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a> · <https://netlas.io/blog/weaponized_rmm/>
 
 ## False-positive rules (when to reject it)
 
-- A legitimately installed RMM agent on a host is not compromise; discard the finding when no unauthorised deployment was shown.  _(merged 1 duplicate row(s))_
+- A legitimately installed RMM agent on a host is not compromise; discard the finding when no unauthorised deployment was shown.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Would be wrong where the installed agent version is one of the known-vulnerable builds and is internet-reachable, since that is an exposure in itself.
   - Sources: <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a> · <https://netlas.io/blog/weaponized_rmm/>
 - An internet-exposed ScreenConnect instance is only exploitable below 23.9.8; a patched instance with MFA is not a finding.  _(merged 1 duplicate row(s))_
```

## 2026-11-02 23:13 — 11 diff lines
- items: 22 (supported 4), FP rules 3, chains 1, state mature

```diff
--- exposed_rmm@current
+++ exposed_rmm@new
@@ -122,7 +122,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/network/infrastructure/exposed_rmm/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id exposed_rmm`
+Full class document: `skills/network/infrastructure/exposed_rmm/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id exposed_rmm`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 22 (supported 4), FP rules 3, chains 1, state mature

```diff
--- exposed_rmm@current
+++ exposed_rmm@new
@@ -5,7 +5,8 @@
 
 # Remote Monitoring and Management Abuse — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 00:40 — 30 diff lines
- items: 23 (supported 5), FP rules 3, chains 1, state mature

```diff
--- exposed_rmm@current
+++ exposed_rmm@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 22 items, 4 supported, 3 FP rules, 1 chains
+> evidence: 23 items, 5 supported, 3 FP rules, 1 chains
 > maturity: **mature**
 
 RMM agents are installed to bypass network controls, so their reachability and credential handling determine their risk.
@@ -31,11 +31,17 @@
   - **Disproof:** If the RMM management interface is reachable only from an authorized administrative segment and enforces multi-factor authentication, then console compromise requires a pre-existing privileged foothold and the exposure is correspondingly reduced.
   - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
 
+## Tests
+
+- An RMM exposure test verifies a remote monitoring and management agent by comparing an external ScreenConnect or AnyDesk probe response against a baseline with no RMM agent listening.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a legitimate internal RMM deployment from an internet-exposed RMM agent.
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
+
 ## False-positive rules (when to reject it)
 
 - An internet-exposed ScreenConnect instance is only exploitable below 23.9.8; a patched instance with MFA is not a finding.  _(merged 1 duplicate row(s))_
   - **Disproof:** Would be wrong where an unpatched build sits behind an MFA-enforced control plane, since the bypass then needs the second factor.
-  - Sources: <https://netlas.io/blog/weaponized_rmm/> · <https://www.rapid7.com/blog/post/2024/02/20/etr-high-risk-vulnerabilities-in-connectwise-screenconnect/>
+  - Sources: <https://www.rapid7.com/blog/post/2024/02/20/etr-high-risk-vulnerabilities-in-connectwise-screenconnect/> · <https://netlas.io/blog/weaponized_rmm/>
 - Finding an RMM or remote-management agent running on a host is not an exposed-RMM finding unless the management listener is reachable from an untrusted network, because software installed by the defender's own deployment is the normal case and the exposure lives at the network edge.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the management port answers a handshake from an untrusted network, the agent is genuinely exposed and this rule does not apply; conversely a host whose agent is installed, running, and management-tenant-enrolled but whose listener is not reachable is a false positive for this class.
   - Sources: <https://www.microsoft.com/en-us/security/blog/2026/09/29/phishing-abuses-rmm-tools-persistent-access/> · <https://www.tenable.com/blog/using-the-service-location-protocol-slp-to-find-exposed-management-interfaces>
```

## 2026-11-04 00:46 — 24 diff lines
- items: 23 (supported 5), FP rules 5, chains 1, state mature

```diff
--- exposed_rmm@current
+++ exposed_rmm@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 23 items, 5 supported, 3 FP rules, 1 chains
+> evidence: 23 items, 5 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 RMM agents are installed to bypass network controls, so their reachability and credential handling determine their risk.
@@ -51,6 +51,12 @@
 - **An installed remote monitoring and management agent on a workstation is evidence of compromise.**
   - Killed by: The install timestamp falls inside the approved deployment window, the binary matches the vendor-signed package in the software distribution system, and no management listener answered from outside the corporate network; the agent was deployed, not implanted.
   - Rule: An RMM agent's presence is a deployment fact, not a finding. Report it only when install time or signing identity departs from the deployment record, or when a management interface answers from a network that policy forbids.
+- **An RMM agent on a host proves remote access is exposed**
+  - Killed by: the unauthenticated connection was rejected and no session was established, so the agent did not expose remote access
+  - Rule: an RMM agent's presence is not exposed access; require an unauthenticated or low-privilege RMM session to actually be established
+- **An RMM port open to the network proves the host can be taken over**
+  - Killed by: the invalid-credential attempt was rejected and no desktop or shell was reached, so the open port did not yield takeover
+  - Rule: an open RMM port is not takeover; require a session that actually reaches a desktop or shell before reporting exposed RMM
 
 ## Chains to
 
```

## 2026-11-04 01:03 — 27 diff lines
- items: 25 (supported 7), FP rules 5, chains 1, state mature

```diff
--- exposed_rmm@current
+++ exposed_rmm@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 23 items, 5 supported, 5 FP rules, 1 chains
+> evidence: 25 items, 7 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 RMM agents are installed to bypass network controls, so their reachability and credential handling determine their risk.
@@ -45,6 +45,15 @@
 - Finding an RMM or remote-management agent running on a host is not an exposed-RMM finding unless the management listener is reachable from an untrusted network, because software installed by the defender's own deployment is the normal case and the exposure lives at the network edge.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the management port answers a handshake from an untrusted network, the agent is genuinely exposed and this rule does not apply; conversely a host whose agent is installed, running, and management-tenant-enrolled but whose listener is not reachable is a false positive for this class.
   - Sources: <https://www.microsoft.com/en-us/security/blog/2026/09/29/phishing-abuses-rmm-tools-persistent-access/> · <https://www.tenable.com/blog/using-the-service-location-protocol-slp-to-find-exposed-management-interfaces>
+
+## Variants
+
+- An exposed RMM variant installs a legitimate remote access tool after compromise, so the tool establishes an interactive remote desktop session with the target system as an alternate communications channel.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so installation is blocked and no session is established, matching the baseline, showing remote access tools cannot be installed.
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.teamviewer.com/en/download/>
+- An exposed RMM variant uses a remote access tool as a reverse connection, so the tool connects back to an adversary-controlled system even when inbound connections to the host are blocked.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the reverse connection is blocked and matches the filtered baseline, showing the tool cannot reach an adversary system.
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.teamviewer.com/en/download/>
 
 ## Rejected before you report
 
```

## 2026-11-04 03:04 — 62 diff lines
- items: 33 (supported 15), FP rules 7, chains 1, state mature

```diff
--- exposed_rmm@current
+++ exposed_rmm@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 25 items, 7 supported, 5 FP rules, 1 chains
+> evidence: 33 items, 15 supported, 7 FP rules, 1 chains
 > maturity: **mature**
 
 RMM agents are installed to bypass network controls, so their reachability and credential handling determine their risk.
@@ -36,6 +36,21 @@
 - An RMM exposure test verifies a remote monitoring and management agent by comparing an external ScreenConnect or AnyDesk probe response against a baseline with no RMM agent listening.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a legitimate internal RMM deployment from an internet-exposed RMM agent.
   - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
+- An RMM test verifies TeamViewer or AnyDesk reachability by comparing an agent handshake against a baseline handshake without an agent present.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request shows the same an agent handshake without an agent present and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
+- An RMM test verifies a ScreenConnect listener by comparing a remote session probe against a baseline probe of a closed listener port.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request shows the same a remote session on the listener port and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
+- An RMM test verifies a remote management tool is exposed by comparing a management session offer against a baseline closed management port.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request shows the same a management session offer on the target port and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
+- An RMM test verifies an exposed remote monitoring agent by comparing an external agent probe against a baseline probe of a non-agent banner.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request shows the same an agent banner that differs from the baseline and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
+- An RMM test verifies attended access authentication by comparing an access code prompt against a baseline free remote support session.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request shows the same authenticated remote support access without a code and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
 
 ## False-positive rules (when to reject it)
 
@@ -48,6 +63,15 @@
 
 ## Variants
 
+- An RMM variant abuses a ScreenConnect session to pivot into a managed host without a local prompt.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
+- An RMM variant installs a remote access tool after compromise and maintains persistent remote support access.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
+- An RMM variant opens a reverse connection from a compromised host to an attacker controlled remote access tool.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
 - An exposed RMM variant installs a legitimate remote access tool after compromise, so the tool establishes an interactive remote desktop session with the target system as an alternate communications channel.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so installation is blocked and no session is established, matching the baseline, showing remote access tools cannot be installed.
   - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.teamviewer.com/en/download/>
@@ -66,6 +90,12 @@
 - **An RMM port open to the network proves the host can be taken over**
   - Killed by: the invalid-credential attempt was rejected and no desktop or shell was reached, so the open port did not yield takeover
   - Rule: an open RMM port is not takeover; require a session that actually reaches a desktop or shell before reporting exposed RMM
+- **Finding an RMM or remote-management agent running on a host is not an exposed-RMM finding unless the management listener is reachable from an untrusted network, because software installed by the defender's own deployment is the normal case and the exposure lives at the network edge.**
+  - Killed by: If the management port answers a handshake from an untrusted network, the agent is genuinely exposed and this rule does not apply; conversely a host whose agent is installed, running, and management-tenant-enrolled but whose listener is not reachable is a false positive for this class.
+  - Rule: Finding an RMM or remote-management agent running on a host is not an exposed-RMM finding unless the management listener is reachable from an untrusted network, because software installed by the defender's own deployment is the normal case and the exposure lives at the network edge.
+- **An internet-exposed ScreenConnect instance is only exploitable below 23.9.8; a patched instance with MFA is not a finding.**
+  - Killed by: Would be wrong where an unpatched build sits behind an MFA-enforced control plane, since the bypass then needs the second factor.
+  - Rule: An internet-exposed ScreenConnect instance is only exploitable below 23.9.8; a patched instance with MFA is not a finding.
 
 ## Chains to
 
```

## 2026-11-05 02:06 — 11 diff lines
- items: 17 (supported 15), FP rules 7, chains 1, state mature

```diff
--- exposed_rmm@current
+++ exposed_rmm@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 33 items, 15 supported, 7 FP rules, 1 chains
+> evidence: 17 items, 15 supported, 7 FP rules, 1 chains
 > maturity: **mature**
 
 RMM agents are installed to bypass network controls, so their reachability and credential handling determine their risk.
```

## 2026-11-05 06:56 — 27 diff lines
- items: 17 (supported 17), FP rules 8, chains 1, state mature

```diff
--- exposed_rmm@current
+++ exposed_rmm@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 17 items, 15 supported, 7 FP rules, 1 chains
+> evidence: 17 items, 17 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 RMM agents are installed to bypass network controls, so their reachability and credential handling determine their risk.
@@ -51,9 +51,15 @@
 - An RMM test verifies attended access authentication by comparing an access code prompt against a baseline free remote support session.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline request shows the same authenticated remote support access without a code and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
   - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
+- To decide this case, observe: Discard when the report rests on the tool being present and running: the joint advisory describes abuse of legitimate RMM software, and RMM agents are persistent by design, so installation alone cannot distinguish an administrator's tool from an attacker's.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (exposed_rmm.fprule.presence_is_not_compromise) states the full boundary.
+  - Sources: <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a> · <https://netlas.io/blog/weaponized_rmm/>
 
 ## False-positive rules (when to reject it)
 
+- A legitimately installed RMM agent on a host is not compromise; discard the finding when no unauthorised deployment was shown.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Would be wrong where the installed agent version is one of the known-vulnerable builds and is internet-reachable, since that is an exposure in itself.
+  - Sources: <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a> · <https://netlas.io/blog/weaponized_rmm/>
 - An internet-exposed ScreenConnect instance is only exploitable below 23.9.8; a patched instance with MFA is not a finding.  _(merged 1 duplicate row(s))_
   - **Disproof:** Would be wrong where an unpatched build sits behind an MFA-enforced control plane, since the bypass then needs the second factor.
   - Sources: <https://www.rapid7.com/blog/post/2024/02/20/etr-high-risk-vulnerabilities-in-connectwise-screenconnect/> · <https://netlas.io/blog/weaponized_rmm/>
```

## 2026-11-29 04:15 — 11 diff lines
- items: 17 (supported 17), FP rules 8, chains 1, state mature

```diff
--- exposed_rmm@current
+++ exposed_rmm@new
@@ -1,6 +1,8 @@
 ---
 name: exposed_rmm-hunting
 description: Use when hunting Remote Monitoring and Management Abuse in a net target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
