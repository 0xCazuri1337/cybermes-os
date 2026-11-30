# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-10-02 15:57 — 1 diff lines
- items: 16 (supported 16), FP rules 2, chains 1, state mature

```diff
(initial generation, 2026-10-02)
```

## 2026-10-02 16:07 — 8 diff lines
- items: 16 (supported 16), FP rules 2, chains 1, state mature

```diff
--- service_enumeration_detail@current
+++ service_enumeration_detail@new
@@ -73,4 +73,4 @@
   - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
 
 ---
-Full class document: `domains/network/infrastructure/service_enumeration_detail/EVIDENCE.md` · retrieve more with `python -m wks.cli search "<query>" --class-id service_enumeration_detail`
+Full class document: `domains/network/infrastructure/service_enumeration_detail/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id service_enumeration_detail`
```

## 2026-10-02 19:37 — 60 diff lines
- items: 5 (supported 3), FP rules 2, chains 1, state researching
- still missing: items, supported_items

```diff
--- service_enumeration_detail@current
+++ service_enumeration_detail@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-16 · OWASP —
-> evidence: 16 items, 16 supported, 2 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 5 items, 3 supported, 2 FP rules, 1 chains
+> maturity: **researching** — missing: items, supported_items
 
 A service's own configuration — signing, binding, authentication method — determines whether its protocol weaknesses are reachable.
 
@@ -20,44 +20,11 @@
 
 ## Techniques (what to change)
 
-- As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As a result, it is imperative that organizations implement exposure management, which is t".
-  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- Avoid requiring periodic password changes; instead, encourage users to pick strong passwords and enable Multifactor Authentication Cheat Sheet (MFA) .
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Avoid requiring periodic password changes; instead, encourage users to pick strong passwor".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- Failure to utilize TLS or other strong transport for authenticated pages after login enables an attacker to view the unencrypted session ID and compromise the user's authenticated session.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Failure to utilize TLS or other strong transport for authenticated pages after login enabl".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- When designing an account lockout system, care must be taken to prevent it from being used to cause a denial of service by locking out other users' accounts.
+- When designing an account lockout system, care must be taken to prevent it from being used to cause a denial of service by locking out other users' accounts. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "When designing an account lockout system, care must be taken to prevent it from being used".
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- Failure to utilize TLS or other strong transport for the login page allows an attacker to modify the login form action, causing the user's credentials to be posted to an arbitrary location.
+- Failure to utilize TLS or other strong transport for the login page allows an attacker to modify the login form action, causing the user's credentials to be posted to an arbitrary location. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Failure to utilize TLS or other strong transport for the login page allows an attacker to ".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As a result, it is imperative that organizations implement exposure management, which is t".
-  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- A feature of more advanced applications is the ability to require different authentication stages depending on various environmental and contextual attributes (including but not limited to, the sensitivity of the data for which access is being requested, time of day, user location, IP address, or device fingerprint).
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "A feature of more advanced applications is the ability to require different authentication".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- Screening passwords against blocklists helps prevent users from selecting passwords that are commonly used or already known to attackers, as recommended by NIST SP 800-63B – Passwords .
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Screening passwords against blocklists helps prevent users from selecting passwords that a".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- The application may return a different HTTP Error code depending on the authentication attempt response.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The application may return a different HTTP Error code depending on the authentication att".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- The objective is to prevent the creation of a discrepancy factor , allowing an attacker to mount a user enumeration action against the application.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The objective is to prevent the creation of a discrepancy factor , allowing an attacker to".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- This section outlines when and how to trigger re-authentication to protect users and prevent unauthorized access.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This section outlines when and how to trigger re-authentication to protect users and preve".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- Additionally, if the client is behind an enterprise proxy that performs SSL/TLS decryption, this will break certificate authentication unless the site is allowed on the proxy.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Additionally, if the client is behind an enterprise proxy that performs SSL/TLS decryption".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- In return, the response time will be different for the same error, allowing the attacker to differentiate between a wrong username and a wrong password.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In return, the response time will be different for the same error, allowing the attacker t".
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
 - Whether a service's protocol weaknesses are reachable is decided by that service's own configuration — signing requirements, binding, authentication method and lockout policy — so service identification must be followed by configuration assessment before any weakness is asserted.
   - **Disproof:** If the service enforces signing and strong authentication with lockout applied, then the protocol weaknesses that enumeration would suggest are not reachable and the class yields no finding for that service.
```

## 2026-10-03 01:46 — 28 diff lines
- items: 7 (supported 5), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- service_enumeration_detail@current
+++ service_enumeration_detail@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-16 · OWASP —
-> evidence: 5 items, 3 supported, 2 FP rules, 1 chains
-> maturity: **researching** — missing: items, supported_items
+> evidence: 7 items, 5 supported, 2 FP rules, 1 chains
+> maturity: **researching** — missing: items
 
 A service's own configuration — signing, binding, authentication method — determines whether its protocol weaknesses are reachable.
 
@@ -39,5 +39,14 @@
   - **Disproof:** The disclosed version maps to a published CVE with a working exploit path, or the banner itself carries a credential or internal hostname that was not already known to the assessment scope - in which case the disclosure is materially different from a routine version string.
   - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
 
+## Evidence requirements
+
+- A convincing observation for this class is: The observable that triggers this false positive is a TCP banner that reveals the service name and version, escalated from information disclosure into an access-control or authentication finding.
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (service_enumeration_detail.fp_rule.banner_version_disclosure_is_information_not_control_failure) states the full boundary.
+  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited.
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (service_enumeration_detail.fp_rule.auto.derived) states the full boundary.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
+
 ---
 Full class document: `domains/network/infrastructure/service_enumeration_detail/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id service_enumeration_detail`
```

## 2026-10-04 00:43 — 64 diff lines
- items: 7 (supported 5), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- service_enumeration_detail@current
+++ service_enumeration_detail@new
@@ -20,33 +20,48 @@
 
 ## Techniques (what to change)
 
-- When designing an account lockout system, care must be taken to prevent it from being used to cause a denial of service by locking out other users' accounts. _(unverified)_
+- Failure to utilize TLS or other strong transport for the login page allows an attacker to modify the login form action, causing the user's credentials to be posted to an arbitrary location.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Failure to utilize TLS or other strong transport for the login page allows an attacker to ".
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
+- When designing an account lockout system, care must be taken to prevent it from being used to cause a denial of service by locking out other users' accounts.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "When designing an account lockout system, care must be taken to prevent it from being used".
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- Failure to utilize TLS or other strong transport for the login page allows an attacker to modify the login form action, causing the user's credentials to be posted to an arbitrary location. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Failure to utilize TLS or other strong transport for the login page allows an attacker to ".
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- Whether a service's protocol weaknesses are reachable is decided by that service's own configuration — signing requirements, binding, authentication method and lockout policy — so service identification must be followed by configuration assessment before any weakness is asserted.
+- Whether a service's protocol weaknesses are reachable is decided by that service's own configuration — signing requirements, binding, authentication method and lockout policy — so service identification must be followed by configuration assessment before any weakness is asserted.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the service enforces signing and strong authentication with lockout applied, then the protocol weaknesses that enumeration would suggest are not reachable and the class yields no finding for that service.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
 
 ## False-positive rules (when to reject it)
 
-- Reject a service_enumeration_detail finding until it is distinguished from the adjacent behaviour this class also covers. "Whether a service's protocol weaknesses are reachable is decided by that service's own configuration — signing requirements, binding, authentication method and lockout policy — so service identification must be followed by configuration..." and "As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+- A TCP banner that reveals the service name and version is information disclosure and is not an authorization bypass, an authentication weakness, or a remote-code-execution finding; file it under information disclosure only, and only when the version actually maps to a known-vulnerable build.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The disclosed version maps to a published CVE with a working exploit path, or the banner itself carries a credential or internal hostname that was not already known to the assessment scope - in which case the disclosure is materially different from a routine version string.
+  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
+- Reject a service_enumeration_detail finding until it is distinguished from the adjacent behaviour this class also covers. "Whether a service's protocol weaknesses are reachable is decided by that service's own configuration — signing requirements, binding, authentication method and lockout policy — so service identification must be followed by configuration..." and "As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "As a result, it is imperative that organizations implement exposure ma" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
-- A TCP banner that reveals the service name and version is information disclosure and is not an authorization bypass, an authentication weakness, or a remote-code-execution finding; file it under information disclosure only, and only when the version actually maps to a known-vulnerable build.
-  - **Disproof:** The disclosed version maps to a published CVE with a working exploit path, or the banner itself carries a credential or internal hostname that was not already known to the assessment scope - in which case the disclosure is materially different from a routine version string.
-  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
 
 ## Evidence requirements
 
-- A convincing observation for this class is: The observable that triggers this false positive is a TCP banner that reveals the service name and version, escalated from information disclosure into an access-control or authentication finding.
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (service_enumeration_detail.fp_rule.auto.derived) states the full boundary.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
+- A convincing observation for this class is: The observable that triggers this false positive is a TCP banner that reveals the service name and version, escalated from information disclosure into an access-control or authentication finding.  _(merged 1 duplicate row(s))_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (service_enumeration_detail.fp_rule.banner_version_disclosure_is_information_not_control_failure) states the full boundary.
   - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited.
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (service_enumeration_detail.fp_rule.auto.derived) states the full boundary.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
 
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
 Full class document: `domains/network/infrastructure/service_enumeration_detail/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id service_enumeration_detail`
```

## 2026-10-04 19:46 — 9 diff lines
- items: 7 (supported 5), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- service_enumeration_detail@current
+++ service_enumeration_detail@new
@@ -65,6 +65,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/network/infrastructure/service_enumeration_detail/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id service_enumeration_detail`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-04 21:29 — 22 diff lines
- items: 7 (supported 6), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- service_enumeration_detail@current
+++ service_enumeration_detail@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-16 · OWASP —
-> evidence: 7 items, 5 supported, 2 FP rules, 1 chains
+> evidence: 7 items, 6 supported, 2 FP rules, 1 chains
 > maturity: **researching** — missing: items
 
 A service's own configuration — signing, binding, authentication method — determines whether its protocol weaknesses are reachable.
@@ -20,8 +20,8 @@
 
 ## Techniques (what to change)
 
-- Failure to utilize TLS or other strong transport for the login page allows an attacker to modify the login form action, causing the user's credentials to be posted to an arbitrary location.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Failure to utilize TLS or other strong transport for the login page allows an attacker to ".
+- Failure to utilize TLS or other strong transport for the login page allows an attacker to modify the login form action, causing the user's credentials to be posted to an arbitrary location.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Failure to utilize TLS or other strong transport for the login page allows an at”) does not occur under a test that isolates that control.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
 - When designing an account lockout system, care must be taken to prevent it from being used to cause a denial of service by locking out other users' accounts.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "When designing an account lockout system, care must be taken to prevent it from being used".
```

## 2026-10-29 14:12 — 50 diff lines
- items: 14 (supported 6), FP rules 2, chains 1, state mature

```diff
--- service_enumeration_detail@current
+++ service_enumeration_detail@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-16 · OWASP —
-> evidence: 7 items, 6 supported, 2 FP rules, 1 chains
-> maturity: **researching** — missing: items
+> evidence: 14 items, 6 supported, 2 FP rules, 1 chains
+> maturity: **mature**
 
 A service's own configuration — signing, binding, authentication method — determines whether its protocol weaknesses are reachable.
 
@@ -20,15 +20,36 @@
 
 ## Techniques (what to change)
 
+- Alternatively, a single sign-on solution may authenticate the user and allow them to remain logged in for a day but require a reauthentication if they try to access their profile page.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Alternatively, a single sign-on solution may authenticate the user and allow them to remai".
+  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
 - Failure to utilize TLS or other strong transport for the login page allows an attacker to modify the login form action, causing the user's credentials to be posted to an arbitrary location.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Failure to utilize TLS or other strong transport for the login page allows an at”) does not occur under a test that isolates that control.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
+- Incorrectly implemented error messages in the case of authentication functionality can be used for the purposes of user ID and password enumeration.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Incorrectly implemented error messages in the case of authentication functionality can be ".
+  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
+- Indeed, depending on the implementation, the processing time can be significantly different according to the case (success vs failure) allowing an attacker to mount a time-based attack (delta of some seconds for example).  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Indeed, depending on the implementation, the processing time can be significantly differen".
+  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
+- Regarding the user enumeration itself, protection against brute-force attacks is also effective because it prevents an attacker from applying the enumeration at scale.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Regarding the user enumeration itself, protection against brute-force attacks is also effe".
+  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
+- The counter of failed logins should be associated with the account itself, rather than the source IP address, in order to prevent an attacker from making login attempts from a large number of different IP addresses.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The counter of failed logins should be associated with the account itself, rather than the".
+  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
 - When designing an account lockout system, care must be taken to prevent it from being used to cause a denial of service by locking out other users' accounts.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "When designing an account lockout system, care must be taken to prevent it from being used".
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
 - Whether a service's protocol weaknesses are reachable is decided by that service's own configuration — signing requirements, binding, authentication method and lockout policy — so service identification must be followed by configuration assessment before any weakness is asserted.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the service enforces signing and strong authentication with lockout applied, then the protocol weaknesses that enumeration would suggest are not reachable and the class yields no finding for that service.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
+- While UAF focuses on passwordless authentication, U2F allows the addition of a second factor to existing password-based authentication.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "While UAF focuses on passwordless authentication, U2F allows the addition of a second fact".
+  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
+- While this technique can prevent the user from having to type a password (thus protecting against an average keylogger from stealing it), it is still considered a good idea to consider using both a password and TLS client authentication combined.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "While this technique can prevent the user from having to type a password (thus protecting ".
+  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
 
 ## False-positive rules (when to reject it)
 
```

## 2026-10-31 06:41 — 55 diff lines
- items: 14 (supported 0), FP rules 0, chains 1, state researching
- still missing: supported_items, fp_rules

```diff
--- service_enumeration_detail@current
+++ service_enumeration_detail@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-16 · OWASP —
-> evidence: 14 items, 6 supported, 2 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 14 items, 0 supported, 0 FP rules, 1 chains
+> maturity: **researching** — missing: supported_items, fp_rules
 
 A service's own configuration — signing, binding, authentication method — determines whether its protocol weaknesses are reachable.
 
@@ -23,7 +23,7 @@
 - Alternatively, a single sign-on solution may authenticate the user and allow them to remain logged in for a day but require a reauthentication if they try to access their profile page.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Alternatively, a single sign-on solution may authenticate the user and allow them to remai".
   - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
-- Failure to utilize TLS or other strong transport for the login page allows an attacker to modify the login form action, causing the user's credentials to be posted to an arbitrary location.  _(merged 1 duplicate row(s))_
+- Failure to utilize TLS or other strong transport for the login page allows an attacker to modify the login form action, causing the user's credentials to be posted to an arbitrary location.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Failure to utilize TLS or other strong transport for the login page allows an at”) does not occur under a test that isolates that control.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
 - Incorrectly implemented error messages in the case of authentication functionality can be used for the purposes of user ID and password enumeration.  _(merged 1 duplicate row(s))_ _(unverified)_
@@ -41,7 +41,7 @@
 - When designing an account lockout system, care must be taken to prevent it from being used to cause a denial of service by locking out other users' accounts.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "When designing an account lockout system, care must be taken to prevent it from being used".
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- Whether a service's protocol weaknesses are reachable is decided by that service's own configuration — signing requirements, binding, authentication method and lockout policy — so service identification must be followed by configuration assessment before any weakness is asserted.  _(merged 1 duplicate row(s))_
+- Whether a service's protocol weaknesses are reachable is decided by that service's own configuration — signing requirements, binding, authentication method and lockout policy — so service identification must be followed by configuration assessment before any weakness is asserted.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** If the service enforces signing and strong authentication with lockout applied, then the protocol weaknesses that enumeration would suggest are not reachable and the class yields no finding for that service.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
 - While UAF focuses on passwordless authentication, U2F allows the addition of a second factor to existing password-based authentication.  _(merged 1 duplicate row(s))_ _(unverified)_
@@ -53,19 +53,19 @@
 
 ## False-positive rules (when to reject it)
 
-- A TCP banner that reveals the service name and version is information disclosure and is not an authorization bypass, an authentication weakness, or a remote-code-execution finding; file it under information disclosure only, and only when the version actually maps to a known-vulnerable build.  _(merged 1 duplicate row(s))_
+- A TCP banner that reveals the service name and version is information disclosure and is not an authorization bypass, an authentication weakness, or a remote-code-execution finding; file it under information disclosure only, and only when the version actually maps to a known-vulnerable build.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** The disclosed version maps to a published CVE with a working exploit path, or the banner itself carries a credential or internal hostname that was not already known to the assessment scope - in which case the disclosure is materially different from a routine version string.
   - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- Reject a service_enumeration_detail finding until it is distinguished from the adjacent behaviour this class also covers. "Whether a service's protocol weaknesses are reachable is decided by that service's own configuration — signing requirements, binding, authentication method and lockout policy — so service identification must be followed by configuration..." and "As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+- Reject a service_enumeration_detail finding until it is distinguished from the adjacent behaviour this class also covers. "Whether a service's protocol weaknesses are reachable is decided by that service's own configuration — signing requirements, binding, authentication method and lockout policy — so service identification must be followed by configuration..." and "As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "As a result, it is imperative that organizations implement exposure ma" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
 
 ## Evidence requirements
 
-- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited.  _(merged 1 duplicate row(s))_
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (service_enumeration_detail.fp_rule.auto.derived) states the full boundary.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
-- A convincing observation for this class is: The observable that triggers this false positive is a TCP banner that reveals the service name and version, escalated from information disclosure into an access-control or authentication finding.  _(merged 1 duplicate row(s))_
+- A convincing observation for this class is: The observable that triggers this false positive is a TCP banner that reveals the service name and version, escalated from information disclosure into an access-control or authentication finding.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (service_enumeration_detail.fp_rule.banner_version_disclosure_is_information_not_control_failure) states the full boundary.
   - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
 
```

## 2026-11-02 23:13 — 11 diff lines
- items: 14 (supported 0), FP rules 0, chains 1, state researching
- still missing: supported_items, fp_rules

```diff
--- service_enumeration_detail@current
+++ service_enumeration_detail@new
@@ -85,7 +85,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/network/infrastructure/service_enumeration_detail/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id service_enumeration_detail`
+Full class document: `skills/network/infrastructure/service_enumeration_detail/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id service_enumeration_detail`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 14 (supported 0), FP rules 0, chains 1, state researching
- still missing: supported_items, fp_rules

```diff
--- service_enumeration_detail@current
+++ service_enumeration_detail@new
@@ -5,7 +5,8 @@
 
 # Service-Specific Configuration Assessment — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 00:40 — 39 diff lines
- items: 18 (supported 4), FP rules 0, chains 1, state researching
- still missing: fp_rules

```diff
--- service_enumeration_detail@current
+++ service_enumeration_detail@new
@@ -11,13 +11,34 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-16 · OWASP —
-> evidence: 14 items, 0 supported, 0 FP rules, 1 chains
-> maturity: **researching** — missing: supported_items, fp_rules
+> evidence: 18 items, 4 supported, 0 FP rules, 1 chains
+> maturity: **researching** — missing: fp_rules
 
 A service's own configuration — signing, binding, authentication method — determines whether its protocol weaknesses are reachable.
 
 **Also called:** service configuration, configuration assessment, service hardening, protocol configuration, misconfigured service
 
+
+## Recon signals (where to look)
+
+- An anonymous access signal in the service configuration is verified by comparing an anonymous session response against an authenticated baseline that requires credentials.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates anonymous access as a signal from a service that requires authentication.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
+
+## Techniques (what to change)
+
+- A default service configuration technique verifies permissive configuration by comparing the default install response against a hardened policy baseline.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a default configuration from a hardened service policy.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc6335.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights>
+- A service banner version technique verifies version disclosure by comparing the banner version response against a baseline service that suppresses its version.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a generic banner from a version disclosure that enables targeted exploitation.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc6335.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights>
+
+## Tests
+
+- A service configuration test verifies detailed service enumeration by comparing the service banner version and patch level against a baseline service with a hardened configuration and no version disclosure.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a listening service from a detailed configuration disclosure that identifies the exact version.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
 
 
 ## Hunt procedure
```

## 2026-11-04 00:46 — 29 diff lines
- items: 18 (supported 4), FP rules 2, chains 1, state mature

```diff
--- service_enumeration_detail@current
+++ service_enumeration_detail@new
@@ -11,8 +11,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-16 · OWASP —
-> evidence: 18 items, 4 supported, 0 FP rules, 1 chains
-> maturity: **researching** — missing: fp_rules
+> evidence: 18 items, 4 supported, 2 FP rules, 1 chains
+> maturity: **mature**
 
 A service's own configuration — signing, binding, authentication method — determines whether its protocol weaknesses are reachable.
 
@@ -40,6 +40,15 @@
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a listening service from a detailed configuration disclosure that identifies the exact version.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
 
+## Rejected before you report
+
+- **A service that allows anonymous access proves it is misconfigured**
+  - Killed by: the anonymous session could read only the public help text and no configuration or data, so anonymous access exposed nothing sensitive
+  - Rule: anonymous access is not misconfiguration until it exposes data or control beyond the public surface; compare anonymous and authenticated views
+- **A default banner proves default credentials will work**
+  - Killed by: the default credential was rejected and the service required a changed credential, so the banner did not imply working defaults
+  - Rule: a default banner is not a working default credential; require the default credential to actually authenticate before reporting
+
 
 ## Hunt procedure
 
```

## 2026-11-04 01:56 — 70 diff lines
- items: 26 (supported 12), FP rules 3, chains 1, state mature

```diff
--- service_enumeration_detail@current
+++ service_enumeration_detail@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-16 · OWASP —
-> evidence: 18 items, 4 supported, 2 FP rules, 1 chains
+> evidence: 26 items, 12 supported, 3 FP rules, 1 chains
 > maturity: **mature**
 
 A service's own configuration — signing, binding, authentication method — determines whether its protocol weaknesses are reachable.
@@ -19,10 +19,19 @@
 **Also called:** service configuration, configuration assessment, service hardening, protocol configuration, misconfigured service
 
 
+## Prerequisites (do not start without these)
+
+- No exposed-service claim is valid until the documented service inventory is recorded, because a port answering with its documented banner is inventory, not exposure.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every answering port is in the documented inventory with its expected response; then the enumeration found no undocumented service.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
+
 ## Recon signals (where to look)
 
 - An anonymous access signal in the service configuration is verified by comparing an anonymous session response against an authenticated baseline that requires credentials.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates anonymous access as a signal from a service that requires authentication.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
+- Sequential destination IP probing within a time window is the signal of network service discovery, because ordinary traffic does not sweep addresses in order.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the sequential connections originate from a documented monitoring or inventory host; then the pattern is administration, not discovery.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
 
 ## Techniques (what to change)
@@ -33,11 +42,38 @@
 - A service banner version technique verifies version disclosure by comparing the banner version response against a baseline service that suppresses its version.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a generic banner from a version disclosure that enables targeted exploitation.
   - Sources: <https://www.rfc-editor.org/rfc/rfc6335.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights>
+- Port, vulnerability and wordlist scans discover network services, because each scan records which ports answer and what the service returns.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every open port corresponds to a documented service with its expected banner; then the scan discovered nothing beyond the known inventory.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
+- The IANA service name and port registry identifies which protocol a port carries, because registration ties each service name to its transport protocol and port number.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the banner contradicts the registered service for the port; then the service is not the registered protocol and further probing must identify it independently.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc6335.html> · <https://nmap.org/docs.html>
 
 ## Tests
 
 - A service configuration test verifies detailed service enumeration by comparing the service banner version and patch level against a baseline service with a hardened configuration and no version disclosure.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a listening service from a detailed configuration disclosure that identifies the exact version.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
+- A service enumeration test compares the banner version against the vendor advisory, because a banner naming an unaffected version proves no vulnerability.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the banner version is not listed in the advisory or the affected behaviour is absent; then the banner alone proves no vulnerability and the test fails.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
+
+## Validation bar (how to prove it)
+
+- A service validation compares the probe response against the vendor's documented normal response, because a normal response proves the service behaves as designed.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the probe response matches the documented normal response on both hosts; then no anomalous behaviour is validated.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
+
+## False-positive rules (when to reject it)
+
+- An open port does not prove the service behind it is exploitable, because exploitability requires anomalous behaviour or a matched advisory beyond the open port.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the benign request produces anomalous behaviour or the version matches an advisory; then the service shows exploitability and the rule does not apply.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
+
+## Variants
+
+- The cloud variant of service discovery searches for services on other cloud hosts, because cloud addressing lets a scanner enumerate neighbors without the victim's network.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every discovered cloud service is documented for the tenancy; then no undocumented service was found in the cloud variant.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
 
 ## Rejected before you report
```

## 2026-11-04 02:51 — 24 diff lines
- items: 26 (supported 12), FP rules 5, chains 1, state mature

```diff
--- service_enumeration_detail@current
+++ service_enumeration_detail@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-16 · OWASP —
-> evidence: 26 items, 12 supported, 3 FP rules, 1 chains
+> evidence: 26 items, 12 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 A service's own configuration — signing, binding, authentication method — determines whether its protocol weaknesses are reachable.
@@ -84,6 +84,12 @@
 - **A default banner proves default credentials will work**
   - Killed by: the default credential was rejected and the service required a changed credential, so the banner did not imply working defaults
   - Rule: a default banner is not a working default credential; require the default credential to actually authenticate before reporting
+- **An open port does not prove the service behind it is exploitable, because exploitability requires anomalous behaviour or a matched advisory beyond the open port.**
+  - Killed by: Wrong if the benign request produces anomalous behaviour or the version matches an advisory; then the service shows exploitability and the rule does not apply.
+  - Rule: An open port does not prove the service behind it is exploitable, because exploitability requires anomalous behaviour or a matched advisory beyond the open port.
+- **A banner naming a service version proves the service is a known CVE match**
+  - Killed by: the banner version was outside the advisory range and the benign probe behaved normally, so no CVE matched
+  - Rule: a banner version is not a CVE match; require the version to fall inside the advisory range and affected behaviour to be observed
 
 
 ## Hunt procedure
```

## 2026-11-04 03:40 — 41 diff lines
- items: 28 (supported 13), FP rules 5, chains 1, state mature

```diff
--- service_enumeration_detail@current
+++ service_enumeration_detail@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-16 · OWASP —
-> evidence: 26 items, 12 supported, 5 FP rules, 1 chains
+> evidence: 28 items, 13 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 A service's own configuration — signing, binding, authentication method — determines whether its protocol weaknesses are reachable.
@@ -29,9 +29,6 @@
 
 - An anonymous access signal in the service configuration is verified by comparing an anonymous session response against an authenticated baseline that requires credentials.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates anonymous access as a signal from a service that requires authentication.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
-- Sequential destination IP probing within a time window is the signal of network service discovery, because ordinary traffic does not sweep addresses in order.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the sequential connections originate from a documented monitoring or inventory host; then the pattern is administration, not discovery.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
 
 ## Techniques (what to change)
@@ -57,6 +54,9 @@
 - A service enumeration test compares the banner version against the vendor advisory, because a banner naming an unaffected version proves no vulnerability.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the banner version is not listed in the advisory or the affected behaviour is absent; then the banner alone proves no vulnerability and the test fails.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
+- Service version detail is proved by a version request that returns the exact build and patch level of the service.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the version request returns only a generic product name with no build or patch level detail.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
 
 ## Validation bar (how to prove it)
 
@@ -72,6 +72,9 @@
 
 ## Variants
 
+- Permissive service configuration is a variant where a service is configured with a permissive policy that allows unauthenticated or unencrypted access.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the service requires authentication and encryption and a plaintext unauthenticated request is rejected.
+  - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
 - The cloud variant of service discovery searches for services on other cloud hosts, because cloud addressing lets a scanner enumerate neighbors without the victim's network.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if every discovered cloud service is documented for the tenancy; then no undocumented service was found in the cloud variant.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
```

## 2026-11-04 04:48 — 21 diff lines
- items: 29 (supported 14), FP rules 5, chains 1, state mature

```diff
--- service_enumeration_detail@current
+++ service_enumeration_detail@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-16 · OWASP —
-> evidence: 28 items, 13 supported, 5 FP rules, 1 chains
+> evidence: 29 items, 14 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 A service's own configuration — signing, binding, authentication method — determines whether its protocol weaknesses are reachable.
@@ -54,6 +54,9 @@
 - A service enumeration test compares the banner version against the vendor advisory, because a banner naming an unaffected version proves no vulnerability.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the banner version is not listed in the advisory or the affected behaviour is absent; then the banner alone proves no vulnerability and the test fails.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
+- NMAP used for remote system discovery and enumeration proves service enumeration when the scan lists services on target hosts.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when an NMAP scan lists no services beyond the baseline and the result matches the no-scan control, so enumeration did not occur. The distinguishing check is the scanned services versus the baseline.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
 - Service version detail is proved by a version request that returns the exact build and patch level of the service.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the version request returns only a generic product name with no build or patch level detail.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
```

## 2026-11-04 05:03 — 37 diff lines
- items: 33 (supported 18), FP rules 5, chains 1, state mature

```diff
--- service_enumeration_detail@current
+++ service_enumeration_detail@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-16 · OWASP —
-> evidence: 29 items, 14 supported, 5 FP rules, 1 chains
+> evidence: 33 items, 18 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 A service's own configuration — signing, binding, authentication method — determines whether its protocol weaknesses are reachable.
@@ -48,6 +48,9 @@
 
 ## Tests
 
+- A host that does not answer ICMP can still be proven up by finding open ports, because a TCP connection attempt that receives a SYN/ACK proves the host and port are reachable.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when TCP probes to the non-responsive host produce no SYN/ACK and match the filtered control, so no open port proved the host up. The distinguishing check is the TCP probe result versus the filtered control.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
 - A service configuration test verifies detailed service enumeration by comparing the service banner version and patch level against a baseline service with a hardened configuration and no version disclosure.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a listening service from a detailed configuration disclosure that identifies the exact version.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
@@ -75,6 +78,15 @@
 
 ## Variants
 
+- A Leafminer variant of service enumeration scans network services to search for vulnerabilities in the victim system, because the enumeration pairs each discovered service with a vulnerability check.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when scanning the services returns no vulnerability hits while the baseline host returns hits, so the variant did not search services. The distinguishing check is the vulnerability hits for the target versus the baseline host.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
+- A NetScan variant of service enumeration enumerates network services in victim environments, because the scanner probes ports and records which service answers on each open port.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the scan returns no services or only the closed-port control result while the baseline host responds, so enumeration did not occur. The distinguishing check is the scanned service list versus the baseline host.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
+- An RDP and SMB variant of service enumeration scans the network for open ports and vulnerable instances of RDP and SMB protocols, because the scan flags both the open port and the protocol version on that port.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the scan flags no RDP or SMB instances and matches the patched control while the baseline host is flagged, so the variant did not enumerate vulnerable services. The distinguishing check is the flagged instances versus the patched control.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
 - Permissive service configuration is a variant where a service is configured with a permissive policy that allows unauthenticated or unencrypted access.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the service requires authentication and encryption and a plaintext unauthenticated request is rejected.
   - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
```

## 2026-11-05 02:06 — 11 diff lines
- items: 26 (supported 18), FP rules 5, chains 1, state mature

```diff
--- service_enumeration_detail@current
+++ service_enumeration_detail@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-16 · OWASP —
-> evidence: 33 items, 18 supported, 5 FP rules, 1 chains
+> evidence: 26 items, 18 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 A service's own configuration — signing, binding, authentication method — determines whether its protocol weaknesses are reachable.
```

## 2026-11-05 11:09 — 65 diff lines
- items: 26 (supported 25), FP rules 7, chains 1, state mature

```diff
--- service_enumeration_detail@current
+++ service_enumeration_detail@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-16 · OWASP —
-> evidence: 26 items, 18 supported, 5 FP rules, 1 chains
+> evidence: 26 items, 25 supported, 7 FP rules, 1 chains
 > maturity: **mature**
 
 A service's own configuration — signing, binding, authentication method — determines whether its protocol weaknesses are reachable.
@@ -30,6 +30,9 @@
 - An anonymous access signal in the service configuration is verified by comparing an anonymous session response against an authenticated baseline that requires credentials.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates anonymous access as a signal from a service that requires authentication.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
+- Sequential destination IP probing within a time window is the signal of network service discovery, because ordinary traffic does not sweep addresses in order.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the sequential connections originate from a documented monitoring or inventory host; then the pattern is administration, not discovery.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
 
 ## Techniques (what to change)
 
@@ -39,12 +42,18 @@
 - A service banner version technique verifies version disclosure by comparing the banner version response against a baseline service that suppresses its version.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a generic banner from a version disclosure that enables targeted exploitation.
   - Sources: <https://www.rfc-editor.org/rfc/rfc6335.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights>
+- Failure to utilize TLS or other strong transport for the login page allows an attacker to modify the login form action, causing the user's credentials to be posted to an arbitrary location.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Failure to utilize TLS or other strong transport for the login page allows an at”) does not occur under a test that isolates that control.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
 - Port, vulnerability and wordlist scans discover network services, because each scan records which ports answer and what the service returns.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if every open port corresponds to a documented service with its expected banner; then the scan discovered nothing beyond the known inventory.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
 - The IANA service name and port registry identifies which protocol a port carries, because registration ties each service name to its transport protocol and port number.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the banner contradicts the registered service for the port; then the service is not the registered protocol and further probing must identify it independently.
   - Sources: <https://www.rfc-editor.org/rfc/rfc6335.html> · <https://nmap.org/docs.html>
+- Whether a service's protocol weaknesses are reachable is decided by that service's own configuration — signing requirements, binding, authentication method and lockout policy — so service identification must be followed by configuration assessment before any weakness is asserted.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the service enforces signing and strong authentication with lockout applied, then the protocol weaknesses that enumeration would suggest are not reachable and the class yields no finding for that service.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
 
 ## Tests
 
@@ -72,9 +81,24 @@
 
 ## False-positive rules (when to reject it)
 
+- A TCP banner that reveals the service name and version is information disclosure and is not an authorization bypass, an authentication weakness, or a remote-code-execution finding; file it under information disclosure only, and only when the version actually maps to a known-vulnerable build.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The disclosed version maps to a published CVE with a working exploit path, or the banner itself carries a credential or internal hostname that was not already known to the assessment scope - in which case the disclosure is materially different from a routine version string.
+  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
 - An open port does not prove the service behind it is exploitable, because exploitability requires anomalous behaviour or a matched advisory beyond the open port.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the benign request produces anomalous behaviour or the version matches an advisory; then the service shows exploitability and the rule does not apply.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
+- Reject a service_enumeration_detail finding until it is distinguished from the adjacent behaviour this class also covers. "Whether a service's protocol weaknesses are reachable is decided by that service's own configuration — signing requirements, binding, authentication method and lockout policy — so service identification must be followed by configuration..." and "As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "As a result, it is imperative that organizations implement exposure ma" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
+
+## Evidence requirements
+
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (service_enumeration_detail.fp_rule.auto.derived) states the full boundary.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://attack.mitre.org/techniques/T1133/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
+- A convincing observation for this class is: The observable that triggers this false positive is a TCP banner that reveals the service name and version, escalated from information disclosure into an access-control or authentication finding.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (service_enumeration_detail.fp_rule.banner_version_disclosure_is_information_not_control_failure) states the full boundary.
+  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
 
 ## Variants
 
```

## 2026-11-05 15:22 — 21 diff lines
- items: 26 (supported 26), FP rules 7, chains 1, state mature

```diff
--- service_enumeration_detail@current
+++ service_enumeration_detail@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-16 · OWASP —
-> evidence: 26 items, 25 supported, 7 FP rules, 1 chains
+> evidence: 26 items, 26 supported, 7 FP rules, 1 chains
 > maturity: **mature**
 
 A service's own configuration — signing, binding, authentication method — determines whether its protocol weaknesses are reachable.
@@ -45,6 +45,9 @@
 - Failure to utilize TLS or other strong transport for the login page allows an attacker to modify the login form action, causing the user's credentials to be posted to an arbitrary location.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Failure to utilize TLS or other strong transport for the login page allows an at”) does not occur under a test that isolates that control.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
+- Plus, overly permissive configurations can allow unauthorized access to user data and sensitive information between origins, potentially causing data breaches or exposing vulnerabilities for bad actors to exploit.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the response does not reflect the requesting Origin in Access-Control-Allow-Origin or does not allow credentials for an untrusted origin. Settle it by sending a request with a malicious Origin header and inspecting the CORS response headers; if the origin is not reflected, the permissive exposure is absent.
+  - Sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
 - Port, vulnerability and wordlist scans discover network services, because each scan records which ports answer and what the service returns.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if every open port corresponds to a documented service with its expected banner; then the scan discovered nothing beyond the known inventory.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
```

## 2026-11-29 04:15 — 11 diff lines
- items: 26 (supported 26), FP rules 7, chains 1, state mature

```diff
--- service_enumeration_detail@current
+++ service_enumeration_detail@new
@@ -1,6 +1,8 @@
 ---
 name: service_enumeration_detail-hunting
 description: Use when hunting Service-Specific Configuration Assessment in a net target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
