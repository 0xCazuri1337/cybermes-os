# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 30 (supported 23), FP rules 6, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-06 00:40 — 131 diff lines
- items: 5 (supported 5), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- password_attacks@current
+++ password_attacks@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-521 · OWASP —
-> evidence: 30 items, 23 supported, 6 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 5 items, 5 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
 Directory authentication is online and per-account, so many accounts against one password succeeds where many passwords against one account triggers lockout.
 
@@ -25,102 +25,21 @@
 
 ## Techniques (what to change)
 
-- A canary GPP password for a user object that should never be used is the proposed detection approach.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The only approach proposed is to place a canary GPP password belonging to a user”) does not occur under a test that isolates that control.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/> · <https://pentestlab.blog/2019/09/05/microsoft-exchange-password-spraying/>
-- AS-REP roasting applies to user objects configured not to require Kerberos pre-authentication.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The variant applies to user objects configured not to require Kerberos pre-authe”) does not occur under a test that isolates that control.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
-- Exploitation of this vulnerability works like this: an attacker requests a password reset for a user using their email address, uses the oracle to leak the newly created token, and finally uses that token to change the user’s password.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when requesting a password reset for a user does not create a token or does not leak it via the oracle, so the attacker cannot recover the reset token and change the password. Settle it by triggering a reset and probing the oracle with guessed token prefixes; if no token is issued or the oracle does not distinguish correct from incorrect guesses, the exploitation chain fails.
-  - Sources: <https://cwe.mitre.org/data/definitions/943.html> · <https://blog.sonarsource.com/nosql-injections-in-rocket-chat/>
-- Management services over commonly used ports are the typical targets when password spraying, so enumeration should prioritize those services before testing authentication resistance.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when management services respond identically to the non-management control service and no service accepts the shared guesses, so they are not distinguishable spray targets The distinguishing check is the authentication responses for management services versus the authentication responses for the non-management control service If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
-- Password spraying against publicly facing services is used to validate credentials at scale, so internet-facing authentication endpoints are the highest-yield spray targets.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the public endpoint rejects the shared guesses identically to the internal-only control and yields no successes, so it is not a credential validation target The distinguishing check is the success responses for the public endpoint versus the success responses for the internal-only control endpoint with identical guesses If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
-- Password spraying succeeds where password brute force fails because it inverts the two axes — one password against many accounts — so per-account lockout thresholds never trigger while the total attempt count stays high.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If a spray-shaped run (one password, many distinct accounts, below per-account lockout) produces no successful authentication and every account still enforces multi-factor, then the technique found nothing and must not be reported as a compromise.
-  - Sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
-- Requiring Kerberos pre-authentication on all user objects is the single mitigating control for AS-REP roasting.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“There is a single mitigating control: require Kerberos pre-authentication on all”) does not occur under a test that isolates that control.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
-- The Sync object holds the Directory Synchronisation Accounts role, which lets it create, modify and delete user objects and set passwords.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the Sync object lacks the Directory Synchronisation Accounts permissions and cannot create, modify, delete user objects or set passwords. Settle it by using the Sync account to attempt each operation against a test object; if the operations are denied, the role does not grant those rights.
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/pass-the-hash-with-machine-accounts.md>
-- The badPasswordTime attribute complements these events: if several user objects share the same date and time of last failure, or very close values, spraying is likely.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The badPasswordTime attribute complements these events: if several user objects ”) does not occur under a test that isolates that control.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
-- Twelve additional certificate-template password-attack configurations ESC2 through ESC13 exist beyond ESC1.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Twelve other vulnerable configurations, ESC2 through ESC13, exist and are not de”) does not occur under a test that isolates that control.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
-
-## Tests
-
-- Brute force password attack is proved by repeated login attempts with many passwords against one account until a successful authentication occurs.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when repeated login attempts trigger account lockout or MFA before any password succeeds.
-  - Sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
-- Password spraying is deliberately throttled to stay below detection thresholds, so a test that fires many guesses from one account in seconds proves nothing about spray resistance.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the throttled attempt triggers lockout or alerting at the same point as the concentrated burst control, so the spray does not stay below detection thresholds The distinguishing check is the lockout and alerting response for the throttled spray versus the lockout response for the concentrated burst against one account If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
-- Password spraying is detected by correlating failed authentications across many accounts that share a narrow time window and a common source, not by a single failed logon.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The spray finding fails when the failures involve only one account, when each account is tried with many different passwords, or when the failed events have no common source or narrow time window.
-  - Sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
-- Password spraying is proved by trying a small list of common passwords against many accounts and observing a successful authentication.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when spraying a small common password list against many accounts returns no successful authentication and accounts lock after few attempts.
-  - Sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
-- Weak password policy is proved by setting a password that meets the policy but is a common password, and observing it is accepted.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when a common password is rejected for being in a breached or dictionary list and the policy requires a strong password.
-  - Sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
-
-## Validation bar (how to prove it)
-
-- A single commonly used password is tried against many accounts to acquire valid credentials, so one success across a large account set with the same password is the spray confirmation.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when no account succeeds with the shared password and the success count matches the unique-password baseline, so the password was not validated across the account set The distinguishing check is the success count for the shared password across the account set versus the success count for unique passwords per account If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
-
-## False-positive rules (when to reject it)
-
-- One successful authentication during a spray is not a spraying finding; discard unless the same password hit many accounts.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Would be wrong where the single success landed on an account whose password was already known to the client, for example a documented test account.
-  - Sources: <https://www.thehacker.recipes/ad/movement/credentials/bruteforcing/spraying> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
-- Password spraying that stays under the lockout threshold is expected attack behaviour, not evidence that the password policy is weak.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Would be wrong in a forest with no lockout policy configured at all, where the same spray becomes an unmitigated brute-force path.
-  - Sources: <https://ttp.parzival.sh/pentesting/infrastructure/active-directory/password-spraying> · <https://pentestlab.blog/2019/09/05/microsoft-exchange-password-spraying/>
-
-## Variants
-
-- A low-volume spray attempt keeps each account under its lockout threshold by testing very few guesses per account, so lockout counters per account stay green while the password search continues.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the low-volume sequence locks accounts at the same count as the concentrated brute force control, so per-account volume does not stay below the lockout threshold The distinguishing check is the lockout state after the low-volume sequence versus the lockout state after the concentrated brute force control If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
-- A password spraying variant targets management services on commonly used ports, so spraying a small password list against those services can find a valid credential on the network.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so spraying authenticates to no management service and matches the baseline, showing the services are not sprayable.
-  - Sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
-- A password spraying variant tries one common password against many accounts, so a single password that matches the domain complexity policy can compromise accounts without triggering per-account lockouts.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the sprayed password authenticates on no account and matches the baseline failure, showing spraying does not compromise accounts.
-  - Sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
-- Credential stuffing is a variant where previously breached username-password pairs are tried against a service in bulk.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when breached credential pairs are rejected and the service requires MFA for those accounts.
-  - Sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
-- Password spraying conducted from a distributed cluster scales across many source networks at once, so per-source rate limiting on one address does not stop a distributed spray.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when distributed guesses are alerted at the same aggregate rate as the single-source burst control, so distributing sources does not scale past per-source limiting The distinguishing check is the aggregate alerting response for distributed guesses versus the alerting response for the single-source burst control If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
-
-## Rejected before you report
-
-- **A password policy with no lockout proves brute force will succeed**
-  - Killed by: the source was throttled and later attempts were rejected, so the absence of account lockout did not leave brute force open
-  - Rule: a password policy without lockout is not proof of brute force success; require repeated attempts to actually remain unthrottled
-- **One weak password found proves the whole directory is weak**
-  - Killed by: the weak password belonged to a single low-privilege test account and no other account shared it, so the directory as a whole was not shown weak
-  - Rule: one weak password is not a directory-wide weakness; require the weakness to be shown on accounts of the privilege claimed
-- **One successful authentication during a spray is not a spraying finding; discard unless the same password hit many accounts.**
-  - Killed by: Would be wrong where the single success landed on an account whose password was already known to the client, for example a documented test account.
-  - Rule: One successful authentication during a spray is not a spraying finding; discard unless the same password hit many accounts.
-- **Password spraying that stays under the lockout threshold is expected attack behaviour, not evidence that the password policy is weak.**
-  - Killed by: Would be wrong in a forest with no lockout policy configured at all, where the same spray becomes an unmitigated brute-force path.
-  - Rule: Password spraying that stays under the lockout threshold is expected attack behaviour, not evidence that the password policy is weak.
+- Active Directory Password Policy Exploitation  _(merged 1 duplicate row(s))_
+  - **Disproof:** MFA enforced, password complexity, account lockout, rate limiting, breached password detection
+  - Sources: <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-> · <local://tool_output>
+- Credential Stuffing at Scale  _(merged 1 duplicate row(s))_
+  - **Disproof:** MFA enforced, password complexity, account lockout, rate limiting, breached password detection
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://owasp.org/www-community/attacks/Credential_stuffing> · <local://tool_output>
+- Kerberos Pre-Authentication Attacks (AS-REP Roasting)  _(merged 1 duplicate row(s))_
... (truncated)
```

## 2026-12-06 00:51 — 32 diff lines
- items: 5 (supported 3), FP rules 0, chains 0, state researching
- still missing: items, supported_items, fp_rules, chain, skill

```diff
--- password_attacks@current
+++ password_attacks@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-521 · OWASP —
-> evidence: 5 items, 5 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, fp_rules, chain, skill
+> evidence: 5 items, 3 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, supported_items, fp_rules, chain, skill
 
 Directory authentication is online and per-account, so many accounts against one password succeeds where many passwords against one account triggers lockout.
 
@@ -28,18 +28,12 @@
 - Active Directory Password Policy Exploitation  _(merged 1 duplicate row(s))_
   - **Disproof:** MFA enforced, password complexity, account lockout, rate limiting, breached password detection
   - Sources: <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-> · <local://tool_output>
-- Credential Stuffing at Scale  _(merged 1 duplicate row(s))_
-  - **Disproof:** MFA enforced, password complexity, account lockout, rate limiting, breached password detection
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://owasp.org/www-community/attacks/Credential_stuffing> · <local://tool_output>
 - Kerberos Pre-Authentication Attacks (AS-REP Roasting)  _(merged 1 duplicate row(s))_
   - **Disproof:** MFA enforced, password complexity, account lockout, rate limiting, breached password detection
   - Sources: <https://github.com/GhostPack/Rubeus> · <https://posts.specterops.io/kerberos-pre-authentication-attacks-11b0c2b5e5e8> · <local://tool_output>
 - NTLM Relay for Password Hash Capture  _(merged 1 duplicate row(s))_
   - **Disproof:** MFA enforced, password complexity, account lockout, rate limiting, breached password detection
   - Sources: <https://github.com/lgandx/Responder> · <https://github.com/secureauthcorp/impacket> · <local://tool_output>
-- Password Spraying Against Active Directory  _(merged 1 duplicate row(s))_
-  - **Disproof:** MFA enforced, password complexity, account lockout, rate limiting, breached password detection
-  - Sources: <https://github.com/ROPnOP/kerbrute> · <https://posts.specterops.io/password-spraying-other-attack-techniques-11b0c2b5e5e8> · <local://tool_output>
 
 
 ## Hunt procedure
```

## 2026-12-06 02:20 — 13 diff lines
- items: 5 (supported 5), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- password_attacks@current
+++ password_attacks@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-521 · OWASP —
-> evidence: 5 items, 3 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, supported_items, fp_rules, chain, skill
+> evidence: 5 items, 5 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
 Directory authentication is online and per-account, so many accounts against one password succeeds where many passwords against one account triggers lockout.
 
```

## 2026-12-06 03:12 — 19 diff lines
- items: 5 (supported 5), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- password_attacks@current
+++ password_attacks@new
@@ -27,13 +27,13 @@
 
 - Active Directory Password Policy Exploitation  _(merged 1 duplicate row(s))_
   - **Disproof:** MFA enforced, password complexity, account lockout, rate limiting, breached password detection
-  - Sources: <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-> · <local://tool_output>
+  - Sources: <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-> · <local://ms-fgpp>
 - Kerberos Pre-Authentication Attacks (AS-REP Roasting)  _(merged 1 duplicate row(s))_
   - **Disproof:** MFA enforced, password complexity, account lockout, rate limiting, breached password detection
-  - Sources: <https://github.com/GhostPack/Rubeus> · <https://posts.specterops.io/kerberos-pre-authentication-attacks-11b0c2b5e5e8> · <local://tool_output>
+  - Sources: <https://github.com/GhostPack/Rubeus> · <https://posts.specterops.io/kerberos-pre-authentication-attacks-11b0c2b5e5e8> · <local://rubeus-github>
 - NTLM Relay for Password Hash Capture  _(merged 1 duplicate row(s))_
   - **Disproof:** MFA enforced, password complexity, account lockout, rate limiting, breached password detection
-  - Sources: <https://github.com/lgandx/Responder> · <https://github.com/secureauthcorp/impacket> · <local://tool_output>
+  - Sources: <https://github.com/lgandx/Responder> · <https://github.com/secureauthcorp/impacket> · <local://impacket-ntlmrelayx>
 
 
 ## Hunt procedure
```

## 2026-12-06 09:47 — 19 diff lines
- items: 5 (supported 5), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- password_attacks@current
+++ password_attacks@new
@@ -27,13 +27,13 @@
 
 - Active Directory Password Policy Exploitation  _(merged 1 duplicate row(s))_
   - **Disproof:** MFA enforced, password complexity, account lockout, rate limiting, breached password detection
-  - Sources: <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-> · <local://ms-fgpp>
+  - Sources: <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-> · <local://ad-password-policy>
 - Kerberos Pre-Authentication Attacks (AS-REP Roasting)  _(merged 1 duplicate row(s))_
   - **Disproof:** MFA enforced, password complexity, account lockout, rate limiting, breached password detection
-  - Sources: <https://github.com/GhostPack/Rubeus> · <https://posts.specterops.io/kerberos-pre-authentication-attacks-11b0c2b5e5e8> · <local://rubeus-github>
+  - Sources: <https://github.com/GhostPack/Rubeus> · <https://posts.specterops.io/kerberos-pre-authentication-attacks-11b0c2b5e5e8> · <local://event-4768>
 - NTLM Relay for Password Hash Capture  _(merged 1 duplicate row(s))_
   - **Disproof:** MFA enforced, password complexity, account lockout, rate limiting, breached password detection
-  - Sources: <https://github.com/lgandx/Responder> · <https://github.com/secureauthcorp/impacket> · <local://impacket-ntlmrelayx>
+  - Sources: <https://github.com/lgandx/Responder> · <https://github.com/secureauthcorp/impacket> · <local://adcs-esc8>
 
 
 ## Hunt procedure
```
