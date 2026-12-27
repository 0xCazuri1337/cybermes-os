# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-27 09:34 — 1 diff lines
- items: 27 (supported 25), FP rules 6, chains 1, state mature

```diff
(initial generation, 2026-12-27)
```

## 2026-12-27 09:47 — 116 diff lines
- items: 27 (supported 25), FP rules 6, chains 1, state mature

```diff
--- password_attacks@current
+++ password_attacks@new
@@ -2,7 +2,7 @@
 id: "password_attacks-hunting"
 name: "Password Attacks against Active Directory"
 class_id: "password_attacks"
-category: "web"
+category: "network"
 version: "1.0.0"
 status: "active"
 description: Use when hunting Password Attacks against Active Directory in a ad target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
@@ -144,3 +144,104 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `skills/network/active-directory/password_attacks/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id password_attacks`
+
+
+## Purpose & Scope
+
+Hunting skill for **Password Attacks against Active Directory** (class `password_attacks`, surface `ad`, CWE CWE-521, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 27 curated items (25 supported), 6 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+
+
+## Trigger Conditions
+
+Engage when recon surfaces the entry points listed under Recon signals, or when a target's behaviour matches a technique below. Do not start without the prerequisites.
+
+
+## Prerequisites & Inputs
+
+Target access, scope confirmation and credentials as required by the engagement. Record every input in the evidence bundle before testing.
+
+
+## Authorization Requirements
+
+Explicit, written authorization for the engagement scope is required before any request leaves the lab. This skill carries `can_authorize: false` and `execution_allowed: false`; it may only be run against targets present in an approved allowlist. Stop immediately if scope or authorization is ambiguous.
+
+
+## Methodology
+
+- A canary GPP password for a user object that should never be used is the proposed detection approach.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The only approach proposed is to place a canary GPP password belonging to a user”) does not occur under a test that isolates that control.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/> · <https://pentestlab.blog/2019/09/05/microsoft-exchange-password-spraying/>
+- AS-REP roasting applies to user objects configured not to require Kerberos pre-authentication.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The variant applies to user objects configured not to require Kerberos pre-authe”) does not occur under a test that isolates that control.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
+- Active Directory Password Policy Exploitation: Leveraging fine-grained password policies (FGPP), password history, and complexity requirements for targeted attacks.  _(merged 1 duplicate row(s))_
+  - Sources: <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-> · <local://tool_output>
+- Exploitation of this vulnerability works like this: an attacker requests a password reset for a user using their email address, uses the oracle to leak the newly created token, and finally uses that token to change the user’s password.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when requesting a password reset for a user does not create a token or does not leak it via the oracle, so the attacker cannot recover the reset token and change the password. Settle it by triggering a reset and probing the oracle with guessed token prefixes; if no token is issued or the oracle does not distinguish correct from incorrect guesses, the exploitation chain fails.
+  - Sources: <https://cwe.mitre.org/data/definitions/943.html> · <https://blog.sonarsource.com/nosql-injections-in-rocket-chat/>
+- Kerberos Pre-Authentication Attacks (AS-REP Roasting): Requesting AS-REP for accounts with pre-authentication disabled yields encrypted TGTs crackable offline.  _(merged 1 duplicate row(s))_
+  - Sources: <https://github.com/GhostPack/Rubeus> · <https://posts.specterops.io/kerberos-pre-authentication-attacks-11b0c2b5e5e8> · <local://tool_output>
+- Management services over commonly used ports are the typical targets when password spraying, so enumeration should prioritize those services before testing authentication resistance.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when management services respond identically to the non-management control service and no service accepts the shared guesses, so they are not distinguishable spray targets The distinguishing check is the authentication responses for management services versus the authentication responses for the non-management control service If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
+- NTLM Relay for Password Hash Capture: Relaying NTLM authentication to capture NetNTLMv2 hashes for offline cracking or relay attacks.  _(merged 1 duplicate row(s))_
+  - Sources: <https://github.com/lgandx/Responder> · <https://github.com/secureauthcorp/impacket> · <local://tool_output>
+- Password spraying against publicly facing services is used to validate credentials at scale, so internet-facing authentication endpoints are the highest-yield spray targets.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the public endpoint rejects the shared guesses identically to the internal-only control and yields no successes, so it is not a credential validation target The distinguishing check is the success responses for the public endpoint versus the success responses for the internal-only control endpoint with identical guesses If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
+- Password spraying succeeds where password brute force fails because it inverts the two axes — one password against many accounts — so per-account lockout thresholds never trigger while the total attempt count stays high.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If a spray-shaped run (one password, many distinct accounts, below per-account lockout) produces no successful authentication and every account still enforces multi-factor, then the technique found nothing and must not be reported as a compromise.
+  - Sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
+- Requiring Kerberos pre-authentication on all user objects is the single mitigating control for AS-REP roasting.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“There is a single mitigating control: require Kerberos pre-authentication on all”) does not occur under a test that isolates that control.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
+- The Sync object holds the Directory Synchronisation Accounts role, which lets it create, modify and delete user objects and set passwords.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the Sync object lacks the Directory Synchronisation Accounts permissions and cannot create, modify, delete user objects or set passwords. Settle it by using the Sync account to attempt each operation against a test object; if the operations are denied, the role does not grant those rights.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/pass-the-hash-with-machine-accounts.md>
+- Twelve additional certificate-template password-attack configurations ESC2 through ESC13 exist beyond ESC1.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Twelve other vulnerable configurations, ESC2 through ESC13, exist and are not de”) does not occur under a test that isolates that control.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
+
+
+## Tool Requirements
+
+Use the tools named in the technique list (httpx, nuclei, ffuf, burp, curl or equivalents as appropriate). Record the exact tool, version and invocation in the evidence bundle so every result is reproducible.
+
+
+## Evidence Collection
+
+Capture request/response pairs, payloads, timestamps and response hashes for every probe. Store them as evidence rows linked to the finding; an unrecorded observation is not evidence.
+
+
+## Validation & False-Positive Rejection
+
+- A single commonly used password is tried against many accounts to acquire valid credentials, so one success across a large account set with the same password is the spray confirmation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when no account succeeds with the shared password and the success count matches the unique-password baseline, so the password was not validated across the account set The distinguishing check is the success count for the shared password across the account set versus the success count for unique passwords per account If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
+
+Reject a candidate unless it survives the validation bar above and none of the false-positive rules below apply. A finding that cannot be reproduced deterministically is not a finding.
+- **A password policy with no lockout proves brute force will succeed** — killed by: the source was throttled and later attempts were rejected, so the absence of account lockout did not leave brute force open
+- **One weak password found proves the whole directory is weak** — killed by: the weak password belonged to a single low-privilege test account and no other account shared it, so the directory as a whole was not shown weak
+- **One successful authentication during a spray is not a spraying finding; discard unless the same password hit many accounts.** — killed by: Would be wrong where the single success landed on an account whose password was already known to the client, for example a documented test account.
+- **Password spraying that stays under the lockout threshold is expected attack behaviour, not evidence that the password policy is weak.** — killed by: Would be wrong in a forest with no lockout policy configured at all, where the same spray becomes an unmitigated brute-force path.
+
+
+## Output Format
+
+Emit a structured finding: title, class_id, target, endpoint, severity, hypothesis, reproduction steps, evidence ids, impact and remediation. Link every claim to the evidence rows that support it.
+
+
+## Failure & Stop Conditions
+
+Stop when the target is out of scope, authorization is ambiguous, the technique is destructive without permission, or the validation bar cannot be met. Record the stop reason in the evidence bundle.
+
+
+## References & Provenance
+
+- CWE: CWE-521
+- Full class document and provenance: see the digest linked below.
+
+
+## Version History
+
+- 1.0.0: regenerated from the canonical store by wks/skillgen.py; content derived from gated, cited items only.
```

## 2026-12-27 10:58 — 56 diff lines
- items: 27 (supported 27), FP rules 6, chains 1, state mature

```diff
--- password_attacks@current
+++ password_attacks@new
@@ -20,7 +20,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-521 · OWASP —
-> evidence: 27 items, 25 supported, 6 FP rules, 1 chains
+> evidence: 27 items, 27 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 Directory authentication is online and per-account, so many accounts against one password succeeds where many passwords against one account triggers lockout.
@@ -38,6 +38,8 @@
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
 - Active Directory Password Policy Exploitation: Leveraging fine-grained password policies (FGPP), password history, and complexity requirements for targeted attacks.  _(merged 1 duplicate row(s))_
   - Sources: <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-> · <local://tool_output>
+- Credential Stuffing at Scale: Automated injection of breached username/password pairs against authentication endpoints. Success rates of 0.1-2% typical for large datasets.  _(merged 1 duplicate row(s))_
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://owasp.org/www-community/attacks/Credential_stuffing> · <local://tool_output>
 - Exploitation of this vulnerability works like this: an attacker requests a password reset for a user using their email address, uses the oracle to leak the newly created token, and finally uses that token to change the user’s password.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when requesting a password reset for a user does not create a token or does not leak it via the oracle, so the attacker cannot recover the reset token and change the password. Settle it by triggering a reset and probing the oracle with guessed token prefixes; if no token is issued or the oracle does not distinguish correct from incorrect guesses, the exploitation chain fails.
   - Sources: <https://cwe.mitre.org/data/definitions/943.html> · <https://blog.sonarsource.com/nosql-injections-in-rocket-chat/>
@@ -48,6 +50,8 @@
   - Sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
 - NTLM Relay for Password Hash Capture: Relaying NTLM authentication to capture NetNTLMv2 hashes for offline cracking or relay attacks.  _(merged 1 duplicate row(s))_
   - Sources: <https://github.com/lgandx/Responder> · <https://github.com/secureauthcorp/impacket> · <local://tool_output>
+- Password Spraying Against Active Directory: Low-and-slow authentication attempts using common passwords across many usernames to avoid account lockout thresholds.  _(merged 1 duplicate row(s))_
+  - Sources: <https://github.com/ROPnOP/kerbrute> · <https://posts.specterops.io/password-spraying-other-attack-techniques-11b0c2b5e5e8> · <local://tool_output>
 - Password spraying against publicly facing services is used to validate credentials at scale, so internet-facing authentication endpoints are the highest-yield spray targets.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the public endpoint rejects the shared guesses identically to the internal-only control and yields no successes, so it is not a credential validation target The distinguishing check is the success responses for the public endpoint versus the success responses for the internal-only control endpoint with identical guesses If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
@@ -148,7 +152,7 @@
 
 ## Purpose & Scope
 
-Hunting skill for **Password Attacks against Active Directory** (class `password_attacks`, surface `ad`, CWE CWE-521, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 27 curated items (25 supported), 6 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+Hunting skill for **Password Attacks against Active Directory** (class `password_attacks`, surface `ad`, CWE CWE-521, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 27 curated items (27 supported), 6 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
 
 
 ## Trigger Conditions
@@ -176,6 +180,8 @@
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
 - Active Directory Password Policy Exploitation: Leveraging fine-grained password policies (FGPP), password history, and complexity requirements for targeted attacks.  _(merged 1 duplicate row(s))_
   - Sources: <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-> · <local://tool_output>
+- Credential Stuffing at Scale: Automated injection of breached username/password pairs against authentication endpoints. Success rates of 0.1-2% typical for large datasets.  _(merged 1 duplicate row(s))_
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://owasp.org/www-community/attacks/Credential_stuffing> · <local://tool_output>
 - Exploitation of this vulnerability works like this: an attacker requests a password reset for a user using their email address, uses the oracle to leak the newly created token, and finally uses that token to change the user’s password.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when requesting a password reset for a user does not create a token or does not leak it via the oracle, so the attacker cannot recover the reset token and change the password. Settle it by triggering a reset and probing the oracle with guessed token prefixes; if no token is issued or the oracle does not distinguish correct from incorrect guesses, the exploitation chain fails.
   - Sources: <https://cwe.mitre.org/data/definitions/943.html> · <https://blog.sonarsource.com/nosql-injections-in-rocket-chat/>
@@ -186,6 +192,8 @@
   - Sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
 - NTLM Relay for Password Hash Capture: Relaying NTLM authentication to capture NetNTLMv2 hashes for offline cracking or relay attacks.  _(merged 1 duplicate row(s))_
   - Sources: <https://github.com/lgandx/Responder> · <https://github.com/secureauthcorp/impacket> · <local://tool_output>
+- Password Spraying Against Active Directory: Low-and-slow authentication attempts using common passwords across many usernames to avoid account lockout thresholds.  _(merged 1 duplicate row(s))_
+  - Sources: <https://github.com/ROPnOP/kerbrute> · <https://posts.specterops.io/password-spraying-other-attack-techniques-11b0c2b5e5e8> · <local://tool_output>
 - Password spraying against publicly facing services is used to validate credentials at scale, so internet-facing authentication endpoints are the highest-yield spray targets.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the public endpoint rejects the shared guesses identically to the internal-only control and yields no successes, so it is not a credential validation target The distinguishing check is the success responses for the public endpoint versus the success responses for the internal-only control endpoint with identical guesses If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
```
