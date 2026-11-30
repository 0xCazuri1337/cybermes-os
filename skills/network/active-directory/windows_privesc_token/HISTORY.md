# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-10-03 02:41 — 1 diff lines
- items: 8 (supported 8), FP rules 0, chains 0, state researching
- still missing: methodology, items, fp_rules, chain

```diff
(initial generation, 2026-10-03)
```

## 2026-10-03 05:00 — 29 diff lines
- items: 10 (supported 10), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- windows_privesc_token@current
+++ windows_privesc_token@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP A09:2021
-> evidence: 8 items, 8 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: methodology, items, fp_rules, chain
+> evidence: 10 items, 10 supported, 2 FP rules, 1 chains
+> maturity: **researching** — missing: items
 
 A low-privilege token is exchanged for a token acting as a more privileged principal, so the escalation happens in the token the process holds rather than in code execution.
 
@@ -46,6 +46,15 @@
   - **Disproof:** No handle to a higher-privilege token can be obtained, or the privilege alone is not sufficient to open one.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
 
+## False-positive rules (when to reject it)
+
+- Reject a windows_privesc_token finding until it is distinguished from the adjacent behaviour this class also covers. "After alternate credentials are supplied, whoami can still show the original local user and groups while outbound SMB, WinRM, LDAP, HTTP, Kerberos or NTLM access happens as the other account, so local identity output is not evidence of who..." and "A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A failed potato-family run against a service account is often a filter" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html>
+- Reject a windows_privesc_token finding until it is distinguished from the adjacent behaviour this class also covers. "A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be..." and "SeImpersonatePrivilege lets a process impersonate any token it can get a handle to, without ever creating one, so every reachable higher-privilege token handle is a potential escalation." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "SeImpersonatePrivilege lets a process impersonate any token it can get" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html>
+
 ## Impact framing
 
 - LSASS is the local component that both caches hashed credentials in memory and issues access tokens, so SYSTEM-level read access there yields credential material and token leverage.
```

## 2026-10-04 00:43 — 80 diff lines
- items: 10 (supported 10), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- windows_privesc_token@current
+++ windows_privesc_token@new
@@ -18,48 +18,63 @@
 
 ## Prerequisites (do not start without these)
 
-- A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be restored before retrying.
+- A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be restored before retrying.  _(merged 1 duplicate row(s))_
   - **Disproof:** The token already lists both privileges and the potato run still fails to yield a SYSTEM process.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
-- Integrity level is the write barrier: a process below an object's integrity level cannot modify it, so escalation must land a token at or above the target's level.
+- Any path that creates or associates a primary token with a process needs elevated privilege, so token-manipulation escalation can only be reached from an already-elevated or impersonation-capable context.  _(merged 1 duplicate row(s))_
+  - **Disproof:** A non-elevated process successfully creates or associates a primary token with a process.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
+- Integrity level is the write barrier: a process below an object's integrity level cannot modify it, so escalation must land a token at or above the target's level.  _(merged 1 duplicate row(s))_
   - **Disproof:** A medium-integrity process successfully modifies an object at high or system integrity.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/integrity-levels.md>
-- Any path that creates or associates a primary token with a process needs elevated privilege, so token-manipulation escalation can only be reached from an already-elevated or impersonation-capable context.
-  - **Disproof:** A non-elevated process successfully creates or associates a primary token with a process.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
-- Token impersonation is only usable when the target token belongs to the same user and its integrity level does not exceed the current process's, which bounds which tokens are worth hunting for.
+- Token impersonation is only usable when the target token belongs to the same user and its integrity level does not exceed the current process's, which bounds which tokens are worth hunting for.  _(merged 1 duplicate row(s))_
   - **Disproof:** A token from a different user, or one at a higher integrity level, is successfully impersonated without those conditions holding.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
 
 ## Recon signals (where to look)
 
-- After alternate credentials are supplied, whoami can still show the original local user and groups while outbound SMB, WinRM, LDAP, HTTP, Kerberos or NTLM access happens as the other account, so local identity output is not evidence of who the network traffic belongs to.
+- After alternate credentials are supplied, whoami can still show the original local user and groups while outbound SMB, WinRM, LDAP, HTTP, Kerberos or NTLM access happens as the other account, so local identity output is not evidence of who the network traffic belongs to.  _(merged 1 duplicate row(s))_
   - **Disproof:** The process's local identity, groups, or integrity level also change to the alternate account.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
 
 ## Techniques (what to change)
 
-- A process spawned by a compromised high-privilege process inherits that parent's primary token, so hijacking its child processes carries the parent's identity and access.
+- A process spawned by a compromised high-privilege process inherits that parent's primary token, so hijacking its child processes carries the parent's identity and access.  _(merged 1 duplicate row(s))_
   - **Disproof:** A child process launched by the privileged parent runs under a lower-privilege identity with a different primary token.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
-- SeImpersonatePrivilege lets a process impersonate any token it can get a handle to, without ever creating one, so every reachable higher-privilege token handle is a potential escalation.
+- SeImpersonatePrivilege lets a process impersonate any token it can get a handle to, without ever creating one, so every reachable higher-privilege token handle is a potential escalation.  _(merged 1 duplicate row(s))_
   - **Disproof:** No handle to a higher-privilege token can be obtained, or the privilege alone is not sufficient to open one.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
 
 ## False-positive rules (when to reject it)
 
-- Reject a windows_privesc_token finding until it is distinguished from the adjacent behaviour this class also covers. "After alternate credentials are supplied, whoami can still show the original local user and groups while outbound SMB, WinRM, LDAP, HTTP, Kerberos or NTLM access happens as the other account, so local identity output is not evidence of who..." and "A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+- Reject a windows_privesc_token finding until it is distinguished from the adjacent behaviour this class also covers. "A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be..." and "SeImpersonatePrivilege lets a process impersonate any token it can get a handle to, without ever creating one, so every reachable higher-privilege token handle is a potential escalation." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "SeImpersonatePrivilege lets a process impersonate any token it can get" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html>
+- Reject a windows_privesc_token finding until it is distinguished from the adjacent behaviour this class also covers. "After alternate credentials are supplied, whoami can still show the original local user and groups while outbound SMB, WinRM, LDAP, HTTP, Kerberos or NTLM access happens as the other account, so local identity output is not evidence of who..." and "A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A failed potato-family run against a service account is often a filter" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html>
-- Reject a windows_privesc_token finding until it is distinguished from the adjacent behaviour this class also covers. "A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be..." and "SeImpersonatePrivilege lets a process impersonate any token it can get a handle to, without ever creating one, so every reachable higher-privilege token handle is a potential escalation." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
-  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "SeImpersonatePrivilege lets a process impersonate any token it can get" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html>
 
 ## Impact framing
 
-- LSASS is the local component that both caches hashed credentials in memory and issues access tokens, so SYSTEM-level read access there yields credential material and token leverage.
+- LSASS is the local component that both caches hashed credentials in memory and issues access tokens, so SYSTEM-level read access there yields credential material and token leverage.  _(merged 1 duplicate row(s))_
   - **Disproof:** LSASS memory cannot be read even from an elevated or SYSTEM context.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/authentication-credentials-uac-and-efs.md>
 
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
 Full class document: `domains/network/active-directory/windows_privesc_token/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id windows_privesc_token`
```

## 2026-10-04 19:46 — 9 diff lines
- items: 10 (supported 10), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- windows_privesc_token@current
+++ windows_privesc_token@new
@@ -78,6 +78,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/network/active-directory/windows_privesc_token/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id windows_privesc_token`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-04 22:15 — 32 diff lines
- items: 12 (supported 12), FP rules 2, chains 1, state mature

```diff
--- windows_privesc_token@current
+++ windows_privesc_token@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP A09:2021
-> evidence: 10 items, 10 supported, 2 FP rules, 1 chains
-> maturity: **researching** — missing: items
+> evidence: 12 items, 12 supported, 2 FP rules, 1 chains
+> maturity: **mature**
 
 A low-privilege token is exchanged for a token acting as a more privileged principal, so the escalation happens in the token the process holds rather than in code execution.
 
@@ -33,12 +33,18 @@
 
 ## Recon signals (where to look)
 
+- A token swap that starts a process under another account is recorded in Security event 4648, which carries the SID of the account that requested the new logon session separately from the account whose credentials were used, so a token-escalation hunt compares those two fields instead of trusting the parent process's access token.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if replaying `runas /user:other cmd.exe` on a host with Audit Logon enabled produces no 4648 record at all, or if the Subject and the credentials-used account are always identical because the child inherited the caller's own token; then this event carries no evidence of the swap and a hunt keyed on it is chasing a routine event. Also wrong as a discriminator when scheduled-task and svchost-initiated 4648 volume on the estate exceeds the number of mismatched rows.
+  - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4648>
 - After alternate credentials are supplied, whoami can still show the original local user and groups while outbound SMB, WinRM, LDAP, HTTP, Kerberos or NTLM access happens as the other account, so local identity output is not evidence of who the network traffic belongs to.  _(merged 1 duplicate row(s))_
   - **Disproof:** The process's local identity, groups, or integrity level also change to the alternate account.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
 
 ## Techniques (what to change)
 
+- A process holding SeCreateTokenPrivilege builds a brand-new primary token whose group SIDs it chooses instead of impersonating an existing one, so adding S-1-5-32-544 (BUILTIN\Administrators) to that token escalates privilege without ever opening a SYSTEM token handle.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if a lab host whose account does hold SeCreateTokenPrivilege still cannot get a child process running with S-1-5-32-544 enabled and not deny-only, or if the token can only be created by a caller that is already LocalSystem: the LocalSystem-only grant is then the escalation boundary rather than the token construction, and this hunt step is pointing at the wrong privilege. Also wrong if the child's groups show S-1-5-32-544 as Enabled while the parent already had it Enabled, since that is inheritance and not escalation.
+  - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
 - A process spawned by a compromised high-privilege process inherits that parent's primary token, so hijacking its child processes carries the parent's identity and access.  _(merged 1 duplicate row(s))_
   - **Disproof:** A child process launched by the privileged parent runs under a lower-privilege identity with a different primary token.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
```

## 2026-10-31 06:41 — 26 diff lines
- items: 12 (supported 10), FP rules 0, chains 1, state researching
- still missing: fp_rules

```diff
--- windows_privesc_token@current
+++ windows_privesc_token@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP A09:2021
-> evidence: 12 items, 12 supported, 2 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 12 items, 10 supported, 0 FP rules, 1 chains
+> maturity: **researching** — missing: fp_rules
 
 A low-privilege token is exchanged for a token acting as a more privileged principal, so the escalation happens in the token the process holds rather than in code execution.
 
@@ -54,10 +54,10 @@
 
 ## False-positive rules (when to reject it)
 
-- Reject a windows_privesc_token finding until it is distinguished from the adjacent behaviour this class also covers. "A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be..." and "SeImpersonatePrivilege lets a process impersonate any token it can get a handle to, without ever creating one, so every reachable higher-privilege token handle is a potential escalation." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+- Reject a windows_privesc_token finding until it is distinguished from the adjacent behaviour this class also covers. "A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be..." and "SeImpersonatePrivilege lets a process impersonate any token it can get a handle to, without ever creating one, so every reachable higher-privilege token handle is a potential escalation." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "SeImpersonatePrivilege lets a process impersonate any token it can get" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html>
-- Reject a windows_privesc_token finding until it is distinguished from the adjacent behaviour this class also covers. "After alternate credentials are supplied, whoami can still show the original local user and groups while outbound SMB, WinRM, LDAP, HTTP, Kerberos or NTLM access happens as the other account, so local identity output is not evidence of who..." and "A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+- Reject a windows_privesc_token finding until it is distinguished from the adjacent behaviour this class also covers. "After alternate credentials are supplied, whoami can still show the original local user and groups while outbound SMB, WinRM, LDAP, HTTP, Kerberos or NTLM access happens as the other account, so local identity output is not evidence of who..." and "A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A failed potato-family run against a service account is often a filter" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html>
 
```

## 2026-10-31 12:37 — 63 diff lines
- items: 12 (supported 10), FP rules 0, chains 1, state researching
- still missing: fp_rules

```diff
--- windows_privesc_token@current
+++ windows_privesc_token@new
@@ -20,16 +20,16 @@
 
 - A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be restored before retrying.  _(merged 1 duplicate row(s))_
   - **Disproof:** The token already lists both privileges and the potato run still fails to yield a SYSTEM process.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
 - Any path that creates or associates a primary token with a process needs elevated privilege, so token-manipulation escalation can only be reached from an already-elevated or impersonation-capable context.  _(merged 1 duplicate row(s))_
   - **Disproof:** A non-elevated process successfully creates or associates a primary token with a process.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
 - Integrity level is the write barrier: a process below an object's integrity level cannot modify it, so escalation must land a token at or above the target's level.  _(merged 1 duplicate row(s))_
   - **Disproof:** A medium-integrity process successfully modifies an object at high or system integrity.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/integrity-levels.md>
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/integrity-levels.md>
 - Token impersonation is only usable when the target token belongs to the same user and its integrity level does not exceed the current process's, which bounds which tokens are worth hunting for.  _(merged 1 duplicate row(s))_
   - **Disproof:** A token from a different user, or one at a higher integrity level, is successfully impersonated without those conditions holding.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
 
 ## Recon signals (where to look)
 
@@ -38,7 +38,7 @@
   - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4648>
 - After alternate credentials are supplied, whoami can still show the original local user and groups while outbound SMB, WinRM, LDAP, HTTP, Kerberos or NTLM access happens as the other account, so local identity output is not evidence of who the network traffic belongs to.  _(merged 1 duplicate row(s))_
   - **Disproof:** The process's local identity, groups, or integrity level also change to the alternate account.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
 
 ## Techniques (what to change)
 
@@ -47,25 +47,25 @@
   - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
 - A process spawned by a compromised high-privilege process inherits that parent's primary token, so hijacking its child processes carries the parent's identity and access.  _(merged 1 duplicate row(s))_
   - **Disproof:** A child process launched by the privileged parent runs under a lower-privilege identity with a different primary token.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
 - SeImpersonatePrivilege lets a process impersonate any token it can get a handle to, without ever creating one, so every reachable higher-privilege token handle is a potential escalation.  _(merged 1 duplicate row(s))_
   - **Disproof:** No handle to a higher-privilege token can be obtained, or the privilege alone is not sufficient to open one.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
 
 ## False-positive rules (when to reject it)
 
 - Reject a windows_privesc_token finding until it is distinguished from the adjacent behaviour this class also covers. "A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be..." and "SeImpersonatePrivilege lets a process impersonate any token it can get a handle to, without ever creating one, so every reachable higher-privilege token handle is a potential escalation." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "SeImpersonatePrivilege lets a process impersonate any token it can get" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html>
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants>
 - Reject a windows_privesc_token finding until it is distinguished from the adjacent behaviour this class also covers. "After alternate credentials are supplied, whoami can still show the original local user and groups while outbound SMB, WinRM, LDAP, HTTP, Kerberos or NTLM access happens as the other account, so local identity output is not evidence of who..." and "A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A failed potato-family run against a service account is often a filter" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html>
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants>
 
 ## Impact framing
 
 - LSASS is the local component that both caches hashed credentials in memory and issues access tokens, so SYSTEM-level read access there yields credential material and token leverage.  _(merged 1 duplicate row(s))_
   - **Disproof:** LSASS memory cannot be read even from an elevated or SYSTEM context.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/authentication-credentials-uac-and-efs.md>
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/authentication-credentials-uac-and-efs.md>
 
 
 ## Hunt procedure
```

## 2026-11-02 23:13 — 11 diff lines
- items: 12 (supported 10), FP rules 0, chains 1, state researching
- still missing: fp_rules

```diff
--- windows_privesc_token@current
+++ windows_privesc_token@new
@@ -83,7 +83,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/network/active-directory/windows_privesc_token/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id windows_privesc_token`
+Full class document: `skills/network/active-directory/windows_privesc_token/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id windows_privesc_token`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 12 (supported 10), FP rules 0, chains 1, state researching
- still missing: fp_rules

```diff
--- windows_privesc_token@current
+++ windows_privesc_token@new
@@ -5,7 +5,8 @@
 
 # Windows Privilege Escalation via Token Manipulation — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 00:40 — 24 diff lines
- items: 13 (supported 11), FP rules 0, chains 1, state researching
- still missing: fp_rules

```diff
--- windows_privesc_token@current
+++ windows_privesc_token@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP A09:2021
-> evidence: 12 items, 10 supported, 0 FP rules, 1 chains
+> evidence: 13 items, 11 supported, 0 FP rules, 1 chains
 > maturity: **researching** — missing: fp_rules
 
 A low-privilege token is exchanged for a token acting as a more privileged principal, so the escalation happens in the token the process holds rather than in code execution.
@@ -53,6 +53,12 @@
   - **Disproof:** No handle to a higher-privilege token can be obtained, or the privilege alone is not sufficient to open one.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
 
+## Tests
+
+- A token theft test verifies SeImpersonatePrivilege escalation by comparing whoami /groups in a child process against the parent access token baseline.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That rules out mere membership in Administrators without a stolen primary token.
+  - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants>
+
 ## Impact framing
 
 - LSASS is the local component that both caches hashed credentials in memory and issues access tokens, so SYSTEM-level read access there yields credential material and token leverage.  _(merged 1 duplicate row(s))_
```

## 2026-11-04 00:46 — 29 diff lines
- items: 13 (supported 11), FP rules 2, chains 1, state mature

```diff
--- windows_privesc_token@current
+++ windows_privesc_token@new
@@ -11,8 +11,8 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP A09:2021
-> evidence: 13 items, 11 supported, 0 FP rules, 1 chains
-> maturity: **researching** — missing: fp_rules
+> evidence: 13 items, 11 supported, 2 FP rules, 1 chains
+> maturity: **mature**
 
 A low-privilege token is exchanged for a token acting as a more privileged principal, so the escalation happens in the token the process holds rather than in code execution.
 
@@ -65,6 +65,15 @@
   - **Disproof:** LSASS memory cannot be read even from an elevated or SYSTEM context.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/authentication-credentials-uac-and-efs.md>
 
+## Rejected before you report
+
+- **A token with SeImpersonatePrivilege proves token impersonation is possible**
+  - Killed by: no service impersonated clients on the host and the token was never duplicated, so the privilege existed but was never exercised
+  - Rule: a privilege in a token is not impersonation; require a service that actually impersonates a client before claiming token abuse
+- **A SYSTEM token on a low-privilege process proves privilege escalation**
+  - Killed by: the process ran as a service account with a restricted token and never held a SYSTEM token, so no escalation path existed
+  - Rule: a process name that looks privileged is not a SYSTEM token; require the token itself to show a SYSTEM owner and high integrity
+
 
 ## Hunt procedure
 
```

## 2026-11-04 00:50 — 57 diff lines
- items: 19 (supported 17), FP rules 2, chains 1, state mature

```diff
--- windows_privesc_token@current
+++ windows_privesc_token@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP A09:2021
-> evidence: 13 items, 11 supported, 2 FP rules, 1 chains
+> evidence: 19 items, 17 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 A low-privilege token is exchanged for a token acting as a more privileged principal, so the escalation happens in the token the process holds rather than in code execution.
@@ -49,21 +49,45 @@
 - A process spawned by a compromised high-privilege process inherits that parent's primary token, so hijacking its child processes carries the parent's identity and access.  _(merged 1 duplicate row(s))_
   - **Disproof:** A child process launched by the privileged parent runs under a lower-privilege identity with a different primary token.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
+- Copying an access token from a privileged process and applying it to a new process makes the new process run under the victim process security context, which is how token stealing converts a medium-privilege foothold into SYSTEM execution.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the new process runs under the original test account context and the context listing matches the baseline, so the copied token was not applied to the process The distinguishing check is the security context of the process started under the copied token versus the security context of the baseline process started normally If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges>
 - SeImpersonatePrivilege lets a process impersonate any token it can get a handle to, without ever creating one, so every reachable higher-privilege token handle is a potential escalation.  _(merged 1 duplicate row(s))_
   - **Disproof:** No handle to a higher-privilege token can be obtained, or the privilege alone is not sufficient to open one.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
+- The AdjustTokenPrivileges function can only enable or disable privileges the token already holds and can never add a new privilege, so a token without SeDebugPrivilege cannot gain it by adjustment alone.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the token gains the requested privilege after the adjustment call and the resulting privilege list differs from the baseline, so the adjustment added a privilege the token did not hold The distinguishing check is the privilege list after the adjustment call versus the baseline privilege list of the same token If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges>
 
 ## Tests
 
+- A token impersonation test is proven when a process started after impersonation carries the security context of the impersonated account, while the same process started without impersonation carries the original context.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the process started after impersonation shows the original account identity and groups identical to the baseline, so the impersonation token was not adopted by the process The distinguishing check is the effective identity and groups of the impersonated-context process versus the baseline process started without impersonation If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges>
 - A token theft test verifies SeImpersonatePrivilege escalation by comparing whoami /groups in a child process against the parent access token baseline.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That rules out mere membership in Administrators without a stolen primary token.
   - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants>
+
+## Validation bar (how to prove it)
+
+- AdjustTokenPrivileges with DisableAllPrivileges set to FALSE enables a disabled privilege already present in a token, so a process holding the privilege in disabled state can turn it on without any new grant.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the privilege stays disabled after the adjustment call and the state matches the baseline exactly, so the call did not enable the requested privilege The distinguishing check is the privilege state after the adjustment call versus the privilege state recorded in the baseline token information If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges>
 
 ## Impact framing
 
 - LSASS is the local component that both caches hashed credentials in memory and issues access tokens, so SYSTEM-level read access there yields credential material and token leverage.  _(merged 1 duplicate row(s))_
   - **Disproof:** LSASS memory cannot be read even from an elevated or SYSTEM context.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/authentication-credentials-uac-and-efs.md>
+
+## Variants
+
+- A token obtained on a compromised host can authenticate to a remote system as the token account where that account holds the needed permissions, so token reuse turns local token theft into lateral movement.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the remote authentication with the captured token is rejected and no remote session identity is produced, so the token does not authenticate to the remote system The distinguishing check is the remote session identity for the captured-token authentication versus the remote session identity for the baseline test credentials If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges>
+- The runas command and the Windows API can create impersonation tokens for any standard user, so creating a token for a victim account needs no administrator account.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when no new logon session token is created for the test account and the token context matches the baseline, so the runas path does not mint a token for a standard user The distinguishing check is the token context of the session created by runas versus the baseline token context available to the standard test user If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges>
 
 ## Rejected before you report
 
```

## 2026-11-04 02:16 — 103 diff lines
- items: 33 (supported 31), FP rules 3, chains 1, state mature

```diff
--- windows_privesc_token@current
+++ windows_privesc_token@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP A09:2021
-> evidence: 19 items, 17 supported, 2 FP rules, 1 chains
+> evidence: 33 items, 31 supported, 3 FP rules, 1 chains
 > maturity: **mature**
 
 A low-privilege token is exchanged for a token acting as a more privileged principal, so the escalation happens in the token the process holds rather than in code execution.
@@ -25,6 +25,9 @@
 - Any path that creates or associates a primary token with a process needs elevated privilege, so token-manipulation escalation can only be reached from an already-elevated or impersonation-capable context.  _(merged 1 duplicate row(s))_
   - **Disproof:** A non-elevated process successfully creates or associates a primary token with a process.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
+- CreateProcessWithTokenW needs SeImpersonatePrivilege, so the privilege check is a prerequisite before any create-process-with-token escalation claim.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the caller holds no SeImpersonatePrivilege and the creation still succeeds; then the privilege is not the gate and the prerequisite is misidentified.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
 - Integrity level is the write barrier: a process below an object's integrity level cannot modify it, so escalation must land a token at or above the target's level.  _(merged 1 duplicate row(s))_
   - **Disproof:** A medium-integrity process successfully modifies an object at high or system integrity.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/integrity-levels.md>
@@ -34,6 +37,9 @@
 
 ## Recon signals (where to look)
 
+- A token manipulation chain signal fires when token APIs are followed by a new process under a different security context, because the sequence distinguishes theft from ordinary process creation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every new process by the parent runs under the parent's own context; then there is no token manipulation chain and the signal must not fire.
+  - Sources: <https://attack.mitre.org/techniques/T1134/002/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens>
 - A token swap that starts a process under another account is recorded in Security event 4648, which carries the SID of the account that requested the new logon session separately from the account whose credentials were used, so a token-escalation hunt compares those two fields instead of trusting the parent process's access token.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if replaying `runas /user:other cmd.exe` on a host with Audit Logon enabled produces no 4648 record at all, or if the Subject and the credentials-used account are always identical because the child inherited the caller's own token; then this event carries no evidence of the swap and a hunt keyed on it is chasing a routine event. Also wrong as a discriminator when scheduled-task and svchost-initiated 4648 volume on the estate exceeds the number of mismatched rows.
   - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4648>
@@ -52,6 +58,15 @@
 - Copying an access token from a privileged process and applying it to a new process makes the new process run under the victim process security context, which is how token stealing converts a medium-privilege foothold into SYSTEM execution.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the new process runs under the original test account context and the context listing matches the baseline, so the copied token was not applied to the process The distinguishing check is the security context of the process started under the copied token versus the security context of the baseline process started normally If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges>
+- CreateProcessWithTokenW and CreateProcessAsUserW create a new process under another user's token, so a stolen token directly becomes a new privileged process.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the child process runs under the caller's own token because the supplied token was rejected or lacked the required access; then no new security context was created.
+  - Sources: <https://attack.mitre.org/techniques/T1134/002/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens>
+- DuplicateTokenEx duplicates an existing access token and ImpersonateLoggedOnUser lets the calling thread impersonate that logged-on user's security context, so a duplicated token escalates the thread.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the duplicated token cannot be impersonated because its level is below SecurityImpersonation or the caller lacks the required access; then the thread keeps its own context and no escalation occurs.
+  - Sources: <https://attack.mitre.org/techniques/T1134/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-impersonateloggedonuser>
+- LogonUser and LsaLogonUser create a brand-new token for a different user, and SetThreadToken assigns it to a thread, so known credentials become a fresh impersonation token.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if LogonUser fails because the credentials are invalid or the account cannot log on, or SetThreadToken rejects the token; then no new token exists to impersonate.
+  - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants>
 - SeImpersonatePrivilege lets a process impersonate any token it can get a handle to, without ever creating one, so every reachable higher-privilege token handle is a potential escalation.  _(merged 1 duplicate row(s))_
   - **Disproof:** No handle to a higher-privilege token can be obtained, or the privilege alone is not sufficient to open one.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
@@ -61,18 +76,39 @@
 
 ## Tests
 
+- A stolen-token test compares a child process created with a duplicated token against the same child created normally, because only a changed security context proves the token was used.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if both children run under identical tokens and contexts; then the supplied token never governed the child and no token theft is proven.
+  - Sources: <https://attack.mitre.org/techniques/T1134/002/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-gettokeninformation>
+- A token impersonation test compares SecurityImpersonation and SecurityDelegation tokens against SecurityIdentification tokens, because only the higher levels permit impersonation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every token level impersonates equally, including SecurityIdentification; then the level check is absent and the test proves nothing about the level.
+  - Sources: <https://attack.mitre.org/techniques/T1134/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-impersonateloggedonuser>
 - A token impersonation test is proven when a process started after impersonation carries the security context of the impersonated account, while the same process started without impersonation carries the original context.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the process started after impersonation shows the original account identity and groups identical to the baseline, so the impersonation token was not adopted by the process The distinguishing check is the effective identity and groups of the impersonated-context process versus the baseline process started without impersonation If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges>
 - A token theft test verifies SeImpersonatePrivilege escalation by comparing whoami /groups in a child process against the parent access token baseline.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That rules out mere membership in Administrators without a stolen primary token.
   - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants>
+- A token triage test queries GetTokenInformation for the user, groups and privileges of a captured token, because a username alone does not prove the token reaches the target.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the queried token shows the same user, groups and privileges as the baseline, or the query fails for lack of TOKEN_QUERY access; then the captured token is not a distinct escalation candidate.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
 
 ## Validation bar (how to prove it)
 
+- A restricted-token validation confirms CreateRestrictedToken deleted the privileges it claims to delete, because the new token is only restricted if the privileges are actually absent.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the restricted token still holds every privilege of the existing token; then nothing was deleted and the restriction claim fails.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
 - AdjustTokenPrivileges with DisableAllPrivileges set to FALSE enables a disabled privilege already present in a token, so a process holding the privilege in disabled state can turn it on without any new grant.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the privilege stays disabled after the adjustment call and the state matches the baseline exactly, so the call did not enable the requested privilege The distinguishing check is the privilege state after the adjustment call versus the privilege state recorded in the baseline token information If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges>
+- An impersonation validation checks whether a token's level is at least SecurityImpersonation before claiming local impersonation, because lower levels cannot impersonate even with SeImpersonatePrivilege.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if impersonation succeeds with a SecurityIdentification token or fails with a SecurityImpersonation token; then the level does not govern the outcome and the validation is invalid.
+  - Sources: <https://attack.mitre.org/techniques/T1134/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-impersonateloggedonuser>
+
+## False-positive rules (when to reject it)
+
+- An enabled SeImpersonatePrivilege alone does not prove token escalation, because escalation also requires an impersonatable client token from a privileged service.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if a vulnerable service impersonates clients and its token handle is obtainable by the test account; then the privilege does combine into an escalation path.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
 
 ## Impact framing
 
@@ -85,6 +121,15 @@
 - A token obtained on a compromised host can authenticate to a remote system as the token account where that account holds the needed permissions, so token reuse turns local token theft into lateral movement.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the remote authentication with the captured token is rejected and no remote session identity is produced, so the token does not authenticate to the remote system The distinguishing check is the remote session identity for the captured-token authentication versus the remote session identity for the baseline test credentials If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges>
+- An impersonation token lets a server thread act as the client while a primary token defines the process, so confusing the two token types misdirects the escalation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the thread holds no impersonation token distinct from the process primary token; then no client context is available to impersonate.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
+- The LUA restricted-token variant runs a process under a restricted token with most privileges disabled, so a filtered token governs the child instead of the full token.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the LUA child holds the same privileges as the full-token baseline; then the restricted token never governed the child.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
+- The runas /netonly variant creates a LOGON32_LOGON_NEW_CREDENTIALS token that keeps the local identity while authenticating remotely, so lateral movement uses a token that looks local.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the /netonly process keeps no local identity match or remote authentication uses the caller's credentials; then the variant token did not govern either context.
+  - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
 - The runas command and the Windows API can create impersonation tokens for any standard user, so creating a token for a victim account needs no administrator account.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when no new logon session token is created for the test account and the token context matches the baseline, so the runas path does not mint a token for a standard user The distinguishing check is the token context of the session created by runas versus the baseline token context available to the standard test user If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges>
```

## 2026-11-04 02:51 — 24 diff lines
- items: 33 (supported 31), FP rules 5, chains 1, state mature

```diff
--- windows_privesc_token@current
+++ windows_privesc_token@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP A09:2021
-> evidence: 33 items, 31 supported, 3 FP rules, 1 chains
+> evidence: 33 items, 31 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 A low-privilege token is exchanged for a token acting as a more privileged principal, so the escalation happens in the token the process holds rather than in code execution.
@@ -142,6 +142,12 @@
 - **A SYSTEM token on a low-privilege process proves privilege escalation**
   - Killed by: the process ran as a service account with a restricted token and never held a SYSTEM token, so no escalation path existed
   - Rule: a process name that looks privileged is not a SYSTEM token; require the token itself to show a SYSTEM owner and high integrity
+- **An enabled SeImpersonatePrivilege alone does not prove token escalation, because escalation also requires an impersonatable client token from a privileged service.**
+  - Killed by: Wrong if a vulnerable service impersonates clients and its token handle is obtainable by the test account; then the privilege does combine into an escalation path.
+  - Rule: An enabled SeImpersonatePrivilege alone does not prove token escalation, because escalation also requires an impersonatable client token from a privileged service.
+- **SeDebugPrivilege enabled on the token proves token theft is possible**
+  - Killed by: the open of the SYSTEM process was denied despite the enabled privilege, so no token was obtained
+  - Rule: an enabled privilege is not access; require an actual open or duplication of a higher-privilege token before reporting token abuse
 
 
 ## Hunt procedure
```

## 2026-11-04 05:12 — 31 diff lines
- items: 35 (supported 33), FP rules 5, chains 1, state mature

```diff
--- windows_privesc_token@current
+++ windows_privesc_token@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP A09:2021
-> evidence: 33 items, 31 supported, 5 FP rules, 1 chains
+> evidence: 35 items, 33 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 A low-privilege token is exchanged for a token acting as a more privileged principal, so the escalation happens in the token the process holds rather than in code execution.
@@ -76,6 +76,9 @@
 
 ## Tests
 
+- A Windows token test is proven when successful authentication causes the LSA to create a logon session and produce an access token, because the token is created only after authentication completes.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when failed authentication still produces a token matching the baseline, so token creation did not depend on authentication. The distinguishing check is the failed-auth token result versus the baseline.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens> · <https://www.elastic.co/blog/introduction-to-windows-tokens-for-security-practitioners>
 - A stolen-token test compares a child process created with a duplicated token against the same child created normally, because only a changed security context proves the token was used.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if both children run under identical tokens and contexts; then the supplied token never governed the child and no token theft is proven.
   - Sources: <https://attack.mitre.org/techniques/T1134/002/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-gettokeninformation>
@@ -103,6 +106,9 @@
 - An impersonation validation checks whether a token's level is at least SecurityImpersonation before claiming local impersonation, because lower levels cannot impersonate even with SeImpersonatePrivilege.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if impersonation succeeds with a SecurityIdentification token or fails with a SecurityImpersonation token; then the level does not govern the outcome and the validation is invalid.
   - Sources: <https://attack.mitre.org/techniques/T1134/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-impersonateloggedonuser>
+- An impersonation validation is proven when a threat actor with the impersonate user right tricks a client into connecting and then impersonates that client to elevate access, because the impersonated token carries the client's level.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when impersonation does not elevate access beyond the baseline and matches the lower-level control, so the client level was not assumed. The distinguishing check is the impersonated access level versus the baseline.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens> · <https://www.tenable.com/audits/items/CIS_Microsoft_Windows_Server_2025_v2.0.0_L1_MS.audit:ec75d73c859ba9add210c18de30c4568>
 
 ## False-positive rules (when to reject it)
 
```

## 2026-11-05 03:58 — 21 diff lines
- items: 35 (supported 32), FP rules 5, chains 1, state mature

```diff
--- windows_privesc_token@current
+++ windows_privesc_token@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP A09:2021
-> evidence: 35 items, 33 supported, 5 FP rules, 1 chains
+> evidence: 35 items, 32 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 A low-privilege token is exchanged for a token acting as a more privileged principal, so the escalation happens in the token the process holds rather than in code execution.
@@ -22,9 +22,6 @@
 - A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be restored before retrying.  _(merged 1 duplicate row(s))_
   - **Disproof:** The token already lists both privileges and the potato run still fails to yield a SYSTEM process.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
-- Any path that creates or associates a primary token with a process needs elevated privilege, so token-manipulation escalation can only be reached from an already-elevated or impersonation-capable context.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A non-elevated process successfully creates or associates a primary token with a process.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
 - CreateProcessWithTokenW needs SeImpersonatePrivilege, so the privilege check is a prerequisite before any create-process-with-token escalation claim.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the caller holds no SeImpersonatePrivilege and the creation still succeeds; then the privilege is not the gate and the prerequisite is misidentified.
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
```

## 2026-11-05 10:22 — 34 diff lines
- items: 35 (supported 35), FP rules 7, chains 1, state mature

```diff
--- windows_privesc_token@current
+++ windows_privesc_token@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP A09:2021
-> evidence: 35 items, 32 supported, 5 FP rules, 1 chains
+> evidence: 35 items, 35 supported, 7 FP rules, 1 chains
 > maturity: **mature**
 
 A low-privilege token is exchanged for a token acting as a more privileged principal, so the escalation happens in the token the process holds rather than in code execution.
@@ -22,6 +22,9 @@
 - A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be restored before retrying.  _(merged 1 duplicate row(s))_
   - **Disproof:** The token already lists both privileges and the potato run still fails to yield a SYSTEM process.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
+- Any path that creates or associates a primary token with a process needs elevated privilege, so token-manipulation escalation can only be reached from an already-elevated or impersonation-capable context.  _(merged 1 duplicate row(s))_
+  - **Disproof:** A non-elevated process successfully creates or associates a primary token with a process.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
 - CreateProcessWithTokenW needs SeImpersonatePrivilege, so the privilege check is a prerequisite before any create-process-with-token escalation claim.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the caller holds no SeImpersonatePrivilege and the creation still succeeds; then the privilege is not the gate and the prerequisite is misidentified.
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
@@ -112,6 +115,12 @@
 - An enabled SeImpersonatePrivilege alone does not prove token escalation, because escalation also requires an impersonatable client token from a privileged service.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if a vulnerable service impersonates clients and its token handle is obtainable by the test account; then the privilege does combine into an escalation path.
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
+- Reject a windows_privesc_token finding until it is distinguished from the adjacent behaviour this class also covers. "A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be..." and "SeImpersonatePrivilege lets a process impersonate any token it can get a handle to, without ever creating one, so every reachable higher-privilege token handle is a potential escalation." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "SeImpersonatePrivilege lets a process impersonate any token it can get" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
+- Reject a windows_privesc_token finding until it is distinguished from the adjacent behaviour this class also covers. "After alternate credentials are supplied, whoami can still show the original local user and groups while outbound SMB, WinRM, LDAP, HTTP, Kerberos or NTLM access happens as the other account, so local identity output is not evidence of who..." and "A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A failed potato-family run against a service account is often a filter" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
 
 ## Impact framing
 
```

## 2026-11-05 15:22 — 53 diff lines
- items: 40 (supported 40), FP rules 7, chains 1, state mature

```diff
--- windows_privesc_token@current
+++ windows_privesc_token@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP A09:2021
-> evidence: 35 items, 35 supported, 7 FP rules, 1 chains
+> evidence: 40 items, 40 supported, 7 FP rules, 1 chains
 > maturity: **mature**
 
 A low-privilege token is exchanged for a token acting as a more privileged principal, so the escalation happens in the token the process holds rather than in code execution.
@@ -49,6 +49,12 @@
 
 ## Techniques (what to change)
 
+- 56 new gadgets in Node.js and 67 in Deno (19 leading to RCE, 31 to privilege escalation) exist in the *runtimes themselves* (V8), not just third-party libraries — any app on the runtime is exploitable if it pollutes the right key. DIGEST mentions "universal gadgets" generically without the systematic runtime inventory.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** The polluted key never reaches a runtime gadget (no child-process/env/module load change in logs), or the runtime version is patched / prototypes are frozen.
+  - Sources: <https://www.usenix.org/conference/usenixsecurity23/presentation/shcherbakov> · <https://dl.acm.org/doi/10.5555/3698900.3699107>
+- 9 userInfo > If the attacker successfully gains administrative privileges, they can impersonate the server to probe their target’s network for additional vulnerabilities.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when gaining administrative privileges does not allow impersonating the server to probe the network, or when the XXE payload does not resolve the external entity. Settle it by submitting the userInfo XXE document and checking whether the external entity is fetched and the response is used for probing; if the entity is not resolved, the impersonation does not occur.
+  - Sources: <https://bishopfox.com/blog/phpspreadsheet-versions1.5.0-xxe-advisory> · <https://snyk.io/blog/find-and-fix-xml-entity-vulnerabilities/>
 - A process holding SeCreateTokenPrivilege builds a brand-new primary token whose group SIDs it chooses instead of impersonating an existing one, so adding S-1-5-32-544 (BUILTIN\Administrators) to that token escalates privilege without ever opening a SYSTEM token handle.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if a lab host whose account does hold SeCreateTokenPrivilege still cannot get a child process running with S-1-5-32-544 enabled and not deny-only, or if the token can only be created by a caller that is already LocalSystem: the LocalSystem-only grant is then the escalation boundary rather than the token construction, and this hunt step is pointing at the wrong privilege. Also wrong if the child's groups show S-1-5-32-544 as Enabled while the parent already had it Enabled, since that is inheritance and not escalation.
   - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
@@ -67,12 +73,18 @@
 - LogonUser and LsaLogonUser create a brand-new token for a different user, and SetThreadToken assigns it to a thread, so known credentials become a fresh impersonation token.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if LogonUser fails because the credentials are invalid or the account cannot log on, or SetThreadToken rejects the token; then no new token exists to impersonate.
   - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants>
+- NTLM relay attacks often result in the attacker gaining privilege escalation by relaying the authentication to a service with higher privileges, allowing the attacker to further the attack.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when relayed authentication to a higher-privilege service is rejected due to signing, channel binding, or Extended Protection, and no privilege escalation follows. Settle it by coercing a victim authentication and relaying it to the privileged service; if the service rejects the relayed authentication, no escalation is gained.
+  - Sources: <https://academy.hackthebox.com/course/preview/adcs-attacks> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-certificate-services-adcs-against-exploitation/>
 - SeImpersonatePrivilege lets a process impersonate any token it can get a handle to, without ever creating one, so every reachable higher-privilege token handle is a potential escalation.  _(merged 1 duplicate row(s))_
   - **Disproof:** No handle to a higher-privilege token can be obtained, or the privilege alone is not sufficient to open one.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
 - The AdjustTokenPrivileges function can only enable or disable privileges the token already holds and can never add a new privilege, so a token without SeDebugPrivilege cannot gain it by adjustment alone.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the token gains the requested privilege after the adjustment call and the resulting privilege list differs from the baseline, so the adjustment added a privilege the token did not hold The distinguishing check is the privilege list after the adjustment call versus the baseline privilege list of the same token If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges>
+- These templates allow low privilege users to request certificates that impersonate high-privileged accounts, such as domain administrators leading to privilege escalation because attackers can request certificates that allow them to authenticate with elevated privileges.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a low-privileged user requesting a certificate for a high-privileged account is denied, or the issued certificate cannot be used for elevated authentication. Settle it by submitting the certificate request as the low-privileged account and attempting Kerberos authentication with it; if enrollment is denied or authentication as the privileged account fails, the escalation does not occur.
+  - Sources: <https://attack.mitre.org/techniques/T1649/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-certificate-services-adcs-against-exploitation/> · <https://www.thehacker.recipes/ad/movement/adcs/certificate-templates>
 
 ## Tests
 
@@ -127,6 +139,9 @@
 - LSASS is the local component that both caches hashed credentials in memory and issues access tokens, so SYSTEM-level read access there yields credential material and token leverage.  _(merged 1 duplicate row(s))_
   - **Disproof:** LSASS memory cannot be read even from an elevated or SYSTEM context.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/authentication-credentials-uac-and-efs.md>
+- The impact of a frameable state-changing page is that a foreign origin can force an authenticated user's action and capture a per-page token, turning one redressed click into privilege escalation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Disproof is a state-change requirement: the framed route takes no state-changing action on a single click, or requires a second factor the click alone cannot satisfy, or the token on the page is not reachable from the framed context. Also disproof: the framed response sets `SameSite` on its session cookie such that the cross-site POST carries no session at all, so there is no authenticated victim to act as. Any of these collapses the impact to nuisance.
+  - Sources: <https://blog.cloudflare.com/custom-headers-for-pages/> · <https://github.blog/engineering/platform-security/githubs-post-csp-journey/>
 
 ## Variants
 
```

## 2026-11-29 04:15 — 11 diff lines
- items: 40 (supported 40), FP rules 7, chains 1, state mature

```diff
--- windows_privesc_token@current
+++ windows_privesc_token@new
@@ -1,6 +1,8 @@
 ---
 name: windows_privesc_token-hunting
 description: Use when hunting Windows Privilege Escalation via Token Manipulation in a ad target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
