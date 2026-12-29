# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 48 (supported 40), FP rules 7, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-06 05:34 — 202 diff lines
- items: 8 (supported 8), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- windows_privesc_token@current
+++ windows_privesc_token@new
@@ -14,171 +14,41 @@
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
-> surface `ad` · CWE CWE-269 · OWASP A09:2021
-> evidence: 48 items, 40 supported, 7 FP rules, 1 chains
-> maturity: **mature**
+> surface `ad` · CWE CWE-269 · OWASP —
+> evidence: 8 items, 8 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
 A low-privilege token is exchanged for a token acting as a more privileged principal, so the escalation happens in the token the process holds rather than in code execution.
 
+**Also called:** token manipulation, rogue process token, token impersonation, duplicate token, steal token, token privileges, adjust token privileges, potato family, rotten potato, print spooler potato, juicy potato, sweet potato, rotten potato
 
-## Prerequisites (do not start without these)
-
-- A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be restored before retrying.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The token already lists both privileges and the potato run still fails to yield a SYSTEM process.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
-- Any path that creates or associates a primary token with a process needs elevated privilege, so token-manipulation escalation can only be reached from an already-elevated or impersonation-capable context.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A non-elevated process successfully creates or associates a primary token with a process.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
-- CreateProcessWithTokenW needs SeImpersonatePrivilege, so the privilege check is a prerequisite before any create-process-with-token escalation claim.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the caller holds no SeImpersonatePrivilege and the creation still succeeds; then the privilege is not the gate and the prerequisite is misidentified.
-  - Sources: <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
-- Integrity level is the write barrier: a process below an object's integrity level cannot modify it, so escalation must land a token at or above the target's level.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A medium-integrity process successfully modifies an object at high or system integrity.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/integrity-levels.md>
-- Token impersonation is only usable when the target token belongs to the same user and its integrity level does not exceed the current process's, which bounds which tokens are worth hunting for.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A token from a different user, or one at a higher integrity level, is successfully impersonated without those conditions holding.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
-
-## Recon signals (where to look)
-
-- A token manipulation chain signal fires when token APIs are followed by a new process under a different security context, because the sequence distinguishes theft from ordinary process creation.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if every new process by the parent runs under the parent's own context; then there is no token manipulation chain and the signal must not fire.
-  - Sources: <https://attack.mitre.org/techniques/T1134/002/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens>
-- A token swap that starts a process under another account is recorded in Security event 4648, which carries the SID of the account that requested the new logon session separately from the account whose credentials were used, so a token-escalation hunt compares those two fields instead of trusting the parent process's access token.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if replaying `runas /user:other cmd.exe` on a host with Audit Logon enabled produces no 4648 record at all, or if the Subject and the credentials-used account are always identical because the child inherited the caller's own token; then this event carries no evidence of the swap and a hunt keyed on it is chasing a routine event. Also wrong as a discriminator when scheduled-task and svchost-initiated 4648 volume on the estate exceeds the number of mismatched rows.
-  - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4648>
-- After alternate credentials are supplied, whoami can still show the original local user and groups while outbound SMB, WinRM, LDAP, HTTP, Kerberos or NTLM access happens as the other account, so local identity output is not evidence of who the network traffic belongs to.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The process's local identity, groups, or integrity level also change to the alternate account.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
 
 ## Techniques (what to change)
 
-- 56 new gadgets in Node.js and 67 in Deno (19 leading to RCE, 31 to privilege escalation) exist in the *runtimes themselves* (V8), not just third-party libraries — any app on the runtime is exploitable if it pollutes the right key. DIGEST mentions "universal gadgets" generically without the systematic runtime inventory.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** The polluted key never reaches a runtime gadget (no child-process/env/module load change in logs), or the runtime version is patched / prototypes are frozen.
-  - Sources: <https://www.usenix.org/conference/usenixsecurity23/presentation/shcherbakov> · <https://dl.acm.org/doi/10.5555/3698900.3699107>
-- 9 userInfo > If the attacker successfully gains administrative privileges, they can impersonate the server to probe their target’s network for additional vulnerabilities.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when gaining administrative privileges does not allow impersonating the server to probe the network, or when the XXE payload does not resolve the external entity. Settle it by submitting the userInfo XXE document and checking whether the external entity is fetched and the response is used for probing; if the entity is not resolved, the impersonation does not occur.
-  - Sources: <https://bishopfox.com/blog/phpspreadsheet-versions1.5.0-xxe-advisory> · <https://snyk.io/blog/find-and-fix-xml-entity-vulnerabilities/>
-- A process holding SeCreateTokenPrivilege builds a brand-new primary token whose group SIDs it chooses instead of impersonating an existing one, so adding S-1-5-32-544 (BUILTIN\Administrators) to that token escalates privilege without ever opening a SYSTEM token handle.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if a lab host whose account does hold SeCreateTokenPrivilege still cannot get a child process running with S-1-5-32-544 enabled and not deny-only, or if the token can only be created by a caller that is already LocalSystem: the LocalSystem-only grant is then the escalation boundary rather than the token construction, and this hunt step is pointing at the wrong privilege. Also wrong if the child's groups show S-1-5-32-544 as Enabled while the parent already had it Enabled, since that is inheritance and not escalation.
-  - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
-- A process spawned by a compromised high-privilege process inherits that parent's primary token, so hijacking its child processes carries the parent's identity and access.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A child process launched by the privileged parent runs under a lower-privilege identity with a different primary token.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
-- Copying an access token from a privileged process and applying it to a new process makes the new process run under the victim process security context, which is how token stealing converts a medium-privilege foothold into SYSTEM execution.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the new process runs under the original test account context and the context listing matches the baseline, so the copied token was not applied to the process The distinguishing check is the security context of the process started under the copied token versus the security context of the baseline process started normally If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges>
-- CreateProcessWithTokenW and CreateProcessAsUserW create a new process under another user's token, so a stolen token directly becomes a new privileged process.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the child process runs under the caller's own token because the supplied token was rejected or lacked the required access; then no new security context was created.
-  - Sources: <https://attack.mitre.org/techniques/T1134/002/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens>
-- DuplicateTokenEx duplicates an existing access token and ImpersonateLoggedOnUser lets the calling thread impersonate that logged-on user's security context, so a duplicated token escalates the thread.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the duplicated token cannot be impersonated because its level is below SecurityImpersonation or the caller lacks the required access; then the thread keeps its own context and no escalation occurs.
-  - Sources: <https://attack.mitre.org/techniques/T1134/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-impersonateloggedonuser>
-- LogonUser and LsaLogonUser create a brand-new token for a different user, and SetThreadToken assigns it to a thread, so known credentials become a fresh impersonation token.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if LogonUser fails because the credentials are invalid or the account cannot log on, or SetThreadToken rejects the token; then no new token exists to impersonate.
-  - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants>
-- NTLM relay attacks often result in the attacker gaining privilege escalation by relaying the authentication to a service with higher privileges, allowing the attacker to further the attack.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when relayed authentication to a higher-privilege service is rejected due to signing, channel binding, or Extended Protection, and no privilege escalation follows. Settle it by coercing a victim authentication and relaying it to the privileged service; if the service rejects the relayed authentication, no escalation is gained.
-  - Sources: <https://academy.hackthebox.com/course/preview/adcs-attacks> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-certificate-services-adcs-against-exploitation/>
-- SeImpersonatePrivilege lets a process impersonate any token it can get a handle to, without ever creating one, so every reachable higher-privilege token handle is a potential escalation.  _(merged 1 duplicate row(s))_
-  - **Disproof:** No handle to a higher-privilege token can be obtained, or the privilege alone is not sufficient to open one.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
-- The AdjustTokenPrivileges function can only enable or disable privileges the token already holds and can never add a new privilege, so a token without SeDebugPrivilege cannot gain it by adjustment alone.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the token gains the requested privilege after the adjustment call and the resulting privilege list differs from the baseline, so the adjustment added a privilege the token did not hold The distinguishing check is the privilege list after the adjustment call versus the baseline privilege list of the same token If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges>
-- These templates allow low privilege users to request certificates that impersonate high-privileged accounts, such as domain administrators leading to privilege escalation because attackers can request certificates that allow them to authenticate with elevated privileges.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when a low-privileged user requesting a certificate for a high-privileged account is denied, or the issued certificate cannot be used for elevated authentication. Settle it by submitting the certificate request as the low-privileged account and attempting Kerberos authentication with it; if enrollment is denied or authentication as the privileged account fails, the escalation does not occur.
-  - Sources: <https://attack.mitre.org/techniques/T1649/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-certificate-services-adcs-against-exploitation/> · <https://www.thehacker.recipes/ad/movement/adcs/certificate-templates>
-
-## Tests
-
-- A Windows token test is proven when successful authentication causes the LSA to create a logon session and produce an access token, because the token is created only after authentication completes.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when failed authentication still produces a token matching the baseline, so token creation did not depend on authentication. The distinguishing check is the failed-auth token result versus the baseline.
-  - Sources: <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens> · <https://www.elastic.co/blog/introduction-to-windows-tokens-for-security-practitioners>
-- A stolen-token test compares a child process created with a duplicated token against the same child created normally, because only a changed security context proves the token was used.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if both children run under identical tokens and contexts; then the supplied token never governed the child and no token theft is proven.
-  - Sources: <https://attack.mitre.org/techniques/T1134/002/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-gettokeninformation>
-- A token impersonation test compares SecurityImpersonation and SecurityDelegation tokens against SecurityIdentification tokens, because only the higher levels permit impersonation.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if every token level impersonates equally, including SecurityIdentification; then the level check is absent and the test proves nothing about the level.
-  - Sources: <https://attack.mitre.org/techniques/T1134/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-impersonateloggedonuser>
-- A token impersonation test is proven when a process started after impersonation carries the security context of the impersonated account, while the same process started without impersonation carries the original context.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the process started after impersonation shows the original account identity and groups identical to the baseline, so the impersonation token was not adopted by the process The distinguishing check is the effective identity and groups of the impersonated-context process versus the baseline process started without impersonation If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges>
-- A token theft test verifies SeImpersonatePrivilege escalation by comparing whoami /groups in a child process against the parent access token baseline.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That rules out mere membership in Administrators without a stolen primary token.
-  - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants>
-- A token triage test queries GetTokenInformation for the user, groups and privileges of a captured token, because a username alone does not prove the token reaches the target.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the queried token shows the same user, groups and privileges as the baseline, or the query fails for lack of TOKEN_QUERY access; then the captured token is not a distinct escalation candidate.
-  - Sources: <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
-
-## Validation bar (how to prove it)
-
-- A restricted-token validation confirms CreateRestrictedToken deleted the privileges it claims to delete, because the new token is only restricted if the privileges are actually absent.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the restricted token still holds every privilege of the existing token; then nothing was deleted and the restriction claim fails.
-  - Sources: <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
-- AdjustTokenPrivileges with DisableAllPrivileges set to FALSE enables a disabled privilege already present in a token, so a process holding the privilege in disabled state can turn it on without any new grant.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the privilege stays disabled after the adjustment call and the state matches the baseline exactly, so the call did not enable the requested privilege The distinguishing check is the privilege state after the adjustment call versus the privilege state recorded in the baseline token information If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges>
-- An impersonation validation checks whether a token's level is at least SecurityImpersonation before claiming local impersonation, because lower levels cannot impersonate even with SeImpersonatePrivilege.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if impersonation succeeds with a SecurityIdentification token or fails with a SecurityImpersonation token; then the level does not govern the outcome and the validation is invalid.
-  - Sources: <https://attack.mitre.org/techniques/T1134/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-impersonateloggedonuser>
-- An impersonation validation is proven when a threat actor with the impersonate user right tricks a client into connecting and then impersonates that client to elevate access, because the impersonated token carries the client's level.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when impersonation does not elevate access beyond the baseline and matches the lower-level control, so the client level was not assumed. The distinguishing check is the impersonated access level versus the baseline.
... (truncated)
```

## 2026-12-06 17:20 — 82 diff lines
- items: 21 (supported 21), FP rules 3, chains 0, state researching
- still missing: chain, skill

```diff
--- windows_privesc_token@current
+++ windows_privesc_token@new
@@ -15,25 +15,55 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP —
-> evidence: 8 items, 8 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, fp_rules, chain, skill
+> evidence: 21 items, 21 supported, 3 FP rules, 0 chains
+> maturity: **researching** — missing: chain, skill
 
 A low-privilege token is exchanged for a token acting as a more privileged principal, so the escalation happens in the token the process holds rather than in code execution.
 
 **Also called:** token manipulation, rogue process token, token impersonation, duplicate token, steal token, token privileges, adjust token privileges, potato family, rotten potato, print spooler potato, juicy potato, sweet potato, rotten potato
 
 
+## Recon signals (where to look)
+
+- Token manipulation chain signal: token APIs (OpenProcessToken, DuplicateTokenEx, ImpersonateLoggedOnUser) followed by new process under different security context distinguishes theft from ordinary process creation  _(merged 1 duplicate row(s))_
+  - **Disproof:** Legitimate: debuggers, profilers, service management tools. Filter by process signature, user context, time of day. Token manipulation without privileged target is benign.
+  - Sources: <local://edr-token-hooking> · <local://sysmon-token-theft> · <local://token-api-chain>
+
 ## Techniques (what to change)
 
+- AdjustTokenPrivileges can only enable/disable privileges already present in a token, never add new ones - a token without SeDebugPrivilege cannot gain it by adjustment alone  _(merged 1 duplicate row(s))_
+  - **Disproof:** Token privileges fixed at creation (logon). AdjustTokenPrivileges only toggles existing. If privilege not in token at logon, cannot be added later (except via SeCreateTokenPrivilege).
+  - Sources: <local://adjusttokenprivileges> · <local://sedebugprivilege-token> · <local://windows-token-privilege-model>
+- CreateProcessWithTokenW requires SeImpersonatePrivilege - privilege check is prerequisite before any create-process-with-token escalation claim  _(merged 1 duplicate row(s))_
+  - **Disproof:** SeImpersonatePrivilege removed from service accounts (hardening). Virtual accounts / gMSA don't have SeImpersonate. CreateProcessAsUserW alternative needs SeAssignPrimaryTokenPrivilege.
+  - Sources: <local://createprocesswithtokenw> · <local://potato-prerequisites> · <local://service-account-hardening>
+- DuplicateTokenEx duplicates an existing access token and ImpersonateLoggedOnUser lets the calling thread impersonate that logged-on user's security context  _(merged 1 duplicate row(s))_
+  - **Disproof:** Protected Process Light (PPL) for LSASS blocks OpenProcessToken. Credential Guard isolates tokens in VTL1. Remove SeImpersonate/SeAssignPrimaryToken from service accounts. Monitor for OpenProcessToken with duplicate/impersonate access.
+  - Sources: <local://duplicatetokenex> · <local://token-impersonation-levels> · <local://token-theft-windows>
+- Impersonation token lets server thread act as client; primary token defines process - confusing the two misdirects escalation attempts  _(merged 1 duplicate row(s))_
+  - **Disproof:** Primary token cannot be directly assigned to thread. Impersonation token cannot create process without SeAssignPrimaryTokenPrivilege. Token type determines valid escalation APIs.
+  - Sources: <local://primary-vs-impersonation> · <local://token-type-conversion> · <local://windows-token-types>
+- LSA creates a logon session and access token only after successful authentication - token creation is proof of completed authentication  _(merged 1 duplicate row(s))_
+  - **Disproof:** Failed logons (4625) do not create tokens. Anonymous logons create minimal token. Service logons create token with service SID.
+  - Sources: <local://logon-session-token> · <local://lsa-logon-process> · <local://lsalogonuser>
+- LUA restricted token variant runs process with most privileges disabled - filtered token governs child instead of full admin token  _(merged 1 duplicate row(s))_
+  - **Disproof:** UAC enabled (default) creates filtered token for non-elevated processes. Disabling UAC removes split token (security risk). Standard users never get elevated token.
+  - Sources: <local://createrestrictedtoken> · <local://lua-restricted-token> · <local://uac-token-filtering>
 - Privileged Token Abuse: exploit services running with high-privilege tokens (SYSTEM, LocalService, NetworkService) via DLL hijacking, binary planting, or service modification  _(merged 1 duplicate row(s))_
   - **Disproof:** Quote service paths, restrict service permissions, signed binaries, WDAC, monitor service changes, least privilege
   - Sources: <local://dll-hijacking> · <local://powerup> · <local://service-permissions>
 - SeAssignPrimaryTokenPrivilege: combine with SeImpersonatePrivilege to create primary tokens and spawn processes as SYSTEM  _(merged 1 duplicate row(s))_
   - **Disproof:** Remove SeAssignPrimaryTokenPrivilege, restrict SeImpersonatePrivilege, Credential Guard, least privilege
   - Sources: <local://createprocesswithtokenw> · <local://duplicatetokenex> · <local://juicypotato-dual>
+- SeCreateTokenPrivilege allows building a brand-new primary token with arbitrary group SIDs (including BUILTIN\Administrators) for instant privilege escalation  _(merged 1 duplicate row(s))_
+  - **Disproof:** SeCreateTokenPrivilege never granted to user accounts. Only SYSTEM, Local Service, Network Service hold it by default. Any non-SYSTEM process with this privilege is immediate compromise indicator.
+  - Sources: <local://ntcreatetoken> · <local://secreatetoken-privilege> · <local://token-privileges-comparison>
 - SeImpersonatePrivilege Exploit: systematic abuse of SeImpersonatePrivilege via named pipes, RPC, and COM for local privilege escalation  _(merged 1 duplicate row(s))_
   - **Disproof:** Remove SeImpersonatePrivilege, disable Print Spooler, restrict DCOM, Credential Guard, monitor Event ID 4624 type 9
   - Sources: <local://godpotato> · <local://hardening-seimpersonate> · <local://mitre-t1134-001>
+- SeImpersonatePrivilege allows a process to impersonate any token it can obtain a handle to, enabling privilege escalation via token theft from privileged services  _(merged 1 duplicate row(s))_
+  - **Disproof:** SeImpersonatePrivilege removed from service accounts (hardening). Run services as virtual accounts / gMSA without SeImpersonate. Protected Users group blocks NTLM delegation. Authentication Policies silos. Monitor for token manipulation API chains.
+  - Sources: <local://mitre-t1134-001> · <local://potato-exploits> · <local://seimpersonate-privilege>
 - Token Filtering Bypass: circumvent Windows token filtering (UAC, Mandatory Integrity Control) to access full administrator token  _(merged 1 duplicate row(s))_
   - **Disproof:** UAC Always Notify, remove admin rights, restrict scheduled tasks, monitor service creation, WDAC, Credential Guard
   - Sources: <local://linked-token-api> · <local://mandatory-integrity-control> · <local://mitre-t1134-004>
@@ -49,6 +79,21 @@
 - UAC Bypass via Token Manipulation: leverage auto-elevate binaries, COM interfaces, or token duplication to bypass User Account Control  _(merged 1 duplicate row(s))_
   - **Disproof:** UAC Always Notify, remove admin rights, Secure Desktop, monitor auto-elevate binaries, WDAC
   - Sources: <local://cmstplua-uac> · <local://fodhelper-uac> · <local://ifileoperation-uac>
+- runas /netonly creates a LOGON32_LOGON_NEW_CREDENTIALS token that keeps local identity while authenticating remotely with alternate credentials  _(merged 1 duplicate row(s))_
+  - **Disproof:** Logon type 9 is legitimate for cross-forest authentication. Correlate with unusual process (cmd.exe, powershell.exe) from non-admin user making outbound connections to sensitive servers.
+  - Sources: <local://event-4624-type9> · <local://lateral-runas-netonly> · <local://runas-netonly>
+
+## False-positive rules (when to reject it)
+
+- False positive: SeImpersonatePrivilege alone does not prove token escalation - escalation also requires an impersonatable client token from a privileged service  _(merged 1 duplicate row(s))_
+  - **Disproof:** N/A - false positive rule.
+  - Sources: <local://filtered-token-problem> · <local://potato-requirements> · <local://seimpersonate-not-sufficient>
+- False positive: impersonation level SecurityIdentification does not permit impersonation - only SecurityImpersonation and SecurityDelegation allow token use for escalation  _(merged 1 duplicate row(s))_
+  - **Disproof:** N/A - false positive rule.
+  - Sources: <local://duplicatetokenex-level> · <local://impersonation-levels-docs> · <local://token-impersonation-level-check>
+- False positive: restricted token validation must confirm CreateRestrictedToken actually deleted claimed privileges - new token only restricted if privileges are actually absent  _(merged 1 duplicate row(s))_
+  - **Disproof:** N/A - false positive rule.
+  - Sources: <local://createrestrictedtoken-verify> · <local://false-restricted-claim> · <local://token-privilege-verify>
 
 
 ## Hunt procedure
```
