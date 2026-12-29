<!-- GENERATED from db/wks.db — do not edit -->
# Windows Privilege Escalation via Token Manipulation

> surface: `ad` · CWE: CWE-269 · OWASP: A09:2021
> maturity: **mature** — 48 items, 40 supported, 7 FP rules, 1 chains

A low-privilege token is exchanged for a token acting as a more privileged principal, so the escalation happens in the token the process holds rather than in code execution.

## Prerequisite

- **CreateProcessWithTokenW needs SeImpersonatePrivilege, so the privilege check is a prerequisite before any create-process-with-token escalation claim.**  
  `high_confidence` · score 0.93 · disproved by: Wrong if the caller holds no SeImpersonatePrivilege and the creation still succeeds; then the privilege is not the gate and the prerequisite is misidentified.
  sources: <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
- **A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be restored before retrying.**  
  `high_confidence` · score 0.83 · disproved by: The token already lists both privileges and the potato run still fails to yield a SYSTEM process.
  sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
- **Integrity level is the write barrier: a process below an object's integrity level cannot modify it, so escalation must land a token at or above the target's level.**  
  `high_confidence` · score 0.83 · disproved by: A medium-integrity process successfully modifies an object at high or system integrity.
  sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/integrity-levels.md>
- **Any path that creates or associates a primary token with a process needs elevated privilege, so token-manipulation escalation can only be reached from an already-elevated or impersonation-capable context.**  
  `high_confidence` · score 0.83 · disproved by: A non-elevated process successfully creates or associates a primary token with a process.
  sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
- **Token impersonation is only usable when the target token belongs to the same user and its integrity level does not exceed the current process's, which bounds which tokens are worth hunting for.**  
  `high_confidence` · score 0.83 · disproved by: A token from a different user, or one at a higher integrity level, is successfully impersonated without those conditions holding.
  sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>

## Signal

- **A token manipulation chain signal fires when token APIs are followed by a new process under a different security context, because the sequence distinguishes theft from ordinary process creation.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if every new process by the parent runs under the parent's own context; then there is no token manipulation chain and the signal must not fire.
  sources: <https://attack.mitre.org/techniques/T1134/002/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens>
- **A token swap that starts a process under another account is recorded in Security event 4648, which carries the SID of the account that requested the new logon session separately from the account whose credentials were used, so a token-escalation hunt compares those two fields instead of trusting the parent process's access token.**  
  `high_confidence` · score 0.924 · disproved by: Wrong if replaying `runas /user:other cmd.exe` on a host with Audit Logon enabled produces no 4648 record at all, or if the Subject and the credentials-used account are always identical because the child inherited the caller's own token; then this event carries no evidence of the swap and a hunt keyed on it is chasing a routine event. Also wrong as a discriminator when scheduled-task and svchost-initiated 4648 volume on the estate exceeds the number of mismatched rows.
  sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4648>
- **After alternate credentials are supplied, whoami can still show the original local user and groups while outbound SMB, WinRM, LDAP, HTTP, Kerberos or NTLM access happens as the other account, so local identity output is not evidence of who the network traffic belongs to.**  
  `high_confidence` · score 0.83 · disproved by: The process's local identity, groups, or integrity level also change to the alternate account.
  sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>

## Technique

- **CreateProcessWithTokenW and CreateProcessAsUserW create a new process under another user's token, so a stolen token directly becomes a new privileged process.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the child process runs under the caller's own token because the supplied token was rejected or lacked the required access; then no new security context was created.
  sources: <https://attack.mitre.org/techniques/T1134/002/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens>
- **DuplicateTokenEx duplicates an existing access token and ImpersonateLoggedOnUser lets the calling thread impersonate that logged-on user's security context, so a duplicated token escalates the thread.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the duplicated token cannot be impersonated because its level is below SecurityImpersonation or the caller lacks the required access; then the thread keeps its own context and no escalation occurs.
  sources: <https://attack.mitre.org/techniques/T1134/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-impersonateloggedonuser>
- **LogonUser and LsaLogonUser create a brand-new token for a different user, and SetThreadToken assigns it to a thread, so known credentials become a fresh impersonation token.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if LogonUser fails because the credentials are invalid or the account cannot log on, or SetThreadToken rejects the token; then no new token exists to impersonate.
  sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants>
- **A process holding SeCreateTokenPrivilege builds a brand-new primary token whose group SIDs it chooses instead of impersonating an existing one, so adding S-1-5-32-544 (BUILTIN\Administrators) to that token escalates privilege without ever opening a SYSTEM token handle.**  
  `high_confidence` · score 0.94 · disproved by: Wrong if a lab host whose account does hold SeCreateTokenPrivilege still cannot get a child process running with S-1-5-32-544 enabled and not deny-only, or if the token can only be created by a caller that is already LocalSystem: the LocalSystem-only grant is then the escalation boundary rather than the token construction, and this hunt step is pointing at the wrong privilege. Also wrong if the child's groups show S-1-5-32-544 as Enabled while the parent already had it Enabled, since that is inheritance and not escalation.
  sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
- **The AdjustTokenPrivileges function can only enable or disable privileges the token already holds and can never add a new privilege, so a token without SeDebugPrivilege cannot gain it by adjustment alone.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the token gains the requested privilege after the adjustment call and the resulting privilege list differs from the baseline, so the adjustment added a privilege the token did not hold The distinguishing check is the privilege list after the adjustment call versus the baseline privilege list of the same token If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges>
- **Copying an access token from a privileged process and applying it to a new process makes the new process run under the victim process security context, which is how token stealing converts a medium-privilege foothold into SYSTEM execution.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the new process runs under the original test account context and the context listing matches the baseline, so the copied token was not applied to the process The distinguishing check is the security context of the process started under the copied token versus the security context of the baseline process started normally If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges>
- **These templates allow low privilege users to request certificates that impersonate high-privileged accounts, such as domain administrators leading to privilege escalation because attackers can request certificates that allow them to authenticate with elevated privileges.**  
  `high_confidence` · score 0.8455 · disproved by: Refuted when a low-privileged user requesting a certificate for a high-privileged account is denied, or the issued certificate cannot be used for elevated authentication. Settle it by submitting the certificate request as the low-privileged account and attempting Kerberos authentication with it; if enrollment is denied or authentication as the privileged account fails, the escalation does not occur.
  sources: <https://attack.mitre.org/techniques/T1649/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-certificate-services-adcs-against-exploitation/> · <https://www.thehacker.recipes/ad/movement/adcs/certificate-templates>
- **A process spawned by a compromised high-privilege process inherits that parent's primary token, so hijacking its child processes carries the parent's identity and access.**  
  `high_confidence` · score 0.83 · disproved by: A child process launched by the privileged parent runs under a lower-privilege identity with a different primary token.
  sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
- **SeImpersonatePrivilege lets a process impersonate any token it can get a handle to, without ever creating one, so every reachable higher-privilege token handle is a potential escalation.**  
  `high_confidence` · score 0.83 · disproved by: No handle to a higher-privilege token can be obtained, or the privilege alone is not sufficient to open one.
  sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
- **NTLM relay attacks often result in the attacker gaining privilege escalation by relaying the authentication to a service with higher privileges, allowing the attacker to further the attack.**  
  `high_confidence` · score 0.827 · disproved by: Refuted when relayed authentication to a higher-privilege service is rejected due to signing, channel binding, or Extended Protection, and no privilege escalation follows. Settle it by coercing a victim authentication and relaying it to the privileged service; if the service rejects the relayed authentication, no escalation is gained.
  sources: <https://academy.hackthebox.com/course/preview/adcs-attacks> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-certificate-services-adcs-against-exploitation/>
- **9 userInfo > If the attacker successfully gains administrative privileges, they can impersonate the server to probe their target’s network for additional vulnerabilities.**  
  `high_confidence` · score 0.802 · disproved by: Refuted when gaining administrative privileges does not allow impersonating the server to probe the network, or when the XXE payload does not resolve the external entity. Settle it by submitting the userInfo XXE document and checking whether the external entity is fetched and the response is used for probing; if the entity is not resolved, the impersonation does not occur.
  sources: <https://bishopfox.com/blog/phpspreadsheet-versions1.5.0-xxe-advisory> · <https://snyk.io/blog/find-and-fix-xml-entity-vulnerabilities/>
- **56 new gadgets in Node.js and 67 in Deno (19 leading to RCE, 31 to privilege escalation) exist in the *runtimes themselves* (V8), not just third-party libraries — any app on the runtime is exploitable if it pollutes the right key. DIGEST mentions "universal gadgets" generically without the systematic runtime inventory.**  
  `high_confidence` · score 0.7375 · disproved by: ** The polluted key never reaches a runtime gadget (no child-process/env/module load change in logs), or the runtime version is patched / prototypes are frozen.
  sources: <https://www.usenix.org/conference/usenixsecurity23/presentation/shcherbakov> · <https://dl.acm.org/doi/10.5555/3698900.3699107>

## Test

- **A token impersonation test compares SecurityImpersonation and SecurityDelegation tokens against SecurityIdentification tokens, because only the higher levels permit impersonation.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if every token level impersonates equally, including SecurityIdentification; then the level check is absent and the test proves nothing about the level.
  sources: <https://attack.mitre.org/techniques/T1134/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-impersonateloggedonuser>
- **A stolen-token test compares a child process created with a duplicated token against the same child created normally, because only a changed security context proves the token was used.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if both children run under identical tokens and contexts; then the supplied token never governed the child and no token theft is proven.
  sources: <https://attack.mitre.org/techniques/T1134/002/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-gettokeninformation>
- **A token triage test queries GetTokenInformation for the user, groups and privileges of a captured token, because a username alone does not prove the token reaches the target.**  
  `high_confidence` · score 0.93 · disproved by: Wrong if the queried token shows the same user, groups and privileges as the baseline, or the query fails for lack of TOKEN_QUERY access; then the captured token is not a distinct escalation candidate.
  sources: <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
- **A token theft test verifies SeImpersonatePrivilege escalation by comparing whoami /groups in a child process against the parent access token baseline.**  
  `high_confidence` · score 0.924 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That rules out mere membership in Administrators without a stolen primary token.
  sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants>
- **A token impersonation test is proven when a process started after impersonation carries the security context of the impersonated account, while the same process started without impersonation carries the original context.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the process started after impersonation shows the original account identity and groups identical to the baseline, so the impersonation token was not adopted by the process The distinguishing check is the effective identity and groups of the impersonated-context process versus the baseline process started without impersonation If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges>
- **A Windows token test is proven when successful authentication causes the LSA to create a logon session and produce an access token, because the token is created only after authentication completes.**  
  `high_confidence` · score 0.918 · disproved by: Refuted when failed authentication still produces a token matching the baseline, so token creation did not depend on authentication. The distinguishing check is the failed-auth token result versus the baseline.
  sources: <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens> · <https://www.elastic.co/blog/introduction-to-windows-tokens-for-security-practitioners>

## Validation

- **An impersonation validation checks whether a token's level is at least SecurityImpersonation before claiming local impersonation, because lower levels cannot impersonate even with SeImpersonatePrivilege.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if impersonation succeeds with a SecurityIdentification token or fails with a SecurityImpersonation token; then the level does not govern the outcome and the validation is invalid.
  sources: <https://attack.mitre.org/techniques/T1134/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-impersonateloggedonuser>
- **A restricted-token validation confirms CreateRestrictedToken deleted the privileges it claims to delete, because the new token is only restricted if the privileges are actually absent.**  
  `high_confidence` · score 0.93 · disproved by: Wrong if the restricted token still holds every privilege of the existing token; then nothing was deleted and the restriction claim fails.
  sources: <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
- **AdjustTokenPrivileges with DisableAllPrivileges set to FALSE enables a disabled privilege already present in a token, so a process holding the privilege in disabled state can turn it on without any new grant.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the privilege stays disabled after the adjustment call and the state matches the baseline exactly, so the call did not enable the requested privilege The distinguishing check is the privilege state after the adjustment call versus the privilege state recorded in the baseline token information If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges>
- **An impersonation validation is proven when a threat actor with the impersonate user right tricks a client into connecting and then impersonates that client to elevate access, because the impersonated token carries the client's level.**  
  `high_confidence` · score 0.918 · disproved by: Refuted when impersonation does not elevate access beyond the baseline and matches the lower-level control, so the client level was not assumed. The distinguishing check is the impersonated access level versus the baseline.
  sources: <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens> · <https://www.tenable.com/audits/items/CIS_Microsoft_Windows_Server_2025_v2.0.0_L1_MS.audit:ec75d73c859ba9add210c18de30c4568>

## Fp Rule

- **An enabled SeImpersonatePrivilege alone does not prove token escalation, because escalation also requires an impersonatable client token from a privileged service.**  
  `high_confidence` · score 0.93 · disproved by: Wrong if a vulnerable service impersonates clients and its token handle is obtainable by the test account; then the privilege does combine into an escalation path.
  sources: <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
- **Reject a windows_privesc_token finding until it is distinguished from the adjacent behaviour this class also covers. "After alternate credentials are supplied, whoami can still show the original local user and groups while outbound SMB, WinRM, LDAP, HTTP, Kerberos or NTLM access happens as the other account, so local identity output is not evidence of who..." and "A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**  
  `high_confidence` · score 0.885 · disproved by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A failed potato-family run against a service account is often a filter" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
  sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
- **Reject a windows_privesc_token finding until it is distinguished from the adjacent behaviour this class also covers. "A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be..." and "SeImpersonatePrivilege lets a process impersonate any token it can get a handle to, without ever creating one, so every reachable higher-privilege token handle is a potential escalation." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**  
  `high_confidence` · score 0.885 · disproved by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "SeImpersonatePrivilege lets a process impersonate any token it can get" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
  sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>

## Impact

- **The impact of a frameable state-changing page is that a foreign origin can force an authenticated user's action and capture a per-page token, turning one redressed click into privilege escalation.**  
  `high_confidence` · score 0.899 · disproved by: Disproof is a state-change requirement: the framed route takes no state-changing action on a single click, or requires a second factor the click alone cannot satisfy, or the token on the page is not reachable from the framed context. Also disproof: the framed response sets `SameSite` on its session cookie such that the cross-site POST carries no session at all, so there is no authenticated victim to act as. Any of these collapses the impact to nuisance.
  sources: <https://blog.cloudflare.com/custom-headers-for-pages/> · <https://github.blog/engineering/platform-security/githubs-post-csp-journey/>
- **LSASS is the local component that both caches hashed credentials in memory and issues access tokens, so SYSTEM-level read access there yields credential material and token leverage.**  
  `high_confidence` · score 0.83 · disproved by: LSASS memory cannot be read even from an elevated or SYSTEM context.
  sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/authentication-credentials-uac-and-efs.md>

## Variant

- **The runas /netonly variant creates a LOGON32_LOGON_NEW_CREDENTIALS token that keeps the local identity while authenticating remotely, so lateral movement uses a token that looks local.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the /netonly process keeps no local identity match or remote authentication uses the caller's credentials; then the variant token did not govern either context.
  sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
- **An impersonation token lets a server thread act as the client while a primary token defines the process, so confusing the two token types misdirects the escalation.**  
  `high_confidence` · score 0.93 · disproved by: Wrong if the thread holds no impersonation token distinct from the process primary token; then no client context is available to impersonate.
  sources: <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
- **The LUA restricted-token variant runs a process under a restricted token with most privileges disabled, so a filtered token governs the child instead of the full token.**  
  `high_confidence` · score 0.93 · disproved by: Wrong if the LUA child holds the same privileges as the full-token baseline; then the restricted token never governed the child.
  sources: <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
- **The runas command and the Windows API can create impersonation tokens for any standard user, so creating a token for a victim account needs no administrator account.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when no new logon session token is created for the test account and the token context matches the baseline, so the runas path does not mint a token for a standard user The distinguishing check is the token context of the session created by runas versus the baseline token context available to the standard test user If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges>
- **A token obtained on a compromised host can authenticate to a remote system as the token account where that account holds the needed permissions, so token reuse turns local token theft into lateral movement.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the remote authentication with the captured token is rejected and no remote session identity is produced, so the token does not authenticate to the remote system The distinguishing check is the remote session identity for the captured-token authentication versus the remote session identity for the baseline test credentials If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://attack.mitre.org/techniques/T1134/> · <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges>

## False-positive rules

- **Hypothesis:** A token with SeImpersonatePrivilege proves token impersonation is possible
  - **Invalidated by:** no service impersonated clients on the host and the token was never duplicated, so the privilege existed but was never exercised
  - **Rule:** a privilege in a token is not impersonation; require a service that actually impersonates a client before claiming token abuse

- **Hypothesis:** A SYSTEM token on a low-privilege process proves privilege escalation
  - **Invalidated by:** the process ran as a service account with a restricted token and never held a SYSTEM token, so no escalation path existed
  - **Rule:** a process name that looks privileged is not a SYSTEM token; require the token itself to show a SYSTEM owner and high integrity

- **Hypothesis:** An enabled SeImpersonatePrivilege alone does not prove token escalation, because escalation also requires an impersonatable client token from a privileged service.
  - **Invalidated by:** Wrong if a vulnerable service impersonates clients and its token handle is obtainable by the test account; then the privilege does combine into an escalation path.
  - **Rule:** An enabled SeImpersonatePrivilege alone does not prove token escalation, because escalation also requires an impersonatable client token from a privileged service.

- **Hypothesis:** SeDebugPrivilege enabled on the token proves token theft is possible
  - **Invalidated by:** the open of the SYSTEM process was denied despite the enabled privilege, so no token was obtained
  - **Rule:** an enabled privilege is not access; require an actual open or duplication of a higher-privilege token before reporting token abuse
