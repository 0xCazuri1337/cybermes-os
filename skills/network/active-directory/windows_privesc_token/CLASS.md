<!-- GENERATED from db/wks.db — do not edit -->
# Windows Privilege Escalation via Token Manipulation

## Definition

A low-privilege token is exchanged for a token acting as a more privileged principal, so the escalation happens in the token the process holds rather than in code execution.

- **CWE:** CWE-269
- **OWASP:** A09:2021
- **Surface:** ad
- **Aliases:** []

Canonical home for `windows_privesc_token`. Rendered from `db/wks.db` by `tools/taxonomy/build_taxonomy.py` — edit the rows, not this file.

## Root Cause

Not yet researched.

## Preconditions

**CreateProcessWithTokenW needs SeImpersonatePrivilege, so the privilege check is a prerequisite before any create-process-with-token escalation claim.**

Mechanism: the API checks the caller's privileges before creating a process under another token, and SeImpersonatePrivilege specifically gates CreateProcessWithTokenW. The prerequisite probe lists the caller's privileges and records whether SeImpersonatePrivilege is present before attempting the creation. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the caller holds no SeImpersonatePrivilege and the creation still succeeds; then the privilege is not the gate and the prerequisite is misidentified.

**A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be restored before retrying.**

A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be restored before retrying.

HackTricks reference: privilege escalation abusing tokens (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md)

*Disproof:* The token already lists both privileges and the potato run still fails to yield a SYSTEM process.

**Integrity level is the write barrier: a process below an object's integrity level cannot modify it, so escalation must land a token at or above the target's level.**

Integrity level is the write barrier: a process below an object's integrity level cannot modify it, so escalation must land a token at or above the target's level.

HackTricks reference: integrity levels (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/integrity-levels.md)

*Disproof:* A medium-integrity process successfully modifies an object at high or system integrity.

**Any path that creates or associates a primary token with a process needs elevated privilege, so token-manipulation escalation can only be reached from an already-elevated or impersonation-capable context.**

Any path that creates or associates a primary token with a process needs elevated privilege, so token-manipulation escalation can only be reached from an already-elevated or impersonation-capable context.

HackTricks reference: access tokens (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md)

*Disproof:* A non-elevated process successfully creates or associates a primary token with a process.

**Token impersonation is only usable when the target token belongs to the same user and its integrity level does not exceed the current process's, which bounds which tokens are worth hunting for.**

Token impersonation is only usable when the target token belongs to the same user and its integrity level does not exceed the current process's, which bounds which tokens are worth hunting for.

HackTricks reference: privilege escalation abusing tokens (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md)

*Disproof:* A token from a different user, or one at a higher integrity level, is successfully impersonated without those conditions holding.

## Attack Surface

Surface: **ad**.

The entry points and enabling conditions for this surface are enumerated under **Preconditions**; the observable signals are under **Detection**.

## Detection

**A token swap that starts a process under another account is recorded in Security event 4648, which carries the SID of the account that requested the new logon session separately from the account whose credentials were used, so a token-escalation hunt compares those two fields instead of trusting the parent process's access token.**

The Audit Logon subcategory emits 4648 whenever a process passes credentials explicitly instead of reusing its own token; `runas /user:` is the named case and scheduled tasks produce the same event. The record is account-level rather than process-tree-level: Subject carries the SID of the account that requested the new logon session, 'Account Whose Credentials Were Used' carries the account whose credentials were used, Target Server Name is 'localhost' when the new process ran locally, and Process ID plus Process Name name the executable that was run. Hunt rule: pull 4648, group by Process ID, and flag rows where the Subject SID differs from the credentials-used account, or where a service host such as svchost.exe is the requester. Compare that row against the 4688 Parent Process ID recorded for the same Process ID before calling it: the child keeps a legitimate parent-child lineage while executing on someone else's token, so lineage alone cannot show the swap. Verify the rule by replaying `runas /user:./netonly cmd.exe` on an auditing host and confirming the two fields diverge. The same event is also routine during normal OS activity, so the per-account baseline volume matters as much as the mismatch itself.

*Disproof:* Wrong if replaying `runas /user:other cmd.exe` on a host with Audit Logon enabled produces no 4648 record at all, or if the Subject and the credentials-used account are always identical because the child inherited the caller's own token; then this event carries no evidence of the swap and a hunt keyed on it is chasing a routine event. Also wrong as a discriminator when scheduled-task and svchost-initiated 4648 volume on the estate exceeds the number of mismatched rows.

**A token manipulation chain signal fires when token APIs are followed by a new process under a different security context, because the sequence distinguishes theft from ordinary process creation.**

Mechanism: detection chains token-related APIs such as DuplicateTokenEx or runas into the spawning of a new process under a different security context. The signal compares the chained sequence against ordinary process creation by the same parent, and fires only when the child's context differs. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if every new process by the parent runs under the parent's own context; then there is no token manipulation chain and the signal must not fire.

**After alternate credentials are supplied, whoami can still show the original local user and groups while outbound SMB, WinRM, LDAP, HTTP, Kerberos or NTLM access happens as the other account, so local identity output is not evidence of who the network traffic belongs to.**

After alternate credentials are supplied, whoami can still show the original local user and groups while outbound SMB, WinRM, LDAP, HTTP, Kerberos or NTLM access happens as the other account, so local identity output is not evidence of who the network traffic belongs to.

HackTricks reference: access tokens (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md)

*Disproof:* The process's local identity, groups, or integrity level also change to the alternate account.

## Exploitation

**NTLM relay attacks often result in the attacker gaining privilege escalation by relaying the authentication to a service with higher privileges, allowing the attacker to further the attack.**

e HTTPS, which is essential for safeguarding against NTLM relay attacks. Furthermore, if the Certificate Authority (CA) has a published certificate template that supports client authentication and domain computer enrolment, which is very common, it can be exploited. 
 ESC8 can be directed at any domain machine, including domain controllers, making these web enrolment endpoints attractive targets. NTLM relay attacks often result in the attacker gaining privilege escalation by relaying the authentication to a service with higher privileges, allowing the attacker to further the attack. 
 AD CA’s that are vulnerable to ESC8 meet the following conditions: 
 
 Web Enrollment: Enabled 
 Request Disposition: Issue  
 
 The attack process for this technique can be summarized as follows: 
 
 Victim machine authenticates to an attacker-controlled host.  
 Hash from the victim to the ADCS HTTP endpoint.  
 Request a certificate in the name of the forced machine account.  
 Authenticate

*Disproof:* Refuted when relayed authentication to a higher-privilege service is rejected due to signing, channel binding, or Extended Protection, and no privilege escalation follows. Settle it by coercing a victim authentication and relaying it to the privileged service; if the service rejects the relayed authentication, no escalation is gained.

**These templates allow low privilege users to request certificates that impersonate high-privileged accounts, such as domain administrators leading to privilege escalation because attackers can request certificates that allow them to authenticate with elevated privileges.**

nd usage scenarios for certificates. 
 Additionally for query certificate templates or request certificates, a valid account is needed, often the misconfigurations rely on low privileged accounts being allowed to request certificates for high privileged ones. 
 ESC1 - Certificate Template Vulnerability Abuse 
 Attackers exploit misconfigured certificate templates that grant excessive permissions. These templates allow low privilege users to request certificates that impersonate high-privileged accounts, such as domain administrators leading to privilege escalation because attackers can request certificates that allow them to authenticate with elevated privileges. 
 Templates vulnerable to ESC1 have the following configurations: 
 
 Client Authentication: True 
 Enabled: True 
 Enrolee Supplies Subject: True 
 Requires Management Approval: False 
 Authorized Signatures Required: 0 
 
 This can lead to an attacker leveraging it to get a Kerberos ticket and the hash for this account, elevating its privileges. Once access is gained the attacker will have acce

*Disproof:* Refuted when a low-privileged user requesting a certificate for a high-privileged account is denied, or the issued certificate cannot be used for elevated authentication. Settle it by submitting the certificate request as the low-privileged account and attempting Kerberos authentication with it; if enrollment is denied or authentication as the privileged account fails, the escalation does not occur.

**56 new gadgets in Node.js and 67 in Deno (19 leading to RCE, 31 to privilege escalation) exist in the *runtimes themselves* (V8), not just third-party libraries — any app on the runtime is exploitable if it pollutes the right key. DIGEST mentions "universal gadgets" generically without the systematic runtime inventory.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: PP-1 GHUNTER universal runtime gadgets (2024)

*Disproof:* ** The polluted key never reaches a runtime gadget (no child-process/env/module load change in logs), or the runtime version is patched / prototypes are frozen.

**CreateProcessWithTokenW and CreateProcessAsUserW create a new process under another user's token, so a stolen token directly becomes a new privileged process.**

Mechanism: the process-creation APIs take a token handle and start the child with that token's security context instead of the caller's. The hunter supplies a duplicated privileged token, creates the child, and compares the child's token against the parent's baseline token. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the child process runs under the caller's own token because the supplied token was rejected or lacked the required access; then no new security context was created.

**DuplicateTokenEx duplicates an existing access token and ImpersonateLoggedOnUser lets the calling thread impersonate that logged-on user's security context, so a duplicated token escalates the thread.**

Mechanism: DuplicateTokenEx copies an existing token, and ImpersonateLoggedOnUser assigns the duplicate to the calling thread as its impersonation token. The hunter opens a privileged process token, duplicates it, impersonates it on the thread, and compares the thread's effective context against the baseline. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the duplicated token cannot be impersonated because its level is below SecurityImpersonation or the caller lacks the required access; then the thread keeps its own context and no escalation occurs.

**LogonUser and LsaLogonUser create a brand-new token for a different user, and SetThreadToken assigns it to a thread, so known credentials become a fresh impersonation token.**

Mechanism: the logon APIs return a copy of the new session's access token, and SetThreadToken assigns that token to a thread. The hunter creates the token from known credentials, assigns it, and compares actions performed under the new context against the baseline caller. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if LogonUser fails because the credentials are invalid or the account cannot log on, or SetThreadToken rejects the token; then no new token exists to impersonate.

**A process spawned by a compromised high-privilege process inherits that parent's primary token, so hijacking its child processes carries the parent's identity and access.**

A process spawned by a compromised high-privilege process inherits that parent's primary token, so hijacking its child processes carries the parent's identity and access.

HackTricks reference: access tokens (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md)

*Disproof:* A child process launched by the privileged parent runs under a lower-privilege identity with a different primary token.

**SeImpersonatePrivilege lets a process impersonate any token it can get a handle to, without ever creating one, so every reachable higher-privilege token handle is a potential escalation.**

SeImpersonatePrivilege lets a process impersonate any token it can get a handle to, without ever creating one, so every reachable higher-privilege token handle is a potential escalation.

HackTricks reference: privilege escalation abusing tokens (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md)

*Disproof:* No handle to a higher-privilege token can be obtained, or the privilege alone is not sufficient to open one.

**A process holding SeCreateTokenPrivilege builds a brand-new primary token whose group SIDs it chooses instead of impersonating an existing one, so adding S-1-5-32-544 (BUILTIN\Administrators) to that token escalates privilege without ever opening a SYSTEM token handle.**

Probe with `whoami /priv` for SeCreateTokenPrivilege and, in a GPO-managed configuration, check the 'Create a token object' user right. The mechanism is token construction rather than impersonation: build a token whose group list holds the caller's own user SID plus S-1-5-32-544 enabled (not 'Group used for deny only'), duplicate it to a primary token, and launch the payload with CreateProcessAsUser or ImpersonateLoggedOnUser. No SYSTEM process has to be coerced over DCOM or NTLM and no NT AUTHORITY\SYSTEM logon SID has to be found, which is what separates this from the SeImpersonatePrivilege coercion path. Verify by comparing `whoami /groups` in the child against the parent's `whoami /priv` baseline: the escalation is confirmed only when S-1-5-32-544 shows as Enabled in the child rather than deny-only. Defence is this right specifically - Microsoft ties it to the 'Create a token object' policy and notes it cannot be added to a user account that the policy governs, while ATT&CK's mitigation for T1134 is to restrict token creation to the local system account only - so any user or service account holding it inherits the escalation.

*Disproof:* Wrong if a lab host whose account does hold SeCreateTokenPrivilege still cannot get a child process running with S-1-5-32-544 enabled and not deny-only, or if the token can only be created by a caller that is already LocalSystem: the LocalSystem-only grant is then the escalation boundary rather than the token construction, and this hunt step is pointing at the wrong privilege. Also wrong if the child's groups show S-1-5-32-544 as Enabled while the parent already had it Enabled, since that is inheritance and not escalation.

**The AdjustTokenPrivileges function can only enable or disable privileges the token already holds and can never add a new privilege, so a token without SeDebugPrivilege cannot gain it by adjustment alone.**

The cannot-add rule is the boundary that separates broken privilege checks from genuine privilege grants. Test procedure: record the privileges held by a test token as the baseline with the token information function, then call the adjustment requesting a privilege the token does not hold and compare the resulting token privileges against the baseline and against a token that does hold the privilege as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when the token gains the requested privilege after the adjustment call and the resulting privilege list differs from the baseline, so the adjustment added a privilege the token did not hold The distinguishing check is the privilege list after the adjustment call versus the baseline privilege list of the same token If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

**Copying an access token from a privileged process and applying it to a new process makes the new process run under the victim process security context, which is how token stealing converts a medium-privilege foothold into SYSTEM execution.**

Token stealing is the core mechanism because the context travels with the token rather than with the binary. Test procedure: record the security context of a new process started by the test account as the baseline using identity and group listing, then copy a token from a privileged process the test context can access and start the same process under the copied token and compare the resulting context against the baseline. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when the new process runs under the original test account context and the context listing matches the baseline, so the copied token was not applied to the process The distinguishing check is the security context of the process started under the copied token versus the security context of the baseline process started normally If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

**9 userInfo > If the attacker successfully gains administrative privileges, they can impersonate the server to probe their target’s network for additional vulnerabilities.**

x(0, 1fr);
 column-gap: 1rem;
}

.shiki-code-block__line-number {
 color: #505050;
 text-align: right;
 user-select: none;
}

.shiki-code-block__line-content {
 min-width: 0;
}
 1 ? xml version = "1.0" encoding = "UTF-8" ? > 
 2 DOCTYPE userInfo 
 3 [ 
 4 ENTITY xxe SYSTEM "http://169.254.169.254/latest/meta-data" > 
 5 ]> 
 6 userInfo > 
 7 username > &xxe; username > 
 8 email > email email > 
 9 userInfo > If the attacker successfully gains administrative privileges, they can impersonate the server to probe their target’s network for additional vulnerabilities. They may even be able to remotely execute code and propagate further attacks. There are a few remedies that significantly improve your application’s resilience to this kind of attack: Block all unauthorized incoming user requests to internal resources and confidential addresses. Consider implementing a comprehensive blocklist containing possible malicious addresses and URLs that may pose a threat

*Disproof:* Refuted when gaining administrative privileges does not allow impersonating the server to probe the network, or when the XXE payload does not resolve the external entity. Settle it by submitting the userInfo XXE document and checking whether the external entity is fetched and the response is used for probing; if the entity is not resolved, the impersonation does not occur.

## Variations

**An impersonation token lets a server thread act as the client while a primary token defines the process, so confusing the two token types misdirects the escalation.**

Mechanism: a primary token represents a process security context, while an impersonation token lets a server thread temporarily use a client's security context for access checks. The hunter enumerates both token types on the target, compares their owners, and selects the impersonation token for thread-level impersonation. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the thread holds no impersonation token distinct from the process primary token; then no client context is available to impersonate.

**The LUA restricted-token variant runs a process under a restricted token with most privileges disabled, so a filtered token governs the child instead of the full token.**

Mechanism: CreateRestrictedToken with the LUA flag creates a least-privilege-user token from an existing token, disabling privileges except SeChangeNotifyPrivilege. The hunter creates the LUA token, launches the child with it, and compares the child's privileges against the baseline full token. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the LUA child holds the same privileges as the full-token baseline; then the restricted token never governed the child.

**The runas /netonly variant creates a LOGON32_LOGON_NEW_CREDENTIALS token that keeps the local identity while authenticating remotely, so lateral movement uses a token that looks local.**

Mechanism: runas /netonly creates a new-credentials token, and locally the new process keeps the same local identity, groups and integrity as the current token. The hunter compares the new process locally against a normally authenticated process, then verifies remote authentication uses the new credentials. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the /netonly process keeps no local identity match or remote authentication uses the caller's credentials; then the variant token did not govern either context.

**The runas command and the Windows API can create impersonation tokens for any standard user, so creating a token for a victim account needs no administrator account.**

Token creation on a standard context is a distinct sub-form because it does not steal an existing token, it mints a new logon session. Test procedure: record the token context available to a standard test user as the baseline, then use the runas command with the test credentials to create a logon session and compare the new session token context against the baseline and against a session created with invalid credentials as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when no new logon session token is created for the test account and the token context matches the baseline, so the runas path does not mint a token for a standard user The distinguishing check is the token context of the session created by runas versus the baseline token context available to the standard test user If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

**A token obtained on a compromised host can authenticate to a remote system as the token account where that account holds the needed permissions, so token reuse turns local token theft into lateral movement.**

Remote token reuse is a distinct sub-form because the token crosses the host boundary instead of spawning a local process. Test procedure: record the response of a remote authentication attempt with the original test credentials as the baseline, then attempt the identical remote authentication with the token captured on the compromised host and compare the authentication result and the resulting remote session identity against the baseline. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when the remote authentication with the captured token is rejected and no remote session identity is produced, so the token does not authenticate to the remote system The distinguishing check is the remote session identity for the captured-token authentication versus the remote session identity for the baseline test credentials If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

## Technology / Framework Considerations

Not yet researched.

## API Considerations

Not yet researched.

## Attack Chains

- `chain.windows_privesc_token.auto.01` — windows_privesc_token: observe, exercise, confirm (goal: `Establish, exercise and confirm a windows_privesc_token condition on an authorised target without relying on anyone else's data.`)

## Real-World Examples

Not yet researched.

## Common False Positives

**Reject a windows_privesc_token finding until it is distinguished from the adjacent behaviour this class also covers. "After alternate credentials are supplied, whoami can still show the original local user and groups while outbound SMB, WinRM, LDAP, HTTP, Kerberos or NTLM access happens as the other account, so local identity output is not evidence of who..." and "A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: After alternate credentials are supplied, whoami can still show the original local user and groups while outbound SMB, WinRM, LDAP, HTTP, Kerberos or NTLM access happens as the other account, so local identity output is not evidence of who...

Adjacent behaviour that produces the same observable result: A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be...

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

*Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A failed potato-family run against a service account is often a filter" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.

**Reject a windows_privesc_token finding until it is distinguished from the adjacent behaviour this class also covers. "A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be..." and "SeImpersonatePrivilege lets a process impersonate any token it can get a handle to, without ever creating one, so every reachable higher-privilege token handle is a potential escalation." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: A failed potato-family run against a service account is often a filtered-token problem rather than a patched host: without SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege present, the account's default privilege set must be...

Adjacent behaviour that produces the same observable result: SeImpersonatePrivilege lets a process impersonate any token it can get a handle to, without ever creating one, so every reachable higher-privilege token handle is a potential escalation.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

*Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "SeImpersonatePrivilege lets a process impersonate any token it can get" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.

**An enabled SeImpersonatePrivilege alone does not prove token escalation, because escalation also requires an impersonatable client token from a privileged service.**

Mechanism: the rejection rule checks whether any privileged service on the host actually impersonates clients, and whether a token handle can be obtained. Only a present impersonating service plus an obtainable token defeats the rule; the privilege alone does not. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if a vulnerable service impersonates clients and its token handle is obtainable by the test account; then the privilege does combine into an escalation path.
**Hypothesis:** SeDebugPrivilege enabled on the token proves token theft is possible
- Invalidated by: the open of the SYSTEM process was denied despite the enabled privilege, so no token was obtained
- **Rejection rule:** an enabled privilege is not access; require an actual open or duplication of a higher-privilege token before reporting token abuse

**Hypothesis:** An enabled SeImpersonatePrivilege alone does not prove token escalation, because escalation also requires an impersonatable client token from a privileged service.
- Invalidated by: Wrong if a vulnerable service impersonates clients and its token handle is obtainable by the test account; then the privilege does combine into an escalation path.
- **Rejection rule:** An enabled SeImpersonatePrivilege alone does not prove token escalation, because escalation also requires an impersonatable client token from a privileged service.

**Hypothesis:** A token with SeImpersonatePrivilege proves token impersonation is possible
- Invalidated by: no service impersonated clients on the host and the token was never duplicated, so the privilege existed but was never exercised
- **Rejection rule:** a privilege in a token is not impersonation; require a service that actually impersonates a client before claiming token abuse

**Hypothesis:** A SYSTEM token on a low-privilege process proves privilege escalation
- Invalidated by: the process ran as a service account with a restricted token and never held a SYSTEM token, so no escalation path existed
- **Rejection rule:** a process name that looks privileged is not a SYSTEM token; require the token itself to show a SYSTEM owner and high integrity

## Validation

**An impersonation validation is proven when a threat actor with the impersonate user right tricks a client into connecting and then impersonates that client to elevate access, because the impersonated token carries the client's level.**

Test procedure: record the access level for a service without the impersonate right as the baseline, then grant the right and repeat the client connection and compare the resulting access level against the baseline and against an impersonation at a lower level as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. Access elevated to the client's level after impersonation that exceeds the baseline proves the elevation.

*Disproof:* Refuted when impersonation does not elevate access beyond the baseline and matches the lower-level control, so the client level was not assumed. The distinguishing check is the impersonated access level versus the baseline.

**An impersonation validation checks whether a token's level is at least SecurityImpersonation before claiming local impersonation, because lower levels cannot impersonate even with SeImpersonatePrivilege.**

Mechanism: the token must have an impersonation level of SecurityImpersonation or higher for impersonation to succeed. The validator records the token level, requests local impersonation, and compares the result against a SecurityIdentification baseline token. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if impersonation succeeds with a SecurityIdentification token or fails with a SecurityImpersonation token; then the level does not govern the outcome and the validation is invalid.

**A restricted-token validation confirms CreateRestrictedToken deleted the privileges it claims to delete, because the new token is only restricted if the privileges are actually absent.**

Mechanism: CreateRestrictedToken builds a new token with disabled SIDs and deleted privileges from an existing token. The validator creates the restricted token, queries its privileges with GetTokenInformation, and compares them against the existing token's baseline. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the restricted token still holds every privilege of the existing token; then nothing was deleted and the restriction claim fails.

**AdjustTokenPrivileges with DisableAllPrivileges set to FALSE enables a disabled privilege already present in a token, so a process holding the privilege in disabled state can turn it on without any new grant.**

Enable-versus-grant is the distinction, because the call can only act on privileges the token already has. Test procedure: record the enabled and disabled privileges of a test token with the token information function as the baseline, then call the privilege adjustment with the disabled privilege requested for enabling and compare the resulting privilege state against the baseline and against a token that never held the privilege as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when the privilege stays disabled after the adjustment call and the state matches the baseline exactly, so the call did not enable the requested privilege The distinguishing check is the privilege state after the adjustment call versus the privilege state recorded in the baseline token information If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

**A Windows token test is proven when successful authentication causes the LSA to create a logon session and produce an access token, because the token is created only after authentication completes.**

Test procedure: record the token result for an authenticated logon as the baseline, then attempt the same logon with failed authentication and compare the token result against the baseline and against an unauthenticated process as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. An access token produced only after successful authentication that matches the baseline proves LSA token creation.

*Disproof:* Refuted when failed authentication still produces a token matching the baseline, so token creation did not depend on authentication. The distinguishing check is the failed-auth token result versus the baseline.

**A token triage test queries GetTokenInformation for the user, groups and privileges of a captured token, because a username alone does not prove the token reaches the target.**

Mechanism: GetTokenInformation fills a buffer with the requested token information class, including the user and enabled groups. The test queries the captured token and a baseline token, then compares user, groups and privileges before selecting the token for impersonation. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the queried token shows the same user, groups and privileges as the baseline, or the query fails for lack of TOKEN_QUERY access; then the captured token is not a distinct escalation candidate.

**A token impersonation test compares SecurityImpersonation and SecurityDelegation tokens against SecurityIdentification tokens, because only the higher levels permit impersonation.**

Mechanism: each token carries an impersonation level, and ImpersonateLoggedOnUser succeeds only at SecurityImpersonation or above. The test attempts impersonation with each level of token and compares success against the SecurityIdentification baseline, which must fail. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if every token level impersonates equally, including SecurityIdentification; then the level check is absent and the test proves nothing about the level.

**A stolen-token test compares a child process created with a duplicated token against the same child created normally, because only a changed security context proves the token was used.**

Mechanism: CreateProcessAsUserW starts the child under the supplied token, so the child's SID and integrity differ from a baseline child. The test creates both children and compares their token information, treating a difference as proof the stolen token ran the process. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if both children run under identical tokens and contexts; then the supplied token never governed the child and no token theft is proven.

**A token theft test verifies SeImpersonatePrivilege escalation by comparing whoami /groups in a child process against the parent access token baseline.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Run whoami /priv in the parent to establish the baseline, then impersonate or duplicate the SYSTEM access token and compare whoami /groups in the spawned child. The escalation is verified only when the child carries the SYSTEM token groups and the parent did not. Replay the same probe as the current user to confirm the differential.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That rules out mere membership in Administrators without a stolen primary token.

**A token impersonation test is proven when a process started after impersonation carries the security context of the impersonated account, while the same process started without impersonation carries the original context.**

Context inheritance is the falsifiable observable, because the process context is what distinguishes impersonation from an ordinary process start. Test procedure: start a probe process normally and record its effective identity and groups as the baseline, then impersonate the token of a different account and start the identical process and compare the effective identity and groups against the baseline and against a process started without impersonation as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when the process started after impersonation shows the original account identity and groups identical to the baseline, so the impersonation token was not adopted by the process The distinguishing check is the effective identity and groups of the impersonated-context process versus the baseline process started without impersonation If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

## Impact

**The impact of a frameable state-changing page is that a foreign origin can force an authenticated user's action and capture a per-page token, turning one redressed click into privilege escalation.**

Two impact paths, both evidenced. Path one, forced action across origins: without CORS, a malicious site owner might be able to make requests to unsuspecting visitors' banks and initiate a transfer on their behalf - Cloudflare's documentation states this plainly. That is exactly the click-redress end state: the victim is authenticated, the origin is foreign, and the action is the victim's own. Path two, token capture: GitHub's post-CSP writeup records that CSRF tokens occur on nearly every page and the exfiltration of one can be easily leveraged to escalate privileges, so a single redressed click that leaks the token is not a nuisance issue but a privilege boundary crossing. To rate severity, determine which page was framed and what a single click on it commits: an email-change or 2FA-disable page outranks a like button. Test the impact by confirming the framed route performs a state change on POST with only the victim's ambient session, and that a token on the page is present in the response the frame can read or cause to be sent. Do not claim escalation without showing the token was actually exfiltrated; show the outbound request.

*Disproof:* Disproof is a state-change requirement: the framed route takes no state-changing action on a single click, or requires a second factor the click alone cannot satisfy, or the token on the page is not reachable from the framed context. Also disproof: the framed response sets `SameSite` on its session cookie such that the cross-site POST carries no session at all, so there is no authenticated victim to act as. Any of these collapses the impact to nuisance.

**LSASS is the local component that both caches hashed credentials in memory and issues access tokens, so SYSTEM-level read access there yields credential material and token leverage.**

LSASS is the local component that both caches hashed credentials in memory and issues access tokens, so SYSTEM-level read access there yields credential material and token leverage.

HackTricks reference: authentication credentials uac and efs (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/authentication-credentials-uac-and-efs.md)

*Disproof:* LSASS memory cannot be read even from an elevated or SYSTEM context.

## Related Bug Classes

Not yet researched.

## References

- **academy.hackthebox.com** (docs)
  - <https://academy.hackthebox.com/course/preview/adcs-attacks>
- **attack.mitre.org** (taxonomy)
  - <https://attack.mitre.org/techniques/T1134/>
  - <https://attack.mitre.org/techniques/T1134/001/>
  - <https://attack.mitre.org/techniques/T1134/002/>
  - <https://attack.mitre.org/techniques/T1134/003/>
  - <https://attack.mitre.org/techniques/T1649/>
- **bishopfox.com** (report)
  - <https://bishopfox.com/blog/phpspreadsheet-versions1.5.0-xxe-advisory>
- **blog.cloudflare.com** (docs)
  - <https://blog.cloudflare.com/custom-headers-for-pages/>
- **cwe.mitre.org** (cwe)
  - <https://cwe.mitre.org/data/definitions/269.html>
- **dl.acm.org** (research)
  - <https://dl.acm.org/doi/10.5555/3698900.3699107>
- **elastic.co** (writeup)
  - <https://www.elastic.co/blog/introduction-to-windows-tokens-for-security-practitioners>
- **github.blog** (writeup)
  - <https://github.blog/engineering/platform-security/githubs-post-csp-journey/>
- **learn.microsoft.com** (docs)
  - <https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4648>
  - <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges>
  - <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken>
  - <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-gettokeninformation>
  - <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-impersonateloggedonuser>
  - <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens>
  - <https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants>
- **nccgroup.com** (research)
  - <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-certificate-services-adcs-against-exploitation/>
- **raw.githubusercontent.com** (reference)
  - <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/authentication-credentials-uac-and-efs.md>
  - <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md>
  - <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/integrity-levels.md>
  - <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md>
- **snyk.io** (writeup)
  - <https://snyk.io/blog/find-and-fix-xml-entity-vulnerabilities/>
- **tenable.com** (writeup)
  - <https://www.tenable.com/audits/items/CIS_Microsoft_Windows_Server_2025_v2.0.0_L1_MS.audit:ec75d73c859ba9add210c18de30c4568>
- **thehacker.recipes** (cheatsheet)
  - <https://www.thehacker.recipes/ad/movement/adcs/certificate-templates>
- **usenix.org** (primary)
  - <https://www.usenix.org/conference/usenixsecurity23/presentation/shcherbakov>

Every item above is gated on >= 2 distinct publisher hosts (`wks/quality.py`, rule R1). Publisher diversity, not citation count, is what makes these corroborated.
