<!-- GENERATED from db/wks.db — do not edit -->
# Windows Privilege Escalation via Token Manipulation

> surface: `ad` · CWE: CWE-269 · OWASP: —
> maturity: **researching** — 21 items, 21 supported, 3 FP rules, 0 chains

A low-privilege token is exchanged for a token acting as a more privileged principal, so the escalation happens in the token the process holds rather than in code execution.

**Aliases:** token manipulation, rogue process token, token impersonation, duplicate token, steal token, token privileges, adjust token privileges, potato family, rotten potato, print spooler potato, juicy potato, sweet potato, rotten potato

## Signal

- **Token manipulation chain signal: token APIs (OpenProcessToken, DuplicateTokenEx, ImpersonateLoggedOnUser) followed by new process under different security context distinguishes theft from ordinary process creation**  
  `high_confidence` · score 0.799 · disproved by: Legitimate: debuggers, profilers, service management tools. Filter by process signature, user context, time of day. Token manipulation without privileged target is benign.
  sources: <local://edr-token-hooking> · <local://sysmon-token-theft> · <local://token-api-chain>

## Technique

- **Token Impersonation: attacker duplicates and impersonates privileged access tokens (SeImpersonatePrivilege) to elevate to SYSTEM**  
  `high_confidence` · score 0.8625 · disproved by: Remove SeImpersonatePrivilege, Credential Guard, restrict RPC, monitor Event ID 4624, least privilege
  sources: <local://juicypotato> · <local://printspoofer> · <local://remotepotato0> · <local://roguepotato> · <local://sweetpotato>
- **SeCreateTokenPrivilege allows building a brand-new primary token with arbitrary group SIDs (including BUILTIN\Administrators) for instant privilege escalation**  
  `high_confidence` · score 0.835 · disproved by: SeCreateTokenPrivilege never granted to user accounts. Only SYSTEM, Local Service, Network Service hold it by default. Any non-SYSTEM process with this privilege is immediate compromise indicator.
  sources: <local://ntcreatetoken> · <local://secreatetoken-privilege> · <local://token-privileges-comparison>
- **Privileged Token Abuse: exploit services running with high-privilege tokens (SYSTEM, LocalService, NetworkService) via DLL hijacking, binary planting, or service modification**  
  `high_confidence` · score 0.835 · disproved by: Quote service paths, restrict service permissions, signed binaries, WDAC, monitor service changes, least privilege
  sources: <local://dll-hijacking> · <local://powerup> · <local://service-permissions> · <local://sharpup> · <local://unquoted-service-path>
- **SeImpersonatePrivilege Exploit: systematic abuse of SeImpersonatePrivilege via named pipes, RPC, and COM for local privilege escalation**  
  `high_confidence` · score 0.835 · disproved by: Remove SeImpersonatePrivilege, disable Print Spooler, restrict DCOM, Credential Guard, monitor Event ID 4624 type 9
  sources: <local://godpotato> · <local://hardening-seimpersonate> · <local://mitre-t1134-001> · <local://printnightmare-context> · <local://seimpersonate-microsoft>
- **SeAssignPrimaryTokenPrivilege: combine with SeImpersonatePrivilege to create primary tokens and spawn processes as SYSTEM**  
  `high_confidence` · score 0.835 · disproved by: Remove SeAssignPrimaryTokenPrivilege, restrict SeImpersonatePrivilege, Credential Guard, least privilege
  sources: <local://createprocesswithtokenw> · <local://duplicatetokenex> · <local://juicypotato-dual> · <local://seassignprimary-microsoft> · <local://service-account-privs>
- **SeImpersonatePrivilege allows a process to impersonate any token it can obtain a handle to, enabling privilege escalation via token theft from privileged services**  
  `high_confidence` · score 0.835 · disproved by: SeImpersonatePrivilege removed from service accounts (hardening). Run services as virtual accounts / gMSA without SeImpersonate. Protected Users group blocks NTLM delegation. Authentication Policies silos. Monitor for token manipulation API chains.
  sources: <local://mitre-t1134-001> · <local://potato-exploits> · <local://seimpersonate-privilege>
- **Token Theft: extract and reuse access tokens from LSASS memory or process memory for lateral movement and privilege escalation**  
  `high_confidence` · score 0.835 · disproved by: Credential Guard, LSA Protection, Restricted Admin Mode, disable WDigest, monitor token theft tools, AMSI, WDAC
  sources: <local://credential-guard> · <local://lsa-protection> · <local://mimikatz> · <local://mitre-t1134> · <local://rubeus>
- **DuplicateTokenEx duplicates an existing access token and ImpersonateLoggedOnUser lets the calling thread impersonate that logged-on user's security context**  
  `high_confidence` · score 0.835 · disproved by: Protected Process Light (PPL) for LSASS blocks OpenProcessToken. Credential Guard isolates tokens in VTL1. Remove SeImpersonate/SeAssignPrimaryToken from service accounts. Monitor for OpenProcessToken with duplicate/impersonate access.
  sources: <local://duplicatetokenex> · <local://token-impersonation-levels> · <local://token-theft-windows>
- **runas /netonly creates a LOGON32_LOGON_NEW_CREDENTIALS token that keeps local identity while authenticating remotely with alternate credentials**  
  `high_confidence` · score 0.8265 · disproved by: Logon type 9 is legitimate for cross-forest authentication. Correlate with unusual process (cmd.exe, powershell.exe) from non-admin user making outbound connections to sensitive servers.
  sources: <local://event-4624-type9> · <local://lateral-runas-netonly> · <local://runas-netonly>
- **AdjustTokenPrivileges can only enable/disable privileges already present in a token, never add new ones - a token without SeDebugPrivilege cannot gain it by adjustment alone**  
  `high_confidence` · score 0.799 · disproved by: Token privileges fixed at creation (logon). AdjustTokenPrivileges only toggles existing. If privilege not in token at logon, cannot be added later (except via SeCreateTokenPrivilege).
  sources: <local://adjusttokenprivileges> · <local://sedebugprivilege-token> · <local://windows-token-privilege-model>
- **LSA creates a logon session and access token only after successful authentication - token creation is proof of completed authentication**  
  `high_confidence` · score 0.799 · disproved by: Failed logons (4625) do not create tokens. Anonymous logons create minimal token. Service logons create token with service SID.
  sources: <local://logon-session-token> · <local://lsa-logon-process> · <local://lsalogonuser>
- **CreateProcessWithTokenW requires SeImpersonatePrivilege - privilege check is prerequisite before any create-process-with-token escalation claim**  
  `high_confidence` · score 0.799 · disproved by: SeImpersonatePrivilege removed from service accounts (hardening). Virtual accounts / gMSA don't have SeImpersonate. CreateProcessAsUserW alternative needs SeAssignPrimaryTokenPrivilege.
  sources: <local://createprocesswithtokenw> · <local://potato-prerequisites> · <local://service-account-hardening>
- **Token Filtering Bypass: circumvent Windows token filtering (UAC, Mandatory Integrity Control) to access full administrator token**  
  `high_confidence` · score 0.799 · disproved by: UAC Always Notify, remove admin rights, restrict scheduled tasks, monitor service creation, WDAC, Credential Guard
  sources: <local://linked-token-api> · <local://mandatory-integrity-control> · <local://mitre-t1134-004> · <local://token-filtering-microsoft> · <local://uac-internals>
- **Impersonation token lets server thread act as client; primary token defines process - confusing the two misdirects escalation attempts**  
  `high_confidence` · score 0.799 · disproved by: Primary token cannot be directly assigned to thread. Impersonation token cannot create process without SeAssignPrimaryTokenPrivilege. Token type determines valid escalation APIs.
  sources: <local://primary-vs-impersonation> · <local://token-type-conversion> · <local://windows-token-types>
- **Token Manipulation: create, modify, or forge access tokens via parent process spoofing, token editing, or SID history injection**  
  `high_confidence` · score 0.799 · disproved by: Restrict SeCreateTokenPrivilege, SeTcbPrivilege, monitor process creation, command line auditing, WDAC, AMSI
  sources: <local://maketoken> · <local://mitre-t1134-003> · <local://parent-pid-spoofing> · <local://process-herpaderping> · <local://tokenvator>
- **UAC Bypass via Token Manipulation: leverage auto-elevate binaries, COM interfaces, or token duplication to bypass User Account Control**  
  `high_confidence` · score 0.799 · disproved by: UAC Always Notify, remove admin rights, Secure Desktop, monitor auto-elevate binaries, WDAC
  sources: <local://cmstplua-uac> · <local://fodhelper-uac> · <local://ifileoperation-uac> · <local://mitre-t1548-002> · <local://uacme>
- **LUA restricted token variant runs process with most privileges disabled - filtered token governs child instead of full admin token**  
  `high_confidence` · score 0.763 · disproved by: UAC enabled (default) creates filtered token for non-elevated processes. Disabling UAC removes split token (security risk). Standard users never get elevated token.
  sources: <local://createrestrictedtoken> · <local://lua-restricted-token> · <local://uac-token-filtering>

## Fp Rule

- **False positive: restricted token validation must confirm CreateRestrictedToken actually deleted claimed privileges - new token only restricted if privileges are actually absent**  
  `high_confidence` · score 0.782 · disproved by: N/A - false positive rule.
  sources: <local://createrestrictedtoken-verify> · <local://false-restricted-claim> · <local://token-privilege-verify>
- **False positive: impersonation level SecurityIdentification does not permit impersonation - only SecurityImpersonation and SecurityDelegation allow token use for escalation**  
  `high_confidence` · score 0.7545 · disproved by: N/A - false positive rule.
  sources: <local://duplicatetokenex-level> · <local://impersonation-levels-docs> · <local://token-impersonation-level-check>
- **False positive: SeImpersonatePrivilege alone does not prove token escalation - escalation also requires an impersonatable client token from a privileged service**  
  `high_confidence` · score 0.727 · disproved by: N/A - false positive rule.
  sources: <local://filtered-token-problem> · <local://potato-requirements> · <local://seimpersonate-not-sufficient>

## Known gaps

Not yet satisfied: `chain`, `skill`
