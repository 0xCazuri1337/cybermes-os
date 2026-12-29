# Methodology — Windows Privilege Escalation via Token Manipulation

> Derived from 21 verified items. Regenerate with `python -m wks.methodgen --class windows_privesc_token --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** A low-privilege token is exchanged for a token acting as a more privileged principal, so the escalation happens in the token the process holds rather than in code execution.

**References.** CWE-269

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Reconnaissance signals

_What to look for while mapping the surface, and where each signal tells you the rest of the procedure is worth running._

**Token manipulation chain signal: token APIs (OpenProcessToken, DuplicateTokenEx, ImpersonateLoggedOnUser) followed by new process under different security context distinguishes theft from ordinary process creation**

Behavioral detection of token manipulation chains: Sequence of API calls indicating token theft: 1) OpenProcessToken (target=lsass.exe or privileged service) with TOKEN_DUPLICATE | TOKEN_IMPERSONATE | TOKEN_QUERY. 2) DuplicateTokenEx with SecurityImpersonation/SecurityDelegation level. 3) ImpersonateLoggedOnUser / SetThreadToken / CreateProcessWithTokenW / CreateProcessAsUserW. 4) New process created (CreateProcess) with different security context (Event ID 4624 logon type 3/9, token elevation). Correlation via PID/TID and timestamp. Tools: Sysmon Event ID 10 (process access) + Event ID 1 (process creation) + Event ID 8 (CreateRemoteThread) for injection variants. EDR hooking token APIs.

- *Disproof:* Legitimate: debuggers, profilers, service management tools. Filter by process signature, user context, time of day. Token manipulation without privileged target is benign.
- *Evidence:* high_confidence — [edr-token-hooking](local://edr-token-hooking); [sysmon-token-theft](local://sysmon-token-theft); [token-api-chain](local://token-api-chain)

## 2. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Token Impersonation: attacker duplicates and impersonates privileged access tokens (SeImpersonatePrivilege) to elevate to SYSTEM**

Token impersonation exploits SeImpersonatePrivilege to elevate privileges. Prerequisites: (1) Process with SeImpersonatePrivilege (Service accounts, IIS, MSSQL, Print Spooler); (2) Ability to create named pipe or RPC endpoint; (3) Victim service connects to attacker-controlled endpoint. Attack flow: (1) Create named pipe (\\.\pipe\roguepotato, \\.\pipe\printspoofer); (2) Trigger privileged service to connect (RPC, Print Spooler, DCOM); (3) Impersonate client token via ImpersonateNamedPipeClient; (4) Create process with duplicated token (CreateProcessWithTokenW). Tools: RoguePotato, PrintSpoofer, SweetPotato, JuicyPotato, RemotePotato0, SharpImpersonation. Variants: (1) JuicyPotato: CLSID rotation, requires SeAssignPrimaryToken; (2) RoguePotato: OXID resolver, no CLSID needed; (3) PrintSpoofer: Print Spooler RPC, no CLSID; (4) SweetPotato: COM + named pipe; (5) RemotePotato0: cross-machine RPC. Detection: monitor for named pipe creation, ImpersonateNamedPipeClient calls, suspicious process creation from service accounts. Mitigation: remove SeImpersonatePrivilege from service accounts, enable Windows Defender Credential Guard, restrict RPC, monitor Event ID 4624 (Logon Type 9), apply least privilege.

- *Disproof:* Remove SeImpersonatePrivilege, Credential Guard, restrict RPC, monitor Event ID 4624, least privilege
- *Evidence:* high_confidence — [juicypotato](local://juicypotato); [printspoofer](local://printspoofer); [remotepotato0](local://remotepotato0)

**SeCreateTokenPrivilege allows building a brand-new primary token with arbitrary group SIDs (including BUILTIN\Administrators) for instant privilege escalation**

SeCreateTokenPrivilege is the most powerful token privilege - it allows creating arbitrary tokens from scratch via NtCreateToken / LsaLogonUser. Unlike SeImpersonate/SeAssignPrimaryToken which require an existing token to duplicate, SeCreateTokenPrivilege builds a new primary token with attacker-chosen SIDs. Attack: 1) Process with SeCreateTokenPrivilege (rare - typically only SYSTEM, Local Service, Network Service). 2) Call NtCreateToken or LsaLogonUser with custom SID array including S-1-5-32-544 (BUILTIN\Administrators). 3) Resulting token has full admin rights without ever opening SYSTEM token handle. This bypasses all token theft mitigations (PPL, Credential Guard). Extremely rare in practice - only default holders are SYSTEM-level accounts. Detection: Event ID 4672 for SeCreateTokenPrivilege assignment (should never appear for non-SYSTEM), Event ID 4624 logon type 2 (Interactive) or 3 with token containing Administrators SID from non-standard source.

- *Disproof:* SeCreateTokenPrivilege never granted to user accounts. Only SYSTEM, Local Service, Network Service hold it by default. Any non-SYSTEM process with this privilege is immediate compromise indicator.
- *Evidence:* high_confidence — [ntcreatetoken](local://ntcreatetoken); [secreatetoken-privilege](local://secreatetoken-privilege); [token-privileges-comparison](local://token-privileges-comparison)

**Privileged Token Abuse: exploit services running with high-privilege tokens (SYSTEM, LocalService, NetworkService) via DLL hijacking, binary planting, or service modification**

Privileged token abuse exploits services running with elevated tokens. Attack vectors: (1) DLL hijacking: place malicious DLL in service's search path (PATH, application directory, system directories); (2) Binary planting: replace service executable with malicious binary; (3) Service modification: sc config, ChangeServiceConfig to change binary path, credentials, or failure actions; (4) Unquoted service path: exploit space in path without quotes (C:\Program Files\Service\service.exe -> C:\Program.exe); (5) Weak service permissions: SERVICE_CHANGE_CONFIG, SERVICE_START on privileged services; (6) Image File Execution Options (IFEO): debugger hijacking via registry. Tools: SharpUp, Seatbelt, PowerUp, WinPEAS, ServiceExploit, custom scripts. Detection: monitor service configuration changes (Event ID 4697, 7045), file writes to service paths, registry IFEO modifications, DLL loads from unusual paths. Mitigation: quote service paths, restrict service permissions, use signed binaries, enable Windows Defender Application Control, monitor service changes, least privilege service accounts.

- *Disproof:* Quote service paths, restrict service permissions, signed binaries, WDAC, monitor service changes, least privilege
- *Evidence:* high_confidence — [dll-hijacking](local://dll-hijacking); [powerup](local://powerup); [service-permissions](local://service-permissions)

**SeImpersonatePrivilege Exploit: systematic abuse of SeImpersonatePrivilege via named pipes, RPC, and COM for local privilege escalation**

SeImpersonatePrivilege is the most common privilege for local privilege escalation. Exploitation methods: (1) Named pipe impersonation: create pipe, trigger connect, ImpersonateNamedPipeClient; (2) RPC/COM: CoGetInstanceFromIStorage, IStorage trigger, OXID resolver (RoguePotato); (3) Print Spooler: RpcOpenPrinter, RpcRemoteFindFirstPrinterChangeNotificationEx (PrintSpoofer); (4) DCOM: MMC20.Application, ShellWindows, WbemScripting.SWbemLocator; (5) Task Scheduler: ITaskScheduler, SchRpcRegisterTask; (6) IIS: w3wp.exe impersonation via named pipes; (7) MSSQL: xp_cmdshell, sp_OACreate impersonation. Variants by Windows version: (1) Pre-1809: JuicyPotato (CLSID); (2) 1809-1909: RoguePotato (OXID); (3) 2004+: PrintSpoofer, SweetPotato, RemotePotato0. Tools: JuicyPotato, RoguePotato, PrintSpoofer, SweetPotato, RemotePotato0, SharpImpersonation, GodPotato. Detection: named pipe creation by service accounts, OXID resolver traffic, Print Spooler RPC calls, DCOM activation from services. Mitigation: remove SeImpersonatePrivilege, disable Print Spooler, restrict DCOM, Credential Guard, monitor Event ID 4624 type 9.

- *Disproof:* Remove SeImpersonatePrivilege, disable Print Spooler, restrict DCOM, Credential Guard, monitor Event ID 4624 type 9
- *Evidence:* high_confidence — [godpotato](local://godpotato); [hardening-seimpersonate](local://hardening-seimpersonate); [mitre-t1134-001](local://mitre-t1134-001)

**SeAssignPrimaryTokenPrivilege: combine with SeImpersonatePrivilege to create primary tokens and spawn processes as SYSTEM**

SeAssignPrimaryTokenPrivilege enables creating primary tokens from impersonation tokens. Attack flow: (1) Obtain impersonation token via SeImpersonatePrivilege (Potato exploits); (2) Convert to primary token via DuplicateTokenEx(TOKEN_IMPERSONATION -> TOKEN_PRIMARY); (3) Create process with primary token via CreateProcessWithTokenW. Requirement: Both SeImpersonatePrivilege AND SeAssignPrimaryTokenPrivilege. This is why JuicyPotato requires both, while RoguePotato/PrintSpoofer only need SeImpersonatePrivilege (they use CreateProcessWithTokenW which accepts impersonation tokens). Service accounts: IIS (w3wp), MSSQL (sqlservr), Print Spooler (spoolsv) typically have both. Detection: monitor DuplicateTokenEx calls, CreateProcessWithTokenW, token conversion APIs. Mitigation: remove SeAssignPrimaryTokenPrivilege from service accounts, restrict SeImpersonatePrivilege, Credential Guard, least privilege service configuration.

- *Disproof:* Remove SeAssignPrimaryTokenPrivilege, restrict SeImpersonatePrivilege, Credential Guard, least privilege
- *Evidence:* high_confidence — [createprocesswithtokenw](local://createprocesswithtokenw); [duplicatetokenex](local://duplicatetokenex); [juicypotato-dual](local://juicypotato-dual)

**SeImpersonatePrivilege allows a process to impersonate any token it can obtain a handle to, enabling privilege escalation via token theft from privileged services**

SeImpersonatePrivilege is a powerful Windows privilege that allows a process to impersonate any security token it can acquire a handle to. This is the core enabler for 'potato' family exploits (JuicyPotato, RoguePotato, SweetPotato, etc.). Attack flow: 1) Attacker has code execution in context of service account with SeImpersonatePrivilege (e.g., IIS APPPOOL, MSSQLSERVER). 2) Attacker triggers privileged service (SYSTEM) to connect back via RPC/NTLM relay. 3) Attacker obtains handle to SYSTEM token via AcceptSecurityContext/RpcImpersonateClient. 4) Attacker uses DuplicateTokenEx + ImpersonateLoggedOnUser or CreateProcessWithTokenW to spawn SYSTEM process. Key APIs: OpenThreadToken, DuplicateTokenEx, ImpersonateLoggedOnUser, SetThreadToken, CreateProcessWithTokenW, CreateProcessAsUserW. Detection: Event ID 4672 (special privileges assigned) for SeImpersonatePrivilege, Event ID 4624 logon type 9 (NewCredentials) or type 3 (Network) with elevated token, Sysmon Event ID 1 (process creation) with parent not matching expected service.

- *Disproof:* SeImpersonatePrivilege removed from service accounts (hardening). Run services as virtual accounts / gMSA without SeImpersonate. Protected Users group blocks NTLM delegation. Authentication Policies silos. Monitor for token manipulation API chains.
- *Evidence:* high_confidence — [mitre-t1134-001](local://mitre-t1134-001); [potato-exploits](local://potato-exploits); [seimpersonate-privilege](local://seimpersonate-privilege)

**Token Theft: extract and reuse access tokens from LSASS memory or process memory for lateral movement and privilege escalation**

Token theft extracts access tokens from memory for reuse. Techniques: (1) LSASS dumping: Mimikatz sekurlsa::logonpasswords, sekurlsa::tickets, comsvcs.dll + procdump; (2) Process token enumeration: OpenProcessToken, DuplicateTokenEx on high-privilege processes (lsass.exe, services.exe, winlogon.exe); (3) Token handles: list handles with NtQuerySystemInformation, duplicate via DuplicateHandle; (4) Session tokens: RDP session token extraction (tscon, query session); (5) Web browser tokens: Chrome/Firefox cookie/token extraction; (6) Kerberos tickets: TGT/TGS extraction for pass-the-ticket. Tools: Mimikatz, Rubeus, Seatbelt, SharpDump, Procdump, Comsvcs.dll, Pypykatz, LaZagne. Detection: monitor LSASS access (Event ID 4688, 10), procdump usage, suspicious OpenProcess calls, token duplication APIs. Mitigation: Credential Guard (VBS), LSA Protection (RunAsPPL), Restricted Admin Mode, disable WDigest, monitor for token theft tools, AMSI, WDAC.

- *Disproof:* Credential Guard, LSA Protection, Restricted Admin Mode, disable WDigest, monitor token theft tools, AMSI, WDAC
- *Evidence:* high_confidence — [credential-guard](local://credential-guard); [lsa-protection](local://lsa-protection); [mimikatz](local://mimikatz)

**DuplicateTokenEx duplicates an existing access token and ImpersonateLoggedOnUser lets the calling thread impersonate that logged-on user's security context**

Token duplication via DuplicateTokenEx: 1) Attacker obtains handle to privileged process token (OpenProcessToken with TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_IMPERSONATE). 2) DuplicateTokenEx with SecurityImpersonation or SecurityDelegation level creates impersonation token. 3) ImpersonateLoggedOnUser or SetThreadToken applies token to current thread. 4) CreateProcessWithTokenW / CreateProcessAsUserW spawns new process with stolen token. Requirements: SeImpersonatePrivilege (for impersonation level >= SecurityImpersonation) OR SeAssignPrimaryTokenPrivilege (for CreateProcessAsUserW). Target processes: lsass.exe (SYSTEM), services.exe, privileged service processes. Detection: Sysmon Event ID 10 (process access) targeting lsass.exe or service processes with GrantedAccess including TOKEN_DUPLICATE (0x0002), Event ID 4624 logon type 3/9 with elevated token.

- *Disproof:* Protected Process Light (PPL) for LSASS blocks OpenProcessToken. Credential Guard isolates tokens in VTL1. Remove SeImpersonate/SeAssignPrimaryToken from service accounts. Monitor for OpenProcessToken with duplicate/impersonate access.
- *Evidence:* high_confidence — [duplicatetokenex](local://duplicatetokenex); [token-impersonation-levels](local://token-impersonation-levels); [token-theft-windows](local://token-theft-windows)

**runas /netonly creates a LOGON32_LOGON_NEW_CREDENTIALS token that keeps local identity while authenticating remotely with alternate credentials**

runas /netonly is a lateral movement technique: 1) Attacker has valid domain credentials (user:pass). 2) runas /netonly /user:domain\user cmd.exe creates new process. 3) Locally: whoami shows original user, token has original SIDs. 4) Remotely: outbound SMB/WinRM/LDAP/Kerberos/NTLM uses alternate credentials. 5) This enables accessing remote resources as different user without local privilege escalation. Logon type: LOGON32_LOGON_NEW_CREDENTIALS (9). Detection: Event ID 4624 logon type 9 (NewCredentials) - shows both 'Account For Which Logon Was Requested' (alternate creds) and 'Account That Requested Logon' (original user). Mismatch between the two fields indicates runas /netonly usage. Process created has original user token locally but alternate creds for network.

- *Disproof:* Logon type 9 is legitimate for cross-forest authentication. Correlate with unusual process (cmd.exe, powershell.exe) from non-admin user making outbound connections to sensitive servers.
- *Evidence:* high_confidence — [event-4624-type9](local://event-4624-type9); [lateral-runas-netonly](local://lateral-runas-netonly); [runas-netonly](local://runas-netonly)

**AdjustTokenPrivileges can only enable/disable privileges already present in a token, never add new ones - a token without SeDebugPrivilege cannot gain it by adjustment alone**

AdjustTokenPrivileges is commonly misunderstood. It modifies the enabled/disabled state of privileges ALREADY PRESENT in the token's privilege array. It cannot add privileges not in the token. Attack relevance: 1) Process has token with SeDebugPrivilege but disabled. 2) AdjustTokenPrivileges enables it -> can now OpenProcess PROCESS_ALL_ACCESS on lsass.exe. 3) Process has SeImpersonatePrivilege disabled -> enable -> token theft. 4) Process has SeAssignPrimaryTokenPrivilege disabled -> enable -> CreateProcessAsUserW. Detection: Monitor AdjustTokenPrivileges calls (API monitoring, ETW), correlate with subsequent privileged actions (OpenProcess lsass, token duplication). Event ID 4672 shows privileges at logon; changes via AdjustTokenPrivileges not logged but cause behavioral changes.

- *Disproof:* Token privileges fixed at creation (logon). AdjustTokenPrivileges only toggles existing. If privilege not in token at logon, cannot be added later (except via SeCreateTokenPrivilege).
- *Evidence:* high_confidence — [adjusttokenprivileges](local://adjusttokenprivileges); [sedebugprivilege-token](local://sedebugprivilege-token); [windows-token-privilege-model](local://windows-token-privilege-model)

**LSA creates a logon session and access token only after successful authentication - token creation is proof of completed authentication**

LSA (Local Security Authority) token creation flow: 1) Credentials received (interactive, network, service, batch). 2) Authentication package (MSV1_0, Kerberos, Negotiate) validates credentials. 3) On success: LSA creates logon session (LUID) and access token with user SID, groups, privileges. 4) Token attached to initial process. Key insight: token exists ONLY after successful auth. No token = no successful auth. Detection: Event ID 4624 (successful logon) always precedes process creation with new token. Event ID 4672 (special logon) for admin privileges. Correlation: 4624 -> 4672 (if admin) -> 4688 (process creation with new token). LsaLogonUser API is the internal entry point for all logon types.

- *Disproof:* Failed logons (4625) do not create tokens. Anonymous logons create minimal token. Service logons create token with service SID.
- *Evidence:* high_confidence — [logon-session-token](local://logon-session-token); [lsa-logon-process](local://lsa-logon-process); [lsalogonuser](local://lsalogonuser)

**CreateProcessWithTokenW requires SeImpersonatePrivilege - privilege check is prerequisite before any create-process-with-token escalation claim**

CreateProcessWithTokenW API requirements: 1) Caller must have SeImpersonatePrivilege enabled in its token. 2) Token handle must be impersonation token (SecurityImpersonation or SecurityDelegation level). 3) Caller must have TOKEN_QUERY, TOKEN_DUPLICATE, TOKEN_ASSIGN_PRIMARY on the token (granted by DuplicateTokenEx). Without SeImpersonatePrivilege, CreateProcessWithTokenW fails with ERROR_PRIVILEGE_NOT_HELD (1314). This is why 'potato' exploits fail on service accounts without SeImpersonatePrivilege (filtered token problem). Detection: Check service account token privileges (whoami /priv). If SeImpersonatePrivilege missing, CreateProcessWithTokenW escalation impossible. Event ID 4672 for SeImpersonatePrivilege assignment.

- *Disproof:* SeImpersonatePrivilege removed from service accounts (hardening). Virtual accounts / gMSA don't have SeImpersonate. CreateProcessAsUserW alternative needs SeAssignPrimaryTokenPrivilege.
- *Evidence:* high_confidence — [createprocesswithtokenw](local://createprocesswithtokenw); [potato-prerequisites](local://potato-prerequisites); [service-account-hardening](local://service-account-hardening)

**Token Filtering Bypass: circumvent Windows token filtering (UAC, Mandatory Integrity Control) to access full administrator token**

Token filtering splits admin tokens into filtered (medium IL) and full (high IL) versions. Bypass techniques: (1) UAC bypass: auto-elevate binaries, COM interfaces (see uac_bypass_token); (2) Mandatory Integrity Control bypass: modify token integrity level (requires SeTcbPrivilege), use medium IL process to write to high IL objects via DACL weaknesses; (3) Linked token: get linked elevated token via GetTokenInformation(TokenLinkedToken); (4) RunAs: CreateProcessWithLogonW with explicit credentials bypasses filtering; (5) Scheduled tasks: RunLevel=HighestAvailable gets full token; (6) Service creation: create service with full admin token, start it; (7) WMI: Win32_Process.Create with elevated context. Detection: monitor GetTokenInformation(TokenLinkedToken), scheduled task creation with high RunLevel, service creation by non-system accounts, WMI process creation. Mitigation: UAC Always Notify, remove admin rights, restrict scheduled task creation, monitor service creation, WDAC, Credential Guard.

- *Disproof:* UAC Always Notify, remove admin rights, restrict scheduled tasks, monitor service creation, WDAC, Credential Guard
- *Evidence:* high_confidence — [linked-token-api](local://linked-token-api); [mandatory-integrity-control](local://mandatory-integrity-control); [mitre-t1134-004](local://mitre-t1134-004)

**Impersonation token lets server thread act as client; primary token defines process - confusing the two misdirects escalation attempts**

Token type distinction critical for escalation: 1) Primary token: attached to process (ProcessToken), defines process security context, used for CreateProcessAsUserW. 2) Impersonation token: attached to thread (ThreadToken), lets server thread act as client, used for SetThreadToken / ImpersonateLoggedOnUser. Conversion: DuplicateTokenEx(Primary) -> Impersonation token (SecurityImpersonation level). DuplicateTokenEx(Impersonation) -> Primary token (with SeAssignPrimaryTokenPrivilege). Escalation paths: Primary token theft -> CreateProcessAsUserW (needs SeAssignPrimaryTokenPrivilege). Impersonation token theft -> SetThreadToken + CreateProcessWithTokenW (needs SeImpersonatePrivilege). Detection: Check token type via GetTokenInformation(TokenType). Primary=1, Impersonation=2. Thread vs process token assignment.

- *Disproof:* Primary token cannot be directly assigned to thread. Impersonation token cannot create process without SeAssignPrimaryTokenPrivilege. Token type determines valid escalation APIs.
- *Evidence:* high_confidence — [primary-vs-impersonation](local://primary-vs-impersonation); [token-type-conversion](local://token-type-conversion); [windows-token-types](local://windows-token-types)

**Token Manipulation: create, modify, or forge access tokens via parent process spoofing, token editing, or SID history injection**

Token manipulation forges or modifies tokens to elevate privileges. Techniques: (1) Parent process spoofing: CreateProcess with PROC_THREAD_ATTRIBUTE_PARENT_PROCESS to inherit token from SYSTEM process; (2) Token editing: modify token groups/privileges via NtSetInformationToken (requires SeTcbPrivilege); (3) SID history injection: add SIDs to token for cross-domain trust abuse (requires SeTcbPrivilege); (4) Make token: NtCreateToken to forge arbitrary token (requires SeCreateTokenPrivilege); (5) RunAs: CreateProcessWithLogonW/Token with explicit credentials; (6) Process herpaderping: modify executable after process creation but before execution. Tools: MakeToken, Tokenvator, SharpToken, ParentPID Spoofing, ProcThreadAttribute. Detection: monitor for CreateProcess with spoofed parent, NtCreateToken calls, token modification APIs, unusual parent-child process relationships. Mitigation: restrict SeCreateTokenPrivilege, SeTcbPrivilege, monitor process creation (Event ID 4688), enable command line auditing, WDAC, AMSI.

- *Disproof:* Restrict SeCreateTokenPrivilege, SeTcbPrivilege, monitor process creation, command line auditing, WDAC, AMSI
- *Evidence:* high_confidence — [maketoken](local://maketoken); [mitre-t1134-003](local://mitre-t1134-003); [parent-pid-spoofing](local://parent-pid-spoofing)

**UAC Bypass via Token Manipulation: leverage auto-elevate binaries, COM interfaces, or token duplication to bypass User Account Control**

UAC bypass techniques leverage token manipulation to elevate without prompt. Attack vectors: (1) Auto-elevate binaries: fodhelper.exe, computerdefaults.exe, slui.exe, eventvwr.exe, sdclt.exe - spawn with medium token, auto-elevate to high; (2) COM interface hijacking: IFileOperation, ICMLuaUtil, CMSTPLUA - invoke elevated operations via COM; (3) Token duplication: duplicate medium IL token, modify integrity level to high (requires SeTcbPrivilege); (4) Mock trusted directories: create fake Windows directories, place malicious DLLs/binaries; (5) Environment variable expansion: windir, systemroot manipulation in auto-elevate paths; (6) Scheduled tasks: create task with RunLevel=HighestAvailable, execute via COM. Tools: UACME, Akagi, SharpUAC, UAC Bypass Fodhelper, custom COM scripts. Detection: monitor auto-elevate binary execution from non-system paths, COM activation of elevated interfaces, scheduled task creation with high privileges, registry modifications in HKCU\Software\Classes. Mitigation: UAC at max level (Always Notify), remove admin rights, enable Secure Desktop, monitor auto-elevate binaries, block CMSTPLUA/IFileOperation abuse, WDAC.

- *Disproof:* UAC Always Notify, remove admin rights, Secure Desktop, monitor auto-elevate binaries, WDAC
- *Evidence:* high_confidence — [cmstplua-uac](local://cmstplua-uac); [fodhelper-uac](local://fodhelper-uac); [ifileoperation-uac](local://ifileoperation-uac)

**LUA restricted token variant runs process with most privileges disabled - filtered token governs child instead of full admin token**

LUA (Local User Account) restricted token: When admin user logs in interactively, LSA creates TWO linked tokens: 1) Full admin token (elevated). 2) Filtered/restricted token (medium integrity) with admin privileges REMOVED or DISABLED. Standard (non-elevated) processes get filtered token. CreateRestrictedToken API can create custom restricted tokens: disable specific privileges, remove groups, set integrity level. UAC uses this for 'Run as administrator' vs standard launch. Detection: Process with medium integrity but admin user SID - check token privileges/groups vs full admin token. Event ID 4624 + 4672 for elevated, 4624 without 4672 for filtered. CreateRestrictedToken calls via API monitoring.

- *Disproof:* UAC enabled (default) creates filtered token for non-elevated processes. Disabling UAC removes split token (security risk). Standard users never get elevated token.
- *Evidence:* high_confidence — [createrestrictedtoken](local://createrestrictedtoken); [lua-restricted-token](local://lua-restricted-token); [uac-token-filtering](local://uac-token-filtering)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 3. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**False positive: restricted token validation must confirm CreateRestrictedToken actually deleted claimed privileges - new token only restricted if privileges are actually absent**

CreateRestrictedToken claims to disable privileges/remove SIDs but verification required. Validation: 1) Call CreateRestrictedToken with specific privileges to disable. 2) Call GetTokenInformation(TokenPrivileges) on resulting token. 3) Verify target privileges absent or disabled. Bug/edge case: if privilege not in source token, CreateRestrictedToken succeeds but privilege was never there. Verification must check source token had privilege before claiming it was removed. Detection: Compare source and restricted token privilege arrays.

- *Disproof:* N/A - false positive rule.
- *Evidence:* high_confidence — [createrestrictedtoken-verify](local://createrestrictedtoken-verify); [false-restricted-claim](local://false-restricted-claim); [token-privilege-verify](local://token-privilege-verify)

**False positive: impersonation level SecurityIdentification does not permit impersonation - only SecurityImpersonation and SecurityDelegation allow token use for escalation**

Impersonation level determines token usability: 1) SecurityAnonymous (0) - server cannot impersonate. 2) SecurityIdentification (1) - server can get client identity (QuerySecurityContextToken) but CANNOT impersonate. 3) SecurityImpersonation (2) - server can impersonate client locally. 4) SecurityDelegation (3) - server can impersonate client locally AND delegate to remote systems. DuplicateTokenEx with SecurityIdentification level produces token that CANNOT be used for ImpersonateLoggedOnUser, SetThreadToken, or CreateProcessWithTokenW. Verification: Check DuplicateTokenEx ImpersonationLevel parameter. If SecurityIdentification, token theft escalation impossible.

- *Disproof:* N/A - false positive rule.
- *Evidence:* high_confidence — [duplicatetokenex-level](local://duplicatetokenex-level); [impersonation-levels-docs](local://impersonation-levels-docs); [token-impersonation-level-check](local://token-impersonation-level-check)

**False positive: SeImpersonatePrivilege alone does not prove token escalation - escalation also requires an impersonatable client token from a privileged service**

SeImpersonatePrivilege presence is necessary but NOT sufficient for token escalation. Escalation requires: 1) SeImpersonatePrivilege in attacker's token. 2) Access to impersonatable token from HIGHER-PRIVILEGE process (SYSTEM, admin). 3) Ability to trigger that privileged process to authenticate to attacker (RPC, NTLM relay, COM). Just having SeImpersonatePrivilege (e.g., on IIS APPPOOL) without reachable SYSTEM token = no escalation. Verification: Check if attacker can induce privileged service authentication. If no privileged service reachable, SeImpersonatePrivilege is inert for escalation.

- *Disproof:* N/A - false positive rule.
- *Evidence:* high_confidence — [filtered-token-problem](local://filtered-token-problem); [potato-requirements](local://potato-requirements); [seimpersonate-not-sufficient](local://seimpersonate-not-sufficient)

## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Validation, Known bypasses, Chaining, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
