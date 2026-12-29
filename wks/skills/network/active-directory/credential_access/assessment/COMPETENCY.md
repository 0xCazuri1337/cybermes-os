# Methodology — Windows Credential Access

> Derived from 10 verified items. Regenerate with `python -m wks.methodgen --class credential_access --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** Credential material exists in reachable files and process memory, and recovering it converts one authenticated session into many.

**References.** CWE-522

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Reconnaissance signals

_What to look for while mapping the surface, and where each signal tells you the rest of the procedure is worth running._

**Detection methodology: monitor LSASS access, registry hive access, NTDS.dit access, keychain access, credential file reads, process memory access**

Systematic credential access detection: 1) Windows: Sysmon Event ID 10 (TargetImage=lsass.exe), Event ID 4688 (comsvcs.dll, procdump, rundll32), Event ID 4663 (SAM/SYSTEM/SECURITY registry), Event ID 4662 (DCSync DS access). 2) Linux: auditd rules for /etc/shadow, ~/.ssh, ~/.aws, /proc/*/environ. 3) macOS: OpenBSM audit for security command, keychain access. 4) Network: DCSync RPC (DRSUAPI), LDAP binds with simple auth. 5) Tools: Mimikatz, secretsdump, gsecdump, LaZagne, SharpDPAPI detection via YARA, behavioral analytics. 6) Honeytokens: fake credentials in typical locations alerting on access.

- *Disproof:* False positives: legitimate admin tools (backup, AV), scheduled tasks accessing credentials. Must correlate with user context, time, process tree.
- *Evidence:* high_confidence — [cred-access-detection](local://cred-access-detection); [cross-platform-cred-monitoring](local://cross-platform-cred-monitoring); [sysmon-cred-events](local://sysmon-cred-events)

## 2. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Linux credential files (/etc/shadow, ~/.ssh/, ~/.aws/, ~/.docker/, Kubernetes service accounts) contain hashes, keys, and tokens**

Linux credential locations: 1) /etc/shadow (root only): password hashes (SHA-512, yescrypt). 2) ~/.ssh/id_rsa, id_ed25519: SSH private keys. 3) ~/.aws/credentials: AWS access keys. 4) ~/.docker/config.json: Docker registry auth. 5) /var/lib/kubelet/pods/*/volumes/kubernetes.io~secret/: Kubernetes service account tokens. 6) ~/.config/gcloud/: GCP credentials. 7) ~/.npmrc: npm tokens. 8) Environment variables: printenv | grep -i pass. 9) Process memory: /proc/*/environ, /proc/*/cmdline. Detection: cat/read of shadow, ssh keys, aws credentials; find commands targeting credential paths; unusual access to /proc/*/environ.

- *Disproof:* File permissions (600 for keys, 640 for shadow). Full disk encryption (LUKS). SSH keys with passphrases. AWS IAM roles instead of keys. Kubernetes RBAC, short-lived tokens. Secrets management (HashiCorp Vault, AWS Secrets Manager).
- *Evidence:* high_confidence — [k8s-sa-tokens](local://k8s-sa-tokens); [linux-cred-files](local://linux-cred-files); [mitre-t1552-001](local://mitre-t1552-001)

**LSASS memory dump via comsvcs.dll, procdump, or direct syscalls extracts domain credentials**

LSASS dumping is the primary Windows credential access technique. Methods: 1) comsvcs.dll: rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump <PID> <output> full. 2) procdump: procdump.exe -ma <PID> <output>. 3) Task Manager: right-click lsass.exe -> Create dump file. 4) Direct syscalls (NtOpenProcess, NtReadVirtualMemory) bypassing API hooks. 5) Pypykatz/sekurlsa for offline parsing. Detection: Event ID 4688 (process creation) with comsvcs.dll, procdump, or suspicious arguments; Event ID 1000 (application error) for LSASS crash; Sysmon Event ID 10 (process access) with TargetImage=lsass.exe and GrantedAccess=0x1010 (VM_READ | PROCESS_QUERY_LIMITED_INFORMATION). Mitigation: Credential Guard (VBS), RunAsPPL (Protected Process Light), LSASS dump monitoring.

- *Disproof:* Credential Guard (Virtualization Based Security) isolates LSASS in VTL1. RunAsPPL prevents non-signed debuggers. AV/EDR hooking OpenProcess/ReadProcessMemory. PPA (PPL) requires Microsoft-signed debugger.
- *Evidence:* high_confidence — [lsass-dumping-techniques](local://lsass-dumping-techniques); [mitre-t1003-001](local://mitre-t1003-001); [ms-credential-guard](local://ms-credential-guard)

**NTDS.dit extraction from domain controller yields all domain user/computer hashes and Kerberos keys**

NTDS.dit is the Active Directory database containing all domain credentials. Extraction methods: 1) Volume Shadow Copy on DC: vssadmin create shadow /for=C:, copy NTDS.dit + SYSTEM. 2) ntdsutil: ntdsutil "ac i ntds" "ifm" "create full C:\temp" q q. 3) Direct copy from \Windows\NTDS\NTDS.dit (if permissions allow). 4) DCSync (replication) via Mimikatz lsadump::dcsync or secretsdump.py -just-dc. Parsing: secretsdump.py -ntds NTDS.dit -system SYSTEM, DSInternals PowerShell module. Detection: vssadmin on DC, ntdsutil ifm, DCSync RPC traffic (DRSUAPI), Event ID 4662 (DS access) with control access right 1131f6aa-9c07-11d1-f79f-00c04fc2dcd2 (DS-Replication-Get-Changes-All).

- *Disproof:* DCs typically hardened, monitored. DCSync requires Domain Admin or specific replication rights. Azure AD Connect sync accounts may have rights. Tier 0 isolation limits DC access.
- *Evidence:* high_confidence — [dcsync-attack](local://dcsync-attack); [mitre-t1003-003](local://mitre-t1003-003); [ntds-extraction](local://ntds-extraction)

**Cached domain credentials (DCC2/MS Cache) stored locally allow offline cracking when DC unreachable**

Windows caches last 10 (default) domain logon hashes (DCC2/MS Cache v2) in registry: HKLM\SECURITY\Cache. Extraction: 1) reg save HKLM\SECURITY security.save. 2) secretsdump.py -security security.save -system system.save. 3) Mimikatz lsadump::cache. Format: DCC2 (PBKDF2-HMAC-SHA256, 10240 iterations). Cracking: hashcat -m 2100 (Domain Cached Credentials 2). Detection: reg save HKLM\SECURITY, secretsdump with -security flag. Note: only works for users who logged on while DC unreachable or cached logon enabled.

- *Disproof:* Cached logons disabled (GPO: Interactive logon: Number of previous logons to cache = 0). Strong passwords resist cracking (PBKDF2 10240 iters). DC always available = no cached logons needed.
- *Evidence:* high_confidence — [cached-creds-extraction](local://cached-creds-extraction); [dcc2-cached-credentials](local://dcc2-cached-credentials); [mitre-t1003-004](local://mitre-t1003-004)

**macOS Keychain stores user credentials (passwords, certificates, keys) accessible via security command or Keychain Access app**

macOS Keychain (login.keychain, System.keychain) stores: website passwords, WiFi passwords, SSH keys, certificates, secure notes. Access: 1) security dump-keychain -d login.keychain (requires user password or keychain unlocked). 2) Keychain Access GUI (user interaction). 3) /usr/bin/security find-generic-password -wa <account> (scriptable). 4) Root can read System.keychain. Extraction tools: Keychaindump (reads memory of securityd), mimikatz (limited macOS support). Detection: security command with dump-keychain, unusual keychain access patterns, TCC (Transparency, Consent, Control) prompts for keychain access.

- *Disproof:* Keychain locked after timeout (configurable). User password required for unlock. TCC requires user consent for app access. FileVault encrypts keychain at rest.
- *Evidence:* high_confidence — [keychaindump-tool](local://keychaindump-tool); [macos-keychain-security](local://macos-keychain-security); [mitre-t1555-001](local://mitre-t1555-001)

**SAM registry hive (HKLM\SAM) and SYSTEM hive extraction enables offline NTLM hash cracking**

Local account hashes stored in SAM registry hive (encrypted with SYSKEY from SYSTEM hive). Extraction: 1) reg save HKLM\SAM sam.save & reg save HKLM\SYSTEM system.save. 2) Volume Shadow Copy: vssadmin create shadow /for=C: then copy from \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy*. 3) NTDS.dit extraction (domain controllers). 4) Tools: secretsdump.py (Impacket), Mimikatz lsadump::sam. Offline cracking: hashcat -m 1000 (NTLM). Detection: reg.exe save with SAM/SYSTEM, vssadmin create shadow, suspicious file access to \Windows\System32\config\SAM.

- *Disproof:* SYSKEY encryption (AES-128/256) requires SYSTEM hive. No local accounts = no SAM hashes. Domain controllers use NTDS.dit not SAM. BitLocker prevents offline registry access.
- *Evidence:* high_confidence — [mitre-t1003-002](local://mitre-t1003-002); [offline-sam-cracking](local://offline-sam-cracking); [sam-registry-extraction](local://sam-registry-extraction)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 3. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**False positive: legitimate admin tools access credentials (backup, AV, password managers)**

Backup software (Veeam, Commvault), AV/EDR, password managers, and system utilities legitimately access credential stores. Verification: check process name/path against known good list, verify digital signature, check if running as service/expected user, correlate with scheduled maintenance windows. If signed Microsoft/system binary running as SYSTEM during patch window, likely benign.

- *Disproof:* N/A - false positive rule.
- *Evidence:* high_confidence — [av-edr-cred-access](local://av-edr-cred-access); [backup-cred-access](local://backup-cred-access); [legit-cred-access](local://legit-cred-access)

## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 4. Chaining

_How this class escalates when combined with others. Each step is anchored to a promoted item._

**Credential access chains to lateral movement via Pass-the-Hash, Pass-the-Ticket, Overpass-the-Hash, RDP, SMB, WinRM, SSH**

Credential access -> lateral movement chain: 1) Extract NTLM hash (LSASS, SAM, NTDS.dit). 2) Pass-the-Hash: pth-winexe, crackmapexec, wmiexec.py -hashes. 3) Overpass-the-Hash: request Kerberos TGT using NTLM hash (Rubeus asktgt /rc4:<hash>). 4) Pass-the-Ticket: extract Kerberos tickets (kirbi/ccache), inject (Rubeus ptt). 5) Golden/Silver Ticket: forge tickets with KRBTGT/service hash. 6) RDP/SMB/WinRM/SSH with extracted credentials. Impact: Single credential theft = domain compromise.

- *Disproof:* Credential Guard blocks LSASS hash extraction. Tiered administration limits lateral paths. Authentication silos prevent cross-tier Pass-the-Hash. Monitoring for anomalous authentication (Event ID 4624 logon type 9, 10).
- *Evidence:* high_confidence — [cred-to-lateral](local://cred-to-lateral); [overpass-golden-ticket](local://overpass-golden-ticket); [pth-techniques](local://pth-techniques)

**Credential access enables persistence via scheduled tasks, services, WMI, registry run keys, Golden Tickets, Skeleton Keys**

Credential access -> persistence chain: 1) Domain Admin hash -> Golden Ticket (KRBTGT hash) for 10-year persistence. 2) Service account hash -> Silver Ticket for service persistence. 3) Local admin hash -> Scheduled task/service creation on workstations/servers. 4) WMI event subscription with credentials. 5) Registry Run keys with stolen credentials. 6) Skeleton Key (mimikatz misc::skeleton) patches DC for universal password. 7) DSRM password sync (HKLM\SYSTEM\CurrentControlSet\Control\Lsa\DsrmAdminLogonBehavior). Impact: Persistence survives password resets (Golden Ticket, Skeleton Key).

- *Disproof:* KRBTGT rotation (twice) invalidates Golden Tickets. Skeleton Key detected by DC patch monitoring. Tier 0 isolation protects KRBTGT. DSRM password monitoring.
- *Evidence:* high_confidence — [golden-ticket-persist](local://golden-ticket-persist); [silver-ticket-persist](local://silver-ticket-persist); [skeleton-key-persist](local://skeleton-key-persist)

## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Validation, Known bypasses, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
