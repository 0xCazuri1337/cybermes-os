<!-- GENERATED from db/wks.db — do not edit -->
# Windows Credential Access

> surface: `ad` · CWE: CWE-522 · OWASP: —
> maturity: **researching** — 10 items, 10 supported, 1 FP rules, 0 chains

Credential material exists in reachable files and process memory, and recovering it converts one authenticated session into many.

**Aliases:** credential access, lsass, ntds.dit, sam, sam hive, credential dumping, mimikatz, dpapi, vault

## Signal

- **Detection methodology: monitor LSASS access, registry hive access, NTDS.dit access, keychain access, credential file reads, process memory access**  
  `high_confidence` · score 0.799 · disproved by: False positives: legitimate admin tools (backup, AV), scheduled tasks accessing credentials. Must correlate with user context, time, process tree.
  sources: <local://cred-access-detection> · <local://cross-platform-cred-monitoring> · <local://sysmon-cred-events>

## Technique

- **Linux credential files (/etc/shadow, ~/.ssh/, ~/.aws/, ~/.docker/, Kubernetes service accounts) contain hashes, keys, and tokens**  
  `high_confidence` · score 0.835 · disproved by: File permissions (600 for keys, 640 for shadow). Full disk encryption (LUKS). SSH keys with passphrases. AWS IAM roles instead of keys. Kubernetes RBAC, short-lived tokens. Secrets management (HashiCorp Vault, AWS Secrets Manager).
  sources: <local://k8s-sa-tokens> · <local://linux-cred-files> · <local://mitre-t1552-001>
- **LSASS memory dump via comsvcs.dll, procdump, or direct syscalls extracts domain credentials**  
  `high_confidence` · score 0.835 · disproved by: Credential Guard (Virtualization Based Security) isolates LSASS in VTL1. RunAsPPL prevents non-signed debuggers. AV/EDR hooking OpenProcess/ReadProcessMemory. PPA (PPL) requires Microsoft-signed debugger.
  sources: <local://lsass-dumping-techniques> · <local://mitre-t1003-001> · <local://ms-credential-guard>
- **NTDS.dit extraction from domain controller yields all domain user/computer hashes and Kerberos keys**  
  `high_confidence` · score 0.835 · disproved by: DCs typically hardened, monitored. DCSync requires Domain Admin or specific replication rights. Azure AD Connect sync accounts may have rights. Tier 0 isolation limits DC access.
  sources: <local://dcsync-attack> · <local://mitre-t1003-003> · <local://ntds-extraction>
- **Cached domain credentials (DCC2/MS Cache) stored locally allow offline cracking when DC unreachable**  
  `high_confidence` · score 0.799 · disproved by: Cached logons disabled (GPO: Interactive logon: Number of previous logons to cache = 0). Strong passwords resist cracking (PBKDF2 10240 iters). DC always available = no cached logons needed.
  sources: <local://cached-creds-extraction> · <local://dcc2-cached-credentials> · <local://mitre-t1003-004>
- **macOS Keychain stores user credentials (passwords, certificates, keys) accessible via security command or Keychain Access app**  
  `high_confidence` · score 0.799 · disproved by: Keychain locked after timeout (configurable). User password required for unlock. TCC requires user consent for app access. FileVault encrypts keychain at rest.
  sources: <local://keychaindump-tool> · <local://macos-keychain-security> · <local://mitre-t1555-001>
- **SAM registry hive (HKLM\SAM) and SYSTEM hive extraction enables offline NTLM hash cracking**  
  `high_confidence` · score 0.799 · disproved by: SYSKEY encryption (AES-128/256) requires SYSTEM hive. No local accounts = no SAM hashes. Domain controllers use NTDS.dit not SAM. BitLocker prevents offline registry access.
  sources: <local://mitre-t1003-002> · <local://offline-sam-cracking> · <local://sam-registry-extraction>

## Fp Rule

- **False positive: legitimate admin tools access credentials (backup, AV, password managers)**  
  `high_confidence` · score 0.7545 · disproved by: N/A - false positive rule.
  sources: <local://av-edr-cred-access> · <local://backup-cred-access> · <local://legit-cred-access>

## Chain Link

- **Credential access chains to lateral movement via Pass-the-Hash, Pass-the-Ticket, Overpass-the-Hash, RDP, SMB, WinRM, SSH**  
  `high_confidence` · score 0.8625 · disproved by: Credential Guard blocks LSASS hash extraction. Tiered administration limits lateral paths. Authentication silos prevent cross-tier Pass-the-Hash. Monitoring for anomalous authentication (Event ID 4624 logon type 9, 10).
  sources: <local://cred-to-lateral> · <local://overpass-golden-ticket> · <local://pth-techniques>
- **Credential access enables persistence via scheduled tasks, services, WMI, registry run keys, Golden Tickets, Skeleton Keys**  
  `high_confidence` · score 0.835 · disproved by: KRBTGT rotation (twice) invalidates Golden Tickets. Skeleton Key detected by DC patch monitoring. Tier 0 isolation protects KRBTGT. DSRM password monitoring.
  sources: <local://golden-ticket-persist> · <local://silver-ticket-persist> · <local://skeleton-key-persist>

## Known gaps

Not yet satisfied: `items`, `fp_rules`, `chain`, `skill`
