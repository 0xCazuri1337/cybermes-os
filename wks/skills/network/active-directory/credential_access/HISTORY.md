# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 28 (supported 28), FP rules 6, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-06 15:08 — 144 diff lines
- items: 10 (supported 2), FP rules 0, chains 0, state researching
- still missing: items, supported_items, fp_rules, chain, skill

```diff
--- credential_access@current
+++ credential_access@new
@@ -15,133 +15,22 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-522 · OWASP —
-> evidence: 28 items, 28 supported, 6 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 10 items, 2 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, supported_items, fp_rules, chain, skill
 
 Credential material exists in reachable files and process memory, and recovering it converts one authenticated session into many.
 
 **Also called:** credential access, lsass, ntds.dit, sam, sam hive, credential dumping, mimikatz, dpapi, vault
 
 
-## Recon signals (where to look)
-
-- Access to DPAPI and other credential stores by non-standard processes is the signal of credential access, because ordinary applications rarely read those stores.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if every credential store access belongs to a documented application with a normal pattern; then the signal is ordinary use, not credential access.
-  - Sources: <https://attack.mitre.org/techniques/T1555/> · <https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection>
-- An inbound NetNTLMv2 hash arriving shortly after files were written to a network share is an early observable for coerced authentication, not proof that the hash was relayed.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If no authentication event follows the capture that uses the captured hash as NTLM credentials against any target service, and the captured user is shown browsing the share normally, then no credential access occurred and the capture remains an unenacted collection artefact.
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
-
 ## Techniques (what to change)
 
-- After logon the system stores credential materials in LSASS process memory, so dumping LSASS memory recovers those credentials.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if LSASS memory contains no credential material for any logged-on user, for example with Credential Guard in place; then dumping LSASS recovers nothing.
-  - Sources: <https://attack.mitre.org/techniques/T1003/001/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>
-- Also modern versions of Windows Server will try to block this attack by forcing the use of AES keys which are derived from the service user's password over RC4 even if the attacker only requested RC4 support.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Also modern versions of Windows Server will try to block this attack by forcing ”) does not occur under a test that isolates that control.
-  - Sources: <https://googleprojectzero.blogspot.com/2022/10/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
-- Cached domain credentials in MSCache can be dumped to recover domain account hashes from a workstation that has logged the user on.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the workstation was never domain-joined or holds no cached domain credentials; then MSCache dumping recovers nothing.
-  - Sources: <https://attack.mitre.org/techniques/T1003/005/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>
-- Enumerating the SAM database requires SYSTEM level access, so SAM credential dumping is gated by that privilege.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if SAM enumeration succeeds without SYSTEM access or SYSTEM access still yields no SAM contents; then the stated gate does not govern the dump.
-  - Sources: <https://attack.mitre.org/techniques/T1003/002/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>
-- LSA secrets in the SECURITY registry policy keys hold machine and service account secrets, so dumping those registry keys recovers credentials.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the SECURITY policy keys are empty or unreadable even with SYSTEM access; then no LSA secrets are recoverable from them.
-  - Sources: <https://attack.mitre.org/techniques/T1003/004/> · <https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection>
-- Password stores including LSASS, DPAPI and Windows Credential Manager are monitored for suspicious access, because credential access targets those stores.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if none of the password stores hold saved credentials on the host; then store access alone recovers nothing and no credential access is proven.
-  - Sources: <https://attack.mitre.org/techniques/T1555/> · <https://www.microsoft.com/en-us/security/blog/2022/10/05/detecting-and-preventing-lsass-credential-dumping-attacks/>
-- The NTDS file containing Active Directory password hashes sits at a known path on domain controllers, so locating it is the first step of NTDS credential dumping.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if no NTDS file or backup containing directory hashes exists on the reachable hosts; then there is no NTDS database to dump.
-  - Sources: <https://attack.mitre.org/techniques/T1003/003/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>
-- The current version (v5) was described in RFC1510 back in 1993, although it was updated in RFC4120 in 2005. As Kerberos' core security concept is using encryption to prove knowledge of a user's credentials the design allows for negotiating the encryption and checksum algorithms that the client and server will use.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The current version (v5) was described in RFC1510 back in 1993, although it was ”) does not occur under a test that isolates that control.
-  - Sources: <https://googleprojectzero.blogspot.com/2022/10/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/>
-- The directory replication request right (DCSync) lets a principal pull password hashes including KRBTGT from a domain controller without ever touching the NTDS.dit file, so a single misconfigured principal yields the whole domain's credentials.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If no non-Domain-Admin principal holds the three replication rights, and a replication request from a standard account is denied, then no DCSync path exists and the finding is a false positive.
-  - Sources: <https://attack.mitre.org/techniques/T1003/006/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
-- This prevents an attacker using Kerberos as an encryption oracle and reusing existing encrypted data in unrelated parts of the protocol.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This prevents an attacker using Kerberos as an encryption oracle and reusing exi”) does not occur under a test that isolates that control.
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://googleprojectzero.blogspot.com/2022/10/>
-
-## Tests
-
-- A SAM test compares hashes recovered from a registry export of the SAM and SYSTEM keys against a baseline export, because identical output proves the export itself is ordinary.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the processed export yields the same hashes as the baseline; then the SAM contents are the known local accounts and no new credential was dumped.
-  - Sources: <https://attack.mitre.org/techniques/T1003/002/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>
-- An LSASS dumping test compares credential material recovered from a target LSASS dump against a baseline dump with no logged-on users, because only recovered material proves dumping.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the target dump yields the same credential material as the baseline; then no new credentials were recovered and dumping is not proven.
-  - Sources: <https://attack.mitre.org/techniques/T1003/001/> · <https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection>
-- An NTDS test compares hashes extracted from a shadow-copy NTDS file against the live directory baseline, because only a hash present in neither baseline proves new credential access.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if every extracted hash matches the live directory baseline; then the copy added no new credential material.
-  - Sources: <https://attack.mitre.org/techniques/T1003/003/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>
-- LSASS memory contains credential material generated by interactive, batch, and service logons; a dump is evidence only when the process memory was read and a credential artifact was recovered, not when a dump file is merely created.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A dump file that yields no credential, or a dump attempt blocked by LSA protection, is not a credential-access finding. LSA protection exists specifically to stop nonprotected processes from reading LSASS memory, so a blocked read is the control working.
-  - Sources: <https://attack.mitre.org/techniques/T1003/001/> · <https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection>
-- NTDS.dit contains the domain's directory credential material and is located on domain controllers; extracting it requires domain controller access or a directory replication right, and the finding is proven by recovered domain hashes rather than by a copy of the file alone.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A copied NTDS.dit file that yields no domain hashes is not a credential-access finding. The database is present on every domain controller; the finding requires a recovered credential or a demonstrated replication response.
-  - Sources: <https://attack.mitre.org/techniques/T1003/003/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/virtual-dc/active-directory-domain-services-overview>
-- The SAM database stores local account credential material, and extracting it requires reading the SAM and SYSTEM registry hives or equivalent in-memory access on the host; a successful extraction is proven by recovered hashes, not by the presence of the files.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A SAM or SYSTEM file that yields no usable hash is not a credential-access finding. The files can be present on every host; the finding requires successful decryption and a recovered credential.
-  - Sources: <https://attack.mitre.org/techniques/T1003/002/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>
-
-## Validation bar (how to prove it)
-
-- A SAM validation requires SYSTEM level access to be demonstrated before SAM dumping is claimed, because enumeration without it is not a credential dump.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if a non-SYSTEM caller enumerates SAM equally well; then SYSTEM is not the gate and the validation premise is false.
-  - Sources: <https://attack.mitre.org/techniques/T1003/002/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>
-- An LSASS validation confirms whether LSASS runs as a protected process before a dumping claim, because protected LSASS changes what memory access can recover.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if LSASS does not run as a protected process and the probe recovers the same material as on the unprotected baseline; then protection made no difference and the validation adds nothing.
-  - Sources: <https://attack.mitre.org/techniques/T1003/001/> · <https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection>
-
-## False-positive rules (when to reject it)
-
-- A secretsdump or lsadump command that returned no hashes is not a credential-access finding even when the tool exited cleanly.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Would be wrong where a backup or a shadow copy of NTDS.dit is readable by the tester without DC access, making the file copy itself sufficient.
-  - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/> · <https://www.thehacker.recipes/ad/movement/credentials/dumping/ntds>
-- Hash replay against a Protected Users or sensitive-and-non-delegable account fails, so a blocked replay must not be reported as credential access.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Would be wrong in a domain where the Protected Users group has been emptied, since the group membership check would then pass for everyone.
-  - Sources: <https://googleprojectzero.blogspot.com/2022/10/> · <https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/>
-
-## Impact framing
-
-- Dumping one privileged credential converts a single-host compromise into an environment-wide one, because the credential store can hold a domain admin's secrets and that credential is then usable for remote administration of domain controllers.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the dumped credential is tier-2 and segmentation denies its path to application servers and domain controllers, the blast radius stays at the first host; likewise if privileged credential reuse requires an interactive logon that monitoring would have blocked, the domain-wide claim does not follow from the dump alone.
-  - Sources: <https://www.microsoft.com/en-us/security/blog/2022/10/05/detecting-and-preventing-lsass-credential-dumping-attacks/> · <https://www.tenable.com/blog/five-cyber-agencies-sound-alarm-about-active-directory-attacks-beyond-the-basics>
-
-## Variants
-
-- A credential access variant steals credentials via keylogging, because keylogging captures account names and passwords as they are typed.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when keylogging captures no credentials and matches the no-keylogging control, so no theft occurred. The distinguishing check is the captured credentials versus the baseline.
-  - Sources: <https://attack.mitre.org/tactics/TA0006/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/credentials>
-- The LSASS minidump variant dumps LSASS memory with procdump and parses it offline, so the dump tooling itself is a variant of in-memory credential access.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the parsed dump recovers only credentials already known from the baseline; then the variant recovered nothing new.
-  - Sources: <https://attack.mitre.org/techniques/T1003/001/> · <https://www.microsoft.com/en-us/security/blog/2022/10/05/detecting-and-preventing-lsass-credential-dumping-attacks/>
-- The NTDS via volume shadow copy variant copies NTDS.dit through a shadow copy, because the live directory file is locked by Active Directory processes.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the shadow copy is unavailable or the extracted hashes match the baseline; then the variant reached no new credential material.
-  - Sources: <https://attack.mitre.org/techniques/T1003/003/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>
-- The SAM via registry backup variant extracts the SAM through reg save of the SAM and SYSTEM keys, because the live SAM file itself cannot be read directly.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the exported SAM yields the same hashes as the baseline local account list; then the registry variant recovered no new credential.
-  - Sources: <https://attack.mitre.org/techniques/T1003/002/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>
-- The credentials from password stores variant reaches LSASS, DPAPI and Credential Manager through one category, so a single store check misses the other stores.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if every store is empty on the host; then the category variant has no store to draw credentials from.
-  - Sources: <https://attack.mitre.org/techniques/T1555/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>
... (truncated)
```

## 2026-12-06 16:13 — 62 diff lines
- items: 10 (supported 10), FP rules 1, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- credential_access@current
+++ credential_access@new
@@ -15,22 +15,55 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-522 · OWASP —
-> evidence: 10 items, 2 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, supported_items, fp_rules, chain, skill
+> evidence: 10 items, 10 supported, 1 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
 Credential material exists in reachable files and process memory, and recovering it converts one authenticated session into many.
 
 **Also called:** credential access, lsass, ntds.dit, sam, sam hive, credential dumping, mimikatz, dpapi, vault
 
 
+## Recon signals (where to look)
+
+- Detection methodology: monitor LSASS access, registry hive access, NTDS.dit access, keychain access, credential file reads, process memory access  _(merged 1 duplicate row(s))_
+  - **Disproof:** False positives: legitimate admin tools (backup, AV), scheduled tasks accessing credentials. Must correlate with user context, time, process tree.
+  - Sources: <local://cred-access-detection> · <local://cross-platform-cred-monitoring> · <local://sysmon-cred-events>
+
 ## Techniques (what to change)
 
+- Cached domain credentials (DCC2/MS Cache) stored locally allow offline cracking when DC unreachable  _(merged 1 duplicate row(s))_
+  - **Disproof:** Cached logons disabled (GPO: Interactive logon: Number of previous logons to cache = 0). Strong passwords resist cracking (PBKDF2 10240 iters). DC always available = no cached logons needed.
+  - Sources: <local://cached-creds-extraction> · <local://dcc2-cached-credentials> · <local://mitre-t1003-004>
 - LSASS memory dump via comsvcs.dll, procdump, or direct syscalls extracts domain credentials  _(merged 1 duplicate row(s))_
   - **Disproof:** Credential Guard (Virtualization Based Security) isolates LSASS in VTL1. RunAsPPL prevents non-signed debuggers. AV/EDR hooking OpenProcess/ReadProcessMemory. PPA (PPL) requires Microsoft-signed debugger.
-  - Sources: <local://mitre-t1003-001> · <local://ms-credential-guard>
+  - Sources: <local://lsass-dumping-techniques> · <local://mitre-t1003-001> · <local://ms-credential-guard>
+- Linux credential files (/etc/shadow, ~/.ssh/, ~/.aws/, ~/.docker/, Kubernetes service accounts) contain hashes, keys, and tokens  _(merged 1 duplicate row(s))_
+  - **Disproof:** File permissions (600 for keys, 640 for shadow). Full disk encryption (LUKS). SSH keys with passphrases. AWS IAM roles instead of keys. Kubernetes RBAC, short-lived tokens. Secrets management (HashiCorp Vault, AWS Secrets Manager).
+  - Sources: <local://k8s-sa-tokens> · <local://linux-cred-files> · <local://mitre-t1552-001>
 - NTDS.dit extraction from domain controller yields all domain user/computer hashes and Kerberos keys  _(merged 1 duplicate row(s))_
   - **Disproof:** DCs typically hardened, monitored. DCSync requires Domain Admin or specific replication rights. Azure AD Connect sync accounts may have rights. Tier 0 isolation limits DC access.
-  - Sources: <local://dcsync-attack> · <local://mitre-t1003-003>
+  - Sources: <local://dcsync-attack> · <local://mitre-t1003-003> · <local://ntds-extraction>
+- SAM registry hive (HKLM\SAM) and SYSTEM hive extraction enables offline NTLM hash cracking  _(merged 1 duplicate row(s))_
+  - **Disproof:** SYSKEY encryption (AES-128/256) requires SYSTEM hive. No local accounts = no SAM hashes. Domain controllers use NTDS.dit not SAM. BitLocker prevents offline registry access.
+  - Sources: <local://mitre-t1003-002> · <local://offline-sam-cracking> · <local://sam-registry-extraction>
+- macOS Keychain stores user credentials (passwords, certificates, keys) accessible via security command or Keychain Access app  _(merged 1 duplicate row(s))_
+  - **Disproof:** Keychain locked after timeout (configurable). User password required for unlock. TCC requires user consent for app access. FileVault encrypts keychain at rest.
+  - Sources: <local://keychaindump-tool> · <local://macos-keychain-security> · <local://mitre-t1555-001>
+
+## False-positive rules (when to reject it)
+
+- False positive: legitimate admin tools access credentials (backup, AV, password managers)  _(merged 1 duplicate row(s))_
+  - **Disproof:** N/A - false positive rule.
+  - Sources: <local://av-edr-cred-access> · <local://backup-cred-access> · <local://legit-cred-access>
+
+## Chaining opportunities
+
+- Credential access chains to lateral movement via Pass-the-Hash, Pass-the-Ticket, Overpass-the-Hash, RDP, SMB, WinRM, SSH  _(merged 1 duplicate row(s))_
+  - **Disproof:** Credential Guard blocks LSASS hash extraction. Tiered administration limits lateral paths. Authentication silos prevent cross-tier Pass-the-Hash. Monitoring for anomalous authentication (Event ID 4624 logon type 9, 10).
+  - Sources: <local://cred-to-lateral> · <local://overpass-golden-ticket> · <local://pth-techniques>
+- Credential access enables persistence via scheduled tasks, services, WMI, registry run keys, Golden Tickets, Skeleton Keys  _(merged 1 duplicate row(s))_
+  - **Disproof:** KRBTGT rotation (twice) invalidates Golden Tickets. Skeleton Key detected by DC patch monitoring. Tier 0 isolation protects KRBTGT. DSRM password monitoring.
+  - Sources: <local://golden-ticket-persist> · <local://silver-ticket-persist> · <local://skeleton-key-persist>
 
 
 ## Hunt procedure
```
