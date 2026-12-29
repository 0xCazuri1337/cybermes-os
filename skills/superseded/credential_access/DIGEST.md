<!-- GENERATED from db/wks.db — do not edit -->
# Windows Credential Access

> surface: `ad` · CWE: CWE-522 · OWASP: —
> maturity: **mature** — 28 items, 28 supported, 6 FP rules, 1 chains

Credential material exists in reachable files and process memory, and recovering it converts one authenticated session into many.

**Aliases:** credential access, lsass, ntds.dit, sam, sam hive, credential dumping, mimikatz, dpapi, vault

## Signal

- **Access to DPAPI and other credential stores by non-standard processes is the signal of credential access, because ordinary applications rarely read those stores.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if every credential store access belongs to a documented application with a normal pattern; then the signal is ordinary use, not credential access.
  sources: <https://attack.mitre.org/techniques/T1555/> · <https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection>
- **An inbound NetNTLMv2 hash arriving shortly after files were written to a network share is an early observable for coerced authentication, not proof that the hash was relayed.**  
  `high_confidence` · score 0.8715 · disproved by: If no authentication event follows the capture that uses the captured hash as NTLM credentials against any target service, and the captured user is shown browsing the share normally, then no credential access occurred and the capture remains an unenacted collection artefact.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>

## Technique

- **Password stores including LSASS, DPAPI and Windows Credential Manager are monitored for suspicious access, because credential access targets those stores.**  
  `high_confidence` · score 0.984 · disproved by: Wrong if none of the password stores hold saved credentials on the host; then store access alone recovers nothing and no credential access is proven.
  sources: <https://attack.mitre.org/techniques/T1555/> · <https://www.microsoft.com/en-us/security/blog/2022/10/05/detecting-and-preventing-lsass-credential-dumping-attacks/>
- **Cached domain credentials in MSCache can be dumped to recover domain account hashes from a workstation that has logged the user on.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the workstation was never domain-joined or holds no cached domain credentials; then MSCache dumping recovers nothing.
  sources: <https://attack.mitre.org/techniques/T1003/005/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>
- **LSA secrets in the SECURITY registry policy keys hold machine and service account secrets, so dumping those registry keys recovers credentials.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the SECURITY policy keys are empty or unreadable even with SYSTEM access; then no LSA secrets are recoverable from them.
  sources: <https://attack.mitre.org/techniques/T1003/004/> · <https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection>
- **After logon the system stores credential materials in LSASS process memory, so dumping LSASS memory recovers those credentials.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if LSASS memory contains no credential material for any logged-on user, for example with Credential Guard in place; then dumping LSASS recovers nothing.
  sources: <https://attack.mitre.org/techniques/T1003/001/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>
- **The NTDS file containing Active Directory password hashes sits at a known path on domain controllers, so locating it is the first step of NTDS credential dumping.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if no NTDS file or backup containing directory hashes exists on the reachable hosts; then there is no NTDS database to dump.
  sources: <https://attack.mitre.org/techniques/T1003/003/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>
- **Enumerating the SAM database requires SYSTEM level access, so SAM credential dumping is gated by that privilege.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if SAM enumeration succeeds without SYSTEM access or SYSTEM access still yields no SAM contents; then the stated gate does not govern the dump.
  sources: <https://attack.mitre.org/techniques/T1003/002/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>
- **The directory replication request right (DCSync) lets a principal pull password hashes including KRBTGT from a domain controller without ever touching the NTDS.dit file, so a single misconfigured principal yields the whole domain's credentials.**  
  `high_confidence` · score 0.929 · disproved by: If no non-Domain-Admin principal holds the three replication rights, and a replication request from a standard account is denied, then no DCSync path exists and the finding is a false positive.
  sources: <https://attack.mitre.org/techniques/T1003/006/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
- **The current version (v5) was described in RFC1510 back in 1993, although it was updated in RFC4120 in 2005. As Kerberos' core security concept is using encryption to prove knowledge of a user's credentials the design allows for negotiating the encryption and checksum algorithms that the client and server will use.**  
  `high_confidence` · score 0.7995 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The current version (v5) was described in RFC1510 back in 1993, although it was ”) does not occur under a test that isolates that control.
  sources: <https://googleprojectzero.blogspot.com/2022/10/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/>
- **Also modern versions of Windows Server will try to block this attack by forcing the use of AES keys which are derived from the service user's password over RC4 even if the attacker only requested RC4 support.**  
  `high_confidence` · score 0.7995 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Also modern versions of Windows Server will try to block this attack by forcing ”) does not occur under a test that isolates that control.
  sources: <https://googleprojectzero.blogspot.com/2022/10/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
- **This prevents an attacker using Kerberos as an encryption oracle and reusing existing encrypted data in unrelated parts of the protocol.**  
  `high_confidence` · score 0.772 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This prevents an attacker using Kerberos as an encryption oracle and reusing exi”) does not occur under a test that isolates that control.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://googleprojectzero.blogspot.com/2022/10/>

## Test

- **An LSASS dumping test compares credential material recovered from a target LSASS dump against a baseline dump with no logged-on users, because only recovered material proves dumping.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the target dump yields the same credential material as the baseline; then no new credentials were recovered and dumping is not proven.
  sources: <https://attack.mitre.org/techniques/T1003/001/> · <https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection>
- **An NTDS test compares hashes extracted from a shadow-copy NTDS file against the live directory baseline, because only a hash present in neither baseline proves new credential access.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if every extracted hash matches the live directory baseline; then the copy added no new credential material.
  sources: <https://attack.mitre.org/techniques/T1003/003/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>
- **A SAM test compares hashes recovered from a registry export of the SAM and SYSTEM keys against a baseline export, because identical output proves the export itself is ordinary.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the processed export yields the same hashes as the baseline; then the SAM contents are the known local accounts and no new credential was dumped.
  sources: <https://attack.mitre.org/techniques/T1003/002/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>
- **NTDS.dit contains the domain's directory credential material and is located on domain controllers; extracting it requires domain controller access or a directory replication right, and the finding is proven by recovered domain hashes rather than by a copy of the file alone.**  
  `high_confidence` · score 0.905 · disproved by: A copied NTDS.dit file that yields no domain hashes is not a credential-access finding. The database is present on every domain controller; the finding requires a recovered credential or a demonstrated replication response.
  sources: <https://attack.mitre.org/techniques/T1003/003/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/virtual-dc/active-directory-domain-services-overview>
- **LSASS memory contains credential material generated by interactive, batch, and service logons; a dump is evidence only when the process memory was read and a credential artifact was recovered, not when a dump file is merely created.**  
  `high_confidence` · score 0.85 · disproved by: A dump file that yields no credential, or a dump attempt blocked by LSA protection, is not a credential-access finding. LSA protection exists specifically to stop nonprotected processes from reading LSASS memory, so a blocked read is the control working.
  sources: <https://attack.mitre.org/techniques/T1003/001/> · <https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection>
- **The SAM database stores local account credential material, and extracting it requires reading the SAM and SYSTEM registry hives or equivalent in-memory access on the host; a successful extraction is proven by recovered hashes, not by the presence of the files.**  
  `high_confidence` · score 0.814 · disproved by: A SAM or SYSTEM file that yields no usable hash is not a credential-access finding. The files can be present on every host; the finding requires successful decryption and a recovered credential.
  sources: <https://attack.mitre.org/techniques/T1003/002/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>

## Validation

- **An LSASS validation confirms whether LSASS runs as a protected process before a dumping claim, because protected LSASS changes what memory access can recover.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if LSASS does not run as a protected process and the probe recovers the same material as on the unprotected baseline; then protection made no difference and the validation adds nothing.
  sources: <https://attack.mitre.org/techniques/T1003/001/> · <https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection>
- **A SAM validation requires SYSTEM level access to be demonstrated before SAM dumping is claimed, because enumeration without it is not a credential dump.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if a non-SYSTEM caller enumerates SAM equally well; then SYSTEM is not the gate and the validation premise is false.
  sources: <https://attack.mitre.org/techniques/T1003/002/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>

## Fp Rule

- **Hash replay against a Protected Users or sensitive-and-non-delegable account fails, so a blocked replay must not be reported as credential access.**  
  `high_confidence` · score 0.8515 · disproved by: Would be wrong in a domain where the Protected Users group has been emptied, since the group membership check would then pass for everyone.
  sources: <https://googleprojectzero.blogspot.com/2022/10/> · <https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/>
- **A secretsdump or lsadump command that returned no hashes is not a credential-access finding even when the tool exited cleanly.**  
  `high_confidence` · score 0.844 · disproved by: Would be wrong where a backup or a shadow copy of NTDS.dit is readable by the tester without DC access, making the file copy itself sufficient.
  sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/> · <https://www.thehacker.recipes/ad/movement/credentials/dumping/ntds>

## Impact

- **Dumping one privileged credential converts a single-host compromise into an environment-wide one, because the credential store can hold a domain admin's secrets and that credential is then usable for remote administration of domain controllers.**  
  `high_confidence` · score 0.844 · disproved by: If the dumped credential is tier-2 and segmentation denies its path to application servers and domain controllers, the blast radius stays at the first host; likewise if privileged credential reuse requires an interactive logon that monitoring would have blocked, the domain-wide claim does not follow from the dump alone.
  sources: <https://www.microsoft.com/en-us/security/blog/2022/10/05/detecting-and-preventing-lsass-credential-dumping-attacks/> · <https://www.tenable.com/blog/five-cyber-agencies-sound-alarm-about-active-directory-attacks-beyond-the-basics>

## Variant

- **The LSASS minidump variant dumps LSASS memory with procdump and parses it offline, so the dump tooling itself is a variant of in-memory credential access.**  
  `high_confidence` · score 0.984 · disproved by: Wrong if the parsed dump recovers only credentials already known from the baseline; then the variant recovered nothing new.
  sources: <https://attack.mitre.org/techniques/T1003/001/> · <https://www.microsoft.com/en-us/security/blog/2022/10/05/detecting-and-preventing-lsass-credential-dumping-attacks/>
- **The credentials from password stores variant reaches LSASS, DPAPI and Credential Manager through one category, so a single store check misses the other stores.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if every store is empty on the host; then the category variant has no store to draw credentials from.
  sources: <https://attack.mitre.org/techniques/T1555/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>
- **The NTDS via volume shadow copy variant copies NTDS.dit through a shadow copy, because the live directory file is locked by Active Directory processes.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the shadow copy is unavailable or the extracted hashes match the baseline; then the variant reached no new credential material.
  sources: <https://attack.mitre.org/techniques/T1003/003/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>
- **The SAM via registry backup variant extracts the SAM through reg save of the SAM and SYSTEM keys, because the live SAM file itself cannot be read directly.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the exported SAM yields the same hashes as the baseline local account list; then the registry variant recovered no new credential.
  sources: <https://attack.mitre.org/techniques/T1003/002/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>
- **A credential access variant steals credentials via keylogging, because keylogging captures account names and passwords as they are typed.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when keylogging captures no credentials and matches the no-keylogging control, so no theft occurred. The distinguishing check is the captured credentials versus the baseline.
  sources: <https://attack.mitre.org/tactics/TA0006/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/credentials>

## False-positive rules

- **Hypothesis:** Access to LSASS by an administrator proves credentials were dumped
  - **Invalidated by:** no credential material was extracted and the attempt was blocked, so administrator access alone did not dump credentials
  - **Rule:** access to a credential store is not dumping; require credential material to actually be extracted before reporting credential access

- **Hypothesis:** A credential file on disk proves credential theft
  - **Invalidated by:** the file contained expired and revoked credentials that no longer authenticated, so no usable credential was present
  - **Rule:** a credential-looking file is not theft until its contents actually authenticate; test the credentials, not just their presence

- **Hypothesis:** Security log showing LSA access by a monitoring agent proves credential dumping
  - **Invalidated by:** the accessing process was the signed monitoring agent and no credential material was extracted, so access alone did not dump credentials
  - **Rule:** an LSA access event from a known monitoring agent is not dumping; require extraction of credential material before reporting credential access

- **Hypothesis:** DPAPI unprotect succeeding on the host that owns the keys proves credential theft
  - **Invalidated by:** unprotect failed with the foreign machine key and succeeded only with the owning host key, so cross-host theft did not occur
  - **Rule:** DPAPI unprotect on the owning host is its designed use; require cross-host recovery with a foreign key before reporting theft
