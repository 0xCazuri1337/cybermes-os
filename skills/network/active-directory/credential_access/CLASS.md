<!-- GENERATED from db/wks.db — do not edit -->
# Windows Credential Access

## Definition

Credential material exists in reachable files and process memory, and recovering it converts one authenticated session into many.

- **CWE:** CWE-522
- **OWASP:** None
- **Surface:** ad
- **Aliases:** ["credential access", "lsass", "ntds.dit", "sam", "sam hive", "credential dumping", "mimikatz", "dpapi", "vault"]

Canonical home for `credential_access`. Rendered from `db/wks.db` by `tools/taxonomy/build_taxonomy.py` — edit the rows, not this file.

## Root Cause

Not yet researched.

## Preconditions

Not yet researched.

## Attack Surface

Surface: **ad**.

The entry points and enabling conditions for this surface are enumerated under **Preconditions**; the observable signals are under **Detection**.

## Detection

**An inbound NetNTLMv2 hash arriving shortly after files were written to a network share is an early observable for coerced authentication, not proof that the hash was relayed.**

The classic collection shape is: obtain write access to a share, drop a file type the OS auto-resolves over the network (SCF, LNK, URL, library-ms), leave a listener running, and wait for the inbound authentication. A hit is a NetNTLMv2 hash of whoever happened to browse the share. It is a signal only, because capture and use are separate acts: the hash must still be replayed against a target to become credential access, and a strong target (full signing, channel binding) can refuse the replay that the capture suggests is available. Hunt the sequence - share write, then inbound NTLM from a workstation, then a NEW authentication from that workstation or a different host - and treat the third element as the discriminating one.

*Disproof:* If no authentication event follows the capture that uses the captured hash as NTLM credentials against any target service, and the captured user is shown browsing the share normally, then no credential access occurred and the capture remains an unenacted collection artefact.

**Access to DPAPI and other credential stores by non-standard processes is the signal of credential access, because ordinary applications rarely read those stores.**

Mechanism: detection monitors suspicious access to password stores such as LSASS, DPAPI and Windows Credential Manager, correlating store reads with non-standard process execution. The signal compares store access by the suspect process against a baseline of ordinary application store use. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if every credential store access belongs to a documented application with a normal pattern; then the signal is ordinary use, not credential access.

## Exploitation

**The current version (v5) was described in RFC1510 back in 1993, although it was updated in RFC4120 in 2005. As Kerberos' core security concept is using encryption to prove knowledge of a user's credentials the design allows for negotiating the encryption and checksum algorithms that the client and server will use.**

more detail on how this vulnerability works and how I was able to exploit it with only a bare minimum of brute forcing required. Note, I'm not going to spend time fully explaining how Kerberos authentication works, there's plenty of resources online. For example this blog post by Steve Syfuhs who works at Microsoft is a good first start. Background Kerberos is a very old authentication protocol. The current version (v5) was described in RFC1510 back in 1993, although it was updated in RFC4120 in 2005. As Kerberos' core security concept is using encryption to prove knowledge of a user's credentials the design allows for negotiating the encryption and checksum algorithms that the client and server will use.  For example when sending the initial authentication service request (AS-REQ) to the Key Distribution Center (KDC) a client can specify a list supported encryption algorithms, as predefined integer identifiers, as shown below in the snippet of the ASN.1 definition from RFC4120. KDC-REQ-BODY    ::= SEQUENCE { ...     etype    [8] SEQUENCE OF Int32 -- EncryptionType

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The current version (v5) was described in RFC1510 back in 1993, although it was ”) does not occur under a test that isolates that control.

**This prevents an attacker using Kerberos as an encryption oracle and reusing existing encrypted data in unrelated parts of the protocol.**

The key used for the encryption is derived from the hash and a base key. This, combined with the confounder makes it almost certain the same key is never reused for the encryption. The base key is not the user's key, but instead is derived from a MD5 HMAC keyed with the user's key over a 4 byte message type value. For example the message type is different for the AS-REQ and the AS-REP structures. This prevents an attacker using Kerberos as an encryption oracle and reusing existing encrypted data in unrelated parts of the protocol. Many of the known weaknesses of RC4 are related to gathering a significant quantity of ciphertext encrypted with a known key. Due to the design of the RC4-HMAC algorithm and the general functional principles of Kerberos this is not really a significant concern. However, the biggest weakness of RC4 as defined by Microsoft for Kerberos is not so much the algorithm, but the generation of the user's

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This prevents an attacker using Kerberos as an encryption oracle and reusing exi”) does not occur under a test that isolates that control.

**If an attacker has access to ciphertext encrypted using the RC4-HMAC key they can attempt to brute force the key through guessing the password.**

from the Unicode password using a single pass of the MD4 algorithm. Therefore to make an easy upgrade path Microsoft specified that the RC4-HMAC Kerberos key was this same hash value. As the MD4 output is 16 bytes in size it wouldn't be practical to brute force the entire key. However, the hash algorithm has no protections against brute-force attacks for example no salting or multiple iterations. If an attacker has access to ciphertext encrypted using the RC4-HMAC key they can attempt to brute force the key through guessing the password. As user's will tend to choose weak or trivial passwords this increases the chance that a brute force attack would work to recover the key. And with the key the attacker can then authenticate as that user to any service they like.  To get appropriate cipher text the attacker can make requests to the KDC and specify the encryption type they need. The most well known attack technique is called Kerbe

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "If an attacker has access to ciphertext encrypted using the RC4-HMAC key they can attempt ".

**This technique does require the attacker to have an account on the KDC to make the service ticket request.**

que is called Kerberoasting . This technique requests a service ticket for the targeted user and specifies the RC4-HMAC encryption type as their preferred algorithm. If the user has an RC4 key configured then the ticket returned can be encrypted using the RC4-HMAC algorithm. As significant parts of the plain-text is known for the ticket data the attacker can try to brute force the key from that.  This technique does require the attacker to have an account on the KDC to make the service ticket request. It also requires that the user account has a configured Service Principal Name (SPN) so that a ticket can be requested. Also modern versions of Windows Server will try to block this attack by forcing the use of AES keys which are derived from the service user's password over RC4 even if the attacker only requested RC4 support. An alternative form is called AS-REP Roasting . Instead of requesting

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This technique does require the attacker to have an account on the KDC to make the service".

**Also modern versions of Windows Server will try to block this attack by forcing the use of AES keys which are derived from the service user's password over RC4 even if the attacker only requested RC4 support.**

d can be encrypted using the RC4-HMAC algorithm. As significant parts of the plain-text is known for the ticket data the attacker can try to brute force the key from that.  This technique does require the attacker to have an account on the KDC to make the service ticket request. It also requires that the user account has a configured Service Principal Name (SPN) so that a ticket can be requested. Also modern versions of Windows Server will try to block this attack by forcing the use of AES keys which are derived from the service user's password over RC4 even if the attacker only requested RC4 support. An alternative form is called AS-REP Roasting . Instead of requesting a service ticket this relies on the initial authentication requests to return encrypted data. When a user sends an AS-REQ structure, the KDC can look up the user, generate the TGT and its associated session key then return that information encrypted using the user's RC4-HMAC key. At this point the KDC hasn't verified the client

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Also modern versions of Windows Server will try to block this attack by forcing ”) does not occur under a test that isolates that control.

**Instead of requesting a service ticket this relies on the initial authentication requests to return encrypted data.**

ervice ticket request. It also requires that the user account has a configured Service Principal Name (SPN) so that a ticket can be requested. Also modern versions of Windows Server will try to block this attack by forcing the use of AES keys which are derived from the service user's password over RC4 even if the attacker only requested RC4 support. An alternative form is called AS-REP Roasting . Instead of requesting a service ticket this relies on the initial authentication requests to return encrypted data. When a user sends an AS-REQ structure, the KDC can look up the user, generate the TGT and its associated session key then return that information encrypted using the user's RC4-HMAC key. At this point the KDC hasn't verified the client knows the user's key before returning the encrypted data, which allows the attacker to brute force the key without needing to have an account themselves on the KDC

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Instead of requesting a service ticket this relies on the initial authentication requests ".

**At this point the KDC hasn't verified the client knows the user's key before returning the encrypted data, which allows the attacker to brute force the key without needing to have an account themselves on the KDC.**

even if the attacker only requested RC4 support. An alternative form is called AS-REP Roasting . Instead of requesting a service ticket this relies on the initial authentication requests to return encrypted data. When a user sends an AS-REQ structure, the KDC can look up the user, generate the TGT and its associated session key then return that information encrypted using the user's RC4-HMAC key. At this point the KDC hasn't verified the client knows the user's key before returning the encrypted data, which allows the attacker to brute force the key without needing to have an account themselves on the KDC. Fortunately this attack is more rare because Windows's Kerberos implementation requires pre-authentication. For a password based logon the user uses their encryption key to encrypt a timestamp value which is sent to the KDC as part of the AS-REQ. The KDC can decrypt the timestamp, check it's within a small time window and only then return the user's TGT and encrypted session key. This would preve

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "At this point the KDC hasn't verified the client knows the user's key before returning the".

**The directory replication request right (DCSync) lets a principal pull password hashes including KRBTGT from a domain controller without ever touching the NTDS.dit file, so a single misconfigured principal yields the whole domain's credentials.**

DCSync abuses directory replication: a principal that holds the replication-related rights can request a full credential payload from a domain controller and receive current and historical hashes of accounts including KRBTGT and the Administrators group. The significance is that this is a permission, not an exploit — no memory scraping, no file access, no privileged session on the controller required beyond whatever the right is granted to. The hunt is therefore an ACL review of replication rights across the domain, checked against the specific rights DCSync requires (DS-Replication-Get-Changes, DS-Replication-Get-Changes-All and DS-Replication-Get-Changes-In-Filtered-Set). Detection is on the replication API invocation rather than on credential access, because by the time a hash is dumped the session looks like any other authenticated one.

*Disproof:* If no non-Domain-Admin principal holds the three replication rights, and a replication request from a standard account is denied, then no DCSync path exists and the finding is a false positive.

**Cached domain credentials in MSCache can be dumped to recover domain account hashes from a workstation that has logged the user on.**

Mechanism: Windows caches domain credential material in MSCache for offline logon, and credential dumping tools extract it. The hunter accesses the cached domain credential store and compares recovered hashes against the baseline of users who previously logged on to that workstation. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the workstation was never domain-joined or holds no cached domain credentials; then MSCache dumping recovers nothing.

**LSA secrets in the SECURITY registry policy keys hold machine and service account secrets, so dumping those registry keys recovers credentials.**

Mechanism: LSA secrets are stored under the SECURITY policy registry keys, including the default and current value entries for machine secrets. The hunter reads those registry keys with SYSTEM context and compares recovered secrets against a baseline host with no secrets present. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the SECURITY policy keys are empty or unreadable even with SYSTEM access; then no LSA secrets are recoverable from them.

**After logon the system stores credential materials in LSASS process memory, so dumping LSASS memory recovers those credentials.**

Mechanism: LSASS stores credentials in memory on behalf of users with active Windows sessions, in forms including reversibly encrypted plaintext and NT hashes. The hunter dumps LSASS process memory, parses the credential materials, and compares recovered accounts against the baseline of logged-on users. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if LSASS memory contains no credential material for any logged-on user, for example with Credential Guard in place; then dumping LSASS recovers nothing.

**The NTDS file containing Active Directory password hashes sits at a known path on domain controllers, so locating it is the first step of NTDS credential dumping.**

Mechanism: NTDS.dit is located in the NTDS folder under the system root of a domain controller, and adversaries also search backups holding the same information. The hunter locates the NTDS file or a backup copy, then compares extracted hashes against the baseline of domain accounts. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if no NTDS file or backup containing directory hashes exists on the reachable hosts; then there is no NTDS database to dump.

**Password stores including LSASS, DPAPI and Windows Credential Manager are monitored for suspicious access, because credential access targets those stores.**

Mechanism: credential access from password stores spans LSASS, DPAPI, Windows Credential Manager and browser credential databases. The hunter monitors access to each store and compares credential extraction results against the baseline of stores with no saved credentials. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if none of the password stores hold saved credentials on the host; then store access alone recovers nothing and no credential access is proven.

**Enumerating the SAM database requires SYSTEM level access, so SAM credential dumping is gated by that privilege.**

Mechanism: the SAM database holds local accounts for the host, and enumerating it requires SYSTEM level access. The hunter first establishes SYSTEM context, then enumerates the SAM database and compares recovered local accounts against the baseline from the local account list. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if SAM enumeration succeeds without SYSTEM access or SYSTEM access still yields no SAM contents; then the stated gate does not govern the dump.

## Variations

**A credential access variant steals credentials via keylogging, because keylogging captures account names and passwords as they are typed.**

Test procedure: record the credentials captured for a normal login as the baseline, then enable keylogging and compare the captured credentials against the baseline and against a no-keylogging capture as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. Account names and passwords captured by keylogging that match the baseline login prove the theft variant.

*Disproof:* Refuted when keylogging captures no credentials and matches the no-keylogging control, so no theft occurred. The distinguishing check is the captured credentials versus the baseline.

**The credentials from password stores variant reaches LSASS, DPAPI and Credential Manager through one category, so a single store check misses the other stores.**

Mechanism: the password stores category groups LSASS, DPAPI, Windows Credential Manager and browser credential databases under one technique. The hunter checks each store separately and compares recovered credentials against a baseline host where no store holds saved credentials. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if every store is empty on the host; then the category variant has no store to draw credentials from.

**The LSASS minidump variant dumps LSASS memory with procdump and parses it offline, so the dump tooling itself is a variant of in-memory credential access.**

Mechanism: adversaries used procdump to dump LSASS memory and parse the dump for credentials offline. The hunter captures the LSASS dump, parses it on a separate system, and compares recovered credentials against the baseline of credentials already known for the logged-on users. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the parsed dump recovers only credentials already known from the baseline; then the variant recovered nothing new.

**The NTDS via volume shadow copy variant copies NTDS.dit through a shadow copy, because the live directory file is locked by Active Directory processes.**

Mechanism: volume shadow copies expose a consistent copy of NTDS.dit that esentutl can then copy, bypassing the live file lock. The hunter creates the shadow copy, copies NTDS.dit from it, and compares extracted hashes against the baseline directory hashes. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the shadow copy is unavailable or the extracted hashes match the baseline; then the variant reached no new credential material.

**The SAM via registry backup variant extracts the SAM through reg save of the SAM and SYSTEM keys, because the live SAM file itself cannot be read directly.**

Mechanism: reg save exports the SAM and SYSTEM registry keys to files, and Creddump7 then processes the SAM database locally to retrieve hashes. The hunter exports both keys, processes them offline, and compares recovered hashes against the baseline local account list. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the exported SAM yields the same hashes as the baseline local account list; then the registry variant recovered no new credential.

## Technology / Framework Considerations

Not yet researched.

## API Considerations

Not yet researched.

## Attack Chains

- `chain.credential_access.auto.01` — credential_access: observe, exercise, confirm (goal: `Establish, exercise and confirm a credential_access condition on an authorised target without relying on anyone else's data.`)

## Real-World Examples

Not yet researched.

## Common False Positives

**Hash replay against a Protected Users or sensitive-and-non-delegable account fails, so a blocked replay must not be reported as credential access.**

Discard when the replayed hash belonged to an account in the Protected Users group, because that group disables NTLM authentication and weak Kerberos encryption for its members. It survives when the replay succeeded against an account outside that group.

*Disproof:* Would be wrong in a domain where the Protected Users group has been emptied, since the group membership check would then pass for everyone.

**A secretsdump or lsadump command that returned no hashes is not a credential-access finding even when the tool exited cleanly.**

Discard when the engagement captured the command line and its output rather than a result: NTDS.dit is in use by the KDC and cannot be copied like an ordinary file, so the dump requires local admin on a DC or replication rights. It survives when hashes for domain accounts were actually returned.

*Disproof:* Would be wrong where a backup or a shadow copy of NTDS.dit is readable by the tester without DC access, making the file copy itself sufficient.
**Hypothesis:** DPAPI unprotect succeeding on the host that owns the keys proves credential theft
- Invalidated by: unprotect failed with the foreign machine key and succeeded only with the owning host key, so cross-host theft did not occur
- **Rejection rule:** DPAPI unprotect on the owning host is its designed use; require cross-host recovery with a foreign key before reporting theft

**Hypothesis:** Security log showing LSA access by a monitoring agent proves credential dumping
- Invalidated by: the accessing process was the signed monitoring agent and no credential material was extracted, so access alone did not dump credentials
- **Rejection rule:** an LSA access event from a known monitoring agent is not dumping; require extraction of credential material before reporting credential access

**Hypothesis:** Access to LSASS by an administrator proves credentials were dumped
- Invalidated by: no credential material was extracted and the attempt was blocked, so administrator access alone did not dump credentials
- **Rejection rule:** access to a credential store is not dumping; require credential material to actually be extracted before reporting credential access

**Hypothesis:** A credential file on disk proves credential theft
- Invalidated by: the file contained expired and revoked credentials that no longer authenticated, so no usable credential was present
- **Rejection rule:** a credential-looking file is not theft until its contents actually authenticate; test the credentials, not just their presence

## Validation

**An LSASS validation confirms whether LSASS runs as a protected process before a dumping claim, because protected LSASS changes what memory access can recover.**

Mechanism: when LSA protection is enabled, LSASS runs as a protected process and the start is logged. The validator checks the protected-process status and the start event, then compares a dumping probe against the baseline of an unprotected LSASS host. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if LSASS does not run as a protected process and the probe recovers the same material as on the unprotected baseline; then protection made no difference and the validation adds nothing.

**A SAM validation requires SYSTEM level access to be demonstrated before SAM dumping is claimed, because enumeration without it is not a credential dump.**

Mechanism: enumerating the SAM database requires SYSTEM level access, so the validator records the caller's privilege level, attempts SAM enumeration, and compares the outcome against a non-SYSTEM baseline caller. Only SYSTEM success validates the dump. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if a non-SYSTEM caller enumerates SAM equally well; then SYSTEM is not the gate and the validation premise is false.

**LSASS memory contains credential material generated by interactive, batch, and service logons; a dump is evidence only when the process memory was read and a credential artifact was recovered, not when a dump file is merely created.**

After a successful logon, LSASS memory can contain credential material for the session. To test the finding, capture a memory dump from the LSASS process on the target, then recover a credential artifact for a named account and demonstrate its use. Record the dump source, the account whose material was recovered, and the authentication that used it. A dump file by itself is only a container and can be empty, encrypted, or produced from a protected process.

*Disproof:* A dump file that yields no credential, or a dump attempt blocked by LSA protection, is not a credential-access finding. LSA protection exists specifically to stop nonprotected processes from reading LSASS memory, so a blocked read is the control working.

**An LSASS dumping test compares credential material recovered from a target LSASS dump against a baseline dump with no logged-on users, because only recovered material proves dumping.**

Mechanism: LSASS process memory can be dumped from the target host and analyzed on a local system. The test dumps LSASS memory, extracts credential materials, and compares them against a baseline dump taken before any test user logged on. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the target dump yields the same credential material as the baseline; then no new credentials were recovered and dumping is not proven.

**An NTDS test compares hashes extracted from a shadow-copy NTDS file against the live directory baseline, because only a hash present in neither baseline proves new credential access.**

Mechanism: esentutl can copy NTDS.dit using the Volume Shadow Copy service, and the copy can be parsed for hashes. The test creates the shadow copy, extracts hashes, and compares them against hashes already known from the live directory baseline. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if every extracted hash matches the live directory baseline; then the copy added no new credential material.

**A SAM test compares hashes recovered from a registry export of the SAM and SYSTEM keys against a baseline export, because identical output proves the export itself is ordinary.**

Mechanism: the SAM can be extracted from the Registry with reg save of the SAM and SYSTEM keys, then processed locally to retrieve hashes. The test exports both keys, processes the export, and compares recovered hashes against a baseline export from a host with known local accounts. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the processed export yields the same hashes as the baseline; then the SAM contents are the known local accounts and no new credential was dumped.

**NTDS.dit contains the domain's directory credential material and is located on domain controllers; extracting it requires domain controller access or a directory replication right, and the finding is proven by recovered domain hashes rather than by a copy of the file alone.**

NTDS.dit is the Active Directory database on a domain controller. Extraction can be local, through a volume shadow copy or an offline copy, or remote, through a directory replication right such as DCSync. Record the domain controller, the extraction path, the account whose hash was recovered, and a successful replay or cracking result. A copy of NTDS.dit without the matching registry material or a replication response is not yet a credential extraction.

*Disproof:* A copied NTDS.dit file that yields no domain hashes is not a credential-access finding. The database is present on every domain controller; the finding requires a recovered credential or a demonstrated replication response.

**The SAM database stores local account credential material, and extracting it requires reading the SAM and SYSTEM registry hives or equivalent in-memory access on the host; a successful extraction is proven by recovered hashes, not by the presence of the files.**

The SAM database holds local account records, and the SYSTEM hive supplies the boot key needed to decrypt the stored hashes. A tester with local administrator or SYSTEM access can export both hives, take them off-host, and recover the hashes. Record the host, the account whose hash was recovered, and a successful reuse or cracking result. A copied SAM file without the matching SYSTEM material is not yet an extraction.

*Disproof:* A SAM or SYSTEM file that yields no usable hash is not a credential-access finding. The files can be present on every host; the finding requires successful decryption and a recovered credential.

## Impact

**Dumping one privileged credential converts a single-host compromise into an environment-wide one, because the credential store can hold a domain admin's secrets and that credential is then usable for remote administration of domain controllers.**

The impact claim is about scope, not about the dump itself. Microsoft states that the credential store can hold not only the current user's OS credentials but also a domain admin's, and that obtaining those credentials serves as a gateway to objectives such as lateral movement; the Blackbyte case study shows the consuming step, where compromised domain admin credentials were used over RDP and PowerShell remoting to reach other servers including domain controllers. The environment-level consequence is that domain controllers sit at the centre of these operations, with Microsoft observing in more than 78% of human-operated attacks that actors successfully breached a domain controller. The chain therefore terminates not in data theft but in durable control: privileged accounts can be created or manipulated to keep access after the initial host is remediated. Detection must therefore look for the reuse, not the dump.

*Disproof:* If the dumped credential is tier-2 and segmentation denies its path to application servers and domain controllers, the blast radius stays at the first host; likewise if privileged credential reuse requires an interactive logon that monitoring would have blocked, the domain-wide claim does not follow from the dump alone.

## Related Bug Classes

Not yet researched.

## References

- **academy.hackthebox.com** (docs)
  - <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks>
- **attack.mitre.org** (taxonomy)
  - <https://attack.mitre.org/tactics/TA0006/>
  - <https://attack.mitre.org/techniques/T1003/001/>
  - <https://attack.mitre.org/techniques/T1003/002/>
  - <https://attack.mitre.org/techniques/T1003/003/>
  - <https://attack.mitre.org/techniques/T1003/004/>
  - <https://attack.mitre.org/techniques/T1003/005/>
  - <https://attack.mitre.org/techniques/T1003/006/>
  - <https://attack.mitre.org/techniques/T1555/>
- **googleprojectzero.blogspot.com** (research)
  - <https://googleprojectzero.blogspot.com/2022/10/>
- **learn.microsoft.com** (docs)
  - <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/virtual-dc/active-directory-domain-services-overview>
  - <https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection>
  - <https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group>
  - <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>
  - <https://learn.microsoft.com/en-us/windows/win32/secauthz/credentials>
- **microsoft.com** (research)
  - <https://www.microsoft.com/en-us/security/blog/2022/10/05/detecting-and-preventing-lsass-credential-dumping-attacks/>
- **nccgroup.com** (research)
  - <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/>
  - <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
- **securelist.com** (research)
  - <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
- **tenable.com** (research)
  - <https://www.tenable.com/blog/five-cyber-agencies-sound-alarm-about-active-directory-attacks-beyond-the-basics>
- **thehacker.recipes** (cheatsheet)
  - <https://www.thehacker.recipes/ad/movement/credentials/dumping/ntds>

Every item above is gated on >= 2 distinct publisher hosts (`wks/quality.py`, rule R1). Publisher diversity, not citation count, is what makes these corroborated.
