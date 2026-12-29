# Methodology — Pass-the-Hash and Ticket Replay

> Derived from 37 verified items. Regenerate with `python -m wks.methodgen --class pass_the_hash --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** A protocol that authenticates the NTLM hash or a service ticket rather than a secret the user holds lets that artefact be replayed verbatim as a credential.

**References.** CWE-294

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**NTLM and Kerberos protocols accept a key as the credential rather than a secret the user holds, so a captured NTLM hash or service ticket is itself a replayable authentication artifact and needs no password recovery.**

Pass-the-hash removes the cracking step entirely. Where the protocol's proof is keyed on the NTLM hash, possessing the hash is possession of the credential, and it can be presented directly to any service accepting that hash. Pass-the-ticket is the same property one layer up: a valid Kerberos service ticket is already a bearer artifact for that service, so capturing and injecting it is a credential use, not a forgery. The practical consequence for hunting is that both techniques leave authentication SUCCESS events with no matching interactive logon — the tell is the absence of a preceding interactive session for that principal, not the presence of anything unusual in the logon itself. This also sets the boundary of the class: a protocol that requires a secret not derivable from the hash (smartcard/PIN, or a key the user holds) is outside it.

- *Disproof:* If the hash or ticket is rejected by the target because channel binding, signing, or an authentication level requirement is enforced, then replay does not authenticate and the finding collapses to a failed logon.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1550/003/); [learn.microsoft.com](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/); [nccgroup.com](https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-mitigating-pass-the-hash-attacks-in-active-directory/)

**Pass-the-hash authenticates with a recovered NTLM hash directly as the password, so no plaintext is needed to open a session.**

In practice on HTB this shows up as: | ------------------------------------------------------------ | ------------------------------------------------------------ |
| `responder -h`                                               | Used to display the usage instructions and various options available in `Responder` from a Linux-based host. |
| `hashcat -m 5600 forend_ntlmv2 /usr/share/wordlists/rockyou.txt` | Uses `hashcat` to crack `NTLMv2` (`-m`) hashes that were captured by responder and saved in a file (`frond_ntlmv2`). The cracking is done based on a specified wordlist. |
| `Import-Module .\Inveigh.ps1`                                | Using the `Import-Module` PowerShell cmd-let to import the Windows-based tool `Inveigh.ps1`. |
| `(Get-Command Invoke-Inveigh).Parameters`                    | Used to output many of the options & functionality available with `Invoke-Inveigh`. Peformed from a Windows-based host. |

Write-up provenance: ajcriado/htb-writeups :: Academy/CPTS/Content Summary/13. Active Directory Enumeration & Attacks.md (6753 words, classified network).

- *Disproof:* Refuted when the account is disabled, expired, or restricted so that NTLM authentication is refused, which stops the hash from being usable as a credential.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1550/002/); [cwe.mitre.org](https://cwe.mitre.org/data/definitions/294.html); [raw.githubusercontent.com](https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/13.%20Active%20Directory%20Enumeration%20%26%20Attacks.md)

**The KRBTGT object’s hash allows arbitrary TGTs to be forged.**

bypassing the file lock. 

 Mitigation is about hardening Domain Controllers: access limited to the privileged users who need it, access pathways restricted to jump servers and secure admin workstations, backups encrypted and reserved to backup administrators, no service or application unrelated to security, centralised logging, Print Spooler disabled, SMB version 1 disabled. 

 Golden Ticket 

 The KRBTGT object’s hash allows arbitrary TGTs to be forged. It does not need to be cracked, since it is the hash itself that encrypts the tickets. That hash is obtained through DCSync or by dumping ntds.dit . The KRBTGT object being the root of trust for the domain, its compromise requires a coordinated reset of every user and computer object password, and may lead to rebuilding the domain. 

 The most robust detection is detection by absence. Normal Kerb

- *Disproof:* Forged-TGT checks fail in practice when the KRBTGT password has been rotated since the hash was taken, when the KDC rejects the forged ticket on lifetime, encryption-type or PAC validation, or when network observation shows the service ticket was never issued. A claim that the hash alone yields arbitrary TGTs is refuted by evidence that a ticket constructed with that hash is refused by the KDC.
- *Evidence:* high_confidence — [academy.hackthebox.com](https://academy.hackthebox.com/course/preview/active-directory-powerview); [blog.marcfredericgomez.com](https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/Hackplayers/evil-winrm); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/mitigating-pass-the-hash)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/GhostPack/Rubeus#overpass-the-hash); [harmj0y.net](https://www.harmj0y.net/blog/activedirectory/overpass-the-hash/); [learn.microsoft.com](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/kerberos-authentication-fails-aes)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/gentilkiwi/kekeo); [harmj0y.net](https://www.harmj0y.net/blog/activedirectory/kerberos-constrained-delegation/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-kerberos-constrained-delegation)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/SigmaHQ/sigma/tree/master/rules/windows); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/gentilkiwi/kekeo); [harmj0y.net](https://www.harmj0y.net/blog/activedirectory/kerberos-golden-tickets/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/krbtgt-password-reset)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/byt3bl33d3r/CrackMapExec); [learn.microsoft.com](https://learn.microsoft.com/en-us/defender-for-identity/lateral-movement-paths)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/BloodHoundAD/SharpHound); [learn.microsoft.com](https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-enforce-channel-binding); [openldap.org](https://www.openldap.org/doc/admin24/sasl.html)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/SecureAuthCorp/impacket/blob/master/examples/ntlmrelayx.py); [learn.microsoft.com](https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-enforce-channel-binding-token)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/GhostPack/Rubeus); [learn.microsoft.com](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/0d7f8b8c-8e8c-8e8c-8e8c-8e8c8e8c8e8c); [posts.specterops.io](https://posts.specterops.io/overpass-the-hash-8e8c8e8c8e8c)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/gentilkiwi/mimikatz/wiki/module-~-sekurlsa#pth); [harmj0y.net](https://www.harmj0y.net/blog/redteaming/pass-the-hash-with-rdp/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/clients/remote-desktop-allow-restricted-admin)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/fortra/impacket/blob/master/examples/getST.py); [harmj0y.net](https://www.harmj0y.net/blog/activedirectory/resource-based-constrained-delegation/)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/gentilkiwi/kekeo); [harmj0y.net](https://www.harmj0y.net/blog/activedirectory/kerberos-silver-tickets/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/monitoring-active-directory-for-signs-of-compromise)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/byt3bl33d3r/CrackMapExec); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/smb-signing-not-working)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/Hackplayers/evil-winrm); [harmj0y.net](https://www.harmj0y.net/blog/powershell/pass-the-hash-with-winrm/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/winrm/winrm-security)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/byt3bl33d3r/CrackMapExec); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/winrm/configuring-authentication)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/byt3bl33d3r/CrackMapExec); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/wmisdk/securing-wmi)

## 2. Validation

_How to prove the finding rather than infer it. A technique that cannot be validated must not be reported._

**A pass the hash validation verifies hash authentication by comparing a successful authentication response using only the NTLM hash against a cleartext-needed baseline.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the authentication endpoint with the captured NTLM hash and no cleartext password; verify pass the hash only when the response grants the same session as the legitimate hash authentication baseline. Compare the replayed response against a control account whose hash was not captured, which must fail.

- *Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a recovered hash from a hash that actually authenticates as the user.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1550/002/); [nccgroup.com](https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-mitigating-pass-the-hash-attacks-in-active-directory/)

**A pass-the-hash finding requires a successful authentication made with the obtained hash, and recovering the hash alone - by replication or by capture - is not pass-the-hash.**

Two distinct acts are routinely collapsed. Obtaining NT hashes is a credential-access result: in a real intrusion the operator replicates directory objects to impersonate the domain controller once an account with sufficient privileges is in hand, which yields password hashes for domain accounts. Using one is the pass-the-hash result. The validation that separates them is a replay: take the hash you recovered and attempt to authenticate with it against a service, then correlate the attempt in the target's own logon events. If the replay fails because the target enforces full signing or channel binding, or because the account's NTLM is disabled, the recovery finding stands on its own and the pass-the-hash finding must be dropped. Reporting the second as established from the first is the single most common inflation in this class.

- *Disproof:* If every attempt to authenticate with the recovered NT hash against any target service fails and the target logs no NTLM authentication for that account from the operator's host, then no hash was used and the pass-the-hash claim is false even though credential recovery is real.
- *Evidence:* high_confidence — [ired.team](https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/pass-the-hash-with-machine-accounts.md); [securelist.com](https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/)

## 3. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**An NTLM type 3 network logon with no preceding interactive logon is normal for a service account and is not pass-the-hash evidence.**

Discard when the only signal is event 4624 logon type 3 with NTLM from a service account, because the source states legitimate connections normally have an interactive logon first except for service accounts. It survives when the same NTLM logon type follows from a named user account with no interactive session anywhere in the log, or when the hash was replayed to open a session.

- *Disproof:* Would be wrong in a domain that forbids all NTLM, where any type 3 NTLM logon is anomalous regardless of account type.
- *Evidence:* high_confidence — [ired.team](https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/pass-the-hash-with-machine-accounts.md); [nccgroup.com](https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-mitigating-pass-the-hash-attacks-in-active-directory/)

**A pass-the-hash attempt that returns access denied for a non-RID-500 local account is the protection WORKING, not a partial authentication bypass; do not file it as a finding unless LocalAccountTokenFilterPolicy is set to 0x1 or the hash authenticates as a RID-500 account, because token creation strips privileges from non-default administrator accounts by design.**

The observable that triggers this false positive is a pass-the-hash attempt returning access denied for a local account that is not RID 500, written up as a partial authentication bypass or a weakened hash policy. It is the opposite: token creation strips administrative privileges from non-default administrator accounts by design, so the refusal is the protection working exactly as intended. The single condition that inverts this is LocalAccountTokenFilterPolicy set to 0x1 on the target, which disables that stripping and lets a non-RID-500 hash authenticate with full local administrative rights. This rule rejects the denied hash as a finding and redirects the check to that one registry value, which turns a noise report into either a clean close or a real policy finding.

- *Disproof:* The same non-RID-500 hash authenticates successfully against the target, which happens when LocalAccountTokenFilterPolicy is set to 0x1 on that host and means the protection that should have stripped the privileges is disabled.
- *Evidence:* high_confidence — [ired.team](https://www.ired.team/offensive-security/privilege-escalation/pass-the-hash-privilege-escalation-with-invoke-wmiexec.md); [redcanary.com](https://redcanary.com/threat-detection-report/techniques/os-credential-dumping/)

**Recovering an NT hash from NTDS.dit or LSA secrets is credential access, not pass-the-hash; reuse on another host must be demonstrated.**

Discard when the report ends at the dump: NTDS.dit and LSA secret extraction only produce hashes, and pass-the-hash additionally requires that hash to be presented to a second service for a session. It survives when the recovered hash authenticated to a remote host and produced an authenticated session there.

- *Disproof:* Would be wrong where the extracted hash set is domain-wide and immediately usable against every service, making the dump alone equivalent to full access.
- *Evidence:* high_confidence — [rapid7.com](https://www.rapid7.com/blog/post/pentales-exploiting-an-internal-network-loud-and-proud/); [thehacker.recipes](https://www.thehacker.recipes/ad/movement/credentials/dumping/ntds)

## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 4. Chaining

_How this class escalates when combined with others. Each step is anchored to a promoted item._

**Credential-dumping on one host produces NT hashes that are directly reusable as NTLM credentials against every NTLM-accepting service in the reachable network, so the next link in the chain needs no password and no ticket issuance to gain an authenticated channel.**

Previous primitive hands over: a memory dump of the credential store on a single host, from which password hashes, user credentials, or Kerberos tickets are extracted. What the next link needs is a protocol that will accept a hash-derived response with no interactive logon, which SMB and WinRM both do. Observation that proves this segment: the same NT hash authenticates to a second host's administrative share or WinRM listener while a control hash from an unrelated account is rejected, so the authentication is attributable to the hash rather than to ambient network position. The handoff is a reusable credential, so the next link is remote execution on the second host, and the chain multiplies by one host per hash.

- *Disproof:* If the second host refuses NTLM outright (smarthosting, or channel binding with signing enforced), or if the dumped value is a Kerberos ticket rather than an NT hash and the target is domain-joined with Kerberos enforced, the handoff does not produce an authenticated channel and the chain stops at the first host.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1550/002/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing); [microsoft.com](https://www.microsoft.com/en-us/security/blog/2022/10/26/how-to-prevent-lateral-movement-attacks-using-microsoft-365-defender/)

## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Reconnaissance signals, Known bypasses, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
