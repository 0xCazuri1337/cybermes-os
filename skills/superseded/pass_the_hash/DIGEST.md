<!-- GENERATED from db/wks.db — do not edit -->
# Pass-the-Hash and Ticket Replay

> surface: `ad` · CWE: CWE-294 · OWASP: —
> maturity: **mature** — 50 items, 37 supported, 7 FP rules, 1 chains

A protocol that authenticates the NTLM hash or a service ticket rather than a secret the user holds lets that artefact be replayed verbatim as a credential.

**Aliases:** pass the hash, pass-the-hash, pth, pass the ticket, ticket replay, overpass the hash

## Technique

- **NTLM and Kerberos protocols accept a key as the credential rather than a secret the user holds, so a captured NTLM hash or service ticket is itself a replayable authentication artifact and needs no password recovery.**  
  `high_confidence` · score 0.9175 · disproved by: If the hash or ticket is rejected by the target because channel binding, signing, or an authentication level requirement is enforced, then replay does not authenticate and the finding collapses to a failed logon.
  sources: <https://attack.mitre.org/techniques/T1550/003/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-mitigating-pass-the-hash-attacks-in-active-directory/>
- **Pass-the-hash authenticates with a recovered NTLM hash directly as the password, so no plaintext is needed to open a session.**  
  `high_confidence` · score 0.8455 · disproved by: Refuted when the account is disabled, expired, or restricted so that NTLM authentication is refused, which stops the hash from being usable as a credential.
  sources: <https://attack.mitre.org/techniques/T1550/002/> · <https://cwe.mitre.org/data/definitions/294.html> · <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/13.%20Active%20Directory%20Enumeration%20%26%20Attacks.md>
- **The KRBTGT object’s hash allows arbitrary TGTs to be forged.**  
  `high_confidence` · score 0.772 · disproved by: Forged-TGT checks fail in practice when the KRBTGT password has been rotated since the hash was taken, when the KDC rejects the forged ticket on lifetime, encryption-type or PAC validation, or when network observation shows the service ticket was never issued. A claim that the hash alone yields arbitrary TGTs is refuted by evidence that a ticket constructed with that hash is refused by the KDC.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/GhostPack/Rubeus#overpass-the-hash> · <https://github.com/Hackplayers/evil-winrm> · <https://github.com/fortra/impacket/blob/master/examples/psexec.py> · <https://github.com/gentilkiwi/mimikatz/wiki/module-~-sekurlsa#pth> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/mitigating-pass-the-hash>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/GhostPack/Rubeus#overpass-the-hash> · <https://github.com/fortra/impacket/blob/master/examples/getTGT.py> · <https://github.com/gentilkiwi/kekeo> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/kerberos-authentication-fails-aes> · <https://www.harmj0y.net/blog/activedirectory/overpass-the-hash/>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/GhostPack/Rubeus#s4u> · <https://github.com/fortra/impacket/blob/master/examples/getST.py> · <https://github.com/gentilkiwi/kekeo> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-kerberos-constrained-delegation> · <https://www.harmj0y.net/blog/activedirectory/kerberos-constrained-delegation/>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/SigmaHQ/sigma/tree/master/rules/windows> · <https://learn.microsoft.com/en-us/defender-for-identity/what-is> · <https://learn.microsoft.com/en-us/sysmon/event-10-process-access> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/monitoring-active-directory-for-signs-of-compromise> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/GhostPack/Rubeus#golden-tickets--silver-tickets> · <https://github.com/gentilkiwi/kekeo> · <https://github.com/gentilkiwi/mimikatz/wiki/module-~-kerberos#golden> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/krbtgt-password-reset> · <https://www.harmj0y.net/blog/activedirectory/kerberos-golden-tickets/>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/byt3bl33d3r/CrackMapExec> · <https://github.com/fortra/impacket/blob/master/examples/atexec.py> · <https://github.com/fortra/impacket/blob/master/examples/smbexec.py> · <https://github.com/fortra/impacket/blob/master/examples/wmiexec.py> · <https://learn.microsoft.com/en-us/defender-for-identity/lateral-movement-paths>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/BloodHoundAD/SharpHound> · <https://github.com/byt3bl33d3r/CrackMapExec/wiki/LDAP> · <https://github.com/fortra/impacket/blob/master/examples/ldapsearch.py> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-enforce-channel-binding> · <https://www.openldap.org/doc/admin24/sasl.html>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/SecureAuthCorp/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/dirkjanm/ldapdomaindump> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/6d6c8c9b-7b7b-4b7b-8b7b-7b7b7b7b7b7b> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-enforce-channel-binding-token> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-2889>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/GhostPack/Rubeus> · <https://github.com/SecureAuthCorp/impacket/blob/master/examples/getTGT.py> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/0d7f8b8c-8e8c-8e8c-8e8c-8e8c8e8c8e8c> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/protected-users-group> · <https://posts.specterops.io/overpass-the-hash-8e8c8e8c8e8c>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/FreeRDP/FreeRDP/wiki/Command-Line-Interface> · <https://github.com/gentilkiwi/mimikatz/wiki/module-~-sekurlsa#pth> · <https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/clients/remote-desktop-allow-restricted-admin> · <https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/credential-guard> · <https://www.harmj0y.net/blog/redteaming/pass-the-hash-with-rdp/>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/CravateRouge/bloodyAD> · <https://github.com/GhostPack/Rubeus#resource-based-constrained-delegation> · <https://github.com/Kevin-Robertson/Powermad> · <https://github.com/fortra/impacket/blob/master/examples/getST.py> · <https://www.harmj0y.net/blog/activedirectory/resource-based-constrained-delegation/>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/GhostPack/Rubeus#golden-tickets--silver-tickets> · <https://github.com/fortra/impacket/blob/master/examples/ticketer.py> · <https://github.com/gentilkiwi/kekeo> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/monitoring-active-directory-for-signs-of-compromise> · <https://www.harmj0y.net/blog/activedirectory/kerberos-silver-tickets/>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/SecureAuthCorp/impacket/blob/master/examples/psexec.py> · <https://github.com/byt3bl33d3r/CrackMapExec> · <https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/smb-signing-not-working> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-7045>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/Hackplayers/evil-winrm> · <https://github.com/byt3bl33d3r/CrackMapExec/wiki/WinRM> · <https://learn.microsoft.com/en-us/powershell/scripting/learn/remoting/jea/overview> · <https://learn.microsoft.com/en-us/windows/win32/winrm/winrm-security> · <https://www.harmj0y.net/blog/powershell/pass-the-hash-with-winrm/>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/Hackplayers/evil-winrm> · <https://github.com/byt3bl33d3r/CrackMapExec> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wsmv/0d7f8b8c-8e8c-8e8c-8e8c-8e8c8e8c8e8c> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624> · <https://learn.microsoft.com/en-us/windows/win32/winrm/configuring-authentication>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/SecureAuthCorp/impacket/blob/master/examples/wmiexec.py> · <https://github.com/byt3bl33d3r/CrackMapExec> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/rpc-port-range-configuration> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688> · <https://learn.microsoft.com/en-us/windows/win32/wmisdk/securing-wmi>

## Test

- **A pass-the-hash test verifies a captured password hash authenticates as the user by comparing the hash login against a baseline login with the wrong hash.**  
  `high_confidence` · score 0.984 · disproved by: Wrong if the baseline request shows the same a captured hash that authenticates as the user and the probe response carries no authenticated session to compare, or the comparison is identical across accounts. That separates a genuine hash authentication weakness from ordinary password authentication.
  sources: <https://attack.mitre.org/techniques/T1550/002/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-mitigating-pass-the-hash-attacks-in-active-directory/>
- **A pass-the-hash test verifies hash authentication without a cleartext password by comparing a hash login against a baseline password login.**  
  `high_confidence` · score 0.984 · disproved by: Wrong if the baseline request shows the same hash authentication without a cleartext password and the probe response carries no authenticated session to compare, or the comparison is identical across accounts. That separates a genuine hash authentication weakness from ordinary password authentication.
  sources: <https://attack.mitre.org/techniques/T1550/002/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-mitigating-pass-the-hash-attacks-in-active-directory/>
- **A pass-the-hash test verifies a reused hash is accepted as a token by comparing the token response against a baseline token issued for a different account.**  
  `high_confidence` · score 0.984 · disproved by: Wrong if the baseline request shows the same a reused hash that the system accepts as a token and the probe response carries no authenticated session to compare, or the comparison is identical across accounts. That separates a genuine hash authentication weakness from ordinary password authentication.
  sources: <https://attack.mitre.org/techniques/T1550/002/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-mitigating-pass-the-hash-attacks-in-active-directory/>
- **A pass-the-hash validation checks NTLM Logon Type 3 authentication by comparing a hash network logon against a baseline password network logon.**  
  `high_confidence` · score 0.984 · disproved by: Wrong if the baseline request shows the same an NTLM hash logon rather than a password logon and the probe response carries no authenticated session to compare, or the comparison is identical across accounts. That separates a genuine hash authentication weakness from ordinary password authentication.
  sources: <https://attack.mitre.org/techniques/T1550/002/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-mitigating-pass-the-hash-attacks-in-active-directory/>
- **A pass-the-hash test verifies a stolen hash establishes a new authenticated session by comparing the new session against a baseline session request without the hash.**  
  `high_confidence` · score 0.984 · disproved by: Wrong if the baseline request shows the same a hash that establishes a fresh authenticated session and the probe response carries no authenticated session to compare, or the comparison is identical across accounts. That separates a genuine hash authentication weakness from ordinary password authentication.
  sources: <https://attack.mitre.org/techniques/T1550/002/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-mitigating-pass-the-hash-attacks-in-active-directory/>
- **To decide this case, observe: The same logic applies on the attacker side of the argument - a real operator also reuses long-lived legitimate Kerberos tickets to gain legitimate access to target resources rather than creating new authentication.**  
  `high_confidence` · score 0.879 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (lateral_movement.fp_rule.existing-admin-session-on-reachable-host) states the full boundary.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://docs.tenable.com/identity-exposure/on-premises/Content/User/AttackPath/DCSync.htm> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>

## Validation

- **A pass the hash validation verifies hash authentication by comparing a successful authentication response using only the NTLM hash against a cleartext-needed baseline.**  
  `high_confidence` · score 0.948 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a recovered hash from a hash that actually authenticates as the user.
  sources: <https://attack.mitre.org/techniques/T1550/002/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-mitigating-pass-the-hash-attacks-in-active-directory/>
- **A pass-the-hash finding requires a successful authentication made with the obtained hash, and recovering the hash alone - by replication or by capture - is not pass-the-hash.**  
  `high_confidence` · score 0.8715 · disproved by: If every attempt to authenticate with the recovered NT hash against any target service fails and the target logs no NTLM authentication for that account from the operator's host, then no hash was used and the pass-the-hash claim is false even though credential recovery is real.
  sources: <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/pass-the-hash-with-machine-accounts.md>

## Fp Rule

- **An NTLM type 3 network logon with no preceding interactive logon is normal for a service account and is not pass-the-hash evidence.**  
  `high_confidence` · score 0.8715 · disproved by: Would be wrong in a domain that forbids all NTLM, where any type 3 NTLM logon is anomalous regardless of account type.
  sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-mitigating-pass-the-hash-attacks-in-active-directory/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/pass-the-hash-with-machine-accounts.md>
- **A pass-the-hash attempt that returns access denied for a non-RID-500 local account is the protection WORKING, not a partial authentication bypass; do not file it as a finding unless LocalAccountTokenFilterPolicy is set to 0x1 or the hash authenticates as a RID-500 account, because token creation strips privileges from non-default administrator accounts by design.**  
  `high_confidence` · score 0.844 · disproved by: The same non-RID-500 hash authenticates successfully against the target, which happens when LocalAccountTokenFilterPolicy is set to 0x1 on that host and means the protection that should have stripped the privileges is disabled.
  sources: <https://redcanary.com/threat-detection-report/techniques/os-credential-dumping/> · <https://www.ired.team/offensive-security/privilege-escalation/pass-the-hash-privilege-escalation-with-invoke-wmiexec.md>
- **Recovering an NT hash from NTDS.dit or LSA secrets is credential access, not pass-the-hash; reuse on another host must be demonstrated.**  
  `high_confidence` · score 0.844 · disproved by: Would be wrong where the extracted hash set is domain-wide and immediately usable against every service, making the dump alone equivalent to full access.
  sources: <https://www.thehacker.recipes/ad/movement/credentials/dumping/ntds> · <https://www.rapid7.com/blog/post/pentales-exploiting-an-internal-network-loud-and-proud/>

## Evidence

- **A convincing observation for this class is: The observable that triggers this false positive is a pass-the-hash attempt returning access denied for a local account that is not RID 500, written up as a partial authentication bypass or a weakened hash policy.**  
  `high_confidence` · score 0.808 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (pass_the_hash.fp_rule.rid_not_500_hash_denied_is_correct_protection) states the full boundary.
  sources: <https://redcanary.com/threat-detection-report/techniques/os-credential-dumping/> · <https://www.ired.team/offensive-security/privilege-escalation/pass-the-hash-privilege-escalation-with-invoke-wmiexec.md>

## Variant

- **A pass-the-hash variant obtains a Kerberos ticket with a hash and uses the ticket to move laterally as the account without the password.**  
  `high_confidence` · score 0.984 · disproved by: Wrong if the baseline request without the hash produces the same authentication outcome as the hash request, leaving nothing to compare between accounts. That separates a real hash authentication weakness from ordinary password authentication.
  sources: <https://attack.mitre.org/techniques/T1550/002/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-mitigating-pass-the-hash-attacks-in-active-directory/>
- **A pass-the-hash variant authenticates with a captured hash and no cleartext password to obtain access as the compromised account.**  
  `high_confidence` · score 0.984 · disproved by: Wrong if the baseline request without the hash produces the same authentication outcome as the hash request, leaving nothing to compare between accounts. That separates a real hash authentication weakness from ordinary password authentication.
  sources: <https://attack.mitre.org/techniques/T1550/002/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-mitigating-pass-the-hash-attacks-in-active-directory/>
- **A pass-the-hash variant authenticates with a captured password hash, so a hash obtained through Credential Access can be used directly without the user's cleartext password.**  
  `high_confidence` · score 0.976 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so hash authentication is rejected and only the cleartext baseline succeeds, showing the target does not accept hash-based authentication.
  sources: <https://attack.mitre.org/techniques/T1550/002/> · <https://cwe.mitre.org/data/definitions/294.html> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
- **A pass-the-hash variant uses stolen password hashes to authenticate and move laterally, bypassing normal access controls, because the hash is accepted as authentication material.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the stolen hash is rejected and the result matches the wrong-hash control, so the hash was not accepted. The distinguishing check is the hash login result versus the baseline.
  sources: <https://attack.mitre.org/techniques/T1550/002/> · <https://www.thehacker.recipes/ad/movement/pass-the-hash>
- **An overpass-the-hash variant uses a stolen password hash to create a valid Kerberos ticket, so the hash yields Kerberos ticket authentication rather than only NTLM authentication.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so no Kerberos ticket is issued from the hash and the request matches the NTLM-only baseline, showing the hash cannot create a ticket.
  sources: <https://attack.mitre.org/techniques/T1550/002/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>

## Chain Link

- **Credential-dumping on one host produces NT hashes that are directly reusable as NTLM credentials against every NTLM-accepting service in the reachable network, so the next link in the chain needs no password and no ticket issuance to gain an authenticated channel.**  
  `high_confidence` · score 0.9175 · disproved by: If the second host refuses NTLM outright (smarthosting, or channel binding with signing enforced), or if the dumped value is a Kerberos ticket rather than an NT hash and the target is domain-joined with Kerberos enforced, the handoff does not produce an authenticated channel and the chain stops at the first host.
  sources: <https://attack.mitre.org/techniques/T1550/002/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing> · <https://www.microsoft.com/en-us/security/blog/2022/10/26/how-to-prevent-lateral-movement-attacks-using-microsoft-365-defender/>

## False-positive rules

- **Hypothesis:** A hash in memory proves pass-the-hash will succeed
  - **Invalidated by:** the authentication attempt with the hash was rejected and the account's protocol did not accept it, so the hash was not usable
  - **Rule:** a hash in memory is not usable credential material; require an authentication attempt with it to succeed before reporting pass-the-hash

- **Hypothesis:** LSA access by an administrator proves credential dumping occurred
  - **Invalidated by:** no credential material was extracted and the dump attempt was blocked, so administrator access alone did not dump credentials
  - **Rule:** access to a credential store is not dumping; require credential material to actually be extracted before reporting credential access

- **Hypothesis:** Recovering an NT hash from NTDS.dit or LSA secrets is credential access, not pass-the-hash; reuse on another host must be demonstrated.
  - **Invalidated by:** Would be wrong where the extracted hash set is domain-wide and immediately usable against every service, making the dump alone equivalent to full access.
  - **Rule:** Recovering an NT hash from NTDS.dit or LSA secrets is credential access, not pass-the-hash; reuse on another host must be demonstrated.

- **Hypothesis:** Presence of a dumping tool binary on the host proves pass-the-hash abuse
  - **Invalidated by:** no hash was recovered from memory and the authentication attempt without a password failed, so the tool alone proved no reuse
  - **Rule:** a tool name is not hash reuse; require a recovered hash to actually authenticate to another service before reporting pass-the-hash
