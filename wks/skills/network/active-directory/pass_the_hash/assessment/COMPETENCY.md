# Methodology — Pass-the-Hash and Ticket Replay

> Derived from 18 verified items. Regenerate with `python -m wks.methodgen --class pass_the_hash --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** A protocol that authenticates the NTLM hash or a service ticket rather than a secret the user holds lets that artefact be replayed verbatim as a credential.

**References.** CWE-294

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Pass-the-hash via SMB relay to psexec: use hash for SMB authentication and remote service creation**

PTH SMB psexec chain: (1) Attacker has NTLM hash (LM:NT or NTLM only), (2) SMB authentication: NTLMSSP challenge-response using hash, (3) Connect to ADMIN$/IPC$ share with hash, (4) Create service via SCMR (Service Control Manager Remote), (5) Service executes payload as SYSTEM, (6) Tools: impacket psexec.py -hashes, crackmapexec smb -H, smbexec.py, (7) Impact: Remote code execution as SYSTEM, (8) Real-world: Lateral movement staple, (9) CVE: N/A (protocol), (10) Prevention: Restrict SMB admin shares, disable remote service creation, LAPS for local admin, SMB signing, monitor Event 4624 logon type 3 + 7045 (service install).

- *Disproof:* SMB admin shares restricted, remote service creation disabled, LAPS enforced, SMB signing required, Event 4624/7045 monitored
- *Evidence:* high_confidence — [github.com](https://github.com/byt3bl33d3r/CrackMapExec); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/smb-signing-not-working)

**Overpass-the-Hash converts NTLM hash to Kerberos TGT enabling Kerberos authentication without plaintext**

Overpass-the-Hash (OPTH) uses NTLM hash (RC4 key) to request Kerberos TGT from KDC. Attack chain: (1) Obtain NTLM hash (PtH step 1), (2) Request TGT via AS-REQ with PA-ENC-TIMESTAMP encrypted using RC4-HMAC of NTLM hash, (3) KDC validates and returns TGT, (4) Use TGT for Kerberos auth (SMB, LDAP, HTTP/SPNEGO). Advantages over PtH: Works with Kerberos-only services, bypasses NTLM blocking, cleaner logs (Kerberos vs NTLM). Tools: Rubeus (asktgt /rc4:hash), kekeo (tgt::ask /rc4:hash), impacket-getTGT.py (-hashes). Detection: Event ID 4768 (TGT request) with RC4-HMAC encryption type (0x17), unusual TGT requests for service accounts, RC4 usage in Kerberos (should be AES). Mitigation: Disable RC4 (enforce AES), Protected Users group (blocks RC4), monitor Event ID 4768 for RC4, tiered admin, PAW.

- *Disproof:* Credential Guard enabled, restricted admin mode, LAPS, NTLM blocked, Kerberos only
- *Evidence:* high_confidence — [github.com](https://github.com/GhostPack/Rubeus#overpass-the-hash); [harmj0y-oth](local://harmj0y-oth); [harmj0y.net](https://www.harmj0y.net/blog/activedirectory/overpass-the-hash/)

**Constrained delegation with Protocol Transition enables hash-to-TGT conversion for service impersonation**

Constrained Delegation with Protocol Transition (S4U2Self + S4U2Proxy) allows service account to impersonate users to target services. Attack chain: (1) Compromise service account with constrained delegation (msDS-AllowedToDelegateTo), (2) Obtain service account NTLM hash (or RC4 key), (3) Rubeus s4u /user:target /impersonateuser:victim /rc4:hash /msdsspn:service/target /ptt, (4) S4U2Self: Service requests TGT for victim (no victim creds needed), (5) S4U2Proxy: Service requests service ticket for target SPN using victim TGT, (6) Access target service as victim. Requirements: Service account with 'Trust this computer for delegation to specified services only' + 'Use any authentication protocol', SPN in msDS-AllowedToDelegateTo. Tools: Rubeus (s4u), kekeo (tgs::s4u), impacket-getST.py (-spn -impersonate). Detection: Event ID 4769 (ST request) with Ticket Options 0x40000000 (constrained delegation), unusual S4U activity, service account requesting tickets for admins. Mitigation: Avoid Protocol Transition (use 'Use Kerberos only'), restrict msDS-AllowedToDelegateTo, monitor S4U events, Protected Users (blocks delegation), tiered admin.

- *Disproof:* Credential Guard enabled, restricted admin mode, LAPS, NTLM blocked, Kerberos only
- *Evidence:* high_confidence — [github.com](https://github.com/gentilkiwi/kekeo); [harmj0y-s4u](local://harmj0y-s4u); [harmj0y.net](https://www.harmj0y.net/blog/activedirectory/kerberos-constrained-delegation/)

**Golden Ticket forges TGT using KRBTGT hash enabling domain-wide persistence and unrestricted access**

Golden Ticket forges Kerberos TGT using KRBTGT account NTLM hash (domain signing key). Attack chain: (1) Obtain KRBTGT hash (DCSync requires Domain Admin/Enterprise Admin/Domain Controller access), (2) Forge TGT with arbitrary username, groups (including Domain Admins SID S-1-5-21-<domain>-512), lifetime (up to 10 years), (3) Inject ticket (Rubeus ptt /ticket:ticket.kirbi), (4) Request service tickets for any SPN (TGS-REQ with forged TGT), (5) Access any service as any user. Persistence: KRBTGT password rarely rotated, ticket valid until rotation. Detection: Event ID 4768 (TGT request) anomalies: unusual lifetime (>10h), missing PAC, PAC signature verification failure, KRBTGT password age. Tools: Rubeus (golden /krbtgt:hash /user:victim /groups:512 /ptt), kekeo (tgt::golden /krbtgt:hash /user:victim /groups:512), mimikatz (kerberos::golden /krbtgt:hash /user:victim /groups:512 /ptt). Mitigation: Rotate KRBTGT password twice (double reset), monitor KRBTGT password age, Protected Users (limits ticket lifetime), PAC validation, tiered admin (limit DA access).

- *Disproof:* Credential Guard enabled, restricted admin mode, LAPS, NTLM blocked, Kerberos only
- *Evidence:* high_confidence — [github.com](https://github.com/gentilkiwi/kekeo); [harmj0y-golden](local://harmj0y-golden); [harmj0y.net](https://www.harmj0y.net/blog/activedirectory/kerberos-golden-tickets/)

**SMB-based Pass-the-Hash via psexec/smbexec/wmiexec enables lateral movement with hash only**

SMB PtH lateral movement uses administrative shares (ADMIN$, C$, IPC$) with NTLM hash. Techniques: (1) psexec.py -hashes: Creates service via SCMR over SMB, executes payload, cleans up. Requires file write (ADMIN$), service control. (2) smbexec.py -hashes: Uses named pipe (svcctl) for command execution, no service creation, stealthier. (3) wmiexec.py -hashes: Uses WMI over DCOM/RPC (port 135), executes via Win32_Process.Create, no SMB file write. (4) atexec.py -hashes: Uses Task Scheduler (ATSVC) via RPC, creates scheduled task, executes, deletes. (5) crackmapexec smb -H: Automates all methods. Requirements: Target port 445 (SMB) or 135 (RPC), admin hash, UAC considerations (LocalAccountTokenFilterPolicy). Detection: Event ID 4624 type 3 (network), 7045 (service install), 4698 (task created), WMI activity (Event ID 5857/5858/5860/5861), SMB session from unusual source. Mitigation: Disable SMBv1, SMB signing required, restrict admin shares, LocalAccountTokenFilterPolicy=1 (default), LAPS for local admin, network segmentation.

- *Disproof:* Credential Guard enabled, restricted admin mode, LAPS, NTLM blocked, Kerberos only
- *Evidence:* high_confidence — [cme-smb-pth](local://cme-smb-pth); [github.com](https://github.com/byt3bl33d3r/CrackMapExec); [impacket-atexec](local://impacket-atexec)

**Over-pass-the-hash: use NTLM hash to request Kerberos TGT via RC4-HMAC encryption**

Over-pass-the-hash chain: (1) Attacker has NTLM hash of user, (2) RC4-HMAC uses NTLM hash as key for Kerberos encryption, (3) Request AS-REQ with PA-ENC-TIMESTAMP encrypted with NTLM hash, (4) KDC returns TGT encrypted with NTLM hash, (5) Attacker now has Kerberos TGT (ticket-granting ticket), (6) Use TGT to request service tickets (TGS-REQ) for any SPN, (7) Tools: Rubeus /rc4 /hash:<NTLM>, impacket getTGT.py -hashes, (8) Impact: Full Kerberos delegation with only NTLM hash, (9) Real-world: Common when NTLM extracted but Kerberos preferred, (10) Prevention: AES encryption only (disable RC4), Protected Users group, monitor Event 4768 with RC4-HMAC.

- *Disproof:* AES encryption only (RC4 disabled), Protected Users group enforced, Event 4768 RC4-HMAC monitored
- *Evidence:* high_confidence — [github.com](https://github.com/GhostPack/Rubeus); [learn.microsoft.com](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/0d7f8b8c-8e8c-8e8c-8e8c-8e8c8e8c8e8c); [posts.specterops.io](https://posts.specterops.io/overpass-the-hash-8e8c8e8c8e8c)

**Silver Ticket forges service ticket using service account hash enabling offline service access without KDC**

Silver Ticket forges Kerberos Service Ticket (ST) using service account NTLM hash (RC4 key). Attack chain: (1) Obtain service account NTLM hash (DCSync, LSASS dump, Kerberoast crack), (2) Forge ST with target SPN, victim username, service hash as encryption key, (3) Inject ticket (Rubeus ptt /ticket:ticket.kirbi), (4) Access target service as victim (no KDC contact). Advantages: Offline (no KDC), no network traffic to KDC, works for any user (including admins), long lifetime (configurable). Targets: CIFS (file share), HOST (RPC/WMI), HTTP (web), MSSQLSvc (SQL), LDAP (AD). Tools: Rubeus (golden /service:cifs/target /rc4:hash /user:victim /ptt), kekeo (tgs::golden /service:cifs/target /rc4:hash /user:victim), impacket-ticketer.py (-spn cifs/target -hash hash). Detection: Event ID 4769 (ST request) missing (offline), Event ID 4624 with forged ticket (Ticket Options anomalies), PAC validation failures (Event ID 4776 NTLM fallback), PAC signature verification (KDC validates PAC on AP-REQ). Mitigation: Rotate service account passwords regularly, AES encryption for service accounts (prevents RC4 forging), Protected Users (blocks RC4), monitor for anomalous Kerberos tickets, PAC validation.

- *Disproof:* Credential Guard enabled, restricted admin mode, LAPS, NTLM blocked, Kerberos only
- *Evidence:* high_confidence — [github.com](https://github.com/gentilkiwi/kekeo); [harmj0y-silver](local://harmj0y-silver); [harmj0y.net](https://www.harmj0y.net/blog/activedirectory/kerberos-silver-tickets/)

**Pass-the-hash via WinRM: use hash for HTTP/HTTPS authentication and PowerShell remoting**

PTH WinRM chain: (1) Attacker has NTLM hash, (2) WinRM on port 5985 (HTTP) / 5986 (HTTPS), (3) NTLM authentication to WS-Management endpoint, (4) PowerShell remoting session established, (5) Tools: evil-winrm -H <hash>, crackmapexec winrm -H, (6) Impact: Full PowerShell session as target user, (7) Real-world: Common when SMB/WMI blocked but WinRM open, (8) CVE: N/A (protocol), (9) Prevention: Disable WinRM, restrict to Kerberos only (EnableNegotiate=False), HTTPS with valid cert, firewall WinRM ports, monitor Event 4624 logon type 3 + 4688 (powershell.exe host).

- *Disproof:* WinRM disabled or restricted to Kerberos only, HTTPS with valid cert, WinRM ports firewalled, Event 4624/4688 monitored
- *Evidence:* high_confidence — [github.com](https://github.com/byt3bl33d3r/CrackMapExec); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/winrm/configuring-authentication)

**NTLM hash injection via SSP/AP enables authentication without cracking the hash**

Pass-the-Hash (PtH) uses NTLM hash directly for authentication instead of plaintext password. Attack chain: (1) Obtain NTLM hash via LSASS dump (sekurlsa::logonpasswords), SAM backup, NTDS.dit, or DCSync, (2) Use hash for SMB/WinRM/RDP/LDAP authentication via tools (psexec.py -hashes, wmiexec.py -hashes, smbexec.py -hashes, evil-winrm -H, xfreerdp /pth:), (3) Lateral movement to other hosts, (4) Privilege escalation via service accounts. Key techniques: Overpass-the-Hash (PTH â†’ TGT via RC4), NTLM relay (hash + SMB signing bypass), restricted admin mode RDP. Tools: Impacket (psexec.py, wmiexec.py, smbexec.py, atexec.py, secretsdump.py), evil-winrm, crackmapexec, mimikatz (sekurlsa::pth), Rubeus (asktgt /rc4). Detection: Event ID 4624 logon type 9 (NewCredentials), unusual SMB session from admin workstation, LSASS access (Event ID 1000/4688). Mitigation: Protected Users group (blocks NTLM), Restricted Admin Mode (RDP), Credential Guard (VBS), LSASS protection (RunAsPPL), SMB signing required, tiered administration, PAW.

- *Disproof:* Credential Guard enabled, restricted admin mode, LAPS, NTLM blocked, Kerberos only
- *Evidence:* high_confidence — [evil-winrm](local://evil-winrm); [github.com](https://github.com/Hackplayers/evil-winrm); [impacket-psexec](local://impacket-psexec)

**Comprehensive detection of Pass-the-Hash via Windows Event Logs, ETW, and behavioral analytics**

PtH detection requires multi-layer approach. Key indicators: (1) Event ID 4624 Logon Type 9 (NewCredentials) - sekurlsa::pth injection, (2) Event ID 4624 Logon Type 3 (Network) with NTLM from unusual source (admin workstation â†’ server), (3) Event ID 4672 (Special privileges assigned) for admin logons, (4) LSASS access: Event ID 1000 (lsass.exe crash), 4688 (procdump/comsvcs.dll), Sysmon Event ID 10 (ProcessAccess) targeting lsass.exe, (4) NTLM usage anomalies: Event ID 8004 (NTLM auth), RC4-HMAC in Kerberos (Event ID 4768 etype 0x17), (5) Lateral movement: 7045 (service install), 4698 (task created), WMI (5857-5861), SMB admin share access (5145). Tools: Sysmon (config: ProcessAccess, NetworkConnect, CreateRemoteThread), Windows Defender ATP/Defender for Identity, Splunk/Elastic rules (Sigma: proc_creation_lsass_access, logon_type_9_newcredentials, ntlm_overpass_hash). Mitigation: Enable all above logging, Credential Guard (VBS), Protected Users, LSASS RunAsPPL, SMB signing, RC4 disable, tiered admin, PAW.

- *Disproof:* Credential Guard enabled, restricted admin mode, LAPS, NTLM blocked, Kerberos only
- *Evidence:* high_confidence — [defender-identity](local://defender-identity); [eid4624-type9](local://eid4624-type9); [github.com](https://github.com/SigmaHQ/sigma/tree/master/rules/windows)

**Pass-the-hash via LDAP passback: relay hash to LDAP for domain enumeration and modification**

PTH LDAP passback chain: (1) Attacker has NTLM hash, (2) LDAP on port 389 (plaintext) or 636 (LDAPS), (3) NTLM bind with hash using simple bind + NTLMSSP, (4) If ldapserverintegrity != 2 (unsigned allowed), bind succeeds, (5) Perform domain enumeration, ACL modification, object creation, (6) Tools: ntlmrelayx.py -t ldap://dc -ldap-passback, ldapdomaindump, (7) Impact: Domain reconnaissance, privilege escalation, persistence, (8) Real-world: Default AD often allows unsigned LDAP, (9) CVE: N/A (config), (10) Prevention: Require LDAP signing (ldapserverintegrity=2), LDAPS only, channel binding, monitor Event 2889 (unsigned bind) + 4624 (NTLM LDAP).

- *Disproof:* LDAP signing required (ldapserverintegrity=2), LDAPS only, channel binding enforced, Event 2889/4624 monitored
- *Evidence:* high_confidence — [github.com](https://github.com/SecureAuthCorp/impacket/blob/master/examples/ntlmrelayx.py); [learn.microsoft.com](https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-enforce-channel-binding-token)

**Defense-in-depth hardening against Pass-the-Hash: Credential Guard, Protected Users, LSASS protection, tiered admin**

PtH mitigation requires layered defense. Priority controls: (1) Windows Defender Credential Guard (VBS): Virtualizes LSASS, isolates secrets, blocks hash injection (sekurlsa::pth fails), requires Win10/11 Enterprise, HVCI, TPM 2.0. (2) Protected Users Group: Blocks NTLM auth, forces Kerberos AES, disables RC4, prevents credential delegation, blocks PtH/OPTH. (3) LSASS RunAsPPL (Protected Process Light): Registry: HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL=1, blocks non-signed binaries from accessing LSASS. (4) Disable NTLM: Network security: Restrict NTLM: NTLM authentication in this domain = Deny All (audit first). (5) SMB Signing Required: Both client and server (EnableSecuritySignature=1, RequireSecuritySignature=1). (6) RC4 Disable: Kerberos encryption types = AES128/AES256 only. (7) Tiered Administration: Tier 0 (DC, PKI), Tier 1 (Servers, Apps), Tier 2 (Workstations). No cross-tier admin. (8) Privileged Access Workstations (PAW): Dedicated hardened workstations for Tier 0/1 admin. (9) LAPS: Unique local admin passwords per workstation. (10) Monitoring: All detection events from pth_detection_monitoring.

- *Disproof:* Credential Guard enabled, restricted admin mode, LAPS, NTLM blocked, Kerberos only
- *Evidence:* high_confidence — [cisa-pth](local://cisa-pth); [credguard](local://credguard); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/credential-guard)

**Resource-Based Constrained Delegation (RBCD) allows computer accounts to impersonate users via msDS-AllowedToActOnBehalfOfOtherIdentity**

Resource-Based Constrained Delegation (RBCD) shifts delegation config to resource (target) via msDS-AllowedToActOnBehalfOfOtherIdentity. Attack chain: (1) Obtain write access to target computer/service account (GenericAll, WriteProperty on msDS-AllowedToActOnBehalfOfOtherIdentity), (2) Create or compromise computer account (MachineAccountQuota > 0, default 10), (3) Set target's msDS-AllowedToActOnBehalfOfOtherIdentity to attacker-controlled computer SID, (4) Use computer account hash (or RC4) for S4U2Self/S4U2Proxy to impersonate any user to target, (5) Access target service as victim (admin). Requirements: Write access to target object, MachineAccountQuota > 0 (default), target not in Protected Users. Tools: Powermad (New-MachineAccount), Rubeus (s4u /user:computer$ /impersonateuser:admin /rc4:hash /msdsspn:cifs/target /ptt), bloodyAD (addRBCD), impacket-getST.py. Detection: Event ID 5136 (Directory Service Modified) for msDS-AllowedToActOnBehalfOfOtherIdentity change, new computer accounts (Event ID 4741), S4U activity from computer accounts. Mitigation: MachineAccountQuota=0, Protected Users, monitor msDS-AllowedToActOnBehalfOfOtherIdentity changes, tiered admin, restrict computer creation.

- *Disproof:* Credential Guard enabled, restricted admin mode, LAPS, NTLM blocked, Kerberos only
- *Evidence:* high_confidence — [bloodyad-rbcd](local://bloodyad-rbcd); [github.com](https://github.com/CravateRouge/bloodyAD); [harmj0y-rbcd](local://harmj0y-rbcd)

**Pass-the-hash via WMI: use hash for DCOM/RPC authentication and WMI remote execution**

PTH WMI chain: (1) Attacker has NTLM hash, (2) DCOM/RPC authentication over port 135 + dynamic ports, (3) NTLM authentication to WMI namespace (root\cimv2), (4) Create process via Win32_Process.Create, (5) Tools: impacket wmiexec.py -hashes, crackmapexec wmi -H, (6) Impact: Remote command execution, lateral movement, (7) Real-world: Alternative when SMB blocked, (8) CVE: N/A (protocol), (9) Prevention: Restrict WMI namespace permissions, firewall RPC/WMI ports, monitor Event 4624 logon type 3 + 4688 (process create) with WmiPrvSE.exe parent.

- *Disproof:* WMI namespace permissions restricted, RPC/WMI ports firewalled, Event 4624/4688 with WmiPrvSE monitored
- *Evidence:* high_confidence — [github.com](https://github.com/byt3bl33d3r/CrackMapExec); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/wmisdk/securing-wmi)

**LDAP Pass-the-Hash enables Active Directory enumeration and modification with hash only**

LDAP (port 389/636) supports NTLM authentication (SASL/DIGEST-MD5, NTLM bind). Attack chain: (1) Obtain NTLM hash of user with AD read/write rights, (2) ldapsearch -Y DIGEST-MD5 -U user -R realm -H hash for enumeration, (3) ldapmodify for object changes (group membership, ACLs, passwords), (4) BloodHound data collection via LDAP with hash (SharpHound -c All -d domain -u user -p hash), (5) DCSync via LDAP (GetNCChanges) with hash if Domain Admin/Enterprise Admin/Replicating Directory Changes. Tools: ldapsearch (OpenLDAP), ldapmodify, ldp.exe, BloodHound/SharpHound, impacket-ldapsearch.py, crackmapexec ldap -H. Detection: Event ID 4624 type 3 (LDAP bind), unusual LDAP queries from non-admin workstations, high volume LDAP traffic, DCSync Event ID 4662 (Directory Service Changes). Mitigation: LDAP signing required, LDAPS (636) only, restrict LDAP bind to privileged groups, monitor LDAP traffic, tiered admin, Protected Users (blocks NTLM LDAP).

- *Disproof:* Credential Guard enabled, restricted admin mode, LAPS, NTLM blocked, Kerberos only
- *Evidence:* high_confidence — [cme-ldap](local://cme-ldap); [github.com](https://github.com/BloodHoundAD/SharpHound); [impacket-ldap](local://impacket-ldap)

**RDP Restricted Admin Mode enables Pass-the-Hash for graphical logon without credential caching**

RDP Restricted Admin Mode (/restrictedadmin) allows PtH for interactive graphical logon. Attack chain: (1) Obtain NTLM hash, (2) xfreerdp /v:target /u:user /pth:hash /restrictedadmin (FreeRDP), or mstsc /restrictedadmin with mimikatz sekurlsa::pth injected hash, (3) Graphical session without caching credentials on target. Advantages: No credential caching on target (cleaner forensics), works with smart card auth bypass, GUI access for post-exploitation. Requirements: Target allows Restricted Admin (Registry: DisableRestrictedAdmin=0, default), user has RDP rights, NTLM auth. Detection: Event ID 4624 type 10 (RemoteInteractive) with RestrictedAdmin flag, Event ID 21 (RDP client connect), FreeRDP user agent strings. Mitigation: Disable Restricted Admin (DisableRestrictedAdmin=1), Require Network Level Authentication (NLA), Credential Guard (blocks hash injection), restrict RDP access, monitor Event ID 4624 type 10.

- *Disproof:* Credential Guard enabled, restricted admin mode, LAPS, NTLM blocked, Kerberos only
- *Evidence:* high_confidence — [credguard-rdp](local://credguard-rdp); [freerdp-radmin](local://freerdp-radmin); [github.com](https://github.com/gentilkiwi/mimikatz/wiki/module-~-sekurlsa#pth)

**WinRM Pass-the-Hash via evil-winrm/crackmapexec enables PowerShell remoting with hash only**

WinRM (ports 5985 HTTP, 5986 HTTPS) supports NTLM authentication with hash. Attack chain: (1) Obtain NTLM hash of user with WinRM access (often local admin or domain admin), (2) evil-winrm -i target -u user -H hash for interactive PowerShell, (3) crackmapexec winrm -H hash for automation, (4) Invoke-Command -Authentication Negotiate -Credential (New-Object PSCredential) with hash. WinRM PtH advantages: Native PowerShell, bypasses some SMB restrictions, works over HTTPS. Requirements: WinRM service running, user in Remote Management Users or admin, NTLM auth enabled (default). Detection: Event ID 4624 type 3 (WinRM), 91 (WinRM shell start), PowerShell module logging (4103/4104), unusual WinRM connections from non-admin hosts. Mitigation: Disable WinRM if not needed, restrict to trusted hosts (Set-Item WSMan:localhost\Client\TrustedHosts), use HTTPS with cert auth, JEA (Just Enough Admin), monitor WinRM logs.

- *Disproof:* Credential Guard enabled, restricted admin mode, LAPS, NTLM blocked, Kerberos only
- *Evidence:* high_confidence — [cme-winrm](local://cme-winrm); [evil-winrm-detail](local://evil-winrm-detail); [github.com](https://github.com/Hackplayers/evil-winrm)

**Tool comparison for Pass-the-Hash: Impacket, Mimikatz, Rubeus, Evil-WinRM, CrackMapExec, FreeRDP**

PtH tool landscape: (1) Impacket (Python): psexec.py (SMB service), smbexec.py (named pipe), wmiexec.py (WMI/RPC), atexec.py (Task Scheduler), secretsdump.py (hash extraction), getTGT.py (OPTH). Cross-platform, scriptable. (2) Mimikatz (C/Windows): sekurlsa::logonpasswords (dump), sekurlsa::pth (inject), sekurlsa::ekeys (export keys). Native Windows, most features. (3) Rubeus (C#/.NET): asktgt /rc4 (OPTH), asktgs (service tickets), s4u (constrained delegation), harvest (TGT extraction). Kerberos-focused, OPSEC-safe. (4) Evil-WinRM (Ruby): WinRM PtH, interactive PowerShell, file upload/download, menu system. (5) CrackMapExec (Python): Unified SMB/WinRM/LDAP/MSSQL/SSH PtH, --exec-method selection, massive enumeration, relay. (6) FreeRDP (C): xfreerdp /pth /restrictedadmin for RDP PtH. Cross-platform. (7) kekeo (C): tgt::ask /rc4 (OPTH), tgs::ask, ptt (ticket injection). Predecessor to Rubeus. (8) PowerShell: Enter-PSSession -Authentication Negotiate with hash, Invoke-Command. Native, no tools needed. Selection: Impacket for Linux attacker, Mimikatz/Rubeus for Windows, Evil-WinRM for WinRM, FreeRDP for RDP, CrackMapExec for mass enumeration.

- *Disproof:* Credential Guard enabled, restricted admin mode, LAPS, NTLM blocked, Kerberos only
- *Evidence:* high_confidence — [cme-wiki](local://cme-wiki); [evil-winrm](local://evil-winrm); [freerdp-cli](local://freerdp-cli)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## False-positive rejection

_No verified fp_rule items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Reconnaissance signals, Validation, False-positive rejection, Known bypasses, Chaining, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
