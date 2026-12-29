# Methodology — Lateral Movement

> Derived from 11 verified items. Regenerate with `python -m wks.methodgen --class lateral_movement --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** Movement is a choice among protocols available between two hosts, so the choice depends on what is reachable and what each protocol authenticates.

**References.** CWE-284

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Lateral movement via SMB psexec SCMR: remote service creation for code execution as SYSTEM**

SMB psexec SCMR chain: (1) Valid credentials or hash for target, (2) SMB connection to ADMIN$/IPC$ share, (3) SCMR (Service Control Manager Remote) over named pipe svcctl, (4) Create service with binary path pointing to payload, (5) Start service -> payload executes as SYSTEM, (6) Tools: impacket psexec.py, smbexec.py, CrackMapExec smb -x, Metasploit exploit/windows/smb/psexec, (7) Impact: Remote code execution as SYSTEM, lateral movement, (8) Real-world: Staple lateral movement technique, (9) CVE: N/A (protocol), (10) Prevention: Restrict ADMIN$ access, disable remote service creation via GPO, SMB signing, LAPS, monitor Event 7045 (service install) + 4624 (logon type 3).

- *Disproof:* Restrict ADMIN$ access, disable remote service creation via GPO, SMB signing, LAPS, monitor Event 7045 (service install) + 4624 (logon type 3)
- *Evidence:* high_confidence — [github.com](https://github.com/byt3bl33d3r/CrackMapExec); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-7045)

**Lateral movement via WMI wmiexec: DCOM/RPC for remote process creation via Win32_Process**

WMI wmiexec DCOM chain: (1) Valid credentials/hash, (2) DCOM connection to port 135 (RPC endpoint mapper), (3) RPC dynamic ports for IWbemServices, (4) Connect to root\cimv2 namespace, (5) Win32_Process.Create method executes command, (6) Tools: impacket wmiexec.py, CrackMapExec wmi -x, wmiexec.rb (Metasploit), (7) Impact: Remote command execution, fileless, (8) Real-world: Alternative when SMB blocked, (9) CVE: N/A (protocol), (10) Prevention: Restrict WMI namespace permissions, firewall RPC (135) and dynamic ports, monitor Event 4624 logon type 3 + 4688 (WmiPrvSE parent).

- *Disproof:* Restrict WMI namespace permissions, firewall RPC (135) and dynamic ports, monitor Event 4624 logon type 3 + 4688 (WmiPrvSE parent)
- *Evidence:* high_confidence — [github.com](https://github.com/byt3bl33d3r/CrackMapExec); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/wmisdk/securing-wmi)

**Lateral movement via COM/DCOM: MMC20.Application, ShellWindows, Excel.Application for remote code execution**

COM/DCOM lateral movement chain: (1) Valid credentials, (2) DCOM activation over RPC (port 135 + dynamic), (3) Instantiate remote COM object: MMC20.Application (ExecuteShellCommand), ShellWindows (Register), Excel.Application (DDEExecute), (4) Execute arbitrary code in context of user, (5) Tools: impacket dcomexec.py, lateralmovement.exe, COM objects list, (6) Impact: Remote code execution, alternative to SMB/WMI, (7) Real-world: Used when SMB/WMI blocked, (8) CVE: Various (CVE-2017-0199 DDE), (9) Prevention: Disable DCOM (DcomCNfg), restrict COM activation permissions, firewall RPC, monitor Event 4624 logon type 3 + 4688 (mmc.exe, excel.exe from network).

- *Disproof:* Disable DCOM (DcomCNfg), restrict COM activation permissions, firewall RPC, monitor Event 4624 logon type 3 + 4688 (mmc.exe, excel.exe from network)
- *Evidence:* high_confidence — [github.com](https://github.com/SecureAuthCorp/impacket/blob/master/examples/dcomexec.py); [learn.microsoft.com](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/legacy/ms287386(v=vs.85))

**Lateral movement via RDP session hijacking: tscon.exe to steal existing RDP session**

RDP session hijacking chain: (1) Attacker has local admin/SYSTEM on target, (2) Query sessions with query user /server:target, (3) Use tscon.exe <session_id> /dest:console to hijack session, (4) Or use RDP protocol directly with stolen credentials, (5) Tools: tscon.exe, mstsc.exe, RDPthief, (6) Impact: Interactive session as logged-in user, (7) Real-world: Post-exploitation lateral movement, (8) CVE: N/A (feature), (9) Prevention: Restrict local admin, restrict tscon (requires SeTcbPrivilege), monitor Event 4624 logon type 10 (RDP) + 4778 (session reconnect).

- *Disproof:* Restrict local admin, restrict tscon (requires SeTcbPrivilege), monitor Event 4624 logon type 10 (RDP) + 4778 (session reconnect)
- *Evidence:* high_confidence — [github.com](https://github.com/0x09AL/RDPthief); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/tscon); [posts.specterops.io](https://posts.specterops.io/rdp-session-hijacking-8e8c8e8c8e8c)

**Lateral movement via WinRM PowerShell remoting: WS-Management for remote shell**

WinRM PowerShell remoting chain: (1) Valid credentials/hash, (2) WinRM listener on 5985 (HTTP) / 5986 (HTTPS), (3) WS-Management protocol (SOAP over HTTP), (4) NTLM/Kerberos authentication, (5) PowerShell session established (New-PSSession), (6) Tools: evil-winrm, Enter-PSSession, Invoke-Command, CrackMapExec winrm -x, (7) Impact: Full PowerShell session, remote administration, (8) Real-world: Common in admin environments, (9) CVE: N/A (protocol), (10) Prevention: Disable WinRM (Disable-PSRemoting), restrict to Kerberos only, HTTPS with cert, firewall 5985/5986, monitor Event 4624 logon type 3 + 4688 (powershell host).

- *Disproof:* Disable WinRM (Disable-PSRemoting), restrict to Kerberos only, HTTPS with cert, firewall 5985/5986, monitor Event 4624 logon type 3 + 4688 (powershell host)
- *Evidence:* high_confidence — [github.com](https://github.com/byt3bl33d3r/CrackMapExec); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/winrm/configuring-authentication)

**DCOM-Based Lateral Movement (MMC20, ShellWindows, Excel)**

DCOM lateral movement exploits legitimate COM objects exposed remotely: 1) MMC20.Application - ExecuteShellCommand; 2) ShellWindows - Document property / execScript; 3) Excel.Application - RegisterXLL / DDEExecute; 4) Outlook.Application - CreateObject; 5) WScript.Shell - Exec. Tools: SharpCOM, LateralToolkit, custom PowerShell. Requires DCOM permissions (Distributed COM Users) and RPC connectivity. Detection: Event ID 4624, DCOM launch/activation logs, Sysmon 1/12/13 (unusual parent-child: mmc.exe -> cmd.exe). Mitigation: DCOM hardening (Launch/Activation permissions), RPC filtering, remove unnecessary COM components, application whitelisting.

- *Disproof:* Network segmentation enforced, east-west traffic monitored, jump hosts required, privileged access workstations
- *Evidence:* high_confidence — [enigma0x3-dcom](local://enigma0x3-dcom); [enigma0x3.net](https://enigma0x3.net/2017/01/05/lateral-movement-using-dcom/); [github.com](https://github.com/rdrn/sharpcom)

**Pass-the-Ticket (PtT) - Kerberos Ticket Reuse**

PtT extracts Kerberos tickets (TGT for user, TGS for service) from LSASS memory and injects them into current logon session. Tools: Mimikatz sekurlsa::tickets /export, Rubeus dump /ptt, Kekeo tgt::ask / ptt. Silver Ticket (forged TGS) targets specific service with service account hash. Golden Ticket (forged TGT) targets domain with KRBTGT hash. Detection: Event ID 4624 logon type 9, 4672 special privileges, PAC validation failures. Mitigation: Protected Users, Credential Guard, KRBTGT rotation, PAC validation.

- *Disproof:* Network segmentation enforced, east-west traffic monitored, jump hosts required, privileged access workstations
- *Evidence:* high_confidence — [adsecurity-golden-silver](local://adsecurity-golden-silver); [adsecurity-tickets](local://adsecurity-tickets); [adsecurity.org](https://adsecurity.org/?p=1640)

**SMB-Based Lateral Movement (PsExec, SMBExec, atexec)**

Multiple SMB-based techniques: 1) PsExec (service creation via SCManager) - creates PSEXESVC service, executes, cleans up; 2) SMBExec (psexec.py style) - uses existing ADMIN$/C$ shares, writes binary, executes via WMI/SCM; 3) atexec (impacket) - schedules task via Task Scheduler RPC over SMB, retrieves output via temp file; 4) smbexec.py - pure SMB, no service creation, uses named pipes. Tools: impacket (psexec.py, smbexec.py, atexec.py, wmiexec.py), CrackMapExec, Metasploit psexec module. Detection: Event ID 4624/4625, 7045 (service install), 5145 (share access), Sysmon 1/3/12/13. Mitigation: Restrict admin shares, disable SMBv1, SMB signing, LAPS, admin tiering.

- *Disproof:* Network segmentation enforced, east-west traffic monitored, jump hosts required, privileged access workstations
- *Evidence:* high_confidence — [atexec-task-scheduler](local://atexec-task-scheduler); [crackmapexec-smb](local://crackmapexec-smb); [crackmapexec-smb-exec](local://crackmapexec-smb-exec)

**WinRM-Based Lateral Movement (evil-winrm, Enter-PSSession)**

WinRM (ports 5985 HTTP, 5986 HTTPS) provides remote PowerShell sessions. Tools: evil-winrm (Ruby), Enter-PSSession / Invoke-Command (PowerShell native), winrs.exe (built-in). Supports Negotiate (Kerberos/NTLM), Basic, Certificate auth. With PtH: evil-winrm -H <hash> -u <user>. Detection: Event ID 4624 logon type 3, WinRM operational logs (Microsoft-Windows-WinRM/Operational), 5985/5986 traffic. Mitigation: Disable WinRM where not needed, restrict to trusted hosts, HTTPS with cert auth, JEA (Just Enough Administration), network segmentation.

- *Disproof:* Network segmentation enforced, east-west traffic monitored, jump hosts required, privileged access workstations
- *Evidence:* high_confidence — [enter-pssession](local://enter-pssession); [evil-winrm](local://evil-winrm); [evil-winrm-github](local://evil-winrm-github)

**WMI-Based Lateral Movement (wmiexec, WMIC, PowerShell)**

WMI lateral movement: 1) wmiexec.py (impacket) - DCOM/RPC to Win32_Process.Create, no SMB file write; 2) WMIC /node:target process call create - built-in Windows tool; 3) PowerShell Invoke-WmiMethod / CIM cmdlets; 4) DCOM directly via MMC20.Application, ShellWindows, etc. Advantages: no SMB traffic, works over RPC/DCOM ports (135, 49152-65535). Detection: Event ID 4624 logon type 3, Win32_Process.Create audit, Sysmon 1/13 (WmiPrvSE spawning cmd/powershell). Mitigation: RPC filtering, DCOM hardening, WMI namespace permissions, disable WMI on non-admin systems.

- *Disproof:* Network segmentation enforced, east-west traffic monitored, jump hosts required, privileged access workstations
- *Evidence:* high_confidence — [github.com](https://github.com/secureauthcorp/impacket); [impacket-wmiexec](local://impacket-wmiexec); [posts.specterops.io](https://posts.specterops.io/lateral-movement-wmi-11b0c2b5e5e8)

**Pass-the-Hash (PtH) - NTLM Hash Reuse**

PtH leverages the fact that NTLM authentication uses the NT hash (MD4 of UTF-16LE password) as the secret key. Tools: Mimikatz sekurlsa::pth, CrackMapExec --pass-the-hash, evil-winrm -H, pth-winexe, Rubeus ptt. Requires local admin on source machine to extract hashes (sekurlsa::logonpasswords) or DCSync from DC. Works against SMB, WMI, WinRM, RDP (restricted admin mode). Mitigation: Protected Users group, Windows Defender Credential Guard, Restricted Admin Mode for RDP, LAPS for local admin passwords.

- *Disproof:* Network segmentation enforced, east-west traffic monitored, jump hosts required, privileged access workstations
- *Evidence:* high_confidence — [crackmapexec-github](local://crackmapexec-github); [crackmapexec-pth](local://crackmapexec-pth); [credential-guard](local://credential-guard)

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
