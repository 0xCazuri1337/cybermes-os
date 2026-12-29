<!-- GENERATED from db/wks.db — do not edit -->
# Lateral Movement

> surface: `net` · CWE: CWE-284 · OWASP: —
> maturity: **researching** — 11 items, 11 supported, 0 FP rules, 0 chains

Movement is a choice among protocols available between two hosts, so the choice depends on what is reachable and what each protocol authenticates.

**Aliases:** lateral movement, move laterally, pivot, pivoting, east west movement, internal movement

## Technique

- **Lateral movement via SMB psexec SCMR: remote service creation for code execution as SYSTEM**  
  `high_confidence` · score 0.8625 · disproved by: Restrict ADMIN$ access, disable remote service creation via GPO, SMB signing, LAPS, monitor Event 7045 (service install) + 4624 (logon type 3)
  sources: <https://github.com/SecureAuthCorp/impacket/blob/master/examples/psexec.py> · <https://github.com/byt3bl33d3r/CrackMapExec> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/0d7f8b8c-8e8c-8e8c-8e8c-8e8c8e8c8e8c> · <https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-7045>
- **Lateral movement via WMI wmiexec: DCOM/RPC for remote process creation via Win32_Process**  
  `high_confidence` · score 0.8625 · disproved by: Restrict WMI namespace permissions, firewall RPC (135) and dynamic ports, monitor Event 4624 logon type 3 + 4688 (WmiPrvSE parent)
  sources: <https://github.com/SecureAuthCorp/impacket/blob/master/examples/wmiexec.py> · <https://github.com/byt3bl33d3r/CrackMapExec> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/rpc-port-range-configuration> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688> · <https://learn.microsoft.com/en-us/windows/win32/wmisdk/securing-wmi>
- **Lateral movement via COM/DCOM: MMC20.Application, ShellWindows, Excel.Application for remote code execution**  
  `high_confidence` · score 0.835 · disproved by: Disable DCOM (DcomCNfg), restrict COM activation permissions, firewall RPC, monitor Event 4624 logon type 3 + 4688 (mmc.exe, excel.exe from network)
  sources: <https://github.com/SecureAuthCorp/impacket/blob/master/examples/dcomexec.py> · <https://learn.microsoft.com/en-us/office/vba/api/excel.application> · <https://learn.microsoft.com/en-us/previous-versions/windows/desktop/legacy/ms287386(v=vs.85)> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/network-security-require-message-signing> · <https://learn.microsoft.com/en-us/windows/win32/shell/shellwindows>
- **Lateral movement via RDP session hijacking: tscon.exe to steal existing RDP session**  
  `high_confidence` · score 0.835 · disproved by: Restrict local admin, restrict tscon (requires SeTcbPrivilege), monitor Event 4624 logon type 10 (RDP) + 4778 (session reconnect)
  sources: <https://github.com/0x09AL/RDPthief> · <https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/tscon> · <https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/clients/remote-desktop-allow-access> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4778> · <https://posts.specterops.io/rdp-session-hijacking-8e8c8e8c8e8c>
- **Lateral movement via WinRM PowerShell remoting: WS-Management for remote shell**  
  `high_confidence` · score 0.835 · disproved by: Disable WinRM (Disable-PSRemoting), restrict to Kerberos only, HTTPS with cert, firewall 5985/5986, monitor Event 4624 logon type 3 + 4688 (powershell host)
  sources: <https://github.com/Hackplayers/evil-winrm> · <https://github.com/byt3bl33d3r/CrackMapExec> · <https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/enable-psremoting> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624> · <https://learn.microsoft.com/en-us/windows/win32/winrm/configuring-authentication>
- **DCOM-Based Lateral Movement (MMC20, ShellWindows, Excel)**  
  `high_confidence` · score 0.799 · disproved by: Network segmentation enforced, east-west traffic monitored, jump hosts required, privileged access workstations
  sources: <https://enigma0x3.net/2017/01/05/lateral-movement-using-dcom/> · <https://github.com/rdrn/sharpcom> · <local://enigma0x3-dcom> · <local://mmc20-application> · <local://ms-dcom-hardening> · <local://sharpcom> · <local://sharpcom-github> · <local://shellwindows> · <local://sysmon-dcom-detection> · <local://tool_output>
- **Pass-the-Ticket (PtT) - Kerberos Ticket Reuse**  
  `high_confidence` · score 0.799 · disproved by: Network segmentation enforced, east-west traffic monitored, jump hosts required, privileged access workstations
  sources: <https://adsecurity.org/?p=1640> · <https://github.com/GhostPack/Rubeus> · <local://adsecurity-golden-silver> · <local://adsecurity-tickets> · <local://kekeo> · <local://mimikatz-tickets> · <local://pac-validation> · <local://rubeus-github> · <local://rubeus-ptt> · <local://tool_output>
- **SMB-Based Lateral Movement (PsExec, SMBExec, atexec)**  
  `high_confidence` · score 0.799 · disproved by: Network segmentation enforced, east-west traffic monitored, jump hosts required, privileged access workstations
  sources: <https://github.com/byt3bl33d3r/CrackMapExec> · <https://github.com/secureauthcorp/impacket> · <local://atexec-task-scheduler> · <local://crackmapexec-smb> · <local://crackmapexec-smb-exec> · <local://impacket-github> · <local://impacket-smb-exec> · <local://smb-exec-comparison> · <local://smb-signing> · <local://sysmon-smb-detection> · <local://tool_output>
- **WinRM-Based Lateral Movement (evil-winrm, Enter-PSSession)**  
  `high_confidence` · score 0.799 · disproved by: Network segmentation enforced, east-west traffic monitored, jump hosts required, privileged access workstations
  sources: <https://github.com/Hackplayers/evil-winrm> · <https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/enter-pssession> · <local://enter-pssession> · <local://evil-winrm> · <local://evil-winrm-github> · <local://evil-winrm-pth> · <local://jea-mitigation> · <local://powershell-enter-pssession> · <local://tool_output> · <local://winrm-hardening> · <local://winrm-logs>
- **WMI-Based Lateral Movement (wmiexec, WMIC, PowerShell)**  
  `high_confidence` · score 0.799 · disproved by: Network segmentation enforced, east-west traffic monitored, jump hosts required, privileged access workstations
  sources: <https://github.com/secureauthcorp/impacket> · <https://posts.specterops.io/lateral-movement-wmi-11b0c2b5e5e8> · <local://impacket-wmiexec> · <local://powershell-wmi> · <local://specterops-wmi> · <local://specterops-wmi-lateral> · <local://sysmon-wmi-detection> · <local://tool_output> · <local://wmic-builtin> · <local://wmic-powershell-wmi>
- **Pass-the-Hash (PtH) - NTLM Hash Reuse**  
  `high_confidence` · score 0.7535 · disproved by: Network segmentation enforced, east-west traffic monitored, jump hosts required, privileged access workstations
  sources: <https://github.com/byt3bl33d3r/CrackMapExec> · <https://github.com/gentilkiwi/mimikatz> · <local://crackmapexec-github> · <local://crackmapexec-pth> · <local://credential-guard> · <local://evil-winrm-pth> · <local://mimikatz-github> · <local://mimikatz-pth> · <local://protected-users> · <local://rubeus-github> · <local://tool_output>

## Known gaps

Not yet satisfied: `items`, `fp_rules`, `chain`, `skill`
