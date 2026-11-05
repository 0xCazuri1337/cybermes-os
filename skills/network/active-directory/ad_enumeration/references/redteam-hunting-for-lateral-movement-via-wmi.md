---
name: hunting-for-lateral-movement-via-wmi
description: Detects WMI-based lateral movement (e.g. wmic process call create,
  Win32_Process.Create()) by analyzing Windows Event ID 4688 and Sysmon Event ID 1 for
  WmiPrvSE.exe spawning suspicious child processes like cmd.exe or powershell.exe, plus
  WMI-Activity/Operational events 5857/5860/5861 for subscription-based persistence. Use
  when hunting for remote code execution via WMI or investigating lateral movement across
  Windows hosts.
domain: cybersecurity
subdomain: threat-hunting
tags:
- threat-hunting
- lateral-movement
- wmi
- sysmon
- mitre-attack
- process-creation
version: '1.0'
author: mahipal
license: Apache-2.0
nist_csf:
- DE.CM-01
- DE.AE-02
- DE.AE-07
- ID.RA-05
mitre_attack:
- T1046
- T1057
- T1082
- T1083
- T1021
---
# Hunting for Lateral Movement via WMI

## Overview

Windows Management Instrumentation (WMI) is commonly abused for lateral movement via `wmic process call create` or Win32_Process.Create() to execute commands on remote hosts. Detection focuses on identifying WmiPrvSE.exe spawning child processes (cmd.exe, powershell.exe) in Windows Security Event ID 4688 and Sysmon Event ID 1 logs, along with WMI-Activity/Operational events (5857, 5860, 5861) for event subscription persistence.


## When to Use

- When investigating security incidents that require hunting for lateral movement via wmi
- When building detection rules or threat hunting queries for this domain
- When SOC analysts need structured procedures for this analysis type
- When validating security monitoring coverage for related attack techniques

## Prerequisites

- Windows Security Event Logs with Process Creation auditing enabled (Event 4688 with command line)
- Sysmon installed with Event ID 1 (Process Creation) configured
- Python 3.9+ with `python-evtx`, `lxml` libraries
- Understanding of WMI architecture and WmiPrvSE.exe behavior

## Steps

### Step 1: Parse Process Creation Events
Extract Event ID 4688 and Sysmon Event 1 entries from EVTX files.

### Step 2: Detect WmiPrvSE Child Processes
Flag processes where ParentImage/ParentProcessName is WmiPrvSE.exe, indicating remote WMI execution.

### Step 3: Analyze Command Line Patterns
Identify suspicious command lines matching WMI lateral movement patterns (cmd.exe /q /c, output redirection to admin$ share).

### Step 4: Check WMI Event Subscriptions
Parse WMI-Activity/Operational log for event consumer creation indicating persistence.

## Expected Output

JSON report with WMI-spawned processes, suspicious command lines, WMI event subscription alerts, and timeline of lateral movement activity.


## Skill Improvement Loop — Detection Engineering Addendum

### Prerequisites
- Windows Security log with process creation auditing: `Audit Process Creation` success + `Include command line in process creation events` (`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit\ProcessCreationIncludeCmdLine_Enabled = 1`).
- Sysmon configured for Event ID 1 (process creation) and Event IDs 19/20/21 (WmiEventFilter / WmiEventConsumer / FilterToConsumerBinding).
- Microsoft-Windows-WMI-Activity/Operational log enabled: `wevtutil sl Microsoft-Windows-WMI-Activity/Operational /e:true`.
- Network telemetry: RPC/DCOM to port 135 + dynamic high ports, SMB 445 (wmiexec output retrieval), 4624 type 3 + 4672 on destination.
- Baseline inventory of legitimate WMI consumers (SCCM/CCM, monitoring agents, RMM, HPWBEM) before tuning.
- Tooling: python-evtx + lxml, EvtxECmd, Sigma/KQL/SPL, PowerShell.

### Signals (where to look)
- Process lineage: `WmiPrvSE.exe` spawning `cmd.exe`, `powershell.exe`, `pwsh.exe`, `mshta.exe`, `cscript.exe`/`wscript.exe`, `regsvr32.exe`, `rundll32.exe`, `certutil.exe`, `bitsadmin.exe`, `msbuild.exe`.
- wmiexec signature: `cmd.exe /Q /c <cmd> 1> \\127.0.0.1\ADMIN$\__<epoch> 2>&1`.
- WMI-Activity/Operational: 5857 (provider loaded), 5858 (provider failure), 5860 (temporary consumer), 5861 (permanent binding — primary persistence indicator).
- Sysmon 19/20/21: filter / consumer / binding creation (T1546.003).
- Network: incoming RPC to svchost (Winmgmt) on 135 from remote IP, followed by SMB 445 to ADMIN$.
- Auth: 4624 type 3 + 4672 on destination; 4648 on source with explicit credentials.
- Forensic: leftover `C:\Windows\__<epoch>` files; Prefetch for wmic.exe/powershell.exe; MOF compilation via mofcomp.exe.

### Techniques
- `wmic /node:<target> process call create "cmd /c ..."`
- PowerShell `Invoke-WmiMethod -Class Win32_Process -Name Create` / `Invoke-CimMethod`
- Impacket `wmiexec.py` (DCOM/RPC 135 + SMB output channel; semi-interactive shell)
- NetExec (nxc) wmiexec module; Cobalt Strike `jump wmi` / `remote-exec wmi`
- WMI event subscription persistence: CommandLineEventConsumer, ActiveScriptEventConsumer bound via __EventFilter + __FilterToConsumerBinding (T1546.003)
- wmiexec `-nooutput` variant (no file artifact; process lineage only)
- Remote WMI over WinRM (different transport/port — distinguish from DCOM/RPC)

### Validation bar
- Correlate destination process creation with a 4624 type 3 logon from the same remote IP within a short window (Elastic sequences RPC 135 -> WmiPrvSE child within 20s).
- Match command-line regex: `cmd\.exe\s+/[qQ]\s+/[cC]` and `\\127\.0\.0\.1\\admin\$\\__\d+`.
- Hunt leftover output files: `Get-ChildItem C:\Windows\__*` and Prefetch artifacts.
- Enumerate live subscriptions: `Get-WmiObject -Namespace root\subscription -Class __EventFilter` / `__EventConsumer` / `__FilterToConsumerBinding`.
- Confirm integrity/user: exclude System integrity and S-1-5-18/19/20 only where Sysmon is not the source.
- Build timeline: source invocation -> destination logon -> WmiPrvSE child -> cleanup (or leftover file).

### False-positive rules
- SCCM/CCM: Ccm32BitLauncher.exe, csc.exe under C:\Windows\Microsoft.NET\Framework*.
- HPWBEM: hpsum_swdiscovery.exe.
- Vulnerability scanners (Nessus) and RMM/patch agents using WMI locally.
- Legitimate management endpoints where WMI is expected — tune thresholds per asset role.
- msiexec.exe with REBOOT=ReallySuppress; appcmd.exe uninstall; powercfg.exe; mofcomp.exe for legitimate MOF.
- System-integrity processes and service accounts (S-1-5-18/19/20) on non-Sysmon sources.
- Local WMI provider host activity (performance counters, some installers) — require remote-logon correlation.

### Edge cases / bypasses
- Event ID collision: native WMI-Activity IDs 19/20 collide with Sysmon 19/20/21. Never alias; use native 5857/5860/5861 under service wmi, and Sysmon 19/20/21 under category wmi_event.
- Sysmon WmiEvent only records filter/consumer/binding creation, not every WMI query.
- Successful wmiexec cleans up its __<epoch> file — absence of the file is not absence of execution.
- Encoded/obfuscated PowerShell delivered via WMI breaks simple string matching.
- Custom output paths and -nooutput defeat the ADMIN$ file indicator.
- High-integrity/System exclusions reduce noise but can mask attacker activity running as SYSTEM.

### Examples with code
Enable logging:
```
wevtutil sl Microsoft-Windows-WMI-Activity/Operational /e:true
auditpol /set /subcategory:"Process Creation" /success:enable
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
```
KQL (Elastic sequence):
```kql
sequence by host.id with maxspan=20s
  [network where process.name:"svchost.exe" and destination.port==135 and source.ip not in ("127.0.0.1","::1")]
  [process where process.parent.name:"WmiPrvSE.exe" and process.name in ("cmd.exe","powershell.exe")]
```
PowerShell hunt:
```powershell
Get-WinEvent -LogName "Microsoft-Windows-WMI-Activity/Operational" | Where-Object {$_.Id -in 5860,5861}
Get-WmiObject -Namespace root\subscription -Class __EventFilter
Get-WmiObject -Namespace root\subscription -Class __EventConsumer
Get-WmiObject -Namespace root\subscription -Class __FilterToConsumerBinding
Get-ChildItem C:\Windows\__* -ErrorAction SilentlyContinue
```
Regex:
```python
r"cmd\.exe\s+/[qQ]\s+/[cC]"
r"\\\\127\.0\.0\.1\\admin\$\\__\d+"
r"wmic\s+.*process\s+call\s+create"
r"Win32_Process.*Create"
```

### Sources
- MITRE ATT&CK T1047 (WMI) & T1546.003 (WMI Event Subscription); DET0086: https://attack.mitre.org/detectionstrategies/DET0086/
- CrowdStrike, "How to Detect and Prevent Impacket's Wmiexec": https://www.crowdstrike.com/en-us/blog/how-to-detect-and-prevent-impackets-wmiexec/
- Elastic Security, "WMI Incoming Lateral Movement" (8.19): https://www.elastic.co/guide/en/security/8.19/wmi-incoming-lateral-movement.html
- Yunolay, "Lateral Movement Detection: SMB, WMI, and WinRM": https://blog.yunolay.com/lateral-movement-detection-smb-wmi-and-winrm/
- Windows Forensics, "Lateral Movement Forensics: RDP, PsExec, WMI and WinRM": https://www.windowsforensics.app/en/blog/lateral-movement-rdp-psexec-winrm
- DecryptionDigest, "Detect WMI Persistence and Lateral Movement: KQL (2026)": https://www.decryptiondigest.com/blog/how-to-detect-wmi-persistence-and-lateral-movement
- Exaforce, "Threat hunting hypothesis examples": https://www.exaforce.com/learning-center/threat-detection-and-response/threat-hunting-hypothesis-examples
- Karib0u/rustinel issues on WMI-Activity event ID aliasing: https://github.com/Karib0u/rustinel/issues/481
- ManageEngine, ransomware lateral spread (WMI): https://www.manageengine.com/log-management/siem-use-cases/threats/ransomware-lateral-spread.html

