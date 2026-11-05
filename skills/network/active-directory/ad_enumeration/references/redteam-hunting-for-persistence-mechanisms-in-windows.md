---
name: hunting-for-persistence-mechanisms-in-windows
description: Systematically hunts for adversary persistence mechanisms across Windows
  endpoints, covering registry Run/RunOnce keys, services, startup folders, scheduled
  tasks, and WMI event subscriptions. Use when performing a broad persistence sweep
  during incident response or building SIEM detections that cover the full range of
  Windows persistence techniques (MITRE T1547).
domain: cybersecurity
subdomain: threat-hunting
tags:
- threat-hunting
- mitre-attack
- persistence
- windows
- registry
- siem
- proactive-detection
version: '1.0'
author: mahipal
license: Apache-2.0
d3fend_techniques:
- Executable Denylisting
- Execution Isolation
- File Metadata Consistency Validation
- Content Format Conversion
- File Content Analysis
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
- T1547
---

# Hunting for Persistence Mechanisms in Windows

## When to Use

- During periodic proactive threat hunts for dormant backdoors
- After an incident to identify all persistence mechanisms an attacker planted
- When investigating unusual services, scheduled tasks, or startup entries
- When threat intel reports describe new persistence techniques in the wild
- During security posture assessments to identify unauthorized persistent software

## Prerequisites

- Sysmon deployed with Event IDs 12/13/14 (Registry), 19/20/21 (WMI), 1 (Process Creation)
- Windows Security Event forwarding for 4697 (Service Install), 4698 (Scheduled Task)
- EDR with registry and file monitoring capabilities
- PowerShell script block logging enabled (Event ID 4104)
- Autoruns or equivalent baseline of legitimate persistent entries

## Workflow

1. **Enumerate Known Persistence Locations**: Build a comprehensive list of Windows persistence points (Run keys, services, scheduled tasks, WMI, startup folder, DLL search order, COM hijacks, AppInit DLLs, Image File Execution Options).
2. **Collect Endpoint Data**: Use EDR, Sysmon, or Velociraptor to collect current persistence artifacts from endpoints across the environment.
3. **Baseline Legitimate Persistence**: Compare collected data against known-good baselines (Autoruns snapshots, GPO-deployed entries, SCCM configurations).
4. **Identify Anomalies**: Flag new, unsigned, or unknown entries in persistence locations that deviate from the baseline.
5. **Investigate Suspicious Entries**: For each anomaly, examine the binary it points to, its digital signature, file hash, and creation timestamp.
6. **Correlate with Process Activity**: Link persistence entries to process execution, network activity, and user login events.
7. **Document and Remediate**: Record findings, remove malicious persistence, and update detection rules.

## Key Concepts

| Concept | Description |
|---------|-------------|
| T1547.001 | Registry Run Keys / Startup Folder |
| T1543.003 | Windows Service (Create or Modify) |
| T1053.005 | Scheduled Task |
| T1546.003 | WMI Event Subscription |
| T1546.015 | Component Object Model (COM) Hijacking |
| T1546.012 | Image File Execution Options Injection |
| T1546.010 | AppInit DLLs |
| T1547.004 | Winlogon Helper DLL |
| T1547.005 | Security Support Provider |
| T1574.001 | DLL Search Order Hijacking |
| TA0003 | Persistence Tactic |
| Autoruns | Sysinternals tool showing persistent entries |

## Tools & Systems

| Tool | Purpose |
|------|---------|
| Sysinternals Autoruns | Comprehensive persistence enumeration |
| Velociraptor | Endpoint-wide persistence artifact collection |
| CrowdStrike Falcon | Real-time persistence monitoring |
| Sysmon | Registry and WMI event monitoring |
| OSQuery | SQL-based persistence queries |
| RECmd | Registry Explorer for forensic analysis |
| Splunk | SIEM correlation of persistence events |

## Common Scenarios

1. **Registry Run Key Backdoor**: Malware adds `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` entry pointing to payload in `%APPDATA%`.
2. **WMI Event Subscription**: Adversary creates WMI consumer/filter pair that executes PowerShell on system boot.
3. **Malicious Service**: Attacker creates Windows service with `sc create` pointing to a backdoor binary.
4. **COM Object Hijack**: Legitimate COM CLSID InprocServer32 path replaced with malicious DLL.
5. **IFEO Debugger Injection**: Image File Execution Options key set with debugger pointing to implant for common utilities.

## Output Format

```
Hunt ID: TH-PERSIST-[DATE]-[SEQ]
Persistence Type: [Registry/Service/Task/WMI/COM/Other]
MITRE Technique: T1547.xxx / T1543.xxx / T1053.xxx
Location: [Full registry key / service name / task path]
Value: [Binary path / command line]
Host(s): [Affected endpoints]
Signed: [Yes/No]
Hash: [SHA256]
Creation Time: [Timestamp]
Risk Level: [Critical/High/Medium/Low]
Verdict: [Malicious/Suspicious/Benign]
```

# Research: Hunting Persistence Mechanisms in Windows (Authoritative)

## Prerequisites

- **Telemetry**: Sysmon (Event IDs 1, 12/13/14, 19/20/21), Windows Security (4624/4688, 4697, 4698/4699/4700/4702, 7045), TaskScheduler/Operational (106, 140, 141, 200, 201), WMI-Activity (5857-5861), PowerShell script-block logging (4104).
- **Baseline**: Clean Autoruns snapshot (`autorunsc.exe -a * -c -h -s -v -vt`) from same image/build; GPO/SCCM-deployed entries; fleet-wide stacking across hosts.
- **Tooling**: Sysinternals Autoruns/Autorunsc, RECmd/Registry Explorer, Velociraptor/OSQuery, EDR with registry + file monitoring, PowerShell AutoRuns module for diffing.
- **Access**: Offline hive analysis capability (RECmd) plus live endpoint collection; ability to resolve active control set via `Select\Current`.
- **Audit policy**: "Audit Other Object Access Events" enabled to capture task XML in 4698.

## Signals

Atomic (high-fidelity, low volume):
- New value written under `CurrentVersion\Run` / `RunOnce` / `Policies\Explorer\Run` by a non-installer process.
- Service install event (7045/4697) with ImagePath in user-writable path or LOLBin.
- Scheduled task creation (4698/106) with action pointing to script interpreter or user path.
- WMI consumer/filter/binding creation (Sysmon 19/20/21).
- Registry writes to `Winlogon\Shell`/`Userinit`/`Notify`, IFEO `Debugger`/`GlobalFlag`, `SilentProcessExit\MonitorProcess`, LSA `Security Packages`/`Authentication Packages`, `AppInit_DLLs`, COM `InprocServer32` (especially HKCU shadowing HKLM), Active Setup `StubPath`, `BootExecute`.
- COM CLSID in HKCU overriding a system CLSID (abandoned/hijacked CLSID).

Behavioral:
- Payload executed by `WmiPrvSE.exe`, `userinit.exe`, `svchost.exe`, or signed LOLBins loading user-path DLLs.
- Unquoted service paths with spaces (T1574.009).
- Referenced binary hash changes without a software-update event.
- Task present in only one of `TaskCache\Tree`, `TaskCache\Tasks`, or on-disk XML (tampering/Tarrask).
- `Tree` subkey missing `SD` value (hidden task).
- Hidden scheduled tasks (`Settings.Hidden = true`).

## Techniques (MITRE ATT&CK TA0003)

| Sub-technique | Mechanism | Location |
|---|---|---|
| T1547.001 | Registry Run Keys / Startup Folder | HKLM/HKCU Run, RunOnce, RunServices, Startup folders, .lnk |
| T1547.002 | Authentication Package | HKLM\SYSTEM\CCS\Control\Lsa |
| T1547.003 | Time Providers | W32Time\TimeProviders |
| T1547.004 | Winlogon Helper DLL | Winlogon\Shell/Userinit/Notify |
| T1547.005 | Security Support Provider | LSA\Security Packages |
| T1547.006 | Kernel Modules/Extensions | Driver loading (Type=1) |
| T1547.009 | Shortcut Modification | .lnk in Startup |
| T1547.010 | Port Monitors | Print\Monitors |
| T1547.012 | Print Processors | Print\Environments |
| T1547.014 | Active Setup | Active Setup\Installed Components\StubPath |
| T1543.003 | Windows Service | CCS\Services\<name> (ImagePath, ServiceDll, Start) |
| T1053.005 | Scheduled Task | System32\Tasks XML + TaskCache\{Tree,Tasks} |
| T1546.002 | Screensaver | .scr in Winlogon |
| T1546.003 | WMI Event Subscription | root\subscription (__EventFilter/Consumer/Binding) |
| T1546.007 | Netsh Helper DLL | netsh helpers |
| T1546.008 | Accessibility Features | sethc/utilman/narrator IFEO hijack |
| T1546.010 | AppInit DLLs | Windows\AppInit_DLLs |
| T1546.011 | Application Shimming | AppCompatFlags\Custom |
| T1546.012 | IFEO Injection | IFEO\<exe>\Debugger/GlobalFlag |
| T1546.013 | PowerShell Profile | $PROFILE paths |
| T1546.015 | COM Hijacking | HKCU\Software\Classes\CLSID shadowing HKLM |
| T1546.016 | Installer Packages | MSI custom actions |
| T1574.001/.002 | DLL Search/Side-Loading | PATH/order, known DLLs |
| T1574.009 | Unquoted Service Path | CCS\Services ImagePath |
| T1574.011 | Services Registry Permissions | weak ACL on service key |
| T1574.012 | COR_PROFILER | env var + CLSID |
| T1037 | Logon Scripts | UserInitMprLogonScript, GPO scripts |

## Validation

For each anomaly:
1. Verify digital signature + signer; flag unsigned/missing metadata.
2. Hash (SHA256) and check threat intel / VirusTotal / YARA.
3. Inspect parent process lineage (4688/Sysmon 1) — non-interactive parent (Office, wscript, web shell) spawning schtasks/sc/reg is glaring.
4. Confirm binary path is in standard location; user-writable paths (AppData, Temp, Public, ProgramData) raise risk.
5. Cross-check RunOnce `!` prefix (value persists across reboots until success).
6. Diff against clean baseline; fleet-stack for rarity.
7. For tasks: parse XML Actions/Triggers/Principals/RegistrationInfo; compare Tree/Tasks/XML counts; check SD presence.
8. For WMI: enumerate `root\subscription` consumers; inspect CommandLineTemplate/ScriptText.
9. For COM: confirm HKCU entry shadows a system CLSID and points to rogue DLL.
10. Sandbox suspicious binaries; check Prefetch/Amcache/Shimcache for execution evidence.

## FP Rules

- Microsoft-signed entries with valid publisher and standard path (System32, Program Files) are usually benign; verify signer not just "Microsoft".
- GPO-deployed Run entries under `Policies\Explorer\Run` are expected; correlate with GPO change events.
- SCCM/Intune agents install services and tasks; baseline via management-plane inventory.
- Security/EDR/backup agents create services and WMI subscriptions; allowlist by signer + path.
- Legitimate software (browsers, updaters) uses Run keys; stack by fleet rarity rather than single-host.
- `RunOnce` entries from installers are normal; expect deletion after execution.
- Task Scheduler maintenance tasks under `\Microsoft\Windows\` are expected; check author and binary.
- WMI subscriptions created by SCCM (CCM_RecentlyUsedApps) are benign.
- Autoruns "verified" column includes signed-but-untrusted publishers; treat (Not verified) as signal not verdict.

## Edge Cases

- RunOnce deletes itself before execution unless prefixed with `!`; one-shot payloads may leave no hive trace — rely on 4688/Sysmon 1 and backups.
- Tarrask: task hidden by deleting `SD` under TaskCache\Tree; task still runs. Enumerate TaskCache + Tasks folder directly, not just `schtasks`.
- Task present in one half (Tree/Tasks/XML) but not others indicates tampering.
- 32-bit view: `WOW6432Node\...\Run` on 64-bit Windows.
- Per-user NTUSER.DAT: must inspect all user hives, not just HKCU of current session.
- Offline hives: control set resolution via `Select\Current`; use RECmd batch.
- Hidden tasks not shown by default `schtasks /query`.
- COM hijack via TreatAs or InprocServer32 in HKCU (no admin needed).
- IFEO on accessibility binaries (sethc, utilman, narrator, magnify) for backdoor at lock screen.
- SilentProcessExit MonitorProcess for process-exit-triggered execution.
- BootExecute (Session Manager) runs native images at boot.
- Drivers (Type=1) and boot-start services; unsigned drivers.
- SSH authorized_keys / administrators_authorized_keys as persistence.
- PowerShell profiles ($PROFILE) auto-load on interactive shells.
- COR_PROFILER environment variable + CLSID.
- Netsh helper DLLs persist across reboots.

## Examples

Example 1 — Registry Run key backdoor:
- Location: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater`
- Value: `C:\Users\Public\svchost.exe -k netsvcs` (unsigned, user-writable path)
- Signal: Sysmon 13 on Run key by non-installer; unsigned binary in Public.

Example 2 — WMI subscription:
- `__EventFilter` (boot timing), `CommandLineEventConsumer` running encoded PowerShell, binding.
- Signal: Sysmon 19/20/21; execution lineage from WmiPrvSE.

Example 3 — Hidden scheduled task (Tarrask):
- `TaskCache\Tree\...` entry with Id but no SD; task runs via 200 events but absent from schtasks.
- Validation: direct enumeration of TaskCache and System32\Tasks.

Example 4 — COM hijack:
- HKCU `Software\Classes\CLSID\{GUID}\InprocServer32` -> rogue DLL; shadows system CLSID.
- Signal: Sysmon 13 on InprocServer32; DLL outside System32.

Example 5 — IFEO debugger:
- `HKLM\...\Image File Execution Options\sethc.exe\Debugger` = `C:\Windows\Temp\backdoor.exe`.
- Triggered at lock screen (accessibility).

## Sources

- MITRE ATT&CK T1547 (Boot or Logon Autostart Execution) and sub-techniques: https://attack.mitre.org/techniques/T1547/
- MITRE detection strategies DET0274/DET0365 etc.: https://attack.mitre.org/detectionstrategies/
- windowsforensics.app "Hunting Windows Persistence": https://www.windowsforensics.app/en/blog/hunting-windows-persistence
- windowsforensics.app persistence topics: https://www.windowsforensics.app/en/topics/persistence
- CyberRamen Windows Persistence Locations cheat sheet: https://cyberramen.com/en/cheatsheets/windows-persistence-locations
- DFIR Handbook persistence: https://dfidwiz-sketch.github.io/dfir-handbook/adversary/persistence/
- registryparser.com registry artifacts: https://www.registryparser.com/en/blog/registry-artifacts-malware-persistence
- quiet-operator persistence stealth: https://github.com/momenbasel/quiet-operator
- WinPersistHunter: https://github.com/AhmetPayaslioglu/WinPersistHunter
- Sysinternals Autoruns documentation and community guides
- TryHackMe Registry Persistence Detection (AutoRuns PowerShell module)
- Salman-Qurayshi Windows Autoruns Baseline Detection
- Security Boulevard "Windows Persistence Explained" (2025)

