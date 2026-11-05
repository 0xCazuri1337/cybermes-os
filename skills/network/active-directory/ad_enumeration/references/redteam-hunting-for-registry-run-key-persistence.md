---
name: hunting-for-registry-run-key-persistence
description: Detect MITRE ATT&CK T1547.001 registry Run key persistence by analyzing
  Sysmon Event ID 13 logs and registry queries to identify malicious auto-start entries.
domain: cybersecurity
subdomain: threat-hunting
tags:
- persistence
- registry-run-keys
- t1547-001
- sysmon
- threat-hunting
- windows-forensics
- mitre-attack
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
# Hunting for Registry Run Key Persistence

## Overview

Registry Run keys (T1547.001) are one of the most commonly used persistence mechanisms by adversaries. When a program is added to a Run key in the Windows registry, it executes automatically when a user logs in. Attackers abuse keys under `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`, `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, and their RunOnce counterparts to maintain persistence. Sysmon Event ID 13 (RegistryEvent - Value Set) captures registry value modifications including the target object path, the process that made the change, and the new value. Detection involves monitoring these events for suspicious executables in temp directories, encoded PowerShell commands, LOLBin paths, and processes that do not normally create Run key entries. Chaining Event 13 with Event 1 (Process Creation) and Event 11 (FileCreate) strengthens detection by confirming payload creation and execution.


## When to Use

- When investigating security incidents that require hunting for registry run key persistence
- When building detection rules or threat hunting queries for this domain
- When SOC analysts need structured procedures for this analysis type
- When validating security monitoring coverage for related attack techniques

## Prerequisites

- Windows systems with Sysmon installed and configured to log Event ID 13
- Sysmon config with RegistryEvent rules for Run/RunOnce keys
- Python 3.9+ with `json`, `xml.etree.ElementTree`, `re` modules
- SIEM or log aggregator collecting Sysmon logs (Splunk, Elastic, Sentinel)
- Knowledge of legitimate auto-start programs for baseline comparison

## Steps

1. Collect Sysmon Event ID 13 logs filtered for Run/RunOnce key paths
2. Parse event XML/JSON for TargetObject, Details (value written), Image (modifying process)
3. Flag entries where the value points to temp directories, AppData, or ProgramData
4. Detect encoded PowerShell commands or script interpreters in registry values
5. Identify LOLBin abuse (mshta.exe, rundll32.exe, regsvr32.exe, wscript.exe)
6. Compare against known-good baseline of legitimate auto-start entries
7. Check if the modifying process (Image) is unusual (cmd.exe, powershell.exe, python.exe)
8. Chain with Event ID 1 to verify if the registered binary was recently created
9. Generate detection report with MITRE ATT&CK mapping and severity scores
10. Produce Sigma/Splunk detection rules from findings

## Expected Output

A JSON report listing suspicious Run key entries with the registry path, value written, modifying process, timestamp, MITRE technique mapping, severity rating, and recommended Sigma detection rules.

Authoritative technical content gathered to improve `hunting-for-registry-run-key-persistence`.
Targets the sections: Prerequisites, Signals, Techniques, Validation, FP rules, Edge cases, Examples, Sources.

---

## 1. Prerequisites

### 1.1 Telemetry / Data Sources
| Source | Event / Log | Purpose |
|---|---|---|
| Sysmon (v6+) | **Event ID 13** – RegistryEvent (Value Set) | Records the value written (`Details`), full key path (`TargetObject`), modifying process (`Image`), `ProcessGuid`, `RuleName`, `UtcTime`, `EventType` (SetValue/DeleteValue). String values are logged; the field may be large/wide so some tooling warns it cannot be indexed/filtered efficiently. |
| Sysmon | Event ID 12 – RegistryEvent (Key Create/Delete); Event ID 14 – RegistryEvent (Value Rename) | Complementary key-level visibility (EID 12/13/14 are emitted together by the same `RegistryEvent` task). |
| Windows Security | **Event ID 4657** – “A registry value was modified” | Generated **only** when “Set Value” auditing is enabled on the key's SACL (via `auditpol` / GPO). Captures `Object Name`, `Object Value Name`, `Operation Type` (Created/Modified/Deleted), `OldValue` vs `NewValue`, `ProcessId`, `ProcessName`. Key *creation* (not value) is NOT logged by 4657. |
| Windows Event Log | Microsoft-Windows-Shell-Core `Startup` / `NtUser` | Startup folder shortcut/binaries created (used by MITRE DET0365 AN1032). |
| EDR / SIEM | DeviceRegistryEvents, registry kv pairs | Modern equivalents; useful for `RegistryKey has \CurrentVersion\Run` and `RegistryValueData` analysis. |

### 1.2 Environment Requirements
- **Windows client or server** with Sysmon installed, or Audit Registry (`Set Value`) policy enabled on the Run key objects.
- **Sysmon configuration** including `RegistryEvent onmatch="include"` rules for `CurrentVersion\Run`, `CurrentVersion\RunOnce`, `Explorer\Shell Folders`.
- **Python 3.9+** (the supplied `agent.py` uses only stdlib: `json`, `xml.etree.ElementTree`, `re`, `argparse`, `pathlib`, `datetime`).
- **SIEM/log aggregator** (Splunk, Elastic, Microsoft Sentinel, etc.) collecting the Sysmon channel `Microsoft-Windows-Sysmon/Operational`.
- **Baseline of legitimate auto-start entries** (30 days of history recommended) for true/false-positive discrimination.

### 1.3 Known Limitations of the Data Source
- Sysmon EID 13 records the **value write** but does not, by itself, prove the payload executed; chain with EID 1 (process creation), EID 11 (file create), and network events.
- `Details` content is *not* reliably filterable/indexable when the value is large or in many formats (see eventsentry sysmon.conf note).
- Audit Event 4657 requires explicit SACL configuration; without it there is no value-modification audit trail.
- On x64 Windows, **32-bit** processes are redirected from `HKLM\Software` to `HKLM\Software\Wow6432Node` — detection must search both views.

---

## 2. Signals

### 2.1 Registry Paths to Monitor
```
HKLM\Software\Microsoft\Windows\CurrentVersion\Run
HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce
HKCU\Software\Microsoft\Windows\CurrentVersion\Run
HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce

HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices
HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce
(HKCU equivalents of the above)

HKLM\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders
HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders
HKLM\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders
HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders

HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run
```

### 2.2 Key Indicators (signals)
- **Suspicious executable path in `Details`:** `%temp%`, `%tmp%`, `%AppData%`, `%LocalAppData%\Temp`, `C:\ProgramData\`, `C:\Users\Default`, `C:\Users\Public`, `C:\Windows\Temp`, `C:\Users\Public`, `\Perflogs`, `\Downloads`, `\Recycler`, `C:\Users\<user>\AppData\Local\Temp`.
- **Script/interpreter payloads:** `powershell -enc`/`-e`, `IEX`, `Invoke-Expression`, `DownloadString`, `Net.WebClient`, `certutil -decode`, `bitsadmin`, `mshta`, `rundll32`, `regsvr32`, `wscript.exe`, `cscript.exe`, `.ps1/.vbs/.js/.hta/.vbe` wrappers.
- **Suspicious *modifying process* (`Image`):** `cmd.exe`, `powershell.exe`, `pwsh.exe`, `python.exe`, `wmic.exe`, `reg.exe`, `mshta.exe`, `cscript.exe`, `wscript.exe`, `certutil.exe`, `bitsadmin.exe`, `forfiles.exe`, `pcalua.exe`.
- **Masquerading value names** that imitate legitimate software: `AdobeUpdater`, `WindowsUpdate`, `OneDrive`, `Spotify`, `Teams`, `Skype`, `BrowserUpdate`, `VMware`.
- **Explorer Shell Folders / User Shell Folders values** pointing to non-standard/auto-launch folders.
- **64-bit redirection artifacts:** `HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`.
- **Event 4657 fields:** `Operation Type` = Created/Modified; `OldValue` vs `NewValue` mismatch; `ProcessName` = `regedit.exe`/script host; `HandleId` for correlation with 4656/4658.

### 2.3 Normal vs. Anomalous Quick Baseline
| Legitimate typical | Suspicious |
|---|---|
| `C:\Program Files\*\*.exe`, `C:\Program Files (x86)\*\*.exe`, `C:\Windows\System32\*.exe`, vendor Installer paths | `%AppData%`, `%ProgramData%`, `%Temp%`, `Downloads`, `Users\Public`, `Users\Default` |
| Vendor Update paths (`C:\Program Files\...\Updater.exe`) | Direct paths to `.ps1/.vbs/.js/.bat/.cmd/.dll/.scr/.hta` |
| Known vendor value names | Obfuscated command lines (`-enc`, base64, `IEX`) |
| `HKLM` entries from vendor setup/MDM | `HKCU` entries from non-interactive/scripts/3rd-party processes |

---

## 3. Techniques

### 3.1 Core Mechanisms (T1547.001 tree)
- **`Run` / `RunOnce` values**: data = command line (max **260 chars**). `RunOnce` is deleted **before** execution (or after if prefixed `!`). Value name may be prefixed `*` to run even in Safe Mode; `!` defers deletion.
- **`RunOnceEx`** (Oddvar Moe, 2018): hidden from **Autoruns.exe**, requires admin, executes a RunOnce task via `runonce /Explorer`. Syntax: `Line1="||c:\windows\system32\notepad.exe"` or DLL form `DLLFilename\|FunctionName\|Arguments`; a `Depend` value under `RunOnceEx\<num>` points to the DLL.
- **`RunServices` / `RunServicesOnce`**: run automatically at boot (service control manager); similar detection path.
- **Explorer Shell Folders / User Shell Folders**: redirected startup/folder targets (including `Programs\Startup`); hijack of these values changes where the shell opens default folders at startup.
- **`Policies\Explorer\Run`** (terminal-server / group-policy driven Explorer run key).
- **64-bit `Wow6432Node`**: 32-bit processes see `HKLM\Software` --> `HKLM\Software\Wow6432Node`; a payload planted under the redirected view is invisible to a 64-bit scan and vice versa.

### 3.2 Payload Delivery Styles
- Direct EXE path in `Run` value.
- **Signed-binary + DLL sideloading**: value points to a trusted signed EXE that loads a malicious DLL (common C2/persistence chain).
- **Script payloads**: encoded PowerShell (`-enc`, base64), `certutil -decode`, `bitsadmin`, `mshta`/`rundll32`/`regsvr32` as droppers (LOLBin abuse).
- **Masquerading**: value name is a legitimate-looking "description" while the command line points at a temp/AppData payload.

### 3.3 Related Techniques to Correlate
- **T1547.004** Winlogon Shell/Userinit; **T1546.012** IFEO; **T1546.015** COM hijacking; **T1035** Services / **T1053.005** Scheduled Tasks (alternative persistence paths that adversaries chain with Run keys).

---

## 4. Validation

### 4.1 Chain / Correlation Logic
```
EID 13 (Run key set) --(time window, 5-10 min)--> EID 1 (process launch of registered binary)
                                                |
                                                -> EID 11 (payload file created)
                                                -> EID 22/23 (network beaconing/data exfil)
                                                -> EID 4657 (independent audit trail if SACL enabled)
```
MITRE DET0365 (Analytics AN1032) explicitly recommends: **correlate registry key modification under Run/Startup keys with new/unusual binary paths or script payloads**, plus abnormal parent-child relationships at logon.

### 4.2 Validation Checks
- **Baseline**: collect 30 days of history; document expected frequencies/legitimate use; flag >3 std dev from normal.
- **File provenance**: hash/signatures of registered binary (`certutil -hashfile`, `signtool verify`, EDR file reputation); verify not unsigned/foreign.
- **User context**: confirm the action is from a known admin/service/MDM account vs a compromised user.
- **Authorize-change cross-check**: compare with change-management/IT records where applicable.
- **Test with atomic red-team**: MITRE ATT&CK `T1547.001` atomic tests (and the cyght variant exercising `RunOnceEx`) to verify detection coverage.
- **`Autoruns.exe` validation**: RunOnceEx is **hidden from Autoruns** — confirm manual registry review is still required.

### 4.3 Reporting
- Output finding with: registry path, value name, value data (truncated), modifying process, timestamp, user, MITRE mapping (T1547.001, Persistence), severity, indicators, chained evidence (file hash, network).
- Emit a **Sigma/Splunk/ Sentinel** detection rule (experimental status is appropriate at this stage) from each high-priority finding.

---

## 5. FP Rules (How to Reduce False Positives)

### 5.1 High-Frequency Legitimate Sources
- Software installers (AV, VPN, cloud sync OneDrive/Dropbox, communication Zoom/Teams, browser updaters, backup agents, media players such as Spotify/iTunes/VMware) write `HKCU\Run` during setup.
- **IT/MDM/RMM agents** (Tanium, CrowdStrike, Carbon Black, BigFix, SCCM client) rewrite their own Run key entries from `ProgramData`/temp during patch/definitions cycles.
- Windows Update / SoftwareDistribution automated maintenance entries (e.g., `rundll32.exe advpack.dll,DelNodeRunDLL32`).
- Known vendor values: `SecurityHealth`, `WindowsDefender`, `RealTimeProtection`, `OneDrive`, `Teams`, `Spotify`, `iTunesHelper`, `VMware`, `Discord`, `Skype`, `LiveChat`.

### 5.2 Heuristic Tolerances
- Exclude value data under `Program Files`/`Program Files (x86)` unless combined with script extensions.
- Exclude known maintenance/administrative processes (`C:\Windows\SoftwareDistribution\Download`, Windows Update runners) when they point to registry-maintained entries.
- Require **correlation evidence** (recent file creation of the payload, process launch, network activity) before escalating to high/critical severity.
- Document exceptions in a tuning list (value names + legitimate binaries + authenticated source), and feed them back into the exclusion list.

---

## 6. Edge Cases

| # | Edge Case | Handling |
|---|---|---|
| 1 | `RunOnce` auto-deletes the value **before** execution (or after `!`), so post-execution static snapshots may only show `LastWrite` + execution artifacts. | Hunt for the *value creation set* (EID 13) and the launched process (EID 1), not just a static key read. |
| 2 | `RunOnceEx` is hidden from `Autoruns.exe` and needs admin; not created by default on Vista+. | Include `RunOnceEx` paths in monitoring; verify via manual registry/GPP collection when suspicion exists. |
| 3 | 64-bit/WOW6432Node view divergence on x64. | Search **both** `HKLM\Software\Run` and `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`. |
| 4 | Safe Mode behavior: keys ignored unless `RunOnce` value name prefixed `*`. | Filter safe-mode anomalies; `*` prefixed entries are unusual and should still be triaged. |
| 5 | Value data length limit (260 chars) and multi-value naming (`Description=commandline`). | Fully parse value name/value pairs; don't truncate at 260 chars mid-command; watch for `||`/DLL/Depend forms. |
| 6 | `HKLM\RunOnce` only executes when an **administrator** logs on. | Correlate with elevated logon events (EID 4624 with `LogonType=10`/admin) where relevant. |
| 7 | `HKCU` runs at user integrity; `HKLM` runs with SYSTEM-level trust; HKCU changes show **no UAC prompt**. | Note context in findings: user-scoped risk vs system-scoped persistence. |
| 8 | Value data is a **string** (not numeric) — `Details` shows text but may include CRLFs; binary data is not reproduced. | Normalize whitespace/newlines before matching; interpret `DWORD (0x...)`/`QWORD (...)` types appropriately. |
| 9 | Terminal/Multi-user: `TargetObject` includes `HKU\<SID>\...` per user; a compromise of one user affects only their Run keys. | Filter by user SID / logon context; avoid blanket alerts across all users. |
| 10 | Value data points to a **signed binary that loads a DLL** (sideloading chain). | Beyond Run-key pattern; chain with DLL load events (Sysmon EID 7/16) and unload/no-export analysis. |

---

## 7. Examples

### 7.1 Sigma Rule (improved version)
```yaml
title: Suspicious Registry Run Key Persistence (T1547.001)
id: 02ee49e2-e294-4d0f-9278-f5b3212fc588
status: experimental
description: Detects new RUN key entries pointing to suspicious folders, script payloads, or LOLBin command lines.
reference:
    - https://attack.mitre.org/techniques/T1547.001/
    - https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_susp_run_key_img_folder.yml
author: research + SigmaHQ
date: 2026-02
logsource:
    product: windows
    category: registry_set
detection:
    selection_target:
        TargetObject|contains:
            - '\Software\Microsoft\Windows\CurrentVersion\Run'
            - '\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
            - '\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
    selection_suspicious_paths_1:
        Details|contains:
            - ':\$Recycle.bin'
            - ':\ProgramData'
            - ':\Windows\Temp'
            - ':\Temp'
            - ':\Users\Default'
            - ':\Users\Public'
            - '\AppData\Local\Temp'
            - '\AppData\Roaming'
            - '\%temp%'
            - ':\Perflogs'
    selection_script:
        Details|contains|all:
            - '-enc'
            - 'powershell'
    selection_lolbin:
        Details|contains:
            - 'mshta.exe'
            - 'rundll32.exe'
            - 'regsvr32.exe'
            - 'wscript.exe'
            - 'cscript.exe'
            - 'certutil.exe'
            - 'bitsadmin.exe'
    filter_known:
        TargetObject|contains: '\Microsoft\Windows\CurrentVersion\RunOnce\'
        Image|startswith: 'C:\Windows\SoftwareDistribution\Download\'
        Details|contains:
            - 'rundll32.exe'
            - 'advpack.dll,DelNodeRunDLL32'
    filter_optional_spotify:
        Image|endswith:
            - 'C:\Program Files\Spotify\Spotify.exe'
            - 'C:\Program Files (x86)\Spotify\Spotify.exe'
        TargetObject|endswith: 'SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Spotify'
        Details|endswith: 'Spotify.exe --autostart --minimized'
    condition: selection_target and (selection_suspicious_paths_1 or selection_script or selection_lolbin)
                   and not 1 of filter_known and not 1 of filter_optional_spotify
falsepositives:
    - Software installers/updater agents
    - Known vendor auto-start entries
level: high
tags:
    - attack.persistence
    - attack.t1547.001
```

### 7.2 Splunk SPL (candidate)
```spl
index=sysmon EventCode=13
| where match(TargetObject, "(?i)[\\]CurrentVersion[\\](Run|RunOnce|Policies[\\]Explorer[\\]Run)")
| eval suspicious=if(match(Details, "(?i)(temp|appdata|downloads|programdata|\\$Recycle\.bin|users\\public)"), "yes", "no")
| where suspicious="yes"
| stats count by host, Image, TargetObject, Details, User
```

### 7.3 KQL (Microsoft Defender for Endpoint)
```kql
DeviceRegistryEvents
| where ActionType == "RegistryValueSet"
| where RegistryKey has_any (
    @"Software\Microsoft\Windows\CurrentVersion\Run",
    @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    @"Software\Microsoft\Windows\CurrentVersion\RunServices",
    @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run")
| where toupper(RegistryValueData) has_any (
    @"%temp%", @"%tmp%", @"%appdata%", @"C:\ProgramData\",
    @"C:\Windows\Temp", @"C:\Users\Default", @"C:\Users\Public",
    @".ps1", @".vbs", @".js", @".hta", @".bat", @".cmd", @"mshta.exe", @"rundll32.exe", @"regsvr32.exe")
| project Timestamp, DeviceName, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName
```

### 7.4 Concrete Finding JSON (what the agent.py produces)
```json
{
  "type": "registry_run_key_persistence",
  "severity": "critical",
  "resource": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\AdobeUpdater",
  "detail": "Run key set by cmd.exe: C:\\Users\\Public\\update.exe --service",
  "mitre_technique": "T1547.001",
  "mitre_tactic": "Persistence",
  "modifying_process": "C:\\Windows\\System32\\cmd.exe",
  "registry_value": "C:\\Users\\Public\\update.exe --service",
  "user": "jsmith",
  "timestamp": "2026-02-28T14:22:11Z",
  "indicators": [
    "suspicious_path:C:\\Users\\Public",
    "suspicious_modifier:cmd.exe",
    "script_payload:exe"
  ]
}
```

### 7.5 Adversary Sample Commands
```bat
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v AdobeUpdater /t REG_SZ /d "C:\Users\Public\update.exe --service" /f
reg add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" /v WinUpdate /t REG_SZ /d "powershell -enc <base64>" /f
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx\0001" /v Line1 /t REG_SZ /d "||C:\Windows\System32\notepad.exe" /f
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServicesOnce" /v Backdoor /t REG_SZ /d "C:\Temp\svchost.exe" /f
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" /v Startup /t REG_EXPAND_SZ /d "C:\Users\Public\Launch" /f
```

---

## 8. Sources

| Layer | Source |
|---|---|
| **MITRE ATT&CK** | T1547.001 Registry Run Keys / Startup Folder (attack.mitre.org/techniques/T1547/001); Detection Strategy DET0365 / Analytics AN1032 (attack.mitre.org/detectionstrategies/DET0365/); T1547 sub-techniques index. |
| **Microsoft Official Docs** | “Run and RunOnce Registry Keys” (Win32 setupapi); “Startup apps” support page; “Audit Registry” (Event 4657); Sysmon for Windows download page; Registry Redirector (WOW6432Node). |
| **Sysinternals / Sysmon Telemetry** | Sysmon Event 13 design docs; Eric Zimmerman `evtx` maps for Event ID 13; Event Sentry sysmon.conf. |
| **Sigma Rules** | SigmaHQ `registry_set_susp_run_key_img_folder.yml`, `registry_set_susp_reg_persist_explorer_run.yml`, `registry_set_persistence_globalflags.yml`, `registry_set_treatas_persistence.yml` (github.com/SigmaHQ/sigma). |
| **Threat Detectors / Research** | Nextron Systems, Red Canary, Unit 42 (Upatre), Fortinet detection rules, Elastic Security prebuilt rules, DF00Tech, Event Peeker, Atomic Red Team (T1547.001). |
| **Persistence Researchers** | Oddvar Moe – “Persistence using RunOnceEx – Hidden from Autoruns.exe” (2018); LOLBAS Project (Runonce.exe, Runexehelper.exe, Runscripthelper.exe). |
| **Operational Guidance** | Sysmon-for-SOC-Analysts registry hunts; Darknet/Misc EDR detection architectures;이블팅 (dll sideload -> signed binary -> persistence) chaining references. |

---

## 9. Recommended Skill Improvements (actionable)

1. **Add the missing sections** to `SKILL.md`: Signals, Techniques, Validation, FP rules, Edge cases, Examples, Sources.
2. **Expand `RUN_KEY_PATHS`** to include `RunOnceEx`, `RunServices`, `RunServicesOnce`, `Explorer\Shell Folders`, `Explorer\User Shell Folders`, `Policies\Explorer\Run`, and `Wow6432Node` variants.
3. **Upgrade severity logic** in `agent.py` to chain EID13 + EID1 + EID11 evidence (currently it analyzes EID 13 alone).
4. **Add explicit `FalsePositive`/tuning list** and known-good value-name baselines (e.g., `SecurityHealth`, `WindowsDefender`, `OneDrive`, `Teams`, `Spotify`, `Discord`, `Skype`).
5. **Add tooltips / refs** for Sysmon EID 13/12/14 and Windows EID 4657 field definitions.
6. **Document the 64-bit `Wow6432Node` dual-view requirement** and the `RunOnceEx` hidden-from-Autoruns caveat.
7. **Add the MITRE DET0365/AN1032 correlation recipe** to Validation.
