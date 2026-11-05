---
name: hunting-for-startup-folder-persistence
description: Detects T1547.001 startup folder persistence by monitoring Windows startup directories for suspicious file creation, cross-referencing Autoruns entries, and running a Python watchdog script for real-time filesystem monitoring. Use when hunting for malware or implants that survive reboot via startup-folder placement, or when validating autoruns/EDR findings against known-good startup baselines.
domain: cybersecurity
subdomain: threat-hunting
tags:
- threat-hunting
- T1547.001
- startup-folder
- persistence
- autoruns
- watchdog
- filesystem-monitoring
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

# Hunting for Startup Folder Persistence

## Overview

Attackers use Windows startup folders for persistence (MITRE ATT&CK T1547.001 — Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder). Files placed in `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup` or `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup` execute automatically at user logon. This skill scans startup directories for suspicious files, monitors for real-time changes using Python watchdog, and analyzes file metadata to detect persistence implants.


## When to Use

- When investigating security incidents that require hunting for startup folder persistence
- When building detection rules or threat hunting queries for this domain
- When SOC analysts need structured procedures for this analysis type
- When validating security monitoring coverage for related attack techniques

## Prerequisites

- Python 3.9+ with `watchdog`, `pefile` (optional for PE analysis)
- Access to Windows startup folders (user and all-users)
- Windows Event Logs for Event ID 4663 correlation (optional)

## Steps

1. Enumerate all files in user and system startup directories
2. Analyze file types, creation timestamps, and digital signatures
3. Flag suspicious file extensions (.bat, .vbs, .ps1, .lnk, .exe)
4. Check for recently created files (< 7 days) as potential implants
5. Monitor startup folders in real-time using watchdog FileSystemEventHandler
6. Correlate with known legitimate startup entries
7. Generate threat hunting report with T1547.001 MITRE mapping

## Expected Output

- JSON report listing all startup folder contents with risk scores, file metadata, and suspicious indicators
- Real-time monitoring alerts for new file creation in startup directories

Research dossier for upgrading the T1547.001 (Startup Folder persistence) hunting skill. Sources below are authoritative from MITRE, Microsoft, and original detection/engineering work; each claim in this doc is anchored to one or more of those sources.

---

## Prerequisites

**Control plane (logged-on host)**
- **Process creation auditing**: `Audit Process Creation` (Admin Templates > System > Audit Process Creation) with **Include command line in process creation events** enabled. Without this, Event 4688 carries an empty command line and the payload is invisible at the moment of execution.
- **Registry auditing**: `Audit Registry` under Object Access + a SACL on the Run/Startup hives (least-privilege scope recommended; each subkey multiplies log volume). With Sysmon, a standard config already emits Event 13 (registry value set).
- **File system auditing**: `Audit File System` + SACL on `%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup` to capture 4663 file-write events for the all-users startup folder.
- **PowerShell logging**: Script-Block Logging (Event 4104) and Module Logging for `New-ItemProperty`, `Invoke-WmiMethod` (StdRegProv), and `regini.exe` usage.

**Data plane**
- Windows Event Logs: `Security` (4688, 4689, 4663, 4657), `Microsoft-Windows-Sysmon/Operational` (Event 1, 11, 13, 14), `Microsoft-Windows-Shell-Core/Operational` (Event 9707, 9708), `Microsoft-Windows-PowerShell/Operational` (4104).
- Forensics artifacts: Prefetch, SRUM, Amcache, Shimcache (execution confirmation).
- Tools: Sysmon (with a tuned config such as the Sigma/Fleet or SwiftOnSecurity set), Sysinternals **Autoruns** (Logon/Services/Scheduled Tasks tabs; Verify Code Signatures enabled), Sigma rule sets, KAPE/Volatility for offline collections.

**Runtime**
- Python 3.9+ (watchdog, pefile/olefile), PowerShell 5.1/7, Auteruns/PowerShell admin rights for all-user paths.

---

## Signals

**File-side**
- Any file creation under the two Startup folders:
  - Per-user: `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup` (shell:startup)
  - All-users: `%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup` (shell:common startup)
- Suspicious extensions: `.lnk`, `.bat`, `.cmd`, `.vbs`, `.vbe`, `.js`, `.jse`, `.wsf`, `.wsh`, `.ps1`, `.psd1`, `.psm1`, `.hta`, `.scr`, `.dll`, `.jar`, `.msi`, `.url`.
- LNK decode fields (the decisive signal, per Forenza): `local_base_path`, `icon_location`, `command_args`, `working_dir`, `network_base_path`, `relative_path`, `target_file_size`, `link_flags`, `file_attributes`, `target_created_at/accessed_at/written_at`.

**Registry-side**
- New values under Run/RunOnce (per-user and machine): Sysmon 13/14, Security 4657.
- Registry writers seen in the wild: `reg.exe add`, `regedit.exe`, PowerShell `New-ItemProperty`/`Invoke-WmiMethod`, `regini.exe`, VBScript `WScript.Shell.CreateShortcut`.
- `RunOnceEx` with a `Depend` value (DLL load at logon, Oddvar Moe); `RunServices`/`RunServicesOnce` (delayed execution); `HKLM\...\Policies\Explorer\Run` and GPO-driven startup entries.

**Execution-side**
- ASEP payload launch from Shell-Core/Operational **Event 9707** (launch) and **Event 9708** (successful completion) for Run-key payloads.
- Sysmon Event 1 / Security 4688 with command line targeting a startup entry; `reg.exe` invocations whose arguments point at Run/Startup paths.
- Corroborating execution evidence: Prefetch, SRUM, Amcache (`execution.amcache`), Shimcache (`execution.shimcache`) showing the target binary running at logon.

**Correlation-side**
- A shortcut in a user's Profile that reappears after reboot, or whose target is missing (Autoruns yellow markers), is an orphaned entry vs. active implant question.
- Unsigned/cert-unverified images in Autoruns (red markers) require signature verification, not automatic triage.

---

## Techniques

1. **Startup folder LNK placement (T1547.001)** — the canonical form: a shortcut dropped into either Startup folder; per-user needs no elevation.
2. **Masquerading** — benign name + borrowed icon (`icon_location` pointing at a legitimate product) while the decoded target is a shell/interpreter.
3. **Interpreter/helper targets** — shortcut targets `cmd.exe`, `powershell.exe`, `wscript.exe`, `cscript.exe`, `rundll32.exe`, `regsvr32.exe`, `mshta.exe`; arguments carry `-enc`, `-ep bypass`, `-w hidden`, `DownloadString`, `IEX`.
4. **Registry Run key companions** — Run/RunOnce values, `RunServices`, `RunOnceEx` `Depend`, `HKLM\...\Policies\Explorer\Run`, Terminal Server Install keys; the same threat actors commonly use both the folder and the keys for redundancy.
5. **Alternative writers** — `reg.exe`, `regedit`, PowerShell (New-ItemProperty / StdRegProv), `regini.exe`, VBScript; each requires different logging to observe.
6. **DLL loading via RunOnceEx** — `Depend` key referencing an attacker-supplied DLL.
7. **Network targets** — LNK `network_base_path` UNC (unusual, high-signal).
8. **Masquerading in Installer flows** — installers legitimately write startup shortcuts; filter on the spawning process (`msiexec.exe`, `explorer.exe`) before triaging.

---

## Validation

- **Evidence chain per finding**: file-creation event (Sysmon 11) → writer process (4688/1) → startup entry content (registry file creation or SACL 4663/4657) → payload execution (Shell-Core 9707/9708, Sysmon 1, or 4688 with command line).
- **Persistence confirmation**: snapshot both Startup folders before and after a monitored logon; confirm the entry is evaluated by Autoruns and that the target is recorded as executed by Prefetch/SRUM/Amcache.
- **Baseline check**: export a known-good Autoruns profile from a clean reference image, or cross-host compare per-profile startup shortcuts; any shortcut whose decoded target is a shell/interpreter, whose argument carries encoding/bypass flags, or whose target lives in a user-writable path is a lead.
- **Hunting-loop test**: place a controlled test file in a staging startup folder and confirm the Python watchdog report + a tuned Sigma rule fire, then confirm production noise stays quiet against the same rules.
- **Signature check**: verify code signatures with `signtool verify`/Autoruns "Verify Signatures" for flagged `.exe`/`.dll` targets; treat unsigned targets as HIGH severity but not definitive.
- **Reproduction**: confirm with a controlled logon that the shortcut runs in the expected user context (replicated behavior on a test box, not on production).

---

## FP Rules (Known-Good Baseline)

| Exclusion | Rationale / Source |
|---|---|
| Legitimate stock shortcuts (OneNote, Teams, Outlook, OneDrive, Skype for Business, Zoom, Cisco AnyConnect, Edge, Windows stock "Send to OneNote") | `LEGITIMATE_ENTRIES` in the current skill; corroborated by Sigma filter rules and Forenza triage guidance. |
| Installer and explorer-driven shortcut drops (`msiexec.exe`, `explorer.exe`) | Sigma rule filters `filter_main_*`/`filter_optional_*`; these are the legitimate update/sync paths. |
| `wuauclt.exe` and `$WINDOWS.~BT` / `$WinREAgent` system folders | Sigma `filter_main_update` exclusions (Windows Update and recovery volumes) |
| Orphaned entries (file not found, yellow markers) | Residuals from app upgrade/removal; not active persistence unless something re-created them. |
| Signed executables / known software in the all-users Startup folder | Legitimately placed by vendors; requires context (publisher, path, command) not auto-alerting. |
| One-user, no-elevation startup shortcuts | Consistent with an ordinary user customizing their environment; treat as LOW unless decoded target is suspicious. |
| All-users Startup shortcuts written by admin tooling | Vendor deployment; baseline per host, then alert on anything outside baseline. |

**Tuning rules**
- Require a **multi-event** trigger (file write + launch, or registry write + launch) before firing at medium/high; bare single events are high noise.
- Tune on **decoded target**, never on shortcut name; name/icon are attacker-controllable (Forenza).
- Gate on privilege context: per-user = LOW ops, all-users = HIGH ops (needs elevation already).
- Fall back to known-good baselines (the same way `LEGITIMATE_ENTRIES` works) and document the baseline per machine group.

---

## Edge Cases

- **No command-line audit**: 4688 command line empty until the "Include command line in process creation events" GPO is set; use 4689 termination events plus file/registry auditing for the rest of the chain.
- **PowerShell without Script-Block Logging**: `New-ItemProperty`/StdRegProv writes are invisible except via registry auditing (4657) — secure that first.
- **Relative targets**: some LNKs record only a relative path; resolve it against the shortcut's location to recover the absolute target (Forenza).
- **Malformed LNK**: decode failures are soft errors in the parser; a corrupt shortcut is still a created artifact and worth the filesystem timestamps.
- **Attribute timestamps are snapshots**: LNK-embedded target MACB values are recorded when the shortcut was last saved and can be stale or forged; corroborate with file-creation telemetry.
- **Per-user attribution depends on profile**: a shortcut in a user's Startup folder is attributed to that profile; a privileged attacker can drop into another user's folder — always check the file-creation event's initiating account.
- **Deletion**: deleted shortcuts leave no LNK; use the file-system journal and Sysmon file-create/delete telemetry.
- **Windows 10 1903+ AppData redirection**: per-user startup folders are among the redirected locations; monitor at the real NTFS path, and do not be confused by per-package virtualization/virtualized views.
- **64-bit/32-bit registry duality**: `Wow6432Node` Run keys (and `RunOnceEx` under 32-bit view) require checking both_registry views.
- **Terminal Server / virtualization**: `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\...` Run keys and server image-mode startup apply to VDI/TS farms; enumerating all user profiles is mandatory.
- **Default user profile**: `C:\Users\Default\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup` seeds new profiles; include it in fleet baseline scans.
- **OneDrive/cloud sync races**: a startup item can be created, synced, and deleted by the sync engine while you are looking; prefer the filesystem and journal over the sync view.
- **Group Policy startup programs**: GPO "Run these programs at startup" writes policy-derived entries; Autoruns shows them but a pure file scan of the Startup folders misses them — include registry-based startup paths in the hunt.
- **Symlink/reparse points**: NTFS reparse points on the startup folder can redirect reads; exclude/review as appropriate.
- **Volume snapshots / VSS**: the same folder may appear under different timelines in a disk image; compare timestamps before triaging.

---

## Examples

### Sigma rule — general startup folder file write (SigmaHQ, maintained, id 2aa0a6b4)

```yaml
title: Startup Folder File Write
id: 2aa0a6b4-a865-495b-ab51-c28249537b75
status: test
description: A general detection for files being created in the Windows startup directory. This could be an indicator of persistence.
references:
    - https://github.com/OTRF/detection-hackathon-apt29/issues/12
    - https://github.com/OTRF/ThreatHunter-Playbook/blob/2d4257f630f4c9770f78d0c1df059f891ffc3fec/docs/evals/apt29/detections/5.B.1_611FCA99-97D0-4873-9E51-1C1BA2DBB40D.md
author: Roberto Rodriguez (Cyb3rWard0g), OTR (Open Threat Research)
date: 2020-05-02
modified: 2025-12-03
tags:
    - attack.privilege-escalation
    - attack.persistence
    - attack.t1547.001
logsource:
    product: windows
    category: file_event
detection:
    selection:
        TargetFilename|contains: '\Microsoft\Windows\Start Menu\Programs\StartUp'
    filter_main_update:
        - Image:
              - 'C:\Windows\System32\wuauclt.exe'
              - 'C:\Windows\uus\ARM64\wuaucltcore.exe'
        - TargetFilename|startswith:
              - 'C:\$WINDOWS.~BT\NewOS\'
              - 'C:\$WinREAgent\Scratch\Mount\'
    filter_optional_onenote:
        Image|endswith: '\ONENOTE.EXE'
        TargetFilename|endswith: '\Send to OneNote.lnk'
    condition: selection and not 1 of filter_main_* and not 1 of filter_optional_*
falsepositives:
    - FP could be caused by legitimate application writing shortcuts for example. This folder should always be inspected to make sure that all the files in there are legitimate
level: medium
```

### Sigma rule — suspicious file creation in startup folder (Nextron, id 28208707)

```yaml
title: Suspicious Startup Folder Persistence
id: 28208707-fe31-437f-9a7f-4b1108b94d2e
status: test
description: Detects the creation of potentially malicious script and executable files in Windows startup folders, which is a common persistence technique used by threat actors.
detection:
    selection:
        TargetFilename|contains: '\Windows\Start Menu\Programs\Startup\'
        TargetFilename|endswith:
            - '.bat'
            - '.cmd'
            - '.dll'
            - '.hta'
            - '.jar'
            - '.js'
            - '.jse'
            - '.msi'
            - '.ps1'
            - '.psd1'
            - '.psm1'
            - '.scr'
            - '.url'
            - '.vba'
            - '.vbe'
            - '.vbs'
            - '.wsf'
    condition: selection
falsepositives:
    - Rare legitimate usage of some of the extensions mentioned in the rule
level: high
```

### Microsoft Sentinel KQL — LNK created in a startup folder

```kql
DeviceFileEvents
| where Timestamp > ago(7d)
| where ActionType in ("FileCreated", "FileModified")
| where FolderPath has_any (
|     @"Start MenuProgramsStartup",
|     @"Start MenuProgramsStartUp")
| where FileName endswith ".lnk"
| where InitiatingProcessFileName !in~ ("msiexec.exe", "explorer.exe")
| project Timestamp, DeviceName, FolderPath, FileName,
|          InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

### Forenza DQL — interpreter/dark-target shortcuts

```sql
SELECT
    r.host                              AS computer,
    r.normalized->>'name'                AS shortcut_name,
    r.normalized->>'local_base_path'     AS target_path,
    r.normalized->>'command_args'        AS arguments,
    r.normalized->>'working_dir'         AS working_dir,
    r.normalized->>'icon_location'       AS icon_location,
    r.normalized->>'source_path'         AS shortcut_path
FROM artifact_results r
WHERE r.artifact_id = 'persistence.startup_folder'
  AND (
        lower(r.normalized->>'local_base_path') LIKE '%cmd.exe%'
     OR lower(r.normalized->>'local_base_path') LIKE '%powershell%'
     OR lower(r.normalized->>'local_base_path') LIKE '%rundll32%'
     OR lower(r.normalized->>'local_base_path') LIKE '%regsvr32%'
     OR lower(r.normalized->>'local_base_path') LIKE '%mshta%'
     OR lower(r.normalized->>'command_args')    LIKE '%-enc%'
     OR lower(r.normalized->>'command_args')    LIKE '%bypass%'
     OR lower(r.normalized->>'command_args')    LIKE '%downloadstring%'
     OR COALESCE(r.normalized->>'network_base_path','') <> ''
  )
ORDER BY r.host, shortcut_name;
```

### Forenza DQL — masquerade (borrowed icon vs decoded target)

```sql
SELECT
    r.host                              AS computer,
    r.normalized->>'name'                AS shortcut_name,
    r.normalized->>'icon_location'       AS icon_location,
    r.normalized->>'local_base_path'     AS target_path,
    r.normalized->>'command_args'        AS arguments,
    r.normalized->>'target_written_at'   AS target_written
FROM artifact_results r
WHERE r.artifact_id = 'persistence.startup_folder'
  AND COALESCE(r.normalized->>'icon_location','') <> ''
  AND lower(r.normalized->>'icon_location') NOT LIKE
        '%' || lower(split_part(r.normalized->>'local_base_path', '', -1)) || '%'
  AND (
        lower(r.normalized->>'local_base_path') LIKE '%cmd.exe%'
     OR lower(r.normalized->>'local_base_path') LIKE '%powershell%'
     OR lower(r.normalized->>'local_base_path') LIKE '%mshta%'
  )
ORDER BY r.host, shortcut_name;
```

### Forenza DQL — recently written target (recency cut, no query needed for Python watchdog)

```sql
SELECT
    r.host                              AS computer,
    r.normalized->>'name'                AS shortcut_name,
    r.normalized->>'local_base_path'     AS target_path,
    r.normalized->>'command_args'        AS arguments,
    r.normalized->>'target_written_at'   AS target_written,
    r.normalized->>'source_path'         AS shortcut_path
FROM artifact_results r
WHERE r.artifact_id = 'persistence.startup_folder'
  AND r.normalized->>'target_written_at' IS NOT NULL
  AND (r.normalized->>'target_written_at')::timestamptz > NOW() - INTERVAL '14 days'
ORDER BY (r.normalized->>'target_written_at')::timestamptz DESC;
```

### Python watchdog adaptation (startup-aware, mirrors the skill's `agent.py`)

```python
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import os, json

STARTUP_PATHS = [
    os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
    os.path.expandvars(r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup"),
]

class StartupHandler(FileSystemEventHandler):
    def on_created(self, event):
        if event.is_directory:
            return
        # decode LNK via pefile/olefile here; at minimum classify by extension
        ext = os.path.splitext(event.src_path)[1].lower()
        suspicious = ext in {".lnk", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
                             ".wsf", ".wsh", ".ps1", ".psd1", ".psm1", ".hta", ".scr", ".dll", ".msi", ".url"}
        print(json.dumps({"event": "FILE_CREATED", "file": event.src_path, "ext": ext,
                          "suspicious": suspicious}), flush=True)

def monitor(duration=60):
    handler = StartupHandler()
    observer = Observer()
    for p in STARTUP_PATHS:
        if os.path.isdir(p):
            observer.schedule(handler, p, recursive=False)
    observer.start()
    try:
        import time; time.sleep(duration)
    except KeyboardInterrupt:
        pass
    observer.stop()
    observer.join()
```

### PowerShell — enumerate startup folders + Run keys for baseline

```powershell
# Startup folders
Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders",
                   "HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" |
    Select-Object -ExpandProperty "(Default)" | Where-Object { $_ -match "Startup" }

# Run keys (no elevation needed for HKCU)
Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
                   "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
                   "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce" |
    Select-Object PSChildName, PSPath, Value
```

---

## Sources

| # | Source | What it anchors |
|---|---|---|
| 1 | MITRE ATT&CK T1547.001 — Registry Run Keys / Startup Folder (attack.mitre.org / ctid.mitre.org) | Canonical definition, startup-folder paths (`%APPDATA%.../Startup`, `C:\ProgramData\.../Startup`), Run keys list, masquerading context. |
| 2 | MITRE ATT&CK DET0365 — Detect Registry and Startup Folder Persistence (Windows), AN1032 | Multi-event detection design: registry key modification + process execution within a time window (default 5–10 min); log sources Sysmon 1/13/14, Shell-Core file creation. |
| 3 | Microsoft Learn — "Recognized environment variables" | CSIDL_STARTUP / CSIDL_COMMON_STARTUP canonical paths (`C:\Users\<user>\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`, `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup`). |
| 4 | Microsoft Learn — "Configure Startup applications in Windows" | shell:startup / shell:common startup folder semantics; Run key paths per user/machine. |
| 5 | Microsoft Learn — Event 4688 / 4689 docs | Process creation and termination auditing; command-line requirement (Audit Process Creation > Include command line). |
| 6 | Microsoft Learn — Command-line process auditing | Audit Process Creation GPO requirement for command-line capture (baseline for why 4688 is empty without it). |
| 7 | Microsoft Learn — Event 9707 / 9708 (Microsoft-Windows-Shell-Core) | ASEP Run-key payload launch/completion events. |
| 8 | Nextron Systems — "Detecting the Most Popular MITRE Persistence Method" (2025-07-29) | Threat-actor reach: T1547.001 used by 54 groups; tiered detection via registry audit + process audit + Shell-Core 9707/9708; exotics (PowerShell New-ItemProperty, StdRegProv, regini.exe, VBScript). |
| 9 | SigmaHQ — file_event_win_startup_folder_file_write.yml | Maintained Sigma rule with installer/system-folder filters; the reference rule for the skill. |
| 10 | Nextron Systems — "Suspicious Startup Folder Persistence" (SigmaQuery id 28208707) | Extension-based startup persistence rule; lists relevant extensions and a test status. |
| 11 | Forenza — "Startup Folder: LNK Autostart Persistence Forensic Analysis" | Shell Link decoder field set, LNK forensic heuristics, DQL examples, masquerade/noise guidance. |
| 12 | Fortinet FortiSIEM — PH_RULE_Startup_Folder_File_Write / PH_RULE_Suspicious_Startup_Folder_Persistence | Production adaptations of the Sigma startup rules; Sysmon event anchoring. |
| 13 | Sysinternals — Autoruns documentation | Complete autorun coverage (Logon/Services/Scheduled Tasks), Verify Signatures, yellow-file (orphaned) and red (unsigned) markers, offline analysis. |
| 14 | PersistenceSniper / PyrsistenceSniper | Broader context (130 checks, 11 techniques, offline collection paths) showing the startup-folder check sits inside a larger persistence scan. |
| 15 | Microsoft Learn — "Recognized environment variables" (repeat of #3, authoritative path table) | Cross-check of canonical startup paths. |

*Note on claims*: dates are retrieval dates for the cited pages. Threat-actor counts (e.g., 54 groups for T1547.001) reflect Nextron's analysis of the MITRE ATT&CK Enterprise dataset as published 29 Jul 2025 and are presented as practitioner-scoped stats, not as an official MITRE figure.
