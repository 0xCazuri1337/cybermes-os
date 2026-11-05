---
name: hunting-for-data-staging-before-exfiltration
description: Detect data-staging activity (MITRE ATT&CK T1074) by analyzing EDR/Sysmon process-creation and file-system telemetry (Event ID 4688, Sysmon 1/11) for 7-Zip/RAR/tar archive creation, unusual temp or hidden folder access, and anomalous consolidation of files from multiple directories. Use when hunting for pre-exfiltration staging behavior, building detection rules for archiver abuse, or validating monitoring coverage for T1074.
domain: cybersecurity
subdomain: threat-hunting
tags:
- data-staging
- exfiltration
- t1074
- archive-detection
- edr
- threat-hunting
- dlp
version: '1.0'
author: mahipal
license: Apache-2.0
d3fend_techniques:
- File Metadata Consistency Validation
- Content Format Conversion
- File Content Analysis
- Platform Hardening
- File Format Verification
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
- T1048
---

# Hunting for Data Staging Before Exfiltration

## Overview

Before exfiltrating data, adversaries typically stage collected files in a central location (MITRE ATT&CK T1074). This involves creating archives with tools like 7-Zip, RAR, or tar, consolidating files from multiple directories, and using temporary or hidden staging directories. This skill detects staging behavior by analyzing process creation logs for archiver activity, monitoring file system events in common staging paths, and identifying anomalous file consolidation patterns.


## When to Use

- When investigating security incidents that require hunting for data staging before exfiltration
- When building detection rules or threat hunting queries for this domain
- When SOC analysts need structured procedures for this analysis type
- When validating security monitoring coverage for related attack techniques

## Prerequisites

- EDR or Sysmon telemetry with process creation and file system events
- Windows Event Logs (Event ID 4688) or Sysmon Event ID 1, 11
- Python 3.8+ with standard library
- Access to process creation logs in JSON/CSV format

## Steps

1. **Detect Archive Tool Execution** — Monitor for 7z.exe, rar.exe, tar, zip, and WinRAR process creation with compression arguments
2. **Identify Staging Directories** — Flag file writes to common staging locations (Recycle Bin, %TEMP%, ProgramData, hidden directories)
3. **Detect Large File Consolidation** — Identify patterns of multiple file reads followed by writes to a single directory
4. **Monitor Sensitive Path Access** — Track bulk reads from document directories, database paths, and network shares
5. **Analyze Archive Metadata** — Extract and analyze archive file sizes, creation times, and source paths
6. **Score Staging Risk** — Apply heuristic scoring based on archive size, source diversity, staging path suspicion, and timing
7. **Generate Hunt Report** — Produce a structured report with staging event timeline and MITRE ATT&CK mapping

## Expected Output

- JSON report of detected staging events with risk scores
- Archive creation timeline with source file analysis
- MITRE ATT&CK mapping (T1074.001, T1074.002, T1560)
- Staging directory heat map showing suspicious write activity

Authoritative technical content for improving the `hunting-for-data-staging-before-exfiltration` skill.

---

## 1. Prerequisites

| Category | Requirement | Notes |
|---|---|---|
| Telemetry | Process-creation events **with full command line** (Event ID 4688 / Sysmon 1) | Minimum requirement; command lines are what flag `-p`, `-hp`, `-mhe=on`, split options |
| Telemetry | File system events (Sysmon 11 FileCreate, 2/23/26 FileDelete, 7 ImageLoad) | Sysmon 11 = file creation/overwrite; essential for staging-directory write detection |
| Telemetry | Network telemetry (Sysmon 3 NetworkConnect, 22 DNSQuery; or Zeek `conn.log`, flow logs) | Required to **correlate** staging → exfiltration (the staging signal alone is not conclusive) |
| Telemetry | Linux auditd (execve, file creation in `/tmp`, `/var/tmp`, `/dev/shm`) and macOS logs (Unified Logs / `log inspect`) | T1074 spans all three OS platforms (ESXi, IaaS, Linux, Windows, macOS) |
| Tooling | SIEM/EDR query capability (Splunk, KQL, Sigma, ELK) | T1074 detections are correlation queries, not single-event alerts |
| Analysis | Python 3.8+ for walkthrough/validations scripts (optional; the skill ships a detector) | For scoring and report generation |
| Baseline | Legitimate archival/backup activity (preferably whitelisted by service account + parent) | Backups and normal compression are the dominant source of "archive" events |

**Current skill's stated prerequisites** are process creation + file system telemetry and Python 3.8+; they are correct but underspecified. Add explicit network telemetry (to catch the exfil follow-on), auditd/unified logs for Linux/macOS, and a baseline of legitimate archiving. **Do not alert on all archive usage** — backups and legitimate compression are common; hunt the *staging context*.

---

## 2. Signals (Detection Signals)

| # | Signal | Tactic | Source |
|---|---|---|---|
| S1 | Archive/utility tool execution with compression & encryption flags (`-p`, `-hp`, `-mhe=on`, `--encrypt`, `-r`, `-cmf`, `-kz`) | T1560.001 | Sysmon 1 / 4688 |
| S2 | Archive tool execution with **unusual parent** (Office (`winword.exe`, `excel.exe`), script host, remote-exec service, RMM) | T1560.001 | Sysmon 1 / ParentImage |
| S3 | New archive file written to a **staging directory** (`%TEMP%`, `%APPDATA%`, `C:\Users\Public`, `C:\ProgramData`, `C:\Windows\Temp`, web roots, `/tmp`, `/var/tmp`, `/dev/shm`, hidden dirs) | T1074.001 | Sysmon 11 / auditd / EDR FS |
| S4 | **Consolidation pattern**: bulk reads from multiple sensitive dirs → writes to a single output dir (often compressed/encrypted) | T1074.001 | Sysmon 11 / 4663 |
| S5 | Large new archive above a size threshold (typically >100 MB / 100,000,000 bytes, but tune per environment) | T1074.001 | Sysmon 11 |
| S6 | Split/multi-part archives (`.7z.001`, `.rar`, `.z01`, `.001`, `.tar.gz` components) — often used to evade single-file size gates | T1560.001 | Sysmon 11 |
| S7 | Password/encryption on the archive (SOPS, gpg, 7z `-p`, `-hp`, AES-XTS) — used to **defeat DLP at the boundary** | T1560.001 | Sysmon 1 |
| S8 | Archive **created by a process that normally does not archive** (e.g., `winword.exe -ArgumentList "-SaveAs"`, `powershell.exe -EncodedCommand`, `cmd.exe /c` issuing 7z) | T1560.001 | Sysmon 1 / ParentImage |
| S9 | Staging → **follow-on exfiltration**: archive then outbound transfer to unusual destination (Rclone, WinSCP, MEGA, Wasabi, S3, SFTP, cloud storage) | T1074 → T1567 | Sysmon 3 / network |
| S10 | Staging → **archive deletion** (`FileDelete` Event 23/26) after archive creation — common anti-forensic congestion | T1074.001 | Sysmon 23/26 / USN Journal `$UsnJrnl` |
| S11 | In-memory/dropped archives, or archives written to alternate data streams (`Zone.Identifier` via Sysmon 15) | T1560.001 | Sysmon 15 |
| S12 | Cloud staging: files copied into a VM/bucket, volume snapshot, or `COPY`/`GET` into a temp/stage area (Snowflake `COPY` to temporary stage, cloud bucket staging) | T1074.002 | Cloud audit logs |
| S13 | Remote staging: files consolidated on a network share or VMFS volume from root CLI / remote agents | T1074.002 | SMB/CIFS + file events |
| S14 | Native binary usage: `tar`/`gzip`/`bzip2`/`xz` (Linux), `zip` (Windows, often preinstalled), `makecab`/`diantz`/`xcopy`/`certutil` (LOLBins), `Compress-Archive` (PowerShell) | T1560.001 | Sysmon 1 / 7 / 4688 |

**Relation to MITRE ATT&CK:**
- **T1074** `Data Staged` (Collection): T1074.001 Local Data Staging; T1074.002 Remote Data Staging.
- **T1560** `Archive Collected Data` (Collection): T1560.001 Archive via Utility; T1560.002 Archive via Library; T1560.003 Archive via Custom Method.
- The staged data is then moved by exfiltration techniques (T1041, T1567, T1048, etc.).

---

## 3. Techniques (Adversary Techniques / How They Do It)

### 3.1 Native / built-in utilities
- **Windows:** `Compress-Archive` (PowerShell), `makecab.exe`, `diantz.exe` (CAB), `xcopy`/`robocopy`, `certutil` (Base64 encode), `zip`/`tar` (preinstalled on many systems), `PowerShell` with .NET compression APIs, WMI/PS remoting to pull and stage files.
- **Linux/macOS:** `tar` + `gzip`/`bzip2`/`xz`, `zip`, `ditto` (macOS), `rsync`, `scp`, `curl`/`wget` to stage into a VM/bucket, `hdiutil` (macOS).
- Why it matters: native binaries **blend into admin activity**; a binary-only whitelist generates heavy FP. Detect the *context* (parent, path, flags, destination), not just the binary.

### 3.2 Third-party archive utilities (T1560.001)
- **7-Zip:** `7z a -pPASSWORD -mhe=on archive.7z C:\path\` (password + high compression + header encryption). `-v` for volume/split archives (`.7z.001`).
- **WinRAR:** `rar a -hp"password" -r archive.rar C:\Users\*\Documents\`; `-ep1` to exclude paths; `winrar.exe` renamed copies.
- **WinZip**, `zip`/`unzip`.
- Why it matters: 7z/RAR with `-p`/`-hp` is the signature of staging-to-defeat-DLP; archives at `ProgramData`, `C:\Users\Public`, `%TEMP%`, or `C:\Windows\Temp` are strong signals.

### 3.3 Libraries / custom methods (T1560.002 / T1560.003)
- Python libraries (`rarfile`, `libzip`, `zlib`, `zipfile`, `gzip`), PowerShell .NET (`System.IO.Compression`), custom binaries compiled with compression libraries.
- Detection approach: correlate process lineage (Python/PowerShell/.NET) with library (`Image Load`/module) loads and archive file creation.
- These are lower-volume and often more targeted (custom malware, stealers, red-team tools).

### 3.4 Local data staging (T1074.001)
- Copy files from multiple directories into one central location (temp, public profile, ProgramData, a network share) — often by **interactive admin or script**, batch `copy`/`move`, then archive.
- Adversaries do this to **minimize the number of connections** to C2 and evade detection.

### 3.5 Remote data staging (T1074.002)
- Files moved to a **remote system / network share** / VMFS volume, or staged in a cloud instance/volume before exfiltration.
- Detection: SMB/CIFS writes to share roots + local archive creation; file copies to cloud buckets via `aws s3 cp`, `gsutil`, `azcopy`; cloud instance creation + staging within the instance.

### 3.6 Anti-detection / anti-forensic techniques
- **Password/AES encryption** (`-mhe`, `-hp`, gpg, SOPS) to defeat DLP content inspection before exfil.
- **Split archives** (`.7z.001`, `.z01`, multi-part) to evade single-file size thresholds.
- **Rename / move** the archive after creation to evade path-based signatures.
- **Delete the archive** after transfer (`$UsnJrnl` / MFT preserves size and names).
- **In-memory staging** and alternate data streams to hide content.

### 3.7 Alternate exfiltration-adjacent tools used for staging
- **RMM / remote management software** → then Rclone, WinSCP, FileZilla, MEGA, cloud storage sync. Microsoft (and others) observe RMM → Rclone/cloud-upload sequences as a staging signal.
- **Backup tools** (Veeam, Windows Backup, Mac Time Machine) abused as stage-and-move utilities.

---

## 4. Validation

| Validation type | What to do | Success criteria |
|---|---|---|
| **Analytical validation** | Confirm detections map to ATT&CK technique IDs (T1074.001, T1074.002, T1560.001, T1560, etc.) and produce a hunt report with MITRE mapping | Each rule has a documented ATT&CK mapping and analytic logic |
| **Positive-logic test** | Inject known staging scenarios into test data (7z with `-p`/`-mhe=on` into `%TEMP%`, `Compress-Archive` from multiple source dirs, `tar` into `/tmp`) and run the detector | 100% detection of injected cases; no missed key cases |
| **Negative-logic test** | Run the detector against baseline: daily backups, software-deployment archives, dev/job archives, sync-tool activity | Precision holds; no cascade of false positives |
| **Precision / recall (statistic)** | Over a rolling 30-day window, compute precision (of alerts that are true positives) and recall (of known injected cases) | Tune thresholds; document the baseline precision target |
| **Correlation with exfil** | Pair with `unusual-outbound` hunt; confirm staging events precede outbound transfer within a defined time window (e.g., 4 h) | Staging events are *temporally correlated* with follow-on transfer |
| **Red-team validation** | Use Atomic Red Team T1074.001 test (mkdir `/tmp/staging`; `cp` files; `tar -czf`) and/or a controlled RMM → Rclone chain | Red team reproduces the detection; room for improvement is recorded |
| **DRP / review** | DoD Defense Review Process, or equivalent vendor review for observability products | Findings routed through the review process for remediation |
| **Tuning feedback** | Log FP and FN examples; feed back into thresholds and whitelist rules | FP rate decreases without a meaningful recall drop across weeks |

**Metrics to track:** precision (alert-to-true-positive ratio), recall (detected vs. known injected cases), alert volume by rule, and time-to-detect (TTD) from staging event to analyst triage.

---

## 5. FP Rules (False-Positive Reduction)

| FP source | Why it triggers | Rule to reduce FP |
|---|---|---|
| Daily/backed-up archives (Veeam, Windows Backup, Mac Time Machine) | Archive tool writes to staging paths on schedule | Whitelist by **full path + service account + parent**, then by schedule |
| Software deployment / IT packaging archives | 7z/rar used to install packages | Exclude known deployment tools & approved service accounts; require interactive or sensitive-path context |
| Legitimate admin compression (dev, log roll, export) | Batch `tar`/`Compress-Archive` | Require **sensitive-path context** or unusual parent; or dry-run alert first |
| Backup sync tools (Rclone, WinSCP, rsync, cloud sync) | Bulk copy to cloud/exfil-ish destinations | Whitelist sanctioned sync tools; alert on Rclone/Rclone-named variants when not in a known backup job |
| `certutil`, `makecab`, `xcopy`, native `tar`/`zip` | Normal admin tasks | Detect with **flags + destination**: `-p`/`-mhe`, `-hp`, staging path, sensitive source |
| Split archives (`.z01`, `.001`) | Common backup/archiving output | Do not alert on `.001`/`.z01` alone; alert only when paired with an image/command that indicates intent |
| Mac/Unix `ditto`/`hdiutil` automation | macOS admin automation | Require **non-terminal parent** or user-dir staging context |
| Cloud-native admin (S3 copy, Snowflake `COPY` to stage) | Legitimate operations | White-list by IAM/service account and destination; alert only on sensitive-source paths |

**Rule of thumb:** archive-tool detection must be **context-gated** — combine (a) tool + compression/encryption flags, (b) staging-path write, (c) sensitive-source reads, (d) unusual parent. Any single signal is a weak FP/missed-signal trade-off.

---

## 6. Edge Cases

| Edge case | Impact | Handling |
|---|---|---|
| Split/archive-with-padding archives | Bypass single-file size gates | Detect volume options `-v`, `.7z.001`, `.z01`; size-gate on the *total* staged bytes, not just one file |
| Password/AES-256/SOPS/GPG encrypted archives | Defeat boundary DLP; hard to inspect in transit | Alert on **archive type + flags** even when content is opaque; pair with endpoint staging detection |
| In-memory staging / PowerShell `Compress-Archive` | No file-write event on endpoint | Add command-line + parent analysis; correlate with file system events where they exist |
| SPLAT / switched-disk storage (blocks, deduped file copies) | File-store events undercount real copied bytes | Use process + network signals as primary, file-store as corroborating |
| Cloud staging (bucket → VM, snapshot, `COPY` to temp stage) | SIEM event source differs | Include cloud audit logs + data-plane APIs in the telemetry set; alert on `COPY`/`GET` into a temp/stage area |
| Remote staging (SMB share root, VMFS) | File events span hosts | Correlate file-write events with host + share context; alert when staging root != local profile |
| macOS `ditto`/`hdiutil` | Legitimate admin use is common | Rule by **parent + destination**, not binary; use `log`/Unified Logs with process identity |
| Log/timestamp manipulation (`FileCreateTime` Event 2) | Evade creation-time analysis | Rely on process creation + file-write sequence, not file creation time |
| `$UsnJrnl` / MFT preservation after delete | Staging evidence survives archive deletion | Monitor delete-after-archive chains (Event 23/26 + USN Journal) |
| Large legitimate data movement (HSM, ETL, disk imaging) | High volume | Use path + parent + volume gate (e.g., >X GB from non-document sources); require sensitivity context |
| Linux/macOS native tools (`tar`/`zip`) as admin default | High false-positive risk | Combine binary + flags + **dest dir** + **parent**; exclude known maintenance windows |

**SOPS-specific edge case:** SOPS encrypts only *leaf values* of YAML/JSON/ENV/INI; the surrounding structure/keys stay in cleartext, so header/structure analysis can still reveal staged secrets. Note that SOPS encrypted files are **binary in BINARY mode** and that a compromised AWS console grants KMS key access (threat-model note), so do not treat SOPS as an exfiltration-avoidance control by itself.

---

## 7. Examples (Concrete Detection Examples)

### 7.1 Sigma rule — local data staging (T1074.001 / T1560.001)
```yaml
title: Data Collection and Staging Activity
id: 1a2b3c4d-ef56-7890-abcd-ef1234567890
status: experimental
description: Detects data collection and staging patterns including archive creation and staging directory usage
references:
  - https://attack.mitre.org/techniques/T1074/
  - https://attack.mitre.org/techniques/T1560/001/
author: SOC Team
date: 2026-02-16
tags:
  - attack.collection
  - attack.t1074
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    CommandLine|contains:
      - '7z.exe a'
      - 'rar.exe a'
      - 'Compress-Archive'
      - 'tar -czf'
  filter:
    ParentImage|endswith:
      - '\backup.exe'
  condition: selection and not filter
falsepositives:
  - Legitimate administrative activity
  - Authorized testing
level: medium
```

### 7.2 Sigma rule — archive tool on sensitive directories (PHI/exfiltration precursor)
```yaml
title: Archive Utility Staging Suspected Patient Data Directories
id: 3f8c2a91-7d4e-4b1a-9e6f-2c5d8a1b4f70
status: experimental
description: Detects compression/archiving tools executed against directories commonly containing exported PHI, EHR reports, or billing data
references:
  - https://attack.mitre.org/techniques/T1560/001/
  - https://www.hipaajournal.com/mid-florida-dermatology-plastic-surgery-data-breach/
author: Security Arsenal
date: 2026-02-14
tags:
  - attack.collection
  - attack.t1560.001
logsource:
  category: process_creation
  product: windows
detection:
  selection_tool:
    Image|endswith:
      - '\7z.exe'
      - '\7za.exe'
      - '\rar.exe'
      - '\winrar.exe'
  selection_path:
    CommandLine|contains:
      - 'patient'
      - 'ehr'
      - 'emr'
      - 'phi'
      - 'billing'
      - 'medical_records'
      - 'export'
  condition: selection_tool and selection_path
falsepositives:
  - Scheduled EHR backup jobs (identify and whitelist by service account and parent process)
  - MSP maintenance scripts
level: high
```

### 7.3 Splunk SPL (from the skill's reference)
```spl
index=sysmon EventCode=1
| where match(Image, "(?i)(7z|rar|winrar|tar|zip)\.exe$")
| stats count by User, Image, CommandLine, ParentImage
| where count > 3

index=sysmon EventCode=11
| where match(TargetFilename, "(?i)\\(temp|programdata|\$recycle)\.*\\.(zip|7z|rar|tar)")
| stats dc(TargetFilename) as unique_files, sum(FileSize) as total_bytes by User
| where total_bytes > 104857600
```

### 7.4 Elastic KQL (from the skill's reference)
```kql
process.name: ("7z.exe" or "rar.exe" or "winrar.exe")
  and process.args: ("-p*" or "-hp*" or "-mhe=on")

file.path: (*\Temp\*.zip or *\Temp\*.7z or *\ProgramData\*.rar)
  and event.action: "creation"
```

### 7.5 Microsoft Defender XDR hunting query (rclone + staging chain)
```kusto
DeviceProcessEvents
| where Timestamp > ago(2d)
| where FileName =~ "rclone.exe" or ProcessVersionInfoOriginalFileName =~ "rclone.exe"
| where ProcessCommandLine has_all ("copy ", "--config rclone_uploader.conf", "--transfers 16", "--checkers 16", "--buffer-size 64M", "--max-age=3y", "--exclude *.mdf")
```

### 7.6 Atomic Red Team test (T1074.001)
```bash
# Simulate local data staging
mkdir /tmp/staging
cp /home/user/Documents/*.pdf /tmp/staging/
tar -czf /tmp/staging/exfil.tar.gz /tmp/staging/*.pdf
```

### 7.7 Example detection chain (order matters)
1. **Event 1** — `7z.exe a -p -mhe=on` spawned by `winword.exe` (unusual parent) writing `C:\Users\Public\report.7z`.
2. **Event 2** — `C:\Users\Public\report.7z` created (Sysmon 11) with size > threshold.
3. **Event 3** — within 4 h, `rclone.exe copy` to an external cloud domain from the same host.
4. **Result** — staging chain + follow-on exfil → high-confidence incident.

---

## 8. Sources

### Primary (authoritative)
- MITRE ATT&CK — **T1074 Data Staged** (Enterprise, v20): https://attack.mitre.org/techniques/T1074/
- MITRE ATT&CK — **T1074.001 Local Data Staging** / **T1074.002 Remote Data Staging**: https://attack.mitre.org/techniques/T1074/001/ and /002/
- MITRE ATT&CK — **T1560 Archive Collected Data**: https://attack.mitre.org/techniques/T1560/
- MITRE ATT&CK — **T1560.001 Archive via Utility** / T1560.002 / T1560.003: https://attack.mitre.org/techniques/T1560/001/
- MITRE ATT&CK — **Detection Strategy DET0014 (Data Staging Prior to Exfiltration)** and sub-analytics (AN0040–AN0044): https://attack.mitre.org/detectionstrategies/DET0014/
- MITRE D3FEND — **Data Staged (T1074)**: https://d3fend.mitre.org/offensive-technique/attack/T1074/
- Microsoft Learn — **Sysmon events** (Event IDs 1, 2, 3, 7, 11, 15, 23, 26, 29; Event Filtering): https://learn.microsoft.com/windows/security/operating-system-security/sysmon/sysmon-events
- Microsoft — **Sysmon (Sysinternals)**: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon

### Detection references
- AnalystAIPack — **Hunting Data Staging and Archiving** (comparable skill): https://github.com/meltedinhex/analyst-ai-pack/tree/main/skills/hunting-data-staging-and-archiving
- SOC-SOP — **Sigma rule `win_data_collection_staging.yml`** + Data Exfiltration playbook: https://github.com/nutthakorn7/SOC-SOP
- Security Arsenal — **Sigma rules for PHI exfiltration / archive staging / rclone**: https://securityarsenal.com
- NHIMG — **T1560 and T1074: Detect Data Archiving and Staging** (analytic guidance, DLP caveats): https://nhimg.org/mitre-attandck-t1560-archive-and-staging-guide
- ManageEngine — **MITRE ATT&CK Collection (TA0009)** (T1074/T1560 log rules): https://www.manageengine.com/log-management/mitre-attack/collection.html
- UTMStack — **Data Exfiltration Prevention: Controls and Detection Guide** (staging signals, DLP): https://utmstack.com/data-exfiltration-prevention/
- Jazz Security — **How attackers get data out without triggering EDR alerts** (T1560 staging + DLP bypass): https://jazz.security/dlp-explained/dlp-basics/how-attackers-get-data-out-without-triggering-edr/

### Real-world / threat-intel references (used as Procedure Examples / usage examples)
- Microsoft Threat Intelligence — **Volt Typhoon** (LOLBins + password-protected archive staging): https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/
- Microsoft — **Cross-tenant helpdesk impersonation to data exfiltration** (Rclone staging): https://www.microsoft.com/en-us/security/blog/2026/04/18/crosstenant-helpdesk-impersonation-data-exfiltration-human-operated-intrusion-playbook/
- Microsoft — **Sapphire Sleets macOS intrusion** (ZIP archiving): https://www.microsoft.com/en-us/security/blog/2026/04/16/dissecting-sapphire-sleets-macos-intrusion-from-lure-to-compromise/
- FBI/IC3 — **FLASH-20260320-001** (VOID MANTICORE staging): https://www.ic3.gov/CSA/2026/260320.pdf
- CrowdStrike — **OverWatch 2022** (Aquatic Panda staging), **M-Trends 2020** (staging prevalence)
- Mandiant — **M-Trends 2020**, **APT1**, **APT41** (makecab + RAR staging)
- CISA — **AA23-320A Scattered Spider** (centralized database staging)
- MITRE — **Attack v20 release blog**: https://medium.com/mitre-attack/attack-v20-9701dd75ffb4

### Tooling / product references
- 7-Zip: https://www.7-zip.org/
- WinRAR: https://www.rarlab.com/
- WinZip: https://www.winzip.com/win/en/
- SOPS (Security section; threat model for KMS/PGP): https://getsops.io/docs/security/
- Atomic Red Team — T1074.001: https://github.com/redcanaryco/atomic-red-team/tree/master/atomics/T1074.001

---

## Gaps Identified in the Current Skill

1. **Missing network telemetry** — the skill is file/process-only; add a "staging → exfil" correlation signal (Sysmon 3 / Zeek / flow / cloud audit) as a first-class signal.
2. **Missing Linux/macOS telemetry** (auditd, unified logs) — T1074 spans Linux/macOS; the current script only has Windows staging paths.
3. **No explicit sub-technique mapping guidance** — clarify T1074.001 vs T1074.002 vs T1560.001/002/003 in the output mapping.
4. **No Validation section** — add the validation table above (positive/negative-logic test, precision/recall, DRP).
5. **No FP rules / edge case documentation** — the current README-style content lacks FP reduction and anti-forensic edge cases.
6. **Examples reference an unverified Sigma snippet** — the `SOC-SOP` sigma rule and the Security Arsenal rules are from public repos; the skill's internal `api-reference.md` signatures were manually authored. Verify command-line/token patterns against current Sysmon/SIEM documentation before shipping.
