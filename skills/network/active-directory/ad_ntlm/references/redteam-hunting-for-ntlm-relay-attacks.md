---
name: hunting-for-ntlm-relay-attacks
description: Detects NTLM relay attacks (MITRE T1557.001) by analyzing Windows Event
  ID 4624 logon type 3 with NTLMSSP authentication, flagging IP-to-hostname mismatches,
  Responder/LLMNR poisoning signatures, SMB signing status, and anomalous cross-domain
  authentication patterns. Use when investigating credential-relay activity in Active
  Directory or building detections for NTLM relay and coercion-based attacks.
domain: cybersecurity
subdomain: threat-hunting
tags:
- NTLM-relay
- Windows-events
- Event-4624
- NTLMSSP
- Responder
- SMB-signing
- credential-access
- T1557.001
- Active-Directory
version: '1.0'
author: mahipal
license: Apache-2.0
d3fend_techniques:
- Application Protocol Command Analysis
- Network Isolation
- Network Traffic Analysis
- Client-server Payload Profiling
- Network Traffic Community Deviation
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
- T1003
---

# Hunting for NTLM Relay Attacks

## Overview

NTLM relay attacks intercept and forward NTLM authentication messages to gain unauthorized access to network resources. Attackers use tools like Responder for LLMNR/NBT-NS poisoning and ntlmrelayx for credential relay. This skill detects relay activity by querying Windows Security Event 4624 (successful logon) for type 3 network logons with NTLMSSP authentication, identifying mismatches between WorkstationName and source IpAddress, detecting rapid multi-host authentication from single accounts, and auditing SMB signing configuration across domain hosts.


## When to Use

- When investigating security incidents that require hunting for ntlm relay attacks
- When building detection rules or threat hunting queries for this domain
- When SOC analysts need structured procedures for this analysis type
- When validating security monitoring coverage for related attack techniques

## Prerequisites

- Python 3.9+ with Windows Event Log access or exported logs
- Windows Security audit logging enabled (Event ID 4624, 4625, 5145)
- Network access for SMB signing status checks

## Key Detection Areas

1. **IP-hostname mismatch** — WorkstationName in Event 4624 does not resolve to the source IpAddress
2. **NTLMSSP authentication** — logon events using NTLM instead of Kerberos from domain-joined hosts
3. **Machine account relay** — computer accounts (ending in $) authenticating from unexpected IPs
4. **Rapid authentication** — single account authenticating to multiple hosts within seconds
5. **Named pipe access** — Event 5145 showing access to Spoolss, lsarpc, netlogon, samr pipes
6. **SMB signing disabled** — hosts not enforcing SMB signing, enabling relay attacks

## Output

JSON report with suspected relay events, IP-hostname correlation anomalies, SMB signing audit results, and MITRE ATT&CK mapping to T1557.001.

## Prerequisites

- **Python 3.9+** with Windows Event Log access (or exported `.evtx` logs) — skill file.
- **Windows Security audit logging must be enabled** for Event IDs 4624 (successful logon), 4625 (failed logon), and 5145 (object access) — skill file; [Microsoft 4624 reference](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624).
- **NTLM audit enabled on domain controllers** — Microsoft Defender for Identity requires event 8004 auditable on DCs only: `Network security: Restrict NTLM: Audit NTLM authentication in this domain` = Enable all; `Audit Incoming NTLM Traffic` = Enable auditing for all accounts; `Audit all` outgoing NTLM — [Microsoft Defender for Identity deployment docs](https://learn.microsoft.com/en-us/defender-for-identity/deploy/configure-windows-event-collection).
- **Network access** for SMB signing status checks across hosts.
- **Telemetry correlation capability**: paired security-event and network-flow/NSM data (MITRE DET0462 AN1274 uses WinEventLog:Security + NSM:Flow).
- **Baseline data**: inventory of legitimate host→IP mappings (for IP/hostname correlation) and per-account source-host profiles — HTB CDEP, Elastic rules.

## Signals

| Signal | Evidence | Source |
|---|---|---|
| **4624 Type-3 with NTLM** | LogonType=3, AuthenticationPackageName=NTLM on a target host — the relay completion event (relayed auth from attacker's relay host) | [ManageEngine Log360](https://www.manageengine.com/log-management/mitre-attack/credential-access/adversary-in-the-middle-T1557.html); [Elastic 8.19 rule](https://www.elastic.co/guide/en/security/current/prebuilt-rule-8-19-13-potential-computer-account-ntlm-relay-activity.html) |
| **IP→workstation mismatch** | `WorkstationName` does **not** resolve to `IpAddress` (e.g., event shows `SMBSERVER`, `WKSTN002`, `NULL`, or empty workstation, while `IpAddress` is an unknown/rogue host) | [Impacket wiki](https://github.com/rseclabs/Impacket-Wiki/blob/main/06_relay_attacks/ntlmrelayx.md); [HTB CDEP](https://www.hackthebox.com/blog/ntlm-relay-attack-detection); [cipherdrake writeup](https://github.com/cipherdrake/cipherdrake-writeups/blob/main/ctf/ntlm-relay-hostname-ip-mismatch-fieldnote-public.md) |
| **Computer-account relay** | Machine account (username ending in `$`, e.g., `DC01$`) authenticating from a host other than the host that owns the account; classic RBCD/Shadow Credentials/SMB-relay indicator | [Elastic rule](https://www.elastic.co/guide/en/security/current/prebuilt-rule-8-19-13-potential-computer-account-ntlm-relay-activity.html); [ManageEngine](https://www.manageengine.com/log-management/mitre-attack/credential-access/adversary-in-the-middle-T1557.html) |
| **DC coerced to authenticate** | 4624, NTLM, account `DC01$`, WorkstationName = attacker host, LogonType 3 — DC authenticating to a non-DC host via NTLM | [ManageEngine Log360](https://www.manageengine.com/log-management/mitre-attack/credential-access/adversary-in-the-middle-T1557.html) |
| **Rapid multi-host auth (fan-out)** | One account (especially a machine account or privileged user) authenticating to multiple hosts within seconds via NTLM | [skill file](https://github.com/Upstage-Hermes/cyber/blob/main/capabilities/redteam/ntlm/hunting-for-ntlm-relay-attacks/SKILL.md) |
| **Named-pipe access (5145)** | Event 5145 on `Spoolss`, `lsarpc`, `netlogon`, `samr`, `srvsvc`, `dnsserver`, `dhcpserver`, `WinsPipe`, `FssagentRpc`, `eventlog`, `winreg` — coercion surface indicators | [Elastic rule](https://www.elastic.co/guide/en/security/current/prebuilt-rule-8-19-13-potential-computer-account-ntlm-relay-activity.html) |
| **LDAP writes (5136)** | Modifications to `msDS-AllowedToActOnBehalfOfOtherIdentity`, `msDS-KeyCredentialLink`, or group membership from computer accounts (post-relay `--delegate-access`, `--shadow-credentials`, `--escalate-user`) | [Impacket wiki](https://github.com/rseclabs/Impacket-Wiki/blob/main/06_relay_attacks/ntlmrelayx.md) |
| **AD CS certificate issuance anomalies** | Certificate requests for machine accounts (e.g., `DC01$`) from non-admin users on the AD CS web enrollment endpoint (ESC8) | [Microsoft Security Blog 2026](https://www.microsoft.com/en-us/security/blog/2026/10/30/help-desk-impersonation-ad-cs-abuse-investigating-esc1-esc8-intrusion-paths/); [Elastic rule](https://www.elastic.co/guide/en/security/current/prebuilt-rule-8-19-13-potential-computer-account-ntlm-relay-activity.html) |
| **NTLMv1 usage** | Any NTLMv1/LM authentication — legacy config artifact; directly crackable | [Impacket wiki](https://github.com/rseclabs/Impacket-Wiki/blob/main/06_relay_attacks/ntlmrelayx.md) |
| **Microsoft Defender for Identity alert** | `Suspected NTLM relay attack` / `Suspected NTLM relay attack (Exchange account)` / `Suspicious NTLM authentication` alerts (Classic + XDR), plus Defender for Endpoint `Possible NTLM relay attack` | [MDI classic alerts](https://www.learn.microsoft.com/en-us/defender-for-identity/alerts-mdi-classic); [MDI XDR alerts](https://learn.microsoft.com/en-us/defender-for-identity/alerts-xdr); [Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/10/30/help-desk-impersonation-ad-cs-abuse-investigating-esc1-esc8-intrusion-paths/) |
| **4625 failures** | 4625 (logon failure) for each relay attempt; not a success signal but corroborates — a failed relay still evidences the coercion | [Impacket wiki](https://github.com/rseclabs/Impacket-Wiki/blob/main/06_relay_attacks/ntlmrelayx.md); [Elastic rule](https://www.elastic.co/guide/en/security/current/prebuilt-rule-8-19-13-potential-computer-account-ntlm-relay-activity.html) |
| **4672 privilege activation** | Successful admin logon (Event 4672) with the same LogonId as the relayed 4624 — confirms the relayed session obtained elevated privileges | [Cyb3r-Monk KQL](https://github.com/Cyb3r-Monk/Threat-Hunting-and-Detection/blob/main/Credential%20Access/Potentially%20Relayed%20NTLM%20Authentication%20-%20MS%20Sentinel.md) |

## Techniques

- **Name resolution poisoning**: LLMNR (UDP 5355), NBT-NS (UDP 137), mDNS (UDP 5353) poisoning via Responder, NBNSpoof, Metasploit, or Inveigh — forces a victim to authenticate to an attacker-controlled host; NTLMv1/v2 hashes then captured and relayed. [MITRE T1557.001](https://attack.mitre.org/techniques/T1557/001/)
- **Forced authentication (T1187)**: SMB/WebDAV lure files, `.LNK`/`.SCF` icons pointing to remote resources, spearphishing attachments — forces outbound NTLM to an attacker host. [MITRE T1187](https://attack.mitre.org/techniques/T1187/)
- **Coercion primitives** (attacker forces a privileged target to initiate authentication):
  - **PetitPotam** — abuses `MS-EFSR` `EfsRpcOpenFileRaw` to coerce a DC into authenticating to any UNC path. [GitHub topotam/PetitPotam](https://github.com/topotam/PetitPotam)
  - **PrinterBug / SpoolSample** — abuses `MS-RPRN` `RpcRemoteFindFirstPrinterChangeNotificationEx` to coerce the Print Spooler. [GitHub leechristensen/SpoolSample](https://github.com/leechristensen/SpoolSample)
  - **DFSCoerce** — abuses `MS-DFSNM`.
  - **Coercer** — consolidated coercion tool (`p0dalirius/Coercer`).
- **IPv6 coercion**: `mitm6` — IPv6 DHCPv6/DNS spoofing; Windows prefers IPv6 by default, redirecting victims to attacker. [Impacket wiki](https://github.com/rseclabs/Impacket-Wiki/blob/main/06_relay_attacks/ntlmrelayx.md)
- **WPAD attacks**: `ntlmrelayx.py` HTTP server serves a WPAD proxy config that triggers HTTP NTLM authentication from victim browsers. [Impacket wiki](https://github.com/rseclabs/Impacket-Wiki/blob/main/06_relay_attacks/ntlmrelayx.md)
- **Relay targets**: SMB (→ local admin, secretsdump, psexec), LDAP/LDAPS (→ RBCD, Shadow Credentials, group escalation), HTTP/HTTPS (→ ADCS ESC8 certificate issuance, Exchange Web Services, RD Gateway), MSSQL (→ DB access, `xp_cmdshell` execution), IMAP/IMAPS/SMTP (→ mailbox/email access), RPC (→ WMI), WinRM (→ PowerShell remoting). [Impacket wiki](https://github.com/rseclabs/Impacket-Wiki/blob/main/06_relay_attacks/ntlmrelayx.md)
- **Post-relay exploitation chains**:
  - `--escalate-user` (LDAPS) — add user to Domain Admins.
  - `--delegate-access` (LDAPS) — full RBCD chain: create computer account → write `msDS-AllowedToActOnBehalfOfOtherIdentity` → `getST.py` S4U → `psexec`.
  - `--shadow-credentials` (LDAPS) — write `msDS-KeyCredentialLink` → PKINIT TGT via `pkinittools` → secretsdump / lateral movement.
  - `--adcs` (HTTPS) — ESC8: relay to AD CS web enrollment with `DomainController` template → certificate → PKINIT TGT → DCSync `krbtgt`.
  - `--remove-mic` (CVE-2019-1040) and `--remove-sign-seal` (CVE-2025-33073) — strip integrity/integrity flags from relayed messages.
- **NtLM relay theory**: the NTLM AUTHENTICATE_MESSAGE does not bind to the target service; a client's response to one server's challenge is valid against any server. Every relay reduces to this pattern. [Impacket wiki](https://github.com/rseclabs/Impacket-Wiki/blob/main/06_relay_attacks/ntlmrelayx.md)
- **NTLM signing/channel-binding mitigations** (what blocks relay): SMB signing (mandatory by default on Windows Server 2025 DCs, and member servers from 2025), LDAP signing + channel binding (default from Windows Server 2022 23H2+), EPA on TLS endpoints (default for AD CS from Server 2025), MIC (2019), channel binding for LDAPS/AD CS (2022+). [Impacket wiki](https://github.com/rseclabs/Impacket-Wiki/blob/main/06_relay_attacks/ntlmrelayx.md); [Microsoft Security Blog 2025](https://www.microsoft.com/en-us/windows-server/blog/2025/12/09/microsofts-guidance-to-help-mitigate-critical-threats-to-active-directory-domain-services-in-2025/)

## Validation

- **Attack-chain simulation in a lab**: build a deliberately weak domain (SMB signing NOT enforced, LDAP signing NOT enforced, AD CS Web Enrollment default-enabled); run the attack chain scenario-by-scenario, then re-run against the same lab after applying hardening controls, comparing before/after — the canonical validation method recommended by MITRE and Impacket wiki authors. [Impacket wiki](https://github.com/rseclabs/Impacket-Wiki/blob/main/06_relay_attacks/ntlmrelayx.md)
- **Hypothesis testing**: test each detection signal in isolation against a known relay event, then combine signals into a multi-condition rule (MITRE detection-strategy method).
- **Correlation of timelines**: pin the name-resolution poisoning event, the 4624 relay completion, the 5136 LDAP write, and the certificate issuance to the same UTC minute for proof (cipherdrake writeup).
- **MITRE ATT&CK alignment**: map each detection rule to the correct technique/tactic IDs (T1557.001, T1187, T1550.002, T1098, T1134.005, T1649) — [MITRE ATT&CK technique pages](https://attack.mitre.org/techniques/T1557/001/), [DET0462](https://attack.mitre.org/detectionstrategies/DET0462/), [T1187](https://attack.mitre.org/techniques/T1187/), [T1550.002](https://attack.mitre.org/techniques/T1550/002/).
- **Detection-fidelity testing**: use Elasticsearch/Elastic Security 8.19 prebuilt rules as a reference implementation; verify tuned rules produce no dropped alerts in a production replay.
- **Tool-signature validation**: verify alerts fire for known tools (Responder, ntlmrelayx, PetitPotam, SpoolSample, DFSCoerce, mitm6, Coercer, ADCSPwn) — [ManageEngine Log360 prebuilt rules](https://www.manageengine.com/log-management/mitre-attack/credential-access/adversary-in-the-middle-T1557.html).
- **Human review**: because NTLM relay detection is moderate-difficulty with tool detection reliable and protocol abuse harder, validate with analyst review of alert context. [ManageEngine Log360](https://www.manageengine.com/log-management/mitre-attack/credential-access/adversary-in-the-middle-T1557.html)

## FP Rules

- **Multi-homed hosts**: exclude logons where `IpAddress` is on the same host that owns the account (peer-to-peer file copy over SMB from the same machine, admin share access) — [Elastic rule](https://www.elastic.co/guide/en/security/current/prebuilt-rule-8-19-13-potential-computer-account-ntlm-relay-activity.html)
- **Workstation→workstation logons**: legitimate administrative/workstation-to-workstation logons (e.g., admin workstation calling another workstation via SMB, PsExec); use per-account source-host baselines.
- **Known server IPs / gateways**: exclude routers, DCs, and infrastructure IPs (e.g., `.1`/`.2` in HTB's example) from anomaly checks.
- **SNAT/load-balanced subnets**: exclude source-subnets that use network address translation (e.g., `1.0.0.0/26`) — [Cyb3r-Monk KQL](https://github.com/Cyb3r-Monk/Threat-Hunting-and-Detection/blob/main/Credential%20Access/Potentially%20Relayed%20NTLM%20Authentication%20-%20MS%20Sentinel.md)
- **Legitimate NTLM clients**: backup and scanning tools, legacy apps that still use NTLM, workgroup/non-domain-joined systems, some SharePoint/OWA deployments; exclude by account and application context.
- **MACHINE logon exclusion**: exclude machine-account logons where the 4624 `IpAddress` matches the machine account's owning host (normal `Machine logon` events).
- **Non-admin sessions**: exclude sessions without elevated tokens (e.g., `ElevatedToken <> 0x1843`) when focusing on privileged-relay impact — [Cyb3r-Monk KQL](https://github.com/Cyb3r-Monk/Threat-Hunting-and-Detection/blob/main/Credential%20Access/Potentially%20Relayed%20NTLM%20Authentication%20-%20MS%20Sentinel.md)
- **Tool-signature evasion**: `ntlmrelayx.py` default workstation names (`SMBSERVER`, `NULL`, `''`) only catch default config; pair with behavioral detection since custom server names evade name-based rules. [Impacket wiki](https://github.com/rseclabs/Impacket-Wiki/blob/main/06_relay_attacks/ntlmrelayx.md)
- **LDAP/SMB admin traffic**: legitimate admin shares and legitimate domain computer service account logons (e.g., `SERVICENAME$`) can look machine-account-like; treat as suspicious only when combined with other signals.

## Edge Cases

- **Default relay workstation names**: `SMBSERVER`, `NULL`, and empty `WorkstationName` are the classic signature but are trivially changed by admins — never rely on them alone. [Impacket wiki](https://github.com/rseclabs/Impacket-Wiki/blob/main/06_relay_attacks/ntlmrelayx.md)
- **Computer accounts vs user accounts**: coercion techniques (PetitPotam, PrinterBug) trigger authentication from the *target's computer account* (e.g., `WS01$`), not a user — computer accounts have SPNs and write access to their own `msDS-AllowedToActOnBehalfOfOtherIdentity` and `msDS-KeyCredentialLink`, enabling RBCD and Shadow Credentials. [Impacket wiki](https://github.com/rseclabs/Impacket-Wiki/blob/main/06_relay_attacks/ntlmrelayx.md)
- **DC machine account to non-DC**: almost never normal; the single broad detection target that catches all coercion variants. [ManageEngine Log360](https://www.manageengine.com/log-management/mitre-attack/credential-access/adversary-in-the-middle-T1557.html)
- **Patching status**: CVE-2019-1040 (MIC removal) and CVE-2025-33073 (sign/seal removal) are 2025-era patches still being rolled out; older environments remain vulnerable — check patch status before relying on signing-based controls. [Impacket wiki](https://github.com/rseclabs/Impacket-Wiki/blob/main/06_relay_attacks/ntlmrelayx.md); [Microsoft Security Blog 2025](https://www.microsoft.com/en-us/windows-server/blog/2025/12/09/microsofts-guidance-to-help-mitigate-critical-threats-to-active-directory-domain-services-in-2025/)
- **NTLM signing defaults**: SMB signing not mandatory until 2025; LDAP signing not default until Windows Server 2022 23H2+; EPA not default until 2022+. Production AD in 2026 can still be relay-vulnerable on at least one path. [Impacket wiki](https://github.com/rseclabs/Impacket-Wiki/blob/main/06_relay_attacks/ntlmrelayx.md)
- **Event field reliability**: workstation name and IP are populated only from what the protocol shares — Kerberos network logons often have no workstation name, and NTLM logons often have no IP details. [Microsoft 4624 reference](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624); [EpicDetect](https://epicdetect.io/blogs/windows-event-id-4624-logon-types)
- **Audit-policy gaps**: 5136 (LDAP writes) and coercion-side events require specific audit policy enablement and aren't captured by default — the DC-NTLM-to-non-DC signal remains the broadest detection. [Impacket wiki](https://github.com/rseclabs/Impacket-Wiki/blob/main/06_relay_attacks/ntlmrelayx.md)
- **MachineAccountQuota = 0** blocks the `--delegate-access` chain (computer account creation step) but not other relay paths. [Impacket wiki](https://github.com/rseclabs/Impacket-Wiki/blob/main/06_relay_attacks/ntlmrelayx.md)
- **Protected Users group**: prevents NTLM authentication for members, blocking user-credential relay for those accounts. [Impacket wiki](https://github.com/rseclabs/Impacket-Wiki/blob/main/06_relay_attacks/ntlmrelayx.md)
- **Multi-vector correlation**: use 5136 + 4624 + 5145 + AD CS enrollment + DNS cache poisoning events together, not any single event in isolation. [MITRE DET0462](https://attack.mitre.org/detectionstrategies/DET0462/)
- **Azure AD / Entra ID hybrid and cloud-only**: hybrid-joined machines and Azure AD joined devices can relay via the same NTLM protocol; escalate to cloud-side detections (MDI/XDR and Defender XDR) and check Azure AD同步 (synchronization) artifacts. [Microsoft Security Blog 2026](https://www.microsoft.com/en-us/security/blog/2026/10/30/help-desk-impersonation-ad-cs-abuse-investigating-esc1-esc8-intrusion-paths/)
- **DNS spoofing vs. natural name resolution**: a host answering name resolution for a name it does not own is the poisoner, regardless of how quietly it talks — detect "rogue responders" on UDP 5355/137. [cipherdrake writeup](https://github.com/cipherdrake/cipherdrake-writeups/blob/main/ctf/ntlm-relay-hostname-ip-mismatch-fieldnote-public.md)

## Examples

### 1. Classic 4624 relay completion (from HTB CDEP)
```
Event 4624, LogonType 3, Account = user@CORP, WorkstationName = WKSTN002,
IpAddress = 172.17.79.135 (unknown device; WKSTN002 is 172.17.79.136),
LogonProcessName = NTLMSSP
→ credential stolen from WKSTN002, relayed to the target.
```
[HTB CDEP](https://www.hackthebox.com/blog/ntlm-relay-attack-detection); [cipherdrake writeup](https://github.com/cipherdrake/cipherdrake-writeups/blob/main/ctf/ntlm-relay-hostname-ip-mismatch-fieldnote-public.md)

### 2. Computer-account relay (Elastic EQL)
```
authentication where host.os.type == "windows"
  and event.code in ("4624","4625")
  and winlog.logon.type == "Network"
  and winlog.event_data.AuthenticationPackageName == "NTLM"
  and endswith(user.name, "$") and user.name != "$"
  and source.ip != null and source.ip not in ("::1","127.0.0.1")
  and startswith(host.name, substring(user.name,0,-1))
  and not endswith(source.ip, host.ip)
  and not stringContains(host.ip, source.ip)
```
[Elastic rule 8.19](https://www.elastic.co/guide/en/security/current/prebuilt-rule-8-19-13-potential-computer-account-ntlm-relay-activity.html)

### 3. MITRE DET0462 analytics (AN1274)
```
Data sources: WinEventLog:Security (Event 4697 service creation; registry
  HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast),
  NSM:Flow (unusual LLMNR/NBT-NS responses; abnormal SMB auth correlated
  with poisoned sessions)
```
[MITRE DET0462](https://attack.mitre.org/detectionstrategies/DET0462/)

### 4. KQL — potentially relayed NTLM authentication (Cyb3r-Monk, Sentinel)
Filters 4624 by `LogonType==3`, `AuthenticationPackageName=="NTLM"`, workspace-vs-source-IP mismatch, excludes admin logon sessions without elevated tokens, requires a follow-up 4672 admin logon with the same LogonId, and excludes SNAT subnets — producing `Origin`, `RelayingDeviceIP`, `Target` fields.

[Cyb3r-Monk KQL](https://github.com/Cyb3r-Monk/Threat-Hunting-and-Detection/blob/main/Credential%20Access/Potentially%20Relayed%20NTLM%20Authentication%20-%20MS%20Sentinel.md)

### 5. KQL — NTLM fan-out / pass-the-hash lateral movement (rizko-d library)
```
SecurityEvent | where EventID == 4624 | where LogonType == 3
  | where AuthenticationPackageName =~ "NTLM"
  | where LogonProcessName in~ ("NtLmSsp","seclogo")
  | where TargetUserName !endswith "$"
  | summarize DestinationCount = dcount(Computer) by TargetUserName, IpAddress
  | where DestinationCount >= 3
```
[rizko-d kql-detection-library](https://github.com/rizko-d/kql-detection-library/blob/main/azure-sentinel/lateral-movement/pass-the-hash.kql)

### 6. Wire-level capture (Impacket wiki)
```
ntlmssp                       # all NTLM messages
ntlmssp.messagetype == 0x00000001  # NEGOTIATE
ntlmssp.messagetype == 0x00000002  # CHALLENGE
ntlmssp.messagetype == 0x00000003  # AUTHENTICATE
smb2 and ntlmssp              # SMB NTLM traffic
http and ntlmssp              # HTTP NTLM traffic
ldap and ntlmssp              # LDAP NTLM traffic
tcp.port == 6666              # ntlmrelayx RAW server
```
[Impacket wiki](https://github.com/rseclabs/Impacket-Wiki/blob/main/06_relay_attacks/ntlmrelayx.md)

### 7. Signature-based Sigma rule (Impacket wiki)
```
title: NTLM Authentication from Atypical Workstation
detection:
  selection:
    EventID: 4624
    LogonType: 3
    AuthenticationPackageName: 'NTLM'
    WorkstationName:
      - 'SMBSERVER'
      - 'NULL'
      - ''
  condition: selection
level: medium
```
[Impacket wiki](https://github.com/rseclabs/Impacket-Wiki/blob/main/06_relay_attacks/ntlmrelayx.md)

## Sources

1. **MITRE ATT&CK** — T1557.001 Name Resolution Poisoning and SMB Relay; [attack.mitre.org/techniques/T1557/001](https://attack.mitre.org/techniques/T1557/001/)
2. **MITRE ATT&CK detection strategy** — DET0462 Detect LLMNR/NBT-NS Poisoning and SMB Relay on Windows; [attack.mitre.org/detectionstrategies/DET0462](https://attack.mitre.org/detectionstrategies/DET0462/)
3. **MITRE ATT&CK** — T1187 Forced Authentication; [attack.mitre.org/techniques/T1187](https://attack.mitre.org/techniques/T1187/)
4. **MITRE ATT&CK** — T1550.002 Pass the Hash; [attack.mitre.org/techniques/T1550/002](https://attack.mitre.org/techniques/T1550/002/)
5. **Impacket wiki** — ntlmrelayx.py (complete technical reference, attack chains, Sigma rules, wire captures); [github.com/rseclabs/Impacket-Wiki](https://github.com/rseclabs/Impacket-Wiki/blob/main/06_relay_attacks/ntlmrelayx.md)
6. **Elastic Security 8.19** — Potential Computer Account NTLM Relay Activity (prebuilt rule + EQL + investigation guide); [elastic.co](https://www.elastic.co/guide/en/security/current/prebuilt-rule-8-19-13-potential-computer-account-ntlm-relay-activity.html)
7. **ManageEngine Log360** — Detecting NTLM Relay and AiTM (T1557) with SIEM, prebuilt rules, investigation workflow, remediation; [manageengine.com](https://www.manageengine.com/log-management/mitre-attack/credential-access/adversary-in-the-middle-T1557.html)
8. **Microsoft Security Blog (2026-10-30)** — Help Desk Impersonation to AD CS abuse (ESC1/ESC8 intrusion paths); [microsoft.com](https://www.microsoft.com/en-us/security/blog/2026/10/30/help-desk-impersonation-ad-cs-abuse-investigating-esc1-esc8-intrusion-paths/)
9. **Microsoft (2025-12-09)** — Guidance to help mitigate critical threats to AD DS in 2025 (authentication relay attacks); [microsoft.com](https://www.microsoft.com/en-us/windows-server/blog/2025/12/09/microsofts-guidance-to-help-mitigate-critical-threats-to-active-directory-domain-services-in-2025/)
10. **Microsoft Defender for Identity** — Classic security alerts (Suspected NTLM relay attack, Suspected NTLM relay attack (Exchange account)); [learn.microsoft.com](https://www.learn.microsoft.com/en-us/defender-for-identity/alerts-mdi-classic)
11. **Microsoft Defender for Identity XDR alerts**; [learn.microsoft.com](https://learn.microsoft.com/en-us/defender-for-identity/alerts-xdr)
12. **Microsoft Defender for Identity deployment** — Configure Windows event auditing (NTLM audit settings on DCs); [learn.microsoft.com](https://learn.microsoft.com/en-us/defender-for-identity/deploy/configure-windows-event-collection)
13. **Hack The Box CDEP** — NTLM relay attack detection (4624 field analysis, IP/hostname correlation, remediation); [hackthebox.com](https://www.hackthebox.com/blog/ntlm-relay-attack-detection)
14. **CipherDrake writeup** — ntlm-relay hostname-IP mismatch (classic field analysis); [github.com](https://github.com/cipherdrake/cipherdrake-writeups/blob/main/ctf/ntlm-relay-hostname-ip-mismatch-fieldnote-public.md)
15. **Microsoft 4624 reference** — Event fields (LogonType, WorkstationName, IpAddress, AuthenticationPackageName, LmPackageName); [learn.microsoft.com](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
16. **Cyb3r-Monk KQL** — Potentially Relayed NTLM Authentication (Sentinel query); [github.com](https://github.com/Cyb3r-Monk/Threat-Hunting-and-Detection/blob/main/Credential%20Access/Potentially%20Relayed%20NTLM%20Authentication%20-%20MS%20Sentinel.md)
17. **rizko-d kql-detection-library** — Pass-the-Hash hunting KQL; [github.com](https://github.com/rizko-d/kql-detection-library/blob/main/azure-sentinel/lateral-movement/pass-the-hash.kql)
18. **Hack The Box blog** — Detecting NTLM Relay and Adversary-in-the-Middle (T1557) with SIEM; [manageengine.com](https://www.manageengine.com/log-management/siem-use-cases/threats/ntlm-relay-detection.html)

---
