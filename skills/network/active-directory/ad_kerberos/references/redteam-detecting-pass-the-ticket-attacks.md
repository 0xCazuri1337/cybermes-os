---
name: detecting-pass-the-ticket-attacks
description: Detect Kerberos Pass-the-Ticket (PtT) attacks by analyzing Windows Event IDs 4768, 4769, and 4771 for anomalous ticket usage patterns, with detection queries for Splunk and Elastic SIEM. Covers golden ticket (T1558.001), silver ticket (T1558.002), pass the ticket (T1550.003), and overpass-the-hash (T1550.002) detections. Use when investigating incidents involving stolen or replayed Kerberos tickets, building detection rules or threat hunting queries for ticket abuse, or validating SOC monitoring coverage for credential-theft attack techniques.
domain: cybersecurity
subdomain: threat-detection
tags:
- kerberos
- pass-the-ticket
- active-directory
- splunk
- elastic
- credential-theft
- windows-security
version: '1.1'
author: mahipal
license: Apache-2.0
d3fend_techniques:
- Token Binding
- Execution Isolation
- Restore Access
- Application Protocol Command Analysis
- Process Termination
nist_csf:
- DE.CM-01
- DE.AE-02
- DE.AE-06
- ID.RA-05
mitre_attack:
- T1550.002
- T1550.003
- T1558.001
- T1558.002
- T1558
---

# Detecting Pass-the-Ticket Attacks

## Overview

Pass-the-Ticket (PtT) is a credential-theft technique (MITRE ATT&CK T1550.003, Use Alternate Authentication Material: Pass the Ticket) where an adversary steals a Kerberos ticket (TGT or TGS) and replays it on another system to authenticate without knowing the user's password. Unlike a password replay, a Kerberos ticket is cryptographically bound to the TGT that issued it, so merely copying a password does not work — the attacker must have the ticket itself (or the key material to forge one).

The Kerberos workflow that PtT abuses: a client first requests a Ticket Granting Ticket (TGT) from the KDC (Event 4768), then uses that TGT to request a Service Ticket (TGS, Event 4769) for a specific service. PtT variants:

| Variant | Key material needed | What it forges | Touches the KDC |
|---|---|---|---|
| Pass the Ticket (T1550.003) | Stolen TGT or TGS (e.g., from LSASS) | Uses a captured ticket | Yes, for the TGS step |
| Overpass-the-Hash (T1550.002) | NTLM hash | Forges a TGT from the hash, then TGS | Yes |
| Golden ticket (T1558.001) | KRBTGT account password hash | Forged TGT for any user/any service | TGS requests only (no 4768) |
| Silver ticket (T1558.002) | Service account password hash | Forged TGS (service ticket) for one service | No — forged offline |

The detection story is asymmetric: **golden tickets are hard to spot before use and leave no 4768 on the DC**, whereas **silver tickets never touch the DC at all** and are only visible on the destination host. Protection therefore relies on centralized collection, cross-event correlation, and strong cryptography posture.

## When to Use

- Investigating security incidents involving stolen or replayed Kerberos tickets
- Building detection rules or threat-hunting queries for ticket abuse (golden, silver, overpass-the-hash)
- Validating SOC monitoring coverage for credential-theft attack techniques (T1550.003, T1558.001, T1558.002)
- Triaging alerts that reference Event 4768/4769/4771, ticket encryption types, or ticket lifetimes

## Prerequisites

1. **Audit policy on every Domain Controller enabled** for Kerberos authentication accounting:
   - `Audit Kerberos Authentication Service` (Success + Failure) → generates Event **4768** (TGT request)
   - `Audit Kerberos Service Ticket Operations` (Success + Failure) → generates Event **4769** (TGS request), **4770** (TGS renewal), **4773** (TGS failure)
   - Configure via GPO: `Computer Configuration > Policies > Windows Settings > Security Settings > Advanced Audit Policy Configuration > Audit Policies > Account Logon`; confirm with `auditpol /get /subcategory:"Kerberos Service Ticket Operations"`.
   - Without these two subcategories, 4768/4769 simply do not exist and the entire detection program is blind.
2. **Centralized log collection** of Windows Security event logs on Domain Controllers into a SIEM (Splunk/Elastic/Defender for Identity) — 4768/4769 must be queryable across the domain with correlated timestamps and client addresses.
3. **Sysmon deployed on endpoints and DCs** (Event 10 = ProcessAccess to lsass.exe; Event 7 = Module Load) for the credential-dumping precursor signals (mimikatz/Rubeus/Lsadump), and Event 4688/4648 for explicit-credential and process-lineage correlation.
4. **Active Directory enrichment** — resolve `Account Name`, `Service Name`, `Client Address`, `Ticket Encryption Type`, and `msDS-SupportedEncryptionTypes` for the accounts involved.
5. **Baseline of normal Kerberos activity** per account and per host (normal TGS volume, normal service set, normal source IPs) before alerting on deviation.

> Note: Python 3.8+ with `requests` is required only if you hand-roll collectors/adapters for the SIEM APIs; the detection itself is query-driven.

## Signals (Detection Signals)

### The Kerberos event chain

| Event ID | Source | Meaning | Detection relevance |
|---|---|---|---|
| 4768 | DC (Security log) | TGT requested (AS-REQ) | First hop of a normal auth; golden tickets skip it |
| 4769 | DC (Security log) | TGS requested (TGS-REQ) | Service ticket; the predicate for ticket use (golden/silver/overpass) |
| 4770 | DC (Security log) | TGS renewed | Ticket reuse; extended validity after compromise |
| 4771 | DC (Security log) | Kerberos pre-authentication failed | Password guessing / wrong password; not PtT by itself |
| 4624 / 4648 | DC / member | Logon created / explicit credentials | Correlate with 4768/4769 to find ticket-use without logon |
| 4662 | DC (Security log) | AD object access | DCSync rights (GUID {1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}) = KRBTGT hash obtainable |

### Signals specific to PtT

1. **4769 without a preceding 4768 for the same account** (ticket issued offline) — the signature of a golden ticket; the TGT was forged locally and never presented to the DC for issuance.
2. **4769 with anomaly in ticket encryption type (0x17 = RC4-HMAC)** in an AES-capable domain. Modern domains should prefer AES (0x12); RC4 is a downgrade signal and a Kerberoasting marker.
3. **Ticket lifetime beyond the domain maximum** (MaxTicketAge, default 10 h). Attackers default to 10-year (365000 h) lifetimes.
4. **4769 from a client address that is not the account's normal source** — impossible travel / credential from an unexpected workstation.
5. **Cross-host ticket reuse**: the same ticket/Logon GUID used from multiple workstations or IP addresses.
6. **4769 requesting a service account's SPN from a host that never authenticates that service account** (unexpected service/resource access).
7. **TGT used from a different IP than where it was issued**, or a TGS requested for a user whose normal logon pattern is interactive (no corresponding 4624 Type 3).
8. **Account not present in AD** (tampered ticket) or **mismatched SIDs / username-RID mismatch** in logon events.
9. **LSASS access (Sysmon 10) from a host shortly before 4769-based lateral movement** — the credential-dumping step that precedes ticket abuse.
10. **DCSync activity (4662 with the replication right GUID)** — KRBTGT hash in hand, so golden tickets are probable.

## Techniques (Detection)

### 1. Golden ticket (T1558.001) detection

Tools: Mimikatz `kerberos::golden`, Rubeus `golden`, Impacket `ticketer.py`, Empire/Sliver.

Monitoring:
- **TGS requests (4769) with no preceding TGT request (4768)** for the same account on any DC. Because the TGT was forged offline, the DC never issued it, so the 4768 is absent.
- **Ticket encryption type 0x17 (RC4)** for a TGT when the domain is AES-capable, or a TGT whose `msDS-SupportedEncryptionTypes` shows no AES.
- **Ticket lifetime outside the domain policy** (e.g., 10-year lifetime from Mimikatz/Rubeus defaults).
- **Requests for non-existent accounts** or for `krbtgt`/service accounts with an unexpected client address.
- **TGS requests for many distinct SPNs from one host** — adversaries often enumerate resources after obtaining a forged TGT.

### 2. Silver ticket (T1558.002) detection

Tools: Mimikatz `kerberos::silver`, Rubeus `silver`, Impacket `ticketer.py` (service account hash, e.g., MSSQL/SHARED).

Monitoring — this is the hard one because **the forged TGS is created offline and is never seen by the DC**:
- On the **target host only**, look for a 4624 Type 3 logon with Kerberos authentication for a service account where no 4769 for that account/SPN exists on any DC.
- Look for **ticket requests for a service account's SPN from a host that is not the service host**, or for service accounts authenticating from unexpected hosts.
- Correlate with **Sysmon Event 10 on the target** (LSASS access) and **4688** for the injection tool.
- **Prevention doubles as detection**: enforce AES-only Kerberos encryption (disable RC4) so forged TGS cannot be issued with a strong etype; restrict service account permissions and use gMSA.
- Deploy **Microsoft Defender for Identity** (built-in golden/silver ticket alerting, DCSync alerting, LSASS-access alerting) or Microsoft ATA, which base their models on exactly these telemetry patterns.

### 3. Pass the Ticket (T1550.003) detection

Tools: Mimikatz `kerberos::ptt`, Rubeus `ptt`, Rubeus `harvest`.

Monitoring:
- **Cross-host ticket reuse**: the same Logon GUID / ticket used from multiple hosts. A Kerberos ticket is scoped to the logon session that imported it; using it elsewhere produces 4769 for a client address that never requested the TGT, or 4624 Type 3 without a corresponding 4768 on the source DC.
- **Service ticket requests without account logon**: 4769 paired with 4624 Type 3 where no 4768/TGT exists for that user.
- **Unusual ticket volume/rate per user**: spikes in 4769 from a single account over minutes (backup agents and SCCM are the common legitimate cross-host source to exclude by service name).

### 4. Overpass-the-Hash (T1550.002) detection

Tools: Pass-the-Hash with Kerberos (e.g., `pth` in Mimikatz with /Kerberos, Rubeus `ptt /impersonate`, CrackMapExec).

Monitoring:
- **4768 from an unusual client address** followed by 4769 for that account.
- **Explicit credential logons (4648)** combined with 4768/4769 from unexpected hosts.
- **Accounts whose TGTs are used from hosts outside their normal domain membership pattern** (cross-forest, non-domain-joined, jump boxes).
- Overpass is an NTLM-plus-Kerberos attack: it does produce 4768 (unlike pure golden tickets), so the absence-of-4768 rule does not apply; the signal is the combination of an NTLM-hash-derived TGT and an unexpected source.

## Validation

1. **Run each query against a known-good window** (e.g., last 30 days of normal traffic) and confirm the alert volume is low and explainable before enabling.
2. **Verify completeness of telemetry**: confirm every DC's Security log is forwarded and that 4768/4769 are present in the SIEM; otherwise the leading-signal queries are untested.
3. **Resolve enrichment**: for each flagged account, check `msDS-SupportedEncryptionTypes`, `ServicePrincipalName` inventory, Groups (privileged vs general), and recent password changes; the same event pattern has different meaning for a service account vs an interactive user.
4. **Apply the correlation test**: a genuine PtT signal should survive correlation across 4768/4769/4624/4648/Sysmon 10 — no single event is sufficient.
5. **Test against a synthetic attack**: reproduce a golden ticket in a test domain (Mimikatz `kerberos::golden` + `kerberos::ptt`) and confirm the detection fires; this is the strongest validation of the 4768-absent rule.
6. **Measure false-positive rate over a full business cycle** (at least one week, ideally a month) before relying on the rules in production.

## False-Positive Rules (FP)

Reject as PtT unless:

- **A single 4769 event** is not evidence. Golden/overpass/silver verdicts require corroboration (absent 4768, encryption anomaly, lifetime anomaly, or target-host correlation).
- **Backup/repair services** legitimately request 4769 for many SPNs. Exclude by service name (e.g., `kerberos`, `cifs` on a management host) before thresholding.
- **Computer accounts ($)**: a ticket from a machine account is expected to be used from that machine; cross-host activity for a computer account is legitimate domain-join/replication behavior — exclude `$` accounts from interactive-account heuristics.
- **RC4 TGS for an account whose `msDS-SupportedEncryptionTypes` lacks AES**: the request is native, not a downgrade. Check the attribute before flagging 0x17.
- **Long-lived legitimate tickets**: some privileged accounts are granted long MaxTicketAge or renewable tickets; baseline the domain lifecycle rather than a fixed 10-hour cutoff.
- **Delegation (RBCD/constrained)**, **Computer Account delegation**, and **ticket forwarding** between authorized systems produce legitimate cross-host 4769. Verify the hosts are trusted before alerting.
- **4771 (pre-authentication failure)** is a password-guessing signal, not PtT; do not correlate it into the PtT rule unless you are specifically tracking pre-auth-only attacks (e.g., password spray prior to ticket theft).
- **Time skew between DCs and the SIEM** can split a 4768/4769 transaction across the window edge; use a generous window (10–30 minutes) and check for split transactions.
- **Test/dev domains** commonly lack Kerberos audit policy; detected activity there may be an artifact of partial logging, not an attack.

## Edge Cases

1. **KRBTGT double reset is mandatory**: changing the krbtgt password once invalidates existing golden tickets; a second change (after replication completes) invalidates tickets forged with the previous key. One reset leaves the domain exposed to a previously forged ticket.
2. **krbtgt rotation cadence**: rotating krbtgt every 180 days limits the window in which a harvested KRBTGT hash remains valid.
3. **AES-only domains**: after disabling RC4, a legitimate RC4-only account will fail to authenticate (KDC_ERR_ETYPE_NOTSUPP, reflected in 4768 result code 0xE); ensure the disable is phased and monitored.
4. **Silver tickets are invisible to the DC**: centralized detection cannot see them; rely on endpoint telemetry (Sysmon 10 + 4624 on the target) and Microsoft Defender for Identity.
5. **Cross-forest/forest-trust authentication**: tickets used to cross a trust boundary naturally appear as 4768/4769 from non-home DCs; scope correlation by trust topology.
6. **Jump boxes / privileged workstations**: admins legitimately pass tickets between systems; baseline per privileged account and per host pair, and require privileged-account exceptions to avoid alert fatigue.
7. **SIEM data retention**: 4768/4769 retention must cover the ticket lifetime plus the audit window; short retention destroys the correlation evidence.
8. **Address-format variance**: client addresses arrive in several representations (IPv4-mapped IPv6, bare IPv4); normalize before correlation.
9. **Event 4769 for a non-existent service**: may indicate a tampered ticket with a modified SPN; investigate alongside 4624.
10. **Double-hop / protocol transition (S4U2Self/Privileged Access)**: can produce 4769 without 4768 for legitimate service-to-service auth; scope to service accounts and service-to-service patterns only.
11. **Very high event volumes on DCs**: threshold queries on the DC-local log with a time window (e.g., 10 minutes) to keep queries performant and reduce noise.
12. **Post-patch/rollout**: when AES enforcement changes, expect a short RC4-failure wave (4768 result code 0xE) as clients fall back; treat as a transition anomaly, not an attack.

## Examples

### Example 1 — Golden ticket: 4769 with no preceding 4768 (Splunk)

```spl
index=security EventCode=4769
| eval account=lower(mvindex(split(Account_Name,"@"),0))
| stats values(EventCode) as codes by account, src_ip, Client_Address
| where mvcount(codes)=1 AND codes="4769"
| eval goldenticket=1
| table _time, host, account, src_ip, Client_Address, goldenticket
```

Meaning: an account asked for a service ticket (4769) from a client but never asked for a TGT (4768) — the ticket was forged offline. Tune the window: `maxspan` (e.g., 10 minutes) between 4768 and 4769 in a transaction entity.

### Example 2 — RC4 downgrade (Splunk)

```spl
index=security EventCode=4769 TicketEncryptionType=0x17
| stats count by account, src_ip, Client_Address
| where count > 5
| eval rocdowngrade=1
```

For AES-capable accounts (check `msDS-SupportedEncryptionTypes` in AD), a TGS encrypted with RC4 is a downgrade signal. In a hardened AES-only domain, any 0x17 is a finding.

### Example 3 — Ticket lifetime anomaly

```spl
index=security EventCode=4768
| where Ticket_EndTime > (now() - (10*3600))   # domain MaxTicketAge = 10 h
| stats count by account, src_ip, ticket_lifetime
| where count > 0
```

A 10-year lifetime (the Mimikatz/Rubeus default) is the classic golden-ticket marker. Tune the threshold to your domain policy (MaxTicketAge, default 10 h; renewable up to MaxRenewAge).

### Example 4 — Cross-host ticket reuse (Elastic KQL)

```kql
event_code:4769 client_address:*
| stats terms=Client_Address limit=10 by Account_Name
| where doc_count > 1
```

The same account asked for service tickets from multiple source hosts within the window. Correlate with 4768 from the same account to find the impossible-travel pair.

### Example 5 — Cross-IP impossible travel (Splunk)

```spl
index=security EventCode=4769
| stats dc(Client_Address) as unique_ips by Account_Name
| where unique_ips > 2 AND _time < 1h
```

An account's service tickets originate from more than two distinct client addresses within an hour — impossible travel, consistent with a stolen/fake ticket.

### Example 6 — DCSync = KRBTGT hash obtainable (Splunk)

```spl
index=security EventCode=4662
| where Object_Type="domain" Object_GUID="1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
| stats count by src_ip, Account_Name
```

Detects the replication right that lets an attacker run DCSync and harvest the krbtgt hash — the prerequisite for a golden ticket. Pair with Event 10 (Sysmon, lsass.exe access) on the DC for the dump step.

### Example 7 — Defender for Identity alert mapping (reference)

| MDI classic alert | Root telemetry | Your query equivalent |
|---|---|---|
| Kerberos golden ticket (nonexistent account) | 4769 for a non-existent account | `EventCode=4769 AND NOT account IN AD` |
| Kerberos golden ticket (RC4 downgrade) | 4769, TicketEncryptionType 0x17, no prior 4768 | Example 1 + Example 2 |
| TGT lifetime exceeded MaxTicketAge | 4768 with ticket lifetime > policy | Example 3 |
| TGS-REQ anomaly | Kerberoasting-style volume | Example 5 |

## Sources

### Primary / official
- MITRE ATT&CK T1550.003 — Use Alternate Authentication Material: Pass the Ticket. https://attack.mitre.org/techniques/T1550/003/
- MITRE ATT&CK T1558.001 — Steal or Forge Kerberos Tickets: Golden Ticket. https://attack.mitre.org/techniques/T1558/001/
- MITRE ATT&CK T1558.002 — Steal or Forge Kerberos Tickets: Silver Ticket. https://attack.mitre.org/techniques/T1558/002/
- MITRE ATT&CK T1558 — Steal or Forge Kerberos Tickets. https://attack.mitre.org/techniques/T1558/
- MITRE ATT&CK Detection Strategy DET0352 — Detection Strategy for T1550.003 - Pass the Ticket (Windows). https://attack.mitre.org/detectionstrategies/DET0352/
- MITRE ATT&CK Detection Strategy DET0144 — Detect Forged Kerberos Golden Tickets (T1558.001). https://attack.mitre.org/detectionstrategies/DET0144/
- MITRE ATT&CK Detection Strategy DET0241 — Detect Forged Kerberos Silver Tickets (T1558.002). https://attack.mitre.org/detectionstrategies/DET0241/
- MITRE ATT&CK Data Components DC0084 (Active Directory Credential Request), DC0002 (User Account Authentication), DC0067 (Logon Session Creation). https://attack.mitre.org/datacomponents/
- Microsoft Learn — Kerberos authentication overview in Windows Server. https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview
- Microsoft Learn — "Detect and remediate RC4 usage in Kerberos" (audit RC4 via 4768/4769, msDS-SupportedEncryptionTypes). https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos
- Microsoft Learn — "Prepare for Windows Server 2025 Kerberos Hardening" (audit event fields, etype enforcement). https://learn.microsoft.com/en-us/training/modules/active-directory-authentication-kerberos/4-kerberos-hardening
- Microsoft Learn — "4768 (S, F): A Kerberos authentication ticket (TGT) was requested." https://learn.microsoft.com/en-us/windows/keep-secure/event-4768
- Microsoft Learn — "4769(S, F): A Kerberos service ticket was requested." https://learn.microsoft.com/en-us/windows/keep-secure/event-4769
- Microsoft Learn — "4771 (F): Kerberos pre-authentication failed." https://learn.microsoft.com/en-us/windows/keep-secure/event-4771
- Microsoft Learn — Advanced Audit Policy Configuration (Audit Kerberos Authentication Service / Audit Kerberos Service Ticket Operations). https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration
- Microsoft Learn — Audit Policy recommendations (DC: enable Kerberos Authentication Service + Kerberos Service Ticket Operations). https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations
- Elastic Security — "Audit Kerberos Service Ticket Operations" prebuilt rule / audit policy. https://www.elastic.co/docs/reference/security/prebuilt-rules/audit_policies/windows/audit_kerberos_service_ticket_operations
- Microsoft Security Blog — "Microsoft's guidance to help mitigate critical threats to Active Directory Domain Services in 2025" (Defender for Identity, Kerberos audit logging). https://www.microsoft.com/en-us/windows-server/blog/2025/12/09/microsofts-guidance-to-help-mitigate-critical-threats-to-active-directory-domain-services-in-2025/
- Microsoft Security Blog — "Beyond RC4 for Windows authentication" (2025-12-03; Server 2025 hardening, new event fields). https://www.microsoft.com/en-us/windows-server/blog/2025/12/03/beyond-rc4-for-windows-authentication/
- Microsoft.com — "Detecting and mitigating Active Directory compromises" (MDL 2024; golden ticket event correlation). https://media.defense.gov/2024/sep/25/2003553985/
- Microsoft Defender for Identity classic security alerts (golden ticket, RC4 downgrade, TGT lifetime). https://learn.microsoft.com/en-us/defender-for-identity/alerts-mdi-classic
- STIG Viewer — V-91779 (krbtgt password reset at least every 180 days). https://www.stigviewer.com/stig/windows_server_2016/2019-12-12/finding/V-91779
- CERT-EU — "Kerberos Golden Ticket Protection" (krbtgt double reset). https://cert.europa.eu/static/WhitePapers/UPDATED%20-%20CERT-EU_Security_Whitepaper_2014-007_Kerberos_Golden_Ticket_Protection_v1_4.pdf
- Netwrix — "Pass-the-Ticket Attack" (suspicious patterns: TGS without recent TGT, logon from unusual endpoints, identical tickets across machines). https://netwrix.com/en/cybersecurity-glossary/cyber-security-attacks/pass-the-ticket-attack/

### Practitioner / tooling references
- Metcalf, S. — "Mimikatz and Active Directory Kerberos Attacks" (adsecurity.org). https://adsecurity.org/?p=556
- Metcalf, S. — "Detecting Forged Kerberos Ticket (Golden Ticket & Silver Ticket) Use in Active Directory" (adsecurity.org). https://adsecurity.org/?p=1515
- Metcalf, S. — "Kerberos & KRBTGT: Active Directory's Domain Kerberos Service Account" (adsecurity.org). https://adsecurity.org/?p=483
- Siniscalchi, D. — "Active Directory, Kerberos & Silver Tickets" (adsecurity.org). https://adsecurity.org/?p=2011
- Metcalf, S. — "Kerberos Golden Tickets are Now More Golden" (adsecurity.org). https://adsecurity.org/?p=1640
- HackTricks — "Active Directory Kerberos abuses / Pass-the-Ticket". https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse
- MITRE ATT&CK groups G0016 (APT29), G0050 (APT32), G0060 (BRONZE BUTLER) procedure examples for T1550.003. https://attack.mitre.org/techniques/T1550/003/
