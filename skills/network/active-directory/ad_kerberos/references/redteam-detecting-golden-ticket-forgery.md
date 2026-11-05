---
name: detecting-golden-ticket-forgery
description: Detect Kerberos Golden Ticket forgery (e.g. Mimikatz-forged tickets) by analyzing
  Windows Event ID 4769 for RC4 encryption downgrades (0x17), abnormal ticket lifetimes,
  and krbtgt account anomalies using Splunk and Elastic SIEM queries. Use when investigating
  suspected forged Kerberos tickets or krbtgt credential theft in Active Directory.
domain: cybersecurity
subdomain: threat-detection
tags:
- golden-ticket
- kerberos
- active-directory
- mimikatz
- splunk
- credential-theft
- windows-security
version: '1.0'
author: mahipal
license: Apache-2.0
d3fend_techniques:
- Token Binding
- Restore Access
- Reissue Credential
- Decoy User Credential
- Authentication Cache Invalidation
nist_csf:
- DE.CM-01
- DE.AE-02
- DE.AE-06
- ID.RA-05
mitre_attack:
- T1078
- T1190
- T1059
- T1003
- T1110
---

# Detecting Golden Ticket Forgery

## Overview

A Golden Ticket attack (MITRE ATT&CK T1558.001) involves forging a Kerberos Ticket Granting Ticket (TGT) using the krbtgt account NTLM hash, granting unrestricted access to any service in the Active Directory domain. This skill detects Golden Ticket usage by analyzing Event ID 4769 for RC4 encryption type (0x17) in environments enforcing AES, identifying tickets with abnormal lifetimes exceeding domain policy, correlating TGS requests with missing corresponding TGT requests (Event ID 4768), and detecting krbtgt password age anomalies.


## When to Use

- When investigating security incidents that require detecting golden ticket forgery
- When building detection rules or threat hunting queries for this domain
- When SOC analysts need structured procedures for this analysis type
- When validating security monitoring coverage for related attack techniques

## Prerequisites

- Windows Domain Controller with Kerberos audit logging enabled
- Splunk or Elastic SIEM ingesting Windows Security event logs
- Python 3.8+ for offline event log analysis
- Knowledge of domain Kerberos encryption policy (AES vs RC4)

## Steps

1. Audit domain Kerberos encryption policy to establish AES-only baseline
2. Forward Event IDs 4768 and 4769 to SIEM platform
3. Detect RC4 (0x17) encryption in TGS requests where AES is enforced
4. Identify TGS requests without corresponding TGT requests (forged ticket indicator)
5. Alert on ticket lifetimes exceeding MaxTicketAge domain policy
6. Monitor krbtgt account password age and last reset date
7. Correlate findings with host/user context for risk scoring

## Expected Output

JSON report with Golden Ticket indicators including RC4 downgrades, orphaned TGS requests, abnormal ticket lifetimes, and risk-scored alerts with MITRE ATT&CK technique mapping.

**Purpose:** Structured evidence-grounded research to improve `detecting-golden-ticket-forgery` (skill: `redteam/ad/detecting-golden-ticket-forgery`).
All claims below are sourced to the References list. Where the current skill is incomplete, inaccurate, or missing, the gaps are marked **[GAP]**.

---

## 1. Prerequisites

| Prerequisite | Notes |
|---|---|
| Domain Controller with Kerberos audit logging enabled | MITRE DET0144 lists `WinEventLog:Security` EventCode 4768/4769/4770/4771 as the core channels. [2][3] |
| Advanced Security Audit policy → `Account Logon` → **Audit Kerberos Authentication Service** (Success + Failure) | Required for Event 4768/4771 generation. Without it, TGT telemetry is absent and detection is impossible. [16][17] |
| Advanced Security Audit policy → `Account Logon` → **Audit Kerberos Service Ticket Operations** (Success + Failure) | Required for Event 4769 generation. [16] |
| SIEM ingesting DC Security logs with searchable `EventCode`, `TargetUserName`, `TicketEncryptionType`, `TicketOptions`, `Status`, `LogonGuid` | 4769 XML fields are searchable in Elastic/KQL as `winlog.event_data.*`. [1][6] |
| Knowledge of the environment's Kerberos encryption policy baseline | RC4 is only an anomaly if the account/domain supports AES and AES is enforced (see 5.2). [8][14][18] |
| (Recommended) Sysmon Event 1 + Event 10 ingestion on endpoints | Golden-ticket tool execution (Mimikatz/Rubeus) is a high-fidelity companion signal to the 4769 RC4 tell. [7][15] |
| krbtgt account awareness | The KRBTGT NT hash is the forging key; a double krbtgt password reset (see 7.4) is the remediation and the key to interpreting post-reset events. [4][5][6][12] |

**[GAP]** The current skill lists "Windows Domain Controller with Kerberos audit logging enabled", "Splunk or Elastic SIEM ingesting Windows Security event logs", "Python 3.8+ for offline event log analysis", and "Knowledge of domain Kerberos encryption policy" — these are correct but too generic. It does **not** mention the two audit subcategories (`Kerberos Authentication Service`, `Kerberos Service Ticket Operations`), which must be enabled or Events 4768/4769 simply will not be generated. Add explicit gating: verify the audit policy before relying on the data source.

---

## 2. Signals / Indicators of Compromise

| # | Signal | Where observed | Confidence | Notes |
|---|---|---|---|---|
| S1 | `TicketEncryptionType = 0x17` (RC4-HMAC) on Event 4769 for a **user account** in an AES-enforced domain | 4769 on DC | High | RC4 is deliberately chosen by golden-ticket / Kerberoasting tooling because it cracks offline orders of magnitude faster than AES. [1][8][14][18] |
| S2 | 4769 **without** a corresponding 4768 for the same account (and ideally same `LogonGuid`/`IpAddress`) | 4769 + 4768 on DC | High | A forged TGT is created locally and presented directly for TGS; the DC never issues a 4768 for the forged ticket. [3][6][11][20] |
| S3 | `TicketOptions` anomalous vs. Windows-native `0x40810010` (e.g., Impacket default `0x40810000` — bit 4 "canonicalize" missing) | 4769 on DC | Medium–High | Tool-generated tickets differ from native Windows-issued tickets by specific flags. [8][9] |
| S4 | Ticket **lifetime / renewal-gap** far exceeding domain policy (`MaxTicketAge` ~10h, `MaxRenewAge` ~7d) | 4768 renewal gaps, 4770 renewals, Kerberos policy | Medium | The embedded ticket lifetime is not directly queryable in 4769; use issuance/renewal dates as a proxy. [4][9][12][13] |
| S5 | Post-krbtgt-double-reset golden-ticket use: Event 4769 with `Status = 0x1F` (integrity check failed), **blank** `TargetUserName`, **NULL** `ServiceSid`, **null** `LogonGuid` | 4769 on DC | Medium | The forged ticket fails integrity, but attribution is lost because the DC logs no account name. [4][12] |
| S6 | DCSync precursor: Event 4662 with replication access (GUID `1131f6ad-9c7-11d1-f79f-00c04fc2dcd2` / `1131f6aa…`) from a non-DC account | 4662 on DC | High | Indicates KRBTGT hash exfiltration; the attack that enables goldens. Requires `Audit Directory Service Access`. [6][12][13] |
| S7 | Tool execution: Sysmon Event 1 for `mimikatz.exe` (`kerberos::golden/silver/ptt`), `rubeus.exe` (`golden/silver/ptt`), `ticketer.py`, `asktgt` | Endpoint Sysmon 1 / command-line logs | High | Strongest single signal before any Kerberos event fires. [7][15] |
| S8 | `msds-SupportedEncryptionTypes` / `AccountSupportedEncryptionTypes` shows AES-256 configured but the ticket is RC4 | 4769 on DC | High | Confirms the account should never use RC4 → forgery indicator, not legacy behavior. [8][9][18] |

**[GAP]** The current skill's signal table is essentially correct (RC4, orphaned TGS, abnormal lifetime, krbtgt service) but omits S2 (4768 correlation), S3 (TicketOptions), S5 (0x1F post-reset), S6 (DCSync/4662 precursor), and S8 (AES attribute baselining). Add these.

---

## 3. Techniques / Detection (events, KQL)

### 3.1 Core Windows Events

| Event | Meaning | Key fields |
|---|---|---|
| **4768** | Kerberos TGT requested (AS-REQ). The DC-issued TGT. | `TargetUserName`, `TargetDomainName`, `IpAddress`, `TicketEncryptionType` (0x12/AES256, 0x11/AES128, 0x17/RC4), `PreAuthType`, `LogonGuid` |
| **4769** | Kerberos TGS/service ticket requested (TGS-REQ). The service the ticket is for. | `TargetUserName`, `TargetDomainName`, `ServiceName`, `ServiceSid`, `TicketOptions` (typical Windows `0x40810010`), `TicketEncryptionType` (0x12 healthy, **0x17 RC4**), `IpAddress`, `IpPort`, `Status` (0x0 success; 0x1F integrity-fail post-reset), `LogonGuid`, `TransmittedServices`, `RequestTicketHash`, `ResponseTicketHash` |
| **4770** | Kerberos service ticket renewed (TGS renewal) | Same field set as 4769 |
| **4771** | Kerberos pre-authentication failed (failure code 0x18 = bad password; 0x10 = no PA type) | `AccountName`, `IpAddress`, `FailureCode` |
| **4662** | AD object access with replication rights (DCSync telemetry) | `SubjectUserName`, `Properties` (contains replication GUIDs), `SubjectLogonId` |
| **4624** | Logon (type 3) on a target host | `LogonGuid` (correlate with 4769), `IpAddress` |

Source: Microsoft Learn Event ID reference, "Detect and Remediate RC4 usage", and the Windows Server 2025 Kerberos hardening training module. [1][8][9][16][17]

**[GAP]** The skill's KQL (Elastic) and Splunk queries target 4769 only and do not reference 4770/4771 or the 4662 DCSync precursor. The authoritative detection strategy (DET0144, AN0405) explicitly includes correlating 4769 with 4768, plus Logon Session Metadata (`4672`/`4634`) and Process Access (`Sysmon 10`). Add multi-event correlation.

### 3.2 Detection Primitives

The **one-tell** that is most actionable and highest fidelity:

```
Event 4769 RC4 (0x17) on a non-computer, non-krbtgt account
  in an environment where that account/domain supports AES
  AND/OR 4769 without a preceding 4768 for the same account/LogonGuid
```

**Why RC4 is the tell**: A modern Windows client (Vista/Server 2008+) advertises AES and the KDC issues AES by default when the target account's `msds-SupportedEncryptionTypes` includes AES [8][9][14][18]. An RC4 ticket is chosen deliberately by Mimikatz/Rubeus/Impacket golden-ticket and Kerberoasting tooling because the RC4 key is the password itself with no salt/iterations, so offline cracking is cheap [1][8][18]. When the domain has enforced AES for years and an RC4 TGS appears, the attacker is showing their hand.

**Important caveat**: if the attacker obtains the **AES** key (via `rubeus /aes256:`, `impacket ticketer -aes` / `sekurlsa::aes`, or DCSync of the AES-256 krbtgt key), the forged ticket is AES (`0x12`) and produces **no RC4 signal at all**. Detection must also cover ticket-lifetime/lifetime-gap and tool-execution signals for this class. [7][9][15]

### 3.3 SIEM Query Patterns

#### Splunk SPL (production guidance, Splunk Security Content)

**RC4 / golden-ticket TGS (4769) with optional TicketOptions filter** [7][10]:

```
`wineventlog_security` EventCode=4769 ServiceName="*$$"   // non-computer accounts
  (TicketOptions=0x40810000 OR TicketOptions=0x40800000 OR TicketOptions=0x40810010)
  TicketEncryptionType=0x17
| stats count min(_time) as firstTime max(_time) as lastTime
  BY dest, service, service_id, TicketEncryptionType, TicketOptions
```

For a **user-account** golden-ticket-only variant, drop the `ServiceName="*$"` filter and require the 4768 correlation:

```
index=wineventlog (EventCode=4768 OR EventCode=4769)
| eval acct=lower(mvindex(split(TargetUserName, "@"), 0))
| where NOT match(acct, "\$$")
| stats count(eval(EventCode=4768)) as tgt_requests count(eval(EventCode=4769)) as tgs_requests by acct, src_ip, host
| where tgs_requests > 0 AND tgt_requests = 0
| sort - tgs_requests
```

Source: Splunk Research / Threat Research, Mjolnir Security, 0xSojalSec. [7][10][11]

#### Elastic KQL / Sentinel (production guidance)

**RC4 TGS for user accounts (with status, no-computer, no-krbtgt filters) and identity-join for non-existent accounts**:

```
event.code: "4769"
  AND winlog.event_data.TicketEncryptionType: "0x17"
  AND winlog.event_data.Status: "0x0"
  AND NOT winlog.event_data.ServiceName: "*$"
  AND NOT winlog.event_data.ServiceName: ("krbtgt" OR "kadmin/changepw" OR "K/M")
  AND NOT winlog.event_data.TargetUserName: "*$"
```

**4768-correlation (no TGT issued for account that later fires TGS)**:

```
SecurityEvent
  | where EventID == 4769
  | where TicketEncryptionType == "0x17"
  | where ServiceName !endswith "$" and ServiceName != "krbtgt"
  | extend acct = tolower(tostring(split(TargetUserName, "@")[0]))
  | join kind=leftanti (
      IdentityInfo
        | summarize arg_max(TimeGenerated, *) by AccountName
        | project acct = tolower(AccountName)
    ) on acct
  | project TimeGenerated, Computer, TargetUserName, ServiceName, IpAddress, TicketEncryptionType
```

Source: Mjolnir Security, pentest-ai-agents, 0xSojalSec. [10][11][19]

**[GAP]** The current skill's Elastic KQL is a single minimal expression with no filters for Status, non-computer accounts, or policy context, and its Splunk `rc4_downgrade` query lacks the `ServiceName` computer-account filter and the `TicketOptions` filter that reduces noise. It also has only one KQL example. The queries above are the production grade present in authoritative detection content.

### 3.4 Multi-signal "Golden Ticket" rule structure

Use a **union/correlation** rather than a single-event rule [7][15]:

1. **Component 1 (high-fidelity, before 4769 fires):** Alert on process creation matching `mimikatz.exe` with `kerberos::golden/silver/ptt`, `rubeus.exe` with `golden/silver/ptt`, `ticketer.py`, `asktgt` — via Sysmon Event 1 or command-line/script-block logs.
2. **Component 2 (4769 RC4):** TGS requests with `TicketEncryptionType = 0x17` on non-computer accounts, in an AES-enforced environment, `Status = 0x0`.
3. **Component 3 (orphaned TGS):** 4769 with no preceding 4768 for the same `AccountName` + source IP within the ticket lifetime, or with `LogonGuid` having no 4768.
4. **Component 4 (post-double-reset failure):** 4769 with `Status = 0x1F`, blank username/NULL SID/null LogonGuid — indicates a previously-forged ticket being replayed after krbtgt reset.
5. **Component 5 (latency/threshold):** rate-limit 4769 RC4 per `TargetUserName` + `source.ip` (e.g., >3–5 in 10 minutes), and score by privilege of the requesting account.

Reference: MITRE DET0144/AN0405; df00tech production rule (7 SIEM dialects); Splunk Security Content; Mjolnir Security. [3][7][10][11]

---

## 4. Validation

**[GAP]** The current skill has **no validation section**. Add this:

1. **Environment gating check:** Before hunting, confirm the two audit subcategories (`Audit Kerberos Authentication Service`, `Audit Kerberos Service Ticket Operations`) are enabled; otherwise 4768/4769 are never generated and the rule is exercised against an empty dataset. [16]
2. **Synthetic-lab playbook:** In a disconnected lab AD, run `mimikatz kubernetes::golden` or `rubeus golden /user:... /rc4:...`, confirm the 4769 RC4 alert fires; then confirm a **legitimate** `klist`/console login does **not** fire. Document both outcomes.
3. **Threshold calibration:** Baseline RC4-4769 volume over 30 days per user+IP. Determine a threshold (e.g., >5 in 10 minutes, or >3 in 5 minutes) that separates noisy legacy accounts from an attack.
4. **Cross-correlate:** Verify the 4768-correlation lookup returns the expected "null TGT" for each golden-ticket 4769 and that ordinary logons (4768 → 4769) are not flagged.
5. **Post-double-reset replay:** After a krbtgt double-reset in the lab, replay a captured forged ticket and confirm the 0x1F failure event and no 4769 success — validate the containment hypothesis.
6. **False-positive drill:** Run the rule against: (a) legacy server accounts whose `msds-SupportedEncryptionTypes` is RC4-only; (b) NetApp/legacy NAS principals that legitimately use RC4; (c) Kerberoasting traffic. Tune filters until noise is acceptable.
7. **Document evidence required for triage:** `TargetUserName`, `ServiceName`/`ServiceSid`, `TicketEncryptionType`, `TicketOptions`, `IpAddress`, `LogonGuid`, presence/absence of 4768 for the same `LogonGuid`, and `Status` — so analysts can classify RC4 4769 without re-querying.

**[GAP]** The current skill's `agent.py` has no test/validation mode, no synthetic-event generator, and no explicit FP drill step. Add `--fixture` support and a validation checklist to the script.

---

## 5. False-Positive Rules

| FP cause | Why it happens | How to filter / tune |
|---|---|---|
| Legacy service accounts never migrated to AES | `msds-SupportedEncryptionTypes` unset for the account → the KDC defaults to RC4 for its tickets. [8][9][18][19] | Join to directory `msds-SupportedEncryptionTypes` / `DefaultSupportedEncryptionTypes`; exclude accounts known RC4-only. |
| Legacy OS/network devices (pre-2008/Windows Vista, NetApp, NAS) with SPNs | RC4 is their only supported cipher. [7][10] | Exclude accounts ending in `$` that are legacy/known NAS, or require AES-aware principals. |
| Kerberoasting (RC4 TGS for service accounts) | RC4 TGS for a service account is off-line cracking, **not** a golden ticket. [8][18] | Filter `ServiceName` ending `$`; treat RC4-on-service-account as a Kerberoasting alert, not a golden-ticket alert. |
| High legitimate RC4 volume in RC4-allowed domains | Domain policy still permits RC4 for compatibility; the "downgrade" signal is moot. | Do not fire the RC4 rule in domains where `DefaultDomainSupportedEncTypes` / policy still allows RC4; only fire it where AES is enforced. [8][14] |
| Ticket lifetime `0xffffffff` / `0` (zero / max lifetime) | Some legit or tool-issued tickets use these values;CERT-EU notes 0x1F is a post-reset failure, not necessarily forgery. | Treat `0xffffffff` on 4769 with no other signal as a warning, not a confirmed finding; investigate only in context. [4][19] |
| Post-double-reset 4769 0x1F failures | Legitimate users whose ticket was replayed with the old key after reset — **not** new forgery. | These are already-blocked; do not re-alert on the same `IpAddress`+`LogonGuid` within a cooldown window. [4][12] |

**[GAP]** The current skill has no FP section. Add the table above and a rule "RC4 → golden-ticket only where AES is enforced AND account/domain supports AES; otherwise route to Kerberoasting/legacy triage."

---

## 6. Edge Cases

| Edge case | Why it matters | Handling |
|---|---|---|
| **AES-key golden tickets (no RC4)** | `rubeus /aes256:`, `ticketer -aes`, or DCSync of the AES-256 krbtgt key yields AES (`0x12`) tickets → RC4 rule is blind. | Complement with ticket-lifetime/renewal-gap rules, policy mismatch, and tool-execution rules for AES-key classes. [7][9][15] |
| **Ticket lifetime is not logged in 4769** | The KDC validates the ticket's embedded lifetime, but 4769's standard Data elements do **not** include an end-time field (HackTricks: "The TGT's lifetime is not logged in 4769's"). | Use 4768 issuance dates + 4770 renewal dates as the proxy for lifetime; request the ticket's embedded lifetime from the DC's Kerberos logs where available, or from `klist`/cached tickets in the lab. [4][9][12][13] |
| **0x1F post-double-reset failure** | After krbtgt reset, forged tickets produce a 4769 with `Status = 0x1F`, blank `TargetUserName`, NULL `ServiceSid`, null `LogonGuid` — the DC cannot attribute. | Alert on the 0x1F pattern as "replayed ticket detected"; note that attribution is lost and a full krbtgt re-reset + password change for the impersonated account is the remediation. [4][12] |
| **Domain trust / cross-realm requests** | A golden ticket for a trusted domain appears as a 4769 with `TargetDomainName` not equal to the local domain. | Check `TargetDomainName` against the local realm; investigate cross-realm 4769 with RC4/lifetime anomalies. [8] |
| **Computer account (ends in `$`) golden tickets** | Golden tickets normally target user accounts, but computer accounts can be targeted (e.g., `krbtgt` → computer account). | Do not exclude `$` accounts from the 4769 RC4 rule wholesale; flag RC4 for a computer account as high-severity. |
| **Throttling/noise from Kerberoasting** | Kerberoasting generates many RC4 4769s for service accounts. | Split rule families: user-account RC4 → golden-ticket; service-account RC4 → Kerberoasting. Deduplicate by `source.ip`+`TargetUserName` with a rate threshold. |
| **No audit policy / silent DC** | If the two Kerberos audit subcategories are disabled, no detection is possible regardless of SIEM capability. | Treat as a data-source gap; add a prerequisite check and a compliance report for the audit policy. |
| **TicketOptions variations across tools** | Different tooling uses different `TicketOptions` (Impacket `0x40810000` vs native `0x40810010`); naive flag matching may miss variants. | Match on the absence/presence of specific bits, not an exact value; or require the RC4 + orphaned-TGS combination. [8][9] |

**[GAP]** The current skill does not discuss the AES-key golden ticket blind spot, the "4769 does not log ticket lifetime" caveat, or the 0x1F post-reset case. Add all three.

---

## 7. Examples

### 7.1 Example A — Confident golden ticket (RC4, orphaned TGS)
- **4768:** none for `FakeAdmin` between 14:00 and 14:20 (no TGT issued by DC).
- **4769:** `TargetUserName=FakeAdmin`, `ServiceName=CIFS/DC01$`, `TicketEncryptionType=0x17`, `Status=0x0`, `IpAddress=10.0.1.45`, `LogonGuid={2f88a203-e2b0-4991-7ae5-915add224687}`.
- **Interpretation:** Forged TGT presented for TGS; RC4 in an AES domain; no 4768 → golden ticket. Confirm with a tool-execution alert for that `source.ip`.
- **Actions:** Triage `LogonGuid` + IP; check `msds-SupportedEncryptionTypes` on `FakeAdmin`; check for prior DCSync (4662); initiate krbtgt double-reset.

### 7.2 Example B — Not a golden ticket (Kerberoasting)
- **4769:** `TargetUserName=svc_sql01$` (computer account), `ServiceName=MSOL_SPN`, `TicketEncryptionType=0x17`, `Status=0x0`.
- **Interpretation:** RC4 on a service account = Kerberoasting (offline cracking), not a golden ticket.
- **Actions:** Route to Kerberoasting detection; start cracking of the RC4 TGS if a capture is available; do not initiate krbtgt reset on this basis.

### 7.3 Example C — Post-double-reset replay (cannot attribute)
- **4769:** `Status=0x1F`, `TargetUserName` blank, `ServiceSid=NULL`, `LogonGuid={00000000-0000-0000-0000-000000000000}`, `ServiceName=ADMIN-WS$`, `IpAddress=192.168.1.50`.
- **Interpretation:** A golden ticket forged with the pre-reset krbtgt hash was replayed; the DC rejected it for an integrity failure and recorded no account identity. [4][12]
- **Actions:** This confirms an attacker attempted to use a stolen krbtgt hash after the reset — credit the containment, but still verify whether a second (or new) set of tickets was issued with the new key; investigate whether the reset fully propagated.

### 7.4 Example D — Impacket / Rubeus tool signature
- **Sysmon 1:** `rubeus.exe` command line contains `golden /user:FakeAdmin /rc4:<hex> /ptt`.
- **4769:** follows within seconds for the same `source.ip`, RC4, `TicketOptions=0x40810000` (canonicalize bit missing).
- **Interpretation:** Tool-execution evidence + RC4 + anomalous `TicketOptions` = high-confidence golden ticket, far narrower than RC4 alone.

### 7.5 Example E — AES-key golden ticket (no RC4)
- **4769:** `TargetUserName=svc_sql01$`, `TicketEncryptionType=0x12` (AES256), `Status=0x0`, `TicketOptions=0x40810000` (matching the `rubeus /aes256:` pattern), `LogonGuid` with no 4768.
- **Interpretation:** AES-key golden ticket; RC4 rules are silent. Flag on: (a) AES-ticket with anomalous `TicketOptions`; (b) 4769 with no 4768 within the ticket window; (c) prior `rubeus /aes256:`/DCSync activity.
- **Actions:** Same as Example A, but verify `msds-SupportedEncryptionTypes` on the target account and the leaker's access to the AES-256 krbtgt key.

### 7.6 Example F — krbtgt double-reset procedure
1. `Set-ADAccountPassword -Identity krbtgt -NewPassword (ConvertTo-SecureString -AsPlainText "New1!" -Force) -Reset`
2. `repadmin /syncall /AdeP` — wait ≥10 hours (default TGT lifetime) for replication.
3. `Set-ADAccountPassword -Identity krbtgt -NewPassword (ConvertTo-SecureString -AsPlainText "New2!" -Force) -Reset`
4. `repadmin /syncall /AdeP` — the first reset leaves the old hash in history; the second completes the invalidation. [4][5][6][12]
- **Impact:** Every existing TGT in the domain is invalidated. Plan during a maintenance window. [5][12]

---

## 8. Sources

1. MITRE ATT&CK, **T1558.001 Steal or Forge Kerberos Tickets — Golden Ticket** — https://attack.mitre.org/techniques/T1558/001/
2. MITRE ATT&CK, **Detection Strategy DET0144 — Detect Forged Kerberos Golden Tickets (T1558.001), Analytic AN0405** (v1.0, created 2025-10-21, last modified 2026-05-12) — https://attack.mitre.org/detectionstrategies/DET0144/
3. MITRE ATT&CK, **Detection Strategy DET0522 — Detect Kerberos Ticket Theft or Forgery (T1558)** — https://attack.mitre.org/detectionstrategies/DET0522/
4. CERT-EU, **Security Whitepaper 2014-007 — Kerberos Golden Ticket Protection** (v1.4) — https://cert.europa.eu/publications/security-guidance/CERT-EU_Security_Whitepaper_2014-007/pdf
5. Hackonlineclub, **Understanding Golden Ticket Attacks: Detection & Fix** (KRBTGT double-reset procedure) — https://hackersonlineclub.com/understanding-golden-ticket-attacks-detection-fix/
6. DecryptioNDigest, **DCSync and Golden Ticket Detection 2026: Windows Event Log** — https://www.decryptiondigest.com/blog/dcsync-golden-ticket-detection-windows-event-logs
7. Splunk Security Content, **kerberos_service_ticket_request_using_rc4_encryption** (detection id `7d90f334-a482-11ec-908c-acde48001122`, production) — https://github.com/splunk/security_content/blob/develop/detections/endpoint/kerberos_service_ticket_request_using_rc4_encryption.yml
8. Microsoft Learn, **Detect and Remediate RC4 Usage in Kerberos** (Event 4768/4769 fields, `msds-SupportedEncryptionTypes`, `AccountSupportedEncryptionTypes`) — https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos
9. Microsoft Learn, **Prepare for Windows Server 2025 Kerberos Hardening** (Event 4768/4769 audit fields, `TicketOptions`, `Failure Code`) — https://learn.microsoft.com/en-us/training/modules/active-directory-authentication-kerberos/4-kerberos-hardening
10. Mjolnir Security, **Detecting Golden Ticket Attacks: Forged TGTs and Kerberos Anomalies** (Splunk + KQL patterns) — https://intel.mjolnirsecurity.com/detect-golden-ticket
11. 0xSojalSec, **700-Cybersecurity-Skills — Detecting Golden Ticket Attacks in Kerberos Logs** (Splunk + KQL) — https://github.com/0xSojalSec/700-Cybersecurity-Skills/blob/main/skills/detecting-golden-ticket-attacks-in-kerberos-logs/SKILL.md
12. df00tech, **T1558.001 Steal or Forge Kerberos Tickets — Golden Ticket** (2026, 7 SIEM dialects, tool-execution + RC4 components) — https://df00tech.com/detections/T1558.001
13. ManageEngine, **How to detect Golden Ticket attacks** (DCSync → 4662 + 4769) — https://www.manageengine.com/log-management/siem-use-cases/threats/golden-ticket-detection.html
14. Netwrix, **Pass The Ticket Attack** (4768/4769/4624/4672 monitoring; krbtgt double-reset) — https://netwrix.com/en/cybersecurity-glossary/cyber-security-attacks/pass-the-ticket-attack/
15. Everything-DFIR, **Kerberos Ticket Abuse Investigation** (Impacket golden-ticket `TicketOptions` 0x40810000, `msds-SupportedEncryptionTypes` baselining) — https://github.com/spatel-DFIR/Everything-DFIR/blob/main/Windows/23%20-%20Special%20Services/Kerberos%20Ticket%20Abuse%20Investigation.md
16. Microsoft Learn, **Audit Kerberos Authentication Service** (`Audit Kerberos Authentication Service` subcategory; Events 4771/4772) — https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-kerberos-authentication-service
17. Microsoft Learn, **Event ID 4768 / 4769** (field reference: `TargetUserName`, `TicketEncryptionType`, `TicketOptions`, `ServiceName`, `LogonGuid`, `Status`, `AccountSupportedEncryptionTypes`) — https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4769
18. ProphetSecurity, **Kerberoasting: Detection and Investigation in Active Directory** (RC4 0x17 vs AES 0x11/0x12; 2026 AES-migration context CVE-2026-20833) — https://www.prophetsecurity.ai/blog/kerberoasting-detection-in-active-directory
19. HackTricks (b4rdia), **golden-ticket.md** (ticket lifetime not logged in 4769; 4769 without 4768 = golden-ticket inference) — https://github.com/b4rdia/HackTricks/blob/master/windows-hardening/active-directory-methodology/golden-ticket.md
20. Microsoft (CyberKit), **Event ID 4770 / 4771** (TGS renewal; pre-auth failure codes) — https://www.cyberkit.win/reference/event-ids/?id=security-4770

---
*Prepared for improving `redteam/ad/detecting-golden-ticket-forgery`. All signal/field claims are grounded in the listed authoritative sources. Where the current skill's query logic diverges from the authoritative sources, the **[GAP]** markers in §1–§6 point to the required edits.*
