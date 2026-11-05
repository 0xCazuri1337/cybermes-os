# T1098 Account Manipulation — Hunting Research & Skill Refresh

**Target skill:** `hunting-for-t1098-account-manipulation` (capabilities/business-logic)
**Technique:** MITRE ATT&CK T1098 — Account Manipulation (v2.8, last modified 2026-05-12)
**Deliverables:** Structured detection content (Prerequisites → Sources) for the skill; gap analysis vs. authoritative sources.

**Key gaps found in the current skill vs. authoritative sources:**

| Area | Current skill state | Authoritative state |
|---|---|---|
| Sub-techniques | Lists only 5 (001–005); **missing 006 (Container Cluster Roles), 007 (Additional Local or Domain Groups)** | 7 sub-techniques (001–007) |
| Event IDs | Missing **4729/4733/4740/4767/4668/4669/4648**; relies on deprecated "4728/4732/4756 = member added" grouping without noting group-removal pairing | Full Account Management event family + correlated removals, lockouts, and explicit-credential logons |
| Parsing | 4728/4732/4756 reads `TargetUserName`/`MemberName` as the **group name** — data-key mapping is wrong (group = `GroupName`/`TargetName`) | Field-correct parsing; `5136` attribute values; `4670` has no `TargetUserName` |
| Scope | Windows-only | Windows + Linux/macOS + cloud (Entra ID/Azure/AWS/GCP) + containers |
| Validation | No reference test matrix | Atomic Red Team T1098 test matrix (9 tests) |
| FP/edge | Minimal | AdminSDHolder/SDProp propagation, machine accounts, cloud, multi-forest, timezones, deduplication |

---

## 1. Prerequisites

**Data sources**
- Windows Security Event Logs (EVTX) — captured at **domain controllers** (primary) plus member servers for 4670.
- SIEM / SOAR: Microsoft Sentinel, Microsoft Defender for Identity/Defender XDR, Splunk, QRadar.
- Cloud audit logs: Microsoft Graph Security API, Azure Activity / Entra ID audit logs, AWS CloudTrail, GCP Cloud Audit.
- Linux/macOS: `auditd` (SYSCALL, PATH), `/etc/passwd`, `/etc/group`, `sudo` logs, `authlog`.
- Sysmon EventCode 1 (process creation) + Sysmon 10/11/13 (file/registry) for process-lineage correlation (MITRE DET0096 analytics).

**Tools & techniques**
- python-evtx / lxml (local EVTX parsing) — equivalent PowerShell `Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4738}`.
- Active Directory module (`Get-ADGroupMember`, `Get-ADUser -Properties *`), `nltest /dclist`, `dsquery`, LDIFDE, PowerShell `Get-ADObject` with `-Filter` on `sIDHistory`, `adminCount`, `msDS-AllowedToActOnBehalfOfOtherIdentity`.
- `auditpol /get /subcategory:"Account Management"` to verify DC auditing policy (required subcategories: **Account Management**, **Directory Service Access**, **Object Access**).
- Parsing expectations: `SubjectUserName`, `SubjectDomainName`, `TargetUserName`/`MemberName`, `MemberSid`, `TargetName`, `GroupName`, `AttributeLDAPDisplayName`, `AttributeValue`, `ObjectDN`, `ObjectClass`.

**Knowledge foundation**
- AD group architecture (security groups vs. distribution lists; global / universal / local scope; SDProp/AdminSDHolder mechanics).
- SID architecture: numeric SIDs, well-known SIDs, `SIDHistory` semantics (token construction), `msDS-AllowedToActOnBehalfOfOtherIdentity` (RBCD).
- T1098 sub-techniques and their mapping to detection sources (see §3).
- Account lifecycle: creation (4720), rename (4781), enable (4722), disable (4725), delete (4726), password operations (4723/4724/4740/4767), group membership (4728/4729/4732/4733/4736/4737/4756/4734/4735).

---

## 2. Signals

### 2.1 Windows Security Event IDs (DC audit)

| Event ID | Name | T1098 relevance | Key data fields to parse |
|---|---|---|---|
| 4738 | User account changed | Account property modification: name, description, comment, password, SIDHistory, UAC, profile, delegation, SPN | `UserAccountControl`, `Description`, `Comment`, `servicePrincipalName`, `msDS-AllowedToDelegateTo`, `SIDHistory`, `ObjectClass`, `EffectiveName` |
| 4728 | Member added to global security group | Domain-level group membership | `GroupName`, `TargetName`, `MemberName`, `MemberSid` |
| 4729 | Member removed from global security group | Cleanup / evasion pairing | `GroupName`, `MemberName`, `MemberSid` |
| 4732 | Member added to local security group | Local admin / RDP / backup operators | `GroupName`, `TargetName`, `MemberName`, `MemberSid` |
| 4733 | Member removed from local security group | Cleanup / evasion pairing | `GroupName`, `TargetName`, `MemberName` |
| 4734 | Member removed from domain local group | Cleanup | `GroupName`, `MemberName` |
| 4735 | Member removed from universal group (domain local) | Cleanup | `GroupName`, `MemberName` |
| 4736 | Member removed from universal group | Cleanup | `GroupName`, `MemberName` |
| 4737 | Member removed from global security group (domain) | Cleanup | `GroupName`, `MemberName` |
| 4756 | Member added to universal security group | Forest-wide / global group membership | `GroupName`, `TargetName`, `MemberName` |
| 4670 | Permissions on object changed | ACL / DACL manipulation (`userAccountControl`, `sIDHistory`-adjacent, forced changes) | `User` (principal), `ObjectDN`, `SecurityDescriptor`, `AccessMask`, `AccessPermissionChange` / `AccessPropertyChange` |
| 5136 | Directory service object modified | SID history injection, SPN, delegation attributes, ACL, `admincount` | `ObjectDN`, `ObjectClass`, `AttributeLDAPDisplayName`, `AttributeValue`, `SecurityDescriptor`, `OperationType` |
| 4720 | User account created | Account creation precede manipulation | `Name`, `SAMAccountName`, `UserPrincipalName`, `ObjectClass` |
| 4722 / 4725 | Account enabled / disabled | Account state flips | `Name`, `UserAccountControl` |
| 4724 | Password reset attempted | Credential reset by admin / self-service / scripted | `TargetUserName`, `TargetDomainName`, `LogonType` |
| 4740 | Account locked out | Account state flip (FP tolerance) | `TargetUserName`, `LockedOut` |
| 4767 | User account unlocked | Account state flip | `TargetUserName` |
| 4781 | An account was renamed | Rename evasion / shadowing | `Name` (new), `ObjectClass` |
| 4648 | Logon with explicit credentials | Used after 4738/5136 changes (e.g., Skeleton Key) | `TargetUserName`, `SubjectUserName`; mismatch = hijack signal |
| 4668 / 4669 | Explicit logon / logoff | Confirms who executed the change | `TargetUserName`, `SubjectUserName` |
| 4726 | User account deleted | Cleanup; ensure shadow accounts removed | `Name`, `UserSID` |
| 4741–4744 | Computer account created / locked out | Machine-account manipulation | `Name`, `ObjectClass=computer`, `MemberSid` |
| 4771 | Kerberos pre-authentication failed | Skeleton Key / password attack | `TargetUserName` |
| 4778 / 4779 | Session reconnected / disconnected | Skeleton Key LSASS tampering indicators | `TargetUserName` |
| 4964 | Special logon (spoofed pre-auth) | Skeleton Key bypass | `TargetUserName` |

**Notes on parsing**
- 4728/4732/4756: the group name is in **`GroupName` / `TargetName`**; the added member is in **`MemberName` / `TargetUserName`** — the current script maps the opposite and mis-identifies the group.
- 4670: no `TargetUserName`; the modifying principal is `User` and the object is `ObjectDN`; the security descriptor carries `AccessMask`, `AccessPermissionChange`, `AccessPropertyChange`.
- 5136: `AttributeLDAPDisplayName` + `AttributeValue` give the property; use `ObjectClass` to filter to user/computer/groups; operation 1=add, 2=delete, 3/4=replace.
- 4738 fires for users **and** computers — `ObjectClass` distinguishes; machine-account member adds via 4728/4732/4756 are a **high-severity signal** (machine account in a domain group = domain SYSTEM privileges).
- 5136 on group objects and the corresponding 4728/4732/4756 often fire together — dedupe on `ObjectDN` + `MemberName`.

### 2.2 Privileged groups and sensitive attributes (authoritative baseline)

**Privileged groups (high signal)**
`Domain Admins`, `Enterprise Admins`, `Schema Admins`, `Administrators` (domain-local), `Backup Operators`, `Account Operators`, `Server Operators`, `Print Operators`, `Group Policy Creator Owners`, `DNS Admins`, `Remote Desktop Users`, `RDS Remote Access Servers`, `ESX Admins`, `vCenter Administrators`, `Kubernetes administrators`, `Local Administrators` (per host).

**Sensitive AD attributes (≥T1098)**
| Attribute | T1098 sub-technique / abuse |
|---|---|
| `sIDHistory` | T1134.005 SID history injection |
| `servicePrincipalName` | T1558.003 Kerberoasting setup, service account takeover |
| `msDS-AllowedToDelegateTo` | Constrained delegation abuse (S4U2Self/S4U2Proxy) |
| `msDS-AllowedToActOnBehalfOfOtherIdentity` | T1210 RBCD attack |
| `admincount` | AdminSDHolder persistence (SDProp) |
| `userAccountControl` | Flag manipulation (password not required, interSiteReplication, normalAccount) |
| `adminCount` | SDProp-driven privileged status |
| `name` / `displayName` / `description` | Rename evasion, shadowing, comment abuse |
| `primaryGroupId` | Group membership via primary-group override |
| `msDS-PriorityDoni...` (RBCD) | Resource-based constrained delegation assignment |

### 2.3 Cloud signals (Entra ID / Azure / AWS / GCP)

- **Entra ID (Azure AD)**: role assignments (`Add member to role`, `Add service principal to role`), app permission grants (`Add permission to application`), login-profile addition (`Add login profile` → app passwords for legacy MFA bypass), service-principal creation/role assignment, mailbox permission grants (`Add-MailboxPermission`, `Set-Mailbox -GrantSendOnBehalf`), Group/role assignment with `RiskLevel` / `RiskState` tags, guest invitations/role assignment, conditional-access policy changes.
- **AWS**: IAM policy changes (`CreatePolicyVersion`, `AttachUserPolicy`, `CreateAccessKey`), instance profile / role association to new users, S3 bucket policy writes (credential dumping via `GetCallerIdentity` abuse).
- **GCP**: IAM role bindings (`roles/storage.admin`, `roles/iam.serviceAccountTokenCreator`), service-account key creation (`gcloud iam service-accounts keys create`), OS-login SSH key additions (`gcloud compute os-login ssh-keys add`).
- **Kubernetes**: `rbac.authorization.k8s.io` role/cluster-role bindings, service-account creation, image-pull secrets.

### 2.4 Linux / macOS signals

- `usermod`, `gpasswd`, `passwd`, `groupmod`, `dscl`, `sysadminctl` processes (auditd SYSCALL) correlated with account-change events (DET0096 AN0266/AN0267).
- `/etc/passwd` / `/etc/group` writes via auditd PATH (AN0266).
- `authorized_keys` / `ssh/authorized_keys` attribute changes (T1098.004).
- Sudoers file modifications; `sudo` log anomalies.

---

## 3. Techniques (sub-techniques + detection mapping)

### T1098.007 — Additional Local or Domain Groups (Windows, Linux, macOS)
- **Detection**: 4728/4732/4756 (additions) + paired removals 4729/4733; 5136 on the group object; `net localgroup`/`net group` process lineage (Sysmon 1 + 4688); machine accounts added to domain groups (high severity).
- **Examples**: APT41 added users to User/Admin groups; Scattered Spider added accounts to ESX Admins; Kimsuky used `net localgroup`; DarkGate elevated created accounts to the local administration group; SMOKEDHAM added users to local Admin groups.

### T1098.005 — Device Registration (Identity Provider, Windows)
- **Detection**: Entra ID device registration / MFA enrollment events for new devices on compromised accounts; Intune enrollment pipelines; conditional-access bypass indicators; device count spikes. AN0103/AN0104 (DET0036).

### T1098.006 — Additional Container Cluster Roles (Containers, IaaS)
- **Detection**: Kubernetes API-audit logs (role/cluster-role binding changes), `kubectl` process lineage, image-registry credential updates; cloud IAM policies attached to roles.

### T1098.001 — Additional Cloud Credentials (Cloud)
- **Detection**: `CreateAccessKey`, `ImportKeyPair`/`CreateKeyPair`, `CreateLoginProfile` (AWS); x509 key + password additions in Azure; app passwords, service-principal credentials in Entra ID (`x509 cert`, `app password`); federation-token forging (`sts:GetFederationToken`).

### T1098.002 — Additional Email Delegate Permissions (SaaS / Office Suite)
- **Detection**: `Add-MailboxPermission` / `Set-Mailbox -GrantSendOnBehalf` logs (Exchange Online / Office 365 Admin Activity); mailbox folder permissions (Default/Anonymous roles on Inbox, root of Information Store).

### T1098.003 — Additional Cloud Roles (Cloud)
- **Detection**: IAM policy changes (`CreatePolicyVersion`, `AttachUserPolicy`), global administrator assignment (`User was created and assigned to Global Administrator role`), Office 365 role changes (`Admin Activity > Role Change`).

### T1098 (base) — Account property / credential manipulation (Windows, on-prem)
- **Detection**: 4738 attribute changes; 4724/4725/4740/4767; 4670 ACL changes; 5136 attribute changes; correlated logon events.

### T1098 (base) — Credential bypass via Skeleton Key (AD)
- **Detection**: 4771 pre-auth failures, 4778/4779 session reconnects, 4964 special logons; LSASS integrity checks; MITRE T1558.002-adjacent.

---

## 4. Validation

**Approved test matrix (Atomic Red Team T1098)** — run in an isolated lab domain/DC:

| # | Test | What it validates | Expected events |
|---|---|---|---|
| T1098-AT-1 | Admin Account Manipulate | Rename of local Administrator + description tampering | 4781 (rename), 4670 (description change) |
| T1098-AT-2 | Domain Account and Group Manipulate | Creates `atr-XXXX` account and adds to a domain group (default: Domain Admins; configurable: DNSAdmins) | 4728, 4738 (if added to privileged group) |
| T1098-AT-3 | AWS — Create a group and add a user to that group | AWS IAM group membership | CloudTrail `AddUserToGroup` |
| T1098-AT-4 | Azure AD — adding user to Azure AD role | Entra ID role assignment | Audit `Add member to role` |
| T1098-AT-5 | Azure AD — adding service principal to Azure AD role | Service-principal role assignment | Audit `Add service principal to role` |
| T1098-AT-6 | Azure — adding user to Azure role in subscription | Subscription scope role assignment | Audit `Add sign-in activity` / role assignment |
| T1098-AT-7 | Azure — adding service principal to Azure role in subscription | SP role assignment | Audit role assignment |
| T1098-AT-8 | Azure AD — adding permission to application | App permissions / role assignment | Audit `Add permission to application` |
| T1098-AT-9 | Password Change on DSRM Account | DSRM password change | DEFI alert 2438; 4724 |

**Proof-of-detection (PoD) criteria**
1. **Bare-metal exist**: Test domain generates the expected event IDs in the DC Security log (verify with `Get-WinEvent -FilterXPath` or SIEM).
2. **Signal present**: Hunt query / script detects 100% of the synthetic events (no false negatives on the planted events).
3. **Alerting works**: SIEM alert fires with correct fields (`SubjectUserName`, `MemberName`, `TargetName`, `AttributeValue`, `ObjectDN`).
4. **Timing**:狩  within lookback window (tune threshold); record detection latency.
5. **Cleanup**: Verify synthetic objects removed and events don't leak into production (test on a dedicated DC with snapshot-revertible state).
6. **Tuning**: Re-run on production-like load to measure alert fatigue (threshold per group, per actor, per time window).

**Analysis reference**: MITRE DET0096 (Account Manipulation Behavior Chain Detection, AN0265–AN0270) — correlation of account changes with unusual process lineage/timing; mutable elements: `SubjectTargetMismatch` (account modifier ≠ modified user), `TimeWindow`, `HighPrivilegeGroupList`.

---

## 5. FP Rules (silencing / suppression criteria)

Apply these before raising alerts to reduce noise (each requires documented justification and periodic re-review):

- **AdminAD churn**: Legitimate admin rebuilds, PDQ/SCCM/Intune-managed machines, GPO-driven service accounts added to local groups; verify via group-managed service accounts (gMSAs).
- **Account Operators / Group Policy Creator Owners**: Legitimate group management tasks; allow them within documented governance timeframes; alert on `SubjectUserName` + `MemberName` combos outside known admin accounts.
- **Backup/monitoring agents**: `DNS Admins`, `Administrators` membership for monitoring agents (e.g., SQL Server, DFSR, DNS server containers) — whitelist by computer/system account, not by user.
- **Helpdesk/challenge-response**: Routine password resets (4724) and lockouts (4740) — suppress unless paired with 4738 + 4648 mismatch.
- **Replication/operation noise**: 5136 on non-user objects (schema, configuration, DNS partitions) and replication storms — filter `ObjectClass`.
- **Cloud**: Legitimate role changes by identity admins; guest invite events; dev/test subscription joins; suppress by actor (service principals) + scope + admin approval.
- **Linux/macOS**: Legitimate admin console use (`dscl`, `sysadminctl`); allow via `sudo` policy allowlist.
- **False-negative risk**: 5136 with empty `AttributeValue` on "replace" operations; 4738 with only `UserAccountControl` change but no `AttributeValue`.

---

## 6. Edge Cases

- **TOCTOU / timing**: Removal (4729/4733) + re-add within seconds — correlation window needs to be short (≤5 min) but not so short it hides legitimate batch operations; track `GroupMembershipChangeSet` windows.
- **Shadow admins**: Account added to privileged group **and** `AdminCount` set to 1 via SDProp (rebind after reboot or policy change); accounts that are members of `Administrators` but not `Domain Admins`; detection must not rely on `4738` alone.
- **SID History**: `sIDHistory` attribute in 5136 has multiple `AttributeValue` entries; XOR-based tokenization can hide it — use `msDS-SIDHistory` binary format parsing; audited via 4738 as well as 5136.
- **Machine accounts**: `MemberSid` of a computer account in a domain group (`Domain Computers`, `Domain Administrators`, `Enterprise Admins`) = domain SYSTEM; alert on `ObjectClass=computer`.
- **Delegation abuse**: `msDS-AllowedToDelegateTo` and `msDS-AllowedToActOnBehalfOfOtherIdentity` changes allow S4U2Proxy/S4U2Self impersonation — high severity even without direct group membership.
- **SPN manipulation**: `servicePrincipalName` added/cleared — enables Kerberoasting (T1558.003) or service-account takeover; 5136 + 4738.
- **Property filtration gaps**: Some SIEMs only audit user objects for 5136 — missing group/computer/OU modifications; confirm domain controller audit policy covers **Directory Service Access** for the object classes of interest.
- **Cross-forest / multi-forest**: SID history from another forest; delegation across trusts; forest-root trusts abused.
- **Timezones / DC skew**: Event timestamps in DC local time; correlate across timezones and punch-clock reboots; account changes may lag by SDProp (60-min interval).
- **Logon-vs-change mismatch**: `SubjectUserName` (the changer) ≠ `TargetUserName` (the target) — this is a **hijack indicator** (DET0096 AN0265 `SubjectTargetMismatch`).
- **Credential-based evasion**: Attacker using a compromised admin to change accounts, then disconnecting a session (4779) to hide; `net user`/`net group`/`Add-ADGroupMember` execution lineage.
- **Cloud API abuse**: Role changes via GUI, CLI, PowerShell — detect by caller/app ID, not just event presence; API usage context (`Callers IP address ranges`).
- **Account renaming to obscure**: Rename + re-add to privileged group in the same session; 4781 + 4728 pairing.
- **Password-not-required / normalAccount flags**: UAC flags flipped to allow offline cracking — 4738 `UserAccountControl` changes.
- **Cloud device registration**: New devices enrolled on compromised accounts (MFA bypass); device count / IP outliers.
- **Containers**: `kube-system` SA bind changes; image-pull secrets; etcd access.

---

## 7. Examples

### 7.1 KQL (Microsoft Sentinel / Microsoft Security Analytics) — the df00tech-style baseline

```kql
let SensitiveGroups = dynamic(["Domain Admins","Enterprise Admins","Schema Admins","Administrators","Account Operators","Backup Operators","Print Operators","Server Operators","Group Policy Creator Owners","Remote Management Users","ESX Admins"]);
let LookbackWindow = 1d;
union
// 4738 - user account changed (password, UAC, SPN, delegation, description)
SecurityEvent
| where TimeGenerated > ago(LookbackWindow)
| where EventID == 4738
| extend TargetAccount = TargetUserName, ChangedBy = SubjectUserName
| extend AccountDomain = TargetDomainName
| extend ChangeType = "UserAccountModified"
| project TimeGenerated, EventID, TargetAccount, ChangedBy, AccountDomain, ChangeType, Computer, _SubscriptionId
,
// 4670 - ACL change (no TargetUserName; use User + ObjectDN)
SecurityEvent
| where TimeGenerated > ago(LookbackWindow)
| where EventID == 4670
| extend TargetAccount = ObjectDN, ChangedBy = User
| extend AccountDomain = TargetDomainName
| extend ChangeType = "PermissionsChanged"
| project TimeGenerated, EventID, TargetAccount, ChangedBy, AccountDomain, ChangeType, Computer, _SubscriptionId
,
// 4728/4732/4756 - group membership adds (Group = TargetName/GroupName, Member = MemberName)
SecurityEvent
| where TimeGenerated > ago(LookbackWindow)
| where EventID in (4728,4732,4756)
| extend TargetAccount = MemberName, ChangedBy = SubjectUserName
| extend GroupName = TargetName
| extend AccountDomain = TargetDomainName
| extend ChangeType = strcat("AddedTo:", tolower(GroupName))
| where GroupName in~ (SensitiveGroups)
| project TimeGenerated, EventID, TargetAccount, ChangedBy, AccountDomain, GroupName, ChangeType, Computer, _SubscriptionId
,
// 4648 - explicit logon after change → potential Skeleton Key
SecurityEvent
| where TimeGenerated > ago(LookbackWindow)
| where EventID == 4648
| extend TargetAccount = TargetUserName, ChangedBy = SubjectUserName
| extend AccountDomain = TargetDomainName
| extend ChangeType = "ExplicitCredentialLogon"
| where SubjectUserName != TargetUserName
| project TimeGenerated, EventID, TargetAccount, ChangedBy, AccountDomain, ChangeType, Computer, _SubscriptionId
| summarize EventCount=count(), EventTypes=make_set(ChangeType), AffectedAccounts=make_set(TargetAccount), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) by ChangedBy, Computer
| where EventCount >= 3
| extend RiskScore = case(EventCount >= 10, "High", EventCount >= 3, "Medium", "Low")
| sort by EventCount desc
;
```

### 7.2 python-evtx snippet (detection core, corrected field mapping)

```python
import Evtx.Evtx as evtx
import xml.etree.ElementTree as ET

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
PRIVILEGED = {"domain admins","enterprise admins","schema admins","administrators","backup operators","dns admins","account operators","server operators","print operators","group policy creator owners","remote desktop users"}

def parse(xml_str):
    root = ET.fromstring(xml_str)
    sys_node = root.find(f"{NS}System")
    event_id = sys_node.find(f"{NS}EventID").text
    data = {d.get("Name"): (d.text or "") for d in root.iter(f"{NS}Data")}
    return event_id, data

with evtx.Evtx("Security.evtx") as log:
    for rec in log.records():
        eid, data = parse(rec.xml())
        if eid in ("4728","4732","4756"):
            group = data.get("GroupName") or data.get("TargetName")          # corrected: group, not member
            member = data.get("MemberName") or data.get("TargetUserName")    # member added
            if group and member and group.lower() in PRIVILEGED:
                report_mismatch(data, group, member)   # 4738/4648 correlation
        if eid == "5136":
            for i in range(10):  # AttributeLDAPDisplayName / AttributeValue pairs
                attr = data.get(f"AttributeLDAPDisplayName{i}") or data.get("AttributeLDAPDisplayName")
                val  = data.get(f"AttributeValue{i}") or data.get("AttributeValue")
                if attr and val and attr.lower() in ("sidhistory","serviceprincipalname","msds-allowedtoactonbehalfofotheridentity","admincount"):
                    alert(attr, val[:200])
```

### 7.3 Timeline correlation example (Skeleton Key scenario)

| Time (DC local) | Event | Meaning |
|---|---|---|
| T0 | 4771 × 5 (pre-auth failures on 1 account) | Password/attacks |
| T+5 min | 4738 (name, UAC, LSASS-related, delegation) | Account tampered |
| T+7 min | 4738 (sidhistory added, `ObjectClass=user`) | SID history injection |
| T+9 min | 4648 (subject ≠ target) | Explicit logon after tamper |
| T+11 min | 4778 (session reconnect) | LSASS tampering indicator |
| T+14 min | 4732 (Admins group addition) | Shadow admin creation |

### 7.4 Cloud detection example (Entra ID audit)

```
Sign-in logs: UserPrincipalName + AppId (client) = identity-admin
Audit logs: Operation="Add member to role" + RoleDefinitionId = Global Administrator
→ Alert: caller != expected identity admins, or from non-jumpbox IP, or with RiskState != low
```

---

## 8. Sources

1. **MITRE ATT&CK — Account Manipulation (T1098)**, v2.8, last modified 2026-05-12: https://attack.mitre.org/techniques/T1098/
2. **T1098 sub-techniques**: https://attack.mitre.org/techniques/T1098/001/ (Additional Cloud Credentials), /002/ (Additional Email Delegate Permissions), /003/ (Additional Cloud Roles), /004/ (SSH Authorized Keys), /005/ (Device Registration), /006/ (Additional Container Cluster Roles), /007/ (Additional Local or Domain Groups)
3. **MITRE ATT&CK — Account Manipulation Behavior Chain Detection (DET0096)** https://attack.mitre.org/detectionstrategies/DET0096/ (AN0265–AN0270)
4. **MITRE ATT&CK — Suspicious Addition to Local or Domain Groups (DET0310 / AN0865–AN0867)** https://attack.mitre.org/detectionstrategies/DET0310/
5. **CISA Eviction Guide — Account Manipulation (T1098)** https://www.cisa.gov/eviction-strategies-tool/info-attack/T1098
6. **Microsoft Learn — Microsoft Defender for Identity classic security alerts** https://learn.microsoft.com/en-us/defender-for-identity/alerts-mdi-classic (T1098 alerts: suspicious account enabled after disruption, anomalous SPN sign-in after credential addition, spike in user update, honeytoken attribute/group changes, DSRM password change, Global Administrator assignment)
7. **Microsoft Learn — Microsoft Defender for Identity XDR security alerts** https://learn.microsoft.com/en-us/defender-for-identity/alerts-xdr
8. **Atomic Red Team — T1098 Account Manipulation** https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1098/T1098.md (9 atomic tests)
9. **Atomic Red Team — T1098.md (binary)** https://github.com/redcanaryco/atomic-red-team/blob/388942adb.../atomics/T1098/T1098.yaml
10. **DF00Tech — T1098 Detection (KQL, SPL & more)** https://www.df00tech.com/detections/T1098
11. **MITRE ATT&CK — Netwrix SOC Investigation — Mapping MITRE ATT&CK with Windows Event Log IDs** https://www.socinvestigation.com/mapping-mitre-attck-with-window-event-log-ids/
12. **Microsoft Learn — Event 4738 (User Account Changed)** https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4738
13. **Microsoft Learn — Event 4670 (Permissions on Object Changed)** https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/event.aspx?eventID=4670
14. **python-evtx** https://github.com/williballenthin/python-evtx
15. **Lich, B. — 4738(S): A user account was changed** https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4738
16. **DISA AD Eviction Guide — Account Manipulation (T1098)** https://www.cisa.gov/eviction-strategies-tool/info-attack/T1098
17. **Microsoft — Silk Typhoon (2025) / UNC1549 / Shai-Hulud 2.0** — procedure examples for T1098 sub-techniques in the wild.

---

### Notes for the skill maintainer

- The current skill script (`scripts/agent.py`) has **field-mapping bugs** that must be fixed before release: 4728/4732/4756 group name is `GroupName`/`TargetName` (not `TargetUserName`); 4670 has no `TargetUserName`; 5136 attribute pairs must be iterated, not single keys; deduplication of 4728/4732/4756 vs 5136 for the same membership change; SIDHistory may appear in 4738 data and 5136 attribute pairs.
- The skill's sub-technique table must be expanded to include **T1098.006** and **T1098.007**, plus cloud/container coverage.
- The `T1098.007` "Detection Strategy" (DET0310/AN0865) and the base T1098 "Detection Strategy" table (MITRE v2.8) should be linked, not paraphrased.
