---
name: configuring-active-directory-tiered-model
description: Implement Microsoft's AD DS tiered administration model (Tier 0/1/2), PAWs, admin forest design, authentication policy silos, shadow-admin detection, and credential-theft mitigation. Use when designing or hardening AD privileged-access architecture.
domain: cybersecurity
subdomain: identity-access-management
tags:
- iam
- identity
- access-control
- active-directory
- tiered-model
- paw
- esae
- authentication-policy-silo
- protected-users
version: '2.0'
author: mahipal
license: Apache-2.0
nist_csf:
- PR.AA-01
- PR.AA-02
- PR.AA-05
- PR.AA-06
mitre_attack:
- T1078.002
- T1550.002
- T1550.003
- T1003.001
- T1003.006
- T1021
- T1087.002
---

# Configuring Active Directory Tiered Model

## Overview

Implement Microsoft's Active Directory Domain Services (AD DS) tiered administration model: separate identities, workstations, and managed assets into Tier 0 (identity control plane), Tier 1 (enterprise servers/applications), and Tier 2 (end-user devices/accounts). Enforce boundaries with Privileged Access Workstations (PAWs), authentication policy silos, Protected Users, and least-privilege delegation. The model is rooted in identity privilege, not physical network segmentation, and follows Biba-style integrity: lower-trust systems must not influence higher-trust systems (Microsoft AD DS Tier Model). Microsoft now positions ESAE/red-forest as legacy/custom (exception cases) and the Enterprise Access Model (EAM) + Rapid Modernization Plan (RaMP) as default; tiering of on-prem AD remains a core component.

## When to Use

- Designing or hardening AD privileged-access architecture.
- Segmenting Domain/Enterprise Admin accounts into tiers.
- Containing lateral movement and credential theft (pass-the-hash, pass-the-ticket, golden ticket, DCSync, Kerberoasting).
- Deploying PAWs and clean-keyboard access paths.
- Detecting shadow admins and tier violations.
- Building authentication policy silos / Protected Users controls.

## Prerequisites

- Windows Server 2016+ AD DS (functional level 2012 R2+ for Protected Users / auth policy silos); Windows Server 2019/2022/2025 recommended.
- RSAT (ActiveDirectory, GroupPolicy modules) on a management PAW; `Import-Module ActiveDirectory`.
- Domain/Enterprise Admin rights for structural changes; test in a lab first.
- Inventory of Tier 0 equivalents: DCs, AD FS, AD CS, Entra Connect, Entra App Proxy, backup/monitoring/patching/hypervisor/EDR agents with OS-level control.
- Documented sponsorship, owners, and runbooks (organizational alignment takes longer than technical deployment).
- Baseline audit of privileged group membership (transitive) and ACLs on domain root, DC OU, AdminSDHolder.
- Backup and tested recovery plan (including KRBTGT rotation procedure) before changes.

## Signals / Where to Look

- Accounts with `adminCount=1` that are not expected Tier 0 admins.
- Transitive membership of Domain Admins / Enterprise Admins / Schema Admins / Administrators / Account Operators / Server Operators / Backup Operators / Print Operators.
- Service accounts or computer accounts in privileged groups; service accounts with SPNs that are also privileged (Kerberoasting exposure).
- Accounts spanning tiers (e.g., Tier 0 group + Tier 1 server-admin group).
- `userAccountControl` flags: `DONT_EXPIRE_PASSWORD` (0x10000), disabled accounts still in privileged groups.
- Last logon of privileged accounts from non-PAW / lower-tier hosts.
- ACLs on domain root / DC OU / AdminSDHolder granting GenericAll/WriteDACL/WriteOwner/GenericWrite/AllExtendedRights to non-standard principals.
- GPOs linked to DC OU / Tier 0 OUs with Edit/Link rights held by broad groups.
- `Replicating Directory Changes` / `Replicating Directory Changes All` granted beyond DC computer accounts.
- KRBTGT password age; absence of rotation schedule.
- Absence of PAWs / privileged accounts logging in from standard workstations.
- Protected Users group empty or populated with service/computer accounts (misconfiguration).

## Techniques (step-by-step with commands)

### 1. Inventory and classify assets

Classify every identity/system into one tier (Microsoft AD DS Tier Model table):

| Tier | Scope | Example assets | Required PAW |
|------|-------|----------------|--------------|
| Tier 0 | Identity control plane | DCs, AD FS, AD CS, Entra Connect/App Proxy, Tier 0 admin accounts/groups, backup/monitoring/patch/hypervisor/EDR with OS-level control | Tier 0 PAW |
| Tier 1 | Enterprise servers and applications | Member servers, Exchange/SharePoint/SQL, LOB apps, server admins | Tier 1 PAW |
| Tier 2 | End-user devices and accounts | Workstations, help desk, device/user admins | Tier 2 PAW |

Design principles: least privilege within tier; no shared credentials across tiers; no LOB workloads in Tier 0; separation of duties; containment (credential + keyboard define tier, not IP).

### 2. Keep Tier 0 small

Targets (Microsoft): fewer than five people with Domain Admins-equivalent access; no Domain Admins service accounts; minimize Tier 0 servers; not all Tier 0 accounts need Domain Admins.

```powershell
Import-Module ActiveDirectory
$privGroups = @("Domain Admins","Enterprise Admins","Schema Admins","Administrators",
                "Account Operators","Server Operators","Backup Operators","Print Operators")
foreach ($g in $privGroups) {
  try {
    Get-ADGroupMember -Identity $g -Recursive |
      Select-Object @{n="PrivGroup";e={$g}}, Name, SamAccountName, objectClass |
      Export-Csv -NoTypeInformation -Append .\PrivGroup_TransitiveMembers.csv
  } catch { Write-Warning "Could not read group: $g" }
}
```

### 3. Create tier OUs and groups (structure)

```powershell
$domainDN = (Get-ADDomain).DistinguishedName
New-ADOrganizationalUnit -Name "Tier 0" -Path $domainDN -ProtectedFromAccidentalDeletion $true
New-ADOrganizationalUnit -Name "Tier 1" -Path $domainDN -ProtectedFromAccidentalDeletion $true
New-ADOrganizationalUnit -Name "Tier 2" -Path $domainDN -ProtectedFromAccidentalDeletion $true
New-ADGroup -Name "Tier0-Admins" -GroupScope Global -GroupCategory Security -Path "OU=Tier 0,$domainDN"
New-ADGroup -Name "Tier1-ServerAdmins" -GroupScope Global -GroupCategory Security -Path "OU=Tier 1,$domainDN"
New-ADGroup -Name "Tier2-HelpDesk" -GroupScope Global -GroupCategory Security -Path "OU=Tier 2,$domainDN"
```

### 4. Admin forest / ESAE (legacy/custom, exception cases)

ESAE ("red forest"/hardened forest) provides a dedicated hardened forest for Tier 0 admin identities with one-way trusts. Microsoft now treats this as custom/exception-only; prefer EAM + RaMP. If retained: isolate Tier 0 admin accounts in the admin forest, selective authentication on trusts, no production workloads in admin forest, separate PAWs.

### 5. Deploy PAWs (clean keyboard)

PAW must match target tier; dedicated, hardened, no email/web/unmanaged software; hardware-rooted trust (TPM, Secure Boot, attestation); Autopilot provisioning; WDAC/AppLocker enforced; Defender for Endpoint; outbound firewall allow-list; update rings. Access path: Tier 0 session originates on Tier 0 PAW; intermediate jump servers/vaults inherit tier of credentials touching them.

### 6. Authentication policy silos (contain credential use)

Create at least one authentication policy before a silo. Policies control TGT lifetime (non-renewable), device auth criteria, service-ticket access conditions. Silos group user/computer/service accounts; an account can belong to only one silo.

```powershell
New-ADAuthenticationPolicy -Name "Tier0-UserPolicy" -UserTGTLifetimeMins 240 -Enforce
New-ADAuthenticationPolicy -Name "Tier0-ComputerPolicy" -ComputerTGTLifetimeMins 240 -Enforce
New-ADAuthenticationPolicy -Name "Tier0-ServicePolicy" -ServiceTGTLifetimeMins 240 -Enforce

New-ADAuthenticationPolicySilo -Name "Tier0-Silo" -UserAuthenticationPolicy "Tier0-UserPolicy" `
  -ComputerAuthenticationPolicy "Tier0-ComputerPolicy" -ServiceAuthenticationPolicy "Tier0-ServicePolicy" -Enforce

Grant-ADAuthenticationPolicySiloAccess -Identity "Tier0-Silo" -Account "CN=tier0admin,OU=Tier 0,$domainDN"
Set-ADAccountAuthenticationPolicySilo -Identity "tier0admin" -AuthenticationPolicySilo "Tier0-Silo" -AuthenticationPolicy "Tier0-UserPolicy"
```

PowerShell cmdlets: `New-ADAuthenticationPolicy`, `New-ADAuthenticationPolicySilo`, `Grant-ADAuthenticationPolicySiloAccess`, `Set-ADAccountAuthenticationPolicySilo`. Silos can be managed via ADAC or PowerShell.

### 7. Protected Users group

Add high-value Tier 0 human admins (not service/computer accounts). Requires DFL 2012 R2+, AES-capable Kerberos, password changed recently on DC 2008+. Hard-coded: no NTLM/Digest/CredSSP, no DES/RC4, no credential delegation/caching, TGT 4h (max 600 min if policy set). Test before adding all Domain Admins (lockout risk). Auth policy silos complement Protected Users with configurable restrictions.

```powershell
Add-ADGroupMember -Identity "Protected Users" -Members "tier0admin"
Get-ADUser -LDAPFilter "(&(adminCount=1)(servicePrincipalName=*))" -Properties servicePrincipalName |
  Select-Object Name, SamAccountName, servicePrincipalName
```

### 8. Shadow admin detection and remediation

Shadow admin = principal achieving admin outcomes without direct membership in obvious privileged groups (via ACLs, GPO rights, nested groups, delegation).

```powershell
Set-Location AD:
$domainDN = (Get-ADDomain).DistinguishedName
$acl = Get-Acl ("AD:" + $domainDN)
$acl.Access | Where-Object {
  $_.ActiveDirectoryRights.ToString() -match "GenericAll|WriteDacl|WriteOwner|GenericWrite|AllExtendedRights"
} | Select-Object IdentityReference, ActiveDirectoryRights, AccessControlType, InheritanceType |
  Export-Csv -NoTypeInformation .\Tier0_DomainRoot_DangerousAces.csv

Get-ADObject -LDAPFilter "(adminCount=1)" -SearchBase $domainDN -Properties adminCount |
  Select-Object Name, ObjectClass, DistinguishedName |
  Export-Csv -NoTypeInformation .\AdminCount1_Objects.csv

Get-Acl "AD:CN=AdminSDHolder,CN=System,$domainDN" | Select-Object -ExpandProperty Access

Import-Module GroupPolicy
Get-GPO -All | ForEach-Object {
  $gpo = $_
  Get-GPPermission -Guid $gpo.Id -All |
    Select-Object @{n="GPO";e={$gpo.DisplayName}}, Trustee, TrusteeType, Permission
} | Export-Csv -NoTypeInformation -Append .\GPO_Permissions_All.csv
```

Remediate: remove unexpected ACEs, fix nesting, restrict GPO edit/link, review AdminSDHolder, remove stale break-glass accounts or time-bound them.

### 9. Credential theft mitigation

- **Pass-the-Hash (T1550.002)**: apply KB2871997 (Win7+); UAC restrictions to local accounts on network logons via GPO; do not allow domain users in local admin groups on multiple systems; limit credential overlap; tier separation prevents hash reuse. MITRE M1018/M1051/M1026.
- **Pass-the-Ticket / Golden Ticket (T1550.003, T1558.001)**: limit Domain Admin permissions to DCs and limited servers; delegate other functions to separate accounts; rotate KRBTGT twice (change, replicate, change) to invalidate existing golden tickets; consider 180-day rotation.
- **DCSync (T1003.006)**: manage ACL for "Replicating Directory Changes" / "Replicating Directory Changes All"; only DC computer accounts + authorized replication; monitor for replication rights changes.
- **Protected Users** reduces credential caching (NTLM, Digest, CredSSP, DES/RC4) and TGT lifetime.
- **Authentication policy silos** restrict TGT and service-ticket issuance to approved device/user combos.

KRBTGT double-reset:

```powershell
# Run on PDC emulator; force replication between changes
# Use Microsoft's official KRBTGT reset script; reset twice with replication
```

### 10. Validation and continuous monitoring

- Re-run transitive membership + ACL scans on schedule (weekly/monthly).
- Monitor Event IDs: 4624/4625 (logon), 4672 (special privileges), 4728/4732/4756 (group membership changes), 5136 (directory service object modified), 4662 (operation on object with Replicating Directory Changes).
- Detect BloodHound-style enumeration (LDAP queries for adminCount=1 from non-admin workstations).
- Audit privileged activity, drift detection, tier-violation alerts.
- Periodic access reviews and recertification.

## Validation Bar

- [ ] All privileged accounts classified to a single tier; no cross-tier membership.
- [ ] Tier 0 human admins < 5; no service accounts in Domain Admins.
- [ ] Transitive membership export reviewed; no unexpected principals in privileged groups.
- [ ] Tier 0 OUs/groups created; AdminSDHolder ACL reviewed.
- [ ] PAWs deployed and used for all Tier 0/1 admin sessions; no higher-tier creds typed on lower-tier hosts.
- [ ] Authentication policy silos created and enforced for Tier 0 accounts; TGT lifetimes set.
- [ ] Protected Users populated with Tier 0 human admins only (tested).
- [ ] Shadow-admin ACL/GPO scan completed; dangerous ACEs remediated.
- [ ] Replicating Directory Changes restricted; KRBTGT rotated on schedule.
- [ ] Monitoring/alerting for tier violations and privileged changes enabled.
- [ ] Documentation/runbooks and rollback plan complete.

## False-Positive Rules

- A user with `adminCount=1` but no current privileged group membership may be stale (SDProp not cleared) — verify group membership and AdminSDHolder before flagging.
- `GenericAll` on an object owned by the same principal or on non-critical OUs may be intended delegation — scope to domain root, DC OU, AdminSDHolder, privileged groups.
- Service accounts appearing in "Administrators" via nested application groups may be by design for a specific app — verify business justification and tier.
- Auth policy silo assignment alone does not prove containment if the account also has cross-tier group membership — check both.
- PAW hostname prefix (e.g., "PAW*") heuristic is unreliable — verify device compliance/hardening, not just name.
- Protected Users causing auth failures for legacy apps is expected behavior, not a security finding — test AES support first.
- Monitoring/backup agents legitimately need some rights — verify they are not Domain Admins-equivalent and run as gMSA where possible.

## Edge Cases / Bypasses

- **Jump servers inherit tier of credentials** — a "Tier 1 jump server" used to reach DCs is actually Tier 0.
- **Shared service accounts across tiers** collapse boundaries; split them.
- **Backup/EDR/monitoring agents with Domain Admins rights** create credential exposure paths; use least privilege and separate accounts.
- **Daily work with Domain Admins** exposes highest creds to lower-tier workstations.
- **Nested groups** can hide transitive privileged access; always use `-Recursive`.
- **AdminSDHolder SDProp** resets ACLs on protected objects every 60 minutes; manual ACL changes may revert.
- **KRBTGT single reset** does not invalidate golden tickets created before; must reset twice with replication.
- **Protected Users requires AES**; accounts with only RC4/DES keys will fail auth.
- **Auth policy silos require Kerberos armoring** for device claims; without it, device access conditions cannot be enforced.
- **ESAE/admin forest** is now legacy/custom; modern default is EAM + RaMP — do not assume greenfield ESAE is recommended.
- **Cloud/hybrid**: Tier 0 expands to include Entra Connect, App Proxy, Entra admin roles; on-prem tier model alone is insufficient.

## Examples with Code

### Audit Tier 0 accounts (Python/ldap3)

```python
import ldap3
from ldap3 import Server, Connection, ALL, NTLM

server = Server("dc01.corp.local", get_info=ALL)
conn = Connection(server, user="CORP\\auditor", password="***", authentication=NTLM, auto_bind=True)
base_dn = "DC=corp,DC=local"
conn.search(base_dn, "(&(objectClass=user)(adminCount=1))",
            attributes=["sAMAccountName","userAccountControl","memberOf","lastLogonTimestamp"])
for e in conn.entries:
    uac = int(str(e.userAccountControl)) if hasattr(e, "userAccountControl") else 0
    print(e.sAMAccountName, "PWD_NEVER_EXPIRES" if uac & 0x10000 else "", "DISABLED" if uac & 0x2 else "")
conn.unbind()
```

### Detect cross-tier account spanning

```powershell
Get-ADUser -LDAPFilter "(&(objectClass=user)(adminCount=1)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))" -Properties memberOf |
  Where-Object { ($_.memberOf -match "Domain Admins|Enterprise Admins") -and ($_.memberOf -match "Server|Tier1") } |
  Select-Object SamAccountName, memberOf
```

### Grant silo access and verify

```powershell
Grant-ADAuthenticationPolicySiloAccess -Identity "Tier0-Silo" -Account "tier0admin"
```

## Security Controls / ATT&CK Mapping

| Control | NIST 800-53 | MITRE ATT&CK |
|---------|-------------|--------------|
| Account Management | AC-2 | T1078.002 (Domain Accounts) |
| Access Enforcement | AC-3 | T1021 (Remote Services) |
| Least Privilege | AC-6 | T1550.002 (Pass the Hash), T1550.003 (Pass the Ticket) |
| Audit Logging | AU-3 | T1087.002 (Account Discovery) |
| Credential Protection | IA-5 | T1003.001 (LSASS), T1003.006 (DCSync) |

## Sources

- Microsoft AD DS Tier Model: https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/tier-model
- Enterprise Access Model: https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model
- ESAE retirement / modern strategy: https://learn.microsoft.com/en-us/security/privileged-access-workstations/esae-retirement
- PAW overview: https://learn.microsoft.com/en-us/security/privileged-access-workstations/overview
- Privileged access deployment: https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-deployment
- Legacy PAW guidance: https://learn.microsoft.com/en-us/security/privileged-access-workstations/legacy-privileged-access-devices
- Secure privileged access devices (Zero Trust): https://learn.microsoft.com/en-us/security/zero-trust/adopt/implement-privileged-access-devices
- Authentication policies and silos: https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/authentication-policies-and-authentication-policy-silos
- Configure protected accounts: https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/how-to-configure-protected-accounts
- Protected Users security group: https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group
- PowerShell: New-ADAuthenticationPolicySilo: https://learn.microsoft.com/en-us/powershell/module/activedirectory/new-adauthenticationpolicysilo
- PowerShell: Set-ADAccountAuthenticationPolicySilo: https://learn.microsoft.com/en-us/powershell/module/activedirectory/set-adaccountauthenticationpolicysilo
- AD Tier Model repo: https://github.com/microsoft/ActiveDirectoryTierModel/
- AD Tier Model deployment docs: https://microsoft.github.io/ActiveDirectoryTierModel/
- Mitigating Pass-the-Hash white papers: https://www.microsoft.com/download/details.aspx?id=36036
- Best practices for securing AD: https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory
- MITRE ATT&CK T1003.006 DCSync: https://attack.mitre.org/techniques/T1003/006/
- MITRE ATT&CK T1550.002 Pass the Hash: https://attack.mitre.org/techniques/T1550/002/
- MITRE ATT&CK T1550.003 Pass the Ticket: https://attack.mitre.org/techniques/T1550/003/
- MITRE ATT&CK T1558.001 Golden Ticket: https://attack.mitre.org/techniques/T1558/001/
- Shadow admin detection (Windows AD): https://www.windows-active-directory.com/detecting-shadow-admin-accounts.html
- AD Security (adsecurity.org) reference: https://adsecurity.org/
