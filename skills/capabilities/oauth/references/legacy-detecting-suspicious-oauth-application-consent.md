---
name: detecting-suspicious-oauth-application-consent
description: Detect risky OAuth application consent grants in Azure AD / Microsoft
  Entra ID using Microsoft Graph API, audit logs, and permission analysis to identify
  illicit consent grant attacks.
domain: cybersecurity
subdomain: cloud-security
tags:
- OAuth
- Azure-AD
- Entra-ID
- Microsoft-Graph
- illicit-consent
- cloud-security
- application-permissions
version: '1.0'
author: mahipal
license: Apache-2.0
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1528
- T1550.001
- T1098.001
- T1566.002
---

# Detecting Suspicious OAuth Application Consent

## Overview

Illicit consent grant attacks trick users into granting excessive permissions to malicious OAuth applications in Azure AD / Microsoft Entra ID. This skill uses the Microsoft Graph API to enumerate OAuth2 permission grants, analyze application permissions for overly broad scopes, review directory audit logs for consent events, and flag high-risk applications based on publisher verification status and permission scope.


## When to Use

- When investigating security incidents that require detecting suspicious oauth application consent
- When building detection rules or threat hunting queries for this domain
- When SOC analysts need structured procedures for this analysis type
- When validating security monitoring coverage for related attack techniques

## Prerequisites

- Azure AD / Entra ID tenant with Global Reader or Security Reader role
- Microsoft Graph API access with `Application.Read.All`, `AuditLog.Read.All`, `Directory.Read.All`
- Python 3.9+ with `msal`, `requests`
- App registration with client secret or certificate for authentication

## Steps

1. Authenticate to Microsoft Graph using MSAL client credentials flow
2. Enumerate all OAuth2 permission grants via `/oauth2PermissionGrants`
3. List service principals and their assigned application permissions
4. Query directory audit logs for `Consent to application` events
5. Flag applications with high-risk scopes (Mail.Read, Files.ReadWrite.All, etc.)
6. Check publisher verification status for each application
7. Generate risk report with remediation recommendations

## Expected Output

- JSON report listing all OAuth apps with granted permissions, risk scores, unverified publishers, and suspicious consent patterns
- Audit trail of consent grant events with user and IP details

Companion reference for the `detecting-suspicious-oauth-application-consent` skill. Consolidates authoritative Microsoft + community detection engineering material (MITRE T1528, T1098.001, T1550.001, T1566.002).

## Prerequisites

**Access / roles**
- Microsoft Entra ID tenant with Global Reader, Security Reader, or Security Administrator (read-only investigation) — Global Administrator only for remediation.
- App registration for the Graph-based agent with `Application.Read.All`, `AuditLog.Read.All`, `Directory.Read.All` (application permissions) + admin consent granted.
- Optional: `AuditLog.Read.All` on `AuditLogs` table via Sentinel / Log Analytics workspace.

**Licensing / data sources**
- Microsoft Purview Audit (Standard) minimum for "Consent to application" events; Audit (Premium) for longer retention and richer fields.
- Diagnostic settings streaming `AuditLogs`, `SigninLogs`, `AADServicePrincipalSignInLogs`, and (preview) `MicrosoftGraphActivityLogs` to a Log Analytics workspace / Sentinel.
- Microsoft Sentinel for scheduled analytics + hunting; or raw Graph `auditLogs/directoryAudits`.

**Tooling**
- Python 3.9+ with `msal>=1.24.0`, `requests>=2.28.0` (this skill's `scripts/agent.py`).
- Microsoft Graph PowerShell SDK (`Microsoft.Graph`) for `Get-MgOauth2PermissionGrant`, remediation cmdlets.
- `Get-AzureADPSPermissions.ps1` (Microsoft) for CSV dump of all grants.

**Baseline / allowlists to prepare before alerting**
- Known-good first-party app IDs (Microsoft client IDs `00000002-…` through `00000007-…`).
- Trusted vendor app IDs (Slack, DocuSign, Zoom, mail integrations) added to `AllowlistedAppIds`.
- Internal LOB app IDs with no verified publisher (`InternalAppIds`).
- Expected new service principals for new-tenant baselines (60 days).
- Risk-based consent block exceptions list.

## Signals

High-signal indicators (combine; a single one is rarely conclusive):

| Signal | Source | Why it matters |
|---|---|---|
| `OperationName == "Consent to application"` with `Result == "success"` | AuditLogs / Graph audit | The core consent event; filter by scopes below |
| `ConsentContext.IsAdminConsent == true` | modifiedProperties | Tenant-wide consent; one click grants all users |
| `ConsentType == "AllPrincipals"` | oauth2PermissionGrants | Delegated grant applies to every user |
| High-risk delegated scopes: `Mail.*`, `Files.*.All`, `Contacts.*`, `Sites.*.All`, `Directory.*.All`, `User.Read.All`, `offline_access` | modifiedProperties / scope string | Data access + 90-day refresh-token persistence |
| `offline_access` present | scope string | Issues 90-day refresh token; survives password/MFA changes |
| `verifiedPublisher.displayName` empty / `None` / `null` | servicePrincipal / modifiedProperties | Throwaway multi-tenant apps skip publisher verification |
| Multi-tenant app (`signInAudience` includes `AzureADMultipleOrgs`) | servicePrincipal | Attacker registers in their own tenant; victim consents in yours |
| App registered very recently / new SP first sign-in | AADServicePrincipalSignInLogs | T1528: code exchange produces a brand-new SP sign-in |
| Consent from a country the user has never signed in from | AuditLogs + SigninLogs | Phishing link routes victim through real login.microsoftonline.com |
| SP calling Graph `/messages` / `/mailFolders` >100 req/hour | MicrosoftGraphActivityLogs | Post-consent mailbox enumeration/exfiltration (T1114.002) |
| SP activity >4h after the delegating user's last interactive sign-in | SigninLogs + GraphActivity | Attacker operates without the user online |
| `disabledByMicrosoftStatus == DisabledDueToViolationOfServicesAgreement` | application / servicePrincipal | Microsoft already confirmed malicious |
| Suspicious app name (typosquat, generic, misspelled) | displayName | Common consent-phishing lure tactic |
| Risk-based consent stopped (`Failure status reason = Microsoft.online.Security.userConsent / BlockedForRiskyAppsExceptions`) | AuditLogs | Tenant already blocked a risky consent — investigate why |

## Techniques / detection queries

### A. Microsoft Graph inventory (this skill's agent)

```
GET /oauth2PermissionGrants                       # delegated grants (consentType, scope, principalId)
GET /servicePrincipals?$top=999                   # publisher verification, signInAudience
GET /auditLogs/directoryAudits?$filter=activityDisplayName eq 'Consent to application'
```

Risk score (agent): +15 per high-risk scope, +25 unverified publisher, +20 `AllPrincipals` consent. Levels: CRITICAL ≥70, HIGH ≥50, MEDIUM ≥25, LOW <25.

### B. Sentinel analytics rules (ready to paste)

**Rule 1 — High-Risk Delegated Scopes (High, hourly)**
```kql
let HighRiskScopes = dynamic(["Mail.Read","Mail.ReadWrite","Mail.Send","Files.Read.All","Files.ReadWrite.All","Contacts.Read","Contacts.ReadWrite","Notes.Read.All","Notes.ReadWrite.All","Sites.Read.All","Sites.ReadWrite.All","Chat.Read","Chat.ReadWrite","ChannelMessage.Read.All","Directory.Read.All","Directory.ReadWrite.All","User.ReadBasic.All","User.Read.All","offline_access"]);
let AllowlistedAppIds = dynamic([]);
AuditLogs
| where OperationName == "Consent to application" and Result == "success"
| extend InitiatingUser = tostring(InitiatedBy.user.userPrincipalName)
| extend InitiatingIp   = tostring(InitiatedBy.user.ipAddress)
| extend TargetAppDisplayName = tostring(TargetResources[0].displayName)
| extend TargetAppId          = tostring(TargetResources[0].id)
| mv-expand ModProp = TargetResources[0].modifiedProperties
| extend PropName = tostring(ModProp.displayName)
| where PropName == "ConsentAction.Permissions"
| extend RawPerms   = tostring(parse_json(tostring(ModProp.newValue)))
| extend ScopeMatch = extract_all(@"Scope:\s*([A-Za-z0-9_.]+)", RawPerms)
| mv-expand Scope = ScopeMatch to typeof(string)
| where Scope in (HighRiskScopes)
| where TargetAppId !in (AllowlistedAppIds)
| where not(TargetAppId startswith_cs "00000002-" or TargetAppId startswith_cs "00000003-" or TargetAppId startswith_cs "00000004-" or TargetAppId startswith_cs "00000005-" or TargetAppId startswith_cs "00000006-" or TargetAppId startswith_cs "00000007-")
| summarize StartTime=min(TimeGenerated), EndTime=max(TimeGenerated), GrantedScopes=make_set(Scope), CorrelationIds=make_set(CorrelationId) by InitiatingUser, InitiatingIp, TargetAppDisplayName, TargetAppId
```

**Rule 2 — Unverified Publisher (Medium, hourly)** — consent to a multi-tenant app whose `VerifiedPublisher.DisplayName` is empty/`None`/`null`. Tune with `InternalAppIds`.

**Rule 3 — Admin Consent to Multi-Tenant App (High, every 15 min)** — `ConsentContext.IsAdminConsent == True` on a non-first-party multi-tenant app. Correlate `CorrelationId` with Rule 1 (both firing ≈ certain compromise).

**Rule 4 — Service Principal First Sign-In (Medium, hourly, 14-day baseline)** — SP signs in for the first time (leftanti join against 14-day baseline in `AADServicePrincipalSignInLogs`).

**Rule 5 — OAuth App Mass Mailbox Access (High, hourly)** — non-first-party SP calling Graph `/messages`/`/mailFolders` >100 times/hour in `MicrosoftGraphActivityLogs`.

### C. Hunting queries (ad-hoc)

- **Hunt 1 — Recent Consent Grants by App** (30d): group by app, surface distinct users/IPs/scopes; spot viral spread and typosquats.
- **Hunt 2 — OAuth Apps Granted offline_access** (90d): every app holding a refresh token per user.
- **Hunt 3 — Consent From Rare User Locations** (AuditLogs + SigninLogs): consent from a country the user has never signed in from.
- **Hunt 4 — SP Activity After User Session Ended** (SigninLogs + GraphActivityLogs): SP still calling Graph 4+ hours after the delegating user's last interactive sign-in.

### D. PowerShell inventory

```powershell
Connect-MgGraph -Scopes "Application.Read.All","Directory.Read.All","AuditLog.Read.All"
.\Get-AzureADPSPermissions.ps1 | Export-Csv -Path Permissions.csv -NoTypeInformation
# ConsentType == "AllPrincipals" + high-risk Permission column => investigate
```

## Validation

1. **Confirm the event is real**: re-query `auditLogs/directoryAudits` for the same `CorrelationId`; verify `Result == success` and `ConsentContext.IsAdminConsent`.
2. **Inventory grants**: run `Get-AzureADPSPermissions.ps1` or Graph `/oauth2PermissionGrants`; cross-check `consentType`, `scope`, `principalId`.
3. **Publisher + app metadata**: `GET /servicePrincipals/{id}`; inspect `verifiedPublisher`, `signInAudience`, `replyUrls`, `appRoles`, `disabledByMicrosoftStatus`, owners.
4. **Post-consent abuse**: query `MicrosoftGraphActivityLogs` for the SP's calls; `AADServicePrincipalSignInLogs` for first-seen sign-ins and source IPs.
5. **User context**: sign-in logs for the consenting user (location, device, risk level); whether the account is privileged.
6. **Lab validation**: reproduce in an isolated tenant (e.g., Altered Security CARTP) and confirm each rule fires with expected entity mappings; tune allowlists on real data.
7. **Remediation verification**: after revoking, re-run inventory to confirm grant removal and monitor for re-consent.

Remediation commands:
```powershell
# Revoke delegated grant
Remove-MgOauth2PermissionGrant -OAuth2PermissionGrantId <id>
# Revoke all refresh tokens for the user (evict attacker's refresh token)
Revoke-MgUserSignInSession -UserId <id>
# Disable the malicious SP (cannot delete MS-disabled ones)
Update-MgServicePrincipal -ServicePrincipalId <id> -AccountEnabled:$false
```

## FP rules / tuning

- **Microsoft first-party apps** (`00000002-…` … `00000007-…`) are excluded in every rule — never alert on them.
- **Known SaaS integrations** (Slack, DocuSign, Zoom, backup/archiving tools) legitimately request Mail/Files scopes — populate `AllowlistedAppIds`/`KnownMailIntegrationAppIds` after review, never blindly.
- **Internal LOB apps** have no verified publisher — populate `InternalAppIds`.
- **IT onboarding / change windows** (new SaaS rollout, admin consent during provisioning) — correlate with change tickets; suppress by time window + app ID.
- **New tenants (<30 days)**: many benign SPs fire on first sign-in — extend baseline to 60 days.
- **Service accounts / automation** that consent on behalf of users — exclude by actor UPN/service principal.
- **Consent events without high-risk scopes** (e.g., `User.Read`, `openid`, `profile`) are normal SSO — not alert-worthy alone.
- **Risk-based consent blocks** are a control working, not an incident — investigate but don't page.
- **ModifiedProperties shape varies** between tenants/log versions — validate parsing in your own `AuditLogs` before trusting rules.

## Edge cases

- `modifiedProperties` layout differs; `ConsentAction.Permissions` may be nested as JSON string requiring `parse_json` + `extract_all`.
- Audit logs may not be enabled/retained — rules return nothing regardless of activity; verify diagnostic settings first.
- `MicrosoftGraphActivityLogs` is preview and may not be onboarded — disable Rule 5 / Hunt 4 if absent.
- Publisher verification is opt-in for developers; absence ≠ malicious (internal apps).
- Revoking a grant does **not** invalidate already-issued access tokens (valid until expiry, ~1h) — also revoke refresh tokens via `Revoke-MgUserSignInSession`.
- MS-disabled apps cannot be deleted or re-enabled by tenant admins; contact Microsoft Support.
- Multi-tenant app consent in the victim tenant creates an SP that persists even if the app is later removed from the attacker tenant.
- Pagination: Graph `/servicePrincipals` and `/oauth2PermissionGrants` require `@odata.nextLink` handling (agent does this).
- Clock skew / `activityDateTime` filtering — use UTC and a small lookback buffer.
- High-volume tenants: queries over 90 days may hit Log Analytics limits — chunk windows.
- `offline_access` consent is sometimes granted implicitly; hunt by scope string, not just explicit consent events.

## Examples

**Example attacker flow (T1528)**
1. Attacker registers a multi-tenant app in their own tenant with `User.Read`, `User.ReadBasic.All`, `offline_access`.
2. Sends victim a link to `login.microsoftonline.com` OAuth authorize endpoint with attacker `client_id` + `redirect_uri`.
3. Victim authenticates (real Microsoft screen), clicks Accept.
4. Attacker exchanges code for access + 90-day refresh token; calls Graph as victim for up to 90 days without password/MFA.

**Example agent finding (JSON)**
```json
{
  "appDisplayName": "Contoso Mail Sync",
  "appId": "11111111-2222-3333-4444-555555555555",
  "publisherVerified": false,
  "consentType": "AllPrincipals",
  "highRiskScopes": ["Mail.Read", "Files.ReadWrite.All", "offline_access"],
  "riskScore": 85,
  "riskLevel": "CRITICAL",
  "recommendation": "Revoke consent and investigate"
}
```

**Example KQL hunt output (Hunt 2)** — app `Office365 OAuth` granted `offline_access` by 47 distinct users in 90 days → investigate for viral consent / phishing.

## Sources

- Microsoft Learn — Detect and remediate illicit consent grants: https://learn.microsoft.com/en-us/defender-office-365/detect-and-remediate-illicit-consent-grants
- Microsoft Learn — Protect against consent phishing: https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/protect-against-consent-phishing
- Microsoft Learn — Microsoft Entra security operations for applications: https://learn.microsoft.com/en-us/entra/architecture/security-operations-applications
- Microsoft Learn — App consent grant investigation (IR playbook): https://learn.microsoft.com/en-us/security/operations/incident-response-playbook-app-consent
- MITRE ATT&CK T1528 — Steal Application Access Token: https://attack.mitre.org/techniques/T1528/
- AzureConsentLab (dx7er) — analytics rules + hunting queries: https://github.com/dx7er/AzureConsentLab
- Microsoft Sentinel community detections (AuditLogs): https://github.com/Azure/Azure-Sentinel/tree/master/Detections/AuditLogs
- Microsoft Graph — oauth2PermissionGrants: https://learn.microsoft.com/en-us/graph/api/resources/oauth2permissiongrant
- Midnight Blizzard responder guidance: https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/
- dev.to — How I Detect the Illicit Consent Grant Attack in Microsoft Entra ID (KQL parsing notes): https://dev.to/earbona23/how-i-detect-the-illicit-consent-grant-attack-in-microsoft-entra-id-4ioc
