---
name: detecting-azure-storage-account-misconfigurations
description: Audit Azure Blob and ADLS storage accounts for public access exposure, weak
  or long-lived SAS tokens, missing encryption at rest, disabled HTTPS-only traffic,
  and outdated TLS versions, using the azure-mgmt-storage Python SDK to generate a
  risk-scored report. Use when assessing an Azure subscription's storage accounts for
  misconfiguration, building cloud security posture checks, or investigating a suspected
  data exposure via public blob access.
domain: cybersecurity
subdomain: cloud-security
tags:
- Azure
- storage-accounts
- blob-storage
- ADLS
- SAS-tokens
- encryption
- public-access
- cloud-misconfiguration
- azure-mgmt-storage
version: '1.0'
author: mahipal
license: Apache-2.0
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1530
- T1078.004
- T1619
- T1580
---

# Detecting Azure Storage Account Misconfigurations

## Overview

Azure Storage accounts are a frequent target for attackers due to misconfigured public access, long-lived SAS tokens, missing encryption, and outdated TLS versions. This skill uses the azure-mgmt-storage Python SDK with StorageManagementClient to enumerate all storage accounts in a subscription, inspect their security properties, list blob containers for public access settings, and generate a risk-scored audit report identifying critical misconfigurations.


## When to Use

- When investigating security incidents that require detecting azure storage account misconfigurations
- When building detection rules or threat hunting queries for this domain
- When SOC analysts need structured procedures for this analysis type
- When validating security monitoring coverage for related attack techniques

## Prerequisites

- Python 3.9+ with `azure-mgmt-storage`, `azure-identity`
- Azure service principal with Reader role on target subscription
- Environment variables: AZURE_CLIENT_ID, AZURE_TENANT_ID, AZURE_CLIENT_SECRET, AZURE_SUBSCRIPTION_ID

## Key Detection Areas

1. **Public blob access** — `allow_blob_public_access` enabled on storage account or individual containers set to Blob/Container access level
2. **HTTPS enforcement** — `enable_https_traffic_only` disabled, allowing unencrypted HTTP traffic
3. **Minimum TLS version** — accounts accepting TLS 1.0 or TLS 1.1 instead of minimum TLS 1.2
4. **Encryption at rest** — storage service encryption not enabled or missing customer-managed keys
5. **Network rules** — default action set to Allow instead of Deny, exposing storage to all networks
6. **SAS token risks** — account-level SAS with overly broad permissions or excessive lifetime

## Output

JSON report with per-account findings, severity ratings (Critical/High/Medium/Low), and remediation recommendations aligned with CIS Azure Benchmark controls.


## Skill Improvement Loop — Storage Misconfiguration Detection

### Prerequisites

Access & Identity: Azure subscription Reader (or Storage Account Contributor for remediation) on target scope; for tenant-wide, Reader at subscription level across all subscriptions. Service principal / managed identity with AZURE_CLIENT_ID, AZURE_TENANT_ID, AZURE_CLIENT_SECRET, AZURE_SUBSCRIPTION_ID. Microsoft Entra ID authentication preferred over Shared Key for the audit tooling itself.

Tooling: Python 3.9+ with azure-mgmt-storage, azure-identity, azure-mgmt-resource; optionally azure-storage-blob for container enumeration, azure-monitor-query for log correlation. Azure CLI 2.20+ (--allow-shared-key-access, --min-tls-version, --public-network-access). Microsoft Defender for Storage enabled (Standard tier) for runtime signals.

Data Inputs: ARM configuration state for each storage account (properties, network rules, encryption, SAS policy, immutability). Blob container metadata (publicAccess, lease status, legal hold). Data-plane logs (Storage Analytics / diagnostic settings) for anonymous access hits. Defender for Storage alerts (blob hunting, suspicious IP, SAS abuse). Data classification inventory (sensitive-data labels) for prioritization.

Permissions for Detection Engineering: Microsoft.Storage/storageAccounts/read, Microsoft.Storage/storageAccounts/blobServices/containers/read, Microsoft.Insights/diagnosticSettings/read, Microsoft.Security/alerts/read.

Sweep example (Python):
```python
from azure.mgmt.storage import StorageManagementClient
from azure.identity import ClientSecretCredential
cred = ClientSecretCredential(tenant_id, client_id, client_secret)
mgmt = StorageManagementClient(cred, subscription_id)
for acc in mgmt.storage_accounts.list_by_resource_group(rg):
    props = mgmt.storage_accounts.get_properties(acc.name)
    print(acc.name, props.supportsHttpsTrafficOnly, props.minimumTlsVersion)
```

### Signals

Configuration (control-plane) signals:
- allowBlobPublicAccess == true (account-level master switch).
- Container publicAccess in {Blob, Container} (per-container override).
- enableHttpsTrafficOnly == false (secure transfer disabled).
- minimumTlsVersion in {TLS1_0, TLS1_1} (or unset).
- encryption.services.blob.enabled == false / file.enabled == false / no encryption block.
- encryption.keySource == Microsoft.Storage (Microsoft-managed keys; CMK absent for sensitive data).
- encryption.requireInfrastructureEncryption == false.
- networkRuleSet.defaultAction == Allow.
- publicNetworkAccess == Enabled with no firewall rules.
- allowSharedKeyAccess not explicitly false (Shared Key still permitted).
- SAS expiration policy absent, or max validity > 1 hour (service/account SAS) / > 7 days (user-delegation).
- sasPolicy.sasExpirationPeriod missing.
- Soft delete disabled; versioning disabled; change feed disabled.
- Immutability policy absent on containers holding regulated data.
- Private endpoints absent where VNet-only access is expected.
- Trusted Microsoft services exception disabled while first-party services need access.

Runtime (data-plane) signals:
- AuthenticationType == Anonymous requests in Storage Analytics logs.
- Defender for Storage alerts: Storage.Blob_OpenACL, Storage.Blob_AnonymousAccessAnomaly, Storage.Blob_SuspiciousIp, SAS abuse.
- Repeated anonymous GetBlob/ListBlobs after failed enumeration (blob-hunting pattern).
- Access from Tor exit nodes / suspicious IPs / unusual locations.
- Unusual application accessing account (new user-agent).
- Large/unusual data extraction volumes from sensitive containers.

### Techniques

1. Enumerate & inventory: client.storage_accounts.list() across all subscriptions; resolve resource group from account.id.split('/')[4].
2. Account-level property audit: inspect allow_blob_public_access, enable_https_traffic_only, minimum_tls_version, encryption, network_rule_set, public_network_access, allow_shared_key_access, sas_policy, is_hns_enabled (ADLS Gen2).
3. Container-level audit: client.blob_containers.list(resource_group, account); flag public_access != None; check immutability policy, legal hold, soft-delete state.
4. ADLS Gen2 specifics: hierarchical namespace accounts (is_hns_enabled); ACL/POSIX permissions on directories; allow_blob_public_access still applies; check default_action, firewall, private endpoints.
5. SAS risk assessment: parse account SAS policy (sas_expiration_period); cannot retroactively audit issued tokens — correlate with Defender alerts and log sip/spr/se fields; verify HTTPS-only (spr=https).
6. Network posture: default action Deny + IP/VNet/resource-instance rules + trusted services exception; public network access disabled + private endpoints.
7. Encryption posture: SSE enabled (default), CMK via Key Vault where required, infrastructure (double) encryption for regulated data, key rotation.
8. Data protection posture: blob soft delete (>=7 days), container soft delete, versioning, change feed, point-in-time restore, immutability/WORM.
9. Key hygiene: storage account key rotation cadence; prefer Entra ID + managed identities; disable Shared Key where feasible.
10. Log & Defender correlation: enable diagnostic settings (read/write/delete) to Log Analytics; enable Defender for Storage; alert on anonymous access post-remediation.
11. Risk scoring: weight by data sensitivity (Defender sensitive-data discovery) and internet reachability, not just config non-compliance (a public account with zero blobs is low priority).

### Validation

- Verify each finding against live ARM state (az storage account show) — SDK property names differ by API version; use getattr with fallbacks.
- Confirm container public access by direct anonymous request test only in authorized scope: curl https://<account>.blob.core.windows.net/<container>?restype=container&comp=list -> 200 + XML listing = confirmed exposure; 403 = not exposed (FP candidate).
- Validate TLS enforcement: openssl s_client -connect <account>.blob.core.windows.net:443 -tls1_1 should fail handshake when min TLS 1.2 set.
- Validate HTTPS-only: HTTP request to blob endpoint should return 400/redirect.
- Cross-check Defender for Storage alerts exist for the account before claiming runtime exploitation.
- Re-run after remediation to confirm closure; track via Azure Policy compliance state (CIS initiatives).
- Distinguish account-level allowBlobPublicAccess (master switch) from container-level (effective access = account AND container).

### False-positive rules

- allowBlobPublicAccess == true alone is NOT a finding if every container is None (private) — treat as Medium (latent risk), not Critical. Severity escalates only with a public container or sensitive data.
- Default-created accounts post-Nov 2021 have public access disabled; flag only if explicitly re-enabled or pre-2021 accounts.
- $web static-website container is intentionally public — exclude from public-access findings; instead verify it contains no sensitive data.
- networkRuleSet.defaultAction == Allow on accounts accessed only via private endpoints with public network access disabled is acceptable (verify publicNetworkAccess).
- Trusted Microsoft services exception (bypass == AzureServices) is expected and not a misconfiguration.
- Microsoft-managed keys (Microsoft.Storage) are acceptable baseline; CMK is a "should" for regulated/sensitive data, not always required — do not mark Critical.
- Infrastructure (double) encryption is optional and mainly for regulated workloads — Low severity only.
- Shared Key enabled is the default and required for some scenarios (Azure Files SMB, SAS); flag as Medium/Hardening, not Critical, unless Entra-only posture is mandated.
- Soft delete/versioning absence is a resilience gap, not a confidentiality exposure — Medium.
- SAS tokens cannot be enumerated retroactively; absence of a SAS expiration policy is a process gap (Medium), not proof of a long-lived token.
- Container names like $logs, $web are system containers — handle specially.
- ADLS Gen2 ACLs (POSIX) may legitimately grant broader access via ACLs even when blob public access is off — separate check.

### Edge cases

- $web container always public: disabling account-level anonymous access does not protect $web; static website hosting inherently serves it. Must scan its contents for secrets/PII.
- Account-level vs container-level: effective public access = account switch AND container level. A container set to Container with account switch false is not publicly reachable.
- Default API values: allowBlobPublicAccess may be null on older accounts (treated as true historically); minimumTlsVersion may be null (defaults to TLS 1.0); allowSharedKeyAccess is unset until explicitly configured.
- HNS (ADLS Gen2): storage account kind StorageV2 with isHnsEnabled; blob public access semantics differ; ACL evaluation needed.
- Premium/BlockBlobStorage/FileStorage kinds: feature support varies (e.g., soft delete, versioning availability).
- Cross-subscription / multi-tenant: scan all subscriptions; resource group extraction assumes standard ARM ID format.
- Encrypted/CMK with Key Vault: if Key Vault firewall blocks storage, encryption operations fail — check key vault access policies.
- Private endpoint + public access disabled: account may still be reachable via public endpoint for metadata; verify publicNetworkAccess.
- SAS expiration policy: applies only to service/account SAS, not user-delegation SAS (capped at 7 days by key lifetime).
- Stored access policies: service SAS backed by stored access policy can be revoked; ad-hoc SAS cannot — detection gap.
- Region/sovereign clouds: Azure China, Gov — endpoint suffixes and TLS defaults differ.
- Soft-deleted containers/blobs: enumeration via include=deleted; deleted public containers may still be recoverable.
- Immutability policies: legal hold and time-based retention can block deletion/remediation — coordinate before changes.
- Resource locks: CanNotDelete/ReadOnly locks may prevent remediation automation.

### Examples

Example 1 — Critical public container:
```
Account: prodbackups (East US)
allowBlobPublicAccess: true
Container: customer-pii-2024 -> publicAccess: Container
Defender: sensitive-data label "PII" on container
Finding: Critical — anonymous full container listing + blob read; data sensitivity confirmed.
```

Example 2 — Latent switch only:
```
Account: logs-archive
allowBlobPublicAccess: true
All containers: publicAccess: None
Finding: Medium — latent exposure; no public container. Recommend disabling switch.
```

Example 3 — TLS/HTTPS gaps:
```
Account: legacyapp
enableHttpsTrafficOnly: false
minimumTlsVersion: TLS1_0
Finding: High (HTTPS) + High (TLS 1.0).
Validation: openssl s_client -tls1 -connect legacyapp.blob.core.windows.net:443 succeeds.
```

Example 4 — Network open:
```
Account: datalake
networkRuleSet.defaultAction: Allow
publicNetworkAccess: Enabled
No IP/VNet rules
Finding: High — reachable from any IP.
```

Example 5 — SAS process gap:
```
Account: api-storage
sasPolicy: null
Defender alert: "Unusual SAS token used to access storage account from public IP"
Finding: Medium (process) + High (runtime) correlated.
```

Example 6 — $web edge case:
```
Account: staticsite (static website enabled)
$web container: publicly served (expected)
Contents include config.json with connection string
Finding: Critical — secret in public $web container (not a public-access misconfig per se).
```

### Sources

- Microsoft Learn — Secure your Azure Storage account
- Microsoft Learn — Azure Storage network security best practices
- Microsoft Learn — Enforce a minimum required version of TLS
- Microsoft Learn — Prevent authorization with Shared Key
- Microsoft Learn — Grant limited access with SAS / Configure SAS expiration policy
- Microsoft Learn — Create a user delegation SAS
- Microsoft Learn — Alerts for Azure Storage / Defender for Storage
- Microsoft Security Blog — Inside the attack chain: Threat activity targeting Azure Blob Storage
- Microsoft TechCommunity — Protect your storage resources against blob hunting
- CIS Microsoft Azure Foundations Benchmark v1.3.0/v1.4.0
- MITRE ATT&CK — T1530 Data from Cloud Storage Object
- CTID mappings — Defender for Storage -> T1530
- safeguard.sh — Azure Storage Account Misconfiguration Report: 2025 Findings
- Azure Well-Architected Framework — Storage accounts security

