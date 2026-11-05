---
name: performing-gcp-penetration-testing-with-gcpbucketbrute
description: Performs authorized GCP security testing using GCPBucketBrute to enumerate
  publicly accessible storage buckets, combined with gcloud CLI IAM enumeration to
  find privilege escalation paths and audit service account permissions. Use when
  penetration testing a GCP project for exposed buckets, overly permissive IAM bindings,
  or service account key exposure.
domain: cybersecurity
subdomain: cloud-security
tags:
- gcp
- cloud-pentesting
- bucket-enumeration
- iam-audit
- privilege-escalation
- gcpbucketbrute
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
- T1078.004
- T1530
- T1537
- T1580
- T1068
---

# Performing GCP Penetration Testing with GCPBucketBrute

## Overview

This skill covers Google Cloud Platform security testing using GCPBucketBrute for storage bucket enumeration and access permission testing, combined with gcloud CLI IAM enumeration to identify privilege escalation paths. The approach tests for publicly accessible buckets, overly permissive IAM bindings, and service account key exposure.

## When to Use

- When conducting security assessments that involve performing gcp penetration testing with gcpbucketbrute
- When following incident response procedures for related security events
- When performing scheduled security testing or auditing activities
- When validating security controls through hands-on testing

## Prerequisites

- Python 3.8+ with `google-cloud-storage`, `google-api-python-client`, `google-auth` libraries.
- GCPBucketBrute installed from RhinoSecurityLabs GitHub (`git clone https://github.com/RhinoSecurityLabs/GCPBucketBrute.git`; `pip3 install -r requirements.txt`).
- gcloud CLI authenticated with test credentials (user access token via prompt, or service account key file via `-f`).
- Authorized penetration testing scope for target GCP project/org; written authorization.
- Linux/macOS recommended — Windows only works for unauthenticated scans (subprocess client fails when authenticated).
- Wordlists/keywords derived from target naming conventions (project id, company name, product names).
- Optional: `gsutil`/`gcloud storage` for content listing; `jq` for JSON parsing.

## Signals

- Bucket names derived from keywords return HTTP 200 (listable) or 403 (exists but not listable) at `https://storage.googleapis.com/<bucket>/`.
- IAM bindings granting `allUsers` or `allAuthenticatedUsers` on a bucket or object.
- `storage.buckets.setIamPolicy` permission held by the caller on a discovered bucket (privilege escalation candidate).
- Service accounts with user-managed keys, especially those holding `roles/owner`, `roles/editor`, or org/folder-level roles.
- `iam.serviceAccounts.actAs` + deploy permissions (Cloud Functions/Run/Compute) present on the caller.
- `resourcemanager.projects.setIamPolicy` or `*.setIamPolicy` on resources.
- Public access prevention disabled (`inherited`/`enforced` off) on sensitive buckets.
- Signed URLs with long expiration or leaked in logs/referrers.
- Uniform bucket-level access disabled (ACLs in use) increasing exposure surface.

## Techniques with commands

### 1. Install and prepare GCPBucketBrute

```bash
git clone https://github.com/RhinoSecurityLabs/GCPBucketBrute.git
cd GCPBucketBrute/
python3 -m pip install -r requirements.txt
```

### 2. Unauthenticated bucket enumeration (keyword permutations)

```bash
python3 gcpbucketbrute.py -k <keyword> -u
```

### 3. Authenticated enumeration with service account key

```bash
python3 gcpbucketbrute.py -k <keyword> -f /path/to/sa-key.json -o ./out.txt
```

### 4. Authenticated enumeration with user access token (prompted, not in history)

```bash
python3 gcpbucketbrute.py -k <keyword> -s 10
# enter OAuth access token when prompted
```

### 5. Check permissions on specific known buckets

```bash
python3 gcpbucketbrute.py --check my-bucket-1 --check my-bucket-2
python3 gcpbucketbrute.py --check-list buckets.txt
# read from stdin:
cat buckets.txt | python3 gcpbucketbrute.py --check-list -
```

### 6. Custom wordlist input

```bash
python3 gcpbucketbrute.py -w wordlist.txt -u
```

### 7. Manual public-existence/access checks

```bash
# Public listing check
curl -s -o /dev/null -w "%{http_code}\n" "https://storage.googleapis.com/BUCKET-NAME/"
# gsutil (unauthenticated)
gsutil ls gs://BUCKET-NAME/
# list contents if public
gsutil ls -r gs://BUCKET-NAME/
```

### 8. gcloud IAM and storage enumeration

```bash
# List buckets in project
gcloud storage ls --project TARGET_PROJECT_ID
# Project IAM policy
gcloud projects get-iam-policy TARGET_PROJECT_ID --format=json
# Bucket IAM policy
gcloud storage buckets get-iam-policy gs://BUCKET-NAME --format=json
# Test specific permissions on a bucket
# GET https://storage.googleapis.com/storage/v1/b/BUCKET/iam/testPermissions?permissions=storage.objects.get,...
```

### 9. Service account and key audit

```bash
gcloud iam service-accounts list --project=PROJECT_ID --format="table(email,displayName,disabled)"
for sa in $(gcloud iam service-accounts list --project=PROJECT_ID --format="value(email)"); do
  echo "=== $sa ==="
  gcloud iam service-accounts keys list --iam-account="$sa" --managed-by=user \
    --format="table(name.basename(),validAfterTime,validBeforeTime)"
done
# Who can impersonate each SA
for sa in $(gcloud iam service-accounts list --project=PROJECT_ID --format="value(email)"); do
  echo "=== $sa ==="
  gcloud iam service-accounts get-iam-policy "$sa" --format=json 2>/dev/null
done
```

### 10. Privilege escalation path enumeration

```bash
# Org/folder-wide IAM bindings containing SA + admin roles
gcloud asset search-all-iam-policies --scope=organizations/ORG_ID \
  --query="policy.bindings.members:serviceAccount AND (policy:roles/owner OR policy:roles/editor OR policy:admin)" \
  --format="table(resource, policy.bindings.role, policy.bindings.members)"
# testIamPermissions brute-force on project (map held permissions)
# POST https://cloudresourcemanager.googleapis.com/v1/projects/{resource}:testIamPermissions
```

### 11. Signed URL testing

```bash
# Generate a signed URL (authorized, for validation of leakage/expiry)
gcloud storage sign-url gs://BUCKET/OBJECT --private-key-file=key.json --duration=1h
# Inspect leaked signed URLs in logs/referrers; verify expiry <= 7 days (V2) and key rotation
```

### 12. Public access prevention audit

```bash
gcloud storage buckets describe gs://BUCKET-NAME --format="value(iamConfiguration.publicAccessPrevention)"
# Enforce prevention
gcloud storage buckets update gs://BUCKET-NAME --public-access-prevention
```

## Validation

- Confirm bucket existence independently: HTTP 200/403 at storage.googleapis.com vs 404 for nonexistent.
- Re-run `--check` on discovered buckets to verify permission set (TestIamPermissions) and classify: publicly listable, publicly writable, authenticated listable, privilege escalation.
- Verify `storage.buckets.setIamPolicy` actually permits escalation by attempting a dry-run policy read/plan, not a real change, unless in-scope exploitation approved.
- Cross-check IAM bindings via Cloud Asset Inventory / `gcloud projects get-iam-policy`.
- Correlate service account keys with audit logs (Admin Activity) to confirm creation actor and age.
- Validate signed URL expiry and that the signing key is rotated; confirm URL only works via XML API endpoint.
- Confirm public access prevention state and uniform bucket-level access setting.

## FP rules

- HTTP 403 on a bucket name does not mean "accessible"; it means the bucket exists but is not publicly listable — do not report as data exposure without permission evidence.
- A 200 listing response with empty contents is not a finding of sensitive data; report as "publicly listable" only.
- `allAuthenticatedUsers` is not "your org users"; it is any Google account globally — but a binding alone without usable data path may be low impact; verify object access.
- GCPBucketBrute keyword permutations generate many names that collide with unrelated global buckets; existence != ownership by target. Attribute via project number / billing / naming convention.
- TestIamPermissions returns only permissions the caller holds; absence in response is not proof of absence for other principals.
- Buckets returning 404 within 10 minutes of deletion/recreation may be false negatives (reuse delay).
- Signed URLs found in referrers may be expired; verify active before reporting.
- System-managed (Google-managed) service account keys are expected; only flag user-managed keys.

## Edge cases

- Windows: authenticated scans fail due to subprocess module; use Linux/macOS or unauthenticated mode (`-u`).
- Bucket names with dots require DNS verification and may be up to 222 chars; permutations may exceed limits (3-63, or 222 with dots).
- Names cannot start with `goog`, contain `google`, resemble IP addresses, or begin/end with non-alphanumeric.
- Global uniqueness: a discovered bucket may belong to another org; validate ownership before attributing.
- Public access prevention overrides existing `allUsers`/`allAuthenticatedUsers` grants without deleting them; turning prevention off re-enables them.
- Uniform bucket-level access disables ACLs; if disabled, object ACLs must also be checked.
- Data Access audit logs are off by default; absence of logs is not evidence of no access.
- Signed URLs bypass public access prevention and IAM; treat possession as access.
- `storage.buckets.list`/`storage.buckets.create` cannot be tested via TestIamPermissions on a bucket (project-level permissions) — expect errors.
- High concurrency (`-s`) increases request rate and may trigger throttling/429; tune and respect scope rate limits.

## Examples

Example 1 — Unauthenticated scan:

```bash
python3 gcpbucketbrute.py -k acmecorp -u
# Output: discovered buckets + unauthenticated permissions; flags publicly listable/writable
```

Example 2 — Authenticated scan with SA key and report:

```bash
python3 gcpbucketbrute.py -k acmecorp -f ./sa-key.json -s 8 -o ./gcpbuckets.txt
```

Example 3 — Permission check on known buckets:

```bash
printf "acmecorp-prod-data\nacmecorp-backups\n" > buckets.txt
python3 gcpbucketbrute.py --check-list buckets.txt
```

Example 4 — Manual public listing confirmation:

```bash
curl -s "https://storage.googleapis.com/acmecorp-prod-data/" | head
```

Example 5 — SA key audit loop:

```bash
for sa in $(gcloud iam service-accounts list --project=acme-prod --format="value(email)"); do
  n=$(gcloud iam service-accounts keys list --iam-account="$sa" --managed-by=user --format="value(name)" 2>/dev/null | wc -l)
  [ "$n" -gt 0 ] && echo "$sa has $n user-managed keys"
done
```

## Sources

- RhinoSecurityLabs/GCPBucketBrute README: https://github.com/RhinoSecurityLabs/GCPBucketBrute/blob/master/README.md
- Google Cloud Storage access control overview: https://docs.cloud.google.com/storage/docs/access-control
- Public access prevention: https://docs.cloud.google.com/storage/docs/public-access-prevention
- Signed URLs: https://docs.cloud.google.com/storage/docs/access-control/signed-urls
- Buckets: testIamPermissions API: https://docs.cloud.google.com/storage/docs/json_api/v1/buckets/testIamPermissions
- Bucket naming rules: https://docs.cloud.google.com/storage/docs/buckets
- Cloud Audit Logs with Cloud Storage: https://docs.cloud.google.com/storage/docs/audit-logging
- gcloud iam service-accounts keys list: https://docs.cloud.google.com/sdk/gcloud/reference/iam/service-accounts/keys/list
- gcloud storage sign-url: https://docs.cloud.google.com/sdk/gcloud/reference/storage/sign-url
- Pwned Labs GCP pentesting 101: https://pwnedlabs.io/blog/gcp-pentesting-101
- Pwned Labs GCP privilege escalation: https://pwnedlabs.io/blog/gcp-privilege-escalation
- Rhino Security / GCP privilege escalation primitives (community catalogs): https://github.com/wgpsec/AboutSecurity
- GCP bucket enumeration runbook: https://red.tymyrddin.eu/docs/grounds/cloud/runbooks/gcp.html