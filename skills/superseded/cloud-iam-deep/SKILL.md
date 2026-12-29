---
id: "offensive-cloud-iam-deep"
name: "AWS IAM Deep Hunting"
version: "1.1.0"
class_id: "cloud_iam"
category: "offensive"
tier: "production"
status: "active"
author: "human"
created: "2026-12-03"
updated: "2026-12-04"
references:
  - url: "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation"
    title: "AWS IAM Privilege Escalation – Methods and Mitigation (Part 1)"
    type: "research"
  - url: "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation-part-2"
    title: "AWS IAM Privilege Escalation – Methods and Mitigation – Part 2 (2024-2025)"
    type: "research"
  - url: "https://github.com/RhinoSecurityLabs/AWS-IAM-Privilege-Escalation"
    title: "Rhino Security Labs AWS IAM Privilege Escalation Repo (28+ methods)"
    type: "tool"
  - url: "https://rhinosecuritylabs.com/aws/iamactionhunter-aws-iam-permissions"
    title: "IAMActionHunter: Query AWS IAM Permission Policies"
    type: "tool"
  - url: "https://securitylabs.datadoghq.com/articles/introducing-pathfinding.cloud"
    title: "Introducing Pathfinding.cloud (Datadog, Dec 2025)"
    type: "research"
  - url: "https://rhinosecuritylabs.com/research/unauthenticated-username-enumeration-in-aws"
    title: "CVE-2025-0693: AWS IAM User Enumeration"
    type: "research"
  - url: "https://docs.aws.amazon.com/IAM/latest/UserGuide/"
    title: "AWS IAM Documentation"
    type: "reference"
  - url: "https://github.com/duo-labs/parliament"
    title: "Parliament: AWS IAM Policy Linter"
    type: "tool"
  - url: "https://github.com/toniblyx/prowler"
    title: "Prowler: AWS Security Assessment"
    type: "tool"
---

# Skill: AWS IAM Deep Hunting

**Purpose:** Identify and analyze AWS IAM misconfigurations, privilege escalation paths, and credential abuse in authorized cloud environments. Focus on IAM policy analysis, trust policy abuse, cross-account access, service role abuse, and credential theft.

**Trigger conditions:** AWS account access (read-only or read-write), IAM policies, roles, users, groups, trust policies, CloudTrail logs, AWS Config, Security Hub findings.

**Required inputs:** AWS credentials (read-only preferred), IAM policy documents, trust policies, CloudTrail logs, AWS Config rules, Security Hub findings.

**Preconditions and authorization constraints:** Must have explicit authorization for the engagement scope. No testing against production AWS accounts without explicit written authorization. Use read-only credentials where possible. Do not modify IAM policies or create resources without explicit authorization.

## Research Foundation

This skill integrates research from:
- **AgntX-Hunter** — Offensive/Cloud family skill (Cloud IAM deep, AWS IAM privilege escalation)
- **AWS Security** — IAM Best Practices, IAM Policy Evaluation Logic, Confused Deputy Problem
- **Rhino Security Labs** — AWS IAM Privilege Escalation (21 methods Part 1 + 3 methods Part 2 + additional = 28+ total)
- **Datadog Security Labs** — Pathfinding.cloud (Dec 2025): open-source knowledge base with standardized schema
- **Tools** — Parliament, CloudMapper, CloudSploit, Prowler, ScoutSuite, AWS IAM Access Analyzer, IAMActionHunter
- **2024-2025 Updates:** Part 2 adds Lambda Layers, SageMaker Jupyter Notebook methods; CVE-2025-0693 username enumeration; IAMActionHunter for complex permission queries; Pathfinding.cloud standardized schema

---

## Methodology

### Phase 1: Discovery & IAM Inventory

1. **Enumerate IAM entities:**
   - **Users:** List all IAM users, access keys, MFA status, last used
   - **Groups:** Group memberships, attached policies
   - **Roles:** All roles, trust policies, attached policies, instance profiles
   - **Policies:** Managed policies (AWS managed, customer managed), inline policies
   - **Permissions boundaries:** Applied to users/roles
   - **Service-linked roles:** AWS service-linked roles

2. **Collect policy documents:**
   - **Managed policies:** ARN, version, default version, policy document
   - **Inline policies:** Embedded in user/role/group
   - **Trust policies:** Role trust relationships (AssumeRole principals)
   - **Permissions boundaries:** Applied boundaries
   - **Service control policies (SCPs):** Organizational unit policies

3. **Collect activity data:**
   - **CloudTrail:** Recent API calls (last 90 days), failed attempts, access denied
   - **Access Analyzer:** Findings for external access, unused access
   - **IAM Access Analyzer:** External access findings, unused access findings
   - **Credential reports:** Access key age, last used, MFA status

### Phase 2: Policy Analysis & Misconfiguration Detection

#### 1. Overly Permissive Policies
| Pattern | Risk | Detection |
|---|---|---|
| `Action: "*"` | Full service access | `Effect: Allow, Action: "*"` |
| `Resource: "*"` | All resources | `Resource: "*"` with sensitive actions |
| `Effect: Allow` without condition | No restrictions | Missing `Condition` block |
| `NotAction` with `Allow` | Inverse logic | `NotAction` with broad `Allow` |
| `Principal: "*"` in trust policy | Any principal can assume | `Principal: {"AWS": "*"}` |

#### 2. Privilege Escalation Paths (Rhino Security Labs Methods — 28+ Total)

**Part 1 — Original 21 Methods:**
| Method | Description | Required Permission |
|---|---|---|
| **AttachUserPolicy** | Attach admin policy to user | `iam:AttachUserPolicy` on self |
| **AttachGroupPolicy** | Attach admin policy to group | `iam:AttachGroupPolicy` on user's group |
| **AttachRolePolicy** | Attach admin policy to role | `iam:AttachRolePolicy` on assumable role |
| **PutUserPolicy** | Inline policy on user | `iam:PutUserPolicy` on self |
| **PutGroupPolicy** | Inline policy on group | `iam:PutGroupPolicy` on user's group |
| **PutRolePolicy** | Inline policy on role | `iam:PutRolePolicy` on assumable role |
| **CreateAccessKey** | Create access key for admin | `iam:CreateAccessKey` on admin user |
| **CreateLoginProfile** | Create login for admin | `iam:CreateLoginProfile` on admin |
| **UpdateLoginProfile** | Change admin password | `iam:UpdateLoginProfile` on admin |
| **UpdateAssumeRolePolicy** | Modify trust policy | `iam:UpdateAssumeRolePolicy` on role |
| **PassRole** | Pass role to service | `iam:PassRole` + service create |
| **AddUserToGroup** | Add self to admin group | `iam:AddUserToGroup` |
| **CreatePolicyVersion** | New policy version with admin | `iam:CreatePolicyVersion` + `SetDefaultPolicyVersion` |

**Part 2 — 2024-2025 New Methods (3 Additional):**
| Method | Description | Required Permission |
|---|---|---|
| **Lambda Layers Package Priority** | Attach malicious Lambda layer via `UpdateFunctionConfiguration` | `lambda:UpdateFunctionConfiguration` + `iam:PassRole` |
| **Create SageMaker Jupyter Notebook** | Create notebook with `iam:PassRole` to escalate | `sagemaker:CreateNotebookInstance` + `iam:PassRole` |
| **Access Existing SageMaker Notebook** | Get presigned URL to existing notebook instance | `sagemaker:CreatePresignedNotebookInstanceUrl` |

**Additional Methods (from repo):**
- **SSM Document** — `ssm:CreateDocument` + `iam:PassRole`
- **Glue Dev Endpoint** — `glue:CreateDevEndpoint` + `iam:PassRole`
- **DataPipeline** — `datapipeline:CreatePipeline` + `iam:PassRole`
- **CloudFormation Stack** — `cloudformation:CreateStack` + `iam:PassRole`
- **EMR Cluster** — `elasticmapreduce:RunJobFlow` + `iam:PassRole`

#### 3. Cross-Account Access / Trust Policy Abuse
| Pattern | Risk | Detection |
|---|---|---|
| `Principal: {"AWS": "*"}` | Any AWS principal can assume | Trust policy allows `*` |
| `Principal: {"AWS": "arn:aws:iam::123456789012:root"}` | Specific account root | Cross-account trust |
| `Principal: {"Federated": "cognito-identity.amazonaws.com"}` | Cognito identity pool | Unauthenticated users |
| `Condition: {StringEquals: {sts:ExternalId: "..."}}` | Missing ExternalId | Confused deputy |
| `Condition: {Bool: {aws:MultiFactorAuthPresent: "false"}}` | No MFA required | Weak trust policy |

#### 4. Cross-Account Role Assumption Chains
| Pattern | Risk |
|---|---|
| Account A → Role in Account B → Role in Account C | Transitive trust |
| ExternalId not enforced | Confused deputy |
| Session duration > 1 hour | Long-lived sessions |
| No MFA requirement | Weak authentication |

#### 5. Service Role Abuse
| Service | Risk | Detection |
|---|---|---|
| **EC2 Instance Profile** | Instance can assume role | `ec2:RunInstances` + `iam:PassRole` |
| **Lambda Execution Role** | Lambda function permissions | `lambda:CreateFunction` + `iam:PassRole` |
| **ECS Task Role** | Container permissions | `ecs:RunTask` + `iam:PassRole` |
| **CodeBuild Service Role** | Build project permissions | `codebuild:StartBuild` + `iam:PassRole` |
| **CloudFormation Service Role** | Stack deployment permissions | `cloudformation:CreateStack` + `iam:PassRole` |
| **DataPipeline Role** | Pipeline permissions | `datapipeline:CreatePipeline` + `iam:PassRole` |
| **Lambda Layers (New 2024-2025)** | Attach malicious layer | `lambda:UpdateFunctionConfiguration` + `iam:PassRole` |
| **SageMaker Notebook (New 2024-2025)** | Create/access notebook with role | `sagemaker:CreateNotebookInstance` + `iam:PassRole` |

#### 6. Credential Theft / Access Key Abuse
| Vector | Detection |
|---|---|
| **Access key age > 90 days** | Credential report |
| **Access key never rotated** | Credential report |
| **Root access keys exist** | Credential report |
| **Access key used from unusual location** | CloudTrail analysis |
| **Access key used from Tor/VPN** | CloudTrail + threat intel |
| **Credential exposure in code** | GitHub/GitLab scanning |

#### 7. Unused/Excessive Permissions
| Finding | Tool |
|---|---|
| **Unused access keys** | Credential report / Access Analyzer |
| **Unused roles** | Access Analyzer unused access findings |
| **Over-provisioned policies** | IAM Access Analyzer / Parliament |
| **Wildcard resources with sensitive actions** | Parliament / CloudSploit |

#### 8. 2024-2025 New Attack Vectors
| Vector | Description |
|---|---|
| **CVE-2025-0693** | Unauthenticated AWS IAM username enumeration via timing attacks on AWS Web Console |
| **IAMActionHunter** | Query IAM policies for privilege escalation paths; catches complex/distributed permissions |
| **Pathfinding.cloud** | Standardized knowledge base schema for IAM attack paths (Datadog, Dec 2025) |

### Phase 3: Exploitation Strategy Selection

| Context | Primary Technique | Advanced |
|---|---|---|
| **Over-permissive policy** | Direct privilege escalation | Policy version manipulation |
| **Cross-account trust** | Assume role in target account | Chained role assumption |
| **Service role abuse** | PassRole to malicious service | Lambda/EC2/ECS/CodeBuild |
| **Credential theft** | Access key theft | Session hijacking, STS tokens |
| **Credential theft** | Instance metadata (IMDSv1/v2) | IMDSv2 bypass |
| **Lambda Layers (New)** | Attach malicious layer | `lambda:UpdateFunctionConfiguration` + layer zip |
| **SageMaker (New)** | Create/access Jupyter notebook | `sagemaker:CreateNotebookInstance` + `iam:PassRole` |

#### Technique-Specific Procedures:

**A. Privilege Escalation via IAM Actions**
1. **Enumerate current permissions:** `aws iam simulate-principal-policy --policy-source-arn <arn> --action-names iam:AttachUserPolicy`
2. **Test escalation paths:** For each method in Rhino Security Labs list, check if permitted
3. **Exploit:** `aws iam attach-user-policy --user-name <user> --policy-arn arn:aws:iam::aws:policy/AdministratorAccess`

**B. Cross-Account Role Assumption**
1. **Identify trust relationships:** `aws iam get-role --role-name <role> --query Role.AssumeRolePolicyDocument`
2. **Test assumption:** `aws sts assume-role --role-arn arn:aws:iam::<account-id>:role/<role> --role-session-name test`
3. **Chain roles:** Assume role A → assume role B from assumed session
4. **Enumerate target account:** `aws iam list-users --profile target-account`

**C. Service Role Abuse (PassRole)**
1. **Identify PassRole permissions:** `iam:PassRole` on user/role
2. **Identify target services:** EC2, Lambda, ECS, CodeBuild, CloudFormation
3. **Create malicious resource:** `aws lambda create-function --function-name evil --role arn:aws:iam::123456789012:role/TargetRole --handler index.handler --zip-file fileb://payload.zip --runtime python3.9`
4. **Trigger:** `aws lambda invoke --function-name evil --payload '{}'`

**D. Cross-Account Role Chaining**
1. **Map trust relationships:** Build graph of cross-account trusts
2. **Find path:** Account A → Role A → Account B → Role B → Account C
3. **Chain assumption:** `aws sts assume-role --role-arn arn:aws:iam::B:role/RoleB --role-session-name step1` → use credentials to assume RoleC in Account C

**E. Credential Theft / Abuse**
1. **Instance metadata (IMDSv1):** `curl http://169.254.169.254/latest/meta-data/iam/security-credentials/`
2. **IMDSv2 bypass:** `TOKEN=$(curl -X PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 21600")` then `curl -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/iam/security-credentials/`
3. **Environment variables:** `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`
4. **Credential files:** `~/.aws/credentials`, `~/.aws/config`, `/etc/boto.cfg`

**F. New 2024-2025: Lambda Layers Package Priority Abuse**
1. **Check permissions:** `lambda:UpdateFunctionConfiguration` + `iam:PassRole` on target role
2. **Create malicious layer:** Zip with payload (e.g., reverse shell, credential exfiltration)
3. **Publish layer:** `aws lambda publish-layer-version --layer-name evil --zip-file fileb://layer.zip --compatible-runtimes python3.9`
4. **Attach to function:** `aws lambda update-function-configuration --function-name target --layers arn:aws:lambda:region:account:layer:evil:1`

**G. New 2024-2025: SageMaker Jupyter Notebook Abuse**
1. **Check permissions:** `sagemaker:CreateNotebookInstance` + `iam:PassRole` on target role
2. **Create notebook:** `aws sagemaker create-notebook-instance --notebook-instance-name evil --instance-type ml.t3.medium --role-arn arn:aws:iam::account:role/TargetRole`
3. **Get presigned URL:** `aws sagemaker create-presigned-notebook-instance-url --notebook-instance-name evil`
4. **Access Jupyter:** Open URL in browser → terminal → full AWS CLI access via role

### Phase 4: Post-Exploitation
1. **Persistence:** Create access keys, login profiles, new users/roles
2. **Lateral movement:** Cross-account role chaining, service role abuse
3. **Data exfiltration:** S3 bucket access, RDS snapshots, DynamoDB export
4. **Persistence:** Create backdoor users, access keys, login profiles
5. **Cleanup:** CloudTrail log deletion (if permissions), CloudTrail log modification

---

## Validation Criteria

| Test | Pass Criteria |
|---|---|
| Privilege Escalation | Successfully escalate to admin |
| Cross-Account Access | Assume role in target account |
| Service Role Abuse | PassRole → RCE via Lambda/EC2 |
| Credential Theft | Valid AWS credentials obtained |
| Cross-Account Chain | Chain 2+ role assumptions |
| Lambda Layers (New) | Malicious layer attached & executed |
| SageMaker (New) | Notebook created/accessed with escalated role |

---

## False Positive Reduction

| Scenario | Not a Vulnerability |
|---|---|
| Action denied by policy | IAM policy blocks action |
| Condition key enforced | ExternalId, MFA required |
| Permissions boundary blocks | Permissions boundary limits |
| SCP denies action | SCP at OU level blocks |
| Action not permitted by SCP | Organizational policy blocks |

---

## Attack Chains

| Chain | Initial | Intermediate | Final Impact |
|---|---|---|---|
| IAM User → AttachUserPolicy → Admin | Low-priv user | Attach AdministratorAccess | Full account compromise |
| EC2 Instance → PassRole → Lambda → RCE | EC2 instance | PassRole to Lambda | RCE via Lambda |
| Cross-Account Chain | Assume Role A | Assume Role B → Role C | Multi-account compromise |
| Credential Theft → Persistence | Stolen keys | Create access keys | Persistent access |
| Instance Profile → Metadata → Credentials | EC2 instance | IMDSv1/v2 credentials | Credential theft |
| Lambda Layers → RCE (New) | UpdateFunctionConfiguration | Malicious layer | Lambda RCE |
| SageMaker → Notebook Access (New) | CreateNotebookInstance | Presigned URL | Full role access via Jupyter |

---

## Evidence Requirements
- IAM policy documents (JSON)
- CloudTrail logs showing escalation
- `aws sts assume-role` output
- `aws iam simulate-principal-policy` output
- Parliament/CloudSploit/Prowler scan results
- Credential report
- Access Analyzer findings

---

## Failure Modes
- Permissions boundaries enforced
- Service Control Policies (SCPs) at OU level
- IAM Access Analyzer external access findings
- IAM Access Analyzer unused access findings
- IAM Access Analyzer policy validation
- AWS Config rules for IAM compliance
- GuardDuty IAM findings
- CloudTrail logging enabled
- MFA required for sensitive actions
- ExternalId enforced on cross-account roles
- Permissions boundaries on all roles
- Short session durations (1 hour max)
- MFA required for role assumption

---

## References and Provenance

- **Primary:** AgntX-Hunter Offensive/Cloud family skill (Cloud IAM deep, AWS IAM privilege escalation)
- **Primary:** Rhino Security Labs — AWS IAM Privilege Escalation Methods — https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/
- **Primary:** Rhino Security Labs — Part 2 (Lambda Layers, SageMaker) — https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation-part-2/
- **Primary:** AWS IAM Documentation — https://docs.aws.amazon.com/IAM/latest/UserGuide/
- **Tool:** Parliament — https://github.com/duo-labs/parliament
- **Tool:** CloudMapper — https://github.com/duo-labs/cloudmapper
- **Tool:** Prowler — https://github.com/toniblyx/prowler
- **Tool:** ScoutSuite — https://github.com/nccgroup/ScoutSuite
- **Tool:** IAMActionHunter — https://github.com/RhinoSecurityLabs/IAMActionHunter
- **Tool:** Pathfinding.cloud — https://securitylabs.datadoghq.com/articles/introducing-pathfinding.cloud
- **Reference:** CWE-269, CWE-266, CWE-267, CWE-268, CWE-287, CWE-288, CWE-289

---

## Related Skills & Capabilities

- `skills/offensive/identity/authorization/testing-api-for-broken-object-level-authorization/` — BOLA
- `skills/web/ssrf/` — SSRF via cloud metadata
- `capabilities/recon/aws-iam-enum/` — AWS IAM enumeration capability

---

## Tests and Acceptance Criteria

- System can describe AWS IAM hunting purpose
- System can enumerate privilege escalation methods (all 28+)
- System can identify cross-account trust relationships
- System can construct privilege escalation chains
- System enforces safety constraints (scope, read-only where possible)