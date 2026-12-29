# Methodology — Security Misconfiguration

> Derived from 29 verified items. Regenerate with `python -m wks.methodgen --class misconfig --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** A deployable default or an absent hardening control leaves a capability the design assumed was closed.

**References.** CWE-16 · A05:2021

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Docker daemon exposed on TCP port 2375/2376 without TLS authentication allows full host compromise**

Docker daemon misconfiguration: (1) Docker daemon configured with -H tcp://0.0.0.0:2375 (no TLS), (2) Docker daemon with TLS but no client certificate verification, (3) Docker socket (/var/run/docker.sock) mounted into containers. Attackers: (1) Connect to daemon API, (2) Create privileged containers with host filesystem/namespace access, (3) Escape to host via chroot or namespace manipulation, (4) Access all container data and secrets. Detection: 'curl http://host:2375/version', 'docker -H tcp://host:2375 ps', Shodan for port 2375, tools like docker-bench-security. CVE-2019-5736 (runc escape) exploitable via exposed daemon. Mitigation: Never expose Docker daemon TCP port, use TLS with client cert auth (--tlsverify), don't mount docker.sock, use rootless mode, enable user namespaces.

- *Disproof:* Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
- *Evidence:* high_confidence — [cisa-container-security](local://cisa-container-security); [cisa.gov](https://www.cisa.gov/sites/default/files/publications/container-security-guide_508.pdf); [cve-2019-5736](local://cve-2019-5736)

**CORS misconfiguration (Access-Control-Allow-Origin: * with credentials, reflecting arbitrary origins) allows cross-origin data theft**

CORS misconfigurations: (1) ACAO: * with ACAC: true (credentials allowed) — invalid per spec but implemented, (2) ACAO reflects Origin header without validation, (3) ACAO includes null origin, (4) Wildcard subdomain matching (e.g., *.example.com matches evil.com), (5) Preflight cache too long. Attackers: (1) Host malicious page, (2) Make credentialed requests to victim API, (3) Read response via JavaScript, (4) Steal user data, perform actions as user. Detection: Burp Suite, OWASP ZAP, custom scripts testing Origin reflection. Mitigation: Explicit allowlist of origins, never use * with credentials, validate Origin against allowlist, don't reflect Origin, use Vary: Origin header.

- *Disproof:* Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
- *Evidence:* high_confidence — [corscanner-github](local://corscanner-github); [hackerone-cors-writeups](local://hackerone-cors-writeups); [mdn-cors-security](local://mdn-cors-security)

**CORS misconfiguration (Access-Control-Allow-Origin: * with credentials, reflecting arbitrary origins) allows cross-origin data theft**

CORS misconfigurations: (1) ACAO: * with ACAC: true (credentials allowed) â€” invalid per spec but implemented, (2) ACAO reflects Origin header without validation, (3) ACAO includes null origin, (4) Wildcard subdomain matching (e.g., *.example.com matches evil.com), (5) Preflight cache too long. Attackers: (1) Host malicious page, (2) Make credentialed requests to victim API, (3) Read response via JavaScript, (4) Steal user data, perform actions as user. Detection: Burp Suite, OWASP ZAP, custom scripts testing Origin reflection. Mitigation: Explicit allowlist of origins, never use * with credentials, validate Origin against allowlist, don't reflect Origin, use Vary: Origin header.

- *Disproof:* Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
- *Evidence:* high_confidence — [corscanner-github](local://corscanner-github); [developer.mozilla.org](https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS/Errors/CORSWildcardWithCredentials); [github.com](https://github.com/chenjj/CORScanner)

**Docker daemon exposed on TCP port 2375/2376 without TLS authentication allows full host compromise**

Docker daemon misconfiguration: (1) Docker daemon configured with -H tcp://0.0.0.0:2375 (no TLS), (2) Docker daemon with TLS but no client certificate verification, (3) Docker socket (/var/run/docker.sock) mounted into containers. Attackers: (1) Connect to daemon API, (2) Create privileged containers with host filesystem/namespace access, (3) Escape to host via chroot or namespace manipulation, (4) Access all container data and secrets. Detection: 'curl http://host:2375/version', 'docker -H tcp://host:2375 ps', Shodan for port 2375, tools like docker-bench-security. CVE-2019-5736 (runc escape) exploitable via exposed daemon. Mitigation: Never expose Docker daemon TCP port, use TLS with client cert auth (--tlsverify), don't mount docker.sock, use rootless mode, enable user namespaces.

- *Disproof:* Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
- *Evidence:* high_confidence — [cisa-container-security](local://cisa-container-security); [cve-2019-5736](local://cve-2019-5736); [docker-bench-security-github](local://docker-bench-security-github)

**AWS S3 buckets with public read/write permissions expose sensitive data and allow malware hosting**

S3 bucket misconfigurations are a top cause of data breaches. Public buckets allow: (1) Anonymous read access to all objects (customer data, source code, credentials), (2) Anonymous write access for malware hosting, defacement, supply chain injection, (3) Bucket listing reveals object metadata and structure. Detection: AWS CLI 'aws s3 ls s3://bucket --no-sign-request', tools like S3Scanner, BucketStream, GrayhatWarfare. CloudSploit, Prowler for automated scanning. CVE references: Not a CVE but a configuration issue. Mitigation: Block public access (S3 Block Public Access settings), enable bucket policies denying non-SSL, use IAM policies for least privilege, enable access logging, use Macie for data discovery.

- *Disproof:* Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
- *Evidence:* high_confidence — [aws-s3-block-public-access](local://aws-s3-block-public-access); [capitalone-s3-breach](local://capitalone-s3-breach); [cisa-cloud-security](local://cisa-cloud-security)

**AWS S3 buckets with public read/write permissions expose sensitive data and allow malware hosting**

S3 bucket misconfigurations are a top cause of data breaches. Public buckets allow: (1) Anonymous read access to all objects (customer data, source code, credentials), (2) Anonymous write access for malware hosting, defacement, supply chain injection, (3) Bucket listing reveals object metadata and structure. Detection: AWS CLI 'aws s3 ls s3://bucket --no-sign-request', tools like S3Scanner, BucketStream, GrayhatWarfare. CloudSploit, Prowler for automated scanning. CVE references: Not a CVE but a configuration issue. Mitigation: Block public access (S3 Block Public Access settings), enable bucket policies denying non-SSL, use IAM policies for least privilege, enable access logging, use Macie for data discovery.

- *Disproof:* Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
- *Evidence:* high_confidence — [aws-s3-block-public-access](local://aws-s3-block-public-access); [buckets.grayhatwarfare.com](https://buckets.grayhatwarfare.com/); [capitalone-s3-breach](local://capitalone-s3-breach)

**Docker daemon exposed: TCP port 2375/2376 without TLS, no authentication, container escape to host**

Docker daemon exposure chain: (1) Docker daemon listening on TCP 2375 (no TLS) or 2376 (TLS), (2) No authentication (default), (3) Attacker connects: docker -H target:2375 run -it --rm --privileged -v /:/host ubuntu chroot /host, (4) Full host root access, (5) Tools: docker CLI, port scanners (shodan, zoomeye), (6) Impact: Host compromise, container escape, lateral movement, crypto miners, (7) Real-world: Thousands of exposed daemons on Shodan, crypto mining campaigns, (8) CVE: N/A (config), (9) Prevention: Don't expose TCP socket, use unix socket only, TLS with client cert auth, firewall, Docker Bench for Security.

- *Disproof:* Docker TCP socket not exposed, unix socket only, TLS with client cert auth, firewall, Docker Bench passed
- *Evidence:* high_confidence — [book.hacktricks.xyz](https://book.hacktricks.xyz/linux-hardening/privilege-escalation/docker-security/docker-breakout-privilege-escalation); [docs.docker.com](https://docs.docker.com/engine/security/); [github.com](https://github.com/docker/docker-bench-security)

**Azure Blob Storage containers with anonymous access expose sensitive data and allow unauthenticated uploads**

Azure Blob Storage anonymous access misconfiguration: (1) Container access level set to 'Blob' or 'Container' allows anonymous read, (2) Storage account 'Allow blob public access' enabled, (3) SAS tokens with excessive permissions/long expiry. Attackers: (1) Enumerate containers via 'https://account.blob.core.windows.net/container', (2) Download all blobs, (3) Upload malicious content if write allowed, (4) Use for phishing hosting, supply chain. Detection: Azure CLI 'az storage blob list --account-name X --container-name Y --auth-mode login', tools like MicroBurst, Stormspotter. Mitigation: Disable 'Allow blob public access' at storage account level, set container access to 'Private', use SAS with stored access policies, enable storage analytics logging.

- *Disproof:* Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
- *Evidence:* high_confidence — [azure-anonymous-access](local://azure-anonymous-access); [azure-sas-best-practices](local://azure-sas-best-practices); [cisa-azure-security](local://cisa-azure-security)

**Default/weak credentials on network devices, applications, databases, and IoT devices provide initial access**

Default credential exposure: (1) Network devices (Cisco, Juniper, Fortinet) with admin/admin, admin/password, (2) Databases (MySQL root/empty, PostgreSQL postgres/postgres, MongoDB no auth), (3) Applications (Jenkins admin/admin, Grafana admin/admin, Elasticsearch no auth), (4) IoT/OT devices (cameras, PLCs, RTUs) with vendor defaults, (5) Cloud instances (AWS EC2 default users, Azure VM default passwords). Attackers: (1) Shodan/Censys/ZoomEye for device identification, (2) Default credential lists (SecLists, defaultcred.net), (3) Automated spraying (hydra, medusa, ncrack), (4) IoT botnets (Mirai-style). Detection: Vulnerability scanners (Nessus, OpenVAS), Nuclei default-creds templates, custom credential spraying. Mitigation: Change defaults on first login, enforce strong passwords, disable default accounts, use key-based auth, network segmentation, credential rotation.

- *Disproof:* Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
- *Evidence:* high_confidence — [cisa-default-passwords](local://cisa-default-passwords); [defaultcred-net](local://defaultcred-net); [mirai-botnet](local://mirai-botnet)

**Cloud IAM policies with excessive permissions (admin roles, wildcard actions, overly broad resources) enable lateral movement and privilege escalation**

Cloud IAM misconfigurations across AWS/Azure/GCP: (1) AWS: AdministratorAccess attached to users/roles, wildcard (*) in resource ARNs, PassRole allowing role assumption, (2) Azure: Owner/Contributor at subscription level, custom roles with wildcards, (3) GCP: Project Owner/Editor, primitive roles instead of predefined, service accounts with excessive roles. Attackers: (1) Compromise low-privilege identity, (2) Enumerate permissions via IAM APIs, (3) Escalate via PassRole, AssumeRole, role chaining, (4) Access sensitive resources (S3, Key Vault, Secret Manager). Detection: AWS IAM Access Analyzer, Azure PIM, GCP Policy Analyzer, tools like CloudSploit, Prowler, ScoutSuite, Parliament. Mitigation: Least privilege, condition keys, permission boundaries, regular access reviews, CIEM tools.

- *Disproof:* Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
- *Evidence:* high_confidence — [aws-iam-access-analyzer](local://aws-iam-access-analyzer); [cisa-cloud-iam](local://cisa-cloud-iam); [gcp-policy-analyzer](local://gcp-policy-analyzer)

**Kubernetes RBAC misconfigurations (cluster-admin to default SA, wildcard permissions) allow privilege escalation**

Kubernetes RBAC misconfigurations are a primary path to cluster compromise: (1) Default service account granted cluster-admin via ClusterRoleBinding, (2) RoleBindings with wildcard verbs (*) or resources (*), (3) Ingress controllers with excessive permissions, (4) Helm/Tiller (v2) with cluster-admin, (5) Overprivileged CI/CD service accounts. Attackers with pod access: (1) Extract default SA token from /var/run/secrets/kubernetes.io/serviceaccount/token, (2) Use token to access API server, (3) Enumerate secrets, create privileged pods, (4) Escalate to cluster-admin. Detection: 'kubectl auth can-i --list --as=system:serviceaccount:default:default', tools like kube-hunter, kubeaudit, rbac-tool, Popeye. Mitigation: Principle of least privilege, remove default SA bindings, use PodSecurityPolicies/PSA, enable audit logging, regular RBAC reviews.

- *Disproof:* Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
- *Evidence:* high_confidence — [cisa-k8s-hardening](local://cisa-k8s-hardening); [k8s-rbac-best-practices](local://k8s-rbac-best-practices); [kube-hunter-github](local://kube-hunter-github)

**Azure Blob Storage containers with anonymous access expose sensitive data and allow unauthenticated uploads**

Azure Blob Storage anonymous access misconfiguration: (1) Container access level set to 'Blob' or 'Container' allows anonymous read, (2) Storage account 'Allow blob public access' enabled, (3) SAS tokens with excessive permissions/long expiry. Attackers: (1) Enumerate containers via 'https://account.blob.core.windows.net/container', (2) Download all blobs, (3) Upload malicious content if write allowed, (4) Use for phishing hosting, supply chain. Detection: Azure CLI 'az storage blob list --account-name X --container-name Y --auth-mode login', tools like MicroBurst, Stormspotter. Mitigation: Disable 'Allow blob public access' at storage account level, set container access to 'Private', use SAS with stored access policies, enable storage analytics logging.

- *Disproof:* Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
- *Evidence:* high_confidence — [azure-anonymous-access](local://azure-anonymous-access); [azure-sas-best-practices](local://azure-sas-best-practices); [cisa-azure-security](local://cisa-azure-security)

**CI/CD secrets exposure: GitHub Actions, GitLab CI, Jenkins, Azure DevOps, CircleCI secrets in logs, artifacts, env vars**

CI/CD secrets exposure chain: (1) GitHub Actions: secrets in logs (echo $SECRET), artifacts, fork PR workflows, (2) GitLab CI: CI_JOB_TOKEN, variables in logs, protected variables, (3) Jenkins: credentials plugin, global credentials, pipeline logs, (4) Azure DevOps: service connections, variable groups, pipeline logs, (5) CircleCI: context, project env vars, SSH keys, (6) Tools: trufflehog, gitleaks, git-secrets, custom log scrapers, (7) Impact: Cloud credentials, API keys, database passwords, tokens, (8) Real-world: Multiple supply chain attacks via CI/CD secrets (Codecov, SolarWinds), (9) CVE: Various CI/CD platform issues, (10) Prevention: Mask secrets in logs, OIDC federation, short-lived tokens, no secrets in code, secret scanning, least privilege service accounts.

- *Disproof:* Secrets masked in logs, OIDC federation used, short-lived tokens, secret scanning active, least privilege service accounts
- *Evidence:* high_confidence — [docs.github.com](https://docs.github.com/en/actions/security-guides/encrypted-secrets); [docs.gitlab.com](https://docs.gitlab.com/ee/ci/variables/); [github.com](https://github.com/trufflesecurity/trufflehog)

**Cloud storage public access misconfiguration: S3 buckets, Azure Blob, GCS buckets with public read/write/list**

Cloud storage public access chain: (1) S3: bucket policy allows public read (Principal: *), public write, ACL grants AllUsers/AuthenticatedUsers, (2) Azure Blob: container access level Blob/Container, storage account allowBlobPublicAccess=true, (3) GCS: bucket IAM allUsers/allAuthenticatedUsers roles/storage.objectViewer, uniform bucket-level access disabled, (4) Tools: AWS CLI (s3api get-bucket-policy, get-bucket-acl), Azure CLI, gsutil, cloud_enum, s3scanner, (5) Impact: Data exfiltration, credential leakage, source code exposure, PII, (6) Real-world: Massive data breaches from public buckets (Capital One, Accenture, Verizon), (7) CVE: N/A (config), (8) Prevention: Block public access (S3 Block Public Access, Azure allowBlobPublicAccess=false, GCS uniform bucket-level access), bucket policies deny public, monitoring.

- *Disproof:* S3 Block Public Access enabled, Azure allowBlobPublicAccess=false, GCS uniform bucket-level access enforced, monitoring active
- *Evidence:* high_confidence — [cloud.google.com](https://cloud.google.com/storage/docs/access-control/public-access-prevention); [docs.aws.amazon.com](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html); [github.com](https://github.com/initstring/cloud_enum)

**Default/weak credentials on network devices, applications, databases, and IoT devices provide initial access**

Default credential exposure: (1) Network devices (Cisco, Juniper, Fortinet) with admin/admin, admin/password, (2) Databases (MySQL root/empty, PostgreSQL postgres/postgres, MongoDB no auth), (3) Applications (Jenkins admin/admin, Grafana admin/admin, Elasticsearch no auth), (4) IoT/OT devices (cameras, PLCs, RTUs) with vendor defaults, (5) Cloud instances (AWS EC2 default users, Azure VM default passwords). Attackers: (1) Shodan/Censys/ZoomEye for device identification, (2) Default credential lists (SecLists, defaultcred.net), (3) Automated spraying (hydra, medusa, ncrack), (4) IoT botnets (Mirai-style). Detection: Vulnerability scanners (Nessus, OpenVAS), Nuclei default-creds templates, custom credential spraying. Mitigation: Change defaults on first login, enforce strong passwords, disable default accounts, use key-based auth, network segmentation, credential rotation.

- *Disproof:* Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
- *Evidence:* high_confidence — [cisa-default-passwords](local://cisa-default-passwords); [cisa.gov](https://www.cisa.gov/sites/default/files/publications/default-passwords_508.pdf); [defaultcred-net](local://defaultcred-net)

**Cloud IAM policies with excessive permissions (admin roles, wildcard actions, overly broad resources) enable lateral movement and privilege escalation**

Cloud IAM misconfigurations across AWS/Azure/GCP: (1) AWS: AdministratorAccess attached to users/roles, wildcard (*) in resource ARNs, PassRole allowing role assumption, (2) Azure: Owner/Contributor at subscription level, custom roles with wildcards, (3) GCP: Project Owner/Editor, primitive roles instead of predefined, service accounts with excessive roles. Attackers: (1) Compromise low-privilege identity, (2) Enumerate permissions via IAM APIs, (3) Escalate via PassRole, AssumeRole, role chaining, (4) Access sensitive resources (S3, Key Vault, Secret Manager). Detection: AWS IAM Access Analyzer, Azure PIM, GCP Policy Analyzer, tools like CloudSploit, Prowler, ScoutSuite, Parliament. Mitigation: Least privilege, condition keys, permission boundaries, regular access reviews, CIEM tools.

- *Disproof:* Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
- *Evidence:* high_confidence — [aws-iam-access-analyzer](local://aws-iam-access-analyzer); [cisa-cloud-iam](local://cisa-cloud-iam); [cisa.gov](https://www.cisa.gov/sites/default/files/publications/cloud-iam_508.pdf)

**Kubernetes API server exposed: anonymous access, weak RBAC, default service account tokens, etcd exposure**

Kubernetes API server exposure chain: (1) API server on port 6443/8080 exposed to internet, (2) Anonymous access enabled (--anonymous-auth=true), (3) Weak RBAC: system:anonymous bound to cluster-admin, (4) Default service account tokens automounted, (5) etcd exposed on 2379/2380 with no auth, (6) Tools: kubectl, kube-hunter, kubeaudit, kube-bench, (7) Impact: Full cluster takeover, container escape, secrets theft, supply chain, (8) Real-world: Tesla, Weight Watchers, multiple crypto miners, (9) CVE: CVE-2018-1002105 (kubelet), various RBAC issues, (10) Prevention: Private clusters, --anonymous-auth=false, RBAC least privilege, network policies, etcd auth/TLS, audit logging.

- *Disproof:* Private cluster, anonymous auth disabled, RBAC least privilege, network policies, etcd auth/TLS, audit logging
- *Evidence:* high_confidence — [etcd.io](https://etcd.io/docs/v3.5/op-guide/security/); [github.com](https://github.com/aquasecurity/kube-hunter); [kubernetes.io](https://kubernetes.io/docs/reference/access-authn-authz/authentication/#anonymous-requests)

**Kubernetes RBAC misconfigurations (cluster-admin to default SA, wildcard permissions) allow privilege escalation**

Kubernetes RBAC misconfigurations are a primary path to cluster compromise: (1) Default service account granted cluster-admin via ClusterRoleBinding, (2) RoleBindings with wildcard verbs (*) or resources (*), (3) Ingress controllers with excessive permissions, (4) Helm/Tiller (v2) with cluster-admin, (5) Overprivileged CI/CD service accounts. Attackers with pod access: (1) Extract default SA token from /var/run/secrets/kubernetes.io/serviceaccount/token, (2) Use token to access API server, (3) Enumerate secrets, create privileged pods, (4) Escalate to cluster-admin. Detection: 'kubectl auth can-i --list --as=system:serviceaccount:default:default', tools like kube-hunter, kubeaudit, rbac-tool, Popeye. Mitigation: Principle of least privilege, remove default SA bindings, use PodSecurityPolicies/PSA, enable audit logging, regular RBAC reviews.

- *Disproof:* Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
- *Evidence:* high_confidence — [cisa-k8s-hardening](local://cisa-k8s-hardening); [cisa.gov](https://www.cisa.gov/sites/default/files/publications/kubernetes-hardening-guidance_508.pdf); [github.com](https://github.com/aquasecurity/kube-hunter)

**CI/CD pipelines (GitHub Actions, GitLab CI, Jenkins, CircleCI) with secrets in logs, env vars, or artifacts leak credentials**

CI/CD secret exposure vectors: (1) Secrets printed in build logs (echo $SECRET, printenv), (2) Secrets in environment variables accessible to all steps, (3) Artifacts containing .env files, config files, SSH keys, (4) Fork pull requests accessing secrets in GitHub Actions, (5) Self-hosted runners with excessive permissions. Attackers: (1) Trigger builds via PRs to extract secrets from logs, (2) Access artifacts from public repos, (3) Compromise self-hosted runners for network access. Detection: GitHub Secret Scanning, GitLab Secret Detection, TruffleHog, Gitleaks in pipelines. Mitigation: Use secret stores (Vault, AWS Secrets Manager), masked variables, restrict secrets to protected branches/environments, disable fork PR secret access, ephemeral runners.

- *Disproof:* Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
- *Evidence:* high_confidence — [circleci-security](local://circleci-security); [cisa-cicd-security](local://cisa-cicd-security); [github-actions-security](local://github-actions-security)

**Debug endpoints (/actuator, /debug, /trace, /health, /metrics, .git/, .env, swagger-ui) exposed in production leak sensitive information**

Exposed debug endpoints in production: (1) Spring Boot Actuator (/actuator/*) — env, beans, mappings, heapdump, (2) Django Debug Toolbar, Flask Debug, (3) /debug, /trace, /health with detailed info, (4) /metrics exposing internal metrics, (5) Swagger/OpenAPI UI (/swagger-ui, /api-docs), (6) .git/ directory exposure, (7) .env files with secrets, (8) Backup files (.bak, .swp, ~). Attackers: (1) Enumerate endpoints via dirb, ffuf, (2) Extract env vars (AWS keys, DB passwords, API tokens), (3) Download heapdump for memory analysis, (4) Reconstruct source from .git/, (5) Use Swagger to explore API. Detection: Nuclei templates (springboot-actuator, git-exposure, env-exposure), dirsearch, feroxbuster. Mitigation: Disable debug endpoints in production, restrict to internal networks, remove .git/.env from deployment, use .dockerignore, .gitignore.

- *Disproof:* Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
- *Evidence:* high_confidence — [cisa-webapp-security](local://cisa-webapp-security); [env-exposure-github](local://env-exposure-github); [nuclei-debug-templates](local://nuclei-debug-templates)

**CI/CD pipelines (GitHub Actions, GitLab CI, Jenkins, CircleCI) with secrets in logs, env vars, or artifacts leak credentials**

CI/CD secret exposure vectors: (1) Secrets printed in build logs (echo $SECRET, printenv), (2) Secrets in environment variables accessible to all steps, (3) Artifacts containing .env files, config files, SSH keys, (4) Fork pull requests accessing secrets in GitHub Actions, (5) Self-hosted runners with excessive permissions. Attackers: (1) Trigger builds via PRs to extract secrets from logs, (2) Access artifacts from public repos, (3) Compromise self-hosted runners for network access. Detection: GitHub Secret Scanning, GitLab Secret Detection, TruffleHog, Gitleaks in pipelines. Mitigation: Use secret stores (Vault, AWS Secrets Manager), masked variables, restrict secrets to protected branches/environments, disable fork PR secret access, ephemeral runners.

- *Disproof:* Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
- *Evidence:* high_confidence — [circleci-security](local://circleci-security); [circleci.com](https://circleci.com/docs/security/); [cisa-cicd-security](local://cisa-cicd-security)

**CORS misconfiguration: wildcard origin with credentials, null origin, subdomain bypass, preflight caching**

CORS misconfiguration chain: (1) Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true (invalid but browsers may allow), (2) Reflect origin without validation: Access-Control-Allow-Origin: attacker.com, (3) Null origin: sandboxed iframes, redirect, file:// scheme, (4) Subdomain bypass: *.example.com allows attacker.example.com, (5) Preflight caching: Access-Control-Max-Age long, (6) Tools: curl, corscanner, custom scripts, (7) Impact: Cross-origin data theft, CSRF bypass, API abuse, (8) Real-world: Multiple API CORS misconfigs in bug bounties, (9) CVE: N/A (config), (10) Prevention: Exact origin allowlist, no wildcards with credentials, validate Origin header, short Max-Age, Vary: Origin.

- *Disproof:* Exact origin allowlist, no wildcards with credentials, Origin header validated, short Max-Age, Vary: Origin set
- *Evidence:* high_confidence — [developer.mozilla.org](https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS/Errors/CORSWildcardOriginNotAllowed); [github.com](https://github.com/Tanmay-N/CORS-Scanner); [portswigger.net](https://portswigger.net/web-security/cors)

**Debug endpoints (/actuator, /debug, /trace, /health, /metrics, .git/, .env, swagger-ui) exposed in production leak sensitive information**

Exposed debug endpoints in production: (1) Spring Boot Actuator (/actuator/*) â€” env, beans, mappings, heapdump, (2) Django Debug Toolbar, Flask Debug, (3) /debug, /trace, /health with detailed info, (4) /metrics exposing internal metrics, (5) Swagger/OpenAPI UI (/swagger-ui, /api-docs), (6) .git/ directory exposure, (7) .env files with secrets, (8) Backup files (.bak, .swp, ~). Attackers: (1) Enumerate endpoints via dirb, ffuf, (2) Extract env vars (AWS keys, DB passwords, API tokens), (3) Download heapdump for memory analysis, (4) Reconstruct source from .git/, (5) Use Swagger to explore API. Detection: Nuclei templates (springboot-actuator, git-exposure, env-exposure), dirsearch, feroxbuster. Mitigation: Disable debug endpoints in production, restrict to internal networks, remove .git/.env from deployment, use .dockerignore, .gitignore.

- *Disproof:* Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
- *Evidence:* high_confidence — [cisa-webapp-security](local://cisa-webapp-security); [cisa.gov](https://www.cisa.gov/sites/default/files/publications/web-app-security_508.pdf); [docs.spring.io](https://docs.spring.io/spring-boot/docs/current/reference/html/actuator.html#actuator.endpoints.security)

**Missing security headers: CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy**

Security headers missing chain: (1) CSP: no Content-Security-Policy = XSS, injection, (2) HSTS: no Strict-Transport-Security = SSL stripping, (3) X-Frame-Options: missing = clickjacking, (4) X-Content-Type-Options: nosniff missing = MIME sniffing, (5) Referrer-Policy: missing = referrer leakage, (6) Permissions-Policy: missing = feature access, (7) Tools: securityheaders.com, observatory.mozilla.org, httpx, custom scripts, (8) Impact: XSS, clickjacking, MIME confusion, info leakage, (9) Real-world: Majority of sites missing basic headers, (10) CVE: N/A (config), (11) Prevention: Implement all headers, CSP with nonce/hash, HSTS preload, frame-ancestors, nosniff, strict-origin-when-cross-origin.

- *Disproof:* CSP with nonce/hash, HSTS preload, X-Frame-Options, X-Content-Type-Options: nosniff, Referrer-Policy, Permissions-Policy all implemented
- *Evidence:* high_confidence — [csp-bypass-github](local://csp-bypass-github); [developer.mozilla.org](https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP); [github.com](https://github.com/We5ter/CSP-Bypass)

**Google Cloud Storage buckets with allUsers/allAuthenticatedUsers permissions expose data globally**

GCS bucket misconfigurations: (1) IAM bindings granting 'roles/storage.objectViewer' to 'allUsers' (public read) or 'allAuthenticatedUsers' (any Google account), (2) Uniform bucket-level access disabled allowing ACL-based public access, (3) Public access prevention not enforced. Attackers: (1) 'gsutil ls -r gs://bucket' without auth, (2) Download all objects, (3) Use for hosting malicious content. Detection: 'gcloud storage buckets list --filter=iamConfiguration.uniformBucketLevelAccess.enabled:false', Forseti, Cloud Custodian, ScoutSuite. Mitigation: Enable uniform bucket-level access, enable 'Public access prevention', remove allUsers/allAuthenticatedUsers bindings, use IAM conditions for time-bound access.

- *Disproof:* Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
- *Evidence:* high_confidence — [cisa-gcp-security](local://cisa-gcp-security); [cloud-custodian-gcs](local://cloud-custodian-gcs); [gcs-public-access-prevention](local://gcs-public-access-prevention)

**Google Cloud Storage buckets with allUsers/allAuthenticatedUsers permissions expose data globally**

GCS bucket misconfigurations: (1) IAM bindings granting 'roles/storage.objectViewer' to 'allUsers' (public read) or 'allAuthenticatedUsers' (any Google account), (2) Uniform bucket-level access disabled allowing ACL-based public access, (3) Public access prevention not enforced. Attackers: (1) 'gsutil ls -r gs://bucket' without auth, (2) Download all objects, (3) Use for hosting malicious content. Detection: 'gcloud storage buckets list --filter=iamConfiguration.uniformBucketLevelAccess.enabled:false', Forseti, Cloud Custodian, ScoutSuite. Mitigation: Enable uniform bucket-level access, enable 'Public access prevention', remove allUsers/allAuthenticatedUsers bindings, use IAM conditions for time-bound access.

- *Disproof:* Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
- *Evidence:* high_confidence — [cisa-gcp-security](local://cisa-gcp-security); [cisa.gov](https://www.cisa.gov/sites/default/files/publications/gcp-security_508.pdf); [cloud-custodian-gcs](local://cloud-custodian-gcs)

**Unencrypted services (HTTP, FTP, Telnet, LDAP, SNMP v1/v2c, Redis, MongoDB, Elasticsearch) allow credential sniffing and MITM**

Unencrypted service exposure: (1) HTTP instead of HTTPS â€” credentials, session tokens in cleartext, (2) FTP â€” credentials and file content unencrypted, (3) Telnet â€” full session including passwords visible, (4) LDAP â€” bind credentials, directory data unencrypted, (5) SNMP v1/v2c â€” community strings (passwords) in cleartext, (6) Redis/MongoDB/Elasticsearch without TLS â€” data and auth in cleartext. Attackers: (1) Network sniffing (tcpdump, Wireshark, ettercap), (2) MITM attacks (ARP spoofing, DNS spoofing), (3) Credential harvesting for lateral movement. Detection: Network scans (nmap --script ssl-enum-ciphers), vulnerability scanners, Zeek/Bro network monitoring. Mitigation: Enforce TLS 1.2+ everywhere, use SFTP/SCP instead of FTP, SSH instead of Telnet, LDAPS/StartTLS for LDAP, SNMPv3, TLS for databases.

- *Disproof:* Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
- *Evidence:* high_confidence — [cisa-encryption](local://cisa-encryption); [cisa.gov](https://www.cisa.gov/sites/default/files/publications/encryption_508.pdf); [nmap-ssl-enum](local://nmap-ssl-enum)

**Unencrypted services (HTTP, FTP, Telnet, LDAP, SNMP v1/v2c, Redis, MongoDB, Elasticsearch) allow credential sniffing and MITM**

Unencrypted service exposure: (1) HTTP instead of HTTPS — credentials, session tokens in cleartext, (2) FTP — credentials and file content unencrypted, (3) Telnet — full session including passwords visible, (4) LDAP — bind credentials, directory data unencrypted, (5) SNMP v1/v2c — community strings (passwords) in cleartext, (6) Redis/MongoDB/Elasticsearch without TLS — data and auth in cleartext. Attackers: (1) Network sniffing (tcpdump, Wireshark, ettercap), (2) MITM attacks (ARP spoofing, DNS spoofing), (3) Credential harvesting for lateral movement. Detection: Network scans (nmap --script ssl-enum-ciphers), vulnerability scanners, Zeek/Bro network monitoring. Mitigation: Enforce TLS 1.2+ everywhere, use SFTP/SCP instead of FTP, SSH instead of Telnet, LDAPS/StartTLS for LDAP, SNMPv3, TLS for databases.

- *Disproof:* Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
- *Evidence:* high_confidence — [cisa-encryption](local://cisa-encryption); [nmap-ssl-enum](local://nmap-ssl-enum); [redis-tls](local://redis-tls)

**Missing security headers (CSP, HSTS, X-Frame-Options, Referrer-Policy, Permissions-Policy) increase client-side attack surface**

Missing security headers expose applications to: (1) No CSP: XSS impact amplified, inline scripts execute, (2) No HSTS: SSL stripping, MITM, (3) No X-Frame-Options: Clickjacking, (4) No Referrer-Policy: Sensitive URLs leaked in Referer, (5) No Permissions-Policy: Unrestricted browser features (camera, mic, geolocation), (6) No X-Content-Type-Options: MIME sniffing. Attackers: (1) Inject scripts bypassing weak/no CSP, (2) Frame target for clickjacking, (3) Strip TLS via HSTS absence, (4) Leak PII via Referer. Detection: securityheaders.com, observatory.mozilla.org, Burp Suite, custom header checks. Mitigation: Implement CSP with nonces/hashes, HSTS with preload, X-Frame-Options: DENY/SAMEORIGIN, Referrer-Policy: strict-origin-when-cross-origin, Permissions-Policy for needed features only.

- *Disproof:* Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
- *Evidence:* high_confidence — [csp-bypass-github](local://csp-bypass-github); [hackerone-header-findings](local://hackerone-header-findings); [mozilla-observatory](local://mozilla-observatory)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## False-positive rejection

_No verified fp_rule items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Reconnaissance signals, Validation, False-positive rejection, Known bypasses, Chaining, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
