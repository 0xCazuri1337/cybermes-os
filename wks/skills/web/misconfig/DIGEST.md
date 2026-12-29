<!-- GENERATED from db/wks.db — do not edit -->
# Security Misconfiguration

> surface: `web` · CWE: 16 · OWASP: A05:2021
> maturity: **researching** — 30 items, 29 supported, 0 FP rules, 0 chains

A deployable default or an absent hardening control leaves a capability the design assumed was closed.

**Aliases:** misconfiguration, security headers, debug mode, default credentials

## Technique

- **Docker daemon exposed on TCP port 2375/2376 without TLS authentication allows full host compromise**  
  `high_confidence` · score 0.8875 · disproved by: Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
  sources: <https://docs.docker.com/engine/security/> · <https://github.com/docker/docker-bench-security> · <https://nvd.nist.gov/vuln/detail/CVE-2019-5736> · <https://www.cisa.gov/sites/default/files/publications/container-security-guide_508.pdf> · <https://www.shodan.io/search?query=port:2375> · <local://cisa-container-security> · <local://cve-2019-5736> · <local://docker-bench-security-github> · <local://docker-daemon-security> · <local://shodan-docker-exposure>
- **CORS misconfiguration (Access-Control-Allow-Origin: * with credentials, reflecting arbitrary origins) allows cross-origin data theft**  
  `high_confidence` · score 0.8815 · disproved by: Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
  sources: <local://corscanner-github> · <local://hackerone-cors-writeups> · <local://mdn-cors-security> · <local://owasp-cors-testing> · <local://portswigger-cors>
- **CORS misconfiguration (Access-Control-Allow-Origin: * with credentials, reflecting arbitrary origins) allows cross-origin data theft**  
  `high_confidence` · score 0.8815 · disproved by: Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
  sources: <https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS/Errors/CORSWildcardWithCredentials> · <https://github.com/chenjj/CORScanner> · <https://hackerone.com/hacktivity?querystring=cors> · <https://owasp.org/www-project-testing-guide/v42/4-Web_Application_Security_Testing/11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing> · <https://portswigger.net/web-security/cors> · <local://corscanner-github> · <local://hackerone-cors-writeups> · <local://mdn-cors-security> · <local://owasp-cors-testing> · <local://portswigger-cors>
- **Docker daemon exposed on TCP port 2375/2376 without TLS authentication allows full host compromise**  
  `high_confidence` · score 0.8625 · disproved by: Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
  sources: <local://cisa-container-security> · <local://cve-2019-5736> · <local://docker-bench-security-github> · <local://docker-daemon-security> · <local://shodan-docker-exposure>
- **AWS S3 buckets with public read/write permissions expose sensitive data and allow malware hosting**  
  `high_confidence` · score 0.8625 · disproved by: Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
  sources: <local://aws-s3-block-public-access> · <local://capitalone-s3-breach> · <local://cisa-cloud-security> · <local://grayhatwarfare-s3> · <local://s3scanner-github>
- **AWS S3 buckets with public read/write permissions expose sensitive data and allow malware hosting**  
  `high_confidence` · score 0.8625 · disproved by: Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
  sources: <https://buckets.grayhatwarfare.com/> · <https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html> · <https://github.com/sa7mon/S3Scanner> · <https://www.capitalone.com/facts2019/> · <https://www.cisa.gov/sites/default/files/publications/cloud-security_508.pdf> · <local://aws-s3-block-public-access> · <local://capitalone-s3-breach> · <local://cisa-cloud-security> · <local://grayhatwarfare-s3> · <local://s3scanner-github>
- **Docker daemon exposed: TCP port 2375/2376 without TLS, no authentication, container escape to host**  
  `high_confidence` · score 0.86 · disproved by: Docker TCP socket not exposed, unix socket only, TLS with client cert auth, firewall, Docker Bench passed
  sources: <https://docs.docker.com/engine/security/> · <https://book.hacktricks.xyz/linux-hardening/privilege-escalation/docker-security/docker-breakout-privilege-escalation> · <https://docs.docker.com/engine/security/protect-access/> · <https://github.com/docker/docker-bench-security> · <https://www.shodan.io/search?query=port%3A2375>
- **Azure Blob Storage containers with anonymous access expose sensitive data and allow unauthenticated uploads**  
  `high_confidence` · score 0.835 · disproved by: Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
  sources: <local://azure-anonymous-access> · <local://azure-sas-best-practices> · <local://cisa-azure-security> · <local://microburst-github> · <local://stormspotter-github>
- **Default/weak credentials on network devices, applications, databases, and IoT devices provide initial access**  
  `high_confidence` · score 0.835 · disproved by: Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
  sources: <local://cisa-default-passwords> · <local://defaultcred-net> · <local://mirai-botnet> · <local://nuclei-default-creds> · <local://seclists-default-creds>
- **Cloud IAM policies with excessive permissions (admin roles, wildcard actions, overly broad resources) enable lateral movement and privilege escalation**  
  `high_confidence` · score 0.835 · disproved by: Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
  sources: <local://aws-iam-access-analyzer> · <local://cisa-cloud-iam> · <local://gcp-policy-analyzer> · <local://parliament-github> · <local://prowler-github>
- **Kubernetes RBAC misconfigurations (cluster-admin to default SA, wildcard permissions) allow privilege escalation**  
  `high_confidence` · score 0.835 · disproved by: Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
  sources: <local://cisa-k8s-hardening> · <local://k8s-rbac-best-practices> · <local://kube-hunter-github> · <local://ms-k8s-threat-matrix> · <local://rbac-tool-github>
- **Azure Blob Storage containers with anonymous access expose sensitive data and allow unauthenticated uploads**  
  `high_confidence` · score 0.835 · disproved by: Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
  sources: <https://github.com/Azure/Stormspotter> · <https://github.com/NetSPI/MicroBurst> · <https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-configure> · <https://learn.microsoft.com/en-us/azure/storage/common/storage-sas-overview#best-practices> · <https://www.cisa.gov/sites/default/files/publications/azure-security_508.pdf> · <local://azure-anonymous-access> · <local://azure-sas-best-practices> · <local://cisa-azure-security> · <local://microburst-github> · <local://stormspotter-github>
- **CI/CD secrets exposure: GitHub Actions, GitLab CI, Jenkins, Azure DevOps, CircleCI secrets in logs, artifacts, env vars**  
  `high_confidence` · score 0.835 · disproved by: Secrets masked in logs, OIDC federation used, short-lived tokens, secret scanning active, least privilege service accounts
  sources: <https://docs.github.com/en/actions/deployment/security-hardening-your-deployments/about-security-hardening-with-openid-connect> · <https://docs.github.com/en/actions/security-guides/encrypted-secrets> · <https://docs.gitlab.com/ee/ci/variables/> · <https://github.com/trufflesecurity/trufflehog> · <https://www.jenkins.io/doc/book/using/using-credentials/>
- **Cloud storage public access misconfiguration: S3 buckets, Azure Blob, GCS buckets with public read/write/list**  
  `high_confidence` · score 0.835 · disproved by: S3 Block Public Access enabled, Azure allowBlobPublicAccess=false, GCS uniform bucket-level access enforced, monitoring active
  sources: <https://cloud.google.com/storage/docs/access-control/public-access-prevention> · <https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html> · <https://github.com/initstring/cloud_enum> · <https://github.com/sa7mon/s3scanner> · <https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-configure>
- **Default/weak credentials on network devices, applications, databases, and IoT devices provide initial access**  
  `high_confidence` · score 0.835 · disproved by: Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
  sources: <https://defaultcred.net/> · <https://github.com/danielmiessler/SecLists/tree/master/Passwords/Default-Credentials> · <https://github.com/projectdiscovery/nuclei-templates/tree/main/http/default-logins> · <https://www.cisa.gov/sites/default/files/publications/default-passwords_508.pdf> · <https://www.us-cert.gov/ncas/alerts/TA16-288A> · <local://cisa-default-passwords> · <local://defaultcred-net> · <local://mirai-botnet> · <local://nuclei-default-creds> · <local://seclists-default-creds>
- **Cloud IAM policies with excessive permissions (admin roles, wildcard actions, overly broad resources) enable lateral movement and privilege escalation**  
  `high_confidence` · score 0.835 · disproved by: Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
  sources: <https://cloud.google.com/iam/docs/policy-analyzer-overview> · <https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html> · <https://github.com/duo-labs/parliament> · <https://github.com/toniblyx/prowler> · <https://www.cisa.gov/sites/default/files/publications/cloud-iam_508.pdf> · <local://aws-iam-access-analyzer> · <local://cisa-cloud-iam> · <local://gcp-policy-analyzer> · <local://parliament-github> · <local://prowler-github>
- **Kubernetes API server exposed: anonymous access, weak RBAC, default service account tokens, etcd exposure**  
  `high_confidence` · score 0.835 · disproved by: Private cluster, anonymous auth disabled, RBAC least privilege, network policies, etcd auth/TLS, audit logging
  sources: <https://etcd.io/docs/v3.5/op-guide/security/> · <https://github.com/aquasecurity/kube-hunter> · <https://github.com/kubernetes/kubernetes/issues/71411> · <https://kubernetes.io/docs/reference/access-authn-authz/authentication/#anonymous-requests> · <https://kubernetes.io/docs/reference/access-authn-authz/rbac/>
- **Kubernetes RBAC misconfigurations (cluster-admin to default SA, wildcard permissions) allow privilege escalation**  
  `high_confidence` · score 0.835 · disproved by: Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
  sources: <https://github.com/FairwindsOps/rbac-tool> · <https://github.com/aquasecurity/kube-hunter> · <https://kubernetes.io/docs/reference/access-authn-authz/rbac/> · <https://www.cisa.gov/sites/default/files/publications/kubernetes-hardening-guidance_508.pdf> · <https://www.microsoft.com/en-us/security/blog/2021/04/01/kubernetes-threat-matrix/> · <local://cisa-k8s-hardening> · <local://k8s-rbac-best-practices> · <local://kube-hunter-github> · <local://ms-k8s-threat-matrix> · <local://rbac-tool-github>
- **CI/CD pipelines (GitHub Actions, GitLab CI, Jenkins, CircleCI) with secrets in logs, env vars, or artifacts leak credentials**  
  `high_confidence` · score 0.8265 · disproved by: Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
  sources: <local://circleci-security> · <local://cisa-cicd-security> · <local://github-actions-security> · <local://gitlab-secret-detection> · <local://trufflehog-github>
- **Debug endpoints (/actuator, /debug, /trace, /health, /metrics, .git/, .env, swagger-ui) exposed in production leak sensitive information**  
  `high_confidence` · score 0.8265 · disproved by: Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
  sources: <local://cisa-webapp-security> · <local://env-exposure-github> · <local://nuclei-debug-templates> · <local://portswigger-git-exposure> · <local://springboot-actuator-security>
- **CI/CD pipelines (GitHub Actions, GitLab CI, Jenkins, CircleCI) with secrets in logs, env vars, or artifacts leak credentials**  
  `high_confidence` · score 0.8265 · disproved by: Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
  sources: <https://circleci.com/docs/security/> · <https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions> · <https://docs.gitlab.com/ee/user/application_security/secret_detection/> · <https://github.com/trufflesecurity/trufflehog> · <https://www.cisa.gov/sites/default/files/publications/cicd-security_508.pdf> · <local://circleci-security> · <local://cisa-cicd-security> · <local://github-actions-security> · <local://gitlab-secret-detection> · <local://trufflehog-github>
- **CORS misconfiguration: wildcard origin with credentials, null origin, subdomain bypass, preflight caching**  
  `high_confidence` · score 0.8265 · disproved by: Exact origin allowlist, no wildcards with credentials, Origin header validated, short Max-Age, Vary: Origin set
  sources: <https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS/Errors/CORSWildcardOriginNotAllowed> · <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Vary> · <https://github.com/Tanmay-N/CORS-Scanner> · <https://portswigger.net/web-security/cors> · <https://www.w3.org/TR/cors/#access-control-allow-origin-response-header>
- **Debug endpoints (/actuator, /debug, /trace, /health, /metrics, .git/, .env, swagger-ui) exposed in production leak sensitive information**  
  `high_confidence` · score 0.8265 · disproved by: Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
  sources: <https://docs.spring.io/spring-boot/docs/current/reference/html/actuator.html#actuator.endpoints.security> · <https://github.com/praetorian-code/env-exposure> · <https://github.com/projectdiscovery/nuclei-templates/tree/main/http/exposures> · <https://portswigger.net/daily-blog/git-directory-exposure> · <https://www.cisa.gov/sites/default/files/publications/web-app-security_508.pdf> · <local://cisa-webapp-security> · <local://env-exposure-github> · <local://nuclei-debug-templates> · <local://portswigger-git-exposure> · <local://springboot-actuator-security>
- **Missing security headers: CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy**  
  `high_confidence` · score 0.8265 · disproved by: CSP with nonce/hash, HSTS preload, X-Frame-Options, X-Content-Type-Options: nosniff, Referrer-Policy, Permissions-Policy all implemented
  sources: <https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP> · <https://developer.mozilla.org/en-US/docs/Web/HTTP/Permissions_Policy> · <https://github.com/We5ter/CSP-Bypass> · <https://hackerone.com/hacktivity?querystring=security%20headers> · <https://hstspreload.org/> · <https://observatory.mozilla.org/> · <https://owasp.org/www-project-secure-headers/> · <https://securityheaders.com/> · <local://csp-bypass-github> · <local://hackerone-header-findings> · <local://mozilla-observatory> · <local://owasp-secure-headers> · <local://securityheaders-com>
- **Google Cloud Storage buckets with allUsers/allAuthenticatedUsers permissions expose data globally**  
  `high_confidence` · score 0.799 · disproved by: Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
  sources: <local://cisa-gcp-security> · <local://cloud-custodian-gcs> · <local://gcs-public-access-prevention> · <local://gcs-uniform-bucket-access> · <local://scoutsuite-github>
- **Google Cloud Storage buckets with allUsers/allAuthenticatedUsers permissions expose data globally**  
  `high_confidence` · score 0.799 · disproved by: Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
  sources: <https://cloud.google.com/storage/docs/public-access-prevention> · <https://cloud.google.com/storage/docs/uniform-bucket-level-access> · <https://cloudcustodian.io/docs/aws/resources/s3.html> · <https://github.com/nccgroup/ScoutSuite> · <https://www.cisa.gov/sites/default/files/publications/gcp-security_508.pdf> · <local://cisa-gcp-security> · <local://cloud-custodian-gcs> · <local://gcs-public-access-prevention> · <local://gcs-uniform-bucket-access> · <local://scoutsuite-github>
- **Unencrypted services (HTTP, FTP, Telnet, LDAP, SNMP v1/v2c, Redis, MongoDB, Elasticsearch) allow credential sniffing and MITM**  
  `high_confidence` · score 0.799 · disproved by: Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
  sources: <https://nmap.org/nsedoc/scripts/ssl-enum-ciphers.html> · <https://redis.io/docs/latest/operate/oss_and_stack/management/security/encryption/> · <https://tools.ietf.org/html/rfc3414> · <https://www.cisa.gov/sites/default/files/publications/encryption_508.pdf> · <https://zeek.org/> · <local://cisa-encryption> · <local://nmap-ssl-enum> · <local://redis-tls> · <local://snmpv3-rfc> · <local://zeek-network-monitoring>
- **Unencrypted services (HTTP, FTP, Telnet, LDAP, SNMP v1/v2c, Redis, MongoDB, Elasticsearch) allow credential sniffing and MITM**  
  `high_confidence` · score 0.799 · disproved by: Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
  sources: <local://cisa-encryption> · <local://nmap-ssl-enum> · <local://redis-tls> · <local://snmpv3-rfc> · <local://zeek-network-monitoring>
- **Missing security headers (CSP, HSTS, X-Frame-Options, Referrer-Policy, Permissions-Policy) increase client-side attack surface**  
  `high_confidence` · score 0.7905 · disproved by: Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
  sources: <local://csp-bypass-github> · <local://hackerone-header-findings> · <local://mozilla-observatory> · <local://owasp-secure-headers> · <local://securityheaders-com>

## Known gaps

Not yet satisfied: `fp_rules`, `chain`, `skill`
