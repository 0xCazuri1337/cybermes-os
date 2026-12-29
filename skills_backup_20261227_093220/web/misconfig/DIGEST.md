<!-- GENERATED from db/wks.db — do not edit -->
# Security Misconfiguration

> surface: `web` · CWE: 16 · OWASP: A05:2021
> maturity: **mature** — 57 items, 40 supported, 8 FP rules, 1 chains

A deployable default or an absent hardening control leaves a capability the design assumed was closed.

**Aliases:** misconfiguration, security headers, debug mode, default credentials

## Technique

- **Misconfigured reverse proxies or CDNs that exclude attacker-controlled headers from the cache key, such as a Host header whose port is unkeyed, allow web cache poisoning and cache-deception attacks that redirect or poison responses for all users.**  
  `high_confidence` · score 0.8445 · disproved by: If the proxy includes all attacker-influenced headers in the cache key and the backend deduplicates or validates them, the poisoning surface is closed. The attack also only succeeds when the application both reflects attacker input into a cacheable response and serves shared content to multiple users, so cache poisoning is not possible on personalized or non-cacheable pages.
  sources: <https://www.rfc-editor.org/rfc/rfc9111.html> · <https://portswigger.net/web-security/web-cache-poisoning/exploiting-implementation-flaws>
- **Default credentials, leftover sample applications, and skipped hardening turn a correctly written application into a vulnerable one even when the code is clean.**  
  `high_confidence` · score 0.8415 · disproved by: A hardened deployment with generic error pages, no default accounts, debug features disabled, sample applications removed, a minimal platform, and a repeatable automated hardening process is not vulnerable to this class. The risk is specifically the configuration that shipped, not the code.
  sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/index.html>
- **A permissive sudoers entry, a world-writable service unit, or an over-permissive file permission yields root without any kernel or software vulnerability.**  
  `high_confidence` · score 0.818 · disproved by: Refuted when the permission model forbids the escalation -- no unsafe sudoers entry, no writable unit or script the service runs, and no permissive capabilities -- leaving no configuration path to root.
  sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/06.%20Post-Exploitation/32.%20Linux%20Privilege%20Escalation/Linux%20Privilege%20Escalation.md> · <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/02.%20Getting%20Started.md>
- **1% of S3 buckets are effectively public (plateaued), 17% of orgs have IaC granting `s3:GetObject` to anyone, and 93% of K8s envs have an overprivileged service account (Orca 2025) — the misconfig is in code (IaC), not just console drift, so scanner-only checks on live buckets miss it.**  
  `supported` · score 0.7125 · disproved by: ** IaC scan shows no public grant and the live bucket returns 403 to unauthenticated probes; K8s service accounts are scoped and cannot escalate.
  sources: <https://orca.security/wp-content/uploads/2025/06/2025-State-of-Cloud-Security-Report-v2.pdf> · <https://www.datadoghq.com/blog/cloud-security-study-learnings-2025/>
- **38% of GCP-hosted assets vs 15% AWS / 27% Azure had at least one easily-exploitable vuln/misconfig (CyCognito, ~5M assets, May 2025) — provider defaults and customer configuration jointly determine exposure, so a finding must be reported per-provider, not as generic "cloud misconfig."**  
  `supported` · score 0.7125 · disproved by: ** The asset returns hardened-baseline responses (403/denied) across providers and no easily-exploitable probe succeeds.
  sources: <https://cloud.google.com/security/report/resources/cloud-threat-horizons-report-h2-2025> · <https://www.cycognito.com/news/press-releases/cycognito-report-reveals-1-in-3-easily-exploitable-vulnerabilities-found-on-cloud-assets.php>
- **: **  
  `supported` · score 0.6415
  sources: <https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html> · <https://cloud.google.com/storage/docs/access-control/public-access-prevention> · <https://github.com/initstring/cloud_enum> · <https://github.com/sa7mon/s3scanner> · <https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-configure>
- **: **  
  `supported` · score 0.6415
  sources: <https://docs.docker.com/engine/security/> · <https://book.hacktricks.xyz/linux-hardening/privilege-escalation/docker-security/docker-breakout-privilege-escalation> · <https://docs.docker.com/engine/security/protect-access/> · <https://github.com/docker/docker-bench-security> · <https://www.shodan.io/search?query=port%3A2375>
- **: **  
  `supported` · score 0.6415
  sources: <https://docs.docker.com/engine/security/> · <https://github.com/docker/docker-bench-security> · <https://nvd.nist.gov/vuln/detail/CVE-2019-5736> · <https://www.cisa.gov/sites/default/files/publications/container-security-guide_508.pdf> · <https://www.shodan.io/search?query=port:2375>
- **: **  
  `supported` · score 0.6415
  sources: <https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html> · <https://buckets.grayhatwarfare.com/> · <https://github.com/sa7mon/S3Scanner> · <https://www.capitalone.com/facts2019/> · <https://www.cisa.gov/sites/default/files/publications/cloud-security_508.pdf>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/Azure/Stormspotter> · <https://github.com/NetSPI/MicroBurst> · <https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-configure> · <https://learn.microsoft.com/en-us/azure/storage/common/storage-sas-overview#best-practices> · <https://www.cisa.gov/sites/default/files/publications/azure-security_508.pdf>
- **: **  
  `supported` · score 0.6165
  sources: <https://circleci.com/docs/security/> · <https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions> · <https://docs.gitlab.com/ee/user/application_security/secret_detection/> · <https://github.com/trufflesecurity/trufflehog> · <https://www.cisa.gov/sites/default/files/publications/cicd-security_508.pdf>
- **: **  
  `supported` · score 0.6165
  sources: <https://docs.github.com/en/actions/deployment/security-hardening-your-deployments/about-security-hardening-with-openid-connect> · <https://docs.github.com/en/actions/security-guides/encrypted-secrets> · <https://docs.gitlab.com/ee/ci/variables/> · <https://github.com/trufflesecurity/trufflehog> · <https://www.jenkins.io/doc/book/using/using-credentials/>
- **: **  
  `supported` · score 0.6165
  sources: <https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS/Errors/CORSWildcardWithCredentials> · <https://github.com/chenjj/CORScanner> · <https://hackerone.com/hacktivity?querystring=cors> · <https://owasp.org/www-project-testing-guide/v42/4-Web_Application_Security_Testing/11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing> · <https://portswigger.net/web-security/cors>
- **: **  
  `supported` · score 0.6165
  sources: <https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS/Errors/CORSWildcardOriginNotAllowed> · <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Vary> · <https://github.com/Tanmay-N/CORS-Scanner> · <https://portswigger.net/web-security/cors> · <https://www.w3.org/TR/cors/#access-control-allow-origin-response-header>
- **: **  
  `supported` · score 0.6165
  sources: <https://docs.spring.io/spring-boot/docs/current/reference/html/actuator.html#actuator.endpoints.security> · <https://github.com/praetorian-code/env-exposure> · <https://github.com/projectdiscovery/nuclei-templates/tree/main/http/exposures> · <https://portswigger.net/daily-blog/git-directory-exposure> · <https://www.cisa.gov/sites/default/files/publications/web-app-security_508.pdf>
- **: **  
  `supported` · score 0.6165
  sources: <https://defaultcred.net/> · <https://github.com/danielmiessler/SecLists/tree/master/Passwords/Default-Credentials> · <https://github.com/projectdiscovery/nuclei-templates/tree/main/http/default-logins> · <https://www.cisa.gov/sites/default/files/publications/default-passwords_508.pdf> · <https://www.us-cert.gov/ncas/alerts/TA16-288A>
- **: **  
  `supported` · score 0.6165
  sources: <https://cloud.google.com/storage/docs/public-access-prevention> · <https://cloud.google.com/storage/docs/uniform-bucket-level-access> · <https://cloudcustodian.io/docs/aws/resources/s3.html> · <https://github.com/nccgroup/ScoutSuite> · <https://www.cisa.gov/sites/default/files/publications/gcp-security_508.pdf>
- **: **  
  `supported` · score 0.6165
  sources: <https://cloud.google.com/iam/docs/policy-analyzer-overview> · <https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html> · <https://github.com/duo-labs/parliament> · <https://github.com/toniblyx/prowler> · <https://www.cisa.gov/sites/default/files/publications/cloud-iam_508.pdf>
- **: **  
  `supported` · score 0.6165
  sources: <https://etcd.io/docs/v3.5/op-guide/security/> · <https://github.com/aquasecurity/kube-hunter> · <https://github.com/kubernetes/kubernetes/issues/71411> · <https://kubernetes.io/docs/reference/access-authn-authz/authentication/#anonymous-requests> · <https://kubernetes.io/docs/reference/access-authn-authz/rbac/>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/FairwindsOps/rbac-tool> · <https://github.com/aquasecurity/kube-hunter> · <https://kubernetes.io/docs/reference/access-authn-authz/rbac/> · <https://www.cisa.gov/sites/default/files/publications/kubernetes-hardening-guidance_508.pdf> · <https://www.microsoft.com/en-us/security/blog/2021/04/01/kubernetes-threat-matrix/>
- **: **  
  `supported` · score 0.6165
  sources: <https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP> · <https://developer.mozilla.org/en-US/docs/Web/HTTP/Permissions_Policy> · <https://github.com/We5ter/CSP-Bypass> · <https://hackerone.com/hacktivity?querystring=security%20headers> · <https://hstspreload.org/> · <https://observatory.mozilla.org/> · <https://owasp.org/www-project-secure-headers/> · <https://securityheaders.com/>
- **: **  
  `supported` · score 0.6165
  sources: <https://nmap.org/nsedoc/scripts/ssl-enum-ciphers.html> · <https://redis.io/docs/latest/operate/oss_and_stack/management/security/encryption/> · <https://tools.ietf.org/html/rfc3414> · <https://www.cisa.gov/sites/default/files/publications/encryption_508.pdf> · <https://zeek.org/>

## Test

- **Security misconfiguration is proved by a test request that logs in with the default credential on an exposed admin endpoint and returns an authenticated session.**  
  `high_confidence` · score 1.0 · disproved by: Refuted when the probe request returns the same unauthenticated response as the baseline, or the default credential is rejected and a forced password change is required before any session is issued: no authenticated session means no default configuration finding.
  sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/> · <https://portswigger.net/web-security/information-disclosure>
- **A default configuration verbose error page is proved when a probe request that triggers a server error returns a stack trace absent from the benign baseline response.**  
  `high_confidence` · score 0.984 · disproved by: Refuted when the probe response returns a generic error page identical to the baseline with no stack frames or paths, or verbose output appears only in server logs the requester cannot see: no response disclosure means no verbose error finding.
  sources: <https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/> · <https://portswigger.net/web-security/information-disclosure>
- **A security misconfiguration is proven when default accounts with unchanged default passwords remain enabled on the application and accept those credentials.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the default credentials are rejected and the response matches the random-password control, so default accounts are disabled or their passwords changed The distinguishing check is the authentication result for the default credentials versus the authentication result for a random password of the same length If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/index.html>
- **IaC public-storage test: reviewing Terraform/CloudFormation for public ACL or bucket policy grants and confirming anonymous read access with a signed-out request proves public storage exposure.**  
  `high_confidence` · score 0.796 · disproved by: Refuted when anonymous request returns 403/404 and policy shows no public grant.
  sources: <https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/> · <https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html>

## Validation

- **Cloud storage misconfiguration validates only when an unauthenticated probe request to the bucket or object endpoint returns sensitive data the hardened baseline denies.**  
  `high_confidence` · score 0.984 · disproved by: Refuted when the probe request returns 403 for both object access and listing, matching the hardened baseline: authenticated-only access means the cloud permissions are not misconfigured.
  sources: <https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/> · <https://portswigger.net/web-security/information-disclosure>
- **A hardening validation confirms missing security configuration only when a redeployed environment built from the current configuration reproduces the exposed default install behavior.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when the rebuilt instance from the captured configuration behaves like the hardened baseline with no exposed endpoint, or the vulnerable behavior does not reproduce without the original code change: the defect is not the current configuration.
  sources: <https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/> · <https://portswigger.net/web-security/information-disclosure>
- **A security misconfiguration is proven when an application error returns a stack trace or other overly informative error message to the user instead of a generic failure.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when error responses are generic and identical across endpoints with no class names, paths, or stack frames, so error handling is not verbose The distinguishing check is the error response text for the triggered error versus a generic failure response from a hardened endpoint If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/index.html>
- **A workload misconfiguration finding must be proved by the effective runtime configuration, not by the manifest alone, because whether host namespaces are actually shared is what the control is stated to disallow.**  
  `high_confidence` · score 0.909 · disproved by: The finding holds when the effective spec sets the host-namespace flags or a privileged container context and that is what runs; it is void when the manifest requests it but a policy or admission controller rewrites the effective spec before it runs, in which case the observable configuration is compliant and the manifest alone proves nothing.
  sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>

## Fp Rule

- **A consumer device web interface reachable with no credential on a freshly imaged host is the documented factory default, not evidence that an attacker disabled authentication; the discriminator is whether the setup wizard ever prompts for a portal credential.**  
  `high_confidence` · score 0.893 · disproved by: The device's setup flow or provisioning record shows an administrator credential was previously configured and later removed, or the interface accepts a credential that no provisioning system ever issued, which makes the unauthenticated state a change rather than a default.
  sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2025-2163> · <https://www.helpnetsecurity.com/2025/02/24/misconfig-mapper-open-source-tool-uncover-security-misconfigurations/>
- **A workload running under the open-ended permissive security profile is not a defect on its own, because that profile is defined as entirely unrestricted and is intended for infrastructure workloads managed by trusted users; the report must identify what the openness actually exposes.**  
  `high_confidence` · score 0.863 · disproved by: It IS a finding when the permissive profile applies to a workload reachable by untrusted input, for example one exposed through an application API; it is NOT a finding when the workload is genuinely infrastructure managed by privileged trusted operators, in which case the permissive profile is the documented intent and reporting it is noise.
  sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>

## Evidence

- **A convincing observation for this class is: Adjacent behaviour that produces the same observable result: They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory.**  
  `high_confidence` · score 0.808 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (misconfig.fp_rule.auto.derived) states the full boundary.
  sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>

## Variant

- **The debug-diagnostic variant of misconfiguration leaves debugging features enabled in production, exposing diagnostic endpoints the hardened configuration disables.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when every diagnostic probe returns 404 or a generic page identical to the baseline, or the diagnostic content is also returned on the hardened configuration: no production-only diagnostic exposure means no debug variant.
  sources: <https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/> · <https://portswigger.net/web-security/information-disclosure>
- **The secure-by-default drift variant of misconfiguration occurs when a system shipped secure by default is later relaxed by a manual configuration change that re-exposes the admin interface.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when the drifted instance and the vendor default return identical responses for the admin endpoint, or the exposure reproduces on a fresh default install without any manual change: that is an insecure default at install, not drift.
  sources: <https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/> · <https://portswigger.net/web-security/information-disclosure>
- **A security misconfiguration variant is proven when a system that was secure by default drifts to an insecure configuration after manual setup, because the default was not enforced by the configuration process.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the manual setup steps leave every security-relevant setting at least as restrictive as the default, so setup does not undo the secure default The distinguishing check is the security-relevant settings after manual setup versus the settings in the default deployment baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html>
- **A misconfiguration variant ships with insecure defaults, so a fresh deployment exposes administrative or diagnostic functionality that only a manual configuration change would disable.**  
  `high_confidence` · score 0.888 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the default deployment denies the diagnostic endpoint and matches the hardened baseline, showing it is secure by default.
  sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html>

## Bypass

- **Partial hardening bypasses detection when one stack layer is locked down but a default configuration on another layer still exposes the same admin function.**  
  `high_confidence` · score 0.918 · disproved by: Refuted when all layers return the hardened baseline response to the same probe set, with no layer exposing admin data or listings: comprehensive hardening closes the bypass for this service.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html> · <https://portswigger.net/web-security/information-disclosure>
- **Mounting the container runtime control socket into an application container nullifies the rest of the hardening around it, because the socket grants the same authority as the daemon and the shared-directory primitive is reachable through it.**  
  `high_confidence` · score 0.879 · disproved by: It is a genuine bypass when the application process can reach the socket and issue provisioning calls, since that restores daemon-equivalent privilege; it is not when the socket is present but unreachable to the untrusted process, the runtime runs rootless, or a proxy mediates the API with its own authorisation — in those cases the daemon privilege is not actually delegated.
  sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/> · <https://raesene.github.io/blog/2016/03/06/The-Dangers-Of-Docker.sock/>

## Vulnerability

- **Security misconfiguration occurs at any stack layer (servers, frameworks, cloud storage, IaC) and yields vulnerabilities from default credentials, verbose errors, missing hardening, and over-permissive permissions.**  
  `high_confidence` · score 0.8965 · disproved by: If a baseline hardening standard is enforced and verified across all environments; if no default credentials remain; if debug endpoints and unnecessary features are removed; if security headers and TLS are set to secure values; and if misconfigured resources are caught by automated scanners before deployment, the risk is neutralized. A passing automated misconfiguration check across all layers disproves an exploitable configuration flaw.
  sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://owasp.github.io/DevSecOpsGuideline/2-Process/2-4-Test/2-4-5-Misconfiguration-Check/> · <https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/>

## False-positive rules

- **Hypothesis:** Every path on the API host returns an internal server error, therefore the service is misconfigured
  - **Invalidated by:** All paths return the same development fallback response regardless of the path. Nothing is being processed server-side, so there is no error condition to trigger
  - **Rule:** A uniform 500 across every path is an application-shell fallback, not a processing error. Probe paths that do not exist: if the response is identical, there is no handler running and nothing to exploit

- **Hypothesis:** Hosts return HTTP 000 and are therefore misconfigured
  - **Invalidated by:** The addresses are excluded by edge protection or geo policy from the testing egress. No service responded on the port from anywhere reachable, so there is no running service to be misconfigured
  - **Rule:** HTTP 000 means the connection never completed - it is an egress or edge-policy block, not a finding about the service. Record it as untested and re-probe from a different egress before making any claim

- **Hypothesis:** A verbose error page with a stack trace means the server is misconfigured
  - **Invalidated by:** one endpoint returned a trace but the other returned a generic error, and both traces were from the framework error page with no application paths
  - **Rule:** a stack trace is not a finding until it is shown to disclose application paths or internals beyond the framework default

- **Hypothesis:** An exposed admin console at a well-known path means the app is misconfigured
  - **Invalidated by:** the path returned a login page and default credentials were rejected, so the console is deployed but authenticated with changed credentials
  - **Rule:** a reachable admin console is not a finding until it is shown to be accessible with default or no credentials

- **Hypothesis:** A workload running under the open-ended permissive security profile is not a defect on its own, because that profile is defined as entirely unrestricted and is intended for infrastructure workloads managed by trusted users; the report must identify what the openness actually exposes.
  - **Invalidated by:** It IS a finding when the permissive profile applies to a workload reachable by untrusted input, for example one exposed through an application API; it is NOT a finding when the workload is genuinely infrastructure managed by privileged trusted operators, in which case the permissive profile is the documented intent and reporting it is noise.
  - **Rule:** A workload running under the open-ended permissive security profile is not a defect on its own, because that profile is defined as entirely unrestricted and is intended for infrastructure workloads managed by trusted users; the report must identify what the openness actually exposes.

- **Hypothesis:** A consumer device web interface reachable with no credential on a freshly imaged host is the documented factory default, not evidence that an attacker disabled authentication; the discriminator is whether the setup wizard ever prompts for a portal credential.
  - **Invalidated by:** The device's setup flow or provisioning record shows an administrator credential was previously configured and later removed, or the interface accepts a credential that no provisioning system ever issued, which makes the unauthenticated state a change rather than a default.
  - **Rule:** A consumer device web interface reachable with no credential on a freshly imaged host is the documented factory default, not evidence that an attacker disabled authentication; the discriminator is whether the setup wizard ever prompts for a portal credential.
