# Methodology — Security Misconfiguration

> Derived from 40 verified items. Regenerate with `python -m wks.methodgen --class misconfig --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** A deployable default or an absent hardening control leaves a capability the design assumed was closed.

**References.** CWE-16 · A05:2021

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Misconfigured reverse proxies or CDNs that exclude attacker-controlled headers from the cache key, such as a Host header whose port is unkeyed, allow web cache poisoning and cache-deception attacks that redirect or poison responses for all users.**

Some caching systems parse headers and exclude the port from the cache key; when the Host header is dynamically used to generate a redirect URL, an attacker can add an arbitrary port to the request and redirect all users who browse the home page to a dud port, effectively taking the page down until the cache expires. The same unkeyed-header class applies to any header that the caching layer omits from the cache key, enabling web cache poisoning and deception with popular HTTP servers and CDNs under their default configurations. This is explicitly a configuration problem: the cache key must include every header that the application or a proxy reflects into a cacheable response.

- *Disproof:* If the proxy includes all attacker-influenced headers in the cache key and the backend deduplicates or validates them, the poisoning surface is closed. The attack also only succeeds when the application both reflects attacker input into a cacheable response and serves shared content to multiple users, so cache poisoning is not possible on personalized or non-cacheable pages.
- *Evidence:* high_confidence — [portswigger.net](https://portswigger.net/web-security/web-cache-poisoning/exploiting-implementation-flaws); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc9111.html)

**Default credentials, leftover sample applications, and skipped hardening turn a correctly written application into a vulnerable one even when the code is clean.**

Security misconfiguration is a deployment bug, not a code defect: the same application code can ship with its development configuration (verbose errors, debug console, default credentials, enabled features, directory listing) when the hardening process is skipped, and configuration drifts over time, because a setting that was correct at launch is loosened during an incident and never tightened again. The application may be vulnerable when the stack lacks appropriate hardening, default accounts and their passwords remain enabled and unchanged, error handling reveals stack traces, the security settings in application servers, frameworks, libraries and databases are not set to secure values, the server sends no security headers or directives, or the software is out of date. Without a repeatable, automated configuration process, systems are at a higher risk.

- *Disproof:* A hardened deployment with generic error pages, no default accounts, debug features disabled, sample applications removed, a minimal platform, and a repeatable automated hardening process is not vulnerable to this class. The risk is specifically the configuration that shipped, not the code.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/16.html); [top10.owasp.org](https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/index.html)

**A permissive sudoers entry, a world-writable service unit, or an over-permissive file permission yields root without any kernel or software vulnerability.**

In practice on HTB this shows up as: | `curl http://SERVER_IP:PORT/shell.php?cmd=id` | Execute a command on an uploaded webshell |
| **Privilege Escalation** |  |
| `./linpeas.sh` | Run `linpeas` script to enumerate remote server |
| `sudo -l` | List available `sudo` privileges |
| `sudo -u user /bin/echo Hello World!` | Run a command with `sudo` |

Write-up provenance: ajcriado/htb-writeups :: Academy/CPTS/Content Summary/02. Getting Started.md (929 words, classified network).

- *Disproof:* Refuted when the permission model forbids the escalation -- no unsafe sudoers entry, no writable unit or script the service runs, and no permissive capabilities -- leaving no configuration path to root.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/16.html); [raw.githubusercontent.com](https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/02.%20Getting%20Started.md)

**1% of S3 buckets are effectively public (plateaued), 17% of orgs have IaC granting `s3:GetObject` to anyone, and 93% of K8s envs have an overprivileged service account (Orca 2025) — the misconfig is in code (IaC), not just console drift, so scanner-only checks on live buckets miss it.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: MC-2 Public storage via IaC + K8s overprivilege (2025)

- *Disproof:* ** IaC scan shows no public grant and the live bucket returns 403 to unauthenticated probes; K8s service accounts are scoped and cannot escalate.
- *Evidence:* supported — [orca.security](https://orca.security/wp-content/uploads/2025/06/2025-State-of-Cloud-Security-Report-v2.pdf); [www.datadoghq.com](https://www.datadoghq.com/blog/cloud-security-study-learnings-2025/)

**38% of GCP-hosted assets vs 15% AWS / 27% Azure had at least one easily-exploitable vuln/misconfig (CyCognito, ~5M assets, May 2025) — provider defaults and customer configuration jointly determine exposure, so a finding must be reported per-provider, not as generic "cloud misconfig."**

2026 web-improve research (A2A/OpenCode cross-checked). Title: MC-3 Cloud provider disparity in easily-exploitable misconfig (2025)

- *Disproof:* ** The asset returns hardened-baseline responses (403/denied) across providers and no easily-exploitable probe succeeds.
- *Evidence:* supported — [cloud.google.com](https://cloud.google.com/security/report/resources/cloud-threat-horizons-report-h2-2025); [www.cycognito.com](https://www.cycognito.com/news/press-releases/cycognito-report-reveals-1-in-3-easily-exploitable-vulnerabilities-found-on-cloud-assets.php)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [cloud.google.com](https://cloud.google.com/storage/docs/access-control/public-access-prevention); [docs.aws.amazon.com](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html); [github.com](https://github.com/initstring/cloud_enum)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [book.hacktricks.xyz](https://book.hacktricks.xyz/linux-hardening/privilege-escalation/docker-security/docker-breakout-privilege-escalation); [docs.docker.com](https://docs.docker.com/engine/security/); [github.com](https://github.com/docker/docker-bench-security)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [cisa.gov](https://www.cisa.gov/sites/default/files/publications/container-security-guide_508.pdf); [docs.docker.com](https://docs.docker.com/engine/security/); [github.com](https://github.com/docker/docker-bench-security)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [buckets.grayhatwarfare.com](https://buckets.grayhatwarfare.com/); [capitalone.com](https://www.capitalone.com/facts2019/); [cisa.gov](https://www.cisa.gov/sites/default/files/publications/cloud-security_508.pdf)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [cisa.gov](https://www.cisa.gov/sites/default/files/publications/azure-security_508.pdf); [github.com](https://github.com/NetSPI/MicroBurst); [learn.microsoft.com](https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-configure)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [circleci.com](https://circleci.com/docs/security/); [cisa.gov](https://www.cisa.gov/sites/default/files/publications/cicd-security_508.pdf); [docs.github.com](https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [docs.github.com](https://docs.github.com/en/actions/security-guides/encrypted-secrets); [docs.gitlab.com](https://docs.gitlab.com/ee/ci/variables/); [github.com](https://github.com/trufflesecurity/trufflehog)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [developer.mozilla.org](https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS/Errors/CORSWildcardWithCredentials); [github.com](https://github.com/chenjj/CORScanner); [hackerone.com](https://hackerone.com/hacktivity?querystring=cors)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [developer.mozilla.org](https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS/Errors/CORSWildcardOriginNotAllowed); [github.com](https://github.com/Tanmay-N/CORS-Scanner); [portswigger.net](https://portswigger.net/web-security/cors)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [cisa.gov](https://www.cisa.gov/sites/default/files/publications/web-app-security_508.pdf); [docs.spring.io](https://docs.spring.io/spring-boot/docs/current/reference/html/actuator.html#actuator.endpoints.security); [github.com](https://github.com/projectdiscovery/nuclei-templates/tree/main/http/exposures)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [cisa.gov](https://www.cisa.gov/sites/default/files/publications/default-passwords_508.pdf); [defaultcred.net](https://defaultcred.net/); [github.com](https://github.com/danielmiessler/SecLists/tree/master/Passwords/Default-Credentials)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [cisa.gov](https://www.cisa.gov/sites/default/files/publications/gcp-security_508.pdf); [cloud.google.com](https://cloud.google.com/storage/docs/public-access-prevention); [cloudcustodian.io](https://cloudcustodian.io/docs/aws/resources/s3.html)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [cisa.gov](https://www.cisa.gov/sites/default/files/publications/cloud-iam_508.pdf); [cloud.google.com](https://cloud.google.com/iam/docs/policy-analyzer-overview); [docs.aws.amazon.com](https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [etcd.io](https://etcd.io/docs/v3.5/op-guide/security/); [github.com](https://github.com/aquasecurity/kube-hunter); [kubernetes.io](https://kubernetes.io/docs/reference/access-authn-authz/authentication/#anonymous-requests)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [cisa.gov](https://www.cisa.gov/sites/default/files/publications/kubernetes-hardening-guidance_508.pdf); [github.com](https://github.com/aquasecurity/kube-hunter); [kubernetes.io](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [developer.mozilla.org](https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP); [github.com](https://github.com/We5ter/CSP-Bypass); [hackerone.com](https://hackerone.com/hacktivity?querystring=security%20headers)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [cisa.gov](https://www.cisa.gov/sites/default/files/publications/encryption_508.pdf); [nmap.org](https://nmap.org/nsedoc/scripts/ssl-enum-ciphers.html); [redis.io](https://redis.io/docs/latest/operate/oss_and_stack/management/security/encryption/)

## 2. Validation

_How to prove the finding rather than infer it. A technique that cannot be validated must not be reported._

**Cloud storage misconfiguration validates only when an unauthenticated probe request to the bucket or object endpoint returns sensitive data the hardened baseline denies.**

Validation procedure: replay a baseline request for a known-private object and a probe request for the candidate cloud storage endpoint, then compare the response access controls. The finding validates only if the probe returns the object bytes or a listing without credentials while the baseline is denied, proving default sharing permissions are open. Test both direct object access and bucket listing, and repeat after rotating the probe to a second object. This validation uses request, response, header, parameter, payload, endpoint, probe, compare, replay, and baseline.

- *Disproof:* Refuted when the probe request returns 403 for both object access and listing, matching the hardened baseline: authenticated-only access means the cloud permissions are not misconfigured.
- *Evidence:* high_confidence — [owasp.org](https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/); [portswigger.net](https://portswigger.net/web-security/information-disclosure)

**A hardening validation confirms missing security configuration only when a redeployed environment built from the current configuration reproduces the exposed default install behavior.**

Validation procedure: capture the effective configuration of the exposed service, rebuild a clean instance from that same configuration, and compare the response behavior of both instances against a hardened baseline. The validation confirms security misconfiguration when the rebuilt instance reproduces the vulnerable response without any code change, proving the defect lives in configuration rather than source. Document which stack layer carries the defect and which hardening step removes it. This validation uses request, response, header, parameter, payload, endpoint, probe, compare, baseline, and verify.

- *Disproof:* Refuted when the rebuilt instance from the captured configuration behaves like the hardened baseline with no exposed endpoint, or the vulnerable behavior does not reproduce without the original code change: the defect is not the current configuration.
- *Evidence:* high_confidence — [owasp.org](https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/); [portswigger.net](https://portswigger.net/web-security/information-disclosure)

**A security misconfiguration is proven when an application error returns a stack trace or other overly informative error message to the user instead of a generic failure.**

Verbose errors are a measurable misconfiguration because the information disclosed can be read directly from the response. Test procedure: trigger an application error with an invalid parameter and record the error response as the baseline, then trigger the same class of error through a different endpoint and compare the verbosity of the two responses. Note whether class names, file paths, or stack frames appear in either response. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

- *Disproof:* Refuted when error responses are generic and identical across endpoints with no class names, paths, or stack frames, so error handling is not verbose The distinguishing check is the error response text for the triggered error versus a generic failure response from a hardened endpoint If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/16.html); [top10.owasp.org](https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/index.html)

**A workload misconfiguration finding must be proved by the effective runtime configuration, not by the manifest alone, because whether host namespaces are actually shared is what the control is stated to disallow.**

Mechanism: A workload misconfiguration finding must be proved by the effective runtime configuration, not by the manifest alone, because whether host namespaces are actually shared is what the control is stated to disallow. How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The finding holds when the effective spec sets the host-namespace flags or a privileged container context and that is what runs; it is void when the manifest requests it but a policy or admission controller rewrites the effective spec before it runs, in which case the observable configuration is compliant and the manifest alone proves nothing.

- *Disproof:* The finding holds when the effective spec sets the host-namespace flags or a privileged container context and that is what runs; it is void when the manifest requests it but a policy or admission controller rewrites the effective spec before it runs, in which case the observable configuration is compliant and the manifest alone proves nothing.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/16.html); [docs.docker.com](https://docs.docker.com/engine/security/); [kubernetes.io](https://kubernetes.io/docs/concepts/security/pod-security-standards/)

## 3. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**A consumer device web interface reachable with no credential on a freshly imaged host is the documented factory default, not evidence that an attacker disabled authentication; the discriminator is whether the setup wizard ever prompts for a portal credential.**

The observation is an unauthenticated administrative interface on a device in the field, which is usually filed as authentication removed or a backdoor web shell installed. On a large class of consumer and SOHO devices it is simply the shipping behaviour: notably missing from the initial setup wizard is any sort of web portal username and login, and there is also no subsequent window requiring these to be set, so the router will fully function and will login anyone on the local network who can talk to it on the LAN side, giving them full administrative access. The setting of a web portal password requires extra configuration in an Administration tab and no warning is ever given to the owners. That means an asset-management or vulnerability scan that reports 'no authentication on admin interface' on such a device is reporting the default, not a change in state. Scanner output is even weaker evidence here than usual, because template-based tools run a lighter detection mode that only verifies the presence of services without conducting deeper security assessments, so a hit may mean only that an endpoint answered. The distinguishing test is provenance: check the device's setup flow and provisioning record for whether a portal credential was ever requested. If the wizard never asked, the finding is an inventory and hardening item (change the default, restrict LAN reachability), not an incident.

- *Disproof:* The device's setup flow or provisioning record shows an administrator credential was previously configured and later removed, or the interface accepts a credential that no provisioning system ever issued, which makes the unauthenticated state a change rather than a default.
- *Evidence:* high_confidence — [helpnetsecurity.com](https://www.helpnetsecurity.com/2025/02/24/misconfig-mapper-open-source-tool-uncover-security-misconfigurations/); [talosintelligence.com](https://www.talosintelligence.com/vulnerability_reports/TALOS-2025-2163)

**A workload running under the open-ended permissive security profile is not a defect on its own, because that profile is defined as entirely unrestricted and is intended for infrastructure workloads managed by trusted users; the report must identify what the openness actually exposes.**

Mechanism: A workload running under the open-ended permissive security profile is not a defect on its own, because that profile is defined as entirely unrestricted and is intended for infrastructure workloads managed by trusted users; the report must identify what the openness actually exposes. How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It IS a finding when the permissive profile applies to a workload reachable by untrusted input, for example one exposed through an application API; it is NOT a finding when the workload is genuinely infrastructure managed by privileged trusted operators, in which case the permissive profile is the documented intent and reporting it is noise.

- *Disproof:* It IS a finding when the permissive profile applies to a workload reachable by untrusted input, for example one exposed through an application API; it is NOT a finding when the workload is genuinely infrastructure managed by privileged trusted operators, in which case the permissive profile is the documented intent and reporting it is noise.
- *Evidence:* high_confidence — [docs.docker.com](https://docs.docker.com/engine/security/); [kubernetes.io](https://kubernetes.io/docs/concepts/security/pod-security-standards/)

## 4. Known bypasses

_Filters and controls that have defeated the techniques above. Treat these as the reason a naive test fails, not as proof of safety._

**Partial hardening bypasses detection when one stack layer is locked down but a default configuration on another layer still exposes the same admin function.**

Bypass procedure: when a review hardens the application layer and reports the service clean, replay probes at each stack layer independently: web server, framework, and cloud storage. Compare each layer response against the documented secure default baseline. The bypass is proved when a lower layer such as permissive cloud permissions or a default web-server directory listing still returns attacker data after the application layer is hardened. This bypass uses request, response, header, parameter, payload, endpoint, probe, compare, differential, and baseline.

- *Disproof:* Refuted when all layers return the hardened baseline response to the same probe set, with no layer exposing admin data or listings: comprehensive hardening closes the bypass for this service.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html); [portswigger.net](https://portswigger.net/web-security/information-disclosure)

**Mounting the container runtime control socket into an application container nullifies the rest of the hardening around it, because the socket grants the same authority as the daemon and the shared-directory primitive is reachable through it.**

Mechanism: Mounting the container runtime control socket into an application container nullifies the rest of the hardening around it, because the socket grants the same authority as the daemon and the shared-directory primitive is reachable through it. How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It is a genuine bypass when the application process can reach the socket and issue provisioning calls, since that restores daemon-equivalent privilege; it is not when the socket is present but unreachable to the untrusted process, the runtime runs rootless, or a proxy mediates the API with its own authorisation — in those cases the daemon privilege is not actually delegated.

- *Disproof:* It is a genuine bypass when the application process can reach the socket and issue provisioning calls, since that restores daemon-equivalent privilege; it is not when the socket is present but unreachable to the untrusted process, the runtime runs rootless, or a proxy mediates the API with its own authorisation — in those cases the daemon privilege is not actually delegated.
- *Evidence:* high_confidence — [docs.docker.com](https://docs.docker.com/engine/security/); [kubernetes.io](https://kubernetes.io/docs/concepts/security/pod-security-standards/); [raesene.github.io](https://raesene.github.io/blog/2016/03/06/The-Dangers-Of-Docker.sock/)

## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Reconnaissance signals, Chaining, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
