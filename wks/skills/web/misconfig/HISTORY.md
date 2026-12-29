# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 57 (supported 23), FP rules 8, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-05 20:48 — 20 diff lines
- items: 57 (supported 29), FP rules 8, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 57 items, 23 supported, 8 FP rules, 1 chains
+> evidence: 57 items, 29 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
@@ -31,6 +31,8 @@
 - 38% of GCP-hosted assets vs 15% AWS / 27% Azure had at least one easily-exploitable vuln/misconfig (CyCognito, ~5M assets, May 2025) — provider defaults and customer configuration jointly determine exposure, so a finding must be reported per-provider, not as generic "cloud misconfig."  _(merged 1 duplicate row(s))_
   - **Disproof:** ** The asset returns hardened-baseline responses (403/denied) across providers and no easily-exploitable probe succeeds.
   - Sources: <https://cloud.google.com/security/report/resources/cloud-threat-horizons-report-h2-2025> · <https://www.cycognito.com/news/press-releases/cycognito-report-reveals-1-in-3-easily-exploitable-vulnerabilities-found-on-cloud-assets.php>
+- :  _(merged 6 duplicate row(s))_
+  - Sources: <https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html> · <https://cloud.google.com/storage/docs/access-control/public-access-prevention> · <https://github.com/initstring/cloud_enum>
 - A permissive sudoers entry, a world-writable service unit, or an over-permissive file permission yields root without any kernel or software vulnerability.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the permission model forbids the escalation -- no unsafe sudoers entry, no writable unit or script the service runs, and no permissive capabilities -- leaving no configuration path to root.
   - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/06.%20Post-Exploitation/32.%20Linux%20Privilege%20Escalation/Linux%20Privilege%20Escalation.md> · <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/02.%20Getting%20Started.md>
```

## 2026-12-05 21:46 — 136 diff lines
- items: 6 (supported 3), FP rules 0, chains 0, state researching
- still missing: items, supported_items, fp_rules, chain, skill

```diff
--- misconfig@current
+++ misconfig@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 57 items, 29 supported, 8 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 6 items, 3 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, supported_items, fp_rules, chain, skill
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
 
@@ -25,113 +25,15 @@
 
 ## Techniques (what to change)
 
-- 1% of S3 buckets are effectively public (plateaued), 17% of orgs have IaC granting `s3:GetObject` to anyone, and 93% of K8s envs have an overprivileged service account (Orca 2025) — the misconfig is in code (IaC), not just console drift, so scanner-only checks on live buckets miss it.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** IaC scan shows no public grant and the live bucket returns 403 to unauthenticated probes; K8s service accounts are scoped and cannot escalate.
-  - Sources: <https://orca.security/wp-content/uploads/2025/06/2025-State-of-Cloud-Security-Report-v2.pdf> · <https://www.datadoghq.com/blog/cloud-security-study-learnings-2025/>
-- 38% of GCP-hosted assets vs 15% AWS / 27% Azure had at least one easily-exploitable vuln/misconfig (CyCognito, ~5M assets, May 2025) — provider defaults and customer configuration jointly determine exposure, so a finding must be reported per-provider, not as generic "cloud misconfig."  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** The asset returns hardened-baseline responses (403/denied) across providers and no easily-exploitable probe succeeds.
-  - Sources: <https://cloud.google.com/security/report/resources/cloud-threat-horizons-report-h2-2025> · <https://www.cycognito.com/news/press-releases/cycognito-report-reveals-1-in-3-easily-exploitable-vulnerabilities-found-on-cloud-assets.php>
-- :  _(merged 6 duplicate row(s))_
-  - Sources: <https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html> · <https://cloud.google.com/storage/docs/access-control/public-access-prevention> · <https://github.com/initstring/cloud_enum>
-- A permissive sudoers entry, a world-writable service unit, or an over-permissive file permission yields root without any kernel or software vulnerability.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the permission model forbids the escalation -- no unsafe sudoers entry, no writable unit or script the service runs, and no permissive capabilities -- leaving no configuration path to root.
-  - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/06.%20Post-Exploitation/32.%20Linux%20Privilege%20Escalation/Linux%20Privilege%20Escalation.md> · <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/02.%20Getting%20Started.md>
-- Default credentials, leftover sample applications, and skipped hardening turn a correctly written application into a vulnerable one even when the code is clean.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A hardened deployment with generic error pages, no default accounts, debug features disabled, sample applications removed, a minimal platform, and a repeatable automated hardening process is not vulnerable to this class. The risk is specifically the configuration that shipped, not the code.
-  - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/index.html>
-- Misconfigured reverse proxies or CDNs that exclude attacker-controlled headers from the cache key, such as a Host header whose port is unkeyed, allow web cache poisoning and cache-deception attacks that redirect or poison responses for all users.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the proxy includes all attacker-influenced headers in the cache key and the backend deduplicates or validates them, the poisoning surface is closed. The attack also only succeeds when the application both reflects attacker input into a cacheable response and serves shared content to multiple users, so cache poisoning is not possible on personalized or non-cacheable pages.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc9111.html> · <https://portswigger.net/web-security/web-cache-poisoning/exploiting-implementation-flaws>
-
-## Tests
-
-- A default configuration verbose error page is proved when a probe request that triggers a server error returns a stack trace absent from the benign baseline response.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the probe response returns a generic error page identical to the baseline with no stack frames or paths, or verbose output appears only in server logs the requester cannot see: no response disclosure means no verbose error finding.
-  - Sources: <https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/> · <https://portswigger.net/web-security/information-disclosure>
-- A security misconfiguration is proven when default accounts with unchanged default passwords remain enabled on the application and accept those credentials.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the default credentials are rejected and the response matches the random-password control, so default accounts are disabled or their passwords changed The distinguishing check is the authentication result for the default credentials versus the authentication result for a random password of the same length If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/index.html>
-- IaC public-storage test: reviewing Terraform/CloudFormation for public ACL or bucket policy grants and confirming anonymous read access with a signed-out request proves public storage exposure.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when anonymous request returns 403/404 and policy shows no public grant.
-  - Sources: <https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/> · <https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html>
-- Security misconfiguration is proved by a test request that logs in with the default credential on an exposed admin endpoint and returns an authenticated session.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the probe request returns the same unauthenticated response as the baseline, or the default credential is rejected and a forced password change is required before any session is issued: no authenticated session means no default configuration finding.
-  - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/> · <https://portswigger.net/web-security/information-disclosure>
-
-## Validation bar (how to prove it)
-
-- A hardening validation confirms missing security configuration only when a redeployed environment built from the current configuration reproduces the exposed default install behavior.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the rebuilt instance from the captured configuration behaves like the hardened baseline with no exposed endpoint, or the vulnerable behavior does not reproduce without the original code change: the defect is not the current configuration.
-  - Sources: <https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/> · <https://portswigger.net/web-security/information-disclosure>
-- A security misconfiguration is proven when an application error returns a stack trace or other overly informative error message to the user instead of a generic failure.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when error responses are generic and identical across endpoints with no class names, paths, or stack frames, so error handling is not verbose The distinguishing check is the error response text for the triggered error versus a generic failure response from a hardened endpoint If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/index.html>
-- A workload misconfiguration finding must be proved by the effective runtime configuration, not by the manifest alone, because whether host namespaces are actually shared is what the control is stated to disallow.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The finding holds when the effective spec sets the host-namespace flags or a privileged container context and that is what runs; it is void when the manifest requests it but a policy or admission controller rewrites the effective spec before it runs, in which case the observable configuration is compliant and the manifest alone proves nothing.
-  - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
-- Cloud storage misconfiguration validates only when an unauthenticated probe request to the bucket or object endpoint returns sensitive data the hardened baseline denies.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the probe request returns 403 for both object access and listing, matching the hardened baseline: authenticated-only access means the cloud permissions are not misconfigured.
-  - Sources: <https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/> · <https://portswigger.net/web-security/information-disclosure>
-
-## False-positive rules (when to reject it)
-
-- A consumer device web interface reachable with no credential on a freshly imaged host is the documented factory default, not evidence that an attacker disabled authentication; the discriminator is whether the setup wizard ever prompts for a portal credential.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The device's setup flow or provisioning record shows an administrator credential was previously configured and later removed, or the interface accepts a credential that no provisioning system ever issued, which makes the unauthenticated state a change rather than a default.
-  - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2025-2163> · <https://www.helpnetsecurity.com/2025/02/24/misconfig-mapper-open-source-tool-uncover-security-misconfigurations/>
-- A workload running under the open-ended permissive security profile is not a defect on its own, because that profile is defined as entirely unrestricted and is intended for infrastructure workloads managed by trusted users; the report must identify what the openness actually exposes.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It IS a finding when the permissive profile applies to a workload reachable by untrusted input, for example one exposed through an application API; it is NOT a finding when the workload is genuinely infrastructure managed by privileged trusted operators, in which case the permissive profile is the documented intent and reporting it is noise.
-  - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
-
-## Evidence requirements
-
-- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (misconfig.fp_rule.auto.derived) states the full boundary.
-  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-
-## Variants
-
-- A misconfiguration variant ships with insecure defaults, so a fresh deployment exposes administrative or diagnostic functionality that only a manual configuration change would disable.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the default deployment denies the diagnostic endpoint and matches the hardened baseline, showing it is secure by default.
-  - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html>
-- A security misconfiguration variant is proven when a system that was secure by default drifts to an insecure configuration after manual setup, because the default was not enforced by the configuration process.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the manual setup steps leave every security-relevant setting at least as restrictive as the default, so setup does not undo the secure default The distinguishing check is the security-relevant settings after manual setup versus the settings in the default deployment baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html>
-- The debug-diagnostic variant of misconfiguration leaves debugging features enabled in production, exposing diagnostic endpoints the hardened configuration disables.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when every diagnostic probe returns 404 or a generic page identical to the baseline, or the diagnostic content is also returned on the hardened configuration: no production-only diagnostic exposure means no debug variant.
-  - Sources: <https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/> · <https://portswigger.net/web-security/information-disclosure>
-- The secure-by-default drift variant of misconfiguration occurs when a system shipped secure by default is later relaxed by a manual configuration change that re-exposes the admin interface.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the drifted instance and the vendor default return identical responses for the admin endpoint, or the exposure reproduces on a fresh default install without any manual change: that is an insecure default at install, not drift.
-  - Sources: <https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/> · <https://portswigger.net/web-security/information-disclosure>
-
-## Defence bypasses
-
-- Mounting the container runtime control socket into an application container nullifies the rest of the hardening around it, because the socket grants the same authority as the daemon and the shared-directory primitive is reachable through it.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It is a genuine bypass when the application process can reach the socket and issue provisioning calls, since that restores daemon-equivalent privilege; it is not when the socket is present but unreachable to the untrusted process, the runtime runs rootless, or a proxy mediates the API with its own authorisation — in those cases the daemon privilege is not actually delegated.
-  - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/> · <https://raesene.github.io/blog/2016/03/06/The-Dangers-Of-Docker.sock/>
-- Partial hardening bypasses detection when one stack layer is locked down but a default configuration on another layer still exposes the same admin function.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when all layers return the hardened baseline response to the same probe set, with no layer exposing admin data or listings: comprehensive hardening closes the bypass for this service.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html> · <https://portswigger.net/web-security/information-disclosure>
-
-## Rejected before you report
-
-- **Every path on the API host returns an internal server error, therefore the service is misconfigured**
-  - Killed by: All paths return the same development fallback response regardless of the path. Nothing is being processed server-side, so there is no error condition to trigger
-  - Rule: A uniform 500 across every path is an application-shell fallback, not a processing error. Probe paths that do not exist: if the response is identical, there is no handler running and nothing to exploit
-- **Hosts return HTTP 000 and are therefore misconfigured**
-  - Killed by: The addresses are excluded by edge protection or geo policy from the testing egress. No service responded on the port from anywhere reachable, so there is no running service to be misconfigured
-  - Rule: HTTP 000 means the connection never completed - it is an egress or edge-policy block, not a finding about the service. Record it as untested and re-probe from a different egress before making any claim
-- **A verbose error page with a stack trace means the server is misconfigured**
-  - Killed by: one endpoint returned a trace but the other returned a generic error, and both traces were from the framework error page with no application paths
-  - Rule: a stack trace is not a finding until it is shown to disclose application paths or internals beyond the framework default
-- **An exposed admin console at a well-known path means the app is misconfigured**
-  - Killed by: the path returned a login page and default credentials were rejected, so the console is deployed but authenticated with changed credentials
-  - Rule: a reachable admin console is not a finding until it is shown to be accessible with default or no credentials
-- **A workload running under the open-ended permissive security profile is not a defect on its own, because that profile is defined as entirely unrestricted and is intended for infrastructure workloads managed by trusted users; the report must identify what the openness actually exposes.**
-  - Killed by: It IS a finding when the permissive profile applies to a workload reachable by untrusted input, for example one exposed through an application API; it is NOT a finding when the workload is genuinely infrastructure managed by privileged trusted operators, in which case the permissive profile is the documented intent and reporting it is noise.
... (truncated)
```

## 2026-12-05 21:47 — 29 diff lines
- items: 6 (supported 6), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- misconfig@current
+++ misconfig@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 6 items, 3 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, supported_items, fp_rules, chain, skill
+> evidence: 6 items, 6 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
 
@@ -34,6 +34,15 @@
 - Cloud storage public access misconfiguration: S3 buckets, Azure Blob, GCS buckets with public read/write/list  _(merged 1 duplicate row(s))_
   - **Disproof:** S3 Block Public Access enabled, Azure allowBlobPublicAccess=false, GCS uniform bucket-level access enforced, monitoring active
   - Sources: <https://cloud.google.com/storage/docs/access-control/public-access-prevention> · <https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html> · <https://github.com/initstring/cloud_enum>
+- Docker daemon exposed: TCP port 2375/2376 without TLS, no authentication, container escape to host  _(merged 1 duplicate row(s))_
+  - **Disproof:** Docker TCP socket not exposed, unix socket only, TLS with client cert auth, firewall, Docker Bench passed
+  - Sources: <https://docs.docker.com/engine/security/> · <https://book.hacktricks.xyz/linux-hardening/privilege-escalation/docker-security/docker-breakout-privilege-escalation> · <https://docs.docker.com/engine/security/protect-access/>
+- Kubernetes API server exposed: anonymous access, weak RBAC, default service account tokens, etcd exposure  _(merged 1 duplicate row(s))_
+  - **Disproof:** Private cluster, anonymous auth disabled, RBAC least privilege, network policies, etcd auth/TLS, audit logging
+  - Sources: <https://etcd.io/docs/v3.5/op-guide/security/> · <https://github.com/aquasecurity/kube-hunter> · <https://github.com/kubernetes/kubernetes/issues/71411>
+- Missing security headers: CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy  _(merged 1 duplicate row(s))_
+  - **Disproof:** CSP with nonce/hash, HSTS preload, X-Frame-Options, X-Content-Type-Options: nosniff, Referrer-Policy, Permissions-Policy all implemented
+  - Sources: <https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP> · <https://developer.mozilla.org/en-US/docs/Web/HTTP/Permissions_Policy> · <https://hstspreload.org/>
 
 
 ## Hunt procedure
```

## 2026-12-06 00:36 — 60 diff lines
- items: 17 (supported 13), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- misconfig@current
+++ misconfig@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 6 items, 6 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, fp_rules, chain, skill
+> evidence: 17 items, 13 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: fp_rules, chain, skill
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
 
@@ -25,24 +25,45 @@
 
 ## Techniques (what to change)
 
+- AWS S3 buckets with public read/write permissions expose sensitive data and allow malware hosting  _(merged 1 duplicate row(s))_
+  - **Disproof:** Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
+  - Sources: <https://buckets.grayhatwarfare.com/> · <https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html> · <https://github.com/sa7mon/S3Scanner>
+- Azure Blob Storage containers with anonymous access expose sensitive data and allow unauthenticated uploads  _(merged 1 duplicate row(s))_
+  - **Disproof:** Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
+  - Sources: <https://github.com/Azure/Stormspotter> · <https://github.com/NetSPI/MicroBurst> · <https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-configure>
 - CI/CD secrets exposure: GitHub Actions, GitLab CI, Jenkins, Azure DevOps, CircleCI secrets in logs, artifacts, env vars  _(merged 1 duplicate row(s))_
   - **Disproof:** Secrets masked in logs, OIDC federation used, short-lived tokens, secret scanning active, least privilege service accounts
   - Sources: <https://docs.github.com/en/actions/deployment/security-hardening-your-deployments/about-security-hardening-with-openid-connect> · <https://docs.github.com/en/actions/security-guides/encrypted-secrets> · <https://docs.gitlab.com/ee/ci/variables/>
+- CORS misconfiguration (Access-Control-Allow-Origin: * with credentials, reflecting arbitrary origins) allows cross-origin data theft  _(merged 1 duplicate row(s))_
+  - **Disproof:** Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
+  - Sources: <https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS/Errors/CORSWildcardWithCredentials> · <https://github.com/chenjj/CORScanner> · <https://hackerone.com/hacktivity?querystring=cors>
 - CORS misconfiguration: wildcard origin with credentials, null origin, subdomain bypass, preflight caching  _(merged 1 duplicate row(s))_
   - **Disproof:** Exact origin allowlist, no wildcards with credentials, Origin header validated, short Max-Age, Vary: Origin set
   - Sources: <https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS/Errors/CORSWildcardOriginNotAllowed> · <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Vary> · <https://github.com/Tanmay-N/CORS-Scanner>
 - Cloud storage public access misconfiguration: S3 buckets, Azure Blob, GCS buckets with public read/write/list  _(merged 1 duplicate row(s))_
   - **Disproof:** S3 Block Public Access enabled, Azure allowBlobPublicAccess=false, GCS uniform bucket-level access enforced, monitoring active
   - Sources: <https://cloud.google.com/storage/docs/access-control/public-access-prevention> · <https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html> · <https://github.com/initstring/cloud_enum>
+- Default/weak credentials on network devices, applications, databases, and IoT devices provide initial access  _(merged 1 duplicate row(s))_
+  - **Disproof:** Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
+  - Sources: <https://defaultcred.net/> · <https://github.com/danielmiessler/SecLists/tree/master/Passwords/Default-Credentials> · <https://github.com/projectdiscovery/nuclei-templates/tree/main/http/default-logins>
+- Docker daemon exposed on TCP port 2375/2376 without TLS authentication allows full host compromise  _(merged 1 duplicate row(s))_
+  - **Disproof:** Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
+  - Sources: <https://docs.docker.com/engine/security/> · <https://github.com/docker/docker-bench-security> · <https://nvd.nist.gov/vuln/detail/CVE-2019-5736>
 - Docker daemon exposed: TCP port 2375/2376 without TLS, no authentication, container escape to host  _(merged 1 duplicate row(s))_
   - **Disproof:** Docker TCP socket not exposed, unix socket only, TLS with client cert auth, firewall, Docker Bench passed
   - Sources: <https://docs.docker.com/engine/security/> · <https://book.hacktricks.xyz/linux-hardening/privilege-escalation/docker-security/docker-breakout-privilege-escalation> · <https://docs.docker.com/engine/security/protect-access/>
+- Google Cloud Storage buckets with allUsers/allAuthenticatedUsers permissions expose data globally  _(merged 1 duplicate row(s))_
+  - **Disproof:** Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
+  - Sources: <https://cloud.google.com/storage/docs/public-access-prevention> · <https://cloud.google.com/storage/docs/uniform-bucket-level-access> · <https://cloudcustodian.io/docs/aws/resources/s3.html>
 - Kubernetes API server exposed: anonymous access, weak RBAC, default service account tokens, etcd exposure  _(merged 1 duplicate row(s))_
   - **Disproof:** Private cluster, anonymous auth disabled, RBAC least privilege, network policies, etcd auth/TLS, audit logging
   - Sources: <https://etcd.io/docs/v3.5/op-guide/security/> · <https://github.com/aquasecurity/kube-hunter> · <https://github.com/kubernetes/kubernetes/issues/71411>
+- Kubernetes RBAC misconfigurations (cluster-admin to default SA, wildcard permissions) allow privilege escalation  _(merged 1 duplicate row(s))_
+  - **Disproof:** Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
+  - Sources: <https://github.com/FairwindsOps/rbac-tool> · <https://github.com/aquasecurity/kube-hunter> · <https://kubernetes.io/docs/reference/access-authn-authz/rbac/>
 - Missing security headers: CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy  _(merged 1 duplicate row(s))_
   - **Disproof:** CSP with nonce/hash, HSTS preload, X-Frame-Options, X-Content-Type-Options: nosniff, Referrer-Policy, Permissions-Policy all implemented
-  - Sources: <https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP> · <https://developer.mozilla.org/en-US/docs/Web/HTTP/Permissions_Policy> · <https://hstspreload.org/>
+  - Sources: <https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP> · <https://developer.mozilla.org/en-US/docs/Web/HTTP/Permissions_Policy> · <https://github.com/We5ter/CSP-Bypass>
 
 
 ## Hunt procedure
```

## 2026-12-06 03:40 — 47 diff lines
- items: 17 (supported 17), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- misconfig@current
+++ misconfig@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 17 items, 13 supported, 0 FP rules, 0 chains
+> evidence: 17 items, 17 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: fp_rules, chain, skill
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
@@ -31,6 +31,9 @@
 - Azure Blob Storage containers with anonymous access expose sensitive data and allow unauthenticated uploads  _(merged 1 duplicate row(s))_
   - **Disproof:** Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
   - Sources: <https://github.com/Azure/Stormspotter> · <https://github.com/NetSPI/MicroBurst> · <https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-configure>
+- CI/CD pipelines (GitHub Actions, GitLab CI, Jenkins, CircleCI) with secrets in logs, env vars, or artifacts leak credentials  _(merged 1 duplicate row(s))_
+  - **Disproof:** Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
+  - Sources: <https://circleci.com/docs/security/> · <https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions> · <https://docs.gitlab.com/ee/user/application_security/secret_detection/>
 - CI/CD secrets exposure: GitHub Actions, GitLab CI, Jenkins, Azure DevOps, CircleCI secrets in logs, artifacts, env vars  _(merged 1 duplicate row(s))_
   - **Disproof:** Secrets masked in logs, OIDC federation used, short-lived tokens, secret scanning active, least privilege service accounts
   - Sources: <https://docs.github.com/en/actions/deployment/security-hardening-your-deployments/about-security-hardening-with-openid-connect> · <https://docs.github.com/en/actions/security-guides/encrypted-secrets> · <https://docs.gitlab.com/ee/ci/variables/>
@@ -40,9 +43,15 @@
 - CORS misconfiguration: wildcard origin with credentials, null origin, subdomain bypass, preflight caching  _(merged 1 duplicate row(s))_
   - **Disproof:** Exact origin allowlist, no wildcards with credentials, Origin header validated, short Max-Age, Vary: Origin set
   - Sources: <https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS/Errors/CORSWildcardOriginNotAllowed> · <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Vary> · <https://github.com/Tanmay-N/CORS-Scanner>
+- Cloud IAM policies with excessive permissions (admin roles, wildcard actions, overly broad resources) enable lateral movement and privilege escalation  _(merged 1 duplicate row(s))_
+  - **Disproof:** Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
+  - Sources: <https://cloud.google.com/iam/docs/policy-analyzer-overview> · <https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html> · <https://github.com/duo-labs/parliament>
 - Cloud storage public access misconfiguration: S3 buckets, Azure Blob, GCS buckets with public read/write/list  _(merged 1 duplicate row(s))_
   - **Disproof:** S3 Block Public Access enabled, Azure allowBlobPublicAccess=false, GCS uniform bucket-level access enforced, monitoring active
   - Sources: <https://cloud.google.com/storage/docs/access-control/public-access-prevention> · <https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html> · <https://github.com/initstring/cloud_enum>
+- Debug endpoints (/actuator, /debug, /trace, /health, /metrics, .git/, .env, swagger-ui) exposed in production leak sensitive information  _(merged 1 duplicate row(s))_
+  - **Disproof:** Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
+  - Sources: <https://docs.spring.io/spring-boot/docs/current/reference/html/actuator.html#actuator.endpoints.security> · <https://github.com/praetorian-code/env-exposure> · <https://github.com/projectdiscovery/nuclei-templates/tree/main/http/exposures>
 - Default/weak credentials on network devices, applications, databases, and IoT devices provide initial access  _(merged 1 duplicate row(s))_
   - **Disproof:** Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
   - Sources: <https://defaultcred.net/> · <https://github.com/danielmiessler/SecLists/tree/master/Passwords/Default-Credentials> · <https://github.com/projectdiscovery/nuclei-templates/tree/main/http/default-logins>
@@ -64,6 +73,9 @@
 - Missing security headers: CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy  _(merged 1 duplicate row(s))_
   - **Disproof:** CSP with nonce/hash, HSTS preload, X-Frame-Options, X-Content-Type-Options: nosniff, Referrer-Policy, Permissions-Policy all implemented
   - Sources: <https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP> · <https://developer.mozilla.org/en-US/docs/Web/HTTP/Permissions_Policy> · <https://github.com/We5ter/CSP-Bypass>
+- Unencrypted services (HTTP, FTP, Telnet, LDAP, SNMP v1/v2c, Redis, MongoDB, Elasticsearch) allow credential sniffing and MITM  _(merged 1 duplicate row(s))_
+  - **Disproof:** Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
+  - Sources: <https://nmap.org/nsedoc/scripts/ssl-enum-ciphers.html> · <https://redis.io/docs/latest/operate/oss_and_stack/management/security/encryption/> · <https://tools.ietf.org/html/rfc3414>
 
 
 ## Hunt procedure
```

## 2026-12-06 09:37 — 11 diff lines
- items: 18 (supported 17), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- misconfig@current
+++ misconfig@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 17 items, 17 supported, 0 FP rules, 0 chains
+> evidence: 18 items, 17 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: fp_rules, chain, skill
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
```

## 2026-12-06 17:39 — 90 diff lines
- items: 30 (supported 29), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- misconfig@current
+++ misconfig@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 18 items, 17 supported, 0 FP rules, 0 chains
+> evidence: 30 items, 29 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: fp_rules, chain, skill
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
@@ -25,55 +25,58 @@
 
 ## Techniques (what to change)
 
-- AWS S3 buckets with public read/write permissions expose sensitive data and allow malware hosting  _(merged 1 duplicate row(s))_
+- AWS S3 buckets with public read/write permissions expose sensitive data and allow malware hosting  _(merged 2 duplicate row(s))_
   - **Disproof:** Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
-  - Sources: <https://buckets.grayhatwarfare.com/> · <https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html> · <https://github.com/sa7mon/S3Scanner>
-- Azure Blob Storage containers with anonymous access expose sensitive data and allow unauthenticated uploads  _(merged 1 duplicate row(s))_
+  - Sources: <local://aws-s3-block-public-access> · <local://capitalone-s3-breach> · <local://cisa-cloud-security>
+- Azure Blob Storage containers with anonymous access expose sensitive data and allow unauthenticated uploads  _(merged 2 duplicate row(s))_
   - **Disproof:** Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
-  - Sources: <https://github.com/Azure/Stormspotter> · <https://github.com/NetSPI/MicroBurst> · <https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-configure>
-- CI/CD pipelines (GitHub Actions, GitLab CI, Jenkins, CircleCI) with secrets in logs, env vars, or artifacts leak credentials  _(merged 1 duplicate row(s))_
+  - Sources: <local://azure-anonymous-access> · <local://azure-sas-best-practices> · <local://cisa-azure-security>
+- CI/CD pipelines (GitHub Actions, GitLab CI, Jenkins, CircleCI) with secrets in logs, env vars, or artifacts leak credentials  _(merged 2 duplicate row(s))_
   - **Disproof:** Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
-  - Sources: <https://circleci.com/docs/security/> · <https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions> · <https://docs.gitlab.com/ee/user/application_security/secret_detection/>
+  - Sources: <local://circleci-security> · <local://cisa-cicd-security> · <local://github-actions-security>
 - CI/CD secrets exposure: GitHub Actions, GitLab CI, Jenkins, Azure DevOps, CircleCI secrets in logs, artifacts, env vars  _(merged 1 duplicate row(s))_
   - **Disproof:** Secrets masked in logs, OIDC federation used, short-lived tokens, secret scanning active, least privilege service accounts
   - Sources: <https://docs.github.com/en/actions/deployment/security-hardening-your-deployments/about-security-hardening-with-openid-connect> · <https://docs.github.com/en/actions/security-guides/encrypted-secrets> · <https://docs.gitlab.com/ee/ci/variables/>
-- CORS misconfiguration (Access-Control-Allow-Origin: * with credentials, reflecting arbitrary origins) allows cross-origin data theft  _(merged 1 duplicate row(s))_
+- CORS misconfiguration (Access-Control-Allow-Origin: * with credentials, reflecting arbitrary origins) allows cross-origin data theft  _(merged 2 duplicate row(s))_
   - **Disproof:** Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
-  - Sources: <https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS/Errors/CORSWildcardWithCredentials> · <https://github.com/chenjj/CORScanner> · <https://hackerone.com/hacktivity?querystring=cors>
+  - Sources: <local://corscanner-github> · <local://hackerone-cors-writeups> · <local://mdn-cors-security>
 - CORS misconfiguration: wildcard origin with credentials, null origin, subdomain bypass, preflight caching  _(merged 1 duplicate row(s))_
   - **Disproof:** Exact origin allowlist, no wildcards with credentials, Origin header validated, short Max-Age, Vary: Origin set
   - Sources: <https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS/Errors/CORSWildcardOriginNotAllowed> · <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Vary> · <https://github.com/Tanmay-N/CORS-Scanner>
-- Cloud IAM policies with excessive permissions (admin roles, wildcard actions, overly broad resources) enable lateral movement and privilege escalation  _(merged 1 duplicate row(s))_
+- Cloud IAM policies with excessive permissions (admin roles, wildcard actions, overly broad resources) enable lateral movement and privilege escalation  _(merged 2 duplicate row(s))_
   - **Disproof:** Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
-  - Sources: <https://cloud.google.com/iam/docs/policy-analyzer-overview> · <https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html> · <https://github.com/duo-labs/parliament>
+  - Sources: <local://aws-iam-access-analyzer> · <local://cisa-cloud-iam> · <local://gcp-policy-analyzer>
 - Cloud storage public access misconfiguration: S3 buckets, Azure Blob, GCS buckets with public read/write/list  _(merged 1 duplicate row(s))_
   - **Disproof:** S3 Block Public Access enabled, Azure allowBlobPublicAccess=false, GCS uniform bucket-level access enforced, monitoring active
   - Sources: <https://cloud.google.com/storage/docs/access-control/public-access-prevention> · <https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html> · <https://github.com/initstring/cloud_enum>
-- Debug endpoints (/actuator, /debug, /trace, /health, /metrics, .git/, .env, swagger-ui) exposed in production leak sensitive information  _(merged 1 duplicate row(s))_
+- Debug endpoints (/actuator, /debug, /trace, /health, /metrics, .git/, .env, swagger-ui) exposed in production leak sensitive information  _(merged 2 duplicate row(s))_
   - **Disproof:** Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
-  - Sources: <https://docs.spring.io/spring-boot/docs/current/reference/html/actuator.html#actuator.endpoints.security> · <https://github.com/praetorian-code/env-exposure> · <https://github.com/projectdiscovery/nuclei-templates/tree/main/http/exposures>
-- Default/weak credentials on network devices, applications, databases, and IoT devices provide initial access  _(merged 1 duplicate row(s))_
+  - Sources: <local://cisa-webapp-security> · <local://env-exposure-github> · <local://nuclei-debug-templates>
+- Default/weak credentials on network devices, applications, databases, and IoT devices provide initial access  _(merged 2 duplicate row(s))_
   - **Disproof:** Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
-  - Sources: <https://defaultcred.net/> · <https://github.com/danielmiessler/SecLists/tree/master/Passwords/Default-Credentials> · <https://github.com/projectdiscovery/nuclei-templates/tree/main/http/default-logins>
-- Docker daemon exposed on TCP port 2375/2376 without TLS authentication allows full host compromise  _(merged 1 duplicate row(s))_
+  - Sources: <local://cisa-default-passwords> · <local://defaultcred-net> · <local://mirai-botnet>
+- Docker daemon exposed on TCP port 2375/2376 without TLS authentication allows full host compromise  _(merged 2 duplicate row(s))_
   - **Disproof:** Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
   - Sources: <https://docs.docker.com/engine/security/> · <https://github.com/docker/docker-bench-security> · <https://nvd.nist.gov/vuln/detail/CVE-2019-5736>
 - Docker daemon exposed: TCP port 2375/2376 without TLS, no authentication, container escape to host  _(merged 1 duplicate row(s))_
   - **Disproof:** Docker TCP socket not exposed, unix socket only, TLS with client cert auth, firewall, Docker Bench passed
   - Sources: <https://docs.docker.com/engine/security/> · <https://book.hacktricks.xyz/linux-hardening/privilege-escalation/docker-security/docker-breakout-privilege-escalation> · <https://docs.docker.com/engine/security/protect-access/>
-- Google Cloud Storage buckets with allUsers/allAuthenticatedUsers permissions expose data globally  _(merged 1 duplicate row(s))_
+- Google Cloud Storage buckets with allUsers/allAuthenticatedUsers permissions expose data globally  _(merged 2 duplicate row(s))_
   - **Disproof:** Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
-  - Sources: <https://cloud.google.com/storage/docs/public-access-prevention> · <https://cloud.google.com/storage/docs/uniform-bucket-level-access> · <https://cloudcustodian.io/docs/aws/resources/s3.html>
+  - Sources: <local://cisa-gcp-security> · <local://cloud-custodian-gcs> · <local://gcs-public-access-prevention>
 - Kubernetes API server exposed: anonymous access, weak RBAC, default service account tokens, etcd exposure  _(merged 1 duplicate row(s))_
   - **Disproof:** Private cluster, anonymous auth disabled, RBAC least privilege, network policies, etcd auth/TLS, audit logging
   - Sources: <https://etcd.io/docs/v3.5/op-guide/security/> · <https://github.com/aquasecurity/kube-hunter> · <https://github.com/kubernetes/kubernetes/issues/71411>
-- Kubernetes RBAC misconfigurations (cluster-admin to default SA, wildcard permissions) allow privilege escalation  _(merged 1 duplicate row(s))_
+- Kubernetes RBAC misconfigurations (cluster-admin to default SA, wildcard permissions) allow privilege escalation  _(merged 2 duplicate row(s))_
   - **Disproof:** Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
-  - Sources: <https://github.com/FairwindsOps/rbac-tool> · <https://github.com/aquasecurity/kube-hunter> · <https://kubernetes.io/docs/reference/access-authn-authz/rbac/>
+  - Sources: <local://cisa-k8s-hardening> · <local://k8s-rbac-best-practices> · <local://kube-hunter-github>
+- Missing security headers (CSP, HSTS, X-Frame-Options, Referrer-Policy, Permissions-Policy) increase client-side attack surface  _(merged 1 duplicate row(s))_
+  - **Disproof:** Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
+  - Sources: <local://csp-bypass-github> · <local://hackerone-header-findings> · <local://mozilla-observatory>
 - Missing security headers: CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy  _(merged 1 duplicate row(s))_
   - **Disproof:** CSP with nonce/hash, HSTS preload, X-Frame-Options, X-Content-Type-Options: nosniff, Referrer-Policy, Permissions-Policy all implemented
   - Sources: <https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP> · <https://developer.mozilla.org/en-US/docs/Web/HTTP/Permissions_Policy> · <https://github.com/We5ter/CSP-Bypass>
-- Unencrypted services (HTTP, FTP, Telnet, LDAP, SNMP v1/v2c, Redis, MongoDB, Elasticsearch) allow credential sniffing and MITM  _(merged 1 duplicate row(s))_
+- Unencrypted services (HTTP, FTP, Telnet, LDAP, SNMP v1/v2c, Redis, MongoDB, Elasticsearch) allow credential sniffing and MITM  _(merged 2 duplicate row(s))_
   - **Disproof:** Configuration hardened per CIS benchmarks, default credentials changed, unnecessary services disabled, security headers implemented
   - Sources: <https://nmap.org/nsedoc/scripts/ssl-enum-ciphers.html> · <https://redis.io/docs/latest/operate/oss_and_stack/management/security/encryption/> · <https://tools.ietf.org/html/rfc3414>
 
```
