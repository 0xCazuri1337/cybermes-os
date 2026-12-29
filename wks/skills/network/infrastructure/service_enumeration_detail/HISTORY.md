# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 71 (supported 25), FP rules 7, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-05 21:40 — 156 diff lines
- items: 14 (supported 8), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- service_enumeration_detail@current
+++ service_enumeration_detail@new
@@ -15,127 +15,40 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-16 · OWASP —
-> evidence: 71 items, 25 supported, 7 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 14 items, 8 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: fp_rules, chain, skill
 
 A service's own configuration — signing, binding, authentication method — determines whether its protocol weaknesses are reachable.
 
 **Also called:** service configuration, configuration assessment, service hardening, protocol configuration, misconfigured service
 
 
-## Prerequisites (do not start without these)
-
-- No exposed-service claim is valid until the documented service inventory is recorded, because a port answering with its documented banner is inventory, not exposure.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if every answering port is in the documented inventory with its expected response; then the enumeration found no undocumented service.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
-
-## Recon signals (where to look)
-
-- An anonymous access signal in the service configuration is verified by comparing an anonymous session response against an authenticated baseline that requires credentials.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates anonymous access as a signal from a service that requires authentication.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
-- Sequential destination IP probing within a time window is the signal of network service discovery, because ordinary traffic does not sweep addresses in order.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the sequential connections originate from a documented monitoring or inventory host; then the pattern is administration, not discovery.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
-
 ## Techniques (what to change)
 
-- A default service configuration technique verifies permissive configuration by comparing the default install response against a hardened policy baseline.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a default configuration from a hardened service policy.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc6335.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights>
-- A service banner version technique verifies version disclosure by comparing the banner version response against a baseline service that suppresses its version.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a generic banner from a version disclosure that enables targeted exploitation.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc6335.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights>
-- Plus, overly permissive configurations can allow unauthorized access to user data and sensitive information between origins, potentially causing data breaches or exposing vulnerabilities for bad actors to exploit.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the response does not reflect the requesting Origin in Access-Control-Allow-Origin or does not allow credentials for an untrusted origin. Settle it by sending a request with a malicious Origin header and inspecting the CORS response headers; if the origin is not reflected, the permissive exposure is absent.
-  - Sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
-- Port, vulnerability and wordlist scans discover network services, because each scan records which ports answer and what the service returns.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if every open port corresponds to a documented service with its expected banner; then the scan discovered nothing beyond the known inventory.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
-- The IANA service name and port registry identifies which protocol a port carries, because registration ties each service name to its transport protocol and port number.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the banner contradicts the registered service for the port; then the service is not the registered protocol and further probing must identify it independently.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc6335.html> · <https://nmap.org/docs.html>
-- Whether a service's protocol weaknesses are reachable is decided by that service's own configuration — signing requirements, binding, authentication method and lockout policy — so service identification must be followed by configuration assessment before any weakness is asserted.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the service enforces signing and strong authentication with lockout applied, then the protocol weaknesses that enumeration would suggest are not reachable and the class yields no finding for that service.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
-
-## Tests
-
-- A host that does not answer ICMP can still be proven up by finding open ports, because a TCP connection attempt that receives a SYN/ACK proves the host and port are reachable.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when TCP probes to the non-responsive host produce no SYN/ACK and match the filtered control, so no open port proved the host up. The distinguishing check is the TCP probe result versus the filtered control.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
-- A service configuration test verifies detailed service enumeration by comparing the service banner version and patch level against a baseline service with a hardened configuration and no version disclosure.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a listening service from a detailed configuration disclosure that identifies the exact version.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
-- A service enumeration test compares the banner version against the vendor advisory, because a banner naming an unaffected version proves no vulnerability.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the banner version is not listed in the advisory or the affected behaviour is absent; then the banner alone proves no vulnerability and the test fails.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
-- NMAP used for remote system discovery and enumeration proves service enumeration when the scan lists services on target hosts.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when an NMAP scan lists no services beyond the baseline and the result matches the no-scan control, so enumeration did not occur. The distinguishing check is the scanned services versus the baseline.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
-- Service version detail is proved by a version request that returns the exact build and patch level of the service.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the version request returns only a generic product name with no build or patch level detail.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
-
-## Validation bar (how to prove it)
-
-- A service validation compares the probe response against the vendor's documented normal response, because a normal response proves the service behaves as designed.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the probe response matches the documented normal response on both hosts; then no anomalous behaviour is validated.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
-
-## False-positive rules (when to reject it)
-
-- A TCP banner that reveals the service name and version is information disclosure and is not an authorization bypass, an authentication weakness, or a remote-code-execution finding; file it under information disclosure only, and only when the version actually maps to a known-vulnerable build.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The disclosed version maps to a published CVE with a working exploit path, or the banner itself carries a credential or internal hostname that was not already known to the assessment scope - in which case the disclosure is materially different from a routine version string.
-  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- An open port does not prove the service behind it is exploitable, because exploitability requires anomalous behaviour or a matched advisory beyond the open port.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the benign request produces anomalous behaviour or the version matches an advisory; then the service shows exploitability and the rule does not apply.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
-- Reject a service_enumeration_detail finding until it is distinguished from the adjacent behaviour this class also covers. "Whether a service's protocol weaknesses are reachable is decided by that service's own configuration — signing requirements, binding, authentication method and lockout policy — so service identification must be followed by configuration..." and "As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "As a result, it is imperative that organizations implement exposure ma" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
-
-## Evidence requirements
-
-- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (service_enumeration_detail.fp_rule.auto.derived) states the full boundary.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://attack.mitre.org/techniques/T1133/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
-- A convincing observation for this class is: The observable that triggers this false positive is a TCP banner that reveals the service name and version, escalated from information disclosure into an access-control or authentication finding.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (service_enumeration_detail.fp_rule.banner_version_disclosure_is_information_not_control_failure) states the full boundary.
-  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-
-## Variants
-
-- A Leafminer variant of service enumeration scans network services to search for vulnerabilities in the victim system, because the enumeration pairs each discovered service with a vulnerability check.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when scanning the services returns no vulnerability hits while the baseline host returns hits, so the variant did not search services. The distinguishing check is the vulnerability hits for the target versus the baseline host.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
-- A NetScan variant of service enumeration enumerates network services in victim environments, because the scanner probes ports and records which service answers on each open port.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the scan returns no services or only the closed-port control result while the baseline host responds, so enumeration did not occur. The distinguishing check is the scanned service list versus the baseline host.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
-- An RDP and SMB variant of service enumeration scans the network for open ports and vulnerable instances of RDP and SMB protocols, because the scan flags both the open port and the protocol version on that port.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the scan flags no RDP or SMB instances and matches the patched control while the baseline host is flagged, so the variant did not enumerate vulnerable services. The distinguishing check is the flagged instances versus the patched control.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
-- Permissive service configuration is a variant where a service is configured with a permissive policy that allows unauthenticated or unencrypted access.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the service requires authentication and encryption and a plaintext unauthenticated request is rejected.
-  - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
-- The cloud variant of service discovery searches for services on other cloud hosts, because cloud addressing lets a scanner enumerate neighbors without the victim's network.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if every discovered cloud service is documented for the tenancy; then no undocumented service was found in the cloud variant.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
-
-## Rejected before you report
-
-- **A service that allows anonymous access proves it is misconfigured**
-  - Killed by: the anonymous session could read only the public help text and no configuration or data, so anonymous access exposed nothing sensitive
-  - Rule: anonymous access is not misconfiguration until it exposes data or control beyond the public surface; compare anonymous and authenticated views
... (truncated)
```

## 2026-12-05 22:18 — 55 diff lines
- items: 14 (supported 14), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- service_enumeration_detail@current
+++ service_enumeration_detail@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-16 · OWASP —
-> evidence: 14 items, 8 supported, 0 FP rules, 0 chains
+> evidence: 14 items, 14 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: fp_rules, chain, skill
 
 A service's own configuration — signing, binding, authentication method — determines whether its protocol weaknesses are reachable.
@@ -25,12 +25,18 @@
 
 ## Techniques (what to change)
 
+- Apache Kafka enumeration for message access, cluster config, and data exfiltration  _(merged 1 duplicate row(s))_
+  - **Disproof:** SASL (SCRAM/Kerberos), TLS, ACLs, quotas enabled
+  - Sources: <https://blog.detectify.com/2021/08/15/kafka-security/> · <https://github.com/edenhill/kafkacat> · <https://kafka.apache.org/documentation/#security>
 - Apache Solr enumeration for data access, RCE, and cluster compromise  _(merged 1 duplicate row(s))_
   - **Disproof:** Auth enabled, DIH disabled, config API secured, updated
   - Sources: <https://blog.detectify.com/2019/11/15/solr-security/> · <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2017-12629> · <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2019-0193>
 - Automated service enumeration pipeline with nuclei, nmap, and custom scripts  _(merged 1 duplicate row(s))_
   - **Disproof:** Pipeline configured with proper prioritization, alerting, and deduplication
   - Sources: <https://blog.detectify.com/2022/02/15/automated-service-enumeration/> · <https://github.com/blacklanternsecurity/bbot> · <https://github.com/projectdiscovery/nuclei-templates>
+- Docker daemon exposure for container escape and host compromise  _(merged 1 duplicate row(s))_
+  - **Disproof:** Docker TCP socket not exposed, TLS auth enabled, rootless mode, user namespaces
+  - Sources: <https://docs.docker.com/engine/security/> · <https://blog.detectify.com/2019/08/20/docker-daemon-exposure/> · <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2019-5736>
 - Elasticsearch enumeration for data access, RCE, and cluster compromise  _(merged 1 duplicate row(s))_
   - **Disproof:** X-Pack Security enabled, TLS, API keys, dynamic scripting disabled
   - Sources: <https://blog.detectify.com/2018/05/15/elasticsearch-security/> · <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2014-3120> · <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2015-1427>
@@ -43,12 +49,24 @@
 - Jenkins Script Console enumeration for RCE and credential theft  _(merged 1 duplicate row(s))_
   - **Disproof:** Auth enabled, matrix auth, script security, CSRF protection, updated
   - Sources: <https://blog.detectify.com/2019/03/15/jenkins-security/> · <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-23897> · <https://www.jenkins.io/doc/book/managing/script-console/>
+- Kubernetes API server enumeration for cluster access and privilege escalation  _(merged 1 duplicate row(s))_
+  - **Disproof:** Private API server, RBAC enforced, network policies active, audit logging enabled
+  - Sources: <https://blog.aquasec.com/kubernetes-security-best-practices> · <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2018-1002105> · <https://github.com/aquasecurity/kube-hunter>
+- MongoDB enumeration for data theft, command execution, and ransomware  _(merged 1 duplicate row(s))_
+  - **Disproof:** Auth enabled, bindIp localhost, TLS, RBAC configured
+  - Sources: <https://blog.detectify.com/2017/01/15/mongodb-security/> · <https://www.mongodb.com/docs/manual/security/> · <https://www.mongodb.com/docs/manual/tutorial/server-side-javascript/>
+- PostgreSQL enumeration for data access, command execution, and lateral movement  _(merged 1 duplicate row(s))_
+  - **Disproof:** Strong passwords, scram-sha-256, SSL, row-level security, no trust auth
+  - Sources: <https://blog.detectify.com/2020/02/15/postgresql-security/> · <https://www.postgresql.org/docs/current/auth-methods.html> · <https://www.postgresql.org/docs/current/extensions.html>
 - Prometheus enumeration for metric scraping, service discovery, and alerting abuse  _(merged 1 duplicate row(s))_
   - **Disproof:** Basic auth, TLS, reverse proxy, remote write disabled
   - Sources: <https://blog.detectify.com/2020/10/15/prometheus-security/> · <https://github.com/prometheus/prometheus/issues/3985> · <https://prometheus.io/docs/prometheus/latest/guidelines/>
 - RabbitMQ enumeration for queue access, management API abuse, and message theft  _(merged 1 duplicate row(s))_
   - **Disproof:** Strong passwords, guest user deleted, TLS, management disabled on public
   - Sources: <https://blog.detectify.com/2020/12/15/rabbitmq-security/> · <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-32687> · <https://www.rabbitmq.com/management.html>
+- Redis enumeration for data theft, command execution, and persistence  _(merged 1 duplicate row(s))_
+  - **Disproof:** requirepass set, dangerous commands renamed, bind localhost, TLS enabled
+  - Sources: <https://blog.detectify.com/2018/11/15/redis-security/> · <https://github.com/RicterZ/redis-rogue-server> · <https://redis.io/commands/eval>
 
 
 ## Hunt procedure
```
