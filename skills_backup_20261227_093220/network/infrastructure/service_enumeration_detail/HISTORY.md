# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 14:56 — 1 diff lines
- items: 71 (supported 0), FP rules 4, chains 1, state researching
- still missing: supported_items

```diff
(initial generation, 2026-12-05)
```

## 2026-12-05 16:22 — 120 diff lines
- items: 71 (supported 26), FP rules 7, chains 1, state mature

```diff
--- service_enumeration_detail@current
+++ service_enumeration_detail@new
@@ -15,13 +15,115 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-16 · OWASP —
-> evidence: 71 items, 0 supported, 4 FP rules, 1 chains
-> maturity: **researching** — missing: supported_items
+> evidence: 71 items, 26 supported, 7 FP rules, 1 chains
+> maturity: **mature**
 
 A service's own configuration — signing, binding, authentication method — determines whether its protocol weaknesses are reachable.
 
 **Also called:** service configuration, configuration assessment, service hardening, protocol configuration, misconfigured service
 
+
+## Prerequisites (do not start without these)
+
+- No exposed-service claim is valid until the documented service inventory is recorded, because a port answering with its documented banner is inventory, not exposure.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every answering port is in the documented inventory with its expected response; then the enumeration found no undocumented service.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
+
+## Recon signals (where to look)
+
+- An anonymous access signal in the service configuration is verified by comparing an anonymous session response against an authenticated baseline that requires credentials.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates anonymous access as a signal from a service that requires authentication.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
+- Sequential destination IP probing within a time window is the signal of network service discovery, because ordinary traffic does not sweep addresses in order.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the sequential connections originate from a documented monitoring or inventory host; then the pattern is administration, not discovery.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
+
+## Techniques (what to change)
+
+- A default service configuration technique verifies permissive configuration by comparing the default install response against a hardened policy baseline.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a default configuration from a hardened service policy.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc6335.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights>
+- A service banner version technique verifies version disclosure by comparing the banner version response against a baseline service that suppresses its version.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a generic banner from a version disclosure that enables targeted exploitation.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc6335.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights>
+- Failure to utilize TLS or other strong transport for the login page allows an attacker to modify the login form action, causing the user's credentials to be posted to an arbitrary location.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Failure to utilize TLS or other strong transport for the login page allows an at”) does not occur under a test that isolates that control.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
+- Plus, overly permissive configurations can allow unauthorized access to user data and sensitive information between origins, potentially causing data breaches or exposing vulnerabilities for bad actors to exploit.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the response does not reflect the requesting Origin in Access-Control-Allow-Origin or does not allow credentials for an untrusted origin. Settle it by sending a request with a malicious Origin header and inspecting the CORS response headers; if the origin is not reflected, the permissive exposure is absent.
+  - Sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
+- Port, vulnerability and wordlist scans discover network services, because each scan records which ports answer and what the service returns.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every open port corresponds to a documented service with its expected banner; then the scan discovered nothing beyond the known inventory.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
+- The IANA service name and port registry identifies which protocol a port carries, because registration ties each service name to its transport protocol and port number.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the banner contradicts the registered service for the port; then the service is not the registered protocol and further probing must identify it independently.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc6335.html> · <https://nmap.org/docs.html>
+- Whether a service's protocol weaknesses are reachable is decided by that service's own configuration — signing requirements, binding, authentication method and lockout policy — so service identification must be followed by configuration assessment before any weakness is asserted.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the service enforces signing and strong authentication with lockout applied, then the protocol weaknesses that enumeration would suggest are not reachable and the class yields no finding for that service.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
+
+## Tests
+
+- A host that does not answer ICMP can still be proven up by finding open ports, because a TCP connection attempt that receives a SYN/ACK proves the host and port are reachable.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when TCP probes to the non-responsive host produce no SYN/ACK and match the filtered control, so no open port proved the host up. The distinguishing check is the TCP probe result versus the filtered control.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
+- A service configuration test verifies detailed service enumeration by comparing the service banner version and patch level against a baseline service with a hardened configuration and no version disclosure.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a listening service from a detailed configuration disclosure that identifies the exact version.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
+- A service enumeration test compares the banner version against the vendor advisory, because a banner naming an unaffected version proves no vulnerability.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the banner version is not listed in the advisory or the affected behaviour is absent; then the banner alone proves no vulnerability and the test fails.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
+- NMAP used for remote system discovery and enumeration proves service enumeration when the scan lists services on target hosts.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when an NMAP scan lists no services beyond the baseline and the result matches the no-scan control, so enumeration did not occur. The distinguishing check is the scanned services versus the baseline.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
+- Service version detail is proved by a version request that returns the exact build and patch level of the service.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the version request returns only a generic product name with no build or patch level detail.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
+
+## Validation bar (how to prove it)
+
+- A service validation compares the probe response against the vendor's documented normal response, because a normal response proves the service behaves as designed.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the probe response matches the documented normal response on both hosts; then no anomalous behaviour is validated.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
+
+## False-positive rules (when to reject it)
+
+- A TCP banner that reveals the service name and version is information disclosure and is not an authorization bypass, an authentication weakness, or a remote-code-execution finding; file it under information disclosure only, and only when the version actually maps to a known-vulnerable build.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The disclosed version maps to a published CVE with a working exploit path, or the banner itself carries a credential or internal hostname that was not already known to the assessment scope - in which case the disclosure is materially different from a routine version string.
+  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
+- An open port does not prove the service behind it is exploitable, because exploitability requires anomalous behaviour or a matched advisory beyond the open port.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the benign request produces anomalous behaviour or the version matches an advisory; then the service shows exploitability and the rule does not apply.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
+- Reject a service_enumeration_detail finding until it is distinguished from the adjacent behaviour this class also covers. "Whether a service's protocol weaknesses are reachable is decided by that service's own configuration — signing requirements, binding, authentication method and lockout policy — so service identification must be followed by configuration..." and "As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "As a result, it is imperative that organizations implement exposure ma" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
+
+## Evidence requirements
+
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (service_enumeration_detail.fp_rule.auto.derived) states the full boundary.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://attack.mitre.org/techniques/T1133/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
+- A convincing observation for this class is: The observable that triggers this false positive is a TCP banner that reveals the service name and version, escalated from information disclosure into an access-control or authentication finding.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (service_enumeration_detail.fp_rule.banner_version_disclosure_is_information_not_control_failure) states the full boundary.
+  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
+
+## Variants
+
+- A Leafminer variant of service enumeration scans network services to search for vulnerabilities in the victim system, because the enumeration pairs each discovered service with a vulnerability check.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when scanning the services returns no vulnerability hits while the baseline host returns hits, so the variant did not search services. The distinguishing check is the vulnerability hits for the target versus the baseline host.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
+- A NetScan variant of service enumeration enumerates network services in victim environments, because the scanner probes ports and records which service answers on each open port.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the scan returns no services or only the closed-port control result while the baseline host responds, so enumeration did not occur. The distinguishing check is the scanned service list versus the baseline host.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
+- An RDP and SMB variant of service enumeration scans the network for open ports and vulnerable instances of RDP and SMB protocols, because the scan flags both the open port and the protocol version on that port.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the scan flags no RDP or SMB instances and matches the patched control while the baseline host is flagged, so the variant did not enumerate vulnerable services. The distinguishing check is the flagged instances versus the patched control.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
+- Permissive service configuration is a variant where a service is configured with a permissive policy that allows unauthenticated or unencrypted access.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the service requires authentication and encryption and a plaintext unauthenticated request is rejected.
+  - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
+- The cloud variant of service discovery searches for services on other cloud hosts, because cloud addressing lets a scanner enumerate neighbors without the victim's network.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every discovered cloud service is documented for the tenancy; then no undocumented service was found in the cloud variant.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
 
 ## Rejected before you report
 
```

## 2026-12-05 18:58 — 21 diff lines
- items: 71 (supported 25), FP rules 7, chains 1, state mature

```diff
--- service_enumeration_detail@current
+++ service_enumeration_detail@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-16 · OWASP —
-> evidence: 71 items, 26 supported, 7 FP rules, 1 chains
+> evidence: 71 items, 25 supported, 7 FP rules, 1 chains
 > maturity: **mature**
 
 A service's own configuration — signing, binding, authentication method — determines whether its protocol weaknesses are reachable.
@@ -46,9 +46,6 @@
 - A service banner version technique verifies version disclosure by comparing the banner version response against a baseline service that suppresses its version.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a generic banner from a version disclosure that enables targeted exploitation.
   - Sources: <https://www.rfc-editor.org/rfc/rfc6335.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights>
-- Failure to utilize TLS or other strong transport for the login page allows an attacker to modify the login form action, causing the user's credentials to be posted to an arbitrary location.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Failure to utilize TLS or other strong transport for the login page allows an at”) does not occur under a test that isolates that control.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
 - Plus, overly permissive configurations can allow unauthorized access to user data and sensitive information between origins, potentially causing data breaches or exposing vulnerabilities for bad actors to exploit.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the response does not reflect the requesting Origin in Access-Control-Allow-Origin or does not allow credentials for an untrusted origin. Settle it by sending a request with a malicious Origin header and inspecting the CORS response headers; if the origin is not reflected, the permissive exposure is absent.
   - Sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
```
