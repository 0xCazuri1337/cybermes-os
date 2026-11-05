<!-- GENERATED from db/wks.db — do not edit -->
# Service-Specific Configuration Assessment

> surface: `net` · CWE: CWE-16 · OWASP: —
> maturity: **mature** — 26 items, 26 supported, 7 FP rules, 1 chains

A service's own configuration — signing, binding, authentication method — determines whether its protocol weaknesses are reachable.

**Aliases:** service configuration, configuration assessment, service hardening, protocol configuration, misconfigured service

## Prerequisite

- **No exposed-service claim is valid until the documented service inventory is recorded, because a port answering with its documented banner is inventory, not exposure.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if every answering port is in the documented inventory with its expected response; then the enumeration found no undocumented service.
  sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>

## Signal

- **Sequential destination IP probing within a time window is the signal of network service discovery, because ordinary traffic does not sweep addresses in order.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if the sequential connections originate from a documented monitoring or inventory host; then the pattern is administration, not discovery.
  sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
- **An anonymous access signal in the service configuration is verified by comparing an anonymous session response against an authenticated baseline that requires credentials.**  
  `high_confidence` · score 0.908 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates anonymous access as a signal from a service that requires authentication.
  sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>

## Technique

- **Port, vulnerability and wordlist scans discover network services, because each scan records which ports answer and what the service returns.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if every open port corresponds to a documented service with its expected banner; then the scan discovered nothing beyond the known inventory.
  sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
- **The IANA service name and port registry identifies which protocol a port carries, because registration ties each service name to its transport protocol and port number.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the banner contradicts the registered service for the port; then the service is not the registered protocol and further probing must identify it independently.
  sources: <https://www.rfc-editor.org/rfc/rfc6335.html> · <https://nmap.org/docs.html>
- **A default service configuration technique verifies permissive configuration by comparing the default install response against a hardened policy baseline.**  
  `high_confidence` · score 0.924 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a default configuration from a hardened service policy.
  sources: <https://www.rfc-editor.org/rfc/rfc6335.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights>
- **A service banner version technique verifies version disclosure by comparing the banner version response against a baseline service that suppresses its version.**  
  `high_confidence` · score 0.924 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a generic banner from a version disclosure that enables targeted exploitation.
  sources: <https://www.rfc-editor.org/rfc/rfc6335.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights>
- **Whether a service's protocol weaknesses are reachable is decided by that service's own configuration — signing requirements, binding, authentication method and lockout policy — so service identification must be followed by configuration assessment before any weakness is asserted.**  
  `high_confidence` · score 0.8775 · disproved by: If the service enforces signing and strong authentication with lockout applied, then the protocol weaknesses that enumeration would suggest are not reachable and the class yields no finding for that service.
  sources: <https://attack.mitre.org/techniques/T1046/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
- **Plus, overly permissive configurations can allow unauthorized access to user data and sensitive information between origins, potentially causing data breaches or exposing vulnerabilities for bad actors to exploit.**  
  `high_confidence` · score 0.827 · disproved by: Refuted when the response does not reflect the requesting Origin in Access-Control-Allow-Origin or does not allow credentials for an untrusted origin. Settle it by sending a request with a malicious Origin header and inspecting the CORS response headers; if the origin is not reflected, the permissive exposure is absent.
  sources: <https://portswigger.net/web-security/cors/> · <https://snyk.io/blog/security-implications-cors-node-js/>
- **Failure to utilize TLS or other strong transport for the login page allows an attacker to modify the login form action, causing the user's credentials to be posted to an arbitrary location.**  
  `high_confidence` · score 0.7995 · disproved by: Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Failure to utilize TLS or other strong transport for the login page allows an at”) does not occur under a test that isolates that control.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>

## Test

- **A service enumeration test compares the banner version against the vendor advisory, because a banner naming an unaffected version proves no vulnerability.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the banner version is not listed in the advisory or the affected behaviour is absent; then the banner alone proves no vulnerability and the test fails.
  sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
- **NMAP used for remote system discovery and enumeration proves service enumeration when the scan lists services on target hosts.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when an NMAP scan lists no services beyond the baseline and the result matches the no-scan control, so enumeration did not occur. The distinguishing check is the scanned services versus the baseline.
  sources: <https://attack.mitre.org/techniques/T1046/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
- **A host that does not answer ICMP can still be proven up by finding open ports, because a TCP connection attempt that receives a SYN/ACK proves the host and port are reachable.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when TCP probes to the non-responsive host produce no SYN/ACK and match the filtered control, so no open port proved the host up. The distinguishing check is the TCP probe result versus the filtered control.
  sources: <https://attack.mitre.org/techniques/T1046/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
- **A service configuration test verifies detailed service enumeration by comparing the service banner version and patch level against a baseline service with a hardened configuration and no version disclosure.**  
  `high_confidence` · score 0.908 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a listening service from a detailed configuration disclosure that identifies the exact version.
  sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
- **Service version detail is proved by a version request that returns the exact build and patch level of the service.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when the version request returns only a generic product name with no build or patch level detail.
  sources: <https://attack.mitre.org/techniques/T1046/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>

## Validation

- **A service validation compares the probe response against the vendor's documented normal response, because a normal response proves the service behaves as designed.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the probe response matches the documented normal response on both hosts; then no anomalous behaviour is validated.
  sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>

## Fp Rule

- **An open port does not prove the service behind it is exploitable, because exploitability requires anomalous behaviour or a matched advisory beyond the open port.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the benign request produces anomalous behaviour or the version matches an advisory; then the service shows exploitability and the rule does not apply.
  sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
- **A TCP banner that reveals the service name and version is information disclosure and is not an authorization bypass, an authentication weakness, or a remote-code-execution finding; file it under information disclosure only, and only when the version actually maps to a known-vulnerable build.**  
  `high_confidence` · score 0.874 · disproved by: The disclosed version maps to a published CVE with a working exploit path, or the banner itself carries a credential or internal hostname that was not already known to the assessment scope - in which case the disclosure is materially different from a routine version string.
  sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
- **Reject a service_enumeration_detail finding until it is distinguished from the adjacent behaviour this class also covers. "Whether a service's protocol weaknesses are reachable is decided by that service's own configuration — signing requirements, binding, authentication method and lockout policy — so service identification must be followed by configuration..." and "As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**  
  `high_confidence` · score 0.869 · disproved by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "As a result, it is imperative that organizations implement exposure ma" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
  sources: <https://attack.mitre.org/techniques/T1046/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>

## Evidence

- **A convincing observation for this class is: The observable that triggers this false positive is a TCP banner that reveals the service name and version, escalated from information disclosure into an access-control or authentication finding.**  
  `high_confidence` · score 0.838 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (service_enumeration_detail.fp_rule.banner_version_disclosure_is_information_not_control_failure) states the full boundary.
  sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
- **A convincing observation for this class is: Adjacent behaviour that produces the same observable result: As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited.**  
  `high_confidence` · score 0.83 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (service_enumeration_detail.fp_rule.auto.derived) states the full boundary.
  sources: <https://attack.mitre.org/techniques/T1046/> · <https://attack.mitre.org/techniques/T1133/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>

## Variant

- **The cloud variant of service discovery searches for services on other cloud hosts, because cloud addressing lets a scanner enumerate neighbors without the victim's network.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if every discovered cloud service is documented for the tenancy; then no undocumented service was found in the cloud variant.
  sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
- **A Leafminer variant of service enumeration scans network services to search for vulnerabilities in the victim system, because the enumeration pairs each discovered service with a vulnerability check.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when scanning the services returns no vulnerability hits while the baseline host returns hits, so the variant did not search services. The distinguishing check is the vulnerability hits for the target versus the baseline host.
  sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
- **A NetScan variant of service enumeration enumerates network services in victim environments, because the scanner probes ports and records which service answers on each open port.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when the scan returns no services or only the closed-port control result while the baseline host responds, so enumeration did not occur. The distinguishing check is the scanned service list versus the baseline host.
  sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
- **An RDP and SMB variant of service enumeration scans the network for open ports and vulnerable instances of RDP and SMB protocols, because the scan flags both the open port and the protocol version on that port.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when the scan flags no RDP or SMB instances and matches the patched control while the baseline host is flagged, so the variant did not enumerate vulnerable services. The distinguishing check is the flagged instances versus the patched control.
  sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
- **Permissive service configuration is a variant where a service is configured with a permissive policy that allows unauthenticated or unencrypted access.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when the service requires authentication and encryption and a plaintext unauthenticated request is rejected.
  sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>

## False-positive rules

- **Hypothesis:** A service that allows anonymous access proves it is misconfigured
  - **Invalidated by:** the anonymous session could read only the public help text and no configuration or data, so anonymous access exposed nothing sensitive
  - **Rule:** anonymous access is not misconfiguration until it exposes data or control beyond the public surface; compare anonymous and authenticated views

- **Hypothesis:** A default banner proves default credentials will work
  - **Invalidated by:** the default credential was rejected and the service required a changed credential, so the banner did not imply working defaults
  - **Rule:** a default banner is not a working default credential; require the default credential to actually authenticate before reporting

- **Hypothesis:** An open port does not prove the service behind it is exploitable, because exploitability requires anomalous behaviour or a matched advisory beyond the open port.
  - **Invalidated by:** Wrong if the benign request produces anomalous behaviour or the version matches an advisory; then the service shows exploitability and the rule does not apply.
  - **Rule:** An open port does not prove the service behind it is exploitable, because exploitability requires anomalous behaviour or a matched advisory beyond the open port.

- **Hypothesis:** A banner naming a service version proves the service is a known CVE match
  - **Invalidated by:** the banner version was outside the advisory range and the benign probe behaved normally, so no CVE matched
  - **Rule:** a banner version is not a CVE match; require the version to fall inside the advisory range and affected behaviour to be observed
