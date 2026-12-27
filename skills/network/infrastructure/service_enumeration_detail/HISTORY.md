# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-27 09:34 — 1 diff lines
- items: 26 (supported 26), FP rules 7, chains 1, state mature

```diff
(initial generation, 2026-12-27)
```

## 2026-12-27 09:47 — 116 diff lines
- items: 26 (supported 26), FP rules 7, chains 1, state mature

```diff
--- service_enumeration_detail@current
+++ service_enumeration_detail@new
@@ -2,7 +2,7 @@
 id: "service_enumeration_detail-hunting"
 name: "Service-Specific Configuration Assessment"
 class_id: "service_enumeration_detail"
-category: "web"
+category: "network"
 version: "1.0.0"
 status: "active"
 description: Use when hunting Service-Specific Configuration Assessment in a net target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
@@ -162,3 +162,104 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `skills/network/infrastructure/service_enumeration_detail/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id service_enumeration_detail`
+
+
+## Purpose & Scope
+
+Hunting skill for **Service-Specific Configuration Assessment** (class `service_enumeration_detail`, surface `net`, CWE CWE-16, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 26 curated items (26 supported), 7 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+
+
+## Trigger Conditions
+
+- An anonymous access signal in the service configuration is verified by comparing an anonymous session response against an authenticated baseline that requires credentials.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates anonymous access as a signal from a service that requires authentication.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
+- Sequential destination IP probing within a time window is the signal of network service discovery, because ordinary traffic does not sweep addresses in order.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the sequential connections originate from a documented monitoring or inventory host; then the pattern is administration, not discovery.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
+
+
+## Prerequisites & Inputs
+
+- No exposed-service claim is valid until the documented service inventory is recorded, because a port answering with its documented banner is inventory, not exposure.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every answering port is in the documented inventory with its expected response; then the enumeration found no undocumented service.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
+
+
+## Authorization Requirements
+
+Explicit, written authorization for the engagement scope is required before any request leaves the lab. This skill carries `can_authorize: false` and `execution_allowed: false`; it may only be run against targets present in an approved allowlist. Stop immediately if scope or authorization is ambiguous.
+
+
+## Methodology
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
+
+## Tool Requirements
+
+Use the tools named in the technique list (httpx, nuclei, ffuf, burp, curl or equivalents as appropriate). Record the exact tool, version and invocation in the evidence bundle so every result is reproducible.
+
+
+## Evidence Collection
+
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (service_enumeration_detail.fp_rule.auto.derived) states the full boundary.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://attack.mitre.org/techniques/T1133/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
+- A convincing observation for this class is: The observable that triggers this false positive is a TCP banner that reveals the service name and version, escalated from information disclosure into an access-control or authentication finding.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (service_enumeration_detail.fp_rule.banner_version_disclosure_is_information_not_control_failure) states the full boundary.
+  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
+
+
+## Validation & False-Positive Rejection
+
+- A service validation compares the probe response against the vendor's documented normal response, because a normal response proves the service behaves as designed.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the probe response matches the documented normal response on both hosts; then no anomalous behaviour is validated.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
+
+Reject a candidate unless it survives the validation bar above and none of the false-positive rules below apply. A finding that cannot be reproduced deterministically is not a finding.
+- **A service that allows anonymous access proves it is misconfigured** — killed by: the anonymous session could read only the public help text and no configuration or data, so anonymous access exposed nothing sensitive
+- **A default banner proves default credentials will work** — killed by: the default credential was rejected and the service required a changed credential, so the banner did not imply working defaults
+- **An open port does not prove the service behind it is exploitable, because exploitability requires anomalous behaviour or a matched advisory beyond the open port.** — killed by: Wrong if the benign request produces anomalous behaviour or the version matches an advisory; then the service shows exploitability and the rule does not apply.
+- **A banner naming a service version proves the service is a known CVE match** — killed by: the banner version was outside the advisory range and the benign probe behaved normally, so no CVE matched
+
+
+## Output Format
+
+Emit a structured finding: title, class_id, target, endpoint, severity, hypothesis, reproduction steps, evidence ids, impact and remediation. Link every claim to the evidence rows that support it.
+
+
+## Failure & Stop Conditions
+
+Stop when the target is out of scope, authorization is ambiguous, the technique is destructive without permission, or the validation bar cannot be met. Record the stop reason in the evidence bundle.
+
+
+## References & Provenance
+
+- CWE: CWE-16
+- Full class document and provenance: see the digest linked below.
+
+
+## Version History
+
+- 1.0.0: regenerated from the canonical store by wks/skillgen.py; content derived from gated, cited items only.
```
