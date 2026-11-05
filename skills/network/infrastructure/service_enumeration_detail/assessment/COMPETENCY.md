# Methodology — Service-Specific Configuration Assessment

> Derived from 26 verified items. Regenerate with `python -m wks.methodgen --class service_enumeration_detail --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** A service's own configuration — signing, binding, authentication method — determines whether its protocol weaknesses are reachable.

**References.** CWE-16

## 1. Preconditions

_Nothing below is reachable until these hold. Confirm each against the target before spending time on the technique._

**No exposed-service claim is valid until the documented service inventory is recorded, because a port answering with its documented banner is inventory, not exposure.**

Mechanism: the prerequisite lists documented services per host and port, then replays the enumeration probe and compares each answer against the inventory. Only undocumented answers advance to an exposure claim. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if every answering port is in the documented inventory with its expected response; then the enumeration found no undocumented service.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1046/); [nmap.org](https://nmap.org/docs.html)

## 2. Reconnaissance signals

_What to look for while mapping the surface, and where each signal tells you the rest of the procedure is worth running._

**Sequential destination IP probing within a time window is the signal of network service discovery, because ordinary traffic does not sweep addresses in order.**

Mechanism: a scanner walks destination addresses and ports in sequence, producing correlated socket connections across many hosts. Detection correlates process creation, socket connections and sequential probing. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the sequential connections originate from a documented monitoring or inventory host; then the pattern is administration, not discovery.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1046/); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc6335.html)

**An anonymous access signal in the service configuration is verified by comparing an anonymous session response against an authenticated baseline that requires credentials.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the service configuration with an anonymous session and compare against an authenticated baseline; verify the signal only when anonymous access returns data. Replay the probe to confirm the differential.

- *Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates anonymous access as a signal from a service that requires authentication.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1046/); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc6335.html)

## 3. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Port, vulnerability and wordlist scans discover network services, because each scan records which ports answer and what the service returns.**

Mechanism: a scan sends traffic to each port and records open ports plus banner and probe responses. The hunter compares scan results against a baseline of documented services to identify undocumented listeners. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if every open port corresponds to a documented service with its expected banner; then the scan discovered nothing beyond the known inventory.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1046/); [nmap.org](https://nmap.org/docs.html)

**The IANA service name and port registry identifies which protocol a port carries, because registration ties each service name to its transport protocol and port number.**

Mechanism: the registry records the service name alongside TCP or UDP port assignment, so an enumerator maps an open port to its registered service before probing. The hunter compares the observed banner against the registered service for that port. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the banner contradicts the registered service for the port; then the service is not the registered protocol and further probing must identify it independently.
- *Evidence:* high_confidence — [nmap.org](https://nmap.org/docs.html); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc6335.html)

**A default service configuration technique verifies permissive configuration by comparing the default install response against a hardened policy baseline.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the default configuration and compare against a hardened policy baseline; verify only when the default install returns the permissive configuration. Record the request response and replay.

- *Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a default configuration from a hardened service policy.
- *Evidence:* high_confidence — [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc6335.html)

**A service banner version technique verifies version disclosure by comparing the banner version response against a baseline service that suppresses its version.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the banner and compare the version against a baseline that suppresses version; verify only when the exact build is disclosed. Replay the probe and compare the baseline.

- *Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a generic banner from a version disclosure that enables targeted exploitation.
- *Evidence:* high_confidence — [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc6335.html)

**Whether a service's protocol weaknesses are reachable is decided by that service's own configuration — signing requirements, binding, authentication method and lockout policy — so service identification must be followed by configuration assessment before any weakness is asserted.**

This is the step that separates an enumeration report from a finding. The same open port with the same banner is a different risk depending on whether the protocol requires signing, whether the authentication method is replayable, and whether failed attempts are locked out — and the configuration values that decide it are precisely the ones an attacker must get right for their technique to work. The two exemplar controls are authentication policy (multi-factor defeats replayable credential attacks; account lockout is the common protection against brute force but must be balanced so it cannot itself be used to deny service by locking other users out) and the protocol configuration of the service itself. So the assessment procedure is: identify the service, read its authentication and signing configuration, then evaluate the specific weakness against that configuration. A weakness reported without the configuration step is a hypothesis, and its disproof lives in the configuration.

- *Disproof:* If the service enforces signing and strong authentication with lockout applied, then the protocol weaknesses that enumeration would suggest are not reachable and the class yields no finding for that service.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1046/); [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)

**Plus, overly permissive configurations can allow unauthorized access to user data and sensitive information between origins, potentially causing data breaches or exposing vulnerabilities for bad actors to exploit.**

OP. Typical use cases for CORS include loading resources from content delivery networks (CDNs), requesting APIs across multiple domains, and facilitating third-party integration. However, improperly implementing CORS in your application poses security risks. You may open your app to a cross-site request forgery (CSRF) attack, which tricks users into performing unwanted actions on the application. Plus, overly permissive configurations can allow unauthorized access to user data and sensitive information between origins, potentially causing data breaches or exposing vulnerabilities for bad actors to exploit. For instance, you may be tempted to use the allow all wildcard, denoted by an asterisk ( * ), for the Access-Control-Allow-Origin HTTP header value. This CORS configuration permits any origin to interact with your application, opening the door to potential vulnerability. So, instead, opt for specific, restrictive configurations. For dynamic settings of allowed origins, consider leveraging environ

- *Disproof:* Refuted when the response does not reflect the requesting Origin in Access-Control-Allow-Origin or does not allow credentials for an untrusted origin. Settle it by sending a request with a malicious Origin header and inspecting the CORS response headers; if the origin is not reflected, the permissive exposure is absent.
- *Evidence:* high_confidence — [portswigger.net](https://portswigger.net/web-security/cors/); [snyk.io](https://snyk.io/blog/security-implications-cors-node-js/)

**Failure to utilize TLS or other strong transport for the login page allows an attacker to modify the login form action, causing the user's credentials to be posted to an arbitrary location.**

and forgets to log out. Another person could then use that active session. If we don't verify the current password, this other person may be able to change the password. 
 
 Transmit Passwords Only Over TLS or Other Strong Transport ¶ 
 See: Transport Layer Security Cheat Sheet 
 The login page and all subsequent authenticated pages must be exclusively accessed over TLS or other strong transport. Failure to utilize TLS or other strong transport for the login page allows an attacker to modify the login form action, causing the user's credentials to be posted to an arbitrary location. Failure to utilize TLS or other strong transport for authenticated pages after login enables an attacker to view the unencrypted session ID and compromise the user's authenticated session. 
 Require Re-authentication for Sensitive Features ¶ 
 In order to mitigate CSRF and session hijacking, it's important to require the current credentials for an account before updating sensitive account informa

- *Disproof:* Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Failure to utilize TLS or other strong transport for the login page allows an at”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html); [claroty.com](https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems)

## 4. Validation

_How to prove the finding rather than infer it. A technique that cannot be validated must not be reported._

**A service validation compares the probe response against the vendor's documented normal response, because a normal response proves the service behaves as designed.**

Mechanism: the validator sends a benign probe, records the response status and body, and compares both against the documented normal response and against a baseline from a known-good host. A differential validates anomalous behaviour. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the probe response matches the documented normal response on both hosts; then no anomalous behaviour is validated.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1046/); [nmap.org](https://nmap.org/docs.html)

## 5. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**An open port does not prove the service behind it is exploitable, because exploitability requires anomalous behaviour or a matched advisory beyond the open port.**

Mechanism: the rejection rule sends a benign request and compares the response against the vendor's documented normal response. A normal response confirms the rule; anomalous behaviour defeats it. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the benign request produces anomalous behaviour or the version matches an advisory; then the service shows exploitability and the rule does not apply.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1046/); [nmap.org](https://nmap.org/docs.html)

**A TCP banner that reveals the service name and version is information disclosure and is not an authorization bypass, an authentication weakness, or a remote-code-execution finding; file it under information disclosure only, and only when the version actually maps to a known-vulnerable build.**

The observable that triggers this false positive is a TCP banner that reveals the service name and version, escalated from information disclosure into an access-control or authentication finding. The banner is read without authenticating, so nothing was bypassed and no trust boundary was crossed; CAPEC rates port-scanning-derived information of this kind as low severity, and exposure management treats an open port as risk only once a vulnerability is located on it. Two conditions lift the banner out of this rule: the disclosed version maps to a published CVE with a demonstrated exploit path, or the banner itself discloses a credential or an internal hostname that was not already inside the assessment scope. Absent those, the banner is reconnaissance output and belongs in neither an authorization nor an authentication finding.

- *Disproof:* The disclosed version maps to a published CVE with a working exploit path, or the banner itself carries a credential or internal hostname that was not already known to the assessment scope - in which case the disclosure is materially different from a routine version string.
- *Evidence:* high_confidence — [capec.mitre.org](https://capec.mitre.org/data/definitions/300.html); [claroty.com](https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems)

**Reject a service_enumeration_detail finding until it is distinguished from the adjacent behaviour this class also covers. "Whether a service's protocol weaknesses are reachable is decided by that service's own configuration — signing requirements, binding, authentication method and lockout policy — so service identification must be followed by configuration..." and "As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: Whether a service's protocol weaknesses are reachable is decided by that service's own configuration — signing requirements, binding, authentication method and lockout policy — so service identification must be followed by configuration...

Adjacent behaviour that produces the same observable result: As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

- *Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "As a result, it is imperative that organizations implement exposure ma" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1046/); [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)

## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Known bypasses, Chaining, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
