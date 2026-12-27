# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-27 09:34 — 1 diff lines
- items: 25 (supported 25), FP rules 6, chains 1, state mature

```diff
(initial generation, 2026-12-27)
```

## 2026-12-27 09:47 — 117 diff lines
- items: 25 (supported 25), FP rules 6, chains 1, state mature

```diff
--- service_enumeration@current
+++ service_enumeration@new
@@ -2,7 +2,7 @@
 id: "service_enumeration-hunting"
 name: "Service Enumeration and Fingerprinting"
 class_id: "service_enumeration"
-category: "web"
+category: "network"
 version: "1.0.0"
 status: "active"
 description: Use when hunting Service Enumeration and Fingerprinting in a net target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
@@ -156,3 +156,105 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `skills/network/internal-network/service_enumeration/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id service_enumeration`
+
+
+## Purpose & Scope
+
+Hunting skill for **Service Enumeration and Fingerprinting** (class `service_enumeration`, surface `net`, CWE CWE-200, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 25 curated items (25 supported), 6 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+
+
+## Trigger Conditions
+
+- A service enumeration signal is a banner grab response that identifies the service fingerprint, verified by comparing it against a baseline with no banner.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a banner signal from a service that is merely listening.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8>
+
+
+## Prerequisites & Inputs
+
+Target access, scope confirmation and credentials as required by the engagement. Record every input in the evidence bundle before testing.
+
+
+## Authorization Requirements
+
+Explicit, written authorization for the engagement scope is required before any request leaves the lab. This skill carries `can_authorize: false` and `execution_allowed: false`; it may only be run against targets present in an approved allowlist. Stop immediately if scope or authorization is ambiguous.
+
+
+## Methodology
+
+- A full port scan with nmap -p- -sV identifies all 65535 ports and the services running on each, providing complete attack surface visibility.  _(merged 1 duplicate row(s))_
+  - **Disproof:** All 65535 ports are filtered by a firewall, or scan time constraints prevent full coverage.
+  - Sources: <https://dev.to/alvinseyidov/networking-for-cybersecurity-part-5-scanning-enumeration-fingerprinting-344p> · <https://sammyha.github.io/notes/CPTS/Nmap/Service%20Enumeration/>
+- A service enumeration sweep verifies masscan-style discovery by comparing the open service listing against a baseline sweep where no ports respond.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a network sweep from an actual service listing.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8>
+- A service enumeration technique verifies service discovery by comparing port scan banner responses against a closed-port baseline.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a port scan from actual service enumeration with fingerprinting.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/book/man-briefoptions.html>
+- Banner grabbing connects to a service and reads its initial response, revealing service name, version, and OS hints.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The service sends no banner, or banners are stripped by a reverse proxy or load balancer.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://github.com/jesse12-21/nmap-network-recon/blob/main/README.md> · <https://sammyha.github.io/notes/CPTS/Nmap/Service%20Enumeration/>
+- Common methods to acquire a listing of services include port, vulnerability, and wordlist scans, so a wordlist scan is a legitimate service discovery step before any exploit attempt.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the wordlist probes return no service identifications beyond the baseline banners and match the random-probe control, so the wordlist does not discover services The distinguishing check is the service identifications from the wordlist probes versus the identifications from the random non-dictionary probes If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
+- Full TCP port scanning with service version detection is the entry step that establishes which attack surface exists before any technique is attempted.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the target is unreachable or filters the scan so that no port state is observable, in which case the scan yields no attack surface at all.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://cwe.mitre.org/data/definitions/200.html> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/02.%20Information%20Gathering/10.%20Network%20Enumeration%20with%20Nmap/Network%20Enumeration%20with%20Nmap.md>
+- Nmap service version detection with -sV probes open ports to identify the running service and its version.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Ports are filtered or closed, or version detection returns no match for any service.
+  - Sources: <https://dev.to/alvinseyidov/networking-for-cybersecurity-part-5-scanning-enumeration-fingerprinting-344p> · <https://github.com/jesse12-21/nmap-network-recon/blob/main/README.md>
+- Port and service scanning is used to acquire the list of open services and their banners, and that list is what determines which technique is even applicable to a host.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the scan is run inside an authorized scope and the banners collected match the documented services for every host in that scope, then no unexpected service surface was found and there is nothing to report.
+  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://www.rfc-editor.org/rfc/rfc6335.html>
+- Third-party SMB servers may disable or not support SMB signing, so enumerating signing support across hosts identifies the unsigned population where session tampering is feasible.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when all hosts in the set report signing required and the unsigned host list matches the non-SMB control, so no unsigned SMB population was identified The distinguishing check is the unsigned host list from the signing queries versus the host list from the non-SMB control probe If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
+
+
+## Tool Requirements
+
+Use the tools named in the technique list (httpx, nuclei, ffuf, burp, curl or equivalents as appropriate). Record the exact tool, version and invocation in the evidence bundle so every result is reproducible.
+
+
+## Evidence Collection
+
+- A convincing observation for this class is: The observable that triggers this false positive is a port scan result listing open TCP ports on an internet-facing host, filed directly as a vulnerability.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (service_enumeration.fp_rule.open_port_alone_is_not_a_finding) states the full boundary.
+  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
+
+
+## Validation & False-Positive Rejection
+
+- An RDP session is confirmed malicious only when the account's enumeration-derived RDP access rights and the origin of its credential both support the session; rights alone or a successful session alone are insufficient.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Proof the claim wrong would be a session where the account holds no enumerated RDP right to the destination yet the session succeeded, or one where the credential was legitimately issued to the operator but the session still carried a non-standard channel and created a forward -- in either case rights and credential origin would not have discriminated the finding, and channel plus process evidence would have to be the deciding signal.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
+- Where policy requires both outbound and inbound signing, a host that accepts unsigned sessions fails validation, so each host must be checked against the required direction combination.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when unsigned sessions are rejected in both directions on every host and match the fully signed baseline, so no host accepts unsigned traffic The distinguishing check is the session result for unsigned outbound and unsigned inbound probes versus the fully signed baseline session result If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
+
+Reject a candidate unless it survives the validation bar above and none of the false-positive rules below apply. A finding that cannot be reproduced deterministically is not a finding.
+- **A banner that names a service proves the service is vulnerable** — killed by: the banner version was not listed in the advisory and no affected behaviour was observed, so the banner alone proved no vulnerability
+- **An open port proves the service behind it is exploitable** — killed by: the service responded normally to the benign request and showed no anomalous behaviour, so the open port alone proved no exploitability
+- **RDP sessions arriving from a known administrator workstation, a sanctioned jump host, or a training lab endpoint are expected and must not be reported as exposed-service misuse.** — killed by: Proof the rule wrong would be a session from a sanctioned jump host that is demonstrably not sanctioned operator work -- carrying a non-standard virtual channel, running bulk transfer, or creating a port-forwarding rule on the destination -- which would mean the exemption must be conditioned on channel and process evidence rather than on source host alone.
+- **NetBIOS null-session listing of shares proves SMB share enumeration** — killed by: the anonymous open was denied and only the authenticated open succeeded, so enumeration listed but did not expose the share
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
+- CWE: CWE-200
+- Full class document and provenance: see the digest linked below.
+
+
+## Version History
+
+- 1.0.0: regenerated from the canonical store by wks/skillgen.py; content derived from gated, cited items only.
```
