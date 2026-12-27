# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-27 09:34 — 1 diff lines
- items: 29 (supported 29), FP rules 7, chains 1, state mature

```diff
(initial generation, 2026-12-27)
```

## 2026-12-27 09:47 — 120 diff lines
- items: 29 (supported 29), FP rules 7, chains 1, state mature

```diff
--- tunneling_pivoting@current
+++ tunneling_pivoting@new
@@ -2,7 +2,7 @@
 id: "tunneling_pivoting-hunting"
 name: "Tunneling and Pivoting"
 class_id: "tunneling_pivoting"
-category: "web"
+category: "network"
 version: "1.0.0"
 status: "active"
 description: Use when hunting Tunneling and Pivoting in a net target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
@@ -171,3 +171,108 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `skills/network/internal-network/tunneling_pivoting/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id tunneling_pivoting`
+
+
+## Purpose & Scope
+
+Hunting skill for **Tunneling and Pivoting** (class `tunneling_pivoting`, surface `net`, CWE CWE-200, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 29 curated items (29 supported), 7 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+
+
+## Trigger Conditions
+
+- A detection signal fires when anomalous process-to-network relationships coincide with large asymmetric flows and port usage mismatches, indicating encapsulated tunneling traffic.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the same flow pattern occurs on baseline hosts without tunneling processes; then the pattern is ordinary and must not fire.
+  - Sources: <https://attack.mitre.org/techniques/T1572/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a>
+
+
+## Prerequisites & Inputs
+
+- A tunnel requires two controlled and connected machines, so control of both ends plus connectivity between them is the prerequisite for any pivot claim.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the tunnel bridges traffic with only one controlled end; then the two-machine prerequisite is misidentified.
+  - Sources: <https://attack.mitre.org/techniques/T1090/> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
+
+
+## Authorization Requirements
+
+Explicit, written authorization for the engagement scope is required before any request leaves the lab. This skill carries `can_authorize: false` and `execution_allowed: false`; it may only be run against targets present in an approved allowlist. Stop immediately if scope or authorization is ambiguous.
+
+
+## Methodology
+
+- A pivot is established by tunnelling traffic for a second network segment through the already-compromised host, which carries no credentials of its own.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the compromised host cannot open outbound connections to the second segment, or no listener can be bound on the far side, so the tunnel never carries traffic.
+  - Sources: <https://attack.mitre.org/techniques/T1090/> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/04.%20Exploitation/20.%20Pivoting%2C%20Tunneling%20%26%20Port%20Forwarding/Pivoting%2C%20Tunneling%20%26%20Port%20Forwarding.md>
+- A tunnel carries one protocol inside another, so a reachability that policy forbids directly can be reintroduced through a host both sides accept — the boundary that matters is the tunnel endpoint, not the inner protocol.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If egress from the compromised segment is filtered such that no permitted-protocol channel to an attacker-controlled or third host can carry an inner session, and no dual-homed host bridges the segments, then the tunnel cannot reintroduce the forbidden reachability.
+  - Sources: <https://attack.mitre.org/techniques/T1090/> · <https://www.rfc-editor.org/rfc/rfc4459.html>
+- An internal proxy on a compromised system conceals the true destination of traffic while reducing the need for numerous external connections, so the compromised host is the pivot.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if traffic through the compromised system never reaches the intended internal destination; then the proxy concealed nothing because it carried nothing.
+  - Sources: <https://attack.mitre.org/techniques/T1090/001/> · <https://www.rfc-editor.org/rfc/rfc1928.html>
+- External connection proxies mask the destination of command and control traffic and are typically implemented with port redirectors on infrastructure outside the victim environment.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the redirector does not forward to the intended destination or the victim connects directly anyway; then the external proxy masked nothing.
+  - Sources: <https://attack.mitre.org/techniques/T1090/002/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a>
+- Protocol tunneling encapsulates traffic so that SMB, RDP or other filtered traffic reaches its destination even when direct routing would be blocked by network appliances.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the encapsulated probe never arrives at the internal host or arrives un-decapsulated; then encapsulation did not route the filtered traffic.
+  - Sources: <https://attack.mitre.org/techniques/T1572/> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
+- SSH tunneling forwards arbitrary data over an encrypted SSH tunnel, so a compromised host with SSH access becomes a pivot to otherwise unreachable internal services.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the SSH tunnel carries only the SSH session itself and forwarded data never reaches the internal service; then no tunneling pivot was established.
+  - Sources: <https://attack.mitre.org/techniques/T1572/> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
+- This is known as pivoting and enables lateral movement through the network.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This is known as pivoting and enables lateral movement through the network.”) does not occur under a test that isolates that control.
+  - Sources: <https://attack.mitre.org/techniques/T1090/> · <https://hackertarget.com/ssh-examples-tunnels/>
+- Tunneling is a technique that allows us to encapsulate traffic within another protocol so that it looks like a benign traffic stream.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Tunneling is a technique that allows us to encapsulate traffic within another pr”) does not occur under a test that isolates that control.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://www.microsoft.com/en-us/security/blog/2026/08/28/terminalfix-campaign-deploys-reverse-tunnel-through-multistage-intrusion/>
+- Using one compromised machine to access another is called pivoting and allows us to access networks and resources that are not directly accessible to us through the compromised host.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Using one compromised machine to access another is called pivoting and allows us”) does not occur under a test that isolates that control.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://www.microsoft.com/en-us/security/blog/2026/08/28/terminalfix-campaign-deploys-reverse-tunnel-through-multistage-intrusion/> · <https://hackertarget.com/ssh-examples-tunnels/>
+
+
+## Tool Requirements
+
+Use the tools named in the technique list (httpx, nuclei, ffuf, burp, curl or equivalents as appropriate). Record the exact tool, version and invocation in the evidence bundle so every result is reproducible.
+
+
+## Evidence Collection
+
+Capture request/response pairs, payloads, timestamps and response hashes for every probe. Store them as evidence rows linked to the finding; an unrecorded observation is not evidence.
+
+
+## Validation & False-Positive Rejection
+
+- A SOCKS exfiltration validation confirms a SOCKS proxy tunnelled access from internal shares and repositories, because the flow pattern distinguishes proxy exfiltration from ordinary file access.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the flows match the ordinary direct-access baseline; then no proxy tunnel exfiltration is validated.
+  - Sources: <https://attack.mitre.org/techniques/T1572/> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
+- A portproxy validation confirms a new key under the PortProxy registry path before claiming a Windows pivot, because the registry key is the persistent evidence of the forwarding rule.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the registry path holds no anomalous entry while forwarding is claimed; then no persistent portproxy pivot exists on the host.
+  - Sources: <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a> · <https://www.rfc-editor.org/rfc/rfc1928.html>
+- A tunneling validation checks for encapsulated-protocol process relationships such as RDP over SSH, because the process pattern is the evidence that a tunnel exists.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the same processes show no encapsulated traffic pattern on the baseline; then the process relationship alone does not validate tunneling.
+  - Sources: <https://attack.mitre.org/techniques/T1572/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a>
+
+Reject a candidate unless it survives the validation bar above and none of the false-positive rules below apply. A finding that cannot be reproduced deterministically is not a finding.
+- **DNS traffic to an external resolver proves DNS tunnelling** — killed by: the queries contained only ordinary names and no encoded data, so no tunnelling payload was present
+- **A host that can reach the internet proves pivoting is possible** — killed by: the controlled address was unreachable and outbound traffic was filtered, so no external pivot was actually available
+- **A port forward or tunnel bound to the loopback interface is not a pivot channel and cannot be reached by the attacker.** — killed by: Would be wrong where an SSH client-side forward plus a local relay on the tester box chains the loopback listener into an externally reachable proxy.
+- **SSH agent forwarding enabled on a session proves pivoting through the agent** — killed by: the forwarded agent refused the onward authentication and no pivot session was established, so forwarding alone did not pivot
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
