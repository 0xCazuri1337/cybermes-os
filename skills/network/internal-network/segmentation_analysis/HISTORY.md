# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-27 09:34 — 1 diff lines
- items: 28 (supported 28), FP rules 7, chains 1, state mature

```diff
(initial generation, 2026-12-27)
```

## 2026-12-27 09:47 — 116 diff lines
- items: 28 (supported 28), FP rules 7, chains 1, state mature

```diff
--- segmentation_analysis@current
+++ segmentation_analysis@new
@@ -2,7 +2,7 @@
 id: "segmentation_analysis-hunting"
 name: "Network Segmentation Analysis"
 class_id: "segmentation_analysis"
-category: "web"
+category: "network"
 version: "1.0.0"
 status: "active"
 description: Use when hunting Network Segmentation Analysis in a net target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
@@ -165,3 +165,104 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `skills/network/internal-network/segmentation_analysis/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id segmentation_analysis`
+
+
+## Purpose & Scope
+
+Hunting skill for **Network Segmentation Analysis** (class `segmentation_analysis`, surface `net`, CWE CWE-1188, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 28 curated items (28 supported), 7 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+
+
+## Trigger Conditions
+
+- A segmentation signal is private addressing that marks the boundary between segments, verified by comparing the subnet route against the baseline private range.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates private addressing as a boundary marker from public addressing that is already internet-routed.
+  - Sources: <https://attack.mitre.org/techniques/T1090/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
+- Remote system discovery traffic between segments is the signal of a segmentation failure, because discovery utilities enumerate hosts the boundary was supposed to hide.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every discovery command targets hosts inside the originating segment or originates from a documented monitoring host; then the traffic is in-segment inventory, not cross-segment discovery.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
+- Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Proof the claim wrong would be a segmentation detection that generalises across estates without per-environment input -- a rule that fires on a real re-routed RDP session in an environment where it was never tuned and suppresses nothing else; or documentation showing the underlying protocol itself yields a fixed indicator that identifies the attack without baseline comparison.
+  - Sources: <https://academy.hackthebox.com/catalogue/paths> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
+
+
+## Prerequisites & Inputs
+
+- No boundary claim is valid until the enterprise address plan assigns each segment its ranges, because a rule mentioning a subnet proves nothing about which hosts the subnet contains.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the probe host's segment membership cannot be established from the address plan; then the probe's origin is unknown and the boundary verdict is uninterpretable.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1122.html>
+
+
+## Authorization Requirements
+
+Explicit, written authorization for the engagement scope is required before any request leaves the lab. This skill carries `can_authorize: false` and `execution_allowed: false`; it may only be run against targets present in an approved allowlist. Stop immediately if scope or authorization is ambiguous.
+
+
+## Methodology
+
+- A VLAN segmentation technique probes adjacent segments by comparing tag responses against the baseline VLAN assignment to verify route isolation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates VLAN tagging from actual network boundary enforcement.
+  - Sources: <https://attack.mitre.org/techniques/T1090/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
+- Attackers chain pivots through compromised hosts to reach segments that are not directly accessible from the initial foothold.  _(merged 1 duplicate row(s))_
+  - **Disproof:** No route exists between segments and firewall rules deny cross-segment traffic by default.
+  - Sources: <https://alexsusanu.com/kb/pentesting/pentest_network_pivoting_guide/> · <https://hive.blog/hive-196387/@scipio/learn-ethical-hacking-34-pivoting-and-lateral-movement-spreading-through-networks>
+- Enumerating domain computers crosses segment boundaries, because directory queries return hosts from every segment regardless of network segmentation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the directory returns only hosts inside the originating segment or the query is refused; then enumeration does not cross the boundary and no segmentation gap is shown.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html> · <https://www.atomicredteam.io/docs/atomics/T1018>
+- In an inadequately segmented network, compromising a single interlinked device is sufficient to reach lateral movement across connected devices, so segmentation analysis must test whether one foothold actually crosses a barrier.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Pivot attempts from a single compromised asset that are blocked at every zone boundary would refute the claim for that network.
+  - Sources: <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
+- Private address space defines the internal boundary as a routing property — private addresses must not be propagated across inter-enterprise links — so segmentation claims are testable against forwarding behaviour rather than against policy documents.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If forwarding between segments is verifiably blocked at the routing layer and no dual-homed host bridges the boundary, then the segmentation control holds for the paths tested and the claim of a segmentation gap is not supported.
+  - Sources: <https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml> · <https://www.rfc-editor.org/rfc/rfc1918.html>
+- RFC 1918 private address blocks define the segments a segmentation analysis must treat as internal, because hosts inside those blocks are reachable only through the enterprise network.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the restricted service is not inside any private block or is reachable from a public address; then the segment boundary under test is not the private-range boundary and the analysis is mis-scoped.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
+- VLAN hopping via switch spoofing or double-tagging lets an attacker escape a restricted VLAN and reach other segments.  _(merged 1 duplicate row(s))_
+  - **Disproof:** DTP is disabled and ports are hardcoded as access, or VLAN hopping attempts are detected and blocked.
+  - Sources: <https://a7.de/en/services/penetration-testing/network/> · <https://primethreat.com/network-security/>
+
+
+## Tool Requirements
+
+Use the tools named in the technique list (httpx, nuclei, ffuf, burp, curl or equivalents as appropriate). Record the exact tool, version and invocation in the evidence bundle so every result is reproducible.
+
+
+## Evidence Collection
+
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (segmentation_analysis.fp_rule.auto.derived) states the full boundary.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://academy.hackthebox.com/catalogue/paths> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
+
+
+## Validation & False-Positive Rejection
+
+- A segmentation validation compares what a firewall rule allows against what a probe from the claimed subnet actually reaches, because rule text mentioning a subnet does not expose it.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the probe from the subnet is refused despite the rule mentioning the subnet; then the rule does not expose the service and the validation fails.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1122.html>
+
+Reject a candidate unless it survives the validation bar above and none of the false-positive rules below apply. A finding that cannot be reproduced deterministically is not a finding.
+- **Two hosts that can ping each other prove no segmentation exists** — killed by: the restricted service was unreachable and only the public service responded, so ping reachability did not imply segment access
+- **A firewall rule that mentions a subnet proves the subnet is exposed** — killed by: the probe from the subnet could not reach the restricted port despite the rule mentioning the subnet, so the rule did not expose it
+- **A segmentation finding is a false positive unless the known-infrastructure inventory behind it -- domain controllers, DNS servers, time ranges, critical segments -- was actually populated for that environment.** — killed by: Proof the rule wrong would be an environment where a properly populated inventory still produces a finding on a peer that is in fact sanctioned, showing the inventory was incomplete rather than the rule too strict; or evidence that the rule flagged a peer absent from the inventory but authorised by an out-of-band process, which would mean the inventory itself must be reconciled before any of its findings are trusted.
+- **Two hosts that can ping each other do not prove segmentation failure, because ICMP reachability does not imply access to the restricted service behind the boundary.** — killed by: Wrong if the restricted service itself answers the probe from the restricted segment; then the boundary fails on the service path regardless of ping.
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
+- CWE: CWE-1188
+- Full class document and provenance: see the digest linked below.
+
+
+## Version History
+
+- 1.0.0: regenerated from the canonical store by wks/skillgen.py; content derived from gated, cited items only.
```
