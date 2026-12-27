# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-27 09:34 — 1 diff lines
- items: 25 (supported 25), FP rules 6, chains 1, state mature

```diff
(initial generation, 2026-12-27)
```

## 2026-12-27 09:47 — 115 diff lines
- items: 25 (supported 25), FP rules 6, chains 1, state mature

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -2,7 +2,7 @@
 id: "internal_recon-hunting"
 name: "Internal Network Reconnaissance"
 class_id: "internal_recon"
-category: "web"
+category: "network"
 version: "1.0.0"
 status: "active"
 description: Use when hunting Internal Network Reconnaissance in a net target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
@@ -165,3 +165,103 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `skills/network/internal-network/internal_recon/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id internal_recon`
+
+
+## Purpose & Scope
+
+Hunting skill for **Internal Network Reconnaissance** (class `internal_recon`, surface `net`, CWE CWE-200, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 25 curated items (25 supported), 6 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+
+
+## Trigger Conditions
+
+- A burst of network enumeration utilities in short succession is the signal of internal reconnaissance, because legitimate administration rarely chains discovery tools.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every enumeration command belongs to a documented administrator's session; then the burst is administration, not reconnaissance.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
+- An internal reconnaissance signal is a subnet response that marks the internal network range, verified by comparing the route against the baseline private range.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a subnet signal from an internet-facing address.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
+
+
+## Prerequisites & Inputs
+
+- Hosts responding to ping do not prove the internal network is mapped, because mapping requires the hosts' services to be reachable, not merely the hosts themselves.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if only public services respond and internal services are unreachable; then ping mapped hosts but not the internal network.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
+
+
+## Authorization Requirements
+
+Explicit, written authorization for the engagement scope is required before any request leaves the lab. This skill carries `can_authorize: false` and `execution_allowed: false`; it may only be run against targets present in an approved allowlist. Stop immediately if scope or authorization is ambiguous.
+
+
+## Methodology
+
+- Adversaries list other systems by address or hostname to prepare lateral movement, because the listing reveals which hosts are worth targeting next.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the listing returns no other systems or every listed system is unreachable; then no movement target was discovered.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
+- An internal pivot reconnaissance technique verifies pivoting by comparing reachability to an internal host through the pivot against a direct baseline that fails.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates pivot capability from actual internal network reachability.
+  - Sources: <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
+- An internal service enumeration technique compares internal service responses against a baseline closed port to verify internal reconnaissance.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates port scanning activity from actual internal service enumeration.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
+- If you need to know which tenant an event came from, this is how. */\n| WHERE user.name == \"svc-deploy\" AND event.category == \"authentication\"\n| KEEP _index, @timestamp, event.action, source.ip, host.name\n /* KEEP is not cosmetic.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“If you need to know which tenant an event came from, this is how. */\n| WHERE us”) does not occur under a test that isolates that control.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
+- Internal host discovery begins with a ping sweep or ARP scan to enumerate live hosts on adjacent subnets before port scanning.  _(merged 1 duplicate row(s))_
+  - **Disproof:** No live hosts respond to ARP/ICMP, or host discovery is blocked by network segmentation and VLAN ACLs.
+  - Sources: <https://nmap.org/book/man-briefoptions.html> · <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8>
+- Private address space is only unique within an enterprise, so addresses observed on an internal network carry local rather than global meaning and inference about host role is drawn from naming and addressing conventions rather than from any global registry.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the internal network assigns addresses with no role convention and no name service correlates them, then there is no predictive mapping to exploit and host role must be determined by direct service identification instead.
+  - Sources: <https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml> · <https://www.rfc-editor.org/rfc/rfc1918.html>
+- Service enumeration with nmap -sV and -sC identifies running services and their versions on discovered internal hosts.  _(merged 1 duplicate row(s))_
+  - **Disproof:** All ports are filtered or closed, or service detection returns no version information.
+  - Sources: <https://nmap.org/book/man-briefoptions.html> · <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8>
+- When direct access is unavailable, a compromised host acts as a pivot point via SOCKS proxy or SSH tunnel to reach internal networks.  _(merged 1 duplicate row(s))_
+  - **Disproof:** No egress path exists from the compromised host, or proxying is blocked by egress filtering.
+  - Sources: <https://hackersmanifest.com/internal-pentest/02-reconnaissance> · <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8>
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
+- A mapping validation requires internal services to actually be reachable, because host reachability alone does not map the internal network.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if internal services are unreachable on every mapped host; then the validation fails and no internal mapping is proven.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
+
+Reject a candidate unless it survives the validation bar above and none of the false-positive rules below apply. A finding that cannot be reproduced deterministically is not a finding.
+- **A single native enumeration command observed on a host is evidence of attacker reconnaissance of the internal network.** — killed by: The identical command is part of the documented administrative routine and appears on managed hosts under their own credentials; no enumerated name is referenced by any subsequent authentication event, so nothing downstream consumed the output.
+- **Hosts responding to ping prove the internal network is mapped** — killed by: only the hosts' public services responded and their internal services were unreachable, so ping did not map the internal network
+- **A list of internal host names proves internal reconnaissance succeeded** — killed by: none of the names resolved and the hosts did not respond, so the list alone did not map the internal network
+- **A list of internal host names does not prove internal reconnaissance succeeded, because reconnaissance requires the hosts to actually respond to probes.** — killed by: Wrong if the listed hosts resolve and respond to probes; then the list did map the network and the rule does not apply.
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
+- Related classes: `lateral_movement`, `info_disclosure`, `ad_enumeration`
+- Full class document and provenance: see the digest linked below.
+
+
+## Version History
+
+- 1.0.0: regenerated from the canonical store by wks/skillgen.py; content derived from gated, cited items only.
```
