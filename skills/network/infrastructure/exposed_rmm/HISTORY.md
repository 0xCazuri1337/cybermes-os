# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-27 09:34 — 1 diff lines
- items: 17 (supported 17), FP rules 8, chains 1, state mature

```diff
(initial generation, 2026-12-27)
```

## 2026-12-27 09:47 — 86 diff lines
- items: 17 (supported 17), FP rules 8, chains 1, state mature

```diff
--- exposed_rmm@current
+++ exposed_rmm@new
@@ -2,7 +2,7 @@
 id: "exposed_rmm-hunting"
 name: "Remote Monitoring and Management Abuse"
 class_id: "exposed_rmm"
-category: "web"
+category: "network"
 version: "1.0.0"
 status: "active"
 description: Use when hunting Remote Monitoring and Management Abuse in a net target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
@@ -133,3 +133,74 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `skills/network/infrastructure/exposed_rmm/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id exposed_rmm`
+
+
+## Purpose & Scope
+
+Hunting skill for **Remote Monitoring and Management Abuse** (class `exposed_rmm`, surface `net`, CWE CWE-200, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 17 curated items (17 supported), 8 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+
+
+## Trigger Conditions
+
+Engage when recon surfaces the entry points listed under Recon signals, or when a target's behaviour matches a technique below. Do not start without the prerequisites.
+
+
+## Prerequisites & Inputs
+
+- An exposed RMM or remote-management interface is the precondition for the class, because CISA's directive is specifically about getting networked management interfaces off the internet, so exposure of the listener, not the presence of the tool, is what makes the product remotely usable.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the listener binds only to loopback or a management VLAN and refuses connections from untrusted networks, the interface is not exposed and the RMM agent running on the host is not a finding; the mere presence of the agent, without a reachable listener, disproves this precondition.
+  - Sources: <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/> · <https://www.tenable.com/blog/using-the-service-location-protocol-slp-to-find-exposed-management-interfaces>
+
+
+## Authorization Requirements
+
+Explicit, written authorization for the engagement scope is required before any request leaves the lab. This skill carries `can_authorize: false` and `execution_allowed: false`; it may only be run against targets present in an approved allowlist. Stop immediately if scope or authorization is ambiguous.
+
+
+## Methodology
+
+- Remote monitoring and management agents control a host as if local, inheriting the user or software permissions of the session they run in, so an RMM console is a privileged interface whose exposure is governed by its own authentication.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the RMM management interface is reachable only from an authorized administrative segment and enforces multi-factor authentication, then console compromise requires a pre-existing privileged foothold and the exposure is correspondingly reduced.
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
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
+Reject a candidate unless it survives the validation bar above and none of the false-positive rules below apply. A finding that cannot be reproduced deterministically is not a finding.
+- **An installed remote monitoring and management agent on a workstation is evidence of compromise.** — killed by: The install timestamp falls inside the approved deployment window, the binary matches the vendor-signed package in the software distribution system, and no management listener answered from outside the corporate network; the agent was deployed, not implanted.
+- **An RMM agent on a host proves remote access is exposed** — killed by: the unauthenticated connection was rejected and no session was established, so the agent did not expose remote access
+- **An RMM port open to the network proves the host can be taken over** — killed by: the invalid-credential attempt was rejected and no desktop or shell was reached, so the open port did not yield takeover
+- **Finding an RMM or remote-management agent running on a host is not an exposed-RMM finding unless the management listener is reachable from an untrusted network, because software installed by the defender's own deployment is the normal case and the exposure lives at the network edge.** — killed by: If the management port answers a handshake from an untrusted network, the agent is genuinely exposed and this rule does not apply; conversely a host whose agent is installed, running, and management-tenant-enrolled but whose listener is not reachable is a false positive for this class.
+- **An internet-exposed ScreenConnect instance is only exploitable below 23.9.8; a patched instance with MFA is not a finding.** — killed by: Would be wrong where an unpatched build sits behind an MFA-enforced control plane, since the bypass then needs the second factor.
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
+- Related classes: `supply_chain`
+- Full class document and provenance: see the digest linked below.
+
+
+## Version History
+
+- 1.0.0: regenerated from the canonical store by wks/skillgen.py; content derived from gated, cited items only.
```
