# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-27 09:34 — 1 diff lines
- items: 30 (supported 30), FP rules 7, chains 1, state mature

```diff
(initial generation, 2026-12-27)
```

## 2026-12-27 09:47 — 122 diff lines
- items: 30 (supported 30), FP rules 7, chains 1, state mature

```diff
--- rdp@current
+++ rdp@new
@@ -2,7 +2,7 @@
 id: "rdp-hunting"
 name: "RDP Abuse"
 class_id: "rdp"
-category: "web"
+category: "network"
 version: "1.0.0"
 status: "active"
 description: Use when hunting RDP Abuse in a net target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
@@ -174,3 +174,110 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `skills/network/infrastructure/rdp/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id rdp`
+
+
+## Purpose & Scope
+
+Hunting skill for **RDP Abuse** (class `rdp`, surface `net`, CWE CWE-200, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 30 curated items (30 supported), 7 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+
+
+## Trigger Conditions
+
+- An RDP or SSH session that uses a port not on the authorized list for that host, or that peers with an external IP address, is a signal that the session was not established through the approved access path.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Proof the claim wrong would be an estate in which the authorized-port inventory is stale -- showing the off-list port is in fact the sanctioned one for that host, or that the external address is a known vendor or bastion egress that policy permits; or telemetry where the flagged session is a health-check or monitoring probe rather than an interactive logon.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
+- An RDP session whose destination is a domain controller is a higher-severity signal than the same session to a member server, because the destination can perform directory replication.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Proof the claim wrong would be a deployment in which domain controllers are hardened against interactive RDP entirely -- no RDP listener present, or network-level authentication plus a control that blocks interactive sessions -- so that an RDP session to a DC cannot exist and the severity split is vacuous; or evidence that the flagged DC session was an automated management connection with no interactive channel at all.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
+
+
+## Prerequisites & Inputs
+
+- An attacker who already holds sufficient privileges on a Windows host uses an interactive RDP session, not a file share, as the transport for moving laterally inside the internal network segment.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Proof the claim wrong would be an environment in which lateral movement is routinely performed over SMB, WMI, or scheduled-task transports while RDP sessions on the same hosts are purely interactive admin work with no follow-on execution on the destination; or telemetry showing the RDP sessions in question carried no interactive input, no clipboard redirection and no dynamic channel activity.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-ldap> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
+- Microsoft dev tunnels can republish an internal host's port 3389 to the public internet on a devtunnels.ms hostname, so an RDP service only reachable inside a segment becomes internet-reachable without any firewall change.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Proof the claim wrong would be a dev tunnel deployment in which the published port is not 3389 and no RDP protocol negotiation appears on the tunnel, or evidence that the tunnel client refuses to forward a loopback RDP listener; equally, showing the exposed hostname resolves to a public IP that answers only HTTP falsifies this specific claim about port 3389 publication.
+  - Sources: <https://learn.microsoft.com/en-us/azure/developer/dev-tunnels/overview> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
+- RDP lateral movement needs only two published facts: a credential for an account that can log in, and an enabled service that accepts those accounts, and neither requires an exploit.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The service is not enabled on the target, or every account with a known credential is denied an interactive logon, through Network Level Authentication, local security policy restrictions, or a jump host that holds the only route to the listener.
+  - Sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>
+
+
+## Authorization Requirements
+
+Explicit, written authorization for the engagement scope is required before any request leaves the lab. This skill carries `can_authorize: false` and `execution_allowed: false`; it may only be run against targets present in an approved allowlist. Stop immediately if scope or authorization is ambiguous.
+
+
+## Methodology
+
+- An exposed RDP service is confirmed by a successful authentication attempt with discovered or sprayed credentials, which yields an interactive desktop session.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when no credential authenticates and Network Level Authentication cannot be bypassed, so no interactive session is obtained.
+  - Sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol> · <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/04.%20Footprinting.md>
+- Arbitrary TCP reachability can be obtained by tunnelling that TCP stream inside an already-authenticated RDP session's dynamic virtual channels, so the forwarded traffic leaves the network disguised as an RDP stream.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Proof the claim wrong would be a network where RDP dynamic virtual channels are stripped or negotiated off by policy (an rdpserver channel policy, or a gateway that permits only a fixed channel allow-list), so the client component cannot open a channel and the forward fails; or evidence that the forwarded TCP session completes over a separate, independently authenticated transport rather than inside the RDP connection.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
+- Clipboard mapping and drive, port and printer redirection in an RDP session give the interactive user a bidirectional data path off the server, so an RDP foothold exfiltrates by copy rather than by tooling.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The target does not implement RDP, or the session is configured with clipboard, drive, port and printer redirection disabled or restricted by group policy, so no client-to-server or server-to-client data path exists beyond the rendered display and injected input.
+  - Sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>
+- Every RDP virtual channel opened and closed during a session is logged by the host as event ID 132 (opened) and 148 (closed) in Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational.evtx, naming each channel.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Proof the claim wrong would be a host where the RdpCoreTS/Operational channel is disabled or its contents cleared before collection, so that neither 132 nor 148 events exist for a session that demonstrably opened channels; or a build in which channel open and close are logged at different event IDs or in a different log entirely.
+  - Sources: <https://academy.hackthebox.com/course/preview/advanced-event-log-analysis> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
+- Once an RDP session is established the operator can stand up stock Windows port-forwarding and socket-forwarding functionality on the target, so an internal-only service becomes reachable through a host the operator already holds an interactive session on.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Proof the claim wrong would be showing that the portproxy rule or proxy process on the target predates the RDP session, or was created by a change-management record naming an operator rather than the session account; or evidence that the forwarding runs inside the RDP channel rather than as a separate Windows listener, which would make a portproxy hunt inapplicable to that case.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-ldap> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
+- RDP is a multiple-channel protocol supporting up to 64,000 separate virtual channels, so third-party channel plugins turn one authenticated session into an extensible command surface that a perimeter review of TCP/3389 does not cover.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The target runs no virtual channel plugin beyond the Microsoft default set, and the client and server negotiate only the standard channels, so the session surface is the base display and input path with no added command channel.
+  - Sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>
+- RDP provides remote display and input over a network connection and is designed for multiple topologies and LAN protocols, so reachability of an RDP listener is reachability of an interactive session on that host.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the RDP listener requires network-level authentication and is firewalled to jump hosts only, so that no unauthorized host can reach the port, then RDP reachability does not imply session reachability.
+  - Sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>
+- When a TCP tunnel is carried over an RDP session, the RdpCoreTS 132 and 148 events carry the tool's channel name or an arbitrary attacker-chosen alphanumeric string instead of a standard RemoteFX channel name.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Proof the claim wrong would be a session where non-standard channel names appear with no bulk transfer on them -- a graphics or printer redirection product generating its own channel name -- which falsifies channel name alone as a finding; or a build that does not place the negotiated channel name in the 132 and 148 event fields at all, leaving no name to inspect.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
+
+
+## Tool Requirements
+
+Use the tools named in the technique list (httpx, nuclei, ffuf, burp, curl or equivalents as appropriate). Record the exact tool, version and invocation in the evidence bundle so every result is reproducible.
+
+
+## Evidence Collection
+
+- A convincing observation for this class is: What would make it a real finding is a reconnect whose account, privilege level, or client address differs from the original session without a matching disconnect, since the product reconnects the same principal rather than substituting one.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (rdp.fp_rule.reconnect_after_abandoned_session_is_not_lateral_movement) states the full boundary.
+  - Sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>
+
+
+## Validation & False-Positive Rejection
+
+- A flagged RDP session to a domain controller discriminates from the benign lookalike only when the operator's rights to that controller are read out of the directory rather than inferred from the session alone.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Proof the claim wrong would be a case where the account holds no interactive logon right on the domain controller yet the session succeeded anyway, showing the directory rights model did not predict the outcome and that the rights graph is therefore not a sufficient discriminator for this class; or a domain where interactive logon rights are not represented in the enumerated data at all.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
+
+Reject a candidate unless it survives the validation bar above and none of the false-positive rules below apply. A finding that cannot be reproduced deterministically is not a finding.
+- **RDP answering on a port proves remote desktop compromise** — killed by: the low-privilege session was denied at the desktop and could access no files or applications, so no compromise occurred
+- **RDP with network-level authentication proves it is secure** — killed by: the invalid-credential session was rejected before any desktop was reached, so authentication was enforced on the tested path
+- **An RDP session opened by a named administrator from their own workstation to a host inside the declared infrastructure is the expected pattern and must not be reported on session volume or timing alone.** — killed by: Proof the rule wrong would be a case where a session is fully inside the declared infrastructure -- named operator, sanctioned destination, declared source range -- and is still malicious, for example because the operator's workstation was itself compromised earlier in the engagement; that would mean infrastructure baselining alone cannot carry this class and every session needs per-session channel and process review.
+- **A successful RDP logon with a valid account is an authentication event, not proof of exploitation, and is only a finding when the account or the path to the host was not authorised to use it.** — killed by: The account is documented as entitled to an interactive logon on that host, or an approved jump host or management path, and the logon is type 10 for a principal whose policy permits it.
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
... (truncated)
```
