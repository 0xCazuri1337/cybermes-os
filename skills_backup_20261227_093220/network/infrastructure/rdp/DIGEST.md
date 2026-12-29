<!-- GENERATED from db/wks.db — do not edit -->
# RDP Abuse

> surface: `net` · CWE: CWE-200 · OWASP: —
> maturity: **mature** — 30 items, 30 supported, 7 FP rules, 1 chains

RDP authenticates the session and, without network level authentication, authenticates the client to the server as well, so reachable RDP is reachable access.

**Aliases:** rdp, remote desktop, nla, network level authentication, session hijacking, terminal services

## Prerequisite

- **Microsoft dev tunnels can republish an internal host's port 3389 to the public internet on a devtunnels.ms hostname, so an RDP service only reachable inside a segment becomes internet-reachable without any firewall change.**  
  `high_confidence` · score 0.8715 · disproved by: Proof the claim wrong would be a dev tunnel deployment in which the published port is not 3389 and no RDP protocol negotiation appears on the tunnel, or evidence that the tunnel client refuses to forward a loopback RDP listener; equally, showing the exposed hostname resolves to a public IP that answers only HTTP falsifies this specific claim about port 3389 publication.
  sources: <https://learn.microsoft.com/en-us/azure/developer/dev-tunnels/overview> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
- **RDP lateral movement needs only two published facts: a credential for an account that can log in, and an enabled service that accepts those accounts, and neither requires an exploit.**  
  `high_confidence` · score 0.85 · disproved by: The service is not enabled on the target, or every account with a known credential is denied an interactive logon, through Network Level Authentication, local security policy restrictions, or a jump host that holds the only route to the listener.
  sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>
- **An attacker who already holds sufficient privileges on a Windows host uses an interactive RDP session, not a file share, as the transport for moving laterally inside the internal network segment.**  
  `high_confidence` · score 0.844 · disproved by: Proof the claim wrong would be an environment in which lateral movement is routinely performed over SMB, WMI, or scheduled-task transports while RDP sessions on the same hosts are purely interactive admin work with no follow-on execution on the destination; or telemetry showing the RDP sessions in question carried no interactive input, no clipboard redirection and no dynamic channel activity.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-ldap> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>

## Signal

- **An RDP session whose destination is a domain controller is a higher-severity signal than the same session to a member server, because the destination can perform directory replication.**  
  `high_confidence` · score 0.844 · disproved by: Proof the claim wrong would be a deployment in which domain controllers are hardened against interactive RDP entirely -- no RDP listener present, or network-level authentication plus a control that blocks interactive sessions -- so that an RDP session to a DC cannot exist and the severity split is vacuous; or evidence that the flagged DC session was an automated management connection with no interactive channel at all.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
- **An RDP or SSH session that uses a port not on the authorized list for that host, or that peers with an external IP address, is a signal that the session was not established through the approved access path.**  
  `high_confidence` · score 0.8355 · disproved by: Proof the claim wrong would be an estate in which the authorized-port inventory is stale -- showing the off-list port is in fact the sanctioned one for that host, or that the external address is a known vendor or bastion egress that policy permits; or telemetry where the flagged session is a health-check or monitoring probe rather than an interactive logon.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>

## Technique

- **Arbitrary TCP reachability can be obtained by tunnelling that TCP stream inside an already-authenticated RDP session's dynamic virtual channels, so the forwarded traffic leaves the network disguised as an RDP stream.**  
  `high_confidence` · score 0.8715 · disproved by: Proof the claim wrong would be a network where RDP dynamic virtual channels are stripped or negotiated off by policy (an rdpserver channel policy, or a gateway that permits only a fixed channel allow-list), so the client component cannot open a channel and the forward fails; or evidence that the forwarded TCP session completes over a separate, independently authenticated transport rather than inside the RDP connection.
  sources: <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
- **RDP provides remote display and input over a network connection and is designed for multiple topologies and LAN protocols, so reachability of an RDP listener is reachability of an interactive session on that host.**  
  `high_confidence` · score 0.85 · disproved by: If the RDP listener requires network-level authentication and is firewalled to jump hosts only, so that no unauthorized host can reach the port, then RDP reachability does not imply session reachability.
  sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>
- **Every RDP virtual channel opened and closed during a session is logged by the host as event ID 132 (opened) and 148 (closed) in Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational.evtx, naming each channel.**  
  `high_confidence` · score 0.844 · disproved by: Proof the claim wrong would be a host where the RdpCoreTS/Operational channel is disabled or its contents cleared before collection, so that neither 132 nor 148 events exist for a session that demonstrably opened channels; or a build in which channel open and close are logged at different event IDs or in a different log entirely.
  sources: <https://academy.hackthebox.com/course/preview/advanced-event-log-analysis> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
- **RDP is a multiple-channel protocol supporting up to 64,000 separate virtual channels, so third-party channel plugins turn one authenticated session into an extensible command surface that a perimeter review of TCP/3389 does not cover.**  
  `high_confidence` · score 0.8415 · disproved by: The target runs no virtual channel plugin beyond the Microsoft default set, and the client and server negotiate only the standard channels, so the session surface is the base display and input path with no added command channel.
  sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>
- **An exposed RDP service is confirmed by a successful authentication attempt with discovered or sprayed credentials, which yields an interactive desktop session.**  
  `high_confidence` · score 0.818 · disproved by: Refuted when no credential authenticates and Network Level Authentication cannot be bypassed, so no interactive session is obtained.
  sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol> · <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/04.%20Footprinting.md>
- **Clipboard mapping and drive, port and printer redirection in an RDP session give the interactive user a bidirectional data path off the server, so an RDP foothold exfiltrates by copy rather than by tooling.**  
  `high_confidence` · score 0.814 · disproved by: The target does not implement RDP, or the session is configured with clipboard, drive, port and printer redirection disabled or restricted by group policy, so no client-to-server or server-to-client data path exists beyond the rendered display and injected input.
  sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>
- **When a TCP tunnel is carried over an RDP session, the RdpCoreTS 132 and 148 events carry the tool's channel name or an arbitrary attacker-chosen alphanumeric string instead of a standard RemoteFX channel name.**  
  `high_confidence` · score 0.808 · disproved by: Proof the claim wrong would be a session where non-standard channel names appear with no bulk transfer on them -- a graphics or printer redirection product generating its own channel name -- which falsifies channel name alone as a finding; or a build that does not place the negotiated channel name in the 132 and 148 event fields at all, leaving no name to inspect.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
- **Once an RDP session is established the operator can stand up stock Windows port-forwarding and socket-forwarding functionality on the target, so an internal-only service becomes reachable through a host the operator already holds an interactive session on.**  
  `high_confidence` · score 0.808 · disproved by: Proof the claim wrong would be showing that the portproxy rule or proxy process on the target predates the RDP session, or was created by a change-management record naming an operator rather than the session account; or evidence that the forwarding runs inside the RDP channel rather than as a separate Windows listener, which would make a portproxy hunt inapplicable to that case.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-ldap> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>

## Test

- **An RDP test verifies NLA enforcement by comparing a credential prompt flow against a baseline flow with NLA disabled.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the baseline request shows the same an RDP session that bypasses network level authentication and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
  sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>
- **An RDP test verifies exposure on port 3389 by comparing a reachable RDP listener against a baseline closed port scan.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the baseline request shows the same an RDP listener response on the scanned port and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
  sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>
- **An RDP test verifies protocol negotiation by comparing an RDP connection with a baseline network level authentication requirement.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the baseline request shows the same an RDP session without the required authentication and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
  sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>
- **An RDP test verifies the RDP security level by comparing an encrypted session offer against a baseline offer of a lower security level.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the baseline request shows the same a session offered at a lower security level and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
  sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>
- **An RDP test verifies a remote desktop session by comparing an authenticated desktop request against a baseline request without credentials.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the baseline request shows the same a remote desktop session without credentials and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
  sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>
- **An RDP test verifies a Remote Desktop session by comparing RDP protocol negotiation and NLA response against a banner-only baseline on port 3389.**  
  `high_confidence` · score 0.924 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates an open 3389 port from a functioning RDP service that accepts a session.
  sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>

## Validation

- **A flagged RDP session to a domain controller discriminates from the benign lookalike only when the operator's rights to that controller are read out of the directory rather than inferred from the session alone.**  
  `high_confidence` · score 0.8715 · disproved by: Proof the claim wrong would be a case where the account holds no interactive logon right on the domain controller yet the session succeeded anyway, showing the directory rights model did not predict the outcome and that the rights graph is therefore not a sufficient discriminator for this class; or a domain where interactive logon rights are not represented in the enumerated data at all.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>

## Fp Rule

- **An RDP session opened by a named administrator from their own workstation to a host inside the declared infrastructure is the expected pattern and must not be reported on session volume or timing alone.**  
  `high_confidence` · score 0.808 · disproved by: Proof the rule wrong would be a case where a session is fully inside the declared infrastructure -- named operator, sanctioned destination, declared source range -- and is still malicious, for example because the operator's workstation was itself compromised earlier in the engagement; that would mean infrastructure baselining alone cannot carry this class and every session needs per-session channel and process review.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-ldap> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
- **A successful RDP logon with a valid account is an authentication event, not proof of exploitation, and is only a finding when the account or the path to the host was not authorised to use it.**  
  `high_confidence` · score 0.778 · disproved by: The account is documented as entitled to an interactive logon on that host, or an approved jump host or management path, and the logon is type 10 for a principal whose policy permits it.
  sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>
- **A reconnect to a disconnected, not-logged-off RDP session is the documented product behaviour, so the same account and host appearing twice is not by itself evidence of a second interactive session.**  
  `high_confidence` · score 0.778 · disproved by: The two events are distinct interactive sessions with different session identifiers and neither is a reconnect of the other, and the earlier session was logged off rather than left disconnected.
  sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>

## Evidence

- **A convincing observation for this class is: What would make it a real finding is a reconnect whose account, privilege level, or client address differs from the original session without a matching disconnect, since the product reconnects the same principal rather than substituting one.**  
  `high_confidence` · score 0.814 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (rdp.fp_rule.reconnect_after_abandoned_session_is_not_lateral_movement) states the full boundary.
  sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>

## Variant

- **An RDP variant reconnects to a disconnected remote desktop session that was left logged on.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.
  sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>
- **An RDP variant follows a remote desktop session with credential access on the connected host.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.
  sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>
- **An RDP variant uses known credentials to open a remote desktop session as the account without a fresh prompt.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.
  sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>
- **An RDP variant connects over Remote Desktop Protocol with known credentials, so an enabled RDP service that accepts an account's credentials gives remote access without any additional exploitation.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the credentialed logon is rejected and no desktop session is established, matching the unauthenticated baseline.
  sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>
- **An RDP variant first acquires credentials through Credential Access and then uses them over RDP, so the RDP session's strength is bounded by the credential theft that precedes it rather than by the protocol itself.**  
  `high_confidence` · score 0.888 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so accounts with harvested credentials are denied at the same rate as the baseline, showing credential acquisition did not enable RDP access.
  sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>

## Chain Link

- **A credential valid for RDP plus the default clipboard and drive redirection converts a single interactive logon into bidirectional data movement off the host, without a second tool being deployed.**  
  `high_confidence` · score 0.85 · disproved by: The session was established with clipboard and drive redirection disabled or restricted by group policy, or the logged-on principal's data is not reachable from the session, so no data crosses the boundary in either direction.
  sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-protocol>

## False-positive rules

- **Hypothesis:** RDP answering on a port proves remote desktop compromise
  - **Invalidated by:** the low-privilege session was denied at the desktop and could access no files or applications, so no compromise occurred
  - **Rule:** a listening RDP service is not compromise; require a low-privilege session to actually reach a desktop or resource before reporting

- **Hypothesis:** RDP with network-level authentication proves it is secure
  - **Invalidated by:** the invalid-credential session was rejected before any desktop was reached, so authentication was enforced on the tested path
  - **Rule:** network-level authentication is not proof of security by itself; require a bypass or a weak credential to actually succeed before claiming exposure

- **Hypothesis:** An RDP session opened by a named administrator from their own workstation to a host inside the declared infrastructure is the expected pattern and must not be reported on session volume or timing alone.
  - **Invalidated by:** Proof the rule wrong would be a case where a session is fully inside the declared infrastructure -- named operator, sanctioned destination, declared source range -- and is still malicious, for example because the operator's workstation was itself compromised earlier in the engagement; that would mean infrastructure baselining alone cannot carry this class and every session needs per-session channel and process review.
  - **Rule:** An RDP session opened by a named administrator from their own workstation to a host inside the declared infrastructure is the expected pattern and must not be reported on session volume or timing alone.

- **Hypothesis:** A successful RDP logon with a valid account is an authentication event, not proof of exploitation, and is only a finding when the account or the path to the host was not authorised to use it.
  - **Invalidated by:** The account is documented as entitled to an interactive logon on that host, or an approved jump host or management path, and the logon is type 10 for a principal whose policy permits it.
  - **Rule:** A successful RDP logon with a valid account is an authentication event, not proof of exploitation, and is only a finding when the account or the path to the host was not authorised to use it.
