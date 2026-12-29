# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 14:56 — 1 diff lines
- items: 48 (supported 0), FP rules 4, chains 1, state researching
- still missing: supported_items

```diff
(initial generation, 2026-12-05)
```

## 2026-12-05 16:22 — 129 diff lines
- items: 48 (supported 29), FP rules 7, chains 1, state mature

```diff
--- tunneling_pivoting@current
+++ tunneling_pivoting@new
@@ -15,13 +15,124 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 48 items, 0 supported, 4 FP rules, 1 chains
-> maturity: **researching** — missing: supported_items
+> evidence: 48 items, 29 supported, 7 FP rules, 1 chains
+> maturity: **mature**
 
 A tunnel carries one protocol inside another, so reachability that policy forbids directly can be reintroduced by a host that both sides accept.
 
 **Also called:** tunneling, tunnelling, pivoting, socks, socks proxy, port forwarding, proxy, chisel, reverse tunnel
 
+
+## Prerequisites (do not start without these)
+
+- A tunnel requires two controlled and connected machines, so control of both ends plus connectivity between them is the prerequisite for any pivot claim.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the tunnel bridges traffic with only one controlled end; then the two-machine prerequisite is misidentified.
+  - Sources: <https://attack.mitre.org/techniques/T1090/> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
+
+## Recon signals (where to look)
+
+- A detection signal fires when anomalous process-to-network relationships coincide with large asymmetric flows and port usage mismatches, indicating encapsulated tunneling traffic.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the same flow pattern occurs on baseline hosts without tunneling processes; then the pattern is ordinary and must not fire.
+  - Sources: <https://attack.mitre.org/techniques/T1572/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a>
+
+## Techniques (what to change)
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
+## Tests
+
+- A SOCKS pivot test compares a CONNECT request that the SOCKS server evaluates and establishes with a request it denies, because only the established connection proves the proxy pivots traffic.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if both requests are denied or both are established regardless of destination; then the SOCKS server is not governing the pivot and the test proves nothing.
+  - Sources: <https://attack.mitre.org/techniques/T1090/> · <https://www.rfc-editor.org/rfc/rfc1928.html>
+- A pivot is proven only when a host that was unreachable from the assessment origin becomes reachable through a compromised intermediary; an open proxy or tunnel endpoint alone does not demonstrate a new network path.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The pivot finding fails when the destination answers identically from the assessment origin, when the tunnel only exposes a loopback or same-host service, or when no service beyond the intermediary was actually reached.
+  - Sources: <https://www.nccgroup.com/research-blog/is-this-the-real-life-is-this-just-fantasy-caught-in-a-landslide-noescape-from-ncc-group/> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
+- A portproxy pivot test compares forwarded connections through a netsh portproxy rule with the baseline registry state, because only a new forwarding rule plus forwarded traffic proves the pivot.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if no new registry key appears or no traffic is forwarded through the rule; then the portproxy did not create a pivot.
+  - Sources: <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
+- A tunneling pivot test verifies pivoting by comparing reachability to an internal pivot host before and after the tunnel against a no-tunnel baseline.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a proxy that merely exists from one that actually bridges two networks.
+  - Sources: <https://attack.mitre.org/techniques/T1090/> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
+- A tunneling test compares reachability to an internal host through the tunnel with reachability by a direct connection, because only the tunnel gain proves pivoting.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the direct connection already succeeds or the tunnel probe fails equally; then the tunnel added no reachability and pivoting is not proven.
+  - Sources: <https://attack.mitre.org/techniques/T1572/> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
+- To decide this case, observe: Discard when the tunnel was observed entirely between hosts inside the scoped network: the intrusion report shows the actor's SSH tunnel was built to present RDP access from a public IP address they owned, which is what distinguishes ingress from internal administration.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (tunneling_pivoting.fprule.tunnel_without_ingress) states the full boundary.
+  - Sources: <https://www.nccgroup.com/research-blog/is-this-the-real-life-is-this-just-fantasy-caught-in-a-landslide-noescape-from-ncc-group/> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
+
+## Validation bar (how to prove it)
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
+## False-positive rules (when to reject it)
+
+- A port forward or tunnel bound to the loopback interface is not a pivot channel and cannot be reached by the attacker.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Would be wrong where an SSH client-side forward plus a local relay on the tester box chains the loopback listener into an externally reachable proxy.
+  - Sources: <https://www.nccgroup.com/research/nameless-and-shameless-ransomware-encryption-via-bitlocker/> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
+- A portproxy rule alone does not prove pivoting, because a rule that forwards no traffic is a dormant configuration rather than a tunnel.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if traffic was in fact forwarded through the rule to an internal host; then the rule was an active pivot and must not be rejected.
+  - Sources: <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a> · <https://www.rfc-editor.org/rfc/rfc1928.html>
+- An SSH or SOCKS tunnel inside the estate is not attacker ingress unless traffic entered from an address the client does not control.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Would be wrong when the client's own sanctioned jump host relays to the assessment scope, in which case an external-looking leg may still be in-house.
+  - Sources: <https://www.nccgroup.com/research-blog/is-this-the-real-life-is-this-just-fantasy-caught-in-a-landslide-noescape-from-ncc-group/> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
+
+## Variants
+
+- A tunneling variant chains multiple proxies together, so traffic passes through several pivots and the source of the malicious traffic is further disguised.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the chained route fails to reach the destination or reveals the original source, matching the single-proxy baseline, showing chaining does not disguise the source.
+  - Sources: <https://attack.mitre.org/techniques/T1090/> · <https://www.rfc-editor.org/rfc/rfc1928.html>
+- A tunneling variant uses a connection proxy to direct network traffic between systems, so a proxy on a compromised host becomes a pivot into hosts that are not directly reachable.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the second host remains unreachable through the proxy and matches the direct baseline, showing no pivot exists.
+  - Sources: <https://attack.mitre.org/techniques/T1090/> · <https://www.rfc-editor.org/rfc/rfc1928.html>
+- The internal proxy variant rides over SMB peer-to-peer connections inside the compromised environment, so the pivot traffic blends with ordinary environment traffic.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the SMB-carried proxy traffic is no more blended than a direct connection; then the variant adds no blending advantage.
+  - Sources: <https://attack.mitre.org/techniques/T1090/001/> · <https://www.rfc-editor.org/rfc/rfc1928.html>
+- The multi-hop variant chains several proxies, such as onion routing through Tor, so the defender sees only the last hop and cannot identify the original source.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if traffic through the chain still reveals the original source at the first hop; then chaining disguised nothing.
+  - Sources: <https://attack.mitre.org/techniques/T1090/003/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a>
+- The reverse dynamic forwarding variant tunnels traffic from a remote machine through the attacker machine, so the remote host becomes the egress point instead of the attacker.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the remote host egresses directly or the reverse tunnel carries no traffic; then the variant did not tunnel from the remote machine.
+  - Sources: <https://attack.mitre.org/techniques/T1090/002/> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
... (truncated)
```

## 2026-12-05 20:56 — 20 diff lines
- items: 48 (supported 35), FP rules 7, chains 1, state mature

```diff
--- tunneling_pivoting@current
+++ tunneling_pivoting@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 48 items, 29 supported, 7 FP rules, 1 chains
+> evidence: 48 items, 35 supported, 7 FP rules, 1 chains
 > maturity: **mature**
 
 A tunnel carries one protocol inside another, so reachability that policy forbids directly can be reintroduced by a host that both sides accept.
@@ -37,6 +37,8 @@
 
 ## Techniques (what to change)
 
+- :  _(merged 6 duplicate row(s))_
+  - Sources: <https://blog.talosintelligence.com/chisel-tunnel-detection/> · <https://github.com/jpillora/chisel> · <https://github.com/jpillora/chisel/releases>
 - A pivot is established by tunnelling traffic for a second network segment through the already-compromised host, which carries no credentials of its own.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the compromised host cannot open outbound connections to the second segment, or no listener can be bound on the far side, so the tunnel never carries traffic.
   - Sources: <https://attack.mitre.org/techniques/T1090/> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/04.%20Exploitation/20.%20Pivoting%2C%20Tunneling%20%26%20Port%20Forwarding/Pivoting%2C%20Tunneling%20%26%20Port%20Forwarding.md>
```
