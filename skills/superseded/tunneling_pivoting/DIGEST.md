<!-- GENERATED from db/wks.db — do not edit -->
# Tunneling and Pivoting

> surface: `net` · CWE: CWE-200 · OWASP: —
> maturity: **mature** — 48 items, 35 supported, 7 FP rules, 1 chains

A tunnel carries one protocol inside another, so reachability that policy forbids directly can be reintroduced by a host that both sides accept.

**Aliases:** tunneling, tunnelling, pivoting, socks, socks proxy, port forwarding, proxy, chisel, reverse tunnel

## Prerequisite

- **A tunnel requires two controlled and connected machines, so control of both ends plus connectivity between them is the prerequisite for any pivot claim.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the tunnel bridges traffic with only one controlled end; then the two-machine prerequisite is misidentified.
  sources: <https://attack.mitre.org/techniques/T1090/> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>

## Signal

- **A detection signal fires when anomalous process-to-network relationships coincide with large asymmetric flows and port usage mismatches, indicating encapsulated tunneling traffic.**  
  `high_confidence` · score 0.952 · disproved by: Wrong if the same flow pattern occurs on baseline hosts without tunneling processes; then the pattern is ordinary and must not fire.
  sources: <https://attack.mitre.org/techniques/T1572/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a>

## Technique

- **Protocol tunneling encapsulates traffic so that SMB, RDP or other filtered traffic reaches its destination even when direct routing would be blocked by network appliances.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the encapsulated probe never arrives at the internal host or arrives un-decapsulated; then encapsulation did not route the filtered traffic.
  sources: <https://attack.mitre.org/techniques/T1572/> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
- **An internal proxy on a compromised system conceals the true destination of traffic while reducing the need for numerous external connections, so the compromised host is the pivot.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if traffic through the compromised system never reaches the intended internal destination; then the proxy concealed nothing because it carried nothing.
  sources: <https://attack.mitre.org/techniques/T1090/001/> · <https://www.rfc-editor.org/rfc/rfc1928.html>
- **SSH tunneling forwards arbitrary data over an encrypted SSH tunnel, so a compromised host with SSH access becomes a pivot to otherwise unreachable internal services.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the SSH tunnel carries only the SSH session itself and forwarded data never reaches the internal service; then no tunneling pivot was established.
  sources: <https://attack.mitre.org/techniques/T1572/> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
- **External connection proxies mask the destination of command and control traffic and are typically implemented with port redirectors on infrastructure outside the victim environment.**  
  `high_confidence` · score 0.952 · disproved by: Wrong if the redirector does not forward to the intended destination or the victim connects directly anyway; then the external proxy masked nothing.
  sources: <https://attack.mitre.org/techniques/T1090/002/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a>
- **A tunnel carries one protocol inside another, so a reachability that policy forbids directly can be reintroduced through a host both sides accept — the boundary that matters is the tunnel endpoint, not the inner protocol.**  
  `high_confidence` · score 0.853 · disproved by: If egress from the compromised segment is filtered such that no permitted-protocol channel to an attacker-controlled or third host can carry an inner session, and no dual-homed host bridges the segments, then the tunnel cannot reintroduce the forbidden reachability.
  sources: <https://attack.mitre.org/techniques/T1090/> · <https://www.rfc-editor.org/rfc/rfc4459.html>
- **A pivot is established by tunnelling traffic for a second network segment through the already-compromised host, which carries no credentials of its own.**  
  `high_confidence` · score 0.802 · disproved by: Refuted when the compromised host cannot open outbound connections to the second segment, or no listener can be bound on the far side, so the tunnel never carries traffic.
  sources: <https://attack.mitre.org/techniques/T1090/> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/04.%20Exploitation/20.%20Pivoting%2C%20Tunneling%20%26%20Port%20Forwarding/Pivoting%2C%20Tunneling%20%26%20Port%20Forwarding.md>
- **Using one compromised machine to access another is called pivoting and allows us to access networks and resources that are not directly accessible to us through the compromised host.**  
  `high_confidence` · score 0.788 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Using one compromised machine to access another is called pivoting and allows us”) does not occur under a test that isolates that control.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://www.microsoft.com/en-us/security/blog/2026/08/28/terminalfix-campaign-deploys-reverse-tunnel-through-multistage-intrusion/> · <https://hackertarget.com/ssh-examples-tunnels/>
- **Tunneling is a technique that allows us to encapsulate traffic within another protocol so that it looks like a benign traffic stream.**  
  `high_confidence` · score 0.772 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Tunneling is a technique that allows us to encapsulate traffic within another pr”) does not occur under a test that isolates that control.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://www.microsoft.com/en-us/security/blog/2026/08/28/terminalfix-campaign-deploys-reverse-tunnel-through-multistage-intrusion/>
- **This is known as pivoting and enables lateral movement through the network.**  
  `high_confidence` · score 0.762 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This is known as pivoting and enables lateral movement through the network.”) does not occur under a test that isolates that control.
  sources: <https://attack.mitre.org/techniques/T1090/> · <https://hackertarget.com/ssh-examples-tunnels/>
- **: **  
  `supported` · score 0.6165
  sources: <https://blog.talosintelligence.com/chisel-tunnel-detection/> · <https://github.com/jpillora/chisel> · <https://github.com/jpillora/chisel/releases> · <https://jpillora.com/chisel/> · <https://www.kitploit.com/2021/01/chisel-fast-tcp-tunnel-over-http.html>
- **: **  
  `supported` · score 0.6165
  sources: <https://code.kryo.se/iodine/> · <https://github.com/alex-sector/dns2tcp> · <https://github.com/iagox86/dnscat2> · <https://www.cisco.com/c/en/us/products/security/dns-tunneling.html> · <https://www.paloaltonetworks.com/cortex/glossary/dns-tunneling>
- **: **  
  `supported` · score 0.6165
  sources: <https://blog.talosintelligence.com/icmp-tunneling/> · <https://github.com/jamesbarlow/icmptunnel> · <https://github.com/rfc1149/pingtunnel> · <https://github.com/schittly/hans> · <https://github.com/utoni/ptunnel>
- **: **  
  `supported` · score 0.6165
  sources: <https://blog.talosintelligence.com/ligolo-ng-detection/> · <https://github.com/nicocha30/ligolo-ng> · <https://github.com/nicocha30/ligolo-ng/blob/main/README.md> · <https://nicocha30.github.io/ligolo-ng/> · <https://www.trustedsec.com/blog/ligolo-ng-pivoting>
- **: **  
  `supported` · score 0.6165
  sources: <https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/connect-windows-instance.html> · <https://github.com/FreeRDP/FreeRDP> · <https://learn.microsoft.com/en-us/azure/bastion/bastion-overview> · <https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/desktop-hosting-logical-architecture> · <https://man.openbsd.org/ssh.1#L>
- **: **  
  `supported` · score 0.6165
  sources: <https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-bastion-host.html> · <https://github.com/haad/proxychains> · <https://github.com/sshuttle/sshuttle> · <https://man.openbsd.org/ssh.1#D> · <https://www.ssh.com/academy/ssh/tunneling>

## Test

- **A portproxy pivot test compares forwarded connections through a netsh portproxy rule with the baseline registry state, because only a new forwarding rule plus forwarded traffic proves the pivot.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if no new registry key appears or no traffic is forwarded through the rule; then the portproxy did not create a pivot.
  sources: <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
- **A SOCKS pivot test compares a CONNECT request that the SOCKS server evaluates and establishes with a request it denies, because only the established connection proves the proxy pivots traffic.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if both requests are denied or both are established regardless of destination; then the SOCKS server is not governing the pivot and the test proves nothing.
  sources: <https://attack.mitre.org/techniques/T1090/> · <https://www.rfc-editor.org/rfc/rfc1928.html>
- **A tunneling test compares reachability to an internal host through the tunnel with reachability by a direct connection, because only the tunnel gain proves pivoting.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the direct connection already succeeds or the tunnel probe fails equally; then the tunnel added no reachability and pivoting is not proven.
  sources: <https://attack.mitre.org/techniques/T1572/> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
- **A tunneling pivot test verifies pivoting by comparing reachability to an internal pivot host before and after the tunnel against a no-tunnel baseline.**  
  `high_confidence` · score 0.924 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a proxy that merely exists from one that actually bridges two networks.
  sources: <https://attack.mitre.org/techniques/T1090/> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
- **To decide this case, observe: Discard when the tunnel was observed entirely between hosts inside the scoped network: the intrusion report shows the actor's SSH tunnel was built to present RDP access from a public IP address they owned, which is what distinguishes ingress from internal administration.**  
  `high_confidence` · score 0.863 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (tunneling_pivoting.fprule.tunnel_without_ingress) states the full boundary.
  sources: <https://www.nccgroup.com/research-blog/is-this-the-real-life-is-this-just-fantasy-caught-in-a-landslide-noescape-from-ncc-group/> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
- **A pivot is proven only when a host that was unreachable from the assessment origin becomes reachable through a compromised intermediary; an open proxy or tunnel endpoint alone does not demonstrate a new network path.**  
  `high_confidence` · score 0.863 · disproved by: The pivot finding fails when the destination answers identically from the assessment origin, when the tunnel only exposes a loopback or same-host service, or when no service beyond the intermediary was actually reached.
  sources: <https://www.nccgroup.com/research-blog/is-this-the-real-life-is-this-just-fantasy-caught-in-a-landslide-noescape-from-ncc-group/> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>

## Validation

- **A portproxy validation confirms a new key under the PortProxy registry path before claiming a Windows pivot, because the registry key is the persistent evidence of the forwarding rule.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the registry path holds no anomalous entry while forwarding is claimed; then no persistent portproxy pivot exists on the host.
  sources: <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a> · <https://www.rfc-editor.org/rfc/rfc1928.html>
- **A SOCKS exfiltration validation confirms a SOCKS proxy tunnelled access from internal shares and repositories, because the flow pattern distinguishes proxy exfiltration from ordinary file access.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the flows match the ordinary direct-access baseline; then no proxy tunnel exfiltration is validated.
  sources: <https://attack.mitre.org/techniques/T1572/> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
- **A tunneling validation checks for encapsulated-protocol process relationships such as RDP over SSH, because the process pattern is the evidence that a tunnel exists.**  
  `high_confidence` · score 0.952 · disproved by: Wrong if the same processes show no encapsulated traffic pattern on the baseline; then the process relationship alone does not validate tunneling.
  sources: <https://attack.mitre.org/techniques/T1572/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a>

## Fp Rule

- **A portproxy rule alone does not prove pivoting, because a rule that forwards no traffic is a dormant configuration rather than a tunnel.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if traffic was in fact forwarded through the rule to an internal host; then the rule was an active pivot and must not be rejected.
  sources: <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a> · <https://www.rfc-editor.org/rfc/rfc1928.html>
- **A port forward or tunnel bound to the loopback interface is not a pivot channel and cannot be reached by the attacker.**  
  `high_confidence` · score 0.844 · disproved by: Would be wrong where an SSH client-side forward plus a local relay on the tester box chains the loopback listener into an externally reachable proxy.
  sources: <https://www.nccgroup.com/research/nameless-and-shameless-ransomware-encryption-via-bitlocker/> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
- **An SSH or SOCKS tunnel inside the estate is not attacker ingress unless traffic entered from an address the client does not control.**  
  `high_confidence` · score 0.844 · disproved by: Would be wrong when the client's own sanctioned jump host relays to the assessment scope, in which case an external-looking leg may still be in-house.
  sources: <https://www.nccgroup.com/research-blog/is-this-the-real-life-is-this-just-fantasy-caught-in-a-landslide-noescape-from-ncc-group/> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>

## Variant

- **The internal proxy variant rides over SMB peer-to-peer connections inside the compromised environment, so the pivot traffic blends with ordinary environment traffic.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the SMB-carried proxy traffic is no more blended than a direct connection; then the variant adds no blending advantage.
  sources: <https://attack.mitre.org/techniques/T1090/001/> · <https://www.rfc-editor.org/rfc/rfc1928.html>
- **The reverse dynamic forwarding variant tunnels traffic from a remote machine through the attacker machine, so the remote host becomes the egress point instead of the attacker.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the remote host egresses directly or the reverse tunnel carries no traffic; then the variant did not tunnel from the remote machine.
  sources: <https://attack.mitre.org/techniques/T1090/002/> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
- **The multi-hop variant chains several proxies, such as onion routing through Tor, so the defender sees only the last hop and cannot identify the original source.**  
  `high_confidence` · score 0.952 · disproved by: Wrong if traffic through the chain still reveals the original source at the first hop; then chaining disguised nothing.
  sources: <https://attack.mitre.org/techniques/T1090/003/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a>
- **A tunneling variant chains multiple proxies together, so traffic passes through several pivots and the source of the malicious traffic is further disguised.**  
  `high_confidence` · score 0.888 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the chained route fails to reach the destination or reveals the original source, matching the single-proxy baseline, showing chaining does not disguise the source.
  sources: <https://attack.mitre.org/techniques/T1090/> · <https://www.rfc-editor.org/rfc/rfc1928.html>
- **A tunneling variant uses a connection proxy to direct network traffic between systems, so a proxy on a compromised host becomes a pivot into hosts that are not directly reachable.**  
  `high_confidence` · score 0.888 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the second host remains unreachable through the proxy and matches the direct baseline, showing no pivot exists.
  sources: <https://attack.mitre.org/techniques/T1090/> · <https://www.rfc-editor.org/rfc/rfc1928.html>

## Chain Link

- **A reverse-tunnel implant on a compromised host turns that host into a generic TCP forwarder reachable from attacker infrastructure, so the next link gets reachability to internal-only management services without a credential, because the packet source is the internal host itself.**  
  `high_confidence` · score 0.899 · disproved by: If the internal service authenticates every request regardless of source, or egress filtering blocks the implant's outbound channel, or the tunnel is bound to a fixed destination that excludes the service being attempted, the handoff produces no new reachability and the pivot chain ends at the first host.
  sources: <https://www.microsoft.com/en-us/security/blog/2026/08/28/terminalfix-campaign-deploys-reverse-tunnel-through-multistage-intrusion/> · <https://hackertarget.com/ssh-examples-tunnels/>

## False-positive rules

- **Hypothesis:** DNS traffic to an external resolver proves DNS tunnelling
  - **Invalidated by:** the queries contained only ordinary names and no encoded data, so no tunnelling payload was present
  - **Rule:** external DNS traffic is not tunnelling; require encoded or unusual query data that carries a payload before reporting DNS tunnelling

- **Hypothesis:** A host that can reach the internet proves pivoting is possible
  - **Invalidated by:** the controlled address was unreachable and outbound traffic was filtered, so no external pivot was actually available
  - **Rule:** internet reachability in principle is not pivoting; require a controlled external endpoint to actually be reachable before reporting a pivot

- **Hypothesis:** A port forward or tunnel bound to the loopback interface is not a pivot channel and cannot be reached by the attacker.
  - **Invalidated by:** Would be wrong where an SSH client-side forward plus a local relay on the tester box chains the loopback listener into an externally reachable proxy.
  - **Rule:** A port forward or tunnel bound to the loopback interface is not a pivot channel and cannot be reached by the attacker.

- **Hypothesis:** SSH agent forwarding enabled on a session proves pivoting through the agent
  - **Invalidated by:** the forwarded agent refused the onward authentication and no pivot session was established, so forwarding alone did not pivot
  - **Rule:** agent forwarding is not pivoting; require a forwarded credential to actually authenticate onward before reporting tunneling or pivoting
