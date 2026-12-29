# Methodology — Tunneling and Pivoting

> Derived from 35 verified items. Regenerate with `python -m wks.methodgen --class tunneling_pivoting --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** A tunnel carries one protocol inside another, so reachability that policy forbids directly can be reintroduced by a host that both sides accept.

**References.** CWE-200

## 1. Preconditions

_Nothing below is reachable until these hold. Confirm each against the target before spending time on the technique._

**A tunnel requires two controlled and connected machines, so control of both ends plus connectivity between them is the prerequisite for any pivot claim.**

Mechanism: the tunnel is set up between two controlled machines that are connected to each other, and only then can traffic bridge the two networks. The hunter verifies control and connectivity on both ends before attempting the tunnel and compares against a baseline with only one end controlled. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the tunnel bridges traffic with only one controlled end; then the two-machine prerequisite is misidentified.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1090/); [thehacker.recipes](https://www.thehacker.recipes/infra/pivoting/port-forwarding)

## 2. Reconnaissance signals

_What to look for while mapping the surface, and where each signal tells you the rest of the procedure is worth running._

**A detection signal fires when anomalous process-to-network relationships coincide with large asymmetric flows and port usage mismatches, indicating encapsulated tunneling traffic.**

Mechanism: detection correlates the process pattern with flow asymmetry and port mismatch. The signal compares the correlated pattern against ordinary encrypted traffic from a baseline host with no tunneling processes. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the same flow pattern occurs on baseline hosts without tunneling processes; then the pattern is ordinary and must not fire.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1572/); [cisa.gov](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a)

## 3. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Protocol tunneling encapsulates traffic so that SMB, RDP or other filtered traffic reaches its destination even when direct routing would be blocked by network appliances.**

Mechanism: the inner protocol is carried inside an outer protocol that the network allows, and the far end decapsulates it. The hunter encapsulates an RDP probe inside the tunnel, delivers it to the internal host, and compares delivery against a baseline direct RDP attempt that is filtered. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the encapsulated probe never arrives at the internal host or arrives un-decapsulated; then encapsulation did not route the filtered traffic.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1572/); [thehacker.recipes](https://www.thehacker.recipes/infra/pivoting/port-forwarding)

**An internal proxy on a compromised system conceals the true destination of traffic while reducing the need for numerous external connections, so the compromised host is the pivot.**

Mechanism: traffic is redirected through the compromised internal system, which forwards it onward, so the external observer sees only the proxy. The hunter routes a probe through the internal proxy and compares the destination reached against a baseline direct connection from the attacker. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if traffic through the compromised system never reaches the intended internal destination; then the proxy concealed nothing because it carried nothing.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1090/001/); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc1928.html)

**SSH tunneling forwards arbitrary data over an encrypted SSH tunnel, so a compromised host with SSH access becomes a pivot to otherwise unreachable internal services.**

Mechanism: an SSH session carries forwarded data inside the encrypted tunnel between the attacker and the compromised host. The hunter opens the SSH tunnel, sends a probe to an internal service through it, and compares the response against a baseline direct connection attempt that the firewall blocks. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the SSH tunnel carries only the SSH session itself and forwarded data never reaches the internal service; then no tunneling pivot was established.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1572/); [thehacker.recipes](https://www.thehacker.recipes/infra/pivoting/port-forwarding)

**External connection proxies mask the destination of command and control traffic and are typically implemented with port redirectors on infrastructure outside the victim environment.**

Mechanism: a port redirector on external infrastructure receives the traffic and forwards it onward, so the victim never connects directly to the real destination. The hunter connects through the external redirector, reaches the destination, and compares that against a baseline direct connection that reveals the destination. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the redirector does not forward to the intended destination or the victim connects directly anyway; then the external proxy masked nothing.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1090/002/); [cisa.gov](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a)

**A tunnel carries one protocol inside another, so a reachability that policy forbids directly can be reintroduced through a host both sides accept — the boundary that matters is the tunnel endpoint, not the inner protocol.**

Proxies and port forwarding tools are the mechanism; the security consequence is that the enforcement point moves. Where a policy denies a path, an attacker with two footholds and a permitted connection between them can carry the denied traffic as a payload of the permitted one. RFC 4459 makes the same point from the networking side: tunnels are commonly run as multiple layers of encapsulation with a distinct inner and outer path, and the tunnel endpoints may be the same or different hosts. For hunting, the useful observation is at the endpoint — a host that both accepts inbound connections from one segment and originates them to another is the structural precondition, and legitimate tools like remote proxy utilities are indistinguishable from adversary ones by name. Detection therefore looks for the traffic pattern (an established session carrying an unexpected protocol on a permitted port) rather than for the tool.

- *Disproof:* If egress from the compromised segment is filtered such that no permitted-protocol channel to an attacker-controlled or third host can carry an inner session, and no dual-homed host bridges the segments, then the tunnel cannot reintroduce the forbidden reachability.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1090/); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc4459.html)

**A pivot is established by tunnelling traffic for a second network segment through the already-compromised host, which carries no credentials of its own.**

In practice on HTB this shows up as: | `dnscat2> window -i 1`                                         | Used to interact with an established dnscat2 session.        |
| `./chisel server -v -p 1234 --socks5`                          | Used to start a chisel server in verbose mode listening on port `1234` using SOCKS version 5. |
| `./chisel client -v 10.129.202.64:1234 socks`                  | Used to connect to a chisel server at the specified IP address & port using socks. |
| `git clone https://github.com/utoni/ptunnel-ng.git`            | Clones the ptunnel-ng project GitHub repository.             |
| `sudo ./autogen.sh`                                            | Used to run the autogen.sh shell script that will build the necessary ptunnel-ng files. |

Write-up provenance: Esther7171/HackTheBox-Writeups-Walkthroughs :: Write-ups/Academy/04. Exploitation/20. Pivoting, Tunneling & Port Forwarding/Pivoting, Tunneling & Port Forwarding.md (1834 words, classified network).

- *Disproof:* Refuted when the compromised host cannot open outbound connections to the second segment, or no listener can be bound on the far side, so the tunnel never carries traffic.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1090/); [raw.githubusercontent.com](https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/04.%20Exploitation/20.%20Pivoting%2C%20Tunneling%20%26%20Port%20Forwarding/Pivoting%2C%20Tunneling%20%26%20Port%20Forwarding.md)

**Using one compromised machine to access another is called pivoting and allows us to access networks and resources that are not directly accessible to us through the compromised host.**

y professionals, we must have a firm understanding of Active Directory fundamentals, AD structures, functionality, common AD flaws, misconfigurations, and defensive measures. 
 
 
 
 Pivoting, Tunneling, and Port Forwarding 
 
 
 Medium 
 
 
 18 Sections 
 
 Reward: +20 
 
 Once a foothold is gained during an assessment, it may be in scope to move laterally and vertically within a target network. Using one compromised machine to access another is called pivoting and allows us to access networks and resources that are not directly accessible to us through the compromised host. Port forwarding accepts the traffic on a given IP address and port and redirects it to a different IP address and port combination. Tunneling is a technique that allows us to encapsulate traffic within another protocol so that it looks like a benign traffic stream. 
 
 
 
 Active Directory PowerView 
 
 
 Medium 
 
 
 9 Sections 
 
 Reward: +100 
 
 This module covers AD enumeration focusing on t

- *Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Using one compromised machine to access another is called pivoting and allows us”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [academy.hackthebox.com](https://academy.hackthebox.com/course/preview/active-directory-powerview); [hackertarget.com](https://hackertarget.com/ssh-examples-tunnels/); [microsoft.com](https://www.microsoft.com/en-us/security/blog/2026/08/28/terminalfix-campaign-deploys-reverse-tunnel-through-multistage-intrusion/)

**Tunneling is a technique that allows us to encapsulate traffic within another protocol so that it looks like a benign traffic stream.**

ssment, it may be in scope to move laterally and vertically within a target network. Using one compromised machine to access another is called pivoting and allows us to access networks and resources that are not directly accessible to us through the compromised host. Port forwarding accepts the traffic on a given IP address and port and redirects it to a different IP address and port combination. Tunneling is a technique that allows us to encapsulate traffic within another protocol so that it looks like a benign traffic stream. 
 
 
 
 Active Directory PowerView 
 
 
 Medium 
 
 
 9 Sections 
 
 Reward: +100 
 
 This module covers AD enumeration focusing on the PowerView and SharpView tools. We will cover various techniques for enumerating key AD objects that will inform our attacks in later modules. 
 
 
 
 Active Directory Enumeration & Attacks 
 
 
 Medium 
 
 
 36 Sections 
 
 Reward: +20 
 
 Active Directory (AD) i

- *Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Tunneling is a technique that allows us to encapsulate traffic within another pr”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [academy.hackthebox.com](https://academy.hackthebox.com/course/preview/active-directory-powerview); [microsoft.com](https://www.microsoft.com/en-us/security/blog/2026/08/28/terminalfix-campaign-deploys-reverse-tunnel-through-multistage-intrusion/)

**This is known as pivoting and enables lateral movement through the network.**

etworks (like the Internet!). This can be a serious security risk so ensure you understand what is listening and what it has access too. 
 6. Establish a VPN over SSH 
 A common term amongst offensive security folks (pentesters / red teams / etc), is to pivot into a network. Once you have a connection established on one system that system becomes a gateway point for further access to the network. This is known as pivoting and enables lateral movement through the network. 
 We can use the SSH proxy for this and proxychains , however there are some limitations. For example we cannot use raw sockets, so Nmap SYN scans cannot be used to port scan the Internal network. 
 Using this more advanced VPN option we move the connectivity down to layer 3 . We can then route traffic through the tunnel using standard network routing. 
 This technique uses ssh , iptables , tun i

- *Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This is known as pivoting and enables lateral movement through the network.”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1090/); [hackertarget.com](https://hackertarget.com/ssh-examples-tunnels/)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [blog.talosintelligence.com](https://blog.talosintelligence.com/chisel-tunnel-detection/); [github.com](https://github.com/jpillora/chisel); [jpillora.com](https://jpillora.com/chisel/)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [cisco.com](https://www.cisco.com/c/en/us/products/security/dns-tunneling.html); [code.kryo.se](https://code.kryo.se/iodine/); [github.com](https://github.com/iagox86/dnscat2)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [blog.talosintelligence.com](https://blog.talosintelligence.com/icmp-tunneling/); [github.com](https://github.com/utoni/ptunnel)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [blog.talosintelligence.com](https://blog.talosintelligence.com/ligolo-ng-detection/); [github.com](https://github.com/nicocha30/ligolo-ng); [nicocha30.github.io](https://nicocha30.github.io/ligolo-ng/)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [docs.aws.amazon.com](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/connect-windows-instance.html); [github.com](https://github.com/FreeRDP/FreeRDP); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/desktop-hosting-logical-architecture)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [docs.aws.amazon.com](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-bastion-host.html); [github.com](https://github.com/haad/proxychains); [man.openbsd.org](https://man.openbsd.org/ssh.1#D)

## 4. Validation

_How to prove the finding rather than infer it. A technique that cannot be validated must not be reported._

**A portproxy validation confirms a new key under the PortProxy registry path before claiming a Windows pivot, because the registry key is the persistent evidence of the forwarding rule.**

Mechanism: each portproxy rule creates a key in the PortProxy registry path. The validator enumerates that path before and after the suspected pivot activity and compares anomalous entries against the baseline inventory. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the registry path holds no anomalous entry while forwarding is claimed; then no persistent portproxy pivot exists on the host.
- *Evidence:* high_confidence — [cisa.gov](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc1928.html)

**A SOCKS exfiltration validation confirms a SOCKS proxy tunnelled access from internal shares and repositories, because the flow pattern distinguishes proxy exfiltration from ordinary file access.**

Mechanism: the validator correlates SOCKS proxy process activity with flows from internal shares and code repositories. It compares the correlated flow volume and direction against a baseline of ordinary direct file access by the same user. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the flows match the ordinary direct-access baseline; then no proxy tunnel exfiltration is validated.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1572/); [thehacker.recipes](https://www.thehacker.recipes/infra/pivoting/port-forwarding)

**A tunneling validation checks for encapsulated-protocol process relationships such as RDP over SSH, because the process pattern is the evidence that a tunnel exists.**

Mechanism: the validator looks for processes such as plink.exe, ssh.exe or netsh.exe establishing outbound connections whose traffic patterns show encapsulated protocols. It compares the observed process-to-network relationship against a baseline host with no such processes. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the same processes show no encapsulated traffic pattern on the baseline; then the process relationship alone does not validate tunneling.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1572/); [cisa.gov](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a)

## 5. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**A portproxy rule alone does not prove pivoting, because a rule that forwards no traffic is a dormant configuration rather than a tunnel.**

Mechanism: the rejection rule checks whether traffic was actually forwarded through the rule. Only forwarded traffic defeats the rule; a configured rule with no forwarded flow does not. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if traffic was in fact forwarded through the rule to an internal host; then the rule was an active pivot and must not be rejected.
- *Evidence:* high_confidence — [cisa.gov](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc1928.html)

**A port forward or tunnel bound to the loopback interface is not a pivot channel and cannot be reached by the attacker.**

Discard when the only evidence is a listener on 127.0.0.1: the forwarding documentation notes that ports opened only on the loopback interface need GatewayPorts before anything external can reach them, so the tunnel proves no external ingress. It survives when the listening socket was bound to a routable interface and accepted a connection from outside the assessment network.

- *Disproof:* Would be wrong where an SSH client-side forward plus a local relay on the tester box chains the loopback listener into an externally reachable proxy.
- *Evidence:* high_confidence — [nccgroup.com](https://www.nccgroup.com/research/nameless-and-shameless-ransomware-encryption-via-bitlocker/); [thehacker.recipes](https://www.thehacker.recipes/infra/pivoting/port-forwarding)

**An SSH or SOCKS tunnel inside the estate is not attacker ingress unless traffic entered from an address the client does not control.**

Discard when the tunnel was observed entirely between hosts inside the scoped network: the intrusion report shows the actor's SSH tunnel was built to present RDP access from a public IP address they owned, which is what distinguishes ingress from internal administration. It survives when the far end of the tunnel was an external or unowned address.

- *Disproof:* Would be wrong when the client's own sanctioned jump host relays to the assessment scope, in which case an external-looking leg may still be in-house.
- *Evidence:* high_confidence — [nccgroup.com](https://www.nccgroup.com/research-blog/is-this-the-real-life-is-this-just-fantasy-caught-in-a-landslide-noescape-from-ncc-group/); [thehacker.recipes](https://www.thehacker.recipes/infra/pivoting/port-forwarding)

## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 6. Chaining

_How this class escalates when combined with others. Each step is anchored to a promoted item._

**A reverse-tunnel implant on a compromised host turns that host into a generic TCP forwarder reachable from attacker infrastructure, so the next link gets reachability to internal-only management services without a credential, because the packet source is the internal host itself.**

Previous primitive hands over: code execution on an internal host. Microsoft observed a campaign that ultimately deployed a Python-based reverse-tunnel C2 implant that tunnels arbitrary TCP traffic back through an encrypted WebSocket channel to attacker infrastructure, and noted this gives direct access to an organization's internal network through the reverse tunnel. Precondition the NEXT link needs: an internal service whose reachability is the only control, not its authentication, because the tunnelled traffic originates at the internal host. HackerTarget makes the same property explicit for the forward direction: traffic to the remote systems has a source of the remote server, so anything keyed to source address now passes. Observation that proves this segment: a request issued through the tunnel reaches an internal-only port and its response returns with the internal host's addressing, proving the encapsulation reintroduced forbidden reachability.

- *Disproof:* If the internal service authenticates every request regardless of source, or egress filtering blocks the implant's outbound channel, or the tunnel is bound to a fixed destination that excludes the service being attempted, the handoff produces no new reachability and the pivot chain ends at the first host.
- *Evidence:* high_confidence — [hackertarget.com](https://hackertarget.com/ssh-examples-tunnels/); [microsoft.com](https://www.microsoft.com/en-us/security/blog/2026/08/28/terminalfix-campaign-deploys-reverse-tunnel-through-multistage-intrusion/)

## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Known bypasses, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
