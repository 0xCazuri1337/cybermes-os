# Methodology — Tunneling and Pivoting

> Derived from 6 verified items. Regenerate with `python -m wks.methodgen --class tunneling_pivoting --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** A tunnel carries one protocol inside another, so reachability that policy forbids directly can be reintroduced by a host that both sides accept.

**References.** CWE-200

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**ICMP tunneling: encapsulate traffic in ICMP echo request/reply packets**

ICMP tunneling chain: (1) Attacker controls remote server, (2) Compromised host runs ICMP tunnel client (ptunnel, icmptunnel, pingtunnel), (3) Data encoded in ICMP payload (echo request/reply), (4) Server decodes, forwards to local service, (5) Tools: ptunnel, icmptunnel, pingtunnel, hans, (6) Impact: Bypass firewalls allowing ICMP, C2, data exfil, (7) Real-world: Restrictive networks allowing ping, (8) CVE: N/A (protocol abuse), (9) Prevention: Block ICMP egress, inspect ICMP payload size/entropy, rate limit ICMP.

- *Disproof:* ICMP egress blocked, ICMP payload size/entropy inspected, ICMP rate limited
- *Evidence:* high_confidence — [blog.talosintelligence.com](https://blog.talosintelligence.com/icmp-tunneling/); [github.com](https://github.com/utoni/ptunnel)

**Chisel reverse tunnel: HTTP/SOCKS tunnel through single TCP connection for firewall bypass**

Chisel reverse tunnel chain: (1) Attacker runs chisel server on VPS, (2) Compromised host runs chisel client connecting to server, (3) Client creates reverse tunnels: R:socks for SOCKS proxy, R:8080:localhost:80 for port forward, (4) Single TCP connection (HTTP/WebSocket), bypasses egress filters, (5) Tools: chisel, (6) Impact: Firewall bypass, internal access, C2, (7) Real-world: Common in cloud pentests, restricted egress, (8) CVE: N/A (tool), (9) Prevention: Egress filtering, TLS inspection, binary allowlist, network monitoring.

- *Disproof:* Egress filtering enforced, TLS inspection deployed, binary allowlist active, network monitoring
- *Evidence:* high_confidence — [blog.talosintelligence.com](https://blog.talosintelligence.com/chisel-tunnel-detection/); [github.com](https://github.com/jpillora/chisel); [jpillora.com](https://jpillora.com/chisel/)

**DNS tunneling with iodine: encapsulate IP traffic in DNS queries for covert channel**

DNS tunneling with iodine chain: (1) Attacker controls authoritative NS for domain, (2) Compromised host runs iodine client, (3) Client encodes IP packets in DNS queries (TXT, NULL, CNAME), (4) Server decodes, forwards to tun interface, (5) Full IPv4/IPv6 tunnel over DNS, (6) Tools: iodine, dnscat2, dns2tcp, (7) Impact: Data exfiltration, C2, bypass firewall, (8) Real-world: APT groups, restricted networks, (9) CVE: N/A (protocol abuse), (10) Prevention: DNS query inspection, block unknown TXT/NULL, DNS firewall, sinkhole suspicious domains.

- *Disproof:* DNS query inspection active, unknown TXT/NULL blocked, DNS firewall deployed, suspicious domains sinkholed
- *Evidence:* high_confidence — [cisco.com](https://www.cisco.com/c/en/us/products/security/dns-tunneling.html); [code.kryo.se](https://code.kryo.se/iodine/); [github.com](https://github.com/iagox86/dnscat2)

**Ligolo-ng agent tunnel: TUN/TAP interface tunnel for full layer 3 pivot without SOCKS**

Ligolo-ng agent tunnel chain: (1) Attacker runs ligolo-ng proxy on VPS, (2) Compromised host runs ligolo-ng agent, connects to proxy, (3) Agent creates TUN interface on attacker machine, (4) Full layer 3 access: direct IP routing to target network, (5) No SOCKS/proxychains needed - native tools work (nmap, crackmapexec, rdp), (6) Tools: ligolo-ng, (7) Impact: Seamless pivot, tool compatibility, (8) Real-world: Modern pentest standard, replaces chisel/sshuttle, (9) CVE: N/A (tool), (10) Prevention: Egress filtering, agent binary detection, network segmentation, TLS inspection.

- *Disproof:* Egress filtering enforced, agent binary detection, network segmentation, TLS inspection
- *Evidence:* high_confidence — [blog.talosintelligence.com](https://blog.talosintelligence.com/ligolo-ng-detection/); [github.com](https://github.com/nicocha30/ligolo-ng); [nicocha30.github.io](https://nicocha30.github.io/ligolo-ng/)

**SSH dynamic port forwarding (SOCKS): pivot through SSH server for internal network access**

SSH dynamic port forwarding chain: (1) Attacker has SSH access to pivot host, (2) ssh -D 1080 user@pivot creates local SOCKS proxy, (3) Tools (proxychains, browser, nmap) route through SOCKS, (4) Access internal services: RDP, SMB, web, databases, (5) Tools: ssh, proxychains, sshuttle, (6) Impact: Network pivot, internal reconnaissance, lateral movement, (7) Real-world: Standard pentest technique, cloud bastion hosts, (8) CVE: N/A (feature), (9) Prevention: Disable SSH forwarding (AllowTcpForwarding no), jump host auditing, MFA, network segmentation.

- *Disproof:* SSH forwarding disabled (AllowTcpForwarding no), jump host auditing, MFA enforced, network segmentation
- *Evidence:* high_confidence — [docs.aws.amazon.com](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-bastion-host.html); [github.com](https://github.com/haad/proxychains); [man.openbsd.org](https://man.openbsd.org/ssh.1#D)

**RDP tunneling: forward RDP through SSH/VPN/tunnel for internal Windows access**

RDP tunneling chain: (1) Attacker has network access to pivot host, (2) Forward local port to target RDP: ssh -L 3389:target:3389 pivot, (3) Connect RDP client to localhost:3389, (4) Alternative: RDP over VPN, RDP over chisel/ligolo, (5) Tools: ssh, mstsc, remmina, freerdp, xfreerdp, (6) Impact: GUI access to internal Windows, lateral movement, (7) Real-world: Standard for Windows pivot, cloud Windows instances, (8) CVE: N/A (feature), (9) Prevention: Network segmentation, RDP gateway with MFA, restrict RDP sources, monitor RDP connections.

- *Disproof:* Network segmentation enforced, RDP gateway with MFA, RDP sources restricted, RDP connections monitored
- *Evidence:* high_confidence — [docs.aws.amazon.com](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/connect-windows-instance.html); [github.com](https://github.com/FreeRDP/FreeRDP); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/desktop-hosting-logical-architecture)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## False-positive rejection

_No verified fp_rule items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Reconnaissance signals, Validation, False-positive rejection, Known bypasses, Chaining, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
