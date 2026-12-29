<!-- GENERATED from db/wks.db — do not edit -->
# Tunneling and Pivoting

> surface: `net` · CWE: CWE-200 · OWASP: —
> maturity: **researching** — 6 items, 6 supported, 0 FP rules, 0 chains

A tunnel carries one protocol inside another, so reachability that policy forbids directly can be reintroduced by a host that both sides accept.

**Aliases:** tunneling, tunnelling, pivoting, socks, socks proxy, port forwarding, proxy, chisel, reverse tunnel

## Technique

- **ICMP tunneling: encapsulate traffic in ICMP echo request/reply packets**  
  `high_confidence` · score 0.854 · disproved by: ICMP egress blocked, ICMP payload size/entropy inspected, ICMP rate limited
  sources: <https://blog.talosintelligence.com/icmp-tunneling/> · <https://github.com/jamesbarlow/icmptunnel> · <https://github.com/rfc1149/pingtunnel> · <https://github.com/schittly/hans> · <https://github.com/utoni/ptunnel>
- **Chisel reverse tunnel: HTTP/SOCKS tunnel through single TCP connection for firewall bypass**  
  `high_confidence` · score 0.835 · disproved by: Egress filtering enforced, TLS inspection deployed, binary allowlist active, network monitoring
  sources: <https://blog.talosintelligence.com/chisel-tunnel-detection/> · <https://github.com/jpillora/chisel> · <https://github.com/jpillora/chisel/releases> · <https://jpillora.com/chisel/> · <https://www.kitploit.com/2021/01/chisel-fast-tcp-tunnel-over-http.html>
- **DNS tunneling with iodine: encapsulate IP traffic in DNS queries for covert channel**  
  `high_confidence` · score 0.835 · disproved by: DNS query inspection active, unknown TXT/NULL blocked, DNS firewall deployed, suspicious domains sinkholed
  sources: <https://code.kryo.se/iodine/> · <https://github.com/alex-sector/dns2tcp> · <https://github.com/iagox86/dnscat2> · <https://www.cisco.com/c/en/us/products/security/dns-tunneling.html> · <https://www.paloaltonetworks.com/cortex/glossary/dns-tunneling>
- **Ligolo-ng agent tunnel: TUN/TAP interface tunnel for full layer 3 pivot without SOCKS**  
  `high_confidence` · score 0.835 · disproved by: Egress filtering enforced, agent binary detection, network segmentation, TLS inspection
  sources: <https://blog.talosintelligence.com/ligolo-ng-detection/> · <https://github.com/nicocha30/ligolo-ng> · <https://github.com/nicocha30/ligolo-ng/blob/main/README.md> · <https://nicocha30.github.io/ligolo-ng/> · <https://www.trustedsec.com/blog/ligolo-ng-pivoting>
- **SSH dynamic port forwarding (SOCKS): pivot through SSH server for internal network access**  
  `high_confidence` · score 0.835 · disproved by: SSH forwarding disabled (AllowTcpForwarding no), jump host auditing, MFA enforced, network segmentation
  sources: <https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-bastion-host.html> · <https://github.com/haad/proxychains> · <https://github.com/sshuttle/sshuttle> · <https://man.openbsd.org/ssh.1#D> · <https://www.ssh.com/academy/ssh/tunneling>
- **RDP tunneling: forward RDP through SSH/VPN/tunnel for internal Windows access**  
  `high_confidence` · score 0.799 · disproved by: Network segmentation enforced, RDP gateway with MFA, RDP sources restricted, RDP connections monitored
  sources: <https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/connect-windows-instance.html> · <https://github.com/FreeRDP/FreeRDP> · <https://learn.microsoft.com/en-us/azure/bastion/bastion-overview> · <https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/desktop-hosting-logical-architecture> · <https://man.openbsd.org/ssh.1#L>

## Known gaps

Not yet satisfied: `items`, `fp_rules`, `chain`, `skill`
