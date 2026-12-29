# Methodology — Network Segmentation Analysis

> Derived from 33 verified items. Regenerate with `python -m wks.methodgen --class segmentation_analysis --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** Segmentation is a claim about which pairs of hosts may communicate; the claim is only as good as the paths actually available.

**References.** CWE-1188

## 1. Preconditions

_Nothing below is reachable until these hold. Confirm each against the target before spending time on the technique._

**No boundary claim is valid until the enterprise address plan assigns each segment its ranges, because a rule mentioning a subnet proves nothing about which hosts the subnet contains.**

Mechanism: the address plan maps segments to the reserved private blocks, and firewall rules reference subnets. The prerequisite records the plan and only then replays a probe from a host whose segment membership is known. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the probe host's segment membership cannot be established from the address plan; then the probe's origin is unknown and the boundary verdict is uninterpretable.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1018/); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc1122.html)

## 2. Reconnaissance signals

_What to look for while mapping the surface, and where each signal tells you the rest of the procedure is worth running._

**Remote system discovery traffic between segments is the signal of a segmentation failure, because discovery utilities enumerate hosts the boundary was supposed to hide.**

Mechanism: listing other systems by address or hostname requires network reachability across the boundary. Discovery commands observed from a host in one segment targeting hosts in another indicate the boundary permits the enumeration path. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if every discovery command targets hosts inside the originating segment or originates from a documented monitoring host; then the traffic is in-segment inventory, not cross-segment discovery.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1018/); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc1918.html)

**A segmentation signal is private addressing that marks the boundary between segments, verified by comparing the subnet route against the baseline private range.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the private address range and compare the subnet route against the baseline private internet allocation; verify the signal only when the route places the host inside the private segment. Replay the probe to confirm.

- *Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates private addressing as a boundary marker from public addressing that is already internet-routed.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1090/); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc1918.html)

**Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline.**

Treat a finding here as a baseline deviation, not a signature hit. Concretely: establish what a normal RDP or LDAP session looks like per segment -- which source ranges, which hours, which ports, which volumes -- and then alert on the deviation from that specific per-segment baseline. A rule written once against a generic estate profile will either miss a re-routed session on a quiet segment or drown in noise on a busy one. Record the baseline inputs alongside the alert so a reviewer can see which declared fact the deviation was measured against.

- *Disproof:* Proof the claim wrong would be a segmentation detection that generalises across estates without per-environment input -- a rule that fires on a real re-routed RDP session in an environment where it was never tuned and suppresses nothing else; or documentation showing the underlying protocol itself yields a fixed indicator that identifies the attack without baseline comparison.
- *Evidence:* high_confidence — [academy.hackthebox.com](https://academy.hackthebox.com/catalogue/paths); [securelist.com](https://securelist.com/tr/network-anomaly-detection-in-kata/120892/)

## 3. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Enumerating domain computers crosses segment boundaries, because directory queries return hosts from every segment regardless of network segmentation.**

Mechanism: domain enumeration tools list computers from the directory, which is reachable from any segment that can reach a domain controller. The hunter compares the enumerated host list against the hosts reachable from the originating segment to expose the gap. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the directory returns only hosts inside the originating segment or the query is refused; then enumeration does not cross the boundary and no segmentation gap is shown.
- *Evidence:* high_confidence — [atomicredteam.io](https://www.atomicredteam.io/docs/atomics/T1018); [attack.mitre.org](https://attack.mitre.org/techniques/T1018/); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc1918.html)

**RFC 1918 private address blocks define the segments a segmentation analysis must treat as internal, because hosts inside those blocks are reachable only through the enterprise network.**

Mechanism: the three reserved blocks are allocated for private internets, so a route or firewall rule permitting traffic from those ranges crosses the internal boundary. The hunter maps each segment's ranges to the reserved blocks, then probes the restricted service from inside and outside each segment and compares reachability. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the restricted service is not inside any private block or is reachable from a public address; then the segment boundary under test is not the private-range boundary and the analysis is mis-scoped.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1018/); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc1918.html)

**A VLAN segmentation technique probes adjacent segments by comparing tag responses against the baseline VLAN assignment to verify route isolation.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe adjacent VLAN hosts and compare the response against the baseline VLAN assignment; verify the technique only when the adjacent segment responds despite the VLAN boundary. Record the request response and replay the probe.

- *Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates VLAN tagging from actual network boundary enforcement.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1090/); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc1918.html)

**In an inadequately segmented network, compromising a single interlinked device is sufficient to reach lateral movement across connected devices, so segmentation analysis must test whether one foothold actually crosses a barrier.**

This converts segmentation review from an architecture diagram exercise into a measured test: pivot from one compromised asset, record which zones accept the traffic, and compare the observed path against the documented boundary. An assumed boundary that a single pivot crosses is a finding regardless of how the diagram is drawn. The claim is falsified when pivot attempts from a single compromised asset are blocked at every zone boundary, which would show the barriers hold in practice.

- *Disproof:* Pivot attempts from a single compromised asset that are blocked at every zone boundary would refute the claim for that network.
- *Evidence:* high_confidence — [claroty.com](https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security); [elastic.co](https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language)

**Private address space defines the internal boundary as a routing property — private addresses must not be propagated across inter-enterprise links — so segmentation claims are testable against forwarding behaviour rather than against policy documents.**

The measurable form of network segmentation is whether packets with private source or destination addresses cross a boundary. RFC 1918 requires that routing information about private networks not be propagated on inter-enterprise links and that packets with private addresses not be forwarded across them, and expects routers not using private space to filter such routing information. That gives a test rather than an assertion: attempt a connection from one segment to a private address in another and observe whether a route exists. A segmentation control that is documented but not enforced at the forwarding layer is not a control — the same applies to NAT and to inter-enterprise links, which is why a private address visible in external DNS or leaked logs is a boundary finding. Note also that private hosts can still reach external services through mediating gateways, so 'cannot route out' and 'cannot be routed to' are two different claims and both need testing.

- *Disproof:* If forwarding between segments is verifiably blocked at the routing layer and no dual-homed host bridges the boundary, then the segmentation control holds for the paths tested and the claim of a segmentation gap is not supported.
- *Evidence:* high_confidence — [iana.org](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc1918.html)

**Attackers chain pivots through compromised hosts to reach segments that are not directly accessible from the initial foothold.**

A compromised DMZ host may reach the internal LAN but not the database segment. The attacker pivots through the LAN host to reach the database segment, then onward to management VLANs. Network segmentation is effective only when no route exists between segments, forcing the attacker to compromise a new host in each segment.

- *Disproof:* No route exists between segments and firewall rules deny cross-segment traffic by default.
- *Evidence:* high_confidence — [alexsusanu.com](https://alexsusanu.com/kb/pentesting/pentest_network_pivoting_guide/); [hive.blog](https://hive.blog/hive-196387/@scipio/learn-ethical-hacking-34-pivoting-and-lateral-movement-spreading-through-networks)

**VLAN hopping via switch spoofing or double-tagging lets an attacker escape a restricted VLAN and reach other segments.**

Switch spoofing abuses DTP auto-trunking to make an access port become a trunk, granting access to all VLANs. Double-tagging nests an 802.1Q tag inside another to escape the native VLAN. Both are mitigated by disabling DTP, hardcoding access ports, and moving the native VLAN off VLAN 1.

- *Disproof:* DTP is disabled and ports are hardcoded as access, or VLAN hopping attempts are detected and blocked.
- *Evidence:* supported — [a7.de](https://a7.de/en/services/penetration-testing/network/); [primethreat.com](https://primethreat.com/network-security/)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [aws.amazon.com](https://aws.amazon.com/blogs/security/how-to-use-amazon-vpc-security-groups-to-control-outbound-traffic/); [docs.aws.amazon.com](https://docs.aws.amazon.com/vpc/latest/userguide/VPC_SecurityGroups.html); [github.com](https://github.com/initstring/cloud_enum)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/prowler-cloud/prowler/tree/master/prowler/providers/azure/services/network); [learn.microsoft.com](https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [cloud.google.com](https://cloud.google.com/vpc/docs/shared-vpc); [docs.aws.amazon.com](https://docs.aws.amazon.com/vpc/latest/peering/); [github.com](https://github.com/prowler-cloud/prowler)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [cloud.google.com](https://cloud.google.com/vpc/docs/hierarchical-firewall-policies); [github.com](https://github.com/prowler-cloud/prowler/tree/master/prowler/providers/gcp/services/compute)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [docs.cilium.io](https://docs.cilium.io/en/latest/security/policy/); [docs.tigera.io](https://docs.tigera.io/calico/latest/security/kubernetes-network-policy); [github.com](https://github.com/aquasecurity/kube-hunter)

## 4. Validation

_How to prove the finding rather than infer it. A technique that cannot be validated must not be reported._

**A segmentation validation compares what a firewall rule allows against what a probe from the claimed subnet actually reaches, because rule text mentioning a subnet does not expose it.**

Mechanism: the validator parses the rule set for the subnet, then replays a probe from a host in that subnet to the restricted port and compares the probe response against the rule's stated permission. Only probe success validates exposure. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the probe from the subnet is refused despite the rule mentioning the subnet; then the rule does not expose the service and the validation fails.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1018/); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc1122.html)

## 5. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**Two hosts that can ping each other do not prove segmentation failure, because ICMP reachability does not imply access to the restricted service behind the boundary.**

Mechanism: the rejection rule compares ping reachability against reachability of the restricted service itself, using a baseline host inside the permitted segment. Only a successful restricted-service probe defeats the rule. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the restricted service itself answers the probe from the restricted segment; then the boundary fails on the service path regardless of ping.
- *Evidence:* high_confidence — [nmap.org](https://nmap.org/docs.html); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc1122.html)

**Reject a segmentation_analysis finding until it is distinguished from the adjacent behaviour this class also covers. "While accessing and managing systems such as programmable logic controllers (PLCs) and human-machine interfaces (HMIs) on the internet might mean added convenience, such as real-time monitoring and in-depth analysis, it also exposes them..." and "Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: While accessing and managing systems such as programmable logic controllers (PLCs) and human-machine interfaces (HMIs) on the internet might mean added convenience, such as real-time monitoring and in-depth analysis, it also exposes them...

Adjacent behaviour that produces the same observable result: Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

- *Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Remote-session segmentation analysis has no single universal indicator" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1018/); [claroty.com](https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security); [securelist.com](https://securelist.com/tr/network-anomaly-detection-in-kata/120892/)

**A segmentation finding is a false positive unless the known-infrastructure inventory behind it -- domain controllers, DNS servers, time ranges, critical segments -- was actually populated for that environment.**

The variables behind a segmentation rule are lists of addresses, dates, strings and numeric values that name the infrastructure the rule reasons about. Left empty or copied from another estate, they turn the rule into an anomaly generator against whatever happens to be on the wire: an authorised jump host, a new build agent, or a sanctioned vendor address all read as unknown. Before reporting, confirm the inventory was populated for this environment and check the flagged address against it; a finding whose supporting inventory was never filled in is a configuration defect, not an incident.

- *Disproof:* Proof the rule wrong would be an environment where a properly populated inventory still produces a finding on a peer that is in fact sanctioned, showing the inventory was incomplete rather than the rule too strict; or evidence that the rule flagged a peer absent from the inventory but authorised by an out-of-band process, which would mean the inventory itself must be reconciled before any of its findings are trusted.
- *Evidence:* high_confidence — [claroty.com](https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security); [securelist.com](https://securelist.com/tr/network-anomaly-detection-in-kata/120892/)

## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Known bypasses, Chaining, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
