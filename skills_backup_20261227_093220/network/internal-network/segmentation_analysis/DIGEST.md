<!-- GENERATED from db/wks.db — do not edit -->
# Network Segmentation Analysis

> surface: `net` · CWE: CWE-1188 · OWASP: —
> maturity: **mature** — 50 items, 33 supported, 7 FP rules, 1 chains

Segmentation is a claim about which pairs of hosts may communicate; the claim is only as good as the paths actually available.

**Aliases:** segmentation, network segmentation, segmentation analysis, trust boundary, firewall analysis, security boundary, vlan segmentation

## Prerequisite

- **No boundary claim is valid until the enterprise address plan assigns each segment its ranges, because a rule mentioning a subnet proves nothing about which hosts the subnet contains.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if the probe host's segment membership cannot be established from the address plan; then the probe's origin is unknown and the boundary verdict is uninterpretable.
  sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1122.html>

## Signal

- **Remote system discovery traffic between segments is the signal of a segmentation failure, because discovery utilities enumerate hosts the boundary was supposed to hide.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if every discovery command targets hosts inside the originating segment or originates from a documented monitoring host; then the traffic is in-segment inventory, not cross-segment discovery.
  sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
- **A segmentation signal is private addressing that marks the boundary between segments, verified by comparing the subnet route against the baseline private range.**  
  `high_confidence` · score 0.908 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates private addressing as a boundary marker from public addressing that is already internet-routed.
  sources: <https://attack.mitre.org/techniques/T1090/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
- **Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline.**  
  `high_confidence` · score 0.7995 · disproved by: Proof the claim wrong would be a segmentation detection that generalises across estates without per-environment input -- a rule that fires on a real re-routed RDP session in an environment where it was never tuned and suppresses nothing else; or documentation showing the underlying protocol itself yields a fixed indicator that identifies the attack without baseline comparison.
  sources: <https://academy.hackthebox.com/catalogue/paths> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>

## Technique

- **Enumerating domain computers crosses segment boundaries, because directory queries return hosts from every segment regardless of network segmentation.**  
  `high_confidence` · score 0.976 · disproved by: Wrong if the directory returns only hosts inside the originating segment or the query is refused; then enumeration does not cross the boundary and no segmentation gap is shown.
  sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html> · <https://www.atomicredteam.io/docs/atomics/T1018>
- **RFC 1918 private address blocks define the segments a segmentation analysis must treat as internal, because hosts inside those blocks are reachable only through the enterprise network.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if the restricted service is not inside any private block or is reachable from a public address; then the segment boundary under test is not the private-range boundary and the analysis is mis-scoped.
  sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
- **A VLAN segmentation technique probes adjacent segments by comparing tag responses against the baseline VLAN assignment to verify route isolation.**  
  `high_confidence` · score 0.908 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates VLAN tagging from actual network boundary enforcement.
  sources: <https://attack.mitre.org/techniques/T1090/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
- **In an inadequately segmented network, compromising a single interlinked device is sufficient to reach lateral movement across connected devices, so segmentation analysis must test whether one foothold actually crosses a barrier.**  
  `high_confidence` · score 0.8715 · disproved by: Pivot attempts from a single compromised asset that are blocked at every zone boundary would refute the claim for that network.
  sources: <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
- **Private address space defines the internal boundary as a routing property — private addresses must not be propagated across inter-enterprise links — so segmentation claims are testable against forwarding behaviour rather than against policy documents.**  
  `high_confidence` · score 0.798 · disproved by: If forwarding between segments is verifiably blocked at the routing layer and no dual-homed host bridges the boundary, then the segmentation control holds for the paths tested and the claim of a segmentation gap is not supported.
  sources: <https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml> · <https://www.rfc-editor.org/rfc/rfc1918.html>
- **Attackers chain pivots through compromised hosts to reach segments that are not directly accessible from the initial foothold.**  
  `high_confidence` · score 0.743 · disproved by: No route exists between segments and firewall rules deny cross-segment traffic by default.
  sources: <https://alexsusanu.com/kb/pentesting/pentest_network_pivoting_guide/> · <https://hive.blog/hive-196387/@scipio/learn-ethical-hacking-34-pivoting-and-lateral-movement-spreading-through-networks>
- **VLAN hopping via switch spoofing or double-tagging lets an attacker escape a restricted VLAN and reach other segments.**  
  `supported` · score 0.707 · disproved by: DTP is disabled and ports are hardcoded as access, or VLAN hopping attempts are detected and blocked.
  sources: <https://a7.de/en/services/penetration-testing/network/> · <https://primethreat.com/network-security/>
- **: **  
  `supported` · score 0.6165
  sources: <https://aws.amazon.com/blogs/security/how-to-use-amazon-vpc-security-groups-to-control-outbound-traffic/> · <https://docs.aws.amazon.com/vpc/latest/userguide/VPC_SecurityGroups.html> · <https://docs.aws.amazon.com/waf/latest/developerguide/aws-fms.html> · <https://github.com/initstring/cloud_enum> · <https://github.com/prowler-cloud/prowler/tree/master/prowler/providers/aws/services/ec2>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/prowler-cloud/prowler/tree/master/prowler/providers/azure/services/network> · <https://learn.microsoft.com/en-us/azure/defender-for-cloud/just-in-time-access> · <https://learn.microsoft.com/en-us/azure/network-watcher/> · <https://learn.microsoft.com/en-us/azure/virtual-network/application-security-groups> · <https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview>
- **: **  
  `supported` · score 0.6165
  sources: <https://cloud.google.com/vpc/docs/shared-vpc> · <https://docs.aws.amazon.com/vpc/latest/peering/> · <https://docs.aws.amazon.com/vpc/latest/privatelink/> · <https://github.com/prowler-cloud/prowler> · <https://learn.microsoft.com/en-us/azure/virtual-network/virtual-network-peering-overview>
- **: **  
  `supported` · score 0.6165
  sources: <https://cloud.google.com/iap/docs/tcp-forwarding> · <https://cloud.google.com/vpc-service-controls/docs/overview> · <https://cloud.google.com/vpc/docs/configure-private-google-access> · <https://cloud.google.com/vpc/docs/hierarchical-firewall-policies> · <https://github.com/prowler-cloud/prowler/tree/master/prowler/providers/gcp/services/compute>
- **: **  
  `supported` · score 0.6165
  sources: <https://docs.cilium.io/en/latest/security/policy/> · <https://docs.tigera.io/calico/latest/security/kubernetes-network-policy> · <https://github.com/aquasecurity/kube-bench> · <https://github.com/aquasecurity/kube-hunter> · <https://kubernetes.io/docs/concepts/services-networking/network-policies/>

## Test

- **ACL shadow rule is proved by matching a packet against an earlier ACL rule that shadows a later deny rule for the same network boundary.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when the packet matches the deny rule before any permit and is dropped, so no shadow rule permits the traffic.
  sources: <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md> · <https://www.sans.org/white-papers/1052>
- **A segmentation test verifies network segmentation by comparing a cross-boundary probe response against a same-segment baseline where the route is denied by the firewall ACL.**  
  `high_confidence` · score 0.948 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a segmented network from one where segmentation does not actually block east-west traffic.
  sources: <https://www.rfc-editor.org/rfc/rfc1918.html> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-mitigating-pass-the-hash-attacks-in-active-directory/>
- **A segmentation test probes the restricted service from each segment and compares reachability, because only the restricted service's answer proves the boundary holds or fails.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if both probes receive identical responses or the restricted probe is refused at the boundary; then the boundary held for the tested path and no segmentation failure is proven.
  sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
- **Security controls that block east-west movement prove segmentation when a probe across the boundary is denied while a probe inside is allowed.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when a cross-boundary probe is allowed the same as an internal one and the response matches the baseline, so no segmentation boundary was enforced. The distinguishing check is the cross-boundary response versus the internal baseline.
  sources: <https://attack.mitre.org/tactics/TA0005/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
- **An internal network with no direct Internet access is proven when external probes reach only the gateway and cannot establish a direct connection to internal hosts, because segmentation forces traffic through the gateway.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when a direct external connection to the internal host succeeds with the same result as the public baseline, so the internal network was directly reachable. The distinguishing check is the direct external connection versus the public baseline.
  sources: <https://www.rfc-editor.org/rfc/rfc1918.html> · <https://a7.de/en/services/penetration-testing/network/>

## Validation

- **A segmentation validation compares what a firewall rule allows against what a probe from the claimed subnet actually reaches, because rule text mentioning a subnet does not expose it.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if the probe from the subnet is refused despite the rule mentioning the subnet; then the rule does not expose the service and the validation fails.
  sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1122.html>

## Fp Rule

- **Two hosts that can ping each other do not prove segmentation failure, because ICMP reachability does not imply access to the restricted service behind the boundary.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the restricted service itself answers the probe from the restricted segment; then the boundary fails on the service path regardless of ping.
  sources: <https://www.rfc-editor.org/rfc/rfc1122.html> · <https://nmap.org/docs.html>
- **Reject a segmentation_analysis finding until it is distinguished from the adjacent behaviour this class also covers. "While accessing and managing systems such as programmable logic controllers (PLCs) and human-machine interfaces (HMIs) on the internet might mean added convenience, such as real-time monitoring and in-depth analysis, it also exposes them..." and "Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**  
  `high_confidence` · score 0.9365 · disproved by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Remote-session segmentation analysis has no single universal indicator" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
  sources: <https://attack.mitre.org/techniques/T1018/> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/> · <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security>
- **A segmentation finding is a false positive unless the known-infrastructure inventory behind it -- domain controllers, DNS servers, time ranges, critical segments -- was actually populated for that environment.**  
  `high_confidence` · score 0.772 · disproved by: Proof the rule wrong would be an environment where a properly populated inventory still produces a finding on a peer that is in fact sanctioned, showing the inventory was incomplete rather than the rule too strict; or evidence that the rule flagged a peer absent from the inventory but authorised by an out-of-band process, which would mean the inventory itself must be reconciled before any of its findings are trusted.
  sources: <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/> · <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security>

## Evidence

- **A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline.**  
  `high_confidence` · score 0.8815 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (segmentation_analysis.fp_rule.auto.derived) states the full boundary.
  sources: <https://attack.mitre.org/techniques/T1018/> · <https://academy.hackthebox.com/catalogue/paths> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>

## Variant

- **The ARP cache discovery variant maps a segment without sending any probe, because the local ARP cache lists every host the segment's hosts have recently addressed.**  
  `high_confidence` · score 0.976 · disproved by: Wrong if the ARP cache is empty or lists only the gateway; then the cache discloses no segment hosts and the variant yields nothing.
  sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html> · <https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/arp>
- **East-west route leak is a segmentation variant where a route learned in one segment is advertised into another, breaking network isolation between segments.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when the internal route is not advertised into the other segment and a traceroute from that segment cannot reach the internal network.
  sources: <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md> · <https://www.sans.org/white-papers/1052>
- **VLAN hopping is a segmentation variant where double-tagged frames or trunk negotiation cross a VLAN network boundary into another segment.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when double-tagged frames are dropped and trunk negotiation from an access port is refused, with no frames appearing in the neighbouring VLAN.
  sources: <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md> · <https://www.sans.org/white-papers/1052>
- **An application layer gateway variant of segmentation connects the internal network to the Internet only through mediating gateways, because direct IP connectivity is withheld and traffic must pass the gateway.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when a direct IP connection succeeds with the same result as the gateway baseline, so the gateway did not mediate access. The distinguishing check is the direct connection versus the gateway baseline.
  sources: <https://www.rfc-editor.org/rfc/rfc1918.html> · <https://a7.de/en/services/penetration-testing/network/>
- **A private host variant in segmentation analysis communicates with all other hosts inside the enterprise, both public and private, while having no external connectivity, because private addressing is routable internally but not externally.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when the private host communicates externally with the same success as internal communication and matches the public control, so it was not segmented. The distinguishing check is external communication versus internal baseline.
  sources: <https://www.rfc-editor.org/rfc/rfc1918.html> · <https://a7.de/en/services/penetration-testing/network/>
- **Firewall ACL bypass is a segmentation variant where an ACL rule for one port or route permits traffic that should be blocked by the network boundary.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when probes from the restricted segment to the protected port are dropped by the ACL and the deny is logged, matching the baseline deny.
  sources: <https://attack.mitre.org/tactics/TA0005/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>

## Concept

- **Classic perimeter firewalls only inspect north-south traffic, leaving east-west lateral movement largely unfiltered.**  
  `supported` · score 0.707 · disproved by: East-west traffic is inspected by internal firewalls or microsegmentation policy.
  sources: <https://primethreat.com/network-security/> · <https://www.elisity.com/blog/microsegmentation-in-manufacturing-omdia-survey-findings-1>

## False-positive rules

- **Hypothesis:** Two hosts that can ping each other prove no segmentation exists
  - **Invalidated by:** the restricted service was unreachable and only the public service responded, so ping reachability did not imply segment access
  - **Rule:** ICMP reachability is not network access; require the restricted service itself to be reachable before claiming segmentation failure

- **Hypothesis:** A firewall rule that mentions a subnet proves the subnet is exposed
  - **Invalidated by:** the probe from the subnet could not reach the restricted port despite the rule mentioning the subnet, so the rule did not expose it
  - **Rule:** a firewall rule's text is not exposure; require a probe from the claimed subnet to actually reach the restricted service

- **Hypothesis:** A segmentation finding is a false positive unless the known-infrastructure inventory behind it -- domain controllers, DNS servers, time ranges, critical segments -- was actually populated for that environment.
  - **Invalidated by:** Proof the rule wrong would be an environment where a properly populated inventory still produces a finding on a peer that is in fact sanctioned, showing the inventory was incomplete rather than the rule too strict; or evidence that the rule flagged a peer absent from the inventory but authorised by an out-of-band process, which would mean the inventory itself must be reconciled before any of its findings are trusted.
  - **Rule:** A segmentation finding is a false positive unless the known-infrastructure inventory behind it -- domain controllers, DNS servers, time ranges, critical segments -- was actually populated for that environment.

- **Hypothesis:** Two hosts that can ping each other do not prove segmentation failure, because ICMP reachability does not imply access to the restricted service behind the boundary.
  - **Invalidated by:** Wrong if the restricted service itself answers the probe from the restricted segment; then the boundary fails on the service path regardless of ping.
  - **Rule:** Two hosts that can ping each other do not prove segmentation failure, because ICMP reachability does not imply access to the restricted service behind the boundary.
