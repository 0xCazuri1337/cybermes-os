# Methodology — Network Segmentation Analysis

> Derived from 5 verified items. Regenerate with `python -m wks.methodgen --class segmentation_analysis --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** Segmentation is a claim about which pairs of hosts may communicate; the claim is only as good as the paths actually available.

**References.** CWE-1188

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**AWS Security Group analysis: overly permissive rules, unused SGs, circular references, SG referencing SG, egress filtering**

AWS Security Group analysis chain: (1) Overly permissive: 0.0.0.0/0 on high-risk ports (22, 3389, 445, 1433, 3306, 5432, 6379, 27017), (2) Unused SGs: orphaned, not attached to ENIs, (3) Circular references: SG A references SG B, SG B references SG A, (4) SG referencing SG: allows traffic from any resource in referenced SG, (5) Egress filtering: default allow all outbound, should restrict, (6) Tools: AWS CLI (describe-security-groups), prowler, scoutsuite, cloud_enum, (7) Impact: Unrestricted access, lateral movement, data exfiltration, (8) Real-world: Common misconfig in AWS accounts, (9) CVE: N/A (config), (10) Prevention: Least privilege, no 0.0.0.0/0 on sensitive ports, egress restrictions, SG naming conventions, regular audits, Firewall Manager.

- *Disproof:* Least privilege enforced, no 0.0.0.0/0 on sensitive ports, egress restrictions active, SG naming conventions, regular audits, Firewall Manager
- *Evidence:* high_confidence — [aws.amazon.com](https://aws.amazon.com/blogs/security/how-to-use-amazon-vpc-security-groups-to-control-outbound-traffic/); [docs.aws.amazon.com](https://docs.aws.amazon.com/vpc/latest/userguide/VPC_SecurityGroups.html); [github.com](https://github.com/prowler-cloud/prowler/tree/master/prowler/providers/aws/services/ec2)

**Cloud VPC peering analysis: transitive peering, overlapping CIDRs, route table manipulation, shared services VPC**

Cloud VPC peering analysis chain: (1) AWS VPC peering: non-transitive, but overlapping CIDRs break connectivity, (2) GCP VPC peering: transitive via shared VPC, service projects, (3) Azure VNet peering: global peering, gateway transit, (4) Route table analysis: propagated routes, blackhole routes, (5) Shared services VPC: centralized egress, inspection, DNS, (6) Tools: cloud_enum, prowler, scoutsuite, custom scripts, (7) Impact: Lateral movement across VPCs, data exfiltration, bypass security controls, (8) Real-world: Capital One breach (misconfigured WAF/VPC), (9) CVE: N/A (config), (10) Prevention: CIDR planning, no overlapping, route table audits, firewall between peered VPCs, PrivateLink/Private Service Connect.

- *Disproof:* CIDR planning prevents overlap, route tables audited, firewall between peered VPCs, PrivateLink/Private Service Connect used
- *Evidence:* high_confidence — [cloud.google.com](https://cloud.google.com/vpc/docs/shared-vpc); [docs.aws.amazon.com](https://docs.aws.amazon.com/vpc/latest/peering/); [github.com](https://github.com/prowler-cloud/prowler)

**Kubernetes NetworkPolicy bypass: missing policies, podSelector mismatch, namespace isolation gaps, CNI plugin issues**

Kubernetes NetworkPolicy bypass chain: (1) Default deny missing: no NetworkPolicy = all traffic allowed, (2) PodSelector mismatch: labels don't match, policy not applied, (3) Namespace isolation: missing ingress/egress policies between namespaces, (4) CNI plugin: Calico, Cilium, Weave, Flannel - different capabilities, (5) Egress bypass: DNS (kube-dns/coredns) allowed, external IPs, (6) Tools: kube-hunter, kubeaudit, netpol-generator, calicoctl, (7) Impact: Pod-to-pod lateral movement, data exfiltration, control plane access, (8) Real-world: Multiple clusters with no NetworkPolicy, (9) CVE: Various CNI vulnerabilities, (10) Prevention: Default deny all, explicit allow, namespace labels, CNI-specific features (Calico GlobalNetworkPolicy, Cilium L7), audit with kube-bench.

- *Disproof:* Default deny all enforced, explicit allow rules, namespace labels applied, CNI-specific features configured, kube-bench audit passed
- *Evidence:* high_confidence — [docs.cilium.io](https://docs.cilium.io/en/latest/security/policy/); [docs.tigera.io](https://docs.tigera.io/calico/latest/security/kubernetes-network-policy); [github.com](https://github.com/aquasecurity/kube-hunter)

**Azure NSG/ASG analysis: Network Security Groups, Application Security Groups, default rules, priority conflicts, flow logs**

Azure NSG/ASG analysis chain: (1) NSG rules: priority 100-4096, lower = higher priority, (2) Default rules: AllowVNetInBound, AllowAzureLoadBalancerInBound, DenyAllInBound, (3) ASG: group VMs by application, reference in NSG rules, (4) Priority conflicts: overlapping rules, deny before allow, (5) Flow logs: NSG flow logs to storage account, Log Analytics, (6) Tools: Azure CLI, Azure Network Watcher, prowler, scoutsuite, (7) Impact: Unrestricted inter-tier traffic, management port exposure, (8) Real-world: Default NSGs often allow RDP/SSH from internet, (9) CVE: N/A (config), (10) Prevention: Explicit deny rules, ASG for micro-segmentation, flow log analysis, just-in-time VM access, Azure Firewall.

- *Disproof:* Explicit deny rules, ASG micro-segmentation, flow log analysis, JIT VM access, Azure Firewall deployed
- *Evidence:* high_confidence — [github.com](https://github.com/prowler-cloud/prowler/tree/master/prowler/providers/azure/services/network); [learn.microsoft.com](https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview)

**GCP Firewall/VPC Service Controls analysis: hierarchical firewall policies, VPC Service Controls, egress controls, identity-aware proxy**

GCP Firewall/VPC Service Controls chain: (1) Hierarchical firewall policies: organization/folder level, inheritance, (2) VPC firewall rules: implied allow/deny, priority, target tags/service accounts, (3) VPC Service Controls: perimeter, dry run, ingress/egress policies, (4) Egress controls: private Google access, restricted VIPs, (5) Identity-Aware Proxy: TCP forwarding, context-aware access, (6) Tools: gcloud, gcp-firewall-analyzer, prowler, scoutsuite, (7) Impact: Data exfiltration from perimeters, lateral movement, API access bypass, (8) Real-world: VPC Service Controls misconfig in data-sensitive projects, (9) CVE: N/A (config), (10) Prevention: Hierarchical policies, Service Controls perimeters, egress restrictions, IAP for admin access, firewall insights.

- *Disproof:* Hierarchical policies enforced, Service Controls perimeters active, egress restrictions, IAP for admin access, firewall insights
- *Evidence:* high_confidence — [cloud.google.com](https://cloud.google.com/vpc/docs/hierarchical-firewall-policies); [github.com](https://github.com/prowler-cloud/prowler/tree/master/prowler/providers/gcp/services/compute)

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
