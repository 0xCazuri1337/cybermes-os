<!-- GENERATED from db/wks.db — do not edit -->
# Network Segmentation Analysis

> surface: `net` · CWE: CWE-1188 · OWASP: —
> maturity: **researching** — 5 items, 5 supported, 0 FP rules, 0 chains

Segmentation is a claim about which pairs of hosts may communicate; the claim is only as good as the paths actually available.

**Aliases:** segmentation, network segmentation, segmentation analysis, trust boundary, firewall analysis, security boundary, vlan segmentation

## Technique

- **AWS Security Group analysis: overly permissive rules, unused SGs, circular references, SG referencing SG, egress filtering**  
  `high_confidence` · score 0.835 · disproved by: Least privilege enforced, no 0.0.0.0/0 on sensitive ports, egress restrictions active, SG naming conventions, regular audits, Firewall Manager
  sources: <https://aws.amazon.com/blogs/security/how-to-use-amazon-vpc-security-groups-to-control-outbound-traffic/> · <https://docs.aws.amazon.com/vpc/latest/userguide/VPC_SecurityGroups.html> · <https://docs.aws.amazon.com/waf/latest/developerguide/aws-fms.html> · <https://github.com/initstring/cloud_enum> · <https://github.com/prowler-cloud/prowler/tree/master/prowler/providers/aws/services/ec2>
- **Cloud VPC peering analysis: transitive peering, overlapping CIDRs, route table manipulation, shared services VPC**  
  `high_confidence` · score 0.835 · disproved by: CIDR planning prevents overlap, route tables audited, firewall between peered VPCs, PrivateLink/Private Service Connect used
  sources: <https://cloud.google.com/vpc/docs/shared-vpc> · <https://docs.aws.amazon.com/vpc/latest/peering/> · <https://docs.aws.amazon.com/vpc/latest/privatelink/> · <https://github.com/prowler-cloud/prowler> · <https://learn.microsoft.com/en-us/azure/virtual-network/virtual-network-peering-overview>
- **Kubernetes NetworkPolicy bypass: missing policies, podSelector mismatch, namespace isolation gaps, CNI plugin issues**  
  `high_confidence` · score 0.835 · disproved by: Default deny all enforced, explicit allow rules, namespace labels applied, CNI-specific features configured, kube-bench audit passed
  sources: <https://docs.cilium.io/en/latest/security/policy/> · <https://docs.tigera.io/calico/latest/security/kubernetes-network-policy> · <https://github.com/aquasecurity/kube-bench> · <https://github.com/aquasecurity/kube-hunter> · <https://kubernetes.io/docs/concepts/services-networking/network-policies/>
- **Azure NSG/ASG analysis: Network Security Groups, Application Security Groups, default rules, priority conflicts, flow logs**  
  `high_confidence` · score 0.799 · disproved by: Explicit deny rules, ASG micro-segmentation, flow log analysis, JIT VM access, Azure Firewall deployed
  sources: <https://github.com/prowler-cloud/prowler/tree/master/prowler/providers/azure/services/network> · <https://learn.microsoft.com/en-us/azure/defender-for-cloud/just-in-time-access> · <https://learn.microsoft.com/en-us/azure/network-watcher/> · <https://learn.microsoft.com/en-us/azure/virtual-network/application-security-groups> · <https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview>
- **GCP Firewall/VPC Service Controls analysis: hierarchical firewall policies, VPC Service Controls, egress controls, identity-aware proxy**  
  `high_confidence` · score 0.799 · disproved by: Hierarchical policies enforced, Service Controls perimeters active, egress restrictions, IAP for admin access, firewall insights
  sources: <https://cloud.google.com/iap/docs/tcp-forwarding> · <https://cloud.google.com/vpc-service-controls/docs/overview> · <https://cloud.google.com/vpc/docs/configure-private-google-access> · <https://cloud.google.com/vpc/docs/hierarchical-firewall-policies> · <https://github.com/prowler-cloud/prowler/tree/master/prowler/providers/gcp/services/compute>

## Known gaps

Not yet satisfied: `items`, `fp_rules`, `chain`, `skill`
