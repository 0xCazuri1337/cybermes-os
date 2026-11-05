---
name: performing-container-escape-detection
description: >-
  Audits container and pod configuration for escape-enabling misconfiguration using the
  Kubernetes Python client - privileged flags, dangerous capability grants, host path mounts,
  shared namespaces, and CVE-2022-0492 style cgroup abuse. Use when sweeping a cluster for
  workloads that could break out, producing a posture report, or checking configuration before
  enforcement is switched on. Keywords: privileged, hostPath, hostPID, capabilities,
  CVE-2022-0492, cgroup, kubernetes python client, posture audit. Do not use for runtime
  syscall-based detection - use detecting-container-escape-attempts.

  '
domain: cybersecurity
subdomain: container-security
tags:
- container-security
- container-escape
- privileged-container
- namespace-analysis
- linux-capabilities
- threat-detection
version: '1.0'
author: mahipal
license: Apache-2.0
nist_csf:
- PR.PS-01
- PR.IR-01
- ID.AM-08
- DE.CM-01
mitre_attack:
- T1610
- T1611
- T1609
- T1525
---

# Performing Container Escape Detection


## When to Use

- When conducting security assessments that involve performing container escape detection
- When following incident response procedures for related security events
- When performing scheduled security testing or auditing activities
- When validating security controls through hands-on testing

## Prerequisites

- Familiarity with container security concepts and tools
- Access to a test or lab environment for safe execution
- Python 3.8+ with required dependencies installed
- Appropriate authorization for any testing activities

## Instructions

Audit Kubernetes pods for container escape vectors including privileged mode,
dangerous capabilities, host namespace sharing, and writable hostPath mounts.

```python
from kubernetes import client, config
config.load_kube_config()
v1 = client.CoreV1Api()

pods = v1.list_pod_for_all_namespaces()
for pod in pods.items:
    for container in pod.spec.containers:
        sc = container.security_context
        if sc and sc.privileged:
            print(f"PRIVILEGED: {pod.metadata.namespace}/{pod.metadata.name}")
```

Key escape vectors:
1. Privileged containers (full host access)
2. CAP_SYS_ADMIN capability
3. Host PID/Network/IPC namespace sharing
4. Writable hostPath mounts to / or /etc
5. Docker socket mount (/var/run/docker.sock)

## Examples

```python
# Check for docker socket mounts
for vol in pod.spec.volumes or []:
    if vol.host_path and "docker.sock" in (vol.host_path.path or ""):
        print(f"Docker socket exposed: {pod.metadata.name}")
```


## Skill Improvement Loop — Authoritative Technical Reference

### Prerequisites

- Authorization & scope: written scope covering the cluster/node under test; container-escape audits touch host-level primitives. Treat any breakout attempt as a production risk; run in a lab or with an explicit break-glass window.
- Access: read-only cluster-admin (or get/list on pods across all namespaces) for a static sweep; host-level read access only if validating runtime versions (runc/containerd/CRI-O). Never exec into untrusted containers during the audit.
- Tooling: Python 3.8+ with kubernetes client; kubectl + jq for ad-hoc sweeps; optionally kube-bench, Kubescape, Polaris, KubeLinter, kubeaudit, Trivy Operator for policy scoring.
- Cluster baseline knowledge: know which namespaces legitimately run privileged/hostPath workloads (CNI, CSI, monitoring, kube-system) so findings can be triaged rather than blindly flagged.
- Runtime context: cgroup v1 vs v2 matters (CVE-2022-0492 only affects cgroup v1 release_agent); runtime version on the host (runc --version on the node, never inside a container).
- Standards reference: Kubernetes Pod Security Standards (privileged/baseline/restricted), CIS Kubernetes Benchmark, NSA/CISA Kubernetes Hardening Guide, OWASP K8s Top 10.

### Signals

Static configuration signals (audit-time, no execution required):

| Signal | Field | Risk |
|---|---|---|
| Privileged container | securityContext.privileged: true (containers/init/ephemeral) | Full host access; trivial mount of host root |
| Dangerous capabilities | capabilities.add in {SYS_ADMIN, SYS_PTRACE, NET_ADMIN, SYS_MODULE, SYS_RAWIO, SYS_BOOT, DAC_READ_SEARCH, BPF, SYSLOG} | Kernel/namespace manipulation |
| hostPath volume | spec.volumes[*].hostPath (esp. / , /etc, /proc, /sys, /var/lib/kubelet, /var/run/docker.sock) | Direct host FS read/write |
| Host namespace sharing | hostPID, hostNetwork, hostIPC: true | Process/network/IPC isolation collapse |
| allowPrivilegeEscalation | securityContext.allowPrivilegeEscalation != false (restricted) | SUID/cap escalation |
| Missing seccomp | seccompProfile absent / not RuntimeDefault/Localhost | No syscall filtering |
| Root execution | runAsNonRoot != true, runAsUser: 0 | Required for many escapes |
| Docker socket mount | hostPath to /var/run/docker.sock | Create privileged sibling container |
| Runtime version | runc <= 1.1.11 / containerd < 1.6.28 / Docker < 25.0.2 | CVE-2024-21626 (Leaky Vessels); runc <= 1.0-rc6 for CVE-2019-5736 |
| cgroup v1 + CAP_SYS_ADMIN | cgroup v1 with writable release_agent | CVE-2022-0492 host code exec |

Runtime/audit-log signals (corroborating, not the sweep itself):
- Pod creation events with the above fields (Kubernetes API server audit: Volume Modification DC0092, Container Creation DC0072).
- exec/attach into a flagged pod; DaemonSets created in kube-system by non-system identities.
- Admission-controller denials/warnings under PSS baseline/restricted.

### Techniques

1. Privileged container breakout: privileged: true grants all caps + device access; escape via mount /dev/sda1, chroot /host, modprobe.
2. Capability abuse: CAP_SYS_ADMIN enables cgroup release_agent write (CVE-2022-0492); CAP_SYS_PTRACE reads host process memory; CAP_NET_ADMIN/NET_RAW for network pivot.
3. hostPath mount escape: mount of / or sensitive dirs permits writing /etc/cron.d, SSH keys, static pod manifests (/etc/kubernetes/manifests), kubelet credentials.
4. Docker socket abuse: container with /var/run/docker.sock spawns a privileged sibling -> host shell.
5. Host namespace sharing: hostPID + nsenter -t 1 -m -u -i -n enters host namespaces; hostNetwork enables node-level sniffing/pivot.
6. Runtime CVEs (image/runtime, no misconfig needed): CVE-2019-5736 (/proc/self/exe overwrite), CVE-2024-21626 (Leaky Vessels fd leak -> host CWD), BuildKit siblings CVE-2024-23651/23652/23653 (build-time only, out of scope for runtime).
7. Kernel LPE as escape: any host-kernel LPE (CVE-2022-0185 fsconfig, Dirty Pipe, Dirty Cow) becomes an escape because container and host share one kernel; user-namespace remapping blunts some.
8. Static pod / node manifest drop: write to kubelet's manifest dir via hostPath -> kubelet runs attacker pod as root on the node.
9. kubelet credential theft: read /var/lib/kubelet/pods/*/volumes/... or service-account tokens -> cluster-wide pivot.

### Validation

- Reproduce the sweep deterministically: re-run the audit script twice; compare finding sets (identical modulo pod churn).
- Confirm field extraction: validate that privileged, hostPath, hostPID/Network/IPC, capabilities.add are read from all container types (containers, initContainers, ephemeralContainers) and all volume entries.
- Cross-check with independent tools: kube-bench (CIS), Kubescape/Polaris/KubeLinter/kubeaudit, Trivy Operator; diff results to catch parser gaps.
- Runtime version verification: runc --version, containerd --version, crio --version on the node (not in-container); compare against patched thresholds (runc >= 1.1.12; containerd >= 1.6.28/1.7.13; Docker >= 25.0.2).
- Admission dry-run: apply PSS baseline/restricted in warn+audit mode to a non-prod namespace and confirm warnings match audit findings.
- Negative control: a known-clean restricted pod (non-root, drop ALL, RuntimeDefault seccomp, no hostPath) must produce zero findings.
- Evidence capture: record namespace/name, image, field value, and exact manifest snippet; never capture secrets; redact tokens.
- Severity calibration: CRITICAL for privileged/hostPath / or docker.sock; HIGH for host namespaces/capabilities; MEDIUM for missing seccomp/runAsNonRoot; LOW for informational version drift.

### False-positive rules

- Infrastructure allowlist by design: CNI (Calico/Cilium/Flannel), CSI drivers, kube-proxy, monitoring agents (Datadog, Elastic Agent, Prometheus node-exporter), storage (Longhorn, Rook) legitimately need hostPath, hostNetwork, or hostPID. Allowlist by (namespace, image) pair, not by namespace alone.
- kube-system exemption discipline: many system pods violate baseline/restricted by design. Do not auto-exempt the whole namespace; exempt only known images and re-evaluate on upgrade.
- DaemonSets: treat with same scrutiny as kernel modules; require explicit owner approval and dedicated namespace; do not blanket-allow.
- Capability exceptions: some images (MetalLB speaker via FRR, Klipper-lb, KubeArmor, Defender) need NET_ADMIN/SYS_ADMIN/BPF. Add per-image exceptions in the query, not global.
- hostPath to non-sensitive paths: a hostPath to a dedicated log dir is lower risk than /; score by path sensitivity, not presence alone.
- Read-only mounts: hostPath with readOnly: true reduces (not eliminates) risk; still flag for review.
- Version signals are supporting, not conclusive: CVE-2022-0492 exploitability depends on cgroup v1 + CAP_SYS_ADMIN + writable cgroupfs; a version match alone is not a finding without behavioral conditions.
- Do not flag PSS-exempt namespaces (kube-system, etc.) as violations without confirming the workload is unexpected.
- Runtime CVEs need behavioral corroboration before claiming active exploitation; a version match is a patching task, not an incident.

### Edge cases

- Ephemeral containers: kubectl debug / ephemeral containers can be privileged and are easy to miss; include spec.ephemeralContainers.
- Init containers: escape-primitive init containers run before app containers; include spec.initContainers.
- CronJobs/Jobs/DaemonSets/StatefulSets: pod templates live under spec.template.spec; traverse workload controllers, not just bare pods.
- Helm/Operator-managed workloads: findings may be regenerated by controllers; remediation must target the chart/values, not the pod.
- Managed Kubernetes (EKS/GKE/AKS): node runtime versions and kubelet config are provider-managed; audit via provider tooling; some checks (runc on host) require node shell access or provider APIs.
- Windows containers: different isolation model (Hyper-V vs process); Linux-centric signals (cgroup, CAP_SYS_ADMIN) do not apply; scope the audit to Linux nodes.
- User namespaces (Kubernetes 1.25+ userNS remapping): can blunt CVE-2019-5736/CVE-2024-21626; check hostUsers: false before claiming runtime CVE exposure.
- gVisor/Kata/RuntimeClass: workloads on sandboxed runtimes have a different escape surface; do not apply standard runc CVE findings.
- Read-only root FS + no caps: a pod with readOnlyRootFilesystem: true and dropped caps but a hostPath to / is still a finding (hostPath bypasses container rootfs).
- Audit-log gap: API audit shows pod creation, not in-pod behavior; pair static sweep with runtime detection (Falco/Tetragon) for actual escape attempts.
- Pod churn / short-lived pods: one-shot Jobs may escape the sweep; run continuously or via admission (Gatekeeper/Kyverno/PSA).

### Examples

```python
# Full sweep: all container types, all escape signals
from kubernetes import client, config
config.load_kube_config()
v1 = client.CoreV1Api()
DANGEROUS_CAPS = {"SYS_ADMIN","SYS_PTRACE","NET_ADMIN","SYS_MODULE","SYS_RAWIO","SYS_BOOT","DAC_READ_SEARCH","BPF","SYSLOG"}
SENSITIVE_PATHS = {"/","/etc","/proc","/sys","/var/lib/kubelet","/var/run/docker.sock","/var/lib/docker"}
pods = v1.list_pod_for_all_namespaces()
for pod in pods.items:
    spec = pod.spec; ns = pod.metadata.namespace; name = pod.metadata.name
    if spec.host_pid or spec.host_network or spec.host_ipc:
        print(f"HOSTNS: {ns}/{name} pid={spec.host_pid} net={spec.host_network} ipc={spec.host_ipc}")
    containers = list(spec.containers or []) + list(spec.init_containers or []) + list(spec.ephemeral_containers or [])
    for c in containers:
        sc = c.security_context
        if sc and sc.privileged:
            print(f"PRIVILEGED: {ns}/{name}/{c.name}")
        caps = (sc.capabilities.add if sc and sc.capabilities else []) or []
        for cap in caps:
            if cap in DANGEROUS_CAPS:
                print(f"DANGEROUS_CAP: {ns}/{name}/{c.name} {cap}")
        if sc and sc.allow_privilege_escalation is not False:
            print(f"ALLOW_PRIV_ESC: {ns}/{name}/{c.name}")
    for vol in spec.volumes or []:
        hp = vol.host_path
        if hp and (hp.path in SENSITIVE_PATHS or hp.path.startswith("/var/run/docker.sock")):
            print(f"HOSTPATH: {ns}/{name} {hp.path}")
```

Bash sweep:
```bash
kubectl get pods -A -o json | jq -r '.items[] | select(.spec.hostPID==true or .spec.hostNetwork==true or .spec.hostIPC==true or (.spec.containers[]?.securityContext.privileged==true) or (.spec.volumes[]?.hostPath != null)) | "\(.metadata.namespace)/\(.metadata.name)"'
```

Runtime versions on the NODE (not in-container):
```bash
runc --version; containerd --version; crio --version
```

YAML PSS labels:
```yaml
# PSS labels (audit + warn first, then enforce)
kubectl label ns <ns> pod-security.kubernetes.io/enforce=baseline pod-security.kubernetes.io/warn=restricted pod-security.kubernetes.io/audit=restricted
```

### Sources

- MITRE ATT&CK T1611 "Escape to Host" + DET0219 detection strategy
- Kubernetes Pod Security Standards & Pod Security Admission (kubernetes.io)
- CIS Kubernetes Benchmark / kube-bench (aquasecurity)
- NSA/CISA Kubernetes Hardening Guidance; OWASP Kubernetes Top 10
- NVD: CVE-2019-5736, CVE-2022-0492, CVE-2024-21626 (Leaky Vessels), CVE-2022-0185, CVE-2021-25741
- Falco default rules & falcosecurity rules (falco.org); Tetragon eBPF tracing
- Elastic detection rules: "Container Created with Excessive Linux Capabilities"
- Azure Sentinel KQL container-escape detection library
- DecryptionDigest "Container Escape Detection 2026: Falco Rules, Node EDR"
- HackTricks Docker breakout; raesene container-security-site
- linuxcent.com "Kubernetes Container Escape: Attack Paths and eBPF Detection"

