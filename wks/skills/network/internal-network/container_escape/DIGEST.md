<!-- GENERATED from db/wks.db — do not edit -->
# Container Escape

> surface: `net` · CWE: CWE-269 · OWASP: —
> maturity: **researching** — 18 items, 15 supported, 1 FP rules, 0 chains

Code inside a container reaches the host: a privileged capability, a writable host mount, the docker socket, or a namespace the runtime failed to isolate.

**Aliases:** container escape, docker escape, container breakout, break out of container, privileged container, host mount, docker socket, cgroup escape, nsenter, escape the namespace, mount namespace escape, shared pid namespace, release agent

## Signal

- **Detection methodology: audit container runtime configs for privileged, capabilities, namespace sharing, docker socket mounts, hostPath volumes; scan kernel version**  
  `high_confidence` · score 0.783 · disproved by: False positives: containers with capabilities needed for legitimate function (e.g., CAP_NET_ADMIN for CNI plugins). Must assess if capability is actually exploitable in context.
  sources: <local://cis-docker-benchmark> · <local://falco-runtime>
- **Detection methodology: audit container runtime configs for privileged, capabilities, namespace sharing, docker socket mounts, hostPath volumes; scan kernel version**  
  `high_confidence` · score 0.783 · disproved by: False positives: containers with capabilities needed for legitimate function (e.g., CAP_NET_ADMIN for CNI plugins). Must assess if capability is actually exploitable in context.
  sources: <local://cis-docker-benchmark> · <local://falco-runtime>

## Technique

- **CAP_SYS_ADMIN capability alone enables container escape via mount namespace manipulation**  
  `high_confidence` · score 0.8465 · disproved by: Dropping CAP_SYS_ADMIN (--cap-drop=SYS_ADMIN) prevents. User namespaces (rootless) map root to unprivileged user. gVisor intercepts mount syscalls. SELinux/AppArmor deny mount.
  sources: <local://cap-sys-admin-escape> · <local://linux-caps-containers>
- **Kernel vulnerabilities (Dirty Pipe CVE-2022-0847, Dirty COW CVE-2016-5195) allow escape from unprivileged containers**  
  `high_confidence` · score 0.8465 · disproved by: Kernel patching (keep updated). Kernel hardening (GRSEC, KPTI, KASLR). gVisor/Kata Containers (separate kernel). User namespaces (limited kernel attack surface). Seccomp blocking exploit syscalls.
  sources: <local://container-kernel-exploits> · <local://dirty-pipe>
- **CAP_SYS_ADMIN capability alone enables container escape via mount namespace manipulation**  
  `high_confidence` · score 0.8465 · disproved by: Dropping CAP_SYS_ADMIN (--cap-drop=SYS_ADMIN) prevents. User namespaces (rootless) map root to unprivileged user. gVisor intercepts mount syscalls. SELinux/AppArmor deny mount.
  sources: <local://cap-sys-admin-escape> · <local://linux-caps-containers>
- **Kernel vulnerabilities (Dirty Pipe CVE-2022-0847, Dirty COW CVE-2016-5195) allow escape from unprivileged containers**  
  `high_confidence` · score 0.8465 · disproved by: Kernel patching (keep updated). Kernel hardening (GRSEC, KPTI, KASLR). gVisor/Kata Containers (separate kernel). User namespaces (limited kernel attack surface). Seccomp blocking exploit syscalls.
  sources: <local://container-kernel-exploits> · <local://dirty-pipe>
- **Mounting Docker socket (/var/run/docker.sock) into container enables full host compromise via container breakout**  
  `high_confidence` · score 0.819 · disproved by: Read-only mount (/var/run/docker.sock:/var/run/docker.sock:ro) limits to info gathering. Docker daemon TLS authentication with client certs restricts access. Rootless Docker (no socket exposure) prevents. Podman (no daemon) immune.
  sources: <local://docker-socket-escape> · <local://k8s-docker-socket>
- **Sharing host PID, network, or IPC namespace (--pid=host, --net=host, --ipc=host) enables process inspection, network access, and shared memory abuse**  
  `high_confidence` · score 0.819 · disproved by: Avoid host namespace sharing. Kubernetes PodSecurity restricting hostNetwork/hostPID/hostIPC. Network policies for hostNetwork pods. Rootless containers with user namespaces.
  sources: <local://host-namespace-escape> · <local://k8s-host-namespaces>
- **Running container with --privileged flag grants all capabilities and device access enabling host escape**  
  `high_confidence` · score 0.819 · disproved by: Docker --cap-add/--cap-drop for fine-grained capabilities. Kubernetes PodSecurityPolicy/PodSecurityAdmission restricting privileged. Rootless containers. gVisor/Kata Containers sandboxing.
  sources: <local://docker-privileged-escape> · <local://k8s-privileged>
- **Mounting Docker socket (/var/run/docker.sock) into container enables full host compromise via container breakout**  
  `high_confidence` · score 0.819 · disproved by: Read-only mount (/var/run/docker.sock:/var/run/docker.sock:ro) limits to info gathering. Docker daemon TLS authentication with client certs restricts access. Rootless Docker (no socket exposure) prevents. Podman (no daemon) immune.
  sources: <local://docker-socket-escape> · <local://k8s-docker-socket>
- **Sharing host PID, network, or IPC namespace (--pid=host, --net=host, --ipc=host) enables process inspection, network access, and shared memory abuse**  
  `high_confidence` · score 0.819 · disproved by: Avoid host namespace sharing. Kubernetes PodSecurity restricting hostNetwork/hostPID/hostIPC. Network policies for hostNetwork pods. Rootless containers with user namespaces.
  sources: <local://host-namespace-escape> · <local://k8s-host-namespaces>
- **Running container with --privileged flag grants all capabilities and device access enabling host escape**  
  `high_confidence` · score 0.819 · disproved by: Docker --cap-add/--cap-drop for fine-grained capabilities. Kubernetes PodSecurityPolicy/PodSecurityAdmission restricting privileged. Rootless containers. gVisor/Kata Containers sandboxing.
  sources: <local://docker-privileged-escape> · <local://k8s-privileged>

## Fp Rule

- **False positive: container has dangerous capability but required for legitimate function (e.g., CNI plugin needs CAP_NET_ADMIN)**  
  `high_confidence` · score 0.727 · disproved by: N/A - false positive rule.
  sources: <local://cncf-caps-guidelines> · <local://docker-security-bp> · <local://k8s-caps-bp>

## Chain Link

- **Container escape chains to full Kubernetes node compromise, then cluster admin via service account tokens**  
  `high_confidence` · score 0.835 · disproved by: Node Restriction admission plugin limits node service account. RBAC least privilege for nodes. Kubelet certificate rotation. Workload isolation (gVisor, Kata). Separate control plane nodes.
  sources: <local://k8s-node-compromise> · <local://k8s-threat-matrix> · <local://msft-k8s-threat-model>
- **Container escape in CI/CD build container compromises build pipeline and supply chain**  
  `high_confidence` · score 0.835 · disproved by: Ephemeral build runners (fresh VM per build). No Docker socket in builds (use Kaniko, BuildKit rootless). Signed artifacts with keyless signing (Sigstore). SLSA Level 3+ build provenance.
  sources: <local://cicd-container-escape> · <local://sigstore-keyless> · <local://slsa-levels>

## Known gaps

Not yet satisfied: `fp_rules`, `chain`, `skill`
