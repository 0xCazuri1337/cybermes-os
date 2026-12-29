# Methodology — Container Escape

> Derived from 15 verified items. Regenerate with `python -m wks.methodgen --class container_escape --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** Code inside a container reaches the host: a privileged capability, a writable host mount, the docker socket, or a namespace the runtime failed to isolate.

**References.** CWE-269

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Reconnaissance signals

_What to look for while mapping the surface, and where each signal tells you the rest of the procedure is worth running._

**Detection methodology: audit container runtime configs for privileged, capabilities, namespace sharing, docker socket mounts, hostPath volumes; scan kernel version**

Systematic container escape detection: 1) Enumerate all containers (docker ps -a, kubectl get pods -A). 2) For each, check: --privileged, CapAdd (SYS_ADMIN, SYS_MODULE, DAC_OVERRIDE, SYS_PTRACE), hostPID/hostNetwork/hostIPC, /var/run/docker.sock mount, hostPath volumes (/, /proc, /sys, /dev). 3) Kubernetes: audit PodSecurityPolicy, PSP, OPA Gatekeeper, Kyverno policies. 4) Check kernel version on nodes (uname -r) against CVE database. 5) Runtime detection: Falco, Sysdig, Tracee for anomalous syscalls (mount, pivot_root, ptrace, module_load). Tools: kube-hunter, kube-bench, kubescape, docker-bench-security, अमृत (Amrit).

- *Disproof:* False positives: containers with capabilities needed for legitimate function (e.g., CAP_NET_ADMIN for CNI plugins). Must assess if capability is actually exploitable in context.
- *Evidence:* high_confidence — [cis-docker-benchmark](local://cis-docker-benchmark); [falco-runtime](local://falco-runtime)

**Detection methodology: audit container runtime configs for privileged, capabilities, namespace sharing, docker socket mounts, hostPath volumes; scan kernel version**

Systematic container escape detection: 1) Enumerate all containers (docker ps -a, kubectl get pods -A). 2) For each, check: --privileged, CapAdd (SYS_ADMIN, SYS_MODULE, DAC_OVERRIDE, SYS_PTRACE), hostPID/hostNetwork/hostIPC, /var/run/docker.sock mount, hostPath volumes (/, /proc, /sys, /dev). 3) Kubernetes: audit PodSecurityPolicy, PSP, OPA Gatekeeper, Kyverno policies. 4) Check kernel version on nodes (uname -r) against CVE database. 5) Runtime detection: Falco, Sysdig, Tracee for anomalous syscalls (mount, pivot_root, ptrace, module_load). Tools: kube-hunter, kube-bench, kubescape, docker-bench-security, अमृत (Amrit).

- *Disproof:* False positives: containers with capabilities needed for legitimate function (e.g., CAP_NET_ADMIN for CNI plugins). Must assess if capability is actually exploitable in context.
- *Evidence:* high_confidence — [cis-docker-benchmark](local://cis-docker-benchmark); [falco-runtime](local://falco-runtime)

## 2. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**CAP_SYS_ADMIN capability alone enables container escape via mount namespace manipulation**

CAP_SYS_ADMIN is the single most dangerous capability for container escape. It allows: 1) Mount/umount filesystems (mount host rootfs). 2) Pivot_root to change root filesystem. 3) Unshare CLONE_NEWNS to create new mount namespace. 4) Modify kernel parameters via /proc/sys. Escape: unshare -m, mount --bind / /mnt, pivot_root /mnt /mnt/old, exec chroot /mnt /bin/bash. Or: mount -t cgroup -o memory cgroup /sys/fs/cgroup, write release_agent for code execution. Detection: docker inspect --format '{{.HostConfig.CapAdd}}' <container> | grep SYS_ADMIN. Kubernetes: check capabilities in securityContext.

- *Disproof:* Dropping CAP_SYS_ADMIN (--cap-drop=SYS_ADMIN) prevents. User namespaces (rootless) map root to unprivileged user. gVisor intercepts mount syscalls. SELinux/AppArmor deny mount.
- *Evidence:* high_confidence — [cap-sys-admin-escape](local://cap-sys-admin-escape); [linux-caps-containers](local://linux-caps-containers)

**Kernel vulnerabilities (Dirty Pipe CVE-2022-0847, Dirty COW CVE-2016-5195) allow escape from unprivileged containers**

Kernel exploits work from within containers because they share the host kernel. Dirty Pipe (CVE-2022-0847, Linux 5.8+): overwrite read-only files (e.g., /etc/passwd, /etc/shadow, SUID binaries) via pipe splice. Dirty COW (CVE-2016-5195): copy-on-write race condition for privilege escalation. Others: CVE-2021-3493 (overlayfs), CVE-2021-4034 (PwnKit/polkit), CVE-2022-25636 (nftables). Detection: check kernel version (uname -r), compare against known vulnerable ranges. Exploitation: public exploits available for most. Impact: Full root on host from any container (even unprivileged, no capabilities).

- *Disproof:* Kernel patching (keep updated). Kernel hardening (GRSEC, KPTI, KASLR). gVisor/Kata Containers (separate kernel). User namespaces (limited kernel attack surface). Seccomp blocking exploit syscalls.
- *Evidence:* high_confidence — [container-kernel-exploits](local://container-kernel-exploits); [dirty-pipe](local://dirty-pipe)

**CAP_SYS_ADMIN capability alone enables container escape via mount namespace manipulation**

CAP_SYS_ADMIN is the single most dangerous capability for container escape. It allows: 1) Mount/umount filesystems (mount host rootfs). 2) Pivot_root to change root filesystem. 3) Unshare CLONE_NEWNS to create new mount namespace. 4) Modify kernel parameters via /proc/sys. Escape: unshare -m, mount --bind / /mnt, pivot_root /mnt /mnt/old, exec chroot /mnt /bin/bash. Or: mount -t cgroup -o memory cgroup /sys/fs/cgroup, write release_agent for code execution. Detection: docker inspect --format '{{.HostConfig.CapAdd}}' <container> | grep SYS_ADMIN. Kubernetes: check capabilities in securityContext.

- *Disproof:* Dropping CAP_SYS_ADMIN (--cap-drop=SYS_ADMIN) prevents. User namespaces (rootless) map root to unprivileged user. gVisor intercepts mount syscalls. SELinux/AppArmor deny mount.
- *Evidence:* high_confidence — [cap-sys-admin-escape](local://cap-sys-admin-escape); [linux-caps-containers](local://linux-caps-containers)

**Kernel vulnerabilities (Dirty Pipe CVE-2022-0847, Dirty COW CVE-2016-5195) allow escape from unprivileged containers**

Kernel exploits work from within containers because they share the host kernel. Dirty Pipe (CVE-2022-0847, Linux 5.8+): overwrite read-only files (e.g., /etc/passwd, /etc/shadow, SUID binaries) via pipe splice. Dirty COW (CVE-2016-5195): copy-on-write race condition for privilege escalation. Others: CVE-2021-3493 (overlayfs), CVE-2021-4034 (PwnKit/polkit), CVE-2022-25636 (nftables). Detection: check kernel version (uname -r), compare against known vulnerable ranges. Exploitation: public exploits available for most. Impact: Full root on host from any container (even unprivileged, no capabilities).

- *Disproof:* Kernel patching (keep updated). Kernel hardening (GRSEC, KPTI, KASLR). gVisor/Kata Containers (separate kernel). User namespaces (limited kernel attack surface). Seccomp blocking exploit syscalls.
- *Evidence:* high_confidence — [container-kernel-exploits](local://container-kernel-exploits); [dirty-pipe](local://dirty-pipe)

**Mounting Docker socket (/var/run/docker.sock) into container enables full host compromise via container breakout**

Docker socket mount is the most common container escape vector. When /var/run/docker.sock is mounted into a container (read-write), the container gains full Docker API access on the host. Attacker can: 1) Launch privileged container with host PID/IPC/network namespace (--pid=host --ipc=host --net=host). 2) Mount host filesystem (--volume /:/host). 3) Execute commands in host namespace (nsenter). 4) Access all other containers. Detection: check for /var/run/docker.sock mount in container (mount | grep docker.sock, ls -la /var/run/docker.sock). Exploitation: docker run -it --rm --privileged --pid=host --net=host -v /:/host alpine chroot /host. Impact: Full root on host, all containers compromised.

- *Disproof:* Read-only mount (/var/run/docker.sock:/var/run/docker.sock:ro) limits to info gathering. Docker daemon TLS authentication with client certs restricts access. Rootless Docker (no socket exposure) prevents. Podman (no daemon) immune.
- *Evidence:* high_confidence — [docker-socket-escape](local://docker-socket-escape); [k8s-docker-socket](local://k8s-docker-socket)

**Sharing host PID, network, or IPC namespace (--pid=host, --net=host, --ipc=host) enables process inspection, network access, and shared memory abuse**

Host namespace sharing breaks isolation: --pid=host: container sees all host processes, can ptrace/inject into host processes (nsenter -t 1), access /proc/* for credentials. --net=host: container shares host network stack, binds privileged ports (<1024), accesses localhost services, bypasses network policies. --ipc=host: shares host IPC (shared memory, semaphores), can attack host processes via SHM. --uts=host: shares hostname/domainname. Kubernetes: hostPID, hostNetwork, hostIPC in pod spec. Detection: docker inspect --format '{{.HostConfig.PidMode}} {{.HostConfig.NetworkMode}} {{.HostConfig.IpcMode}}'.

- *Disproof:* Avoid host namespace sharing. Kubernetes PodSecurity restricting hostNetwork/hostPID/hostIPC. Network policies for hostNetwork pods. Rootless containers with user namespaces.
- *Evidence:* high_confidence — [host-namespace-escape](local://host-namespace-escape); [k8s-host-namespaces](local://k8s-host-namespaces)

**Running container with --privileged flag grants all capabilities and device access enabling host escape**

Privileged containers (--privileged) get all Linux capabilities (CAP_SYS_ADMIN, CAP_SYS_MODULE, CAP_DAC_OVERRIDE, etc.), access to all host devices (/dev/*), and no seccomp/AppArmor/SELinux restrictions. Escape techniques: 1) Mount host filesystem via /dev/sda* or /dev/disk/by-*. 2) Load kernel module (insmod) for rootkit. 3) Modify host network via raw sockets. 4) Access host PID namespace (nsenter -t 1 -m -u -n -i). 5) Write to host /proc/sys/kernel/core_pattern for code execution. Detection: docker inspect --format '{{.HostConfig.Privileged}}' <container>. Kubernetes: check pod.spec.containers[*].securityContext.privileged=true.

- *Disproof:* Docker --cap-add/--cap-drop for fine-grained capabilities. Kubernetes PodSecurityPolicy/PodSecurityAdmission restricting privileged. Rootless containers. gVisor/Kata Containers sandboxing.
- *Evidence:* high_confidence — [docker-privileged-escape](local://docker-privileged-escape); [k8s-privileged](local://k8s-privileged)

**Mounting Docker socket (/var/run/docker.sock) into container enables full host compromise via container breakout**

Docker socket mount is the most common container escape vector. When /var/run/docker.sock is mounted into a container (read-write), the container gains full Docker API access on the host. Attacker can: 1) Launch privileged container with host PID/IPC/network namespace (--pid=host --ipc=host --net=host). 2) Mount host filesystem (--volume /:/host). 3) Execute commands in host namespace (nsenter). 4) Access all other containers. Detection: check for /var/run/docker.sock mount in container (mount | grep docker.sock, ls -la /var/run/docker.sock). Exploitation: docker run -it --rm --privileged --pid=host --net=host -v /:/host alpine chroot /host. Impact: Full root on host, all containers compromised.

- *Disproof:* Read-only mount (/var/run/docker.sock:/var/run/docker.sock:ro) limits to info gathering. Docker daemon TLS authentication with client certs restricts access. Rootless Docker (no socket exposure) prevents. Podman (no daemon) immune.
- *Evidence:* high_confidence — [docker-socket-escape](local://docker-socket-escape); [k8s-docker-socket](local://k8s-docker-socket)

**Sharing host PID, network, or IPC namespace (--pid=host, --net=host, --ipc=host) enables process inspection, network access, and shared memory abuse**

Host namespace sharing breaks isolation: --pid=host: container sees all host processes, can ptrace/inject into host processes (nsenter -t 1), access /proc/* for credentials. --net=host: container shares host network stack, binds privileged ports (<1024), accesses localhost services, bypasses network policies. --ipc=host: shares host IPC (shared memory, semaphores), can attack host processes via SHM. --uts=host: shares hostname/domainname. Kubernetes: hostPID, hostNetwork, hostIPC in pod spec. Detection: docker inspect --format '{{.HostConfig.PidMode}} {{.HostConfig.NetworkMode}} {{.HostConfig.IpcMode}}'.

- *Disproof:* Avoid host namespace sharing. Kubernetes PodSecurity restricting hostNetwork/hostPID/hostIPC. Network policies for hostNetwork pods. Rootless containers with user namespaces.
- *Evidence:* high_confidence — [host-namespace-escape](local://host-namespace-escape); [k8s-host-namespaces](local://k8s-host-namespaces)

**Running container with --privileged flag grants all capabilities and device access enabling host escape**

Privileged containers (--privileged) get all Linux capabilities (CAP_SYS_ADMIN, CAP_SYS_MODULE, CAP_DAC_OVERRIDE, etc.), access to all host devices (/dev/*), and no seccomp/AppArmor/SELinux restrictions. Escape techniques: 1) Mount host filesystem via /dev/sda* or /dev/disk/by-*. 2) Load kernel module (insmod) for rootkit. 3) Modify host network via raw sockets. 4) Access host PID namespace (nsenter -t 1 -m -u -n -i). 5) Write to host /proc/sys/kernel/core_pattern for code execution. Detection: docker inspect --format '{{.HostConfig.Privileged}}' <container>. Kubernetes: check pod.spec.containers[*].securityContext.privileged=true.

- *Disproof:* Docker --cap-add/--cap-drop for fine-grained capabilities. Kubernetes PodSecurityPolicy/PodSecurityAdmission restricting privileged. Rootless containers. gVisor/Kata Containers sandboxing.
- *Evidence:* high_confidence — [docker-privileged-escape](local://docker-privileged-escape); [k8s-privileged](local://k8s-privileged)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 3. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**False positive: container has dangerous capability but required for legitimate function (e.g., CNI plugin needs CAP_NET_ADMIN)**

Some capabilities are required for legitimate container functionality: CAP_NET_ADMIN (CNI plugins, service mesh sidecars), CAP_SYS_RESOURCE (monitoring agents), CAP_DAC_OVERRIDE (backup tools), CAP_SYS_PTRACE (debuggers). Verification: check container purpose/image. If capability matches known legitimate use case and container is from trusted source, may be acceptable. However, least privilege still applies - consider if narrower capability or alternative architecture exists.

- *Disproof:* N/A - false positive rule.
- *Evidence:* high_confidence — [cncf-caps-guidelines](local://cncf-caps-guidelines); [docker-security-bp](local://docker-security-bp); [k8s-caps-bp](local://k8s-caps-bp)

## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 4. Chaining

_How this class escalates when combined with others. Each step is anchored to a promoted item._

**Container escape chains to full Kubernetes node compromise, then cluster admin via service account tokens**

Container escape -> node compromise -> cluster compromise chain: 1) Escape container to host (any technique above). 2) On host, access kubelet API (10250/10255) or read service account tokens (/var/lib/kubelet/pods/*/volumes/kubernetes.io~secret/). 3) Use node's service account (system:node:<nodename>) which has broad RBAC (Node authorizer). 4) Escalate to cluster-admin via CSR approval, node-restriction bypass, or secrets access. 5) Control entire cluster. Impact: Single container escape = full cluster takeover in default configurations.

- *Disproof:* Node Restriction admission plugin limits node service account. RBAC least privilege for nodes. Kubelet certificate rotation. Workload isolation (gVisor, Kata). Separate control plane nodes.
- *Evidence:* high_confidence — [k8s-node-compromise](local://k8s-node-compromise); [k8s-threat-matrix](local://k8s-threat-matrix); [msft-k8s-threat-model](local://msft-k8s-threat-model)

**Container escape in CI/CD build container compromises build pipeline and supply chain**

CI/CD container escape chain: 1) Attacker compromises build container (malicious dependency, poisoned cache, compromised base image). 2) Escape to build host (Docker socket, privileged, kernel exploit). 3) On build host: access source code, signing keys, artifact registry credentials, deployment credentials. 4) Inject backdoor into built artifacts. 5) Deploy to production. Impact: Supply chain compromise affecting all downstream consumers. SolarWinds-style but via build infrastructure. Detection: isolate build containers, no Docker socket, ephemeral runners, signed provenance (SLSA).

- *Disproof:* Ephemeral build runners (fresh VM per build). No Docker socket in builds (use Kaniko, BuildKit rootless). Signed artifacts with keyless signing (Sigstore). SLSA Level 3+ build provenance.
- *Evidence:* high_confidence — [cicd-container-escape](local://cicd-container-escape); [sigstore-keyless](local://sigstore-keyless); [slsa-levels](local://slsa-levels)

## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Validation, Known bypasses, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
