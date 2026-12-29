# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 14:56 — 1 diff lines
- items: 29 (supported 0), FP rules 4, chains 1, state researching
- still missing: supported_items

```diff
(initial generation, 2026-12-05)
```

## 2026-12-05 16:21 — 124 diff lines
- items: 29 (supported 29), FP rules 8, chains 1, state mature

```diff
--- container_escape@current
+++ container_escape@new
@@ -15,11 +15,119 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A05:2021
-> evidence: 29 items, 0 supported, 4 FP rules, 1 chains
-> maturity: **researching** — missing: supported_items
+> evidence: 29 items, 29 supported, 8 FP rules, 1 chains
+> maturity: **mature**
 
 The boundary is the container runtime rather than the host kernel directly: an over-privileged socket, a writable mount, or a permissive runtime flag lets a container act on the host.
 
+
+## Prerequisites (do not start without these)
+
+- When the container has no user namespace or it is disabled, a root shell inside it is close to host root and the escape severity is much higher.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The container runs with a user namespace active and container root maps to an unprivileged or unmapped host UID.
+  - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md>
+
+## Recon signals (where to look)
+
+- A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The daemon rejects privileged docker exec, honors Binds restrictions, and blocks plugin management endpoints.
+  - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md>
+- A process reporting PID 1, its own network stack, hostname and IPC while running as root should be assumed namespaced, not host root, until the user namespace is checked.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Inspection shows an active user namespace that maps container root to a non-zero or unmapped host UID.
+  - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md>
+- Anomalous volume mount configurations such as hostPath to / or /proc are the signal of a container escape attempt, because legitimate workloads rarely mount the host root.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every anomalous-looking mount is a documented workload requirement; then the mounts are configuration, not escape attempts.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/container-security>
+
+## Techniques (what to change)
+
+- A container escape technique verifies Docker socket mount abuse by comparing host access through the socket against a baseline container without the socket mounted.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a mounted Docker socket from an actually exploitable container escape.
+  - Sources: <https://kubernetes.io/docs/concepts/security/pod-security-standards/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md>
+- A mounted Docker socket inside a container lets an attacker spawn a privileged container with the host filesystem mounted, gaining host root.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The Docker socket is not mounted, or the container lacks permission to use it.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html> · <https://github.com/TeamStarWolf/TeamStarWolf/blob/main/KUBERNETES_SECURITY_REFERENCE.md> · <https://github.com/armourinfosec/Offensive-Linux-Privilege-Escalation/blob/main/Container-and-Docker-Escape.md>
+- A mounted container management socket such as docker.sock lets a compromised container break out via a container administration command, which is a container escape.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the socket is absent or administration commands through it produce no host-side container; then the socket does not cross the boundary.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md>
+- A privileged container can run commands or load a malicious kernel module on the underlying host, so privileged mode collapses the container escape boundary.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the privileged container's probe produces no host-side effect; then privileged mode did not reach the host and no escape is proven.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/container-security>
+- A privileged container has near-full host access, allowing an attacker to mount the host filesystem and gain a root shell.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Privileged containers are denied by policy, or the container runtime blocks device access.
+  - Sources: <https://kubernetes.io/docs/concepts/security/pod-security-standards/> · <https://github.com/TeamStarWolf/TeamStarWolf/blob/main/KUBERNETES_SECURITY_REFERENCE.md>
+- Abusing system calls such as unshare and keyctl can escalate privileges out of a container, so syscall exposure is part of the escape surface.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the syscalls are blocked or produce no host-side effect; then syscall abuse does not escape the container.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/hyperv-container>
+- Mounting the host filesystem into a container with the bind parameter lets the adversary drop payloads and run control utilities on the host, which is a container escape.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the bind-mounted path is not the host filesystem or writes from the container never appear on the host; then the mount does not cross the container boundary.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md>
+- The cgroups release_agent technique escapes a container by writing a release_agent script that executes on the host when the cgroup empties.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Seccomp or AppArmor blocks cgroup manipulation, or the kernel is patched against this technique.
+  - Sources: <https://safeguard.sh/resources/blog/linux-cgroups-releaseagent-container-escape-cve-2022-0492> · <https://github.com/armourinfosec/Offensive-Linux-Privilege-Escalation/blob/main/Container-and-Docker-Escape.md> · <https://github.com/trilwu/secskills/blob/main/secskills-offense/skills/exploiting-containers/SKILL.md>
+
+## Tests
+
+- A bind-mount escape test compares a probe file written from the container against a baseline container without the mount, because only host-side appearance proves the escape.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the probe never appears on the host, or appears for the baseline container too; then the mount does not prove a container escape.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/container-security>
+- A container escape test verifies privileged container escape by comparing host filesystem access from a privileged pod against a restricted pod baseline.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a privileged pod policy from an actual container escape to the host.
+  - Sources: <https://kubernetes.io/docs/concepts/security/pod-security-standards/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md>
+- A docker.sock test compares a container administration command issued through the mounted socket against the same command without the socket, because only socket-mediated host control proves escape.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the command succeeds without the socket or fails with it; then the socket is not the path to host control.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md>
+- A privileged-container test compares a host-side probe executed from a privileged container against the same probe from a non-privileged container, because only the differential proves privileged escape.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if both containers produce the same host-side result, or neither does; then privileged mode made no difference and escape is not proven.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/container-security>
+- Creating an unconfined container and then requesting a privileged exec is a valid bypass test against policies that only block privileged container creation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The daemon refuses the privileged exec request after an unconfined container is already running.
+  - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md>
+- The enforcement surface a hunter must probe is the full set: container creation endpoints plus HostConfig Binds, Mounts, Privileged, CapAdd, PidMode and namespace-sharing options, docker exec behavior, and plugin management endpoints.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Every one of those endpoints and HostConfig fields is validated against the policy and rejects out-of-model runtime actions.
+  - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md>
+
+## Validation bar (how to prove it)
+
+- A Hyper-V isolation validation confirms a container runs in its own virtual machine with its own kernel, because only that boundary contains a Windows container escape.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the container runs process-isolated sharing the host kernel; then no hypervisor boundary exists and the validation premise is false.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/hyperv-container>
+- A container escape validation requires a write to actually land on the host filesystem, because an anomalous mount configuration alone does not prove escape.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the probe never lands on the host or lands only in the container filesystem; then the validation fails and escape remains unproven.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/container-security>
+
+## False-positive rules (when to reject it)
+
+- A privileged flag alone does not prove container escape, because escape also requires a host mount or capability that actually reaches the host.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the privileged container demonstrably mounts or writes the host filesystem; then the flag does combine with host access and escape is real.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md>
+- Reaching a container provisioning API is only container escape rather than a mere access-control gap once the request can be shown to start a container with a host filesystem mount or privileged mode, since the sharing feature is what converts API access into host impact.  _(merged 1 duplicate row(s))_
+  - **Disproof:** It IS host compromise when a request creates a container that shares the host root or mounts the host directory, because the container can then alter the host filesystem; it is NOT escape when the API only permits listing or starting unprivileged isolated containers, where the impact stays inside the container boundary and the correct finding is unauthorised API access.
+  - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/> · <https://raesene.github.io/blog/2016/03/06/The-Dangers-Of-Docker.sock/>
+- Reject a container_escape finding until it is distinguished from the adjacent behaviour this class also covers. "A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind." and "Creating an unconfined container and then requesting a privileged exec is a valid bypass test against policies that only block privileged container creation." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Creating an unconfined container and then requesting a privileged exec" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md>
+- Reject a container_escape finding until it is distinguished from the adjacent behaviour this class also covers. "The enforcement surface a hunter must probe is the full set: container creation endpoints plus HostConfig Binds, Mounts, Privileged, CapAdd, PidMode and namespace-sharing options, docker exec behavior, and plugin management endpoints." and "A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A Docker authorization policy that filters container creation but igno" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md>
+
+## Variants
+
+- A container escape variant runs a privileged container, so the container's elevated privileges and host namespaces let it reach the host that an ordinary container cannot.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the privileged container has no more host access than the unprivileged baseline, showing its privileges do not cross the isolation boundary.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://docs.docker.com/engine/security/>
+- A container escape variant shares the host directory with a container without limiting access rights, so the container can alter the host filesystem and break out of container isolation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the mounted container cannot write to the host filesystem and matches the unmounted baseline, showing the share limits access rights.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://docs.docker.com/engine/security/>
+- The Windows container variant escapes when an elevated admin process inside the container can interact with the host, because the design then has no robust security boundary.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the elevated container process cannot interact with the host at all; then the Windows container boundary holds and no escape exists.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/container-security>
+- The hostPath mount variant gains a host node shell by mounting the Kubernetes hostPath, so a writable hostPath volume is the escape vehicle.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the hostPath mount is read-only or the probe never appears on the host; then the variant does not escape.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/container-security>
+- The hypervisor-isolated container variant contains an escape inside an ultralight VM, so the same exploit that escapes a process-isolated container stops at the VM boundary.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the probe reaches the host equally from both isolation modes; then the hypervisor boundary does not contain the escape.
... (truncated)
```
