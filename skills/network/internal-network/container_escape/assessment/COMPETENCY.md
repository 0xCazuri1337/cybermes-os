# Methodology — Container Escape and Runtime Privilege Escalation

> Derived from 29 verified items. Regenerate with `python -m wks.methodgen --class container_escape --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** The boundary is the container runtime rather than the host kernel directly: an over-privileged socket, a writable mount, or a permissive runtime flag lets a container act on the host.

**References.** CWE-269 · A05:2021

## 1. Preconditions

_Nothing below is reachable until these hold. Confirm each against the target before spending time on the technique._

**When the container has no user namespace or it is disabled, a root shell inside it is close to host root and the escape severity is much higher.**

When the container has no user namespace or it is disabled, a root shell inside it is close to host root and the escape severity is much higher.

HackTricks reference: README (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md)

- *Disproof:* The container runs with a user namespace active and container root maps to an unprivileged or unmapped host UID.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/250.html); [docs.docker.com](https://docs.docker.com/engine/security/); [raw.githubusercontent.com](https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md)

## 2. Reconnaissance signals

_What to look for while mapping the surface, and where each signal tells you the rest of the procedure is worth running._

**Anomalous volume mount configurations such as hostPath to / or /proc are the signal of a container escape attempt, because legitimate workloads rarely mount the host root.**

Mechanism: detection observes anomalous volume mount configurations, unexpected privileged container launches and container administration commands. The signal compares mount configurations against a baseline of documented workload mounts and fires only on host-root or proc mounts. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if every anomalous-looking mount is a documented workload requirement; then the mounts are configuration, not escape attempts.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1611/); [learn.microsoft.com](https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/container-security)

**A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind.**

A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind.

HackTricks reference: authorization plugins (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md)

- *Disproof:* The daemon rejects privileged docker exec, honors Binds restrictions, and blocks plugin management endpoints.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/250.html); [docs.docker.com](https://docs.docker.com/engine/security/); [raw.githubusercontent.com](https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md)

**A process reporting PID 1, its own network stack, hostname and IPC while running as root should be assumed namespaced, not host root, until the user namespace is checked.**

A process reporting PID 1, its own network stack, hostname and IPC while running as root should be assumed namespaced, not host root, until the user namespace is checked.

HackTricks reference: README (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md)

- *Disproof:* Inspection shows an active user namespace that maps container root to a non-zero or unmapped host UID.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/250.html); [docs.docker.com](https://docs.docker.com/engine/security/); [raw.githubusercontent.com](https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md)

## 3. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Mounting the host filesystem into a container with the bind parameter lets the adversary drop payloads and run control utilities on the host, which is a container escape.**

Mechanism: a bind mount exposes the host filesystem inside the container, so files written in the container land on the host. The hunter mounts the host filesystem, writes a probe file from inside the container, and compares the probe's presence on the host against a baseline container without the mount. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the bind-mounted path is not the host filesystem or writes from the container never appear on the host; then the mount does not cross the container boundary.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1611/); [raw.githubusercontent.com](https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md)

**A mounted container management socket such as docker.sock lets a compromised container break out via a container administration command, which is a container escape.**

Mechanism: the socket grants the container administrative control over the container runtime on the host, so a container administration command issued through it acts on the host. The hunter issues a probe administration command through the mounted socket and compares the resulting host-side container against a baseline without the socket. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the socket is absent or administration commands through it produce no host-side container; then the socket does not cross the boundary.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1611/); [raw.githubusercontent.com](https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md)

**A privileged container can run commands or load a malicious kernel module on the underlying host, so privileged mode collapses the container escape boundary.**

Mechanism: privileged mode grants the container broad host device and capability access, so commands issued inside reach the host. The hunter runs a probe command inside a privileged container and compares its effect on the host against the same command in a non-privileged baseline container. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the privileged container's probe produces no host-side effect; then privileged mode did not reach the host and no escape is proven.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1611/); [learn.microsoft.com](https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/container-security)

**Abusing system calls such as unshare and keyctl can escalate privileges out of a container, so syscall exposure is part of the escape surface.**

Mechanism: unshare and keyctl manipulate namespaces and kernel keyrings that a container normally cannot reach, and abusing them can break the namespace isolation. The hunter invokes the syscalls from inside the container and compares resulting host-side process or keyring effects against a baseline container with those syscalls blocked. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the syscalls are blocked or produce no host-side effect; then syscall abuse does not escape the container.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1611/); [learn.microsoft.com](https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/hyperv-container)

**A container escape technique verifies Docker socket mount abuse by comparing host access through the socket against a baseline container without the socket mounted.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the Docker socket and compare host access against a baseline container without the socket; verify only when the socket returns host control responses. Replay the probe to confirm the differential.

- *Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a mounted Docker socket from an actually exploitable container escape.
- *Evidence:* high_confidence — [kubernetes.io](https://kubernetes.io/docs/concepts/security/pod-security-standards/); [raw.githubusercontent.com](https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md)

**A mounted Docker socket inside a container lets an attacker spawn a privileged container with the host filesystem mounted, gaining host root.**

If /var/run/docker.sock is available inside the container, the attacker runs docker -H unix:///var/run/docker.sock run -v /:/host --privileged ubuntu chroot /host bash. This creates a new privileged container with the entire host filesystem, granting full root access to the node.

- *Disproof:* The Docker socket is not mounted, or the container lacks permission to use it.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html); [github.com](https://github.com/TeamStarWolf/TeamStarWolf/blob/main/KUBERNETES_SECURITY_REFERENCE.md)

**A privileged container has near-full host access, allowing an attacker to mount the host filesystem and gain a root shell.**

When securityContext.privileged is true, the container can access host devices. The attacker lists devices with fdisk -l, mounts the host root partition, and chroots into it for a full host shell. Pod Security Standards and admission controllers should deny privileged containers.

- *Disproof:* Privileged containers are denied by policy, or the container runtime blocks device access.
- *Evidence:* high_confidence — [github.com](https://github.com/TeamStarWolf/TeamStarWolf/blob/main/KUBERNETES_SECURITY_REFERENCE.md); [kubernetes.io](https://kubernetes.io/docs/concepts/security/pod-security-standards/)

**The cgroups release_agent technique escapes a container by writing a release_agent script that executes on the host when the cgroup empties.**

The attacker mounts a cgroup, sets notify_on_release, writes a release_agent path pointing to a host-executable script, then triggers cgroup process exit. The kernel runs the script on the host, allowing command execution outside the container. This works on older kernels without seccomp/AppArmor restrictions.

- *Disproof:* Seccomp or AppArmor blocks cgroup manipulation, or the kernel is patched against this technique.
- *Evidence:* high_confidence — [github.com](https://github.com/armourinfosec/Offensive-Linux-Privilege-Escalation/blob/main/Container-and-Docker-Escape.md); [safeguard.sh](https://safeguard.sh/resources/blog/linux-cgroups-releaseagent-container-escape-cve-2022-0492)

## 4. Validation

_How to prove the finding rather than infer it. A technique that cannot be validated must not be reported._

**A container escape validation requires a write to actually land on the host filesystem, because an anomalous mount configuration alone does not prove escape.**

Mechanism: the validator writes a probe through the suspected escape path and verifies the probe on the host, comparing against a baseline container with a documented read-only mount. Only a host-side write validates the escape claim. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the probe never lands on the host or lands only in the container filesystem; then the validation fails and escape remains unproven.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1611/); [learn.microsoft.com](https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/container-security)

**A Hyper-V isolation validation confirms a container runs in its own virtual machine with its own kernel, because only that boundary contains a Windows container escape.**

Mechanism: hypervisor-isolated containers run inside an ultralight VM alongside the host OS, so an escape from the container is contained within that VM. The validator confirms the isolation mode and kernel separation, then compares an escape probe against a process-isolated baseline container. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the container runs process-isolated sharing the host kernel; then no hypervisor boundary exists and the validation premise is false.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1611/); [learn.microsoft.com](https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/hyperv-container)

## 5. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**A privileged flag alone does not prove container escape, because escape also requires a host mount or capability that actually reaches the host.**

Mechanism: the rejection rule probes host access from the privileged container and compares it against a non-privileged baseline. Only a demonstrated host mount or capability reaching the host defeats the rule; the flag by itself does not. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the privileged container demonstrably mounts or writes the host filesystem; then the flag does combine with host access and escape is real.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1611/); [raw.githubusercontent.com](https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md)

**Reject a container_escape finding until it is distinguished from the adjacent behaviour this class also covers. "The enforcement surface a hunter must probe is the full set: container creation endpoints plus HostConfig Binds, Mounts, Privileged, CapAdd, PidMode and namespace-sharing options, docker exec behavior, and plugin management endpoints." and "A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: The enforcement surface a hunter must probe is the full set: container creation endpoints plus HostConfig Binds, Mounts, Privileged, CapAdd, PidMode and namespace-sharing options, docker exec behavior, and plugin management endpoints.

Adjacent behaviour that produces the same observable result: A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

- *Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A Docker authorization policy that filters container creation but igno" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/250.html); [docs.docker.com](https://docs.docker.com/engine/security/); [raw.githubusercontent.com](https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md)

**Reject a container_escape finding until it is distinguished from the adjacent behaviour this class also covers. "A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind." and "Creating an unconfined container and then requesting a privileged exec is a valid bypass test against policies that only block privileged container creation." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind.

Adjacent behaviour that produces the same observable result: Creating an unconfined container and then requesting a privileged exec is a valid bypass test against policies that only block privileged container creation.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

- *Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Creating an unconfined container and then requesting a privileged exec" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/250.html); [docs.docker.com](https://docs.docker.com/engine/security/); [raw.githubusercontent.com](https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md)

**Reaching a container provisioning API is only container escape rather than a mere access-control gap once the request can be shown to start a container with a host filesystem mount or privileged mode, since the sharing feature is what converts API access into host impact.**

Mechanism: Reaching a container provisioning API is only container escape rather than a mere access-control gap once the request can be shown to start a container with a host filesystem mount or privileged mode, since the sharing feature is what converts API access into host impact. How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It IS host compromise when a request creates a container that shares the host root or mounts the host directory, because the container can then alter the host filesystem; it is NOT escape when the API only permits listing or starting unprivileged isolated containers, where the impact stays inside the container boundary and the correct finding is unauthorised API access.

- *Disproof:* It IS host compromise when a request creates a container that shares the host root or mounts the host directory, because the container can then alter the host filesystem; it is NOT escape when the API only permits listing or starting unprivileged isolated containers, where the impact stays inside the container boundary and the correct finding is unauthorised API access.
- *Evidence:* high_confidence — [docs.docker.com](https://docs.docker.com/engine/security/); [kubernetes.io](https://kubernetes.io/docs/concepts/security/pod-security-standards/); [raesene.github.io](https://raesene.github.io/blog/2016/03/06/The-Dangers-Of-Docker.sock/)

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
