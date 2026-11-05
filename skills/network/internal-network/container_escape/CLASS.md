<!-- GENERATED from db/wks.db — do not edit -->
# Container Escape and Runtime Privilege Escalation

## Definition

The boundary is the container runtime rather than the host kernel directly: an over-privileged socket, a writable mount, or a permissive runtime flag lets a container act on the host.

- **CWE:** CWE-269
- **OWASP:** A05:2021
- **Surface:** net
- **Aliases:** []

Canonical home for `container_escape`. Rendered from `db/wks.db` by `tools/taxonomy/build_taxonomy.py` — edit the rows, not this file.

## Root Cause

Not yet researched.

## Preconditions

**When the container has no user namespace or it is disabled, a root shell inside it is close to host root and the escape severity is much higher.**

When the container has no user namespace or it is disabled, a root shell inside it is close to host root and the escape severity is much higher.

HackTricks reference: README (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md)

*Disproof:* The container runs with a user namespace active and container root maps to an unprivileged or unmapped host UID.

## Attack Surface

Surface: **net**.

The entry points and enabling conditions for this surface are enumerated under **Preconditions**; the observable signals are under **Detection**.

## Detection

**Anomalous volume mount configurations such as hostPath to / or /proc are the signal of a container escape attempt, because legitimate workloads rarely mount the host root.**

Mechanism: detection observes anomalous volume mount configurations, unexpected privileged container launches and container administration commands. The signal compares mount configurations against a baseline of documented workload mounts and fires only on host-root or proc mounts. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if every anomalous-looking mount is a documented workload requirement; then the mounts are configuration, not escape attempts.

**A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind.**

A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind.

HackTricks reference: authorization plugins (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md)

*Disproof:* The daemon rejects privileged docker exec, honors Binds restrictions, and blocks plugin management endpoints.

**A process reporting PID 1, its own network stack, hostname and IPC while running as root should be assumed namespaced, not host root, until the user namespace is checked.**

A process reporting PID 1, its own network stack, hostname and IPC while running as root should be assumed namespaced, not host root, until the user namespace is checked.

HackTricks reference: README (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md)

*Disproof:* Inspection shows an active user namespace that maps container root to a non-zero or unmapped host UID.

## Exploitation

**The cgroups release_agent technique escapes a container by writing a release_agent script that executes on the host when the cgroup empties.**

The attacker mounts a cgroup, sets notify_on_release, writes a release_agent path pointing to a host-executable script, then triggers cgroup process exit. The kernel runs the script on the host, allowing command execution outside the container. This works on older kernels without seccomp/AppArmor restrictions.

*Disproof:* Seccomp or AppArmor blocks cgroup manipulation, or the kernel is patched against this technique.

**A mounted Docker socket inside a container lets an attacker spawn a privileged container with the host filesystem mounted, gaining host root.**

If /var/run/docker.sock is available inside the container, the attacker runs docker -H unix:///var/run/docker.sock run -v /:/host --privileged ubuntu chroot /host bash. This creates a new privileged container with the entire host filesystem, granting full root access to the node.

*Disproof:* The Docker socket is not mounted, or the container lacks permission to use it.

**A privileged container has near-full host access, allowing an attacker to mount the host filesystem and gain a root shell.**

When securityContext.privileged is true, the container can access host devices. The attacker lists devices with fdisk -l, mounts the host root partition, and chroots into it for a full host shell. Pod Security Standards and admission controllers should deny privileged containers.

*Disproof:* Privileged containers are denied by policy, or the container runtime blocks device access.

**A container escape technique verifies Docker socket mount abuse by comparing host access through the socket against a baseline container without the socket mounted.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the Docker socket and compare host access against a baseline container without the socket; verify only when the socket returns host control responses. Replay the probe to confirm the differential.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a mounted Docker socket from an actually exploitable container escape.

**Mounting the host filesystem into a container with the bind parameter lets the adversary drop payloads and run control utilities on the host, which is a container escape.**

Mechanism: a bind mount exposes the host filesystem inside the container, so files written in the container land on the host. The hunter mounts the host filesystem, writes a probe file from inside the container, and compares the probe's presence on the host against a baseline container without the mount. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the bind-mounted path is not the host filesystem or writes from the container never appear on the host; then the mount does not cross the container boundary.

**A mounted container management socket such as docker.sock lets a compromised container break out via a container administration command, which is a container escape.**

Mechanism: the socket grants the container administrative control over the container runtime on the host, so a container administration command issued through it acts on the host. The hunter issues a probe administration command through the mounted socket and compares the resulting host-side container against a baseline without the socket. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the socket is absent or administration commands through it produce no host-side container; then the socket does not cross the boundary.

**A privileged container can run commands or load a malicious kernel module on the underlying host, so privileged mode collapses the container escape boundary.**

Mechanism: privileged mode grants the container broad host device and capability access, so commands issued inside reach the host. The hunter runs a probe command inside a privileged container and compares its effect on the host against the same command in a non-privileged baseline container. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the privileged container's probe produces no host-side effect; then privileged mode did not reach the host and no escape is proven.

**Abusing system calls such as unshare and keyctl can escalate privileges out of a container, so syscall exposure is part of the escape surface.**

Mechanism: unshare and keyctl manipulate namespaces and kernel keyrings that a container normally cannot reach, and abusing them can break the namespace isolation. The hunter invokes the syscalls from inside the container and compares resulting host-side process or keyring effects against a baseline container with those syscalls blocked. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the syscalls are blocked or produce no host-side effect; then syscall abuse does not escape the container.

## Variations

**A container escape variant shares the host directory with a container without limiting access rights, so the container can alter the host filesystem and break out of container isolation.**

The sub-form is host-directory sharing: Docker allows sharing a directory between the Docker host and a guest container without limiting the container's access rights, so a container with the host root mounted can alter the host filesystem. The probe creates a container with the host directory mounted and compares its ability to write a test file to the host with a container without the mount, verifying the variant when the mounted container writes to the host filesystem. Probe procedure: send a baseline request for an object the caller owns and record the response, then replay the same endpoint with one parameter changed and compare the response bodies, status codes and headers against the baseline. A differential that returns another identity's data on the changed request but not on the baseline verifies the variant; a response that matches the baseline refutes it for that endpoint. Verify each candidate with a second account so the comparison is between two real principals, not between a request and an assumption.

*Disproof:* Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the mounted container cannot write to the host filesystem and matches the unmounted baseline, showing the share limits access rights.

**A container escape variant runs a privileged container, so the container's elevated privileges and host namespaces let it reach the host that an ordinary container cannot.**

The sub-form is privileged-container escape: defenders observe anomalous volume mounts, unexpected privileged container launches, or use of container administration commands to access host resources, and in principle containerized resources should be isolated from the host environment. The probe launches a privileged container and compares its access to host resources with an unprivileged baseline, verifying the variant when the privileged container reaches the host filesystem or processes. Probe procedure: send a baseline request for an object the caller owns and record the response, then replay the same endpoint with one parameter changed and compare the response bodies, status codes and headers against the baseline. A differential that returns another identity's data on the changed request but not on the baseline verifies the variant; a response that matches the baseline refutes it for that endpoint. Verify each candidate with a second account so the comparison is between two real principals, not between a request and an assumption.

*Disproof:* Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the privileged container has no more host access than the unprivileged baseline, showing its privileges do not cross the isolation boundary.

**The hostPath mount variant gains a host node shell by mounting the Kubernetes hostPath, so a writable hostPath volume is the escape vehicle.**

Mechanism: mounting the Kubernetes hostPath exposes host directories inside the pod, and a shell on the host node follows from writing and executing through that mount. The hunter mounts the hostPath, writes a probe, and compares the probe on the host against a baseline pod without the hostPath volume. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the hostPath mount is read-only or the probe never appears on the host; then the variant does not escape.

**The hypervisor-isolated container variant contains an escape inside an ultralight VM, so the same exploit that escapes a process-isolated container stops at the VM boundary.**

Mechanism: hypervisor-isolated containers consist of a Windows Server container wrapped in an ultralight VM run alongside the host OS via the hypervisor. The hunter replays the escape probe in both isolation modes and compares host-side effects, which must differ for the variant distinction to hold. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the probe reaches the host equally from both isolation modes; then the hypervisor boundary does not contain the escape.

**The Windows container variant escapes when an elevated admin process inside the container can interact with the host, because the design then has no robust security boundary.**

Mechanism: Windows container security depends on the degree of sharing with the host, and an elevated process that can interact with the host defeats it. The hunter runs an elevated process in the container, attempts host interaction, and compares the result against a baseline container with no elevated process. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the elevated container process cannot interact with the host at all; then the Windows container boundary holds and no escape exists.

## Technology / Framework Considerations

Not yet researched.

## API Considerations

Not yet researched.

## Attack Chains

- `chain.container_escape.auto.01` — container_escape: observe, exercise, confirm (goal: `Establish, exercise and confirm a container_escape condition on an authorised target without relying on anyone else's data.`)

## Real-World Examples

Not yet researched.

## Common False Positives

**Reject a container_escape finding until it is distinguished from the adjacent behaviour this class also covers. "The enforcement surface a hunter must probe is the full set: container creation endpoints plus HostConfig Binds, Mounts, Privileged, CapAdd, PidMode and namespace-sharing options, docker exec behavior, and plugin management endpoints." and "A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: The enforcement surface a hunter must probe is the full set: container creation endpoints plus HostConfig Binds, Mounts, Privileged, CapAdd, PidMode and namespace-sharing options, docker exec behavior, and plugin management endpoints.

Adjacent behaviour that produces the same observable result: A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

*Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A Docker authorization policy that filters container creation but igno" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.

**Reject a container_escape finding until it is distinguished from the adjacent behaviour this class also covers. "A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind." and "Creating an unconfined container and then requesting a privileged exec is a valid bypass test against policies that only block privileged container creation." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind.

Adjacent behaviour that produces the same observable result: Creating an unconfined container and then requesting a privileged exec is a valid bypass test against policies that only block privileged container creation.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

*Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Creating an unconfined container and then requesting a privileged exec" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.

**Reaching a container provisioning API is only container escape rather than a mere access-control gap once the request can be shown to start a container with a host filesystem mount or privileged mode, since the sharing feature is what converts API access into host impact.**

Mechanism: Reaching a container provisioning API is only container escape rather than a mere access-control gap once the request can be shown to start a container with a host filesystem mount or privileged mode, since the sharing feature is what converts API access into host impact. How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It IS host compromise when a request creates a container that shares the host root or mounts the host directory, because the container can then alter the host filesystem; it is NOT escape when the API only permits listing or starting unprivileged isolated containers, where the impact stays inside the container boundary and the correct finding is unauthorised API access.

*Disproof:* It IS host compromise when a request creates a container that shares the host root or mounts the host directory, because the container can then alter the host filesystem; it is NOT escape when the API only permits listing or starting unprivileged isolated containers, where the impact stays inside the container boundary and the correct finding is unauthorised API access.

**A privileged flag alone does not prove container escape, because escape also requires a host mount or capability that actually reaches the host.**

Mechanism: the rejection rule probes host access from the privileged container and compares it against a non-privileged baseline. Only a demonstrated host mount or capability reaching the host defeats the rule; the flag by itself does not. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the privileged container demonstrably mounts or writes the host filesystem; then the flag does combine with host access and escape is real.
**Hypothesis:** A Docker socket mount inside a container proves host escape
- Invalidated by: the socket was mounted read-only with no write access and list calls were denied, so no host control was obtained
- **Rejection rule:** a socket path is not host control; require a write-capable call to actually control the host before reporting escape

**Hypothesis:** A privileged flag alone does not prove container escape, because escape also requires a host mount or capability that actually reaches the host.
- Invalidated by: Wrong if the privileged container demonstrably mounts or writes the host filesystem; then the flag does combine with host access and escape is real.
- **Rejection rule:** A privileged flag alone does not prove container escape, because escape also requires a host mount or capability that actually reaches the host.

**Hypothesis:** A privileged container proves host compromise
- Invalidated by: the container had no host filesystem mount and its capabilities did not include host access, so no escape path existed
- **Rejection rule:** a privileged flag is not an escape; require a host mount or capability that actually reaches the host before reporting container escape

**Hypothesis:** A container with a host path mount proves escape is possible
- Invalidated by: the host path was mounted read-only and writes were denied, so the mount did not allow host modification
- **Rejection rule:** a host path mount is not escape until it is writable or executable in a way that reaches the host; test the actual access

## Validation

**A container escape validation requires a write to actually land on the host filesystem, because an anomalous mount configuration alone does not prove escape.**

Mechanism: the validator writes a probe through the suspected escape path and verifies the probe on the host, comparing against a baseline container with a documented read-only mount. Only a host-side write validates the escape claim. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the probe never lands on the host or lands only in the container filesystem; then the validation fails and escape remains unproven.

**A Hyper-V isolation validation confirms a container runs in its own virtual machine with its own kernel, because only that boundary contains a Windows container escape.**

Mechanism: hypervisor-isolated containers run inside an ultralight VM alongside the host OS, so an escape from the container is contained within that VM. The validator confirms the isolation mode and kernel separation, then compares an escape probe against a process-isolated baseline container. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the container runs process-isolated sharing the host kernel; then no hypervisor boundary exists and the validation premise is false.

**A bind-mount escape test compares a probe file written from the container against a baseline container without the mount, because only host-side appearance proves the escape.**

Mechanism: the test writes a uniquely named probe file inside the container through the bind mount, then checks for its appearance on the host filesystem. A baseline container without the mount must not produce the probe on the host for the comparison to be valid. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the probe never appears on the host, or appears for the baseline container too; then the mount does not prove a container escape.

**A docker.sock test compares a container administration command issued through the mounted socket against the same command without the socket, because only socket-mediated host control proves escape.**

Mechanism: the test issues a container administration command through the mounted docker.sock and records the host-side container or resource it controls. A baseline container without the socket must fail the same command for the differential to prove escape. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the command succeeds without the socket or fails with it; then the socket is not the path to host control.

**A privileged-container test compares a host-side probe executed from a privileged container against the same probe from a non-privileged container, because only the differential proves privileged escape.**

Mechanism: the test runs an identical host-visible probe from both containers and compares the host-side results. Privileged containers that mount the victim filesystem demonstrate the effect, while the non-privileged baseline must show no host effect. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if both containers produce the same host-side result, or neither does; then privileged mode made no difference and escape is not proven.

**A container escape test verifies privileged container escape by comparing host filesystem access from a privileged pod against a restricted pod baseline.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the container filesystem and compare host access against a restricted pod baseline; verify escape only when the privileged pod can read the host filesystem and a replay confirms the same access. Record the request response differential.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a privileged pod policy from an actual container escape to the host.

**The enforcement surface a hunter must probe is the full set: container creation endpoints plus HostConfig Binds, Mounts, Privileged, CapAdd, PidMode and namespace-sharing options, docker exec behavior, and plugin management endpoints.**

The enforcement surface a hunter must probe is the full set: container creation endpoints plus HostConfig Binds, Mounts, Privileged, CapAdd, PidMode and namespace-sharing options, docker exec behavior, and plugin management endpoints.

HackTricks reference: authorization plugins (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md)

*Disproof:* Every one of those endpoints and HostConfig fields is validated against the policy and rejects out-of-model runtime actions.

**Creating an unconfined container and then requesting a privileged exec is a valid bypass test against policies that only block privileged container creation.**

Creating an unconfined container and then requesting a privileged exec is a valid bypass test against policies that only block privileged container creation.

HackTricks reference: authorization plugins (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md)

*Disproof:* The daemon refuses the privileged exec request after an unconfined container is already running.

## Impact

Not yet researched.

## Related Bug Classes

Not yet researched.

## References

- **attack.mitre.org** (taxonomy)
  - <https://attack.mitre.org/techniques/T1611/>
- **cheatsheetseries.owasp.org** (taxonomy)
  - <https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html>
- **cwe.mitre.org** (research)
  - <https://cwe.mitre.org/data/definitions/250.html>
- **docs.docker.com** (research)
  - <https://docs.docker.com/engine/security/>
- **github.com** (practitioner)
  - <https://github.com/TeamStarWolf/TeamStarWolf/blob/main/KUBERNETES_SECURITY_REFERENCE.md>
  - <https://github.com/armourinfosec/Offensive-Linux-Privilege-Escalation/blob/main/Container-and-Docker-Escape.md>
  - <https://github.com/trilwu/secskills/blob/main/secskills-offense/skills/exploiting-containers/SKILL.md>
- **kubernetes.io** (docs)
  - <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
- **learn.microsoft.com** (docs)
  - <https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/container-security>
  - <https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/hyperv-container>
- **raesene.github.io** (writeup)
  - <https://raesene.github.io/blog/2016/03/06/The-Dangers-Of-Docker.sock/>
- **raw.githubusercontent.com** (cheatsheet)
  - <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md>
  - <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md>
- **safeguard.sh** (docs)
  - <https://safeguard.sh/resources/blog/linux-cgroups-releaseagent-container-escape-cve-2022-0492>

Every item above is gated on >= 2 distinct publisher hosts (`wks/quality.py`, rule R1). Publisher diversity, not citation count, is what makes these corroborated.
