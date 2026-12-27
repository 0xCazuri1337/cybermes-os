# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-27 09:34 — 1 diff lines
- items: 29 (supported 29), FP rules 8, chains 1, state mature

```diff
(initial generation, 2026-12-27)
```

## 2026-12-27 09:47 — 121 diff lines
- items: 29 (supported 29), FP rules 8, chains 1, state mature

```diff
--- container_escape@current
+++ container_escape@new
@@ -2,7 +2,7 @@
 id: "container_escape-hunting"
 name: "Container Escape and Runtime Privilege Escalation"
 class_id: "container_escape"
-category: "web"
+category: "network"
 version: "1.0.0"
 status: "active"
 description: Use when hunting Container Escape and Runtime Privilege Escalation in a net target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
@@ -163,3 +163,109 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `skills/network/internal-network/container_escape/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id container_escape`
+
+
+## Purpose & Scope
+
+Hunting skill for **Container Escape and Runtime Privilege Escalation** (class `container_escape`, surface `net`, CWE CWE-269, OWASP A05:2021). Scope: detect and validate this weakness class against in-scope targets only. 29 curated items (29 supported), 8 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+
+
+## Trigger Conditions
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
+
+## Prerequisites & Inputs
+
+- When the container has no user namespace or it is disabled, a root shell inside it is close to host root and the escape severity is much higher.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The container runs with a user namespace active and container root maps to an unprivileged or unmapped host UID.
+  - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md>
+
+
+## Authorization Requirements
+
+Explicit, written authorization for the engagement scope is required before any request leaves the lab. This skill carries `can_authorize: false` and `execution_allowed: false`; it may only be run against targets present in an approved allowlist. Stop immediately if scope or authorization is ambiguous.
+
+
+## Methodology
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
+
+## Tool Requirements
+
+Use the tools named in the technique list (httpx, nuclei, ffuf, burp, curl or equivalents as appropriate). Record the exact tool, version and invocation in the evidence bundle so every result is reproducible.
+
+
+## Evidence Collection
+
+Capture request/response pairs, payloads, timestamps and response hashes for every probe. Store them as evidence rows linked to the finding; an unrecorded observation is not evidence.
+
+
+## Validation & False-Positive Rejection
+
+- A Hyper-V isolation validation confirms a container runs in its own virtual machine with its own kernel, because only that boundary contains a Windows container escape.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the container runs process-isolated sharing the host kernel; then no hypervisor boundary exists and the validation premise is false.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/hyperv-container>
+- A container escape validation requires a write to actually land on the host filesystem, because an anomalous mount configuration alone does not prove escape.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the probe never lands on the host or lands only in the container filesystem; then the validation fails and escape remains unproven.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/container-security>
+
+Reject a candidate unless it survives the validation bar above and none of the false-positive rules below apply. A finding that cannot be reproduced deterministically is not a finding.
+- **A privileged container proves host compromise** — killed by: the container had no host filesystem mount and its capabilities did not include host access, so no escape path existed
+- **A container with a host path mount proves escape is possible** — killed by: the host path was mounted read-only and writes were denied, so the mount did not allow host modification
+- **A privileged flag alone does not prove container escape, because escape also requires a host mount or capability that actually reaches the host.** — killed by: Wrong if the privileged container demonstrably mounts or writes the host filesystem; then the flag does combine with host access and escape is real.
+- **A Docker socket mount inside a container proves host escape** — killed by: the socket was mounted read-only with no write access and list calls were denied, so no host control was obtained
+
+
+## Output Format
+
+Emit a structured finding: title, class_id, target, endpoint, severity, hypothesis, reproduction steps, evidence ids, impact and remediation. Link every claim to the evidence rows that support it.
+
+
+## Failure & Stop Conditions
+
+Stop when the target is out of scope, authorization is ambiguous, the technique is destructive without permission, or the validation bar cannot be met. Record the stop reason in the evidence bundle.
+
+
+## References & Provenance
+
+- CWE: CWE-269
+- OWASP: A05:2021
+- Full class document and provenance: see the digest linked below.
+
+
+## Version History
+
... (truncated)
```
