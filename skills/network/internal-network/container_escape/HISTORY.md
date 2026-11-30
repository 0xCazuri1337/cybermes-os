# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-10-03 02:41 — 1 diff lines
- items: 5 (supported 5), FP rules 0, chains 0, state researching
- still missing: methodology, items, fp_rules, chain

```diff
(initial generation, 2026-10-03)
```

## 2026-10-03 05:00 — 28 diff lines
- items: 7 (supported 7), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- container_escape@current
+++ container_escape@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A05:2021
-> evidence: 5 items, 5 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: methodology, items, fp_rules, chain
+> evidence: 7 items, 7 supported, 2 FP rules, 1 chains
+> maturity: **researching** — missing: items
 
 The boundary is the container runtime rather than the host kernel directly: an over-privileged socket, a writable mount, or a permissive runtime flag lets a container act on the host.
 
@@ -40,5 +40,14 @@
   - **Disproof:** The daemon refuses the privileged exec request after an unconfined container is already running.
   - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md>
 
+## False-positive rules (when to reject it)
+
+- Reject a container_escape finding until it is distinguished from the adjacent behaviour this class also covers. "The enforcement surface a hunter must probe is the full set: container creation endpoints plus HostConfig Binds, Mounts, Privileged, CapAdd, PidMode and namespace-sharing options, docker exec behavior, and plugin management endpoints." and "A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A Docker authorization policy that filters container creation but igno" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/>
+- Reject a container_escape finding until it is distinguished from the adjacent behaviour this class also covers. "A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind." and "Creating an unconfined container and then requesting a privileged exec is a valid bypass test against policies that only block privileged container creation." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Creating an unconfined container and then requesting a privileged exec" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/>
+
 ---
 Full class document: `domains/network/internal-network/container_escape/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id container_escape`
```

## 2026-10-04 00:43 — 65 diff lines
- items: 7 (supported 7), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- container_escape@current
+++ container_escape@new
@@ -18,36 +18,51 @@
 
 ## Prerequisites (do not start without these)
 
-- When the container has no user namespace or it is disabled, a root shell inside it is close to host root and the escape severity is much higher.
+- When the container has no user namespace or it is disabled, a root shell inside it is close to host root and the escape severity is much higher.  _(merged 1 duplicate row(s))_
   - **Disproof:** The container runs with a user namespace active and container root maps to an unprivileged or unmapped host UID.
   - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md>
 
 ## Recon signals (where to look)
 
-- A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind.
+- A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind.  _(merged 1 duplicate row(s))_
   - **Disproof:** The daemon rejects privileged docker exec, honors Binds restrictions, and blocks plugin management endpoints.
   - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md>
-- A process reporting PID 1, its own network stack, hostname and IPC while running as root should be assumed namespaced, not host root, until the user namespace is checked.
+- A process reporting PID 1, its own network stack, hostname and IPC while running as root should be assumed namespaced, not host root, until the user namespace is checked.  _(merged 1 duplicate row(s))_
   - **Disproof:** Inspection shows an active user namespace that maps container root to a non-zero or unmapped host UID.
   - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md>
 
 ## Tests
 
-- The enforcement surface a hunter must probe is the full set: container creation endpoints plus HostConfig Binds, Mounts, Privileged, CapAdd, PidMode and namespace-sharing options, docker exec behavior, and plugin management endpoints.
+- Creating an unconfined container and then requesting a privileged exec is a valid bypass test against policies that only block privileged container creation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The daemon refuses the privileged exec request after an unconfined container is already running.
+  - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md>
+- The enforcement surface a hunter must probe is the full set: container creation endpoints plus HostConfig Binds, Mounts, Privileged, CapAdd, PidMode and namespace-sharing options, docker exec behavior, and plugin management endpoints.  _(merged 1 duplicate row(s))_
   - **Disproof:** Every one of those endpoints and HostConfig fields is validated against the policy and rejects out-of-model runtime actions.
-  - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md>
-- Creating an unconfined container and then requesting a privileged exec is a valid bypass test against policies that only block privileged container creation.
-  - **Disproof:** The daemon refuses the privileged exec request after an unconfined container is already running.
   - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md>
 
 ## False-positive rules (when to reject it)
 
-- Reject a container_escape finding until it is distinguished from the adjacent behaviour this class also covers. "The enforcement surface a hunter must probe is the full set: container creation endpoints plus HostConfig Binds, Mounts, Privileged, CapAdd, PidMode and namespace-sharing options, docker exec behavior, and plugin management endpoints." and "A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+- Reject a container_escape finding until it is distinguished from the adjacent behaviour this class also covers. "A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind." and "Creating an unconfined container and then requesting a privileged exec is a valid bypass test against policies that only block privileged container creation." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Creating an unconfined container and then requesting a privileged exec" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/>
+- Reject a container_escape finding until it is distinguished from the adjacent behaviour this class also covers. "The enforcement surface a hunter must probe is the full set: container creation endpoints plus HostConfig Binds, Mounts, Privileged, CapAdd, PidMode and namespace-sharing options, docker exec behavior, and plugin management endpoints." and "A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A Docker authorization policy that filters container creation but igno" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/>
-- Reject a container_escape finding until it is distinguished from the adjacent behaviour this class also covers. "A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind." and "Creating an unconfined container and then requesting a privileged exec is a valid bypass test against policies that only block privileged container creation." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
-  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Creating an unconfined container and then requesting a privileged exec" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
-  - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/>
 
+
+## Hunt procedure
+
+1. Enumerate the surface before probing: collect every endpoint, parameter and object id the class could plausibly sit on.
+2. Establish a CONTROLLED BASELINE first — one unauthenticated and one authenticated low-privilege request per candidate — and diff against the probe. A difference with no baseline proves nothing.
+3. Change exactly ONE variable per probe. Two changes produce a difference you cannot attribute.
+4. Record raw request and response pairs verbatim, including headers, before you interpret anything.
+
+### What counts as proof
+
+- Two responses that differ in a way the CONTROL did not, produced by a single changed variable.
+- An invariant the application is supposed to hold, observed broken.
+- A second independent confirmation, or an explicit statement that this is single-account evidence only.
+
+> Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/network/internal-network/container_escape/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id container_escape`
```

## 2026-10-04 00:50 — 14 diff lines
- items: 7 (supported 7), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- container_escape@current
+++ container_escape@new
@@ -52,10 +52,7 @@
 
 ## Hunt procedure
 
-1. Enumerate the surface before probing: collect every endpoint, parameter and object id the class could plausibly sit on.
-2. Establish a CONTROLLED BASELINE first — one unauthenticated and one authenticated low-privilege request per candidate — and diff against the probe. A difference with no baseline proves nothing.
-3. Change exactly ONE variable per probe. Two changes produce a difference you cannot attribute.
-4. Record raw request and response pairs verbatim, including headers, before you interpret anything.
+1. Enumerate the mount and capability surface first, then test only the escape primitive the configuration actually exposes.
 
 ### What counts as proof
 
```

## 2026-10-04 19:46 — 9 diff lines
- items: 7 (supported 7), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- container_escape@current
+++ container_escape@new
@@ -63,6 +63,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/network/internal-network/container_escape/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id container_escape`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-29 14:37 — 30 diff lines
- items: 10 (supported 8), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- container_escape@current
+++ container_escape@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A05:2021
-> evidence: 7 items, 7 supported, 2 FP rules, 1 chains
+> evidence: 10 items, 8 supported, 2 FP rules, 1 chains
 > maturity: **researching** — missing: items
 
 The boundary is the container runtime rather than the host kernel directly: an over-privileged socket, a writable mount, or a permissive runtime flag lets a container act on the host.
@@ -30,6 +30,18 @@
 - A process reporting PID 1, its own network stack, hostname and IPC while running as root should be assumed namespaced, not host root, until the user namespace is checked.  _(merged 1 duplicate row(s))_
   - **Disproof:** Inspection shows an active user namespace that maps container root to a non-zero or unmapped host UID.
   - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md>
+
+## Techniques (what to change)
+
+- A mounted Docker socket inside a container lets an attacker spawn a privileged container with the host filesystem mounted, gaining host root.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** The Docker socket is not mounted, or the container lacks permission to use it.
+  - Sources: <https://github.com/TeamStarWolf/TeamStarWolf/blob/main/KUBERNETES_SECURITY_REFERENCE.md> · <https://github.com/armourinfosec/Offensive-Linux-Privilege-Escalation/blob/main/Container-and-Docker-Escape.md>
+- A privileged container has near-full host access, allowing an attacker to mount the host filesystem and gain a root shell.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Privileged containers are denied by policy, or the container runtime blocks device access.
+  - Sources: <https://github.com/TeamStarWolf/TeamStarWolf/blob/main/KUBERNETES_SECURITY_REFERENCE.md> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
+- The cgroups release_agent technique escapes a container by writing a release_agent script that executes on the host when the cgroup empties.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** Seccomp or AppArmor blocks cgroup manipulation, or the kernel is patched against this technique.
+  - Sources: <https://github.com/armourinfosec/Offensive-Linux-Privilege-Escalation/blob/main/Container-and-Docker-Escape.md> · <https://github.com/trilwu/secskills/blob/main/secskills-offense/skills/exploiting-containers/SKILL.md>
 
 ## Tests
 
```

## 2026-10-31 06:41 — 26 diff lines
- items: 10 (supported 6), FP rules 0, chains 1, state researching
- still missing: items, fp_rules

```diff
--- container_escape@current
+++ container_escape@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A05:2021
-> evidence: 10 items, 8 supported, 2 FP rules, 1 chains
-> maturity: **researching** — missing: items
+> evidence: 10 items, 6 supported, 0 FP rules, 1 chains
+> maturity: **researching** — missing: items, fp_rules
 
 The boundary is the container runtime rather than the host kernel directly: an over-privileged socket, a writable mount, or a permissive runtime flag lets a container act on the host.
 
@@ -54,10 +54,10 @@
 
 ## False-positive rules (when to reject it)
 
-- Reject a container_escape finding until it is distinguished from the adjacent behaviour this class also covers. "A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind." and "Creating an unconfined container and then requesting a privileged exec is a valid bypass test against policies that only block privileged container creation." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+- Reject a container_escape finding until it is distinguished from the adjacent behaviour this class also covers. "A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind." and "Creating an unconfined container and then requesting a privileged exec is a valid bypass test against policies that only block privileged container creation." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Creating an unconfined container and then requesting a privileged exec" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/>
-- Reject a container_escape finding until it is distinguished from the adjacent behaviour this class also covers. "The enforcement surface a hunter must probe is the full set: container creation endpoints plus HostConfig Binds, Mounts, Privileged, CapAdd, PidMode and namespace-sharing options, docker exec behavior, and plugin management endpoints." and "A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+- Reject a container_escape finding until it is distinguished from the adjacent behaviour this class also covers. "The enforcement surface a hunter must probe is the full set: container creation endpoints plus HostConfig Binds, Mounts, Privileged, CapAdd, PidMode and namespace-sharing options, docker exec behavior, and plugin management endpoints." and "A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A Docker authorization policy that filters container creation but igno" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/>
 
```

## 2026-11-02 23:13 — 11 diff lines
- items: 10 (supported 6), FP rules 0, chains 1, state researching
- still missing: items, fp_rules

```diff
--- container_escape@current
+++ container_escape@new
@@ -74,7 +74,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/network/internal-network/container_escape/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id container_escape`
+Full class document: `skills/network/internal-network/container_escape/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id container_escape`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 10 (supported 6), FP rules 0, chains 1, state researching
- still missing: items, fp_rules

```diff
--- container_escape@current
+++ container_escape@new
@@ -5,7 +5,8 @@
 
 # Container Escape and Runtime Privilege Escalation — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 00:40 — 33 diff lines
- items: 12 (supported 8), FP rules 0, chains 1, state researching
- still missing: fp_rules

```diff
--- container_escape@current
+++ container_escape@new
@@ -11,8 +11,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A05:2021
-> evidence: 10 items, 6 supported, 0 FP rules, 1 chains
-> maturity: **researching** — missing: items, fp_rules
+> evidence: 12 items, 8 supported, 0 FP rules, 1 chains
+> maturity: **researching** — missing: fp_rules
 
 The boundary is the container runtime rather than the host kernel directly: an over-privileged socket, a writable mount, or a permissive runtime flag lets a container act on the host.
 
@@ -34,12 +34,18 @@
 
 ## Techniques (what to change)
 
+- A container escape technique verifies Docker socket mount abuse by comparing host access through the socket against a baseline container without the socket mounted.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a mounted Docker socket from an actually exploitable container escape.
+  - Sources: <https://kubernetes.io/docs/concepts/security/pod-security-standards/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md>
 - A privileged container has near-full host access, allowing an attacker to mount the host filesystem and gain a root shell.  _(merged 1 duplicate row(s))_
   - **Disproof:** Privileged containers are denied by policy, or the container runtime blocks device access.
-  - Sources: <https://github.com/TeamStarWolf/TeamStarWolf/blob/main/KUBERNETES_SECURITY_REFERENCE.md> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
+  - Sources: <https://kubernetes.io/docs/concepts/security/pod-security-standards/> · <https://github.com/TeamStarWolf/TeamStarWolf/blob/main/KUBERNETES_SECURITY_REFERENCE.md>
 
 ## Tests
 
+- A container escape test verifies privileged container escape by comparing host filesystem access from a privileged pod against a restricted pod baseline.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a privileged pod policy from an actual container escape to the host.
+  - Sources: <https://kubernetes.io/docs/concepts/security/pod-security-standards/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md>
 - Creating an unconfined container and then requesting a privileged exec is a valid bypass test against policies that only block privileged container creation.  _(merged 1 duplicate row(s))_
   - **Disproof:** The daemon refuses the privileged exec request after an unconfined container is already running.
   - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md>
```

## 2026-11-04 00:46 — 29 diff lines
- items: 12 (supported 8), FP rules 2, chains 1, state mature

```diff
--- container_escape@current
+++ container_escape@new
@@ -11,8 +11,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A05:2021
-> evidence: 12 items, 8 supported, 0 FP rules, 1 chains
-> maturity: **researching** — missing: fp_rules
+> evidence: 12 items, 8 supported, 2 FP rules, 1 chains
+> maturity: **mature**
 
 The boundary is the container runtime rather than the host kernel directly: an over-privileged socket, a writable mount, or a permissive runtime flag lets a container act on the host.
 
@@ -53,6 +53,15 @@
   - **Disproof:** Every one of those endpoints and HostConfig fields is validated against the policy and rejects out-of-model runtime actions.
   - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md>
 
+## Rejected before you report
+
+- **A privileged container proves host compromise**
+  - Killed by: the container had no host filesystem mount and its capabilities did not include host access, so no escape path existed
+  - Rule: a privileged flag is not an escape; require a host mount or capability that actually reaches the host before reporting container escape
+- **A container with a host path mount proves escape is possible**
+  - Killed by: the host path was mounted read-only and writes were denied, so the mount did not allow host modification
+  - Rule: a host path mount is not escape until it is writable or executable in a way that reaches the host; test the actual access
+
 
 ## Hunt procedure
 
```

## 2026-11-04 01:03 — 27 diff lines
- items: 14 (supported 10), FP rules 2, chains 1, state mature

```diff
--- container_escape@current
+++ container_escape@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A05:2021
-> evidence: 12 items, 8 supported, 2 FP rules, 1 chains
+> evidence: 14 items, 10 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 The boundary is the container runtime rather than the host kernel directly: an over-privileged socket, a writable mount, or a permissive runtime flag lets a container act on the host.
@@ -53,6 +53,15 @@
   - **Disproof:** Every one of those endpoints and HostConfig fields is validated against the policy and rejects out-of-model runtime actions.
   - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md>
 
+## Variants
+
+- A container escape variant runs a privileged container, so the container's elevated privileges and host namespaces let it reach the host that an ordinary container cannot.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the privileged container has no more host access than the unprivileged baseline, showing its privileges do not cross the isolation boundary.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://docs.docker.com/engine/security/>
+- A container escape variant shares the host directory with a container without limiting access rights, so the container can alter the host filesystem and break out of container isolation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the mounted container cannot write to the host filesystem and matches the unmounted baseline, showing the share limits access rights.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://docs.docker.com/engine/security/>
+
 ## Rejected before you report
 
 - **A privileged container proves host compromise**
```

## 2026-11-04 02:15 — 94 diff lines
- items: 28 (supported 24), FP rules 3, chains 1, state mature

```diff
--- container_escape@current
+++ container_escape@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A05:2021
-> evidence: 14 items, 10 supported, 2 FP rules, 1 chains
+> evidence: 28 items, 24 supported, 3 FP rules, 1 chains
 > maturity: **mature**
 
 The boundary is the container runtime rather than the host kernel directly: an over-privileged socket, a writable mount, or a permissive runtime flag lets a container act on the host.
@@ -31,27 +31,66 @@
 - A process reporting PID 1, its own network stack, hostname and IPC while running as root should be assumed namespaced, not host root, until the user namespace is checked.  _(merged 1 duplicate row(s))_
   - **Disproof:** Inspection shows an active user namespace that maps container root to a non-zero or unmapped host UID.
   - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md>
+- Anomalous volume mount configurations such as hostPath to / or /proc are the signal of a container escape attempt, because legitimate workloads rarely mount the host root.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every anomalous-looking mount is a documented workload requirement; then the mounts are configuration, not escape attempts.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/container-security>
 
 ## Techniques (what to change)
 
 - A container escape technique verifies Docker socket mount abuse by comparing host access through the socket against a baseline container without the socket mounted.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a mounted Docker socket from an actually exploitable container escape.
   - Sources: <https://kubernetes.io/docs/concepts/security/pod-security-standards/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md>
+- A mounted container management socket such as docker.sock lets a compromised container break out via a container administration command, which is a container escape.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the socket is absent or administration commands through it produce no host-side container; then the socket does not cross the boundary.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md>
+- A privileged container can run commands or load a malicious kernel module on the underlying host, so privileged mode collapses the container escape boundary.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the privileged container's probe produces no host-side effect; then privileged mode did not reach the host and no escape is proven.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/container-security>
 - A privileged container has near-full host access, allowing an attacker to mount the host filesystem and gain a root shell.  _(merged 1 duplicate row(s))_
   - **Disproof:** Privileged containers are denied by policy, or the container runtime blocks device access.
   - Sources: <https://kubernetes.io/docs/concepts/security/pod-security-standards/> · <https://github.com/TeamStarWolf/TeamStarWolf/blob/main/KUBERNETES_SECURITY_REFERENCE.md>
+- Abusing system calls such as unshare and keyctl can escalate privileges out of a container, so syscall exposure is part of the escape surface.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the syscalls are blocked or produce no host-side effect; then syscall abuse does not escape the container.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/hyperv-container>
+- Mounting the host filesystem into a container with the bind parameter lets the adversary drop payloads and run control utilities on the host, which is a container escape.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the bind-mounted path is not the host filesystem or writes from the container never appear on the host; then the mount does not cross the container boundary.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md>
 
 ## Tests
 
+- A bind-mount escape test compares a probe file written from the container against a baseline container without the mount, because only host-side appearance proves the escape.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the probe never appears on the host, or appears for the baseline container too; then the mount does not prove a container escape.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/container-security>
 - A container escape test verifies privileged container escape by comparing host filesystem access from a privileged pod against a restricted pod baseline.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a privileged pod policy from an actual container escape to the host.
   - Sources: <https://kubernetes.io/docs/concepts/security/pod-security-standards/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md>
+- A docker.sock test compares a container administration command issued through the mounted socket against the same command without the socket, because only socket-mediated host control proves escape.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the command succeeds without the socket or fails with it; then the socket is not the path to host control.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md>
+- A privileged-container test compares a host-side probe executed from a privileged container against the same probe from a non-privileged container, because only the differential proves privileged escape.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if both containers produce the same host-side result, or neither does; then privileged mode made no difference and escape is not proven.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/container-security>
 - Creating an unconfined container and then requesting a privileged exec is a valid bypass test against policies that only block privileged container creation.  _(merged 1 duplicate row(s))_
   - **Disproof:** The daemon refuses the privileged exec request after an unconfined container is already running.
   - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md>
 - The enforcement surface a hunter must probe is the full set: container creation endpoints plus HostConfig Binds, Mounts, Privileged, CapAdd, PidMode and namespace-sharing options, docker exec behavior, and plugin management endpoints.  _(merged 1 duplicate row(s))_
   - **Disproof:** Every one of those endpoints and HostConfig fields is validated against the policy and rejects out-of-model runtime actions.
   - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md>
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
 
 ## Variants
 
@@ -61,6 +100,15 @@
 - A container escape variant shares the host directory with a container without limiting access rights, so the container can alter the host filesystem and break out of container isolation.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the mounted container cannot write to the host filesystem and matches the unmounted baseline, showing the share limits access rights.
   - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://docs.docker.com/engine/security/>
+- The Windows container variant escapes when an elevated admin process inside the container can interact with the host, because the design then has no robust security boundary.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the elevated container process cannot interact with the host at all; then the Windows container boundary holds and no escape exists.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/container-security>
+- The hostPath mount variant gains a host node shell by mounting the Kubernetes hostPath, so a writable hostPath volume is the escape vehicle.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the hostPath mount is read-only or the probe never appears on the host; then the variant does not escape.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/container-security>
+- The hypervisor-isolated container variant contains an escape inside an ultralight VM, so the same exploit that escapes a process-isolated container stops at the VM boundary.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the probe reaches the host equally from both isolation modes; then the hypervisor boundary does not contain the escape.
+  - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/container-security>
 
 ## Rejected before you report
 
```

## 2026-11-04 02:51 — 24 diff lines
- items: 28 (supported 24), FP rules 5, chains 1, state mature

```diff
--- container_escape@current
+++ container_escape@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A05:2021
-> evidence: 28 items, 24 supported, 3 FP rules, 1 chains
+> evidence: 28 items, 24 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 The boundary is the container runtime rather than the host kernel directly: an over-privileged socket, a writable mount, or a permissive runtime flag lets a container act on the host.
@@ -118,6 +118,12 @@
 - **A container with a host path mount proves escape is possible**
   - Killed by: the host path was mounted read-only and writes were denied, so the mount did not allow host modification
   - Rule: a host path mount is not escape until it is writable or executable in a way that reaches the host; test the actual access
+- **A privileged flag alone does not prove container escape, because escape also requires a host mount or capability that actually reaches the host.**
+  - Killed by: Wrong if the privileged container demonstrably mounts or writes the host filesystem; then the flag does combine with host access and escape is real.
+  - Rule: A privileged flag alone does not prove container escape, because escape also requires a host mount or capability that actually reaches the host.
+- **A Docker socket mount inside a container proves host escape**
+  - Killed by: the socket was mounted read-only with no write access and list calls were denied, so no host control was obtained
+  - Rule: a socket path is not host control; require a write-capable call to actually control the host before reporting escape
 
 
 ## Hunt procedure
```

## 2026-11-05 10:22 — 24 diff lines
- items: 28 (supported 26), FP rules 7, chains 1, state mature

```diff
--- container_escape@current
+++ container_escape@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A05:2021
-> evidence: 28 items, 24 supported, 5 FP rules, 1 chains
+> evidence: 28 items, 26 supported, 7 FP rules, 1 chains
 > maturity: **mature**
 
 The boundary is the container runtime rather than the host kernel directly: an over-privileged socket, a writable mount, or a permissive runtime flag lets a container act on the host.
@@ -91,6 +91,12 @@
 - A privileged flag alone does not prove container escape, because escape also requires a host mount or capability that actually reaches the host.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the privileged container demonstrably mounts or writes the host filesystem; then the flag does combine with host access and escape is real.
   - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md>
+- Reject a container_escape finding until it is distinguished from the adjacent behaviour this class also covers. "A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind." and "Creating an unconfined container and then requesting a privileged exec is a valid bypass test against policies that only block privileged container creation." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Creating an unconfined container and then requesting a privileged exec" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md>
+- Reject a container_escape finding until it is distinguished from the adjacent behaviour this class also covers. "The enforcement surface a hunter must probe is the full set: container creation endpoints plus HostConfig Binds, Mounts, Privileged, CapAdd, PidMode and namespace-sharing options, docker exec behavior, and plugin management endpoints." and "A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A Docker authorization policy that filters container creation but igno" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md>
 
 ## Variants
 
```

## 2026-11-05 14:14 — 31 diff lines
- items: 28 (supported 28), FP rules 7, chains 1, state mature

```diff
--- container_escape@current
+++ container_escape@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A05:2021
-> evidence: 28 items, 26 supported, 7 FP rules, 1 chains
+> evidence: 28 items, 28 supported, 7 FP rules, 1 chains
 > maturity: **mature**
 
 The boundary is the container runtime rather than the host kernel directly: an over-privileged socket, a writable mount, or a permissive runtime flag lets a container act on the host.
@@ -40,6 +40,9 @@
 - A container escape technique verifies Docker socket mount abuse by comparing host access through the socket against a baseline container without the socket mounted.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a mounted Docker socket from an actually exploitable container escape.
   - Sources: <https://kubernetes.io/docs/concepts/security/pod-security-standards/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md>
+- A mounted Docker socket inside a container lets an attacker spawn a privileged container with the host filesystem mounted, gaining host root.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The Docker socket is not mounted, or the container lacks permission to use it.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html> · <https://github.com/TeamStarWolf/TeamStarWolf/blob/main/KUBERNETES_SECURITY_REFERENCE.md> · <https://github.com/armourinfosec/Offensive-Linux-Privilege-Escalation/blob/main/Container-and-Docker-Escape.md>
 - A mounted container management socket such as docker.sock lets a compromised container break out via a container administration command, which is a container escape.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the socket is absent or administration commands through it produce no host-side container; then the socket does not cross the boundary.
   - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md>
@@ -55,6 +58,9 @@
 - Mounting the host filesystem into a container with the bind parameter lets the adversary drop payloads and run control utilities on the host, which is a container escape.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the bind-mounted path is not the host filesystem or writes from the container never appear on the host; then the mount does not cross the container boundary.
   - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md>
+- The cgroups release_agent technique escapes a container by writing a release_agent script that executes on the host when the cgroup empties.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Seccomp or AppArmor blocks cgroup manipulation, or the kernel is patched against this technique.
+  - Sources: <https://safeguard.sh/resources/blog/linux-cgroups-releaseagent-container-escape-cve-2022-0492> · <https://github.com/armourinfosec/Offensive-Linux-Privilege-Escalation/blob/main/Container-and-Docker-Escape.md> · <https://github.com/trilwu/secskills/blob/main/secskills-offense/skills/exploiting-containers/SKILL.md>
 
 ## Tests
 
```

## 2026-11-05 14:27 — 21 diff lines
- items: 29 (supported 29), FP rules 8, chains 1, state mature

```diff
--- container_escape@current
+++ container_escape@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A05:2021
-> evidence: 28 items, 28 supported, 7 FP rules, 1 chains
+> evidence: 29 items, 29 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 The boundary is the container runtime rather than the host kernel directly: an over-privileged socket, a writable mount, or a permissive runtime flag lets a container act on the host.
@@ -97,6 +97,9 @@
 - A privileged flag alone does not prove container escape, because escape also requires a host mount or capability that actually reaches the host.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the privileged container demonstrably mounts or writes the host filesystem; then the flag does combine with host access and escape is real.
   - Sources: <https://attack.mitre.org/techniques/T1611/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md>
+- Reaching a container provisioning API is only container escape rather than a mere access-control gap once the request can be shown to start a container with a host filesystem mount or privileged mode, since the sharing feature is what converts API access into host impact.  _(merged 1 duplicate row(s))_
+  - **Disproof:** It IS host compromise when a request creates a container that shares the host root or mounts the host directory, because the container can then alter the host filesystem; it is NOT escape when the API only permits listing or starting unprivileged isolated containers, where the impact stays inside the container boundary and the correct finding is unauthorised API access.
+  - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/> · <https://raesene.github.io/blog/2016/03/06/The-Dangers-Of-Docker.sock/>
 - Reject a container_escape finding until it is distinguished from the adjacent behaviour this class also covers. "A Docker authorization policy that filters container creation but ignores docker exec, alternate JSON keys such as top-level Binds, or plugin administration leaves working privilege-escalation paths behind." and "Creating an unconfined container and then requesting a privileged exec is a valid bypass test against policies that only block privileged container creation." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Creating an unconfined container and then requesting a privileged exec" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://cwe.mitre.org/data/definitions/250.html> · <https://docs.docker.com/engine/security/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md>
```

## 2026-11-29 04:15 — 11 diff lines
- items: 29 (supported 29), FP rules 8, chains 1, state mature

```diff
--- container_escape@current
+++ container_escape@new
@@ -1,6 +1,8 @@
 ---
 name: container_escape-hunting
 description: Use when hunting Container Escape and Runtime Privilege Escalation in a net target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
