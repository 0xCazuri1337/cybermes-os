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
--- linux_privesc@current
+++ linux_privesc@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A01:2021
-> evidence: 5 items, 5 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: methodology, items, fp_rules, chain
+> evidence: 7 items, 7 supported, 2 FP rules, 1 chains
+> maturity: **researching** — missing: items
 
 A local foothold becomes root through a misconfigured permission, a permissive interpreter path, or an over-privileged group membership, so the escalation needs no exploit at all.
 
@@ -43,5 +43,14 @@
   - **Disproof:** The resolved object list is identical with and without the cache, so no cache-based selection occurred.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/interesting-files-permissions/ld.so.conf-example.md>
 
+## False-positive rules (when to reject it)
+
+- Reject a linux_privesc finding until it is distinguished from the adjacent behaviour this class also covers. "Comparing an object's resolution with and without ldconfig's --inhibit-cache --list proves whether /etc/ld.so.cache, rather than an ordinary search-path rule, chose the object." and "If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "If sudoers grants broader privileges on a named host that is neither t" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html>
+- Reject a linux_privesc finding until it is distinguished from the adjacent behaviour this class also covers. "If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h." and "A process whose euid differs from its ruid is evidence that a set-user-ID binary was executed and picked up the file owner's identity." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A process whose euid differs from its ruid is evidence that a set-user" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html>
+
 ---
 Full class document: `domains/network/internal-network/linux_privesc/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id linux_privesc`
```

## 2026-10-04 00:38 — 30 diff lines
- items: 11 (supported 11), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- linux_privesc@current
+++ linux_privesc@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A01:2021
-> evidence: 7 items, 7 supported, 2 FP rules, 1 chains
+> evidence: 11 items, 11 supported, 2 FP rules, 1 chains
 > maturity: **researching** — missing: items
 
 A local foothold becomes root through a misconfigured permission, a permissive interpreter path, or an over-privileged group membership, so the escalation needs no exploit at all.
@@ -30,6 +30,18 @@
 
 ## Techniques (what to change)
 
+- Academy documents CVE-2018-15133 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.
+  - **Disproof:** Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2018-15133) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.
+  - Sources: <https://cwe.mitre.org/data/definitions/502.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2018-15133>
+- Compromised documents CVE-2018-12256 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.
+  - **Disproof:** Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2018-12256) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.
+  - Sources: <https://cwe.mitre.org/data/definitions/434.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2018-12256>
+- Paper documents CVE-2019-17671 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.
+  - **Disproof:** Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2019-17671) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.
+  - Sources: <https://cwe.mitre.org/data/definitions/200.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2019-17671>
+- Paper documents CVE-2021-3560 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.
+  - **Disproof:** Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2021-3560) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.
+  - Sources: <https://cwe.mitre.org/data/definitions/863.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-3560>
 - Host-qualified sudoers rules are evaluated against the hostname passed to sudo -h, so the client's -h value selects which rule set applies.
   - **Disproof:** The sudo version is unaffected, or no sudoers rule is qualified by a specific host.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
```

## 2026-10-04 00:43 — 84 diff lines
- items: 11 (supported 11), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- linux_privesc@current
+++ linux_privesc@new
@@ -18,51 +18,66 @@
 
 ## Prerequisites (do not start without these)
 
-- The sudo chroot escalation is only reachable when the installed sudo version is actually vulnerable and supports the chroot feature.
+- The sudo chroot escalation is only reachable when the installed sudo version is actually vulnerable and supports the chroot feature.  _(merged 1 duplicate row(s))_
   - **Disproof:** The running sudo version is outside the vulnerable range or has chroot support compiled out.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
 
 ## Recon signals (where to look)
 
-- A process whose euid differs from its ruid is evidence that a set-user-ID binary was executed and picked up the file owner's identity.
+- A process whose euid differs from its ruid is evidence that a set-user-ID binary was executed and picked up the file owner's identity.  _(merged 1 duplicate row(s))_
   - **Disproof:** Every process shows euid equal to ruid, meaning no set-user-ID transition occurred.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/user-information/euid-ruid-suid.md>
 
 ## Techniques (what to change)
 
-- Academy documents CVE-2018-15133 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.
+- Academy documents CVE-2018-15133 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2018-15133) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.
   - Sources: <https://cwe.mitre.org/data/definitions/502.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2018-15133>
-- Compromised documents CVE-2018-12256 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.
+- Compromised documents CVE-2018-12256 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2018-12256) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.
   - Sources: <https://cwe.mitre.org/data/definitions/434.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2018-12256>
-- Paper documents CVE-2019-17671 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.
+- Host-qualified sudoers rules are evaluated against the hostname passed to sudo -h, so the client's -h value selects which rule set applies.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The sudo version is unaffected, or no sudoers rule is qualified by a specific host.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
+- If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The sudoers rules use ALL, or only name the machine's real hostname, or the sudo version is not vulnerable.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
+- Paper documents CVE-2019-17671 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2019-17671) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.
   - Sources: <https://cwe.mitre.org/data/definitions/200.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2019-17671>
-- Paper documents CVE-2021-3560 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.
+- Paper documents CVE-2021-3560 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2021-3560) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.
   - Sources: <https://cwe.mitre.org/data/definitions/863.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-3560>
-- Host-qualified sudoers rules are evaluated against the hostname passed to sudo -h, so the client's -h value selects which rule set applies.
-  - **Disproof:** The sudo version is unaffected, or no sudoers rule is qualified by a specific host.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
-- If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h.
-  - **Disproof:** The sudoers rules use ALL, or only name the machine's real hostname, or the sudo version is not vulnerable.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
 
 ## Tests
 
-- Comparing an object's resolution with and without ldconfig's --inhibit-cache --list proves whether /etc/ld.so.cache, rather than an ordinary search-path rule, chose the object.
+- Comparing an object's resolution with and without ldconfig's --inhibit-cache --list proves whether /etc/ld.so.cache, rather than an ordinary search-path rule, chose the object.  _(merged 1 duplicate row(s))_
   - **Disproof:** The resolved object list is identical with and without the cache, so no cache-based selection occurred.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/interesting-files-permissions/ld.so.conf-example.md>
 
 ## False-positive rules (when to reject it)
 
-- Reject a linux_privesc finding until it is distinguished from the adjacent behaviour this class also covers. "Comparing an object's resolution with and without ldconfig's --inhibit-cache --list proves whether /etc/ld.so.cache, rather than an ordinary search-path rule, chose the object." and "If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+- Reject a linux_privesc finding until it is distinguished from the adjacent behaviour this class also covers. "Comparing an object's resolution with and without ldconfig's --inhibit-cache --list proves whether /etc/ld.so.cache, rather than an ordinary search-path rule, chose the object." and "If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "If sudoers grants broader privileges on a named host that is neither t" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html>
-- Reject a linux_privesc finding until it is distinguished from the adjacent behaviour this class also covers. "If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h." and "A process whose euid differs from its ruid is evidence that a set-user-ID binary was executed and picked up the file owner's identity." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+- Reject a linux_privesc finding until it is distinguished from the adjacent behaviour this class also covers. "If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h." and "A process whose euid differs from its ruid is evidence that a set-user-ID binary was executed and picked up the file owner's identity." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A process whose euid differs from its ruid is evidence that a set-user" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html>
 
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
 Full class document: `domains/network/internal-network/linux_privesc/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id linux_privesc`
```

## 2026-10-04 00:50 — 14 diff lines
- items: 11 (supported 11), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- linux_privesc@current
+++ linux_privesc@new
@@ -67,10 +67,7 @@
 
 ## Hunt procedure
 
-1. Enumerate the surface before probing: collect every endpoint, parameter and object id the class could plausibly sit on.
-2. Establish a CONTROLLED BASELINE first — one unauthenticated and one authenticated low-privilege request per candidate — and diff against the probe. A difference with no baseline proves nothing.
-3. Change exactly ONE variable per probe. Two changes produce a difference you cannot attribute.
-4. Record raw request and response pairs verbatim, including headers, before you interpret anything.
+1. Enumerate SUID binaries, sudo -l, cron and writable service files, then test only the specific weakness found.
 
 ### What counts as proof
 
```

## 2026-10-04 17:13 — 33 diff lines
- items: 13 (supported 13), FP rules 2, chains 1, state mature

```diff
--- linux_privesc@current
+++ linux_privesc@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A01:2021
-> evidence: 11 items, 11 supported, 2 FP rules, 1 chains
-> maturity: **researching** — missing: items
+> evidence: 13 items, 13 supported, 2 FP rules, 1 chains
+> maturity: **mature**
 
 A local foothold becomes root through a misconfigured permission, a permissive interpreter path, or an over-privileged group membership, so the escalation needs no exploit at all.
 
@@ -33,6 +33,9 @@
 - Academy documents CVE-2018-15133 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2018-15133) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.
   - Sources: <https://cwe.mitre.org/data/definitions/502.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2018-15133>
+- An executable whose security.capability extended attribute is non-empty has that capability set placed in the thread's permitted set at execve even when the real and effective UID are unprivileged, so an attacker who can replace or plant a capability-bearing binary gets those capabilities with no setuid bit set.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The claim is wrong on a kernel built without file-capability support (the capability bits are treated as notionally all ones only for real uid 0, so nothing is conferred), on any filesystem mounted nosuid where the attribute is ignored, when the xattr is a revision 3 namespaced capability and the executing thread's user namespace root does not own the file's namespace, when LSM policy (SELinux/AppArmor) denies the exec or the capability transition, and whenever the permitted set actually granted is harmless - a binary carrying only cap_net_bind_service or cap_net_raw is not root and the escalation does not exist. It is also wrong as an ATTACKER-CONTROLLED path if the low-privilege user cannot write the binary or its parent directory: the capability then belongs to a trusted helper and merely widens the blast radius of a separate bug, which is a different finding.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man7/capabilities.7.html>
 - Compromised documents CVE-2018-12256 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2018-12256) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.
   - Sources: <https://cwe.mitre.org/data/definitions/434.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2018-12256>
@@ -48,6 +51,9 @@
 - Paper documents CVE-2021-3560 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2021-3560) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.
   - Sources: <https://cwe.mitre.org/data/definitions/863.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-3560>
+- When /proc/sys/kernel/core_pattern starts with a pipe character the kernel treats the remainder of the line as a command line and runs that program as user and group root the next time any process dumps core, so write access to that one sysctl is a root execution primitive requiring no memory-corruption bug at all.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The claim fails when /proc/sys/kernel/core_pattern is root-owned mode 0644 inside a read-only or correctly restricted /proc/sys (the ordinary case - the write returns EACCES and nothing happens), when the pipe program is resolved in the INITIAL mount namespace so a helper planted only inside the current mount namespace or chroot is never found, when no core dump can be produced at all (RLIMIT_CORE 0 for every process you can influence, PR_SET_DUMPABLE cleared so the dump is skipped, or a kernel without CONFIG_COREDUMP), when an LSM or container runtime blocks the handler (the handler runs as root but LSMs are still active and can deny its access to /proc/<pid> of the crashed process, and a seccomp/AppArmor profile may refuse the exec outright), and when the sysctl is already set to a legitimate root-owned handler the attacker cannot replace - then the finding is configuration review, not privilege escalation.
+  - Sources: <https://cwe.mitre.org/data/definitions/78.html> · <https://man7.org/linux/man-pages/man5/core.5.html>
 
 ## Tests
 
```

## 2026-10-04 19:46 — 9 diff lines
- items: 13 (supported 13), FP rules 2, chains 1, state mature

```diff
--- linux_privesc@current
+++ linux_privesc@new
@@ -84,6 +84,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/network/internal-network/linux_privesc/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id linux_privesc`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-28 10:06 — 40 diff lines
- items: 13 (supported 9), FP rules 2, chains 1, state mature

```diff
--- linux_privesc@current
+++ linux_privesc@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A01:2021
-> evidence: 13 items, 13 supported, 2 FP rules, 1 chains
+> evidence: 13 items, 9 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 A local foothold becomes root through a misconfigured permission, a permissive interpreter path, or an over-privileged group membership, so the escalation needs no exploit at all.
@@ -30,13 +30,13 @@
 
 ## Techniques (what to change)
 
-- Academy documents CVE-2018-15133 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.  _(merged 1 duplicate row(s))_
+- Academy documents CVE-2018-15133 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2018-15133) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.
   - Sources: <https://cwe.mitre.org/data/definitions/502.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2018-15133>
 - An executable whose security.capability extended attribute is non-empty has that capability set placed in the thread's permitted set at execve even when the real and effective UID are unprivileged, so an attacker who can replace or plant a capability-bearing binary gets those capabilities with no setuid bit set.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim is wrong on a kernel built without file-capability support (the capability bits are treated as notionally all ones only for real uid 0, so nothing is conferred), on any filesystem mounted nosuid where the attribute is ignored, when the xattr is a revision 3 namespaced capability and the executing thread's user namespace root does not own the file's namespace, when LSM policy (SELinux/AppArmor) denies the exec or the capability transition, and whenever the permitted set actually granted is harmless - a binary carrying only cap_net_bind_service or cap_net_raw is not root and the escalation does not exist. It is also wrong as an ATTACKER-CONTROLLED path if the low-privilege user cannot write the binary or its parent directory: the capability then belongs to a trusted helper and merely widens the blast radius of a separate bug, which is a different finding.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man7/capabilities.7.html>
-- Compromised documents CVE-2018-12256 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.  _(merged 1 duplicate row(s))_
+- Compromised documents CVE-2018-12256 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2018-12256) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.
   - Sources: <https://cwe.mitre.org/data/definitions/434.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2018-12256>
 - Host-qualified sudoers rules are evaluated against the hostname passed to sudo -h, so the client's -h value selects which rule set applies.  _(merged 1 duplicate row(s))_
@@ -45,10 +45,10 @@
 - If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h.  _(merged 1 duplicate row(s))_
   - **Disproof:** The sudoers rules use ALL, or only name the machine's real hostname, or the sudo version is not vulnerable.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
-- Paper documents CVE-2019-17671 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.  _(merged 1 duplicate row(s))_
+- Paper documents CVE-2019-17671 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2019-17671) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.
   - Sources: <https://cwe.mitre.org/data/definitions/200.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2019-17671>
-- Paper documents CVE-2021-3560 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.  _(merged 1 duplicate row(s))_
+- Paper documents CVE-2021-3560 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2021-3560) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.
   - Sources: <https://cwe.mitre.org/data/definitions/863.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-3560>
 - When /proc/sys/kernel/core_pattern starts with a pipe character the kernel treats the remainder of the line as a command line and runs that program as user and group root the next time any process dumps core, so write access to that one sysctl is a root execution primitive requiring no memory-corruption bug at all.  _(merged 1 duplicate row(s))_
```

## 2026-10-28 14:45 — 48 diff lines
- items: 12 (supported 12), FP rules 2, chains 1, state mature

```diff
--- linux_privesc@current
+++ linux_privesc@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A01:2021
-> evidence: 13 items, 9 supported, 2 FP rules, 1 chains
+> evidence: 12 items, 12 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 A local foothold becomes root through a misconfigured permission, a permissive interpreter path, or an over-privileged group membership, so the escalation needs no exploit at all.
@@ -30,27 +30,24 @@
 
 ## Techniques (what to change)
 
-- Academy documents CVE-2018-15133 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2018-15133) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.
-  - Sources: <https://cwe.mitre.org/data/definitions/502.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2018-15133>
 - An executable whose security.capability extended attribute is non-empty has that capability set placed in the thread's permitted set at execve even when the real and effective UID are unprivileged, so an attacker who can replace or plant a capability-bearing binary gets those capabilities with no setuid bit set.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim is wrong on a kernel built without file-capability support (the capability bits are treated as notionally all ones only for real uid 0, so nothing is conferred), on any filesystem mounted nosuid where the attribute is ignored, when the xattr is a revision 3 namespaced capability and the executing thread's user namespace root does not own the file's namespace, when LSM policy (SELinux/AppArmor) denies the exec or the capability transition, and whenever the permitted set actually granted is harmless - a binary carrying only cap_net_bind_service or cap_net_raw is not root and the escalation does not exist. It is also wrong as an ATTACKER-CONTROLLED path if the low-privilege user cannot write the binary or its parent directory: the capability then belongs to a trusted helper and merely widens the blast radius of a separate bug, which is a different finding.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man7/capabilities.7.html>
-- Compromised documents CVE-2018-12256 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2018-12256) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.
-  - Sources: <https://cwe.mitre.org/data/definitions/434.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2018-12256>
+- CVE-2018-14665 is an incorrect permission check in Xorg before 1.20.3; a user who can log in at the physical console can use the -modulepath and -logfile options to run code as root.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The finding fails when Xorg is 1.20.3 or later, the user cannot start an X server at the console, or the crafted -modulepath/-logfile invocation does not execute code as root.
+  - Sources: <https://cwe.mitre.org/data/definitions/863.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2018-14665>
+- CVE-2019-14287 is a sudo policy bypass before 1.8.28: a user with a Runas ALL sudoer entry can invoke sudo with a crafted user ID to bypass blacklists and run commands as root.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The finding fails when sudo is 1.8.28 or later, the user's sudoers entry does not include Runas ALL, or the crafted user ID is rejected by the policy.
+  - Sources: <https://cwe.mitre.org/data/definitions/863.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2019-14287>
+- CVE-2021-3560 is a polkit authorization bypass: an unprivileged local user can trick polkit into skipping D-Bus credential checks and create a local administrator or otherwise run code as root.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The finding fails when polkit is patched, the method is not reachable to the unprivileged user, or the D-Bus request does not produce a root-owned action.
+  - Sources: <https://cwe.mitre.org/data/definitions/863.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-3560>
 - Host-qualified sudoers rules are evaluated against the hostname passed to sudo -h, so the client's -h value selects which rule set applies.  _(merged 1 duplicate row(s))_
   - **Disproof:** The sudo version is unaffected, or no sudoers rule is qualified by a specific host.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
 - If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h.  _(merged 1 duplicate row(s))_
   - **Disproof:** The sudoers rules use ALL, or only name the machine's real hostname, or the sudo version is not vulnerable.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
-- Paper documents CVE-2019-17671 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2019-17671) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.
-  - Sources: <https://cwe.mitre.org/data/definitions/200.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2019-17671>
-- Paper documents CVE-2021-3560 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2021-3560) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.
-  - Sources: <https://cwe.mitre.org/data/definitions/863.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-3560>
 - When /proc/sys/kernel/core_pattern starts with a pipe character the kernel treats the remainder of the line as a command line and runs that program as user and group root the next time any process dumps core, so write access to that one sysctl is a root execution primitive requiring no memory-corruption bug at all.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim fails when /proc/sys/kernel/core_pattern is root-owned mode 0644 inside a read-only or correctly restricted /proc/sys (the ordinary case - the write returns EACCES and nothing happens), when the pipe program is resolved in the INITIAL mount namespace so a helper planted only inside the current mount namespace or chroot is never found, when no core dump can be produced at all (RLIMIT_CORE 0 for every process you can influence, PR_SET_DUMPABLE cleared so the dump is skipped, or a kernel without CONFIG_COREDUMP), when an LSM or container runtime blocks the handler (the handler runs as root but LSMs are still active and can deny its access to /proc/<pid> of the crashed process, and a seccomp/AppArmor profile may refuse the exec outright), and when the sysctl is already set to a legitimate root-owned handler the attacker cannot replace - then the finding is configuration review, not privilege escalation.
   - Sources: <https://cwe.mitre.org/data/definitions/78.html> · <https://man7.org/linux/man-pages/man5/core.5.html>
```

## 2026-10-31 06:41 — 26 diff lines
- items: 12 (supported 10), FP rules 0, chains 1, state researching
- still missing: fp_rules

```diff
--- linux_privesc@current
+++ linux_privesc@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A01:2021
-> evidence: 12 items, 12 supported, 2 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 12 items, 10 supported, 0 FP rules, 1 chains
+> maturity: **researching** — missing: fp_rules
 
 A local foothold becomes root through a misconfigured permission, a permissive interpreter path, or an over-privileged group membership, so the escalation needs no exploit at all.
 
@@ -60,10 +60,10 @@
 
 ## False-positive rules (when to reject it)
 
-- Reject a linux_privesc finding until it is distinguished from the adjacent behaviour this class also covers. "Comparing an object's resolution with and without ldconfig's --inhibit-cache --list proves whether /etc/ld.so.cache, rather than an ordinary search-path rule, chose the object." and "If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+- Reject a linux_privesc finding until it is distinguished from the adjacent behaviour this class also covers. "Comparing an object's resolution with and without ldconfig's --inhibit-cache --list proves whether /etc/ld.so.cache, rather than an ordinary search-path rule, chose the object." and "If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "If sudoers grants broader privileges on a named host that is neither t" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html>
-- Reject a linux_privesc finding until it is distinguished from the adjacent behaviour this class also covers. "If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h." and "A process whose euid differs from its ruid is evidence that a set-user-ID binary was executed and picked up the file owner's identity." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+- Reject a linux_privesc finding until it is distinguished from the adjacent behaviour this class also covers. "If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h." and "A process whose euid differs from its ruid is evidence that a set-user-ID binary was executed and picked up the file owner's identity." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A process whose euid differs from its ruid is evidence that a set-user" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html>
 
```

## 2026-11-02 23:13 — 11 diff lines
- items: 12 (supported 10), FP rules 0, chains 1, state researching
- still missing: fp_rules

```diff
--- linux_privesc@current
+++ linux_privesc@new
@@ -80,7 +80,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/network/internal-network/linux_privesc/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id linux_privesc`
+Full class document: `skills/network/internal-network/linux_privesc/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id linux_privesc`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 12 (supported 10), FP rules 0, chains 1, state researching
- still missing: fp_rules

```diff
--- linux_privesc@current
+++ linux_privesc@new
@@ -5,7 +5,8 @@
 
 # Linux Privilege Escalation — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 00:46 — 29 diff lines
- items: 12 (supported 10), FP rules 2, chains 1, state mature

```diff
--- linux_privesc@current
+++ linux_privesc@new
@@ -11,8 +11,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A01:2021
-> evidence: 12 items, 10 supported, 0 FP rules, 1 chains
-> maturity: **researching** — missing: fp_rules
+> evidence: 12 items, 10 supported, 2 FP rules, 1 chains
+> maturity: **mature**
 
 A local foothold becomes root through a misconfigured permission, a permissive interpreter path, or an over-privileged group membership, so the escalation needs no exploit at all.
 
@@ -59,6 +59,15 @@
   - **Disproof:** The resolved object list is identical with and without the cache, so no cache-based selection occurred.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/interesting-files-permissions/ld.so.conf-example.md>
 
+## Rejected before you report
+
+- **A SUID binary on the system proves privilege escalation**
+  - Killed by: the SUID binary took no user input and ran a fixed internal command, so its privileges could not be redirected
+  - Rule: a SUID bit is not escalation; require the privileged binary to act on attacker-controlled input before reporting linux privilege escalation
+- **A writable file in a cron job proves cron exploitation**
+  - Killed by: the cron job ran a fixed script by absolute path and never executed the writable file, so the writable file was not in the execution path
+  - Rule: a writable file near a cron job is not exploitation; require the job to actually execute the attacker-writable path
+
 
 ## Hunt procedure
 
```

## 2026-11-04 01:55 — 107 diff lines
- items: 28 (supported 26), FP rules 2, chains 1, state mature

```diff
--- linux_privesc@current
+++ linux_privesc@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A01:2021
-> evidence: 12 items, 10 supported, 2 FP rules, 1 chains
+> evidence: 28 items, 26 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 A local foothold becomes root through a misconfigured permission, a permissive interpreter path, or an over-privileged group membership, so the escalation needs no exploit at all.
@@ -19,6 +19,9 @@
 
 ## Prerequisites (do not start without these)
 
+- A writable /etc/passwd is a root escalation prerequisite, because the file's write access is reserved to the superuser and any other writer can add a root account or change a shell.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the write attempt returns permission denied and /etc/passwd is owned by the superuser with no write bit for others; then the file is not a writable escalation path.
+  - Sources: <https://cwe.mitre.org/data/definitions/276.html> · <https://man7.org/linux/man-pages/man5/passwd.5.html>
 - The sudo chroot escalation is only reachable when the installed sudo version is actually vulnerable and supports the chroot feature.  _(merged 1 duplicate row(s))_
   - **Disproof:** The running sudo version is outside the vulnerable range or has chroot support compiled out.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
@@ -28,9 +31,24 @@
 - A process whose euid differs from its ruid is evidence that a set-user-ID binary was executed and picked up the file owner's identity.  _(merged 1 duplicate row(s))_
   - **Disproof:** Every process shows euid equal to ruid, meaning no set-user-ID transition occurred.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/user-information/euid-ruid-suid.md>
+- Chmod operations setting setuid or setgid bits followed by privileged process execution are the detection signal for setuid privilege abuse on Linux.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if no chmod setting setuid or setgid bits appears in the window, or every privileged execution follows a trusted package install; then the correlation is absent and the signal does not fire.
+  - Sources: <https://attack.mitre.org/techniques/T1548/001/> · <https://gtfobins.github.io/gtfobins/find/>
 
 ## Techniques (what to change)
 
+- A binary with the setuid or setgid bit set on Linux runs with the privileges of the owning user or group, so a writable or replaceable SUID binary is a direct privilege escalation path.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every SUID binary on the host is root-owned, non-writable by the test account and not writable through its parent directory; then the bits describe trusted helpers and no attacker-controlled escalation exists.
+  - Sources: <https://attack.mitre.org/techniques/T1548/001/> · <https://gtfobins.github.io/gtfobins/find/>
+- A sudoers rule granting a command as ALL users except root can be bypassed with a crafted Runas user ID, because the exclusion is evaluated against the requested identity rather than the resolved privilege.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if no sudoers rule grants a command as ALL users, or the crafted ID is rejected by the policy engine; then the bypass has no rule to defeat and the escalation does not occur.
+  - Sources: <https://man7.org/linux/man-pages/man5/sudoers.5.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
+- A systemd service runs the ExecStart process as the service's main process under the configured User, so a writable unit file or a writable ExecStart binary escalates to that user.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the unit file and the ExecStart binary are writable only by root and the service runs as an unprivileged user; then the service definition is trusted and no escalation exists.
+  - Sources: <https://gtfobins.github.io/gtfobins/find/> · <https://man7.org/linux/man-pages/man5/systemd.service.5.html>
+- An executable carrying a file capability in security.capability gains that capability in the permitted set at execve, so a replaceable capability-bearing binary escalates without any SUID bit.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if no executable carries file capabilities beyond harmless ones, or every capability-bearing binary and its parent directory is non-writable; then capabilities widen a trusted helper only.
+  - Sources: <https://attack.mitre.org/techniques/T1548/001/> · <https://man7.org/linux/man-pages/man7/capabilities.7.html>
 - An executable whose security.capability extended attribute is non-empty has that capability set placed in the thread's permitted set at execve even when the real and effective UID are unprivileged, so an attacker who can replace or plant a capability-bearing binary gets those capabilities with no setuid bit set.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim is wrong on a kernel built without file-capability support (the capability bits are treated as notionally all ones only for real uid 0, so nothing is conferred), on any filesystem mounted nosuid where the attribute is ignored, when the xattr is a revision 3 namespaced capability and the executing thread's user namespace root does not own the file's namespace, when LSM policy (SELinux/AppArmor) denies the exec or the capability transition, and whenever the permitted set actually granted is harmless - a binary carrying only cap_net_bind_service or cap_net_raw is not root and the escalation does not exist. It is also wrong as an ATTACKER-CONTROLLED path if the low-privilege user cannot write the binary or its parent directory: the capability then belongs to a trusted helper and merely widens the blast radius of a separate bug, which is a different finding.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man7/capabilities.7.html>
@@ -43,21 +61,60 @@
 - CVE-2021-3560 is a polkit authorization bypass: an unprivileged local user can trick polkit into skipping D-Bus credential checks and create a local administrator or otherwise run code as root.  _(merged 1 duplicate row(s))_
   - **Disproof:** The finding fails when polkit is patched, the method is not reachable to the unprivileged user, or the D-Bus request does not produce a root-owned action.
   - Sources: <https://cwe.mitre.org/data/definitions/863.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-3560>
+- Cron loads a crontab file per account from /var/spool/cron and executes each job in the owning account's context, so a writable crontab escalates to that account.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every crontab file is owned by its account with no write access for the test account and no executed script is writable; then cron runs only trusted jobs and no escalation path exists.
+  - Sources: <https://man7.org/linux/man-pages/man8/cron.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
+- Encrypted passwords live in /etc/shadow, which only the superuser may read, so any other readable copy of the shadow database hands the attacker the password hashes.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if /etc/shadow and every backup copy are readable only by the superuser and the passwd file holds no hashes; then there is no readable credential store to crack.
+  - Sources: <https://cwe.mitre.org/data/definitions/276.html> · <https://man7.org/linux/man-pages/man5/passwd.5.html>
 - Host-qualified sudoers rules are evaluated against the hostname passed to sudo -h, so the client's -h value selects which rule set applies.  _(merged 1 duplicate row(s))_
   - **Disproof:** The sudo version is unaffected, or no sudoers rule is qualified by a specific host.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
 - If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h.  _(merged 1 duplicate row(s))_
   - **Disproof:** The sudoers rules use ALL, or only name the machine's real hostname, or the sudo version is not vulnerable.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
+- Sudoedit refuses to edit a file when any parent directory is writable by the invoking user, so a writable sudoedit target is not by itself an escalation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if sudoedit permits editing through a parent directory writable by the invoking user; then the check is absent and a writable directory does redirect the edit.
+  - Sources: <https://man7.org/linux/man-pages/man8/sudo.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
 - When /proc/sys/kernel/core_pattern starts with a pipe character the kernel treats the remainder of the line as a command line and runs that program as user and group root the next time any process dumps core, so write access to that one sysctl is a root execution primitive requiring no memory-corruption bug at all.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim fails when /proc/sys/kernel/core_pattern is root-owned mode 0644 inside a read-only or correctly restricted /proc/sys (the ordinary case - the write returns EACCES and nothing happens), when the pipe program is resolved in the INITIAL mount namespace so a helper planted only inside the current mount namespace or chroot is never found, when no core dump can be produced at all (RLIMIT_CORE 0 for every process you can influence, PR_SET_DUMPABLE cleared so the dump is skipped, or a kernel without CONFIG_COREDUMP), when an LSM or container runtime blocks the handler (the handler runs as root but LSMs are still active and can deny its access to /proc/<pid> of the crashed process, and a seccomp/AppArmor profile may refuse the exec outright), and when the sysctl is already set to a legitimate root-owned handler the attacker cannot replace - then the finding is configuration review, not privilege escalation.
   - Sources: <https://cwe.mitre.org/data/definitions/78.html> · <https://man7.org/linux/man-pages/man5/core.5.html>
 
 ## Tests
 
+- A file-capability escalation test is proven when a test binary given a capability by setcap runs with that capability in its permitted set, while the same binary without the attribute does not.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the probe binary runs with an identical permitted set in both runs, or setcap fails because the filesystem does not support capabilities; then no capability was conferred on the probe.
+  - Sources: <https://gtfobins.github.io/gtfobins/find/> · <https://man7.org/linux/man-pages/man8/setcap.8.html>
+- A sudo privilege test is proven by comparing sudo -l output from the test account against a baseline account with no sudo rights, because only the test account's listing names commands it may run as another user.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if both accounts produce identical sudo -l listings naming no executable command, or sudo refuses the listing for the test account; then the policy grants the test account nothing beyond the baseline.
+  - Sources: <https://man7.org/linux/man-pages/man8/sudo.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
+- An ldconfig cache test compares the resolved library list with and without --inhibit-cache, because identical output proves the cache, not a search-path rule, selected the object.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the resolved object lists are identical with and without the cache; then the cache selected nothing and no cache-based redirection exists.
+  - Sources: <https://man7.org/linux/man-pages/man8/ldconfig.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
 - Comparing an object's resolution with and without ldconfig's --inhibit-cache --list proves whether /etc/ld.so.cache, rather than an ordinary search-path rule, chose the object.  _(merged 1 duplicate row(s))_
   - **Disproof:** The resolved object list is identical with and without the cache, so no cache-based selection occurred.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/interesting-files-permissions/ld.so.conf-example.md>
+
+## Validation bar (how to prove it)
+
+- A sudo chroot escalation is validated only after confirming the installed sudo version is vulnerable and supports the chroot feature, because a patched binary rejects the same invocation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the resolved sudo binary reports a version outside the vulnerable range or was built without chroot support; then the probe fails for build reasons and no escalation claim survives.
+  - Sources: <https://man7.org/linux/man-pages/man8/sudo.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
+
+## Variants
+
+- GTFOBins sudo entries escalate because sudo runs the command with the target privileges and the acquired privileges are not dropped by the child process.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the host has no sudo rule naming a shell-capable binary, or the child process drops privileges before executing; then sudo grants execution without escalation.
+  - Sources: <https://gtfobins.github.io/gtfobins/sudo/> · <https://man7.org/linux/man-pages/man8/sudo.8.html>
+- The find SUID variant escalates through its -exec action, because find runs the named command with the effective privileges of the SUID owner instead of dropping them.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if find lacks the SUID bit on the host or the owner's identity is not privileged; then -exec runs as the caller and the variant is ordinary command execution, not escalation.
+  - Sources: <https://attack.mitre.org/techniques/T1548/001/> · <https://gtfobins.github.io/gtfobins/find/>
+
+## Defence bypasses
+
+- A cron job hidden behind a carriage return after a comment still executes, because cron parses the line as a command while a human reader sees only the comment.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the crontab parser rejects the malformed line or the job never appears in the loaded crontabs; then the hidden entry is inert and no execution occurs.
+  - Sources: <https://man7.org/linux/man-pages/man8/cron.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
 
 ## Rejected before you report
 
```

## 2026-11-04 02:51 — 21 diff lines
- items: 28 (supported 26), FP rules 3, chains 1, state mature

```diff
--- linux_privesc@current
+++ linux_privesc@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A01:2021
-> evidence: 28 items, 26 supported, 2 FP rules, 1 chains
+> evidence: 28 items, 26 supported, 3 FP rules, 1 chains
 > maturity: **mature**
 
 A local foothold becomes root through a misconfigured permission, a permissive interpreter path, or an over-privileged group membership, so the escalation needs no exploit at all.
@@ -124,6 +124,9 @@
 - **A writable file in a cron job proves cron exploitation**
   - Killed by: the cron job ran a fixed script by absolute path and never executed the writable file, so the writable file was not in the execution path
   - Rule: a writable file near a cron job is not exploitation; require the job to actually execute the attacker-writable path
+- **A setuid binary whose name matches a shell proves a trivial root shell**
+  - Killed by: the binary ignored shell arguments and ran a fixed internal command, so no root shell was obtained
+  - Rule: a setuid name is not a shell; require the privileged binary to actually spawn or exec a caller-controlled shell before reporting escalation
 
 
 ## Hunt procedure
```

## 2026-11-04 02:51 — 21 diff lines
- items: 28 (supported 26), FP rules 4, chains 1, state mature

```diff
--- linux_privesc@current
+++ linux_privesc@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A01:2021
-> evidence: 28 items, 26 supported, 3 FP rules, 1 chains
+> evidence: 28 items, 26 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 A local foothold becomes root through a misconfigured permission, a permissive interpreter path, or an over-privileged group membership, so the escalation needs no exploit at all.
@@ -127,6 +127,9 @@
 - **A setuid binary whose name matches a shell proves a trivial root shell**
   - Killed by: the binary ignored shell arguments and ran a fixed internal command, so no root shell was obtained
   - Rule: a setuid name is not a shell; require the privileged binary to actually spawn or exec a caller-controlled shell before reporting escalation
+- **A readable shadow-copy or backup tarball on the host proves credential theft**
+  - Killed by: the extracted hashes did not match the live accounts and no login succeeded, so the backup held stale credentials
+  - Rule: a file named shadow is not credential theft; require the recovered material to actually authenticate before reporting credential theft
 
 
 ## Hunt procedure
```

## 2026-11-04 04:46 — 45 diff lines
- items: 32 (supported 30), FP rules 4, chains 1, state mature

```diff
--- linux_privesc@current
+++ linux_privesc@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A01:2021
-> evidence: 28 items, 26 supported, 4 FP rules, 1 chains
+> evidence: 32 items, 30 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 A local foothold becomes root through a misconfigured permission, a permissive interpreter path, or an over-privileged group membership, so the escalation needs no exploit at all.
@@ -88,21 +88,33 @@
 - A sudo privilege test is proven by comparing sudo -l output from the test account against a baseline account with no sudo rights, because only the test account's listing names commands it may run as another user.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if both accounts produce identical sudo -l listings naming no executable command, or sudo refuses the listing for the test account; then the policy grants the test account nothing beyond the baseline.
   - Sources: <https://man7.org/linux/man-pages/man8/sudo.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
+- A sudoers list that uniquely identifies users and runas privileges proves sudo escalation when a user listed for the target can run commands, because the match to the list authorizes the target identity.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a listed user cannot run the command as the target and the result matches the baseline for an unlisted user, so the list did not authorize it. The distinguishing check is the target result for the listed user versus the baseline.
+  - Sources: <https://man7.org/linux/man-pages/man8/sudo.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
 - An ldconfig cache test compares the resolved library list with and without --inhibit-cache, because identical output proves the cache, not a search-path rule, selected the object.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the resolved object lists are identical with and without the cache; then the cache selected nothing and no cache-based redirection exists.
   - Sources: <https://man7.org/linux/man-pages/man8/ldconfig.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
 - Comparing an object's resolution with and without ldconfig's --inhibit-cache --list proves whether /etc/ld.so.cache, rather than an ordinary search-path rule, chose the object.  _(merged 1 duplicate row(s))_
   - **Disproof:** The resolved object list is identical with and without the cache, so no cache-based selection occurred.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/interesting-files-permissions/ld.so.conf-example.md>
+- Sudo as a general-purpose wrapper that runs a command as the target user proves privilege escalation when a low-privilege user runs the wrapper with sudoers rights.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a user with sudoers rights cannot run the command as another user and the result matches the baseline without sudo, so the wrapper did not escalate. The distinguishing check is the command identity with sudo versus the baseline current user.
+  - Sources: <https://man7.org/linux/man-pages/man8/sudo.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
 
 ## Validation bar (how to prove it)
 
 - A sudo chroot escalation is validated only after confirming the installed sudo version is vulnerable and supports the chroot feature, because a patched binary rejects the same invocation.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the resolved sudo binary reports a version outside the vulnerable range or was built without chroot support; then the probe fails for build reasons and no escalation claim survives.
   - Sources: <https://man7.org/linux/man-pages/man8/sudo.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
+- Three distinct capability sets that the kernel checks define Linux privilege boundaries when the effective set gains a new root-equivalent capability.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when adding the capability does not change whether the privileged action succeeds and both match the baseline, so the set did not define the boundary. The distinguishing check is the action result with the added capability versus the baseline.
+  - Sources: <https://man7.org/linux/man-pages/man7/capabilities.7.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
 
 ## Variants
 
+- An effective capability set that differs from the permitted set creates a privilege variant where a process with an empty effective set cannot use its permitted capabilities until the set is raised.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when raising the effective set does not change the action result and both match the baseline with an empty set, so the variant has no effect. The distinguishing check is the action result with the raised effective set versus the baseline.
+  - Sources: <https://man7.org/linux/man-pages/man7/capabilities.7.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
 - GTFOBins sudo entries escalate because sudo runs the command with the target privileges and the acquired privileges are not dropped by the child process.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the host has no sudo rule naming a shell-capable binary, or the child process drops privileges before executing; then sudo grants execution without escalation.
   - Sources: <https://gtfobins.github.io/gtfobins/sudo/> · <https://man7.org/linux/man-pages/man8/sudo.8.html>
```

## 2026-11-04 05:17 — 21 diff lines
- items: 33 (supported 31), FP rules 4, chains 1, state mature

```diff
--- linux_privesc@current
+++ linux_privesc@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A01:2021
-> evidence: 32 items, 30 supported, 4 FP rules, 1 chains
+> evidence: 33 items, 31 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 A local foothold becomes root through a misconfigured permission, a permissive interpreter path, or an over-privileged group membership, so the escalation needs no exploit at all.
@@ -112,6 +112,9 @@
 
 ## Variants
 
+- A Linux privilege escalation variant exploits software vulnerabilities to elevate privileges, because the exploit takes advantage of a programming error in the OS or kernel.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when exploitation does not elevate privileges and the result matches the patched control, so the vulnerability was not exploitable. The distinguishing check is the privilege level versus the baseline.
+  - Sources: <https://attack.mitre.org/techniques/T1068/> · <https://man7.org/linux/man-pages/man8/sudo.8.html>
 - An effective capability set that differs from the permitted set creates a privilege variant where a process with an empty effective set cannot use its permitted capabilities until the set is raised.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when raising the effective set does not change the action result and both match the baseline with an empty set, so the variant has no effect. The distinguishing check is the action result with the raised effective set versus the baseline.
   - Sources: <https://man7.org/linux/man-pages/man7/capabilities.7.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
```

## 2026-11-04 05:19 — 21 diff lines
- items: 34 (supported 32), FP rules 4, chains 1, state mature

```diff
--- linux_privesc@current
+++ linux_privesc@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A01:2021
-> evidence: 33 items, 31 supported, 4 FP rules, 1 chains
+> evidence: 34 items, 32 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 A local foothold becomes root through a misconfigured permission, a permissive interpreter path, or an over-privileged group membership, so the escalation needs no exploit at all.
@@ -112,6 +112,9 @@
 
 ## Variants
 
+- A Linux capabilities variant divides superuser privileges into distinct capabilities that can be independently enabled and disabled, because each capability permits a specific operation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the operation fails with the capability granted and matches the baseline, so the capability did not permit it. The distinguishing check is the operation result versus the baseline.
+  - Sources: <https://attack.mitre.org/techniques/T1068/> · <https://manpages.ubuntu.com/manpages/noble/man7/capabilities.7.html>
 - A Linux privilege escalation variant exploits software vulnerabilities to elevate privileges, because the exploit takes advantage of a programming error in the OS or kernel.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when exploitation does not elevate privileges and the result matches the patched control, so the vulnerability was not exploitable. The distinguishing check is the privilege level versus the baseline.
   - Sources: <https://attack.mitre.org/techniques/T1068/> · <https://man7.org/linux/man-pages/man8/sudo.8.html>
```

## 2026-11-04 16:26 — 31 diff lines
- items: 34 (supported 30), FP rules 4, chains 1, state mature

```diff
--- linux_privesc@current
+++ linux_privesc@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A01:2021
-> evidence: 34 items, 32 supported, 4 FP rules, 1 chains
+> evidence: 34 items, 30 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 A local foothold becomes root through a misconfigured permission, a permissive interpreter path, or an over-privileged group membership, so the escalation needs no exploit at all.
@@ -91,9 +91,6 @@
 - A sudoers list that uniquely identifies users and runas privileges proves sudo escalation when a user listed for the target can run commands, because the match to the list authorizes the target identity.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when a listed user cannot run the command as the target and the result matches the baseline for an unlisted user, so the list did not authorize it. The distinguishing check is the target result for the listed user versus the baseline.
   - Sources: <https://man7.org/linux/man-pages/man8/sudo.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
-- An ldconfig cache test compares the resolved library list with and without --inhibit-cache, because identical output proves the cache, not a search-path rule, selected the object.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the resolved object lists are identical with and without the cache; then the cache selected nothing and no cache-based redirection exists.
-  - Sources: <https://man7.org/linux/man-pages/man8/ldconfig.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
 - Comparing an object's resolution with and without ldconfig's --inhibit-cache --list proves whether /etc/ld.so.cache, rather than an ordinary search-path rule, chose the object.  _(merged 1 duplicate row(s))_
   - **Disproof:** The resolved object list is identical with and without the cache, so no cache-based selection occurred.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/interesting-files-permissions/ld.so.conf-example.md>
@@ -106,9 +103,6 @@
 - A sudo chroot escalation is validated only after confirming the installed sudo version is vulnerable and supports the chroot feature, because a patched binary rejects the same invocation.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the resolved sudo binary reports a version outside the vulnerable range or was built without chroot support; then the probe fails for build reasons and no escalation claim survives.
   - Sources: <https://man7.org/linux/man-pages/man8/sudo.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
-- Three distinct capability sets that the kernel checks define Linux privilege boundaries when the effective set gains a new root-equivalent capability.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when adding the capability does not change whether the privileged action succeeds and both match the baseline, so the set did not define the boundary. The distinguishing check is the action result with the added capability versus the baseline.
-  - Sources: <https://man7.org/linux/man-pages/man7/capabilities.7.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
 
 ## Variants
 
```

## 2026-11-05 14:14 — 40 diff lines
- items: 34 (supported 34), FP rules 6, chains 1, state mature

```diff
--- linux_privesc@current
+++ linux_privesc@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-269 · OWASP A01:2021
-> evidence: 34 items, 30 supported, 4 FP rules, 1 chains
+> evidence: 34 items, 34 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 A local foothold becomes root through a misconfigured permission, a permissive interpreter path, or an over-privileged group membership, so the escalation needs no exploit at all.
@@ -91,6 +91,9 @@
 - A sudoers list that uniquely identifies users and runas privileges proves sudo escalation when a user listed for the target can run commands, because the match to the list authorizes the target identity.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when a listed user cannot run the command as the target and the result matches the baseline for an unlisted user, so the list did not authorize it. The distinguishing check is the target result for the listed user versus the baseline.
   - Sources: <https://man7.org/linux/man-pages/man8/sudo.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
+- An ldconfig cache test compares the resolved library list with and without --inhibit-cache, because identical output proves the cache, not a search-path rule, selected the object.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the resolved object lists are identical with and without the cache; then the cache selected nothing and no cache-based redirection exists.
+  - Sources: <https://man7.org/linux/man-pages/man8/ldconfig.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/interesting-files-permissions/ld.so.conf-example.md> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
 - Comparing an object's resolution with and without ldconfig's --inhibit-cache --list proves whether /etc/ld.so.cache, rather than an ordinary search-path rule, chose the object.  _(merged 1 duplicate row(s))_
   - **Disproof:** The resolved object list is identical with and without the cache, so no cache-based selection occurred.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/interesting-files-permissions/ld.so.conf-example.md>
@@ -103,6 +106,18 @@
 - A sudo chroot escalation is validated only after confirming the installed sudo version is vulnerable and supports the chroot feature, because a patched binary rejects the same invocation.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the resolved sudo binary reports a version outside the vulnerable range or was built without chroot support; then the probe fails for build reasons and no escalation claim survives.
   - Sources: <https://man7.org/linux/man-pages/man8/sudo.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
+- Three distinct capability sets that the kernel checks define Linux privilege boundaries when the effective set gains a new root-equivalent capability.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when adding the capability does not change whether the privileged action succeeds and both match the baseline, so the set did not define the boundary. The distinguishing check is the action result with the added capability versus the baseline.
+  - Sources: <https://man7.org/linux/man-pages/man7/capabilities.7.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
+
+## False-positive rules (when to reject it)
+
+- Reject a linux_privesc finding until it is distinguished from the adjacent behaviour this class also covers. "Comparing an object's resolution with and without ldconfig's --inhibit-cache --list proves whether /etc/ld.so.cache, rather than an ordinary search-path rule, chose the object." and "If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "If sudoers grants broader privileges on a named host that is neither t" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/interesting-files-permissions/ld.so.conf-example.md>
+- Reject a linux_privesc finding until it is distinguished from the adjacent behaviour this class also covers. "If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h." and "A process whose euid differs from its ruid is evidence that a set-user-ID binary was executed and picked up the file owner's identity." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A process whose euid differs from its ruid is evidence that a set-user" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
 
 ## Variants
 
```

## 2026-11-29 04:15 — 11 diff lines
- items: 34 (supported 34), FP rules 6, chains 1, state mature

```diff
--- linux_privesc@current
+++ linux_privesc@new
@@ -1,6 +1,8 @@
 ---
 name: linux_privesc-hunting
 description: Use when hunting Linux Privilege Escalation in a net target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
