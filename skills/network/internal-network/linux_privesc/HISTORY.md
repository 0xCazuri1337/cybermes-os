# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-27 09:34 — 1 diff lines
- items: 34 (supported 34), FP rules 6, chains 1, state mature

```diff
(initial generation, 2026-12-27)
```

## 2026-12-27 09:47 — 139 diff lines
- items: 34 (supported 34), FP rules 6, chains 1, state mature

```diff
--- linux_privesc@current
+++ linux_privesc@new
@@ -2,7 +2,7 @@
 id: "linux_privesc-hunting"
 name: "Linux Privilege Escalation"
 class_id: "linux_privesc"
-category: "web"
+category: "network"
 version: "1.0.0"
 status: "active"
 description: Use when hunting Linux Privilege Escalation in a net target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
@@ -181,3 +181,127 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `skills/network/internal-network/linux_privesc/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id linux_privesc`
+
+
+## Purpose & Scope
+
+Hunting skill for **Linux Privilege Escalation** (class `linux_privesc`, surface `net`, CWE CWE-269, OWASP A01:2021). Scope: detect and validate this weakness class against in-scope targets only. 34 curated items (34 supported), 6 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+
+
+## Trigger Conditions
+
+- A process whose euid differs from its ruid is evidence that a set-user-ID binary was executed and picked up the file owner's identity.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Every process shows euid equal to ruid, meaning no set-user-ID transition occurred.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/user-information/euid-ruid-suid.md>
+- Chmod operations setting setuid or setgid bits followed by privileged process execution are the detection signal for setuid privilege abuse on Linux.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if no chmod setting setuid or setgid bits appears in the window, or every privileged execution follows a trusted package install; then the correlation is absent and the signal does not fire.
+  - Sources: <https://attack.mitre.org/techniques/T1548/001/> · <https://gtfobins.github.io/gtfobins/find/>
+
+
+## Prerequisites & Inputs
+
+- A writable /etc/passwd is a root escalation prerequisite, because the file's write access is reserved to the superuser and any other writer can add a root account or change a shell.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the write attempt returns permission denied and /etc/passwd is owned by the superuser with no write bit for others; then the file is not a writable escalation path.
+  - Sources: <https://cwe.mitre.org/data/definitions/276.html> · <https://man7.org/linux/man-pages/man5/passwd.5.html>
+- The sudo chroot escalation is only reachable when the installed sudo version is actually vulnerable and supports the chroot feature.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The running sudo version is outside the vulnerable range or has chroot support compiled out.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
+
+
+## Authorization Requirements
+
+Explicit, written authorization for the engagement scope is required before any request leaves the lab. This skill carries `can_authorize: false` and `execution_allowed: false`; it may only be run against targets present in an approved allowlist. Stop immediately if scope or authorization is ambiguous.
+
+
+## Methodology
+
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
+- An executable whose security.capability extended attribute is non-empty has that capability set placed in the thread's permitted set at execve even when the real and effective UID are unprivileged, so an attacker who can replace or plant a capability-bearing binary gets those capabilities with no setuid bit set.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The claim is wrong on a kernel built without file-capability support (the capability bits are treated as notionally all ones only for real uid 0, so nothing is conferred), on any filesystem mounted nosuid where the attribute is ignored, when the xattr is a revision 3 namespaced capability and the executing thread's user namespace root does not own the file's namespace, when LSM policy (SELinux/AppArmor) denies the exec or the capability transition, and whenever the permitted set actually granted is harmless - a binary carrying only cap_net_bind_service or cap_net_raw is not root and the escalation does not exist. It is also wrong as an ATTACKER-CONTROLLED path if the low-privilege user cannot write the binary or its parent directory: the capability then belongs to a trusted helper and merely widens the blast radius of a separate bug, which is a different finding.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man7/capabilities.7.html>
+- CVE-2018-14665 is an incorrect permission check in Xorg before 1.20.3; a user who can log in at the physical console can use the -modulepath and -logfile options to run code as root.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The finding fails when Xorg is 1.20.3 or later, the user cannot start an X server at the console, or the crafted -modulepath/-logfile invocation does not execute code as root.
+  - Sources: <https://cwe.mitre.org/data/definitions/863.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2018-14665>
+- CVE-2019-14287 is a sudo policy bypass before 1.8.28: a user with a Runas ALL sudoer entry can invoke sudo with a crafted user ID to bypass blacklists and run commands as root.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The finding fails when sudo is 1.8.28 or later, the user's sudoers entry does not include Runas ALL, or the crafted user ID is rejected by the policy.
+  - Sources: <https://cwe.mitre.org/data/definitions/863.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2019-14287>
+- CVE-2021-3560 is a polkit authorization bypass: an unprivileged local user can trick polkit into skipping D-Bus credential checks and create a local administrator or otherwise run code as root.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The finding fails when polkit is patched, the method is not reachable to the unprivileged user, or the D-Bus request does not produce a root-owned action.
+  - Sources: <https://cwe.mitre.org/data/definitions/863.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-3560>
+- Cron loads a crontab file per account from /var/spool/cron and executes each job in the owning account's context, so a writable crontab escalates to that account.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every crontab file is owned by its account with no write access for the test account and no executed script is writable; then cron runs only trusted jobs and no escalation path exists.
+  - Sources: <https://man7.org/linux/man-pages/man8/cron.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
+- Encrypted passwords live in /etc/shadow, which only the superuser may read, so any other readable copy of the shadow database hands the attacker the password hashes.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if /etc/shadow and every backup copy are readable only by the superuser and the passwd file holds no hashes; then there is no readable credential store to crack.
+  - Sources: <https://cwe.mitre.org/data/definitions/276.html> · <https://man7.org/linux/man-pages/man5/passwd.5.html>
+- Host-qualified sudoers rules are evaluated against the hostname passed to sudo -h, so the client's -h value selects which rule set applies.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The sudo version is unaffected, or no sudoers rule is qualified by a specific host.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
+- If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The sudoers rules use ALL, or only name the machine's real hostname, or the sudo version is not vulnerable.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
+- Sudoedit refuses to edit a file when any parent directory is writable by the invoking user, so a writable sudoedit target is not by itself an escalation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if sudoedit permits editing through a parent directory writable by the invoking user; then the check is absent and a writable directory does redirect the edit.
+  - Sources: <https://man7.org/linux/man-pages/man8/sudo.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
+- When /proc/sys/kernel/core_pattern starts with a pipe character the kernel treats the remainder of the line as a command line and runs that program as user and group root the next time any process dumps core, so write access to that one sysctl is a root execution primitive requiring no memory-corruption bug at all.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The claim fails when /proc/sys/kernel/core_pattern is root-owned mode 0644 inside a read-only or correctly restricted /proc/sys (the ordinary case - the write returns EACCES and nothing happens), when the pipe program is resolved in the INITIAL mount namespace so a helper planted only inside the current mount namespace or chroot is never found, when no core dump can be produced at all (RLIMIT_CORE 0 for every process you can influence, PR_SET_DUMPABLE cleared so the dump is skipped, or a kernel without CONFIG_COREDUMP), when an LSM or container runtime blocks the handler (the handler runs as root but LSMs are still active and can deny its access to /proc/<pid> of the crashed process, and a seccomp/AppArmor profile may refuse the exec outright), and when the sysctl is already set to a legitimate root-owned handler the attacker cannot replace - then the finding is configuration review, not privilege escalation.
+  - Sources: <https://cwe.mitre.org/data/definitions/78.html> · <https://man7.org/linux/man-pages/man5/core.5.html>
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
+- A sudo chroot escalation is validated only after confirming the installed sudo version is vulnerable and supports the chroot feature, because a patched binary rejects the same invocation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the resolved sudo binary reports a version outside the vulnerable range or was built without chroot support; then the probe fails for build reasons and no escalation claim survives.
+  - Sources: <https://man7.org/linux/man-pages/man8/sudo.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
+- Three distinct capability sets that the kernel checks define Linux privilege boundaries when the effective set gains a new root-equivalent capability.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when adding the capability does not change whether the privileged action succeeds and both match the baseline, so the set did not define the boundary. The distinguishing check is the action result with the added capability versus the baseline.
+  - Sources: <https://man7.org/linux/man-pages/man7/capabilities.7.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
+
+Reject a candidate unless it survives the validation bar above and none of the false-positive rules below apply. A finding that cannot be reproduced deterministically is not a finding.
+- **A SUID binary on the system proves privilege escalation** — killed by: the SUID binary took no user input and ran a fixed internal command, so its privileges could not be redirected
+- **A writable file in a cron job proves cron exploitation** — killed by: the cron job ran a fixed script by absolute path and never executed the writable file, so the writable file was not in the execution path
+- **A setuid binary whose name matches a shell proves a trivial root shell** — killed by: the binary ignored shell arguments and ran a fixed internal command, so no root shell was obtained
+- **A readable shadow-copy or backup tarball on the host proves credential theft** — killed by: the extracted hashes did not match the live accounts and no login succeeded, so the backup held stale credentials
+
+
+## Output Format
... (truncated)
```
