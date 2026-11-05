<!-- GENERATED from db/wks.db — do not edit -->
# Linux Privilege Escalation

> surface: `net` · CWE: CWE-269 · OWASP: A01:2021
> maturity: **mature** — 34 items, 34 supported, 6 FP rules, 1 chains

A local foothold becomes root through a misconfigured permission, a permissive interpreter path, or an over-privileged group membership, so the escalation needs no exploit at all.

## Prerequisite

- **A writable /etc/passwd is a root escalation prerequisite, because the file's write access is reserved to the superuser and any other writer can add a root account or change a shell.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the write attempt returns permission denied and /etc/passwd is owned by the superuser with no write bit for others; then the file is not a writable escalation path.
  sources: <https://cwe.mitre.org/data/definitions/276.html> · <https://man7.org/linux/man-pages/man5/passwd.5.html>
- **The sudo chroot escalation is only reachable when the installed sudo version is actually vulnerable and supports the chroot feature.**  
  `high_confidence` · score 0.854 · disproved by: The running sudo version is outside the vulnerable range or has chroot support compiled out.
  sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>

## Signal

- **Chmod operations setting setuid or setgid bits followed by privileged process execution are the detection signal for setuid privilege abuse on Linux.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if no chmod setting setuid or setgid bits appears in the window, or every privileged execution follows a trusted package install; then the correlation is absent and the signal does not fire.
  sources: <https://attack.mitre.org/techniques/T1548/001/> · <https://gtfobins.github.io/gtfobins/find/>
- **A process whose euid differs from its ruid is evidence that a set-user-ID binary was executed and picked up the file owner's identity.**  
  `high_confidence` · score 0.854 · disproved by: Every process shows euid equal to ruid, meaning no set-user-ID transition occurred.
  sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/user-information/euid-ruid-suid.md>

## Technique

- **An executable carrying a file capability in security.capability gains that capability in the permitted set at execve, so a replaceable capability-bearing binary escalates without any SUID bit.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if no executable carries file capabilities beyond harmless ones, or every capability-bearing binary and its parent directory is non-writable; then capabilities widen a trusted helper only.
  sources: <https://attack.mitre.org/techniques/T1548/001/> · <https://man7.org/linux/man-pages/man7/capabilities.7.html>
- **Encrypted passwords live in /etc/shadow, which only the superuser may read, so any other readable copy of the shadow database hands the attacker the password hashes.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if /etc/shadow and every backup copy are readable only by the superuser and the passwd file holds no hashes; then there is no readable credential store to crack.
  sources: <https://cwe.mitre.org/data/definitions/276.html> · <https://man7.org/linux/man-pages/man5/passwd.5.html>
- **A binary with the setuid or setgid bit set on Linux runs with the privileges of the owning user or group, so a writable or replaceable SUID binary is a direct privilege escalation path.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if every SUID binary on the host is root-owned, non-writable by the test account and not writable through its parent directory; then the bits describe trusted helpers and no attacker-controlled escalation exists.
  sources: <https://attack.mitre.org/techniques/T1548/001/> · <https://gtfobins.github.io/gtfobins/find/>
- **Cron loads a crontab file per account from /var/spool/cron and executes each job in the owning account's context, so a writable crontab escalates to that account.**  
  `high_confidence` · score 0.93 · disproved by: Wrong if every crontab file is owned by its account with no write access for the test account and no executed script is writable; then cron runs only trusted jobs and no escalation path exists.
  sources: <https://man7.org/linux/man-pages/man8/cron.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
- **Sudoedit refuses to edit a file when any parent directory is writable by the invoking user, so a writable sudoedit target is not by itself an escalation.**  
  `high_confidence` · score 0.93 · disproved by: Wrong if sudoedit permits editing through a parent directory writable by the invoking user; then the check is absent and a writable directory does redirect the edit.
  sources: <https://man7.org/linux/man-pages/man8/sudo.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
- **A sudoers rule granting a command as ALL users except root can be bypassed with a crafted Runas user ID, because the exclusion is evaluated against the requested identity rather than the resolved privilege.**  
  `high_confidence` · score 0.93 · disproved by: Wrong if no sudoers rule grants a command as ALL users, or the crafted ID is rejected by the policy engine; then the bypass has no rule to defeat and the escalation does not occur.
  sources: <https://man7.org/linux/man-pages/man5/sudoers.5.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
- **A systemd service runs the ExecStart process as the service's main process under the configured User, so a writable unit file or a writable ExecStart binary escalates to that user.**  
  `high_confidence` · score 0.93 · disproved by: Wrong if the unit file and the ExecStart binary are writable only by root and the service runs as an unprivileged user; then the service definition is trusted and no escalation exists.
  sources: <https://gtfobins.github.io/gtfobins/find/> · <https://man7.org/linux/man-pages/man5/systemd.service.5.html>
- **Host-qualified sudoers rules are evaluated against the hostname passed to sudo -h, so the client's -h value selects which rule set applies.**  
  `high_confidence` · score 0.854 · disproved by: The sudo version is unaffected, or no sudoers rule is qualified by a specific host.
  sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
- **If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h.**  
  `high_confidence` · score 0.854 · disproved by: The sudoers rules use ALL, or only name the machine's real hostname, or the sudo version is not vulnerable.
  sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
- **An executable whose security.capability extended attribute is non-empty has that capability set placed in the thread's permitted set at execve even when the real and effective UID are unprivileged, so an attacker who can replace or plant a capability-bearing binary gets those capabilities with no setuid bit set.**  
  `high_confidence` · score 0.8415 · disproved by: The claim is wrong on a kernel built without file-capability support (the capability bits are treated as notionally all ones only for real uid 0, so nothing is conferred), on any filesystem mounted nosuid where the attribute is ignored, when the xattr is a revision 3 namespaced capability and the executing thread's user namespace root does not own the file's namespace, when LSM policy (SELinux/AppArmor) denies the exec or the capability transition, and whenever the permitted set actually granted is harmless - a binary carrying only cap_net_bind_service or cap_net_raw is not root and the escalation does not exist. It is also wrong as an ATTACKER-CONTROLLED path if the low-privilege user cannot write the binary or its parent directory: the capability then belongs to a trusted helper and merely widens the blast radius of a separate bug, which is a different finding.
  sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man7/capabilities.7.html>
- **CVE-2021-3560 is a polkit authorization bypass: an unprivileged local user can trick polkit into skipping D-Bus credential checks and create a local administrator or otherwise run code as root.**  
  `high_confidence` · score 0.8295 · disproved by: The finding fails when polkit is patched, the method is not reachable to the unprivileged user, or the D-Bus request does not produce a root-owned action.
  sources: <https://cwe.mitre.org/data/definitions/863.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-3560>
- **When /proc/sys/kernel/core_pattern starts with a pipe character the kernel treats the remainder of the line as a command line and runs that program as user and group root the next time any process dumps core, so write access to that one sysctl is a root execution primitive requiring no memory-corruption bug at all.**  
  `high_confidence` · score 0.814 · disproved by: The claim fails when /proc/sys/kernel/core_pattern is root-owned mode 0644 inside a read-only or correctly restricted /proc/sys (the ordinary case - the write returns EACCES and nothing happens), when the pipe program is resolved in the INITIAL mount namespace so a helper planted only inside the current mount namespace or chroot is never found, when no core dump can be produced at all (RLIMIT_CORE 0 for every process you can influence, PR_SET_DUMPABLE cleared so the dump is skipped, or a kernel without CONFIG_COREDUMP), when an LSM or container runtime blocks the handler (the handler runs as root but LSMs are still active and can deny its access to /proc/<pid> of the crashed process, and a seccomp/AppArmor profile may refuse the exec outright), and when the sysctl is already set to a legitimate root-owned handler the attacker cannot replace - then the finding is configuration review, not privilege escalation.
  sources: <https://cwe.mitre.org/data/definitions/78.html> · <https://man7.org/linux/man-pages/man5/core.5.html>
- **CVE-2019-14287 is a sudo policy bypass before 1.8.28: a user with a Runas ALL sudoer entry can invoke sudo with a crafted user ID to bypass blacklists and run commands as root.**  
  `high_confidence` · score 0.802 · disproved by: The finding fails when sudo is 1.8.28 or later, the user's sudoers entry does not include Runas ALL, or the crafted user ID is rejected by the policy.
  sources: <https://cwe.mitre.org/data/definitions/863.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2019-14287>
- **CVE-2018-14665 is an incorrect permission check in Xorg before 1.20.3; a user who can log in at the physical console can use the -modulepath and -logfile options to run code as root.**  
  `high_confidence` · score 0.802 · disproved by: The finding fails when Xorg is 1.20.3 or later, the user cannot start an X server at the console, or the crafted -modulepath/-logfile invocation does not execute code as root.
  sources: <https://cwe.mitre.org/data/definitions/863.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2018-14665>

## Test

- **An ldconfig cache test compares the resolved library list with and without --inhibit-cache, because identical output proves the cache, not a search-path rule, selected the object.**  
  `high_confidence` · score 0.946 · disproved by: Wrong if the resolved object lists are identical with and without the cache; then the cache selected nothing and no cache-based redirection exists.
  sources: <https://man7.org/linux/man-pages/man8/ldconfig.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/interesting-files-permissions/ld.so.conf-example.md> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
- **A file-capability escalation test is proven when a test binary given a capability by setcap runs with that capability in its permitted set, while the same binary without the attribute does not.**  
  `high_confidence` · score 0.93 · disproved by: Wrong if the probe binary runs with an identical permitted set in both runs, or setcap fails because the filesystem does not support capabilities; then no capability was conferred on the probe.
  sources: <https://gtfobins.github.io/gtfobins/find/> · <https://man7.org/linux/man-pages/man8/setcap.8.html>
- **A sudo privilege test is proven by comparing sudo -l output from the test account against a baseline account with no sudo rights, because only the test account's listing names commands it may run as another user.**  
  `high_confidence` · score 0.93 · disproved by: Wrong if both accounts produce identical sudo -l listings naming no executable command, or sudo refuses the listing for the test account; then the policy grants the test account nothing beyond the baseline.
  sources: <https://man7.org/linux/man-pages/man8/sudo.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
- **Sudo as a general-purpose wrapper that runs a command as the target user proves privilege escalation when a low-privilege user runs the wrapper with sudoers rights.**  
  `high_confidence` · score 0.894 · disproved by: Refuted when a user with sudoers rights cannot run the command as another user and the result matches the baseline without sudo, so the wrapper did not escalate. The distinguishing check is the command identity with sudo versus the baseline current user.
  sources: <https://man7.org/linux/man-pages/man8/sudo.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
- **A sudoers list that uniquely identifies users and runas privileges proves sudo escalation when a user listed for the target can run commands, because the match to the list authorizes the target identity.**  
  `high_confidence` · score 0.894 · disproved by: Refuted when a listed user cannot run the command as the target and the result matches the baseline for an unlisted user, so the list did not authorize it. The distinguishing check is the target result for the listed user versus the baseline.
  sources: <https://man7.org/linux/man-pages/man8/sudo.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
- **Comparing an object's resolution with and without ldconfig's --inhibit-cache --list proves whether /etc/ld.so.cache, rather than an ordinary search-path rule, chose the object.**  
  `high_confidence` · score 0.854 · disproved by: The resolved object list is identical with and without the cache, so no cache-based selection occurred.
  sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/interesting-files-permissions/ld.so.conf-example.md>

## Validation

- **A sudo chroot escalation is validated only after confirming the installed sudo version is vulnerable and supports the chroot feature, because a patched binary rejects the same invocation.**  
  `high_confidence` · score 0.93 · disproved by: Wrong if the resolved sudo binary reports a version outside the vulnerable range or was built without chroot support; then the probe fails for build reasons and no escalation claim survives.
  sources: <https://man7.org/linux/man-pages/man8/sudo.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
- **Three distinct capability sets that the kernel checks define Linux privilege boundaries when the effective set gains a new root-equivalent capability.**  
  `high_confidence` · score 0.894 · disproved by: Refuted when adding the capability does not change whether the privileged action succeeds and both match the baseline, so the set did not define the boundary. The distinguishing check is the action result with the added capability versus the baseline.
  sources: <https://man7.org/linux/man-pages/man7/capabilities.7.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>

## Fp Rule

- **Reject a linux_privesc finding until it is distinguished from the adjacent behaviour this class also covers. "Comparing an object's resolution with and without ldconfig's --inhibit-cache --list proves whether /etc/ld.so.cache, rather than an ordinary search-path rule, chose the object." and "If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**  
  `high_confidence` · score 0.909 · disproved by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "If sudoers grants broader privileges on a named host that is neither t" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
  sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/interesting-files-permissions/ld.so.conf-example.md>
- **Reject a linux_privesc finding until it is distinguished from the adjacent behaviour this class also covers. "If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h." and "A process whose euid differs from its ruid is evidence that a set-user-ID binary was executed and picked up the file owner's identity." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**  
  `high_confidence` · score 0.909 · disproved by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A process whose euid differs from its ruid is evidence that a set-user" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
  sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>

## Variant

- **The find SUID variant escalates through its -exec action, because find runs the named command with the effective privileges of the SUID owner instead of dropping them.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if find lacks the SUID bit on the host or the owner's identity is not privileged; then -exec runs as the caller and the variant is ordinary command execution, not escalation.
  sources: <https://attack.mitre.org/techniques/T1548/001/> · <https://gtfobins.github.io/gtfobins/find/>
- **GTFOBins sudo entries escalate because sudo runs the command with the target privileges and the acquired privileges are not dropped by the child process.**  
  `high_confidence` · score 0.93 · disproved by: Wrong if the host has no sudo rule naming a shell-capable binary, or the child process drops privileges before executing; then sudo grants execution without escalation.
  sources: <https://gtfobins.github.io/gtfobins/sudo/> · <https://man7.org/linux/man-pages/man8/sudo.8.html>
- **A Linux capabilities variant divides superuser privileges into distinct capabilities that can be independently enabled and disabled, because each capability permits a specific operation.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the operation fails with the capability granted and matches the baseline, so the capability did not permit it. The distinguishing check is the operation result versus the baseline.
  sources: <https://attack.mitre.org/techniques/T1068/> · <https://manpages.ubuntu.com/manpages/noble/man7/capabilities.7.html>
- **A Linux privilege escalation variant exploits software vulnerabilities to elevate privileges, because the exploit takes advantage of a programming error in the OS or kernel.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when exploitation does not elevate privileges and the result matches the patched control, so the vulnerability was not exploitable. The distinguishing check is the privilege level versus the baseline.
  sources: <https://attack.mitre.org/techniques/T1068/> · <https://man7.org/linux/man-pages/man8/sudo.8.html>
- **An effective capability set that differs from the permitted set creates a privilege variant where a process with an empty effective set cannot use its permitted capabilities until the set is raised.**  
  `high_confidence` · score 0.894 · disproved by: Refuted when raising the effective set does not change the action result and both match the baseline with an empty set, so the variant has no effect. The distinguishing check is the action result with the raised effective set versus the baseline.
  sources: <https://man7.org/linux/man-pages/man7/capabilities.7.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>

## Bypass

- **A cron job hidden behind a carriage return after a comment still executes, because cron parses the line as a command while a human reader sees only the comment.**  
  `high_confidence` · score 0.93 · disproved by: Wrong if the crontab parser rejects the malformed line or the job never appears in the loaded crontabs; then the hidden entry is inert and no execution occurs.
  sources: <https://man7.org/linux/man-pages/man8/cron.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>

## False-positive rules

- **Hypothesis:** A SUID binary on the system proves privilege escalation
  - **Invalidated by:** the SUID binary took no user input and ran a fixed internal command, so its privileges could not be redirected
  - **Rule:** a SUID bit is not escalation; require the privileged binary to act on attacker-controlled input before reporting linux privilege escalation

- **Hypothesis:** A writable file in a cron job proves cron exploitation
  - **Invalidated by:** the cron job ran a fixed script by absolute path and never executed the writable file, so the writable file was not in the execution path
  - **Rule:** a writable file near a cron job is not exploitation; require the job to actually execute the attacker-writable path

- **Hypothesis:** A setuid binary whose name matches a shell proves a trivial root shell
  - **Invalidated by:** the binary ignored shell arguments and ran a fixed internal command, so no root shell was obtained
  - **Rule:** a setuid name is not a shell; require the privileged binary to actually spawn or exec a caller-controlled shell before reporting escalation

- **Hypothesis:** A readable shadow-copy or backup tarball on the host proves credential theft
  - **Invalidated by:** the extracted hashes did not match the live accounts and no login succeeded, so the backup held stale credentials
  - **Rule:** a file named shadow is not credential theft; require the recovered material to actually authenticate before reporting credential theft
