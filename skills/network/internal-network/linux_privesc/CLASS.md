<!-- GENERATED from db/wks.db — do not edit -->
# Linux Privilege Escalation

## Definition

A local foothold becomes root through a misconfigured permission, a permissive interpreter path, or an over-privileged group membership, so the escalation needs no exploit at all.

- **CWE:** CWE-269
- **OWASP:** A01:2021
- **Surface:** net
- **Aliases:** []

Canonical home for `linux_privesc`. Rendered from `db/wks.db` by `tools/taxonomy/build_taxonomy.py` — edit the rows, not this file.

## Root Cause

Not yet researched.

## Preconditions

**A writable /etc/passwd is a root escalation prerequisite, because the file's write access is reserved to the superuser and any other writer can add a root account or change a shell.**

Mechanism: /etc/passwd maps login names to UIDs, and an appended line with UID 0 creates a new root-equivalent account at next login. The prerequisite probe attempts a write as the test account and records whether the write succeeds. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the write attempt returns permission denied and /etc/passwd is owned by the superuser with no write bit for others; then the file is not a writable escalation path.

**The sudo chroot escalation is only reachable when the installed sudo version is actually vulnerable and supports the chroot feature.**

The sudo chroot escalation is only reachable when the installed sudo version is actually vulnerable and supports the chroot feature.

HackTricks reference: README (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md)

*Disproof:* The running sudo version is outside the vulnerable range or has chroot support compiled out.

## Attack Surface

Surface: **net**.

The entry points and enabling conditions for this surface are enumerated under **Preconditions**; the observable signals are under **Detection**.

## Detection

**Chmod operations setting setuid or setgid bits followed by privileged process execution are the detection signal for setuid privilege abuse on Linux.**

Mechanism: an attacker who plants a SUID binary must first chmod it, which creates a temporal correlation between the bit-setting operation and a later execution whose effective UID differs from the real UID. Defenders correlate the two events; hunters produce exactly that pair when they plant a probe binary. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if no chmod setting setuid or setgid bits appears in the window, or every privileged execution follows a trusted package install; then the correlation is absent and the signal does not fire.

**A process whose euid differs from its ruid is evidence that a set-user-ID binary was executed and picked up the file owner's identity.**

A process whose euid differs from its ruid is evidence that a set-user-ID binary was executed and picked up the file owner's identity.

HackTricks reference: euid ruid suid (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/user-information/euid-ruid-suid.md)

*Disproof:* Every process shows euid equal to ruid, meaning no set-user-ID transition occurred.

## Exploitation

**Academy documents CVE-2018-15133 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.**

HTB machine Academy (official write-up, doc 297, 14484 chars, sha1 14299dce829c) describes CVE-2018-15133. Mechanism as documented on the machine: $payload = $this->getJsonPayload($payload); $iv = base64_decode($payload['iv']); $decrypted = \openssl_decrypt(

Authoritative record: In Laravel Framework through 5.5.40 and 5.6.x through 5.6.29, remote code execution might occur as a result of an unserialize call on a potentially untrusted X-XSRF-TOKEN value. This involves the decrypt method in Illuminate/Encryption/Encrypter.php and PendingBroadcast in gadgetchains/Laravel/RCE/3/chain.php in phpggc. The attacker must know the application key, which normally would never occur,

*Disproof:* Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2018-15133) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.

**CVE-2019-14287 is a sudo policy bypass before 1.8.28: a user with a Runas ALL sudoer entry can invoke sudo with a crafted user ID to bypass blacklists and run commands as root.**

The vulnerable surface is a local sudo configuration that grants a Runas ALL sudoer entry. NVD states that sudo before 1.8.28 allows a crafted user ID to bypass policy blacklists and session PAM modules, including bypass of a !root configuration, and to run commands as root. CWE-863 describes the underlying authorization-check failure. The test should read the sudoers policy, confirm the sudo version, and run the crafted user-ID command as the restricted user; a sudo version banner alone is not proof.

*Disproof:* The finding fails when sudo is 1.8.28 or later, the user's sudoers entry does not include Runas ALL, or the crafted user ID is rejected by the policy.

**Compromised documents CVE-2018-12256 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.**

HTB machine Compromised (official write-up, doc 276, 33064 chars, sha1 bde6aef3ebdd) describes CVE-2018-12256. Mechanism as documented on the machine: A Google search for this specific version reveals that it is vulnerable to an Authenticated Arbitrary File Upload exploit, which is assigned CVE-2018-12256. The vulnerability can be exploited through the usage of the LiteCart admin panel that was identified in the downloaded backup. We do not currently possess valid credentials for the panel.

Authoritative record: admin/vqmods.app/vqmods.inc.php in LiteCart before 2.1.3 allows remote authenticated attackers to upload a malicious file (resulting in remote code execution) by using the text/xml or application/xml Content-Type in a public_html/admin/?app=vqmods&doc=vqmods request.

*Disproof:* Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2018-12256) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.

**An executable whose security.capability extended attribute is non-empty has that capability set placed in the thread's permitted set at execve even when the real and effective UID are unprivileged, so an attacker who can replace or plant a capability-bearing binary gets those capabilities with no setuid bit set.**

Mechanism: the kernel stores a capability set in an xattr named security.capability on the executable; at execve the file's Permitted set is added to the thread's permitted set, so a binary that is not setuid-root still starts with the capabilities named in its xattr. Enumerate them with `getcap -r / 2>/dev/null` (or read the xattr directly with `getfattr -n security.capability -d <path>`). Triage: any file-capability binary whose contents the low-privilege user can write, replace via a writable parent directory, or influence through a library/search-path argument is an immediate privesc - the classic payloads are cap_dac_override and cap_dac_read_search (read/write any file, read /etc/shadow), cap_sys_admin (mount, namespace and cgroup escape), cap_setuid/cap_setgid (spawn a root shell), and cap_chown/cap_fowner. Detection does not require guessing: the xattr is a plain filesystem attribute, so `getcap -r` on the whole filesystem enumerates every candidate, and the ones that matter are those whose file mode or parent directory is writable by the attacker. Two chokepoints bound the technique: writing the xattr in the first place needs CAP_SETFCAP, and the exec must reach the kernel's file-capability code at all (nosuid mounts, user namespaces and LSM policy can each block it). The weakness class this instantiates is an actor operating in a privilege sphere it was never assigned.

*Disproof:* The claim is wrong on a kernel built without file-capability support (the capability bits are treated as notionally all ones only for real uid 0, so nothing is conferred), on any filesystem mounted nosuid where the attribute is ignored, when the xattr is a revision 3 namespaced capability and the executing thread's user namespace root does not own the file's namespace, when LSM policy (SELinux/AppArmor) denies the exec or the capability transition, and whenever the permitted set actually granted is harmless - a binary carrying only cap_net_bind_service or cap_net_raw is not root and the escalation does not exist. It is also wrong as an ATTACKER-CONTROLLED path if the low-privilege user cannot write the binary or its parent directory: the capability then belongs to a trusted helper and merely widens the blast radius of a separate bug, which is a different finding.

**Cron loads a crontab file per account from /var/spool/cron and executes each job in the owning account's context, so a writable crontab escalates to that account.**

Mechanism: crond scans /var/spool/cron for files named after /etc/passwd accounts and runs matching jobs each minute. A test account that can write another account's crontab file, or a script that account executes, gains that account's execution context. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if every crontab file is owned by its account with no write access for the test account and no executed script is writable; then cron runs only trusted jobs and no escalation path exists.

**An executable carrying a file capability in security.capability gains that capability in the permitted set at execve, so a replaceable capability-bearing binary escalates without any SUID bit.**

Mechanism: the kernel reads the capability extended attribute at execve and raises the thread's permitted set accordingly. The hunter lists file capabilities, identifies binaries carrying powerful capabilities, and checks whether the binary or its directory is writable. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if no executable carries file capabilities beyond harmless ones, or every capability-bearing binary and its parent directory is non-writable; then capabilities widen a trusted helper only.

**Encrypted passwords live in /etc/shadow, which only the superuser may read, so any other readable copy of the shadow database hands the attacker the password hashes.**

Mechanism: /etc/passwd stores an x placeholder when shadow passwords are in use, and the hashes themselves are kept in /etc/shadow with superuser-only read permission. A world-readable shadow backup, a mis-permissioned copy, or a readable database export exposes the same hashes. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if /etc/shadow and every backup copy are readable only by the superuser and the passwd file holds no hashes; then there is no readable credential store to crack.

**Sudoedit refuses to edit a file when any parent directory is writable by the invoking user, so a writable sudoedit target is not by itself an escalation.**

Mechanism: sudoedit opens the file with the invoking user's privileges after checking the parent directory chain, and a writable parent could redirect where the edit lands. The refusal is the security control; the escalation question is whether the check can be bypassed, not whether the directory is writable. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if sudoedit permits editing through a parent directory writable by the invoking user; then the check is absent and a writable directory does redirect the edit.

**A sudoers rule granting a command as ALL users except root can be bypassed with a crafted Runas user ID, because the exclusion is evaluated against the requested identity rather than the resolved privilege.**

Mechanism: the policy engine matches the requested Runas user against the rule list, and a crafted numeric ID can fall outside an exclusion list that names root explicitly. The hunter first reads the effective sudoers rules, identifies an ALL-but-root entry, and replays the command with the crafted ID. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if no sudoers rule grants a command as ALL users, or the crafted ID is rejected by the policy engine; then the bypass has no rule to defeat and the escalation does not occur.

**A binary with the setuid or setgid bit set on Linux runs with the privileges of the owning user or group, so a writable or replaceable SUID binary is a direct privilege escalation path.**

Mechanism: the kernel compares the process identity at execve against the file owner when the SUID/SGID bits are present, and the SUID bit survives because the effective UID is switched to the owner. A hunter enumerates SUID binaries, checks writability of each binary and its parent directory, and replaces the payload while preserving the mode bits. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if every SUID binary on the host is root-owned, non-writable by the test account and not writable through its parent directory; then the bits describe trusted helpers and no attacker-controlled escalation exists.

**A systemd service runs the ExecStart process as the service's main process under the configured User, so a writable unit file or a writable ExecStart binary escalates to that user.**

Mechanism: the service manager starts ExecStart as the unit's main process with the privileges declared in the unit. A low-privilege writer who can modify the unit file's ExecStart line or replace the binary it names controls what the manager executes. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the unit file and the ExecStart binary are writable only by root and the service runs as an unprivileged user; then the service definition is trusted and no escalation exists.

**Paper documents CVE-2019-17671 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.**

HTB machine Paper (official write-up, doc 432, 9468 chars, sha1 ef3dcbe676b7) describes CVE-2019-17671. Mechanism as documented on the machine: Upon running a quick Google search along with the keywords "wordpress 5.2.3 exploits", we can identify CVE-2019-17671 which allows a user to view private/draft posts without authentication. This vulnerability aligns perfectly with the suspicious comment that we found earlier. Let us exploit this vulnerability to view the secret content present in the draft posts. To do so, we can add ?static=1 to the WordPress URL as mentioned in the PoC.

Authoritative record: In WordPress before 5.2.4, unauthenticated viewing of certain content is possible because the static query property is mishandled.

*Disproof:* Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2019-17671) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.

**CVE-2021-3560 is a polkit authorization bypass: an unprivileged local user can trick polkit into skipping D-Bus credential checks and create a local administrator or otherwise run code as root.**

The vulnerable surface is the local polkit/D-Bus service. NVD states that polkit could be tricked into bypassing credential checks for D-Bus requests, elevating the requestor to root, and that an unprivileged local attacker could create a new local administrator. CWE-863 describes the underlying authorization-check failure. The test should confirm the polkit version, the reachable D-Bus method, and the resulting root action; a polkit version string alone is not proof.

*Disproof:* The finding fails when polkit is patched, the method is not reachable to the unprivileged user, or the D-Bus request does not produce a root-owned action.

**Host-qualified sudoers rules are evaluated against the hostname passed to sudo -h, so the client's -h value selects which rule set applies.**

Host-qualified sudoers rules are evaluated against the hostname passed to sudo -h, so the client's -h value selects which rule set applies.

HackTricks reference: README (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md)

*Disproof:* The sudo version is unaffected, or no sudoers rule is qualified by a specific host.

**If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h.**

If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h.

HackTricks reference: README (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md)

*Disproof:* The sudoers rules use ALL, or only name the machine's real hostname, or the sudo version is not vulnerable.

**When /proc/sys/kernel/core_pattern starts with a pipe character the kernel treats the remainder of the line as a command line and runs that program as user and group root the next time any process dumps core, so write access to that one sysctl is a root execution primitive requiring no memory-corruption bug at all.**

Mechanism: core_pattern accepts an alternate syntax since Linux 2.6.19 - if the first character is a pipe symbol, the rest of the line is the command line of a user-space program or script that the kernel executes, and that handler runs as uid 0 and gid 0. The attack is therefore a two-step chain with no exploit in it: (1) write `|/path/to/attacker/helper %p` (or a program you already control) into /proc/sys/kernel/core_pattern; (2) cause a core dump - crash your own process, or send a fatal signal to any process you can signal. The kernel does the rest, at root, with the initial mount namespace as cwd resolution base. Triage command: `cat /proc/sys/kernel/core_pattern` - a leading `|` means the box is already configured this way (systemd-coredump and Ubuntu apport both do it legitimately), and the value is what tells you whether the helper path is writable. Realistic exposure is containers and CI images that bind-mount /proc/sys writable, hosts where the sysctl was set once by an operator and the file mode was never tightened, and any sudo/NOPASSWD rule that permits `sysctl -w` or `tee /proc/sys/kernel/core_pattern`. Because the handler receives the crash context (pid, uid, gid, signal, and depending on the template the executable name and core file), the input reaching the command line is externally influenced, which is exactly the shape of OS command injection - mitigations are allowlisting the handler path and refusing to let a writable value reach the command.

*Disproof:* The claim fails when /proc/sys/kernel/core_pattern is root-owned mode 0644 inside a read-only or correctly restricted /proc/sys (the ordinary case - the write returns EACCES and nothing happens), when the pipe program is resolved in the INITIAL mount namespace so a helper planted only inside the current mount namespace or chroot is never found, when no core dump can be produced at all (RLIMIT_CORE 0 for every process you can influence, PR_SET_DUMPABLE cleared so the dump is skipped, or a kernel without CONFIG_COREDUMP), when an LSM or container runtime blocks the handler (the handler runs as root but LSMs are still active and can deny its access to /proc/<pid> of the crashed process, and a seccomp/AppArmor profile may refuse the exec outright), and when the sysctl is already set to a legitimate root-owned handler the attacker cannot replace - then the finding is configuration review, not privilege escalation.

**CVE-2018-14665 is an incorrect permission check in Xorg before 1.20.3; a user who can log in at the physical console can use the -modulepath and -logfile options to run code as root.**

The vulnerable surface is a local Xorg server started with the affected version. NVD states that Xorg before 1.20.3 performs an incorrect permission check for the -modulepath and -logfile options, allowing an unprivileged user with physical-console login to escalate to root. CWE-863 describes the authorization-check failure. The test should confirm the Xorg version, the ability to start an X server from the console, and the crafted options; a remote X port alone does not prove this local path.

*Disproof:* The finding fails when Xorg is 1.20.3 or later, the user cannot start an X server at the console, or the crafted -modulepath/-logfile invocation does not execute code as root.

## Variations

**A cron job hidden behind a carriage return after a comment still executes, because cron parses the line as a command while a human reader sees only the comment.**

Mechanism: the carriage return terminates the visible comment line but the following text is parsed as a crontab entry. The bypass places a command after the carriage return so list-and-review tooling displays a comment while cron schedules the payload. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the crontab parser rejects the malformed line or the job never appears in the loaded crontabs; then the hidden entry is inert and no execution occurs.

**An effective capability set that differs from the permitted set creates a privilege variant where a process with an empty effective set cannot use its permitted capabilities until the set is raised.**

Test procedure: record a privileged action with an empty effective set as the baseline, then raise the effective set and compare the action result against the baseline and against a process with no permitted capabilities as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. An action that succeeds only after raising the effective set shows the variant.

*Disproof:* Refuted when raising the effective set does not change the action result and both match the baseline with an empty set, so the variant has no effect. The distinguishing check is the action result with the raised effective set versus the baseline.

**A Linux capabilities variant divides superuser privileges into distinct capabilities that can be independently enabled and disabled, because each capability permits a specific operation.**

Test procedure: record the operation result for a process without the capability as the baseline, then grant the capability and compare the result against the baseline and against a different capability as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. An operation that succeeds only with the specific capability proves the division variant.

*Disproof:* Refuted when the operation fails with the capability granted and matches the baseline, so the capability did not permit it. The distinguishing check is the operation result versus the baseline.

**A Linux privilege escalation variant exploits software vulnerabilities to elevate privileges, because the exploit takes advantage of a programming error in the OS or kernel.**

Test procedure: record the privilege level for a normal user process as the baseline, then run the exploit against the vulnerable component and compare the resulting privilege against the baseline and against a patched component as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. Elevated privileges after exploitation that exceed the baseline prove the vulnerability variant.

*Disproof:* Refuted when exploitation does not elevate privileges and the result matches the patched control, so the vulnerability was not exploitable. The distinguishing check is the privilege level versus the baseline.

**GTFOBins sudo entries escalate because sudo runs the command with the target privileges and the acquired privileges are not dropped by the child process.**

Mechanism: sudo sets the real and effective IDs to the target user before execve, and binaries that spawn shells do not re-drop them. Any sudo rule naming such a binary therefore grants that user's shell, which is why the sudo function row appears across the GTFOBins catalog. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the host has no sudo rule naming a shell-capable binary, or the child process drops privileges before executing; then sudo grants execution without escalation.

**The find SUID variant escalates through its -exec action, because find runs the named command with the effective privileges of the SUID owner instead of dropping them.**

Mechanism: find's -exec executes a shell through execve, and with the SUID bit set the child inherits the owner's effective UID. Variants use -quit to stop after the first match and -p to preserve privileges on shells that would otherwise drop them. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if find lacks the SUID bit on the host or the owner's identity is not privileged; then -exec runs as the caller and the variant is ordinary command execution, not escalation.

## Technology / Framework Considerations

Not yet researched.

## API Considerations

Not yet researched.

## Attack Chains

- `chain.linux_privesc.auto.01` — linux_privesc: observe, exercise, confirm (goal: `Establish, exercise and confirm a linux_privesc condition on an authorised target without relying on anyone else's data.`)

## Real-World Examples

Not yet researched.

## Common False Positives

**Reject a linux_privesc finding until it is distinguished from the adjacent behaviour this class also covers. "Comparing an object's resolution with and without ldconfig's --inhibit-cache --list proves whether /etc/ld.so.cache, rather than an ordinary search-path rule, chose the object." and "If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: Comparing an object's resolution with and without ldconfig's --inhibit-cache --list proves whether /etc/ld.so.cache, rather than an ordinary search-path rule, chose the object.

Adjacent behaviour that produces the same observable result: If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

*Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "If sudoers grants broader privileges on a named host that is neither t" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.

**Reject a linux_privesc finding until it is distinguished from the adjacent behaviour this class also covers. "If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h." and "A process whose euid differs from its ruid is evidence that a set-user-ID binary was executed and picked up the file owner's identity." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: If sudoers grants broader privileges on a named host that is neither the current hostname nor ALL, that host identity can be spoofed locally with sudo -h.

Adjacent behaviour that produces the same observable result: A process whose euid differs from its ruid is evidence that a set-user-ID binary was executed and picked up the file owner's identity.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

*Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A process whose euid differs from its ruid is evidence that a set-user" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
**Hypothesis:** A setuid binary whose name matches a shell proves a trivial root shell
- Invalidated by: the binary ignored shell arguments and ran a fixed internal command, so no root shell was obtained
- **Rejection rule:** a setuid name is not a shell; require the privileged binary to actually spawn or exec a caller-controlled shell before reporting escalation

**Hypothesis:** A readable shadow-copy or backup tarball on the host proves credential theft
- Invalidated by: the extracted hashes did not match the live accounts and no login succeeded, so the backup held stale credentials
- **Rejection rule:** a file named shadow is not credential theft; require the recovered material to actually authenticate before reporting credential theft

**Hypothesis:** A SUID binary on the system proves privilege escalation
- Invalidated by: the SUID binary took no user input and ran a fixed internal command, so its privileges could not be redirected
- **Rejection rule:** a SUID bit is not escalation; require the privileged binary to act on attacker-controlled input before reporting linux privilege escalation

**Hypothesis:** A writable file in a cron job proves cron exploitation
- Invalidated by: the cron job ran a fixed script by absolute path and never executed the writable file, so the writable file was not in the execution path
- **Rejection rule:** a writable file near a cron job is not exploitation; require the job to actually execute the attacker-writable path

## Validation

**Three distinct capability sets that the kernel checks define Linux privilege boundaries when the effective set gains a new root-equivalent capability.**

Test procedure: record the capability set for a process as the baseline, then add the new capability and compare the privileged action against the baseline and against a process without the capability as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A privileged action that succeeds only with the added capability shows the set defines the boundary.

*Disproof:* Refuted when adding the capability does not change whether the privileged action succeeds and both match the baseline, so the set did not define the boundary. The distinguishing check is the action result with the added capability versus the baseline.

**A sudo chroot escalation is validated only after confirming the installed sudo version is vulnerable and supports the chroot feature, because a patched binary rejects the same invocation.**

Mechanism: the vulnerability depends on a specific sudo build, and the chroot feature must be compiled in. The validator records the sudo version from the binary actually selected, checks it against the vulnerable range, and only then replays the escalation probe. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the resolved sudo binary reports a version outside the vulnerable range or was built without chroot support; then the probe fails for build reasons and no escalation claim survives.

**Sudo as a general-purpose wrapper that runs a command as the target user proves privilege escalation when a low-privilege user runs the wrapper with sudoers rights.**

Test procedure: record the command output as the current user as the baseline, then run the same command through sudo and compare the identity and result against the baseline and against a command without sudoers rights as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A command that runs as another user only through sudo shows the wrapper grants escalation.

*Disproof:* Refuted when a user with sudoers rights cannot run the command as another user and the result matches the baseline without sudo, so the wrapper did not escalate. The distinguishing check is the command identity with sudo versus the baseline current user.

**A sudoers list that uniquely identifies users and runas privileges proves sudo escalation when a user listed for the target can run commands, because the match to the list authorizes the target identity.**

Test procedure: record the command result for a user not in sudoers as the baseline, then run the same command as a listed user and compare the target identity against the baseline and against an unlisted runas user as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A command that runs as the target only for the listed user shows the list authorizes it.

*Disproof:* Refuted when a listed user cannot run the command as the target and the result matches the baseline for an unlisted user, so the list did not authorize it. The distinguishing check is the target result for the listed user versus the baseline.

**An ldconfig cache test compares the resolved library list with and without --inhibit-cache, because identical output proves the cache, not a search-path rule, selected the object.**

Mechanism: ldconfig refreshes /etc/ld.so.cache from ld.so.conf directories, and the runtime linker consults that cache before filesystem search. The test lists resolved objects normally and with the cache inhibited, then compares the two responses to isolate the cache's contribution. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the resolved object lists are identical with and without the cache; then the cache selected nothing and no cache-based redirection exists.

**A file-capability escalation test is proven when a test binary given a capability by setcap runs with that capability in its permitted set, while the same binary without the attribute does not.**

Mechanism: setcap writes the capability into security.capability, and execve then raises the permitted set. The test sets a capability on a probe binary, runs it, compares the resulting permitted set against the baseline run without the attribute, and verifies the difference. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the probe binary runs with an identical permitted set in both runs, or setcap fails because the filesystem does not support capabilities; then no capability was conferred on the probe.

**A sudo privilege test is proven by comparing sudo -l output from the test account against a baseline account with no sudo rights, because only the test account's listing names commands it may run as another user.**

Mechanism: sudo -l queries the security policy for the invoking user's real UID and prints the commands that user may execute. The test runs sudo -l as the test account and as a control account, compares the listings, and treats a command present only in the test listing as the escalation candidate. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if both accounts produce identical sudo -l listings naming no executable command, or sudo refuses the listing for the test account; then the policy grants the test account nothing beyond the baseline.

**Comparing an object's resolution with and without ldconfig's --inhibit-cache --list proves whether /etc/ld.so.cache, rather than an ordinary search-path rule, chose the object.**

Comparing an object's resolution with and without ldconfig's --inhibit-cache --list proves whether /etc/ld.so.cache, rather than an ordinary search-path rule, chose the object.

HackTricks reference: ld.so.conf example (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/interesting-files-permissions/ld.so.conf-example.md)

*Disproof:* The resolved object list is identical with and without the cache, so no cache-based selection occurred.

## Impact

Not yet researched.

## Related Bug Classes

Not yet researched.

## References

- **attack.mitre.org** (taxonomy)
  - <https://attack.mitre.org/techniques/T1068/>
  - <https://attack.mitre.org/techniques/T1548/001/>
- **cwe.mitre.org** (cwe)
  - <https://cwe.mitre.org/data/definitions/200.html>
  - <https://cwe.mitre.org/data/definitions/269.html>
  - <https://cwe.mitre.org/data/definitions/276.html>
  - <https://cwe.mitre.org/data/definitions/434.html>
  - <https://cwe.mitre.org/data/definitions/502.html>
  - <https://cwe.mitre.org/data/definitions/78.html>
  - <https://cwe.mitre.org/data/definitions/863.html>
- **gtfobins.github.io** (cheatsheet)
  - <https://gtfobins.github.io/gtfobins/find/>
  - <https://gtfobins.github.io/gtfobins/sudo/>
- **man7.org** (research)
  - <https://man7.org/linux/man-pages/man2/execve.2.html>
  - <https://man7.org/linux/man-pages/man5/core.5.html>
  - <https://man7.org/linux/man-pages/man5/passwd.5.html>
  - <https://man7.org/linux/man-pages/man5/sudoers.5.html>
  - <https://man7.org/linux/man-pages/man5/systemd.service.5.html>
  - <https://man7.org/linux/man-pages/man7/capabilities.7.html>
  - <https://man7.org/linux/man-pages/man8/cron.8.html>
  - <https://man7.org/linux/man-pages/man8/ldconfig.8.html>
  - <https://man7.org/linux/man-pages/man8/setcap.8.html>
  - <https://man7.org/linux/man-pages/man8/sudo.8.html>
- **manpages.ubuntu.com** (docs)
  - <https://manpages.ubuntu.com/manpages/noble/man7/capabilities.7.html>
- **raw.githubusercontent.com** (docs)
  - <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/interesting-files-permissions/ld.so.conf-example.md>
  - <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md>
  - <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/user-information/euid-ruid-suid.md>
- **services.nvd.nist.gov** (research)
  - <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2018-12256>
  - <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2018-14665>
  - <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2018-15133>
  - <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2019-14287>
  - <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2019-17671>
  - <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-3560>

Every item above is gated on >= 2 distinct publisher hosts (`wks/quality.py`, rule R1). Publisher diversity, not citation count, is what makes these corroborated.
