# Methodology — Lateral Movement

> Derived from 25 verified items. Regenerate with `python -m wks.methodgen --class lateral_movement --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** Movement is a choice among protocols available between two hosts, so the choice depends on what is reachable and what each protocol authenticates.

**References.** CWE-284

## 1. Preconditions

_Nothing below is reachable until these hold. Confirm each against the target before spending time on the technique._

**Lateral movement is only demonstrable when one host is already under control with valid credentials and a reachable second host exists, so observed host-to-host reachability alone is not movement.**

Windows lateral movement means navigating to and controlling remote systems, which is by definition a second step after gaining initial access on a first. Three things must be true before the claim is testable: a foothold on host A, a credential or session on A that authenticates elsewhere, and a reachable target B. Without all three, a network trace showing A talking to B is inventory or management traffic, not movement. The corollary matters for hunting: 'host A authenticated to host B' is a signal, not a finding, and it becomes a finding only once you can show the authentication used material that the operator of A should not have had, or was replayed from A without a legitimate session.

- *Disproof:* If the source-to-destination authentication in question is attributable to a scheduled task, a management agent, or an interactive logon by the account's own owner with no replayed credential, then the movement hypothesis for that pair is invalidated and the class should not be raised for it.
- *Evidence:* high_confidence — [academy.hackthebox.com](https://academy.hackthebox.com/course/preview/active-directory-powerview); [securelist.com](https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/)

## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 2. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Once a relay is confirmed by the attacker server's default Impacket NTLM challenge, the lateral-movement step is a session against the target's C$ or ADMIN$ share, dumping LSA secrets from Remote Registry including the computer account password.**

The technique has two ordered halves and both must be observed. The first half is confirming the relay server rather than assuming it: indications supporting capture theory include artifacts on the SMB servers pointing towards the use of the open-source Impacket toolkit, identifiable by the default NTLM server challenge of sixteen a characters and the default GUID observed in the traffic, practices uncommon in standard SMB servers. The second half is what the session buys. A successful relay attack against an SMB server establishes a session, so the attacker's next steps depend on the access the relay victim has: they could gain access to the C$ or ADMIN$ share on the relay target, dump LSA secrets from Remote Registry, including the computer account password, or move laterally via the Service Control Manager. The computer account password is the pivot that matters, because it is a domain credential that authenticates as the machine account without a user password. A common higher-order variant coerces authentication from an SCCM site server and relays it to the SCCM database server to take over the entire hierarchy, so the target selection is protocol-shaped rather than address-shaped. Detection should therefore pair the relay fingerprint on the external server with an authenticated admin-share session and a Remote Registry read on the target.

- *Disproof:* The relay server shows no default challenge or GUID and no relayed session is established, meaning the coerced Type-3 was dropped by the server and no credential was reusable, so no lateral movement occurred.
- *Evidence:* high_confidence — [helpnetsecurity.com](https://www.helpnetsecurity.com/2025/07/04/ntlm-relay-attacks/); [proofpoint.com](https://www.proofpoint.com/us/blog/threat-insight/ta577s-unusual-attack-chain-leads-ntlm-data-theft)

**Lateral movement is a selection among the remote access protocols actually reachable between two hosts, so the movement choice is determined by reachability and each protocol's authentication model rather than by attacker preference.**

With a set of valid domain credentials, the set of hosts reachable and the protocols each one offers is what defines the movement surface — remote services including SSH and RDP are the standard carriers. Two properties make the choice non-arbitrary. First, legitimate administrative tooling already uses these same protocols, so a lateral move over SMB, WinRM or SSH is indistinguishable from software deployment at the protocol layer; MITRE notes that using legitimate credentials with native network and OS tools may be stealthier than installing an adversary tool. Second, some remote services also carry execution (WinRM, SMB), which collapses movement and execution into one step. That makes reachability inventory the prerequisite for assessing the whole class, and it makes an unexpected management protocol on a host the finding worth escalating.

- *Disproof:* If no remote access protocol is reachable between the credentialed host and any other host in scope, then there is no lateral movement surface and credential reuse cannot extend beyond the current session.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1021/); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc4251.html)

**DCOM-Based Lateral Movement (MMC20, ShellWindows, Excel): Abusing DCOM objects for remote code execution without traditional execution vectors.**

DCOM lateral movement exploits legitimate COM objects exposed remotely: 1) MMC20.Application - ExecuteShellCommand; 2) ShellWindows - Document property / execScript; 3) Excel.Application - RegisterXLL / DDEExecute; 4) Outlook.Application - CreateObject; 5) WScript.Shell - Exec. Tools: SharpCOM, LateralToolkit, custom PowerShell. Requires DCOM permissions (Distributed COM Users) and RPC connectivity. Detection: Event ID 4624, DCOM launch/activation logs, Sysmon 1/12/13 (unusual parent-child: mmc.exe -> cmd.exe). Mitigation: DCOM hardening (Launch/Activation permissions), RPC filtering, remove unnecessary COM components, application whitelisting.


References:
- SharpCOM - DCOM Lateral Movement: https://github.com/rdrn/sharpcom (accessed 2026-12-05)
- Enigma0x3 - DCOM Lateral Movement: https://enigma0x3.net/2017/01/05/lateral-movement-using-dcom/ (accessed 2026-12-05)


Key Quotes:
- DCOM lateral movement abuses legitimate COM objects like MMC20.Application and ShellWindows.
- No service creation or scheduled tasks - executes via COM method invocation.


Evidence:
Tool output: SharpCOM + custom PowerShell DCOM scripts
Reproduction: Invoke MMC20.Application.ExecuteShellCommand remotely; verify execution and detection

- *Evidence:* high_confidence — [enigma0x3.net](https://enigma0x3.net/2017/01/05/lateral-movement-using-dcom/); [github.com](https://github.com/rdrn/sharpcom); [tool_output](local://tool_output)

**SMB-Based Lateral Movement (PsExec, SMBExec, atexec): Using SMB/RPC for remote command execution and file transfer across the network.**

Multiple SMB-based techniques: 1) PsExec (service creation via SCManager) - creates PSEXESVC service, executes, cleans up; 2) SMBExec (psexec.py style) - uses existing ADMIN$/C$ shares, writes binary, executes via WMI/SCM; 3) atexec (impacket) - schedules task via Task Scheduler RPC over SMB, retrieves output via temp file; 4) smbexec.py - pure SMB, no service creation, uses named pipes. Tools: impacket (psexec.py, smbexec.py, atexec.py, wmiexec.py), CrackMapExec, Metasploit psexec module. Detection: Event ID 4624/4625, 7045 (service install), 5145 (share access), Sysmon 1/3/12/13. Mitigation: Restrict admin shares, disable SMBv1, SMB signing, LAPS, admin tiering.


References:
- Impacket - SMB Execution Tools: https://github.com/secureauthcorp/impacket (accessed 2026-12-05)
- CrackMapExec - SMB Exec: https://github.com/byt3bl33d3r/CrackMapExec (accessed 2026-12-05)


Key Quotes:
- PsExec creates a service on the target; SMBExec and atexec avoid service creation.
- atexec uses Task Scheduler RPC over SMB - no binary upload required.


Evidence:
Tool output: impacket psexec.py/smbexec.py/atexec.py + CrackMapExec
Reproduction: Test each SMB exec method against target with valid credentials; compare detection footprints

- *Evidence:* high_confidence — [github.com](https://github.com/byt3bl33d3r/CrackMapExec); [tool_output](local://tool_output)

**WMI-Based Lateral Movement (wmiexec, WMIC, PowerShell): Using WMI/DCOM for remote command execution without SMB file transfer.**

WMI lateral movement: 1) wmiexec.py (impacket) - DCOM/RPC to Win32_Process.Create, no SMB file write; 2) WMIC /node:target process call create - built-in Windows tool; 3) PowerShell Invoke-WmiMethod / CIM cmdlets; 4) DCOM directly via MMC20.Application, ShellWindows, etc. Advantages: no SMB traffic, works over RPC/DCOM ports (135, 49152-65535). Detection: Event ID 4624 logon type 3, Win32_Process.Create audit, Sysmon 1/13 (WmiPrvSE spawning cmd/powershell). Mitigation: RPC filtering, DCOM hardening, WMI namespace permissions, disable WMI on non-admin systems.


References:
- Impacket - wmiexec.py: https://github.com/secureauthcorp/impacket (accessed 2026-12-05)
- SpecterOps WMI Lateral Movement: https://posts.specterops.io/lateral-movement-wmi-11b0c2b5e5e8 (accessed 2026-12-05)


Key Quotes:
- WMI lateral movement executes commands via DCOM/RPC without SMB file transfer.
- wmiexec.py uses Win32_Process.Create - no binary written to disk on target.


Evidence:
Tool output: impacket wmiexec.py + WMIC + PowerShell Invoke-WmiMethod
Reproduction: Execute remote command via WMI; compare detection vs SMB-based methods

- *Evidence:* high_confidence — [github.com](https://github.com/secureauthcorp/impacket); [posts.specterops.io](https://posts.specterops.io/lateral-movement-wmi-11b0c2b5e5e8); [tool_output](local://tool_output)

**WinRM-Based Lateral Movement (evil-winrm, Enter-PSSession): Using Windows Remote Management (WinRM) over HTTP/HTTPS for remote shell access.**

WinRM (ports 5985 HTTP, 5986 HTTPS) provides remote PowerShell sessions. Tools: evil-winrm (Ruby), Enter-PSSession / Invoke-Command (PowerShell native), winrs.exe (built-in). Supports Negotiate (Kerberos/NTLM), Basic, Certificate auth. With PtH: evil-winrm -H <hash> -u <user>. Detection: Event ID 4624 logon type 3, WinRM operational logs (Microsoft-Windows-WinRM/Operational), 5985/5986 traffic. Mitigation: Disable WinRM where not needed, restrict to trusted hosts, HTTPS with cert auth, JEA (Just Enough Administration), network segmentation.


References:
- evil-winrm - WinRM Shell: https://github.com/Hackplayers/evil-winrm (accessed 2026-12-05)
- PowerShell Enter-PSSession: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/enter-pssession (accessed 2026-12-05)


Key Quotes:
- WinRM provides remote PowerShell over HTTP/HTTPS (ports 5985/5986).
- evil-winrm supports Pass-the-Hash with -H flag for NTLM hash authentication.


Evidence:
Tool output: evil-winrm -H <hash> + Enter-PSSession
Reproduction: Establish WinRM session with credentials/hash; execute commands; review WinRM logs

- *Evidence:* high_confidence — [github.com](https://github.com/Hackplayers/evil-winrm); [learn.microsoft.com](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/enter-pssession); [tool_output](local://tool_output)

**19.4% of AWS EC2 instances are overprivileged, 12.2% of third-party integrations can take over the whole account (Datadog 2025); Google (2025) finds overprivileged service accounts driving lateral movement. DIGEST's permissive-profile FP rule does not quantify this.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: MC-1 Overprivileged IAM / service accounts as the misconfig (2025)

- *Disproof:* ** Every identity is scoped to least-privilege and a compromised low-privilege token cannot list/read resources outside its scope in a test.
- *Evidence:* supported — [services.google.com](https://services.google.com/fh/files/misc/threat_horizons_report_h1_2025.pdf); [www.datadoghq.com](https://www.datadoghq.com/state-of-cloud-security/)

**Pass-the-Hash (PtH) - NTLM Hash Reuse: Authenticating as a user using only their NTLM hash without knowing the plaintext password.**

PtH leverages the fact that NTLM authentication uses the NT hash (MD4 of UTF-16LE password) as the secret key. Tools: Mimikatz sekurlsa::pth, CrackMapExec --pass-the-hash, evil-winrm -H, pth-winexe, Rubeus ptt. Requires local admin on source machine to extract hashes (sekurlsa::logonpasswords) or DCSync from DC. Works against SMB, WMI, WinRM, RDP (restricted admin mode). Mitigation: Protected Users group, Windows Defender Credential Guard, Restricted Admin Mode for RDP, LAPS for local admin passwords.


References:
- Mimikatz - PtH Implementation: https://github.com/gentilkiwi/mimikatz (accessed 2026-12-05)
- CrackMapExec - Pass-the-Hash: https://github.com/byt3bl33d3r/CrackMapExec (accessed 2026-12-05)


Key Quotes:
- Pass-the-Hash allows authentication using only the NTLM hash, no plaintext password required.
- Works against SMB, WMI, WinRM, and RDP (with Restricted Admin Mode).


Evidence:
Tool output: CrackMapExec --pass-the-hash + evil-winrm -H
Reproduction: Extract NTLM hash via Mimikatz or DCSync, authenticate to target using hash only

- *Evidence:* supported — [github.com](https://github.com/byt3bl33d3r/CrackMapExec); [tool_output](local://tool_output)

## 3. Validation

_How to prove the finding rather than infer it. A technique that cannot be validated must not be reported._

**Lateral movement that requires exploring the network to find the target then pivoting through systems proves movement when the path to the target only succeeds after pivoting.**

Test procedure: record the reachability of the target from the current host as the baseline, then pivot through an intermediate host and compare the target reachability against the baseline and against a direct unreachable host as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A target that becomes reachable only through the pivot shows lateral movement.

- *Disproof:* Refuted when the target is reachable directly without pivoting and the result matches the baseline, so no lateral movement was required. The distinguishing check is the target reachability without versus with the pivot.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/tactics/TA0008/); [ired.team](https://www.ired.team/offensive-security/lateral-movement/lateral-movement-with-psexec.md)

## 4. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**A remote logon that authenticates with valid domain or local credentials over SMB, WMI, WinRM, or RDP is expected ER and administration activity; do not file remote code execution as a finding unless the credentials were obtained in the same engagement, since the technique and the artefact are identical whether the operator is an attacker or a responder.**

The observable that triggers this false positive is remote code execution on a target host achieved with valid domain or local credentials over SMB, WMI, WinRM, or RDP, filed as lateral movement. The technique and the artefacts are byte-for-byte identical whether the operator is an attacker or an incident responder who was issued the same credential, and WMI in particular is used routinely for benign purposes, so malicious remote execution blends into legitimate remote execution by construction. The one question that decides the finding is not what was executed but where the credential came from: if it was observed being stolen in the same engagement, this is the second half of a credential-access chain; if it was issued to the tester, it is expected activity. This rule rejects the technique artefact and holds the report to that provenance question.

- *Disproof:* The same session is preceded in the same engagement by credential-dumping or credential-access telemetry for that account, or the authenticating account is not one assigned to the source host's operators, which establishes that the credential was obtained by the test rather than issued to the tester.
- *Evidence:* high_confidence — [ired.team](https://www.ired.team/offensive-security/lateral-movement/lateral-movement-with-psexec.md); [redcanary.com](https://redcanary.com/threat-detection-report/techniques/windows-management-instrumentation/)

## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 5. Chaining

_How this class escalates when combined with others. Each step is anchored to a promoted item._

**The NT hash of a machine account is a first-class reusable credential, so a compromised workstation yields lateral movement to whatever the machine account is a member of without ever recovering a user password.**

Machine accounts are routinely dismissed because no human chose their secret, yet they are ordinary domain principals with the same NTLM hash behaviour and, critically, group membership. The lab makes the equivalence explicit: computer/machine accounts are essentially the same as user accounts and can be as dangerous if misconfigured, and their NTLM password hashes can be used in pass the hash attacks to gain additional privileges depending on which groups the machine is a member of, ideally administrators or domain administrators. The credential-theft half is standard: the lab extracts a machine accounts NT hash after gaining admin on the host and then passes it directly to escalate to domain admin. Combined with the offline-crack evidence that any recoverable NT hash is immediately usable as a credential, a single administrative foothold on one host becomes whatever authority that host's machine account was granted, which in poorly governed estates is domain-wide.

- *Disproof:* Refuted if machine accounts are not members of any privileged group and network logons are enforced to reject their hashes, or if the host was not compromised to the point where its hash was readable.
- *Evidence:* high_confidence — [ired.team](https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/pass-the-hash-with-machine-accounts.md); [zscaler.com](https://www.zscaler.com/blogs/product-insights/active-directory-kerberoasting-deception-detection)

## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Reconnaissance signals, Known bypasses, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
