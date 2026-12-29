# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 30 (supported 19), FP rules 5, chains 2, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-05 22:03 — 137 diff lines
- items: 5 (supported 5), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- lateral_movement@current
+++ lateral_movement@new
@@ -15,117 +15,31 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-284 · OWASP —
-> evidence: 30 items, 19 supported, 5 FP rules, 2 chains
-> maturity: **mature**
+> evidence: 5 items, 5 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
 Movement is a choice among protocols available between two hosts, so the choice depends on what is reachable and what each protocol authenticates.
 
 **Also called:** lateral movement, move laterally, pivot, pivoting, east west movement, internal movement
 
 
-## Prerequisites (do not start without these)
-
-- Lateral movement is only demonstrable when one host is already under control with valid credentials and a reachable second host exists, so observed host-to-host reachability alone is not movement.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the source-to-destination authentication in question is attributable to a scheduled task, a management agent, or an interactive logon by the account's own owner with no replayed credential, then the movement hypothesis for that pair is invalidated and the class should not be raised for it.
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
-
 ## Techniques (what to change)
 
-- 19.4% of AWS EC2 instances are overprivileged, 12.2% of third-party integrations can take over the whole account (Datadog 2025); Google (2025) finds overprivileged service accounts driving lateral movement. DIGEST's permissive-profile FP rule does not quantify this.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** Every identity is scoped to least-privilege and a compromised low-privilege token cannot list/read resources outside its scope in a test.
-  - Sources: <https://services.google.com/fh/files/misc/threat_horizons_report_h1_2025.pdf> · <https://www.datadoghq.com/state-of-cloud-security/>
-- Lateral movement is a selection among the remote access protocols actually reachable between two hosts, so the movement choice is determined by reachability and each protocol's authentication model rather than by attacker preference.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If no remote access protocol is reachable between the credentialed host and any other host in scope, then there is no lateral movement surface and credential reuse cannot extend beyond the current session.
-  - Sources: <https://attack.mitre.org/techniques/T1021/> · <https://www.rfc-editor.org/rfc/rfc4251.html>
-- Once a relay is confirmed by the attacker server's default Impacket NTLM challenge, the lateral-movement step is a session against the target's C$ or ADMIN$ share, dumping LSA secrets from Remote Registry including the computer account password.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The relay server shows no default challenge or GUID and no relayed session is established, meaning the coerced Type-3 was dropped by the server and no credential was reusable, so no lateral movement occurred.
-  - Sources: <https://www.proofpoint.com/us/blog/threat-insight/ta577s-unusual-attack-chain-leads-ntlm-data-theft> · <https://www.helpnetsecurity.com/2025/07/04/ntlm-relay-attacks/>
-
-## Tests
-
-- A lateral movement test using Windows Remote Management with valid accounts is proven when the caller interacts with a remote system over WinRM and executes a command there, because WinRM accepts the valid account for remote interaction.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the valid account cannot interact with the second host and the result matches the invalid-account control, so WinRM did not move laterally. The distinguishing check is the second-host output versus the invalid control.
-  - Sources: <https://attack.mitre.org/tactics/TA0008/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
-- An exposed RDP port is not lateral movement; RDP/RDS expands access only when the service is enabled and allows access to accounts with known credentials, so the finding requires an authenticated remote session or action.  _(merged 1 duplicate row(s))_
-  - **Disproof:** RDP is a normal administrative and remote-work service. An open 3389 port, a certificate, or a logon screen is not evidence of unauthorized movement; the authenticated session and the credential provenance are the finding.
-  - Sources: <https://attack.mitre.org/techniques/T1021/001/> · <https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/welcome-to-rds>
-- An open WinRM port is not lateral movement; WinRM is a protocol for interacting with a remote system, and the finding requires an authenticated operation that runs a command, modifies the registry, or changes a service on the destination.  _(merged 1 duplicate row(s))_
-  - **Disproof:** WinRM is a standard Windows management service. A listener on 5985 is common in managed fleets and is not, by itself, evidence of compromise. The operation and its principal must be tied to the engagement and outside the destination baseline.
-  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://redcanary.com/threat-detection-report/techniques/windows-management-instrumentation/>
-- Lateral movement is proven by a successful action on a second host using credentials obtained in the engagement, not by the protocol used; SSH, RDP, SMB, WMI, and WinRM are interchangeable carriers once reachability and credentials exist.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The movement finding fails when the supposed destination action used a pre-existing tester account with no engagement-derived credential, when the action ran only on the original host, or when the destination was never reached and only a protocol banner was observed.
-  - Sources: <https://attack.mitre.org/techniques/T1021/> · <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://redcanary.com/threat-detection-report/techniques/windows-management-instrumentation/>
-- PsExec as a very old and noisy lateral movement technique proves movement when a remote shell is created, because the tool leaves known artefacts on the target.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when PsExec fails to create a remote shell and the artefact check matches the baseline with no attempt, so no movement occurred. The distinguishing check is the remote shell result with PsExec versus the baseline.
-  - Sources: <https://attack.mitre.org/tactics/TA0008/> · <https://www.ired.team/offensive-security/lateral-movement/lateral-movement-with-psexec.md>
-- PsExec-style SMB lateral movement is demonstrated by remote process execution on the destination, not by an SMB session or a share mount; PsExec executes processes on other systems over an authenticated SMB/RPC path.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A benign backup, software deployment, or administrative script can create an SMB session and a remote service. Reject the finding unless the remote execution used credentials obtained in the engagement and the action is outside the destination's normal administrative baseline.
-  - Sources: <https://attack.mitre.org/techniques/T1021/002/> · <https://learn.microsoft.com/en-us/sysinternals/downloads/psexec>
-- WMI lateral movement is demonstrated by remote WMI execution on the destination, not by the presence of the WMI service; WMI is both a local and remote management interface, so remote use is a legitimate administrative pattern as well as an adversary technique.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Management tools and endpoint agents routinely use remote WMI. A wmiprvse.exe process or a port 135 or 5985 connection is not a finding without a state-changing operation tied to the engagement.
-  - Sources: <https://attack.mitre.org/techniques/T1047/> · <https://redcanary.com/threat-detection-report/techniques/windows-management-instrumentation/>
-
-## Validation bar (how to prove it)
-
-- Lateral movement that requires exploring the network to find the target then pivoting through systems proves movement when the path to the target only succeeds after pivoting.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the target is reachable directly without pivoting and the result matches the baseline, so no lateral movement was required. The distinguishing check is the target reachability without versus with the pivot.
-  - Sources: <https://attack.mitre.org/tactics/TA0008/> · <https://www.ired.team/offensive-security/lateral-movement/lateral-movement-with-psexec.md>
-
-## Evidence requirements
-
-- A convincing observation for this class is: The observable that triggers this false positive is remote code execution on a target host achieved with valid domain or local credentials over SMB, WMI, WinRM, or RDP, filed as lateral movement.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (lateral_movement.fp_rule.remote_admin_session_is_expected_er_activity) states the full boundary.
-  - Sources: <https://attack.mitre.org/techniques/T1021/> · <https://redcanary.com/threat-detection-report/techniques/windows-management-instrumentation/> · <https://www.ired.team/offensive-security/lateral-movement/lateral-movement-with-psexec.md>
-
-## Variants
-
-- A lateral movement variant pivots with WMI remote execution and runs a process on the next host as the account.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.
-  - Sources: <https://attack.mitre.org/techniques/T1021/> · <https://learn.microsoft.com/en-us/sysinternals/downloads/psexec>
-- A lateral movement variant pivots with WinRM remote execution and runs a command on the next host as the account.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.
-  - Sources: <https://attack.mitre.org/techniques/T1021/> · <https://learn.microsoft.com/en-us/sysinternals/downloads/psexec>
-- A lateral movement variant pivots with an authenticated RDP session and opens a desktop on the next host as the account.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.
-  - Sources: <https://attack.mitre.org/techniques/T1021/> · <https://learn.microsoft.com/en-us/sysinternals/downloads/psexec>
-- A lateral movement variant pivots with psexec over an admin share and executes a process on the next host as the account.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.
-  - Sources: <https://attack.mitre.org/techniques/T1021/> · <https://learn.microsoft.com/en-us/sysinternals/downloads/psexec>
-- A lateral movement variant reuses a captured hash to pivot as the account without the password.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.
-  - Sources: <https://attack.mitre.org/techniques/T1021/> · <https://learn.microsoft.com/en-us/sysinternals/downloads/psexec>
-
-## Chaining opportunities
-
-- The NT hash of a machine account is a first-class reusable credential, so a compromised workstation yields lateral movement to whatever the machine account is a member of without ever recovering a user password.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if machine accounts are not members of any privileged group and network logons are enforced to reject their hashes, or if the host was not compromised to the point where its hash was readable.
-  - Sources: <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/pass-the-hash-with-machine-accounts.md> · <https://www.zscaler.com/blogs/product-insights/active-directory-kerberoasting-deception-detection>
-
-## Rejected before you report
-
-- **Lateral movement to a privileged host: a domain admin session was present on a machine my foothold account could reach**
-  - Killed by: the session was the account owner operating their own account interactively from their normal station; real operators likewise reuse long-lived legitimate tickets to gain legitimate access rather than minting new authentications
-  - Rule: an existing privileged session on a reachable host is a lookalike; it becomes evidence only when the ticket was extracted or replayed from another host rather than issued interactively to its owner
-- **A remote logon to an administrative share on a peer host is evidence of lateral movement.**
-  - Killed by: The logon used valid domain credentials in the approved remote administration tooling and the identical pattern recurs across many source hosts on a scheduled cycle, so it is the sanctioned access path rather than a pivot; no credential was reused from memory or dump.
-  - Rule: A remote administrative session carrying valid credentials in the sanctioned tool is expected ER activity, not lateral movement. Lateral movement requires either a credential the session could not legitimately hold, or a protocol path outside the approved administration profile.
-- **A host reachable from another host proves lateral movement is possible**
-  - Killed by: the authentication from the first host was rejected and the second host required its own credentials, so no movement occurred
-  - Rule: host reachability is not movement; require an authentication from one host to succeed on another before reporting lateral movement
-- **Shared credentials on two hosts prove lateral movement will occur**
-  - Killed by: the shared credential was rejected on the second host, so the credential's presence did not enable movement
-  - Rule: shared credential material is not movement until it actually authenticates on the target host; test the login
-- **A remote logon that authenticates with valid domain or local credentials over SMB, WMI, WinRM, or RDP is expected ER and administration activity; do not file remote code execution as a finding unless the credentials were obtained in the same engagement, since the technique and the artefact are identical whether the operator is an attacker or a responder.**
-  - Killed by: The same session is preceded in the same engagement by credential-dumping or credential-access telemetry for that account, or the authenticating account is not one assigned to the source host's operators, which establishes that the credential was obtained by the test rather than issued to the tester.
-  - Rule: A remote logon that authenticates with valid domain or local credentials over SMB, WMI, WinRM, or RDP is expected ER and administration activity; do not file remote code execution as a finding unless the credentials were obtained in the same engagement, since the technique and the artefact are identical whether the operator is an attacker or a responder.
-
-## Chains to
-
-- `exposed_services` (2 shared chain(s))
-- `smb` (1 shared chain(s))
-- `internal_recon` (1 shared chain(s))
-- `info_disclosure` (1 shared chain(s))
-- `ad_enumeration` (1 shared chain(s))
+- Lateral movement via COM/DCOM: MMC20.Application, ShellWindows, Excel.Application for remote code execution  _(merged 1 duplicate row(s))_
... (truncated)
```

## 2026-12-06 00:39 — 40 diff lines
- items: 11 (supported 10), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- lateral_movement@current
+++ lateral_movement@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-284 · OWASP —
-> evidence: 5 items, 5 supported, 0 FP rules, 0 chains
+> evidence: 11 items, 10 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: items, fp_rules, chain, skill
 
 Movement is a choice among protocols available between two hosts, so the choice depends on what is reachable and what each protocol authenticates.
@@ -25,6 +25,9 @@
 
 ## Techniques (what to change)
 
+- DCOM-Based Lateral Movement (MMC20, ShellWindows, Excel)  _(merged 1 duplicate row(s))_
+  - **Disproof:** Network segmentation enforced, east-west traffic monitored, jump hosts required, privileged access workstations
+  - Sources: <https://enigma0x3.net/2017/01/05/lateral-movement-using-dcom/> · <https://github.com/rdrn/sharpcom> · <local://tool_output>
 - Lateral movement via COM/DCOM: MMC20.Application, ShellWindows, Excel.Application for remote code execution  _(merged 1 duplicate row(s))_
   - **Disproof:** Disable DCOM (DcomCNfg), restrict COM activation permissions, firewall RPC, monitor Event 4624 logon type 3 + 4688 (mmc.exe, excel.exe from network)
   - Sources: <https://github.com/SecureAuthCorp/impacket/blob/master/examples/dcomexec.py> · <https://learn.microsoft.com/en-us/office/vba/api/excel.application> · <https://learn.microsoft.com/en-us/previous-versions/windows/desktop/legacy/ms287386(v=vs.85)>
@@ -40,6 +43,18 @@
 - Lateral movement via WinRM PowerShell remoting: WS-Management for remote shell  _(merged 1 duplicate row(s))_
   - **Disproof:** Disable WinRM (Disable-PSRemoting), restrict to Kerberos only, HTTPS with cert, firewall 5985/5986, monitor Event 4624 logon type 3 + 4688 (powershell host)
   - Sources: <https://github.com/Hackplayers/evil-winrm> · <https://github.com/byt3bl33d3r/CrackMapExec> · <https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/enable-psremoting>
+- Pass-the-Hash (PtH) - NTLM Hash Reuse  _(merged 1 duplicate row(s))_
+  - **Disproof:** Network segmentation enforced, east-west traffic monitored, jump hosts required, privileged access workstations
+  - Sources: <https://github.com/byt3bl33d3r/CrackMapExec> · <https://github.com/gentilkiwi/mimikatz> · <local://tool_output>
+- SMB-Based Lateral Movement (PsExec, SMBExec, atexec)  _(merged 1 duplicate row(s))_
+  - **Disproof:** Network segmentation enforced, east-west traffic monitored, jump hosts required, privileged access workstations
+  - Sources: <https://github.com/byt3bl33d3r/CrackMapExec> · <https://github.com/secureauthcorp/impacket> · <local://tool_output>
+- WMI-Based Lateral Movement (wmiexec, WMIC, PowerShell)  _(merged 1 duplicate row(s))_
+  - **Disproof:** Network segmentation enforced, east-west traffic monitored, jump hosts required, privileged access workstations
+  - Sources: <https://github.com/secureauthcorp/impacket> · <https://posts.specterops.io/lateral-movement-wmi-11b0c2b5e5e8> · <local://tool_output>
+- WinRM-Based Lateral Movement (evil-winrm, Enter-PSSession)  _(merged 1 duplicate row(s))_
+  - **Disproof:** Network segmentation enforced, east-west traffic monitored, jump hosts required, privileged access workstations
+  - Sources: <https://github.com/Hackplayers/evil-winrm> · <https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/enter-pssession> · <local://tool_output>
 
 
 ## Hunt procedure
```

## 2026-12-06 03:24 — 44 diff lines
- items: 11 (supported 11), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- lateral_movement@current
+++ lateral_movement@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-284 · OWASP —
-> evidence: 11 items, 10 supported, 0 FP rules, 0 chains
+> evidence: 11 items, 11 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: items, fp_rules, chain, skill
 
 Movement is a choice among protocols available between two hosts, so the choice depends on what is reachable and what each protocol authenticates.
@@ -27,7 +27,7 @@
 
 - DCOM-Based Lateral Movement (MMC20, ShellWindows, Excel)  _(merged 1 duplicate row(s))_
   - **Disproof:** Network segmentation enforced, east-west traffic monitored, jump hosts required, privileged access workstations
-  - Sources: <https://enigma0x3.net/2017/01/05/lateral-movement-using-dcom/> · <https://github.com/rdrn/sharpcom> · <local://tool_output>
+  - Sources: <https://enigma0x3.net/2017/01/05/lateral-movement-using-dcom/> · <https://github.com/rdrn/sharpcom> · <local://enigma0x3-dcom>
 - Lateral movement via COM/DCOM: MMC20.Application, ShellWindows, Excel.Application for remote code execution  _(merged 1 duplicate row(s))_
   - **Disproof:** Disable DCOM (DcomCNfg), restrict COM activation permissions, firewall RPC, monitor Event 4624 logon type 3 + 4688 (mmc.exe, excel.exe from network)
   - Sources: <https://github.com/SecureAuthCorp/impacket/blob/master/examples/dcomexec.py> · <https://learn.microsoft.com/en-us/office/vba/api/excel.application> · <https://learn.microsoft.com/en-us/previous-versions/windows/desktop/legacy/ms287386(v=vs.85)>
@@ -45,16 +45,19 @@
   - Sources: <https://github.com/Hackplayers/evil-winrm> · <https://github.com/byt3bl33d3r/CrackMapExec> · <https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/enable-psremoting>
 - Pass-the-Hash (PtH) - NTLM Hash Reuse  _(merged 1 duplicate row(s))_
   - **Disproof:** Network segmentation enforced, east-west traffic monitored, jump hosts required, privileged access workstations
-  - Sources: <https://github.com/byt3bl33d3r/CrackMapExec> · <https://github.com/gentilkiwi/mimikatz> · <local://tool_output>
+  - Sources: <https://github.com/byt3bl33d3r/CrackMapExec> · <https://github.com/gentilkiwi/mimikatz> · <local://crackmapexec-github>
+- Pass-the-Ticket (PtT) - Kerberos Ticket Reuse  _(merged 1 duplicate row(s))_
+  - **Disproof:** Network segmentation enforced, east-west traffic monitored, jump hosts required, privileged access workstations
+  - Sources: <https://adsecurity.org/?p=1640> · <https://github.com/GhostPack/Rubeus> · <local://adsecurity-golden-silver>
 - SMB-Based Lateral Movement (PsExec, SMBExec, atexec)  _(merged 1 duplicate row(s))_
   - **Disproof:** Network segmentation enforced, east-west traffic monitored, jump hosts required, privileged access workstations
-  - Sources: <https://github.com/byt3bl33d3r/CrackMapExec> · <https://github.com/secureauthcorp/impacket> · <local://tool_output>
+  - Sources: <https://github.com/byt3bl33d3r/CrackMapExec> · <https://github.com/secureauthcorp/impacket> · <local://crackmapexec-smb-exec>
 - WMI-Based Lateral Movement (wmiexec, WMIC, PowerShell)  _(merged 1 duplicate row(s))_
   - **Disproof:** Network segmentation enforced, east-west traffic monitored, jump hosts required, privileged access workstations
-  - Sources: <https://github.com/secureauthcorp/impacket> · <https://posts.specterops.io/lateral-movement-wmi-11b0c2b5e5e8> · <local://tool_output>
+  - Sources: <https://github.com/secureauthcorp/impacket> · <https://posts.specterops.io/lateral-movement-wmi-11b0c2b5e5e8> · <local://impacket-wmiexec>
 - WinRM-Based Lateral Movement (evil-winrm, Enter-PSSession)  _(merged 1 duplicate row(s))_
   - **Disproof:** Network segmentation enforced, east-west traffic monitored, jump hosts required, privileged access workstations
-  - Sources: <https://github.com/Hackplayers/evil-winrm> · <https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/enter-pssession> · <local://tool_output>
+  - Sources: <https://github.com/Hackplayers/evil-winrm> · <https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/enter-pssession> · <local://evil-winrm-github>
 
 
 ## Hunt procedure
```

## 2026-12-06 09:45 — 18 diff lines
- items: 11 (supported 11), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- lateral_movement@current
+++ lateral_movement@new
@@ -51,13 +51,13 @@
   - Sources: <https://adsecurity.org/?p=1640> · <https://github.com/GhostPack/Rubeus> · <local://adsecurity-golden-silver>
 - SMB-Based Lateral Movement (PsExec, SMBExec, atexec)  _(merged 1 duplicate row(s))_
   - **Disproof:** Network segmentation enforced, east-west traffic monitored, jump hosts required, privileged access workstations
-  - Sources: <https://github.com/byt3bl33d3r/CrackMapExec> · <https://github.com/secureauthcorp/impacket> · <local://crackmapexec-smb-exec>
+  - Sources: <https://github.com/byt3bl33d3r/CrackMapExec> · <https://github.com/secureauthcorp/impacket> · <local://atexec-task-scheduler>
 - WMI-Based Lateral Movement (wmiexec, WMIC, PowerShell)  _(merged 1 duplicate row(s))_
   - **Disproof:** Network segmentation enforced, east-west traffic monitored, jump hosts required, privileged access workstations
   - Sources: <https://github.com/secureauthcorp/impacket> · <https://posts.specterops.io/lateral-movement-wmi-11b0c2b5e5e8> · <local://impacket-wmiexec>
 - WinRM-Based Lateral Movement (evil-winrm, Enter-PSSession)  _(merged 1 duplicate row(s))_
   - **Disproof:** Network segmentation enforced, east-west traffic monitored, jump hosts required, privileged access workstations
-  - Sources: <https://github.com/Hackplayers/evil-winrm> · <https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/enter-pssession> · <local://evil-winrm-github>
+  - Sources: <https://github.com/Hackplayers/evil-winrm> · <https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/enter-pssession> · <local://enter-pssession>
 
 
 ## Hunt procedure
```
