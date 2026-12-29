# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 14:56 — 1 diff lines
- items: 26 (supported 0), FP rules 4, chains 1, state researching
- still missing: supported_items

```diff
(initial generation, 2026-12-05)
```

## 2026-12-05 16:22 — 120 diff lines
- items: 26 (supported 26), FP rules 6, chains 1, state mature

```diff
--- winrm@current
+++ winrm@new
@@ -15,13 +15,115 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 26 items, 0 supported, 4 FP rules, 1 chains
-> maturity: **researching** — missing: supported_items
+> evidence: 26 items, 26 supported, 6 FP rules, 1 chains
+> maturity: **mature**
 
 PowerShell remoting authenticates over WinRM and commonly runs as the target's local context, so it is both a movement and a privilege mechanism.
 
 **Also called:** winrm, wsman, powershell remoting, powershell remote, invoke command, constrained endpoint
 
+
+## Prerequisites (do not start without these)
+
+- A valid domain credential is not sufficient for WinRM remote execution; by default the principal must be a member of the target's Administrators group, and a local administrator credential is only useful where the same account exists on the target.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The WinRM access finding fails when the credential authenticates but the principal is not in the target's Administrators group, or when the local administrator account does not exist on the destination with the same password.
+  - Sources: <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
+
+## Techniques (what to change)
+
+- A WSMan listener is a complete authenticated remote-execution channel, so a stolen domain credential is consumed by creating a PowerShell Remoting session on the next host rather than by exploiting anything on that host.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the target has no WSMan listener, or the account is not in the local Administrators group and no JEA or group-delegated remoting is configured, CreateShell fails with an authorization error and there is no execution channel, however valid the credential is.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://www.microsoft.com/en-us/security/blog/2023/07/06/the-five-day-job-a-blackbyte-ransomware-intrusion-case-study/>
+- Adversaries use valid accounts over Windows Remote Management to move laterally, so credential validity and account membership decide the WinRM exposure independently of any service vulnerability.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when both accounts are denied identically and the session results match the unauthenticated control, so valid account membership does not open the WinRM channel The distinguishing check is the session result for the member account versus the session result for the non-member account on the same host and probe If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
+- From a system that has already local administrator access and these privileges are shared with the target system the PowerShell Invoke-Command can be used for command execution over the WinRM service.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“From a system that has already local administrator access and these privileges a”) does not occur under a test that isolates that control.
+  - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
+- In a red team scenario if local administrator access has been achieved then these credentials can be used for lateral movement inside the network if  WinRM is used for management of servers.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“In a red team scenario if local administrator access has been achieved then thes”) does not occur under a test that isolates that control.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
+- Post exploitation commands can be executed on the host that has been compromised through the WinRM service.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Post exploitation commands can be executed on the host that has been compromised”) does not occur under a test that isolates that control.
+  - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
+- WinRM establishes a SOAP-over-HTTP session to a remote computer that runs commands as the authenticated user, so an exposed WinRM listener is a remote execution surface rather than only a management interface.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the WinRM listener is disabled, or requires HTTPS with certificate-based authentication and is restricted to an explicit TrustedHosts list that excludes untrusted hosts, then remote command execution over WinRM is not reachable.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
+- WinRM stands for Windows Remote Management and is a service that allows administrators to perform management tasks on systems remotely.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“WinRM stands for Windows Remote Management and is a service that allows administ”) does not occur under a test that isolates that control.
+  - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
+- Windows Remote Management is an authenticated remote interaction channel built on the WS-Management protocol, so a valid account with remote execution rights over WinRM gets command execution on the remote host without any additional exploit.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the authenticated probe returns no command output and the response matches the unauthenticated baseline, so the test account has no WinRM execution channel The distinguishing check is the command output for the authenticated account versus the response for the unauthenticated baseline probe If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
+
+## Tests
+
+- A WinRM exposure is proven only when an authenticated session executes a command and returns its output, rather than when a TCP listener on the WinRM port merely accepts connections.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the authenticated command returns nothing and the output matches the banner-only control port, so the listener is not a usable WinRM session The distinguishing check is the command output from the authenticated WinRM session versus the output of the banner-only control port If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
+- A WinRM test verifies an open port 5985 is a usable WinRM session by probing the WinRM service response and comparing it against a banner-only baseline.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a live WinRM service from a port that only looks like WinRM.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security>
+- An open TCP 5985 or 5986 listener is not a WinRM finding; proof requires a WSMan session that executes a command as the authenticated user and returns target-specific output.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The WinRM finding fails when the client only opened TCP 5985/5986 or received a protocol banner, and no authenticated WSMan session executed a command on the target.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
+- PowerShell Remoting enabled by default on Windows Server shows WinRM exposure from the default configuration, because the service accepts remote commands without additional enablement.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a default server refuses remote PowerShell commands the same as a disabled host, so remoting is not enabled by default there. The distinguishing check is the remote command result on the default server versus the disabled baseline.
+  - Sources: <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
+- WinRM over HTTP on port 5985 that accepts Kerberos, NTLM or Basic authentication proves remote management exposure when an authenticated session executes a command remotely.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when 5985 refuses connections or rejects all credentials with no remote command execution, so WinRM is not exposed there. The distinguishing check is the command result over 5985 versus the closed-port baseline.
+  - Sources: <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
+
+## Validation bar (how to prove it)
+
+- WinRM can be invoked from the winrm command line tool and from PowerShell, so both paths must be tested before a host is called free of WinRM execution.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when both invocation paths return no output and match the service-stopped control, so neither the command line tool nor PowerShell reaches a WinRM session The distinguishing check is the command output via PowerShell WinRM cmdlets versus the command output via the winrm command line interface for the same probe command If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
+
+## False-positive rules (when to reject it)
+
+- An open TCP 5985 listener is the PowerShell remoting default, not a WinRM exposure; the finding needs a working remote session.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Would be wrong where the listener accepts anonymous or unencrypted Basic authentication, because then no credentials are needed at all.
+  - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
+- WinRM over HTTP is not a cleartext-credential finding, because the session is encrypted after initial authentication.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Would be wrong for a pre-authentication handler or a third-party module that logs or proxies the Basic header itself.
+  - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
+
+## Evidence requirements
+
+- A convincing observation for this class is: Note that WinRM encrypts traffic after initial authentication regardless of HTTP or HTTPS, so the observable is the listener exchange, not cleartext commands.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (winrm.technique.winrm_remoting_is_the_lateral_execution_channel) states the full boundary.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://www.microsoft.com/en-us/security/blog/2023/07/06/the-five-day-job-a-blackbyte-ransomware-intrusion-case-study/>
+
+## Variants
+
+- A WinRM variant accesses WMI over WinRM, so the same authenticated WinRM session that executes commands can also reach WMI functions on the remote system.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the remote WMI call is denied and matches the baseline denial, showing WinRM does not grant WMI access to that account.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
+- A WinRM variant interacts with remote systems using Windows Remote Management with Valid Accounts, so an authenticated WinRM session can perform actions as the logged-on user on the remote host.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the low-privilege WinRM session cannot execute commands and matches the denial baseline, showing WinRM enforces privilege.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
+- A WinRM variant lets adversaries exploit Windows Remote Management for lateral movement by executing commands remotely, because WinRM accepts remote command execution over the management service.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when remote execution fails and the result matches the unauthorized control, so WinRM did not execute remotely. The distinguishing check is the remote output versus the baseline.
+  - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.elastic.co/guide/en/security/current/prebuilt-rule-8-19-34-incoming-execution-via-winrm-remote-shell.html>
+- A WinRM variant over HTTPS on 5986 exposes the same remote management service with encrypted transport, because the endpoint accepts SOAP over 5986 with the same authentication methods.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when 5986 is closed or challenges differently with no SOAP endpoint, so the HTTPS variant is not present. The distinguishing check is the 5986 response versus the 5985 baseline.
+  - Sources: <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
+- Disabling or removing the WinRM service is the control that removes this lateral movement path, so a host with the service disabled is not exposed even if the account credentials are known.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the authenticated probe still executes after the service is disabled and returns output identical to the baseline, so the service state does not control the channel The distinguishing check is the authenticated command output after service disablement versus the authenticated command output in the enabled baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
+- Local administrator credentials reused over WinRM create a lateral movement variant where a compromised host moves to management targets, because WinRM accepts the same credentials remotely to manage servers.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a valid local administrator credential cannot manage a WinRM target and the result matches the invalid-credential baseline, so no lateral movement occurred. The distinguishing check is the management result with the valid credential versus the invalid baseline.
+  - Sources: <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
+- Restricting WinRM to separate accounts and permissions in locked-down enclaves confines remote execution to those enclaves, so credentials outside the enclave do not reach WinRM on hosts inside it.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the outside-enclave account authenticates and executes identically to the enclave account, so account scoping does not confine WinRM access The distinguishing check is the authentication result for the outside-enclave account versus the authentication result for the enclave-scoped account on the same host If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
+
+## Defence bypasses
+
+- A local administrator credential from the source host can be reused for WinRM only when the same local account and password exist on the target; a domain credential is not required, but unique local administrator passwords break the hop.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The reuse finding fails when the destination has a different local administrator password, when the account does not exist on the destination, or when the authentication succeeds only with a domain credential rather than the reused local account.
+  - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
 
 ## Rejected before you report
 
```
