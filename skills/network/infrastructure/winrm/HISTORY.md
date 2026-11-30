# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-10-02 15:57 — 1 diff lines
- items: 15 (supported 15), FP rules 2, chains 1, state mature

```diff
(initial generation, 2026-10-02)
```

## 2026-10-02 16:07 — 8 diff lines
- items: 15 (supported 15), FP rules 2, chains 1, state mature

```diff
--- winrm@current
+++ winrm@new
@@ -70,4 +70,4 @@
   - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
 
 ---
-Full class document: `domains/network/infrastructure/winrm/EVIDENCE.md` · retrieve more with `python -m wks.cli search "<query>" --class-id winrm`
+Full class document: `domains/network/infrastructure/winrm/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id winrm`
```

## 2026-10-02 19:37 — 59 diff lines
- items: 13 (supported 4), FP rules 2, chains 1, state mature

```diff
--- winrm@current
+++ winrm@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 15 items, 15 supported, 2 FP rules, 1 chains
+> evidence: 13 items, 4 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 PowerShell remoting authenticates over WinRM and commonly runs as the target's local context, so it is both a movement and a privilege mechanism.
@@ -20,38 +20,32 @@
 
 ## Techniques (what to change)
 
-- In a red team scenario if local administrator access has been achieved then these credentials can be used for lateral movement inside the network if  WinRM is used for management of servers.
+- In a red team scenario if local administrator access has been achieved then these credentials can be used for lateral movement inside the network if  WinRM is used for management of servers. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In a red team scenario if local administrator access has been achieved then these credenti".
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
-- In a red team scenario if local administrator access has been achieved then these credentials can be used for lateral movement inside the network if  WinRM is used for management of servers.
+- In a red team scenario if local administrator access has been achieved then these credentials can be used for lateral movement inside the network if  WinRM is used for management of servers. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In a red team scenario if local administrator access has been achieved then these credenti".
   - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
-- Post exploitation commands can be executed on the host that has been compromised through the WinRM service.
+- Post exploitation commands can be executed on the host that has been compromised through the WinRM service. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Post exploitation commands can be executed on the host that has been compromised through t".
   - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
-- Post exploitation commands can be executed on the host that has been compromised through the WinRM service.
+- Post exploitation commands can be executed on the host that has been compromised through the WinRM service. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Post exploitation commands can be executed on the host that has been compromised through t".
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
-- From a system that has already local administrator access and these privileges are shared with the target system the PowerShell Invoke-Command can be used for command execution over the WinRM service.
+- From a system that has already local administrator access and these privileges are shared with the target system the PowerShell Invoke-Command can be used for command execution over the WinRM service. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "From a system that has already local administrator access and these privileges are shared ".
   - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
-- From a system that has already local administrator access and these privileges are shared with the target system the PowerShell Invoke-Command can be used for command execution over the WinRM service.
+- From a system that has already local administrator access and these privileges are shared with the target system the PowerShell Invoke-Command can be used for command execution over the WinRM service. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "From a system that has already local administrator access and these privileges are shared ".
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
-- WinRM stands for Windows Remote Management and is a service that allows administrators to perform management tasks on systems remotely.
+- WinRM stands for Windows Remote Management and is a service that allows administrators to perform management tasks on systems remotely. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "WinRM stands for Windows Remote Management and is a service that allows administrators to ".
   - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
-- WinRM stands for Windows Remote Management and is a service that allows administrators to perform management tasks on systems remotely.
+- WinRM stands for Windows Remote Management and is a service that allows administrators to perform management tasks on systems remotely. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "WinRM stands for Windows Remote Management and is a service that allows administrators to ".
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
-- WinRM stands for Windows Remote Management and is a service that allows administrators to perform management tasks on systems remotely.
+- WinRM stands for Windows Remote Management and is a service that allows administrators to perform management tasks on systems remotely. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "WinRM stands for Windows Remote Management and is a service that allows administrators to ".
-  - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
-- Upon exploitation the module will attempt to modify the PowerShell execution policy to allow execution of unsigned scripts.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Upon exploitation the module will attempt to modify the PowerShell execution policy to all".
-  - Sources: <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
-- Upon exploitation the module will attempt to modify the PowerShell execution policy to allow execution of unsigned scripts.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Upon exploitation the module will attempt to modify the PowerShell execution policy to all".
   - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
 - A WSMan listener is a complete authenticated remote-execution channel, so a stolen domain credential is consumed by creating a PowerShell Remoting session on the next host rather than by exploiting anything on that host.
   - **Disproof:** If the target has no WSMan listener, or the account is not in the local Administrators group and no JEA or group-delegated remoting is configured, CreateShell fails with an authorization error and there is no execution channel, however valid the credential is.
```

## 2026-10-03 01:46 — 23 diff lines
- items: 14 (supported 5), FP rules 2, chains 1, state mature

```diff
--- winrm@current
+++ winrm@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 13 items, 4 supported, 2 FP rules, 1 chains
+> evidence: 14 items, 5 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 PowerShell remoting authenticates over WinRM and commonly runs as the target's local context, so it is both a movement and a privilege mechanism.
@@ -63,5 +63,11 @@
   - **Disproof:** Would be wrong where the listener accepts anonymous or unencrypted Basic authentication, because then no credentials are needed at all.
   - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
 
+## Evidence requirements
+
+- A convincing observation for this class is: Note that WinRM encrypts traffic after initial authentication regardless of HTTP or HTTPS, so the observable is the listener exchange, not cleartext commands.
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (winrm.technique.winrm_remoting_is_the_lateral_execution_channel) states the full boundary.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://www.microsoft.com/en-us/security/blog/2023/07/06/the-five-day-job-a-blackbyte-ransomware-intrusion-case-study/>
+
 ---
 Full class document: `domains/network/infrastructure/winrm/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id winrm`
```

## 2026-10-04 00:43 — 90 diff lines
- items: 14 (supported 5), FP rules 2, chains 1, state mature

```diff
--- winrm@current
+++ winrm@new
@@ -20,54 +20,54 @@
 
 ## Techniques (what to change)
 
-- In a red team scenario if local administrator access has been achieved then these credentials can be used for lateral movement inside the network if  WinRM is used for management of servers. _(unverified)_
+- A WSMan listener is a complete authenticated remote-execution channel, so a stolen domain credential is consumed by creating a PowerShell Remoting session on the next host rather than by exploiting anything on that host.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the target has no WSMan listener, or the account is not in the local Administrators group and no JEA or group-delegated remoting is configured, CreateShell fails with an authorization error and there is no execution channel, however valid the credential is.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://www.microsoft.com/en-us/security/blog/2023/07/06/the-five-day-job-a-blackbyte-ransomware-intrusion-case-study/>
+- From a system that has already local administrator access and these privileges are shared with the target system the PowerShell Invoke-Command can be used for command execution over the WinRM service.  _(merged 2 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "From a system that has already local administrator access and these privileges are shared ".
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
+- In a red team scenario if local administrator access has been achieved then these credentials can be used for lateral movement inside the network if  WinRM is used for management of servers.  _(merged 2 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In a red team scenario if local administrator access has been achieved then these credenti".
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
-- In a red team scenario if local administrator access has been achieved then these credentials can be used for lateral movement inside the network if  WinRM is used for management of servers. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In a red team scenario if local administrator access has been achieved then these credenti".
-  - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
-- Post exploitation commands can be executed on the host that has been compromised through the WinRM service. _(unverified)_
+- Post exploitation commands can be executed on the host that has been compromised through the WinRM service.  _(merged 2 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Post exploitation commands can be executed on the host that has been compromised through t".
-  - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
-- Post exploitation commands can be executed on the host that has been compromised through the WinRM service. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Post exploitation commands can be executed on the host that has been compromised through t".
-  - Sources: <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
-- From a system that has already local administrator access and these privileges are shared with the target system the PowerShell Invoke-Command can be used for command execution over the WinRM service. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "From a system that has already local administrator access and these privileges are shared ".
-  - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
-- From a system that has already local administrator access and these privileges are shared with the target system the PowerShell Invoke-Command can be used for command execution over the WinRM service. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "From a system that has already local administrator access and these privileges are shared ".
-  - Sources: <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
-- WinRM stands for Windows Remote Management and is a service that allows administrators to perform management tasks on systems remotely. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "WinRM stands for Windows Remote Management and is a service that allows administrators to ".
-  - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
-- WinRM stands for Windows Remote Management and is a service that allows administrators to perform management tasks on systems remotely. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "WinRM stands for Windows Remote Management and is a service that allows administrators to ".
-  - Sources: <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
-- WinRM stands for Windows Remote Management and is a service that allows administrators to perform management tasks on systems remotely. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "WinRM stands for Windows Remote Management and is a service that allows administrators to ".
-  - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
-- A WSMan listener is a complete authenticated remote-execution channel, so a stolen domain credential is consumed by creating a PowerShell Remoting session on the next host rather than by exploiting anything on that host.
-  - **Disproof:** If the target has no WSMan listener, or the account is not in the local Administrators group and no JEA or group-delegated remoting is configured, CreateShell fails with an authorization error and there is no execution channel, however valid the credential is.
-  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://www.microsoft.com/en-us/security/blog/2023/07/06/the-five-day-job-a-blackbyte-ransomware-intrusion-case-study/>
-- WinRM establishes a SOAP-over-HTTP session to a remote computer that runs commands as the authenticated user, so an exposed WinRM listener is a remote execution surface rather than only a management interface.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
+- WinRM establishes a SOAP-over-HTTP session to a remote computer that runs commands as the authenticated user, so an exposed WinRM listener is a remote execution surface rather than only a management interface.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the WinRM listener is disabled, or requires HTTPS with certificate-based authentication and is restricted to an explicit TrustedHosts list that excludes untrusted hosts, then remote command execution over WinRM is not reachable.
   - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
+- WinRM stands for Windows Remote Management and is a service that allows administrators to perform management tasks on systems remotely.  _(merged 3 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "WinRM stands for Windows Remote Management and is a service that allows administrators to ".
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
 
 ## False-positive rules (when to reject it)
 
-- WinRM over HTTP is not a cleartext-credential finding, because the session is encrypted after initial authentication.
+- An open TCP 5985 listener is the PowerShell remoting default, not a WinRM exposure; the finding needs a working remote session.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Would be wrong where the listener accepts anonymous or unencrypted Basic authentication, because then no credentials are needed at all.
+  - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
+- WinRM over HTTP is not a cleartext-credential finding, because the session is encrypted after initial authentication.  _(merged 1 duplicate row(s))_
   - **Disproof:** Would be wrong for a pre-authentication handler or a third-party module that logs or proxies the Basic header itself.
-  - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
-- An open TCP 5985 listener is the PowerShell remoting default, not a WinRM exposure; the finding needs a working remote session.
-  - **Disproof:** Would be wrong where the listener accepts anonymous or unencrypted Basic authentication, because then no credentials are needed at all.
   - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
 
 ## Evidence requirements
 
-- A convincing observation for this class is: Note that WinRM encrypts traffic after initial authentication regardless of HTTP or HTTPS, so the observable is the listener exchange, not cleartext commands.
+- A convincing observation for this class is: Note that WinRM encrypts traffic after initial authentication regardless of HTTP or HTTPS, so the observable is the listener exchange, not cleartext commands.  _(merged 1 duplicate row(s))_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (winrm.technique.winrm_remoting_is_the_lateral_execution_channel) states the full boundary.
   - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://www.microsoft.com/en-us/security/blog/2023/07/06/the-five-day-job-a-blackbyte-ransomware-intrusion-case-study/>
 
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
 Full class document: `domains/network/infrastructure/winrm/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id winrm`
```

## 2026-10-04 00:50 — 14 diff lines
- items: 14 (supported 5), FP rules 2, chains 1, state mature

```diff
--- winrm@current
+++ winrm@new
@@ -57,10 +57,7 @@
 
 ## Hunt procedure
 
-1. Enumerate the surface before probing: collect every endpoint, parameter and object id the class could plausibly sit on.
-2. Establish a CONTROLLED BASELINE first — one unauthenticated and one authenticated low-privilege request per candidate — and diff against the probe. A difference with no baseline proves nothing.
-3. Change exactly ONE variable per probe. Two changes produce a difference you cannot attribute.
-4. Record raw request and response pairs verbatim, including headers, before you interpret anything.
+1. Test whether plain HTTP is accepted and whether authentication can be negotiated without credentials.
 
 ### What counts as proof
 
```

## 2026-10-04 19:46 — 9 diff lines
- items: 14 (supported 5), FP rules 2, chains 1, state mature

```diff
--- winrm@current
+++ winrm@new
@@ -68,6 +68,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/network/infrastructure/winrm/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id winrm`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-04 21:29 — 40 diff lines
- items: 14 (supported 14), FP rules 2, chains 1, state mature

```diff
--- winrm@current
+++ winrm@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 14 items, 5 supported, 2 FP rules, 1 chains
+> evidence: 14 items, 14 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 PowerShell remoting authenticates over WinRM and commonly runs as the target's local context, so it is both a movement and a privilege mechanism.
@@ -23,20 +23,20 @@
 - A WSMan listener is a complete authenticated remote-execution channel, so a stolen domain credential is consumed by creating a PowerShell Remoting session on the next host rather than by exploiting anything on that host.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the target has no WSMan listener, or the account is not in the local Administrators group and no JEA or group-delegated remoting is configured, CreateShell fails with an authorization error and there is no execution channel, however valid the credential is.
   - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://www.microsoft.com/en-us/security/blog/2023/07/06/the-five-day-job-a-blackbyte-ransomware-intrusion-case-study/>
-- From a system that has already local administrator access and these privileges are shared with the target system the PowerShell Invoke-Command can be used for command execution over the WinRM service.  _(merged 2 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "From a system that has already local administrator access and these privileges are shared ".
+- From a system that has already local administrator access and these privileges are shared with the target system the PowerShell Invoke-Command can be used for command execution over the WinRM service.  _(merged 2 duplicate row(s))_
+  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“From a system that has already local administrator access and these privileges a”) does not occur under a test that isolates that control.
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
-- In a red team scenario if local administrator access has been achieved then these credentials can be used for lateral movement inside the network if  WinRM is used for management of servers.  _(merged 2 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In a red team scenario if local administrator access has been achieved then these credenti".
+- In a red team scenario if local administrator access has been achieved then these credentials can be used for lateral movement inside the network if  WinRM is used for management of servers.  _(merged 2 duplicate row(s))_
+  - **Disproof:** Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“In a red team scenario if local administrator access has been achieved then thes”) does not occur under a test that isolates that control.
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
-- Post exploitation commands can be executed on the host that has been compromised through the WinRM service.  _(merged 2 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Post exploitation commands can be executed on the host that has been compromised through t".
+- Post exploitation commands can be executed on the host that has been compromised through the WinRM service.  _(merged 2 duplicate row(s))_
+  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Post exploitation commands can be executed on the host that has been compromised”) does not occur under a test that isolates that control.
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
 - WinRM establishes a SOAP-over-HTTP session to a remote computer that runs commands as the authenticated user, so an exposed WinRM listener is a remote execution surface rather than only a management interface.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the WinRM listener is disabled, or requires HTTPS with certificate-based authentication and is restricted to an explicit TrustedHosts list that excludes untrusted hosts, then remote command execution over WinRM is not reachable.
   - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
-- WinRM stands for Windows Remote Management and is a service that allows administrators to perform management tasks on systems remotely.  _(merged 3 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "WinRM stands for Windows Remote Management and is a service that allows administrators to ".
+- WinRM stands for Windows Remote Management and is a service that allows administrators to perform management tasks on systems remotely.  _(merged 3 duplicate row(s))_
+  - **Disproof:** Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“WinRM stands for Windows Remote Management and is a service that allows administ”) does not occur under a test that isolates that control.
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
 
 ## False-positive rules (when to reject it)
```

## 2026-10-28 14:39 — 70 diff lines
- items: 12 (supported 12), FP rules 2, chains 1, state mature

```diff
--- winrm@current
+++ winrm@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 14 items, 14 supported, 2 FP rules, 1 chains
+> evidence: 12 items, 12 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 PowerShell remoting authenticates over WinRM and commonly runs as the target's local context, so it is both a movement and a privilege mechanism.
@@ -18,26 +18,38 @@
 **Also called:** winrm, wsman, powershell remoting, powershell remote, invoke command, constrained endpoint
 
 
+## Prerequisites (do not start without these)
+
+- A valid domain credential is not sufficient for WinRM remote execution; by default the principal must be a member of the target's Administrators group, and a local administrator credential is only useful where the same account exists on the target.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The WinRM access finding fails when the credential authenticates but the principal is not in the target's Administrators group, or when the local administrator account does not exist on the destination with the same password.
+  - Sources: <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
+
 ## Techniques (what to change)
 
 - A WSMan listener is a complete authenticated remote-execution channel, so a stolen domain credential is consumed by creating a PowerShell Remoting session on the next host rather than by exploiting anything on that host.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the target has no WSMan listener, or the account is not in the local Administrators group and no JEA or group-delegated remoting is configured, CreateShell fails with an authorization error and there is no execution channel, however valid the credential is.
   - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://www.microsoft.com/en-us/security/blog/2023/07/06/the-five-day-job-a-blackbyte-ransomware-intrusion-case-study/>
-- From a system that has already local administrator access and these privileges are shared with the target system the PowerShell Invoke-Command can be used for command execution over the WinRM service.  _(merged 2 duplicate row(s))_
+- From a system that has already local administrator access and these privileges are shared with the target system the PowerShell Invoke-Command can be used for command execution over the WinRM service.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“From a system that has already local administrator access and these privileges a”) does not occur under a test that isolates that control.
-  - Sources: <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
-- In a red team scenario if local administrator access has been achieved then these credentials can be used for lateral movement inside the network if  WinRM is used for management of servers.  _(merged 2 duplicate row(s))_
+  - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
+- In a red team scenario if local administrator access has been achieved then these credentials can be used for lateral movement inside the network if  WinRM is used for management of servers.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“In a red team scenario if local administrator access has been achieved then thes”) does not occur under a test that isolates that control.
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
-- Post exploitation commands can be executed on the host that has been compromised through the WinRM service.  _(merged 2 duplicate row(s))_
+- Post exploitation commands can be executed on the host that has been compromised through the WinRM service.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Post exploitation commands can be executed on the host that has been compromised”) does not occur under a test that isolates that control.
-  - Sources: <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
+  - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
 - WinRM establishes a SOAP-over-HTTP session to a remote computer that runs commands as the authenticated user, so an exposed WinRM listener is a remote execution surface rather than only a management interface.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the WinRM listener is disabled, or requires HTTPS with certificate-based authentication and is restricted to an explicit TrustedHosts list that excludes untrusted hosts, then remote command execution over WinRM is not reachable.
   - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
-- WinRM stands for Windows Remote Management and is a service that allows administrators to perform management tasks on systems remotely.  _(merged 3 duplicate row(s))_
+- WinRM stands for Windows Remote Management and is a service that allows administrators to perform management tasks on systems remotely.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“WinRM stands for Windows Remote Management and is a service that allows administ”) does not occur under a test that isolates that control.
-  - Sources: <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
+  - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
+
+## Tests
+
+- An open TCP 5985 or 5986 listener is not a WinRM finding; proof requires a WSMan session that executes a command as the authenticated user and returns target-specific output.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The WinRM finding fails when the client only opened TCP 5985/5986 or received a protocol banner, and no authenticated WSMan session executed a command on the target.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
 
 ## False-positive rules (when to reject it)
 
@@ -53,6 +65,12 @@
 - A convincing observation for this class is: Note that WinRM encrypts traffic after initial authentication regardless of HTTP or HTTPS, so the observable is the listener exchange, not cleartext commands.  _(merged 1 duplicate row(s))_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (winrm.technique.winrm_remoting_is_the_lateral_execution_channel) states the full boundary.
   - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://www.microsoft.com/en-us/security/blog/2023/07/06/the-five-day-job-a-blackbyte-ransomware-intrusion-case-study/>
+
+## Defence bypasses
+
+- A local administrator credential from the source host can be reused for WinRM only when the same local account and password exist on the target; a domain credential is not required, but unique local administrator passwords break the hop.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The reuse finding fails when the destination has a different local administrator password, when the account does not exist on the destination, or when the authentication succeeds only with a domain credential rather than the reused local account.
+  - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
 
 
 ## Hunt procedure
```

## 2026-10-31 06:41 — 56 diff lines
- items: 12 (supported 6), FP rules 2, chains 1, state mature

```diff
--- winrm@current
+++ winrm@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 12 items, 12 supported, 2 FP rules, 1 chains
+> evidence: 12 items, 6 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 PowerShell remoting authenticates over WinRM and commonly runs as the target's local context, so it is both a movement and a privilege mechanism.
@@ -20,16 +20,16 @@
 
 ## Prerequisites (do not start without these)
 
-- A valid domain credential is not sufficient for WinRM remote execution; by default the principal must be a member of the target's Administrators group, and a local administrator credential is only useful where the same account exists on the target.  _(merged 1 duplicate row(s))_
+- A valid domain credential is not sufficient for WinRM remote execution; by default the principal must be a member of the target's Administrators group, and a local administrator credential is only useful where the same account exists on the target.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** The WinRM access finding fails when the credential authenticates but the principal is not in the target's Administrators group, or when the local administrator account does not exist on the destination with the same password.
   - Sources: <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
 
 ## Techniques (what to change)
 
-- A WSMan listener is a complete authenticated remote-execution channel, so a stolen domain credential is consumed by creating a PowerShell Remoting session on the next host rather than by exploiting anything on that host.  _(merged 1 duplicate row(s))_
+- A WSMan listener is a complete authenticated remote-execution channel, so a stolen domain credential is consumed by creating a PowerShell Remoting session on the next host rather than by exploiting anything on that host.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** If the target has no WSMan listener, or the account is not in the local Administrators group and no JEA or group-delegated remoting is configured, CreateShell fails with an authorization error and there is no execution channel, however valid the credential is.
   - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://www.microsoft.com/en-us/security/blog/2023/07/06/the-five-day-job-a-blackbyte-ransomware-intrusion-case-study/>
-- From a system that has already local administrator access and these privileges are shared with the target system the PowerShell Invoke-Command can be used for command execution over the WinRM service.  _(merged 1 duplicate row(s))_
+- From a system that has already local administrator access and these privileges are shared with the target system the PowerShell Invoke-Command can be used for command execution over the WinRM service.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“From a system that has already local administrator access and these privileges a”) does not occur under a test that isolates that control.
   - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
 - In a red team scenario if local administrator access has been achieved then these credentials can be used for lateral movement inside the network if  WinRM is used for management of servers.  _(merged 1 duplicate row(s))_
@@ -47,7 +47,7 @@
 
 ## Tests
 
-- An open TCP 5985 or 5986 listener is not a WinRM finding; proof requires a WSMan session that executes a command as the authenticated user and returns target-specific output.  _(merged 1 duplicate row(s))_
+- An open TCP 5985 or 5986 listener is not a WinRM finding; proof requires a WSMan session that executes a command as the authenticated user and returns target-specific output.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** The WinRM finding fails when the client only opened TCP 5985/5986 or received a protocol banner, and no authenticated WSMan session executed a command on the target.
   - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
 
@@ -62,13 +62,13 @@
 
 ## Evidence requirements
 
-- A convincing observation for this class is: Note that WinRM encrypts traffic after initial authentication regardless of HTTP or HTTPS, so the observable is the listener exchange, not cleartext commands.  _(merged 1 duplicate row(s))_
+- A convincing observation for this class is: Note that WinRM encrypts traffic after initial authentication regardless of HTTP or HTTPS, so the observable is the listener exchange, not cleartext commands.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (winrm.technique.winrm_remoting_is_the_lateral_execution_channel) states the full boundary.
   - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://www.microsoft.com/en-us/security/blog/2023/07/06/the-five-day-job-a-blackbyte-ransomware-intrusion-case-study/>
 
 ## Defence bypasses
 
-- A local administrator credential from the source host can be reused for WinRM only when the same local account and password exist on the target; a domain credential is not required, but unique local administrator passwords break the hop.  _(merged 1 duplicate row(s))_
+- A local administrator credential from the source host can be reused for WinRM only when the same local account and password exist on the target; a domain credential is not required, but unique local administrator passwords break the hop.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** The reuse finding fails when the destination has a different local administrator password, when the account does not exist on the destination, or when the authentication succeeds only with a domain credential rather than the reused local account.
   - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
 
```

## 2026-11-02 23:13 — 11 diff lines
- items: 12 (supported 6), FP rules 2, chains 1, state mature

```diff
--- winrm@current
+++ winrm@new
@@ -85,7 +85,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/network/infrastructure/winrm/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id winrm`
+Full class document: `skills/network/infrastructure/winrm/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id winrm`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 12 (supported 6), FP rules 2, chains 1, state mature

```diff
--- winrm@current
+++ winrm@new
@@ -5,7 +5,8 @@
 
 # WinRM and PowerShell Remoting — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 00:40 — 24 diff lines
- items: 13 (supported 7), FP rules 2, chains 1, state mature

```diff
--- winrm@current
+++ winrm@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 12 items, 6 supported, 2 FP rules, 1 chains
+> evidence: 13 items, 7 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 PowerShell remoting authenticates over WinRM and commonly runs as the target's local context, so it is both a movement and a privilege mechanism.
@@ -33,6 +33,12 @@
 - WinRM stands for Windows Remote Management and is a service that allows administrators to perform management tasks on systems remotely.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“WinRM stands for Windows Remote Management and is a service that allows administ”) does not occur under a test that isolates that control.
   - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
+
+## Tests
+
+- A WinRM test verifies an open port 5985 is a usable WinRM session by probing the WinRM service response and comparing it against a banner-only baseline.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a live WinRM service from a port that only looks like WinRM.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security>
 
 ## False-positive rules (when to reject it)
 
```

## 2026-11-04 00:46 — 27 diff lines
- items: 13 (supported 7), FP rules 4, chains 1, state mature

```diff
--- winrm@current
+++ winrm@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 13 items, 7 supported, 2 FP rules, 1 chains
+> evidence: 13 items, 7 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 PowerShell remoting authenticates over WinRM and commonly runs as the target's local context, so it is both a movement and a privilege mechanism.
@@ -49,6 +49,15 @@
   - **Disproof:** Would be wrong for a pre-authentication handler or a third-party module that logs or proxies the Basic header itself.
   - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
 
+## Rejected before you report
+
+- **WinRM answering on a port proves remote code execution**
+  - Killed by: the low-privilege session could run only read-only inventory commands and administrative execution was denied, so no code execution occurred
+  - Rule: a listening WinRM service is not execution; require a low-privilege session to actually run attacker-chosen code before reporting
+- **A WinRM listener open to the network proves unauthenticated access**
+  - Killed by: the unauthenticated request was rejected and only the authenticated request received a response, so authentication was enforced
+  - Rule: an open listener is not unauthenticated access; require an unauthenticated request to succeed before claiming exposed WinRM
+
 
 ## Hunt procedure
 
```

## 2026-11-04 00:50 — 62 diff lines
- items: 19 (supported 13), FP rules 4, chains 1, state mature

```diff
--- winrm@current
+++ winrm@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 13 items, 7 supported, 4 FP rules, 1 chains
+> evidence: 19 items, 13 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 PowerShell remoting authenticates over WinRM and commonly runs as the target's local context, so it is both a movement and a privilege mechanism.
@@ -21,6 +21,9 @@
 
 ## Techniques (what to change)
 
+- Adversaries use valid accounts over Windows Remote Management to move laterally, so credential validity and account membership decide the WinRM exposure independently of any service vulnerability.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when both accounts are denied identically and the session results match the unauthenticated control, so valid account membership does not open the WinRM channel The distinguishing check is the session result for the member account versus the session result for the non-member account on the same host and probe If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
 - In a red team scenario if local administrator access has been achieved then these credentials can be used for lateral movement inside the network if  WinRM is used for management of servers.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“In a red team scenario if local administrator access has been achieved then thes”) does not occur under a test that isolates that control.
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
@@ -33,12 +36,24 @@
 - WinRM stands for Windows Remote Management and is a service that allows administrators to perform management tasks on systems remotely.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“WinRM stands for Windows Remote Management and is a service that allows administ”) does not occur under a test that isolates that control.
   - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
+- Windows Remote Management is an authenticated remote interaction channel built on the WS-Management protocol, so a valid account with remote execution rights over WinRM gets command execution on the remote host without any additional exploit.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the authenticated probe returns no command output and the response matches the unauthenticated baseline, so the test account has no WinRM execution channel The distinguishing check is the command output for the authenticated account versus the response for the unauthenticated baseline probe If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
 
 ## Tests
 
+- A WinRM exposure is proven only when an authenticated session executes a command and returns its output, rather than when a TCP listener on the WinRM port merely accepts connections.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the authenticated command returns nothing and the output matches the banner-only control port, so the listener is not a usable WinRM session The distinguishing check is the command output from the authenticated WinRM session versus the output of the banner-only control port If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
 - A WinRM test verifies an open port 5985 is a usable WinRM session by probing the WinRM service response and comparing it against a banner-only baseline.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a live WinRM service from a port that only looks like WinRM.
   - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security>
+
+## Validation bar (how to prove it)
+
+- WinRM can be invoked from the winrm command line tool and from PowerShell, so both paths must be tested before a host is called free of WinRM execution.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when both invocation paths return no output and match the service-stopped control, so neither the command line tool nor PowerShell reaches a WinRM session The distinguishing check is the command output via PowerShell WinRM cmdlets versus the command output via the winrm command line interface for the same probe command If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
 
 ## False-positive rules (when to reject it)
 
@@ -48,6 +63,15 @@
 - WinRM over HTTP is not a cleartext-credential finding, because the session is encrypted after initial authentication.  _(merged 1 duplicate row(s))_
   - **Disproof:** Would be wrong for a pre-authentication handler or a third-party module that logs or proxies the Basic header itself.
   - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
+
+## Variants
+
+- Disabling or removing the WinRM service is the control that removes this lateral movement path, so a host with the service disabled is not exposed even if the account credentials are known.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the authenticated probe still executes after the service is disabled and returns output identical to the baseline, so the service state does not control the channel The distinguishing check is the authenticated command output after service disablement versus the authenticated command output in the enabled baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
+- Restricting WinRM to separate accounts and permissions in locked-down enclaves confines remote execution to those enclaves, so credentials outside the enclave do not reach WinRM on hosts inside it.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the outside-enclave account authenticates and executes identically to the enclave account, so account scoping does not confine WinRM access The distinguishing check is the authentication result for the outside-enclave account versus the authentication result for the enclave-scoped account on the same host If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
 
 ## Rejected before you report
 
```

## 2026-11-04 01:03 — 24 diff lines
- items: 21 (supported 15), FP rules 4, chains 1, state mature

```diff
--- winrm@current
+++ winrm@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 19 items, 13 supported, 4 FP rules, 1 chains
+> evidence: 21 items, 15 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 PowerShell remoting authenticates over WinRM and commonly runs as the target's local context, so it is both a movement and a privilege mechanism.
@@ -66,6 +66,12 @@
 
 ## Variants
 
+- A WinRM variant accesses WMI over WinRM, so the same authenticated WinRM session that executes commands can also reach WMI functions on the remote system.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the remote WMI call is denied and matches the baseline denial, showing WinRM does not grant WMI access to that account.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
+- A WinRM variant interacts with remote systems using Windows Remote Management with Valid Accounts, so an authenticated WinRM session can perform actions as the logged-on user on the remote host.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the low-privilege WinRM session cannot execute commands and matches the denial baseline, showing WinRM enforces privilege.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
 - Disabling or removing the WinRM service is the control that removes this lateral movement path, so a host with the service disabled is not exposed even if the account credentials are known.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the authenticated probe still executes after the service is disabled and returns output identical to the baseline, so the service state does not control the channel The distinguishing check is the authenticated command output after service disablement versus the authenticated command output in the enabled baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
```

## 2026-11-04 03:21 — 44 diff lines
- items: 21 (supported 15), FP rules 6, chains 1, state mature

```diff
--- winrm@current
+++ winrm@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 21 items, 15 supported, 4 FP rules, 1 chains
+> evidence: 21 items, 15 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 PowerShell remoting authenticates over WinRM and commonly runs as the target's local context, so it is both a movement and a privilege mechanism.
@@ -24,9 +24,6 @@
 - Adversaries use valid accounts over Windows Remote Management to move laterally, so credential validity and account membership decide the WinRM exposure independently of any service vulnerability.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when both accounts are denied identically and the session results match the unauthenticated control, so valid account membership does not open the WinRM channel The distinguishing check is the session result for the member account versus the session result for the non-member account on the same host and probe If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
-- In a red team scenario if local administrator access has been achieved then these credentials can be used for lateral movement inside the network if  WinRM is used for management of servers.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“In a red team scenario if local administrator access has been achieved then thes”) does not occur under a test that isolates that control.
-  - Sources: <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
 - Post exploitation commands can be executed on the host that has been compromised through the WinRM service.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Post exploitation commands can be executed on the host that has been compromised”) does not occur under a test that isolates that control.
   - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
@@ -48,6 +45,9 @@
 - A WinRM test verifies an open port 5985 is a usable WinRM session by probing the WinRM service response and comparing it against a banner-only baseline.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a live WinRM service from a port that only looks like WinRM.
   - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security>
+- An open TCP 5985 or 5986 listener is not a WinRM finding; proof requires a WSMan session that executes a command as the authenticated user and returns target-specific output.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The WinRM finding fails when the client only opened TCP 5985/5986 or received a protocol banner, and no authenticated WSMan session executed a command on the target.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
 
 ## Validation bar (how to prove it)
 
@@ -87,6 +87,12 @@
 - **A WinRM listener open to the network proves unauthenticated access**
   - Killed by: the unauthenticated request was rejected and only the authenticated request received a response, so authentication was enforced
   - Rule: an open listener is not unauthenticated access; require an unauthenticated request to succeed before claiming exposed WinRM
+- **WinRM over HTTP is not a cleartext-credential finding, because the session is encrypted after initial authentication.**
+  - Killed by: Would be wrong for a pre-authentication handler or a third-party module that logs or proxies the Basic header itself.
+  - Rule: WinRM over HTTP is not a cleartext-credential finding, because the session is encrypted after initial authentication.
+- **An open TCP 5985 listener is the PowerShell remoting default, not a WinRM exposure; the finding needs a working remote session.**
+  - Killed by: Would be wrong where the listener accepts anonymous or unencrypted Basic authentication, because then no credentials are needed at all.
+  - Rule: An open TCP 5985 listener is the PowerShell remoting default, not a WinRM exposure; the finding needs a working remote session.
 
 
 ## Hunt procedure
```

## 2026-11-04 04:42 — 40 diff lines
- items: 25 (supported 19), FP rules 6, chains 1, state mature

```diff
--- winrm@current
+++ winrm@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 21 items, 15 supported, 6 FP rules, 1 chains
+> evidence: 25 items, 19 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 PowerShell remoting authenticates over WinRM and commonly runs as the target's local context, so it is both a movement and a privilege mechanism.
@@ -48,6 +48,12 @@
 - An open TCP 5985 or 5986 listener is not a WinRM finding; proof requires a WSMan session that executes a command as the authenticated user and returns target-specific output.  _(merged 1 duplicate row(s))_
   - **Disproof:** The WinRM finding fails when the client only opened TCP 5985/5986 or received a protocol banner, and no authenticated WSMan session executed a command on the target.
   - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
+- PowerShell Remoting enabled by default on Windows Server shows WinRM exposure from the default configuration, because the service accepts remote commands without additional enablement.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a default server refuses remote PowerShell commands the same as a disabled host, so remoting is not enabled by default there. The distinguishing check is the remote command result on the default server versus the disabled baseline.
+  - Sources: <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
+- WinRM over HTTP on port 5985 that accepts Kerberos, NTLM or Basic authentication proves remote management exposure when an authenticated session executes a command remotely.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when 5985 refuses connections or rejects all credentials with no remote command execution, so WinRM is not exposed there. The distinguishing check is the command result over 5985 versus the closed-port baseline.
+  - Sources: <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
 
 ## Validation bar (how to prove it)
 
@@ -72,9 +78,15 @@
 - A WinRM variant interacts with remote systems using Windows Remote Management with Valid Accounts, so an authenticated WinRM session can perform actions as the logged-on user on the remote host.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the low-privilege WinRM session cannot execute commands and matches the denial baseline, showing WinRM enforces privilege.
   - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
+- A WinRM variant over HTTPS on 5986 exposes the same remote management service with encrypted transport, because the endpoint accepts SOAP over 5986 with the same authentication methods.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when 5986 is closed or challenges differently with no SOAP endpoint, so the HTTPS variant is not present. The distinguishing check is the 5986 response versus the 5985 baseline.
+  - Sources: <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
 - Disabling or removing the WinRM service is the control that removes this lateral movement path, so a host with the service disabled is not exposed even if the account credentials are known.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the authenticated probe still executes after the service is disabled and returns output identical to the baseline, so the service state does not control the channel The distinguishing check is the authenticated command output after service disablement versus the authenticated command output in the enabled baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
+- Local administrator credentials reused over WinRM create a lateral movement variant where a compromised host moves to management targets, because WinRM accepts the same credentials remotely to manage servers.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a valid local administrator credential cannot manage a WinRM target and the result matches the invalid-credential baseline, so no lateral movement occurred. The distinguishing check is the management result with the valid credential versus the invalid baseline.
+  - Sources: <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
 - Restricting WinRM to separate accounts and permissions in locked-down enclaves confines remote execution to those enclaves, so credentials outside the enclave do not reach WinRM on hosts inside it.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the outside-enclave account authenticates and executes identically to the enclave account, so account scoping does not confine WinRM access The distinguishing check is the authentication result for the outside-enclave account versus the authentication result for the enclave-scoped account on the same host If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
```

## 2026-11-04 05:19 — 21 diff lines
- items: 26 (supported 20), FP rules 6, chains 1, state mature

```diff
--- winrm@current
+++ winrm@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 25 items, 19 supported, 6 FP rules, 1 chains
+> evidence: 26 items, 20 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 PowerShell remoting authenticates over WinRM and commonly runs as the target's local context, so it is both a movement and a privilege mechanism.
@@ -78,6 +78,9 @@
 - A WinRM variant interacts with remote systems using Windows Remote Management with Valid Accounts, so an authenticated WinRM session can perform actions as the logged-on user on the remote host.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the low-privilege WinRM session cannot execute commands and matches the denial baseline, showing WinRM enforces privilege.
   - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
+- A WinRM variant lets adversaries exploit Windows Remote Management for lateral movement by executing commands remotely, because WinRM accepts remote command execution over the management service.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when remote execution fails and the result matches the unauthorized control, so WinRM did not execute remotely. The distinguishing check is the remote output versus the baseline.
+  - Sources: <https://www.elastic.co/guide/en/security/current/prebuilt-rule-8-19-34-incoming-execution-via-winrm-remote-shell.html> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
 - A WinRM variant over HTTPS on 5986 exposes the same remote management service with encrypted transport, because the endpoint accepts SOAP over 5986 with the same authentication methods.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when 5986 is closed or challenges differently with no SOAP endpoint, so the HTTPS variant is not present. The distinguishing check is the 5986 response versus the 5985 baseline.
   - Sources: <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
```

## 2026-11-04 16:26 — 21 diff lines
- items: 26 (supported 19), FP rules 6, chains 1, state mature

```diff
--- winrm@current
+++ winrm@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 26 items, 20 supported, 6 FP rules, 1 chains
+> evidence: 26 items, 19 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 PowerShell remoting authenticates over WinRM and commonly runs as the target's local context, so it is both a movement and a privilege mechanism.
@@ -50,9 +50,6 @@
   - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
 - PowerShell Remoting enabled by default on Windows Server shows WinRM exposure from the default configuration, because the service accepts remote commands without additional enablement.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when a default server refuses remote PowerShell commands the same as a disabled host, so remoting is not enabled by default there. The distinguishing check is the remote command result on the default server versus the disabled baseline.
-  - Sources: <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
-- WinRM over HTTP on port 5985 that accepts Kerberos, NTLM or Basic authentication proves remote management exposure when an authenticated session executes a command remotely.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when 5985 refuses connections or rejects all credentials with no remote command execution, so WinRM is not exposed there. The distinguishing check is the command result over 5985 versus the closed-port baseline.
   - Sources: <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
 
 ## Validation bar (how to prove it)
```

## 2026-11-05 14:14 — 83 diff lines
- items: 26 (supported 26), FP rules 6, chains 1, state mature

```diff
--- winrm@current
+++ winrm@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 26 items, 19 supported, 6 FP rules, 1 chains
+> evidence: 26 items, 26 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 PowerShell remoting authenticates over WinRM and commonly runs as the target's local context, so it is both a movement and a privilege mechanism.
@@ -19,11 +19,26 @@
 **Also called:** winrm, wsman, powershell remoting, powershell remote, invoke command, constrained endpoint
 
 
+## Prerequisites (do not start without these)
+
+- A valid domain credential is not sufficient for WinRM remote execution; by default the principal must be a member of the target's Administrators group, and a local administrator credential is only useful where the same account exists on the target.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The WinRM access finding fails when the credential authenticates but the principal is not in the target's Administrators group, or when the local administrator account does not exist on the destination with the same password.
+  - Sources: <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
+
 ## Techniques (what to change)
 
+- A WSMan listener is a complete authenticated remote-execution channel, so a stolen domain credential is consumed by creating a PowerShell Remoting session on the next host rather than by exploiting anything on that host.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the target has no WSMan listener, or the account is not in the local Administrators group and no JEA or group-delegated remoting is configured, CreateShell fails with an authorization error and there is no execution channel, however valid the credential is.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://www.microsoft.com/en-us/security/blog/2023/07/06/the-five-day-job-a-blackbyte-ransomware-intrusion-case-study/>
 - Adversaries use valid accounts over Windows Remote Management to move laterally, so credential validity and account membership decide the WinRM exposure independently of any service vulnerability.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when both accounts are denied identically and the session results match the unauthenticated control, so valid account membership does not open the WinRM channel The distinguishing check is the session result for the member account versus the session result for the non-member account on the same host and probe If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
+- From a system that has already local administrator access and these privileges are shared with the target system the PowerShell Invoke-Command can be used for command execution over the WinRM service.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“From a system that has already local administrator access and these privileges a”) does not occur under a test that isolates that control.
+  - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
+- In a red team scenario if local administrator access has been achieved then these credentials can be used for lateral movement inside the network if  WinRM is used for management of servers.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“In a red team scenario if local administrator access has been achieved then thes”) does not occur under a test that isolates that control.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/winrm/portal> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
 - Post exploitation commands can be executed on the host that has been compromised through the WinRM service.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Post exploitation commands can be executed on the host that has been compromised”) does not occur under a test that isolates that control.
   - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
@@ -51,6 +66,9 @@
 - PowerShell Remoting enabled by default on Windows Server shows WinRM exposure from the default configuration, because the service accepts remote commands without additional enablement.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when a default server refuses remote PowerShell commands the same as a disabled host, so remoting is not enabled by default there. The distinguishing check is the remote command result on the default server versus the disabled baseline.
   - Sources: <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
+- WinRM over HTTP on port 5985 that accepts Kerberos, NTLM or Basic authentication proves remote management exposure when an authenticated session executes a command remotely.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when 5985 refuses connections or rejects all credentials with no remote command execution, so WinRM is not exposed there. The distinguishing check is the command result over 5985 versus the closed-port baseline.
+  - Sources: <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
 
 ## Validation bar (how to prove it)
 
@@ -67,6 +85,12 @@
   - **Disproof:** Would be wrong for a pre-authentication handler or a third-party module that logs or proxies the Basic header itself.
   - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
 
+## Evidence requirements
+
+- A convincing observation for this class is: Note that WinRM encrypts traffic after initial authentication regardless of HTTP or HTTPS, so the observable is the listener exchange, not cleartext commands.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (winrm.technique.winrm_remoting_is_the_lateral_execution_channel) states the full boundary.
+  - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://www.microsoft.com/en-us/security/blog/2023/07/06/the-five-day-job-a-blackbyte-ransomware-intrusion-case-study/>
+
 ## Variants
 
 - A WinRM variant accesses WMI over WinRM, so the same authenticated WinRM session that executes commands can also reach WMI functions on the remote system.  _(merged 1 duplicate row(s))_
@@ -77,7 +101,7 @@
   - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
 - A WinRM variant lets adversaries exploit Windows Remote Management for lateral movement by executing commands remotely, because WinRM accepts remote command execution over the management service.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when remote execution fails and the result matches the unauthorized control, so WinRM did not execute remotely. The distinguishing check is the remote output versus the baseline.
-  - Sources: <https://www.elastic.co/guide/en/security/current/prebuilt-rule-8-19-34-incoming-execution-via-winrm-remote-shell.html> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
+  - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.elastic.co/guide/en/security/current/prebuilt-rule-8-19-34-incoming-execution-via-winrm-remote-shell.html>
 - A WinRM variant over HTTPS on 5986 exposes the same remote management service with encrypted transport, because the endpoint accepts SOAP over 5986 with the same authentication methods.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when 5986 is closed or challenges differently with no SOAP endpoint, so the HTTPS variant is not present. The distinguishing check is the 5986 response versus the 5985 baseline.
   - Sources: <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security> · <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
@@ -90,6 +114,12 @@
 - Restricting WinRM to separate accounts and permissions in locked-down enclaves confines remote execution to those enclaves, so credentials outside the enclave do not reach WinRM on hosts inside it.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the outside-enclave account authenticates and executes identically to the enclave account, so account scoping does not confine WinRM access The distinguishing check is the authentication result for the outside-enclave account versus the authentication result for the enclave-scoped account on the same host If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://attack.mitre.org/techniques/T1021/006/> · <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
+
+## Defence bypasses
+
+- A local administrator credential from the source host can be reused for WinRM only when the same local account and password exist on the target; a domain credential is not required, but unique local administrator passwords break the hop.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The reuse finding fails when the destination has a different local administrator password, when the account does not exist on the destination, or when the authentication succeeds only with a domain credential rather than the reused local account.
+  - Sources: <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/> · <https://www.stationx.net/powershell-remoting/>
 
 ## Rejected before you report
 
```

## 2026-11-29 04:15 — 11 diff lines
- items: 26 (supported 26), FP rules 6, chains 1, state mature

```diff
--- winrm@current
+++ winrm@new
@@ -1,6 +1,8 @@
 ---
 name: winrm-hunting
 description: Use when hunting WinRM and PowerShell Remoting in a net target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
