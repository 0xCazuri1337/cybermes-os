# Methodology — WinRM and PowerShell Remoting

> Derived from 26 verified items. Regenerate with `python -m wks.methodgen --class winrm --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** PowerShell remoting authenticates over WinRM and commonly runs as the target's local context, so it is both a movement and a privilege mechanism.

**References.** CWE-200

## 1. Preconditions

_Nothing below is reachable until these hold. Confirm each against the target before spending time on the technique._

**A valid domain credential is not sufficient for WinRM remote execution; by default the principal must be a member of the target's Administrators group, and a local administrator credential is only useful where the same account exists on the target.**

WinRM authorization is separate from authentication. Microsoft's WinRM security guidance states that PowerShell Remoting only allows connections from members of the Administrators group by default, so a valid domain user who is not a local administrator on the destination receives an access-denied result even though the credential authenticated. The local-administrator case is narrower still: the credential must correspond to an account that exists on the destination with the same password, which is why unique local administrator passwords break the hop. Record both the authentication result and the authorization result; only the latter proves remote execution.

- *Disproof:* The WinRM access finding fails when the credential authenticates but the principal is not in the target's Administrators group, or when the local administrator account does not exist on the destination with the same password.
- *Evidence:* high_confidence — [learn.microsoft.com](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security); [pentestlab.blog](https://pentestlab.blog/2018/05/15/lateral-movement-winrm/)

## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 2. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Windows Remote Management is an authenticated remote interaction channel built on the WS-Management protocol, so a valid account with remote execution rights over WinRM gets command execution on the remote host without any additional exploit.**

Authenticated channel access is the mechanism, because the protocol session itself is the execution primitive. Test procedure: record the response of an unauthenticated probe to the WinRM endpoint as the baseline, then authenticate with a test account that holds remote management rights and execute a benign command and compare the command output against the baseline and against an account without remote management rights as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

- *Disproof:* Refuted when the authenticated probe returns no command output and the response matches the unauthenticated baseline, so the test account has no WinRM execution channel The distinguishing check is the command output for the authenticated account versus the response for the unauthenticated baseline probe If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1021/006/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/winrm/portal)

**Adversaries use valid accounts over Windows Remote Management to move laterally, so credential validity and account membership decide the WinRM exposure independently of any service vulnerability.**

Valid account movement is the mechanism, because the protocol trusts the credential and the membership rather than any exploit. Test procedure: record the remote execution response for an account that holds remote management membership as the baseline, then test the identical probe with an account of equal password strength outside the membership and compare both session results against the baseline and against an unauthenticated probe as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

- *Disproof:* Refuted when both accounts are denied identically and the session results match the unauthenticated control, so valid account membership does not open the WinRM channel The distinguishing check is the session result for the member account versus the session result for the non-member account on the same host and probe If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1021/006/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/winrm/portal)

**WinRM establishes a SOAP-over-HTTP session to a remote computer that runs commands as the authenticated user, so an exposed WinRM listener is a remote execution surface rather than only a management interface.**

WinRM is the Microsoft implementation of WS-Management, SOAP-based and firewall-friendly, and Microsoft documents it as establishing a session with a remote computer over that protocol rather than over DCOM. That distinction has a security reading: because it is HTTP, it is reachable wherever HTTP is allowed, and because it runs commands rather than only querying, it is an execution surface. Microsoft's own guidance on the protocol notes it supports management data from both Windows and non-Windows implementations, so a permissive listener is not confined to the Windows estate. The detection baseline is the TrustedHosts list plus listener configuration: WinRM configured to accept connections from hosts that should not reach it is the finding. MITRE's mitigations for the technique are correspondingly blunt — disable the service, or confine it to specific enclaves with host firewall rules and separate accounts.

- *Disproof:* If the WinRM listener is disabled, or requires HTTPS with certificate-based authentication and is restricted to an explicit TrustedHosts list that excludes untrusted hosts, then remote command execution over WinRM is not reachable.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1021/006/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/winrm/portal)

**A WSMan listener is a complete authenticated remote-execution channel, so a stolen domain credential is consumed by creating a PowerShell Remoting session on the next host rather than by exploiting anything on that host.**

What the primitive gives you: remote command execution inside the target's security context. Microsoft's Blackbyte case study records the actor using RDP and PowerShell remoting to obtain access to other servers in the environment, including domain controllers, so the WinRM session was the lateral-movement primitive rather than a code-exploit one. The precondition the next link needs is membership of the Administrators group, since PowerShell Remoting only allows connections from members of the Administrators group by default; sessions then run under the user's context so all operating system access controls apply. Observation that proves the segment: a WSMan CreateShell against the target returns a ShellId and the echoed command output is the target host's, not the local one. Note that WinRM encrypts traffic after initial authentication regardless of HTTP or HTTPS, so the observable is the listener exchange, not cleartext commands.

- *Disproof:* If the target has no WSMan listener, or the account is not in the local Administrators group and no JEA or group-delegated remoting is configured, CreateShell fails with an authorization error and there is no execution channel, however valid the credential is.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1021/006/); [learn.microsoft.com](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security); [microsoft.com](https://www.microsoft.com/en-us/security/blog/2023/07/06/the-five-day-job-a-blackbyte-ransomware-intrusion-case-study/)

**In a red team scenario if local administrator access has been achieved then these credentials can be used for lateral movement inside the network if  WinRM is used for management of servers.**

ments on Lateral Movement – WinRM 
 
 

 

 

 

 
 WinRM stands for Windows Remote Management and is a service that allows administrators to perform management tasks on systems remotely. Communication is performed via HTTP (5985) or HTTPS SOAP (5986) and support Kerberos and NTLM authentication by default and Basic authentication. Usage of this service requires administrator level credentials. 
 In a red team scenario if local administrator access has been achieved then these credentials can be used for lateral movement inside the network if  WinRM is used for management of servers. 
 Discovery 
 Hosts with port 5985 open have the WinRM service running. A simple Nmap scan can be used to determine these hosts. 
 
nmap -p 5985 -sV 10.0.0.2 10.0.0.1
 
 WinRM – Port Discovery 
" data-large-file="https://pentestlab.blog/wp-content/uploads/2018/05/winrm-port-discovery.png?w=722" class="alignnone size-full wp-image-15346" src="https://pentestlab.blog/wp-content/uploads/2018/05/winr

- *Disproof:* Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“In a red team scenario if local administrator access has been achieved then thes”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/winrm/portal); [pentestlab.blog](https://pentestlab.blog/2018/05/15/lateral-movement-winrm/); [stationx.net](https://www.stationx.net/powershell-remoting/)

**Post exploitation commands can be executed on the host that has been compromised through the WinRM service.**

of-agents.png?w=760" alt="Empire - List of Agents" srcset="https://pentestlab.blog/wp-content/uploads/2018/05/empire-list-of-agents.png 722w, https://pentestlab.blog/wp-content/uploads/2018/05/empire-list-of-agents.png?w=150&h=65 150w, https://pentestlab.blog/wp-content/uploads/2018/05/empire-list-of-agents.png?w=300&h=130 300w" sizes="(max-width: 722px) 100vw, 722px" /> Empire – List of Agents 
 Post exploitation commands can be executed on the host that has been compromised through the WinRM service. 
 Empire – Command Execution via WinRM 
" data-large-file="https://pentestlab.blog/wp-content/uploads/2018/05/empire-command-execution-via-winrm.png?w=723" loading="lazy" class="alignnone size-full wp-image-15364" src="https://pentestlab.blog/wp-content/uploads/2018/05/empire-command-execution-via-winrm.png?w=760" alt="Empire - Command Execution via WinRM" srcset="https://pentestlab.blog/wp-conte

- *Disproof:* Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Post exploitation commands can be executed on the host that has been compromised”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [pentestlab.blog](https://pentestlab.blog/2018/05/15/lateral-movement-winrm/); [stationx.net](https://www.stationx.net/powershell-remoting/)

**From a system that has already local administrator access and these privileges are shared with the target system the PowerShell Invoke-Command can be used for command execution over the WinRM service.**

ps://pentestlab.blog/wp-content/uploads/2018/05/winrm-ports.png?w=760" alt="WinRM - Ports" srcset="https://pentestlab.blog/wp-content/uploads/2018/05/winrm-ports.png 724w, https://pentestlab.blog/wp-content/uploads/2018/05/winrm-ports.png?w=150&h=64 150w, https://pentestlab.blog/wp-content/uploads/2018/05/winrm-ports.png?w=300&h=128 300w" sizes="(max-width: 724px) 100vw, 724px" /> WinRM – Ports 
 From a system that has already local administrator access and these privileges are shared with the target system the PowerShell Invoke-Command can be used for command execution over the WinRM service. 
 
Invoke-Command -ComputerName TARGET -ScriptBlock { dir c:\ }
 
 WinRM – Command Execution 
" data-large-file="https://pentestlab.blog/wp-content/uploads/2018/05/winrm-command-execution.png?w=760" loading="lazy" class="alignnone size-full wp-image-15348" src="https://pentestlab.blog/wp-content/uploads/2018/05/winrm-command-execution.png?w=760" alt="WinRM - Command Execution" srcset="https://pen

- *Disproof:* Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“From a system that has already local administrator access and these privileges a”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [pentestlab.blog](https://pentestlab.blog/2018/05/15/lateral-movement-winrm/); [stationx.net](https://www.stationx.net/powershell-remoting/)

**WinRM stands for Windows Remote Management and is a service that allows administrators to perform management tasks on systems remotely.**

ies 
 
 Red Teaming 
 
 Credential Access 
 Persistence 
 
 
 
 
 Resources 
 
 Papers 
 
 Web Application 
 
 
 Presentations 
 
 Defcon 
 DerbyCon 
 Tools 
 
 
 Videos 
 
 BSides 
 Defcon 
 DerbyCon 
 Hack In Paris 
 
 
 
 
 Contact 
 
 About Us 
 
 
 
 
 
 
 Posted on May 15, 2018 Lateral Movement – WinRM by Administrator . In Red Team . 6 Comments on Lateral Movement – WinRM 
 
 

 

 

 

 
 WinRM stands for Windows Remote Management and is a service that allows administrators to perform management tasks on systems remotely. Communication is performed via HTTP (5985) or HTTPS SOAP (5986) and support Kerberos and NTLM authentication by default and Basic authentication. Usage of this service requires administrator level credentials. 
 In a red team scenario if local administrator access has been achieved then these credentials can be used for lateral movement inside the network if  WinRM is used for management of serve

- *Disproof:* Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“WinRM stands for Windows Remote Management and is a service that allows administ”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [pentestlab.blog](https://pentestlab.blog/2018/05/15/lateral-movement-winrm/); [stationx.net](https://www.stationx.net/powershell-remoting/)

## 3. Validation

_How to prove the finding rather than infer it. A technique that cannot be validated must not be reported._

**WinRM can be invoked from the winrm command line tool and from PowerShell, so both paths must be tested before a host is called free of WinRM execution.**

Two invocation paths to the same channel mean a single blocked path does not close the exposure. Test procedure: record the response when invoking the benign command through the winrm command line interface as the baseline, then invoke the identical command through PowerShell WinRM cmdlets and compare both outputs against the baseline and against a host with the WinRM service stopped as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

- *Disproof:* Refuted when both invocation paths return no output and match the service-stopped control, so neither the command line tool nor PowerShell reaches a WinRM session The distinguishing check is the command output via PowerShell WinRM cmdlets versus the command output via the winrm command line interface for the same probe command If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1021/006/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/winrm/portal)

## 4. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**An open TCP 5985 listener is the PowerShell remoting default, not a WinRM exposure; the finding needs a working remote session.**

Discard when the only observation is that port 5985 answered: the service is enabled as part of normal server administration and the tooling notes that using it requires administrator-level credentials the tester does not hold. It survives when an authenticated remote PowerShell session was established and a command ran as SYSTEM or an administrator.

- *Disproof:* Would be wrong where the listener accepts anonymous or unencrypted Basic authentication, because then no credentials are needed at all.
- *Evidence:* high_confidence — [pentestlab.blog](https://pentestlab.blog/2018/05/15/lateral-movement-winrm/); [stationx.net](https://www.stationx.net/powershell-remoting/)

**WinRM over HTTP is not a cleartext-credential finding, because the session is encrypted after initial authentication.**

Discard when the write-up claims cleartext credentials travel over 5985: per the vendor statement quoted in the research, PowerShell remoting encrypts all communication after initial authentication with a per-session AES-256 symmetric key regardless of transport. It survives when unencrypted channel allowance plus Basic authentication is configured, which does expose the credential itself.

- *Disproof:* Would be wrong for a pre-authentication handler or a third-party module that logs or proxies the Basic header itself.
- *Evidence:* high_confidence — [pentestlab.blog](https://pentestlab.blog/2018/05/15/lateral-movement-winrm/); [stationx.net](https://www.stationx.net/powershell-remoting/)

## 5. Known bypasses

_Filters and controls that have defeated the techniques above. Treat these as the reason a naive test fails, not as proof of safety._

**A local administrator credential from the source host can be reused for WinRM only when the same local account and password exist on the target; a domain credential is not required, but unique local administrator passwords break the hop.**

Local administrator reuse is a credential-matching condition, not a universal bypass. When the source host's local administrator password is shared with the destination, Invoke-Command can authenticate over WinRM and execute commands on the target. The same test over a target with a different local administrator password fails even though the account name and group membership match. The operator should therefore test the credential on the destination rather than assuming that local administrator on host A implies local administrator on host B, and should record the destination's local account identity in the evidence.

- *Disproof:* The reuse finding fails when the destination has a different local administrator password, when the account does not exist on the destination, or when the authentication succeeds only with a domain credential rather than the reused local account.
- *Evidence:* high_confidence — [pentestlab.blog](https://pentestlab.blog/2018/05/15/lateral-movement-winrm/); [stationx.net](https://www.stationx.net/powershell-remoting/)

## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Reconnaissance signals, Chaining, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
