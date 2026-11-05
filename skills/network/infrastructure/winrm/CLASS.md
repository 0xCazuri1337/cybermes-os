<!-- GENERATED from db/wks.db — do not edit -->
# WinRM and PowerShell Remoting

## Definition

PowerShell remoting authenticates over WinRM and commonly runs as the target's local context, so it is both a movement and a privilege mechanism.

- **CWE:** CWE-200
- **OWASP:** None
- **Surface:** net
- **Aliases:** ["winrm", "wsman", "powershell remoting", "powershell remote", "invoke command", "constrained endpoint"]

Canonical home for `winrm`. Rendered from `db/wks.db` by `tools/taxonomy/build_taxonomy.py` — edit the rows, not this file.

## Root Cause

Not yet researched.

## Preconditions

**A valid domain credential is not sufficient for WinRM remote execution; by default the principal must be a member of the target's Administrators group, and a local administrator credential is only useful where the same account exists on the target.**

WinRM authorization is separate from authentication. Microsoft's WinRM security guidance states that PowerShell Remoting only allows connections from members of the Administrators group by default, so a valid domain user who is not a local administrator on the destination receives an access-denied result even though the credential authenticated. The local-administrator case is narrower still: the credential must correspond to an account that exists on the destination with the same password, which is why unique local administrator passwords break the hop. Record both the authentication result and the authorization result; only the latter proves remote execution.

*Disproof:* The WinRM access finding fails when the credential authenticates but the principal is not in the target's Administrators group, or when the local administrator account does not exist on the destination with the same password.

## Attack Surface

Surface: **net**.

The entry points and enabling conditions for this surface are enumerated under **Preconditions**; the observable signals are under **Detection**.

## Detection

**A convincing observation for this class is: Note that WinRM encrypts traffic after initial authentication regardless of HTTP or HTTPS, so the observable is the listener exchange, not cleartext commands.**

Derived from winrm.technique.winrm_remoting_is_the_lateral_execution_channel, which states the boundary for this class. The observation above is what a report must contain to be believed: an artifact the reviewer can re-check, not a claim the hunter asserts. A finding without it is an assertion.

*Disproof:* Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (winrm.technique.winrm_remoting_is_the_lateral_execution_channel) states the full boundary.

## Exploitation

**In a red team scenario if local administrator access has been achieved then these credentials can be used for lateral movement inside the network if  WinRM is used for management of servers.**

ments on Lateral Movement – WinRM 
 
 

 

 

 

 
 WinRM stands for Windows Remote Management and is a service that allows administrators to perform management tasks on systems remotely. Communication is performed via HTTP (5985) or HTTPS SOAP (5986) and support Kerberos and NTLM authentication by default and Basic authentication. Usage of this service requires administrator level credentials. 
 In a red team scenario if local administrator access has been achieved then these credentials can be used for lateral movement inside the network if  WinRM is used for management of servers. 
 Discovery 
 Hosts with port 5985 open have the WinRM service running. A simple Nmap scan can be used to determine these hosts. 
 
nmap -p 5985 -sV 10.0.0.2 10.0.0.1
 
 WinRM – Port Discovery 
" data-large-file="https://pentestlab.blog/wp-content/uploads/2018/05/winrm-port-discovery.png?w=722" class="alignnone size-full wp-image-15346" src="https://pentestlab.blog/wp-content/uploads/2018/05/winr

*Disproof:* Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“In a red team scenario if local administrator access has been achieved then thes”) does not occur under a test that isolates that control.

**In a red team scenario if local administrator access has been achieved then these credentials can be used for lateral movement inside the network if  WinRM is used for management of servers.**

ments on Lateral Movement – WinRM 
 
 

 

 

 

 
 WinRM stands for Windows Remote Management and is a service that allows administrators to perform management tasks on systems remotely. Communication is performed via HTTP (5985) or HTTPS SOAP (5986) and support Kerberos and NTLM authentication by default and Basic authentication. Usage of this service requires administrator level credentials. 
 In a red team scenario if local administrator access has been achieved then these credentials can be used for lateral movement inside the network if  WinRM is used for management of servers. 
 Discovery 
 Hosts with port 5985 open have the WinRM service running. A simple Nmap scan can be used to determine these hosts. 
 
nmap -p 5985 -sV 10.0.0.2 10.0.0.1
 
 WinRM – Port Discovery 
" data-large-file="https://pentestlab.blog/wp-content/uploads/2018/05/winrm-port-discovery.png?w=722" class="alignnone size-full wp-image-15346" src="https://pentestlab.blog/wp-content/uploads/2018/05/winr

*Disproof:* Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“In a red team scenario if local administrator access has been achieved then thes”) does not occur under a test that isolates that control.

**Post exploitation commands can be executed on the host that has been compromised through the WinRM service.**

of-agents.png?w=760" alt="Empire - List of Agents" srcset="https://pentestlab.blog/wp-content/uploads/2018/05/empire-list-of-agents.png 722w, https://pentestlab.blog/wp-content/uploads/2018/05/empire-list-of-agents.png?w=150&h=65 150w, https://pentestlab.blog/wp-content/uploads/2018/05/empire-list-of-agents.png?w=300&h=130 300w" sizes="(max-width: 722px) 100vw, 722px" /> Empire – List of Agents 
 Post exploitation commands can be executed on the host that has been compromised through the WinRM service. 
 Empire – Command Execution via WinRM 
" data-large-file="https://pentestlab.blog/wp-content/uploads/2018/05/empire-command-execution-via-winrm.png?w=723" loading="lazy" class="alignnone size-full wp-image-15364" src="https://pentestlab.blog/wp-content/uploads/2018/05/empire-command-execution-via-winrm.png?w=760" alt="Empire - Command Execution via WinRM" srcset="https://pentestlab.blog/wp-conte

*Disproof:* Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Post exploitation commands can be executed on the host that has been compromised”) does not occur under a test that isolates that control.

**Post exploitation commands can be executed on the host that has been compromised through the WinRM service.**

of-agents.png?w=760" alt="Empire - List of Agents" srcset="https://pentestlab.blog/wp-content/uploads/2018/05/empire-list-of-agents.png 722w, https://pentestlab.blog/wp-content/uploads/2018/05/empire-list-of-agents.png?w=150&h=65 150w, https://pentestlab.blog/wp-content/uploads/2018/05/empire-list-of-agents.png?w=300&h=130 300w" sizes="(max-width: 722px) 100vw, 722px" /> Empire – List of Agents 
 Post exploitation commands can be executed on the host that has been compromised through the WinRM service. 
 Empire – Command Execution via WinRM 
" data-large-file="https://pentestlab.blog/wp-content/uploads/2018/05/empire-command-execution-via-winrm.png?w=723" loading="lazy" class="alignnone size-full wp-image-15364" src="https://pentestlab.blog/wp-content/uploads/2018/05/empire-command-execution-via-winrm.png?w=760" alt="Empire - Command Execution via WinRM" srcset="https://pentestlab.blog/wp-conte

*Disproof:* Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Post exploitation commands can be executed on the host that has been compromised”) does not occur under a test that isolates that control.

**From a system that has already local administrator access and these privileges are shared with the target system the PowerShell Invoke-Command can be used for command execution over the WinRM service.**

ps://pentestlab.blog/wp-content/uploads/2018/05/winrm-ports.png?w=760" alt="WinRM - Ports" srcset="https://pentestlab.blog/wp-content/uploads/2018/05/winrm-ports.png 724w, https://pentestlab.blog/wp-content/uploads/2018/05/winrm-ports.png?w=150&h=64 150w, https://pentestlab.blog/wp-content/uploads/2018/05/winrm-ports.png?w=300&h=128 300w" sizes="(max-width: 724px) 100vw, 724px" /> WinRM – Ports 
 From a system that has already local administrator access and these privileges are shared with the target system the PowerShell Invoke-Command can be used for command execution over the WinRM service. 
 
Invoke-Command -ComputerName TARGET -ScriptBlock { dir c:\ }
 
 WinRM – Command Execution 
" data-large-file="https://pentestlab.blog/wp-content/uploads/2018/05/winrm-command-execution.png?w=760" loading="lazy" class="alignnone size-full wp-image-15348" src="https://pentestlab.blog/wp-content/uploads/2018/05/winrm-command-execution.png?w=760" alt="WinRM - Command Execution" srcset="https://pen

*Disproof:* Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“From a system that has already local administrator access and these privileges a”) does not occur under a test that isolates that control.

**From a system that has already local administrator access and these privileges are shared with the target system the PowerShell Invoke-Command can be used for command execution over the WinRM service.**

ps://pentestlab.blog/wp-content/uploads/2018/05/winrm-ports.png?w=760" alt="WinRM - Ports" srcset="https://pentestlab.blog/wp-content/uploads/2018/05/winrm-ports.png 724w, https://pentestlab.blog/wp-content/uploads/2018/05/winrm-ports.png?w=150&h=64 150w, https://pentestlab.blog/wp-content/uploads/2018/05/winrm-ports.png?w=300&h=128 300w" sizes="(max-width: 724px) 100vw, 724px" /> WinRM – Ports 
 From a system that has already local administrator access and these privileges are shared with the target system the PowerShell Invoke-Command can be used for command execution over the WinRM service. 
 
Invoke-Command -ComputerName TARGET -ScriptBlock { dir c:\ }
 
 WinRM – Command Execution 
" data-large-file="https://pentestlab.blog/wp-content/uploads/2018/05/winrm-command-execution.png?w=760" loading="lazy" class="alignnone size-full wp-image-15348" src="https://pentestlab.blog/wp-content/uploads/2018/05/winrm-command-execution.png?w=760" alt="WinRM - Command Execution" srcset="https://pen

*Disproof:* Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“From a system that has already local administrator access and these privileges a”) does not occur under a test that isolates that control.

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

*Disproof:* Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“WinRM stands for Windows Remote Management and is a service that allows administ”) does not occur under a test that isolates that control.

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

*Disproof:* Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“WinRM stands for Windows Remote Management and is a service that allows administ”) does not occur under a test that isolates that control.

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

*Disproof:* Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“WinRM stands for Windows Remote Management and is a service that allows administ”) does not occur under a test that isolates that control.

**Upon exploitation the module will attempt to modify the PowerShell execution policy to allow execution of unsigned scripts.**

nrm-code-execution-module-configuration.png 671w, https://pentestlab.blog/wp-content/uploads/2018/05/metasploit-winrm-code-execution-module-configuration.png?w=150&h=38 150w, https://pentestlab.blog/wp-content/uploads/2018/05/metasploit-winrm-code-execution-module-configuration.png?w=300&h=75 300w" sizes="(max-width: 671px) 100vw, 671px" /> Metasploit – WinRM Code Execution Module Configuration 
 Upon exploitation the module will attempt to modify the PowerShell execution policy to allow execution of unsigned scripts. Then a PowerShell script will be written into disk and executed automatically in order to return a Meterpreter session. The module will also attempt to migrate into a SYSTEM level process to avoid loss of the shell due to time limit restriction of WinRS. 
 Metasploit – WinRM Code Execution 
" data-large-file="https://pentestlab.blog/wp-content/uploads/2018/05/metasploit-winrm-code-execution.png?w

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Upon exploitation the module will attempt to modify the PowerShell execution policy to all".

**Upon exploitation the module will attempt to modify the PowerShell execution policy to allow execution of unsigned scripts.**

nrm-code-execution-module-configuration.png 671w, https://pentestlab.blog/wp-content/uploads/2018/05/metasploit-winrm-code-execution-module-configuration.png?w=150&h=38 150w, https://pentestlab.blog/wp-content/uploads/2018/05/metasploit-winrm-code-execution-module-configuration.png?w=300&h=75 300w" sizes="(max-width: 671px) 100vw, 671px" /> Metasploit – WinRM Code Execution Module Configuration 
 Upon exploitation the module will attempt to modify the PowerShell execution policy to allow execution of unsigned scripts. Then a PowerShell script will be written into disk and executed automatically in order to return a Meterpreter session. The module will also attempt to migrate into a SYSTEM level process to avoid loss of the shell due to time limit restriction of WinRS. 
 Metasploit – WinRM Code Execution 
" data-large-file="https://pentestlab.blog/wp-content/uploads/2018/05/metasploit-winrm-code-execution.png?w

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Upon exploitation the module will attempt to modify the PowerShell execution policy to all".

**A WSMan listener is a complete authenticated remote-execution channel, so a stolen domain credential is consumed by creating a PowerShell Remoting session on the next host rather than by exploiting anything on that host.**

What the primitive gives you: remote command execution inside the target's security context. Microsoft's Blackbyte case study records the actor using RDP and PowerShell remoting to obtain access to other servers in the environment, including domain controllers, so the WinRM session was the lateral-movement primitive rather than a code-exploit one. The precondition the next link needs is membership of the Administrators group, since PowerShell Remoting only allows connections from members of the Administrators group by default; sessions then run under the user's context so all operating system access controls apply. Observation that proves the segment: a WSMan CreateShell against the target returns a ShellId and the echoed command output is the target host's, not the local one. Note that WinRM encrypts traffic after initial authentication regardless of HTTP or HTTPS, so the observable is the listener exchange, not cleartext commands.

*Disproof:* If the target has no WSMan listener, or the account is not in the local Administrators group and no JEA or group-delegated remoting is configured, CreateShell fails with an authorization error and there is no execution channel, however valid the credential is.

**WinRM establishes a SOAP-over-HTTP session to a remote computer that runs commands as the authenticated user, so an exposed WinRM listener is a remote execution surface rather than only a management interface.**

WinRM is the Microsoft implementation of WS-Management, SOAP-based and firewall-friendly, and Microsoft documents it as establishing a session with a remote computer over that protocol rather than over DCOM. That distinction has a security reading: because it is HTTP, it is reachable wherever HTTP is allowed, and because it runs commands rather than only querying, it is an execution surface. Microsoft's own guidance on the protocol notes it supports management data from both Windows and non-Windows implementations, so a permissive listener is not confined to the Windows estate. The detection baseline is the TrustedHosts list plus listener configuration: WinRM configured to accept connections from hosts that should not reach it is the finding. MITRE's mitigations for the technique are correspondingly blunt — disable the service, or confine it to specific enclaves with host firewall rules and separate accounts.

*Disproof:* If the WinRM listener is disabled, or requires HTTPS with certificate-based authentication and is restricted to an explicit TrustedHosts list that excludes untrusted hosts, then remote command execution over WinRM is not reachable.

**Windows Remote Management is an authenticated remote interaction channel built on the WS-Management protocol, so a valid account with remote execution rights over WinRM gets command execution on the remote host without any additional exploit.**

Authenticated channel access is the mechanism, because the protocol session itself is the execution primitive. Test procedure: record the response of an unauthenticated probe to the WinRM endpoint as the baseline, then authenticate with a test account that holds remote management rights and execute a benign command and compare the command output against the baseline and against an account without remote management rights as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when the authenticated probe returns no command output and the response matches the unauthenticated baseline, so the test account has no WinRM execution channel The distinguishing check is the command output for the authenticated account versus the response for the unauthenticated baseline probe If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

**Adversaries use valid accounts over Windows Remote Management to move laterally, so credential validity and account membership decide the WinRM exposure independently of any service vulnerability.**

Valid account movement is the mechanism, because the protocol trusts the credential and the membership rather than any exploit. Test procedure: record the remote execution response for an account that holds remote management membership as the baseline, then test the identical probe with an account of equal password strength outside the membership and compare both session results against the baseline and against an unauthenticated probe as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when both accounts are denied identically and the session results match the unauthenticated control, so valid account membership does not open the WinRM channel The distinguishing check is the session result for the member account versus the session result for the non-member account on the same host and probe If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

## Variations

**A local administrator credential from the source host can be reused for WinRM only when the same local account and password exist on the target; a domain credential is not required, but unique local administrator passwords break the hop.**

Local administrator reuse is a credential-matching condition, not a universal bypass. When the source host's local administrator password is shared with the destination, Invoke-Command can authenticate over WinRM and execute commands on the target. The same test over a target with a different local administrator password fails even though the account name and group membership match. The operator should therefore test the credential on the destination rather than assuming that local administrator on host A implies local administrator on host B, and should record the destination's local account identity in the evidence.

*Disproof:* The reuse finding fails when the destination has a different local administrator password, when the account does not exist on the destination, or when the authentication succeeds only with a domain credential rather than the reused local account.

**A WinRM variant over HTTPS on 5986 exposes the same remote management service with encrypted transport, because the endpoint accepts SOAP over 5986 with the same authentication methods.**

Test procedure: record the response on 5985 as the baseline, then probe 5986 and compare the transport and authentication challenge against the baseline and against a closed port as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A SOAP response over 5986 that accepts the same credentials shows the HTTPS variant.

*Disproof:* Refuted when 5986 is closed or challenges differently with no SOAP endpoint, so the HTTPS variant is not present. The distinguishing check is the 5986 response versus the 5985 baseline.

**Local administrator credentials reused over WinRM create a lateral movement variant where a compromised host moves to management targets, because WinRM accepts the same credentials remotely to manage servers.**

Test procedure: record lateral reachability with an invalid credential as the baseline, then attempt WinRM with a valid local administrator credential and compare the remote management result against the baseline and against a non-WinRM host as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A management command that succeeds on a WinRM target with the credential but fails on a non-WinRM host shows the lateral variant.

*Disproof:* Refuted when a valid local administrator credential cannot manage a WinRM target and the result matches the invalid-credential baseline, so no lateral movement occurred. The distinguishing check is the management result with the valid credential versus the invalid baseline.

**A WinRM variant lets adversaries exploit Windows Remote Management for lateral movement by executing commands remotely, because WinRM accepts remote command execution over the management service.**

Test procedure: record the remote command output for an authorized administrator as the baseline, then execute the same command from another host and compare the output against the baseline and against an unauthorized account as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. Remote command output from the second host with administrator credentials that matches the baseline proves WinRM lateral movement.

*Disproof:* Refuted when remote execution fails and the result matches the unauthorized control, so WinRM did not execute remotely. The distinguishing check is the remote output versus the baseline.

**A WinRM variant interacts with remote systems using Windows Remote Management with Valid Accounts, so an authenticated WinRM session can perform actions as the logged-on user on the remote host.**

The sub-form is Valid-Account WinRM access: adversaries may use Valid Accounts to interact with remote systems using Windows Remote Management, and may then perform actions as the logged-on user. The probe opens a WinRM session with a low-privilege account and compares the commands it can execute with an administrative baseline, verifying the variant when the low-privilege WinRM session executes commands on the remote host. Probe procedure: send a baseline request for an object the caller owns and record the response, then replay the same endpoint with one parameter changed and compare the response bodies, status codes and headers against the baseline. A differential that returns another identity's data on the changed request but not on the baseline verifies the variant; a response that matches the baseline refutes it for that endpoint. Verify each candidate with a second account so the comparison is between two real principals, not between a request and an assumption.

*Disproof:* Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the low-privilege WinRM session cannot execute commands and matches the denial baseline, showing WinRM enforces privilege.

**A WinRM variant accesses WMI over WinRM, so the same authenticated WinRM session that executes commands can also reach WMI functions on the remote system.**

The sub-form is WinRM-to-WMI access: adversaries using WinRM remotely execute commands, launch child processes or access WMI. The probe invokes a WMI function through the WinRM session and compares the result with a direct local WMI baseline, verifying the variant when the remote WMI call succeeds over WinRM. Probe procedure: send a baseline request for an object the caller owns and record the response, then replay the same endpoint with one parameter changed and compare the response bodies, status codes and headers against the baseline. A differential that returns another identity's data on the changed request but not on the baseline verifies the variant; a response that matches the baseline refutes it for that endpoint. Verify each candidate with a second account so the comparison is between two real principals, not between a request and an assumption.

*Disproof:* Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the remote WMI call is denied and matches the baseline denial, showing WinRM does not grant WMI access to that account.

**Disabling or removing the WinRM service is the control that removes this lateral movement path, so a host with the service disabled is not exposed even if the account credentials are known.**

Service state is the binary control, because the channel exists only while the service answers. Test procedure: record the remote execution response through WinRM on a test host as the baseline, then disable the WinRM service on the same host and repeat the identical authenticated probe and compare the response against the baseline and against a host where the service was never installed as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when the authenticated probe still executes after the service is disabled and returns output identical to the baseline, so the service state does not control the channel The distinguishing check is the authenticated command output after service disablement versus the authenticated command output in the enabled baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

**Restricting WinRM to separate accounts and permissions in locked-down enclaves confines remote execution to those enclaves, so credentials outside the enclave do not reach WinRM on hosts inside it.**

Account scoping is a distinct sub-form because the same host answers differently depending on which account authenticates. Test procedure: record the remote execution response with an enclave-scoped account as the baseline, then attempt the identical authentication with an account outside the enclave and compare the session result against the baseline and against an unauthenticated probe as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when the outside-enclave account authenticates and executes identically to the enclave account, so account scoping does not confine WinRM access The distinguishing check is the authentication result for the outside-enclave account versus the authentication result for the enclave-scoped account on the same host If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

## Technology / Framework Considerations

Not yet researched.

## API Considerations

Not yet researched.

## Attack Chains

- `chain.winrm.auto.01` — winrm: observe, exercise, confirm (goal: `Establish, exercise and confirm a winrm condition on an authorised target without relying on anyone else's data.`)

## Real-World Examples

Not yet researched.

## Common False Positives

**WinRM over HTTP is not a cleartext-credential finding, because the session is encrypted after initial authentication.**

Discard when the write-up claims cleartext credentials travel over 5985: per the vendor statement quoted in the research, PowerShell remoting encrypts all communication after initial authentication with a per-session AES-256 symmetric key regardless of transport. It survives when unencrypted channel allowance plus Basic authentication is configured, which does expose the credential itself.

*Disproof:* Would be wrong for a pre-authentication handler or a third-party module that logs or proxies the Basic header itself.

**An open TCP 5985 listener is the PowerShell remoting default, not a WinRM exposure; the finding needs a working remote session.**

Discard when the only observation is that port 5985 answered: the service is enabled as part of normal server administration and the tooling notes that using it requires administrator-level credentials the tester does not hold. It survives when an authenticated remote PowerShell session was established and a command ran as SYSTEM or an administrator.

*Disproof:* Would be wrong where the listener accepts anonymous or unencrypted Basic authentication, because then no credentials are needed at all.
**Hypothesis:** WinRM over HTTP is not a cleartext-credential finding, because the session is encrypted after initial authentication.
- Invalidated by: Would be wrong for a pre-authentication handler or a third-party module that logs or proxies the Basic header itself.
- **Rejection rule:** WinRM over HTTP is not a cleartext-credential finding, because the session is encrypted after initial authentication.

**Hypothesis:** An open TCP 5985 listener is the PowerShell remoting default, not a WinRM exposure; the finding needs a working remote session.
- Invalidated by: Would be wrong where the listener accepts anonymous or unencrypted Basic authentication, because then no credentials are needed at all.
- **Rejection rule:** An open TCP 5985 listener is the PowerShell remoting default, not a WinRM exposure; the finding needs a working remote session.

**Hypothesis:** WinRM answering on a port proves remote code execution
- Invalidated by: the low-privilege session could run only read-only inventory commands and administrative execution was denied, so no code execution occurred
- **Rejection rule:** a listening WinRM service is not execution; require a low-privilege session to actually run attacker-chosen code before reporting

**Hypothesis:** A WinRM listener open to the network proves unauthenticated access
- Invalidated by: the unauthenticated request was rejected and only the authenticated request received a response, so authentication was enforced
- **Rejection rule:** an open listener is not unauthenticated access; require an unauthenticated request to succeed before claiming exposed WinRM

## Validation

**WinRM can be invoked from the winrm command line tool and from PowerShell, so both paths must be tested before a host is called free of WinRM execution.**

Two invocation paths to the same channel mean a single blocked path does not close the exposure. Test procedure: record the response when invoking the benign command through the winrm command line interface as the baseline, then invoke the identical command through PowerShell WinRM cmdlets and compare both outputs against the baseline and against a host with the WinRM service stopped as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when both invocation paths return no output and match the service-stopped control, so neither the command line tool nor PowerShell reaches a WinRM session The distinguishing check is the command output via PowerShell WinRM cmdlets versus the command output via the winrm command line interface for the same probe command If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

**WinRM over HTTP on port 5985 that accepts Kerberos, NTLM or Basic authentication proves remote management exposure when an authenticated session executes a command remotely.**

Test procedure: record the response for a closed port as the baseline, then probe 5985 and compare the authentication challenge and command execution against the baseline and against 5986 as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A remote command that executes over 5985 after authentication shows WinRM exposure.

*Disproof:* Refuted when 5985 refuses connections or rejects all credentials with no remote command execution, so WinRM is not exposed there. The distinguishing check is the command result over 5985 versus the closed-port baseline.

**PowerShell Remoting enabled by default on Windows Server shows WinRM exposure from the default configuration, because the service accepts remote commands without additional enablement.**

Test procedure: record the response for PowerShell Remoting on a host where it was never enabled as the baseline, then probe WinRM on a default server and compare the remote command capability against the baseline and against a disabled service as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A remote command that succeeds on a default server but not on a disabled host shows default exposure.

*Disproof:* Refuted when a default server refuses remote PowerShell commands the same as a disabled host, so remoting is not enabled by default there. The distinguishing check is the remote command result on the default server versus the disabled baseline.

**A WinRM test verifies an open port 5985 is a usable WinRM session by probing the WinRM service response and comparing it against a banner-only baseline.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe TCP 5985 with a WinRM request and compare the response against a plain banner grab; verify the session only when the WinRM protocol negotiates and the remote command response returns. A banner that merely mentions WinRM without a session response fails the test. Replay from a second host to confirm reachability.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a live WinRM service from a port that only looks like WinRM.

**An open TCP 5985 or 5986 listener is not a WinRM finding; proof requires a WSMan session that executes a command as the authenticated user and returns target-specific output.**

Port discovery and remote execution are separate observations. A host with 5985 open has the WinRM service listening, but the service can still reject the credential, the principal can lack the required group membership, or the WSMan configuration can disable the session. MITRE describes WinRM as a protocol that lets a user interact with a remote system, including running an executable and modifying services; that interaction is the finding. Use Test-WSMan for protocol reachability, then Invoke-Command or an equivalent client to run a benign command and capture target-specific output such as the hostname or a unique marker. A listener alone is only an exposure signal.

*Disproof:* The WinRM finding fails when the client only opened TCP 5985/5986 or received a protocol banner, and no authenticated WSMan session executed a command on the target.

**A WinRM exposure is proven only when an authenticated session executes a command and returns its output, rather than when a TCP listener on the WinRM port merely accepts connections.**

Session execution is the falsifiable line between an open port and a usable remote execution channel. Test procedure: probe the port with a bare connection and record the connection result as the baseline, then attempt an authenticated command execution through the WinRM session and compare the returned output against the baseline and against a port that accepts connections but serves no WinRM protocol as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when the authenticated command returns nothing and the output matches the banner-only control port, so the listener is not a usable WinRM session The distinguishing check is the command output from the authenticated WinRM session versus the output of the banner-only control port If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

## Impact

Not yet researched.

## Related Bug Classes

Not yet researched.

## References

- **attack.mitre.org** (taxonomy)
  - <https://attack.mitre.org/techniques/T1021/006/>
- **elastic.co** (docs)
  - <https://www.elastic.co/guide/en/security/current/prebuilt-rule-8-19-34-incoming-execution-via-winrm-remote-shell.html>
- **learn.microsoft.com** (docs)
  - <https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security>
  - <https://learn.microsoft.com/en-us/windows/win32/winrm/portal>
- **microsoft.com** (research)
  - <https://www.microsoft.com/en-us/security/blog/2023/07/06/the-five-day-job-a-blackbyte-ransomware-intrusion-case-study/>
- **pentestlab.blog** (docs)
  - <https://pentestlab.blog/2018/05/15/lateral-movement-winrm/>
- **stationx.net** (docs)
  - <https://www.stationx.net/powershell-remoting/>

Every item above is gated on >= 2 distinct publisher hosts (`wks/quality.py`, rule R1). Publisher diversity, not citation count, is what makes these corroborated.
