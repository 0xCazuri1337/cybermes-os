<!-- GENERATED from db/wks.db — do not edit -->
# SMB/CIFS Abuse

## Definition

SMB carries authentication, file access and remote execution, and its signing configuration decides whether a captured authentication can be relayed.

- **CWE:** CWE-732
- **OWASP:** None
- **Surface:** net
- **Aliases:** ["smb", "cifs", "null session", "guest session", "smb signing", "smb1", "named pipe coercion", "share enumeration", "psexec"]

Canonical home for `smb`. Rendered from `db/wks.db` by `tools/taxonomy/build_taxonomy.py` — edit the rows, not this file.

## Root Cause

Not yet researched.

## Preconditions

Not yet researched.

## Attack Surface

Surface: **net**.

The entry points and enabling conditions for this surface are enumerated under **Preconditions**; the observable signals are under **Detection**.

## Detection

**A server that still answers SMB_COM_NEGOTIATE with an SMBv1 dialect (NT LM 0.12) leaves a transaction path whose integrity check is a per-message bit in the SMB header rather than a property of the established session, and it is that path the pre-authentication primitives are written against, so a differential proving that SMB2 signing closes a relay path establishes nothing about this host.**

Read the dialect list before anything else. Send an SMB_COM_NEGOTIATE that offers only SMBv1 dialects (NT LM 0.12 and earlier), record the returned DialectIndex and the SecurityMode bits, then repeat the same probe offering only SMB 2.0.2 through 3.1.1 and compare the two answers. If the first probe is answered with a dialect index selecting NT LM 0.12, SMB1 is present on this host. In the SMB1 header the integrity check is the SECURITY_SIGNATURE bit of the Flags2 field on each individual message, and a bit that is not set means the message was not integrity checked, so the inbound/outbound signing requirements that decide whether an SMB2 session is signed do not cover this path at all. The dialect index alone is a lead; the second half of the test is what shows whether anything is exposed. Follow the dialect selection with a minimal SMBv1 transaction and record the STATUS the server returns. STATUS_NOT_IMPLEMENTED, or a connection the server drops during the transaction, closes the path; a STATUS showing the request was parsed and executed is what is worth chasing. Record the raw NEGOTIATE response bytes next to the transaction STATUS, because the dialect index is the only field that distinguishes a host that still speaks SMBv1 from a modern host that merely listens on tcp/445.

*Disproof:* Wrong when the NEGOTIATE response contains no SMBv1 dialect at all - DialectIndex 0xFFFF, or a dialect list holding only SMB 2.0.2 through 3.1.1 - and the same host terminates a connection that offers only NT LM 0.12: the SMB1 transaction path does not exist there, no pre-authentication primitive can reach it, and an SMB2 signing differential is the only relevant test. The claim is also not a statement of exploitability: a host that returns the SMBv1 dialect and then refuses the transaction primitive outright (patched for MS17-010) has the surface but no working primitive on it, which makes the dialect a lead to record rather than a finding to file.

**A convincing observation for this class is: The observable that triggers this false positive is a share enumeration against an internal Windows host returning C$, ADMIN$ and IPC$ - names that appear on essentially every domain-joined machine because the Lanman Server enables them so that administrators and management software can drive hosts remotely over SMB.**

Derived from smb.fp_rule.admin_shares_present_is_default_windows, which states the boundary for this class. The observation above is what a report must contain to be believed: an artifact the reviewer can re-check, not a claim the hunter asserts. A finding without it is an assertion.

*Disproof:* Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (smb.fp_rule.admin_shares_present_is_default_windows) states the full boundary.

## Exploitation

**For all exercises, we will assume that the target company Inlanefreight has hired us to perform an in-depth penetration test with a heavy focus on AD security, where stealth and bypassing stringent security controls are not a requirement.**

ls of the assessment. The tools listed above will be covered in other modules. 
 
 Next Steps 
 During this module, we will target a fictional company called INLANEFREIGHT with the internal domain INLANEFREIGHT.LOCAL . The module sections will build on each other, culminating in a mock penetration testing skills assessment to showcase our skills before moving on to the next module in this series. For all exercises, we will assume that the target company Inlanefreight has hired us to perform an in-depth penetration test with a heavy focus on AD security, where stealth and bypassing stringent security controls are not a requirement. 
 
 Module Exercises 
 Throughout this module, you will connect to various target hosts via the Remote Desktop Protocol (RDP) to complete the exercises. Any necessary credentials will be provided with each exercise, and the RDP connection can be made via xfreerdp from the Pwnbox as follows: 
 xfreerdp /v: /u:htb-student /p: 
 
 Any necessary tools can be found in the c:\tools directory after logg

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "For all exercises, we will assume that the target company Inlanefreight has hired us to pe".

**Kerberos is an authentication protocol that allows users to authenticate and access services on a potentially insecure network.**

his covers common methods while emphasizing real-world misconfigurations and flaws that we may encounter during an assessment. There are many additional "edge-case" possibilities not covered in this module. We will cover both modern and legacy Windows Server and Desktop versions that may be present in a client environment. 
 
 
 
 Kerberos Attacks 
 
 
 Hard 
 
 
 23 Sections 
 
 Reward: +100 
 
 Kerberos is an authentication protocol that allows users to authenticate and access services on a potentially insecure network. Due to its prevalence throughout an Active Directory environment, it presents us with a significant attack surface when assessing internal networks. This module will explain how Kerberos works thoroughly and examines several scenarios to practice the most common attacks against it from multiple perspectives. 
 
 
 
 NTLM Relay Attacks 
 
 
 Hard 
 
 
 10 Sections 
 
 Reward: +100 
 
 The NTLM aut

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Kerberos is an authentication protocol that allows users to authenticate and access servic".

**Buffer overflows are common vulnerabilities in software applications that can be exploited to achieve remote code execution (RCE) or perform a Denial-of-Service (DoS) attack.**

indows and Active Directory, defining and enforcing access to the various system resources. This mini-module will cover enumerating and attacking common DACL misconfigurations, allowing us to escalate our privileges horizontally and vertically and move laterally across an Active Directory network. 
 
 
 
 Stack-Based Buffer Overflows on Linux x86 
 
 
 Medium 
 
 
 13 Sections 
 
 Reward: +10 
 
 Buffer overflows are common vulnerabilities in software applications that can be exploited to achieve remote code execution (RCE) or perform a Denial-of-Service (DoS) attack. These vulnerabilities are caused by insecure coding, resulting in an attacker being able to overrun a program's buffer and overwrite adjacent memory locations, changing the program's execution path and resulting in unintended actions. 
 
 
 
 Stack-Based Buffer Overflows on Windows x86 
 
 
 Medium 
 
 
 11 Sections 
 
 Reward: +10 
 
 This module is your first step into Windows Binary Exploitati

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Buffer overflows are common vulnerabilities in software applications that can be exploited".

**We will discuss how to identify, exploit, and prevent TLS attacks.**

s attack scenarios, such as targeting SSH, FTP, and web login forms. 
 
 
 
 HTTPs/TLS Attacks 
 
 
 Medium 
 
 
 15 Sections 
 
 Reward: +100 
 
 This module covers details on Transport Layer Security (TLS) and how it helps to make HTTP secure with the widely used HTTPS. That includes how TLS works, how TLS sessions are established, common TLS misconfigurations, as well as famous attacks on TLS. We will discuss how to identify, exploit, and prevent TLS attacks. 
 
 
 
 Cross-Site Scripting (XSS) 
 
 
 Easy 
 
 
 10 Sections 
 
 Reward: +20 
 
 Cross-Site Scripting (XSS) vulnerabilities are among the most common web application vulnerabilities. An XSS vulnerability may allow an attacker to execute arbitrary JavaScript code within the target's browser and result in complete web application compromise if chained together with other vulnerabilities. This mo

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will discuss how to identify, exploit, and prevent TLS attacks.".

**An XSS vulnerability may allow an attacker to execute arbitrary JavaScript code within the target's browser and result in complete web application compromise if chained together with other vulnerabilities.**

widely used HTTPS. That includes how TLS works, how TLS sessions are established, common TLS misconfigurations, as well as famous attacks on TLS. We will discuss how to identify, exploit, and prevent TLS attacks. 
 
 
 
 Cross-Site Scripting (XSS) 
 
 
 Easy 
 
 
 10 Sections 
 
 Reward: +20 
 
 Cross-Site Scripting (XSS) vulnerabilities are among the most common web application vulnerabilities. An XSS vulnerability may allow an attacker to execute arbitrary JavaScript code within the target's browser and result in complete web application compromise if chained together with other vulnerabilities. This module will teach you how to identify XSS vulnerabilities and exploit them. 
 
 
 
 Session Security 
 
 
 Medium 
 
 
 14 Sections 
 
 Reward: +20 
 
 Maintaining and keeping track of a user's session is an integral part of web applications. It is an area that requires extensive testing to ensure it is set up robustly and securely. This module covers the most common attacks and vulnerabilit

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "An XSS vulnerability may allow an attacker to execute arbitrary JavaScript code within the".

**This module covers the most common attacks and vulnerabilities that can affect web application sessions, such as Session Hijacking, Session Fixation, Cross-Site Request Forgery, Cross-Site Scripting, and Open Redirects.**

compromise if chained together with other vulnerabilities. This module will teach you how to identify XSS vulnerabilities and exploit them. 
 
 
 
 Session Security 
 
 
 Medium 
 
 
 14 Sections 
 
 Reward: +20 
 
 Maintaining and keeping track of a user's session is an integral part of web applications. It is an area that requires extensive testing to ensure it is set up robustly and securely. This module covers the most common attacks and vulnerabilities that can affect web application sessions, such as Session Hijacking, Session Fixation, Cross-Site Request Forgery, Cross-Site Scripting, and Open Redirects. 
 
 
 
 SQL Injection Fundamentals 
 
 
 Medium 
 
 
 17 Sections 
 
 Reward: +10 
 
 Databases are an important part of web application infrastructure and SQL (Structured Query Language) to store, retrieve, and manipulate information stored in them. SQL injection is a code injection technique used to take advantage of coding vulnerabilities and inject SQL queries via an application to bypass aut

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This module covers the most common attacks and vulnerabilities that can affect web applica".

**Anonymous or guest access to an SMB share, and the enumeration that reveals it, is the usual route to credentials or a file drop on a Windows target.**

In practice on HTB this shows up as: | `crackmapexec smb <FQDN/IP> --shares -u '' -p ''`                              | Enumerating SMB shares using null session authentication.  |
| `enum4linux-ng <FQDN/IP> -A`                                                   | **SMB enumeration using enum4linux-ng in aggressive mode** |
| `smb: \> tarmode`<br>`smb: \> recurse`<br>`smb: \> prompt`<br>`smb: \> mget *` | Download all files in smbclient                            |
| `netexec smb 10.10.11.35 -u 'guest' -p '' --rid-brute`                         | RID Brute (users)                                          |
Mount a SMB server in Linux: `sudo mount -t cifs -o username=plaintext,password=Password123,domain=. //192.168.220.129/Finance /mnt/Finance`

Write-up provenance: ajcriado/htb-writeups :: Cheatsheets/Mix-OSCP-CPTS/Footprinting Services.md (2508 words, classified network).

*Disproof:* Refuted when the share requires authentication and rejects guest/anonymous sessions, and no share permits a write, so the share yields neither credentials nor a file drop.

**SMB is not only file transfer: an authenticated SMB session is a remote execution channel, which is why administrative shares are worth more to an adversary than the data on them.**

Because SMB carries file access, remote procedure calls and remote execution over one authenticated session, a share write is a staging step rather than an endpoint — the file lands and something else runs it. ATT&CK names the executions that ride the same authenticated SMB/RPC session: scheduled task, service execution and WMI. That changes the priority order for hunting: a host that writes a file to a remote administrative share and a host that then connects to create a service on that target are one incident, not two. NetBIOS is the naming and transport layer underneath, which is why the original NetBIOS-over-TCP specification still matters for understanding why a name resolution answer can direct a client to the adversary's listener. The practical control is signing: where SMB signing is not required, an intercepted or coerced authentication is reusable; where it is required, the relay and coercion variants close even though the file transfer does not.

*Disproof:* If the target host requires SMB signing and has no administrator shares exposed, then a captured or coerced SMB authentication cannot be relayed or used for remote execution and only ordinary file access is possible.

**An SMB client that is granted a write-caching opportunistic lock reads and writes the file out of its own cache under the file id the server assigned, so a server that hands the same file id to two different files collapses both onto one client cache key and the client returns the other file's data, meaning the bytes a victim reads over SMB are not necessarily the bytes sitting on the share.**

Reproduce the collision the way it was found: put two files of clearly different sizes on one share, open both over SMB from a Windows client, and record the length each open reports back. A length that belongs to the other file is the signal. Then separate a cache-key collision from a transfer error by asking the server for the same two files locally and comparing the file ids it hands out - on Samba, samba-tool ntacl getdosinfo shows the itime that becomes the id; on Windows, fsutil file queryfileid shows the id itself - and check whether the two values are equal. The mechanism is the read and write cache the client keeps while it holds the lock: the client asks for an opportunistic lock when it opens the file, the server grants it whenever other factors make it possible, and while the lock stands the client works on its local copy and synchronises only when the server breaks the lock. A duplicate file id is therefore all that is needed to make one cache key serve two distinct files. Record whether write caching was granted at all, because the discrepancy cannot arise on a share that refuses oplocks or breaks the lock immediately, and record the oplock break or lease break that ends it, because that is the moment the poisoned cache is discarded and the true content re-read.

*Disproof:* Wrong when the server never grants a write-caching opportunistic lock - a share configured with oplocks disabled, or one that breaks the lock on every conflicting open - because each client read then goes back to the server for the bytes and no cache key can serve another file's data, so the length the client reports always tracks the file on the share. Also wrong where the two paths really are issued distinct file ids and the client-side length always matches the server-side file: the differential to record is the two file ids against the two reported lengths, and when they agree the claim does not hold.

## Variations

**An SMB variant executes a service through psexec over an admin share and returns a process on the target host.**

Variant behavior: An SMB variant executes a service through psexec over an admin share and returns a process on the target host. Probe the request, compare the response against a baseline request that lacks the target condition, and verify the outcome before relying on it. Record the request result as a differential against the baseline.

*Disproof:* Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.

**An SMB variant relays an NTLM authentication to a share and obtains share access as the relayed account.**

Variant behavior: An SMB variant relays an NTLM authentication to a share and obtains share access as the relayed account. Probe the request, compare the response against a baseline request that lacks the target condition, and verify the outcome before relying on it. Record the request result as a differential against the baseline.

*Disproof:* Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.

**An SMB variant uses valid accounts and admin shares to move laterally to a host and execute a process as the account.**

Variant behavior: An SMB variant uses valid accounts and admin shares to move laterally to a host and execute a process as the account. Probe the request, compare the response against a baseline request that lacks the target condition, and verify the outcome before relying on it. Record the request result as a differential against the baseline.

*Disproof:* Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.

**An SMB variant uses administrator-level Valid Accounts over SMB and admin shares, so an authenticated SMB session can interact with systems, transfer files and run transferred binaries remotely.**

The sub-form is admin-share access: adversaries may use SMB with administrator-level Valid Accounts to remotely access a networked system, interact with systems using RPCs, transfer files and run transferred binaries through remote execution. The probe authenticates to an admin share with a low-privilege account and compares the access with an administrator baseline, verifying the variant when the low-privilege session can read, write or execute through the share. Probe procedure: send a baseline request for an object the caller owns and record the response, then replay the same endpoint with one parameter changed and compare the response bodies, status codes and headers against the baseline. A differential that returns another identity's data on the changed request but not on the baseline verifies the variant; a response that matches the baseline refutes it for that endpoint. Verify each candidate with a second account so the comparison is between two real principals, not between a request and an assumption.

*Disproof:* Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the low-privilege SMB session is denied share access and matches the denial baseline, showing admin shares enforce privilege.

**An SMB variant moves laterally through file shares, so access to one SMB share on a host becomes a path to interact with file shares on other hosts in the network.**

The sub-form is share-based lateral movement: adversaries may use SMB to interact with file shares, allowing them to move laterally throughout a network. The probe lists shares reachable from a compromised host and compares access to a share on a second host with a baseline host that has no share, verifying the variant when the second host's share is reachable and usable from the first. Probe procedure: send a baseline request for an object the caller owns and record the response, then replay the same endpoint with one parameter changed and compare the response bodies, status codes and headers against the baseline. A differential that returns another identity's data on the changed request but not on the baseline verifies the variant; a response that matches the baseline refutes it for that endpoint. Verify each candidate with a second account so the comparison is between two real principals, not between a request and an assumption.

*Disproof:* Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so shares on the second host are unreachable from the first and match the no-share baseline, showing SMB access does not cross hosts.

## Technology / Framework Considerations

Not yet researched.

## API Considerations

Not yet researched.

## Attack Chains

- `reachable-admin-service-to-relayed-credential-to-lateral` — Policy-violating administrative service reachability to relayed server credentials to lateral movement (goal: `credential_theft_and_lateral`)

## Real-World Examples

Not yet researched.

## Common False Positives

**Hidden administrative shares (C$, ADMIN$, IPC$) answering on tcp/445 inside the corporate network are the DEFAULT Windows configuration, not an exposed-share vulnerability; do not file their existence as a finding unless the share is reachable from outside the assessed scope boundary or is created outside the default set (a custom share, a webroot share, or a share added by an operator).**

The observable that triggers this false positive is a share enumeration against an internal Windows host returning C$, ADMIN$ and IPC$ - names that appear on essentially every domain-joined machine because the Lanman Server enables them so that administrators and management software can drive hosts remotely over SMB. Nothing was misconfigured and nothing was disclosed beyond what the host must expose to operate inside a corporate network. The distinction that decides the report is reachability, not existence: an administrative share answered from a host inside the assessed boundary is expected, whereas the same share answered from the public internet, or a share that is not one of the default administrative shares (a custom data share, a webroot such as \\inetpub\\wwwroot, or a share an operator created during deployment), means somebody chose to expose it. So this rule rejects the share-presence observation and asks for the boundary or the non-default name before anything is filed.

*Disproof:* The same share is reachable from a host outside the assessed scope boundary (for example the public internet or a partner network), or the share name is not one of the Windows default administrative shares - a custom data share, an IIS webroot such as \inetpub\wwwroot, or a share created by an operator during deployment - which means somebody chose to expose it.

**SMB traffic originating from a built-in Windows redirection feature or a living-off-the-land tooling pattern is a lookalike and is legitimately not attacker-driven pivoting.**

Two shapes get flagged wrongly. First, netsh interface portproxy is a supported Windows redirection facility: a listen port on one interface forwarding to a different address and port, in the observed case a web port forwarded to 445. That is a documented administrative feature and it produces exactly the traffic shape an assessor reads as an SMB pivot. Second, enumeration and exploitation toolkits deliberately live off the land by abusing built-in AD protocols such as SMB, WMI and WinRM, so an SMB session from a management workstation is often the toolkit doing its job rather than an intruder. Before calling either case lateral movement, establish who configured the redirection, from what management context it was created, and whether the SMB peer is in the tool's documented target list.

*Disproof:* If the portproxy entry is present in the system's own configuration with a documented change owner and a legitimate reason (application load balancer, legacy app redirect), and the SMB peer matches that application's backend, then the traffic is administrative redirection and not attacker pivoting.

**SMB signing not required is only exploitable when a victim that can be coerced also has admin reach to an unsigned target.**

Discard when a scan reported Message signing enabled but not required and nothing was relayed: the BloodHound edge only covers victims with admin access to an unsigned target, and Rapid7 recorded an engagement where signing being not required could not be leveraged at all. It survives when a coerced authentication was actually relayed and authenticated on the second host.

*Disproof:* Would be wrong where the environment has no reachable unsigned target but does expose an unsigned web service such as AD CS enrolment, which gives an equivalent path.

**When the target enforces SMB signing the relay stops at authentication, so a signed-session failure is not a broken-signing finding.**

Discard when the tester reported that authentication succeeded but no session could be used: without the shared session key the attacker cannot generate valid SMB signatures, and modern Windows hosts require signing by default. It survives only when the attacker recovered the session key or the target did not require signing.

*Disproof:* Would be wrong where CVE-2019-1019 style session-key retrieval was possible, since then signing provides no protection against relay.
**Hypothesis:** SMB traffic originating from a built-in Windows redirection feature or a living-off-the-land tooling pattern is a lookalike and is legitimately not attacker-driven pivoting.
- Invalidated by: If the portproxy entry is present in the system's own configuration with a documented change owner and a legitimate reason (application load balancer, legacy app redirect), and the SMB peer matches that application's backend, then the traffic is administrative redirection and not attacker pivoting.
- **Rejection rule:** SMB traffic originating from a built-in Windows redirection feature or a living-off-the-land tooling pattern is a lookalike and is legitimately not attacker-driven pivoting.

**Hypothesis:** SMB signing not required is only exploitable when a victim that can be coerced also has admin reach to an unsigned target.
- Invalidated by: Would be wrong where the environment has no reachable unsigned target but does expose an unsigned web service such as AD CS enrolment, which gives an equivalent path.
- **Rejection rule:** SMB signing not required is only exploitable when a victim that can be coerced also has admin reach to an unsigned target.

**Hypothesis:** SMB-based lateral movement: unexpected SMB sessions from a host that was not an admin workstation
- Invalidated by: the portproxy entry was a sanctioned administrative redirect with a documented owner, and the SMB peer was that application's backend; the toolkit was also living off the land by design, using built-in SMB/WMI/WinRM
- **Rejection rule:** an SMB session from a management or tooling host is not lateral movement until the redirection and the protocol abuse are shown to lack a sanctioned administrative owner

**Hypothesis:** SMB signing disabled proves SMB relay will succeed
- Invalidated by: the relayed authentication was rejected and signing was required on the target, so relay would not succeed
- **Rejection rule:** disabled signing on one host is not relayability; require a relayed authentication to the actual target to succeed

**Hypothesis:** A public SMB share proves data exposure
- Invalidated by: the anonymous session saw only an empty public folder and no data files, so the share exposed nothing sensitive
- **Rejection rule:** a public share is not exposure until it actually contains readable data; list the anonymous view, not just the share name

## Validation

**A relay finding is bounded by the negotiated signing state, so the validation that separates a real relay path from a non-finding is a differential test of the same request with and without a valid signature, not the mere presence of an SMB listener.**

What the primitive gives you: a candidate relay path. Microsoft's signing documentation states that Windows and Windows Server can require outbound signing only, inbound signing only, both, or neither, and that signature mismatches alert users to possible foul play, helping protect deployments against relay and spoofing attacks. Tenable's force-authentication writeup supplies the other half: the credential the first service leaked is only exploitable where it can be replayed, which is precisely what signing state determines. The precondition the next link needs is therefore a specific, measured combination of outbound and inbound policy on the two hosts in the path. Observation that proves the segment: a session with a correct signature succeeds and the same session with an invalid or absent signature is rejected, confirming signing is enforced; the inverse result confirms the path is live.

*Disproof:* If the server accepts unsigned or wrongly-signed SMB sessions on the relevant share, the differential shows no rejection and the relay ceiling is not established by configuration alone; conversely if the server enforces signing on both ends, the relay link is closed and the finding does not hold regardless of listener exposure.

**An SMB test verifies admin share access by comparing an anonymous share request against a baseline authenticated share request.**

Probe procedure: compare SMB admin share access and authentication by issuing the target request and comparing the response with a baseline request that lacks the target condition. Verify the response fields from the probe output before concluding. A differential result between the target and the baseline separates a real vulnerability from a legitimate configuration. Reproduce the request with the same account and record the response compare outcome.

*Disproof:* Wrong if the baseline request shows the same anonymous admin share access to share content and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.

**An SMB test verifies dialect negotiation by comparing a legacy dialect offer against a baseline offer of a modern dialect only.**

Probe procedure: compare SMB dialect negotiation and configuration by issuing the target request and comparing the response with a baseline request that lacks the target condition. Verify the response fields from the probe output before concluding. A differential result between the target and the baseline separates a real vulnerability from a legitimate configuration. Reproduce the request with the same account and record the response compare outcome.

*Disproof:* Wrong if the baseline request shows the same acceptance of a legacy SMB dialect and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.

**An SMB test verifies named pipe access by comparing an authenticated pipe request against a baseline request without authentication.**

Probe procedure: compare SMB named pipe access and authentication by issuing the target request and comparing the response with a baseline request that lacks the target condition. Verify the response fields from the probe output before concluding. A differential result between the target and the baseline separates a real vulnerability from a legitimate configuration. Reproduce the request with the same account and record the response compare outcome.

*Disproof:* Wrong if the baseline request shows the same named pipe access without authentication and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.

**An SMB test verifies null session share enumeration by comparing a null session share listing against a baseline listing with authentication required.**

Probe procedure: compare SMB null session and share enumeration by issuing the target request and comparing the response with a baseline request that lacks the target condition. Verify the response fields from the probe output before concluding. A differential result between the target and the baseline separates a real vulnerability from a legitimate configuration. Reproduce the request with the same account and record the response compare outcome.

*Disproof:* Wrong if the baseline request shows the same share content returned through a null session and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.

**An SMB test verifies the signing state that bounds relay by comparing authenticated behavior on a signing-required target against a baseline signing-disabled target.**

Probe procedure: compare SMB signing state and relay acceptance by issuing the target request and comparing the response with a baseline request that lacks the target condition. Verify the response fields from the probe output before concluding. A differential result between the target and the baseline separates a real vulnerability from a legitimate configuration. Reproduce the request with the same account and record the response compare outcome.

*Disproof:* Wrong if the baseline request shows the same SMB relay acceptance on the target and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.

**To decide this case, observe: Discard when the tester reported that authentication succeeded but no session could be used: without the shared session key the attacker cannot generate valid SMB signatures, and modern Windows hosts require signing by default.**

Derived from smb.fprule.signing_required_ends_relay, which states the false-positive boundary for this class. The observable above is what separates a real finding from the pattern that only looks like one. A hunter who cannot produce this observation in a request/response pair does not have a finding yet.

*Disproof:* This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (smb.fprule.signing_required_ends_relay) states the full boundary.

## Impact

Not yet researched.

## Related Bug Classes

Not yet researched.

## References

- **academy.hackthebox.com** (docs)
  - <https://academy.hackthebox.com/course/preview/active-directory-powerview>
- **attack.mitre.org** (taxonomy)
  - <https://attack.mitre.org/techniques/T1021/002/>
- **bugzilla.samba.org** (report)
  - <https://bugzilla.samba.org/show_bug.cgi?id=14928>
- **datatracker.ietf.org** (standard)
  - <https://datatracker.ietf.org/doc/html/draft-leach-cifs-v1-spec-01>
- **ired.team** (cheatsheet)
  - <https://www.ired.team/offensive-security/lateral-movement/lateral-movement-with-psexec.md>
- **learn.microsoft.com** (docs)
  - <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/>
  - <https://learn.microsoft.com/en-us/security-updates/securitybulletins/2017/ms17-010>
  - <https://learn.microsoft.com/en-us/windows-server/networking/technologies/netsh/netsh-interface-portproxy>
  - <https://learn.microsoft.com/en-us/windows-server/storage/file-server/manage-smb-dialects>
  - <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening>
  - <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
  - <https://learn.microsoft.com/en-us/windows/win32/fileio/opportunistic-locks>
- **mollysec.com** (docs)
  - <https://mollysec.com/posts/smb-signing-and-ntlm-relay-explained/>
- **rapid7.com** (writeup)
  - <https://www.rapid7.com/blog/post/2023/07/13/pentales-old-vulns-new-tricks/>
- **raw.githubusercontent.com** (writeup)
  - <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/04.%20Exploitation/19.%20Attacking%20Common%20Services/Attacking%20Common%20Services.md>
  - <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Cheatsheets/Mix-OSCP-CPTS/Footprinting%20Services.md>
- **redcanary.com** (research)
  - <https://redcanary.com/threat-detection-report/techniques/windows-admin-shares/>
- **rfc-editor.org** (standard)
  - <https://www.rfc-editor.org/rfc/rfc1002.html>
- **securelist.com** (research)
  - <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
- **specterops.io** (research)
  - <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/>
- **tenable.com** (research)
  - <https://www.tenable.com/blog/cve-2024-8260-smb-force-authentication-vulnerability-in-opa-could-lead-to-credential-leakage>
- **web.mit.edu** (docs)
  - <https://web.mit.edu/samba/swat/help/Samba3-HOWTO/locking.html>

Every item above is gated on >= 2 distinct publisher hosts (`wks/quality.py`, rule R1). Publisher diversity, not citation count, is what makes these corroborated.
