<!-- GENERATED from db/wks.db — do not edit -->
# NTLM Authentication Weaknesses

## Definition

An NTLM challenge can be relayed to a second service, or a captured hash replayed, because NTLM authenticates the connection rather than the channel to it.

- **CWE:** CWE-294
- **OWASP:** None
- **Surface:** ad
- **Aliases:** ["ntlm", "ntlmv1", "relay", "ntlm relay", "name piping", "named pipe", "nbns spoofing", "smb relay", "responder"]

Canonical home for `ad_ntlm`. Rendered from `db/wks.db` by `tools/taxonomy/build_taxonomy.py` — edit the rows, not this file.

## Root Cause

Not yet researched.

## Preconditions

**LDAP signing and Extended Protection for Authentication are target-side controls that can reject a relayed NTLM exchange; a successful relay requires a target service whose signing and channel-binding policy accepts the relayed authentication.**

Before treating a relay attempt as successful, inspect the target's policy. LDAP signing requires each request to be signed, and Extended Protection for Authentication binds the NTLM exchange to the TLS channel so a relayed token from another channel is rejected. A target with either control enforced is not a viable relay destination for that path. The proof is a completed authenticated session on the target, not a captured challenge-response or a reachable listener.

*Disproof:* A relay can fail after the victim authenticates to the attacker because the target rejects the unsigned or channel-mismatched exchange. Do not report a relay from the capture alone; require the target-side session and confirm the target's signing and channel-binding policy.

**NTLM authentication traffic cannot be treated as an anomaly until a per-host baseline of legitimate NTLM authentication has been established for that host.**

NTLM is the default fallback client-server authentication protocol inside Windows networks, so every mixed or downlevel estate produces constant NTLM exchanges that have nothing to do with an adversary. The prerequisite before any NTLM-class assertion is a baseline: which hosts normally speak NTLM, to which services, from which source addresses, and with which accounts. Post-attack work that leans on Kerberos, DNS queries, share access or generic domain-infrastructure protocols is described as virtually indistinguishable from legitimate traffic, and NTLM sits in the same category because the protocol handshake itself carries no adversary marker. Only after the baseline exists does a change - a new NTLM-speaking host, a new target service, a new source for a given host - become testable rather than an artefact of estate age.

*Disproof:* If the estate is homogeneous and every domain-joined host is Kerberos-only with NTLM disabled at the DC and on all clients, then any NTLM handshake is by definition outside the baseline and no per-host baseline work is required to call it anomalous.

**Computer account coercion primitives can be triggered by Authenticated Users, so any authenticated low-privilege account is a prerequisite-satisfying coercer for relay.**

Mechanism: the vulnerable RPC functions accept calls from Authenticated Users, meaning the coercion does not need privileged access. The hunter triggers coercion from a low-privilege authenticated account and compares the resulting authentication against a baseline unauthenticated call that must fail. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if coercion succeeds only from a privileged account or fails from Authenticated Users; then low privilege does not satisfy the prerequisite.

## Attack Surface

Surface: **ad**.

The entry points and enabling conditions for this surface are enumerated under **Preconditions**; the observable signals are under **Detection**.

## Detection

**A detection signal fires when anomalous LLMNR and NBT-NS traffic coincides with unauthorized SMB relay attempts, because the combination distinguishes poisoning from ordinary name resolution noise.**

Mechanism: detection correlates UDP 5355 and UDP 137 anomalies with registry changes re-enabling multicast resolution and with relay attempts. The signal compares the correlated pattern against ordinary LLMNR traffic from a baseline host with no relay attempt. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the same LLMNR and NBT-NS pattern occurs on baseline hosts with no relay attempt; then the pattern is ordinary noise and must not fire.

**A convincing observation for this class is: Adjacent behaviour that produces the same observable result: NTLM authentication traffic cannot be treated as an anomaly until a per-host baseline of legitimate NTLM authentication has been established for that host.**

Derived from ad_ntlm.fp_rule.auto.derived, which states the boundary for this class. The observation above is what a report must contain to be believed: an artifact the reviewer can re-check, not a claim the hunter asserts. A finding without it is an assertion.

*Disproof:* Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_ntlm.fp_rule.auto.derived) states the full boundary.

## Exploitation

**This exposes enterprises to vulnerabilities and exploitation from simple misconfigurations of services and permissions.**

isn't likely to go anywhere any time soon since Microsoft is improving and blending implementations with Azure AD. Another interesting stat to consider is that just in the last two years, Microsoft has had over 2000 reported vulnerabilities tied to a CVE . AD's many services and main purpose of making information easy to find and access make it a bit of a behemoth to manage and correctly harden. This exposes enterprises to vulnerabilities and exploitation from simple misconfigurations of services and permissions. Tie these misconfigurations and ease of access with common user and OS vulnerabilities, and you have a perfect storm for an attacker to take advantage of. With all of this in mind, this module will explore some of these common issues and show us how to identify, enumerate, and take advantage of their existence. We will practice enumerating AD utilizing native tools and languages such as Sysintern

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This exposes enterprises to vulnerabilities and exploitation from simple misconfigurations".

**The most common way to abuse it is to pass to the icon handler a reference to an attacker-controlled path, which would result in a user authentication attempt as soon as the user browses the folder in which the file is located, even if the user doesn’t even click or highlight the file.**

cated, well-known approach that abuses Windows Shell. Windows Shell is the operating system’s user interface. It has extensions and handlers that enrich the user experience, for example, by generating thumbnails/previews or customizing icons. Specially crafted files can manipulate these mechanisms to access arbitrary paths as soon as the operating system “sees” them, without any user interaction. The most common way to abuse it is to pass to the icon handler a reference to an attacker-controlled path, which would result in a user authentication attempt as soon as the user browses the folder in which the file is located, even if the user doesn’t even click or highlight the file. The most notable file types that support this kind of manipulation are: 
 
 Windows Search Connectors (.searchConnector-ms) 
 URL files (.url) 
 Windows Shortcuts (.lnk) 
 Windows Library Files (.library-ms) 
 
 For example, the following URL file would try to load its icon from the path attackerhosticonsurl.icon from the user’s security context, so it authenticates with the user’s credentials.

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The most common way to abuse it is to pass to the icon handler a reference to an attacker-".

**The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facilitates enumeration, attacks, and post-exploitation that can be leveraged against most any domain using multiple network protocols.**

ini-module will cover enumerating and attacking common DACL misconfigurations, allowing us to escalate our privileges horizontally and vertically and move laterally across an Active Directory network. 
 
 
 
 Using CrackMapExec 
 
 
 Medium 
 
 
 27 Sections 
 
 Reward: +100 
 
 Active Directory presents a vast attack surface and often requires us to use many different tools during an assessment. The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facilitates enumeration, attacks, and post-exploitation that can be leveraged against most any domain using multiple network protocols. It is a versatile and highly customizable tool that should be in any penetration tester's toolbox. 
 
 
 
 Linux Privilege Escalation 
 
 
 Easy 
 
 
 28 Sections 
 
 Reward: +20 
 
 Privilege escalation is a crucial phase during any security assessment. During this phase, we attempt to gain access to additional users, hosts, and resources to move closer to the assessment's overall goal. There ar

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facil”) does not occur under a test that isolates that control.

**An attacker can potentially crack a captured NTLM exchange, whether it’s NTLMv1 or NTLMv2, to recover the password if it is not sufficiently strong .**

as a server. 
 
 Additional settings allow restricting or auditing outgoing or incoming NTLM authentication or requiring session security settings, but we won’t elaborate on those. 
 Password Cracking is a Problem 
 There are different tools for capturing NTLM responses for cracking. Responder is the most well-known and widely used tool, but Inveigh and Farmer deserve an honorable mention, too. 
 An attacker can potentially crack a captured NTLM exchange, whether it’s NTLMv1 or NTLMv2, to recover the password if it is not sufficiently strong . In the case of NTLMv1, the NT hash can always be recovered, and it can be abused in a couple of ways. If it is a computer/service account, the attacker can forge an RC4-encrypted Kerberos silver ticket and impersonate a privileged account to the host or the service. The NT hash can also be used for NTLM authentication, without cracking the cleartext password, through the infamous Pass the Hash at

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "An attacker can potentially crack a captured NTLM exchange, whether it’s NTLMv1 or NTLMv2,".

**Then, when the remote service attempts to access the specified path, we’d require authentication and kick off a relay attack.**

, the mechanics of computer account authentication coercion and user account authentication coercion are different. 
 Computer Account Authentication Coercion 
 Computer account authentication coercion typically involves an RPC call to a vulnerable function on a remote host (the relay victim). Specifically, we’d try to call a function that would attempt to access an arbitrary path we can control. Then, when the remote service attempts to access the specified path, we’d require authentication and kick off a relay attack. The remote service would authenticate as the relay victim computer account if the service runs as SYSTEM or NETWORK SERVICE and if it doesn’t impersonate a different context before attempting to access the resource. 
 The two most notable computer authentication coercion primitives are the Printer Bug and PetitPotam . The Printer Bug abuses the function RpcRemoteFindFirstPrinterChangeNotification

*Disproof:* Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Then, when the remote service attempts to access the specified path, we’d requir”) does not occur under a test that isolates that control.

**SQL injection is a code injection technique used to take advantage of coding vulnerabilities and inject SQL queries via an application to bypass authentication, retrieve data from the back-end database, or achieve code execution on the underlying server.**

ra and Medusa, and the importance of strong password practices. It covers various attack scenarios, such as targeting SSH, FTP, and web login forms. 
 
 
 
 SQL Injection Fundamentals 
 
 
 Medium 
 
 
 17 Sections 
 
 Reward: +10 
 
 Databases are an important part of web application infrastructure and SQL (Structured Query Language) to store, retrieve, and manipulate information stored in them. SQL injection is a code injection technique used to take advantage of coding vulnerabilities and inject SQL queries via an application to bypass authentication, retrieve data from the back-end database, or achieve code execution on the underlying server. 
 
 
 
 SQLMap Essentials 
 
 
 Easy 
 
 
 11 Sections 
 
 Reward: +20 
 
 The SQLMap Essentials module will teach you the basics of using SQLMap to discover various types of SQL Injection vulnerabilities, all the way to the advanced enumeration of databases to retrieve all data of interest. 
 
 
 
 Cross-Site Scripting (XSS) 
 
 
 Easy 
 
 
 10 Sections 
 
 Reward: +20 
 
 Cross-Site Scripting (

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "SQL injection is a code injection technique used to take advantage of coding vulnerabiliti".

**While XPath and LDAP injection vulnerabilities can lead to authentication bypasses and data exfiltration, HTML injection in PDF generation libraries can lead to Server-Side Request Forgery (SSRF), Local File Inclusion (LFI), and other common web vulnerabilities.**

real-world deployment settings utilizing intermediary systems such as reverse proxies in front of the web server. We will cover how to identify, exploit, and prevent each of these vulnerabilities. 
 
 
 
 Injection Attacks 
 
 
 Medium 
 
 
 15 Sections 
 
 Reward: +100 
 
 This module covers three injection attacks: XPath injection, LDAP injection, and HTML injection in PDF generation libraries. While XPath and LDAP injection vulnerabilities can lead to authentication bypasses and data exfiltration, HTML injection in PDF generation libraries can lead to Server-Side Request Forgery (SSRF), Local File Inclusion (LFI), and other common web vulnerabilities. We will cover how to identify, exploit, and prevent each of these injection attacks. 
 
 
 
 Abusing HTTP Misconfigurations 
 
 
 Hard 
 
 
 20 Sections 
 
 Reward: +100 
 
 This module covers three common HTTP vulnerabilities: Web Cache Poisoning, Host Header Vulnerabilities, and Session Puzzling or Session Variable Overloading. These vulnerabilities can arise on the HTTP level due to web server

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "While XPath and LDAP injection vulnerabilities can lead to authentication bypasses and dat".

**We will cover how to identify, exploit, and prevent each of them through various methods.**

This module will teach you how to identify and exploit command injection vulnerabilities and how to use various filter bypassing techniques to avoid security mitigations. 
 
 
 
 Web Attacks 
 
 
 Medium 
 
 
 18 Sections 
 
 Reward: +20 
 
 This module covers three common web vulnerabilities, HTTP Verb Tampering, IDOR, and XXE, each of which can have a significant impact on a company's systems. We will cover how to identify, exploit, and prevent each of them through various methods. 
 
 
 
 Attacking Common Applications 
 
 
 Medium 
 
 
 33 Sections 
 
 Reward: +20 
 
 Penetration Testers can come across various applications, such as Content Management Systems, custom web applications, internal portals used by developers and sysadmins, and more. It's common to find the same applications across many different environments. While an application may not be vulnerable in one en

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover how to identify, exploit, and prevent each of them through various methods.".

**This exposes enterprises to vulnerabilities and exploitation from simple misconfigurations of services and permissions.**

isn't likely to go anywhere any time soon since Microsoft is improving and blending implementations with Azure AD. Another interesting stat to consider is that just in the last two years, Microsoft has had over 2000 reported vulnerabilities tied to a CVE . AD's many services and main purpose of making information easy to find and access make it a bit of a behemoth to manage and correctly harden. This exposes enterprises to vulnerabilities and exploitation from simple misconfigurations of services and permissions. Tie these misconfigurations and ease of access with common user and OS vulnerabilities, and you have a perfect storm for an attacker to take advantage of. With all of this in mind, this module will explore some of these common issues and show us how to identify, enumerate, and take advantage of their existence. We will practice enumerating AD utilizing native tools and languages such as Sysintern

*Disproof:* Refuted when: the response is byte-identical to the baseline when the same request is made without the crafted input. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This exposes enterprises to vulnerabilities and exploitation from simple misconf”) does not occur under a test that isolates that control.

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

**These flaws enable attackers to upload malicious files, execute arbitrary commands on the back-end server, and even take control over the entire server and all web applications hosted on it and potentially gain access to sensitive data or cause a service disruption.**

y XSS vulnerabilities and exploit them. 
 
 
 
 File Inclusion 
 
 
 Medium 
 
 
 11 Sections 
 
 Reward: +10 
 
 File Inclusion is a common web application vulnerability, which can be easily overlooked as part of a web application's functionality. 
 
 
 
 File Upload Attacks 
 
 
 Medium 
 
 
 11 Sections 
 
 Reward: +20 
 
 Arbitrary file uploads are among the most critical web vulnerabilities. These flaws enable attackers to upload malicious files, execute arbitrary commands on the back-end server, and even take control over the entire server and all web applications hosted on it and potentially gain access to sensitive data or cause a service disruption. 
 
 
 
 Command Injections 
 
 
 Medium 
 
 
 12 Sections 
 
 Reward: +20 
 
 Command injection vulnerabilities can be leveraged to compromise a hosting server and its entire network. This module will teach you how to identify and exploit command injection vulnerabilities and how to use various filter bypassing techniques to avoid security mitigations. 
 
 
 
 Web Attacks 
 
 
 Medium 
 
 
 18 Se

*Disproof:* Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“These flaws enable attackers to upload malicious files, execute arbitrary comman”) does not occur under a test that isolates that control.

**We will cover how to identify, exploit, and prevent each of these injection attacks.**

This module will teach you how to identify and exploit command injection vulnerabilities and how to use various filter bypassing techniques to avoid security mitigations. 
 
 
 
 Web Attacks 
 
 
 Medium 
 
 
 18 Sections 
 
 Reward: +20 
 
 This module covers three common web vulnerabilities, HTTP Verb Tampering, IDOR, and XXE, each of which can have a significant impact on a company's systems. We will cover how to identify, exploit, and prevent each of them through various methods. 
 
 
 
 Attacking Common Applications 
 
 
 Medium 
 
 
 33 Sections 
 
 Reward: +20 
 
 Penetration Testers can come across various applications, such as Content Management Systems, custom web applications, internal portals used by developers and sysadmins, and more. It's common to find the same applications across many different environments. While an application may not be vulnerable in o

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover how to identify, exploit, and prevent each of these injection attacks.".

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

**We will discuss how to identify, exploit, and prevent each vulnerability.**

ard: +200 
 
 Learn how to improve your JavaScript code's security through Code Review, Static/Dynamic Analysis, Vulnerability Identification, and Patching. 
 
 
 
 Whitebox Attacks 
 
 
 Hard 
 
 
 15 Sections 
 
 Reward: +100 
 
 This module explores several web vulnerabilities from a whitebox approach: Prototype Pollution, Timing Attacks & Race Conditions, and those arising from Type Juggling. We will discuss how to identify, exploit, and prevent each vulnerability. 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 Active Directory Penetration Tester 
 
 The Active Directory Penetration Tester Job Role Path is designed for individuals who aim to develop skills in pentesting large Active Directory (AD) networks and the components commonly found in such environments. This path equips students with the skills needed to evaluate the security of AD environments, navigate complex Win

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will discuss how to identify, exploit, and prevent each vulnerability.".

**These techniques result in an immediate authentication attempt from the victim computer account without user interaction.**

tPotam . The Printer Bug abuses the function RpcRemoteFindFirstPrinterChangeNotification[Ex] in the Print Spooler service, which establishes a connection to an arbitrary path to send notifications about print object status changes. PetitPotam abuses several functions in the Encrypting File System (EFS) service, such as EfsRpcOpenFileRaw, which opens a file in an arbitrary path for backup/restore. These techniques result in an immediate authentication attempt from the victim computer account without user interaction. 
 Authenticated Users are permitted to trigger these computer account authentication coercion attack primitives, allowing almost anyone to initiate the relay attack. 
 User Account Authentication Coercion 
 User account authentication coercion is more complicated and, in some cases, somewhat opportunistic. The classic user account authentication coercion primitives involve planting a reference to

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "These techniques result in an immediate authentication attempt from the victim computer ac".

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

**We will cover how to identify, exploit, and prevent each of these vulnerabilities.**

This module will teach you how to identify and exploit command injection vulnerabilities and how to use various filter bypassing techniques to avoid security mitigations. 
 
 
 
 Web Attacks 
 
 
 Medium 
 
 
 18 Sections 
 
 Reward: +20 
 
 This module covers three common web vulnerabilities, HTTP Verb Tampering, IDOR, and XXE, each of which can have a significant impact on a company's systems. We will cover how to identify, exploit, and prevent each of them through various methods. 
 
 
 
 Attacking Common Applications 
 
 
 Medium 
 
 
 33 Sections 
 
 Reward: +20 
 
 Penetration Testers can come across various applications, such as Content Management Systems, custom web applications, internal portals used by developers and sysadmins, and more. It's common to find the same applications across many different environments. While an application may not be vulnerable in

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover how to identify, exploit, and prevent each of these vulnerabilities.".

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

**An XSS vulnerability may allow an attacker to execute arbitrary JavaScript code within the target's browser and result in complete web application compromise if chained together with other vulnerabilities.**

SQLMap Essentials module will teach you the basics of using SQLMap to discover various types of SQL Injection vulnerabilities, all the way to the advanced enumeration of databases to retrieve all data of interest. 
 
 
 
 Cross-Site Scripting (XSS) 
 
 
 Easy 
 
 
 10 Sections 
 
 Reward: +20 
 
 Cross-Site Scripting (XSS) vulnerabilities are among the most common web application vulnerabilities. An XSS vulnerability may allow an attacker to execute arbitrary JavaScript code within the target's browser and result in complete web application compromise if chained together with other vulnerabilities. This module will teach you how to identify XSS vulnerabilities and exploit them. 
 
 
 
 File Inclusion 
 
 
 Medium 
 
 
 11 Sections 
 
 Reward: +10 
 
 File Inclusion is a common web application vulnerability, which can be easily overlooked as part of a web application's functionality. 
 
 
 
 File Upload Attacks 
 
 
 Medium 
 
 
 11 Sections 
 
 Reward: +20 
 
 Arbitrary file uploads are amo

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "An XSS vulnerability may allow an attacker to execute arbitrary JavaScript code within the".

**Command injection vulnerabilities can be leveraged to compromise a hosting server and its entire network.**

loads are among the most critical web vulnerabilities. These flaws enable attackers to upload malicious files, execute arbitrary commands on the back-end server, and even take control over the entire server and all web applications hosted on it and potentially gain access to sensitive data or cause a service disruption. 
 
 
 
 Command Injections 
 
 
 Medium 
 
 
 12 Sections 
 
 Reward: +20 
 
 Command injection vulnerabilities can be leveraged to compromise a hosting server and its entire network. This module will teach you how to identify and exploit command injection vulnerabilities and how to use various filter bypassing techniques to avoid security mitigations. 
 
 
 
 Web Attacks 
 
 
 Medium 
 
 
 18 Sections 
 
 Reward: +20 
 
 This module covers three common web vulnerabilities, HTTP Verb Tampering, IDOR, and XXE, each of which can have a significant impact on a company's systems.

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Command injection vulnerabilities can be leveraged to compromise a hosting server and its ".

**This will make us more effective as attackers and equip us to give sound recommendations to our clients on the major issues within their environment, as well as clear and actionable remediation advice.**

n compromise and looking for every possible path to Domain Admin level access within the testing period. Many open-source tools are available to facilitate enumerating and attacking Active Directory. To be most effective, we must understand how to perform as much of this enumeration manually as possible. More importantly, we need to understand the "why" behind certain flaws and misconfigurations. This will make us more effective as attackers and equip us to give sound recommendations to our clients on the major issues within their environment, as well as clear and actionable remediation advice. 
 We need to be comfortable enumerating and attacking AD from both Windows and Linux, with a limited toolset or built-in Windows tools, also known as " living off the land ." It is common to run into situations where our tools fail, are being blocked, or we are conducting an assessment where the client has us work from a managed workstation or VDI instance instead of the customized Linux or Windo

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This will make us more effective as attackers and equip us to give sound recomme”) does not occur under a test that isolates that control.

**Pass-the-Hash authenticates as a user using the NT hash without knowing the password, because NTLM treats the hash as the credential.**

The NT hash is an unsalted MD4 hash of the password. Since NTLM uses the hash directly for authentication, an attacker who extracts it from LSASS, SAM, or NTDS.dit can authenticate anywhere NTLM is accepted. This is a core lateral movement technique in Windows networks.

*Disproof:* NTLM is disabled in favor of Kerberos, or the NT hash cannot be extracted due to Credential Guard or LSA protection.

**NTLM relay forwards a captured authentication in real time to another service, authenticating as the victim without cracking the password.**

Because NTLM lacks mutual authentication, an attacker in the middle can relay a client's authentication to a different server. The attacker never learns the password. Relay succeeds when the target service does not enforce SMB/LDAP signing or channel binding, and the relayed account has useful privileges on the target.

*Disproof:* SMB signing, LDAP signing, and channel binding are enforced, or no relay path exists.

**An NTLM authentication exchange can be relayed rather than cracked: because NTLM authenticates the connection and not the channel to it, a captured challenge-response from one service is replayable against a second service that accepts NTLM.**

The relay primitive is that NTLM's proof is possession of a response keyed on a shared secret and a server challenge — not a property of the TLS channel the client believes it is on. A client induced to authenticate to an attacker-controlled listener produces a response for a challenge the attacker chose; that response is then presented to a victim service, which validates it because it cannot tell the request did not arrive over the intended channel. Two ways this works in practice: capture-and-relay, where the adversary sits in the authentication path; and coercion, where the adversary induces the outbound authentication. Both are independent of hash cracking. The bound on the whole class is channel binding plus mandatory signing on the target service: if every service that accepts NTLM also requires signing, the relayed response has no valid signature and the exchange fails.

*Disproof:* If the target service rejects the relayed exchange because message signing or channel binding is mandatory, or if no adversary-controlled authentication can be induced on the path, then NTLM relay cannot succeed and any such report is a false positive.

**LLMNR, NBT-NS and mDNS poisoning forces a host that cannot resolve a name to send its username and NTLMv2 response to the poisoner, so name resolution spoofing is the capture step of NTLM relay.**

Mechanism: the poisoner answers LLMNR (UDP 5355), NBT-NS (UDP 137) and mDNS (UDP 5353) queries as if it were the requested host. The hunter poisons the name, captures the relayed authentication material, and compares the captured response against a baseline resolution with no poisoner present. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the host resolves the name through DNS or a static entry and never sends authentication material to the poisoner; then poisoning captured nothing and no relay material exists.

**NTLM cannot verify the server identity, so a client that authenticates to a spoofed server hands the attacker a response that can be relayed to the real server.**

Mechanism: the client computes its response against the challenge it receives, without checking that the challenger is the intended server. The hunter stands up a spoofed server, collects the response, relays it to the real target, and compares the resulting session against a baseline direct authentication by the same client. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the client refuses to authenticate to the spoofed server or the real server requires a server-bound check the relayed response fails; then no relayable response was obtained.

**A captured NTLM response can be encapsulated into LDAP, MSSQL or HTTP relay targets instead of SMB, so the same captured material reaches different services.**

Mechanism: once the NTLM response is captured, the relay tool encapsulates it into the target protocol and presents it to that service. The hunter relays the same captured response into LDAP, MSSQL and HTTP targets separately and compares which service accepts it against a baseline target that never received the response. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if every non-SMB target rejects the encapsulated response or requires signing or channel binding the relay cannot satisfy; then encapsulation into that protocol does not reach the service.

**Printer Bug and PetitPotam coerce a victim computer to authenticate to the attacker without user interaction, supplying the relay material on demand.**

Mechanism: the coercion primitive calls a vulnerable RPC function on the victim that makes the victim connect to an attacker-controlled path, and the connection attempt carries the victim computer account authentication. The hunter triggers the coercion, captures the authentication, and compares it against a baseline host that was never coerced. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the victim service runs as a low-privilege account that does not impersonate a privileged context, or the RPC function is patched; then coercion produces no usable authentication and no relay follows.

**If the CA server is not configured with the IF_ENFORCEENCRYPTICERTREQUEST attribute, an attacker can exploit this vulnerability to conduct NTLM relay attacks against the RPC service without requiring signing.**

ccount. 
 If CertificateMappingMethods includes the UPN bit (0x4) (located at HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\Schannel). An attacker can compromise any account, even those without a userPrincipalName, such as machine accounts, including Domain Controllers, through the proxy account controlled with GenericWrite permissions.  
 
 ESC11 - Relaying NTLM to ICPR 
 If the CA server is not configured with the IF_ENFORCEENCRYPTICERTREQUEST attribute, an attacker can exploit this vulnerability to conduct NTLM relay attacks against the RPC service without requiring signing. By leveraging authentication coercion, it is possible to relay any Domain Computer’s authentication request to the CA and request a certificate as that machine account. This effectively grants access to any machine within the domain and poses a risk of a full Domain compromise. 
 As seen in ESC8, an attacker can potentially gain full control of a domain by requesting a certificate for the Domain

*Disproof:* Refuted when the CA has the encryption enforcement configured so that NTLM relay to the RPC enrollment interface requires signing and the relay fails or the certificate request is denied. Settle it by attempting the NTLM relay against the CA RPC service and requesting a certificate; if signing is required and the relay does not yield a certificate, the vulnerability is not exploitable.

## Variations

**An NTLM relay variant relays intercepted NTLMv1/v2 hashes to an SMB target, so the relayed hash authenticates as the victim without the victim's password.**

The sub-form is hash relay to SMB: in some cases NTLMv1/v2 hashes can be intercepted and relayed to access and execute on other systems, and adversaries may encapsulate the hashes into other protocols such as LDAP, MSSQL and HTTP. The probe relays a captured hash to an SMB target and compares the authentication result with a direct password baseline, verifying the variant when the relayed hash authenticates as the victim. Probe procedure: send a baseline request for an object the caller owns and record the response, then replay the same endpoint with one parameter changed and compare the response bodies, status codes and headers against the baseline. A differential that returns another identity's data on the changed request but not on the baseline verifies the variant; a response that matches the baseline refutes it for that endpoint. Verify each candidate with a second account so the comparison is between two real principals, not between a request and an assumption.

*Disproof:* Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the relayed hash is rejected by the SMB target and only the direct baseline authenticates, showing relay is not accepted.

**An NTLM relay variant poisons LLMNR name resolution, so a host that cannot resolve a name sends its NTLMv2 hash to the attacker's system where it can be relayed or cracked.**

The sub-form is LLMNR-poisoning relay: LLMNR allows hosts on the same local link to perform name resolution, and if the requested host requires identification the username and NTLMv2 hash are sent to the adversary-controlled system. The probe triggers a name-resolution miss and compares whether an NTLMv2 hash is sent to the attacker's system with a baseline where LLMNR is disabled, verifying the variant when the hash is captured. Probe procedure: send a baseline request for an object the caller owns and record the response, then replay the same endpoint with one parameter changed and compare the response bodies, status codes and headers against the baseline. A differential that returns another identity's data on the changed request but not on the baseline verifies the variant; a response that matches the baseline refutes it for that endpoint. Verify each candidate with a second account so the comparison is between two real principals, not between a request and an assumption.

*Disproof:* Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so no NTLMv2 hash is sent to the attacker's system and the result matches the disabled baseline, showing LLMNR does not disclose hashes.

**The ADCS ESC8 variant relays coerced authentication to web enrollment over HTTP or HTTPS without Extended Protection for Authentication, obtaining a certificate for the victim.**

Mechanism: IIS web enrollment supports channel binding only over HTTPS, so relay over HTTP or with EPA disabled succeeds. The hunter coerces authentication, relays it to the enrollment endpoint, and compares certificate issuance against a baseline endpoint that enforces EPA. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the enrollment endpoint enforces EPA or the victim cannot enroll a suitable certificate; then relay yields no certificate for the victim.

**The drop-the-MIC variant relays an SMB connection to LDAPS by removing the integrity check, turning an SMB capture into a domain controller session.**

Mechanism: on hosts vulnerable to CVE-2019-1040 the relay removes the MIC from the authentication, so the SMB-captured response can be presented to LDAPS. The hunter relays SMB to LDAPS with and without MIC removal and compares which attempt the domain controller accepts. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the domain controller still rejects the MIC-less relay or the CVE is patched; then the variant reaches no LDAPS session.

**The SOCKS relay variant treats a relayed connection as a proxy for follow-on tooling, so a single captured authentication gives the attacker a chained network path.**

Mechanism: the relay tool launches a SOCKS proxy for the relayed connection, and follow-on tools run through it. The hunter establishes the relay, runs a probe tool through the SOCKS proxy, and compares its success against the same tool run without the relayed path. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the SOCKS proxy carries no usable relayed session or the follow-on tool fails through it; then the variant adds no chained path.

## Technology / Framework Considerations

Not yet researched.

## API Considerations

Not yet researched.

## Attack Chains

- `chain.ad_ntlm.auto.01` — ad_ntlm: observe, exercise, confirm (goal: `Establish, exercise and confirm a ad_ntlm condition on an authorised target without relying on anyone else's data.`)

## Real-World Examples

Not yet researched.

## Common False Positives

**Reject a ad_ntlm finding until it is distinguished from the adjacent behaviour this class also covers. "An NTLM authentication exchange can be relayed rather than cracked: because NTLM authenticates the connection and not the channel to it, a captured challenge-response from one service is replayable against a second service that accepts..." and "NTLM authentication traffic cannot be treated as an anomaly until a per-host baseline of legitimate NTLM authentication has been established for that host." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: An NTLM authentication exchange can be relayed rather than cracked: because NTLM authenticates the connection and not the channel to it, a captured challenge-response from one service is replayable against a second service that accepts...

Adjacent behaviour that produces the same observable result: NTLM authentication traffic cannot be treated as an anomaly until a per-host baseline of legitimate NTLM authentication has been established for that host.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

*Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "NTLM authentication traffic cannot be treated as an anomaly until a pe" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.

**One outbound SMB session carrying an NTLM Type-3 authenticate message to an external address is the expected result of a UNC link, not evidence that NTLM hashes were stolen; hash theft requires server-side relay artifacts to be present.**

The observation is a single outbound SMB connect from a workstation to an external IP followed by an NTLM negotiate/challenge/authenticate exchange, which is what coercion looks like: a specially crafted malicious script can coerce the victim machine to connect back to the attack system using SMB and authenticate. Because coercion is the whole mechanism, the client-side exchange is identical whether the server harvests the response or merely receives it and drops it, and the server has no obligation to relay anything. A single Type-3 therefore proves the client was made to authenticate, not that the credential material was captured and reused. The benign reading is an Outlook message or Office document containing a UNC path. The discriminating evidence lives on the attacking server, not the client: in a real capture the server shows the open-source Impacket toolkit's default NTLM server challenge of sixteen a characters and the toolkit's default SMB GUID, and practices that are uncommon in standard SMB servers. Absent those artifacts, and absent any NTLMv2 challenge/response pair relayed onward to a second service, the correct classification is coercion attempt with unconfirmed credential exposure. Escalate only when the relay fingerprint or a second authenticated session exists.

*Disproof:* The external SMB server emits the Impacket default NTLM challenge and default GUID, or the captured Type-3 response is replayed successfully to a second host or service as an authenticated session, which turns the observation from coercion into confirmed credential theft.

**SMB signing is a target-side control: a successful SMB relay requires a server that does not require signing, while a signing requirement causes the relayed session to fail rather than proving the victim was compromised.**

The victim's NTLM authentication and the attacker's SMB listener do not establish a relay. Check whether the destination SMB server requires signing for inbound sessions. If it does, the relayed authentication should fail even after the victim authenticates to the capture listener. Report the control state and the target-side session result, not the capture artifact. A signing-enabled server can still be a finding for other relay paths, so scope the claim to this target and protocol.

*Disproof:* A signing-enabled SMB server is a blocked relay target for that path, not proof that a relay succeeded. Do not downgrade the finding to informational without checking the other target protocols, and do not report success from the victim's authentication alone.

**A captured NTLM response alone does not prove relay, because relay also requires a target that accepts the response without signing or channel binding.**

Mechanism: the rejection rule checks whether any target actually accepted the relayed response in a session. Only an accepted relayed session defeats the rule; a captured response with no accepting target does not. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the captured response was in fact accepted by a target in a relayed session; then capture plus acceptance is relay and the rule must not reject it.
**Hypothesis:** LLMNR name-resolution poisoning traffic proves NTLM relay is possible
- Invalidated by: the target required channel binding and rejected the relayed response while accepting direct authentication, so relay was not possible
- **Rejection rule:** poisoning traffic is not relayability; require the target to actually accept a relayed authentication before reporting NTLM relay

**Hypothesis:** SMB signing is a target-side control: a successful SMB relay requires a server that does not require signing, while a signing requirement causes the relayed session to fail rather than proving the victim was compromised.
- Invalidated by: A signing-enabled SMB server is a blocked relay target for that path, not proof that a relay succeeded. Do not downgrade the finding to informational without checking the other target protocols, and do not report success from the victim's authentication alone.
- **Rejection rule:** SMB signing is a target-side control: a successful SMB relay requires a server that does not require signing, while a signing requirement causes the relayed session to fail rather than proving the victim was compromised.

**Hypothesis:** NTLM authentication traffic on the network proves NTLM relay is possible
- Invalidated by: the target rejected relayed authentication and required channel binding, so the presence of NTLM traffic did not make relay possible
- **Rejection rule:** NTLM traffic is not relayability; require a target that actually accepts relayed authentication before reporting NTLM relay

**Hypothesis:** A server that offers NTLM proves it will accept relayed credentials
- Invalidated by: the relayed authentication was rejected while the direct authentication succeeded, so the server did not accept relayed credentials
- **Rejection rule:** offering NTLM is not accepting relay; require a relayed authentication to succeed before claiming NTLM relay exposure

## Validation

**An LDAP relay validation checks that both LDAP signing and LDAP channel binding are enforced, because either control alone can be bypassed by relay variants that drop the other.**

Mechanism: LDAP signing and channel binding are DC-level settings that must both be enforced to stop relay. The validator reads both settings on the target DC and runs a relay probe, comparing the outcome against a DC where neither is enforced. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the validator finds only one of the two enforced yet the relay probe still fails for both; then the single control, not the pair, governs and the pair-validation premise is wrong.

**An NTLMv2 relay validation confirms the target validates the Message Integrity Code, because a target that drops the MIC allows a man-in-the-middle to tamper with the exchange.**

Mechanism: the MIC protects all three NTLM messages and the server validates it on receipt. The validator flips a bit in the exchange and compares authentication success against an unmodified baseline exchange, treating failure of the tampered exchange as MIC validation. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the tampered exchange authenticates as well as the baseline; then the target does not validate the MIC and the relay claim stands unmitigated.

**An SMB signing validation confirms the target actually requires signing, because signing enabled but not required still leaves the target relayable.**

Mechanism: the validator parses the SMB negotiate response for the signing required bit and attempts a relay probe against the target. Only a target that both sets the required bit and rejects the relay probe validates as signing-enforced; the result is compared against a known unsigned baseline target. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the target sets the signing required bit yet still accepts the relay probe; then the bit is decorative and the target is not signing-enforced.

**An NTLM relay test verifies relay exposure by comparing SMB signing enforcement on the target against a signing-required baseline.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the SMB session signing state and compare it against the baseline where signing is required; verify relay risk only when the server accepts unsigned NTLM challenge-response and a replayed Type 3 response is accepted. Record the request response and the signature mismatch behaviour as the differential.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a server that negotiates NTLM from one that actually permits relay without SMB signing.

**To decide this case, observe: Absent those artifacts, and absent any NTLMv2 challenge/response pair relayed onward to a second service, the correct classification is coercion attempt with unconfirmed credential exposure.**

Derived from ad_ntlm.fp_rule.single_outbound_smb_type3_is_unc_coercion_not_hash_theft, which states the false-positive boundary for this class. The observable above is what separates a real finding from the pattern that only looks like one. A hunter who cannot produce this observation in a request/response pair does not have a finding yet.

*Disproof:* This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ad_ntlm.fp_rule.single_outbound_smb_type3_is_unc_coercion_not_hash_theft) states the full boundary.

**A relay is not proven by the attacker's SMB listener alone: the Impacket challenge and GUID identify the capture point, while a completed relay also requires a target that accepts the relayed credentials without signing or channel binding; the LDAP/RBCD path, for example, requires unsigned LDAP.**

Capture and relay are separate observations. The proofpoint detection records the attacker-controlled SMB listener by its default NTLM challenge and GUID, which shows that a victim was induced to authenticate. It does not show that those credentials were accepted by a second service. To close the chain, test a target that does not enforce signing or channel binding, and record the authenticated session or command output on that target. The Microsoft analysis of the KrbRelayUp RBCD path states the same precondition for LDAP: the protocol must not use signing between clients and domain controllers, so an environment with signing enforced is a negative result even when the capture artifact is present.

*Disproof:* The relay claim fails when the capture host shows only the default Impacket challenge/GUID and no second authenticated session, or when the intended target enforces SMB signing, LDAP signing, or EPA and rejects the relayed credentials.

**A name-resolution poisoning test compares authentication material captured when the poisoner answers LLMNR queries with material captured during normal DNS resolution, because only the poisoned capture proves spoofing.**

Mechanism: with the poisoner active, a failed name lookup sends authentication material to the attacker, while normal DNS resolution sends it to the legitimate server. The test runs the same lookup with and without the poisoner and compares where the authentication material went. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the poisoned and baseline runs send authentication material to the same destination; then the poisoner did not divert the resolution and no capture is proven.

**A relay test compares a session established by relaying a captured response against a session the attacker could establish by cracking that response, because relay success without cracking is the proof of relay.**

Mechanism: relaying forwards the live response in real time, while cracking would need the password itself. The test relays the captured response to the target, records the established session, and compares it against a baseline in which no relay was performed and no password was recovered. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the relayed session is no stronger than the baseline with no authentication at all; then the response was not relayed into a usable session.

**An SMB relay test compares a relay attempt against a target whose SMB signing required bit is set with the same attempt against one where it is not, because only the unsigned target should accept the relay.**

Mechanism: SMB signing negotiated in the SMB headers governs whether the relayed session can be used. The test relays identical captured authentication to both targets and compares acceptance, treating acceptance only by the unsigned target as proof of relay exposure. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if both targets accept the relay equally, or both reject it; then signing state does not govern the outcome and the differential proves nothing about signing.

## Impact

**Relaying NTLM authentication to ADCS web enrollment can obtain a certificate for the relay victim, which the attacker can then use to impersonate that victim; ADCS is a relay target distinct from SMB and LDAP.**

The attacker positions between a victim that initiates NTLM authentication and an ADCS web-enrollment endpoint, then relays the exchange so the CA issues a certificate for the victim identity. The certificate is later used for authentication as that identity. The proof is the issued certificate and a successful authentication with it, not the SMB listener alone. Scope the finding to the CA, template, and enrollment endpoint that accepted the relayed authentication.

*Disproof:* An ADCS web-enrollment endpoint being reachable is not proof of a relay. Reject the finding unless the CA issued a certificate for the relayed identity and that certificate authenticated to a service outside the engagement's authorized test path, or the certificate's issuance is otherwise demonstrated.

## Related Bug Classes

Not yet researched.

## References

- **academy.hackthebox.com** (docs)
  - <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks>
- **amandaguglieri.github.io** (practitioner)
  - <https://amandaguglieri.github.io/hackinglife/authentication/ntlm/>
- **attack.mitre.org** (taxonomy)
  - <https://attack.mitre.org/techniques/T1557/001/>
- **blackhillsinfosec.com** (blog)
  - <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
- **cyberdefenders.org** (practitioner)
  - <https://cyberdefenders.org/cybersecurity-glossary/active-directory-security/>
- **helpnetsecurity.com** (news)
  - <https://helpnetsecurity.com/2025/07/04/ntlm-relay-attacks/>
  - <https://www.helpnetsecurity.com/2025/07/04/ntlm-relay-attacks/>
  - <https://www.helpnetsecurity.com/2025/10/21/cisa-warns-of-windows-smb-flaw-under-active-exploitation-cve-2025-33073/>
- **learn.microsoft.com** (docs)
  - <https://learn.microsoft.com/en-us/archive/blogs/miriamxyra/stop-using-lan-manager-and-ntlmv1>
  - <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
  - <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing>
  - <https://learn.microsoft.com/en-us/windows-server/security/kerberos/ntlm-overview>
  - <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-interception-defense>
  - <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
- **microsoft.com** (research)
  - <https://www.microsoft.com/en-us/security/blog/2022/05/25/detecting-and-preventing-privilege-escalation-attacks-leveraging-kerberos-relaying-krbrelayup/>
- **nccgroup.com** (research)
  - <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-certificate-services-adcs-against-exploitation/>
- **proofpoint.com** (research)
  - <https://www.proofpoint.com/us/blog/threat-insight/ta577s-unusual-attack-chain-leads-ntlm-data-theft>
- **rapid7.com** (writeup)
  - <https://www.rapid7.com/blog/post/2021/08/03/petitpotam-novel-attack-chain-can-fully-compromise-windows-domains-running-ad-cs/>
- **raw.githubusercontent.com** (code)
  - <https://raw.githubusercontent.com/fortra/impacket/master/examples/ntlmrelayx.py>
- **securelist.com** (research)
  - <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
- **specterops.io** (research)
  - <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/>
- **wizardcyber.com** (practitioner)
  - <https://wizardcyber.com/learning-hub/learning-post/what-is-ntlm/>

Every item above is gated on >= 2 distinct publisher hosts (`wks/quality.py`, rule R1). Publisher diversity, not citation count, is what makes these corroborated.
