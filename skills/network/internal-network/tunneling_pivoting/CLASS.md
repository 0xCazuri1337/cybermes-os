<!-- GENERATED from db/wks.db — do not edit -->
# Tunneling and Pivoting

## Definition

A tunnel carries one protocol inside another, so reachability that policy forbids directly can be reintroduced by a host that both sides accept.

- **CWE:** CWE-200
- **OWASP:** None
- **Surface:** net
- **Aliases:** ["tunneling", "tunnelling", "pivoting", "socks", "socks proxy", "port forwarding", "proxy", "chisel", "reverse tunnel"]

Canonical home for `tunneling_pivoting`. Rendered from `db/wks.db` by `tools/taxonomy/build_taxonomy.py` — edit the rows, not this file.

## Root Cause

Not yet researched.

## Preconditions

**A tunnel requires two controlled and connected machines, so control of both ends plus connectivity between them is the prerequisite for any pivot claim.**

Mechanism: the tunnel is set up between two controlled machines that are connected to each other, and only then can traffic bridge the two networks. The hunter verifies control and connectivity on both ends before attempting the tunnel and compares against a baseline with only one end controlled. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the tunnel bridges traffic with only one controlled end; then the two-machine prerequisite is misidentified.

## Attack Surface

Surface: **net**.

The entry points and enabling conditions for this surface are enumerated under **Preconditions**; the observable signals are under **Detection**.

## Detection

**A detection signal fires when anomalous process-to-network relationships coincide with large asymmetric flows and port usage mismatches, indicating encapsulated tunneling traffic.**

Mechanism: detection correlates the process pattern with flow asymmetry and port mismatch. The signal compares the correlated pattern against ordinary encrypted traffic from a baseline host with no tunneling processes. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the same flow pattern occurs on baseline hosts without tunneling processes; then the pattern is ordinary and must not fire.

## Exploitation

**This is known as pivoting and enables lateral movement through the network.**

etworks (like the Internet!). This can be a serious security risk so ensure you understand what is listening and what it has access too. 
 6. Establish a VPN over SSH 
 A common term amongst offensive security folks (pentesters / red teams / etc), is to pivot into a network. Once you have a connection established on one system that system becomes a gateway point for further access to the network. This is known as pivoting and enables lateral movement through the network. 
 We can use the SSH proxy for this and proxychains , however there are some limitations. For example we cannot use raw sockets, so Nmap SYN scans cannot be used to port scan the Internal network. 
 Using this more advanced VPN option we move the connectivity down to layer 3 . We can then route traffic through the tunnel using standard network routing. 
 This technique uses ssh , iptables , tun i

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This is known as pivoting and enables lateral movement through the network.”) does not occur under a test that isolates that control.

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

**This is known as pivoting and enables lateral movement through the network.**

etworks (like the Internet!). This can be a serious security risk so ensure you understand what is listening and what it has access too. 
 6. Establish a VPN over SSH 
 A common term amongst offensive security folks (pentesters / red teams / etc), is to pivot into a network. Once you have a connection established on one system that system becomes a gateway point for further access to the network. This is known as pivoting and enables lateral movement through the network. 
 We can use the SSH proxy for this and proxychains , however there are some limitations. For example we cannot use raw sockets, so Nmap SYN scans cannot be used to port scan the Internal network. 
 Using this more advanced VPN option we move the connectivity down to layer 3 . We can then route traffic through the tunnel using standard network routing. 
 This technique uses ssh , iptables , tun i

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This is known as pivoting and enables lateral movement through the network.”) does not occur under a test that isolates that control.

**SQL injection is a code injection technique used to take advantage of coding vulnerabilities and inject SQL queries via an application to bypass authentication, retrieve data from the back-end database, or achieve code execution on the underlying server.**

affect web application sessions, such as Session Hijacking, Session Fixation, Cross-Site Request Forgery, Cross-Site Scripting, and Open Redirects. 
 
 
 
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
 
 
 
 File Inclusion 
 
 
 Medium 
 
 
 11 Sections 
 
 Reward: +10 
 
 File Inclusion is a common web a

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

**Tunneling is a technique that allows us to encapsulate traffic within another protocol so that it looks like a benign traffic stream.**

ssment, it may be in scope to move laterally and vertically within a target network. Using one compromised machine to access another is called pivoting and allows us to access networks and resources that are not directly accessible to us through the compromised host. Port forwarding accepts the traffic on a given IP address and port and redirects it to a different IP address and port combination. Tunneling is a technique that allows us to encapsulate traffic within another protocol so that it looks like a benign traffic stream. 
 
 
 
 Active Directory PowerView 
 
 
 Medium 
 
 
 9 Sections 
 
 Reward: +100 
 
 This module covers AD enumeration focusing on the PowerView and SharpView tools. We will cover various techniques for enumerating key AD objects that will inform our attacks in later modules. 
 
 
 
 Active Directory Enumeration & Attacks 
 
 
 Medium 
 
 
 36 Sections 
 
 Reward: +20 
 
 Active Directory (AD) i

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Tunneling is a technique that allows us to encapsulate traffic within another pr”) does not occur under a test that isolates that control.

**We will cover how to identify, exploit, and prevent each of them through various methods.**

oader category of Identification and Authentication failures. A vulnerability or misconfiguration at the authentication stage can impact an application's overall security. 
 
 
 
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

bases to retrieve all data of interest. 
 
 
 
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
 
 
 
 Broken Authentication 
 
 
 Medium

*Disproof:* Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“These flaws enable attackers to upload malicious files, execute arbitrary comman”) does not occur under a test that isolates that control.

**We will cover how to identify, exploit, and prevent each of these injection attacks.**

oader category of Identification and Authentication failures. A vulnerability or misconfiguration at the authentication stage can impact an application's overall security. 
 
 
 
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

oader category of Identification and Authentication failures. A vulnerability or misconfiguration at the authentication stage can impact an application's overall security. 
 
 
 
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

**For all exercises, we will assume that the target company Inlanefreight has hired us to perform an in-depth penetration test with a heavy focus on AD security, where stealth and bypassing stringent security controls are not a requirement.**

ls of the assessment. The tools listed above will be covered in other modules. 
 
 Next Steps 
 During this module, we will target a fictional company called INLANEFREIGHT with the internal domain INLANEFREIGHT.LOCAL . The module sections will build on each other, culminating in a mock penetration testing skills assessment to showcase our skills before moving on to the next module in this series. For all exercises, we will assume that the target company Inlanefreight has hired us to perform an in-depth penetration test with a heavy focus on AD security, where stealth and bypassing stringent security controls are not a requirement. 
 
 Module Exercises 
 Throughout this module, you will connect to various target hosts via the Remote Desktop Protocol (RDP) to complete the exercises. Any necessary credentials will be provided with each exercise, and the RDP connection can be made via xfreerdp from the Pwnbox as follows: 
 xfreerdp /v: /u:htb-student /p: 
 
 Any necessary tools can be found in the c:\tools directory after logg

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "For all exercises, we will assume that the target company Inlanefreight has hired us to pe".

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

**Using one compromised machine to access another is called pivoting and allows us to access networks and resources that are not directly accessible to us through the compromised host.**

y professionals, we must have a firm understanding of Active Directory fundamentals, AD structures, functionality, common AD flaws, misconfigurations, and defensive measures. 
 
 
 
 Pivoting, Tunneling, and Port Forwarding 
 
 
 Medium 
 
 
 18 Sections 
 
 Reward: +20 
 
 Once a foothold is gained during an assessment, it may be in scope to move laterally and vertically within a target network. Using one compromised machine to access another is called pivoting and allows us to access networks and resources that are not directly accessible to us through the compromised host. Port forwarding accepts the traffic on a given IP address and port and redirects it to a different IP address and port combination. Tunneling is a technique that allows us to encapsulate traffic within another protocol so that it looks like a benign traffic stream. 
 
 
 
 Active Directory PowerView 
 
 
 Medium 
 
 
 9 Sections 
 
 Reward: +100 
 
 This module covers AD enumeration focusing on t

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Using one compromised machine to access another is called pivoting and allows us”) does not occur under a test that isolates that control.

**Command injection vulnerabilities can be leveraged to compromise a hosting server and its entire network.**

loads are among the most critical web vulnerabilities. These flaws enable attackers to upload malicious files, execute arbitrary commands on the back-end server, and even take control over the entire server and all web applications hosted on it and potentially gain access to sensitive data or cause a service disruption. 
 
 
 
 Command Injections 
 
 
 Medium 
 
 
 12 Sections 
 
 Reward: +20 
 
 Command injection vulnerabilities can be leveraged to compromise a hosting server and its entire network. This module will teach you how to identify and exploit command injection vulnerabilities and how to use various filter bypassing techniques to avoid security mitigations. 
 
 
 
 Broken Authentication 
 
 
 Medium 
 
 
 14 Sections 
 
 Reward: +20 
 
 Authentication is probably the most straightforward and prevalent measure used to secure access to resources, and it's the first line of defense ag

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Command injection vulnerabilities can be leveraged to compromise a hosting server and its ".

**A pivot is established by tunnelling traffic for a second network segment through the already-compromised host, which carries no credentials of its own.**

In practice on HTB this shows up as: | `dnscat2> window -i 1`                                         | Used to interact with an established dnscat2 session.        |
| `./chisel server -v -p 1234 --socks5`                          | Used to start a chisel server in verbose mode listening on port `1234` using SOCKS version 5. |
| `./chisel client -v 10.129.202.64:1234 socks`                  | Used to connect to a chisel server at the specified IP address & port using socks. |
| `git clone https://github.com/utoni/ptunnel-ng.git`            | Clones the ptunnel-ng project GitHub repository.             |
| `sudo ./autogen.sh`                                            | Used to run the autogen.sh shell script that will build the necessary ptunnel-ng files. |

Write-up provenance: Esther7171/HackTheBox-Writeups-Walkthroughs :: Write-ups/Academy/04. Exploitation/20. Pivoting, Tunneling & Port Forwarding/Pivoting, Tunneling & Port Forwarding.md (1834 words, classified network).

*Disproof:* Refuted when the compromised host cannot open outbound connections to the second segment, or no listener can be bound on the far side, so the tunnel never carries traffic.

**A tunnel carries one protocol inside another, so a reachability that policy forbids directly can be reintroduced through a host both sides accept — the boundary that matters is the tunnel endpoint, not the inner protocol.**

Proxies and port forwarding tools are the mechanism; the security consequence is that the enforcement point moves. Where a policy denies a path, an attacker with two footholds and a permitted connection between them can carry the denied traffic as a payload of the permitted one. RFC 4459 makes the same point from the networking side: tunnels are commonly run as multiple layers of encapsulation with a distinct inner and outer path, and the tunnel endpoints may be the same or different hosts. For hunting, the useful observation is at the endpoint — a host that both accepts inbound connections from one segment and originates them to another is the structural precondition, and legitimate tools like remote proxy utilities are indistinguishable from adversary ones by name. Detection therefore looks for the traffic pattern (an established session carrying an unexpected protocol on a permitted port) rather than for the tool.

*Disproof:* If egress from the compromised segment is filtered such that no permitted-protocol channel to an attacker-controlled or third host can carry an inner session, and no dual-homed host bridges the segments, then the tunnel cannot reintroduce the forbidden reachability.

**Protocol tunneling encapsulates traffic so that SMB, RDP or other filtered traffic reaches its destination even when direct routing would be blocked by network appliances.**

Mechanism: the inner protocol is carried inside an outer protocol that the network allows, and the far end decapsulates it. The hunter encapsulates an RDP probe inside the tunnel, delivers it to the internal host, and compares delivery against a baseline direct RDP attempt that is filtered. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the encapsulated probe never arrives at the internal host or arrives un-decapsulated; then encapsulation did not route the filtered traffic.

**External connection proxies mask the destination of command and control traffic and are typically implemented with port redirectors on infrastructure outside the victim environment.**

Mechanism: a port redirector on external infrastructure receives the traffic and forwards it onward, so the victim never connects directly to the real destination. The hunter connects through the external redirector, reaches the destination, and compares that against a baseline direct connection that reveals the destination. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the redirector does not forward to the intended destination or the victim connects directly anyway; then the external proxy masked nothing.

**An internal proxy on a compromised system conceals the true destination of traffic while reducing the need for numerous external connections, so the compromised host is the pivot.**

Mechanism: traffic is redirected through the compromised internal system, which forwards it onward, so the external observer sees only the proxy. The hunter routes a probe through the internal proxy and compares the destination reached against a baseline direct connection from the attacker. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if traffic through the compromised system never reaches the intended internal destination; then the proxy concealed nothing because it carried nothing.

**SSH tunneling forwards arbitrary data over an encrypted SSH tunnel, so a compromised host with SSH access becomes a pivot to otherwise unreachable internal services.**

Mechanism: an SSH session carries forwarded data inside the encrypted tunnel between the attacker and the compromised host. The hunter opens the SSH tunnel, sends a probe to an internal service through it, and compares the response against a baseline direct connection attempt that the firewall blocks. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the SSH tunnel carries only the SSH session itself and forwarded data never reaches the internal service; then no tunneling pivot was established.

## Variations

**A tunneling variant chains multiple proxies together, so traffic passes through several pivots and the source of the malicious traffic is further disguised.**

The sub-form is multi-hop proxy chaining: adversaries may chain together multiple proxies to further disguise the source of malicious traffic. The probe routes traffic through two chained proxies and compares the destination's view of the source with a single-proxy baseline, verifying the variant when the chained route reaches the destination with the intermediate source hidden. Probe procedure: send a baseline request for an object the caller owns and record the response, then replay the same endpoint with one parameter changed and compare the response bodies, status codes and headers against the baseline. A differential that returns another identity's data on the changed request but not on the baseline verifies the variant; a response that matches the baseline refutes it for that endpoint. Verify each candidate with a second account so the comparison is between two real principals, not between a request and an assumption.

*Disproof:* Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the chained route fails to reach the destination or reveals the original source, matching the single-proxy baseline, showing chaining does not disguise the source.

**A tunneling variant uses a connection proxy to direct network traffic between systems, so a proxy on a compromised host becomes a pivot into hosts that are not directly reachable.**

The sub-form is proxy pivoting: adversaries may use a connection proxy to direct network traffic between systems or act as an intermediary, and many tools enable traffic redirection through proxies or port redirection. The probe establishes a proxy on one host and compares reachability of a second host through the proxy with direct reachability, verifying the variant when the second host is reachable only through the proxy. Probe procedure: send a baseline request for an object the caller owns and record the response, then replay the same endpoint with one parameter changed and compare the response bodies, status codes and headers against the baseline. A differential that returns another identity's data on the changed request but not on the baseline verifies the variant; a response that matches the baseline refutes it for that endpoint. Verify each candidate with a second account so the comparison is between two real principals, not between a request and an assumption.

*Disproof:* Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the second host remains unreachable through the proxy and matches the direct baseline, showing no pivot exists.

**The internal proxy variant rides over SMB peer-to-peer connections inside the compromised environment, so the pivot traffic blends with ordinary environment traffic.**

Mechanism: the compromised internal system proxies traffic using SMB, a common peer-to-peer protocol in the environment. The hunter proxies a probe over SMB between internal systems and compares its detectability against a baseline direct connection that stands out. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the SMB-carried proxy traffic is no more blended than a direct connection; then the variant adds no blending advantage.

**The multi-hop variant chains several proxies, such as onion routing through Tor, so the defender sees only the last hop and cannot identify the original source.**

Mechanism: encrypted traffic is transported through a chain of compromised or public relays before entering the target network. The hunter traces the traffic through each hop and compares source identification against a single-hop baseline where only one proxy is involved. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if traffic through the chain still reveals the original source at the first hop; then chaining disguised nothing.

**The reverse dynamic forwarding variant tunnels traffic from a remote machine through the attacker machine, so the remote host becomes the egress point instead of the attacker.**

Mechanism: the remote workstation forwards its network traffic back through the attacker-controlled machine, reversing the usual direction. The hunter establishes the reverse tunnel, sends a probe from the remote host through it, and compares egress location against a baseline where the remote host connects directly. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the remote host egresses directly or the reverse tunnel carries no traffic; then the variant did not tunnel from the remote machine.

## Technology / Framework Considerations

Not yet researched.

## API Considerations

Not yet researched.

## Attack Chains

- `chain.tunneling_pivoting.auto.01` — tunneling_pivoting: observe, exercise, confirm (goal: `Establish, exercise and confirm a tunneling_pivoting condition on an authorised target without relying on anyone else's data.`)

## Real-World Examples

Not yet researched.

## Common False Positives

**A portproxy rule alone does not prove pivoting, because a rule that forwards no traffic is a dormant configuration rather than a tunnel.**

Mechanism: the rejection rule checks whether traffic was actually forwarded through the rule. Only forwarded traffic defeats the rule; a configured rule with no forwarded flow does not. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if traffic was in fact forwarded through the rule to an internal host; then the rule was an active pivot and must not be rejected.

**A port forward or tunnel bound to the loopback interface is not a pivot channel and cannot be reached by the attacker.**

Discard when the only evidence is a listener on 127.0.0.1: the forwarding documentation notes that ports opened only on the loopback interface need GatewayPorts before anything external can reach them, so the tunnel proves no external ingress. It survives when the listening socket was bound to a routable interface and accepted a connection from outside the assessment network.

*Disproof:* Would be wrong where an SSH client-side forward plus a local relay on the tester box chains the loopback listener into an externally reachable proxy.

**An SSH or SOCKS tunnel inside the estate is not attacker ingress unless traffic entered from an address the client does not control.**

Discard when the tunnel was observed entirely between hosts inside the scoped network: the intrusion report shows the actor's SSH tunnel was built to present RDP access from a public IP address they owned, which is what distinguishes ingress from internal administration. It survives when the far end of the tunnel was an external or unowned address.

*Disproof:* Would be wrong when the client's own sanctioned jump host relays to the assessment scope, in which case an external-looking leg may still be in-house.
**Hypothesis:** SSH agent forwarding enabled on a session proves pivoting through the agent
- Invalidated by: the forwarded agent refused the onward authentication and no pivot session was established, so forwarding alone did not pivot
- **Rejection rule:** agent forwarding is not pivoting; require a forwarded credential to actually authenticate onward before reporting tunneling or pivoting

**Hypothesis:** A port forward or tunnel bound to the loopback interface is not a pivot channel and cannot be reached by the attacker.
- Invalidated by: Would be wrong where an SSH client-side forward plus a local relay on the tester box chains the loopback listener into an externally reachable proxy.
- **Rejection rule:** A port forward or tunnel bound to the loopback interface is not a pivot channel and cannot be reached by the attacker.

**Hypothesis:** DNS traffic to an external resolver proves DNS tunnelling
- Invalidated by: the queries contained only ordinary names and no encoded data, so no tunnelling payload was present
- **Rejection rule:** external DNS traffic is not tunnelling; require encoded or unusual query data that carries a payload before reporting DNS tunnelling

**Hypothesis:** A host that can reach the internet proves pivoting is possible
- Invalidated by: the controlled address was unreachable and outbound traffic was filtered, so no external pivot was actually available
- **Rejection rule:** internet reachability in principle is not pivoting; require a controlled external endpoint to actually be reachable before reporting a pivot

## Validation

**A tunneling validation checks for encapsulated-protocol process relationships such as RDP over SSH, because the process pattern is the evidence that a tunnel exists.**

Mechanism: the validator looks for processes such as plink.exe, ssh.exe or netsh.exe establishing outbound connections whose traffic patterns show encapsulated protocols. It compares the observed process-to-network relationship against a baseline host with no such processes. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the same processes show no encapsulated traffic pattern on the baseline; then the process relationship alone does not validate tunneling.

**A portproxy validation confirms a new key under the PortProxy registry path before claiming a Windows pivot, because the registry key is the persistent evidence of the forwarding rule.**

Mechanism: each portproxy rule creates a key in the PortProxy registry path. The validator enumerates that path before and after the suspected pivot activity and compares anomalous entries against the baseline inventory. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the registry path holds no anomalous entry while forwarding is claimed; then no persistent portproxy pivot exists on the host.

**A SOCKS exfiltration validation confirms a SOCKS proxy tunnelled access from internal shares and repositories, because the flow pattern distinguishes proxy exfiltration from ordinary file access.**

Mechanism: the validator correlates SOCKS proxy process activity with flows from internal shares and code repositories. It compares the correlated flow volume and direction against a baseline of ordinary direct file access by the same user. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the flows match the ordinary direct-access baseline; then no proxy tunnel exfiltration is validated.

**To decide this case, observe: Discard when the tunnel was observed entirely between hosts inside the scoped network: the intrusion report shows the actor's SSH tunnel was built to present RDP access from a public IP address they owned, which is what distinguishes ingress from internal administration.**

Derived from tunneling_pivoting.fprule.tunnel_without_ingress, which states the false-positive boundary for this class. The observable above is what separates a real finding from the pattern that only looks like one. A hunter who cannot produce this observation in a request/response pair does not have a finding yet.

*Disproof:* This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (tunneling_pivoting.fprule.tunnel_without_ingress) states the full boundary.

**A pivot is proven only when a host that was unreachable from the assessment origin becomes reachable through a compromised intermediary; an open proxy or tunnel endpoint alone does not demonstrate a new network path.**

A tunnel is a bridge between two networks, not proof that the bridge reaches a new target. The test compares the same destination from the assessment origin and from the intermediary. If the destination was already reachable directly, the tunnel is redundant. If the tunnel only forwards a port on the same host, no network boundary was crossed. A valid pivot records the intermediary, the network that became reachable, and the service or command that succeeded only after the tunnel was established. The second source shows the same logic in a real intrusion: a SOCKS proxy was used to reach internal RDP and SMB services that were not exposed to the actor directly.

*Disproof:* The pivot finding fails when the destination answers identically from the assessment origin, when the tunnel only exposes a loopback or same-host service, or when no service beyond the intermediary was actually reached.

**A tunneling pivot test verifies pivoting by comparing reachability to an internal pivot host before and after the tunnel against a no-tunnel baseline.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the internal pivot target directly to establish the baseline (unreachable), then establish the tunnel and replay the same probe through the proxy; verify the pivot only when the second probe succeeds through the tunnel and the direct probe still fails. Compare port forwarding behaviour for local, remote and dynamic forwarding.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a proxy that merely exists from one that actually bridges two networks.

**A portproxy pivot test compares forwarded connections through a netsh portproxy rule with the baseline registry state, because only a new forwarding rule plus forwarded traffic proves the pivot.**

Mechanism: the portproxy add command creates a host:port proxy that forwards incoming connections to the connect address and port, and each rule creates a registry key. The test records the registry baseline, adds the rule, probes through it, and compares forwarded traffic against the baseline. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if no new registry key appears or no traffic is forwarded through the rule; then the portproxy did not create a pivot.

**A SOCKS pivot test compares a CONNECT request that the SOCKS server evaluates and establishes with a request it denies, because only the established connection proves the proxy pivots traffic.**

Mechanism: the client opens a TCP connection to the SOCKS port and sends a relay request, and the server either establishes the connection or denies it. The test sends both a permitted and a denied destination request and compares the server replies. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if both requests are denied or both are established regardless of destination; then the SOCKS server is not governing the pivot and the test proves nothing.

**A tunneling test compares reachability to an internal host through the tunnel with reachability by a direct connection, because only the tunnel gain proves pivoting.**

Mechanism: the test first records the direct connection result to the internal host, then records the same probe through the tunnel. A direct failure followed by tunnel success is treated as proof that the tunnel created new reachability. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the direct connection already succeeds or the tunnel probe fails equally; then the tunnel added no reachability and pivoting is not proven.

## Impact

Not yet researched.

## Related Bug Classes

Not yet researched.

## References

- **academy.hackthebox.com** (docs)
  - <https://academy.hackthebox.com/course/preview/active-directory-powerview>
- **attack.mitre.org** (taxonomy)
  - <https://attack.mitre.org/techniques/T1090/>
  - <https://attack.mitre.org/techniques/T1090/001/>
  - <https://attack.mitre.org/techniques/T1090/002/>
  - <https://attack.mitre.org/techniques/T1090/003/>
  - <https://attack.mitre.org/techniques/T1572/>
- **cisa.gov** (advisory)
  - <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a>
- **hackertarget.com** (blog)
  - <https://hackertarget.com/ssh-examples-tunnels/>
- **microsoft.com** (research)
  - <https://www.microsoft.com/en-us/security/blog/2026/08/28/terminalfix-campaign-deploys-reverse-tunnel-through-multistage-intrusion/>
- **nccgroup.com** (research)
  - <https://www.nccgroup.com/research-blog/is-this-the-real-life-is-this-just-fantasy-caught-in-a-landslide-noescape-from-ncc-group/>
  - <https://www.nccgroup.com/research/nameless-and-shameless-ransomware-encryption-via-bitlocker/>
- **raw.githubusercontent.com** (writeup)
  - <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/04.%20Exploitation/20.%20Pivoting%2C%20Tunneling%20%26%20Port%20Forwarding/Pivoting%2C%20Tunneling%20%26%20Port%20Forwarding.md>
- **rfc-editor.org** (docs)
  - <https://www.rfc-editor.org/rfc/rfc1928.html>
  - <https://www.rfc-editor.org/rfc/rfc4459.html>
- **thehacker.recipes** (cheatsheet)
  - <https://www.thehacker.recipes/infra/pivoting/port-forwarding>

Every item above is gated on >= 2 distinct publisher hosts (`wks/quality.py`, rule R1). Publisher diversity, not citation count, is what makes these corroborated.
