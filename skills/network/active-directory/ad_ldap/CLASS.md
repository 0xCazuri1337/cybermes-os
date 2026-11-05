<!-- GENERATED from db/wks.db — do not edit -->
# LDAP as an Attack Surface

## Definition

Directory queries are attacker-reachable structure: an unescaped filter changes the query, and an unsigned bind lets the response be forged.

- **CWE:** CWE-90
- **OWASP:** None
- **Surface:** ad
- **Aliases:** ["ldap", "ldap injection", "ldap filter injection", "null bind", "anonymous bind", "ldap signing", "channel binding"]

Canonical home for `ad_ldap`. Rendered from `db/wks.db` by `tools/taxonomy/build_taxonomy.py` — edit the rows, not this file.

## Root Cause

Not yet researched.

## Preconditions

**An LDAP-based AD change finding is only testable after object-level directory-service auditing is confirmed on, because without it the pre-change state cannot be recovered.**

LDAP is the write and read path for nearly every AD object change, but the objects it exposes are numerous and many are readable by ordinary accounts, so the LDAP channel alone never tells you whether a change was legitimate. Before testing any LDAP-write hypothesis (attribute change, GPC link, msDS-* flag), confirm that object-level directory service auditing is enabled on the DC. If it was off at the time of the suspected change, the directory log holds no record of who changed what, and the only recoverable evidence is the GPC/GPT state in SYSVOL plus Group Policy History on endpoints. A tester who jumps straight to 'LDAP write succeeded' without the audit trail is asserting intent from a state change alone, which is the classic false-positive generator for this class.

*Disproof:* If directory service object-level auditing was enabled and continuous at the time of the change, and the 4662-class record names the modifying principal, then the audit-trail prerequisite is not the limiting factor and the LDAP finding can be attributed without reconstruction.

**Any domain-joined workstation, even without RSAT and without admin rights, can run full LDAP-backed Active Directory enumeration once Microsoft.ActiveDirectory.Management.dll is imported, so the prerequisite for AD discovery is network reachability to a DC rather than a privileged toolchain.**

Absence of RSAT or admin tooling on an endpoint proves nothing, because the enumeration capability arrives as a stock Windows DLL that any domain-joined user can import. A hunter should therefore baseline directory read volume per workstation on the DC side rather than searching for tool presence on hosts, and should treat the AD Web Services and LDAP ports being reachable from a user segment as the condition that decides whether this prerequisite is met. The claim is falsified when a DC blocks or sharply limits ordinary-workstation LDAP directory reads, since then the reachability condition alone would not be sufficient.

*Disproof:* A DC that logs and blocks the underlying LDAP bind/query operations from ordinary user workstations, or an environment where the AD Web Services / LDAP ports are unreachable from user segments, would refute the claim.

## Attack Surface

Surface: **ad**.

The entry points and enabling conditions for this surface are enumerated under **Preconditions**; the observable signals are under **Detection**.

## Detection

**A convincing observation for this class is: The observable that triggers this false positive is an LDAP bind that succeeds without credentials and returns directory objects, filed as an authentication bypass.**

Derived from ad_ldap.fp_rule.anonymous_ldap_read_is_default_ad_configuration, which states the boundary for this class. The observation above is what a report must contain to be believed: an artifact the reviewer can re-check, not a claim the hunter asserts. A finding without it is an assertion.

*Disproof:* Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_ldap.fp_rule.anonymous_ldap_read_is_default_ad_configuration) states the full boundary.

## Exploitation

**Anonymous LDAP bind on a domain controller can expose user accounts, groups, and directory structure without credentials.**

Some LDAP servers allow anonymous read queries. Test with ldapsearch -x -H ldap://DC -s base. If successful, enumerate users with (objectClass=person) and groups with (objectClass=group). Anonymous bind is a common misconfiguration that leaks the entire directory.

*Disproof:* Anonymous bind is disabled and returns insufficientAccessRights.

**If an environment is tightly managed and an adversary can gain a foothold and bypass EDR or other protections, proper management of AD can prevent them from escalating privileges, moving laterally, and getting to the crown jewels.**

configurations, bad practices, or poor administration, such as: 
 
 Kerberoasting / ASREPRoasting 
 NTLM Relaying 
 Network traffic poisoning 
 Password spraying 
 Kerberos delegation abuse 
 Domain trust abuse 
 Credential theft 
 Object control 
 
 Hardening Active Directory, along with a strong patching and configuration management policy, and proper network segmentation should be prioritized. If an environment is tightly managed and an adversary can gain a foothold and bypass EDR or other protections, proper management of AD can prevent them from escalating privileges, moving laterally, and getting to the crown jewels. Proper controls will help slow down an attacker and potentially force them to become noisier and risk detection. 
 
 Active Directory Structure 
 Active Directory is arranged in a hierarchical tree structure, with a forest at the top containing one or more domains, which can themselves contain nested subdomains. A forest is the security boundary within which all objects are under administrative c

*Disproof:* Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“If an environment is tightly managed and an adversary can gain a foothold and by”) does not occur under a test that isolates that control.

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
 
 
 
 Blind SQL Injection 
 
 
 Hard 
 
 
 16 Sections 
 
 Reward: +100 
 
 In this module, we cover bli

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

**This module introduces Active Directory, the LDAP protocol, working with LDAP and AD search filters, and various built-in tools that can be used to "live off the land" when enumerating a Windows AD environment.**

AP 
 
 This module provides an overview of Active Directory (AD), introduces core AD enumeration concepts, and covers enumeration with built-in tools. 
 
 4.59 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 Created by mrb3n 
 Co-Authors:
 ippsec 
 
 
 
 Start Module 
 
 
 HTB Academy Business 
 
 
 
 
 
 Summary
 
 
 
 Module
 Overview 
 
 
 
 
 
 
 
 Medium
 
 
 Offensive
 
 
 
 
 
 
 
 
 
 
 
 
 
 Summary 
 This module introduces Active Directory, the LDAP protocol, working with LDAP and AD search filters, and various built-in tools that can be used to "live off the land" when enumerating a Windows AD environment. In this module, we will cover: 
 
 An intro to Active Directory 
 Rights and Privileges in AD 
 LDAP and AD Search Filters 
 Enumerating AD with built-in tools 
 
 
 CREST CCT INF -related Sections: 
 
 All sections 
 
 
 This module is broken down into sections with accompanying hands-on exercises to practice each of the tactics and techniques we cover. The module ends with a practical hands-on

*Disproof:* Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This module introduces Active Directory, the LDAP protocol, working with LDAP an”) does not occur under a test that isolates that control.

**We will cover how to identify, exploit, and prevent each of them through various methods.**

oader category of Identification and Authentication failures. A vulnerability or misconfiguration at the authentication stage can impact an application's overall security. 
 
 
 
 Web Attacks 
 
 
 Medium 
 
 
 18 Sections 
 
 Reward: +20 
 
 This module covers three common web vulnerabilities, HTTP Verb Tampering, IDOR, and XXE, each of which can have a significant impact on a company's systems. We will cover how to identify, exploit, and prevent each of them through various methods. 
 
 
 
 HTTPs/TLS Attacks 
 
 
 Medium 
 
 
 15 Sections 
 
 Reward: +100 
 
 This module covers details on Transport Layer Security (TLS) and how it helps to make HTTP secure with the widely used HTTPS. That includes how TLS works, how TLS sessions are established, common TLS misconfigurations, as well as famous attacks on TLS. We will discuss how to identify, exploit, and prevent TLS attacks.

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

h examples in Python, PHP, and Node.JS. 
 
 
 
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
 
 
 
 HTTPs/TLS Attacks 
 
 
 Medium 
 
 
 15 Sections 
 
 Reward: +100 
 
 This module covers details on Transport Layer Security (TLS) and how it helps to make HTTP secure with the widely used HTTPS. That includes how TLS works, how TLS sessions are established, common TLS misconfigurations, as well as famous attacks on TLS. We will discuss how to identify, exploit, and prevent TLS attac

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover how to identify, exploit, and prevent each of these injection attacks.".

**Buffer overflows are common vulnerabilities in software applications that can be exploited to achieve remote code execution (RCE) or perform a Denial-of-Service (DoS) attack.**

while emphasizing real-world misconfigurations and flaws that we may encounter during an assessment. There are many additional "edge-case" possibilities not covered in this module. We will cover both modern and legacy Windows Server and Desktop versions that may be present in a client environment. 
 
 
 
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

identify, exploit, and prevent each of them through various methods. 
 
 
 
 HTTPs/TLS Attacks 
 
 
 Medium 
 
 
 15 Sections 
 
 Reward: +100 
 
 This module covers details on Transport Layer Security (TLS) and how it helps to make HTTP secure with the widely used HTTPS. That includes how TLS works, how TLS sessions are established, common TLS misconfigurations, as well as famous attacks on TLS. We will discuss how to identify, exploit, and prevent TLS attacks. 
 
 
 
 HTTP Attacks 
 
 
 Hard 
 
 
 18 Sections 
 
 Reward: +100 
 
 This module covers three HTTP vulnerabilities: CRLF Injection, HTTP Request Smuggling, and HTTP/2 Downgrading. These vulnerabilities can arise on the HTTP level in real-world deployment settings utilizing intermediary systems such as reverse proxies in front of the web server. We will cover how to identify, exploit, and preven

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will discuss how to identify, exploit, and prevent TLS attacks.".

**We will cover how to identify, exploit, and prevent each of these vulnerabilities.**

oader category of Identification and Authentication failures. A vulnerability or misconfiguration at the authentication stage can impact an application's overall security. 
 
 
 
 Web Attacks 
 
 
 Medium 
 
 
 18 Sections 
 
 Reward: +20 
 
 This module covers three common web vulnerabilities, HTTP Verb Tampering, IDOR, and XXE, each of which can have a significant impact on a company's systems. We will cover how to identify, exploit, and prevent each of them through various methods. 
 
 
 
 HTTPs/TLS Attacks 
 
 
 Medium 
 
 
 15 Sections 
 
 Reward: +100 
 
 This module covers details on Transport Layer Security (TLS) and how it helps to make HTTP secure with the widely used HTTPS. That includes how TLS works, how TLS sessions are established, common TLS misconfigurations, as well as famous attacks on TLS. We will discuss how to identify, exploit, and prevent TLS att

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover how to identify, exploit, and prevent each of these vulnerabilities.".

**Kerberos is an authentication protocol that allows users to authenticate and access services on a potentially insecure network.**

be successful as infosec professionals, we must understand AD architectures and how to secure our enterprise environments. As Penetration testers, having a firm grasp of what tools, techniques, and procedures are available to us for enumerating and attacking AD environments and commonly seen AD misconfigurations is a must. 
 
 
 
 Kerberos Attacks 
 
 
 Hard 
 
 
 23 Sections 
 
 Reward: +100 
 
 Kerberos is an authentication protocol that allows users to authenticate and access services on a potentially insecure network. Due to its prevalence throughout an Active Directory environment, it presents us with a significant attack surface when assessing internal networks. This module will explain how Kerberos works thoroughly and examines several scenarios to practice the most common attacks against it from multiple perspectives. 
 
 
 
 DACL Attacks I 
 
 Mini-Module 
 
 
 
 Hard 
 
 
 7 Sections 
 
 Reward: +100

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Kerberos is an authentication protocol that allows users to authenticate and access servic".

**An XSS vulnerability may allow an attacker to execute arbitrary JavaScript code within the target's browser and result in complete web application compromise if chained together with other vulnerabilities.**

of brute-forcing techniques, including the use of tools like Hydra and Medusa, and the importance of strong password practices. It covers various attack scenarios, such as targeting SSH, FTP, and web login forms. 
 
 
 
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

**LDAP injection occurs when user input is concatenated into an LDAP filter, allowing an attacker to alter query logic and bypass authentication.**

Applications building LDAP filters from user input (e.g., (&(uid=INPUT)(password=INPUT))) are vulnerable. Injecting * or )(uid=*))(& can bypass filters. Special characters like *, (, ), |, & manipulate filter logic similarly to SQL injection but against directory queries.

*Disproof:* Input is escaped per RFC 4515 or parameterized queries are used.

**Nmap LDAP scripts enumerate naming contexts, users, and groups from a domain controller on ports 389 and 636.**

Run nmap -n -sV --script 'ldap* and not brute' -p 389 DC_IP to extract LDAP root DSE and naming contexts. Follow up with ldapsearch -x -H ldap://DC -b 'DC=domain,DC=local' '(objectclass=*)' to dump the directory. Authenticated binds provide full user and group enumeration.

*Disproof:* LDAP ports are filtered or the server requires signing and rejects the query.

**An LDAP search filter is a structured query supplied by the client, so any code path that concatenates unescaped user input into a filter lets the input redefine the query rather than narrow it.**

The LDAP filter is not a value the server looks up — it is the predicate that decides which entries match, and RFC 4511 defines it as a full expression language with and/or/not and comparison matchers. That means the escaping requirements are structural, not cosmetic: an unescaped ')' closes the component the application intended to be a literal, and everything after it is parsed as further filter structure. The test is a differential one — submit a value containing ')' and '*' and compare the entry set returned against the set returned by the same query with those characters escaped. If the response changes shape rather than failing, the filter is being built by concatenation. Related but distinct: unsigned LDAP binds let a response be forged rather than a query be widened, and the two remediations (escaping, and authenticated+integrity-protected binds) do not substitute for each other.

*Disproof:* If a filter containing ')' and '*' returns the identical entry set as the escaped form, or the server rejects unbalanced filter syntax outright, then filter injection is not reachable on this path.

**An LDAP enumeration technique compares rootDSE bind responses against a baseline directory to verify Active Directory object disclosure.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the LDAP rootDSE and compare the bind response against a baseline directory with no Active Directory objects; verify enumeration only when the response discloses the domain controller naming context. Replay the probe to confirm.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates LDAP protocol support from actual Active Directory enumeration disclosure.

**The LDAPMessage envelope carries the common fields required in every protocol exchange, so the message layer identifies which operation the directory will perform before any entry data is returned.**

The envelope is the mechanism, because the operation tag decides the directory action before entries are evaluated. Test procedure: record the reference responses for a benign search as the baseline, then send a malformed message with an unrecognizable protocol operation tag and compare the session result against the baseline and against a well-formed request as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when the malformed message is processed like the well-formed baseline and returns entries, so the protocol operation tag did not decide the action The distinguishing check is the session result for the malformed protocol operation versus the session result for the well-formed baseline request If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

**An LDAP query constructed from externally influenced input without neutralizing special elements lets an attacker change the query the directory executes, which is the LDAP injection primitive.**

Unneutralized input reaching the filter is the mechanism, because the client-supplied string becomes directory query syntax. Test procedure: record the directory entries returned for a benign search attribute as the baseline, then submit the same search with special filter characters included in the attribute and compare the returned entries against the baseline and against a search with a never-matching attribute as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when the special-character search returns the same entries as the benign baseline and the entries match the never-matching control shape, so the input was treated as data and did not alter the query The distinguishing check is the entries returned for the special-character search versus the entries returned for the benign baseline search If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

## Variations

**A Go authentication routine that does not escape the user name and allows LDAP injection creates an AD LDAP variant where the injected query changes the directory result.**

Test procedure: record the entries for a benign search as the baseline, then submit a name containing filter metacharacters and compare the entries against the baseline and against a literal search as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. Entries that change only with metacharacters show the injection variant.

*Disproof:* Refuted when filter metacharacters return only the literal match entries and match the control, so the injected query did not change the result. The distinguishing check is the entries with metacharacters versus the literal control.

**An LDAP signing variant enforces Require Signing on domain controllers so unsigned binds are rejected, because the signing requirement changes the default from allowing unsigned LDAP to requiring signed messages.**

Test procedure: record the bind result for a signed LDAP bind as the baseline, then repeat the bind without signing and compare the bind result against the baseline and against channel binding enforcement as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. An unsigned bind that fails while the signed baseline succeeds shows the signing variant is enforced.

*Disproof:* Refuted when an unsigned bind succeeds with the same result as the signed baseline, so signing was not required on that controller. The distinguishing check is the unsigned bind result versus the signed baseline.

**A root DSE variant discloses supported LDAP versions to a caller reading the supportedLDAPVersion attribute, because the directory returns protocol version data before authentication completes.**

Test procedure: record the root DSE attributes returned for an authenticated bind as the baseline, then read the root DSE with an unauthenticated connection and compare the supportedLDAPVersion value against the baseline and against a nonexistent attribute as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A supportedLDAPVersion value returned to an unauthenticated caller that matches the baseline shows the disclosure variant.

*Disproof:* Refuted when an unauthenticated root DSE read returns no supportedLDAPVersion or an error while the authenticated baseline returns it, so the disclosure did not occur. The distinguishing check is the unauthenticated root DSE response versus the authenticated baseline.

**An attacker who supplies an address containing additional LDAP query elements changes the filter the directory evaluates, because the code fails to neutralize the string used to construct the query.**

Filter-closing injection is a distinct sub-form because the input breaks out of its own value and becomes query structure. Test procedure: record the entries returned for a benign address search as the baseline, then submit an address containing filter metacharacters that close and extend the filter and compare the returned entries against the baseline and against a literal search for the same characters as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when the metacharacter address returns only the literal match entries and matches the control search, so the additional query elements were not incorporated The distinguishing check is the entries for the metacharacter address versus the entries for the literal control search with the same characters If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

**A referral in an LDAP result names another server that holds the requested entries, so following the referral continues the search on the follow-on server instead of ending at the first response.**

Referral following is a distinct sub-form because the directory answer is split across servers rather than returned in one response. Test procedure: record the entries returned directly by a search that can be answered from the first server as the baseline, then perform a search whose result is a referral and follow the referenced server and compare the entries returned by the follow-on server against the baseline and against a search that stops at the referral as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when no entries are returned after following the referral and the follow-on server returns the same result as stopping at the referral, so the referral does not continue the search The distinguishing check is the entries returned by the follow-on server versus the entries returned when the search stops at the referral response If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

## Technology / Framework Considerations

Not yet researched.

## API Considerations

Not yet researched.

## Attack Chains

- `chain.ad_ldap.auto.01` — ad_ldap: observe, exercise, confirm (goal: `Establish, exercise and confirm a ad_ldap condition on an authorised target without relying on anyone else's data.`)

## Real-World Examples

Not yet researched.

## Common False Positives

**An LDAP bind that succeeds without credentials and returns directory objects is the DEFAULT Active Directory configuration for every domain, not an authentication bypass; do not file anonymous LDAP read as a vulnerability unless a WRITE, a credentialed, or a control-plane attribute is reachable on the same connection.**

The observable that triggers this false positive is an LDAP bind that succeeds without credentials and returns directory objects, filed as an authentication bypass. Anonymous read is how every Active Directory domain is configured out of the box - the directory is built to answer authenticated and unauthenticated readers differently depending on ACL, and default ACLs permit broad read - so the observation reproduces the shipped configuration rather than deviating from it. What turns default-configuration read into an actual finding is the same connection reaching something stronger: write access to an object, a credentialed attribute such as unicodePwd or a replication attribute, or the configuration container. This rule rejects the anonymous bind as a bypass claim and redirects the check to those attributes, which is where the finding actually lives.

*Disproof:* The same anonymous connection can write to, or reset a credential on, an AD object, can read a credentialed attribute such as unicodePwd or a replication attribute, or can reach the configuration container and modify it - any of which turns default-configuration read into an actual privilege path.

**An LDAP bind that returns thousands of AD-shaped objects (CN=, OU=, sAMAccountName, memberOf) from a host that does not advertise domainDnsZones or domainController in its rootDSE is a standalone LDAP server, an export, or a read-only replica, not a domain-joined domain controller.**

The observation that triggers this false positive is a directory dump that returns a large, plausible Active Directory object graph from a host an operator assumed was just another LDAP listener on the network. Only a domain controller holds the AD database: a domain is a collection of networked computers that share a common database managed by a central authority, known as a domain controller. A host that answers 389 with AD-shaped content but has no rootDSE attributes naming the domain (domainDnsZones, domainController, configurationNamingContext) is therefore serving a copy, a restored backup, or a third-party directory that merely uses AD-like schemas. There is a second, related shape: ADWS (Active Directory Web Services) on TCP 9389 relays wrapped LDAP queries to the LDAP server located on the same domain controller, so enumeration can succeed against a DC while LDAP itself looks quiet on the wire. The benign explanation for both is that the tool picked a non-DC or used an indirect path. The distinguishing test is a second probe against the SAME host: read the rootDSE for domainDnsZones and domainController, then probe TCP 9389 for ADWS. A host that returns the AD graph, omits the domain naming attributes, and does not answer ADWS is not the domain's directory. Only when all three agree (graph present, domain naming attributes present, ADWS answering on the same host) is the observation a real DC exposure.

*Disproof:* A rootDSE read against the same host returns domainDnsZones and domainController for the forest, or TCP 9389 answers a NetTCPBinding ADWS request with the same object graph, proving the host is a domain controller holding the writable AD database rather than a replica or an export.
**Hypothesis:** LDAP root DSE returned to an anonymous bind proves directory disclosure
- Invalidated by: the anonymous bind returned only the root DSE entry and no user or group objects, so no directory entries were disclosed without credentials
- **Rejection rule:** a root DSE is a discovery pointer, not directory disclosure; require an anonymous bind to return user or group entries before reporting LDAP disclosure

**Hypothesis:** SASL EXTERNAL offered on the LDAP endpoint proves authentication bypass is possible
- Invalidated by: the unauthenticated EXTERNAL bind was rejected and only certificate-presenting binds succeeded, so the offered mechanism did not yield access
- **Rejection rule:** an advertised mechanism is not a bypass; require a bind without the expected proof to actually succeed before reporting LDAP authentication bypass

**Hypothesis:** LDAP answering on a port proves directory disclosure
- Invalidated by: the anonymous bind returned no entries and the authenticated bind returned the directory, so no disclosure occurred without credentials
- **Rejection rule:** a listening LDAP service is not disclosure; require an anonymous or low-privilege bind to actually return directory entries

**Hypothesis:** A DN with special characters in it proves LDAP injection
- Invalidated by: both forms resolved to the same entry, so the special characters were treated as data and not as filter syntax
- **Rejection rule:** special characters in a DN are not injection until the unescaped form resolves a different entry than the escaped control

## Validation

**An LDAP bind that supports anonymous authentication lets a caller authenticate without credentials, proven when an anonymous bind succeeds and directory operations proceed, because the server accepts the anonymous mechanism.**

Test procedure: record the bind result for a named bind with credentials as the baseline, then attempt an anonymous bind and compare the bind result and subsequent search results against the baseline and against a bind with wrong credentials as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A successful anonymous bind that then permits directory searches shows anonymous authentication was accepted.

*Disproof:* Refuted when an anonymous bind is rejected or returns an unauthenticated state with no directory access while the named baseline succeeds, so anonymous authentication did not grant access. The distinguishing check is the search result after anonymous bind versus the named baseline.

**Each LDAP operation is processed as an atomic action by the server, so a directory modification either completes fully or leaves the directory unchanged and cannot be observed half-applied.**

Atomic operation semantics are the validation point, because a partially applied state would contradict the protocol contract. Test procedure: record the directory state of a test entry as the baseline, then perform a benign modification through the LDAP modify operation and compare the resulting entry state against the baseline and against an unmodified entry as the control, checking that both the attribute and its metadata move together. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when the entry attribute changes while its metadata stays at the baseline value, so the operation was observably half-applied and not atomic The distinguishing check is the attribute state of the modified entry versus the metadata state of the same entry after the identical operation If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

**An LDAP bind validated as an authenticate operation proves directory authentication when the bind exchanges credentials and returns a success result.**

Test procedure: record the bind result with no credentials as the baseline, then bind with credentials and compare the result code against the baseline and against an invalid-credential bind as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A success result only with valid credentials shows the bind authenticated.

*Disproof:* Refuted when a credentialed bind returns the same anonymous listing as the no-credential baseline, so the bind did not authenticate. The distinguishing check is the result code for the credentialed bind versus the baseline.

**An LDAP directory service that allows unauthorized access to directory data via data-retrieval operations exposes directory entries to a caller without authorization, because the bind succeeds without checking the caller's right to the requested entries.**

Test procedure: record the directory entries returned for an authorized bind as the baseline, then repeat the same search with an anonymous or low-privilege bind and compare the returned entries against the baseline and against a search for a nonexistent base as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. Entries returned to an unauthorized bind that match the authorized baseline show data-retrieval access was not checked.

*Disproof:* Refuted when an anonymous or low-privilege bind returns no entries or an authorization error and the response differs from the authorized baseline, so directory data was not exposed. The distinguishing check is the entries for the unauthorized bind versus the authorized baseline.

**To decide this case, observe: A host that returns the AD graph, omits the domain naming attributes, and does not answer ADWS is not the domain's directory.**

Derived from ad_ldap.fp_rule.ldap_directory_shape_without_rootdse_domaindnszones, which states the false-positive boundary for this class. The observable above is what separates a real finding from the pattern that only looks like one. A hunter who cannot produce this observation in a request/response pair does not have a finding yet.

*Disproof:* This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ad_ldap.fp_rule.ldap_directory_shape_without_rootdse_domaindnszones) states the full boundary.

**An LDAP test verifies LDAP bind exposure by comparing an anonymous bind response against an authenticated bind baseline on the domain controller.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the LDAP bind and compare the anonymous bind response against an authenticated baseline; verify exposure only when the anonymous bind returns directory data and a replay confirms the same response. Record the request response differential.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a listening LDAP service from one that actually discloses directory data without authentication.

**LDAP injection in AD is proved by adding LDAP filter syntax to a search parameter and observing the AD search return all users instead of one.**

Mechanism: LDAP injection in an AD application adds filter operators to the search input, so a wildcard filter returns all AD users. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when the filter syntax is escaped and the AD search returns only the expected user, identical to the baseline.

**An LDAP bind is proven to authenticate when the Bind operation exchanges authentication information, so a bind probe is only evidence when it carries credentials and the server answers with a success result rather than an anonymous entry listing.**

Bind semantics are the falsifiable point, because the operation either authenticates or it falls back to anonymous access. Test procedure: perform a bind with no credentials and record the response as the baseline, then perform the identical bind with test credentials and compare the result code and the returned entries against the baseline and against a bind with invalid credentials as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when the credentialed bind returns the same anonymous entry listing as the no-credential baseline and the result code is identical, so the bind does not authenticate The distinguishing check is the result code and entries for the credentialed bind versus the result code and entries for the no-credential baseline bind If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

## Impact

**Where LDAP signing is not required and channel binding is at its default, a network position between an application and its domain controller can obtain usable bind credential material, making the impact credential theft rather than enumeration.**

State the impact precisely, because it is what justifies the severity. TrustedSec is explicit on the defaults: by default AD does not require LDAP communication to be signed, which makes it vulnerable to hacking, and the channel binding option that would stop the relay sits at its default value. They describe the attacker position directly - placing themselves between the system or application performing an authentication request and AD in an attempt to intercept, modify, and forward the request to obtain a valid authentication ticket - and note these attacks occur under the guise of a normal, legitimate user, which is what makes them hard to spot. Two operational corollaries for the report. First, channel binding is only effective when used with LDAPS, as standard LDAP on port 389 does not operate over SSL/TLS, so a plaintext-port path is unmitigated by design rather than by oversight. Second, the defender's observable is specific and named: monitor Event ID 2889 on domain controllers for signing requests after enabling LDAP diagnostics, and Event IDs 3074 and 3075 for channel binding, with 3075 identifying a client that did not provide Channel Binding Information. Those events include a source IP address that can be used to track down the offending system, which is what turns the impact claim into an actionable detection.

*Disproof:* Show the domain controllers enforce LDAP signing and channel binding at their enforcing settings with auditing in place, so an intercepted bind is rejected at the DC rather than yielding credential material. Then the impact is bounded and the critical severity rating is wrong.

## Related Bug Classes

Not yet researched.

## References

- **academy.hackthebox.com** (docs)
  - <https://academy.hackthebox.com/course/preview/active-directory-ldap>
- **cloud.google.com** (advisory)
  - <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances>
- **cwe.mitre.org** (cwe)
  - <https://cwe.mitre.org/data/definitions/90.html>
- **github.com** (practitioner)
  - <https://github.com/sachinn403/HTB-CPTS-Notes/blob/main/2-initial-access-and-exploitation/attacking-common-applications/7.-miscellaneous-applications/24.attacking-ldap.md>
- **h3ll-ka1ser.gitbook.io** (practitioner)
  - <https://h3ll-ka1ser.gitbook.io/boot2root/active-directory-penetration-testing/enumeration/no-credentials/ldap-enumeration>
- **helpnetsecurity.com** (writeup)
  - <https://www.helpnetsecurity.com/2024/02/08/soaphound-open-source-collect-active-directory-data-adws/>
- **hoop.dev** (docs)
  - <https://hoop.dev/blog/ldap-with-nmap-finding-and-enumerating-directory-services>
- **horizon3.ai** (writeup)
  - <https://horizon3.ai/attack-research/defending-with-ad-tripwires-goad-walkthrough/>
- **ired.team** (writeup)
  - <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-ad-module-without-rsat-or-admin-privileges.md>
  - <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/using-dsacls-to-check-ad-object-permissions.md>
- **kayssel.com** (practitioner)
  - <https://www.kayssel.com/newsletter/issue-30/>
- **learn.microsoft.com** (taxonomy)
  - <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview>
- **proofpoint.com** (writeup)
  - <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
- **redcanary.com** (research)
  - <https://redcanary.com/threat-detection-report/techniques/windows-management-instrumentation/>
- **rfc-editor.org** (standard)
  - <https://www.rfc-editor.org/rfc/rfc4511.html>
  - <https://www.rfc-editor.org/rfc/rfc4513.html>
- **securelist.com** (research)
  - <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
- **thehacker.recipes** (cheatsheet)
  - <https://www.thehacker.recipes/ad/recon/ldap>
- **trustedsec.com** (research)
  - <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing>
- **tryhackme.com** (practitioner)
  - <https://tryhackme.com/room/adbasicenumeration>

Every item above is gated on >= 2 distinct publisher hosts (`wks/quality.py`, rule R1). Publisher diversity, not citation count, is what makes these corroborated.
