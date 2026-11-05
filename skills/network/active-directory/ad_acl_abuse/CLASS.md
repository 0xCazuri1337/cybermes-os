<!-- GENERATED from db/wks.db — do not edit -->
# Active Directory ACL Abuse

## Definition

A principal holds a permission on an object that permits changing what that object grants, so read access becomes control of the domain.

- **CWE:** CWE-269
- **OWASP:** None
- **Surface:** ad
- **Aliases:** ["acl abuse", "genericwrite", "genericall", "writedacl", "writeowner", "dcsync", "dcsync rights", "object access abuse", "privilege escalation rights", "acl misconfiguration"]

Canonical home for `ad_acl_abuse`. Rendered from `db/wks.db` by `tools/taxonomy/build_taxonomy.py` — edit the rows, not this file.

## Root Cause

Not yet researched.

## Preconditions

**No ACL abuse claim is valid until effective permissions are checked, because a listed entry can be overridden by a later deny or a second control.**

Mechanism: the system checks DACL entries in order and denies access when no entry allows it, so listing presence does not equal effective access. The prerequisite computes effective rights for the test account before replaying any access attempt. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the effective permission computation shows the test account is denied despite a listed entry; then the ACL does not grant the claimed access.

## Attack Surface

Surface: **ad**.

The entry points and enabling conditions for this surface are enumerated under **Preconditions**; the observable signals are under **Detection**.

## Detection

**DACL modification commands such as icacls, cacls and takeown are the signal of ACL abuse, because granting higher permissions on files and folders precedes the abuse.**

Mechanism: built-in commands change DACLs and ownership, producing a burst of permission changes followed by access from the newly privileged account. The signal correlates the modification with the subsequent access. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if every DACL modification is performed by a documented administrator during a change window; then the activity is administration, not abuse.

**A CI runner able to reach arbitrary network destinations will hand its inherited credentials to whatever a build step contacts, so build-time egress restriction is an access-control boundary rather than a hardening nicety.**

CI jobs routinely start with credentials already in their environment: cloud keys, package publish tokens, signing keys. If a malicious build step can open a connection to an arbitrary destination, those credentials leave with the request and no further exfiltration route is needed. Denying the small set of destinations a build has no business reaching is therefore a real control, and the question for a reviewer is which destinations a given pipeline still permits. The determination is made per pipeline, not from a tool's defaults.

*Disproof:* If the runner holds no credentials in its environment, or already denies all non-essential egress, reachability does not translate into credential exposure.

## Exploitation

**Attackers and defenders commonly have difficulty discovering or auditing all the accesses of a user or how these accesses are interconnected to give privileges to a user that are not supposed to exist.**

odules can be considered prerequisites for successful completion of this module: 
 
 Introduction to Networking 
 Linux Fundamentals 
 Active Directory LDAP 
 Active Directory PowerView 
 
 
 
 
 BloodHound Overview 
 
 Active Directory Access Management 
 Access management in Active Directory is complex, and it is easy to introduce vulnerabilities or bad practices in day-to-day configurations. 
 Attackers and defenders commonly have difficulty discovering or auditing all the accesses of a user or how these accesses are interconnected to give privileges to a user that are not supposed to exist. 
 Because the attack surface and the amount of data produced in Active Directory environments are highly complex and evolving, and because we needed a way to automate the collection and analysis of this data, @_wald0 , @harmj0y , and @CptJesus created BloodHound . 
 
 
 Note: To understand more about Active Directory, we can look at these modules Introduction to Active Directory and Active Direct

*Disproof:* Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Attackers and defenders commonly have difficulty discovering or auditing all the”) does not occur under a test that isolates that control.

**Attackers and defenders commonly have difficulty discovering or auditing all the accesses of a user or how these accesses are interconnected to give privileges to a user that are not supposed to exist.**

odules can be considered prerequisites for successful completion of this module: 
 
 Introduction to Networking 
 Linux Fundamentals 
 Active Directory LDAP 
 Active Directory PowerView 
 
 
 
 
 BloodHound Overview 
 
 Active Directory Access Management 
 Access management in Active Directory is complex, and it is easy to introduce vulnerabilities or bad practices in day-to-day configurations. 
 Attackers and defenders commonly have difficulty discovering or auditing all the accesses of a user or how these accesses are interconnected to give privileges to a user that are not supposed to exist. 
 Because the attack surface and the amount of data produced in Active Directory environments are highly complex and evolving, and because we needed a way to automate the collection and analysis of this data, @_wald0 , @harmj0y , and @CptJesus created BloodHound . 
 
 
 Note: To understand more about Active Directory, we can look at these modules Introduction to Active Directory and Active Direct

*Disproof:* Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Attackers and defenders commonly have difficulty discovering or auditing all the”) does not occur under a test that isolates that control.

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

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facilitates enu".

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

**GenericAll or AddMember on a group lets an attacker add themselves to that group, escalating privileges if the group is privileged.**

GenericAll over a group includes the AddMember right. The attacker runs net group <group> <user> /add or Add-ADGroupMember to join a privileged group such as Domain Admins or Account Operators, immediately inheriting its permissions.

*Disproof:* No AddMember or GenericAll ACE exists on the group, or group membership changes are blocked by Protected Users / managed service accounts.

**GenericAll over a user object lets an attacker reset the password, set an SPN for targeted Kerberoasting, or write msDS-KeyCredentialLink for shadow credentials, gaining control of that account.**

When a low-privilege principal holds GenericAll on a user, it can (1) reset the password via net user / Set-ADAccountPassword, (2) set an SPN with Set-DomainObject and Kerberoast the hash offline, or (3) write msDS-KeyCredentialLink with pywhisker/certipy shadow to obtain a TGT as that user. Each path converts a single ACE into full control of the target account.

*Disproof:* No write access exists on the user object, or the target is a protected admin (AdminSDHolder resets the ACL every 60 minutes).

**Windows DACLs identify the accounts allowed or denied access to a securable object, so a permissive DACL entry names exactly who can act on the object.**

Mechanism: each access control entry in the DACL grants or denies rights to a named account, and the system checks entries in order at access time. The hunter reads the DACL, identifies entries granting powerful rights, and attempts to exercise each right as the named account. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if every DACL entry grants only read rights to the test account or the exercised right is denied; then the DACL names no usable abuse path.

**Membership in a security group holding a writedacl permission grants every member that permission, so group rights function as access control lists on the securable object.**

Mechanism: user rights attach to groups, and membership is inherited by every account in the group. The hunter enumerates group membership, identifies groups holding powerful rights, and verifies the right by attempting the operation as a member. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the test account is not a member of any group holding the right, or the operation is denied for members; then group rights do not grant the claimed access.

**An object whose DACL grants a low-privilege principal WRITE_DAC, WRITE_OWNER or a generic write right lets that principal rewrite the permissions on the object, converting read access into control of whatever the object governs.**

This is a privilege-escalation primitive, not a data leak. Because access control is itself an object whose access is controlled by the DACL, granting a principal the right to modify the DACL (or to take ownership, which lets you then rewrite it) means the principal can grant itself any right it likes. On a domain object that governs replication or password reset, that is domain compromise. The enumeration approach: for each interesting object, read the access control entries and ask not 'can I write this object' but 'can I rewrite this object's permissions' — the two are different rights and only the second compounds. The Windows utilities that expose this are the same ones an adversary would use (icacls, cacls, takeown), which is useful for validation: confirm with the built-in tool rather than by asserting the permission model from the DACL dump alone.

*Disproof:* If no principal in the low-privilege set holds WRITE_DAC, WRITE_OWNER, GenericWrite, or an equivalent that permits rewriting the DACL, and the object is not writable by anyone outside its administrators, then no ACL path to control exists.

**An ACL inheritance technique verifies WriteDacl abuse by comparing the ACE inheritance response against a baseline container with no writable DACL.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the container DACL and compare the WriteDacl ACE against a baseline with no writable DACL; verify only when inheritance applies the ACE to child objects. Replay the probe and compare the baseline.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates an ACE definition from actual ACL abuse through inheritance.

**WriteDACL on any object lets an attacker grant themselves GenericAll on that object, then abuse it as if they already held full control.**

WriteDACL permits modifying the DACL of the target object. The attacker adds an ACE granting themselves GenericAll, then performs any GenericAll action (password reset, group membership, RBCD). This is the universal escalation primitive: any WriteDACL becomes GenericAll in two steps.

*Disproof:* The attacker lacks WriteDACL, or the object is protected by AdminSDHolder/privileged container ACL inheritance.

**WriteOwner on an object lets an attacker take ownership of it, then grant themselves WriteDACL and finally GenericAll, achieving full control.**

WriteOwner allows changing the owner attribute. The attacker sets themselves as owner, which implicitly grants WriteDACL, then adds a GenericAll ACE for themselves. This three-step chain (WriteOwner -> WriteDACL -> GenericAll) is the standard path when only ownership rights are available.

*Disproof:* WriteOwner is absent, or the object's owner cannot be changed by the attacker's principal.

**With StrongCertificateBindingEnforcement configured as 0, an account with GenericWrite permissions can be exploited to compromise any other account.**

cific certificate template, whereas ESC10 has no restriction. 
 There are two main methods of exploitation, determined by specific registry keys on the Domain Controller: 
 
 StrongCertificateBindingEnforcement is set to 0 (located at HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Kdc). An attacker take control of a user account, modify their UPN, and request a certificate as Administrator. With StrongCertificateBindingEnforcement configured as 0, an account with GenericWrite permissions can be exploited to compromise any other account. 
 If CertificateMappingMethods includes the UPN bit (0x4) (located at HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\Schannel). An attacker can compromise any account, even those without a userPrincipalName, such as machine accounts, including Domain Controllers, through the proxy account controlled with GenericWrite permissions.  
 
 ESC11 - Relaying NTLM to ICPR 
 If the

*Disproof:* Refuted when StrongCertificateBindingEnforcement is set to a non-zero value, or when a GenericWrite holder cannot modify the target account's UPN or request a certificate as it. Settle it by checking the registry value on the domain controller and attempting the GenericWrite write plus certificate request; if the value enforces strong mapping and the write or request is denied, the compromise does not occur.

**ACL-based protection mechanism treats negative access rights as if they are positive, allowing bypass of intended restrictions.**

lient. 
 
 
 
 
 
 
 
 CVE-2008-3424 
 
 
 
 
 Chain: product does not properly handle wildcards in an authorization policy list, allowing unintended access. 
 
 
 
 
 
 
 
 CVE-2005-1036 
 
 
 
 
 Chain: Bypass of access restrictions due to improper authorization ( CWE-862 ) of a user results from an improperly initialized ( CWE-909 ) I/O permission bitmap 
 
 
 
 
 
 
 
 CVE-2008-4577 
 
 
 
 
 ACL-based protection mechanism treats negative access rights as if they are positive, allowing bypass of intended restrictions. 
 
 
 
 
 
 
 
 CVE-2007-2925 
 
 
 
 
 Default ACL list for a DNS server does not set certain ACLs, allowing unauthorized DNS queries. 
 
 
 
 
 
 
 
 CVE-2006-6679 
 
 
 
 
 Product relies on the X-Forwarded-For HTTP header for authorization, allowing unintended access by spoofing the header. 
 
 
 
 
 
 
 
 CVE-2005-3623 
 
 
 
 
 OS kernel does not check for a certain privilege before setting

*Disproof:* Refuted when the system evaluates a negative access right as an explicit denial and the principal is refused the action despite the positive grant. Settle it by assigning a principal both a positive and negative right on the same object and attempting the action; if access is denied while the negative right is present, the mis-evaluation does not occur.

**Predictable object identifiers are what make an access-control flaw reachable at scale, so enumeration of the id space is part of the test rather than an optimisation.**

HackTricks reference: IDOR - testing guidance

*Disproof:* Refuted when identifiers are non-sequential, non-guessable, and still authorised server-side: an unauthorised 200 that returns another user's object is the only evidence, not a low entropy id.

**The configuration known as ESC1 combines four conditions: enrolment rights open to user objects, an extended key usage, EKU (21), that enables client authentication, the ability for the requester to supply their own subject alternative name, SAN (22), and the absence of certificate manager approval.**

posed is to place a canary GPP password belonging to a user object that should never be used, and to monitor any authentication by that object. 

 Mitigation is simple and carries no operational cost: remove all GPP passwords and apply patch 2962486. 

 AD CS compromise 

 AD CS implements Microsoft’s public key infrastructure. A misconfigured certificate template opens a direct escalation route. The configuration known as ESC1 combines four conditions: enrolment rights open to user objects, an extended key usage, EKU (21), that enables client authentication, the ability for the requester to supply their own subject alternative name, SAN (22), and the absence of certificate manager approval. Any user object can then request a certificate on behalf of a privileged object and authenticate as it. 

 The resulting certificate remains valid even if the impersonated object changes its password. It is invalidated only by expiry or revocation, and revocation is not systematically performed during incident response. Twelve other vulnerable configurations, ESC2 through ESC13, exist and are not

*Disproof:* Refuted when any one of the four ESC1 conditions is absent - enrolment is restricted to privileged objects, the EKU does not enable client authentication, the requester cannot supply a SAN, or manager approval is required. Settle it by inspecting the template flags and attempting an enrollment as a low-privileged user; if the request is denied when the four conditions are not all met, the ESC1 abuse does not hold.

**Otherwise, store them in a separate directory and use the web server's access control capabilities to prevent attackers from directly requesting them.**

ndbox or jail being used and might only help to reduce the scope of an attack, such as restricting the attacker to certain system calls or limiting the portion of the file system that can be accessed. 
 
 
 
 
 
 
 
 
 Architecture and Design; Operation 
 
 
 
 
 
 
 Strategy: Attack Surface Reduction 
 
 
 
 Store library, include, and utility files outside of the web document root, if possible. Otherwise, store them in a separate directory and use the web server's access control capabilities to prevent attackers from directly requesting them. One common practice is to define a fixed constant in each calling program, then check for the existence of the constant in the library/include file; if the constant does not exist, then the file was directly requested, and it can exit immediately. 
 This significantly reduces the chance of an attacker being able to bypass any protection mechanisms that are in the base program but not in the inclu

*Disproof:* Refuted when files stored in the web document root or in the same directory are protected by access controls that already prevent direct requests, negating the need for separate storage. Settle it by directly requesting the file under the current layout; if direct access is already denied by the web server controls, the recommended separation is not required for protection.

## Variations

**A GenericAll variant of ACL abuse is a combination of almost all other rights over an object, because GenericAll grants the full set of write and control rights in a single ACE.**

Test procedure: record the write actions available to a caller with a single specific right as the baseline, then grant GenericAll to the same caller and compare the available actions against the baseline and against a caller with no rights as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A caller with GenericAll that can perform every baseline write action shows the combination variant.

*Disproof:* Refuted when a GenericAll caller cannot perform write actions that the specific-right baseline allows, so GenericAll did not combine the rights. The distinguishing check is the GenericAll action set versus the baseline.

**GenericAll ACL abuse is a variant where GenericAll permission on an AD object allows the holder to perform every operation on that object.**

Mechanism: GenericAll is an AD ACL right that grants all permissions on an object, so a principal with GenericAll over a user or group can reset credentials or add members. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when the ACL query shows the principal has no GenericAll right on the object and an attempted write is denied by the directory.

**GenericWrite ACL abuse is a variant where GenericWrite permission allows modifying attributes of an AD object such as group membership or SPN.**

Mechanism: GenericWrite on an AD object allows writing its attributes, so ACL abuse via GenericWrite can add a member to a group or set a servicePrincipalName on a user. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when the attribute write is denied and the object attributes are unchanged after the probe.

**The takeown variant abuses ACLs by taking ownership first, because ownership lets the taker rewrite the DACL and grant themselves any right.**

Mechanism: takeown changes the owner to the caller's account, and the owner can then modify the DACL. The hunter compares the owner before and after takeown against a baseline object the caller cannot take. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if takeown is refused for the test account or the owner does not change; then ownership cannot be seized and the variant fails.

**WriteDACL ACL abuse is a variant where WriteDACL permission allows rewriting the discretionary ACL of an AD object to grant full control.**

Mechanism: WriteDACL lets a principal modify the DACL of an AD object, so ACL abuse via WriteDACL grants GenericAll on that object in a second step. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when the principal cannot write the DACL and the ACL remains unchanged after the attempted modification.

## Technology / Framework Considerations

Not yet researched.

## API Considerations

Not yet researched.

## Attack Chains

- `chain.ad_acl_abuse.auto.01` — ad_acl_abuse: observe, exercise, confirm (goal: `Establish, exercise and confirm a ad_acl_abuse condition on an authorised target without relying on anyone else's data.`)

## Real-World Examples

Not yet researched.

## Common False Positives

**A BloodHound attack path or AdminTo-style edge is a capability finding and not an exploitation finding, because the graph records what is permitted rather than what was performed.**

The most common false positive in this class is escalating a graph edge into an incident. BloodHound represents relationships as edges between objects - member of a group, AdminTo, and similar - and its value is finding attack paths that traditional enumeration cannot see, which is exactly why the edges are a capability map. An edge says the ACL permits the transition. It does not say anyone took it. In a real incident the route taken often cannot be reconstructed at all: privileged-access routes such as DCSync, Kerberoasting of privileged service accounts, or Pass-the-Hash/Pass-the-Ticket may be left genuinely unresolved because the telemetry needed to choose between them was not collected. Therefore report a capability with a severity tied to reachability, and reserve incident language for an edge you have independent execution evidence for.

*Disproof:* If the privileged route was never executed - no ticket request matching the edge, no DCSync replication event, no hash-authenticated logon on the downstream host - then the edge remains a latent misconfiguration and the exploitation claim built on it is unsupported.

**A user holding a powerful ACL entry such as GenericAll does not prove account takeover, because the permission must actually be exercised before it yields control.**

Mechanism: the rejection rule attempts to exercise the permission and compares the result against a control attempt by an account without the entry. Only a successful exercise defeats the rule. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the attempt to use the permission succeeds and yields control of the object; then the ACL entry is a takeover path and the rule does not apply.

**Replication or delegation ACEs held by Domain Admins, Enterprise Admins, Administrators and Domain Controllers are the Active Directory default, not an ACL-abuse finding.**

Discard when the ACE report names only those four built-in groups: the DCSync write-up states these are the principals holding the replication rights by default, so no misconfiguration was introduced. It survives when a low-privileged principal, a service account or an unexpected group holds those same rights.

*Disproof:* Would be wrong in a tenant where a group's membership was added silently, because the default right-holder list then hides a real privilege grant.

**A GenericWrite or GenericAll ACE on an object is not a takeover until the tester controls the principal named in that ACE.**

Discard when the report stops at the ACE: the abuse catalogue states these abuses can only be carried out while running commands as the principal listed in the ACE, so an ACE the tester cannot exercise is not an escalation path. It survives when the tester actually assumed that principal and wrote msDS-AllowedToActOnBehalfOfOtherIdentity or a forged SPN.

*Disproof:* Would be wrong where the same principal is low-privilege and reachable, or where the ACE grants the right to a group the tester already belongs to.

**Finding a privileged account with an active session on a host you can reach is a lookalike: the session is normally the account owner's own, not evidence of movement.**

The classic false positive is opportunistic reuse. An assessor with a foothold finds a host where their account has local administrative rights, notices a domain administrator already has a session there, and treats that as proof the admin was reached. It is not: administrators log into servers they administer as themselves, and an active session is the expected state of a managed estate. The same logic applies on the attacker side of the argument - a real operator also reuses long-lived legitimate Kerberos tickets to gain legitimate access to target resources rather than creating new authentication. The session becomes evidence only when the ticket was extracted or replayed from your foothold host rather than issued to the admin interactively.

*Disproof:* If the privileged session's ticket was issued to the account at its normal logon station and logon time with no extraction, theft, or replay from another host, then the session reflects the owner operating their own account and the lateral-movement finding is invalidated.
**Hypothesis:** A user holding a powerful ACL entry such as GenericAll does not prove account takeover, because the permission must actually be exercised before it yields control.
- Invalidated by: Wrong if the attempt to use the permission succeeds and yields control of the object; then the ACL entry is a takeover path and the rule does not apply.
- **Rejection rule:** A user holding a powerful ACL entry such as GenericAll does not prove account takeover, because the permission must actually be exercised before it yields control.

**Hypothesis:** Replication or delegation ACEs held by Domain Admins, Enterprise Admins, Administrators and Domain Controllers are the Active Directory default, not an ACL-abuse finding.
- Invalidated by: Would be wrong in a tenant where a group's membership was added silently, because the default right-holder list then hides a real privilege grant.
- **Rejection rule:** Replication or delegation ACEs held by Domain Admins, Enterprise Admins, Administrators and Domain Controllers are the Active Directory default, not an ACL-abuse finding.

**Hypothesis:** A GenericWrite or GenericAll ACE on an object is not a takeover until the tester controls the principal named in that ACE.
- Invalidated by: Would be wrong where the same principal is low-privilege and reachable, or where the ACE grants the right to a group the tester already belongs to.
- **Rejection rule:** A GenericWrite or GenericAll ACE on an object is not a takeover until the tester controls the principal named in that ACE.

**Hypothesis:** ACL abuse occurred: BloodHound shows a path from the compromised principal to Domain Admins
- Invalidated by: no execution evidence existed for any hop; the edges record what the ACL permits, and in the real incident the route taken was left unresolved because the needed telemetry was never collected
- **Rejection rule:** an ACL edge is a capability finding, not an exploitation finding; report incident language only for a hop with independent execution evidence, and otherwise severity-track it as a latent misconfiguration

**Hypothesis:** A user with GenericAll on an object proves account takeover
- Invalidated by: the attempt to use the permission was denied by a second control, so GenericAll alone did not yield takeover
- **Rejection rule:** a powerful ACL entry is not takeover until it can actually be exercised; test the permission, not just its presence

**Hypothesis:** An ACL that lists many principals proves the object is over-exposed
- Invalidated by: only one listed principal could act and the rest were denied by effective permissions, so the listing overstated the exposure
- **Rejection rule:** an ACL listing is not effective exposure; require a listed principal to actually act before reporting ACL abuse

## Validation

**An access control entry that describes allowed and denied permissions for a principal against a securable object proves the ACL when removing the entry removes the principal action, because the entry is the permission grant.**

Test procedure: record the principal action on an object as the baseline, then remove the describing entry and compare the action against the baseline and against an object without the entry as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. An action that succeeds with the entry and fails without it shows the ACE is the grant.

*Disproof:* Refuted when removing the describing entry does not change whether the principal can act and the result matches the baseline, so the entry was not the grant. The distinguishing check is the principal action with the entry versus without it.

**A validation checks that more restrictive file and directory permissions prevent DACL modification, because an unmodified DACL after the attempt proves the control holds.**

Mechanism: the validator attempts a DACL change as the test account, records the response, then reads the DACL back and compares it against the baseline. An unchanged DACL validates the restriction. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the DACL changes after the attempt; then the restriction did not prevent modification and the validation fails.

**An Active Directory object whose DACL features an ACE granting a right to another object is proven controllable when the controlling object can exercise that right over the target object, because the ACE designates the caller for the action.**

Test procedure: record the action result for an object with no ACE as the baseline, then grant an ACE right to a controlled object and compare the action result against the baseline and against a non-controlled object as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. An action that succeeds only for the controlled object with the ACE proves the DACL right controlled the object.

*Disproof:* Refuted when the controlled object cannot exercise the ACE right and the result matches the no-ACE baseline, so the DACL did not grant control. The distinguishing check is the controlled-object action versus the baseline.

**AD DACL query is proved by querying the DACL of an AD object and showing a non-admin principal with GenericAll, WriteDACL or GenericWrite rights.**

Mechanism: querying the DACL of an AD object lists the ACL rights of each principal, and a non-admin right such as GenericAll in that ACL is the abuse primitive. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when the DACL query shows only administrators and the object owner with those rights, and no other principal appears in the ACL.

**An ACL abuse test verifies GenericAll DACL abuse by comparing the ACE granting GenericAll against a baseline object with no writable DACL.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the DACL and compare the ACE granting GenericAll against a baseline object with no writable DACL; verify abuse only when the ACE grants control and a second probe confirms the same permission. Record the request response differential.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a readable ACL from a writable DACL that grants actual control.

**An ACL abuse test exercises the granted right and compares it against a control attempt, because a right that cannot be exercised is not abuse.**

Mechanism: the test attempts the privileged operation as the account holding the ACL entry, records the response status, then repeats as a control account without the entry. Only success for the holder and failure for the control proves the ACL grants the right. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the holder's attempt is denied with the same status as the control; then the ACL entry does not yield the claimed capability.

## Impact

Not yet researched.

## Related Bug Classes

Not yet researched.

## References

- **academy.hackthebox.com** (docs)
  - <https://academy.hackthebox.com/course/preview/active-directory-bloodhound>
  - <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks>
- **attack.mitre.org** (taxonomy)
  - <https://attack.mitre.org/techniques/T1222/001/>
- **blog.marcfredericgomez.com** (writeup)
  - <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
- **bloodhound.readthedocs.io** (docs)
  - <https://bloodhound.readthedocs.io/en/latest/data-analysis/edges.html>
- **bloodhound.specterops.io** (docs)
  - <https://bloodhound.specterops.io/resources/edges/generic-all>
- **cheatsheetseries.owasp.org** (cheatsheet)
  - <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
  - <https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html>
  - <https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html>
- **cwe.mitre.org** (taxonomy)
  - <https://cwe.mitre.org/data/definitions/22.html>
  - <https://cwe.mitre.org/data/definitions/862.html>
- **docs.github.com** (docs)
  - <https://docs.github.com/en/actions/security-for-github-actions/security-guides/using-secrets-in-github-actions>
- **github.com** (practitioner)
  - <https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md>
- **learn.microsoft.com** (docs)
  - <https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights?view=net-8.0>
  - <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups>
  - <https://learn.microsoft.com/en-us/windows-server/win32/secauthz/access-control>
  - <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control>
- **nccgroup.com** (research)
  - <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-certificate-services-adcs-against-exploitation/>
  - <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
- **portswigger.net** (taxonomy)
  - <https://portswigger.net/web-security/access-control>
  - <https://portswigger.net/web-security/access-control/idor>
  - <https://portswigger.net/web-security/file-path-traversal>
- **raw.githubusercontent.com** (reference)
  - <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/idor.md>
  - <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/acl-persistence-abuse/README.md>
- **securelist.com** (research)
  - <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
  - <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
- **specterops.io** (writeup)
  - <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
- **thehacker.recipes** (cheatsheet)
  - <https://www.thehacker.recipes/ad/movement/adcs/certificate-templates>
  - <https://www.thehacker.recipes/ad/movement/credentials/dumping/dcsync>
  - <https://www.thehacker.recipes/ad/movement/dacl/>
  - <https://www.thehacker.recipes/ad/movement/kerberos/kerberoast>
- **unit42.paloaltonetworks.com** (research)
  - <https://unit42.paloaltonetworks.com/detecting-exposed-aws-iam-credentials/>

Every item above is gated on >= 2 distinct publisher hosts (`wks/quality.py`, rule R1). Publisher diversity, not citation count, is what makes these corroborated.
