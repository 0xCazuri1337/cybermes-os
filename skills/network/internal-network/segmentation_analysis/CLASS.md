<!-- GENERATED from db/wks.db — do not edit -->
# Network Segmentation Analysis

## Definition

Segmentation is a claim about which pairs of hosts may communicate; the claim is only as good as the paths actually available.

- **CWE:** CWE-1188
- **OWASP:** None
- **Surface:** net
- **Aliases:** ["segmentation", "network segmentation", "segmentation analysis", "trust boundary", "firewall analysis", "security boundary", "vlan segmentation"]

Canonical home for `segmentation_analysis`. Rendered from `db/wks.db` by `tools/taxonomy/build_taxonomy.py` — edit the rows, not this file.

## Root Cause

Not yet researched.

## Preconditions

**No boundary claim is valid until the enterprise address plan assigns each segment its ranges, because a rule mentioning a subnet proves nothing about which hosts the subnet contains.**

Mechanism: the address plan maps segments to the reserved private blocks, and firewall rules reference subnets. The prerequisite records the plan and only then replays a probe from a host whose segment membership is known. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the probe host's segment membership cannot be established from the address plan; then the probe's origin is unknown and the boundary verdict is uninterpretable.

## Attack Surface

Surface: **net**.

The entry points and enabling conditions for this surface are enumerated under **Preconditions**; the observable signals are under **Detection**.

## Detection

**Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline.**

Treat a finding here as a baseline deviation, not a signature hit. Concretely: establish what a normal RDP or LDAP session looks like per segment -- which source ranges, which hours, which ports, which volumes -- and then alert on the deviation from that specific per-segment baseline. A rule written once against a generic estate profile will either miss a re-routed session on a quiet segment or drown in noise on a busy one. Record the baseline inputs alongside the alert so a reviewer can see which declared fact the deviation was measured against.

*Disproof:* Proof the claim wrong would be a segmentation detection that generalises across estates without per-environment input -- a rule that fires on a real re-routed RDP session in an environment where it was never tuned and suppresses nothing else; or documentation showing the underlying protocol itself yields a fixed indicator that identifies the attack without baseline comparison.

**Remote system discovery traffic between segments is the signal of a segmentation failure, because discovery utilities enumerate hosts the boundary was supposed to hide.**

Mechanism: listing other systems by address or hostname requires network reachability across the boundary. Discovery commands observed from a host in one segment targeting hosts in another indicate the boundary permits the enumeration path. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if every discovery command targets hosts inside the originating segment or originates from a documented monitoring host; then the traffic is in-segment inventory, not cross-segment discovery.

**A segmentation signal is private addressing that marks the boundary between segments, verified by comparing the subnet route against the baseline private range.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the private address range and compare the subnet route against the baseline private internet allocation; verify the signal only when the route places the host inside the private segment. Replay the probe to confirm.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates private addressing as a boundary marker from public addressing that is already internet-routed.

**A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline.**

Derived from segmentation_analysis.fp_rule.auto.derived, which states the boundary for this class. The observation above is what a report must contain to be believed: an artifact the reviewer can re-check, not a claim the hunter asserts. A finding without it is an assertion.

*Disproof:* Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (segmentation_analysis.fp_rule.auto.derived) states the full boundary.

## Exploitation

**While accessing and managing systems such as programmable logic controllers (PLCs) and human-machine interfaces (HMIs) on the internet might mean added convenience, such as real-time monitoring and in-depth analysis, it also exposes them to cyberattacks .**

logy (OT) and cyber-physical systems (CPS), one thing is certain: Things are a lot more interconnected than they used to be. Not long ago, industrial control systems (ICS) were often airgapped and isolated , completely disconnected from the internet—and subsequently, safe from the reach of threat actors.  As OT and CPS assets are being brought online for the first time, it’s a double-edged sword. While accessing and managing systems such as programmable logic controllers (PLCs) and human-machine interfaces (HMIs) on the internet might mean added convenience, such as real-time monitoring and in-depth analysis, it also exposes them to cyberattacks . The moment these systems are assigned an IP address, they can put a target on your organization’s back if they’re not properly protected. To make matters worse, cunning threat actors often only need to gain access to one piece of equipment to gain lateral movement through the network of connected devices.  So, if OT and/or CPS infrastructure gets hit, how can organizations take steps to reduce th

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "While accessing and managing systems such as programmable logic controllers (PLCs) and hum".

**As the methods of attackers continue to evolve and become more persistent, network segmentation is a critical strategy for keeping key assets out of harm’s way—even if it can come with some challenges.**

radius? Understanding Network Segmentation in OT At its core, network segmentation is the process of dividing a network into smaller, isolated subnets or zones that can be managed and secured separately. Effective segmentation creates barriers that an attacker has to overcome. This practice can significantly limit the damage they can do, should they successfully gain access to a connected device. As the methods of attackers continue to evolve and become more persistent, network segmentation is a critical strategy for keeping key assets out of harm’s way—even if it can come with some challenges. While security is the chief benefit of segmentation, that’s not the end of it. The benefits of network segmentation go far beyond threat containment.  Key Benefits of OT Network Segmentation  Network segmentation for OT and CPS assets can benefit your organization in several ways. It can reduce risk, enhance control, and grant more visibility. Beyond enhanced security, as previously mentioned, he

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As the methods of attackers continue to evolve and become more persistent, network segment".

**While accessing and managing systems such as programmable logic controllers (PLCs) and human-machine interfaces (HMIs) on the internet might mean added convenience, such as real-time monitoring and in-depth analysis, it also exposes them to cyberattacks .**

logy (OT) and cyber-physical systems (CPS), one thing is certain: Things are a lot more interconnected than they used to be. Not long ago, industrial control systems (ICS) were often airgapped and isolated , completely disconnected from the internet—and subsequently, safe from the reach of threat actors.  As OT and CPS assets are being brought online for the first time, it’s a double-edged sword. While accessing and managing systems such as programmable logic controllers (PLCs) and human-machine interfaces (HMIs) on the internet might mean added convenience, such as real-time monitoring and in-depth analysis, it also exposes them to cyberattacks . The moment these systems are assigned an IP address, they can put a target on your organization’s back if they’re not properly protected. To make matters worse, cunning threat actors often only need to gain access to one piece of equipment to gain lateral movement through the network of connected devices.  So, if OT and/or CPS infrastructure gets hit, how can organizations take steps to reduce th

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "While accessing and managing systems such as programmable logic controllers (PLCs) and hum".

**As the methods of attackers continue to evolve and become more persistent, network segmentation is a critical strategy for keeping key assets out of harm’s way—even if it can come with some challenges.**

radius? Understanding Network Segmentation in OT At its core, network segmentation is the process of dividing a network into smaller, isolated subnets or zones that can be managed and secured separately. Effective segmentation creates barriers that an attacker has to overcome. This practice can significantly limit the damage they can do, should they successfully gain access to a connected device. As the methods of attackers continue to evolve and become more persistent, network segmentation is a critical strategy for keeping key assets out of harm’s way—even if it can come with some challenges. While security is the chief benefit of segmentation, that’s not the end of it. The benefits of network segmentation go far beyond threat containment.  Key Benefits of OT Network Segmentation  Network segmentation for OT and CPS assets can benefit your organization in several ways. It can reduce risk, enhance control, and grant more visibility. Beyond enhanced security, as previously mentioned, he

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As the methods of attackers continue to evolve and become more persistent, network segment".

**SQL injection is a code injection technique used to take advantage of coding vulnerabilities and inject SQL queries via an application to bypass authentication, retrieve data from the back-end database, or achieve code execution on the underlying server.**

lication compromise if chained together with other vulnerabilities. This module will teach you how to identify XSS vulnerabilities and exploit them. 
 
 
 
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
 
 
 
 Command Injections 
 
 
 Medium 
 
 
 12 Sections 
 
 Reward: +20 
 
 Command injection vulnerabil

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "SQL injection is a code injection technique used to take advantage of coding vulnerabiliti".

**We will cover how to identify, exploit, and prevent each of them through various methods.**

oader category of Identification and Authentication failures. A vulnerability or misconfiguration at the authentication stage can impact an application's overall security. 
 
 
 
 Web Attacks 
 
 
 Medium 
 
 
 18 Sections 
 
 Reward: +20 
 
 This module covers three common web vulnerabilities, HTTP Verb Tampering, IDOR, and XXE, each of which can have a significant impact on a company's systems. We will cover how to identify, exploit, and prevent each of them through various methods. 
 
 
 
 File Inclusion 
 
 
 Medium 
 
 
 11 Sections 
 
 Reward: +10 
 
 File Inclusion is a common web application vulnerability, which can be easily overlooked as part of a web application's functionality. 
 
 
 
 Attacking GraphQL 
 
 Mini-Module 
 
 
 
 Medium 
 
 
 9 Sections 
 
 Reward: +20 
 
 GraphQL is a query language for APIs as an alternative to REST APIs. Clients are able to request

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover how to identify, exploit, and prevent each of them through various methods.".

**These flaws enable attackers to upload malicious files, execute arbitrary commands on the back-end server, and even take control over the entire server and all web applications hosted on it and potentially gain access to sensitive data or cause a service disruption.**

ities can be leveraged to compromise a hosting server and its entire network. This module will teach you how to identify and exploit command injection vulnerabilities and how to use various filter bypassing techniques to avoid security mitigations. 
 
 
 
 File Upload Attacks 
 
 
 Medium 
 
 
 11 Sections 
 
 Reward: +20 
 
 Arbitrary file uploads are among the most critical web vulnerabilities. These flaws enable attackers to upload malicious files, execute arbitrary commands on the back-end server, and even take control over the entire server and all web applications hosted on it and potentially gain access to sensitive data or cause a service disruption. 
 
 
 
 Server-side Attacks 
 
 
 Medium 
 
 
 19 Sections 
 
 Reward: +20 
 
 A backend that handles user-supplied input insecurely can lead to devastating security vulnerabilities such as sensitive information disclosure and remote code execution. This module covers how to identify and exploit server-side bugs, including Server-Side Request Forgery (SSRF), Server-Side Template Injection (SSTI),

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "These flaws enable attackers to upload malicious files, execute arbitrary commands on the ".

**Buffer overflows are common vulnerabilities in software applications that can be exploited to achieve remote code execution (RCE) or perform a Denial-of-Service (DoS) attack.**

er with enough know-how to be able to implement simple yet useful pieces of software. 
 
 
 
 Intro to Assembly Language 
 
 
 Medium 
 
 
 24 Sections 
 
 Reward: +20 
 
 This module builds the core foundation for Binary Exploitation by teaching Computer Architecture and Assembly language basics. 
 
 
 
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

**If improperly configured or implemented, common web security vulnerabilities such as Information Disclosure, SQL Injection, and Insecure Direct Object Reference (IDOR) may arise.**

edium 
 
 
 11 Sections 
 
 Reward: +10 
 
 File Inclusion is a common web application vulnerability, which can be easily overlooked as part of a web application's functionality. 
 
 
 
 Attacking GraphQL 
 
 Mini-Module 
 
 
 
 Medium 
 
 
 9 Sections 
 
 Reward: +20 
 
 GraphQL is a query language for APIs as an alternative to REST APIs. Clients are able to request data through GraphQL queries. If improperly configured or implemented, common web security vulnerabilities such as Information Disclosure, SQL Injection, and Insecure Direct Object Reference (IDOR) may arise. 
 
 
 
 API Attacks 
 
 
 Medium 
 
 
 13 Sections 
 
 Reward: +20 
 
 Web APIs serve as crucial connectors across diverse entities in the modern digital landscape. However, their extensive functionality also exposes them to a range of potential attacks. This module introduces API Attacks, with a specific focus on the OWASP API Security Top 10 - 2023. 
 
 
 
 Attacking Common Applications 
 
 
 M

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "If improperly configured or implemented, common web security vulnerabilities such as Infor".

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

**Binary exploitation is a core tenet of penetration testing, but learning it can be daunting.**

ernal network, regardless of the size, and be able to work through each phase of the penetration testing process to reach our goal. This module will guide students through a simulated penetration testing engagement, from start to finish, with an emphasis on hands-on testing steps that are directly applicable to real-world engagements. 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 Intro to Binary Exploitation 
 
 Binary exploitation is a core tenet of penetration testing, but learning it can be daunting. This is mainly due to the complexity of binary files and their underlying machine code and how binary files interact with computer memory and the processor. To learn the basics of binary exploitation, we must first have a firm grasp of Computer Architecture and the Assembly Language. To move into more advanced binary exploitation, we must have a firm grasp on basic buffer overflow attacks, princi

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Binary exploitation is a core tenet of penetration testing, but learning it can be dauntin".

**An XSS vulnerability may allow an attacker to execute arbitrary JavaScript code within the target's browser and result in complete web application compromise if chained together with other vulnerabilities.**

Easy 
 
 
 11 Sections 
 
 Reward: +10 
 
 This module will take you step-by-step through the fundamentals of JavaScript Deobfuscation until you can deobfuscate basic JavaScript code and understand its purpose. 
 
 
 
 Cross-Site Scripting (XSS) 
 
 
 Easy 
 
 
 10 Sections 
 
 Reward: +20 
 
 Cross-Site Scripting (XSS) vulnerabilities are among the most common web application vulnerabilities. An XSS vulnerability may allow an attacker to execute arbitrary JavaScript code within the target's browser and result in complete web application compromise if chained together with other vulnerabilities. This module will teach you how to identify XSS vulnerabilities and exploit them. 
 
 
 
 SQL Injection Fundamentals 
 
 
 Medium 
 
 
 17 Sections 
 
 Reward: +10 
 
 Databases are an important part of web application infrastructure and SQL (Structured Query Language) to store, retrieve, and manipulate information stored in them. SQL injection is a code injection technique used to take advantage

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "An XSS vulnerability may allow an attacker to execute arbitrary JavaScript code within the".

**Command injection vulnerabilities can be leveraged to compromise a hosting server and its entire network.**

on on the underlying server. 
 
 
 
 SQLMap Essentials 
 
 
 Easy 
 
 
 11 Sections 
 
 Reward: +20 
 
 The SQLMap Essentials module will teach you the basics of using SQLMap to discover various types of SQL Injection vulnerabilities, all the way to the advanced enumeration of databases to retrieve all data of interest. 
 
 
 
 Command Injections 
 
 
 Medium 
 
 
 12 Sections 
 
 Reward: +20 
 
 Command injection vulnerabilities can be leveraged to compromise a hosting server and its entire network. This module will teach you how to identify and exploit command injection vulnerabilities and how to use various filter bypassing techniques to avoid security mitigations. 
 
 
 
 File Upload Attacks 
 
 
 Medium 
 
 
 11 Sections 
 
 Reward: +20 
 
 Arbitrary file uploads are among the most critical web vulnerabilities. These flaws enable attackers to upload malicious files, execute arbitrary com

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Command injection vulnerabilities can be leveraged to compromise a hosting server and its ".

**Most often, if we can exploit a vulnerability and gain a foothold on a host, it will be running some version of Windows or Linux.**

Reward: +10 
 
 This module covers the fundamentals of penetration testing and an introduction to Hack The Box. 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 Local Privilege Escalation 
 
 Privilege escalation is a vital phase of the penetration testing process, one we may revisit multiple times during an engagement. During our assessments, we will encounter a large variety of operating systems and applications. Most often, if we can exploit a vulnerability and gain a foothold on a host, it will be running some version of Windows or Linux. Both present a large attack surface with many tactics and techniques available to us for escalating privileges. This path teaches the core concepts of local privilege escalation necessary for being successful against Windows and Linux systems. The path covers manual enumeration and exploitation and the use of tools to aid in the process. 
 
 
 
 
 
 Medium 
 
 
 61 Sections 
 
 
 Required: 200

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Most often, if we can exploit a vulnerability and gain a foothold on a host, it will be ru".

**Attackers chain pivots through compromised hosts to reach segments that are not directly accessible from the initial foothold.**

A compromised DMZ host may reach the internal LAN but not the database segment. The attacker pivots through the LAN host to reach the database segment, then onward to management VLANs. Network segmentation is effective only when no route exists between segments, forcing the attacker to compromise a new host in each segment.

*Disproof:* No route exists between segments and firewall rules deny cross-segment traffic by default.

**In an inadequately segmented network, compromising a single interlinked device is sufficient to reach lateral movement across connected devices, so segmentation analysis must test whether one foothold actually crosses a barrier.**

This converts segmentation review from an architecture diagram exercise into a measured test: pivot from one compromised asset, record which zones accept the traffic, and compare the observed path against the documented boundary. An assumed boundary that a single pivot crosses is a finding regardless of how the diagram is drawn. The claim is falsified when pivot attempts from a single compromised asset are blocked at every zone boundary, which would show the barriers hold in practice.

*Disproof:* Pivot attempts from a single compromised asset that are blocked at every zone boundary would refute the claim for that network.

**Enumerating domain computers crosses segment boundaries, because directory queries return hosts from every segment regardless of network segmentation.**

Mechanism: domain enumeration tools list computers from the directory, which is reachable from any segment that can reach a domain controller. The hunter compares the enumerated host list against the hosts reachable from the originating segment to expose the gap. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the directory returns only hosts inside the originating segment or the query is refused; then enumeration does not cross the boundary and no segmentation gap is shown.

**RFC 1918 private address blocks define the segments a segmentation analysis must treat as internal, because hosts inside those blocks are reachable only through the enterprise network.**

Mechanism: the three reserved blocks are allocated for private internets, so a route or firewall rule permitting traffic from those ranges crosses the internal boundary. The hunter maps each segment's ranges to the reserved blocks, then probes the restricted service from inside and outside each segment and compares reachability. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the restricted service is not inside any private block or is reachable from a public address; then the segment boundary under test is not the private-range boundary and the analysis is mis-scoped.

**Private address space defines the internal boundary as a routing property — private addresses must not be propagated across inter-enterprise links — so segmentation claims are testable against forwarding behaviour rather than against policy documents.**

The measurable form of network segmentation is whether packets with private source or destination addresses cross a boundary. RFC 1918 requires that routing information about private networks not be propagated on inter-enterprise links and that packets with private addresses not be forwarded across them, and expects routers not using private space to filter such routing information. That gives a test rather than an assertion: attempt a connection from one segment to a private address in another and observe whether a route exists. A segmentation control that is documented but not enforced at the forwarding layer is not a control — the same applies to NAT and to inter-enterprise links, which is why a private address visible in external DNS or leaked logs is a boundary finding. Note also that private hosts can still reach external services through mediating gateways, so 'cannot route out' and 'cannot be routed to' are two different claims and both need testing.

*Disproof:* If forwarding between segments is verifiably blocked at the routing layer and no dual-homed host bridges the boundary, then the segmentation control holds for the paths tested and the claim of a segmentation gap is not supported.

**A VLAN segmentation technique probes adjacent segments by comparing tag responses against the baseline VLAN assignment to verify route isolation.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe adjacent VLAN hosts and compare the response against the baseline VLAN assignment; verify the technique only when the adjacent segment responds despite the VLAN boundary. Record the request response and replay the probe.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates VLAN tagging from actual network boundary enforcement.

**VLAN hopping via switch spoofing or double-tagging lets an attacker escape a restricted VLAN and reach other segments.**

Switch spoofing abuses DTP auto-trunking to make an access port become a trunk, granting access to all VLANs. Double-tagging nests an 802.1Q tag inside another to escape the native VLAN. Both are mitigated by disabling DTP, hardcoding access ports, and moving the native VLAN off VLAN 1.

*Disproof:* DTP is disabled and ports are hardcoded as access, or VLAN hopping attempts are detected and blocked.

## Variations

**An application layer gateway variant of segmentation connects the internal network to the Internet only through mediating gateways, because direct IP connectivity is withheld and traffic must pass the gateway.**

Test procedure: record the gateway-routed connection for an internal host as the baseline, then attempt a direct IP connection bypassing the gateway and compare the result against the baseline and against a gateway with no rules as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A direct connection that fails while the gateway baseline succeeds shows the gateway variant segmented the network.

*Disproof:* Refuted when a direct IP connection succeeds with the same result as the gateway baseline, so the gateway did not mediate access. The distinguishing check is the direct connection versus the gateway baseline.

**A private host variant in segmentation analysis communicates with all other hosts inside the enterprise, both public and private, while having no external connectivity, because private addressing is routable internally but not externally.**

Test procedure: record the internal communication result for a private host as the baseline, then attempt external communication from the same private host and compare against the baseline and against a public host as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. Internal communication that succeeds while external communication fails for the private host shows the private variant.

*Disproof:* Refuted when the private host communicates externally with the same success as internal communication and matches the public control, so it was not segmented. The distinguishing check is external communication versus internal baseline.

**East-west route leak is a segmentation variant where a route learned in one segment is advertised into another, breaking network isolation between segments.**

Mechanism: east-west routing between segments should follow the perimeter policy, and a route leak that advertises an internal route into another segment breaks network isolation. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when the internal route is not advertised into the other segment and a traceroute from that segment cannot reach the internal network.

**Firewall ACL bypass is a segmentation variant where an ACL rule for one port or route permits traffic that should be blocked by the network boundary.**

Mechanism: firewall ACL rules define the network boundary between segments, and a rule that permits a port or route for a source that should be isolated bypasses segmentation. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when probes from the restricted segment to the protected port are dropped by the ACL and the deny is logged, matching the baseline deny.

**The ARP cache discovery variant maps a segment without sending any probe, because the local ARP cache lists every host the segment's hosts have recently addressed.**

Mechanism: passive ARP entries record neighbor addresses for the local segment, so reading the cache enumerates the segment without crossing the boundary. The variant compares the cache contents against a baseline cache from a host in another segment. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the ARP cache is empty or lists only the gateway; then the cache discloses no segment hosts and the variant yields nothing.

**VLAN hopping is a segmentation variant where double-tagged frames or trunk negotiation cross a VLAN network boundary into another segment.**

Mechanism: a VLAN trunk that accepts double-tagged frames or negotiates trunking with an end host lets traffic cross the VLAN segmentation boundary into a different network segment. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when double-tagged frames are dropped and trunk negotiation from an access port is refused, with no frames appearing in the neighbouring VLAN.

## Technology / Framework Considerations

Not yet researched.

## API Considerations

Not yet researched.

## Attack Chains

- `chain.segmentation_analysis.auto.01` — segmentation_analysis: observe, exercise, confirm (goal: `Establish, exercise and confirm a segmentation_analysis condition on an authorised target without relying on anyone else's data.`)

## Real-World Examples

Not yet researched.

## Common False Positives

**Reject a segmentation_analysis finding until it is distinguished from the adjacent behaviour this class also covers. "While accessing and managing systems such as programmable logic controllers (PLCs) and human-machine interfaces (HMIs) on the internet might mean added convenience, such as real-time monitoring and in-depth analysis, it also exposes them..." and "Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: While accessing and managing systems such as programmable logic controllers (PLCs) and human-machine interfaces (HMIs) on the internet might mean added convenience, such as real-time monitoring and in-depth analysis, it also exposes them...

Adjacent behaviour that produces the same observable result: Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

*Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Remote-session segmentation analysis has no single universal indicator" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.

**A segmentation finding is a false positive unless the known-infrastructure inventory behind it -- domain controllers, DNS servers, time ranges, critical segments -- was actually populated for that environment.**

The variables behind a segmentation rule are lists of addresses, dates, strings and numeric values that name the infrastructure the rule reasons about. Left empty or copied from another estate, they turn the rule into an anomaly generator against whatever happens to be on the wire: an authorised jump host, a new build agent, or a sanctioned vendor address all read as unknown. Before reporting, confirm the inventory was populated for this environment and check the flagged address against it; a finding whose supporting inventory was never filled in is a configuration defect, not an incident.

*Disproof:* Proof the rule wrong would be an environment where a properly populated inventory still produces a finding on a peer that is in fact sanctioned, showing the inventory was incomplete rather than the rule too strict; or evidence that the rule flagged a peer absent from the inventory but authorised by an out-of-band process, which would mean the inventory itself must be reconciled before any of its findings are trusted.

**Two hosts that can ping each other do not prove segmentation failure, because ICMP reachability does not imply access to the restricted service behind the boundary.**

Mechanism: the rejection rule compares ping reachability against reachability of the restricted service itself, using a baseline host inside the permitted segment. Only a successful restricted-service probe defeats the rule. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the restricted service itself answers the probe from the restricted segment; then the boundary fails on the service path regardless of ping.
**Hypothesis:** A segmentation finding is a false positive unless the known-infrastructure inventory behind it -- domain controllers, DNS servers, time ranges, critical segments -- was actually populated for that environment.
- Invalidated by: Proof the rule wrong would be an environment where a properly populated inventory still produces a finding on a peer that is in fact sanctioned, showing the inventory was incomplete rather than the rule too strict; or evidence that the rule flagged a peer absent from the inventory but authorised by an out-of-band process, which would mean the inventory itself must be reconciled before any of its findings are trusted.
- **Rejection rule:** A segmentation finding is a false positive unless the known-infrastructure inventory behind it -- domain controllers, DNS servers, time ranges, critical segments -- was actually populated for that environment.

**Hypothesis:** Two hosts that can ping each other do not prove segmentation failure, because ICMP reachability does not imply access to the restricted service behind the boundary.
- Invalidated by: Wrong if the restricted service itself answers the probe from the restricted segment; then the boundary fails on the service path regardless of ping.
- **Rejection rule:** Two hosts that can ping each other do not prove segmentation failure, because ICMP reachability does not imply access to the restricted service behind the boundary.

**Hypothesis:** Two hosts that can ping each other prove no segmentation exists
- Invalidated by: the restricted service was unreachable and only the public service responded, so ping reachability did not imply segment access
- **Rejection rule:** ICMP reachability is not network access; require the restricted service itself to be reachable before claiming segmentation failure

**Hypothesis:** A firewall rule that mentions a subnet proves the subnet is exposed
- Invalidated by: the probe from the subnet could not reach the restricted port despite the rule mentioning the subnet, so the rule did not expose it
- **Rejection rule:** a firewall rule's text is not exposure; require a probe from the claimed subnet to actually reach the restricted service

## Validation

**A segmentation validation compares what a firewall rule allows against what a probe from the claimed subnet actually reaches, because rule text mentioning a subnet does not expose it.**

Mechanism: the validator parses the rule set for the subnet, then replays a probe from a host in that subnet to the restricted port and compares the probe response against the rule's stated permission. Only probe success validates exposure. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the probe from the subnet is refused despite the rule mentioning the subnet; then the rule does not expose the service and the validation fails.

**Security controls that block east-west movement prove segmentation when a probe across the boundary is denied while a probe inside is allowed.**

Test procedure: record the response for a probe inside the segment as the baseline, then probe across the boundary and compare the response against the baseline and against a non-boundary host as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A cross-boundary probe that is denied while the internal probe succeeds shows segmentation.

*Disproof:* Refuted when a cross-boundary probe is allowed the same as an internal one and the response matches the baseline, so no segmentation boundary was enforced. The distinguishing check is the cross-boundary response versus the internal baseline.

**An internal network with no direct Internet access is proven when external probes reach only the gateway and cannot establish a direct connection to internal hosts, because segmentation forces traffic through the gateway.**

Test procedure: record the external connection result for a public host as the baseline, then attempt a direct connection to an internal host from outside and compare the result against the baseline and against a gateway-routed connection as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A direct external connection to the internal host that fails while the gateway baseline succeeds proves segmentation.

*Disproof:* Refuted when a direct external connection to the internal host succeeds with the same result as the public baseline, so the internal network was directly reachable. The distinguishing check is the direct external connection versus the public baseline.

**ACL shadow rule is proved by matching a packet against an earlier ACL rule that shadows a later deny rule for the same network boundary.**

Mechanism: ACL evaluation is first-match, so an earlier permit rule that shadows a later deny rule for the same traffic makes the network boundary rule ineffective. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when the packet matches the deny rule before any permit and is dropped, so no shadow rule permits the traffic.

**A segmentation test probes the restricted service from each segment and compares reachability, because only the restricted service's answer proves the boundary holds or fails.**

Mechanism: the test sends an identical request to the restricted service from a host in the permitted segment and from a host in the restricted segment, recording response status and timing. A differential where the restricted segment reaches the service proves the boundary fails. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if both probes receive identical responses or the restricted probe is refused at the boundary; then the boundary held for the tested path and no segmentation failure is proven.

**A segmentation test verifies network segmentation by comparing a cross-boundary probe response against a same-segment baseline where the route is denied by the firewall ACL.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe a host in another segment and compare the response against a same-segment baseline; verify segmentation failure only when the cross-boundary probe succeeds and the firewall ACL baseline shows no rule permitting it. Replay the probe and verify the route differential.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a segmented network from one where segmentation does not actually block east-west traffic.

## Impact

Not yet researched.

## Related Bug Classes

Not yet researched.

## References

- **a7.de** (practitioner)
  - <https://a7.de/en/services/penetration-testing/network/>
- **academy.hackthebox.com** (docs)
  - <https://academy.hackthebox.com/catalogue/paths>
- **alexsusanu.com** (practitioner)
  - <https://alexsusanu.com/kb/pentesting/pentest_network_pivoting_guide/>
- **atomicredteam.io** (docs)
  - <https://www.atomicredteam.io/docs/atomics/T1018>
- **attack.mitre.org** (taxonomy)
  - <https://attack.mitre.org/tactics/TA0005/>
  - <https://attack.mitre.org/techniques/T1018/>
  - <https://attack.mitre.org/techniques/T1090/>
- **claroty.com** (research)
  - <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security>
- **elastic.co** (research)
  - <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
- **elisity.com** (practitioner)
  - <https://www.elisity.com/blog/microsegmentation-in-manufacturing-omdia-survey-findings-1>
- **hive.blog** (practitioner)
  - <https://hive.blog/hive-196387/@scipio/learn-ethical-hacking-34-pivoting-and-lateral-movement-spreading-through-networks>
- **iana.org** (standard)
  - <https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml>
- **learn.microsoft.com** (docs)
  - <https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/arp>
- **nccgroup.com** (research)
  - <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-mitigating-pass-the-hash-attacks-in-active-directory/>
- **nmap.org** (docs)
  - <https://nmap.org/docs.html>
- **primethreat.com** (practitioner)
  - <https://primethreat.com/network-security/>
- **raw.githubusercontent.com** (standard)
  - <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
- **rfc-editor.org** (standard)
  - <https://www.rfc-editor.org/rfc/rfc1122.html>
  - <https://www.rfc-editor.org/rfc/rfc1918.html>
- **sans.org** (writeup)
  - <https://www.sans.org/white-papers/1052>
- **securelist.com** (research)
  - <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>

Every item above is gated on >= 2 distinct publisher hosts (`wks/quality.py`, rule R1). Publisher diversity, not citation count, is what makes these corroborated.
