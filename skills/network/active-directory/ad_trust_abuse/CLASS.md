<!-- GENERATED from db/wks.db — do not edit -->
# Active Directory Trust Abuse

## Definition

A trust lets an identity authenticate across a boundary, so a principal in one forest may reach an object in another.

- **CWE:** CWE-863
- **OWASP:** None
- **Surface:** ad
- **Aliases:** ["trust abuse", "trust relationship", "forest trust", "external trust", "sid filtering", "trust direction", "cross forest", "transitive trust"]

Canonical home for `ad_trust_abuse`. Rendered from `db/wks.db` by `tools/taxonomy/build_taxonomy.py` — edit the rows, not this file.

## Root Cause

Not yet researched.

## Preconditions

**No cross-domain privilege claim is valid until trust direction and trust type are read from the trust object, because one-way and two-way trusts produce identical traffic shapes with opposite reachability.**

Mechanism: direction decides which domain's principals the other accepts, and type decides whether the trust is transitive. The prerequisite step reads both attributes from the trust object before any cross-domain request is replayed, and records them with the probe baseline. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the path under assessment stays inside a single domain and never crosses a trust boundary; then trust direction cannot be the enabling condition and a different mechanism must be named.

**No cross-domain attack path can be evaluated until trust direction and SID filtering state are recorded per trust, because a one-way trust and a two-way trust produce the same graph edge while carrying opposite reachability.**

Prerequisite: before scoring any privilege-escalation or lateral-movement claim that crosses a domain boundary, establish two facts for every trust object. First, direction and transitivity: one-way trusts allow users from one domain to access resources in another domain but not vice versa, while two-way trusts enable two-way access and transitive trusts extend reach to domains that trust the first domain, so an edge labelled only 'trust' in a graph is ambiguous in exactly the way that matters. Second, SID filtering: SID history is a feature in Active Directory that allows administrators to maintain the SID of a user or group account when it's moved from one domain to another within a domain forest, and SID filtering is the control that stops a foreign SIDHistory value from being honoured on an access attempt. A trust with SID filtering disabled inherits an exposure that no amount of graph analysis of the trusting domain will reveal. This matters because AD defaults are permissive: Active Directory is susceptible to compromise due to its permissive default settings, its complex relationships, and permissions. A trust-scoped finding is therefore not the product of a clever graph query but of a recorded, per-trust configuration pair. Escalate a trust-abuse item only when the trust object's direction, transitivity, and SID filtering state are all present in the evidence.

*Disproof:* The trust object is not in scope for the path at all, or the path stays entirely inside a single domain, in which case trust direction and SID filtering cannot be the enabling condition and a different mechanism must be named.

**No cross-domain attack path can be evaluated from protocol telemetry alone until trust direction and trust type are read off the trust object, because two-way and one-way trusts produce the same traffic shape.**

Kerberos traffic does not tell you whether the trust carrying it is one-way or two-way, and a legitimate service ticket request is indistinguishable from one issued by an attacker. That is the structural reason trust configuration has to come first: reachability is a property of the trust object, not of the packets. The trust types differ in exactly the ways that matter for a hunt. A parent-child trust inside a forest is established automatically and is two-way - the parent inherently trusts the child and vice versa. A tree-root trust links the roots of two trees in one forest and is also automatic. An external trust links domains in two different forests. A shortcut or cross-link trust joins two child domains in the same forest to shorten authentication hops, and can be either one-way or two-way transitive. A forest trust links the roots of two forests. A realm trust links a Windows domain to a non-Windows Kerberos realm. Operationally: for every trust in the environment record direction, type, transitivity and whether SID filtering is in force, then map reachability against that. Getting this wrong inverts the finding - a one-way trust reported as bidirectional manufactures an attack path that does not exist.

*Disproof:* The path under assessment stays entirely inside a single domain and never crosses a trust boundary, in which case trust direction and type cannot be the enabling condition and a different mechanism must be named.

## Attack Surface

Surface: **ad**.

The entry points and enabling conditions for this surface are enumerated under **Preconditions**; the observable signals are under **Detection**.

## Detection

**Reconnaissance that walks trust relationships shows up as LDAP volume against trust and configuration objects, Kerberos user enumeration, and DNS zone transfer requests from hosts that are not DNS servers.**

Mapping a trust graph is reconnaissance, and reconnaissance is what a detection platform has to name explicitly because nothing about it is protocol-illegal. The observable set is a cross-protocol pattern rather than a single event: large-volume Active Directory object collection via LDAP, a bulk enumeration of Kerberos principals, LDAP reads aimed at delegation and administrative credential attributes, and DNS zone data replication requests arriving from sources other than DNS servers. A trust-aware adversary has to touch the trust objects and the foreign security principal and ACL material on both sides, so the practical rule is to treat an authentication or enumeration pattern that crosses a domain boundary it has no business crossing as the signal, not the specific protocol. Concretely: alert on LDAP sessions collecting trust and configuration-naming-context objects from a workstation; on DNS zone transfer and zone data replication requests whose source is not a DNS server; and on internal horizontal or vertical port scans that fan out across the trust edge. Exclude the domain controllers and the management hosts that legitimately enumerate this material, or the signal drowns.

*Disproof:* Every cross-boundary enumeration in the window originates from a domain controller, a management host or an authorised monitoring platform that is documented to enumerate trusts, and no non-administrative host touched trust, foreign principal or delegation attributes, in which case this is routine inventory rather than trust reconnaissance.

**Trust reconnaissance shows up as LDAP queries against trust and configuration objects plus Kerberos enumeration from hosts that are not domain controllers.**

Mechanism: enumerating trusts requires reading trust objects and foreign principal attributes, which produces LDAP volume against those objects and Kerberos requests for accounts in other domains. The signal is the combination, not any single query, because ordinary authentication also touches LDAP. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if every cross-boundary enumeration originates from a domain controller or documented management host; then the traffic is routine inventory rather than trust reconnaissance.

## Exploitation

**While these trust relationships enhance collaboration and resource access, they also introduce potential security risks if not properly configured and monitored.**

actors can exploit to gain unauthorized access and wreak havoc on organizational assets. 
 This module focuses specifically on two types of trust relationships: intra-forest and cross-forest trusts. Intra-forest trusts allow for communication and resource sharing between multiple domains within a single forest, while cross-forest trusts extend this capability across domains in different forests. While these trust relationships enhance collaboration and resource access, they also introduce potential security risks if not properly configured and monitored. As penetration testers, understanding the nuances of these trust relationships enables us to identify and exploit weaknesses that adversaries may leverage to compromise network integrity. 
 
 Why Should We Care About Trusts? 
 Oftentimes a penetration tester will find themselves assessing a large organization where they are able to gain a foothold in their current Active Directory domain but unab

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“While these trust relationships enhance collaboration and resource access, they ”) does not occur under a test that isolates that control.

**We will cover enumerating and mapping trust relationships, exploitation of intra-forest trusts and various attacks that can be performed between forests, dispelling the notion that the forest is the security boundary.**

into their operation environment. 
 
 4.77 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 Created by Sentinal 
 Co-Authors:
 MrGrep, mrb3n 
 
 
 
 Start Module 
 
 
 HTB Academy Business 
 
 
 
 
 
 Summary
 
 
 
 Module
 Overview 
 
 
 
 
 
 
 
 Hard
 
 
 Offensive
 
 
 
 
 
 
 
 
 
 
 
 
 
 Summary 
 This module introduces AD enumeration and attack techniques targeting intra-forest and cross forest trusts. We will cover enumerating and mapping trust relationships, exploitation of intra-forest trusts and various attacks that can be performed between forests, dispelling the notion that the forest is the security boundary. 
 In this module, we will cover: 
 
 Enumerating and mapping domain/forest trusts 
 Intra forest attacks, such as:
 
 Unconstrained Delegation 
 Configuration Naming Context (NC) 
 Abusing Active Directory Certificate Services (AD CS) 
 GPO on Site Attack 
 GoldenGMSA Attack 
 DNS Trust Attack 
 Abusing Foreign Groups & ACL Principals 
 The ExtraSids Attack 
 
 
 Cross Forest trust attacks:
 
 Co

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover enumerating and mapping trust relationships, exploitation of intra-forest tr".

**Hence, as penetration testers we must have a deep understanding of the ins and outs of AD, its complexities, intricacies, and the many ways it can be misconfigured or native features can be abused.**

tion of this module: 
 
 Introduction to Active Directory 
 Active Directory Enumeration & Attacks 
 Kerberos Attacks 
 
 
 
 
 Introduction to Active Directory Trust Attacks 
 
 Setting the Stage 
 Active Directory (AD) is prevalent across organizations of all sizes. Even with the push in recent years to move to a hybrid or full cloud-based environment, AD still reigns supreme in many companies. Hence, as penetration testers we must have a deep understanding of the ins and outs of AD, its complexities, intricacies, and the many ways it can be misconfigured or native features can be abused. One aspect of Active Directory that came to the forefront almost a decade ago with the work of researchers such as harmj0y with iconic blog posts such as The Trustpocalypse in 2015 and A Guide to Attacking Domain Trusts in 2017, was Active Directory Trust Attacks. At that time, for many penetration testers, attacking domain trusts was a relatively new/foreign concept but for those actively testin

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Hence, as penetration testers we must have a deep understanding of the ins and o”) does not occur under a test that isolates that control.

**We may also identify trust relationships with other forests and compromising a partner forest may grant us access that we need to compromise our current forest through any number of attacks.**

selves assessing a large organization where they are able to gain a foothold in their current Active Directory domain but unable to escalate privileges. Enter trusts. Perhaps we have exhausted all avenues of attack but find that we can Kerberoast across a trust and compromise a child domain. Once compromised, we can use that access to easily compromise the parent domain that we are positioned in. We may also identify trust relationships with other forests and compromising a partner forest may grant us access that we need to compromise our current forest through any number of attacks. 
 Throughout this module, we will delve into the intricacies of both intra-forest and cross-forest trust relationships, exploring common and lesser-known attack vectors from both Windows and Linux machines. In the sections that follow, we will explore real-world scenarios, case studies, and hands-on exercises to gain a deeper understanding of Active Directory trust attacks. By the end of this tra

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“We may also identify trust relationships with other forests and compromising a p”) does not occur under a test that isolates that control.

**As penetration testers, understanding the nuances of these trust relationships enables us to identify and exploit weaknesses that adversaries may leverage to compromise network integrity.**

intra-forest and cross-forest trusts. Intra-forest trusts allow for communication and resource sharing between multiple domains within a single forest, while cross-forest trusts extend this capability across domains in different forests. While these trust relationships enhance collaboration and resource access, they also introduce potential security risks if not properly configured and monitored. As penetration testers, understanding the nuances of these trust relationships enables us to identify and exploit weaknesses that adversaries may leverage to compromise network integrity. 
 
 Why Should We Care About Trusts? 
 Oftentimes a penetration tester will find themselves assessing a large organization where they are able to gain a foothold in their current Active Directory domain but unable to escalate privileges. Enter trusts. Perhaps we have exhausted all avenues of attack but find that we can Kerberoast across a trust and compromise a child domain. Once compromised, we

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“As penetration testers, understanding the nuances of these trust relationships e”) does not occur under a test that isolates that control.

**An actor holding a foothold in a child domain can request service tickets across the parent-child trust and, on compromising the child, pivot to the parent domain the trust points at.**

The parent-child trust is created automatically whenever a child domain joins a forest, and it is two-way, which makes it the shortest escalation path inside a forest. The move is Kerberoasting across the trust: from the compromised child, request TGS tickets for service accounts in the parent, take them offline, crack them, and authenticate as the parent service account. Once the child is fully compromised that access compromises the parent the actor was already positioned in. The same logic extends outward - trust relationships with other forests mean compromising a partner forest may hand over access into the current one. Operationally: on the child domain's KDC, alert on a single source IP and client account receiving successful TGS responses for an unusual number of distinct SPNs in a short window, and specifically on requests for SPNs that live in the parent domain rather than the child's. The discriminating detail is that the requests themselves are protocol-legal, so signature matching on TGS-REQ never separates them; you need the request-source anomaly and the SPN surge. A user in the child asking for a parent-domain service ticket is not normal application traffic.

*Disproof:* The trust between the two domains is one-way with the child unable to authenticate outward, or SID filtering and the trust configuration prevent a child-domain principal from being accepted by the parent, in which case the cross-trust Kerberoast path does not exist.

**Registering a rogue domain controller abuses a trust because the trusting domain accepts authentication from any controller it believes is legitimate.**

Mechanism: trust establishment authenticates the peer domain through its controllers, so a rogue controller that registers successfully inherits the trust's acceptance. The hunter compares the controller list against a baseline of known controllers before and after registration. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the rogue controller is rejected during registration or never appears in the trusting domain's controller list; then the trust never accepted it and no abuse occurred.

**Modifying trust settings for domains escalates privilege across a trust boundary, because the trusting domain accepts security principals from the trusted domain.**

Mechanism: a domain trust makes the trusting domain accept authentication from the trusted domain, and altering that trust's settings or adding a federation trust changes which foreign principals are accepted. The hunter records the trust objects, then compares authentication accepted across the boundary before and after a settings change. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the trust under assessment is one-way in the opposite direction or no foreign principal is accepted by the trusting domain; then modifying it grants no cross-boundary acceptance.

**Changing a domain's trust configuration to include an adversary-controlled domain lets an identity from that domain forge access tokens that victim-domain resources will accept.**

A trust is a statement that identities in one forest may authenticate to resources in another. That makes the trust configuration itself an authorization control, and modifying it is a privilege action rather than a configuration cleanup: adding an adversary-controlled domain produces a trusted path whose tokens the victim forest will accept. The detection problem is that the change is made through ordinary administrative APIs, so it looks like administration unless you are watching the specific object. The specific objects matter: domain trust configuration, federation settings and Group Policy Objects are the three that ATT&CK groups as domain/tenant policy modification, and all three are directory-object changes rather than file writes. Watch for trust and GPO objects being modified — not for who modified them, since a legitimate administrator is the expected actor in both the benign and the malicious case.

*Disproof:* If the domain's trust objects cannot be modified by any principal outside Domain Admins and no trust exists with an uncontrolled or unexpected partner, then no cross-forest token forgery is available to a lower-privilege actor.

**Implement zero trust security The trust relationship between your web applications and other external or third-party services (such as message brokers and user authentication platforms) can be exploited to launch a SSRF on your server infrastructure.**

ntities and user-defined DTDs is often enough to mitigate many types of XXE injection attacks, and most tools provide single-line commands to achieve this. Use a web application firewall (WAF) Web application firewalls (WAFs) are great tools in combating XXE attacks generally, as they inspect HTTP traffic for potentially malicious content and apply filtering rules to protect our web applications. Implement zero trust security The trust relationship between your web applications and other external or third-party services (such as message brokers and user authentication platforms) can be exploited to launch a SSRF on your server infrastructure. Furthermore, services within your network should only be allowed to access the resources they need to function properly. We should make sure to appropriately isolate logs and sensitive data, and implement strong processes to regularly audit access privileges for all users — both human and programmatic. This also makes security maintenance easier to manage in the long term. Always run automated XX

*Disproof:* Refuted when trust relationships between web applications and third-party services are isolated such that a forged request from a trusted service does not cause SSRF to internal services. Settle it by sending a request through the trusted service path and checking whether the server fetches an internal address; if internal resources are not reachable via the trust link, the SSRF claim fails.

## Variations

**An intra-forest trust variant allows communication and resource sharing between multiple domains within a single forest, because the trust relationship permits cross-domain access inside the forest.**

Test procedure: record the cross-domain resource access for a trusted domain pair as the baseline, then attempt the same access from an untrusted forest and compare against the baseline and against a same-domain access as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. Cross-domain access that succeeds inside the forest but not from the untrusted forest shows the intra-forest trust variant.

*Disproof:* Refuted when cross-domain access inside the forest fails and matches the untrusted-forest control, so the trust did not allow communication. The distinguishing check is the intra-forest access versus the untrusted control.

**A parent-child trust variant forms automatically when a child domain is created, because the parent and child domains inherently trust each other and the relationship is established without manual configuration.**

Test procedure: record the trust relationship for a parent-child pair as the baseline, then attempt trust abuse from the child to the parent and compare the result against the baseline and against an external trust pair as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. Abuse that succeeds from child to parent but not on the external control shows the parent-child trust variant.

*Disproof:* Refuted when child-to-parent abuse fails and matches the external-trust control, so the parent-child trust was not abused. The distinguishing check is the child-to-parent result versus the external control.

**The federation trust variant of trust abuse replaces a domain trust with an identity-provider federation, because federated authentication accepts assertions the tenant never validated locally.**

Mechanism: instead of a Kerberos trust between domains, a federation trust delegates authentication to an external identity provider, so a modified federation setting lets that provider assert any identity. The hunter compares the tenant's federation configuration against a baseline tenant with no external provider. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the tenant has no federation trust configured and all authentication is validated locally; then there is no external assertion path to abuse.

**A transitive trust chain variant reaches a third domain through an intermediate trust, because transitivity forwards acceptance beyond the directly trusted pair.**

Mechanism: with transitive trusts, a principal from domain A is accepted in domain C through domain B's trust, so the abuse path spans two trust objects. The hunter maps the trust chain and replays authentication at each hop, comparing acceptance at the final domain against a direct baseline. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the intermediate trust is non-transitive or the final domain rejects the chained principal; then the chain terminates at the intermediate domain and no third-domain access exists.

**Unconstrained delegation configured on a machine or service principal in a trusted forest lets an attacker who compromises that host capture a TGT for any user who authenticates to it, including across the trust.**

Unconstrained delegation is listed among the intra-forest attacks that make a forest a soft boundary and it is explicitly enumerated as a cross-forest variant. The mechanism is Kerberos, not the trust object: a host or service principal trusted for unconstrained delegation receives a forwardable TGT from any client that authenticates to it, and it can hand that TGT to an attacker who has compromised it. Across a forest trust the captured ticket is issued by the trusted forest's KDC and is therefore useful against resources in that forest, not just the local domain. Operational detection: watch Kerberos TGS requests carrying a non-standard combination of ticket flags - forwardable, proxiable and renewable together on a service that should not need them - and correlate with a delegation-enabled principal being contacted from a host outside its normal client set. Because the abuse is a legitimate protocol exchange, alert on the flag combination and the source-destination pair rather than on the request itself. Note the prerequisite: unconstrained delegation must be enabled on something reachable, so a first pass should enumerate which principals carry it.

*Disproof:* No principal reachable across the trust is configured for unconstrained delegation, or the cross-forest path requires SID filtering to be disabled and it is enabled in this environment, in which case a captured TGT from the trusted forest will not be accepted for the victim resource.

## Technology / Framework Considerations

Not yet researched.

## API Considerations

Not yet researched.

## Attack Chains

- `chain.ad_trust_abuse.auto.01` — ad_trust_abuse: observe, exercise, confirm (goal: `Establish, exercise and confirm a ad_trust_abuse condition on an authorised target without relying on anyone else's data.`)

## Real-World Examples

Not yet researched.

## Common False Positives

**Reject a ad_trust_abuse finding until it is distinguished from the adjacent behaviour this class also covers. "No cross-domain attack path can be evaluated until trust direction and SID filtering state are recorded per trust, because a one-way trust and a two-way trust produce the same graph edge while carrying opposite reachability." and "Testing whether the requesting principal actually holds domain replication rights, and whether the requesting host is a domain controller, separates a replication-credential abuse attempt from ordinary replication traffic." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: No cross-domain attack path can be evaluated until trust direction and SID filtering state are recorded per trust, because a one-way trust and a two-way trust produce the same graph edge while carrying opposite reachability.

Adjacent behaviour that produces the same observable result: Testing whether the requesting principal actually holds domain replication rights, and whether the requesting host is a domain controller, separates a replication-credential abuse attempt from ordinary replication traffic.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

*Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Testing whether the requesting principal actually holds domain replica" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.

**A trust object that exists in configuration but shows no authentication traffic crossing it is a legacy or planned architecture relationship, not trust abuse.**

Trust objects outlive the reason they were created. Migrations complete and the old external trust stays; a partner organisation is acquired and the PAM trust stays; a cross-link trust exists only to shorten authentication hops and is barely used. Reporting the existence of such a trust as abuse produces a finding that cannot be actioned, because the remediation is 'delete the trust' and nobody will agree to that without knowing it is unused. The discriminator is traffic, not configuration: map the trust, then check whether authentication requests actually traverse it. No cross-boundary Kerberos or LDAP sessions in the retention window means the relationship is dormant. This does not make it harmless - a configured trust is available to anyone who later compromises the partner domain, and dormant trust objects are exactly what gets forgotten during incident response - so the correct output is a hygiene finding on an unused trust, not an abuse finding. Distinguish that clearly from the case where the trust is being actively used to escalate, which is where the real risk lives: the common routes to privileged control are credential-based, such as DCSync or Kerberoasting of privileged service accounts, not the mere presence of the trust object.

*Disproof:* Authentication traffic does cross the trust in the retention window, or a principal in the trusted domain is being accepted by a resource in the trusting domain, in which case the trust is in active use and must be assessed as a live cross-domain path rather than as dormant architecture.

**A trust object with no authentication traffic crossing it is legacy architecture rather than trust abuse, because abuse requires a principal actually accepted across the boundary.**

Mechanism: the rejection rule checks the authentication log for crossings in the retention window and compares the suspect trust's crossings against a baseline trust known to be in active use. A trust with zero crossings and no accepted foreign principal is dormant configuration. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if authentication traffic does cross the trust in the retention window or a trusted-domain principal is accepted by the trusting domain; then the trust is a live path and must be assessed as abuse.
**Hypothesis:** SIDHistory entries with a foreign SID prove SIDHistory abuse has occurred
- Invalidated by: the SIDHistory entries were present but no issued ticket carried the foreign SID, so no cross-domain privilege was actually granted
- **Rejection rule:** SIDHistory on the trust object is not abuse; require an issued ticket or token that actually carries the foreign SID before reporting SIDHistory abuse

**Hypothesis:** A transitive trust link toward a privileged domain proves transitive abuse
- Invalidated by: the probe was rejected at the intermediate domain and no ticket was issued into the privileged domain, so the transitive link did not carry authentication
- **Rejection rule:** a transitive link is not transitive abuse; require a cross-domain authentication to actually traverse the link and be accepted before reporting trust abuse

**Hypothesis:** A trust object that exists in configuration but shows no authentication traffic crossing it is a legacy or planned architecture relationship, not trust abuse.
- Invalidated by: Authentication traffic does cross the trust in the retention window, or a principal in the trusted domain is being accepted by a resource in the trusting domain, in which case the trust is in active use and must be assessed as a live cross-domain path rather than as dormant architecture.
- **Rejection rule:** A trust object that exists in configuration but shows no authentication traffic crossing it is a legacy or planned architecture relationship, not trust abuse.

**Hypothesis:** A trust object with no authentication traffic crossing it is legacy architecture rather than trust abuse, because abuse requires a principal actually accepted across the boundary.
- Invalidated by: Wrong if authentication traffic does cross the trust in the retention window or a trusted-domain principal is accepted by the trusting domain; then the trust is a live path and must be assessed as abuse.
- **Rejection rule:** A trust object with no authentication traffic crossing it is legacy architecture rather than trust abuse, because abuse requires a principal actually accepted across the boundary.

## Validation

**Domain trusts that bring inherent risks prove trust abuse potential when a trust relationship allows authentication from a foreign domain, because the trust makes foreign principals trusted.**

Test procedure: record authentication from a foreign domain as the baseline, then compare it after a trust is established and against a domain without a trust as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. Foreign authentication that succeeds only with the trust shows the trust risk.

*Disproof:* Refuted when a foreign domain cannot authenticate even after the trust is established and the result matches the baseline without the trust, so the trust did not grant access. The distinguishing check is the foreign authentication result with the trust versus the baseline.

**A trust abuse validation checks SID history for foreign security principals, because a foreign SID in history proves the trusting domain accepted a trusted-domain identity.**

Mechanism: SID history carries the SIDs of principals from the trusted domain into the trusting domain's tokens. The validator lists SID history entries, compares them against a baseline token with no foreign SID, and verifies the foreign principal's presence before claiming abuse. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if SID history contains no foreign SID and tokens carry only local principals; then no cross-boundary identity was accepted and the validation fails.

**Modifying a domain trust to include an adversary-controlled domain proves trust abuse when the adversary can forge access, because the trust makes the external domain principals valid.**

Test procedure: record the trust list as the baseline, then add a test domain to the trust and compare forged access against the baseline and against a domain outside the trust as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. Forged access that succeeds only for the added domain shows trust abuse.

*Disproof:* Refuted when an added test domain does not grant forged access and the result matches the baseline outside the trust, so the trust change was not effective. The distinguishing check is the forged result for the added domain versus the baseline.

**To decide this case, observe: This does not make it harmless - a configured trust is available to anyone who later compromises the partner domain, and dormant trust objects are exactly what gets forgotten during incident response - so the correct output is a hygiene finding on an unused trust, not an abuse finding.**

Derived from ad_trust_abuse.fp_rule.configured_but_never_traversed_trust_is_architecture_not_abuse, which states the false-positive boundary for this class. The observable above is what separates a real finding from the pattern that only looks like one. A hunter who cannot produce this observation in a request/response pair does not have a finding yet.

*Disproof:* This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ad_trust_abuse.fp_rule.configured_but_never_traversed_trust_is_architecture_not_abuse) states the full boundary.

**A forest trust abuse test verifies trust abuse by comparing the domain trust object and SID history against a baseline trust with no foreign security principal.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the trust relationship and compare the trusted domain object against the baseline; verify abuse only when the trust object exists, SID history is present, and a second probe returns the same foreign security principal. Replay the enumeration to confirm the differential.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a documented trust relationship from an exploitable trust abuse path.

**A cross-boundary authentication replay test proves trust abuse when a foreign principal authenticates to a trusting-domain resource while the same request from a non-trusted domain fails.**

Mechanism: the test replays an identical authentication request from a trusted-domain principal and from a control principal in an unrelated domain, comparing the response status and the accepted identity. A differential proves the trust, not general authentication weakness, enabled the crossing. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if both principals are accepted or both are rejected with identical responses; then the differential does not isolate the trust as the enabling condition.

**A trust abuse test compares the domain trust object and SID history against a baseline trust with no foreign security principal, because identical responses prove the trust itself is ordinary architecture.**

Mechanism: the trust object in the domain partition carries direction, type and SID filtering state, and SID history records foreign principals accepted through it. The test reads both for the suspect trust and for a baseline trust, then replays the same cross-boundary request against each and compares the responses. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response between suspect and baseline trust; then no exploitable abuse path distinguishes the suspect trust.

## Impact

Not yet researched.

## Related Bug Classes

Not yet researched.

## References

- **academy.hackthebox.com** (docs)
  - <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
- **attack.mitre.org** (taxonomy)
  - <https://attack.mitre.org/techniques/T1484/>
  - <https://attack.mitre.org/techniques/T1484/002/>
- **helpnetsecurity.com** (blog)
  - <https://www.helpnetsecurity.com/2024/09/26/active-directory-compromise/>
- **proofpoint.com** (writeup)
  - <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
- **rfc-editor.org** (standard)
  - <https://www.rfc-editor.org/rfc/rfc4120.html>
- **securelist.com** (research)
  - <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
  - <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
  - <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
- **snyk.io** (writeup)
  - <https://snyk.io/blog/find-and-fix-xml-entity-vulnerabilities/>
- **w3.org** (docs)
  - <https://www.w3.org/TR/2008/REC-xml-20081126/>

Every item above is gated on >= 2 distinct publisher hosts (`wks/quality.py`, rule R1). Publisher diversity, not citation count, is what makes these corroborated.
