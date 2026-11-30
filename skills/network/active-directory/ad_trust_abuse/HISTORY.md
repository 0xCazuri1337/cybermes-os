# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-10-02 15:57 — 1 diff lines
- items: 14 (supported 14), FP rules 2, chains 1, state mature

```diff
(initial generation, 2026-10-02)
```

## 2026-10-02 16:07 — 8 diff lines
- items: 14 (supported 14), FP rules 2, chains 1, state mature

```diff
--- ad_trust_abuse@current
+++ ad_trust_abuse@new
@@ -79,4 +79,4 @@
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
 
 ---
-Full class document: `domains/network/active-directory/ad_trust_abuse/EVIDENCE.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_trust_abuse`
+Full class document: `domains/network/active-directory/ad_trust_abuse/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_trust_abuse`
```

## 2026-10-02 19:37 — 62 diff lines
- items: 15 (supported 9), FP rules 2, chains 1, state mature

```diff
--- ad_trust_abuse@current
+++ ad_trust_abuse@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 14 items, 14 supported, 2 FP rules, 1 chains
+> evidence: 15 items, 9 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 A trust lets an identity authenticate across a boundary, so a principal in one forest may reach an object in another.
@@ -22,7 +22,7 @@
 
 - No cross-domain attack path can be evaluated until trust direction and SID filtering state are recorded per trust, because a one-way trust and a two-way trust produce the same graph edge while carrying opposite reachability.
   - **Disproof:** The trust object is not in scope for the path at all, or the path stays entirely inside a single domain, in which case trust direction and SID filtering cannot be the enabling condition and a different mechanism must be named.
-  - Sources: <https://www.helpnetsecurity.com/2024/09/26/active-directory-compromise/> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
+  - Sources: <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts> · <https://www.helpnetsecurity.com/2024/09/26/active-directory-compromise/>
 - No cross-domain attack path can be evaluated from protocol telemetry alone until trust direction and trust type are read off the trust object, because two-way and one-way trusts produce the same traffic shape.
   - **Disproof:** The path under assessment stays entirely inside a single domain and never crosses a trust boundary, in which case trust direction and type cannot be the enabling condition and a different mechanism must be named.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
@@ -35,19 +35,19 @@
 
 ## Techniques (what to change)
 
-- While these trust relationships enhance collaboration and resource access, they also introduce potential security risks if not properly configured and monitored.
+- While these trust relationships enhance collaboration and resource access, they also introduce potential security risks if not properly configured and monitored. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "While these trust relationships enhance collaboration and resource access, they also intro".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
-- We will cover enumerating and mapping trust relationships, exploitation of intra-forest trusts and various attacks that can be performed between forests, dispelling the notion that the forest is the security boundary.
+- We will cover enumerating and mapping trust relationships, exploitation of intra-forest trusts and various attacks that can be performed between forests, dispelling the notion that the forest is the security boundary. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover enumerating and mapping trust relationships, exploitation of intra-forest tr".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
-- Hence, as penetration testers we must have a deep understanding of the ins and outs of AD, its complexities, intricacies, and the many ways it can be misconfigured or native features can be abused.
+- Hence, as penetration testers we must have a deep understanding of the ins and outs of AD, its complexities, intricacies, and the many ways it can be misconfigured or native features can be abused. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Hence, as penetration testers we must have a deep understanding of the ins and outs of AD,".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
-- We may also identify trust relationships with other forests and compromising a partner forest may grant us access that we need to compromise our current forest through any number of attacks.
+- We may also identify trust relationships with other forests and compromising a partner forest may grant us access that we need to compromise our current forest through any number of attacks. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We may also identify trust relationships with other forests and compromising a partner for".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
-- As penetration testers, understanding the nuances of these trust relationships enables us to identify and exploit weaknesses that adversaries may leverage to compromise network integrity.
+- As penetration testers, understanding the nuances of these trust relationships enables us to identify and exploit weaknesses that adversaries may leverage to compromise network integrity. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As penetration testers, understanding the nuances of these trust relationships enables us ".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
 - An actor holding a foothold in a child domain can request service tickets across the parent-child trust and, on compromising the child, pivot to the parent domain the trust points at.
@@ -57,9 +57,15 @@
   - **Disproof:** If the domain's trust objects cannot be modified by any principal outside Domain Admins and no trust exists with an uncontrolled or unexpected partner, then no cross-forest token forgery is available to a lower-privilege actor.
   - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
 
+## Tests
+
+- To decide this case, observe: rgotten during incident response - so the correct output is a hygiene finding on an unused trust, not an abuse finding. Distinguish that clearly from the case where the trust is being actively used to escalate, which is where the real risk lives: the common routes to privileged control are credential-based, such as DCSync or Kerberoasting of privileged service accounts, not the
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ad_trust_abuse.fp_rule.configured_but_never_traversed_trust_is_architecture_not_abuse) states the full boundary.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
+
 ## Validation bar (how to prove it)
 
-- Testing whether the requesting principal actually holds domain replication rights, and whether the requesting host is a domain controller, separates a replication-credential abuse attempt from ordinary replication traffic.
+- Testing whether the requesting principal actually holds domain replication rights, and whether the requesting host is a domain controller, separates a replication-credential abuse attempt from ordinary replication traffic. _(unverified)_
   - **Disproof:** The requesting host is a domain controller and the requesting principal is an account legitimately entrusted with replication rights for that domain, with a matching service or backup schedule behind the traffic, in which case the requests are ordinary replication and the abuse hypothesis fails.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
 
```

## 2026-10-03 01:46 — 48 diff lines
- items: 16 (supported 9), FP rules 2, chains 1, state mature

```diff
--- ad_trust_abuse@current
+++ ad_trust_abuse@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 15 items, 9 supported, 2 FP rules, 1 chains
+> evidence: 16 items, 9 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 A trust lets an identity authenticate across a boundary, so a principal in one forest may reach an object in another.
@@ -49,7 +49,7 @@
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
 - As penetration testers, understanding the nuances of these trust relationships enables us to identify and exploit weaknesses that adversaries may leverage to compromise network integrity. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As penetration testers, understanding the nuances of these trust relationships enables us ".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
 - An actor holding a foothold in a child domain can request service tickets across the parent-child trust and, on compromising the child, pivot to the parent domain the trust points at.
   - **Disproof:** The trust between the two domains is one-way with the child unable to authenticate outward, or SID filtering and the trust configuration prevent a child-domain principal from being accepted by the parent, in which case the cross-trust Kerberoast path does not exist.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
@@ -59,7 +59,7 @@
 
 ## Tests
 
-- To decide this case, observe: rgotten during incident response - so the correct output is a hygiene finding on an unused trust, not an abuse finding. Distinguish that clearly from the case where the trust is being actively used to escalate, which is where the real risk lives: the common routes to privileged control are credential-based, such as DCSync or Kerberoasting of privileged service accounts, not the
+- To decide this case, observe: This does not make it harmless - a configured trust is available to anyone who later compromises the partner domain, and dormant trust objects are exactly what gets forgotten during incident response - so the correct output is a hygiene finding on an unused trust, not an abuse finding.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ad_trust_abuse.fp_rule.configured_but_never_traversed_trust_is_architecture_not_abuse) states the full boundary.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
 
@@ -73,10 +73,16 @@
 
 - Reject a ad_trust_abuse finding until it is distinguished from the adjacent behaviour this class also covers. "No cross-domain attack path can be evaluated until trust direction and SID filtering state are recorded per trust, because a one-way trust and a two-way trust produce the same graph edge while carrying opposite reachability." and "Testing whether the requesting principal actually holds domain replication rights, and whether the requesting host is a domain controller, separates a replication-credential abuse attempt from ordinary replication traffic." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Testing whether the requesting principal actually holds domain replica" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
-  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks>
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
 - A trust object that exists in configuration but shows no authentication traffic crossing it is a legacy or planned architecture relationship, not trust abuse.
   - **Disproof:** Authentication traffic does cross the trust in the retention window, or a principal in the trusted domain is being accepted by a resource in the trusting domain, in which case the trust is in active use and must be assessed as a live cross-domain path rather than as dormant architecture.
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
+
+## Evidence requirements
+
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Testing whether the requesting principal actually holds domain replication rights, and whether the requesting host is a domain controller, separates a replication-credential abuse attempt from ordinary replication traffic. _(unverified)_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_trust_abuse.fp_rule.auto.derived) states the full boundary.
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks>
 
 ## Variants
 
```

## 2026-10-04 00:43 — 125 diff lines
- items: 16 (supported 9), FP rules 2, chains 1, state mature

```diff
--- ad_trust_abuse@current
+++ ad_trust_abuse@new
@@ -20,75 +20,90 @@
 
 ## Prerequisites (do not start without these)
 
-- No cross-domain attack path can be evaluated until trust direction and SID filtering state are recorded per trust, because a one-way trust and a two-way trust produce the same graph edge while carrying opposite reachability.
+- No cross-domain attack path can be evaluated from protocol telemetry alone until trust direction and trust type are read off the trust object, because two-way and one-way trusts produce the same traffic shape.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The path under assessment stays entirely inside a single domain and never crosses a trust boundary, in which case trust direction and type cannot be the enabling condition and a different mechanism must be named.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
+- No cross-domain attack path can be evaluated until trust direction and SID filtering state are recorded per trust, because a one-way trust and a two-way trust produce the same graph edge while carrying opposite reachability.  _(merged 1 duplicate row(s))_
   - **Disproof:** The trust object is not in scope for the path at all, or the path stays entirely inside a single domain, in which case trust direction and SID filtering cannot be the enabling condition and a different mechanism must be named.
   - Sources: <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts> · <https://www.helpnetsecurity.com/2024/09/26/active-directory-compromise/>
-- No cross-domain attack path can be evaluated from protocol telemetry alone until trust direction and trust type are read off the trust object, because two-way and one-way trusts produce the same traffic shape.
-  - **Disproof:** The path under assessment stays entirely inside a single domain and never crosses a trust boundary, in which case trust direction and type cannot be the enabling condition and a different mechanism must be named.
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
 
 ## Recon signals (where to look)
 
-- Reconnaissance that walks trust relationships shows up as LDAP volume against trust and configuration objects, Kerberos user enumeration, and DNS zone transfer requests from hosts that are not DNS servers.
+- Reconnaissance that walks trust relationships shows up as LDAP volume against trust and configuration objects, Kerberos user enumeration, and DNS zone transfer requests from hosts that are not DNS servers.  _(merged 1 duplicate row(s))_
   - **Disproof:** Every cross-boundary enumeration in the window originates from a domain controller, a management host or an authorised monitoring platform that is documented to enumerate trusts, and no non-administrative host touched trust, foreign principal or delegation attributes, in which case this is routine inventory rather than trust reconnaissance.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
 
 ## Techniques (what to change)
 
-- While these trust relationships enhance collaboration and resource access, they also introduce potential security risks if not properly configured and monitored. _(unverified)_
+- An actor holding a foothold in a child domain can request service tickets across the parent-child trust and, on compromising the child, pivot to the parent domain the trust points at.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The trust between the two domains is one-way with the child unable to authenticate outward, or SID filtering and the trust configuration prevent a child-domain principal from being accepted by the parent, in which case the cross-trust Kerberoast path does not exist.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
+- As penetration testers, understanding the nuances of these trust relationships enables us to identify and exploit weaknesses that adversaries may leverage to compromise network integrity.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As penetration testers, understanding the nuances of these trust relationships enables us ".
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
+- Changing a domain's trust configuration to include an adversary-controlled domain lets an identity from that domain forge access tokens that victim-domain resources will accept.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the domain's trust objects cannot be modified by any principal outside Domain Admins and no trust exists with an uncontrolled or unexpected partner, then no cross-forest token forgery is available to a lower-privilege actor.
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+- Hence, as penetration testers we must have a deep understanding of the ins and outs of AD, its complexities, intricacies, and the many ways it can be misconfigured or native features can be abused.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Hence, as penetration testers we must have a deep understanding of the ins and outs of AD,".
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
+- We may also identify trust relationships with other forests and compromising a partner forest may grant us access that we need to compromise our current forest through any number of attacks.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We may also identify trust relationships with other forests and compromising a partner for".
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
+- We will cover enumerating and mapping trust relationships, exploitation of intra-forest trusts and various attacks that can be performed between forests, dispelling the notion that the forest is the security boundary.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover enumerating and mapping trust relationships, exploitation of intra-forest tr".
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
+- While these trust relationships enhance collaboration and resource access, they also introduce potential security risks if not properly configured and monitored.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "While these trust relationships enhance collaboration and resource access, they also intro".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
-- We will cover enumerating and mapping trust relationships, exploitation of intra-forest trusts and various attacks that can be performed between forests, dispelling the notion that the forest is the security boundary. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover enumerating and mapping trust relationships, exploitation of intra-forest tr".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
-- Hence, as penetration testers we must have a deep understanding of the ins and outs of AD, its complexities, intricacies, and the many ways it can be misconfigured or native features can be abused. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Hence, as penetration testers we must have a deep understanding of the ins and outs of AD,".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
-- We may also identify trust relationships with other forests and compromising a partner forest may grant us access that we need to compromise our current forest through any number of attacks. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We may also identify trust relationships with other forests and compromising a partner for".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
-- As penetration testers, understanding the nuances of these trust relationships enables us to identify and exploit weaknesses that adversaries may leverage to compromise network integrity. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As penetration testers, understanding the nuances of these trust relationships enables us ".
-  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
-- An actor holding a foothold in a child domain can request service tickets across the parent-child trust and, on compromising the child, pivot to the parent domain the trust points at.
-  - **Disproof:** The trust between the two domains is one-way with the child unable to authenticate outward, or SID filtering and the trust configuration prevent a child-domain principal from being accepted by the parent, in which case the cross-trust Kerberoast path does not exist.
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
-- Changing a domain's trust configuration to include an adversary-controlled domain lets an identity from that domain forge access tokens that victim-domain resources will accept.
-  - **Disproof:** If the domain's trust objects cannot be modified by any principal outside Domain Admins and no trust exists with an uncontrolled or unexpected partner, then no cross-forest token forgery is available to a lower-privilege actor.
-  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
 
 ## Tests
 
-- To decide this case, observe: This does not make it harmless - a configured trust is available to anyone who later compromises the partner domain, and dormant trust objects are exactly what gets forgotten during incident response - so the correct output is a hygiene finding on an unused trust, not an abuse finding.
+- To decide this case, observe: This does not make it harmless - a configured trust is available to anyone who later compromises the partner domain, and dormant trust objects are exactly what gets forgotten during incident response - so the correct output is a hygiene finding on an unused trust, not an abuse finding.  _(merged 1 duplicate row(s))_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ad_trust_abuse.fp_rule.configured_but_never_traversed_trust_is_architecture_not_abuse) states the full boundary.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
 
 ## Validation bar (how to prove it)
 
-- Testing whether the requesting principal actually holds domain replication rights, and whether the requesting host is a domain controller, separates a replication-credential abuse attempt from ordinary replication traffic. _(unverified)_
+- Testing whether the requesting principal actually holds domain replication rights, and whether the requesting host is a domain controller, separates a replication-credential abuse attempt from ordinary replication traffic.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** The requesting host is a domain controller and the requesting principal is an account legitimately entrusted with replication rights for that domain, with a matching service or backup schedule behind the traffic, in which case the requests are ordinary replication and the abuse hypothesis fails.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
 
 ## False-positive rules (when to reject it)
 
-- Reject a ad_trust_abuse finding until it is distinguished from the adjacent behaviour this class also covers. "No cross-domain attack path can be evaluated until trust direction and SID filtering state are recorded per trust, because a one-way trust and a two-way trust produce the same graph edge while carrying opposite reachability." and "Testing whether the requesting principal actually holds domain replication rights, and whether the requesting host is a domain controller, separates a replication-credential abuse attempt from ordinary replication traffic." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+- A trust object that exists in configuration but shows no authentication traffic crossing it is a legacy or planned architecture relationship, not trust abuse.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Authentication traffic does cross the trust in the retention window, or a principal in the trusted domain is being accepted by a resource in the trusting domain, in which case the trust is in active use and must be assessed as a live cross-domain path rather than as dormant architecture.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
+- Reject a ad_trust_abuse finding until it is distinguished from the adjacent behaviour this class also covers. "No cross-domain attack path can be evaluated until trust direction and SID filtering state are recorded per trust, because a one-way trust and a two-way trust produce the same graph edge while carrying opposite reachability." and "Testing whether the requesting principal actually holds domain replication rights, and whether the requesting host is a domain controller, separates a replication-credential abuse attempt from ordinary replication traffic." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Testing whether the requesting principal actually holds domain replica" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
-- A trust object that exists in configuration but shows no authentication traffic crossing it is a legacy or planned architecture relationship, not trust abuse.
-  - **Disproof:** Authentication traffic does cross the trust in the retention window, or a principal in the trusted domain is being accepted by a resource in the trusting domain, in which case the trust is in active use and must be assessed as a live cross-domain path rather than as dormant architecture.
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
 
 ## Evidence requirements
 
-- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Testing whether the requesting principal actually holds domain replication rights, and whether the requesting host is a domain controller, separates a replication-credential abuse attempt from ordinary replication traffic. _(unverified)_
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Testing whether the requesting principal actually holds domain replication rights, and whether the requesting host is a domain controller, separates a replication-credential abuse attempt from ordinary replication traffic.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_trust_abuse.fp_rule.auto.derived) states the full boundary.
   - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks>
 
 ## Variants
 
-- Unconstrained delegation configured on a machine or service principal in a trusted forest lets an attacker who compromises that host capture a TGT for any user who authenticates to it, including across the trust.
+- Unconstrained delegation configured on a machine or service principal in a trusted forest lets an attacker who compromises that host capture a TGT for any user who authenticates to it, including across the trust.  _(merged 1 duplicate row(s))_
   - **Disproof:** No principal reachable across the trust is configured for unconstrained delegation, or the cross-forest path requires SID filtering to be disabled and it is enabled in this environment, in which case a captured TGT from the trusted forest will not be accepted for the victim resource.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
 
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
... (truncated)
```

## 2026-10-04 19:46 — 9 diff lines
- items: 16 (supported 9), FP rules 2, chains 1, state mature

```diff
--- ad_trust_abuse@current
+++ ad_trust_abuse@new
@@ -107,6 +107,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/network/active-directory/ad_trust_abuse/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_trust_abuse`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-04 21:29 — 43 diff lines
- items: 16 (supported 13), FP rules 2, chains 1, state mature

```diff
--- ad_trust_abuse@current
+++ ad_trust_abuse@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 16 items, 9 supported, 2 FP rules, 1 chains
+> evidence: 16 items, 13 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 A trust lets an identity authenticate across a boundary, so a principal in one forest may reach an object in another.
@@ -38,23 +38,23 @@
 - An actor holding a foothold in a child domain can request service tickets across the parent-child trust and, on compromising the child, pivot to the parent domain the trust points at.  _(merged 1 duplicate row(s))_
   - **Disproof:** The trust between the two domains is one-way with the child unable to authenticate outward, or SID filtering and the trust configuration prevent a child-domain principal from being accepted by the parent, in which case the cross-trust Kerberoast path does not exist.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
-- As penetration testers, understanding the nuances of these trust relationships enables us to identify and exploit weaknesses that adversaries may leverage to compromise network integrity.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As penetration testers, understanding the nuances of these trust relationships enables us ".
+- As penetration testers, understanding the nuances of these trust relationships enables us to identify and exploit weaknesses that adversaries may leverage to compromise network integrity.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“As penetration testers, understanding the nuances of these trust relationships e”) does not occur under a test that isolates that control.
   - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
 - Changing a domain's trust configuration to include an adversary-controlled domain lets an identity from that domain forge access tokens that victim-domain resources will accept.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the domain's trust objects cannot be modified by any principal outside Domain Admins and no trust exists with an uncontrolled or unexpected partner, then no cross-forest token forgery is available to a lower-privilege actor.
   - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
-- Hence, as penetration testers we must have a deep understanding of the ins and outs of AD, its complexities, intricacies, and the many ways it can be misconfigured or native features can be abused.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Hence, as penetration testers we must have a deep understanding of the ins and outs of AD,".
+- Hence, as penetration testers we must have a deep understanding of the ins and outs of AD, its complexities, intricacies, and the many ways it can be misconfigured or native features can be abused.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Hence, as penetration testers we must have a deep understanding of the ins and o”) does not occur under a test that isolates that control.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
-- We may also identify trust relationships with other forests and compromising a partner forest may grant us access that we need to compromise our current forest through any number of attacks.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We may also identify trust relationships with other forests and compromising a partner for".
+- We may also identify trust relationships with other forests and compromising a partner forest may grant us access that we need to compromise our current forest through any number of attacks.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“We may also identify trust relationships with other forests and compromising a p”) does not occur under a test that isolates that control.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
 - We will cover enumerating and mapping trust relationships, exploitation of intra-forest trusts and various attacks that can be performed between forests, dispelling the notion that the forest is the security boundary.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover enumerating and mapping trust relationships, exploitation of intra-forest tr".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
-- While these trust relationships enhance collaboration and resource access, they also introduce potential security risks if not properly configured and monitored.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "While these trust relationships enhance collaboration and resource access, they also intro".
+- While these trust relationships enhance collaboration and resource access, they also introduce potential security risks if not properly configured and monitored.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“While these trust relationships enhance collaboration and resource access, they ”) does not occur under a test that isolates that control.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
 
 ## Tests
```

## 2026-10-28 14:45 — 21 diff lines
- items: 15 (supported 13), FP rules 2, chains 1, state mature

```diff
--- ad_trust_abuse@current
+++ ad_trust_abuse@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 16 items, 13 supported, 2 FP rules, 1 chains
+> evidence: 15 items, 13 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 A trust lets an identity authenticate across a boundary, so a principal in one forest may reach an object in another.
@@ -49,9 +49,6 @@
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
 - We may also identify trust relationships with other forests and compromising a partner forest may grant us access that we need to compromise our current forest through any number of attacks.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“We may also identify trust relationships with other forests and compromising a p”) does not occur under a test that isolates that control.
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
-- We will cover enumerating and mapping trust relationships, exploitation of intra-forest trusts and various attacks that can be performed between forests, dispelling the notion that the forest is the security boundary.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover enumerating and mapping trust relationships, exploitation of intra-forest tr".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
 - While these trust relationships enhance collaboration and resource access, they also introduce potential security risks if not properly configured and monitored.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“While these trust relationships enhance collaboration and resource access, they ”) does not occur under a test that isolates that control.
```

## 2026-10-28 17:55 — 21 diff lines
- items: 14 (supported 12), FP rules 2, chains 1, state mature

```diff
--- ad_trust_abuse@current
+++ ad_trust_abuse@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 15 items, 13 supported, 2 FP rules, 1 chains
+> evidence: 14 items, 12 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 A trust lets an identity authenticate across a boundary, so a principal in one forest may reach an object in another.
@@ -46,9 +46,6 @@
   - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
 - Hence, as penetration testers we must have a deep understanding of the ins and outs of AD, its complexities, intricacies, and the many ways it can be misconfigured or native features can be abused.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Hence, as penetration testers we must have a deep understanding of the ins and o”) does not occur under a test that isolates that control.
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
-- We may also identify trust relationships with other forests and compromising a partner forest may grant us access that we need to compromise our current forest through any number of attacks.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“We may also identify trust relationships with other forests and compromising a p”) does not occur under a test that isolates that control.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
 - While these trust relationships enhance collaboration and resource access, they also introduce potential security risks if not properly configured and monitored.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“While these trust relationships enhance collaboration and resource access, they ”) does not occur under a test that isolates that control.
```

## 2026-10-31 06:41 — 49 diff lines
- items: 14 (supported 8), FP rules 1, chains 1, state researching
- still missing: fp_rules

```diff
--- ad_trust_abuse@current
+++ ad_trust_abuse@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 14 items, 12 supported, 2 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 14 items, 8 supported, 1 FP rules, 1 chains
+> maturity: **researching** — missing: fp_rules
 
 A trust lets an identity authenticate across a boundary, so a principal in one forest may reach an object in another.
 
@@ -35,7 +35,7 @@
 
 ## Techniques (what to change)
 
-- An actor holding a foothold in a child domain can request service tickets across the parent-child trust and, on compromising the child, pivot to the parent domain the trust points at.  _(merged 1 duplicate row(s))_
+- An actor holding a foothold in a child domain can request service tickets across the parent-child trust and, on compromising the child, pivot to the parent domain the trust points at.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** The trust between the two domains is one-way with the child unable to authenticate outward, or SID filtering and the trust configuration prevent a child-domain principal from being accepted by the parent, in which case the cross-trust Kerberoast path does not exist.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
 - As penetration testers, understanding the nuances of these trust relationships enables us to identify and exploit weaknesses that adversaries may leverage to compromise network integrity.  _(merged 1 duplicate row(s))_
@@ -44,7 +44,7 @@
 - Changing a domain's trust configuration to include an adversary-controlled domain lets an identity from that domain forge access tokens that victim-domain resources will accept.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the domain's trust objects cannot be modified by any principal outside Domain Admins and no trust exists with an uncontrolled or unexpected partner, then no cross-forest token forgery is available to a lower-privilege actor.
   - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
-- Hence, as penetration testers we must have a deep understanding of the ins and outs of AD, its complexities, intricacies, and the many ways it can be misconfigured or native features can be abused.  _(merged 1 duplicate row(s))_
+- Hence, as penetration testers we must have a deep understanding of the ins and outs of AD, its complexities, intricacies, and the many ways it can be misconfigured or native features can be abused.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Hence, as penetration testers we must have a deep understanding of the ins and o”) does not occur under a test that isolates that control.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
 - While these trust relationships enhance collaboration and resource access, they also introduce potential security risks if not properly configured and monitored.  _(merged 1 duplicate row(s))_
@@ -53,7 +53,7 @@
 
 ## Tests
 
-- To decide this case, observe: This does not make it harmless - a configured trust is available to anyone who later compromises the partner domain, and dormant trust objects are exactly what gets forgotten during incident response - so the correct output is a hygiene finding on an unused trust, not an abuse finding.  _(merged 1 duplicate row(s))_
+- To decide this case, observe: This does not make it harmless - a configured trust is available to anyone who later compromises the partner domain, and dormant trust objects are exactly what gets forgotten during incident response - so the correct output is a hygiene finding on an unused trust, not an abuse finding.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ad_trust_abuse.fp_rule.configured_but_never_traversed_trust_is_architecture_not_abuse) states the full boundary.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
 
@@ -68,7 +68,7 @@
 - A trust object that exists in configuration but shows no authentication traffic crossing it is a legacy or planned architecture relationship, not trust abuse.  _(merged 1 duplicate row(s))_
   - **Disproof:** Authentication traffic does cross the trust in the retention window, or a principal in the trusted domain is being accepted by a resource in the trusting domain, in which case the trust is in active use and must be assessed as a live cross-domain path rather than as dormant architecture.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
-- Reject a ad_trust_abuse finding until it is distinguished from the adjacent behaviour this class also covers. "No cross-domain attack path can be evaluated until trust direction and SID filtering state are recorded per trust, because a one-way trust and a two-way trust produce the same graph edge while carrying opposite reachability." and "Testing whether the requesting principal actually holds domain replication rights, and whether the requesting host is a domain controller, separates a replication-credential abuse attempt from ordinary replication traffic." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+- Reject a ad_trust_abuse finding until it is distinguished from the adjacent behaviour this class also covers. "No cross-domain attack path can be evaluated until trust direction and SID filtering state are recorded per trust, because a one-way trust and a two-way trust produce the same graph edge while carrying opposite reachability." and "Testing whether the requesting principal actually holds domain replication rights, and whether the requesting host is a domain controller, separates a replication-credential abuse attempt from ordinary replication traffic." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Testing whether the requesting principal actually holds domain replica" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
 
```

## 2026-11-02 23:13 — 11 diff lines
- items: 14 (supported 8), FP rules 1, chains 1, state researching
- still missing: fp_rules

```diff
--- ad_trust_abuse@current
+++ ad_trust_abuse@new
@@ -100,7 +100,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/network/active-directory/ad_trust_abuse/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_trust_abuse`
+Full class document: `skills/network/active-directory/ad_trust_abuse/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_trust_abuse`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 14 (supported 8), FP rules 1, chains 1, state researching
- still missing: fp_rules

```diff
--- ad_trust_abuse@current
+++ ad_trust_abuse@new
@@ -5,7 +5,8 @@
 
 # Active Directory Trust Abuse — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 00:40 — 24 diff lines
- items: 15 (supported 9), FP rules 1, chains 1, state researching
- still missing: fp_rules

```diff
--- ad_trust_abuse@current
+++ ad_trust_abuse@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 14 items, 8 supported, 1 FP rules, 1 chains
+> evidence: 15 items, 9 supported, 1 FP rules, 1 chains
 > maturity: **researching** — missing: fp_rules
 
 A trust lets an identity authenticate across a boundary, so a principal in one forest may reach an object in another.
@@ -46,6 +46,12 @@
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“While these trust relationships enhance collaboration and resource access, they ”) does not occur under a test that isolates that control.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
 
+## Tests
+
+- A forest trust abuse test verifies trust abuse by comparing the domain trust object and SID history against a baseline trust with no foreign security principal.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a documented trust relationship from an exploitable trust abuse path.
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
+
 ## False-positive rules (when to reject it)
 
 - A trust object that exists in configuration but shows no authentication traffic crossing it is a legacy or planned architecture relationship, not trust abuse.  _(merged 1 duplicate row(s))_
```

## 2026-11-04 01:55 — 84 diff lines
- items: 25 (supported 19), FP rules 2, chains 1, state mature

```diff
--- ad_trust_abuse@current
+++ ad_trust_abuse@new
@@ -11,8 +11,8 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 15 items, 9 supported, 1 FP rules, 1 chains
-> maturity: **researching** — missing: fp_rules
+> evidence: 25 items, 19 supported, 2 FP rules, 1 chains
+> maturity: **mature**
 
 A trust lets an identity authenticate across a boundary, so a principal in one forest may reach an object in another.
 
@@ -27,12 +27,18 @@
 - No cross-domain attack path can be evaluated until trust direction and SID filtering state are recorded per trust, because a one-way trust and a two-way trust produce the same graph edge while carrying opposite reachability.  _(merged 1 duplicate row(s))_
   - **Disproof:** The trust object is not in scope for the path at all, or the path stays entirely inside a single domain, in which case trust direction and SID filtering cannot be the enabling condition and a different mechanism must be named.
   - Sources: <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts> · <https://www.helpnetsecurity.com/2024/09/26/active-directory-compromise/>
+- No cross-domain privilege claim is valid until trust direction and trust type are read from the trust object, because one-way and two-way trusts produce identical traffic shapes with opposite reachability.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the path under assessment stays inside a single domain and never crosses a trust boundary; then trust direction cannot be the enabling condition and a different mechanism must be named.
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
 
 ## Recon signals (where to look)
 
 - Reconnaissance that walks trust relationships shows up as LDAP volume against trust and configuration objects, Kerberos user enumeration, and DNS zone transfer requests from hosts that are not DNS servers.  _(merged 1 duplicate row(s))_
   - **Disproof:** Every cross-boundary enumeration in the window originates from a domain controller, a management host or an authorised monitoring platform that is documented to enumerate trusts, and no non-administrative host touched trust, foreign principal or delegation attributes, in which case this is routine inventory rather than trust reconnaissance.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
+- Trust reconnaissance shows up as LDAP queries against trust and configuration objects plus Kerberos enumeration from hosts that are not domain controllers.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every cross-boundary enumeration originates from a domain controller or documented management host; then the traffic is routine inventory rather than trust reconnaissance.
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
 
 ## Techniques (what to change)
 
@@ -42,24 +48,51 @@
 - Changing a domain's trust configuration to include an adversary-controlled domain lets an identity from that domain forge access tokens that victim-domain resources will accept.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the domain's trust objects cannot be modified by any principal outside Domain Admins and no trust exists with an uncontrolled or unexpected partner, then no cross-forest token forgery is available to a lower-privilege actor.
   - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+- Modifying trust settings for domains escalates privilege across a trust boundary, because the trusting domain accepts security principals from the trusted domain.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the trust under assessment is one-way in the opposite direction or no foreign principal is accepted by the trusting domain; then modifying it grants no cross-boundary acceptance.
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+- Registering a rogue domain controller abuses a trust because the trusting domain accepts authentication from any controller it believes is legitimate.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the rogue controller is rejected during registration or never appears in the trusting domain's controller list; then the trust never accepted it and no abuse occurred.
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
 - While these trust relationships enhance collaboration and resource access, they also introduce potential security risks if not properly configured and monitored.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“While these trust relationships enhance collaboration and resource access, they ”) does not occur under a test that isolates that control.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
 
 ## Tests
 
+- A cross-boundary authentication replay test proves trust abuse when a foreign principal authenticates to a trusting-domain resource while the same request from a non-trusted domain fails.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if both principals are accepted or both are rejected with identical responses; then the differential does not isolate the trust as the enabling condition.
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
 - A forest trust abuse test verifies trust abuse by comparing the domain trust object and SID history against a baseline trust with no foreign security principal.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a documented trust relationship from an exploitable trust abuse path.
   - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
+- A trust abuse test compares the domain trust object and SID history against a baseline trust with no foreign security principal, because identical responses prove the trust itself is ordinary architecture.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response between suspect and baseline trust; then no exploitable abuse path distinguishes the suspect trust.
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+
+## Validation bar (how to prove it)
+
+- A trust abuse validation checks SID history for foreign security principals, because a foreign SID in history proves the trusting domain accepted a trusted-domain identity.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if SID history contains no foreign SID and tokens carry only local principals; then no cross-boundary identity was accepted and the validation fails.
+  - Sources: <https://attack.mitre.org/techniques/T1484/002/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
 
 ## False-positive rules (when to reject it)
 
 - A trust object that exists in configuration but shows no authentication traffic crossing it is a legacy or planned architecture relationship, not trust abuse.  _(merged 1 duplicate row(s))_
   - **Disproof:** Authentication traffic does cross the trust in the retention window, or a principal in the trusted domain is being accepted by a resource in the trusting domain, in which case the trust is in active use and must be assessed as a live cross-domain path rather than as dormant architecture.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
+- A trust object with no authentication traffic crossing it is legacy architecture rather than trust abuse, because abuse requires a principal actually accepted across the boundary.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if authentication traffic does cross the trust in the retention window or a trusted-domain principal is accepted by the trusting domain; then the trust is a live path and must be assessed as abuse.
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
 
 ## Variants
 
+- A transitive trust chain variant reaches a third domain through an intermediate trust, because transitivity forwards acceptance beyond the directly trusted pair.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the intermediate trust is non-transitive or the final domain rejects the chained principal; then the chain terminates at the intermediate domain and no third-domain access exists.
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+- The federation trust variant of trust abuse replaces a domain trust with an identity-provider federation, because federated authentication accepts assertions the tenant never validated locally.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the tenant has no federation trust configured and all authentication is validated locally; then there is no external assertion path to abuse.
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
 - Unconstrained delegation configured on a machine or service principal in a trusted forest lets an attacker who compromises that host capture a TGT for any user who authenticates to it, including across the trust.  _(merged 1 duplicate row(s))_
   - **Disproof:** No principal reachable across the trust is configured for unconstrained delegation, or the cross-forest path requires SID filtering to be disabled and it is enabled in this environment, in which case a captured TGT from the trusted forest will not be accepted for the victim resource.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
```

## 2026-11-04 02:51 — 30 diff lines
- items: 25 (supported 19), FP rules 5, chains 1, state mature

```diff
--- ad_trust_abuse@current
+++ ad_trust_abuse@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 25 items, 19 supported, 2 FP rules, 1 chains
+> evidence: 25 items, 19 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 A trust lets an identity authenticate across a boundary, so a principal in one forest may reach an object in another.
@@ -97,6 +97,18 @@
   - **Disproof:** No principal reachable across the trust is configured for unconstrained delegation, or the cross-forest path requires SID filtering to be disabled and it is enabled in this environment, in which case a captured TGT from the trusted forest will not be accepted for the victim resource.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
 
+## Rejected before you report
+
+- **A trust object that exists in configuration but shows no authentication traffic crossing it is a legacy or planned architecture relationship, not trust abuse.**
+  - Killed by: Authentication traffic does cross the trust in the retention window, or a principal in the trusted domain is being accepted by a resource in the trusting domain, in which case the trust is in active use and must be assessed as a live cross-domain path rather than as dormant architecture.
+  - Rule: A trust object that exists in configuration but shows no authentication traffic crossing it is a legacy or planned architecture relationship, not trust abuse.
+- **A trust object with no authentication traffic crossing it is legacy architecture rather than trust abuse, because abuse requires a principal actually accepted across the boundary.**
+  - Killed by: Wrong if authentication traffic does cross the trust in the retention window or a trusted-domain principal is accepted by the trusting domain; then the trust is a live path and must be assessed as abuse.
+  - Rule: A trust object with no authentication traffic crossing it is legacy architecture rather than trust abuse, because abuse requires a principal actually accepted across the boundary.
+- **A transitive trust link toward a privileged domain proves transitive abuse**
+  - Killed by: the probe was rejected at the intermediate domain and no ticket was issued into the privileged domain, so the transitive link did not carry authentication
+  - Rule: a transitive link is not transitive abuse; require a cross-domain authentication to actually traverse the link and be accepted before reporting trust abuse
+
 
 ## Hunt procedure
 
```

## 2026-11-04 02:51 — 21 diff lines
- items: 25 (supported 19), FP rules 6, chains 1, state mature

```diff
--- ad_trust_abuse@current
+++ ad_trust_abuse@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 25 items, 19 supported, 5 FP rules, 1 chains
+> evidence: 25 items, 19 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 A trust lets an identity authenticate across a boundary, so a principal in one forest may reach an object in another.
@@ -108,6 +108,9 @@
 - **A transitive trust link toward a privileged domain proves transitive abuse**
   - Killed by: the probe was rejected at the intermediate domain and no ticket was issued into the privileged domain, so the transitive link did not carry authentication
   - Rule: a transitive link is not transitive abuse; require a cross-domain authentication to actually traverse the link and be accepted before reporting trust abuse
+- **SIDHistory entries with a foreign SID prove SIDHistory abuse has occurred**
+  - Killed by: the SIDHistory entries were present but no issued ticket carried the foreign SID, so no cross-domain privilege was actually granted
+  - Rule: SIDHistory on the trust object is not abuse; require an issued ticket or token that actually carries the foreign SID before reporting SIDHistory abuse
 
 
 ## Hunt procedure
```

## 2026-11-04 04:42 — 31 diff lines
- items: 27 (supported 19), FP rules 6, chains 1, state mature

```diff
--- ad_trust_abuse@current
+++ ad_trust_abuse@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 25 items, 19 supported, 6 FP rules, 1 chains
+> evidence: 27 items, 19 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 A trust lets an identity authenticate across a boundary, so a principal in one forest may reach an object in another.
@@ -48,9 +48,6 @@
 - Changing a domain's trust configuration to include an adversary-controlled domain lets an identity from that domain forge access tokens that victim-domain resources will accept.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the domain's trust objects cannot be modified by any principal outside Domain Admins and no trust exists with an uncontrolled or unexpected partner, then no cross-forest token forgery is available to a lower-privilege actor.
   - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
-- Modifying trust settings for domains escalates privilege across a trust boundary, because the trusting domain accepts security principals from the trusted domain.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the trust under assessment is one-way in the opposite direction or no foreign principal is accepted by the trusting domain; then modifying it grants no cross-boundary acceptance.
-  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
 - Registering a rogue domain controller abuses a trust because the trusting domain accepts authentication from any controller it believes is legitimate.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the rogue controller is rejected during registration or never appears in the trusting domain's controller list; then the trust never accepted it and no abuse occurred.
   - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
@@ -69,6 +66,9 @@
 - A trust abuse test compares the domain trust object and SID history against a baseline trust with no foreign security principal, because identical responses prove the trust itself is ordinary architecture.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response between suspect and baseline trust; then no exploitable abuse path distinguishes the suspect trust.
   - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+- Modifying a domain trust to include an adversary-controlled domain proves trust abuse when the adversary can forge access, because the trust makes the external domain principals valid.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when an added test domain does not grant forged access and the result matches the baseline outside the trust, so the trust change was not effective. The distinguishing check is the forged result for the added domain versus the baseline.
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
 
 ## Validation bar (how to prove it)
 
```

## 2026-11-04 04:44 — 21 diff lines
- items: 27 (supported 20), FP rules 6, chains 1, state mature

```diff
--- ad_trust_abuse@current
+++ ad_trust_abuse@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 27 items, 19 supported, 6 FP rules, 1 chains
+> evidence: 27 items, 20 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 A trust lets an identity authenticate across a boundary, so a principal in one forest may reach an object in another.
@@ -75,6 +75,9 @@
 - A trust abuse validation checks SID history for foreign security principals, because a foreign SID in history proves the trusting domain accepted a trusted-domain identity.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if SID history contains no foreign SID and tokens carry only local principals; then no cross-boundary identity was accepted and the validation fails.
   - Sources: <https://attack.mitre.org/techniques/T1484/002/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+- Domain trusts that bring inherent risks prove trust abuse potential when a trust relationship allows authentication from a foreign domain, because the trust makes foreign principals trusted.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a foreign domain cannot authenticate even after the trust is established and the result matches the baseline without the trust, so the trust did not grant access. The distinguishing check is the foreign authentication result with the trust versus the baseline.
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
 
 ## False-positive rules (when to reject it)
 
```

## 2026-11-04 05:06 — 27 diff lines
- items: 29 (supported 22), FP rules 6, chains 1, state mature

```diff
--- ad_trust_abuse@current
+++ ad_trust_abuse@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 27 items, 20 supported, 6 FP rules, 1 chains
+> evidence: 29 items, 22 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 A trust lets an identity authenticate across a boundary, so a principal in one forest may reach an object in another.
@@ -90,9 +90,15 @@
 
 ## Variants
 
+- A parent-child trust variant forms automatically when a child domain is created, because the parent and child domains inherently trust each other and the relationship is established without manual configuration.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when child-to-parent abuse fails and matches the external-trust control, so the parent-child trust was not abused. The distinguishing check is the child-to-parent result versus the external control.
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
 - A transitive trust chain variant reaches a third domain through an intermediate trust, because transitivity forwards acceptance beyond the directly trusted pair.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the intermediate trust is non-transitive or the final domain rejects the chained principal; then the chain terminates at the intermediate domain and no third-domain access exists.
   - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+- An intra-forest trust variant allows communication and resource sharing between multiple domains within a single forest, because the trust relationship permits cross-domain access inside the forest.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when cross-domain access inside the forest fails and matches the untrusted-forest control, so the trust did not allow communication. The distinguishing check is the intra-forest access versus the untrusted control.
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
 - The federation trust variant of trust abuse replaces a domain trust with an identity-provider federation, because federated authentication accepts assertions the tenant never validated locally.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the tenant has no federation trust configured and all authentication is validated locally; then there is no external assertion path to abuse.
   - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
```

## 2026-11-05 14:14 — 53 diff lines
- items: 29 (supported 27), FP rules 7, chains 1, state mature

```diff
--- ad_trust_abuse@current
+++ ad_trust_abuse@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 29 items, 22 supported, 6 FP rules, 1 chains
+> evidence: 29 items, 27 supported, 7 FP rules, 1 chains
 > maturity: **mature**
 
 A trust lets an identity authenticate across a boundary, so a principal in one forest may reach an object in another.
@@ -42,12 +42,21 @@
 
 ## Techniques (what to change)
 
+- An actor holding a foothold in a child domain can request service tickets across the parent-child trust and, on compromising the child, pivot to the parent domain the trust points at.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The trust between the two domains is one-way with the child unable to authenticate outward, or SID filtering and the trust configuration prevent a child-domain principal from being accepted by the parent, in which case the cross-trust Kerberoast path does not exist.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
 - As penetration testers, understanding the nuances of these trust relationships enables us to identify and exploit weaknesses that adversaries may leverage to compromise network integrity.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“As penetration testers, understanding the nuances of these trust relationships e”) does not occur under a test that isolates that control.
   - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
 - Changing a domain's trust configuration to include an adversary-controlled domain lets an identity from that domain forge access tokens that victim-domain resources will accept.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the domain's trust objects cannot be modified by any principal outside Domain Admins and no trust exists with an uncontrolled or unexpected partner, then no cross-forest token forgery is available to a lower-privilege actor.
   - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+- Hence, as penetration testers we must have a deep understanding of the ins and outs of AD, its complexities, intricacies, and the many ways it can be misconfigured or native features can be abused.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Hence, as penetration testers we must have a deep understanding of the ins and o”) does not occur under a test that isolates that control.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
+- Modifying trust settings for domains escalates privilege across a trust boundary, because the trusting domain accepts security principals from the trusted domain.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the trust under assessment is one-way in the opposite direction or no foreign principal is accepted by the trusting domain; then modifying it grants no cross-boundary acceptance.
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://attack.mitre.org/techniques/T1484/002/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
 - Registering a rogue domain controller abuses a trust because the trusting domain accepts authentication from any controller it believes is legitimate.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the rogue controller is rejected during registration or never appears in the trusting domain's controller list; then the trust never accepted it and no abuse occurred.
   - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
@@ -69,6 +78,9 @@
 - Modifying a domain trust to include an adversary-controlled domain proves trust abuse when the adversary can forge access, because the trust makes the external domain principals valid.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when an added test domain does not grant forged access and the result matches the baseline outside the trust, so the trust change was not effective. The distinguishing check is the forged result for the added domain versus the baseline.
   - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
+- To decide this case, observe: This does not make it harmless - a configured trust is available to anyone who later compromises the partner domain, and dormant trust objects are exactly what gets forgotten during incident response - so the correct output is a hygiene finding on an unused trust, not an abuse finding.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ad_trust_abuse.fp_rule.configured_but_never_traversed_trust_is_architecture_not_abuse) states the full boundary.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
 
 ## Validation bar (how to prove it)
 
@@ -87,6 +99,9 @@
 - A trust object with no authentication traffic crossing it is legacy architecture rather than trust abuse, because abuse requires a principal actually accepted across the boundary.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if authentication traffic does cross the trust in the retention window or a trusted-domain principal is accepted by the trusting domain; then the trust is a live path and must be assessed as abuse.
   - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+- Reject a ad_trust_abuse finding until it is distinguished from the adjacent behaviour this class also covers. "No cross-domain attack path can be evaluated until trust direction and SID filtering state are recorded per trust, because a one-way trust and a two-way trust produce the same graph edge while carrying opposite reachability." and "Testing whether the requesting principal actually holds domain replication rights, and whether the requesting host is a domain controller, separates a replication-credential abuse attempt from ordinary replication traffic." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Testing whether the requesting principal actually holds domain replica" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://attack.mitre.org/techniques/T1484/002/> · <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
 
 ## Variants
 
```

## 2026-11-05 15:22 — 21 diff lines
- items: 28 (supported 28), FP rules 7, chains 1, state mature

```diff
--- ad_trust_abuse@current
+++ ad_trust_abuse@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 29 items, 27 supported, 7 FP rules, 1 chains
+> evidence: 28 items, 28 supported, 7 FP rules, 1 chains
 > maturity: **mature**
 
 A trust lets an identity authenticate across a boundary, so a principal in one forest may reach an object in another.
@@ -54,6 +54,9 @@
 - Hence, as penetration testers we must have a deep understanding of the ins and outs of AD, its complexities, intricacies, and the many ways it can be misconfigured or native features can be abused.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Hence, as penetration testers we must have a deep understanding of the ins and o”) does not occur under a test that isolates that control.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
+- Implement zero trust security The trust relationship between your web applications and other external or third-party services (such as message brokers and user authentication platforms) can be exploited to launch a SSRF on your server infrastructure.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when trust relationships between web applications and third-party services are isolated such that a forged request from a trusted service does not cause SSRF to internal services. Settle it by sending a request through the trusted service path and checking whether the server fetches an internal address; if internal resources are not reachable via the trust link, the SSRF claim fails.
+  - Sources: <https://www.w3.org/TR/2008/REC-xml-20081126/> · <https://snyk.io/blog/find-and-fix-xml-entity-vulnerabilities/>
 - Modifying trust settings for domains escalates privilege across a trust boundary, because the trusting domain accepts security principals from the trusted domain.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the trust under assessment is one-way in the opposite direction or no foreign principal is accepted by the trusting domain; then modifying it grants no cross-boundary acceptance.
   - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://attack.mitre.org/techniques/T1484/002/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
```

## 2026-11-29 04:15 — 11 diff lines
- items: 28 (supported 28), FP rules 7, chains 1, state mature

```diff
--- ad_trust_abuse@current
+++ ad_trust_abuse@new
@@ -1,6 +1,8 @@
 ---
 name: ad_trust_abuse-hunting
 description: Use when hunting Active Directory Trust Abuse in a ad target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
