<!-- GENERATED from db/wks.db — do not edit -->
# Active Directory Trust Abuse

> surface: `ad` · CWE: CWE-863 · OWASP: —
> maturity: **mature** — 28 items, 28 supported, 7 FP rules, 1 chains

A trust lets an identity authenticate across a boundary, so a principal in one forest may reach an object in another.

**Aliases:** trust abuse, trust relationship, forest trust, external trust, sid filtering, trust direction, cross forest, transitive trust

## Prerequisite

- **No cross-domain privilege claim is valid until trust direction and trust type are read from the trust object, because one-way and two-way trusts produce identical traffic shapes with opposite reachability.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if the path under assessment stays inside a single domain and never crosses a trust boundary; then trust direction cannot be the enabling condition and a different mechanism must be named.
  sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
- **No cross-domain attack path can be evaluated from protocol telemetry alone until trust direction and trust type are read off the trust object, because two-way and one-way trusts produce the same traffic shape.**  
  `high_confidence` · score 0.8715 · disproved by: The path under assessment stays entirely inside a single domain and never crosses a trust boundary, in which case trust direction and type cannot be the enabling condition and a different mechanism must be named.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
- **No cross-domain attack path can be evaluated until trust direction and SID filtering state are recorded per trust, because a one-way trust and a two-way trust produce the same graph edge while carrying opposite reachability.**  
  `high_confidence` · score 0.819 · disproved by: The trust object is not in scope for the path at all, or the path stays entirely inside a single domain, in which case trust direction and SID filtering cannot be the enabling condition and a different mechanism must be named.
  sources: <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts> · <https://www.helpnetsecurity.com/2024/09/26/active-directory-compromise/>

## Signal

- **Trust reconnaissance shows up as LDAP queries against trust and configuration objects plus Kerberos enumeration from hosts that are not domain controllers.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if every cross-boundary enumeration originates from a domain controller or documented management host; then the traffic is routine inventory rather than trust reconnaissance.
  sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
- **Reconnaissance that walks trust relationships shows up as LDAP volume against trust and configuration objects, Kerberos user enumeration, and DNS zone transfer requests from hosts that are not DNS servers.**  
  `high_confidence` · score 0.8355 · disproved by: Every cross-boundary enumeration in the window originates from a domain controller, a management host or an authorised monitoring platform that is documented to enumerate trusts, and no non-administrative host touched trust, foreign principal or delegation attributes, in which case this is routine inventory rather than trust reconnaissance.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>

## Technique

- **Modifying trust settings for domains escalates privilege across a trust boundary, because the trusting domain accepts security principals from the trusted domain.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the trust under assessment is one-way in the opposite direction or no foreign principal is accepted by the trusting domain; then modifying it grants no cross-boundary acceptance.
  sources: <https://attack.mitre.org/techniques/T1484/> · <https://attack.mitre.org/techniques/T1484/002/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
- **Registering a rogue domain controller abuses a trust because the trusting domain accepts authentication from any controller it believes is legitimate.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if the rogue controller is rejected during registration or never appears in the trusting domain's controller list; then the trust never accepted it and no abuse occurred.
  sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
- **An actor holding a foothold in a child domain can request service tickets across the parent-child trust and, on compromising the child, pivot to the parent domain the trust points at.**  
  `high_confidence` · score 0.899 · disproved by: The trust between the two domains is one-way with the child unable to authenticate outward, or SID filtering and the trust configuration prevent a child-domain principal from being accepted by the parent, in which case the cross-trust Kerberoast path does not exist.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
- **Changing a domain's trust configuration to include an adversary-controlled domain lets an identity from that domain forge access tokens that victim-domain resources will accept.**  
  `high_confidence` · score 0.798 · disproved by: If the domain's trust objects cannot be modified by any principal outside Domain Admins and no trust exists with an uncontrolled or unexpected partner, then no cross-forest token forgery is available to a lower-privilege actor.
  sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
- **As penetration testers, understanding the nuances of these trust relationships enables us to identify and exploit weaknesses that adversaries may leverage to compromise network integrity.**  
  `high_confidence` · score 0.778 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“As penetration testers, understanding the nuances of these trust relationships e”) does not occur under a test that isolates that control.
  sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
- **While these trust relationships enhance collaboration and resource access, they also introduce potential security risks if not properly configured and monitored.**  
  `high_confidence` · score 0.772 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“While these trust relationships enhance collaboration and resource access, they ”) does not occur under a test that isolates that control.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
- **Hence, as penetration testers we must have a deep understanding of the ins and outs of AD, its complexities, intricacies, and the many ways it can be misconfigured or native features can be abused.**  
  `high_confidence` · score 0.772 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Hence, as penetration testers we must have a deep understanding of the ins and o”) does not occur under a test that isolates that control.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
- **Implement zero trust security The trust relationship between your web applications and other external or third-party services (such as message brokers and user authentication platforms) can be exploited to launch a SSRF on your server infrastructure.**  
  `high_confidence` · score 0.772 · disproved by: Refuted when trust relationships between web applications and third-party services are isolated such that a forged request from a trusted service does not cause SSRF to internal services. Settle it by sending a request through the trusted service path and checking whether the server fetches an internal address; if internal resources are not reachable via the trust link, the SSRF claim fails.
  sources: <https://www.w3.org/TR/2008/REC-xml-20081126/> · <https://snyk.io/blog/find-and-fix-xml-entity-vulnerabilities/>

## Test

- **A cross-boundary authentication replay test proves trust abuse when a foreign principal authenticates to a trusting-domain resource while the same request from a non-trusted domain fails.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if both principals are accepted or both are rejected with identical responses; then the differential does not isolate the trust as the enabling condition.
  sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
- **A trust abuse test compares the domain trust object and SID history against a baseline trust with no foreign security principal, because identical responses prove the trust itself is ordinary architecture.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response between suspect and baseline trust; then no exploitable abuse path distinguishes the suspect trust.
  sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
- **Modifying a domain trust to include an adversary-controlled domain proves trust abuse when the adversary can forge access, because the trust makes the external domain principals valid.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when an added test domain does not grant forged access and the result matches the baseline outside the trust, so the trust change was not effective. The distinguishing check is the forged result for the added domain versus the baseline.
  sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
- **A forest trust abuse test verifies trust abuse by comparing the domain trust object and SID history against a baseline trust with no foreign security principal.**  
  `high_confidence` · score 0.924 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a documented trust relationship from an exploitable trust abuse path.
  sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
- **To decide this case, observe: This does not make it harmless - a configured trust is available to anyone who later compromises the partner domain, and dormant trust objects are exactly what gets forgotten during incident response - so the correct output is a hygiene finding on an unused trust, not an abuse finding.**  
  `high_confidence` · score 0.863 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ad_trust_abuse.fp_rule.configured_but_never_traversed_trust_is_architecture_not_abuse) states the full boundary.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>

## Validation

- **A trust abuse validation checks SID history for foreign security principals, because a foreign SID in history proves the trusting domain accepted a trusted-domain identity.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if SID history contains no foreign SID and tokens carry only local principals; then no cross-boundary identity was accepted and the validation fails.
  sources: <https://attack.mitre.org/techniques/T1484/002/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
- **Domain trusts that bring inherent risks prove trust abuse potential when a trust relationship allows authentication from a foreign domain, because the trust makes foreign principals trusted.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when a foreign domain cannot authenticate even after the trust is established and the result matches the baseline without the trust, so the trust did not grant access. The distinguishing check is the foreign authentication result with the trust versus the baseline.
  sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>

## Fp Rule

- **A trust object with no authentication traffic crossing it is legacy architecture rather than trust abuse, because abuse requires a principal actually accepted across the boundary.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if authentication traffic does cross the trust in the retention window or a trusted-domain principal is accepted by the trusting domain; then the trust is a live path and must be assessed as abuse.
  sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
- **Reject a ad_trust_abuse finding until it is distinguished from the adjacent behaviour this class also covers. "No cross-domain attack path can be evaluated until trust direction and SID filtering state are recorded per trust, because a one-way trust and a two-way trust produce the same graph edge while carrying opposite reachability." and "Testing whether the requesting principal actually holds domain replication rights, and whether the requesting host is a domain controller, separates a replication-credential abuse attempt from ordinary replication traffic." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**  
  `high_confidence` · score 0.885 · disproved by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Testing whether the requesting principal actually holds domain replica" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
  sources: <https://attack.mitre.org/techniques/T1484/> · <https://attack.mitre.org/techniques/T1484/002/> · <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
- **A trust object that exists in configuration but shows no authentication traffic crossing it is a legacy or planned architecture relationship, not trust abuse.**  
  `high_confidence` · score 0.863 · disproved by: Authentication traffic does cross the trust in the retention window, or a principal in the trusted domain is being accepted by a resource in the trusting domain, in which case the trust is in active use and must be assessed as a live cross-domain path rather than as dormant architecture.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>

## Variant

- **The federation trust variant of trust abuse replaces a domain trust with an identity-provider federation, because federated authentication accepts assertions the tenant never validated locally.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if the tenant has no federation trust configured and all authentication is validated locally; then there is no external assertion path to abuse.
  sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
- **A transitive trust chain variant reaches a third domain through an intermediate trust, because transitivity forwards acceptance beyond the directly trusted pair.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if the intermediate trust is non-transitive or the final domain rejects the chained principal; then the chain terminates at the intermediate domain and no third-domain access exists.
  sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
- **An intra-forest trust variant allows communication and resource sharing between multiple domains within a single forest, because the trust relationship permits cross-domain access inside the forest.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when cross-domain access inside the forest fails and matches the untrusted-forest control, so the trust did not allow communication. The distinguishing check is the intra-forest access versus the untrusted control.
  sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
- **A parent-child trust variant forms automatically when a child domain is created, because the parent and child domains inherently trust each other and the relationship is established without manual configuration.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when child-to-parent abuse fails and matches the external-trust control, so the parent-child trust was not abused. The distinguishing check is the child-to-parent result versus the external control.
  sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
- **Unconstrained delegation configured on a machine or service principal in a trusted forest lets an attacker who compromises that host capture a TGT for any user who authenticates to it, including across the trust.**  
  `high_confidence` · score 0.8355 · disproved by: No principal reachable across the trust is configured for unconstrained delegation, or the cross-forest path requires SID filtering to be disabled and it is enabled in this environment, in which case a captured TGT from the trusted forest will not be accepted for the victim resource.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>

## False-positive rules

- **Hypothesis:** A trust object that exists in configuration but shows no authentication traffic crossing it is a legacy or planned architecture relationship, not trust abuse.
  - **Invalidated by:** Authentication traffic does cross the trust in the retention window, or a principal in the trusted domain is being accepted by a resource in the trusting domain, in which case the trust is in active use and must be assessed as a live cross-domain path rather than as dormant architecture.
  - **Rule:** A trust object that exists in configuration but shows no authentication traffic crossing it is a legacy or planned architecture relationship, not trust abuse.

- **Hypothesis:** A trust object with no authentication traffic crossing it is legacy architecture rather than trust abuse, because abuse requires a principal actually accepted across the boundary.
  - **Invalidated by:** Wrong if authentication traffic does cross the trust in the retention window or a trusted-domain principal is accepted by the trusting domain; then the trust is a live path and must be assessed as abuse.
  - **Rule:** A trust object with no authentication traffic crossing it is legacy architecture rather than trust abuse, because abuse requires a principal actually accepted across the boundary.

- **Hypothesis:** A transitive trust link toward a privileged domain proves transitive abuse
  - **Invalidated by:** the probe was rejected at the intermediate domain and no ticket was issued into the privileged domain, so the transitive link did not carry authentication
  - **Rule:** a transitive link is not transitive abuse; require a cross-domain authentication to actually traverse the link and be accepted before reporting trust abuse

- **Hypothesis:** SIDHistory entries with a foreign SID prove SIDHistory abuse has occurred
  - **Invalidated by:** the SIDHistory entries were present but no issued ticket carried the foreign SID, so no cross-domain privilege was actually granted
  - **Rule:** SIDHistory on the trust object is not abuse; require an issued ticket or token that actually carries the foreign SID before reporting SIDHistory abuse
