# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-27 09:34 — 1 diff lines
- items: 28 (supported 28), FP rules 7, chains 1, state mature

```diff
(initial generation, 2026-12-27)
```

## 2026-12-27 09:47 — 123 diff lines
- items: 28 (supported 28), FP rules 7, chains 1, state mature

```diff
--- ad_trust_abuse@current
+++ ad_trust_abuse@new
@@ -2,7 +2,7 @@
 id: "ad_trust_abuse-hunting"
 name: "Active Directory Trust Abuse"
 class_id: "ad_trust_abuse"
-category: "web"
+category: "network"
 version: "1.0.0"
 status: "active"
 description: Use when hunting Active Directory Trust Abuse in a ad target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
@@ -165,3 +165,111 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `skills/network/active-directory/ad_trust_abuse/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_trust_abuse`
+
+
+## Purpose & Scope
+
+Hunting skill for **Active Directory Trust Abuse** (class `ad_trust_abuse`, surface `ad`, CWE CWE-863, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 28 curated items (28 supported), 7 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+
+
+## Trigger Conditions
+
+- Reconnaissance that walks trust relationships shows up as LDAP volume against trust and configuration objects, Kerberos user enumeration, and DNS zone transfer requests from hosts that are not DNS servers.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Every cross-boundary enumeration in the window originates from a domain controller, a management host or an authorised monitoring platform that is documented to enumerate trusts, and no non-administrative host touched trust, foreign principal or delegation attributes, in which case this is routine inventory rather than trust reconnaissance.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
+- Trust reconnaissance shows up as LDAP queries against trust and configuration objects plus Kerberos enumeration from hosts that are not domain controllers.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every cross-boundary enumeration originates from a domain controller or documented management host; then the traffic is routine inventory rather than trust reconnaissance.
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+
+
+## Prerequisites & Inputs
+
+- No cross-domain attack path can be evaluated from protocol telemetry alone until trust direction and trust type are read off the trust object, because two-way and one-way trusts produce the same traffic shape.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The path under assessment stays entirely inside a single domain and never crosses a trust boundary, in which case trust direction and type cannot be the enabling condition and a different mechanism must be named.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
+- No cross-domain attack path can be evaluated until trust direction and SID filtering state are recorded per trust, because a one-way trust and a two-way trust produce the same graph edge while carrying opposite reachability.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The trust object is not in scope for the path at all, or the path stays entirely inside a single domain, in which case trust direction and SID filtering cannot be the enabling condition and a different mechanism must be named.
+  - Sources: <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts> · <https://www.helpnetsecurity.com/2024/09/26/active-directory-compromise/>
+- No cross-domain privilege claim is valid until trust direction and trust type are read from the trust object, because one-way and two-way trusts produce identical traffic shapes with opposite reachability.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the path under assessment stays inside a single domain and never crosses a trust boundary; then trust direction cannot be the enabling condition and a different mechanism must be named.
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+
+
+## Authorization Requirements
+
+Explicit, written authorization for the engagement scope is required before any request leaves the lab. This skill carries `can_authorize: false` and `execution_allowed: false`; it may only be run against targets present in an approved allowlist. Stop immediately if scope or authorization is ambiguous.
+
+
+## Methodology
+
+- An actor holding a foothold in a child domain can request service tickets across the parent-child trust and, on compromising the child, pivot to the parent domain the trust points at.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The trust between the two domains is one-way with the child unable to authenticate outward, or SID filtering and the trust configuration prevent a child-domain principal from being accepted by the parent, in which case the cross-trust Kerberoast path does not exist.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
+- As penetration testers, understanding the nuances of these trust relationships enables us to identify and exploit weaknesses that adversaries may leverage to compromise network integrity.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“As penetration testers, understanding the nuances of these trust relationships e”) does not occur under a test that isolates that control.
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
+- Changing a domain's trust configuration to include an adversary-controlled domain lets an identity from that domain forge access tokens that victim-domain resources will accept.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the domain's trust objects cannot be modified by any principal outside Domain Admins and no trust exists with an uncontrolled or unexpected partner, then no cross-forest token forgery is available to a lower-privilege actor.
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+- Hence, as penetration testers we must have a deep understanding of the ins and outs of AD, its complexities, intricacies, and the many ways it can be misconfigured or native features can be abused.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Hence, as penetration testers we must have a deep understanding of the ins and o”) does not occur under a test that isolates that control.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
+- Implement zero trust security The trust relationship between your web applications and other external or third-party services (such as message brokers and user authentication platforms) can be exploited to launch a SSRF on your server infrastructure.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when trust relationships between web applications and third-party services are isolated such that a forged request from a trusted service does not cause SSRF to internal services. Settle it by sending a request through the trusted service path and checking whether the server fetches an internal address; if internal resources are not reachable via the trust link, the SSRF claim fails.
+  - Sources: <https://www.w3.org/TR/2008/REC-xml-20081126/> · <https://snyk.io/blog/find-and-fix-xml-entity-vulnerabilities/>
+- Modifying trust settings for domains escalates privilege across a trust boundary, because the trusting domain accepts security principals from the trusted domain.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the trust under assessment is one-way in the opposite direction or no foreign principal is accepted by the trusting domain; then modifying it grants no cross-boundary acceptance.
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://attack.mitre.org/techniques/T1484/002/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+- Registering a rogue domain controller abuses a trust because the trusting domain accepts authentication from any controller it believes is legitimate.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the rogue controller is rejected during registration or never appears in the trusting domain's controller list; then the trust never accepted it and no abuse occurred.
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+- While these trust relationships enhance collaboration and resource access, they also introduce potential security risks if not properly configured and monitored.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“While these trust relationships enhance collaboration and resource access, they ”) does not occur under a test that isolates that control.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
+
+
+## Tool Requirements
+
+Use the tools named in the technique list (httpx, nuclei, ffuf, burp, curl or equivalents as appropriate). Record the exact tool, version and invocation in the evidence bundle so every result is reproducible.
+
+
+## Evidence Collection
+
+Capture request/response pairs, payloads, timestamps and response hashes for every probe. Store them as evidence rows linked to the finding; an unrecorded observation is not evidence.
+
+
+## Validation & False-Positive Rejection
+
+- A trust abuse validation checks SID history for foreign security principals, because a foreign SID in history proves the trusting domain accepted a trusted-domain identity.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if SID history contains no foreign SID and tokens carry only local principals; then no cross-boundary identity was accepted and the validation fails.
+  - Sources: <https://attack.mitre.org/techniques/T1484/002/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+- Domain trusts that bring inherent risks prove trust abuse potential when a trust relationship allows authentication from a foreign domain, because the trust makes foreign principals trusted.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a foreign domain cannot authenticate even after the trust is established and the result matches the baseline without the trust, so the trust did not grant access. The distinguishing check is the foreign authentication result with the trust versus the baseline.
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
+
+Reject a candidate unless it survives the validation bar above and none of the false-positive rules below apply. A finding that cannot be reproduced deterministically is not a finding.
+- **A trust object that exists in configuration but shows no authentication traffic crossing it is a legacy or planned architecture relationship, not trust abuse.** — killed by: Authentication traffic does cross the trust in the retention window, or a principal in the trusted domain is being accepted by a resource in the trusting domain, in which case the trust is in active use and must be assessed as a live cross-domain path rather than as dormant architecture.
+- **A trust object with no authentication traffic crossing it is legacy architecture rather than trust abuse, because abuse requires a principal actually accepted across the boundary.** — killed by: Wrong if authentication traffic does cross the trust in the retention window or a trusted-domain principal is accepted by the trusting domain; then the trust is a live path and must be assessed as abuse.
+- **A transitive trust link toward a privileged domain proves transitive abuse** — killed by: the probe was rejected at the intermediate domain and no ticket was issued into the privileged domain, so the transitive link did not carry authentication
+- **SIDHistory entries with a foreign SID prove SIDHistory abuse has occurred** — killed by: the SIDHistory entries were present but no issued ticket carried the foreign SID, so no cross-domain privilege was actually granted
+
+
+## Output Format
+
+Emit a structured finding: title, class_id, target, endpoint, severity, hypothesis, reproduction steps, evidence ids, impact and remediation. Link every claim to the evidence rows that support it.
+
+
+## Failure & Stop Conditions
+
+Stop when the target is out of scope, authorization is ambiguous, the technique is destructive without permission, or the validation bar cannot be met. Record the stop reason in the evidence bundle.
+
+
+## References & Provenance
+
+- CWE: CWE-863
+- Full class document and provenance: see the digest linked below.
+
+
... (truncated)
```
