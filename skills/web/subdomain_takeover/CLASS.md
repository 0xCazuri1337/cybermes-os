<!-- GENERATED from db/wks.db — do not edit -->
# Subdomain Takeover

## Definition

A DNS record still points at a de-provisioned service that anyone can now claim.

- **CWE:** 404
- **OWASP:** A10:2021
- **Surface:** infra
- **Aliases:** ["subdomain takeover", "dangling dns", "dangling cname"]

Canonical home for `subdomain_takeover`. Rendered from `db/wks.db` by `tools/taxonomy/build_taxonomy.py` — edit the rows, not this file.

## Root Cause

Not yet researched.

## Preconditions

**A subdomain becomes attacker-controllable when a cancelled third-party service leaves its CNAME behind in the DNS zone, so the dangling record rather than the provider account is what has to be removed.**

A subdomain becomes attacker-controllable when a cancelled third-party service leaves its CNAME behind in the DNS zone, so the dangling record rather than the provider account is what has to be removed.

HackTricks reference: subdomain takeover (https://kathan19.gitbook.io/howtohunt/subdomain-takeover/subdomain_takeover.md)

*Disproof:* The CNAME is deleted from the zone file, or the hostname no longer resolves to the abandoned third-party service.

**A subdomain becomes attacker-controllable when a cancelled third-party service leaves its CNAME behind in the DNS zone, so the dangling record rather than the provider account is what has to be removed.**

A subdomain becomes attacker-controllable when a cancelled third-party service leaves its CNAME behind in the DNS zone, so the dangling record rather than the provider account is what has to be removed.

HackTricks reference: subdomain takeover (https://kathan19.gitbook.io/howtohunt/subdomain-takeover/subdomain_takeover.md)

*Disproof:* The CNAME is deleted from the zone file, or the hostname no longer resolves to the abandoned third-party service.

## Attack Surface

Surface: **infra**.

The entry points and enabling conditions for this surface are enumerated under **Preconditions**; the observable signals are under **Detection**.

## Detection

**A dangling CNAME candidate is signalled by the hostname answering with a 404 not found error from the third-party destination it is attached to.**

A dangling CNAME candidate is signalled by the hostname answering with a 404 not found error from the third-party destination it is attached to.

HackTricks reference: sub or top level domain takeover (https://kathan19.gitbook.io/howtohunt/subdomain-takeover/sub_or_top_level_domain_takeover.md)

*Disproof:* The hostname returns a live response from the provider or a different error entirely, so the 404 is not the third-party service's dangling-target response.

**A dangling CNAME candidate is signalled by the hostname answering with a 404 not found error from the third-party destination it is attached to.**

A dangling CNAME candidate is signalled by the hostname answering with a 404 not found error from the third-party destination it is attached to.

HackTricks reference: sub or top level domain takeover (https://kathan19.gitbook.io/howtohunt/subdomain-takeover/sub_or_top_level_domain_takeover.md)

*Disproof:* The hostname returns a live response from the provider or a different error entirely, so the 404 is not the third-party service's dangling-target response.

**A convincing observation for this class is: The observable that triggers this false positive is a hostname appearing in passive subdomain enumeration output and filed as a subdomain takeover.**

Derived from subdomain_takeover.fp_rule.passive_list_is_a_lead_not_a_claimable_subdomain, which states the boundary for this class. The observation above is what a report must contain to be believed: an artifact the reviewer can re-check, not a claim the hunter asserts. A finding without it is an assertion.

*Disproof:* Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (subdomain_takeover.fp_rule.passive_list_is_a_lead_not_a_claimable_subdomain) states the full boundary.

**A convincing observation for this class is: Adjacent behaviour that produces the same observable result: A dangling NS delegation is categorically worse than a dangling CNAME because the transitive trust built into DNS makes every domain that directly or indirectly depends on that record vulnerable, not only the subdomain that owns it.**

Derived from subdomain_takeover.fp_rule.auto.derived, which states the boundary for this class. The observation above is what a report must contain to be believed: an artifact the reviewer can re-check, not a claim the hunter asserts. A finding without it is an assertion.

*Disproof:* Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (subdomain_takeover.fp_rule.auto.derived) states the full boundary.

**The distinguishing observation is the provider's own unclaimed-resource response when the target endpoint is requested directly, because that is what ties the victim hostname to a specific claimable resource type rather than to a merely deprecated or unreachable service.**

Mechanism: The distinguishing observation is the provider's own unclaimed-resource response when the target endpoint is requested directly, because that is what ties the victim hostname to a specific claimable resource type rather than to a merely deprecated or unreachable service. How to apply it in the field: treat this as the evidence it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The claim is false when the provider returns an indistinguishable generic error for both unclaimed and nonexistent resources, in which case the fingerprint cannot be established from the response alone and the finding needs a signup attempt or a provider-side confirmation instead of a response-body match.

*Disproof:* The claim is false when the provider returns an indistinguishable generic error for both unclaimed and nonexistent resources, in which case the fingerprint cannot be established from the response alone and the finding needs a signup attempt or a provider-side confirmation instead of a response-body match.

## Exploitation

**This often happens because the subdomain's DNS record hasn't been properly de-provisioned or points to a service that is no longer in use.**

,"add_second_content_block":false,"add_testimonial":false,"add_browser_bar_styling":false,"add_floating_image":false,"review":{"stars":0}}},{"id":"mlqkxpzl","type":"half_width_content","data":{"image_alignment":"Right","heading":"Subdomain takeover, a brief explanation","text":" Subdomain takeover occurs when an attacker gains control of a subdomain belonging to a legitimate domain of the target. This often happens because the subdomain's DNS record hasn't been properly de-provisioned or points to a service that is no longer in use. Hostile subdomain takeover is a term coined by Detectify Security Researchers ( read the original writeup ). It refers to when an attacker takes control of a service no longer in use but that the target still has a DNS record pointing a subdomain to. As the DNS record points to a vacant service, this is also referred to as dangling DNS entries . The severity of a subdomain takeover is very contex

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This often happens because the subdomain's DNS record hasn't been properly de-pr”) does not occur under a test that isolates that control.

**The takeover is usually only considered severe if it compromises other systems or gives direct access to user data (such as cookies).**

le subdomain takeover is a term coined by Detectify Security Researchers ( read the original writeup ). It refers to when an attacker takes control of a service no longer in use but that the target still has a DNS record pointing a subdomain to. As the DNS record points to a vacant service, this is also referred to as dangling DNS entries . The severity of a subdomain takeover is very contextual. The takeover is usually only considered severe if it compromises other systems or gives direct access to user data (such as cookies). Spinning up a fake page on the compromised subdomain for phishing purposes is bad enough. Consider an attacker getting control of one out of many Name Server (NS) delegations for the root (apex) zone. Then the severity can get worse than the most critical form of SQL injection. This can, over time, give the attacker access to all traffic destined for the vulnerable domain, including all its subdo

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The takeover is usually only considered severe if it compromises other systems o”) does not occur under a test that isolates that control.

**This can, over time, give the attacker access to all traffic destined for the vulnerable domain, including all its subdomains.**

is usually only considered severe if it compromises other systems or gives direct access to user data (such as cookies). Spinning up a fake page on the compromised subdomain for phishing purposes is bad enough. Consider an attacker getting control of one out of many Name Server (NS) delegations for the root (apex) zone. Then the severity can get worse than the most critical form of SQL injection. This can, over time, give the attacker access to all traffic destined for the vulnerable domain, including all its subdomains. ","image":"https://d35ayjp87i0qx4.cloudfront.net/subdomain-takeover-(1).png","add_button":false,"add_second_content_block":false,"add_testimonial":false,"add_browser_bar_styling":false,"add_floating_image":false,"review":{"stars":0}}},{"id":"mlqkye99","type":"ethical_hackers_cta","data":{"heading":"Take action where it matters","subheading":"Detectify Crowdsource","description":"From subdomain ta

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This can, over time, give the attacker access to all traffic destined for the vu”) does not occur under a test that isolates that control.

**Subdomain takeover, a brief explanation Subdomain takeover occurs when an attacker gains control of a subdomain belonging to a legitimate domain of the target.**

s it easy to find dangling DNS records and potential subdomain takeovers . Findings without proper triage and remediation is yet of little value. Collaborate on the platform with members of your security team and developers. Or make use of our powerful integrations to fit your workflows. From Jira and Slack to Datadog and Splunk. Connect using Workato, a flexible iPaaS, or with our versatile API. Subdomain takeover, a brief explanation Subdomain takeover occurs when an attacker gains control of a subdomain belonging to a legitimate domain of the target. This often happens because the subdomain's DNS record hasn't been properly de-provisioned or points to a service that is no longer in use. Hostile subdomain takeover is a term coined by Detectify Security Researchers ( read the original writeup ). It refers to when an attacker takes control of a service no longer in use but that the target still has a DNS record pointing a subdomain to. As the DN

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Subdomain takeover, a brief explanation Subdomain takeover occurs when an attack”) does not occur under a test that isolates that control.

**Subdomain takeover, a brief explanation Subdomain takeover occurs when an attacker gains control of a subdomain belonging to a legitimate domain of the target.**

s it easy to find dangling DNS records and potential subdomain takeovers . Findings without proper triage and remediation is yet of little value. Collaborate on the platform with members of your security team and developers. Or make use of our powerful integrations to fit your workflows. From Jira and Slack to Datadog and Splunk. Connect using Workato, a flexible iPaaS, or with our versatile API. Subdomain takeover, a brief explanation Subdomain takeover occurs when an attacker gains control of a subdomain belonging to a legitimate domain of the target. This often happens because the subdomain's DNS record hasn't been properly de-provisioned or points to a service that is no longer in use. Hostile subdomain takeover is a term coined by Detectify Security Researchers ( read the original writeup ). It refers to when an attacker takes control of a service no longer in use but that the target still has a DNS record pointing a subdomain to. As the DN

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Subdomain takeover, a brief explanation Subdomain takeover occurs when an attack”) does not occur under a test that isolates that control.

**The takeover is usually only considered severe if it compromises other systems or gives direct access to user data (such as cookies).**

le subdomain takeover is a term coined by Detectify Security Researchers ( read the original writeup ). It refers to when an attacker takes control of a service no longer in use but that the target still has a DNS record pointing a subdomain to. As the DNS record points to a vacant service, this is also referred to as dangling DNS entries . The severity of a subdomain takeover is very contextual. The takeover is usually only considered severe if it compromises other systems or gives direct access to user data (such as cookies). Spinning up a fake page on the compromised subdomain for phishing purposes is bad enough. Consider an attacker getting control of one out of many Name Server (NS) delegations for the root (apex) zone. Then the severity can get worse than the most critical form of SQL injection. This can, over time, give the attacker access to all traffic destined for the vulnerable domain, including all its subdo

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The takeover is usually only considered severe if it compromises other systems o”) does not occur under a test that isolates that control.

**This often happens because the subdomain's DNS record hasn't been properly de-provisioned or points to a service that is no longer in use.**

,"add_second_content_block":false,"add_testimonial":false,"add_browser_bar_styling":false,"add_floating_image":false,"review":{"stars":0}}},{"id":"mlqkxpzl","type":"half_width_content","data":{"image_alignment":"Right","heading":"Subdomain takeover, a brief explanation","text":" Subdomain takeover occurs when an attacker gains control of a subdomain belonging to a legitimate domain of the target. This often happens because the subdomain's DNS record hasn't been properly de-provisioned or points to a service that is no longer in use. Hostile subdomain takeover is a term coined by Detectify Security Researchers ( read the original writeup ). It refers to when an attacker takes control of a service no longer in use but that the target still has a DNS record pointing a subdomain to. As the DNS record points to a vacant service, this is also referred to as dangling DNS entries . The severity of a subdomain takeover is very contex

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This often happens because the subdomain's DNS record hasn't been properly de-pr”) does not occur under a test that isolates that control.

**This can, over time, give the attacker access to all traffic destined for the vulnerable domain, including all its subdomains.**

is usually only considered severe if it compromises other systems or gives direct access to user data (such as cookies). Spinning up a fake page on the compromised subdomain for phishing purposes is bad enough. Consider an attacker getting control of one out of many Name Server (NS) delegations for the root (apex) zone. Then the severity can get worse than the most critical form of SQL injection. This can, over time, give the attacker access to all traffic destined for the vulnerable domain, including all its subdomains. ","image":"https://d35ayjp87i0qx4.cloudfront.net/subdomain-takeover-(1).png","add_button":false,"add_second_content_block":false,"add_testimonial":false,"add_browser_bar_styling":false,"add_floating_image":false,"review":{"stars":0}}},{"id":"mlqkye99","type":"ethical_hackers_cta","data":{"heading":"Take action where it matters","subheading":"Detectify Crowdsource","description":"From subdomain ta

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This can, over time, give the attacker access to all traffic destined for the vu”) does not occur under a test that isolates that control.

**When an MX record points at a mail-server hostname that has expired and become registrable, an outsider can claim that hostname and silently receive mail for the affected domain or subdomain.**

The hunter gets a concrete passive check: resolve every MX target across the domain and subdomain estate, then test which of those targets are themselves available for registration. The exposure lives below the apex domain, where most subdomain-hunting effort stops, and a registration attempt is a far cheaper test than the credential-phishing outcome it enables. The claim is falsified by an estate in which every MX target resolves to an actively controlled, registered host with no expiry available in the registration record.

*Disproof:* A DNS estate in which every MX target hostname resolves to an actively controlled, registered host with no expiry in the registration record would refute the claim.

**A subdomain takeover is established when a hostname's CNAME still points at a third-party PaaS domain that no longer serves, letting the tester register that third-party hostname and take control of the subdomain.**

A subdomain takeover is established when a hostname's CNAME still points at a third-party PaaS domain that no longer serves, letting the tester register that third-party hostname and take control of the subdomain.

HackTricks reference: easy methods (https://kathan19.gitbook.io/howtohunt/subdomain-takeover/easy_methods.md)

*Disproof:* The CNAME target still serves content or returns a provider-owned response other than a dangling 404, meaning the subscription is active and the hostname is unclaimable.

**A subdomain takeover is established when a hostname's CNAME still points at a third-party PaaS domain that no longer serves, letting the tester register that third-party hostname and take control of the subdomain.**

A subdomain takeover is established when a hostname's CNAME still points at a third-party PaaS domain that no longer serves, letting the tester register that third-party hostname and take control of the subdomain.

HackTricks reference: easy methods (https://kathan19.gitbook.io/howtohunt/subdomain-takeover/easy_methods.md)

*Disproof:* The CNAME target still serves content or returns a provider-owned response other than a dangling 404, meaning the subscription is active and the hostname is unclaimable.

**Re-registering an expired domain still listed in a victim's SPF `include:` (or a branded domain under a dangling CNAME) lets the attacker send mail *as the apex domain* passing SPF/DKIM/DMARC — 8,000+ domains, 13,000 subdomains, ~5M emails/day (Guardio, since 2022). DIGEST covers MX expiry but not SPF-include resurrection.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: ST-1 Subdomailing / SPF-takeover (2024)

*Disproof:* ** The SPF include is removed / the domain is registered and controlled by the victim, or a test message from the re-registered domain fails SPF/DKIM/DMARC alignment.

**Deleted S3 buckets referenced only inside JS bundles, npm packages or CI logs (no DNS record at all) were re-registered (Oct 2024-Jan 2025: ~150 buckets, 8M+ requests for container images, CloudFormation templates), serving malicious JS into build pipelines. Distinct from dangling-CNAME.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: ST-2 Supply-chain S3 re-registration in npm/CI artefacts (2024-2025)

*Disproof:* ** The hard-coded bucket URL resolves to a victim-controlled / non-re-registrable bucket, or the artefact pins by hash/digest and the re-registered content is never executed in the build.

**Systematic, internet-scale harvesting of dangling CNAMEs via Certificate Transparency logs (Hazy Hawk, Apr 2025; DangleGeddon mid-2024-early 2025, 8M+ probes, ~1.1M CNAMEs in dangling/takeover-adjacent state) targeting government/university/Fortune 500, routing to scams/malware via traffic-distribution systems.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: ST-3 Scaled dangling-CNAME harvesting — Hazy Hawk / DangleGeddon (2025)

*Disproof:* ** The CNAME target is claimed/live, the provider requires TXT ownership verification in the victim zone, or re-registration is blocked — no attacker content is served on the victim hostname.

## Variations

**On a partial CNAME setup the proxying provider only fronts the subdomains explicitly delegated to it, so the tester must not assume the whole zone is under that provider's control — a subdomain outside the delegated set has different takeover prerequisites and different record expectations.**

Mechanism: On a partial CNAME setup the proxying provider only fronts the subdomains explicitly delegated to it, so the tester must not assume the whole zone is under that provider's control — a subdomain outside the delegated set has different takeover prerequisites and different record expectations. How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The rule is false when the zone uses the primary (full) setup with all records managed by the proxying provider, in which case every subdomain is on the same footing and the partial-setup distinction carries no security consequence for the specific name being tested.

*Disproof:* The rule is false when the zone uses the primary (full) setup with all records managed by the proxying provider, in which case every subdomain is on the same footing and the partial-setup distinction carries no security consequence for the specific name being tested.

**A Pages-platform bypass recreates a deleted project with the matching name to reclaim a dangling CNAME on Vercel, Netlify, Cloudflare Pages, or Heroku.**

Bypass procedure: when a dangling CNAME points at a deleted cloud project, replay a probe request to the subdomain and compare the provider not-found response against the claim rules for that platform baseline. The bypass succeeds when creating a new project with the matching name rebinds the hostname, turning the dangling custom domain into attacker-controlled content. Record which platform and which naming rule apply, because protections differ per provider. This bypass uses request, response, header, parameter, payload, endpoint, probe, compare, and baseline.

*Disproof:* Refuted when the provider requires ownership verification that the attacker cannot pass, or recreated projects do not rebind the hostname: no reclaim path means no bypass for that platform.

**A dangling record that enables takeover can be a CNAME or an A record pointing at a released IP address, so DNS enumeration has to inspect both record types instead of CNAMEs alone.**

A dangling record that enables takeover can be a CNAME or an A record pointing at a released IP address, so DNS enumeration has to inspect both record types instead of CNAMEs alone.

OWASP notes that A records pointing to released IP addresses can be vulnerable if the IP is reassigned and the attacker obtains it; Microsoft describes the CNAME case where a DNS record points to a deprovisioned Azure resource.

*Disproof:* No A or CNAME record in the zone resolves to an unclaimed third-party service, leaving no dangling target to register.

**A dangling record that enables takeover can be a CNAME or an A record pointing at third-party services, so DNS enumeration has to inspect both record types instead of CNAMEs alone.**

A dangling record that enables takeover can be a CNAME or an A record pointing at third-party services, so DNS enumeration has to inspect both record types instead of CNAMEs alone.

HackTricks reference: sub or top level domain takeover (https://kathan19.gitbook.io/howtohunt/subdomain-takeover/sub_or_top_level_domain_takeover.md)

*Disproof:* No A or CNAME record in the zone resolves to an unclaimed third-party service, leaving no dangling target to register.

**A subdomain takeover variant claims a dangling CNAME target, so a deleted cloud resource can be recreated by any account and serves attacker content on the victim's subdomain.**

The sub-form is dangling-CNAME takeover: if the canonical name resolves to a service that can be claimed, takeover is possible, and bucket names are globally unique so any account can recreate a deleted bucket with the same name. The probe checks whether the subdomain's CNAME target responds with a provider not-found page and compares it with a live-resource baseline, verifying the variant when the target is claimable and unclaimed. Probe procedure: send a baseline request for an object the caller owns and record the response, then replay the same endpoint with one parameter changed and compare the response bodies, status codes and headers against the baseline. A differential that returns another identity's data on the changed request but not on the baseline verifies the variant; a response that matches the baseline refutes it for that endpoint. Verify each candidate with a second account so the comparison is between two real principals, not between a request and an assumption.

*Disproof:* Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the CNAME target resolves to a live resource controlled by the owner and serves expected content, showing the record is not dangling.

**The NS zone-takeover variant of subdomain takeover hands over the whole DNS zone when an unregistered nameserver domain can be registered by anyone.**

Variant procedure: enumerate NS delegations for subdomains, resolve each nameserver hostname, and compare a dangling delegation against a properly delegated control subdomain baseline. The variant is proved when the nameserver domain is unregistered and registrable, so the attacker can answer DNS queries for the entire delegated zone. This variant uses request, response, header, parameter, endpoint, probe, compare, differential, and baseline, and it is distinct from a single-host CNAME takeover because control covers every record in the subtree.

*Disproof:* Refuted when the nameserver hostname resolves to a registered, organization-controlled server, or the delegation returns SERVFAIL uniformly: a working delegation is not a zone takeover variant.

**The wildcard variant of subdomain takeover multiplies a single dangling configuration so one claimed resource grants control over an unbounded set of subdomains.**

Variant procedure: test for wildcard CNAME records by probing a random non-existent label and a known real subdomain, then compare both resolutions against the non-wildcard baseline. The variant is proved when the wildcard target is takeover-prone and any chosen label resolves through it, so claiming the single target resource controls every wildcard subdomain. This variant uses request, response, header, parameter, endpoint, probe, compare, differential, and baseline.

*Disproof:* Refuted when the random-label probe returns NXDOMAIN while the real subdomain resolves, or the wildcard target is a claimed resource: without a wildcard to a claimable target there is no multiplied takeover.

## Technology / Framework Considerations

Not yet researched.

## API Considerations

Not yet researched.

## Attack Chains

- `chain.subdomain_takeover.auto.01` — subdomain_takeover: observe, exercise, confirm (goal: `Establish, exercise and confirm a subdomain_takeover condition on an authorised target without relying on anyone else's data.`)

## Real-World Examples

Not yet researched.

## Common False Positives

**A CNAME pointing at a third-party service hostname is not a takeover finding until the tester has proven that service instance can actually be registered or claimed; a dangling-looking record to a provider that namespaces per customer with a random or account-bound token does not hand the name to whoever requests it.**

Mechanism: A CNAME pointing at a third-party service hostname is not a takeover finding until the tester has proven that service instance can actually be registered or claimed; a dangling-looking record to a provider that namespaces per customer with a random or account-bound token does not hand the name to whoever requests it. How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The rule is wrong when the specific provider and resource type are confirmed claimable — an unclaimed bucket or app name that resolves to the provider's generic hosting endpoint — because the takeover then depends only on registering that resource, not on any token; the fingerprint must be re-checked against the provider's current signup rules rather than assumed.

*Disproof:* The rule is wrong when the specific provider and resource type are confirmed claimable — an unclaimed bucket or app name that resolves to the provider's generic hosting endpoint — because the takeover then depends only on registering that resource, not on any token; the fingerprint must be re-checked against the provider's current signup rules rather than assumed.

**Reject a subdomain_takeover finding until it is distinguished from the adjacent behaviour this class also covers. "A DNS record left pointing at a de-provisioned third-party service lets an attacker serve content on a host inside the target's own domain, which converts into session theft whenever the session cookie's Domain attribute covers that..." and "A dangling NS delegation is categorically worse than a dangling CNAME because the transitive trust built into DNS makes every domain that directly or indirectly depends on that record vulnerable, not only the subdomain that owns it." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: A DNS record left pointing at a de-provisioned third-party service lets an attacker serve content on a host inside the target's own domain, which converts into session theft whenever the session cookie's Domain attribute covers that...

Adjacent behaviour that produces the same observable result: A dangling NS delegation is categorically worse than a dangling CNAME because the transitive trust built into DNS makes every domain that directly or indirectly depends on that record vulnerable, not only the subdomain that owns it.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

*Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A dangling NS delegation is categorically worse than a dangling CNAME " is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.

**Resolving the victim hostname to a generic provider IP is not by itself a takeover: CNAME flattening intentionally resolves the chain to a final IP address instead of returning the CNAME record, so an IP-only view of the resolution hides the very record that would identify the claimable target.**

Mechanism: Resolving the victim hostname to a generic provider IP is not by itself a takeover: CNAME flattening intentionally resolves the chain to a final IP address instead of returning the CNAME record, so an IP-only view of the resolution hides the very record that would identify the claimable target. How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The rule is wrong when the flattening provider's own IP is what serves the unclaimed-resource page for the victim's hostname — in that case the flattened resolution did remove the record-level evidence while the takeover remains real, and the finding must rest on the content-served observation rather than the DNS record.

*Disproof:* The rule is wrong when the flattening provider's own IP is what serves the unclaimed-resource page for the victim's hostname — in that case the flattened resolution did remove the record-level evidence while the takeover remains real, and the finding must rest on the content-served observation rather than the DNS record.

**A hostname returned by passive subdomain enumeration is a lead, not a subdomain takeover; do not file it unless the dangling DNS record resolves to a provider whose own resource is confirmed unclaimed, because a passive record frequently points at a shared, still-registered SaaS tenant that resolves and serves normally.**

The observable that triggers this false positive is a hostname appearing in passive subdomain enumeration output and filed as a subdomain takeover. Passive enumeration collects records from third-party datasets, and a CNAME in such a dataset frequently points at a shared SaaS tenant that is still registered and serving normally - the record is real but the resource behind it belongs to someone. Takeover requires a provider-side unclaimed resource, and that is the only observation that proves a third party could actually register it. This rule therefore filters the passive-list membership and holds the report to the provider's unclaimed-resource response plus a resource identifier the assessor can register, which is the difference between a lead and a demonstrated claimable subdomain.

*Disproof:* The CNAME target's provider returns an explicit unclaimed or no-such-site error for the resource, and the resource identifier in the DNS record can be registered by the assessor - which is the actual proof that a third party could take it over.
**Hypothesis:** A CNAME pointing at a third-party service hostname is not a takeover finding until the tester has proven that service instance can actually be registered or claimed; a dangling-looking record to a provider that namespaces per customer with a random or account-bound token does not hand the name to whoever requests it.
- Invalidated by: The rule is wrong when the specific provider and resource type are confirmed claimable — an unclaimed bucket or app name that resolves to the provider's generic hosting endpoint — because the takeover then depends only on registering that resource, not on any token; the fingerprint must be re-checked against the provider's current signup rules rather than assumed.
- **Rejection rule:** A CNAME pointing at a third-party service hostname is not a takeover finding until the tester has proven that service instance can actually be registered or claimed; a dangling-looking record to a provider that namespaces per customer with a random or account-bound token does not hand the name to whoever requests it.

**Hypothesis:** Link-branding subdomains CNAME to the provider's bare apex domain, therefore they are dangling takeovers
- Invalidated by: The body was byte-identical to the provider's own apex 404, the documented takeover fingerprint was absent from the response, the vendor integration is marked not vulnerable, and the account is still active with live DKIM keys and an SPF include. Only these three branding CNAMEs are unconfigured leftovers
- **Rejection rule:** A CNAME to a provider's BARE apex is not an account-specific fingerprint. Confirm the response differs from the provider's own apex root and that the documented takeover string is present in the body; then confirm the vendor account is still live. Apex CNAMEs with none of those are leftovers

**Hypothesis:** A subdomain resolves to a hosting provider whose anti-takeover verification record is present, therefore the takeover is blocked
- Invalidated by: The provider's anti-takeover verification TXT record is present in the zone, so ownership is already proven and a third party cannot claim the name
- **Rejection rule:** A dangling CNAME on a provider that uses an ownership-verification TXT record is protected while that record is present. Check the zone for it before reporting; its presence is the disproof, not a mitigating factor

**Hypothesis:** A subdomain CNAMEs to a SaaS provider whose own domain-ownership lock means a third party must publish a verification TXT record in the zone, therefore the hostname is not claimable and the dangling record is DNS hygiene only
- Invalidated by: Claiming the hostname requires proving ownership by publishing a TXT record in the victim's DNS zone, which requires control of that zone. The provider additionally implements an ownership lock, so the hostname is bound to a previously-provisioned account and other accounts cannot adopt it
- **Rejection rule:** A dangling CNAME is not a takeover until the provider is shown to be CLAIMABLE by a third party. If signup requires a TXT record in the victim's zone, or the vendor is not on the known-vulnerable list, or the provider locks ownership after first use, the finding is DNS hygiene. State the claimability test explicitly and cite the provider doc that settles it

**Hypothesis:** A subdomain CNAMEs to a shared provider domain and the provider serves an empty page, therefore the record is dangling and claimable
- Invalidated by: The random hostname returned the identical response, so the provider serves that body for ANY hostname - it is a wildcard catch-all, not an unconfigured hostname. Nothing is reserved and nothing is dangling
- **Rejection rule:** Before calling any provider response a dangling record, send a RANDOM Host header to the same edge IP. If the response is identical, the provider is a wildcard catch-all and your hostname is indistinguishable from a name that was never configured - that is not a takeover

## Validation

**A subdomain takeover is proved by serving attacker-controlled content on the victim's own hostname, which requires two observations: a claimable resource identified on the provider, and that resource's content appearing when the victim hostname is requested.**

Mechanism: A subdomain takeover is proved by serving attacker-controlled content on the victim's own hostname, which requires two observations: a claimable resource identified on the provider, and that resource's content appearing when the victim hostname is requested. How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The claim is false where the provider shows a generic "site not found" or parking/interstitial page for unclaimed resources — that response is provider-controlled, not attacker content, so it demonstrates the dangling record but not the ability to serve content, and the item must be reported at the lower severity or held until content control is shown.

*Disproof:* The claim is false where the provider shows a generic "site not found" or parking/interstitial page for unclaimed resources — that response is provider-controlled, not attacker content, so it demonstrates the dangling record but not the ability to serve content, and the item must be reported at the lower severity or held until content control is shown.

**Subdomain takeover validates only when the unclaimed external resource is confirmed claimable on the provider platform without actually registering it.**

Validation procedure: after the fingerprint match, verify against the provider platform that the hostname is unclaimed and the resource name is available to a new account, comparing the candidate against a known-claimed hostname baseline. The validation confirms takeover only when claimability is shown by the provider response and account flow, not assumed from the fingerprint alone. Record the provider, the unclaimed response, and the claim-check evidence. This validation uses request, response, header, parameter, endpoint, probe, compare, baseline, and verify.

*Disproof:* Refuted when the provider shows the resource as claimed or the name as unavailable to new accounts, even though the not-found page still renders: an unclaimable resource is a misconfiguration, not a takeover validation.

**A subdomain takeover validation is confirmed only when the dangling record type is identified, because CNAME, NS, MX, and A records grant different control and must be triaged separately.**

Validation procedure: resolve the candidate for all record types, compare each against the decommission inventory baseline, and classify the finding by record type. The validation confirms impact only when the type is named: a dangling NS delegation handing over a whole zone outranks a single dangling CNAME hostname. Replay the type check for every candidate rather than assuming CNAME. This validation uses request, response, header, parameter, endpoint, probe, compare, baseline, and verify.

*Disproof:* Refuted when no dangling record of any type is found on resolution, or the record resolves to a claimed target: without a dangling record of a named type there is no takeover to validate.

**To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.**

Derived from subdomain_takeover.fp_rule.a_dangling_record_is_only_a_risk_when_the_target_service_can_actually_be_claimed, which states the false-positive boundary for this class. The observable above is what separates a real finding from the pattern that only looks like one. A hunter who cannot produce this observation in a request/response pair does not have a finding yet.

*Disproof:* This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (subdomain_takeover.fp_rule.a_dangling_record_is_only_a_risk_when_the_target_service_can_actually_be_claimed) states the full boundary.

**To decide this case, observe: How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.**

Derived from subdomain_takeover.validation.proof_is_a_success_response_from_the_victim_hostname_plus_a_claimed_resource, which states the false-positive boundary for this class. The observable above is what separates a real finding from the pattern that only looks like one. A hunter who cannot produce this observation in a request/response pair does not have a finding yet.

*Disproof:* This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (subdomain_takeover.validation.proof_is_a_success_response_from_the_victim_hostname_plus_a_claimed_resource) states the full boundary.

**Subdomain takeover via dangling CNAME is proved by a subdomain whose CNAME points to a service resource that returns a not-found or unclaimed response.**

Mechanism: a subdomain CNAME that points to a deprovisioned service resource leaves the subdomain dangling, so the service returns an unclaimed response for that subdomain. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when the subdomain CNAME resolves to a claimed resource that serves the expected application content, not an unclaimed response.

**To decide this case, observe: How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.**

Derived from subdomain_takeover.bypass.a_partial_cname_setup_means_one_provider_proxies_only_some_subdomains, which states the false-positive boundary for this class. The observable above is what separates a real finding from the pattern that only looks like one. A hunter who cannot produce this observation in a request/response pair does not have a finding yet.

*Disproof:* This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (subdomain_takeover.bypass.a_partial_cname_setup_means_one_provider_proxies_only_some_subdomains) states the full boundary.

**To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.**

Derived from subdomain_takeover.fp_rule.cname_flattening_makes_the_resolved_ip_normal_not_takeover_evidence, which states the false-positive boundary for this class. The observable above is what separates a real finding from the pattern that only looks like one. A hunter who cannot produce this observation in a request/response pair does not have a finding yet.

*Disproof:* This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (subdomain_takeover.fp_rule.cname_flattening_makes_the_resolved_ip_normal_not_takeover_evidence) states the full boundary.

**Subdomain takeover via dangling CNAME is proved by a test request whose response matches the provider unclaimed fingerprint for a deleted external resource.**

Test procedure: enumerate subdomains, resolve each for a CNAME, then replay a probe request to the candidate subdomain and compare its response body against the provider fingerprint database. The test proves dangling CNAME takeover only when the response matches the known unclaimed-resource string for a deleted third-party resource while a control subdomain returns normal content. Record the CNAME target, the fingerprint string, and both responses. This test uses request, response, header, parameter, payload, endpoint, probe, compare, and baseline.

*Disproof:* Refuted when the probe response returns normal site content or a generic 404 that matches no provider fingerprint, or the CNAME target resolves to a live claimed resource: no unclaimed fingerprint means no dangling takeover.

**A dangling DNS target is proved by a DNS test that resolves the subdomain CNAME to an external resource that no longer exists or has been deprovisioned.**

Test procedure: resolve the candidate subdomain for CNAME, NS, and MX records, then compare the target against the organization inventory baseline. The test proves a dangling DNS record when the target is an external resource that no longer exists and the underlying resource is unclaimed. Replay the resolution against a known-good subdomain as the baseline to rule out resolver error. This test uses request, response, header, parameter, payload, endpoint, probe, compare, baseline, and verify.

*Disproof:* Refuted when the CNAME target resolves to a live resource controlled by the organization, or the target still exists and is claimed: a resolving claimed target is not dangling.

## Impact

**A dangling NS delegation is categorically worse than a dangling CNAME because the transitive trust built into DNS makes every domain that directly or indirectly depends on that record vulnerable, not only the subdomain that owns it.**

The impact ceiling of a dangling record is set by record type, and the published research separates the cases explicitly. A CNAME record specifies the canonical name of an alias domain, so hijacking it affects the alias alone. An NS record instead delegates an authoritative name server, and when the delegation is dangling the damage inherits from DNS design rather than from application logic: the transitive trust that is built into DNS could make all domains that directly or indirectly depend on the dangling NS record vulnerable, because a domain usually has multiple NS records. The Detectify framing agrees on the ceiling, noting that an attacker taking control of one of many name server delegations for the root apex zone can push severity beyond the most critical injection bug. The practical consequence for triage is that a dangling NS cannot be dispositioned by asking which host it exposes, only by asking how many zones delegate through it.

*Disproof:* Refuted when the delegated name server still resolves to infrastructure the organisation controls and has not been released, or when the affected zone delegates exclusively through records that remain bound, leaving no dangling path to the apex.

**A taken-over subdomain is dangerous beyond content control because the attacker's service can inherit the domain owner's wildcard SSL, making phishing on the subdomain TLS-trusted and unknown to the owner.**

A taken-over subdomain is dangerous beyond content control because the attacker's service can inherit the domain owner's wildcard SSL, making phishing on the subdomain TLS-trusted and unknown to the owner.

HackTricks reference: sub or top level domain takeover (https://kathan19.gitbook.io/howtohunt/subdomain-takeover/sub_or_top_level_domain_takeover.md)

*Disproof:* The service provider issues no certificate covering the hostname to its new registrant, so the attacker's service cannot present the owner's wildcard certificate.

**A taken-over subdomain is dangerous beyond content control because the attacker's service can inherit the domain owner's wildcard SSL, making phishing on the subdomain TLS-trusted and unknown to the owner.**

A taken-over subdomain is dangerous beyond content control because the attacker's service can inherit the domain owner's wildcard SSL, making phishing on the subdomain TLS-trusted and unknown to the owner.

HackTricks reference: sub or top level domain takeover (https://kathan19.gitbook.io/howtohunt/subdomain-takeover/sub_or_top_level_domain_takeover.md)

*Disproof:* The service provider issues no certificate covering the hostname to its new registrant, so the attacker's service cannot present the owner's wildcard certificate.

## Related Bug Classes

Not yet researched.

## References

- **blog.qualys.com** (research)
  - <https://blog.qualys.com/product-tech/2024/01/11/totalcloud-insights-crafting-effective-indicators-of-compromise-iocs-for-sub-domain-takeover-risk-detection>
- **cheatsheetseries.owasp.org** (cheatsheet)
  - <https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html>
- **detectify.com** (research)
  - <https://detectify.com/solutions/prevent-subdomain-takeover>
  - <https://www.detectify.com/solutions/prevent-subdomain-takeover>
- **developers.cloudflare.com** (writeup)
  - <https://developers.cloudflare.com/dns/cname-flattening/>
  - <https://developers.cloudflare.com/dns/zone-setups/>
- **docs.projectdiscovery.io** (docs)
  - <https://docs.projectdiscovery.io/opensource/subfinder/>
- **domainscan.in** (research)
  - <https://domainscan.in/learning/what-is-subdomain-takeover>
- **firebase.google.com** (writeup)
  - <https://firebase.google.com/docs/hosting/full-config>
- **guard.io** (research)
  - <https://guard.io/labs/subdomailing-thousands-of-hijacked-major-brand-subdomains-found-bombarding-users-with-millions>
- **httpwg.org** (standard)
  - <https://httpwg.org/specs/rfc6265.html>
- **itrpoka.com** (blog)
  - <https://itrpoka.com/blog/subdomain-takeover/>
- **kathan19.gitbook.io** (reference)
  - <https://kathan19.gitbook.io/howtohunt/subdomain-takeover/easy_methods.md>
  - <https://kathan19.gitbook.io/howtohunt/subdomain-takeover/sub_or_top_level_domain_takeover.md>
  - <https://kathan19.gitbook.io/howtohunt/subdomain-takeover/subdomain_takeover.md>
- **labs.watchtowr.com** (research)
  - <https://labs.watchtowr.com/the-perils-of-expired-domains-were-reading-your-email/>
- **learn.microsoft.com** (docs)
  - <https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover>
- **netlify.com** (docs)
  - <https://www.netlify.com/docs/domains/custom-domains/>
- **pentest-tools.com** (writeup)
  - <https://pentest-tools.com/network-vulnerability-scanning/subdomain-takeover>
- **raw.githubusercontent.com** (research)
  - <https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/README.md>
  - <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
- **redsift.com** (research)
  - <https://redsift.com/guides/subdomailing-guide>
- **unit42.paloaltonetworks.com** (research)
  - <https://unit42.paloaltonetworks.com/dangling-domains/>
- **wstg.owasp.org** (cheatsheet)
  - <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management/10-Subdomain_Takeover/>
- **www.doppel.com** (research)
  - <https://www.doppel.com/doppel-pedia/what-subdomain-takeover>
- **www.sentinelone.com** (research)
  - <https://www.sentinelone.com/blog/re-assessing-risk-subdomain-takeovers-as-supply-chain-attacks/>
- **www.vulnsy.com** (research)
  - <https://www.vulnsy.com/cheat-sheets/subdomain-takeover>

Every item above is gated on >= 2 distinct publisher hosts (`wks/quality.py`, rule R1). Publisher diversity, not citation count, is what makes these corroborated.
