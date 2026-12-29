# Methodology — Subdomain Takeover

> Derived from 45 verified items. Regenerate with `python -m wks.methodgen --class subdomain_takeover --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** A DNS record still points at a de-provisioned service that anyone can now claim.

**References.** CWE-404 · A10:2021

## 1. Preconditions

_Nothing below is reachable until these hold. Confirm each against the target before spending time on the technique._

**A subdomain becomes attacker-controllable when a cancelled third-party service leaves its CNAME behind in the DNS zone, so the dangling record rather than the provider account is what has to be removed.**

A subdomain becomes attacker-controllable when a cancelled third-party service leaves its CNAME behind in the DNS zone, so the dangling record rather than the provider account is what has to be removed.

HackTricks reference: subdomain takeover (https://kathan19.gitbook.io/howtohunt/subdomain-takeover/subdomain_takeover.md)

- *Disproof:* The CNAME is deleted from the zone file, or the hostname no longer resolves to the abandoned third-party service.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html); [kathan19.gitbook.io](https://kathan19.gitbook.io/howtohunt/subdomain-takeover/subdomain_takeover.md); [learn.microsoft.com](https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover)

## 2. Reconnaissance signals

_What to look for while mapping the surface, and where each signal tells you the rest of the procedure is worth running._

**A dangling CNAME candidate is signalled by the hostname answering with a 404 not found error from the third-party destination it is attached to.**

A dangling CNAME candidate is signalled by the hostname answering with a 404 not found error from the third-party destination it is attached to.

HackTricks reference: sub or top level domain takeover (https://kathan19.gitbook.io/howtohunt/subdomain-takeover/sub_or_top_level_domain_takeover.md)

- *Disproof:* The hostname returns a live response from the provider or a different error entirely, so the 404 is not the third-party service's dangling-target response.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html); [raw.githubusercontent.com](https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/README.md)

## 3. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**When an MX record points at a mail-server hostname that has expired and become registrable, an outsider can claim that hostname and silently receive mail for the affected domain or subdomain.**

The hunter gets a concrete passive check: resolve every MX target across the domain and subdomain estate, then test which of those targets are themselves available for registration. The exposure lives below the apex domain, where most subdomain-hunting effort stops, and a registration attempt is a far cheaper test than the credential-phishing outcome it enables. The claim is falsified by an estate in which every MX target resolves to an actively controlled, registered host with no expiry available in the registration record.

- *Disproof:* A DNS estate in which every MX target hostname resolves to an actively controlled, registered host with no expiry in the registration record would refute the claim.
- *Evidence:* high_confidence — [detectify.com](https://www.detectify.com/solutions/prevent-subdomain-takeover); [labs.watchtowr.com](https://labs.watchtowr.com/the-perils-of-expired-domains-were-reading-your-email/)

**A subdomain takeover is established when a hostname's CNAME still points at a third-party PaaS domain that no longer serves, letting the tester register that third-party hostname and take control of the subdomain.**

A subdomain takeover is established when a hostname's CNAME still points at a third-party PaaS domain that no longer serves, letting the tester register that third-party hostname and take control of the subdomain.

HackTricks reference: easy methods (https://kathan19.gitbook.io/howtohunt/subdomain-takeover/easy_methods.md)

- *Disproof:* The CNAME target still serves content or returns a provider-owned response other than a dangling 404, meaning the subscription is active and the hostname is unclaimable.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html); [kathan19.gitbook.io](https://kathan19.gitbook.io/howtohunt/subdomain-takeover/easy_methods.md); [learn.microsoft.com](https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover)

**Deleted S3 buckets referenced only inside JS bundles, npm packages or CI logs (no DNS record at all) were re-registered (Oct 2024-Jan 2025: ~150 buckets, 8M+ requests for container images, CloudFormation templates), serving malicious JS into build pipelines. Distinct from dangling-CNAME.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: ST-2 Supply-chain S3 re-registration in npm/CI artefacts (2024-2025)

- *Disproof:* ** The hard-coded bucket URL resolves to a victim-controlled / non-re-registrable bucket, or the artefact pins by hash/digest and the re-registered content is never executed in the build.
- *Evidence:* high_confidence — [www.sentinelone.com](https://www.sentinelone.com/blog/re-assessing-risk-subdomain-takeovers-as-supply-chain-attacks/); [www.vulnsy.com](https://www.vulnsy.com/cheat-sheets/subdomain-takeover)

**Systematic, internet-scale harvesting of dangling CNAMEs via Certificate Transparency logs (Hazy Hawk, Apr 2025; DangleGeddon mid-2024-early 2025, 8M+ probes, ~1.1M CNAMEs in dangling/takeover-adjacent state) targeting government/university/Fortune 500, routing to scams/malware via traffic-distribution systems.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: ST-3 Scaled dangling-CNAME harvesting — Hazy Hawk / DangleGeddon (2025)

- *Disproof:* ** The CNAME target is claimed/live, the provider requires TXT ownership verification in the victim zone, or re-registration is blocked — no attacker content is served on the victim hostname.
- *Evidence:* high_confidence — [domainscan.in](https://domainscan.in/learning/what-is-subdomain-takeover); [www.doppel.com](https://www.doppel.com/doppel-pedia/what-subdomain-takeover)

**Re-registering an expired domain still listed in a victim's SPF `include:` (or a branded domain under a dangling CNAME) lets the attacker send mail *as the apex domain* passing SPF/DKIM/DMARC — 8,000+ domains, 13,000 subdomains, ~5M emails/day (Guardio, since 2022). DIGEST covers MX expiry but not SPF-include resurrection.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: ST-1 Subdomailing / SPF-takeover (2024)

- *Disproof:* ** The SPF include is removed / the domain is registered and controlled by the victim, or a test message from the re-registered domain fails SPF/DKIM/DMARC alignment.
- *Evidence:* supported — [guard.io](https://guard.io/labs/subdomailing-thousands-of-hijacked-major-brand-subdomains-found-bombarding-users-with-millions); [redsift.com](https://redsift.com/guides/subdomailing-guide)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [cloud.projectdiscovery.io](https://cloud.projectdiscovery.io/); [github.com](https://github.com/six2dez/reconftw)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/haccer/subjack); [hackerone.com](https://hackerone.com/reports?querystring=Azure%20subdomain%20takeover); [learn.microsoft.com](https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [cisa.gov](https://www.cisa.gov/sites/default/files/publications/subdomain-takeover_508.pdf); [docs.aws.amazon.com](https://docs.aws.amazon.com/AmazonS3/latest/userguide/WebsiteHosting.html); [github.com](https://github.com/haccer/subjack)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [blog.detectify.com](https://blog.detectify.com/2021/03/15/s3-bucket-takeover/); [docs.aws.amazon.com](https://docs.aws.amazon.com/AmazonS3/latest/userguide/WebsiteHosting.html); [github.com](https://github.com/haccer/subjack)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [blog.detectify.com](https://blog.detectify.com/2021/05/15/azure-storage-takeover/); [github.com](https://github.com/haccer/subjack); [learn.microsoft.com](https://learn.microsoft.com/en-us/azure/storage/blobs/storage-blob-static-website)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [blog.detectify.com](https://blog.detectify.com/2023/08/15/cloudflare-pages-takeover/); [developers.cloudflare.com](https://developers.cloudflare.com/pages/platform/custom-domains/); [github.com](https://github.com/haccer/subjack)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [aws.amazon.com](https://aws.amazon.com/blogs/security/how-to-prevent-subdomain-takeover/); [docs.aws.amazon.com](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/CNAMEs.html); [github.com](https://github.com/haccer/subjack)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [docs.fastly.com](https://docs.fastly.com/en/guides/configuring-cname-records); [github.com](https://github.com/haccer/subjack); [hackerone.com](https://hackerone.com/reports?querystring=Fastly%20takeover)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [firebase.google.com](https://firebase.google.com/docs/hosting/custom-domain); [github.com](https://github.com/haccer/subjack); [hackerone.com](https://hackerone.com/reports?querystring=Firebase%20takeover)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [docs.github.com](https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site); [github.com](https://github.com/haccer/subjack); [hackerone.com](https://hackerone.com/reports?querystring=GitHub%20Pages%20takeover)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [blog.detectify.com](https://blog.detectify.com/2020/09/15/github-pages-takeover/); [docs.github.com](https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site); [github.com](https://github.com/haccer/subjack)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [devcenter.heroku.com](https://devcenter.heroku.com/articles/custom-domains); [github.com](https://github.com/haccer/subjack); [hackerone.com](https://hackerone.com/reports?querystring=Heroku%20takeover)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [blog.detectify.com](https://blog.detectify.com/2020/10/15/heroku-takeover/); [devcenter.heroku.com](https://devcenter.heroku.com/articles/custom-domains); [github.com](https://github.com/haccer/subjack)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [blog.talosintelligence.com](https://blog.talosintelligence.com/2019/04/seaturtle.html); [cisa.gov](https://www.cisa.gov/sites/default/files/publications/dns-hijacking_508.pdf); [github.com](https://github.com/EdOverflow/can-i-take-over-xyz)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/haccer/subjack); [hackerone.com](https://hackerone.com/reports?querystring=Shopify%20takeover); [help.shopify.com](https://help.shopify.com/en/manual/domains/add-a-domain/connect-domain)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [certificate-transparency.org](https://www.certificate-transparency.org/); [github.com](https://github.com/lukasjanoska/subzy); [hstspreload.org](https://hstspreload.org/)

## 4. Validation

_How to prove the finding rather than infer it. A technique that cannot be validated must not be reported._

**Subdomain takeover validates only when the unclaimed external resource is confirmed claimable on the provider platform without actually registering it.**

Validation procedure: after the fingerprint match, verify against the provider platform that the hostname is unclaimed and the resource name is available to a new account, comparing the candidate against a known-claimed hostname baseline. The validation confirms takeover only when claimability is shown by the provider response and account flow, not assumed from the fingerprint alone. Record the provider, the unclaimed response, and the claim-check evidence. This validation uses request, response, header, parameter, endpoint, probe, compare, baseline, and verify.

- *Disproof:* Refuted when the provider shows the resource as claimed or the name as unavailable to new accounts, even though the not-found page still renders: an unclaimable resource is a misconfiguration, not a takeover validation.
- *Evidence:* high_confidence — [itrpoka.com](https://itrpoka.com/blog/subdomain-takeover/); [wstg.owasp.org](https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management/10-Subdomain_Takeover/)

**A subdomain takeover validation is confirmed only when the dangling record type is identified, because CNAME, NS, MX, and A records grant different control and must be triaged separately.**

Validation procedure: resolve the candidate for all record types, compare each against the decommission inventory baseline, and classify the finding by record type. The validation confirms impact only when the type is named: a dangling NS delegation handing over a whole zone outranks a single dangling CNAME hostname. Replay the type check for every candidate rather than assuming CNAME. This validation uses request, response, header, parameter, endpoint, probe, compare, baseline, and verify.

- *Disproof:* Refuted when no dangling record of any type is found on resolution, or the record resolves to a claimed target: without a dangling record of a named type there is no takeover to validate.
- *Evidence:* high_confidence — [pentest-tools.com](https://pentest-tools.com/network-vulnerability-scanning/subdomain-takeover); [wstg.owasp.org](https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management/10-Subdomain_Takeover/)

**A subdomain takeover is proved by serving attacker-controlled content on the victim's own hostname, which requires two observations: a claimable resource identified on the provider, and that resource's content appearing when the victim hostname is requested.**

Mechanism: A subdomain takeover is proved by serving attacker-controlled content on the victim's own hostname, which requires two observations: a claimable resource identified on the provider, and that resource's content appearing when the victim hostname is requested. How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The claim is false where the provider shows a generic "site not found" or parking/interstitial page for unclaimed resources — that response is provider-controlled, not attacker content, so it demonstrates the dangling record but not the ability to serve content, and the item must be reported at the lower severity or held until content control is shown.

- *Disproof:* The claim is false where the provider shows a generic "site not found" or parking/interstitial page for unclaimed resources — that response is provider-controlled, not attacker content, so it demonstrates the dangling record but not the ability to serve content, and the item must be reported at the lower severity or held until content control is shown.
- *Evidence:* high_confidence — [detectify.com](https://www.detectify.com/solutions/prevent-subdomain-takeover); [developers.cloudflare.com](https://developers.cloudflare.com/dns/zone-setups/)

## 5. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**A CNAME pointing at a third-party service hostname is not a takeover finding until the tester has proven that service instance can actually be registered or claimed; a dangling-looking record to a provider that namespaces per customer with a random or account-bound token does not hand the name to whoever requests it.**

Mechanism: A CNAME pointing at a third-party service hostname is not a takeover finding until the tester has proven that service instance can actually be registered or claimed; a dangling-looking record to a provider that namespaces per customer with a random or account-bound token does not hand the name to whoever requests it. How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The rule is wrong when the specific provider and resource type are confirmed claimable — an unclaimed bucket or app name that resolves to the provider's generic hosting endpoint — because the takeover then depends only on registering that resource, not on any token; the fingerprint must be re-checked against the provider's current signup rules rather than assumed.

- *Disproof:* The rule is wrong when the specific provider and resource type are confirmed claimable — an unclaimed bucket or app name that resolves to the provider's generic hosting endpoint — because the takeover then depends only on registering that resource, not on any token; the fingerprint must be re-checked against the provider's current signup rules rather than assumed.
- *Evidence:* high_confidence — [developers.cloudflare.com](https://developers.cloudflare.com/dns/cname-flattening/); [unit42.paloaltonetworks.com](https://unit42.paloaltonetworks.com/dangling-domains/)

**Reject a subdomain_takeover finding until it is distinguished from the adjacent behaviour this class also covers. "A DNS record left pointing at a de-provisioned third-party service lets an attacker serve content on a host inside the target's own domain, which converts into session theft whenever the session cookie's Domain attribute covers that..." and "A dangling NS delegation is categorically worse than a dangling CNAME because the transitive trust built into DNS makes every domain that directly or indirectly depends on that record vulnerable, not only the subdomain that owns it." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: A DNS record left pointing at a de-provisioned third-party service lets an attacker serve content on a host inside the target's own domain, which converts into session theft whenever the session cookie's Domain attribute covers that...

Adjacent behaviour that produces the same observable result: A dangling NS delegation is categorically worse than a dangling CNAME because the transitive trust built into DNS makes every domain that directly or indirectly depends on that record vulnerable, not only the subdomain that owns it.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

- *Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A dangling NS delegation is categorically worse than a dangling CNAME " is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
- *Evidence:* high_confidence — [blog.qualys.com](https://blog.qualys.com/product-tech/2024/01/11/totalcloud-insights-crafting-effective-indicators-of-compromise-iocs-for-sub-domain-takeover-risk-detection); [detectify.com](https://detectify.com/solutions/prevent-subdomain-takeover)

**Resolving the victim hostname to a generic provider IP is not by itself a takeover: CNAME flattening intentionally resolves the chain to a final IP address instead of returning the CNAME record, so an IP-only view of the resolution hides the very record that would identify the claimable target.**

Mechanism: Resolving the victim hostname to a generic provider IP is not by itself a takeover: CNAME flattening intentionally resolves the chain to a final IP address instead of returning the CNAME record, so an IP-only view of the resolution hides the very record that would identify the claimable target. How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The rule is wrong when the flattening provider's own IP is what serves the unclaimed-resource page for the victim's hostname — in that case the flattened resolution did remove the record-level evidence while the takeover remains real, and the finding must rest on the content-served observation rather than the DNS record.

- *Disproof:* The rule is wrong when the flattening provider's own IP is what serves the unclaimed-resource page for the victim's hostname — in that case the flattened resolution did remove the record-level evidence while the takeover remains real, and the finding must rest on the content-served observation rather than the DNS record.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html); [developers.cloudflare.com](https://developers.cloudflare.com/dns/cname-flattening/)

**A hostname returned by passive subdomain enumeration is a lead, not a subdomain takeover; do not file it unless the dangling DNS record resolves to a provider whose own resource is confirmed unclaimed, because a passive record frequently points at a shared, still-registered SaaS tenant that resolves and serves normally.**

The observable that triggers this false positive is a hostname appearing in passive subdomain enumeration output and filed as a subdomain takeover. Passive enumeration collects records from third-party datasets, and a CNAME in such a dataset frequently points at a shared SaaS tenant that is still registered and serving normally - the record is real but the resource behind it belongs to someone. Takeover requires a provider-side unclaimed resource, and that is the only observation that proves a third party could actually register it. This rule therefore filters the passive-list membership and holds the report to the provider's unclaimed-resource response plus a resource identifier the assessor can register, which is the difference between a lead and a demonstrated claimable subdomain.

- *Disproof:* The CNAME target's provider returns an explicit unclaimed or no-such-site error for the resource, and the resource identifier in the DNS record can be registered by the assessor - which is the actual proof that a third party could take it over.
- *Evidence:* high_confidence — [docs.projectdiscovery.io](https://docs.projectdiscovery.io/opensource/subfinder/); [netlify.com](https://www.netlify.com/docs/domains/custom-domains/)

## 6. Known bypasses

_Filters and controls that have defeated the techniques above. Treat these as the reason a naive test fails, not as proof of safety._

**A Pages-platform bypass recreates a deleted project with the matching name to reclaim a dangling CNAME on Vercel, Netlify, Cloudflare Pages, or Heroku.**

Bypass procedure: when a dangling CNAME points at a deleted cloud project, replay a probe request to the subdomain and compare the provider not-found response against the claim rules for that platform baseline. The bypass succeeds when creating a new project with the matching name rebinds the hostname, turning the dangling custom domain into attacker-controlled content. Record which platform and which naming rule apply, because protections differ per provider. This bypass uses request, response, header, parameter, payload, endpoint, probe, compare, and baseline.

- *Disproof:* Refuted when the provider requires ownership verification that the attacker cannot pass, or recreated projects do not rebind the hostname: no reclaim path means no bypass for that platform.
- *Evidence:* high_confidence — [itrpoka.com](https://itrpoka.com/blog/subdomain-takeover/); [wstg.owasp.org](https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management/10-Subdomain_Takeover/)

**On a partial CNAME setup the proxying provider only fronts the subdomains explicitly delegated to it, so the tester must not assume the whole zone is under that provider's control — a subdomain outside the delegated set has different takeover prerequisites and different record expectations.**

Mechanism: On a partial CNAME setup the proxying provider only fronts the subdomains explicitly delegated to it, so the tester must not assume the whole zone is under that provider's control — a subdomain outside the delegated set has different takeover prerequisites and different record expectations. How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The rule is false when the zone uses the primary (full) setup with all records managed by the proxying provider, in which case every subdomain is on the same footing and the partial-setup distinction carries no security consequence for the specific name being tested.

- *Disproof:* The rule is false when the zone uses the primary (full) setup with all records managed by the proxying provider, in which case every subdomain is on the same footing and the partial-setup distinction carries no security consequence for the specific name being tested.
- *Evidence:* high_confidence — [developers.cloudflare.com](https://developers.cloudflare.com/dns/cname-flattening/); [firebase.google.com](https://firebase.google.com/docs/hosting/full-config)

## 7. Chaining

_How this class escalates when combined with others. Each step is anchored to a promoted item._

**A subdomain_takeover on a sibling host chains into session theft when the session cookie's Domain attribute covers the taken-over subdomain.**

Step: confirm the takeover by resolving the dangling CNAME to a third-party service whose bucket or site is claimable in an attacker account, then compare the session cookie's Domain attribute against the taken-over host. That subdomain_takeover chains into session compromise because the Domain attribute specifies those hosts to which the cookie will be sent, so a cookie scoped to the parent domain is attached to requests for the attacker-controlled subdomain and a script there reads it. The precondition is that the cookie was issued with a Domain attribute at all; when the server omits it, the cookie returns only to the origin server and the chain breaks.

- *Disproof:* If the session cookie is issued without a Domain attribute, or its scope excludes the claimable subdomain, the attacker-controlled host receives no ambient credential and no session is stolen through this path.
- *Evidence:* high_confidence — [blog.qualys.com](https://blog.qualys.com/product-tech/2024/01/11/totalcloud-insights-crafting-effective-indicators-of-compromise-iocs-for-sub-domain-takeover-risk-detection); [httpwg.org](https://httpwg.org/specs/rfc6265.html)

**A DNS record left pointing at a de-provisioned third-party service lets an attacker serve content on a host inside the target's own domain, which converts into session theft whenever the session cookie's Domain attribute covers that sibling host.**

Two published facts compose into the chain. First, a dangling record is exploitable because the record still exists after the service behind it is gone, and attackers abuse the trust of the still-registered owner name rather than of the expired domain. Second, the impact of a takeover is contextual and only becomes severe when it compromises other systems or yields direct access to user data such as cookies. Taken together: the DNS half produces an attacker-controlled origin that passes same-site visual inspection, and the cookie Domain attribute half supplies the actual credential. The end state is an authenticated session replayed by the attacker against the real application, which is why a dangling record in a low-signal inventory can outrank a misconfigured host in risk.

- *Disproof:* Refuted when the affected host sits outside every session cookie's Domain attribute, or when the application binds its session to a host-only cookie; the DNS half alone is then cosmetic phishing and not session theft.
- *Evidence:* high_confidence — [detectify.com](https://detectify.com/solutions/prevent-subdomain-takeover); [unit42.paloaltonetworks.com](https://unit42.paloaltonetworks.com/dangling-domains/)

## 8. Impact

_What is actually demonstrable, and what to stop claiming._

**A dangling NS delegation is categorically worse than a dangling CNAME because the transitive trust built into DNS makes every domain that directly or indirectly depends on that record vulnerable, not only the subdomain that owns it.**

The impact ceiling of a dangling record is set by record type, and the published research separates the cases explicitly. A CNAME record specifies the canonical name of an alias domain, so hijacking it affects the alias alone. An NS record instead delegates an authoritative name server, and when the delegation is dangling the damage inherits from DNS design rather than from application logic: the transitive trust that is built into DNS could make all domains that directly or indirectly depend on the dangling NS record vulnerable, because a domain usually has multiple NS records. The Detectify framing agrees on the ceiling, noting that an attacker taking control of one of many name server delegations for the root apex zone can push severity beyond the most critical injection bug. The practical consequence for triage is that a dangling NS cannot be dispositioned by asking which host it exposes, only by asking how many zones delegate through it.

- *Disproof:* Refuted when the delegated name server still resolves to infrastructure the organisation controls and has not been released, or when the affected zone delegates exclusively through records that remain bound, leaving no dangling path to the apex.
- *Evidence:* high_confidence — [detectify.com](https://detectify.com/solutions/prevent-subdomain-takeover); [unit42.paloaltonetworks.com](https://unit42.paloaltonetworks.com/dangling-domains/)

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
