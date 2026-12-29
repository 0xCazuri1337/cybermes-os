<!-- GENERATED from db/wks.db — do not edit -->
# Subdomain Takeover

> surface: `infra` · CWE: 404 · OWASP: A10:2021
> maturity: **mature** — 67 items, 45 supported, 9 FP rules, 1 chains

A DNS record still points at a de-provisioned service that anyone can now claim.

**Aliases:** subdomain takeover, dangling dns, dangling cname

## Prerequisite

- **A subdomain becomes attacker-controllable when a cancelled third-party service leaves its CNAME behind in the DNS zone, so the dangling record rather than the provider account is what has to be removed.**  
  `high_confidence` · score 0.8 · disproved by: The CNAME is deleted from the zone file, or the hostname no longer resolves to the abandoned third-party service.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html> · <https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover> · <https://kathan19.gitbook.io/howtohunt/subdomain-takeover/subdomain_takeover.md>

## Signal

- **A dangling CNAME candidate is signalled by the hostname answering with a 404 not found error from the third-party destination it is attached to.**  
  `high_confidence` · score 0.808 · disproved by: The hostname returns a live response from the provider or a different error entirely, so the 404 is not the third-party service's dangling-target response.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html> · <https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/README.md>

## Technique

- **When an MX record points at a mail-server hostname that has expired and become registrable, an outsider can claim that hostname and silently receive mail for the affected domain or subdomain.**  
  `high_confidence` · score 0.844 · disproved by: A DNS estate in which every MX target hostname resolves to an actively controlled, registered host with no expiry in the registration record would refute the claim.
  sources: <https://labs.watchtowr.com/the-perils-of-expired-domains-were-reading-your-email/> · <https://www.detectify.com/solutions/prevent-subdomain-takeover>
- **A subdomain takeover is established when a hostname's CNAME still points at a third-party PaaS domain that no longer serves, letting the tester register that third-party hostname and take control of the subdomain.**  
  `high_confidence` · score 0.8 · disproved by: The CNAME target still serves content or returns a provider-owned response other than a dangling 404, meaning the subscription is active and the hostname is unclaimable.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html> · <https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover> · <https://kathan19.gitbook.io/howtohunt/subdomain-takeover/easy_methods.md>
- **Deleted S3 buckets referenced only inside JS bundles, npm packages or CI logs (no DNS record at all) were re-registered (Oct 2024-Jan 2025: ~150 buckets, 8M+ requests for container images, CloudFormation templates), serving malicious JS into build pipelines. Distinct from dangling-CNAME.**  
  `high_confidence` · score 0.74 · disproved by: ** The hard-coded bucket URL resolves to a victim-controlled / non-re-registrable bucket, or the artefact pins by hash/digest and the re-registered content is never executed in the build.
  sources: <https://www.sentinelone.com/blog/re-assessing-risk-subdomain-takeovers-as-supply-chain-attacks/> · <https://www.vulnsy.com/cheat-sheets/subdomain-takeover>
- **Systematic, internet-scale harvesting of dangling CNAMEs via Certificate Transparency logs (Hazy Hawk, Apr 2025; DangleGeddon mid-2024-early 2025, 8M+ probes, ~1.1M CNAMEs in dangling/takeover-adjacent state) targeting government/university/Fortune 500, routing to scams/malware via traffic-distribution systems.**  
  `high_confidence` · score 0.74 · disproved by: ** The CNAME target is claimed/live, the provider requires TXT ownership verification in the victim zone, or re-registration is blocked — no attacker content is served on the victim hostname.
  sources: <https://domainscan.in/learning/what-is-subdomain-takeover> · <https://www.doppel.com/doppel-pedia/what-subdomain-takeover>
- **Re-registering an expired domain still listed in a victim's SPF `include:` (or a branded domain under a dangling CNAME) lets the attacker send mail *as the apex domain* passing SPF/DKIM/DMARC — 8,000+ domains, 13,000 subdomains, ~5M emails/day (Guardio, since 2022). DIGEST covers MX expiry but not SPF-include resurrection.**  
  `supported` · score 0.7125 · disproved by: ** The SPF include is removed / the domain is registered and controlled by the victim, or a test message from the re-registered domain fails SPF/DKIM/DMARC alignment.
  sources: <https://guard.io/labs/subdomailing-thousands-of-hijacked-major-brand-subdomains-found-bombarding-users-with-millions> · <https://redsift.com/guides/subdomailing-guide>
- **: **  
  `supported` · score 0.6415
  sources: <https://github.com/six2dez/reconftw> · <https://cloud.projectdiscovery.io/> · <https://github.com/lukasjanoska/subzy> · <https://github.com/projectdiscovery/nuclei> · <https://github.com/projectdiscovery/nuclei-templates/tree/main/http/takeovers>
- **: **  
  `supported` · score 0.6415
  sources: <https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover> · <https://github.com/haccer/subjack> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/azure.yaml> · <https://hackerone.com/reports?querystring=Azure%20subdomain%20takeover> · <https://learn.microsoft.com/en-us/azure/storage/blobs/storage-blob-static-website>
- **: **  
  `supported` · score 0.6165
  sources: <https://docs.aws.amazon.com/AmazonS3/latest/userguide/WebsiteHosting.html> · <https://github.com/haccer/subjack> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/aws-s3.yaml> · <https://hackerone.com/hacktivity?querystring=S3%20takeover> · <https://www.cisa.gov/sites/default/files/publications/subdomain-takeover_508.pdf>
- **: **  
  `supported` · score 0.6165
  sources: <https://blog.detectify.com/2021/03/15/s3-bucket-takeover/> · <https://docs.aws.amazon.com/AmazonS3/latest/userguide/WebsiteHosting.html> · <https://github.com/haccer/subjack> · <https://github.com/lukasjanoska/subzy> · <https://github.com/m4ll0k/takeover>
- **: **  
  `supported` · score 0.6165
  sources: <https://blog.detectify.com/2021/05/15/azure-storage-takeover/> · <https://github.com/haccer/subjack> · <https://github.com/lukasjanoska/subzy> · <https://learn.microsoft.com/en-us/azure/storage/blobs/storage-blob-static-website> · <https://learn.microsoft.com/en-us/azure/storage/common/storage-account-naming-rules>
- **: **  
  `supported` · score 0.6165
  sources: <https://blog.detectify.com/2023/08/15/cloudflare-pages-takeover/> · <https://developers.cloudflare.com/pages/platform/custom-domains/> · <https://developers.cloudflare.com/workers/platform/routes/> · <https://github.com/haccer/subjack> · <https://github.com/lukasjanoska/subzy>
- **: **  
  `supported` · score 0.6165
  sources: <https://aws.amazon.com/blogs/security/how-to-prevent-subdomain-takeover/> · <https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/CNAMEs.html> · <https://github.com/EdOverflow/can-i-take-over-xyz> · <https://github.com/haccer/subjack> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/cloudfront.yaml>
- **: **  
  `supported` · score 0.6165
  sources: <https://docs.fastly.com/en/guides/configuring-cname-records> · <https://github.com/EdOverflow/can-i-take-over-xyz> · <https://github.com/haccer/subjack> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/fastly.yaml> · <https://hackerone.com/reports?querystring=Fastly%20takeover>
- **: **  
  `supported` · score 0.6165
  sources: <https://firebase.google.com/docs/hosting/custom-domain> · <https://github.com/EdOverflow/can-i-take-over-xyz> · <https://github.com/haccer/subjack> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/firebase.yaml> · <https://hackerone.com/reports?querystring=Firebase%20takeover>
- **: **  
  `supported` · score 0.6165
  sources: <https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site> · <https://github.com/EdOverflow/can-i-take-over-xyz> · <https://github.com/haccer/subjack> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/github.yaml> · <https://hackerone.com/reports?querystring=GitHub%20Pages%20takeover>
- **: **  
  `supported` · score 0.6165
  sources: <https://blog.detectify.com/2020/09/15/github-pages-takeover/> · <https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site> · <https://docs.github.com/en/pages/getting-started-with-github-pages/about-github-pages#custom-domains> · <https://github.com/haccer/subjack> · <https://github.com/lukasjanoska/subzy>
- **: **  
  `supported` · score 0.6165
  sources: <https://devcenter.heroku.com/articles/custom-domains> · <https://github.com/EdOverflow/can-i-take-over-xyz> · <https://github.com/haccer/subjack> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/heroku.yaml> · <https://hackerone.com/reports?querystring=Heroku%20takeover>
- **: **  
  `supported` · score 0.6165
  sources: <https://blog.detectify.com/2020/10/15/heroku-takeover/> · <https://devcenter.heroku.com/articles/app-security#custom-domains> · <https://devcenter.heroku.com/articles/custom-domains> · <https://github.com/haccer/subjack> · <https://github.com/lukasjanoska/subzy>
- **: **  
  `supported` · score 0.6165
  sources: <https://blog.talosintelligence.com/2019/04/seaturtle.html> · <https://github.com/EdOverflow/can-i-take-over-xyz> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/dns/takeover.yaml> · <https://www.cisa.gov/sites/default/files/publications/dns-hijacking_508.pdf> · <https://www.icann.org/resources/pages/dnssec-what-is-it-why-important-2019-03-05-en>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/EdOverflow/can-i-take-over-xyz> · <https://github.com/haccer/subjack> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/shopify.yaml> · <https://hackerone.com/reports?querystring=Shopify%20takeover> · <https://help.shopify.com/en/manual/domains/add-a-domain/connect-domain>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/lukasjanoska/subzy> · <https://github.com/projectdiscovery/nuclei-templates> · <https://hstspreload.org/> · <https://letsencrypt.org/docs/challenge-types/> · <https://www.certificate-transparency.org/>

## Test

- **Subdomain takeover via dangling CNAME is proved by a test request whose response matches the provider unclaimed fingerprint for a deleted external resource.**  
  `high_confidence` · score 0.954 · disproved by: Refuted when the probe response returns normal site content or a generic 404 that matches no provider fingerprint, or the CNAME target resolves to a live claimed resource: no unclaimed fingerprint means no dangling takeover.
  sources: <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management/10-Subdomain_Takeover/> · <https://pentest-tools.com/network-vulnerability-scanning/subdomain-takeover>
- **A dangling DNS target is proved by a DNS test that resolves the subdomain CNAME to an external resource that no longer exists or has been deprovisioned.**  
  `high_confidence` · score 0.93 · disproved by: Refuted when the CNAME target resolves to a live resource controlled by the organization, or the target still exists and is claimed: a resolving claimed target is not dangling.
  sources: <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management/10-Subdomain_Takeover/> · <https://itrpoka.com/blog/subdomain-takeover/>
- **Subdomain takeover via dangling CNAME is proved by a subdomain whose CNAME points to a service resource that returns a not-found or unclaimed response.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the subdomain CNAME resolves to a claimed resource that serves the expected application content, not an unclaimed response.
  sources: <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md> · <https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html>

## Validation

- **Subdomain takeover validates only when the unclaimed external resource is confirmed claimable on the provider platform without actually registering it.**  
  `high_confidence` · score 0.93 · disproved by: Refuted when the provider shows the resource as claimed or the name as unavailable to new accounts, even though the not-found page still renders: an unclaimable resource is a misconfiguration, not a takeover validation.
  sources: <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management/10-Subdomain_Takeover/> · <https://itrpoka.com/blog/subdomain-takeover/>
- **A subdomain takeover validation is confirmed only when the dangling record type is identified, because CNAME, NS, MX, and A records grant different control and must be triaged separately.**  
  `high_confidence` · score 0.918 · disproved by: Refuted when no dangling record of any type is found on resolution, or the record resolves to a claimed target: without a dangling record of a named type there is no takeover to validate.
  sources: <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management/10-Subdomain_Takeover/> · <https://pentest-tools.com/network-vulnerability-scanning/subdomain-takeover>
- **A subdomain takeover is proved by serving attacker-controlled content on the victim's own hostname, which requires two observations: a claimable resource identified on the provider, and that resource's content appearing when the victim hostname is requested.**  
  `high_confidence` · score 0.863 · disproved by: The claim is false where the provider shows a generic "site not found" or parking/interstitial page for unclaimed resources — that response is provider-controlled, not attacker content, so it demonstrates the dangling record but not the ability to serve content, and the item must be reported at the lower severity or held until content control is shown.
  sources: <https://www.detectify.com/solutions/prevent-subdomain-takeover> · <https://developers.cloudflare.com/dns/zone-setups/>

## Fp Rule

- **A CNAME pointing at a third-party service hostname is not a takeover finding until the tester has proven that service instance can actually be registered or claimed; a dangling-looking record to a provider that namespaces per customer with a random or account-bound token does not hand the name to whoever requests it.**  
  `high_confidence` · score 0.8905 · disproved by: The rule is wrong when the specific provider and resource type are confirmed claimable — an unclaimed bucket or app name that resolves to the provider's generic hosting endpoint — because the takeover then depends only on registering that resource, not on any token; the fingerprint must be re-checked against the provider's current signup rules rather than assumed.
  sources: <https://unit42.paloaltonetworks.com/dangling-domains/> · <https://developers.cloudflare.com/dns/cname-flattening/>
- **Reject a subdomain_takeover finding until it is distinguished from the adjacent behaviour this class also covers. "A DNS record left pointing at a de-provisioned third-party service lets an attacker serve content on a host inside the target's own domain, which converts into session theft whenever the session cookie's Domain attribute covers that..." and "A dangling NS delegation is categorically worse than a dangling CNAME because the transitive trust built into DNS makes every domain that directly or indirectly depends on that record vulnerable, not only the subdomain that owns it." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**  
  `high_confidence` · score 0.863 · disproved by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A dangling NS delegation is categorically worse than a dangling CNAME " is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
  sources: <https://blog.qualys.com/product-tech/2024/01/11/totalcloud-insights-crafting-effective-indicators-of-compromise-iocs-for-sub-domain-takeover-risk-detection> · <https://detectify.com/solutions/prevent-subdomain-takeover>
- **Resolving the victim hostname to a generic provider IP is not by itself a takeover: CNAME flattening intentionally resolves the chain to a final IP address instead of returning the CNAME record, so an IP-only view of the resolution hides the very record that would identify the claimable target.**  
  `high_confidence` · score 0.863 · disproved by: The rule is wrong when the flattening provider's own IP is what serves the unclaimed-resource page for the victim's hostname — in that case the flattened resolution did remove the record-level evidence while the takeover remains real, and the finding must rest on the content-served observation rather than the DNS record.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html> · <https://developers.cloudflare.com/dns/cname-flattening/>
- **A hostname returned by passive subdomain enumeration is a lead, not a subdomain takeover; do not file it unless the dangling DNS record resolves to a provider whose own resource is confirmed unclaimed, because a passive record frequently points at a shared, still-registered SaaS tenant that resolves and serves normally.**  
  `high_confidence` · score 0.8475 · disproved by: The CNAME target's provider returns an explicit unclaimed or no-such-site error for the resource, and the resource identifier in the DNS record can be registered by the assessor - which is the actual proof that a third party could take it over.
  sources: <https://docs.projectdiscovery.io/opensource/subfinder/> · <https://www.netlify.com/docs/domains/custom-domains/>

## Evidence

- **The distinguishing observation is the provider's own unclaimed-resource response when the target endpoint is requested directly, because that is what ties the victim hostname to a specific claimable resource type rather than to a merely deprecated or unreachable service.**  
  `high_confidence` · score 0.8655 · disproved by: The claim is false when the provider returns an indistinguishable generic error for both unclaimed and nonexistent resources, in which case the fingerprint cannot be established from the response alone and the finding needs a signup attempt or a provider-side confirmation instead of a response-body match.
  sources: <https://developers.cloudflare.com/dns/cname-flattening/> · <https://firebase.google.com/docs/hosting/full-config>
- **A convincing observation for this class is: Adjacent behaviour that produces the same observable result: A dangling NS delegation is categorically worse than a dangling CNAME because the transitive trust built into DNS makes every domain that directly or indirectly depends on that record vulnerable, not only the subdomain that owns it.**  
  `high_confidence` · score 0.824 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (subdomain_takeover.fp_rule.auto.derived) states the full boundary.
  sources: <https://blog.qualys.com/product-tech/2024/01/11/totalcloud-insights-crafting-effective-indicators-of-compromise-iocs-for-sub-domain-takeover-risk-detection> · <https://detectify.com/solutions/prevent-subdomain-takeover> · <https://unit42.paloaltonetworks.com/dangling-domains/>
- **A convincing observation for this class is: The observable that triggers this false positive is a hostname appearing in passive subdomain enumeration output and filed as a subdomain takeover.**  
  `high_confidence` · score 0.784 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (subdomain_takeover.fp_rule.passive_list_is_a_lead_not_a_claimable_subdomain) states the full boundary.
  sources: <https://docs.projectdiscovery.io/opensource/subfinder/> · <https://www.netlify.com/docs/domains/custom-domains/>

## Impact

- **A dangling NS delegation is categorically worse than a dangling CNAME because the transitive trust built into DNS makes every domain that directly or indirectly depends on that record vulnerable, not only the subdomain that owns it.**  
  `high_confidence` · score 0.808 · disproved by: Refuted when the delegated name server still resolves to infrastructure the organisation controls and has not been released, or when the affected zone delegates exclusively through records that remain bound, leaving no dangling path to the apex.
  sources: <https://detectify.com/solutions/prevent-subdomain-takeover> · <https://unit42.paloaltonetworks.com/dangling-domains/>

## Variant

- **A subdomain takeover variant claims a dangling CNAME target, so a deleted cloud resource can be recreated by any account and serves attacker content on the victim's subdomain.**  
  `high_confidence` · score 0.93 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the CNAME target resolves to a live resource controlled by the owner and serves expected content, showing the record is not dangling.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html> · <https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover>
- **The NS zone-takeover variant of subdomain takeover hands over the whole DNS zone when an unregistered nameserver domain can be registered by anyone.**  
  `high_confidence` · score 0.93 · disproved by: Refuted when the nameserver hostname resolves to a registered, organization-controlled server, or the delegation returns SERVFAIL uniformly: a working delegation is not a zone takeover variant.
  sources: <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management/10-Subdomain_Takeover/> · <https://itrpoka.com/blog/subdomain-takeover/>
- **The wildcard variant of subdomain takeover multiplies a single dangling configuration so one claimed resource grants control over an unbounded set of subdomains.**  
  `high_confidence` · score 0.894 · disproved by: Refuted when the random-label probe returns NXDOMAIN while the real subdomain resolves, or the wildcard target is a claimed resource: without a wildcard to a claimable target there is no multiplied takeover.
  sources: <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management/10-Subdomain_Takeover/> · <https://itrpoka.com/blog/subdomain-takeover/>
- **A dangling record that enables takeover can be a CNAME or an A record pointing at a released IP address, so DNS enumeration has to inspect both record types instead of CNAMEs alone.**  
  `high_confidence` · score 0.824 · disproved by: No A or CNAME record in the zone resolves to an unclaimed third-party service, leaving no dangling target to register.
  sources: <https://blog.qualys.com/product-tech/2024/01/11/totalcloud-insights-crafting-effective-indicators-of-compromise-iocs-for-sub-domain-takeover-risk-detection> · <https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html> · <https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover>

## Bypass

- **A Pages-platform bypass recreates a deleted project with the matching name to reclaim a dangling CNAME on Vercel, Netlify, Cloudflare Pages, or Heroku.**  
  `high_confidence` · score 0.894 · disproved by: Refuted when the provider requires ownership verification that the attacker cannot pass, or recreated projects do not rebind the hostname: no reclaim path means no bypass for that platform.
  sources: <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management/10-Subdomain_Takeover/> · <https://itrpoka.com/blog/subdomain-takeover/>
- **On a partial CNAME setup the proxying provider only fronts the subdomains explicitly delegated to it, so the tester must not assume the whole zone is under that provider's control — a subdomain outside the delegated set has different takeover prerequisites and different record expectations.**  
  `high_confidence` · score 0.854 · disproved by: The rule is false when the zone uses the primary (full) setup with all records managed by the proxying provider, in which case every subdomain is on the same footing and the partial-setup distinction carries no security consequence for the specific name being tested.
  sources: <https://developers.cloudflare.com/dns/cname-flattening/> · <https://developers.cloudflare.com/dns/zone-setups/> · <https://firebase.google.com/docs/hosting/full-config>

## Chain Link

- **A subdomain_takeover on a sibling host chains into session theft when the session cookie's Domain attribute covers the taken-over subdomain.**  
  `high_confidence` · score 0.929 · disproved by: If the session cookie is issued without a Domain attribute, or its scope excludes the claimable subdomain, the attacker-controlled host receives no ambient credential and no session is stolen through this path.
  sources: <https://httpwg.org/specs/rfc6265.html> · <https://blog.qualys.com/product-tech/2024/01/11/totalcloud-insights-crafting-effective-indicators-of-compromise-iocs-for-sub-domain-takeover-risk-detection>
- **A DNS record left pointing at a de-provisioned third-party service lets an attacker serve content on a host inside the target's own domain, which converts into session theft whenever the session cookie's Domain attribute covers that sibling host.**  
  `high_confidence` · score 0.8715 · disproved by: Refuted when the affected host sits outside every session cookie's Domain attribute, or when the application binds its session to a host-only cookie; the DNS half alone is then cosmetic phishing and not session theft.
  sources: <https://detectify.com/solutions/prevent-subdomain-takeover> · <https://unit42.paloaltonetworks.com/dangling-domains/>

## False-positive rules

- **Hypothesis:** A subdomain CNAMEs to a SaaS provider whose own domain-ownership lock means a third party must publish a verification TXT record in the zone, therefore the hostname is not claimable and the dangling record is DNS hygiene only
  - **Invalidated by:** Claiming the hostname requires proving ownership by publishing a TXT record in the victim's DNS zone, which requires control of that zone. The provider additionally implements an ownership lock, so the hostname is bound to a previously-provisioned account and other accounts cannot adopt it
  - **Rule:** A dangling CNAME is not a takeover until the provider is shown to be CLAIMABLE by a third party. If signup requires a TXT record in the victim's zone, or the vendor is not on the known-vulnerable list, or the provider locks ownership after first use, the finding is DNS hygiene. State the claimability test explicitly and cite the provider doc that settles it

- **Hypothesis:** A subdomain CNAMEs to a shared provider domain and the provider serves an empty page, therefore the record is dangling and claimable
  - **Invalidated by:** The random hostname returned the identical response, so the provider serves that body for ANY hostname - it is a wildcard catch-all, not an unconfigured hostname. Nothing is reserved and nothing is dangling
  - **Rule:** Before calling any provider response a dangling record, send a RANDOM Host header to the same edge IP. If the response is identical, the provider is a wildcard catch-all and your hostname is indistinguishable from a name that was never configured - that is not a takeover

- **Hypothesis:** Link-branding subdomains CNAME to the provider's bare apex domain, therefore they are dangling takeovers
  - **Invalidated by:** The body was byte-identical to the provider's own apex 404, the documented takeover fingerprint was absent from the response, the vendor integration is marked not vulnerable, and the account is still active with live DKIM keys and an SPF include. Only these three branding CNAMEs are unconfigured leftovers
  - **Rule:** A CNAME to a provider's BARE apex is not an account-specific fingerprint. Confirm the response differs from the provider's own apex root and that the documented takeover string is present in the body; then confirm the vendor account is still live. Apex CNAMEs with none of those are leftovers

- **Hypothesis:** A subdomain resolves to a hosting provider whose anti-takeover verification record is present, therefore the takeover is blocked
  - **Invalidated by:** The provider's anti-takeover verification TXT record is present in the zone, so ownership is already proven and a third party cannot claim the name
  - **Rule:** A dangling CNAME on a provider that uses an ownership-verification TXT record is protected while that record is present. Check the zone for it before reporting; its presence is the disproof, not a mitigating factor

- **Hypothesis:** A CNAME pointing at a third-party service hostname is not a takeover finding until the tester has proven that service instance can actually be registered or claimed; a dangling-looking record to a provider that namespaces per customer with a random or account-bound token does not hand the name to whoever requests it.
  - **Invalidated by:** The rule is wrong when the specific provider and resource type are confirmed claimable — an unclaimed bucket or app name that resolves to the provider's generic hosting endpoint — because the takeover then depends only on registering that resource, not on any token; the fingerprint must be re-checked against the provider's current signup rules rather than assumed.
  - **Rule:** A CNAME pointing at a third-party service hostname is not a takeover finding until the tester has proven that service instance can actually be registered or claimed; a dangling-looking record to a provider that namespaces per customer with a random or account-bound token does not hand the name to whoever requests it.
