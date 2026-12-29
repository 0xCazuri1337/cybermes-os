# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 67 (supported 29), FP rules 9, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-05 20:46 — 20 diff lines
- items: 67 (supported 34), FP rules 9, chains 1, state mature

```diff
--- subdomain_takeover@current
+++ subdomain_takeover@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `infra` · CWE 404 · OWASP A10:2021
-> evidence: 67 items, 29 supported, 9 FP rules, 1 chains
+> evidence: 67 items, 34 supported, 9 FP rules, 1 chains
 > maturity: **mature**
 
 A DNS record still points at a de-provisioned service that anyone can now claim.
@@ -37,6 +37,8 @@
 
 ## Techniques (what to change)
 
+- :  _(merged 5 duplicate row(s))_
+  - Sources: <https://blog.detectify.com/2021/03/15/s3-bucket-takeover/> · <https://docs.aws.amazon.com/AmazonS3/latest/userguide/WebsiteHosting.html> · <https://github.com/haccer/subjack>
 - A subdomain takeover is established when a hostname's CNAME still points at a third-party PaaS domain that no longer serves, letting the tester register that third-party hostname and take control of the subdomain.  _(merged 1 duplicate row(s))_
   - **Disproof:** The CNAME target still serves content or returns a provider-owned response other than a dangling 404, meaning the subscription is active and the hostname is unclaimable.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html> · <https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover> · <https://kathan19.gitbook.io/howtohunt/subdomain-takeover/easy_methods.md>
```

## 2026-12-05 21:46 — 173 diff lines
- items: 5 (supported 5), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- subdomain_takeover@current
+++ subdomain_takeover@new
@@ -15,153 +15,31 @@
      python -m wks.skillgen -->
 
 > surface `infra` · CWE 404 · OWASP A10:2021
-> evidence: 67 items, 34 supported, 9 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 5 items, 5 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
 A DNS record still points at a de-provisioned service that anyone can now claim.
 
 **Also called:** subdomain takeover, dangling dns, dangling cname
 
 
-## Prerequisites (do not start without these)
-
-- A subdomain becomes attacker-controllable when a cancelled third-party service leaves its CNAME behind in the DNS zone, so the dangling record rather than the provider account is what has to be removed.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The CNAME is deleted from the zone file, or the hostname no longer resolves to the abandoned third-party service.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html> · <https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover> · <https://kathan19.gitbook.io/howtohunt/subdomain-takeover/subdomain_takeover.md>
-
-## Recon signals (where to look)
-
-- A dangling CNAME candidate is signalled by the hostname answering with a 404 not found error from the third-party destination it is attached to.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The hostname returns a live response from the provider or a different error entirely, so the 404 is not the third-party service's dangling-target response.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html> · <https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/README.md>
-
 ## Techniques (what to change)
 
-- :  _(merged 5 duplicate row(s))_
-  - Sources: <https://blog.detectify.com/2021/03/15/s3-bucket-takeover/> · <https://docs.aws.amazon.com/AmazonS3/latest/userguide/WebsiteHosting.html> · <https://github.com/haccer/subjack>
-- A subdomain takeover is established when a hostname's CNAME still points at a third-party PaaS domain that no longer serves, letting the tester register that third-party hostname and take control of the subdomain.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The CNAME target still serves content or returns a provider-owned response other than a dangling 404, meaning the subscription is active and the hostname is unclaimable.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html> · <https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover> · <https://kathan19.gitbook.io/howtohunt/subdomain-takeover/easy_methods.md>
-- Deleted S3 buckets referenced only inside JS bundles, npm packages or CI logs (no DNS record at all) were re-registered (Oct 2024-Jan 2025: ~150 buckets, 8M+ requests for container images, CloudFormation templates), serving malicious JS into build pipelines. Distinct from dangling-CNAME.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** The hard-coded bucket URL resolves to a victim-controlled / non-re-registrable bucket, or the artefact pins by hash/digest and the re-registered content is never executed in the build.
-  - Sources: <https://www.sentinelone.com/blog/re-assessing-risk-subdomain-takeovers-as-supply-chain-attacks/> · <https://www.vulnsy.com/cheat-sheets/subdomain-takeover>
-- Re-registering an expired domain still listed in a victim's SPF `include:` (or a branded domain under a dangling CNAME) lets the attacker send mail *as the apex domain* passing SPF/DKIM/DMARC — 8,000+ domains, 13,000 subdomains, ~5M emails/day (Guardio, since 2022). DIGEST covers MX expiry but not SPF-include resurrection.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** The SPF include is removed / the domain is registered and controlled by the victim, or a test message from the re-registered domain fails SPF/DKIM/DMARC alignment.
-  - Sources: <https://guard.io/labs/subdomailing-thousands-of-hijacked-major-brand-subdomains-found-bombarding-users-with-millions> · <https://redsift.com/guides/subdomailing-guide>
-- Systematic, internet-scale harvesting of dangling CNAMEs via Certificate Transparency logs (Hazy Hawk, Apr 2025; DangleGeddon mid-2024-early 2025, 8M+ probes, ~1.1M CNAMEs in dangling/takeover-adjacent state) targeting government/university/Fortune 500, routing to scams/malware via traffic-distribution systems.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** The CNAME target is claimed/live, the provider requires TXT ownership verification in the victim zone, or re-registration is blocked — no attacker content is served on the victim hostname.
-  - Sources: <https://domainscan.in/learning/what-is-subdomain-takeover> · <https://www.doppel.com/doppel-pedia/what-subdomain-takeover>
-- When an MX record points at a mail-server hostname that has expired and become registrable, an outsider can claim that hostname and silently receive mail for the affected domain or subdomain.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A DNS estate in which every MX target hostname resolves to an actively controlled, registered host with no expiry in the registration record would refute the claim.
-  - Sources: <https://labs.watchtowr.com/the-perils-of-expired-domains-were-reading-your-email/> · <https://www.detectify.com/solutions/prevent-subdomain-takeover>
-
-## Tests
-
-- A dangling DNS target is proved by a DNS test that resolves the subdomain CNAME to an external resource that no longer exists or has been deprovisioned.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the CNAME target resolves to a live resource controlled by the organization, or the target still exists and is claimed: a resolving claimed target is not dangling.
-  - Sources: <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management/10-Subdomain_Takeover/> · <https://itrpoka.com/blog/subdomain-takeover/>
-- Subdomain takeover via dangling CNAME is proved by a subdomain whose CNAME points to a service resource that returns a not-found or unclaimed response.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the subdomain CNAME resolves to a claimed resource that serves the expected application content, not an unclaimed response.
-  - Sources: <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md> · <https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html>
-- Subdomain takeover via dangling CNAME is proved by a test request whose response matches the provider unclaimed fingerprint for a deleted external resource.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the probe response returns normal site content or a generic 404 that matches no provider fingerprint, or the CNAME target resolves to a live claimed resource: no unclaimed fingerprint means no dangling takeover.
-  - Sources: <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management/10-Subdomain_Takeover/> · <https://pentest-tools.com/network-vulnerability-scanning/subdomain-takeover>
-
-## Validation bar (how to prove it)
-
-- A subdomain takeover is proved by serving attacker-controlled content on the victim's own hostname, which requires two observations: a claimable resource identified on the provider, and that resource's content appearing when the victim hostname is requested.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false where the provider shows a generic "site not found" or parking/interstitial page for unclaimed resources — that response is provider-controlled, not attacker content, so it demonstrates the dangling record but not the ability to serve content, and the item must be reported at the lower severity or held until content control is shown.
-  - Sources: <https://www.detectify.com/solutions/prevent-subdomain-takeover> · <https://developers.cloudflare.com/dns/zone-setups/>
-- A subdomain takeover validation is confirmed only when the dangling record type is identified, because CNAME, NS, MX, and A records grant different control and must be triaged separately.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when no dangling record of any type is found on resolution, or the record resolves to a claimed target: without a dangling record of a named type there is no takeover to validate.
-  - Sources: <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management/10-Subdomain_Takeover/> · <https://pentest-tools.com/network-vulnerability-scanning/subdomain-takeover>
-- Subdomain takeover validates only when the unclaimed external resource is confirmed claimable on the provider platform without actually registering it.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the provider shows the resource as claimed or the name as unavailable to new accounts, even though the not-found page still renders: an unclaimable resource is a misconfiguration, not a takeover validation.
-  - Sources: <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management/10-Subdomain_Takeover/> · <https://itrpoka.com/blog/subdomain-takeover/>
-
-## False-positive rules (when to reject it)
-
-- A CNAME pointing at a third-party service hostname is not a takeover finding until the tester has proven that service instance can actually be registered or claimed; a dangling-looking record to a provider that namespaces per customer with a random or account-bound token does not hand the name to whoever requests it.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The rule is wrong when the specific provider and resource type are confirmed claimable — an unclaimed bucket or app name that resolves to the provider's generic hosting endpoint — because the takeover then depends only on registering that resource, not on any token; the fingerprint must be re-checked against the provider's current signup rules rather than assumed.
-  - Sources: <https://unit42.paloaltonetworks.com/dangling-domains/> · <https://developers.cloudflare.com/dns/cname-flattening/>
-- A hostname returned by passive subdomain enumeration is a lead, not a subdomain takeover; do not file it unless the dangling DNS record resolves to a provider whose own resource is confirmed unclaimed, because a passive record frequently points at a shared, still-registered SaaS tenant that resolves and serves normally.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The CNAME target's provider returns an explicit unclaimed or no-such-site error for the resource, and the resource identifier in the DNS record can be registered by the assessor - which is the actual proof that a third party could take it over.
-  - Sources: <https://docs.projectdiscovery.io/opensource/subfinder/> · <https://www.netlify.com/docs/domains/custom-domains/>
-- Reject a subdomain_takeover finding until it is distinguished from the adjacent behaviour this class also covers. "A DNS record left pointing at a de-provisioned third-party service lets an attacker serve content on a host inside the target's own domain, which converts into session theft whenever the session cookie's Domain attribute covers that..." and "A dangling NS delegation is categorically worse than a dangling CNAME because the transitive trust built into DNS makes every domain that directly or indirectly depends on that record vulnerable, not only the subdomain that owns it." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A dangling NS delegation is categorically worse than a dangling CNAME " is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
-  - Sources: <https://blog.qualys.com/product-tech/2024/01/11/totalcloud-insights-crafting-effective-indicators-of-compromise-iocs-for-sub-domain-takeover-risk-detection> · <https://detectify.com/solutions/prevent-subdomain-takeover>
-- Resolving the victim hostname to a generic provider IP is not by itself a takeover: CNAME flattening intentionally resolves the chain to a final IP address instead of returning the CNAME record, so an IP-only view of the resolution hides the very record that would identify the claimable target.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The rule is wrong when the flattening provider's own IP is what serves the unclaimed-resource page for the victim's hostname — in that case the flattened resolution did remove the record-level evidence while the takeover remains real, and the finding must rest on the content-served observation rather than the DNS record.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html> · <https://developers.cloudflare.com/dns/cname-flattening/>
-
-## Evidence requirements
-
-- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: A dangling NS delegation is categorically worse than a dangling CNAME because the transitive trust built into DNS makes every domain that directly or indirectly depends on that record vulnerable, not only the subdomain that owns it.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (subdomain_takeover.fp_rule.auto.derived) states the full boundary.
-  - Sources: <https://blog.qualys.com/product-tech/2024/01/11/totalcloud-insights-crafting-effective-indicators-of-compromise-iocs-for-sub-domain-takeover-risk-detection> · <https://detectify.com/solutions/prevent-subdomain-takeover> · <https://unit42.paloaltonetworks.com/dangling-domains/>
-- A convincing observation for this class is: The observable that triggers this false positive is a hostname appearing in passive subdomain enumeration output and filed as a subdomain takeover.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (subdomain_takeover.fp_rule.passive_list_is_a_lead_not_a_claimable_subdomain) states the full boundary.
-  - Sources: <https://docs.projectdiscovery.io/opensource/subfinder/> · <https://www.netlify.com/docs/domains/custom-domains/>
-- The distinguishing observation is the provider's own unclaimed-resource response when the target endpoint is requested directly, because that is what ties the victim hostname to a specific claimable resource type rather than to a merely deprecated or unreachable service.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false when the provider returns an indistinguishable generic error for both unclaimed and nonexistent resources, in which case the fingerprint cannot be established from the response alone and the finding needs a signup attempt or a provider-side confirmation instead of a response-body match.
-  - Sources: <https://developers.cloudflare.com/dns/cname-flattening/> · <https://firebase.google.com/docs/hosting/full-config>
-
-## Impact framing
-
-- A dangling NS delegation is categorically worse than a dangling CNAME because the transitive trust built into DNS makes every domain that directly or indirectly depends on that record vulnerable, not only the subdomain that owns it.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the delegated name server still resolves to infrastructure the organisation controls and has not been released, or when the affected zone delegates exclusively through records that remain bound, leaving no dangling path to the apex.
-  - Sources: <https://detectify.com/solutions/prevent-subdomain-takeover> · <https://unit42.paloaltonetworks.com/dangling-domains/>
-
-## Variants
-
-- A dangling record that enables takeover can be a CNAME or an A record pointing at a released IP address, so DNS enumeration has to inspect both record types instead of CNAMEs alone.  _(merged 1 duplicate row(s))_
-  - **Disproof:** No A or CNAME record in the zone resolves to an unclaimed third-party service, leaving no dangling target to register.
-  - Sources: <https://blog.qualys.com/product-tech/2024/01/11/totalcloud-insights-crafting-effective-indicators-of-compromise-iocs-for-sub-domain-takeover-risk-detection> · <https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html> · <https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover>
-- A subdomain takeover variant claims a dangling CNAME target, so a deleted cloud resource can be recreated by any account and serves attacker content on the victim's subdomain.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the CNAME target resolves to a live resource controlled by the owner and serves expected content, showing the record is not dangling.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html> · <https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover>
-- The NS zone-takeover variant of subdomain takeover hands over the whole DNS zone when an unregistered nameserver domain can be registered by anyone.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the nameserver hostname resolves to a registered, organization-controlled server, or the delegation returns SERVFAIL uniformly: a working delegation is not a zone takeover variant.
-  - Sources: <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management/10-Subdomain_Takeover/> · <https://itrpoka.com/blog/subdomain-takeover/>
-- The wildcard variant of subdomain takeover multiplies a single dangling configuration so one claimed resource grants control over an unbounded set of subdomains.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the random-label probe returns NXDOMAIN while the real subdomain resolves, or the wildcard target is a claimed resource: without a wildcard to a claimable target there is no multiplied takeover.
-  - Sources: <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management/10-Subdomain_Takeover/> · <https://itrpoka.com/blog/subdomain-takeover/>
-
... (truncated)
```

## 2026-12-06 09:37 — 62 diff lines
- items: 16 (supported 16), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- subdomain_takeover@current
+++ subdomain_takeover@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `infra` · CWE 404 · OWASP A10:2021
-> evidence: 5 items, 5 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, fp_rules, chain, skill
+> evidence: 16 items, 16 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: fp_rules, chain, skill
 
 A DNS record still points at a de-provisioned service that anyone can now claim.
 
@@ -28,15 +28,48 @@
 - AWS AppSync subdomain takeover: unclaimed custom domain pointing to deleted GraphQL API  _(merged 1 duplicate row(s))_
   - **Disproof:** Prevention measures implemented: Disassociate custom domain before deleting API, monitor Route 53 for dangling CNAMEs to appsync-api.*.appsync-api.*.amazonaws.com.
   - Sources: <https://awscli.amazonaws.com/v2/documentation/api/latest/reference/appsync/index.html> · <https://blog.detectify.com/2022/03/15/subdomain-takeover-aws-appsync/> · <https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/monitoring-dns-queries.html>
+- AWS CloudFront distribution CNAME takeover when distribution is deleted but alternate domain remains  _(merged 1 duplicate row(s))_
+  - **Disproof:** Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
+  - Sources: <https://aws.amazon.com/blogs/security/how-to-prevent-subdomain-takeover/> · <https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/CNAMEs.html> · <https://github.com/EdOverflow/can-i-take-over-xyz>
+- Automated subdomain takeover discovery pipeline: subfinder -> httpx -> nuclei/subjack for continuous monitoring  _(merged 1 duplicate row(s))_
+  - **Disproof:** Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
+  - Sources: <https://cloud.projectdiscovery.io/> · <https://github.com/lukasjanoska/subzy> · <https://github.com/projectdiscovery/nuclei>
 - Azure Front Door subdomain takeover: unclaimed custom domain pointing to deleted Front Door endpoint  _(merged 1 duplicate row(s))_
   - **Disproof:** Prevention measures implemented: Remove custom domain before deleting Front Door, monitor Azure DNS zones, use Azure Policy for DNS hygiene.
   - Sources: <https://github.com/projectdiscovery/subfinder> · <https://learn.microsoft.com/en-us/azure/frontdoor/front-door-custom-domain> · <https://learn.microsoft.com/en-us/azure/governance/policy/samples/built-in-policies>
 - Cloudflare Workers subdomain takeover: unclaimed workers.dev or custom hostname pointing to deleted worker  _(merged 1 duplicate row(s))_
   - **Disproof:** Prevention measures implemented: Remove DNS when deleting workers, monitor DNS for dangling CNAMEs, use Cloudflare zone lockdown.
   - Sources: <https://blog.detectify.com/2021/04/15/subdomain-takeover-cloudflare-workers/> · <https://developers.cloudflare.com/dns/manage-dns-records/how-to/create-dns-records/> · <https://developers.cloudflare.com/workers/platform/scripts/delete-worker/>
+- Dangling CNAME records pointing to deleted AWS S3 buckets allow subdomain takeover  _(merged 1 duplicate row(s))_
+  - **Disproof:** Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
+  - Sources: <https://docs.aws.amazon.com/AmazonS3/latest/userguide/WebsiteHosting.html> · <https://github.com/haccer/subjack> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/aws-s3.yaml>
+- Dangling CNAME to Azure Blob Storage (blob.core.windows.net) enables takeover via storage account recreation  _(merged 1 duplicate row(s))_
+  - **Disproof:** Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
+  - Sources: <https://github.com/haccer/subjack> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/azure.yaml> · <https://hackerone.com/reports?querystring=Azure%20subdomain%20takeover>
+- Fastly CDN CNAME takeover when service is deleted but domain mapping remains  _(merged 1 duplicate row(s))_
+  - **Disproof:** Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
+  - Sources: <https://docs.fastly.com/en/guides/configuring-cname-records> · <https://github.com/EdOverflow/can-i-take-over-xyz> · <https://github.com/haccer/subjack>
+- Firebase Hosting CNAME takeover when project is deleted but custom domain remains  _(merged 1 duplicate row(s))_
+  - **Disproof:** Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
+  - Sources: <https://firebase.google.com/docs/hosting/custom-domain> · <https://github.com/EdOverflow/can-i-take-over-xyz> · <https://github.com/haccer/subjack>
 - GCP Cloud Run subdomain takeover: unclaimed custom domain mapping to deleted Cloud Run service  _(merged 1 duplicate row(s))_
   - **Disproof:** Prevention measures implemented: Delete domain mapping before deleting service, monitor Cloud DNS, use gcloud run domain-mappings list --filter.
   - Sources: <https://blog.assetnote.io/2021/09/20/subdomain-takeover-cloud-run/> · <https://cloud.google.com/dns/docs/monitoring> · <https://cloud.google.com/run/docs/mapping-custom-domains>
+- Heroku app CNAME takeover when app is deleted but custom domain remains  _(merged 1 duplicate row(s))_
+  - **Disproof:** Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
+  - Sources: <https://devcenter.heroku.com/articles/custom-domains> · <https://github.com/EdOverflow/can-i-take-over-xyz> · <https://github.com/haccer/subjack>
+- NS record delegation takeover when authoritative nameserver domain expires or is misconfigured  _(merged 1 duplicate row(s))_
+  - **Disproof:** Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
+  - Sources: <https://blog.talosintelligence.com/2019/04/seaturtle.html> · <https://github.com/EdOverflow/can-i-take-over-xyz> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/dns/takeover.yaml>
+- SSL/TLS certificate validation bypasses in takeover tools can lead to false negatives  _(merged 1 duplicate row(s))_
+  - **Disproof:** Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
+  - Sources: <https://github.com/lukasjanoska/subzy> · <https://github.com/projectdiscovery/nuclei-templates> · <https://hstspreload.org/>
+- Shopify myshopify.com CNAME takeover when store is closed but domain remains  _(merged 1 duplicate row(s))_
+  - **Disproof:** Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
+  - Sources: <https://github.com/EdOverflow/can-i-take-over-xyz> · <https://github.com/haccer/subjack> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/shopify.yaml>
+- Unclaimed GitHub Pages custom domains allow attackers to host content on victim subdomains  _(merged 1 duplicate row(s))_
+  - **Disproof:** Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
+  - Sources: <https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site> · <https://github.com/EdOverflow/can-i-take-over-xyz> · <https://github.com/haccer/subjack>
 - Vercel/Netlify subdomain takeover: unclaimed custom domain pointing to deleted project/deployment  _(merged 1 duplicate row(s))_
   - **Disproof:** Prevention measures implemented: Remove DNS before deleting project, verify domain ownership removal, monitor deployment URLs.
   - Sources: <https://blog.detectify.com/2021/05/20/subdomain-takeover-netlify/> · <https://blog.detectify.com/2021/06/10/subdomain-takeover-vercel/> · <https://docs.netlify.com/domains-https/custom-domains/>
```
