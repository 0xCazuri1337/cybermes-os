# Methodology — Subdomain Takeover

> Derived from 16 verified items. Regenerate with `python -m wks.methodgen --class subdomain_takeover --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** A DNS record still points at a de-provisioned service that anyone can now claim.

**References.** CWE-404 · A10:2021

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Automated subdomain takeover discovery pipeline: subfinder -> httpx -> nuclei/subjack for continuous monitoring**

Continuous subdomain takeover monitoring pipeline: (1) Subdomain enumeration: subfinder -d target.com -silent (passive sources: CT logs, search engines, APIs), (2) HTTP probing: httpx -l subdomains.txt -silent -title -tech-detect -cdn (identify live hosts, technologies, CDNs), (3) Takeover scanning: nuclei -l live.txt -t http/takeovers/ -silent (100+ provider templates), (4) Verification: subzy -targets live.txt -verify_ssl (fast verification with SSL), (5) Alerting: Notify on new findings via Slack/email/webhook. Scheduling: Run daily via cron/GitHub Actions. Storage: Track state in SQLite/PostgreSQL to detect new takeovers vs known. False positive reduction: (1) Verify SSL cert matches domain, (2) Check response consistency over time, (3) Manual review for critical findings. Tools integration: subfinder + httpx + nuclei + subzy + notify. CI/CD: GitHub Actions workflow for daily scans.

- *Disproof:* Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
- *Evidence:* high_confidence — [cloud.projectdiscovery.io](https://cloud.projectdiscovery.io/); [github.com](https://github.com/six2dez/reconftw); [nuclei-takeover-templates](local://nuclei-takeover-templates)

**AWS AppSync subdomain takeover: unclaimed custom domain pointing to deleted GraphQL API**

AWS AppSync takeover chain: (1) Custom domain associated with AppSync GraphQL API via domain name configuration, (2) API deleted but custom domain association remains in Route 53 / CloudFront, (3) Attacker creates AppSync API with same name in same region, (4) Custom domain resolves to attacker's API endpoint, (5) Tools: subfinder, httpx, AWS CLI appsync get-domain-name, (6) Impact: GraphQL endpoint control, data exfiltration, (7) Real-world: GraphQL API decommissioning, (8) CVE: N/A (config), (9) Prevention: Disassociate custom domain before deleting API, monitor Route 53 for dangling CNAMEs to appsync-api.*.appsync-api.*.amazonaws.com.

- *Disproof:* Prevention measures implemented: Disassociate custom domain before deleting API, monitor Route 53 for dangling CNAMEs to appsync-api.*.appsync-api.*.amazonaws.com.
- *Evidence:* high_confidence — [awscli.amazonaws.com](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/appsync/index.html); [blog.detectify.com](https://blog.detectify.com/2022/03/15/subdomain-takeover-aws-appsync/); [docs.aws.amazon.com](https://docs.aws.amazon.com/appsync/latest/devguide/custom-domains.html)

**Azure Front Door subdomain takeover: unclaimed custom domain pointing to deleted Front Door endpoint**

Azure Front Door takeover chain: (1) Custom domain CNAME points to <endpoint>.azurefd.net, (2) Front Door profile/endpoint deleted but DNS remains, (3) Attacker creates Front Door with same endpoint name, (4) Attacker controls traffic on victim subdomain, (5) Tools: subfinder, httpx, Azure CLI for Front Door creation, (6) Impact: Content control, session hijacking, phishing, (7) Real-world: Common in Azure migrations, (8) CVE: N/A (config), (9) Prevention: Remove custom domain before deleting Front Door, monitor Azure DNS zones, use Azure Policy for DNS hygiene.

- *Disproof:* Prevention measures implemented: Remove custom domain before deleting Front Door, monitor Azure DNS zones, use Azure Policy for DNS hygiene.
- *Evidence:* high_confidence — [github.com](https://github.com/projectdiscovery/subfinder); [learn.microsoft.com](https://learn.microsoft.com/en-us/azure/frontdoor/front-door-custom-domain); [medium.com](https://medium.com/@appsecmonkey/subdomain-takeover-via-azure-front-door-8b8c8e8c8e8c)

**Unclaimed GitHub Pages custom domains allow attackers to host content on victim subdomains**

GitHub Pages subdomain takeover occurs when a repository is deleted/renamed but the CNAME record pointing to <user>.github.io remains. Attack chain: (1) Find CNAME records pointing to github.io or githubusercontent.com, (2) Verify the GitHub Pages site returns 404 (repo doesn't exist), (3) Create GitHub repository with matching name, (4) Enable GitHub Pages in settings, (5) Add custom domain matching the subdomain, (6) Serve arbitrary content. Edge cases: (1) Organization pages (<org>.github.io), (2) Project pages (<user>.github.io/<repo>), (3) Custom 404 pages can mask takeover. Detection: subjack (GitHub fingerprint: 'There isn't a GitHub Pages site here'), subzy, nuclei (http/takeovers/github.yaml). Mitigation: Remove CNAME before deleting repo, use GitHub's custom domain verification, monitor DNS records.

- *Disproof:* Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
- *Evidence:* high_confidence — [docs.github.com](https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site); [edoverflow-can-i-take-over](local://edoverflow-can-i-take-over); [github-pages-docs](local://github-pages-docs)

**Heroku app CNAME takeover when app is deleted but custom domain remains**

Heroku subdomain takeover: Custom domains CNAME to <app>.herokuapp.com. When Heroku app is deleted, the herokuapp.com subdomain becomes available. Attack: (1) Find CNAME to herokuapp.com, (2) Verify app returns 'No such app' or Heroku 404 page, (3) Create Heroku app with same name, (4) Add custom domain in Heroku settings, (5) Deploy malicious content. Heroku app names are globally unique. Detection: subjack fingerprint ('No such app'), subzy, nuclei (http/takeovers/heroku.yaml). Mitigation: Remove custom domain from Heroku before deleting app, remove CNAME from DNS, use Heroku's domain verification.

- *Disproof:* Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
- *Evidence:* high_confidence — [devcenter.heroku.com](https://devcenter.heroku.com/articles/custom-domains); [edoverflow-heroku](local://edoverflow-heroku); [github.com](https://github.com/haccer/subjack)

**Vercel/Netlify subdomain takeover: unclaimed custom domain pointing to deleted project/deployment**

Vercel/Netlify takeover chain: (1) Custom domain CNAME points to cname.vercel-dns.com or <site>.netlify.app, (2) Project/deployment deleted but DNS record remains, (3) Attacker creates project with same name, claims custom domain, (4) Vercel: requires domain verification (TXT), but wildcard or pre-verified allows takeover, (5) Netlify: similar verification, but team/subdomain takeover possible, (6) Tools: subfinder, httpx, Vercel CLI, Netlify CLI, (7) Impact: Full site control, phishing, cookie theft, (8) Real-world: Extremely common in CI/CD pipelines, (9) CVE: N/A (config), (10) Prevention: Remove DNS before deleting project, verify domain ownership removal, monitor deployment URLs.

- *Disproof:* Prevention measures implemented: Remove DNS before deleting project, verify domain ownership removal, monitor deployment URLs.
- *Evidence:* high_confidence — [blog.detectify.com](https://blog.detectify.com/2021/06/10/subdomain-takeover-vercel/); [docs.netlify.com](https://docs.netlify.com/domains-https/custom-domains/); [github.com](https://github.com/projectdiscovery/subfinder)

**AWS CloudFront distribution CNAME takeover when distribution is deleted but alternate domain remains**

CloudFront subdomain takeover: CNAME to <distribution>.cloudfront.net (or d111111abcdef8.cloudfront.net). When distribution is deleted, the CloudFront domain becomes available. Attack: (1) Find CNAME to cloudfront.net, (2) Verify returns 'The request could not be satisfied' or 'Bad Request', (3) Create CloudFront distribution, (4) Add alternate domain name (CNAME), (5) Configure origin to attacker server. Detection: subjack fingerprint ('The request could not be satisfied'), subzy, nuclei (http/takeovers/cloudfront.yaml). Challenge: CloudFront alternate domain names require SSL certificate validation - attacker must prove domain control via ACM or external cert. Mitigation: Remove alternate domain names from CloudFront before deleting distribution, remove CNAME from DNS.

- *Disproof:* Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
- *Evidence:* high_confidence — [aws-cloudfront-prevention](local://aws-cloudfront-prevention); [aws.amazon.com](https://aws.amazon.com/blogs/security/how-to-prevent-subdomain-takeover/); [cloudfront-cnames](local://cloudfront-cnames)

**SSL/TLS certificate validation bypasses in takeover tools can lead to false negatives**

Subdomain takeover verification challenges with SSL/TLS: Many takeover tools only check HTTP responses, but modern services require HTTPS. Attackers can still takeover HTTPS subdomains by: (1) Getting valid SSL cert via Let's Encrypt (HTTP-01 challenge on controlled subdomain), (2) Using Cloudflare/CloudFront SSL, (3) Self-signed certs (browser warning but still functional for APIs). Detection gaps: (1) Tools checking only HTTP miss HTTPS-only takeovers, (2) HSTS preload lists can prevent HTTP access, (3) Certificate pinning in apps. Improved verification: Check both HTTP and HTTPS, follow redirects, verify certificate validity, check for HSTS headers. Tools: subzy (supports HTTPS), nuclei (HTTPS by default), custom scripts with SSL verification. Mitigation: HSTS with preload, certificate pinning, monitor CT logs for certs on your subdomains.

- *Disproof:* Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
- *Evidence:* high_confidence — [certificate-transparency.org](https://www.certificate-transparency.org/); [ct-monitoring](local://ct-monitoring); [github.com](https://github.com/projectdiscovery/nuclei-templates)

**Dangling CNAME records pointing to deleted AWS S3 buckets allow subdomain takeover**

AWS S3 subdomain takeover is one of the most common and impactful takeover vectors. When an S3 bucket is deleted but the CNAME record remains, attackers can recreate the bucket and serve arbitrary content on the victim's subdomain. Attack chain: (1) Enumerate subdomains via passive/active DNS, (2) Identify CNAME records pointing to s3.amazonaws.com or s3-region.amazonaws.com, (3) Check if bucket exists - HTTP 404 with 'NoSuchBucket' code indicates deleted bucket, (4) Create S3 bucket with same name in same region, (5) Configure static website hosting, (6) Serve malicious content (phishing, malware, defacement). Detection: Regular subdomain enumeration with S3 takeover checks (subjack, subzy, nuclei). Tools: subjack (50+ providers), subzy (fast verification), nuclei templates (http/takeovers/aws-s3.yaml). Mitigation: Delete CNAME records before deleting S3 buckets, use infrastructure-as-code for DNS management, enable S3 bucket versioning, monitor for dangling DNS records.

- *Disproof:* Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
- *Evidence:* high_confidence — [aws-s3-static-web](local://aws-s3-static-web); [cisa-subdomain-takeover](local://cisa-subdomain-takeover); [cisa.gov](https://www.cisa.gov/sites/default/files/publications/subdomain-takeover_508.pdf)

**Dangling CNAME to Azure Blob Storage (blob.core.windows.net) enables takeover via storage account recreation**

Azure Blob Storage subdomain takeover: CNAME records pointing to <account>.blob.core.windows.net. When storage account is deleted, the DNS name becomes available for reuse. Attack: (1) Find CNAME to blob.core.windows.net, (2) Check for 404 with 'The specified account does not exist' error, (3) Create Azure storage account with same name, (4) Enable static website hosting on $web container, (5) Serve malicious content. Detection: subjack Azure fingerprint ('The specified account does not exist'), subzy, nuclei (http/takeovers/azure.yaml). Unique Azure aspects: Storage account names must be globally unique (3-24 chars, lowercase/numbers), recreation requires same name availability. Mitigation: Delete CNAME before deleting storage account, use Azure DNS zones with infrastructure-as-code, monitor for dangling CNAMEs.

- *Disproof:* Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
- *Evidence:* high_confidence — [azure-static-web](local://azure-static-web); [azure-takeover-guidance](local://azure-takeover-guidance); [github.com](https://github.com/haccer/subjack)

**Cloudflare Workers subdomain takeover: unclaimed workers.dev or custom hostname pointing to deleted worker**

Cloudflare Workers takeover chain: (1) Subdomain CNAME points to <worker>.<account>.workers.dev or custom hostname, (2) Worker deleted but DNS record remains, (3) Attacker creates worker with same name in their account, (4) Attacker controls content served on victim subdomain, (5) Tools: subfinder, httpx, custom worker deployment script, (6) Impact: Full content control, cookie theft, phishing, (7) Real-world: Multiple bug bounty reports, (8) CVE: N/A (config), (9) Prevention: Remove DNS when deleting workers, monitor DNS for dangling CNAMEs, use Cloudflare zone lockdown.

- *Disproof:* Prevention measures implemented: Remove DNS when deleting workers, monitor DNS for dangling CNAMEs, use Cloudflare zone lockdown.
- *Evidence:* high_confidence — [blog.detectify.com](https://blog.detectify.com/2021/04/15/subdomain-takeover-cloudflare-workers/); [developers.cloudflare.com](https://developers.cloudflare.com/dns/manage-dns-records/how-to/create-dns-records/); [github.com](https://github.com/projectdiscovery/subfinder)

**GCP Cloud Run subdomain takeover: unclaimed custom domain mapping to deleted Cloud Run service**

GCP Cloud Run takeover chain: (1) Custom domain mapped to Cloud Run service via domain mapping, (2) Service deleted but domain mapping remains, (3) Attacker creates Cloud Run service with same name in same region, (4) Domain mapping resolves to attacker's service, (5) Tools: subfinder, httpx, gcloud run domain-mappings, (6) Impact: Full content control, cookie theft, (7) Real-world: Serverless migration leftovers, (8) CVE: N/A (config), (9) Prevention: Delete domain mapping before deleting service, monitor Cloud DNS, use gcloud run domain-mappings list --filter.

- *Disproof:* Prevention measures implemented: Delete domain mapping before deleting service, monitor Cloud DNS, use gcloud run domain-mappings list --filter.
- *Evidence:* high_confidence — [blog.assetnote.io](https://blog.assetnote.io/2021/09/20/subdomain-takeover-cloud-run/); [cloud.google.com](https://cloud.google.com/run/docs/mapping-custom-domains); [github.com](https://github.com/projectdiscovery/subfinder)

**NS record delegation takeover when authoritative nameserver domain expires or is misconfigured**

NS record takeover (nameserver delegation hijacking): When a domain's NS records delegate to a nameserver domain that expires or is misconfigured, attackers can register the nameserver domain and control DNS for the victim domain. Attack: (1) Enumerate NS records for target domain, (2) Check if NS domain is available for registration (expired), (3) Register the NS domain, (4) Set up authoritative nameservers, (5) Serve arbitrary DNS records for victim domain. Impact: Full control over all subdomains, email (MX), services. Detection: Monitor NS record changes, check NS domain expiration dates, use DNSSEC. Tools: dnsrecon NS enumeration, custom monitoring scripts. Mitigation: Use multiple NS providers, monitor domain expirations, enable DNSSEC, register NS domains for long periods.

- *Disproof:* Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
- *Evidence:* high_confidence — [blog.talosintelligence.com](https://blog.talosintelligence.com/2019/04/seaturtle.html); [cisa-dns-hijacking](local://cisa-dns-hijacking); [cisa.gov](https://www.cisa.gov/sites/default/files/publications/dns-hijacking_508.pdf)

**Fastly CDN CNAME takeover when service is deleted but domain mapping remains**

Fastly subdomain takeover: CNAME to <service>.global.prod.fastly.net or <service>.map.fastly.net. When Fastly service is deleted, the edge hostname becomes available. Attack: (1) Find CNAME to fastly.net, (2) Verify returns 'Fastly error: unknown domain' or 404, (3) Create Fastly service with same name, (4) Add domain, (5) Configure backend to attacker server. Detection: subjack fingerprint ('Fastly error: unknown domain'), subzy, nuclei (http/takeovers/fastly.yaml). Mitigation: Remove domain from Fastly before deleting service, remove CNAME from DNS.

- *Disproof:* Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
- *Evidence:* high_confidence — [docs.fastly.com](https://docs.fastly.com/en/guides/configuring-cname-records); [edoverflow-fastly](local://edoverflow-fastly); [fastly-cname-setup](local://fastly-cname-setup)

**Firebase Hosting CNAME takeover when project is deleted but custom domain remains**

Firebase subdomain takeover: CNAME to <project>.firebaseapp.com or <project>.web.app. When Firebase project is deleted, the hosting URL becomes available. Attack: (1) Find CNAME to firebaseapp.com/web.app, (2) Verify returns 'Site not found' or Firebase 404, (3) Create Firebase project with same name, (4) Add custom domain in Firebase Hosting, (5) Deploy content. Detection: subjack fingerprint ('Site not found'), subzy, nuclei (http/takeovers/firebase.yaml). Mitigation: Remove custom domain from Firebase before deleting project, remove CNAME from DNS.

- *Disproof:* Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
- *Evidence:* high_confidence — [edoverflow-firebase](local://edoverflow-firebase); [firebase-custom-domains](local://firebase-custom-domains); [firebase.google.com](https://firebase.google.com/docs/hosting/custom-domain)

**Shopify myshopify.com CNAME takeover when store is closed but domain remains**

Shopify subdomain takeover: CNAME to <store>.myshopify.com. When store is closed/paused, the myshopify.com subdomain becomes available. Attack: (1) Find CNAME to myshopify.com, (2) Verify store returns 'Sorry, this shop is currently unavailable', (3) Create Shopify store with same name, (4) Add custom domain, (5) Serve content. Detection: subjack fingerprint ('Sorry, this shop is currently unavailable'), subzy, nuclei (http/takeovers/shopify.yaml). Mitigation: Remove custom domain in Shopify admin before closing store, remove CNAME from DNS.

- *Disproof:* Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
- *Evidence:* high_confidence — [edoverflow-shopify](local://edoverflow-shopify); [github.com](https://github.com/haccer/subjack); [hackerone-shopify-reports](local://hackerone-shopify-reports)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## False-positive rejection

_No verified fp_rule items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Reconnaissance signals, Validation, False-positive rejection, Known bypasses, Chaining, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
