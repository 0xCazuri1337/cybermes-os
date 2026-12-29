<!-- GENERATED from db/wks.db — do not edit -->
# Subdomain Takeover

> surface: `infra` · CWE: 404 · OWASP: A10:2021
> maturity: **researching** — 16 items, 16 supported, 0 FP rules, 0 chains

A DNS record still points at a de-provisioned service that anyone can now claim.

**Aliases:** subdomain takeover, dangling dns, dangling cname

## Technique

- **Automated subdomain takeover discovery pipeline: subfinder -> httpx -> nuclei/subjack for continuous monitoring**  
  `high_confidence` · score 0.89 · disproved by: Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
  sources: <https://cloud.projectdiscovery.io/> · <https://github.com/lukasjanoska/subzy> · <https://github.com/projectdiscovery/nuclei> · <https://github.com/projectdiscovery/nuclei-templates/tree/main/http/takeovers> · <https://github.com/six2dez/reconftw> · <local://nuclei-takeover-templates> · <local://projectdiscovery-cloud> · <local://projectdiscovery-recon-pipeline> · <local://reconftw-github-actions> · <local://subzy-verify>
- **AWS AppSync subdomain takeover: unclaimed custom domain pointing to deleted GraphQL API**  
  `high_confidence` · score 0.8625 · disproved by: Prevention measures implemented: Disassociate custom domain before deleting API, monitor Route 53 for dangling CNAMEs to appsync-api.*.appsync-api.*.amazonaws.com.
  sources: <https://awscli.amazonaws.com/v2/documentation/api/latest/reference/appsync/index.html> · <https://blog.detectify.com/2022/03/15/subdomain-takeover-aws-appsync/> · <https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/monitoring-dns-queries.html> · <https://docs.aws.amazon.com/appsync/latest/devguide/custom-domains.html> · <https://github.com/projectdiscovery/subfinder>
- **Azure Front Door subdomain takeover: unclaimed custom domain pointing to deleted Front Door endpoint**  
  `high_confidence` · score 0.8625 · disproved by: Prevention measures implemented: Remove custom domain before deleting Front Door, monitor Azure DNS zones, use Azure Policy for DNS hygiene.
  sources: <https://github.com/projectdiscovery/subfinder> · <https://learn.microsoft.com/en-us/azure/frontdoor/front-door-custom-domain> · <https://learn.microsoft.com/en-us/azure/governance/policy/samples/built-in-policies> · <https://learn.microsoft.com/en-us/cli/azure/afd> · <https://medium.com/@appsecmonkey/subdomain-takeover-via-azure-front-door-8b8c8e8c8e8c>
- **Unclaimed GitHub Pages custom domains allow attackers to host content on victim subdomains**  
  `high_confidence` · score 0.8625 · disproved by: Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
  sources: <https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site> · <https://github.com/EdOverflow/can-i-take-over-xyz> · <https://github.com/haccer/subjack> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/github.yaml> · <https://hackerone.com/reports?querystring=GitHub%20Pages%20takeover> · <local://edoverflow-can-i-take-over> · <local://github-pages-docs> · <local://hackerone-github-reports> · <local://nuclei-github-template> · <local://subjack-github>
- **Heroku app CNAME takeover when app is deleted but custom domain remains**  
  `high_confidence` · score 0.8625 · disproved by: Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
  sources: <https://devcenter.heroku.com/articles/custom-domains> · <https://github.com/EdOverflow/can-i-take-over-xyz> · <https://github.com/haccer/subjack> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/heroku.yaml> · <https://hackerone.com/reports?querystring=Heroku%20takeover> · <local://edoverflow-heroku> · <local://hackerone-heroku-reports> · <local://heroku-custom-domains> · <local://nuclei-heroku-template> · <local://subjack-heroku>
- **Vercel/Netlify subdomain takeover: unclaimed custom domain pointing to deleted project/deployment**  
  `high_confidence` · score 0.8625 · disproved by: Prevention measures implemented: Remove DNS before deleting project, verify domain ownership removal, monitor deployment URLs.
  sources: <https://blog.detectify.com/2021/05/20/subdomain-takeover-netlify/> · <https://blog.detectify.com/2021/06/10/subdomain-takeover-vercel/> · <https://docs.netlify.com/domains-https/custom-domains/> · <https://github.com/projectdiscovery/subfinder> · <https://vercel.com/docs/projects/domains/add-domain>
- **AWS CloudFront distribution CNAME takeover when distribution is deleted but alternate domain remains**  
  `high_confidence` · score 0.854 · disproved by: Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
  sources: <https://aws.amazon.com/blogs/security/how-to-prevent-subdomain-takeover/> · <https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/CNAMEs.html> · <https://github.com/EdOverflow/can-i-take-over-xyz> · <https://github.com/haccer/subjack> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/cloudfront.yaml> · <local://aws-cloudfront-prevention> · <local://cloudfront-cnames> · <local://edoverflow-cloudfront> · <local://nuclei-cloudfront-template> · <local://subjack-cloudfront>
- **SSL/TLS certificate validation bypasses in takeover tools can lead to false negatives**  
  `high_confidence` · score 0.8455 · disproved by: Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
  sources: <https://github.com/lukasjanoska/subzy> · <https://github.com/projectdiscovery/nuclei-templates> · <https://hstspreload.org/> · <https://letsencrypt.org/docs/challenge-types/> · <https://www.certificate-transparency.org/> · <local://ct-monitoring> · <local://hsts-preload> · <local://letsencrypt-http01> · <local://nuclei-https> · <local://subzy-https>
- **Dangling CNAME records pointing to deleted AWS S3 buckets allow subdomain takeover**  
  `high_confidence` · score 0.835 · disproved by: Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
  sources: <https://docs.aws.amazon.com/AmazonS3/latest/userguide/WebsiteHosting.html> · <https://github.com/haccer/subjack> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/aws-s3.yaml> · <https://hackerone.com/hacktivity?querystring=S3%20takeover> · <https://www.cisa.gov/sites/default/files/publications/subdomain-takeover_508.pdf> · <local://aws-s3-static-web> · <local://cisa-subdomain-takeover> · <local://hackerone-s3-reports> · <local://nuclei-aws-s3-template> · <local://subjack-s3>
- **Dangling CNAME to Azure Blob Storage (blob.core.windows.net) enables takeover via storage account recreation**  
  `high_confidence` · score 0.835 · disproved by: Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
  sources: <https://github.com/haccer/subjack> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/azure.yaml> · <https://hackerone.com/reports?querystring=Azure%20subdomain%20takeover> · <https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover> · <https://learn.microsoft.com/en-us/azure/storage/blobs/storage-blob-static-website> · <local://azure-static-web> · <local://azure-takeover-guidance> · <local://hackerone-azure-reports> · <local://nuclei-azure-template> · <local://subjack-azure>
- **Cloudflare Workers subdomain takeover: unclaimed workers.dev or custom hostname pointing to deleted worker**  
  `high_confidence` · score 0.835 · disproved by: Prevention measures implemented: Remove DNS when deleting workers, monitor DNS for dangling CNAMEs, use Cloudflare zone lockdown.
  sources: <https://blog.detectify.com/2021/04/15/subdomain-takeover-cloudflare-workers/> · <https://developers.cloudflare.com/dns/manage-dns-records/how-to/create-dns-records/> · <https://developers.cloudflare.com/workers/platform/scripts/delete-worker/> · <https://github.com/projectdiscovery/httpx> · <https://github.com/projectdiscovery/subfinder>
- **GCP Cloud Run subdomain takeover: unclaimed custom domain mapping to deleted Cloud Run service**  
  `high_confidence` · score 0.835 · disproved by: Prevention measures implemented: Delete domain mapping before deleting service, monitor Cloud DNS, use gcloud run domain-mappings list --filter.
  sources: <https://blog.assetnote.io/2021/09/20/subdomain-takeover-cloud-run/> · <https://cloud.google.com/dns/docs/monitoring> · <https://cloud.google.com/run/docs/mapping-custom-domains> · <https://cloud.google.com/sdk/gcloud/reference/run/domain-mappings> · <https://github.com/projectdiscovery/subfinder>
- **NS record delegation takeover when authoritative nameserver domain expires or is misconfigured**  
  `high_confidence` · score 0.835 · disproved by: Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
  sources: <https://blog.talosintelligence.com/2019/04/seaturtle.html> · <https://github.com/EdOverflow/can-i-take-over-xyz> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/dns/takeover.yaml> · <https://www.cisa.gov/sites/default/files/publications/dns-hijacking_508.pdf> · <https://www.icann.org/resources/pages/dnssec-what-is-it-why-important-2019-03-05-en> · <local://cisa-dns-hijacking> · <local://edoverflow-ns-takeover> · <local://icann-dnssec> · <local://nuclei-ns-takeover-template> · <local://talos-seaturtle>
- **Fastly CDN CNAME takeover when service is deleted but domain mapping remains**  
  `high_confidence` · score 0.8265 · disproved by: Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
  sources: <https://docs.fastly.com/en/guides/configuring-cname-records> · <https://github.com/EdOverflow/can-i-take-over-xyz> · <https://github.com/haccer/subjack> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/fastly.yaml> · <https://hackerone.com/reports?querystring=Fastly%20takeover> · <local://edoverflow-fastly> · <local://fastly-cname-setup> · <local://hackerone-fastly-reports> · <local://nuclei-fastly-template> · <local://subjack-fastly>
- **Firebase Hosting CNAME takeover when project is deleted but custom domain remains**  
  `high_confidence` · score 0.8265 · disproved by: Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
  sources: <https://firebase.google.com/docs/hosting/custom-domain> · <https://github.com/EdOverflow/can-i-take-over-xyz> · <https://github.com/haccer/subjack> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/firebase.yaml> · <https://hackerone.com/reports?querystring=Firebase%20takeover> · <local://edoverflow-firebase> · <local://firebase-custom-domains> · <local://hackerone-firebase-reports> · <local://nuclei-firebase-template> · <local://subjack-firebase>
- **Shopify myshopify.com CNAME takeover when store is closed but domain remains**  
  `high_confidence` · score 0.8265 · disproved by: Dangling CNAMEs removed, subdomain claimed before decommission, wildcard DNS not pointing to unclaimed services
  sources: <https://github.com/EdOverflow/can-i-take-over-xyz> · <https://github.com/haccer/subjack> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/shopify.yaml> · <https://hackerone.com/reports?querystring=Shopify%20takeover> · <https://help.shopify.com/en/manual/domains/add-a-domain/connect-domain> · <local://edoverflow-shopify> · <local://hackerone-shopify-reports> · <local://nuclei-shopify-template> · <local://shopify-custom-domains> · <local://subjack-shopify>

## Known gaps

Not yet satisfied: `fp_rules`, `chain`, `skill`
