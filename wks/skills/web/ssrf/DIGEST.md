<!-- GENERATED from db/wks.db — do not edit -->
# Server-Side Request Forgery

> surface: `web` · CWE: CWE-918 · OWASP: A10:2021
> maturity: **researching** — 1 items, 1 supported, 0 FP rules, 0 chains

The server fetches a URL influenced by the attacker, crossing a trust boundary into networks the attacker cannot reach directly.

**Aliases:** ssrf, server side request forgery, blind ssrf, cloud metadata ssrf

## Technique

- **SSRF to RCE: Server-Side Request Forgery chaining to cloud metadata, internal services, and RCE via Redis, Elasticsearch, etc.**  
  `high_confidence` · score 0.8625 · disproved by: Deny internal IPs, allowlist destinations, no raw URL fetch, network segmentation, IMDSv2
  sources: <local://cloud-metadata-ssrf> · <local://gopherus-tool> · <local://owasp-ssrf> · <local://ssrf-redis-rce> · <local://ssrfmap-tool>

## Known gaps

Not yet satisfied: `items`, `supported_items`, `fp_rules`, `chain`, `skill`
