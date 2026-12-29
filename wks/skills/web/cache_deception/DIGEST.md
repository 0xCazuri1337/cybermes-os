<!-- GENERATED from db/wks.db — do not edit -->
# Web Cache Deception

> surface: `web` · CWE: 444 · OWASP: A04:2021
> maturity: **researching** — 10 items, 10 supported, 2 FP rules, 0 chains

A cache stores a personalised response under a key that other users can request.

**Aliases:** cache deception, web cache deception

## Signal

- **Detection methodology: append static extensions to authenticated endpoints, compare cache headers across sessions, verify personalized content in cached response**  
  `high_confidence` · score 0.909 · disproved by: False positives: cache hits on truly static resources, CDN caching non-personalized error pages, stale cache from previous legitimate static content. Must verify personalized content in response body.
  sources: <local://cache-deception-methodology> · <local://cache-deception-tools> · <local://nuclei-cache-deception>

## Technique

- **Cached personalized pages leak CSRF tokens enabling cross-site request forgery against victims**  
  `high_confidence` · score 0.945 · disproved by: Per-request CSRF tokens (rotated per page load) mitigate. SameSite cookies prevent cross-origin forged requests. Short cache TTL limits exposure window.
  sources: <local://cache-deception-csrf> · <local://csrf-token-caching> · <local://owasp-csrf>
- **Web cache deception via static file extension in path causes personalized responses to be cached and served to other users**  
  `high_confidence` · score 0.945 · disproved by: Not all extensions trigger caching - depends on proxy/CDN configuration. Endpoints with proper Vary: Cookie or Cache-Control: private/no-store are immune. Some frameworks normalize paths before routing, stripping extensions.
  sources: <local://akamai-cache-deception> · <local://cache-deception-gil> · <local://portswigger-cache-deception>
- **Path normalization differences between reverse proxy and backend allow cache deception via encoded paths or double extensions**  
  `high_confidence` · score 0.9175 · disproved by: Modern proxies often normalize before cache key calculation. Backend frameworks may reject malformed paths. Requires specific proxy/backend combination.
  sources: <local://bhusa19-cache-deception> · <local://nginx-cache-key> · <local://path-normalization-bypass>
- **Cached personalized responses expose PII including email, name, address, phone, and account identifiers**  
  `high_confidence` · score 0.9175 · disproved by: Endpoints without PII (health checks, public content) have no impact. Proper cache headers prevent caching. User-specific cache keys (including session ID in key) prevent cross-user leakage.
  sources: <local://gdpr-cache-deception> · <local://paypal-cache-deception> · <local://pii-exposure-cache-deception>
- **API endpoints returning JSON without proper Cache-Control headers can be cached by CDNs treating them as static resources**  
  `high_confidence` · score 0.909 · disproved by: APIs with proper Cache-Control: private, no-store, must-revalidate are immune. CDNs respecting Vary: Cookie won't serve cached personalized responses. Some CDNs default to no-cache for non-GET or authenticated requests.
  sources: <local://api-cache-deception> · <local://cloudflare-api-caching> · <local://fastly-cache-deception>

## Fp Rule

- **False positive: cached error page (404, 500) served from cache appears as cache hit**  
  `high_confidence` · score 0.873 · disproved by: N/A - false positive rule.
  sources: <local://cached-error-pages> · <local://error-page-cache-fp> · <local://error-page-caching>
- **False positive: cache hit on legitimate static resource (CSS, JS, image) not personalized content**  
  `high_confidence` · score 0.818 · disproved by: N/A - this is a false positive rule, not a vulnerability claim.
  sources: <local://cache-deception-fp-classification> · <local://cdn-caching-bp> · <local://static-resource-caching>

## Chain Link

- **Cache deception chains with session hijacking when cached response contains session identifiers or tokens**  
  `high_confidence` · score 0.9175 · disproved by: HttpOnly cookies prevent JavaScript access. Short session TTL limits usefulness. Token binding (IP, User-Agent) prevents reuse. Cache-Control: no-store on session-bearing endpoints breaks chain.
  sources: <local://cache-deception-ato> · <local://session-hijack-cached-tokens> · <local://session-leak-cache>
- **Cache deception chains with XSS when cached personalized response contains reflected XSS payload**  
  `high_confidence` · score 0.9175 · disproved by: CSP blocking inline scripts mitigates. HttpOnly cookies prevent session theft via XSS. Short cache TTL limits window. XSS in non-personalized endpoint breaks chain.
  sources: <local://cache-deception-xss-chain> · <local://reflected-stored-xss-cache> · <local://xss-cache-deception-chain>

## Known gaps

Not yet satisfied: `items`, `chain`, `skill`
