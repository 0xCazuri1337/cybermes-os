<!-- GENERATED from db/wks.db — do not edit -->
# Web Cache Poisoning

> surface: `web` · CWE: 444 · OWASP: A04:2021
> maturity: **researching** — 11 items, 11 supported, 2 FP rules, 0 chains

Unkeyed attacker input is reflected into a response the cache stores and serves to others.

**Aliases:** cache poisoning, web cache poisoning

## Signal

- **Detection methodology: identify unkeyed inputs reflected in response, verify cache key exclusion, poison cache, confirm clean request returns poisoned content**  
  `high_confidence` · score 0.909 · disproved by: False positives: reflection in non-cached responses (Cache-Control: no-store), reflection in error pages not served to victims, inputs that are actually keyed (Vary header present). Must verify cache hit on clean request with poisoned content.
  sources: <local://cache-poisoning-testing> · <local://nuclei-cache-poisoning> · <local://param-miner-cache>

## Technique

- **Host header poisoning via unkeyed Host header reflected in password reset links, canonical URLs, or OAuth redirects**  
  `high_confidence` · score 0.945 · disproved by: Applications using absolute URLs from configuration (not Host header) immune. Vary: Host on reset pages prevents. Cache-Control: no-store on security pages breaks chain. Some frameworks (Django, Rails) validate Host against ALLOWED_HOSTS.
  sources: <local://django-allowed-hosts> · <local://host-header-cache-poisoning> · <local://host-header-reset>
- **JSONP callback parameter reflected without validation enables cache poisoning with arbitrary JavaScript execution**  
  `high_confidence` · score 0.945 · disproved by: Validating callback against allowlist (alphanumeric only) prevents. Cache key including callback parameter prevents. Content-Type: application/json (not javascript) prevents execution. CORS/headers preventing cross-origin embedding mitigates.
  sources: <local://jsonp-cache-poisoning> · <local://jsonp-security-risks> · <local://legacy-jsonp-vulns>
- **Unkeyed HTTP headers (X-Forwarded-Host, X-Forwarded-Server, X-Host, Forwarded) reflected in response enable cache poisoning by manipulating cache key**  
  `high_confidence` · score 0.945 · disproved by: Applications using relative URLs only are immune. Cache keys including all request headers (Vary: *) prevent poisoning. Vary: X-Forwarded-Host specifically mitigates. Some CDNs strip or normalize Forwarded headers.
  sources: <local://http-cache-poisoning-attacks> · <local://kettle-cache-poisoning> · <local://portswigger-cache-poisoning>
- **Unkeyed query parameters reflected in response (e.g., utm_source, ref, callback, next) enable cache poisoning when cache key excludes them**  
  `high_confidence` · score 0.945 · disproved by: Cache keys including full query string prevent. Parameters not reflected in response are harmless. CDNs with 'cache everything' including query string mitigate. Application using POST for state-changing operations immune.
  sources: <local://cloudflare-query-cache> · <local://query-param-cache-poisoning> · <local://varnish-cache-key>
- **X-Forwarded-Proto header poisoning forces HTTPS->HTTP downgrade in cached responses, enabling mixed-content or credential theft**  
  `high_confidence` · score 0.909 · disproved by: Applications using request.scheme (from TLS termination) instead of header are immune. Vary: X-Forwarded-Proto prevents. HSTS prevents browser HTTP downgrade. Cache-Control: no-store on pages generating scheme-sensitive URLs.
  sources: <local://https-downgrade-cache-poisoning> · <local://tls-termination-headers> · <local://x-forwarded-proto-poisoning>

## Fp Rule

- **False positive: Vary header includes the reflected input, making it part of cache key**  
  `high_confidence` · score 0.8455 · disproved by: N/A - false positive rule.
  sources: <local://cdn-cache-key-behavior> · <local://vary-header-spec> · <local://vary-prevents-poisoning>
- **False positive: input reflected in response but response not cached (Cache-Control: no-store, private, no-cache)**  
  `high_confidence` · score 0.818 · disproved by: N/A - false positive rule.
  sources: <local://cache-control-directives> · <local://cache-poisoning-false-positives> · <local://http-caching-spec>

## Chain Link

- **Cache poisoning chains with OAuth hijacking when redirect_uri or state parameter reflected in cached authorization response**  
  `high_confidence` · score 0.945 · disproved by: PKCE with unpoisoned verifier breaks chain. Authorization servers typically use Cache-Control: no-store on /authorize. Short authorization code TTL (10-30s) limits window. State parameter validation prevents CSRF but not cache poisoning.
  sources: <local://oauth-cache-poisoning> · <local://oauth-code-theft> · <local://oauth-security>
- **Cache poisoning chains with reflected XSS to create stored-like XSS via poisoned cache**  
  `high_confidence` · score 0.945 · disproved by: CSP with strict script-src prevents execution. Short cache TTL limits window. XSS in non-cacheable response breaks chain. Input validation/sanitization breaks chain at source.
  sources: <local://cache-poisoning-xss-chain> · <local://reflected-stored-xss-cache> · <local://xss-cache-poisoning-chain>
- **Cache poisoning chains with DOM clobbering when poisoned response injects HTML elements with id/name attributes clobbering JavaScript variables**  
  `high_confidence` · score 0.854 · disproved by: Applications without DOM clobbering gadgets immune. CSP preventing inline HTML injection mitigates. Cache-Control: no-store breaks chain. HTML sanitization of reflected input breaks chain.
  sources: <local://dom-clobbering> · <local://dom-clobbering-cache-poisoning> · <local://html-injection-dom-clobbering>

## Known gaps

Not yet satisfied: `items`, `chain`, `skill`
