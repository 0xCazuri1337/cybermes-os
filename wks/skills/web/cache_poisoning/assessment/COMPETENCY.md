# Methodology — Web Cache Poisoning

> Derived from 11 verified items. Regenerate with `python -m wks.methodgen --class cache_poisoning --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** Unkeyed attacker input is reflected into a response the cache stores and serves to others.

**References.** CWE-444 · A04:2021

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Reconnaissance signals

_What to look for while mapping the surface, and where each signal tells you the rest of the procedure is worth running._

**Detection methodology: identify unkeyed inputs reflected in response, verify cache key exclusion, poison cache, confirm clean request returns poisoned content**

Systematic cache poisoning detection: 1) Crawl application, identify all reflection points (headers, query params, cookies in response body). 2) For each reflection point, test if input is unkeyed: send two requests with different values for the input, same cache key (URL, method, standard headers). If both return same cached response (Age header, cache hit), input is unkeyed. 3) For unkeyed reflected inputs, craft poisoned payload (malicious host, XSS, redirect). 4) Send poisoned request, verify response contains payload. 5) Send clean request (without poison), verify response contains poisoned content (cache hit). 6) Assess impact: what does poisoned response affect (redirects, links, scripts, meta tags)? Tools: Param Miner (Burp), custom cache poisoning scripts, nuclei cache-poisoning templates. Key headers to test: Host, X-Forwarded-Host, X-Forwarded-Server, X-Host, Forwarded, X-Forwarded-Proto, X-Original-URL, X-Rewrite-URL. Key parameters: next, redirect, callback, url, return_to, target.

- *Disproof:* False positives: reflection in non-cached responses (Cache-Control: no-store), reflection in error pages not served to victims, inputs that are actually keyed (Vary header present). Must verify cache hit on clean request with poisoned content.
- *Evidence:* high_confidence — [cache-poisoning-testing](local://cache-poisoning-testing); [nuclei-cache-poisoning](local://nuclei-cache-poisoning); [param-miner-cache](local://param-miner-cache)

## 2. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Host header poisoning via unkeyed Host header reflected in password reset links, canonical URLs, or OAuth redirects**

Host header poisoning is a high-impact cache poisoning variant where the Host header (or X-Forwarded-Host) is reflected in security-critical locations: password reset email links, OAuth redirect_uri, canonical tags, Open Graph meta tags, or password reset token generation. Attacker poisons cache with malicious Host: evil.com, victim requests password reset, receives email with poisoned link pointing to evil.com, attacker captures reset token. Chain: cache poisoning -> password reset token theft -> account takeover. Testing: send request with Host: attacker.com, check reset link in response, verify cache serves poisoned link to clean request. Requires: cacheable reset page, Host header reflected in reset link, no Vary: Host.

- *Disproof:* Applications using absolute URLs from configuration (not Host header) immune. Vary: Host on reset pages prevents. Cache-Control: no-store on security pages breaks chain. Some frameworks (Django, Rails) validate Host against ALLOWED_HOSTS.
- *Evidence:* high_confidence — [django-allowed-hosts](local://django-allowed-hosts); [host-header-cache-poisoning](local://host-header-cache-poisoning); [host-header-reset](local://host-header-reset)

**JSONP callback parameter reflected without validation enables cache poisoning with arbitrary JavaScript execution**

Legacy JSONP endpoints reflect the callback parameter directly into the response: callback=alert(1) returns alert(1)({...}). If the cache key excludes the callback parameter, attacker poisons cache with malicious callback, victims requesting clean JSONP endpoint receive executable JavaScript. Modern impact: JSONP largely deprecated but still exists in analytics, ads, legacy APIs. Testing: find JSONP endpoints (?callback=, ?jsonp=, ?cb=), verify callback reflected, check cache key excludes parameter, poison with callback=exfiltrateData, verify clean request executes payload. Chain: cache poisoning + JSONP -> stored XSS via cache.

- *Disproof:* Validating callback against allowlist (alphanumeric only) prevents. Cache key including callback parameter prevents. Content-Type: application/json (not javascript) prevents execution. CORS/headers preventing cross-origin embedding mitigates.
- *Evidence:* high_confidence — [jsonp-cache-poisoning](local://jsonp-cache-poisoning); [jsonp-security-risks](local://jsonp-security-risks); [legacy-jsonp-vulns](local://legacy-jsonp-vulns)

**Unkeyed HTTP headers (X-Forwarded-Host, X-Forwarded-Server, X-Host, Forwarded) reflected in response enable cache poisoning by manipulating cache key**

Cache poisoning via unkeyed headers occurs when an application reflects headers like X-Forwarded-Host, X-Forwarded-Server, X-Host, or Forwarded into the response body (e.g., in absolute URLs, redirect locations, canonical links) but the cache key does not include these headers. Attacker sends request with malicious header (X-Forwarded-Host: evil.com), response contains poisoned content (absolute URLs pointing to evil.com), cache stores response under victim's cache key (which lacks the header). Subsequent victims receive poisoned response. Key indicators: application reflects host headers in response, cache key based only on URL/method/standard headers, no Vary on unkeyed headers. Testing: send request with X-Forwarded-Host: attacker.com, check if response contains attacker.com in links/redirects, verify cache stores poisoned response (Age header, repeat request without header gets poisoned content).

- *Disproof:* Applications using relative URLs only are immune. Cache keys including all request headers (Vary: *) prevent poisoning. Vary: X-Forwarded-Host specifically mitigates. Some CDNs strip or normalize Forwarded headers.
- *Evidence:* high_confidence — [http-cache-poisoning-attacks](local://http-cache-poisoning-attacks); [kettle-cache-poisoning](local://kettle-cache-poisoning); [portswigger-cache-poisoning](local://portswigger-cache-poisoning)

**Unkeyed query parameters reflected in response (e.g., utm_source, ref, callback, next) enable cache poisoning when cache key excludes them**

Applications often reflect query parameters in responses (redirect targets, JavaScript callbacks, form actions, canonical URLs) but CDNs/proxies may exclude these from cache keys by default. Attacker crafts URL with poisoned parameter (?next=https://evil.com, ?callback=alert(1), ?utm_source=<script>), response reflects it, cache stores under base URL key. Victims requesting clean URL receive poisoned response. High-value parameters: next, redirect, return_to, callback, jsonp, url, uri, target, destination, goto. Testing: identify reflected query parameters, check if cache key includes them (Vary header, CDN config), send poisoned request, verify clean request returns poisoned content. Note: some CDNs (Cloudflare, Fastly) include query string in cache key by default; others (Akamai, custom Varnish) may not.

- *Disproof:* Cache keys including full query string prevent. Parameters not reflected in response are harmless. CDNs with 'cache everything' including query string mitigate. Application using POST for state-changing operations immune.
- *Evidence:* high_confidence — [cloudflare-query-cache](local://cloudflare-query-cache); [query-param-cache-poisoning](local://query-param-cache-poisoning); [varnish-cache-key](local://varnish-cache-key)

**X-Forwarded-Proto header poisoning forces HTTPS->HTTP downgrade in cached responses, enabling mixed-content or credential theft**

Applications behind TLS-terminating proxies often use X-Forwarded-Proto to generate scheme-relative or absolute URLs. If this header is unkeyed and reflected, attacker sends X-Forwarded-Proto: http, response contains http:// URLs (redirects, canonical, asset links), cache stores under HTTPS cache key. Victims on HTTPS receive HTTP links causing mixed-content warnings or credential transmission over HTTP. Testing: send request with X-Forwarded-Proto: http on HTTPS endpoint, check if response URLs use http://, verify clean HTTPS request gets poisoned HTTP URLs. Impact: mixed-content breaks CSP, credentials sent over HTTP if forms use poisoned action URLs.

- *Disproof:* Applications using request.scheme (from TLS termination) instead of header are immune. Vary: X-Forwarded-Proto prevents. HSTS prevents browser HTTP downgrade. Cache-Control: no-store on pages generating scheme-sensitive URLs.
- *Evidence:* high_confidence — [https-downgrade-cache-poisoning](local://https-downgrade-cache-poisoning); [tls-termination-headers](local://tls-termination-headers); [x-forwarded-proto-poisoning](local://x-forwarded-proto-poisoning)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 3. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**False positive: Vary header includes the reflected input, making it part of cache key**

If the response includes Vary: <header-name> for a reflected header, or the cache key implicitly includes query parameters (default for many CDNs), the input is keyed and cache poisoning via that input is prevented. Verification: check response Vary header for the tested input name. For query parameters, check CDN configuration or test if different parameter values produce different cache entries (no cache hit across values). If Vary includes the input or cache key distinguishes values, it is a false positive.

- *Disproof:* N/A - false positive rule.
- *Evidence:* high_confidence — [cdn-cache-key-behavior](local://cdn-cache-key-behavior); [vary-header-spec](local://vary-header-spec); [vary-prevents-poisoning](local://vary-prevents-poisoning)

**False positive: input reflected in response but response not cached (Cache-Control: no-store, private, no-cache)**

Reflection of unkeyed input only enables cache poisoning if the response is actually cached. Responses with Cache-Control: no-store, private, no-cache, must-revalidate, or max-age=0 are not stored by compliant caches. Verification: check response headers for caching directives. If any directive prevents caching, cache poisoning is not possible regardless of reflection. Note: some buggy caches may ignore directives - but this is a cache bug, not application vulnerability.

- *Disproof:* N/A - false positive rule.
- *Evidence:* high_confidence — [cache-control-directives](local://cache-control-directives); [cache-poisoning-false-positives](local://cache-poisoning-false-positives); [http-caching-spec](local://http-caching-spec)

## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 4. Chaining

_How this class escalates when combined with others. Each step is anchored to a promoted item._

**Cache poisoning chains with OAuth hijacking when redirect_uri or state parameter reflected in cached authorization response**

OAuth authorization endpoints often reflect redirect_uri and state parameters in the response (authorization page, consent screen, redirect). If these are unkeyed and the authorization page is cacheable, attacker poisons cache with malicious redirect_uri. Victim initiates OAuth flow, gets poisoned authorization page, authorizes, redirected to attacker.com with authorization code. Attacker exchanges code for token. Chain: cache poisoning on /authorize endpoint -> poisoned redirect_uri -> authorization code theft -> account takeover. Requires: cacheable /authorize endpoint, unkeyed redirect_uri/state reflection, no PKCE (or PKCE verifier also poisoned). Testing: check /authorize cache headers, test redirect_uri reflection, verify cache key exclusion.

- *Disproof:* PKCE with unpoisoned verifier breaks chain. Authorization servers typically use Cache-Control: no-store on /authorize. Short authorization code TTL (10-30s) limits window. State parameter validation prevents CSRF but not cache poisoning.
- *Evidence:* high_confidence — [oauth-cache-poisoning](local://oauth-cache-poisoning); [oauth-code-theft](local://oauth-code-theft); [oauth-security](local://oauth-security)

**Cache poisoning chains with reflected XSS to create stored-like XSS via poisoned cache**

When cache poisoning affects a response that reflects user input without sanitization (XSS vector), the poisoned XSS payload becomes cached and executes for all victims. Chain: 1) Find reflected XSS in cacheable response (search, error page, JSONP). 2) Confirm cache poisoning on same endpoint (unkeyed input reflected). 3) Craft poisoned request with XSS payload in unkeyed input. 4) Prime cache. 5) Victims accessing clean URL execute XSS. Impact: Reflected XSS becomes persistent for cache TTL. Requires: reflected XSS + cacheable response + unkeyed reflected input + no CSP blocking. High-value targets: search pages, error pages, API endpoints with JSONP.

- *Disproof:* CSP with strict script-src prevents execution. Short cache TTL limits window. XSS in non-cacheable response breaks chain. Input validation/sanitization breaks chain at source.
- *Evidence:* high_confidence — [cache-poisoning-xss-chain](local://cache-poisoning-xss-chain); [reflected-stored-xss-cache](local://reflected-stored-xss-cache); [xss-cache-poisoning-chain](local://xss-cache-poisoning-chain)

**Cache poisoning chains with DOM clobbering when poisoned response injects HTML elements with id/name attributes clobbering JavaScript variables**

If cache poisoning injects HTML elements with id or name attributes (via reflected input in response body), and the page has DOM clobbering gadgets, the poisoned cache serves clobbering payload to all victims. Chain: 1) Find DOM clobbering gadget in application (script using window.<id> or document.<name>). 2) Find cacheable page reflecting unkeyed input in HTML body. 3) Poison cache with payload creating clobbering element (<img id='config' src='x'>). 4) Victims load poisoned page, clobbering executes. Impact: Logic bypass, configuration override, potential RCE if gadget allows. Rare but high-impact when both conditions met.

- *Disproof:* Applications without DOM clobbering gadgets immune. CSP preventing inline HTML injection mitigates. Cache-Control: no-store breaks chain. HTML sanitization of reflected input breaks chain.
- *Evidence:* high_confidence — [dom-clobbering](local://dom-clobbering); [dom-clobbering-cache-poisoning](local://dom-clobbering-cache-poisoning); [html-injection-dom-clobbering](local://html-injection-dom-clobbering)

## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Validation, Known bypasses, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
