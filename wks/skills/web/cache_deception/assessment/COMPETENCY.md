# Methodology — Web Cache Deception

> Derived from 10 verified items. Regenerate with `python -m wks.methodgen --class cache_deception --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** A cache stores a personalised response under a key that other users can request.

**References.** CWE-444 · A04:2021

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Reconnaissance signals

_What to look for while mapping the surface, and where each signal tells you the rest of the procedure is worth running._

**Detection methodology: append static extensions to authenticated endpoints, compare cache headers across sessions, verify personalized content in cached response**

Systematic detection of cache deception: 1) Map authenticated endpoints (profile, dashboard, API, settings). 2) For each endpoint, test variations: append .css, .js, .jpg, .png, .woff, .svg, .ico, .txt, .json, .xml; test encoded variants (%2Ecss, .css%20, ..css); test query string variants (?cb=.css). 3) For each variation, make authenticated request, record response headers (Cache-Control, Age, X-Cache, CF-Cache-Status, X-Cache-Hits). 4) Make unauthenticated/clean-session request to same URL, compare headers and body. 5) If clean session receives personalized content with cache hit indicators (Age > 0, X-Cache: HIT), vulnerability confirmed. 6) Enumerate leaked data types. Tools: custom curl scripts, ffuf with cache header extraction, nuclei cache-deception templates.

- *Disproof:* False positives: cache hits on truly static resources, CDN caching non-personalized error pages, stale cache from previous legitimate static content. Must verify personalized content in response body.
- *Evidence:* high_confidence — [cache-deception-methodology](local://cache-deception-methodology); [cache-deception-tools](local://cache-deception-tools); [nuclei-cache-deception](local://nuclei-cache-deception)

## 2. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Cached personalized pages leak CSRF tokens enabling cross-site request forgery against victims**

When cache deception exposes a personalized page containing a CSRF token (in meta tag, hidden form field, or JavaScript variable), the attacker can harvest valid tokens for any user who visits the cached URL. The token remains valid until the user's session rotates or the cache expires. Attack chain: 1) Identify cacheable personalized endpoint with CSRF token. 2) Prime cache by visiting URL with attacker session. 3) Lure victim to cached URL (phishing, link sharing). 4) Extract CSRF token from cached response. 5) Use token in forged request from victim's browser context. Impact: Full account takeover if CSRF protection is sole defense. Testing: Verify CSRF token in cached response, confirm token works cross-session, measure cache TTL.

- *Disproof:* Per-request CSRF tokens (rotated per page load) mitigate. SameSite cookies prevent cross-origin forged requests. Short cache TTL limits exposure window.
- *Evidence:* high_confidence — [cache-deception-csrf](local://cache-deception-csrf); [csrf-token-caching](local://csrf-token-caching); [owasp-csrf](local://owasp-csrf)

**Web cache deception via static file extension in path causes personalized responses to be cached and served to other users**

Cache deception occurs when a reverse proxy or CDN caches responses based on URL path patterns (e.g., .css, .js, .jpg extensions) without considering whether the response is personalized. An attacker crafts a URL like /account/profile.css or /api/user/data.jpg that routes to a personalized endpoint but matches the cache's static-file rule. The cache stores the personalized response (containing PII, CSRF tokens, session data) under the static extension key. Subsequent requests for that URL from any user return the cached personalized response. Key indicators: cache-control headers allowing caching (public, max-age), personalized endpoints accepting path traversal or extension spoofing, lack of Vary: Cookie header. Testing: append .css/.js/.jpg to authenticated endpoints, check if response is cached (age header, hit via different session), verify personalized content leaks.

- *Disproof:* Not all extensions trigger caching - depends on proxy/CDN configuration. Endpoints with proper Vary: Cookie or Cache-Control: private/no-store are immune. Some frameworks normalize paths before routing, stripping extensions.
- *Evidence:* high_confidence — [akamai-cache-deception](local://akamai-cache-deception); [cache-deception-gil](local://cache-deception-gil); [portswigger-cache-deception](local://portswigger-cache-deception)

**Path normalization differences between reverse proxy and backend allow cache deception via encoded paths or double extensions**

Reverse proxies (nginx, Apache, Varnish, CDNs) and application backends often normalize URL paths differently. An attacker exploits this mismatch: the proxy sees a static extension (/.css) and applies caching rules, while the backend normalizes the path (decoding %2F, resolving .., stripping duplicate extensions) and routes to a personalized endpoint. Examples: /account/profile%2Ecss (URL-encoded dot), /account/profile.css%20 (trailing space), /account/profile..css (double extension), /account/profile/.css (trailing slash confusion). Testing: fuzz path variations with encoded characters, double extensions, trailing delimiters; compare proxy cache behavior vs backend routing; verify personalized content cached under static key.

- *Disproof:* Modern proxies often normalize before cache key calculation. Backend frameworks may reject malformed paths. Requires specific proxy/backend combination.
- *Evidence:* high_confidence — [bhusa19-cache-deception](local://bhusa19-cache-deception); [nginx-cache-key](local://nginx-cache-key); [path-normalization-bypass](local://path-normalization-bypass)

**Cached personalized responses expose PII including email, name, address, phone, and account identifiers**

Cache deception's primary impact is PII exfiltration at scale. Personalized pages (profile, dashboard, account settings, order history) contain structured PII that gets cached under static keys. Attacker primes cache once, then harvests PII from any number of victims who access the cached URL. No victim interaction beyond visiting a link required. Data types leaked: email, full name, phone, billing/shipping addresses, partial credit card (last 4), account numbers, order history, subscription details. GDPR/CCPA impact: mass exposure of personal data without breach of application logic. Testing: Identify personalized endpoints, verify cache deception, enumerate PII fields in cached response, assess cache TTL and geographic distribution.

- *Disproof:* Endpoints without PII (health checks, public content) have no impact. Proper cache headers prevent caching. User-specific cache keys (including session ID in key) prevent cross-user leakage.
- *Evidence:* high_confidence — [gdpr-cache-deception](local://gdpr-cache-deception); [paypal-cache-deception](local://paypal-cache-deception); [pii-exposure-cache-deception](local://pii-exposure-cache-deception)

**API endpoints returning JSON without proper Cache-Control headers can be cached by CDNs treating them as static resources**

Modern SPAs and mobile apps fetch personalized data via API endpoints (/api/user/profile, /api/account/settings). CDNs and reverse proxies may cache these responses if they lack explicit Cache-Control: private, no-store or Vary: Cookie headers, especially when the API sits behind a CDN configured to cache 'static' content by default. Attack: request API endpoint with session, observe response cached (Age header, X-Cache: HIT), access same URL from different session/IP, receive cached personalized JSON. Indicators: missing Cache-Control, missing Vary: Cookie, CDN default caching rules matching API paths, API responses with PII/tokens. Testing: authenticate, hit API endpoint, check cache headers, repeat from clean session, verify data leak.

- *Disproof:* APIs with proper Cache-Control: private, no-store, must-revalidate are immune. CDNs respecting Vary: Cookie won't serve cached personalized responses. Some CDNs default to no-cache for non-GET or authenticated requests.
- *Evidence:* high_confidence — [api-cache-deception](local://api-cache-deception); [cloudflare-api-caching](local://cloudflare-api-caching); [fastly-cache-deception](local://fastly-cache-deception)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 3. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**False positive: cached error page (404, 500) served from cache appears as cache hit**

When a personalized endpoint returns an error (404, 500, 403) and that error page is cached, subsequent requests show cache hit headers. The error page itself contains no personalized data. Verification: check response status code (4xx/5xx), verify body is generic error template without user data. If status is error and body lacks PII, it is a false positive. Note: some applications return 200 OK with error content - must inspect body, not just status.

- *Disproof:* N/A - false positive rule.
- *Evidence:* high_confidence — [cached-error-pages](local://cached-error-pages); [error-page-cache-fp](local://error-page-cache-fp); [error-page-caching](local://error-page-caching)

**False positive: cache hit on legitimate static resource (CSS, JS, image) not personalized content**

CDNs and proxies legitimately cache static resources. A cache hit (Age > 0, X-Cache: HIT) on a URL ending in .css/.js/.jpg does not indicate vulnerability if the response body is actually a static resource (valid CSS/JS/image content, no personalized data). Verification: inspect response body for personalized markers (user email, name, ID, CSRF token, session-specific data). If body matches expected static content type and contains no user-specific data, it is a false positive. Automated check: content-type header matches extension, body parses as valid CSS/JS/image, no PII patterns in body.

- *Disproof:* N/A - this is a false positive rule, not a vulnerability claim.
- *Evidence:* high_confidence — [cache-deception-fp-classification](local://cache-deception-fp-classification); [cdn-caching-bp](local://cdn-caching-bp); [static-resource-caching](local://static-resource-caching)

## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 4. Chaining

_How this class escalates when combined with others. Each step is anchored to a promoted item._

**Cache deception chains with session hijacking when cached response contains session identifiers or tokens**

Cached personalized responses may contain session identifiers: session IDs in URL (legacy), session tokens in JavaScript variables, JWT in localStorage initialization code, or cookies set via Set-Cookie header (if cached). Attacker harvests these from cached response and uses them for session hijacking. Chain: 1) Cache deception on endpoint leaking session material. 2) Prime cache. 3) Victim visits cached URL. 4) Attacker extracts session token from cached response (or victim's browser sends it if in URL). 5) Attacker uses token to impersonate victim. Impact: Full account takeover. Note: Modern apps rarely put session IDs in response body, but JWT in JS initialization and session tokens in meta tags occur.

- *Disproof:* HttpOnly cookies prevent JavaScript access. Short session TTL limits usefulness. Token binding (IP, User-Agent) prevents reuse. Cache-Control: no-store on session-bearing endpoints breaks chain.
- *Evidence:* high_confidence — [cache-deception-ato](local://cache-deception-ato); [session-hijack-cached-tokens](local://session-hijack-cached-tokens); [session-leak-cache](local://session-leak-cache)

**Cache deception chains with XSS when cached personalized response contains reflected XSS payload**

If a personalized endpoint reflects user input without sanitization (XSS) AND is cacheable via cache deception, the XSS payload gets cached and served to all victims accessing the poisoned URL. Chain: 1) Find XSS in personalized endpoint (reflected in profile, search, etc.). 2) Confirm cache deception on same endpoint. 3) Craft XSS payload URL with static extension. 4) Prime cache with payload (attacker visits). 5) Lure victims to cached URL - XSS executes in their context with their session. Impact: Stored-like XSS from reflected vulnerability, mass exploitation. Requires: XSS in personalized endpoint + cache deception on same endpoint + cache TTL sufficient for victim acquisition.

- *Disproof:* CSP blocking inline scripts mitigates. HttpOnly cookies prevent session theft via XSS. Short cache TTL limits window. XSS in non-personalized endpoint breaks chain.
- *Evidence:* high_confidence — [cache-deception-xss-chain](local://cache-deception-xss-chain); [reflected-stored-xss-cache](local://reflected-stored-xss-cache); [xss-cache-deception-chain](local://xss-cache-deception-chain)

## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Validation, Known bypasses, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
