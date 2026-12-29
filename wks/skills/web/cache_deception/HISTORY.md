# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 28 (supported 28), FP rules 7, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-06 15:07 — 148 diff lines
- items: 10 (supported 4), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- cache_deception@current
+++ cache_deception@new
@@ -15,130 +15,31 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 444 · OWASP A04:2021
-> evidence: 28 items, 28 supported, 7 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 10 items, 4 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
 A cache stores a personalised response under a key that other users can request.
 
 **Also called:** cache deception, web cache deception
 
 
-## Prerequisites (do not start without these)
+## Recon signals (where to look)
 
-- Web cache deception requires a shared intermediary cache sitting between the client and the origin, because a browser-local cache is dedicated to one user and can never hand one identity's response to another.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is wrong, and no shared cache is in front of the path, if: every response to the authenticated request carries a restrictive Set-Cookie directive and no Age or cache-hit header on any fetch; a second, unrelated user session receives their own distinct personalised body rather than the first user's; or the origin is reached directly with no intermediary hop visible in response headers, timing, or server configuration, so nothing outside the browser holds a copy. Any of those removes the shared-store precondition the whole class rests on.
-  - Sources: <https://httpwg.org/specs/rfc9111.html> · <https://academy.hackthebox.com/course/preview/abusing-http-misconfigurations>
+- Detection methodology: append static extensions to authenticated endpoints, compare cache headers across sessions, verify personalized content in cached response  _(merged 1 duplicate row(s))_
+  - **Disproof:** False positives: cache hits on truly static resources, CDN caching non-personalized error pages, stale cache from previous legitimate static content. Must verify personalized content in response body.
+  - Sources: <local://cache-deception-tools> · <local://nuclei-cache-deception>
 
 ## Techniques (what to change)
 
-- 5.8% of Tranco Top 50k sites have caches that send no `Age`/`X-Cache` headers; paired HTTP/2 multiplexed requests (cache-busted vs not) reveal caching by timing (89.6% accuracy), and 1,020 of those hidden caches are WCD-susceptible. DIGEST validation assumes visible cache headers.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** Paired timing shows no consistent cache-busted vs non-busted delta (statistical test negative), or the deceptive URL is never served from cache to a second identity.
-  - Sources: <https://github.com/Golim/hidden-web-caches-discovery> · <https://dl.acm.org/doi/10.1145/3678890.3678931>
-- A cache rule like `/share/*` (path-prefix, not extension) caches anything under that prefix; the CDN does not decode/normalize `%2F..%2F` but the origin does, so `/share/%2F..%2Fapi/auth/session` is cached under `/share/` yet serves `/api/auth/session` — leaking auth tokens (ChatGPT ATO). Escapes the rule's intended scope, not just a static-extension trick.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** CDN and origin both decode/normalize identically, or the cache rule requires a real static extension / the traversal returns 404 and is not cached; a second anonymous request does not return the victim token.
-  - Sources: <https://portswigger.net/research/top-10-web-hacking-techniques-of-2024> · <https://nokline.github.io/bugbounty/2024/02/04/ChatGPT-ATO.html>
-- Delimiters (`$`, `;`, `%23`, `%3f`, `%0a`, `%00`) that are delimiters on the origin but not the cache (or vice-versa) let a static-directory rule (`/assets/`, `/static/`) match while the origin resolves `/assets/..%2fprofile` to the dynamic profile — full confidentiality compromise, incl. Nginx-behind-Cloudflare and Azure cases. Distinct from DIGEST's single `;` variant.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** Cache and origin share identical delimiter parsing and dot-segment resolution; the deceptive URL is not stored or the anonymous replay returns a public/login page, not the private body.
-  - Sources: <https://portswigger.net/research/gotta-cache-em-all> · <https://infocondb.org/con/def-con/def-con-32/gotta-cache-em-all-bending-the-rules-of-web-cache-exploitation>
-- When a cache keys only on method and target URI while the origin varies its response on an unkeyed request header or a path segment below a dynamic one, requesting an attacker-chosen suffix under a victim-visible URI stores the attacker's personalised body under a key other users will request.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is wrong, and this is not cache deception, if the origin refuses or strips the unkeyed input rather than reflecting it into the body; the response carries a Vary that includes the reflected header and the cache honours it, so the poisoned response is stored under a different key; the response carries Cache-Control: private or no-store, or the request carried a session the shared cache refuses to store; the canary never reappears on a clean fetch from a second session; or the appended path suffix is routed by the origin to a handler that ignores the dynamic segment entirely. Reproduce the cross-identity read before calling it deception.
-  - Sources: <https://academy.hackthebox.com/course/preview/abusing-http-misconfigurations> · <https://portswigger.net/web-security/host-header/exploiting>
-
-## Tests
-
-- A cache deception test is proven when the cache misinterprets a request as a static resource and stores the private response, because the stored response is then served to the attacker.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the static-path request does not return private content and matches the public control, so the cache did not store private data. The distinguishing check is the cached response versus the baseline.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Web_Cache_Security_Cheat_Sheet.html> · <https://portswigger.net/web-security/web-cache-deception>
-- A web cache deception is proven when a request with a static-looking path extension causes the cache to store a dynamic private response, which a later anonymous request then retrieves from the cache.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the deceptive URL is not stored by the cache, or the later anonymous request returns a public response rather than the private body, so the private content was never cached The distinguishing check is the body returned to the anonymous request for the deceptive URL versus the private baseline body If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/web-cache-deception>
-- A web cache deception variant is proven when a path normalization discrepancy between cache and origin makes the cache treat a dynamic response as a static resource worth caching.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the normalization variant is handled identically by cache and origin and the private response is not cached, so no discrepancy exists to exploit The distinguishing check is the cache headers of the normalization-variant response versus the cache headers of the baseline response for the same resource If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/web-cache-deception>
-- To decide this case, observe: How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (cache_deception.bypass.a_static_extension_allowlist_defeats_the_naive_payload_but_not_the_catch_all_route) states the full boundary.
-  - Sources: <https://httpwg.org/specs/rfc9111.html> · <https://portswigger.net/web-security/web-cache-deception> · <https://developers.cloudflare.com/cache/how-to/cache-rules/settings/>
-- Web cache deception is proved by requesting a non-existent path with a sensitive file extension and observing the sensitive response cached for that path.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the deceptive path returns 404 and is not cached, and a second request for that path returns no sensitive data.
-  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/web-cache-deception>
-
-## Validation bar (how to prove it)
-
-- An unauthenticated probe whose path differs from a user's request only by a decoy suffix, yet returns that user's response body from a shared cache, proves cache deception.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the suffixed unauthenticated probe returns 401, an empty body, or a response with no Age header from a shared cache, then no cache deception is present and the difference was ordinary authorization.
-  - Sources: <https://httpwg.org/specs/rfc9111.html> · <https://www.w3.org/TR/fetch-metadata/> · <https://portswigger.net/web-security/web-cache-deception>
-- Web cache deception is proved by a second request for the same URL, made with a different or absent session, returning the first client's data — the shared cached object is the evidence, not the fact that the URL contains an extension.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false when the cache varies on a header or cookie and the second client sends a different one, in which case a different object is legitimately served and the deception has not occurred; the test must hold the cache-key components constant while changing only the identity.
-  - Sources: <https://developers.cloudflare.com/cache/how-to/cache-rules/settings/> · <https://firebase.google.com/docs/hosting/full-config>
-
-## False-positive rules (when to reject it)
-
-- A repeat request for a public, unauthenticated, immutable asset returning an Age header and a CDN edge name is the caching layer working as designed, not cache deception: nothing in the response is personalised to the requester.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The rule is wrong, and it IS deception, if: an authenticated response to the same URL returns content the anonymous request does not receive, and that content is then served to the anonymous or to a second authenticated identity; a Set-Cookie, session identifier, personal name, account balance, or internal hostname from the first identity appears in the cached copy served to another; or the response is stored despite Cache-Control: private or Set-Cookie with a no-store attribute, which is a caching-policy failure rather than intended behaviour. The discriminator is always cross-identity content, never the cache header itself.
-  - Sources: <https://httpwg.org/specs/rfc9111.html> · <https://academy.hackthebox.com/course/preview/abusing-http-misconfigurations>
-- Appending a fake static extension to a path and getting a 200 is not web cache deception on its own; the finding requires the cached body to contain the requesting user's data, because a static-file miss that returns the application's normal 404 page caches only public content.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The rule is wrong when the origin serves the same dynamic content for any path that merely looks static — a single-page app shell, a catch-all rewrite, or a server that ignores unknown extensions — in which case the cached object is the authenticated user's page and the deception is real even though nothing about the path was ever a static file.
-  - Sources: <https://httpwg.org/specs/rfc9111.html> · <https://developers.cloudflare.com/cache/how-to/configure-cache-status-code/>
-- Reject a cache_deception finding until it is distinguished from the adjacent behaviour this class also covers. "When a shared cache keys only on method and target URI and the origin varies a personalised page on an unkeyed input, one attacker-requested URI stores the attacker's own rendered session for every later visitor, converting a cache-key..." and "When a cache keys only on method and target URI while the origin varies its response on an unkeyed request header or a path segment below a dynamic one, requesting an attacker-chosen suffix under a victim-visible URI stores the attacker's..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "When a cache keys only on method and target URI while the origin varie" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
-  - Sources: <https://httpwg.org/specs/rfc9111.html> · <https://academy.hackthebox.com/course/preview/abusing-http-misconfigurations> · <https://portswigger.net/web-security/web-cache-deception>
-
-## Evidence requirements
-
-- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: When a cache keys only on method and target URI while the origin varies its response on an unkeyed request header or a path segment below a dynamic one, requesting an attacker-chosen suffix under a victim-visible URI stores the attacker's...  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (cache_deception.fp_rule.auto.derived) states the full boundary.
-  - Sources: <https://httpwg.org/specs/rfc9111.html> · <https://academy.hackthebox.com/course/preview/abusing-http-misconfigurations> · <https://portswigger.net/web-security/web-cache-deception>
-- The observation that distinguishes cache deception from ordinary caching is a cache HIT served for a URL that the origin never had as a static file, since a normal cache entry is only ever created for a resource the origin actually produced.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false when the origin does have a matching static file and the deception succeeded on a different URL form, or when the edge reports the HIT for a request whose cache lookup was actually a revalidation rather than a stored object; the X-Cache/AGE header values and the file inventory must both be captured before treating the HIT as evidence.
-  - Sources: <https://developers.cloudflare.com/cache/how-to/cache-rules/settings/> · <https://developers.cloudflare.com/cache/how-to/configure-cache-status-code/> · <https://firebase.google.com/docs/hosting/full-config>
-
-## Variants
-
-- A cache deception variant abuses a delimiter discrepancy, so a semicolon in the path is treated as a delimiter by the origin but as part of the path by the cache, letting a static extension ride along to the cache while the origin returns the dynamic profile.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the cache and origin interpret the semicolon identically and the replay is a miss, showing no delimiter discrepancy exists.
-  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/web-cache-deception>
-- A cache deception variant abuses a normalization discrepancy, so an encoded path traversal sequence is decoded and resolved by one parser but not the other, letting the cache store a dynamic response under a static path.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so both parsers normalize the encoded sequence identically and the replay is a miss, showing no normalization discrepancy.
-  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/web-cache-deception>
-- A cache deception variant appends a static file extension to a dynamic path, so the cache stores the private profile response as if it were a static resource and serves it to later unauthenticated requests.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the unauthenticated replay receives a login page or a cache miss, showing the profile response was not stored under the static rule.
-  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/web-cache-deception>
-- A cache deception variant exploits a cache key that excludes user identity, so a response generated for one authenticated user is served to a different user from the cache.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when user B receives user B's own response rather than user A's cached body, so identity is part of the cache key or personalized responses are not cached The distinguishing check is the body returned to user B for the identical URL versus the body generated for user A If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/web-cache-deception>
-- A cache deception variant exploits a query parameter discrepancy where the cache ignores a parameter the origin uses to select personalized content, causing the personalized response to be cached under a shared key.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when removing the selecting parameter produces a generic response rather than the cached personalized body, so the parameter is part of the cache key The distinguishing check is the body for the parameter-less request as another user versus the personalized baseline body If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/web-cache-deception>
-- A cache deception variant exploits extension-based cache rules, where the cache stores any response whose path ends in a static extension even when the origin served dynamic private content.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when responses behind static extensions are not cached when they contain dynamic private content, so the cache rule is not purely extension-based The distinguishing check is the anonymous retrieval body for the extension URL versus the private baseline body, compared with the no-extension control If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/web-cache-deception>
-
-## Defence bypasses
-
-- An origin-side rule that refuses to serve responses for paths ending in a static extension closes the naive deception payload but not the same attack through a catch-all route, because a rewrite that maps every unmatched path to the application handler still returns the user's page under a cacheable URL.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The rule is false when the application genuinely has no catch-all and returns its own 404 for unknown static-looking paths, or when the cache key itself includes the path in a way that cannot be reused — then the naive payload and its variants both fail and the allowlist holds.
-  - Sources: <https://httpwg.org/specs/rfc9111.html> · <https://portswigger.net/web-security/web-cache-deception> · <https://developers.cloudflare.com/cache/how-to/cache-rules/settings/>
-
-## Chaining opportunities
-
-- When a shared cache keys only on method and target URI and the origin varies a personalised page on an unkeyed input, one attacker-requested URI stores the attacker's own rendered session for every later visitor, converting a cache-key weakness into cross-user session compromise rather than a self-inflicted reflection.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The chain is refuted if any link fails: the deployment has no shared cache in front of the personalised path, so the stored copy never reaches a second user; the response carries Cache-Control: private or Set-Cookie with no-store, which stops the shared tier storing it; Vary correctly names the unkeyed input and the cache honours it, splitting the stored responses by that header; or the personalised page carries no session-dependent content, so the second visitor receives an identical body and nothing is disclosed. Demonstrate the cross-identity read before asserting takeover.
... (truncated)
```

## 2026-12-06 15:37 — 24 diff lines
- items: 10 (supported 6), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- cache_deception@current
+++ cache_deception@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 444 · OWASP A04:2021
-> evidence: 10 items, 4 supported, 0 FP rules, 0 chains
+> evidence: 10 items, 6 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: items, fp_rules, chain, skill
 
 A cache stores a personalised response under a key that other users can request.
@@ -31,6 +31,12 @@
 
 ## Techniques (what to change)
 
+- API endpoints returning JSON without proper Cache-Control headers can be cached by CDNs treating them as static resources  _(merged 1 duplicate row(s))_
+  - **Disproof:** APIs with proper Cache-Control: private, no-store, must-revalidate are immune. CDNs respecting Vary: Cookie won't serve cached personalized responses. Some CDNs default to no-cache for non-GET or authenticated requests.
+  - Sources: <local://cloudflare-api-caching> · <local://fastly-cache-deception>
+- Cached personalized pages leak CSRF tokens enabling cross-site request forgery against victims  _(merged 1 duplicate row(s))_
+  - **Disproof:** Per-request CSRF tokens (rotated per page load) mitigate. SameSite cookies prevent cross-origin forged requests. Short cache TTL limits exposure window.
+  - Sources: <local://cache-deception-csrf> · <local://owasp-csrf>
 - Cached personalized responses expose PII including email, name, address, phone, and account identifiers  _(merged 1 duplicate row(s))_
   - **Disproof:** Endpoints without PII (health checks, public content) have no impact. Proper cache headers prevent caching. User-specific cache keys (including session ID in key) prevent cross-user leakage.
   - Sources: <local://gdpr-cache-deception> · <local://paypal-cache-deception>
```

## 2026-12-06 16:18 — 57 diff lines
- items: 10 (supported 9), FP rules 1, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- cache_deception@current
+++ cache_deception@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 444 · OWASP A04:2021
-> evidence: 10 items, 6 supported, 0 FP rules, 0 chains
+> evidence: 10 items, 9 supported, 1 FP rules, 0 chains
 > maturity: **researching** — missing: items, fp_rules, chain, skill
 
 A cache stores a personalised response under a key that other users can request.
@@ -27,25 +27,40 @@
 
 - Detection methodology: append static extensions to authenticated endpoints, compare cache headers across sessions, verify personalized content in cached response  _(merged 1 duplicate row(s))_
   - **Disproof:** False positives: cache hits on truly static resources, CDN caching non-personalized error pages, stale cache from previous legitimate static content. Must verify personalized content in response body.
-  - Sources: <local://cache-deception-tools> · <local://nuclei-cache-deception>
+  - Sources: <local://cache-deception-methodology> · <local://cache-deception-tools> · <local://nuclei-cache-deception>
 
 ## Techniques (what to change)
 
 - API endpoints returning JSON without proper Cache-Control headers can be cached by CDNs treating them as static resources  _(merged 1 duplicate row(s))_
   - **Disproof:** APIs with proper Cache-Control: private, no-store, must-revalidate are immune. CDNs respecting Vary: Cookie won't serve cached personalized responses. Some CDNs default to no-cache for non-GET or authenticated requests.
-  - Sources: <local://cloudflare-api-caching> · <local://fastly-cache-deception>
+  - Sources: <local://api-cache-deception> · <local://cloudflare-api-caching> · <local://fastly-cache-deception>
 - Cached personalized pages leak CSRF tokens enabling cross-site request forgery against victims  _(merged 1 duplicate row(s))_
   - **Disproof:** Per-request CSRF tokens (rotated per page load) mitigate. SameSite cookies prevent cross-origin forged requests. Short cache TTL limits exposure window.
-  - Sources: <local://cache-deception-csrf> · <local://owasp-csrf>
+  - Sources: <local://cache-deception-csrf> · <local://csrf-token-caching> · <local://owasp-csrf>
 - Cached personalized responses expose PII including email, name, address, phone, and account identifiers  _(merged 1 duplicate row(s))_
   - **Disproof:** Endpoints without PII (health checks, public content) have no impact. Proper cache headers prevent caching. User-specific cache keys (including session ID in key) prevent cross-user leakage.
-  - Sources: <local://gdpr-cache-deception> · <local://paypal-cache-deception>
+  - Sources: <local://gdpr-cache-deception> · <local://paypal-cache-deception> · <local://pii-exposure-cache-deception>
 - Path normalization differences between reverse proxy and backend allow cache deception via encoded paths or double extensions  _(merged 1 duplicate row(s))_
   - **Disproof:** Modern proxies often normalize before cache key calculation. Backend frameworks may reject malformed paths. Requires specific proxy/backend combination.
-  - Sources: <local://bhusa19-cache-deception> · <local://nginx-cache-key>
+  - Sources: <local://bhusa19-cache-deception> · <local://nginx-cache-key> · <local://path-normalization-bypass>
 - Web cache deception via static file extension in path causes personalized responses to be cached and served to other users  _(merged 1 duplicate row(s))_
   - **Disproof:** Not all extensions trigger caching - depends on proxy/CDN configuration. Endpoints with proper Vary: Cookie or Cache-Control: private/no-store are immune. Some frameworks normalize paths before routing, stripping extensions.
   - Sources: <local://akamai-cache-deception> · <local://cache-deception-gil> · <local://portswigger-cache-deception>
+
+## False-positive rules (when to reject it)
+
+- False positive: cache hit on legitimate static resource (CSS, JS, image) not personalized content  _(merged 1 duplicate row(s))_
+  - **Disproof:** N/A - this is a false positive rule, not a vulnerability claim.
+  - Sources: <local://cache-deception-fp-classification> · <local://cdn-caching-bp> · <local://static-resource-caching>
+
+## Chaining opportunities
+
+- Cache deception chains with XSS when cached personalized response contains reflected XSS payload  _(merged 1 duplicate row(s))_
+  - **Disproof:** CSP blocking inline scripts mitigates. HttpOnly cookies prevent session theft via XSS. Short cache TTL limits window. XSS in non-personalized endpoint breaks chain.
+  - Sources: <local://cache-deception-xss-chain> · <local://reflected-stored-xss-cache> · <local://xss-cache-deception-chain>
+- Cache deception chains with session hijacking when cached response contains session identifiers or tokens  _(merged 1 duplicate row(s))_
+  - **Disproof:** HttpOnly cookies prevent JavaScript access. Short session TTL limits usefulness. Token binding (IP, User-Agent) prevents reuse. Cache-Control: no-store on session-bearing endpoints breaks chain.
+  - Sources: <local://cache-deception-ato> · <local://session-hijack-cached-tokens> · <local://session-leak-cache>
 
 
 ## Hunt procedure
```

## 2026-12-06 16:23 — 23 diff lines
- items: 10 (supported 10), FP rules 2, chains 0, state researching
- still missing: items, chain, skill

```diff
--- cache_deception@current
+++ cache_deception@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 444 · OWASP A04:2021
-> evidence: 10 items, 9 supported, 1 FP rules, 0 chains
-> maturity: **researching** — missing: items, fp_rules, chain, skill
+> evidence: 10 items, 10 supported, 2 FP rules, 0 chains
+> maturity: **researching** — missing: items, chain, skill
 
 A cache stores a personalised response under a key that other users can request.
 
@@ -52,6 +52,9 @@
 - False positive: cache hit on legitimate static resource (CSS, JS, image) not personalized content  _(merged 1 duplicate row(s))_
   - **Disproof:** N/A - this is a false positive rule, not a vulnerability claim.
   - Sources: <local://cache-deception-fp-classification> · <local://cdn-caching-bp> · <local://static-resource-caching>
+- False positive: cached error page (404, 500) served from cache appears as cache hit  _(merged 1 duplicate row(s))_
+  - **Disproof:** N/A - false positive rule.
+  - Sources: <local://cached-error-pages> · <local://error-page-cache-fp> · <local://error-page-caching>
 
 ## Chaining opportunities
 
```
