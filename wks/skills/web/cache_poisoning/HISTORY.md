# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 36 (supported 36), FP rules 12, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-06 15:07 — 185 diff lines
- items: 11 (supported 4), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- cache_poisoning@current
+++ cache_poisoning@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 444 · OWASP A04:2021
-> evidence: 36 items, 36 supported, 12 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 11 items, 4 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
 Unkeyed attacker input is reflected into a response the cache stores and serves to others.
 
@@ -25,159 +25,21 @@
 
 ## Recon signals (where to look)
 
-- A request header or parameter that changes the response body but is absent from the cache key is the precondition for web cache poisoning.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the response is identical with and without the header, or the cache refuses to store the response (no freshness information, cache-control no-store), there is no poisoning primitive.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Web_Cache_Security_Cheat_Sheet.html> · <https://snyk.io/blog/cache-poisoning-in-popular-open-source-packages/>
+- Detection methodology: identify unkeyed inputs reflected in response, verify cache key exclusion, poison cache, confirm clean request returns poisoned content  _(merged 1 duplicate row(s))_
+  - **Disproof:** False positives: reflection in non-cached responses (Cache-Control: no-store), reflection in error pages not served to victims, inputs that are actually keyed (Vary header present). Must verify cache hit on clean request with poisoned content.
+  - Sources: <local://nuclei-cache-poisoning> · <local://param-miner-cache>
 
 ## Techniques (what to change)
 
-- A cache considers a stored response "fresh", as defined in Section 4.2 , if it can be reused without "validation" (checking with the origin server to see if the cached response remains valid for this request).  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“A cache considers a stored response "fresh", as defined in Section 4.2 , if it c”) does not occur under a test that isolates that control.
-  - Sources: <https://httpwg.org/specs/rfc9111.html> · <https://www.proofpoint.com/us/blog/cloud-security/new-vulnerabilities-bypass-multi-factor-authentication-microsoft-365>
-- A fork branch name interpolated into a `pull_request_target` workflow shell step poisoned `actions/cache`; the release build restored the poisoned cache and published a crypto-miner wheel to PyPI via legitimate Trusted Publishing — provenance/Sigstore attestation reported "valid" because the payload was baked in before signing (Ultralytics v8.3.41/42, Dec 2024). Second wave used an unrevoked legacy PyPI token.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** The cache is not restored across trust boundaries / branch names are not interpolated into shell, and the published hash matches a clean rebuild; or the token was revoked and provenance covers the actual bytes.
-  - Sources: <https://safeguard.sh/resources/blog/ultralytics-pypi-compromise-december-2024> · <https://socket.dev/blog/ultralytics-pypi-package-compromised-through-github-actions-cache-poisoning>
-- A pre-authentication HTML cache poisoning vulnerability that reflects attacker-controlled input into a cached response lets a single unauthenticated request contaminate a shared cache and serve attacker content to later, unrelated visitors.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A cache layer configured with per-request cache keys and no reflected header or body reaching a stored response would refute the claim.
-  - Sources: <https://labs.watchtowr.com/cache-me-if-you-can-sitecore-experience-platform-cache-poisoning-to-rce/> · <https://www.fastly.com/blog/cache-me-if-you-can-http-cache-api-edition>
-- A request header that changes the response but is absent from the cache key is unkeyed input: the origin's response is stored under a key that does not include that header, so every later request whose key matches - regardless of the header value - is served the attacker's response.  _(merged 1 duplicate row(s))_
-  - **Disproof:** No poisoning when the response is not cacheable (no-store, or private without s-maxage/proxy-revalidate), when the Authorization request triggers a shared-cache prohibition, when the header is part of the cache key (Vary or the configured key), or when the origin rejects the header.
-  - Sources: <https://httpwg.org/specs/rfc9111.html> · <https://portswigger.net/web-security/web-cache-poisoning/exploiting-design-flaws>
-- A response with no explicit freshness directives (no Cache-Control max-age/s-maxage or Expires) is still a caching candidate: a shared cache may apply a heuristic expiration from other field values, so a poisoned entry without explicit directives can persist long after a naive 'not fresh' assessment and keep serving victims until the heuristic TTL expires.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the response carries explicit Cache-Control (no-store, no-cache, private without s-maxage) or the cache is configured to ignore heuristic freshness, or the entry predates the probe, the claim does not hold.
-  - Sources: <https://httpwg.org/specs/rfc9111.html> · <https://www.rfc-editor.org/rfc/rfc9110.html>
-- Although caching is an entirely OPTIONAL feature of HTTP, it can be assumed that reusing a cached response is desirable and that such reuse is the default behavior when no requirement or local configuration prevents it.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Although caching is an entirely OPTIONAL feature of HTTP, it can be assumed that”) does not occur under a test that isolates that control.
-  - Sources: <https://httpwg.org/specs/rfc9111.html> · <https://www.proofpoint.com/us/blog/cloud-security/new-vulnerabilities-bypass-multi-factor-authentication-microsoft-365>
-- If a cache receives a delta-seconds value greater than the greatest integer it can represent, or if any of its subsequent calculations overflows, the cache MUST consider the value to be 2147483648 (2 31 ) or the greatest positive integer it can conveniently represent.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“If a cache receives a delta-seconds value greater than the greatest integer it c”) does not occur under a test that isolates that control.
-  - Sources: <https://httpwg.org/specs/rfc9111.html> · <https://www.proofpoint.com/us/blog/cloud-security/new-vulnerabilities-bypass-multi-factor-authentication-microsoft-365>
-- No external CDN is needed: Next.js Pages Router misclassifies SSR as SSG via internal header `x-now-route-matches` + `__nextDataReq=1`, forcing `Cache-Control: s-maxage=31536000` on a dynamic response; reflected values (User-Agent, cookies) are then cached internally and served to all visitors (CVE-2024-46982). Related: 204-response caching DoS (CVE-2025-49826) and RSC-payload caching via missing `Vary` (15.3.0-15.3.3).  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** Patched version, App Router only, or Vercel deployment where the header is stripped; a crafted request returns `private,no-store` and a second clean request does not receive the poisoned JSON/204.
-  - Sources: <https://advisories.gitlab.com/pkg/npm/next/> · <https://zhero-web-sec.github.io/research-and-things/nextjs-cache-and-chains-the-stale-elixir>
-- Systems that forward GET bodies but exclude method/body from the cache key (Cloudflare, Varnish without `builtin.vcl` body-strip, Rack::Cache) let a `GET` with a form body override the URL parameter the origin reads, poisoning any parameter on a cacheable page (e.g. GitHub report-abuse redirect, Zendesk).  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** The CDN strips GET/HEAD bodies or the origin ignores GET bodies / rejects them with 4xx that is not cached; a fat-GET canary does not appear in a later clean cached response.
-  - Sources: <https://portswigger.net/kb/papers/c3wwniai/web-cache-entanglement.pdf> · <https://portswigger.net/research/web-cache-entanglement> · <https://snyk.io/blog/cache-poisoning-in-popular-open-source-packages/>
-- The cache key is the information a cache uses to choose a response and is composed from, at a minimum, the request method and target URI used to retrieve the stored response; the method determines under which circumstances that response can be used to satisfy a subsequent request.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The cache key is the information a cache uses to choose a response and is compos”) does not occur under a test that isolates that control.
-  - Sources: <https://httpwg.org/specs/rfc9111.html> · <https://www.proofpoint.com/us/blog/cloud-security/new-vulnerabilities-bypass-multi-factor-authentication-microsoft-365>
-- When a cached response is not fresh, it might still be reusable if validation can freshen it ( Section 4.3 ) or if the origin is unavailable ( Section 4.2.4 ).  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“When a cached response is not fresh, it might still be reusable if validation ca”) does not occur under a test that isolates that control.
-  - Sources: <https://httpwg.org/specs/rfc9111.html> · <https://www.proofpoint.com/us/blog/cloud-security/new-vulnerabilities-bypass-multi-factor-authentication-microsoft-365>
-- When a shared cache keys only on the request method and URI, or omits the Authorization header and Cookie from the key, an authenticated or personalized response can be stored under a shared key. A route that is cacheable for an authenticated request can then carry unkeyed attacker input, so the poisoned entry propagates to every user who hits the key, bypassing per-user boundaries.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the cache key includes Authorization/Cookie (Vary or a structured key), if the route is not cacheable for authenticated requests, or if the internal and external tiers key identically, the entry is separated and the claim does not hold.
-  - Sources: <https://httpwg.org/specs/rfc9111.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Web_Cache_Security_Cheat_Sheet.html> · <https://portswigger.net/web-security/web-cache-poisoning/exploiting-implementation-flaws/lab-web-cache-poisoning-internal>
-- When a site excludes a *specific* query parameter (e.g. `utm_*`, `_`) from the cache key via regex/substitution, URL-parsing quirks (second `?`, `!&`, separator left in key) let the attacker partially exclude *arbitrary* parameters, poisoning a reflected parameter without changing the cache key.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** The cache key is not rewritten by regex — the request is rewritten or the full query string is in the key; a cloaked request (`?q=help?_=payload&!&search=1`) hashes differently from the baseline and returns a miss / different key.
-  - Sources: <https://portswigger.net/kb/papers/c3wwniai/web-cache-entanglement.pdf> · <https://portswigger.net/research/web-cache-entanglement> · <https://snyk.io/blog/cache-poisoning-in-popular-open-source-packages/>
-
-## Tests
-
-- A poisoned web cache is proved when one cached response containing a payload is delivered as the distribution vehicle for a second vulnerability such as script injection or redirection.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not a finding if the injected script or redirect target never appears in the response served to a clean request, or if the only reflection is of a value the application intentionally renders from user data.
-  - Sources: <https://httpwg.org/specs/rfc9111.html> · <https://portswigger.net/web-security/web-cache-poisoning>
-- A route that is later marked Cache-Control: no-store can still serve previously stored poisoned entries, so a re-test performed only after the fix will report clean and mask an ongoing exposure.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the cache tier was purged as part of the fix, or the entries had already expired under their original freshness lifetime, or the marker is no longer reachable on the previously poisoned URL, then the response to the old poisoned request was itself affected and the re-test is meaningful. Note that a purge is exactly what a competent fix includes, so this item describes the verification requirement, not an assumption that the fix is incomplete.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Web_Cache_Security_Cheat_Sheet.html> · <https://nginx.org/en/docs/http/ngx_http_proxy_module.html>
-- To decide this case, observe: The observation is a header or query parameter reflected into the response body without appearing in the cache key, which is the precondition for a family of attacks that includes unkeyed header poisoning, unkeyed parameter poisoning, parameter cloaking, fat GET requests, and HTTP header oversize.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (cache_poisoning.fp_rule.unkeyed_reflection_without_second_keyed_request_is_not_poisoning) states the full boundary.
-  - Sources: <https://www.proofpoint.com/us/blog/cloud-security/new-vulnerabilities-bypass-multi-factor-authentication-microsoft-365> · <https://www.helpnetsecurity.com/2025/01/23/web-cache-vulnerability-scanner-detecting-web-cache-poisoning/>
-- To decide this case, observe: Where the origin sends no explicit caching directives, note that heuristic freshness may still apply, so absence of an Expires header is not evidence the entry is not cached.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (cache_poisoning.validation.replay_and_ttl) states the full boundary.
-  - Sources: <https://httpwg.org/specs/rfc9111.html> · <https://snyk.io/blog/how-to-avoid-web-cache-poisoning-attacks/>
-- Web cache poisoning is proved only when both phases are shown: an elicited harmful response is first produced, then that same response is served from the cache to later requests.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not a finding if the first phase produces only a benign reflection, or if the second phase serves a fresh back-end response rather than the cached poisoned bytes.
-  - Sources: <https://httpwg.org/specs/rfc9111.html> · <https://portswigger.net/web-security/web-cache-poisoning>
-- Web cache poisoning is proved using the cache equivalent-request behavior: a later request the cache considers equivalent receives the stored poisoned copy without contacting the back-end.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not a finding if the equivalent request contacts the back-end and returns a clean body, or if the two responses differ only in volatile headers such as date or request id.
-  - Sources: <https://httpwg.org/specs/rfc9111.html> · <https://portswigger.net/web-security/web-cache-poisoning>
-- Web cache poisoning is proved when a harmful HTTP response elicited from the back-end through an unkeyed input is served from the cache to a second, clean request that never carried the payload.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not a finding if the poisoned response is never served to a clean request, or if changing the unkeyed input never changes the response body on any request with the same cache key.
-  - Sources: <https://httpwg.org/specs/rfc9111.html> · <https://portswigger.net/web-security/web-cache-poisoning>
-
-## Validation bar (how to prove it)
-
-- Cache poisoning is proven only by replaying a clean request that carries none of the attacker's markers and observing the poisoned payload in the response, because the defining property is that the harmful response reaches a request the attacker did not craft.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the marker appears only on requests carrying the original header, or only for the same session, or the replay returns a fresh origin response with an Age or X-Cache MISS indicator, then nothing was stored and there is no poisoning to report. Equally, if a purge or a Cache-Control: no-store change between the two steps removed the entry, the replay proves nothing about the original design.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Web_Cache_Security_Cheat_Sheet.html> · <https://nginx.org/en/docs/http/ngx_http_proxy_module.html>
-- Confirm poisoning by replaying a clean request from a fresh session and checking the malicious body is served until the entry's freshness lifetime expires.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If a clean request from a fresh session receives the original unmodified body, or the poisoned body disappears immediately, nothing was stored and there is no poisoning.
-  - Sources: <https://httpwg.org/specs/rfc9111.html> · <https://snyk.io/blog/how-to-avoid-web-cache-poisoning-attacks/>
-
-## False-positive rules (when to reject it)
-
-- A cached response that contains one user's data and is served to a different user proves the cache key omits the identity context, but reporting it as web cache poisoning is a category error when the attacker contributed no input of their own to the stored response.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It IS poisoning if the attacker's own request contributed something to the stored response - a header value, a query parameter, or a body field that the origin reflected or used - and that contribution was excluded from the key while the entry was then replayed to other users. Show the attacker's marker in the stored body or in a generated URL and the poisoning classification is restored.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc9111.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Web_Cache_Security_Cheat_Sheet.html>
-- A reflected value on a response that the cache is never told to store (no-store/private, or a Vary/keying that always separates the responses) is not web cache poisoning: poisoning requires a shared cache to store the attacker's response and serve it to a different, uncorrupted victim request.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It IS poisoning when the attacker-supplied value is stored and then replayed verbatim to an independent victim request that did not send it - evidenced by a second request (fresh client, no attacker header) returning the attacker's payload, or an Age/X-Cache hit on an entry seeded by the attacker's request. The second, uncorrupted request is the whole test.
-  - Sources: <https://labs.watchtowr.com/cache-me-if-you-can-sitecore-experience-platform-cache-poisoning-to-rce/> · <https://www.zaproxy.org/docs/alerts/40039/>
-- A response that echoes an unkeyed header or parameter back to the requester is ordinary reflection; web cache poisoning requires a second request with a different cache key to be served the injected value out of the cache.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A second request carrying a different cache key and none of the injected input is served a response containing the primed header or parameter value, proving the value crossed from one client's request into another client's cached response.
-  - Sources: <https://www.proofpoint.com/us/blog/cloud-security/new-vulnerabilities-bypass-multi-factor-authentication-microsoft-365> · <https://www.helpnetsecurity.com/2025/01/23/web-cache-vulnerability-scanner-detecting-web-cache-poisoning/>
-- Calling a reflected host value 'web cache poisoning' overstates it unless a caching layer actually keys on that host value, so the report must show a cache in front or a backend that caches by the supplied host before the class can be claimed.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It IS cache poisoning when a shared cache keys responses on the attacker-supplied host or absolute URL and later serves that poisoned entry to other visitors; it is NOT when the response carries no-store or private cache directives, or when the application is fronted only by a per-user browser cache the attacker cannot write to.
-  - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://www.rfc-editor.org/rfc/rfc9110.html> · <https://portswigger.net/web-security/web-cache-poisoning>
-- Treating a Set-Cookie header on a response as proof that the response was not stored in a shared cache is a false negative, because cacheability is decided by the Cache-Control response directives and not by the presence of a cookie in the response.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It IS a genuine non-cacheable response if Cache-Control carries no-store, or carries private with no s-maxage or proxy-revalidate override, or the request that stored it carried an Authorization header and no directive permitting shared storage. In that case the response cannot be replayed from a shared cache and a poisoning attempt against it will not persist. Demonstrate the directive, not the Set-Cookie header, and the reasoning holds.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc9111.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Web_Cache_Security_Cheat_Sheet.html>
-
-## Evidence requirements
-
-- A convincing observation for this class is: The observation is a header or query parameter reflected into the response body without appearing in the cache key, which is the precondition for a family of attacks that includes unkeyed header poisoning, unkeyed parameter poisoning, parameter cloaking, fat GET requests, and HTTP header oversize.  _(merged 1 duplicate row(s))_
... (truncated)
```

## 2026-12-06 16:07 — 64 diff lines
- items: 11 (supported 11), FP rules 2, chains 0, state researching
- still missing: items, chain, skill

```diff
--- cache_poisoning@current
+++ cache_poisoning@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 444 · OWASP A04:2021
-> evidence: 11 items, 4 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, fp_rules, chain, skill
+> evidence: 11 items, 11 supported, 2 FP rules, 0 chains
+> maturity: **researching** — missing: items, chain, skill
 
 Unkeyed attacker input is reflected into a response the cache stores and serves to others.
 
@@ -27,19 +27,46 @@
 
 - Detection methodology: identify unkeyed inputs reflected in response, verify cache key exclusion, poison cache, confirm clean request returns poisoned content  _(merged 1 duplicate row(s))_
   - **Disproof:** False positives: reflection in non-cached responses (Cache-Control: no-store), reflection in error pages not served to victims, inputs that are actually keyed (Vary header present). Must verify cache hit on clean request with poisoned content.
-  - Sources: <local://nuclei-cache-poisoning> · <local://param-miner-cache>
+  - Sources: <local://cache-poisoning-testing> · <local://nuclei-cache-poisoning> · <local://param-miner-cache>
 
 ## Techniques (what to change)
 
 - Host header poisoning via unkeyed Host header reflected in password reset links, canonical URLs, or OAuth redirects  _(merged 1 duplicate row(s))_
   - **Disproof:** Applications using absolute URLs from configuration (not Host header) immune. Vary: Host on reset pages prevents. Cache-Control: no-store on security pages breaks chain. Some frameworks (Django, Rails) validate Host against ALLOWED_HOSTS.
-  - Sources: <local://django-allowed-hosts> · <local://host-header-reset>
+  - Sources: <local://django-allowed-hosts> · <local://host-header-cache-poisoning> · <local://host-header-reset>
+- JSONP callback parameter reflected without validation enables cache poisoning with arbitrary JavaScript execution  _(merged 1 duplicate row(s))_
+  - **Disproof:** Validating callback against allowlist (alphanumeric only) prevents. Cache key including callback parameter prevents. Content-Type: application/json (not javascript) prevents execution. CORS/headers preventing cross-origin embedding mitigates.
+  - Sources: <local://jsonp-cache-poisoning> · <local://jsonp-security-risks> · <local://legacy-jsonp-vulns>
 - Unkeyed HTTP headers (X-Forwarded-Host, X-Forwarded-Server, X-Host, Forwarded) reflected in response enable cache poisoning by manipulating cache key  _(merged 1 duplicate row(s))_
   - **Disproof:** Applications using relative URLs only are immune. Cache keys including all request headers (Vary: *) prevent poisoning. Vary: X-Forwarded-Host specifically mitigates. Some CDNs strip or normalize Forwarded headers.
-  - Sources: <local://kettle-cache-poisoning> · <local://portswigger-cache-poisoning>
+  - Sources: <local://http-cache-poisoning-attacks> · <local://kettle-cache-poisoning> · <local://portswigger-cache-poisoning>
 - Unkeyed query parameters reflected in response (e.g., utm_source, ref, callback, next) enable cache poisoning when cache key excludes them  _(merged 1 duplicate row(s))_
   - **Disproof:** Cache keys including full query string prevent. Parameters not reflected in response are harmless. CDNs with 'cache everything' including query string mitigate. Application using POST for state-changing operations immune.
-  - Sources: <local://cloudflare-query-cache> · <local://varnish-cache-key>
+  - Sources: <local://cloudflare-query-cache> · <local://query-param-cache-poisoning> · <local://varnish-cache-key>
+- X-Forwarded-Proto header poisoning forces HTTPS->HTTP downgrade in cached responses, enabling mixed-content or credential theft  _(merged 1 duplicate row(s))_
+  - **Disproof:** Applications using request.scheme (from TLS termination) instead of header are immune. Vary: X-Forwarded-Proto prevents. HSTS prevents browser HTTP downgrade. Cache-Control: no-store on pages generating scheme-sensitive URLs.
+  - Sources: <local://https-downgrade-cache-poisoning> · <local://tls-termination-headers> · <local://x-forwarded-proto-poisoning>
+
+## False-positive rules (when to reject it)
+
+- False positive: Vary header includes the reflected input, making it part of cache key  _(merged 1 duplicate row(s))_
+  - **Disproof:** N/A - false positive rule.
+  - Sources: <local://cdn-cache-key-behavior> · <local://vary-header-spec> · <local://vary-prevents-poisoning>
+- False positive: input reflected in response but response not cached (Cache-Control: no-store, private, no-cache)  _(merged 1 duplicate row(s))_
+  - **Disproof:** N/A - false positive rule.
+  - Sources: <local://cache-control-directives> · <local://cache-poisoning-false-positives> · <local://http-caching-spec>
+
+## Chaining opportunities
+
+- Cache poisoning chains with DOM clobbering when poisoned response injects HTML elements with id/name attributes clobbering JavaScript variables  _(merged 1 duplicate row(s))_
+  - **Disproof:** Applications without DOM clobbering gadgets immune. CSP preventing inline HTML injection mitigates. Cache-Control: no-store breaks chain. HTML sanitization of reflected input breaks chain.
+  - Sources: <local://dom-clobbering> · <local://dom-clobbering-cache-poisoning> · <local://html-injection-dom-clobbering>
+- Cache poisoning chains with OAuth hijacking when redirect_uri or state parameter reflected in cached authorization response  _(merged 1 duplicate row(s))_
+  - **Disproof:** PKCE with unpoisoned verifier breaks chain. Authorization servers typically use Cache-Control: no-store on /authorize. Short authorization code TTL (10-30s) limits window. State parameter validation prevents CSRF but not cache poisoning.
+  - Sources: <local://oauth-cache-poisoning> · <local://oauth-code-theft> · <local://oauth-security>
+- Cache poisoning chains with reflected XSS to create stored-like XSS via poisoned cache  _(merged 1 duplicate row(s))_
+  - **Disproof:** CSP with strict script-src prevents execution. Short cache TTL limits window. XSS in non-cacheable response breaks chain. Input validation/sanitization breaks chain at source.
+  - Sources: <local://cache-poisoning-xss-chain> · <local://reflected-stored-xss-cache> · <local://xss-cache-poisoning-chain>
 
 
 ## Hunt procedure
```
