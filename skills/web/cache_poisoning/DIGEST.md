<!-- GENERATED from db/wks.db — do not edit -->
# Web Cache Poisoning

> surface: `web` · CWE: 444 · OWASP: A04:2021
> maturity: **mature** — 36 items, 36 supported, 12 FP rules, 1 chains

Unkeyed attacker input is reflected into a response the cache stores and serves to others.

**Aliases:** cache poisoning, web cache poisoning

## Signal

- **A request header or parameter that changes the response body but is absent from the cache key is the precondition for web cache poisoning.**  
  `high_confidence` · score 0.954 · disproved by: If the response is identical with and without the header, or the cache refuses to store the response (no freshness information, cache-control no-store), there is no poisoning primitive.
  sources: <https://snyk.io/blog/cache-poisoning-in-popular-open-source-packages/> · <https://cheatsheetseries.owasp.org/cheatsheets/Web_Cache_Security_Cheat_Sheet.html>

## Technique

- **A request header that changes the response but is absent from the cache key is unkeyed input: the origin's response is stored under a key that does not include that header, so every later request whose key matches - regardless of the header value - is served the attacker's response.**  
  `high_confidence` · score 0.948 · disproved by: No poisoning when the response is not cacheable (no-store, or private without s-maxage/proxy-revalidate), when the Authorization request triggers a shared-cache prohibition, when the header is part of the cache key (Vary or the configured key), or when the origin rejects the header.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://portswigger.net/web-security/web-cache-poisoning/exploiting-design-flaws>
- **When a shared cache keys only on the request method and URI, or omits the Authorization header and Cookie from the key, an authenticated or personalized response can be stored under a shared key. A route that is cacheable for an authenticated request can then carry unkeyed attacker input, so the poisoned entry propagates to every user who hits the key, bypassing per-user boundaries.**  
  `high_confidence` · score 0.9365 · disproved by: If the cache key includes Authorization/Cookie (Vary or a structured key), if the route is not cacheable for authenticated requests, or if the internal and external tiers key identically, the entry is separated and the claim does not hold.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://portswigger.net/web-security/web-cache-poisoning/exploiting-implementation-flaws/lab-web-cache-poisoning-internal> · <https://cheatsheetseries.owasp.org/cheatsheets/Web_Cache_Security_Cheat_Sheet.html>
- **A pre-authentication HTML cache poisoning vulnerability that reflects attacker-controlled input into a cached response lets a single unauthenticated request contaminate a shared cache and serve attacker content to later, unrelated visitors.**  
  `high_confidence` · score 0.918 · disproved by: A cache layer configured with per-request cache keys and no reflected header or body reaching a stored response would refute the claim.
  sources: <https://labs.watchtowr.com/cache-me-if-you-can-sitecore-experience-platform-cache-poisoning-to-rce/> · <https://www.fastly.com/blog/cache-me-if-you-can-http-cache-api-edition>
- **A response with no explicit freshness directives (no Cache-Control max-age/s-maxage or Expires) is still a caching candidate: a shared cache may apply a heuristic expiration from other field values, so a poisoned entry without explicit directives can persist long after a naive 'not fresh' assessment and keep serving victims until the heuristic TTL expires.**  
  `high_confidence` · score 0.908 · disproved by: If the response carries explicit Cache-Control (no-store, no-cache, private without s-maxage) or the cache is configured to ignore heuristic freshness, or the entry predates the probe, the claim does not hold.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://www.rfc-editor.org/rfc/rfc9110.html>
- **The cache key is the information a cache uses to choose a response and is composed from, at a minimum, the request method and target URI used to retrieve the stored response; the method determines under which circumstances that response can be used to satisfy a subsequent request.**  
  `high_confidence` · score 0.8845 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The cache key is the information a cache uses to choose a response and is compos”) does not occur under a test that isolates that control.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://www.proofpoint.com/us/blog/cloud-security/new-vulnerabilities-bypass-multi-factor-authentication-microsoft-365>
- **A cache considers a stored response "fresh", as defined in Section 4.2 , if it can be reused without "validation" (checking with the origin server to see if the cached response remains valid for this request).**  
  `high_confidence` · score 0.857 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“A cache considers a stored response "fresh", as defined in Section 4.2 , if it c”) does not occur under a test that isolates that control.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://www.proofpoint.com/us/blog/cloud-security/new-vulnerabilities-bypass-multi-factor-authentication-microsoft-365>
- **When a cached response is not fresh, it might still be reusable if validation can freshen it ( Section 4.3 ) or if the origin is unavailable ( Section 4.2.4 ).**  
  `high_confidence` · score 0.857 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“When a cached response is not fresh, it might still be reusable if validation ca”) does not occur under a test that isolates that control.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://www.proofpoint.com/us/blog/cloud-security/new-vulnerabilities-bypass-multi-factor-authentication-microsoft-365>
- **Although caching is an entirely OPTIONAL feature of HTTP, it can be assumed that reusing a cached response is desirable and that such reuse is the default behavior when no requirement or local configuration prevents it.**  
  `high_confidence` · score 0.857 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Although caching is an entirely OPTIONAL feature of HTTP, it can be assumed that”) does not occur under a test that isolates that control.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://www.proofpoint.com/us/blog/cloud-security/new-vulnerabilities-bypass-multi-factor-authentication-microsoft-365>
- **When a site excludes a *specific* query parameter (e.g. `utm_*`, `_`) from the cache key via regex/substitution, URL-parsing quirks (second `?`, `!&`, separator left in key) let the attacker partially exclude *arbitrary* parameters, poisoning a reflected parameter without changing the cache key.**  
  `high_confidence` · score 0.806 · disproved by: ** The cache key is not rewritten by regex — the request is rewritten or the full query string is in the key; a cloaked request (`?q=help?_=payload&!&search=1`) hashes differently from the baseline and returns a miss / different key.
  sources: <https://portswigger.net/kb/papers/c3wwniai/web-cache-entanglement.pdf> · <https://portswigger.net/research/web-cache-entanglement> · <https://snyk.io/blog/cache-poisoning-in-popular-open-source-packages/>
- **Systems that forward GET bodies but exclude method/body from the cache key (Cloudflare, Varnish without `builtin.vcl` body-strip, Rack::Cache) let a `GET` with a form body override the URL parameter the origin reads, poisoning any parameter on a cacheable page (e.g. GitHub report-abuse redirect, Zendesk).**  
  `high_confidence` · score 0.806 · disproved by: ** The CDN strips GET/HEAD bodies or the origin ignores GET bodies / rejects them with 4xx that is not cached; a fat-GET canary does not appear in a later clean cached response.
  sources: <https://portswigger.net/kb/papers/c3wwniai/web-cache-entanglement.pdf> · <https://portswigger.net/research/web-cache-entanglement> · <https://snyk.io/blog/cache-poisoning-in-popular-open-source-packages/>
- **If a cache receives a delta-seconds value greater than the greatest integer it can represent, or if any of its subsequent calculations overflows, the cache MUST consider the value to be 2147483648 (2 31 ) or the greatest positive integer it can conveniently represent.**  
  `high_confidence` · score 0.802 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“If a cache receives a delta-seconds value greater than the greatest integer it c”) does not occur under a test that isolates that control.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://www.proofpoint.com/us/blog/cloud-security/new-vulnerabilities-bypass-multi-factor-authentication-microsoft-365>
- **No external CDN is needed: Next.js Pages Router misclassifies SSR as SSG via internal header `x-now-route-matches` + `__nextDataReq=1`, forcing `Cache-Control: s-maxage=31536000` on a dynamic response; reflected values (User-Agent, cookies) are then cached internally and served to all visitors (CVE-2024-46982). Related: 204-response caching DoS (CVE-2025-49826) and RSC-payload caching via missing `Vary` (15.3.0-15.3.3).**  
  `high_confidence` · score 0.795 · disproved by: ** Patched version, App Router only, or Vercel deployment where the header is stripped; a crafted request returns `private,no-store` and a second clean request does not receive the poisoned JSON/204.
  sources: <https://advisories.gitlab.com/pkg/npm/next/> · <https://zhero-web-sec.github.io/research-and-things/nextjs-cache-and-chains-the-stale-elixir>
- **A fork branch name interpolated into a `pull_request_target` workflow shell step poisoned `actions/cache`; the release build restored the poisoned cache and published a crypto-miner wheel to PyPI via legitimate Trusted Publishing — provenance/Sigstore attestation reported "valid" because the payload was baked in before signing (Ultralytics v8.3.41/42, Dec 2024). Second wave used an unrevoked legacy PyPI token.**  
  `high_confidence` · score 0.7675 · disproved by: ** The cache is not restored across trust boundaries / branch names are not interpolated into shell, and the published hash matches a clean rebuild; or the token was revoked and provenance covers the actual bytes.
  sources: <https://safeguard.sh/resources/blog/ultralytics-pypi-compromise-december-2024> · <https://socket.dev/blog/ultralytics-pypi-package-compromised-through-github-actions-cache-poisoning>

## Test

- **To decide this case, observe: Where the origin sends no explicit caching directives, note that heuristic freshness may still apply, so absence of an Expires header is not evidence the entry is not cached.**  
  `high_confidence` · score 0.948 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (cache_poisoning.validation.replay_and_ttl) states the full boundary.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://snyk.io/blog/how-to-avoid-web-cache-poisoning-attacks/>
- **Web cache poisoning is proved using the cache equivalent-request behavior: a later request the cache considers equivalent receives the stored poisoned copy without contacting the back-end.**  
  `high_confidence` · score 0.944 · disproved by: Not a finding if the equivalent request contacts the back-end and returns a clean body, or if the two responses differ only in volatile headers such as date or request id.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://portswigger.net/web-security/web-cache-poisoning>
- **Web cache poisoning is proved when a harmful HTTP response elicited from the back-end through an unkeyed input is served from the cache to a second, clean request that never carried the payload.**  
  `high_confidence` · score 0.944 · disproved by: Not a finding if the poisoned response is never served to a clean request, or if changing the unkeyed input never changes the response body on any request with the same cache key.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://portswigger.net/web-security/web-cache-poisoning>
- **A poisoned web cache is proved when one cached response containing a payload is delivered as the distribution vehicle for a second vulnerability such as script injection or redirection.**  
  `high_confidence` · score 0.944 · disproved by: Not a finding if the injected script or redirect target never appears in the response served to a clean request, or if the only reflection is of a value the application intentionally renders from user data.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://portswigger.net/web-security/web-cache-poisoning>
- **Web cache poisoning is proved only when both phases are shown: an elicited harmful response is first produced, then that same response is served from the cache to later requests.**  
  `high_confidence` · score 0.944 · disproved by: Not a finding if the first phase produces only a benign reflection, or if the second phase serves a fresh back-end response rather than the cached poisoned bytes.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://portswigger.net/web-security/web-cache-poisoning>
- **To decide this case, observe: The observation is a header or query parameter reflected into the response body without appearing in the cache key, which is the precondition for a family of attacks that includes unkeyed header poisoning, unkeyed parameter poisoning, parameter cloaking, fat GET requests, and HTTP header oversize.**  
  `high_confidence` · score 0.918 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (cache_poisoning.fp_rule.unkeyed_reflection_without_second_keyed_request_is_not_poisoning) states the full boundary.
  sources: <https://www.proofpoint.com/us/blog/cloud-security/new-vulnerabilities-bypass-multi-factor-authentication-microsoft-365> · <https://www.helpnetsecurity.com/2025/01/23/web-cache-vulnerability-scanner-detecting-web-cache-poisoning/>
- **A route that is later marked Cache-Control: no-store can still serve previously stored poisoned entries, so a re-test performed only after the fix will report clean and mask an ongoing exposure.**  
  `high_confidence` · score 0.8905 · disproved by: If the cache tier was purged as part of the fix, or the entries had already expired under their original freshness lifetime, or the marker is no longer reachable on the previously poisoned URL, then the response to the old poisoned request was itself affected and the re-test is meaningful. Note that a purge is exactly what a competent fix includes, so this item describes the verification requirement, not an assumption that the fix is incomplete.
  sources: <https://nginx.org/en/docs/http/ngx_http_proxy_module.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Web_Cache_Security_Cheat_Sheet.html>

## Validation

- **Confirm poisoning by replaying a clean request from a fresh session and checking the malicious body is served until the entry's freshness lifetime expires.**  
  `high_confidence` · score 0.984 · disproved by: If a clean request from a fresh session receives the original unmodified body, or the poisoned body disappears immediately, nothing was stored and there is no poisoning.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://snyk.io/blog/how-to-avoid-web-cache-poisoning-attacks/>
- **Cache poisoning is proven only by replaying a clean request that carries none of the attacker's markers and observing the poisoned payload in the response, because the defining property is that the harmful response reaches a request the attacker did not craft.**  
  `high_confidence` · score 0.918 · disproved by: If the marker appears only on requests carrying the original header, or only for the same session, or the replay returns a fresh origin response with an Age or X-Cache MISS indicator, then nothing was stored and there is no poisoning to report. Equally, if a purge or a Cache-Control: no-store change between the two steps removed the entry, the replay proves nothing about the original design.
  sources: <https://nginx.org/en/docs/http/ngx_http_proxy_module.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Web_Cache_Security_Cheat_Sheet.html>

## Fp Rule

- **A response that echoes an unkeyed header or parameter back to the requester is ordinary reflection; web cache poisoning requires a second request with a different cache key to be served the injected value out of the cache.**  
  `high_confidence` · score 0.954 · disproved by: A second request carrying a different cache key and none of the injected input is served a response containing the primed header or parameter value, proving the value crossed from one client's request into another client's cached response.
  sources: <https://www.proofpoint.com/us/blog/cloud-security/new-vulnerabilities-bypass-multi-factor-authentication-microsoft-365> · <https://www.helpnetsecurity.com/2025/01/23/web-cache-vulnerability-scanner-detecting-web-cache-poisoning/>
- **A cached response that contains one user's data and is served to a different user proves the cache key omits the identity context, but reporting it as web cache poisoning is a category error when the attacker contributed no input of their own to the stored response.**  
  `high_confidence` · score 0.893 · disproved by: It IS poisoning if the attacker's own request contributed something to the stored response - a header value, a query parameter, or a body field that the origin reflected or used - and that contribution was excluded from the key while the entry was then replayed to other users. Show the attacker's marker in the stored body or in a generated URL and the poisoning classification is restored.
  sources: <https://www.rfc-editor.org/rfc/rfc9111.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Web_Cache_Security_Cheat_Sheet.html>
- **Treating a Set-Cookie header on a response as proof that the response was not stored in a shared cache is a false negative, because cacheability is decided by the Cache-Control response directives and not by the presence of a cookie in the response.**  
  `high_confidence` · score 0.893 · disproved by: It IS a genuine non-cacheable response if Cache-Control carries no-store, or carries private with no s-maxage or proxy-revalidate override, or the request that stored it carried an Authorization header and no directive permitting shared storage. In that case the response cannot be replayed from a shared cache and a poisoning attempt against it will not persist. Demonstrate the directive, not the Set-Cookie header, and the reasoning holds.
  sources: <https://www.rfc-editor.org/rfc/rfc9111.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Web_Cache_Security_Cheat_Sheet.html>
- **A reflected value on a response that the cache is never told to store (no-store/private, or a Vary/keying that always separates the responses) is not web cache poisoning: poisoning requires a shared cache to store the attacker's response and serve it to a different, uncorrupted victim request.**  
  `high_confidence` · score 0.8905 · disproved by: It IS poisoning when the attacker-supplied value is stored and then replayed verbatim to an independent victim request that did not send it - evidenced by a second request (fresh client, no attacker header) returning the attacker's payload, or an Age/X-Cache hit on an entry seeded by the attacker's request. The second, uncorrupted request is the whole test.
  sources: <https://labs.watchtowr.com/cache-me-if-you-can-sitecore-experience-platform-cache-poisoning-to-rce/> · <https://www.zaproxy.org/docs/alerts/40039/>
- **Calling a reflected host value 'web cache poisoning' overstates it unless a caching layer actually keys on that host value, so the report must show a cache in front or a backend that caches by the supplied host before the class can be claimed.**  
  `high_confidence` · score 0.869 · disproved by: It IS cache poisoning when a shared cache keys responses on the attacker-supplied host or absolute URL and later serves that poisoned entry to other visitors; it is NOT when the response carries no-store or private cache directives, or when the application is fronted only by a per-user browser cache the attacker cannot write to.
  sources: <https://httpwg.org/specs/rfc9110.html> · <https://www.rfc-editor.org/rfc/rfc9110.html> · <https://portswigger.net/web-security/web-cache-poisoning>

## Evidence

- **A convincing observation for this class is: The observation is a header or query parameter reflected into the response body without appearing in the cache key, which is the precondition for a family of attacks that includes unkeyed header poisoning, unkeyed parameter poisoning, parameter cloaking, fat GET requests, and HTTP header oversize.**  
  `high_confidence` · score 0.918 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (cache_poisoning.fp_rule.unkeyed_reflection_without_second_keyed_request_is_not_poisoning) states the full boundary.
  sources: <https://www.proofpoint.com/us/blog/cloud-security/new-vulnerabilities-bypass-multi-factor-authentication-microsoft-365> · <https://www.helpnetsecurity.com/2025/01/23/web-cache-vulnerability-scanner-detecting-web-cache-poisoning/>

## Bypass

- **A 'fat GET' request - a GET carrying a message body - is not exempt from caching, and many caches key the entry on the URI plus query string only; the body is therefore outside the cache key and a body parameter can change the response while remaining unkeyed.**  
  `high_confidence` · score 0.948 · disproved by: If the cache strips the body before lookup (Varnish builtin.vcl), if proxy_cache_methods excludes GET with a body, if the response is not cacheable, or if the body parameter is part of the key, the primitive does not hold.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://portswigger.net/kb/papers/c3wwniai/web-cache-entanglement.pdf>
- **Parameter cloaking hides a payload from the cache key: caches derive their key from URL parsing (regexes, semicolon and duplicate-parameter handling), so an attacker can feed a parameter that the cache treats as a single keyed parameter while the origin parses it differently and exposes a second, attacker-controlled parameter.**  
  `high_confidence` · score 0.948 · disproved by: If the cache and the origin parse the input identically, if the payload stays inside the key, or if the response is not cacheable, the entry is keyed and no poisoning occurs.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://portswigger.net/kb/papers/c3wwniai/web-cache-entanglement.pdf>
- **When a reverse proxy converts HEAD to GET for caching purposes, an attacker can seed a cache entry with a HEAD request whose headers are unkeyed, because the stored entry is filed under a key derived from GET semantics.**  
  `high_confidence` · score 0.918 · disproved by: It is not exploitable this way if the key already includes the request method, as nginx requires once conversion is off, or if the configuration appends $request_method to the key. It also fails as an attack if the origin rejects HEAD outright, or if the route is not cacheable, or if the poisoning header is actually part of the key. Confirm the key composition and the method handling before reporting.
  sources: <https://nginx.org/en/docs/http/ngx_http_proxy_module.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Web_Cache_Security_Cheat_Sheet.html>
- **nginx proxy_cache_convert_head (default on) converts HEAD requests to GET for caching, so a HEAD request's headers are processed by the origin and can change the stored response while the entry is filed under a key derived from GET semantics: the request method never enters the key.**  
  `high_confidence` · score 0.918 · disproved by: If the key includes the request method (conversion off), if the origin rejects HEAD, if the route is not cacheable, or if the poisoning header is part of the key, the attack does not hold.
  sources: <https://nginx.org/en/docs/http/ngx_http_proxy_module.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Web_Cache_Security_Cheat_Sheet.html>
- **A bypass variant is a fixed-time cache entry: once the poisoned response is stored, later requests are served the same bytes until the entry expires without re-contacting the origin.**  
  `high_confidence` · score 0.908 · disproved by: Not a finding if clean requests return a fresh origin body, or if the marker appears only in the single poisoned request.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://portswigger.net/web-security/web-cache-poisoning>
- **A bypass variant of web cache poisoning is achieved by manipulating an unkeyed header the cache ignores when deciding whether to serve the stored response.**  
  `high_confidence` · score 0.908 · disproved by: Not a finding if no header changes the response under any cache key, or if the changed response is not served to a later clean request.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://portswigger.net/web-security/web-cache-poisoning>

## Chain Link

- **A cache poisoning chain links an unkeyed input at one tier to a second tier that keys differently: an attacker poisons the origin's cache through an unkeyed header, and the front-end CDN serves the poisoned entry to victims because its key omits the same input - one request by the attacker poisons a whole tier, and the payload (script, redirect, HSTS header or custom response header) is delivered to every visitor until the TTL expires.**  
  `high_confidence` · score 1.0 · disproved by: If the tiers agree on the key (one tier unkeys something the other keys, or both unkey the same input), or if the front-end never serves the poisoned entry (it revalidates, or the origin entry is separate), the chain does not hold.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://portswigger.net/kb/papers/c3wwniai/web-cache-entanglement.pdf> · <https://portswigger.net/research/practical-web-cache-poisoning>

## False-positive rules

- **Hypothesis:** A reflected X-Forwarded-Host value in one response proves cache poisoning
  - **Invalidated by:** the clean request received normal content and the reflected value appeared only in the attacker response, so nothing was cached
  - **Rule:** a reflected header in one response is not poisoning; poisoning requires the poisoned content to be served from cache to a later unrelated request

- **Hypothesis:** A 200 for a nonsense path proves the cache key can be poisoned
  - **Invalidated by:** both responses were uncached misses containing their own content, so the nonsense path created no cache entry a later request could receive
  - **Rule:** a 200 on a nonsense path is routing, not a poisoned cache key; require a cache hit on the poisoned URL by a clean request before reporting

- **Hypothesis:** An unkeyed header that changes a response proves the cache is poisonable
  - **Invalidated by:** both responses were misses computed fresh for their own header value, so the header influenced the origin but was not stored under a shared key
  - **Rule:** an unkeyed header influencing the origin is not poisoning until the stored entry is replayed to a request that did not send that header; test the replay, not just the influence

- **Hypothesis:** A cache hit on a private page proves cache deception rather than poisoning
  - **Invalidated by:** the anonymous request received a login page and a cache miss, so no private body was stored or replayed
  - **Rule:** a cache hit is not deception or poisoning by itself; the stored body must be shown to cross the identity boundary that the origin enforces

- **Hypothesis:** A cached response that contains one user's data and is served to a different user proves the cache key omits the identity context, but reporting it as web cache poisoning is a category error when the attacker contributed no input of their own to the stored response.
  - **Invalidated by:** It IS poisoning if the attacker's own request contributed something to the stored response - a header value, a query parameter, or a body field that the origin reflected or used - and that contribution was excluded from the key while the entry was then replayed to other users. Show the attacker's marker in the stored body or in a generated URL and the poisoning classification is restored.
  - **Rule:** A cached response that contains one user's data and is served to a different user proves the cache key omits the identity context, but reporting it as web cache poisoning is a category error when the attacker contributed no input of their own to the stored response.

- **Hypothesis:** Treating a Set-Cookie header on a response as proof that the response was not stored in a shared cache is a false negative, because cacheability is decided by the Cache-Control response directives and not by the presence of a cookie in the response.
  - **Invalidated by:** It IS a genuine non-cacheable response if Cache-Control carries no-store, or carries private with no s-maxage or proxy-revalidate override, or the request that stored it carried an Authorization header and no directive permitting shared storage. In that case the response cannot be replayed from a shared cache and a poisoning attempt against it will not persist. Demonstrate the directive, not the Set-Cookie header, and the reasoning holds.
  - **Rule:** Treating a Set-Cookie header on a response as proof that the response was not stored in a shared cache is a false negative, because cacheability is decided by the Cache-Control response directives and not by the presence of a cookie in the response.

- **Hypothesis:** A reflected value on a response that the cache is never told to store (no-store/private, or a Vary/keying that always separates the responses) is not web cache poisoning: poisoning requires a shared cache to store the attacker's response and serve it to a different, uncorrupted victim request.
  - **Invalidated by:** It IS poisoning when the attacker-supplied value is stored and then replayed verbatim to an independent victim request that did not send it - evidenced by a second request (fresh client, no attacker header) returning the attacker's payload, or an Age/X-Cache hit on an entry seeded by the attacker's request. The second, uncorrupted request is the whole test.
  - **Rule:** A reflected value on a response that the cache is never told to store (no-store/private, or a Vary/keying that always separates the responses) is not web cache poisoning: poisoning requires a shared cache to store the attacker's response and serve it to a different, uncorrupted victim request.
