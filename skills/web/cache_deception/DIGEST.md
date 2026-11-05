<!-- GENERATED from db/wks.db — do not edit -->
# Web Cache Deception

> surface: `web` · CWE: 444 · OWASP: A04:2021
> maturity: **mature** — 28 items, 28 supported, 7 FP rules, 1 chains

A cache stores a personalised response under a key that other users can request.

**Aliases:** cache deception, web cache deception

## Prerequisite

- **Web cache deception requires a shared intermediary cache sitting between the client and the origin, because a browser-local cache is dedicated to one user and can never hand one identity's response to another.**  
  `high_confidence` · score 0.96 · disproved by: The claim is wrong, and no shared cache is in front of the path, if: every response to the authenticated request carries a restrictive Set-Cookie directive and no Age or cache-hit header on any fetch; a second, unrelated user session receives their own distinct personalised body rather than the first user's; or the origin is reached directly with no intermediary hop visible in response headers, timing, or server configuration, so nothing outside the browser holds a copy. Any of those removes the shared-store precondition the whole class rests on.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://academy.hackthebox.com/course/preview/abusing-http-misconfigurations>

## Technique

- **When a cache keys only on method and target URI while the origin varies its response on an unkeyed request header or a path segment below a dynamic one, requesting an attacker-chosen suffix under a victim-visible URI stores the attacker's personalised body under a key other users will request.**  
  `high_confidence` · score 0.93 · disproved by: The claim is wrong, and this is not cache deception, if the origin refuses or strips the unkeyed input rather than reflecting it into the body; the response carries a Vary that includes the reflected header and the cache honours it, so the poisoned response is stored under a different key; the response carries Cache-Control: private or no-store, or the request carried a session the shared cache refuses to store; the canary never reappears on a clean fetch from a second session; or the appended path suffix is routed by the origin to a handler that ignores the dynamic segment entirely. Reproduce the cross-identity read before calling it deception.
  sources: <https://academy.hackthebox.com/course/preview/abusing-http-misconfigurations> · <https://portswigger.net/web-security/host-header/exploiting>
- **5.8% of Tranco Top 50k sites have caches that send no `Age`/`X-Cache` headers; paired HTTP/2 multiplexed requests (cache-busted vs not) reveal caching by timing (89.6% accuracy), and 1,020 of those hidden caches are WCD-susceptible. DIGEST validation assumes visible cache headers.**  
  `high_confidence` · score 0.7925 · disproved by: ** Paired timing shows no consistent cache-busted vs non-busted delta (statistical test negative), or the deceptive URL is never served from cache to a second identity.
  sources: <https://github.com/Golim/hidden-web-caches-discovery> · <https://dl.acm.org/doi/10.1145/3678890.3678931>
- **A cache rule like `/share/*` (path-prefix, not extension) caches anything under that prefix; the CDN does not decode/normalize `%2F..%2F` but the origin does, so `/share/%2F..%2Fapi/auth/session` is cached under `/share/` yet serves `/api/auth/session` — leaking auth tokens (ChatGPT ATO). Escapes the rule's intended scope, not just a static-extension trick.**  
  `high_confidence` · score 0.7625 · disproved by: ** CDN and origin both decode/normalize identically, or the cache rule requires a real static extension / the traversal returns 404 and is not cached; a second anonymous request does not return the victim token.
  sources: <https://portswigger.net/research/top-10-web-hacking-techniques-of-2024> · <https://nokline.github.io/bugbounty/2024/02/04/ChatGPT-ATO.html>
- **Delimiters (`$`, `;`, `%23`, `%3f`, `%0a`, `%00`) that are delimiters on the origin but not the cache (or vice-versa) let a static-directory rule (`/assets/`, `/static/`) match while the origin resolves `/assets/..%2fprofile` to the dynamic profile — full confidentiality compromise, incl. Nginx-behind-Cloudflare and Azure cases. Distinct from DIGEST's single `;` variant.**  
  `high_confidence` · score 0.7625 · disproved by: ** Cache and origin share identical delimiter parsing and dot-segment resolution; the deceptive URL is not stored or the anonymous replay returns a public/login page, not the private body.
  sources: <https://portswigger.net/research/gotta-cache-em-all> · <https://infocondb.org/con/def-con/def-con-32/gotta-cache-em-all-bending-the-rules-of-web-cache-exploitation>

## Test

- **To decide this case, observe: How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.**  
  `high_confidence` · score 0.9365 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (cache_deception.bypass.a_static_extension_allowlist_defeats_the_naive_payload_but_not_the_catch_all_route) states the full boundary.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://portswigger.net/web-security/web-cache-deception> · <https://developers.cloudflare.com/cache/how-to/cache-rules/settings/> · <https://firebase.google.com/docs/hosting/full-config>
- **Web cache deception is proved by requesting a non-existent path with a sensitive file extension and observing the sensitive response cached for that path.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the deceptive path returns 404 and is not cached, and a second request for that path returns no sensitive data.
  sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/web-cache-deception>
- **A web cache deception variant is proven when a path normalization discrepancy between cache and origin makes the cache treat a dynamic response as a static resource worth caching.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the normalization variant is handled identically by cache and origin and the private response is not cached, so no discrepancy exists to exploit The distinguishing check is the cache headers of the normalization-variant response versus the cache headers of the baseline response for the same resource If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/web-cache-deception>
- **A web cache deception is proven when a request with a static-looking path extension causes the cache to store a dynamic private response, which a later anonymous request then retrieves from the cache.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the deceptive URL is not stored by the cache, or the later anonymous request returns a public response rather than the private body, so the private content was never cached The distinguishing check is the body returned to the anonymous request for the deceptive URL versus the private baseline body If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/web-cache-deception>
- **A cache deception test is proven when the cache misinterprets a request as a static resource and stores the private response, because the stored response is then served to the attacker.**  
  `high_confidence` · score 0.918 · disproved by: Refuted when the static-path request does not return private content and matches the public control, so the cache did not store private data. The distinguishing check is the cached response versus the baseline.
  sources: <https://portswigger.net/web-security/web-cache-deception> · <https://cheatsheetseries.owasp.org/cheatsheets/Web_Cache_Security_Cheat_Sheet.html>

## Validation

- **An unauthenticated probe whose path differs from a user's request only by a decoy suffix, yet returns that user's response body from a shared cache, proves cache deception.**  
  `high_confidence` · score 0.976 · disproved by: If the suffixed unauthenticated probe returns 401, an empty body, or a response with no Age header from a shared cache, then no cache deception is present and the difference was ordinary authorization.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://www.w3.org/TR/fetch-metadata/> · <https://portswigger.net/web-security/web-cache-deception>
- **Web cache deception is proved by a second request for the same URL, made with a different or absent session, returning the first client's data — the shared cached object is the evidence, not the fact that the URL contains an extension.**  
  `high_confidence` · score 0.8655 · disproved by: The claim is false when the cache varies on a header or cookie and the second client sends a different one, in which case a different object is legitimately served and the deception has not occurred; the test must hold the cache-key components constant while changing only the identity.
  sources: <https://developers.cloudflare.com/cache/how-to/cache-rules/settings/> · <https://firebase.google.com/docs/hosting/full-config>

## Fp Rule

- **Reject a cache_deception finding until it is distinguished from the adjacent behaviour this class also covers. "When a shared cache keys only on method and target URI and the origin varies a personalised page on an unkeyed input, one attacker-requested URI stores the attacker's own rendered session for every later visitor, converting a cache-key..." and "When a cache keys only on method and target URI while the origin varies its response on an unkeyed request header or a path segment below a dynamic one, requesting an attacker-chosen suffix under a victim-visible URI stores the attacker's..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**  
  `high_confidence` · score 0.9125 · disproved by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "When a cache keys only on method and target URI while the origin varie" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://academy.hackthebox.com/course/preview/abusing-http-misconfigurations> · <https://portswigger.net/web-security/web-cache-deception>
- **A repeat request for a public, unauthenticated, immutable asset returning an Age header and a CDN edge name is the caching layer working as designed, not cache deception: nothing in the response is personalised to the requester.**  
  `high_confidence` · score 0.8965 · disproved by: The rule is wrong, and it IS deception, if: an authenticated response to the same URL returns content the anonymous request does not receive, and that content is then served to the anonymous or to a second authenticated identity; a Set-Cookie, session identifier, personal name, account balance, or internal hostname from the first identity appears in the cached copy served to another; or the response is stored despite Cache-Control: private or Set-Cookie with a no-store attribute, which is a caching-policy failure rather than intended behaviour. The discriminator is always cross-identity content, never the cache header itself.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://academy.hackthebox.com/course/preview/abusing-http-misconfigurations>
- **Appending a fake static extension to a path and getting a 200 is not web cache deception on its own; the finding requires the cached body to contain the requesting user's data, because a static-file miss that returns the application's normal 404 page caches only public content.**  
  `high_confidence` · score 0.893 · disproved by: The rule is wrong when the origin serves the same dynamic content for any path that merely looks static — a single-page app shell, a catch-all rewrite, or a server that ignores unknown extensions — in which case the cached object is the authenticated user's page and the deception is real even though nothing about the path was ever a static file.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://developers.cloudflare.com/cache/how-to/configure-cache-status-code/>

## Evidence

- **A convincing observation for this class is: Adjacent behaviour that produces the same observable result: When a cache keys only on method and target URI while the origin varies its response on an unkeyed request header or a path segment below a dynamic one, requesting an attacker-chosen suffix under a victim-visible URI stores the attacker's...**  
  `high_confidence` · score 0.9125 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (cache_deception.fp_rule.auto.derived) states the full boundary.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://academy.hackthebox.com/course/preview/abusing-http-misconfigurations> · <https://portswigger.net/web-security/web-cache-deception>
- **The observation that distinguishes cache deception from ordinary caching is a cache HIT served for a URL that the origin never had as a static file, since a normal cache entry is only ever created for a resource the origin actually produced.**  
  `high_confidence` · score 0.8815 · disproved by: The claim is false when the origin does have a matching static file and the deception succeeded on a different URL form, or when the edge reports the HIT for a request whose cache lookup was actually a revalidation rather than a stored object; the X-Cache/AGE header values and the file inventory must both be captured before treating the HIT as evidence.
  sources: <https://developers.cloudflare.com/cache/how-to/cache-rules/settings/> · <https://developers.cloudflare.com/cache/how-to/configure-cache-status-code/> · <https://firebase.google.com/docs/hosting/full-config>

## Variant

- **A cache deception variant abuses a delimiter discrepancy, so a semicolon in the path is treated as a delimiter by the origin but as part of the path by the cache, letting a static extension ride along to the cache while the origin returns the dynamic profile.**  
  `high_confidence` · score 0.96 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the cache and origin interpret the semicolon identically and the replay is a miss, showing no delimiter discrepancy exists.
  sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/web-cache-deception>
- **A cache deception variant appends a static file extension to a dynamic path, so the cache stores the private profile response as if it were a static resource and serves it to later unauthenticated requests.**  
  `high_confidence` · score 0.96 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the unauthenticated replay receives a login page or a cache miss, showing the profile response was not stored under the static rule.
  sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/web-cache-deception>
- **A cache deception variant abuses a normalization discrepancy, so an encoded path traversal sequence is decoded and resolved by one parser but not the other, letting the cache store a dynamic response under a static path.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so both parsers normalize the encoded sequence identically and the replay is a miss, showing no normalization discrepancy.
  sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/web-cache-deception>
- **A cache deception variant exploits a cache key that excludes user identity, so a response generated for one authenticated user is served to a different user from the cache.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when user B receives user B's own response rather than user A's cached body, so identity is part of the cache key or personalized responses are not cached The distinguishing check is the body returned to user B for the identical URL versus the body generated for user A If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/web-cache-deception>
- **A cache deception variant exploits extension-based cache rules, where the cache stores any response whose path ends in a static extension even when the origin served dynamic private content.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when responses behind static extensions are not cached when they contain dynamic private content, so the cache rule is not purely extension-based The distinguishing check is the anonymous retrieval body for the extension URL versus the private baseline body, compared with the no-extension control If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/web-cache-deception>
- **A cache deception variant exploits a query parameter discrepancy where the cache ignores a parameter the origin uses to select personalized content, causing the personalized response to be cached under a shared key.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when removing the selecting parameter produces a generic response rather than the cached personalized body, so the parameter is part of the cache key The distinguishing check is the body for the parameter-less request as another user versus the personalized baseline body If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/web-cache-deception>

## Bypass

- **An origin-side rule that refuses to serve responses for paths ending in a static extension closes the naive deception payload but not the same attack through a catch-all route, because a rewrite that maps every unmatched path to the application handler still returns the user's page under a cacheable URL.**  
  `high_confidence` · score 0.9365 · disproved by: The rule is false when the application genuinely has no catch-all and returns its own 404 for unknown static-looking paths, or when the cache key itself includes the path in a way that cannot be reused — then the naive payload and its variants both fail and the allowlist holds.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://portswigger.net/web-security/web-cache-deception> · <https://developers.cloudflare.com/cache/how-to/cache-rules/settings/>

## Chain Link

- **When a shared cache keys only on method and target URI and the origin varies a personalised page on an unkeyed input, one attacker-requested URI stores the attacker's own rendered session for every later visitor, converting a cache-key weakness into cross-user session compromise rather than a self-inflicted reflection.**  
  `high_confidence` · score 0.9485 · disproved by: The chain is refuted if any link fails: the deployment has no shared cache in front of the personalised path, so the stored copy never reaches a second user; the response carries Cache-Control: private or Set-Cookie with no-store, which stops the shared tier storing it; Vary correctly names the unkeyed input and the cache honours it, splitting the stored responses by that header; or the personalised page carries no session-dependent content, so the second visitor receives an identical body and nothing is disclosed. Demonstrate the cross-identity read before asserting takeover.
  sources: <https://httpwg.org/specs/rfc9111.html> · <https://academy.hackthebox.com/course/preview/abusing-http-misconfigurations> · <https://portswigger.net/web-security/host-header/exploiting>

## Vulnerability

- **Web cache deception forces a shared cache (CDN, reverse proxy, or other intermediate HTTP agent) to store a victim's personalized response under a URL the attacker controls, because the cache and the origin disagree about what a URL means: the cache keys requests on URL shape while the origin maps the same URL to a private, per-user resource.**  
  `high_confidence` · score 0.94 · disproved by: The attack does not exist when the cache and the origin apply identical URL normalization and path mapping, when every authenticated or otherwise sensitive response carries Cache-Control: no-store or private, when cache rules cannot override Cache-Control directives, and when no sensitive response is reachable under a URL the cache would classify as a static asset.
  sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://www.rfc-editor.org/rfc/rfc9111.html> · <https://portswigger.net/web-security/web-cache-deception>
- **Attackers bypass cache deception defenses using path-confusion, normalization, delimiter, and unkeyed-header discrepancies, and the impact ranges from authenticated profile and email theft to full account takeover when the cached private response contains tokens, session IDs, CSRF tokens, or API keys.**  
  `high_confidence` · score 0.905 · disproved by: The attack does not exist when the cache and the origin agree on path normalization and delimiter handling, when no sensitive response is stored under a long-lived cache entry, when responses vary correctly on every unkeyed input through the Vary header (including when the CDN implements Vary as configured), and when Cache-Control: no-store is honored by the cache rather than overridden by extension- or directory-based cache rules.
  sources: <https://github.com/dmbs335/the-map/blob/main/08-infrastructure/web-cache-poisoning-and-deception.md> · <https://github.com/harshdhamaniya/web-application-security/blob/main/22-caching-attacks/README.md> · <https://masaaki.tech/blog/cybersec/ethical-hacking/web-cache-attacks/> · <https://raw.githubusercontent.com/OWASP/Top10/master/2021/docs/en/A04_2021-Insecure_Design.md>
- **Web cache deception tricks a shared cache (reverse proxy/CDN) into storing a sensitive, authenticated dynamic response against a static-looking URL, letting an attacker retrieve another user's private content by re-requesting that URL.**  
  `high_confidence` · score 0.891 · disproved by: A cache that normalizes or ignores the request path before caching, or an application that returns Cache-Control: private / no-store on authenticated responses, neutralizes the attack. If re-requesting the deceptive URL yields a cache miss or a response without sensitive content, the deception is disproven.
  sources: <https://portswigger.net/web-security/web-cache-deception> · <https://portswigger.net/kb/issues/00200650_web-cache-deception> · <https://www.usenix.org/system/files/sec22summer_mirheidari.pdf>

## False-positive rules

- **Hypothesis:** A static path extension on a private URL returned a 200, so the private response is cached
  - **Invalidated by:** the anonymous request returned a public page and the deceptive response had no-store headers, so the private body was never cached
  - **Rule:** a 200 on a deceptive URL is not a finding until an anonymous retrieval returns the cached private body

- **Hypothesis:** Two different users saw the same page content, so the cache is serving one user's data to another
  - **Invalidated by:** with a cache buster the users saw different content, so the identical body came from a shared public shell and not from a poisoned cache entry
  - **Rule:** identical content across users is not a finding until a cache-busting request still returns the other user's private data

- **Hypothesis:** Appending a fake static extension to a path and getting a 200 is not web cache deception on its own; the finding requires the cached body to contain the requesting user's data, because a static-file miss that returns the application's normal 404 page caches only public content.
  - **Invalidated by:** The rule is wrong when the origin serves the same dynamic content for any path that merely looks static — a single-page app shell, a catch-all rewrite, or a server that ignores unknown extensions — in which case the cached object is the authenticated user's page and the deception is real even though nothing about the path was ever a static file.
  - **Rule:** Appending a fake static extension to a path and getting a 200 is not web cache deception on its own; the finding requires the cached body to contain the requesting user's data, because a static-file miss that returns the application's normal 404 page caches only public content.

- **Hypothesis:** A repeat request for a public, unauthenticated, immutable asset returning an Age header and a CDN edge name is the caching layer working as designed, not cache deception: nothing in the response is personalised to the requester.
  - **Invalidated by:** The rule is wrong, and it IS deception, if: an authenticated response to the same URL returns content the anonymous request does not receive, and that content is then served to the anonymous or to a second authenticated identity; a Set-Cookie, session identifier, personal name, account balance, or internal hostname from the first identity appears in the cached copy served to another; or the response is stored despite Cache-Control: private or Set-Cookie with a no-store attribute, which is a caching-policy failure rather than intended behaviour. The discriminator is always cross-identity content, never the cache header itself.
  - **Rule:** A repeat request for a public, unauthenticated, immutable asset returning an Age header and a CDN edge name is the caching layer working as designed, not cache deception: nothing in the response is personalised to the requester.
