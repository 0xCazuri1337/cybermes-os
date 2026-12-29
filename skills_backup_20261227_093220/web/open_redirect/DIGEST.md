<!-- GENERATED from db/wks.db — do not edit -->
# Open Redirect

> surface: `web` · CWE: 601 · OWASP: A01:2021
> maturity: **mature** — 188 items, 45 supported, 12 FP rules, 1 chains

A redirect target is not constrained to a trusted destination.

**Aliases:** open redirect, unvalidated redirect, redirect uri validation

## Signal

- **An open redirect is only present when user-supplied input reaches the destination of a redirect without validation, as distinct from any redirect that exists.**  
  `high_confidence` · score 0.954 · disproved by: If no supplied parameter alters the Location host, or the destination is always a fixed internal route, there is no open redirect to pursue.
  sources: <https://snyk.io/blog/how-to-prevent-open-redirect-vulnerabilities-in-laravel/> · <https://bishopfox.com/blog/cisco-jabber-server-http-url-redirection-advisory>

## Technique

- **SSRF via Open Redirect Chain: Use open redirect to perform Server-Side Request Forgery against internal services**  
  `high_confidence` · score 0.984 · disproved by: Redirect URLs are validated against an allowlist, SSRF protections block internal metadata endpoints
  sources: <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://cloud.google.com/docs/security/metadata-endpoint>
- **When a site bounces the browser to a login prompt, the redirect parameter carried in that login URL (next, retUrl) is the post-login destination the user influences, so it is the parameter to fuzz.**  
  `high_confidence` · score 0.8815 · disproved by: The redirect parameter refuses external hosts or ignores off-site values and always resolves to a fixed internal path.
  sources: <https://httpwg.org/specs/rfc7231.html> · <https://snyk.io/blog/how-to-prevent-open-redirect-vulnerabilities-in-laravel/> · <https://kathan19.gitbook.io/howtohunt/open-redirection/find_openredirect_trick.md>
- **Host Header Parameter Manipulation: Inject arbitrary Host header via open redirect parameter to manipulate proxy cache or server logic**  
  `high_confidence` · score 0.854 · disproved by: Host header validation is enforced by the application or proxy layer
  sources: <https://aws.amazon.com/blogs/networking-and-content-delivery/http-header-injection/> · <https://blog.cloudflare.com/http-request-smuggling/> · <https://owasp.org/www-community/attacks/Host_Header_Manipulation>
- **Open Redirect technique from www.bugbountyhunter.com: Become a bug bounty hunter - Learn about web application vulnerabilities and how to find them on bug bounty programs | BugBountyHunter.com You are currently browsing our old platform which contains outdated information and non-working challenges. Our membership platform continues to operate as norma**  
  `high_confidence` · score 0.81
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html> · <https://owasp.org/www-community/attacks/open_redirect> · <local://tool_output>
- **Spring `UriComponentsBuilder` (CVE-2024-22262) and AutoGPT (CVE-2025-0454) parser confusion via `localhost:\@evil.com` — colon read as port separator by validator but ignored/path by fetcher, plus tab/newline stripping differentials — yields open redirect (and SSRF) where a host allowlist passes but the browser navigates off-domain. Not in DIGEST's backslash/userinfo notes.**  
  `high_confidence` · score 0.806 · disproved by: ** Submit colon-@ and control-char variants (`\t`, `\n`, `%09`, `%0A` prefixes, `:\@`) to the endpoint. If all variants are rejected or resolve to the trusted host under the browser's WHATWG parser, the trick does not reproduce.
  sources: <https://community.owasp.org/attacks/open_redirect> · <https://github.com/dmbs335/the-map/blob/main/06-encoding-parser/url-confusion.md> · <https://breachvex.com/learn/open-redirect>
- **A vulnerability in the Cisco Jabber Guest Server could allow an unauthenticated, remote attacker to initiate connections to arbitrary hosts.**  
  `high_confidence` · score 0.802 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“A vulnerability in the Cisco Jabber Guest Server could allow an unauthenticated,”) does not occur under a test that isolates that control.
  sources: <https://httpwg.org/specs/rfc7231.html> · <https://bishopfox.com/blog/cisco-jabber-server-http-url-redirection-advisory>
- **CVE-2016-9224 : A vulnerability in the Cisco Jabber Guest Server could allow an unauthenticated, remote attacker to initiate connections to arbitrary hosts.**  
  `high_confidence` · score 0.802 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“CVE-2016-9224 : A vulnerability in the Cisco Jabber Guest Server could allow an ”) does not occur under a test that isolates that control.
  sources: <https://httpwg.org/specs/rfc7231.html> · <https://bishopfox.com/blog/cisco-jabber-server-http-url-redirection-advisory>
- **Referer Leakage via Open Redirect: Exfiltrate victim's Referer header through open redirect chain to track browsing patterns**  
  `high_confidence` · score 0.802 · disproved by: Referer policy is set to no-referrer or same-origin, or redirect does not pass Referer
  sources: <https://datatracker.ietf.org/doc/html/rfc7231#section-5.5.2> · <https://owasp.org/www-community/attacks/Referer_Information_Disclosure>
- **User-Agent Redirect Bypass: Use open redirect to exfiltrate User-Agent or fingerprint browser characteristics**  
  `high_confidence` · score 0.802 · disproved by: Redirect parameters do not include User-Agent or redirect does not expose headers
  sources: <https://blog.cloudflare.com/user-agent-insights/> · <https://owasp.org/www-community/controls/User_Input_Validation>
- **DNS Rebinding via Open Redirect: Bypass allowlists using DNS rebinding with open redirect as entry point**  
  `high_confidence` · score 0.783 · disproved by: Redirect URLs validated against allowlist, DNS pinning enforced, short TTL prevents rebinding
  sources: <https://dnsrebinding.com/> · <https://owasp.org/www-community/attacks/DNS_Rebinding>
- **Open Redirect technique from biscuitsecurity.gitbook.io: Welcome to Biscuit Security | Biscuit Security For the complete documentation index, see llms.txt . Markdown versions of documentation pages are available by appending .md to page URLs. Skip to content ⌘ Ctrl k 👋 Welcome to Biscuit Security Mains 🧾 Resume For Cyber Security Freshie 📗 Browser extensi**  
  `high_confidence` · score 0.7825
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html> · <https://datatracker.ietf.org/doc/html/rfc6749#section-3.1.2> · <local://tool_output>
- **Gateway decodes `redirect_uri` once (sees trusted host) while downstream handler decodes twice (`%252f`→`%2f`→`/`), so `trusted.tld%252f@attacker.tld` passes allowlist validation but resolves to `attacker.tld` in the browser. Documented 2024 production OAuth defeat; defeats exact-match checks that look hardened. Distinct from DIGEST's tenant-registered-redirect_uri FP rule.**  
  `high_confidence` · score 0.7785 · disproved by: ** Submit single- and double-encoded `redirect_uri` variants (`%2f`, `%252f`, userinfo forms). If the downstream `Location` never resolves to the attacker host (exact-match after full decode, or double-decode normalisation before validation), the bypass does not reproduce.
  sources: <https://community.owasp.org/attacks/open_redirect> · <https://www.vulnsy.com/cheat-sheets/open-redirect> · <https://github.com/dmbs335/the-map/blob/main/06-encoding-parser/url-confusion.md>
- **Validator and browser disagree on backslash, tab/newline and userinfo parsing: `\\evil.com` and `%09https://evil.com` have empty `netloc` in Python `urlparse` ("safe") but normalize to `//evil.com` / `https://evil.com` in WHATWG browsers; `https:\\attacker.com`, `https:////attacker.com`, `https://trusted.com@evil.com` similarly split. This is the dominant 2023-2026 bypass class (Black Hat Asia "Make Redirection Evil Again" lineage), not DIGEST's simple prefix/suffix string checks.**  
  `high_confidence` · score 0.724 · disproved by: ** Submit the differential payload set (`\\evil.com`, `%09https://evil.com`, backslash, multi-slash, userinfo) to the validator. If every payload either fails validation or the emitted `Location` resolves (via a real browser parser) to the trusted origin, the differential does not reproduce on that endpoint.
  sources: <https:////attacker.com`> · <https://evil.com`> · <https://trusted.com@evil.com`>

## Test

- **An open redirect test is proven when the application accepts user-controlled input specifying an external link and redirects to it, because the supplied URL is used in the redirect response.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the untrusted URL is not redirected to and the result matches the blocked control, so the input did not control the redirect. The distinguishing check is the redirect location versus the baseline.
  sources: <https://cwe.mitre.org/data/definitions/601.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html>
- **A protocol-relative redirect target proves an open redirect when //attacker resolves off-origin, so the test compares a same-origin /login value against a //attacker value on the same endpoint.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the protocol-relative value is rewritten to a same-origin path, when the endpoint rejects values without a scheme check, or when the response carries no Location at all; in each case the browser cannot be landed off-origin, so the open redirect claim fails.
  sources: <https://cwe.mitre.org/data/definitions/601.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html>
- **An open redirect is proved when a redirect parameter driven to an attacker-controlled origin lands the browser on that origin, tracked by changing the destination across two distinct authorities while the link stays on the trusted host.**  
  `high_confidence` · score 0.8965 · disproved by: Refuted when the same parameter rejects off-origin values with an allowlist error, fixes the scheme and authority from server-side configuration, or the browser resolves every crafted value back onto the application origin; in each case the destination never leaves the trusted site, so the finding is an unvalidated-input note rather than an open redirect.
  sources: <https://cwe.mitre.org/data/definitions/601.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html>
- **Redirect sinks fed by cookies or hidden form fields are tested by replaying the stored value, because an open redirect often enters through storage rather than a query parameter.**  
  `high_confidence` · score 0.8965 · disproved by: Refuted when values arriving via cookie or hidden field are never used as the redirect target, or are mapped server-side to a fixed target before the Location header is written; a replayed cross-origin value then fails to move the browser, so no open redirect exists at that sink.
  sources: <https://cwe.mitre.org/data/definitions/601.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html>

## Validation

- **An open redirect is validated by pinning scheme and authority: the same redirect endpoint that accepts a same-origin target must reject, rewrite, or resolve inline a cross-origin target, and the validation verdict rests on the resolved final URL rather than the parameter echo.**  
  `high_confidence` · score 0.924 · disproved by: Refuted by a negative control in which a cross-origin value is mapped onto the application origin before the Location is written, or where the framework's local-redirect helper returns an error for any non-local destination; both produce a same-origin final URL for every off-origin input, which separates a hardened endpoint from an open redirect.
  sources: <https://cwe.mitre.org/data/definitions/601.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html>
- **An open redirect is proved by a 3xx response whose Location header resolves to an attacker-controlled origin, captured with the redirect not followed; the presence of a `next`, `returnUrl` or `redirect` parameter on a request that returned 200 proves nothing.**  
  `high_confidence` · score 0.918 · disproved by: The claim is false when the response cannot be observed with its headers intact — a fetch-based client, a proxy that rewrites 3xx, or a headless browser configured to follow redirects — in which case the Location must be captured from a raw exchange or from the browser's network log, and a screenshot of the final page is insufficient evidence.
  sources: <https://expressjs.com/en/advanced/best-practice-security.html> · <https://developers.google.com/identity/protocols/oauth2/web-server>
- **An open redirect is validated by reaching a controlled host through the parameter with the Location header captured, not by the presence of a 302 alone.**  
  `high_confidence` · score 0.899 · disproved by: If the controlled host never appears in any Location header across absolute, relative and near-miss variants, the redirect is not user-controllable and validation fails.
  sources: <https://snyk.io/blog/how-to-prevent-open-redirect-vulnerabilities-in-laravel/> · <https://blog.qualys.com/vulnerabilities-threat-research/2016/01/07/open-redirection-a-simple-vulnerability-threatens-your-web-applications>

## Fp Rule

- **A tenant's OAuth authorize endpoint redirecting to an arbitrary external origin is the third-party application's registered redirect_uri, not an open redirect in the tenant's own web application.**  
  `high_confidence` · score 0.948 · disproved by: The arbitrary external destination is reachable with a client id the tenant never registered, or with a registered client id whose redirect_uri is fixed to the application's own origin, which shows the redirection value is attacker-supplied in the request rather than tenant-configured.
  sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2020-1178> · <https://www.proofpoint.com/us/blog/cloud-security/microsoft-and-github-oauth-implementation-vulnerabilities-lead-redirection>
- **A 3xx response whose Location value is a relative reference (/login, ~/folder/Login.aspx, ../dashboard) or an absolute URL on the request's own origin is not an open redirect, because URL resolution against the current base keeps the navigation on the same origin, so no untrusted site ever receives the victim.**  
  `high_confidence` · score 0.924 · disproved by: The rule fails if the resolved value's authority differs from the request origin in any way the browser honours: a protocol-relative //evil.example, a backslash form \evil.example that some clients normalise to //, an absolute URL with a userinfo part (https://app.example.com@evil.example), a same-origin-looking host that is actually a subdomain of an attacker domain, or a value that the framework rewrites (for example a Rails redirect_to that expands a model attribute, or a 307 that replays the body to another origin). Any of those means the string after resolution is off-origin and the finding is real.
  sources: <https://cwe.mitre.org/data/definitions/601.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html>
- **A next=/returnUrl= parameter whose reflected value only occupies the path, query or fragment of a Location value whose scheme and authority are fixed in code is not an open redirect, because the browser resolves the authority from the code and only a same-origin path segment is attacker-controlled.**  
  `high_confidence` · score 0.924 · disproved by: The rule stops being true the moment the attacker can reach the scheme or authority: a Location value that is the bare parameter (Location: <user>), a value concatenated without a separator after the host so that user input supplies userinfo or a new authority (https://app.example.com@evil.example, //evil.example, \evil.example, or a value beginning with a scheme), a prefix assembled by string concatenation from a configurable base, or a second redirect hop where the stored off-domain string is itself used as the next Location. Any of those makes the same reflected string the actual navigation target and the finding real.
  sources: <https://cwe.mitre.org/data/definitions/601.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html>
- **A 301/302 whose Location is a relative path, a protocol-relative same-origin path, or an absolute URL whose authority equals the request Host is not an open redirect: the browser cannot be moved off the origin, so there is no phishing pivot and no token or credential leakage to a foreign authority.**  
  `high_confidence` · score 0.918 · disproved by: The redirect IS open if the authority differs after full parsing - userinfo tricks that put an attacker host in the userinfo field, backslash or tab/CR injection that browsers normalise into an authority, punycode/IDN homographs, an open redirector the app itself chains to, or a relative path the front-end router resolves against an attacker-controlled protocol/host. Resolve the Location through a real browser parser before accepting it as same-origin.
  sources: <https://www.zaproxy.org/docs/alerts/10028/> · <https://www.zscaler.com/blogs/security-research/unchecked-redirection-url-shortener-spam>
- **A redirect parameter whose value must resolve to a path on the application's own origin is not an open redirect; the finding requires the attacker to control the destination origin, not merely the path or the query string that follows the application's own host.**  
  `high_confidence` · score 0.8665 · disproved by: The rule is wrong when the value is resolved by a client rather than the server — a protocol-relative value, a scheme-relative or backslash-normalised form, or a value that a downstream client (email client, chat renderer, mobile deep-link handler) reinterprets as absolute — because the server-side check passes while the user agent still leaves the origin.
  sources: <https://expressjs.com/en/advanced/best-practice-security.html> · <https://openid.net/specs/openid-connect-core-1_0.html>
- **An authorization server answering with a `redirect_uri_mismatch` error has refused the unregistered destination, so that exchange is the authorisation server's defence working and must not be reported as an open redirect on the client.**  
  `high_confidence` · score 0.863 · disproved by: The rule is wrong when the client is the component at fault — it holds a pre-registered wildcard or prefix pattern that the server honours, so an attacker's host matches a registered pattern and the code is returned to it — or when the mismatch is only for the tested variant while a weaker registered form still accepts the malicious origin, in which case the server's exact-match rule is not what stopped the attack.
  sources: <https://openid.net/specs/openid-connect-core-1_0.html> · <https://developers.google.com/identity/protocols/oauth2/web-server>

## Evidence

- **A convincing observation for this class is: If the request method is GET or HEAD and the response status code is 203 (Non-Authoritative Information) , the payload is a potentially modified or enhanced representation of the target resource as provided by an intermediary.**  
  `high_confidence` · score 0.9205 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (open_redirect.auto.t.1fb211f8) states the full boundary.
  sources: <https://httpwg.org/specs/rfc7231.html> · <https://www.proofpoint.com/us/blog/cloud-security/microsoft-and-github-oauth-implementation-vulnerabilities-lead-redirection>
- **The consequential open-redirect evidence is the post-authentication hop — the redirect that fires after a real login or token grant, not a bare redirect on an unauthenticated entry point, because the pre-auth redirect carries no session while the post-auth one lands the user on the attacker's page already carrying a fresh session.**  
  `high_confidence` · score 0.9065 · disproved by: The claim is false when the pre-auth redirect is itself the finding — for example it feeds a `Referer`-based reset or a state parameter that the attacker can poison, or it is on a page that performs an authenticated action before redirecting — in which case the unauthenticated redirect is independently exploitable and its severity does not depend on a completed login.
  sources: <https://expressjs.com/en/advanced/best-practice-security.html> · <https://www.proofpoint.com/us/blog/cloud-security/microsoft-and-github-oauth-implementation-vulnerabilities-lead-redirection> · <https://developers.google.com/identity/protocols/oauth2/web-server>
- **A convincing observation for this class is: HEAD The HEAD method is identical to GET except that the server MUST NOT send a message body in the response (i.e., the response terminates at the end of the header section).**  
  `high_confidence` · score 0.893 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (open_redirect.auto.t.77f2d9a5) states the full boundary.
  sources: <https://httpwg.org/specs/rfc7231.html> · <https://www.proofpoint.com/us/blog/cloud-security/microsoft-and-github-oauth-implementation-vulnerabilities-lead-redirection>
- **A convincing observation for this class is: Redirection to a different resource, identified by the Location field, that can represent an indirect response to the request, as in the 303 (See Other) status code.**  
  `high_confidence` · score 0.893 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (open_redirect.auto.t.64eea101) states the full boundary.
  sources: <https://httpwg.org/specs/rfc7231.html> · <https://www.proofpoint.com/us/blog/cloud-security/microsoft-and-github-oauth-implementation-vulnerabilities-lead-redirection>
- **A convincing observation for this class is: Since the 205 status code implies that no additional content will be provided, a server MUST NOT generate a payload in a 205 response.**  
  `high_confidence` · score 0.893 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (open_redirect.auto.t.74923980) states the full boundary.
  sources: <https://httpwg.org/specs/rfc7231.html> · <https://www.proofpoint.com/us/blog/cloud-security/microsoft-and-github-oauth-implementation-vulnerabilities-lead-redirection>
- **A convincing observation for this class is: Redirection 3xx The 3xx (Redirection) class of status code indicates that further action needs to be taken by the user agent in order to fulfill the request.**  
  `high_confidence` · score 0.8655 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (open_redirect.auto.t.44375ffe) states the full boundary.
  sources: <https://httpwg.org/specs/rfc7231.html> · <https://www.proofpoint.com/us/blog/cloud-security/microsoft-and-github-oauth-implementation-vulnerabilities-lead-redirection>
- **A convincing observation for this class is: that offers a choice of matching resources, each capable of representing the original request target, as in the 300 (Multiple Choices) status code.**  
  `high_confidence` · score 0.8655 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (open_redirect.auto.t.3b706ea3) states the full boundary.
  sources: <https://httpwg.org/specs/rfc7231.html> · <https://www.proofpoint.com/us/blog/cloud-security/microsoft-and-github-oauth-implementation-vulnerabilities-lead-redirection>
- **A convincing observation for this class is: A server that receives an Expect field-value other than 100-continue MAY respond with a 417 (Expectation Failed) status code to indicate that the unexpected expectation cannot be met.**  
  `high_confidence` · score 0.838 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (open_redirect.auto.t.852c145c) states the full boundary.
  sources: <https://httpwg.org/specs/rfc7231.html> · <https://www.proofpoint.com/us/blog/cloud-security/microsoft-and-github-oauth-implementation-vulnerabilities-lead-redirection>

## Impact

- **The principal business impact of open redirect is phishing and credential theft at scale, because the trusted brand domain carries the malicious payload; secondary impacts include OAuth token theft, SSRF, XSS, and bypass of allowlist-based security controls.**  
  `high_confidence` · score 0.8965 · disproved by: If the organization disables open redirects at the reverse proxy, enforces strict allowlists, or the redirect is limited to a single internal hop that is then validated, the phishing and chaining impact is materially reduced.
  sources: <https://cwe.mitre.org/data/definitions/601.html> · <https://guide.codepure.com/vulnerabilities/cwe-601> · <https://top10.owasp.org/2021/A01_2021-Broken_Access_Control/>

## Variant

- **An open redirect variant bypasses a disclaimer interstitial when the redirect decision is made before the warning page, so the Location header already points off-domain and the user never sees the intermediary check.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the only response to an external target is a 200 interstitial that names the destination and mints no Location to the external host until a deliberate user confirmation follows the click; in that case the browser cannot be landed off-domain by the link alone.
  sources: <https://cwe.mitre.org/data/definitions/601.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html>
- **An open redirect variant defeats a prefix allowlist with a userinfo payload, where the authority text after the allowed hostname is parsed as credentials and the browser navigates to the attacker host.**  
  `high_confidence` · score 0.8965 · disproved by: Refuted when the validator parses the URL and compares the canonical host component rather than a string prefix, or when userinfo in a redirect target is rejected outright; under either control the userinfo variant fails validation or resolves to a trusted host, so the prefix-bypass variant does not exist on that endpoint.
  sources: <https://cwe.mitre.org/data/definitions/601.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html>
- **An open redirect variant defeats a suffix allowlist by registering a lookalike domain that ends with the trusted text, so the string check passes while the browser navigates to the attacker.**  
  `high_confidence` · score 0.869 · disproved by: Refuted when validation parses the URL and compares the canonical host component for exact membership in the allowlist, or when the allowlist check happens after resolving the full URL against the base; the lookalike then fails or resolves to the trusted host, so the suffix variant has no effect.
  sources: <https://cwe.mitre.org/data/definitions/601.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html>
- **An open redirect variant shifts from free URLs to ID-mapped redirects, where the server maps a short name or token to a full target, and the remaining weakness is enumeration of every permitted destination.**  
  `high_confidence` · score 0.814 · disproved by: Refuted as an open redirect when every identifier maps to a same-origin target or to an explicitly approved external destination, and when enumeration returns no hidden or non-public destinations; the mapping then leaves no attacker-chosen navigation and no concealed target set.
  sources: <https://cwe.mitre.org/data/definitions/601.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html>

## Bypass

- **An open-redirect defence that inspects the destination with a real URL parser and compares the host is bypassed by any implementation that does a substring, suffix or endsWith test on the raw string, because a value such as an attacker host whose name merely contains the allowed host, or an allowed host with a trailing credential-holding prefix, satisfies the substring test while resolving elsewhere.**  
  `high_confidence` · score 0.8665 · disproved by: The rule is false when the check parses with a WHATWG-compatible URL constructor and compares the parsed host for exact equality, because the confusable forms then fail to match and no substring confusion is possible; a check that also rejects relative and scheme-relative input closes the remaining variants.
  sources: <https://expressjs.com/en/advanced/best-practice-security.html> · <https://openid.net/specs/openid-connect-core-1_0.html>

## Chain Link

- **An open redirect on the OAuth authorize endpoint chains into authorization-code theft when redirect_uri is accepted from user input instead of an allowlist.**  
  `high_confidence` · score 0.984 · disproved by: If the authorize endpoint rejects or ignores an unregistered redirect_uri and the Location field stays on an allowlisted origin, the chain does not form and the finding is a normal post-login navigation.
  sources: <https://httpwg.org/specs/rfc7231.html> · <https://blog.qualys.com/product-tech/2019/12/11/cve-2019-11016-open-redirect-vulnerability>
- **Open redirects chain with OAuth authorization flows (exfiltrating authorization codes/tokens via Referer leakage) and with SSRF when the server follows redirects, enabling internal-network access.**  
  `high_confidence` · score 0.891 · disproved by: If the application strictly validates redirect_uri against a whitelist, does not follow redirects server-side, or isolates outbound fetches from the redirect target, the chaining is blocked.
  sources: <https://www.sensagraph.com/knowledge-base/open-redirect> · <https://www.vulnsy.com/cheat-sheets/open-redirect> · <https://top10.owasp.org/2021/A01_2021-Broken_Access_Control/>

## Overview

- **Applications that accept user-supplied URLs directly into redirect parameters (next, return_to, redirect, dest, continue, goto) without validating the destination against an allowlist are vulnerable to open redirect (CWE-601, OWASP A01:2021 - Broken Access Control).**  
  `high_confidence` · score 0.921 · disproved by: If the application validates the target against an allowlist of trusted domains, if it resolves relative and encoded URLs before validation, or if it only checks the initial URL rather than the final destination, the redirect is not exploitable.
  sources: <https://cwe.mitre.org/data/definitions/601.html> · <https://www.sensagraph.com/knowledge-base/open-redirect> · <https://top10.owasp.org/2021/A01_2021-Broken_Access_Control/>

## Vulnerability

- **An open redirect incorporates user-controllable input into a Location/href target without validating it against a trusted allowlist, enabling phishing and OAuth token/code theft.**  
  `high_confidence` · score 0.8965 · disproved by: If redirect destinations are server-mapped identifiers, or if the parsed host is compared by exact matches against an allowlisted set of trusted domains (with scheme, port, backslash, and encoded variants rejected), open redirect is neutralized. A redirect whose final Location is not within the allowlist disproves exploitation.
  sources: <https://cwe.mitre.org/data/definitions/601.html> · <https://portswigger.net/kb/issues/00500100_open-redirection-reflected> · <https://safeguard.sh/resources/blog/preventing-open-redirect-vulnerabilities>

## False-positive rules

- **Hypothesis:** An endpoint reflects a redirect parameter into the Location header, therefore it is an open redirect
  - **Invalidated by:** The 302 pointed back at the same host with the parameter echoed into the URL. No request ever left the origin, so an attacker cannot place their page in the redirect chain
  - **Rule:** A reflected redirect parameter is not an open redirect. Resolve the Location and confirm the 3xx leaves the origin: a same-host 302 with the parameter echoed is not a finding, and 'reflected parameter' alone will be read as padding on review

- **Hypothesis:** A 3xx response whose Location value is a relative reference (/login, ~/folder/Login.aspx, ../dashboard) or an absolute URL on the request's own origin is not an open redirect, because URL resolution against the current base keeps the navigation on the same origin, so no untrusted site ever receives the victim.
  - **Invalidated by:** The rule fails if the resolved value's authority differs from the request origin in any way the browser honours: a protocol-relative //evil.example, a backslash form \evil.example that some clients normalise to //, an absolute URL with a userinfo part (https://app.example.com@evil.example), a same-origin-looking host that is actually a subdomain of an attacker domain, or a value that the framework rewrites (for example a Rails redirect_to that expands a model attribute, or a 307 that replays the body to another origin). Any of those means the string after resolution is off-origin and the finding is real.
  - **Rule:** A 3xx response whose Location value is a relative reference (/login, ~/folder/Login.aspx, ../dashboard) or an absolute URL on the request's own origin is not an open redirect, because URL resolution against the current base keeps the navigation on the same origin, so no untrusted site ever receives the victim.

- **Hypothesis:** A next=/returnUrl= parameter whose reflected value only occupies the path, query or fragment of a Location value whose scheme and authority are fixed in code is not an open redirect, because the browser resolves the authority from the code and only a same-origin path segment is attacker-controlled.
  - **Invalidated by:** The rule stops being true the moment the attacker can reach the scheme or authority: a Location value that is the bare parameter (Location: <user>), a value concatenated without a separator after the host so that user input supplies userinfo or a new authority (https://app.example.com@evil.example, //evil.example, \evil.example, or a value beginning with a scheme), a prefix assembled by string concatenation from a configurable base, or a second redirect hop where the stored off-domain string is itself used as the next Location. Any of those makes the same reflected string the actual navigation target and the finding real.
  - **Rule:** A next=/returnUrl= parameter whose reflected value only occupies the path, query or fragment of a Location value whose scheme and authority are fixed in code is not an open redirect, because the browser resolves the authority from the code and only a same-origin path segment is attacker-controlled.

- **Hypothesis:** An authorization server answering with a `redirect_uri_mismatch` error has refused the unregistered destination, so that exchange is the authorisation server's defence working and must not be reported as an open redirect on the client.
  - **Invalidated by:** The rule is wrong when the client is the component at fault — it holds a pre-registered wildcard or prefix pattern that the server honours, so an attacker's host matches a registered pattern and the code is returned to it — or when the mismatch is only for the tested variant while a weaker registered form still accepts the malicious origin, in which case the server's exact-match rule is not what stopped the attack.
  - **Rule:** An authorization server answering with a `redirect_uri_mismatch` error has refused the unregistered destination, so that exchange is the authorisation server's defence working and must not be reported as an open redirect on the client.

- **Hypothesis:** A 301/302 whose Location is a relative path, a protocol-relative same-origin path, or an absolute URL whose authority equals the request Host is not an open redirect: the browser cannot be moved off the origin, so there is no phishing pivot and no token or credential leakage to a foreign authority.
  - **Invalidated by:** The redirect IS open if the authority differs after full parsing - userinfo tricks that put an attacker host in the userinfo field, backslash or tab/CR injection that browsers normalise into an authority, punycode/IDN homographs, an open redirector the app itself chains to, or a relative path the front-end router resolves against an attacker-controlled protocol/host. Resolve the Location through a real browser parser before accepting it as same-origin.
  - **Rule:** A 301/302 whose Location is a relative path, a protocol-relative same-origin path, or an absolute URL whose authority equals the request Host is not an open redirect: the browser cannot be moved off the origin, so there is no phishing pivot and no token or credential leakage to a foreign authority.

- **Hypothesis:** A tenant's OAuth authorize endpoint redirecting to an arbitrary external origin is the third-party application's registered redirect_uri, not an open redirect in the tenant's own web application.
  - **Invalidated by:** The arbitrary external destination is reachable with a client id the tenant never registered, or with a registered client id whose redirect_uri is fixed to the application's own origin, which shows the redirection value is attacker-supplied in the request rather than tenant-configured.
  - **Rule:** A tenant's OAuth authorize endpoint redirecting to an arbitrary external origin is the third-party application's registered redirect_uri, not an open redirect in the tenant's own web application.
