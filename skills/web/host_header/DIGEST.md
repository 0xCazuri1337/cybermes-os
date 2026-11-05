<!-- GENERATED from db/wks.db — do not edit -->
# Host Header Injection

> surface: `web` · CWE: 644 · OWASP: A05:2021
> maturity: **mature** — 37 items, 37 supported, 11 FP rules, 1 chains

The server builds a security-relevant URL or decision from a caller-controlled Host header.

**Aliases:** host header, password reset poisoning, absolute url poisoning

## Prerequisite

- **Host-header injection requires the application to derive an absolute URL, link, or cache key from the request Host field, which may differ from the connection's host or port.**  
  `high_confidence` · score 0.9565 · disproved by: If the application never reflects the Host value into any response body, header or outbound link, a forged Host produces no observable difference and the prerequisite fails.
  sources: <https://httpwg.org/specs/rfc9110.html> · <https://snyk.io/blog/how-to-avoid-web-cache-poisoning-attacks/>

## Technique

- **When a front-end injects X-Forwarded-Host to preserve the original host through a load balancer, an attacker can inject the payload through that header and bypass validation applied to Host, because the framework resolves the override header instead of the validated one.**  
  `high_confidence` · score 0.93 · disproved by: The claim is wrong, and the override header is inert, if the response is byte-identical to the clean baseline with the override present, meaning the framework ignored it; the only change is in a header or body region no browser or downstream consumer uses to make a security decision; or the deployment genuinely terminates at a proxy that strips every override header before the framework sees it, which must be shown by observing that the attacker value never reaches any application-controlled output. Validate by diffing, not by the presence of the header in the request.
  sources: <https://academy.hackthebox.com/course/preview/abusing-http-misconfigurations> · <https://portswigger.net/web-security/host-header/exploiting>
- **On any AEM instance the /api.json path is worth poisoning with Host, X-Forwarded-Server and X-Forwarded-Host (or a localhost Host value) to see whether an attacker-controlled host value ends up in a cached response.**  
  `high_confidence` · score 0.885 · disproved by: None of those headers is reflected into the response body or stored in a cache entry, and cache keys vary so no poisoned value is ever served to another user.
  sources: <https://www.rfc-editor.org/rfc/rfc9110.html> · <https://portswigger.net/web-security/host-header/exploiting> · <https://kathan19.gitbook.io/howtohunt/host-header-attack/host-header.md>
- **More specifically, if a web application uses the host header for authorization checks or to construct absolute links, an attacker may be able to manipulate the host header to bypass these checks or force the construction of malicious links.**  
  `high_confidence` · score 0.873 · disproved by: Refuted when the application validates the Host header against an allowlist and uses only validated values for authorization checks and absolute link construction. Settle it by sending requests with a forged Host header and checking whether authorization is bypassed or malicious links are generated; if the forged host is rejected or ignored, the manipulation does not succeed.
  sources: <https://cwe.mitre.org/data/definitions/287.html> · <https://www.proofpoint.com/us/blog/threat-insight/access-granted-phishing-device-code-authorization-account-takeover> · <https://portswigger.net/web-security/host-header/exploiting/password-reset-poisoning>
- **Self-hosted Next.js 13.4–14.1.0 Server Actions that `redirect('/relative')` built an internal fetch URL from the attacker-controlled `Host` header (`new URL(proto://host+redirect)`), letting an unauthenticated attacker make server-originated requests to any reachable destination (internal microservices, `169.254.169.254` IMDS) and read the full HTTP response (HEAD→GET via `text/x-component`). Fixed 14.1.1 via `__NEXT_PRIVATE_ORIGIN`. DIGEST covers reset-link/cache poisoning but not SSR self-fetch SSRF.**  
  `high_confidence` · score 0.861 · disproved by: ** On a patched Next.js (≥14.1.1) or with `__NEXT_PRIVATE_ORIGIN` set, submit a Server Action with a spoofed `Host: <attacker/internal>`. If no server-originated request to that host is observed (no HEAD/GET in OAST logs) and the response is the normal redirect, the SSRF does not reproduce.
  sources: <https://nvd.nist.gov/vuln/detail/cve-2024-34351> · <https://github.com/Jinlei-Chen-UWO/cve-2024-34351-demo> · <https://www.slcyber.io/research/advisory-next-js-ssrf-cve-2024-34351>
- **The smuggled request in the example above would be sent to the correct origin IP address per customer configuration, but some origin servers would respond to the rewritten attacker Host header with a 301 redirect.**  
  `high_confidence` · score 0.857 · disproved by: Refuted when the origin server ignores the rewritten Host header and returns the original site without a 301 to the attacker hostname. Settle it by replaying the smuggled request and observing the Location header; if the 301 to attacker.example.com does not appear and the follow-up request does not reach the malicious origin, the secondary effect does not occur.
  sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.php.net/manual/en/function.header.php>
- **The Vault server sends the pre-signed requests to the STS host and extracts the AWS IAM information out of the result.**  
  `high_confidence` · score 0.857 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The Vault server sends the pre-signed requests to the STS host and extracts the ”) does not occur under a test that isolates that control.
  sources: <https://www.rfc-editor.org/rfc/rfc9110.html> · <https://googleprojectzero.blogspot.com/2020/10/enter-the-vault-auth-issues-hashicorp-vault.html>
- **Middleware that resolves `req.hostname` (Express `trust proxy` → `X-Forwarded-Host` → `req.hostname`) to a tenant and selects that tenant's DB connection (`tenantRepo.findByDomain` → `dbPool.getConnection(tenant.databaseConfig)`) lets a forged Host/X-Forwarded-Host select another tenant's context, crossing tenant isolation without any reset-link or cache step. DIGEST covers vhost *routing* to a backend but not tenant→DB selection as the sink.**  
  `high_confidence` · score 0.8085 · disproved by: ** Send identical requests with forged Host/X-Forwarded-Host for another tenant. If the response is the baseline tenant's data (or 400/404) and no cross-tenant data/DB context is selected, tenant poisoning does not reproduce.
  sources: <https://www.rfc-editor.org/rfc/rfc9110.html> · <https://portswigger.net/web-security/host-header/exploiting> · <https://unk9vvn.gitbook.io/penetration-testing/web/input-validation/host-header-injection>
- **Let’s take a look. sts:GetCallerIdentity Vault’s aws auth method supports two different authentication mechanisms internally: iam and ec2 .**  
  `high_confidence` · score 0.7995 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Let’s take a look. sts:GetCallerIdentity Vault’s aws auth method supports two di”) does not occur under a test that isolates that control.
  sources: <https://academy.hackthebox.com/course/preview/abusing-http-misconfigurations> · <https://googleprojectzero.blogspot.com/2020/10/enter-the-vault-auth-issues-hashicorp-vault.html>
- **WAF reads first/only header value or misses LF-continuation lines (`X-Query: Value\n\t' or '1'='1' --`) while Node/Express backend reads last value or attributes the continuation to the header, so a payload the WAF sees as benign is consumed by the backend in a Host-derived sink (absolute URL, cache key, authz). Systematic WAFFLED (Mar 2025) cataloguing across frameworks. Distinct from DIGEST's X-Forwarded-Host *override* bypass.**  
  `high_confidence` · score 0.7925 · disproved by: ** Send duplicate-Host, whitespace-before-colon, tab-folding and LF-continuation variants. If WAF and backend agree on the effective Host (differential response identical to baseline, no attacker value in generated URL/cache/Location), the discrepancy does not reproduce.
  sources: <https://github.com/h0tak88r/Sec-88/blob/main/methodologies-checklists/web-services-based-checklist.md> · <https://ar5iv.labs.arxiv.org/html/2503.10846>

## Test

- **To decide this case, observe: Mechanism: A server returning 200 for an arbitrary Host header is not by itself a vulnerability; the finding survives only when the unrecognised host changes the response content, produces a redirect, an absolute URL to an attacker domain, or a password-reset link built from the host.**  
  `high_confidence` · score 0.9365 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (host_header.fp_rule.accepting_an_arbitrary_host_header_is_only_a_defect_when_it_changes_behaviour) states the full boundary.
  sources: <https://www.rfc-editor.org/rfc/rfc9110.html> · <https://portswigger.net/web-security/host-header> · <https://httpd.apache.org/docs/2.4/mod/core.html>
- **To decide this case, observe: Mechanism: The convincing host-header validation is a request/response pair where a reset or confirmation email is requested while sending a foreign Host, and the response body contains an absolute link or token-bearing URL pointing at the attacker's domain rather than the legitimate one.**  
  `high_confidence` · score 0.9365 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (host_header.validation.prove_host_injection_with_a_password_reset_url_rewrite) states the full boundary.
  sources: <https://www.rfc-editor.org/rfc/rfc9110.html> · <https://portswigger.net/web-security/host-header> · <https://httpd.apache.org/docs/2.4/mod/core.html>
- **A host header that reflects unneutralized scripting syntax into browser output executes script in the client context, because the header value is returned without stripping web scripting syntax.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when scripting syntax in the Host is stripped or encoded in the response and never executes in a browser context, so the header did not inject script. The distinguishing check is the response for the syntax Host versus the baseline legitimate Host.
  sources: <https://cwe.mitre.org/data/definitions/644.html> · <https://portswigger.net/web-security/host-header>
- **A password reset link built from an attacker-controlled host header sends the recovery token to the attacker when the victim clicks, because the reset email contains an absolute link to the attacker host.**  
  `high_confidence` · score 0.918 · disproved by: Refuted when the reset link for an attacker Host request still points to the legitimate host and no token is sent to the attacker host, so the header did not poison the link. The distinguishing check is the host in the reset link for the attacker-Host request versus the legitimate baseline.
  sources: <https://assistsec.info/en/vulnerabilities/host-header-injection> · <https://owasp.github.io/www-project-web-security-testing-guide/v41/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection>
- **To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.**  
  `high_confidence` · score 0.9125 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (host_header.fp_rule.host_header_poisoning_requires_a_shared_cache_or_specific_backend_condition) states the full boundary.
  sources: <https://www.rfc-editor.org/rfc/rfc9110.html> · <https://academy.hackthebox.com/course/preview/abusing-http-misconfigurations> · <https://nginx.org/en/docs/http/ngx_http_proxy_module.html>
- **To decide this case, observe: Mechanism: An attacker-controlled hostname appearing inside an absolute URL in a response body is not an open redirect, because the user must still act on a link whose destination is chosen by the application; the class is open redirect only when the server itself issues a 3xx whose Location the attacker controls.**  
  `high_confidence` · score 0.8965 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (host_header.fp_rule.an_absolute_url_in_a_response_body_alone_is_not_an_open_redirect) states the full boundary.
  sources: <https://www.rfc-editor.org/rfc/rfc9110.html> · <https://nginx.org/en/docs/http/ngx_http_proxy_module.html>
- **An unvalidated host header value lets an attacker dispatch requests to the first virtual host on the list, because the web server routes on the client-supplied header instead of an allowed host list.**  
  `high_confidence` · score 0.894 · disproved by: Refuted when an unknown Host value is rejected or routed to the same host as the legitimate baseline with no fallback to the first virtual host, so the header input did not control dispatch. The distinguishing check is the served content for the unknown Host versus the baseline legitimate Host.
  sources: <https://owasp.github.io/www-project-web-security-testing-guide/v41/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection> · <https://portswigger.net/web-security/host-header>

## Validation

- **The convincing host-header validation is a request/response pair where a reset or confirmation email is requested while sending a foreign Host, and the response body contains an absolute link or token-bearing URL pointing at the attacker's domain rather than the legitimate one.**  
  `high_confidence` · score 0.964 · disproved by: If the emitted URL always uses a server-side configured canonical domain regardless of the Host sent, the pair fails and the injection does not exist; if the endpoint is unauthenticated but the URL is still server-derived, this is not host-header injection at all.
  sources: <https://www.rfc-editor.org/rfc/rfc9110.html> · <https://portswigger.net/web-security/host-header> · <https://httpd.apache.org/docs/2.4/mod/core.html>
- **Virtual hosting that dispatches a request to the target virtual host based on the Host header value is proven when different Host values serve different virtual hosts while the same path on each host returns distinct content.**  
  `high_confidence` · score 0.894 · disproved by: Refuted when different Host values with the same path return identical content, so the header does not select a virtual host. The distinguishing check is the content for the second Host versus the baseline first Host.
  sources: <https://owasp.github.io/www-project-web-security-testing-guide/v41/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection> · <https://portswigger.net/web-security/host-header>

## Fp Rule

- **A Host or X-Forwarded-Host value reflected unencoded into the response markup, with no shared cache in front of the page, is not a finding on its own: no attacker can force a victim's browser to send an incorrect host in a useful manner.**  
  `high_confidence` · score 0.93 · disproved by: The rule is wrong, and there is a real finding, if: a shared cache serves the poisoned response to a second, different session (then it is cache poisoning, and cache_deception.technique.unkeyed_reflection_below_a_dynamic_segment_becomes_a_shared_key is the right class); or the reflected value is consumed server-side, changing an authz decision, a Location header, or a generated absolute URL even in a single-request replay; or the reflection reaches an HTTP response header that the browser treats as navigable (Location, Link, Refresh). Same-request reflection into HTML markup alone never qualifies.
  sources: <https://academy.hackthebox.com/course/preview/abusing-http-misconfigurations> · <https://portswigger.net/web-security/host-header/exploiting>
- **An attacker-controlled hostname appearing inside an absolute URL in a response body is not an open redirect, because the user must still act on a link whose destination is chosen by the application; the class is open redirect only when the server itself issues a 3xx whose Location the attacker controls.**  
  `high_confidence` · score 0.924 · disproved by: It IS an open redirect when a request parameter or header is reflected into the Location header of a 302 or 301 and the browser follows it off-site; it is not when the host appears only in body content the client renders as text, in which case the correct finding is host-header injection or content injection rather than redirection.
  sources: <https://www.rfc-editor.org/rfc/rfc9110.html> · <https://nginx.org/en/docs/http/ngx_http_proxy_module.html>
- **A server returning 200 for an arbitrary Host header is not by itself a vulnerability; the finding survives only when the unrecognised host changes the response content, produces a redirect, an absolute URL to an attacker domain, or a password-reset link built from the host.**  
  `high_confidence` · score 0.9205 · disproved by: It IS exploitable when the response body, Location header, or any absolute link differs between a legitimate host and an attacker-controlled host; it is a non-finding when every host value yields byte-identical status, headers and body, because a 200 on an unknown vhost is normal virtual-host routing behaviour.
  sources: <https://www.rfc-editor.org/rfc/rfc9110.html> · <https://httpd.apache.org/docs/2.4/mod/core.html>
- **A Host header whose value length exactly equals the server's configured maximum produces a one-byte NULL overwrite in the server's own parser, which is a length-check defect and not host-header routing or cache steering.**  
  `high_confidence` · score 0.9205 · disproved by: Changing only the Host header to another valid hostname changes the response body, an absolute URL, or the cache entry served, which shows the field is being consumed for routing or keying rather than only for length validation.
  sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2023-1746> · <https://www.helpnetsecurity.com/2026/08/31/ai-crawlers-scan-exposed-credentials/>

## Impact

- **When an intermediary routes on the Host header field, an attacker-chosen Host value steers the request to a different backend and yields cross-tenant credential impact.**  
  `high_confidence` · score 0.948 · disproved by: If both Host values return responses from the same backend and any generated absolute URL ignores the supplied Host, the routing trust boundary does not exist and there is no host_header impact to report.
  sources: <https://httpwg.org/specs/rfc9110.html> · <https://googleprojectzero.blogspot.com/2020/10/enter-the-vault-auth-issues-hashicorp-vault.html>
- **Password reset poisoning via Host header rewrites reset links.**  
  `high_confidence` · score 0.848 · disproved by: Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
  sources: <https://www.rfc-editor.org/rfc/rfc9110.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html> · <https://portswigger.net/web-security/host-header/exploiting/password-reset-poisoning>
- **Without Host validation, an attacker can dispatch requests to the first (internal) name-based virtual host on the server, gaining access to applications that were not intended to be externally reachable.**  
  `high_confidence` · score 0.803 · disproved by: Refute if an authoritative source shows the server is configured to return an error for unknown hosts (e.g., a catch-all vhost returning 400/444) or otherwise refuses to route requests for unregistered hostnames.
  sources: <https://owasp.github.io/www-project-web-security-testing-guide/v41/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection> · <https://portswigger.net/web-security/host-header/exploiting>

## Variant

- **A host header variant poisons password reset when reset links include the Host header value, because a tampered Host header changes where the reset link points.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the tampered Host header does not change the reset link and the link matches the baseline, so the header was not included. The distinguishing check is the reset link domain versus the baseline.
  sources: <https://cwe.mitre.org/data/definitions/290.html> · <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/07-Injection/17-Host_Header_Injection/>
- **A host header validation that rejects an invalid Host value is bypassed by supplying the attacker value in X-Forwarded-Host, because the application reads the forwarded host when building hostile output.**  
  `high_confidence` · score 0.918 · disproved by: Refuted when an attacker X-Forwarded-Host value never appears in the generated link or redirect and the response matches the baseline with no forwarded header, so the variant does not control output. The distinguishing check is the response for the X-Forwarded-Host probe versus the baseline.
  sources: <https://assistsec.info/en/vulnerabilities/host-header-injection> · <https://owasp.github.io/www-project-web-security-testing-guide/v41/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection>
- **A host header variant reflects the Host header value into the response without neutralizing scripting syntax, so a crafted Host parameter can place a script in the response that executes in the victim's browser.**  
  `high_confidence` · score 0.888 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the response contains no script string and matches the normal Host baseline, showing the Host value is escaped or not reflected.
  sources: <https://cwe.mitre.org/data/definitions/644.html> · <https://portswigger.net/web-security/host-header>

## Bypass

- **Sending duplicate Host headers, or mixing an absolute-form request target with a Host header, can produce a divergence between the front-end router and the application logic, allowing a payload to pass validation while reaching a different code path.**  
  `high_confidence` · score 0.8665 · disproved by: Refute if an authoritative source demonstrates that the stack in question consistently resolves duplicate headers to a single source of truth and applies identical validation to the resolved value.
  sources: <https://owasp.github.io/www-project-web-security-testing-guide/v41/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection> · <https://portswigger.net/web-security/host-header/exploiting>
- **When an application trusts X-Forwarded-Host or equivalent proxy headers to build absolute URLs, the control that must exist is a list of hops whose forwarding headers are honoured, and the bypass is sending that header directly from outside that list and getting it reflected.**  
  `high_confidence` · score 0.8655 · disproved by: It is not a bypass when the edge proxy strips or overwrites client-supplied X-Forwarded-Host before it reaches the application, or when the application only reads the proxy header from a connection whose peer address is inside the trusted hop list; if the header is unconditionally trusted from any source, the allowlist control is absent entirely.
  sources: <https://httpd.apache.org/docs/2.4/mod/core.html> · <https://nginx.org/en/docs/http/ngx_http_realip_module.html>
- **A server or application that trusts X-Forwarded-Host as a fallback when the Host header is absent, or that consults X-Forwarded-Host even when a Host header is present, can be made to build absolute URLs, reset links, and cached content from an attacker-controlled hostname.**  
  `high_confidence` · score 0.8515 · disproved by: Refute only if an authoritative source shows the header is stripped by a trusted front-end (e.g., an explicitly configured proxy that removes X-Forwarded-Host from client traffic), or that the back-end ignores it in favour of Host in all code paths.
  sources: <https://assistsec.info/en/vulnerabilities/host-header-injection> · <https://cve.circl.lu/cwe/CWE-644> · <https://owasp.github.io/www-project-web-security-testing-guide/v41/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection>

## Chain Link

- **A host-header injection can be chained with web cache poisoning to serve attacker-controlled JavaScript to authenticated administrators, escalating to stored XSS and one-click remote code execution.**  
  `high_confidence` · score 0.97 · disproved by: Refute only if an authoritative source shows the Craft CMS instance is behind a proxy that strips X-Forwarded-Host, trustedHosts is not set to 'any', the URL validation is not bypassable, or the caching layer does not honour the response for the legitimate cache key.
  sources: <https://docs.devguard.org/vulnerability-database/GHSA-c55v-343g-5xff/> · <https://portswigger.net/kb/papers/c3wwniai/web-cache-entanglement.pdf> · <https://secportal.io/vulnerabilities/cache-poisoning>
- **When a password-reset email builds its absolute link from a Host value the framework resolves from an override header, poisoning that header during a victim's reset request produces an attacker-received reset token and full account takeover from a single unauthenticated request.**  
  `high_confidence` · score 0.9025 · disproved by: The chain is refuted if: the reset link is built from a server-side configured base URL or a canonical host allowlist that ignores both Host and the override headers, so the emitted link never leaves the legitimate domain; the reset token is delivered only to the account's registered mailbox and the link host is fixed regardless of the request, which removes the attacker's receiver entirely; or the reset token is single-use, short-lived, and invalidated on any parameter change, so a captured link cannot be redeemed. Emit the actual reset email and inspect the link host; do not infer from the request alone.
  sources: <https://academy.hackthebox.com/course/preview/abusing-http-misconfigurations> · <https://portswigger.net/web-security/host-header/exploiting>

## Pattern

- **Some web servers drop or canonicalise the port (or the entire value) before validation, so an attacker can inject a payload through a non-numeric port or an ambiguous value while the request still reaches the intended application.**  
  `high_confidence` · score 0.858 · disproved by: Refute if an authoritative source shows the target stack rejects non-numeric ports and validates against the fully resolved hostname before any relative handling occurs.
  sources: <https://owasp.github.io/www-project-web-security-testing-guide/v41/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection> · <https://portswigger.net/web-security/host-header/exploiting>
- **When the Host header value is reflected into password reset links, an attacker who can trigger a reset for a victim can poison the reset URL and steal the token when the victim clicks the link.**  
  `high_confidence` · score 0.8355 · disproved by: Refute if an authoritative source shows the application validates the Host header against an allowlist of legitimate domains before reflecting it into reset links, or otherwise does not use the header in the reset URL.
  sources: <https://owasp.github.io/www-project-web-security-testing-guide/v41/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection> · <https://secportal.io/vulnerabilities/host-header-injection>

## Remediation

- **Host header validation must be enforced at the edge: a catch-all virtual host returning 400/444 for unknown hosts, UseCanonicalName On so SERVER_NAME is trustworthy, and stripping client-controlled forwarding headers before they reach the application.**  
  `high_confidence` · score 0.8355 · disproved by: Refute if an authoritative source demonstrates a configuration that both enforces a single canonical host at the edge and strips forwarding headers yet still reflects an unvalidated Host value into outgoing URLs.
  sources: <https://github.com/armourinfosec/Secure-PHP-Development/blob/main/Security/Host-Header-Injection.md> · <https://secportal.io/vulnerabilities/cache-poisoning>

## False-positive rules

- **Hypothesis:** A 200 response to a request with a forged Host header proves host header injection
  - **Invalidated by:** both responses were identical and contained no forged host in any link or redirect, so the application ignored the Host value for content generation
  - **Rule:** a 200 on a forged Host is not injection; host header injection requires the forged value to appear in generated content, a redirect, or a password-reset link

- **Hypothesis:** A redirect to the forged host proves cache poisoning via the Host header
  - **Invalidated by:** the anonymous request received its own normal response and the forged host appeared nowhere in it, so no poisoned entry was cached
  - **Rule:** a forged host in one response is not cache poisoning; poisoning requires the forged content to be served from cache to a later, unrelated request

- **Hypothesis:** A 404 for an unknown Host proves the application trusts the Host header
  - **Invalidated by:** both returned the same generic 404 with no host value reflected, so the 404 came from routing and not from host-based content generation
  - **Rule:** a 404 is routing behaviour, not host trust; require the forged host value to be used in a response, redirect, or cache entry before reporting

- **Hypothesis:** A password-reset email containing the forged host proves the reset flow is poisonable
  - **Invalidated by:** both emails contained the canonical application host and neither contained the forged value, so the reset flow used a configured base URL not the request Host
  - **Rule:** reset emails must be compared directly; a forged host that never appears in the link is a negative test, not a poisoned reset flow

- **Hypothesis:** An attacker-controlled hostname appearing inside an absolute URL in a response body is not an open redirect, because the user must still act on a link whose destination is chosen by the application; the class is open redirect only when the server itself issues a 3xx whose Location the attacker controls.
  - **Invalidated by:** It IS an open redirect when a request parameter or header is reflected into the Location header of a 302 or 301 and the browser follows it off-site; it is not when the host appears only in body content the client renders as text, in which case the correct finding is host-header injection or content injection rather than redirection.
  - **Rule:** An attacker-controlled hostname appearing inside an absolute URL in a response body is not an open redirect, because the user must still act on a link whose destination is chosen by the application; the class is open redirect only when the server itself issues a 3xx whose Location the attacker controls.

- **Hypothesis:** A Host header whose value length exactly equals the server's configured maximum produces a one-byte NULL overwrite in the server's own parser, which is a length-check defect and not host-header routing or cache steering.
  - **Invalidated by:** Changing only the Host header to another valid hostname changes the response body, an absolute URL, or the cache entry served, which shows the field is being consumed for routing or keying rather than only for length validation.
  - **Rule:** A Host header whose value length exactly equals the server's configured maximum produces a one-byte NULL overwrite in the server's own parser, which is a length-check defect and not host-header routing or cache steering.

- **Hypothesis:** A Host or X-Forwarded-Host value reflected unencoded into the response markup, with no shared cache in front of the page, is not a finding on its own: no attacker can force a victim's browser to send an incorrect host in a useful manner.
  - **Invalidated by:** The rule is wrong, and there is a real finding, if: a shared cache serves the poisoned response to a second, different session (then it is cache poisoning, and cache_deception.technique.unkeyed_reflection_below_a_dynamic_segment_becomes_a_shared_key is the right class); or the reflected value is consumed server-side, changing an authz decision, a Location header, or a generated absolute URL even in a single-request replay; or the reflection reaches an HTTP response header that the browser treats as navigable (Location, Link, Refresh). Same-request reflection into HTML markup alone never qualifies.
  - **Rule:** A Host or X-Forwarded-Host value reflected unencoded into the response markup, with no shared cache in front of the page, is not a finding on its own: no attacker can force a victim's browser to send an incorrect host in a useful manner.
