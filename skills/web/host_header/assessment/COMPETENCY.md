# Methodology — Host Header Injection

> Derived from 37 verified items. Regenerate with `python -m wks.methodgen --class host_header --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** The server builds a security-relevant URL or decision from a caller-controlled Host header.

**References.** CWE-644 · A05:2021

## 1. Preconditions

_Nothing below is reachable until these hold. Confirm each against the target before spending time on the technique._

**Host-header injection requires the application to derive an absolute URL, link, or cache key from the request Host field, which may differ from the connection's host or port.**

RFC 9110 states a request may be misdirected such that the received Host header field differs from the connection's host or port, which is exactly the condition a host-header attack exploits. Before hunting, find an application path that echoes the Host value into a response: a password-reset link, an absolute redirect, an emailed canonical URL, or a cache key. If no path reflects Host, the class has no foothold on that target.

- *Disproof:* If the application never reflects the Host value into any response body, header or outbound link, a forged Host produces no observable difference and the prerequisite fails.
- *Evidence:* high_confidence — [httpwg.org](https://httpwg.org/specs/rfc9110.html); [snyk.io](https://snyk.io/blog/how-to-avoid-web-cache-poisoning-attacks/)

## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 2. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**When a front-end injects X-Forwarded-Host to preserve the original host through a load balancer, an attacker can inject the payload through that header and bypass validation applied to Host, because the framework resolves the override header instead of the validated one.**

The mechanism is a precedence disagreement, not a broken allowlist. Websites are often accessed via some kind of intermediary system, such as a load balancer or a reverse proxy, and in that kind of architecture the Host header that the back-end server receives may contain the domain name for one of these intermediary systems. To solve that problem the front-end may inject the X-Forwarded-Host header, containing the original value of the Host header from the client's initial request, and for this reason, when an X-Forwarded-Host header is present, many frameworks will refer to this instead. That last clause is the hunting trap: you may observe this behavior even when there is no front-end that uses this header. Procedure: hold Host at the legitimate value, add X-Forwarded-Host with the attacker value, and diff the response against a clean baseline. Any change in a generated absolute URL, a redirect Location, or an allow/deny decision is the finding. The same holds for X-Host, X-Forwarded-Server, X-HTTP-Host-Override and Forwarded, so probe the whole override family rather than the single well-known name.

- *Disproof:* The claim is wrong, and the override header is inert, if the response is byte-identical to the clean baseline with the override present, meaning the framework ignored it; the only change is in a header or body region no browser or downstream consumer uses to make a security decision; or the deployment genuinely terminates at a proxy that strips every override header before the framework sees it, which must be shown by observing that the attacker value never reaches any application-controlled output. Validate by diffing, not by the presence of the header in the request.
- *Evidence:* high_confidence — [academy.hackthebox.com](https://academy.hackthebox.com/course/preview/abusing-http-misconfigurations); [portswigger.net](https://portswigger.net/web-security/host-header/exploiting)

**On any AEM instance the /api.json path is worth poisoning with Host, X-Forwarded-Server and X-Forwarded-Host (or a localhost Host value) to see whether an attacker-controlled host value ends up in a cached response.**

On any AEM instance the /api.json path is worth poisoning with Host, X-Forwarded-Server and X-Forwarded-Host (or a localhost Host value) to see whether an attacker-controlled host value ends up in a cached response.

HackTricks reference: host header (https://kathan19.gitbook.io/howtohunt/host-header-attack/host-header.md)

- *Disproof:* None of those headers is reflected into the response body or stored in a cache entry, and cache keys vary so no poisoned value is ever served to another user.
- *Evidence:* high_confidence — [kathan19.gitbook.io](https://kathan19.gitbook.io/howtohunt/host-header-attack/host-header.md); [portswigger.net](https://portswigger.net/web-security/host-header/exploiting); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc9110.html)

**More specifically, if a web application uses the host header for authorization checks or to construct absolute links, an attacker may be able to manipulate the host header to bypass these checks or force the construction of malicious links.**

sed in this module is a Host Header Attack . The HTTP host header contains the domain name of the requested resource and is used to tell the server which domain a user wants to access. This is required when a single server serves multiple domains or subdomains, enabling the server to identify the targeted application. Host header attacks exploit vulnerabilities in the handling of the host header. More specifically, if a web application uses the host header for authorization checks or to construct absolute links, an attacker may be able to manipulate the host header to bypass these checks or force the construction of malicious links. 
 Session Puzzling 
 The third and final attack covered in this module is Session Puzzling . Since HTTP is a stateless protocol, session variables are necessary to keep track of a wide variety of actions commonly performed in web applications, including authentication. Session puzzling is a vulnerability that results from improper handling of session variables and can lead to authentication bypas

- *Disproof:* Refuted when the application validates the Host header against an allowlist and uses only validated values for authorization checks and absolute link construction. Settle it by sending requests with a forged Host header and checking whether authorization is bypassed or malicious links are generated; if the forged host is rejected or ignored, the manipulation does not succeed.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/287.html); [portswigger.net](https://portswigger.net/web-security/host-header/exploiting/password-reset-poisoning); [proofpoint.com](https://www.proofpoint.com/us/blog/threat-insight/access-granted-phishing-device-code-authorization-account-takeover)

**Self-hosted Next.js 13.4–14.1.0 Server Actions that `redirect('/relative')` built an internal fetch URL from the attacker-controlled `Host` header (`new URL(proto://host+redirect)`), letting an unauthenticated attacker make server-originated requests to any reachable destination (internal microservices, `169.254.169.254` IMDS) and read the full HTTP response (HEAD→GET via `text/x-component`). Fixed 14.1.1 via `__NEXT_PRIVATE_ORIGIN`. DIGEST covers reset-link/cache poisoning but not SSR self-fetch SSRF.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: HH-1. SSR loopback SSRF via Host header — Next.js Server Actions (CVE-2024-34351, 2024)

- *Disproof:* ** On a patched Next.js (≥14.1.1) or with `__NEXT_PRIVATE_ORIGIN` set, submit a Server Action with a spoofed `Host: <attacker/internal>`. If no server-originated request to that host is observed (no HEAD/GET in OAST logs) and the response is the normal redirect, the SSRF does not reproduce.
- *Evidence:* high_confidence — [github.com](https://github.com/Jinlei-Chen-UWO/cve-2024-34351-demo); [nvd.nist.gov](https://nvd.nist.gov/vuln/detail/cve-2024-34351); [www.slcyber.io](https://www.slcyber.io/research/advisory-next-js-ssrf-cve-2024-34351)

**The smuggled request in the example above would be sent to the correct origin IP address per customer configuration, but some origin servers would respond to the rewritten attacker Host header with a 301 redirect.**

t to customer origins. As previously noted, the security researcher reported that they were also able to cause visitors to Cloudflare sites to make subsequent requests to their own malicious origin and observe which site URLs the visitor was originally attempting to access. During our investigation, Cloudflare found that certain origin servers would be susceptible to this secondary attack effect. The smuggled request in the example above would be sent to the correct origin IP address per customer configuration, but some origin servers would respond to the rewritten attacker Host header with a 301 redirect. Continuing from the prior example: GET / HTTP / 1.1 // 
 Host : attacker . example . com 
 Bogus : fooGET / victim / main . css HTTP / 1.1 // 
 Host : victim . example . com 
 
 
 HTTP / 1.1 301 Moved Permanently // 
 Location : https : //attacker.example.com/ 
 When the client browser followed the redirect, it would trigger this attack by sending a request to the attacker hostname, along with a

- *Disproof:* Refuted when the origin server ignores the rewritten Host header and returns the original site without a 301 to the attacker hostname. Settle it by replaying the smuggled request and observing the Location header; if the 301 to attacker.example.com does not appear and the follow-up request does not reach the malicious origin, the secondary effect does not occur.
- *Evidence:* high_confidence — [blog.cloudflare.com](https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora); [php.net](https://www.php.net/manual/en/function.header.php)

**The Vault server sends the pre-signed requests to the STS host and extracts the AWS IAM information out of the result.**

low a limited form of impersonation. A popular example use case is to give clients the ability to upload a file to S3 without giving them access to credentials with write permissions. The Vault aws authentication mechanism is a simple variant of this technique.  

 

 The client pre-signs an HTTP request to the STS GetCallerIdentity method and sends a serialized version of it to the Vault server. The Vault server sends the pre-signed requests to the STS host and extracts the AWS IAM information out of the result. The server-side part of this flow is implemented in pathLoginUpdate in builtin/credential/aws/path_login.go : func ( b * backend ) pathLoginUpdateIam ( ctx context . Context , req * logical . Request , data * framework . FieldData ) (* logical . Response , error ) {     method := data . Get ( "iam_http_request_method" ).( string )      ...      // In the future, might consider supporting GET

- *Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The Vault server sends the pre-signed requests to the STS host and extracts the ”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [googleprojectzero.blogspot.com](https://googleprojectzero.blogspot.com/2020/10/enter-the-vault-auth-issues-hashicorp-vault.html); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc9110.html)

**Middleware that resolves `req.hostname` (Express `trust proxy` → `X-Forwarded-Host` → `req.hostname`) to a tenant and selects that tenant's DB connection (`tenantRepo.findByDomain` → `dbPool.getConnection(tenant.databaseConfig)`) lets a forged Host/X-Forwarded-Host select another tenant's context, crossing tenant isolation without any reset-link or cache step. DIGEST covers vhost *routing* to a backend but not tenant→DB selection as the sink.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: HH-2. Multi-tenant resolution via Host — tenant/database selection poisoning

- *Disproof:* ** Send identical requests with forged Host/X-Forwarded-Host for another tenant. If the response is the baseline tenant's data (or 400/404) and no cross-tenant data/DB context is selected, tenant poisoning does not reproduce.
- *Evidence:* high_confidence — [portswigger.net](https://portswigger.net/web-security/host-header/exploiting); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc9110.html); [unk9vvn.gitbook.io](https://unk9vvn.gitbook.io/penetration-testing/web/input-validation/host-header-injection)

**Let’s take a look. sts:GetCallerIdentity Vault’s aws auth method supports two different authentication mechanisms internally: iam and ec2 .**

ess to the database credentials is auditable. Rotating old or compromised database credentials is straightforward and can be centrally enforced. However, this operational simplicity is only possible because of hidden complexity in the AWS iam auth method. How does the /v1/auth/aws/login API endpoint actually work and is there a way a unauthenticated attacker can impersonate a random AWS IAM role? Let’s take a look. sts:GetCallerIdentity Vault’s aws auth method supports two different authentication mechanisms internally: iam and ec2 . We are interested in the iam mechanism, which is the recommended variant and also used in our previous Lambda example. iam auth is built on top of an AWS API method called GetCallerIdentity , part of the AWS Security Token Service (STS). As its name implies, GetCallerIdentity returns details about the IAM role or user whose credentials were used to call the API. To understand how Vault uses this

- *Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Let’s take a look. sts:GetCallerIdentity Vault’s aws auth method supports two di”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [academy.hackthebox.com](https://academy.hackthebox.com/course/preview/abusing-http-misconfigurations); [googleprojectzero.blogspot.com](https://googleprojectzero.blogspot.com/2020/10/enter-the-vault-auth-issues-hashicorp-vault.html)

**WAF reads first/only header value or misses LF-continuation lines (`X-Query: Value\n\t' or '1'='1' --`) while Node/Express backend reads last value or attributes the continuation to the header, so a payload the WAF sees as benign is consumed by the backend in a Host-derived sink (absolute URL, cache key, authz). Systematic WAFFLED (Mar 2025) cataloguing across frameworks. Distinct from DIGEST's X-Forwarded-Host *override* bypass.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: HH-3. WAF/backend parsing discrepancies — duplicate headers, LF continuation, casing (WAFFLED 2025)

- *Disproof:* ** Send duplicate-Host, whitespace-before-colon, tab-folding and LF-continuation variants. If WAF and backend agree on the effective Host (differential response identical to baseline, no attacker value in generated URL/cache/Location), the discrepancy does not reproduce.
- *Evidence:* high_confidence — [ar5iv.labs.arxiv.org](https://ar5iv.labs.arxiv.org/html/2503.10846); [github.com](https://github.com/h0tak88r/Sec-88/blob/main/methodologies-checklists/web-services-based-checklist.md)

## 3. Validation

_How to prove the finding rather than infer it. A technique that cannot be validated must not be reported._

**The convincing host-header validation is a request/response pair where a reset or confirmation email is requested while sending a foreign Host, and the response body contains an absolute link or token-bearing URL pointing at the attacker's domain rather than the legitimate one.**

Mechanism: The convincing host-header validation is a request/response pair where a reset or confirmation email is requested while sending a foreign Host, and the response body contains an absolute link or token-bearing URL pointing at the attacker's domain rather than the legitimate one. How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: If the emitted URL always uses a server-side configured canonical domain regardless of the Host sent, the pair fails and the injection does not exist; if the endpoint is unauthenticated but the URL is still server-derived, this is not host-header injection at all.

- *Disproof:* If the emitted URL always uses a server-side configured canonical domain regardless of the Host sent, the pair fails and the injection does not exist; if the endpoint is unauthenticated but the URL is still server-derived, this is not host-header injection at all.
- *Evidence:* high_confidence — [httpd.apache.org](https://httpd.apache.org/docs/2.4/mod/core.html); [portswigger.net](https://portswigger.net/web-security/host-header); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc9110.html)

**Virtual hosting that dispatches a request to the target virtual host based on the Host header value is proven when different Host values serve different virtual hosts while the same path on each host returns distinct content.**

Test procedure: record the response for a request to one virtual host as the baseline, then repeat the same path with a different Host header and compare the served content against the baseline and against an unrelated host as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. Distinct content per Host with an unchanged path shows the header selects the virtual host.

- *Disproof:* Refuted when different Host values with the same path return identical content, so the header does not select a virtual host. The distinguishing check is the content for the second Host versus the baseline first Host.
- *Evidence:* high_confidence — [owasp.github.io](https://owasp.github.io/www-project-web-security-testing-guide/v41/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection); [portswigger.net](https://portswigger.net/web-security/host-header)

## 4. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**A Host or X-Forwarded-Host value reflected unencoded into the response markup, with no shared cache in front of the page, is not a finding on its own: no attacker can force a victim's browser to send an incorrect host in a useful manner.**

Reflected client-side issues driven by the Host header are the classic host-header false positive, and the reason is structural. When probing for Host header attacks you will often come across seemingly vulnerable behavior that isn't directly exploitable, such as the Host header being reflected in the response markup without HTML-encoding or used directly in script imports; there is no way for an attacker to force a victim's browser to issue an incorrect host in a useful manner. The reflection is therefore not a payload delivery mechanism. The same holds for an attacker who poisons their own request: they poison their own session, which they already control. Reject unless one of two upgrades is demonstrated: a shared cache in front of the page, which turns the useless reflected vulnerability into a dangerous stored one by persuading the cache to serve a poisoned response to other users; or a server-side sink, where the reflected value reaches an authorisation check, a redirect construction, or an absolute-URL builder, in which case the finding belongs to host header URL poisoning, not to reflected XSS.

- *Disproof:* The rule is wrong, and there is a real finding, if: a shared cache serves the poisoned response to a second, different session (then it is cache poisoning, and cache_deception.technique.unkeyed_reflection_below_a_dynamic_segment_becomes_a_shared_key is the right class); or the reflected value is consumed server-side, changing an authz decision, a Location header, or a generated absolute URL even in a single-request replay; or the reflection reaches an HTTP response header that the browser treats as navigable (Location, Link, Refresh). Same-request reflection into HTML markup alone never qualifies.
- *Evidence:* high_confidence — [academy.hackthebox.com](https://academy.hackthebox.com/course/preview/abusing-http-misconfigurations); [portswigger.net](https://portswigger.net/web-security/host-header/exploiting)

**An attacker-controlled hostname appearing inside an absolute URL in a response body is not an open redirect, because the user must still act on a link whose destination is chosen by the application; the class is open redirect only when the server itself issues a 3xx whose Location the attacker controls.**

Mechanism: An attacker-controlled hostname appearing inside an absolute URL in a response body is not an open redirect, because the user must still act on a link whose destination is chosen by the application; the class is open redirect only when the server itself issues a 3xx whose Location the attacker controls. How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It IS an open redirect when a request parameter or header is reflected into the Location header of a 302 or 301 and the browser follows it off-site; it is not when the host appears only in body content the client renders as text, in which case the correct finding is host-header injection or content injection rather than redirection.

- *Disproof:* It IS an open redirect when a request parameter or header is reflected into the Location header of a 302 or 301 and the browser follows it off-site; it is not when the host appears only in body content the client renders as text, in which case the correct finding is host-header injection or content injection rather than redirection.
- *Evidence:* high_confidence — [nginx.org](https://nginx.org/en/docs/http/ngx_http_proxy_module.html); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc9110.html)

**A server returning 200 for an arbitrary Host header is not by itself a vulnerability; the finding survives only when the unrecognised host changes the response content, produces a redirect, an absolute URL to an attacker domain, or a password-reset link built from the host.**

Mechanism: A server returning 200 for an arbitrary Host header is not by itself a vulnerability; the finding survives only when the unrecognised host changes the response content, produces a redirect, an absolute URL to an attacker domain, or a password-reset link built from the host. How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It IS exploitable when the response body, Location header, or any absolute link differs between a legitimate host and an attacker-controlled host; it is a non-finding when every host value yields byte-identical status, headers and body, because a 200 on an unknown vhost is normal virtual-host routing behaviour.

- *Disproof:* It IS exploitable when the response body, Location header, or any absolute link differs between a legitimate host and an attacker-controlled host; it is a non-finding when every host value yields byte-identical status, headers and body, because a 200 on an unknown vhost is normal virtual-host routing behaviour.
- *Evidence:* high_confidence — [httpd.apache.org](https://httpd.apache.org/docs/2.4/mod/core.html); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc9110.html)

**A Host header whose value length exactly equals the server's configured maximum produces a one-byte NULL overwrite in the server's own parser, which is a length-check defect and not host-header routing or cache steering.**

The observation is a crash, a reset, or corrupted state on a device when the Host header is sent at exactly the configured maximum length, which is commonly written up as host-header handling weakness and escalated as routing manipulation or password-reset poisoning. Two different failures are being conflated. Host-header routing abuse depends on a backend that trusts the field to choose an upstream, generate absolute URLs, or select a cache key, and the header value is attacker-chosen data in that case: the user agent is a client-supplied header, so a control that checks the name but not the address can be bypassed by forging it. A length-check defect is different. In a documented embedded case, the length of the Host header value is checked to ensure that it is at most the configured maximum and that length is then used as the index into a heap buffer, so a value of exactly the configured size results in a one byte buffer overwrite with a NULL byte. No backend routing decision exists to steer, and no cache key changes. The distinguishing test is the shape of the effect: if varying the Host value across many syntactically valid hostnames produces no differential response in links, redirects, or cache hits, and only the boundary length crashes the process, the finding belongs to input validation, not to host-header injection.

- *Disproof:* Changing only the Host header to another valid hostname changes the response body, an absolute URL, or the cache entry served, which shows the field is being consumed for routing or keying rather than only for length validation.
- *Evidence:* high_confidence — [helpnetsecurity.com](https://www.helpnetsecurity.com/2026/08/31/ai-crawlers-scan-exposed-credentials/); [talosintelligence.com](https://www.talosintelligence.com/vulnerability_reports/TALOS-2023-1746)

## 5. Known bypasses

_Filters and controls that have defeated the techniques above. Treat these as the reason a naive test fails, not as proof of safety._

**Sending duplicate Host headers, or mixing an absolute-form request target with a Host header, can produce a divergence between the front-end router and the application logic, allowing a payload to pass validation while reaching a different code path.**

Servers disagree on which Host header instance to honour. A front-end may trust the first occurrence while the back-end trusts the final occurrence, or the request-line may be normalised differently from the Host header. Ambiguous requests can therefore be routed to the intended target while the injected payload lands in the validated value. The same ambiguity applies to an absolute URL on the request line versus a separate Host header; different stacks prioritise these differently, and the front end may not perform the same validation as the application.

- *Disproof:* Refute if an authoritative source demonstrates that the stack in question consistently resolves duplicate headers to a single source of truth and applies identical validation to the resolved value.
- *Evidence:* high_confidence — [owasp.github.io](https://owasp.github.io/www-project-web-security-testing-guide/v41/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection); [portswigger.net](https://portswigger.net/web-security/host-header/exploiting)

**When an application trusts X-Forwarded-Host or equivalent proxy headers to build absolute URLs, the control that must exist is a list of hops whose forwarding headers are honoured, and the bypass is sending that header directly from outside that list and getting it reflected.**

Mechanism: When an application trusts X-Forwarded-Host or equivalent proxy headers to build absolute URLs, the control that must exist is a list of hops whose forwarding headers are honoured, and the bypass is sending that header directly from outside that list and getting it reflected. How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It is not a bypass when the edge proxy strips or overwrites client-supplied X-Forwarded-Host before it reaches the application, or when the application only reads the proxy header from a connection whose peer address is inside the trusted hop list; if the header is unconditionally trusted from any source, the allowlist control is absent entirely.

- *Disproof:* It is not a bypass when the edge proxy strips or overwrites client-supplied X-Forwarded-Host before it reaches the application, or when the application only reads the proxy header from a connection whose peer address is inside the trusted hop list; if the header is unconditionally trusted from any source, the allowlist control is absent entirely.
- *Evidence:* high_confidence — [httpd.apache.org](https://httpd.apache.org/docs/2.4/mod/core.html); [nginx.org](https://nginx.org/en/docs/http/ngx_http_realip_module.html)

**A server or application that trusts X-Forwarded-Host as a fallback when the Host header is absent, or that consults X-Forwarded-Host even when a Host header is present, can be made to build absolute URLs, reset links, and cached content from an attacker-controlled hostname.**

The X-Forwarded-Host header is a de facto standard for reaching the original client hostname through a proxy, but it is unvalidated when accepted from any client. If the application does not strip it at the reverse proxy, an attacker can send Host: www.example.com plus X-Forwarded-Host: attacker.com. The back-end then resolves every outbound URL (password resets, OAuth callbacks, embedded asset URLs) against attacker.com. This is the most common and most reliably exploitable path to host-header injection because it bypasses any validation that only inspects the Host header.

- *Disproof:* Refute only if an authoritative source shows the header is stripped by a trusted front-end (e.g., an explicitly configured proxy that removes X-Forwarded-Host from client traffic), or that the back-end ignores it in favour of Host in all code paths.
- *Evidence:* high_confidence — [assistsec.info](https://assistsec.info/en/vulnerabilities/host-header-injection); [cve.circl.lu](https://cve.circl.lu/cwe/CWE-644); [owasp.github.io](https://owasp.github.io/www-project-web-security-testing-guide/v41/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection)

## 6. Chaining

_How this class escalates when combined with others. Each step is anchored to a promoted item._

**A host-header injection can be chained with web cache poisoning to serve attacker-controlled JavaScript to authenticated administrators, escalating to stored XSS and one-click remote code execution.**

Craft CMS (GHSA-c55v-343g-5xff) demonstrates the full chain. Three structural flaws combine: (1) a default permissive trustedHosts configuration that allows X-Forwarded-Host to poison $baseUrl and bypass front-end Host validation; (2) an insecure URL-validation check in actionResourceJs that is bypassed because $baseUrl was already poisoned; and (3) a Guzzle client configured with redirects enabled that blindly returns attacker-supplied content with Content-Type: application/javascript. The attacker poisons the /actions/app/resource-js endpoint with a script tag pointing at an attacker server, the caching layer stores the malicious response under the legitimate cache key, and any subsequent authenticated administrator request executes the cached script, exfiltrates the CSRF token, and performs session riding to achieve 1-click RCE.

- *Disproof:* Refute only if an authoritative source shows the Craft CMS instance is behind a proxy that strips X-Forwarded-Host, trustedHosts is not set to 'any', the URL validation is not bypassable, or the caching layer does not honour the response for the legitimate cache key.
- *Evidence:* high_confidence — [docs.devguard.org](https://docs.devguard.org/vulnerability-database/GHSA-c55v-343g-5xff/); [portswigger.net](https://portswigger.net/kb/papers/c3wwniai/web-cache-entanglement.pdf); [secportal.io](https://secportal.io/vulnerabilities/cache-poisoning)

**When a password-reset email builds its absolute link from a Host value the framework resolves from an override header, poisoning that header during a victim's reset request produces an attacker-received reset token and full account takeover from a single unauthenticated request.**

Three facts compose. First, the vulnerable construction: if a web application uses the host header for authorization checks or to construct absolute links, an attacker may be able to manipulate the host header to force the construction of malicious links. Second, the bypass of validation: because a front-end may inject X-Forwarded-Host to preserve the original host, many frameworks will refer to that header instead, and the behaviour is observable even with no front-end using it, so a deployment that validates Host strictly is still exploitable through the override name. Third, the amplification: if the target uses a web cache, the same poisoning can be turned from a useless reflected weakness into a stored one served to other users, which lets a single poisoned response harvest several victims' reset tokens rather than one. Composed: trigger a reset for the victim with an attacker-controlled override header, let the application build a reset URL pointing at the attacker's domain, receive the token in the attacker's mail or hosting logs, and complete the reset. No authentication is needed at any point.

- *Disproof:* The chain is refuted if: the reset link is built from a server-side configured base URL or a canonical host allowlist that ignores both Host and the override headers, so the emitted link never leaves the legitimate domain; the reset token is delivered only to the account's registered mailbox and the link host is fixed regardless of the request, which removes the attacker's receiver entirely; or the reset token is single-use, short-lived, and invalidated on any parameter change, so a captured link cannot be redeemed. Emit the actual reset email and inspect the link host; do not infer from the request alone.
- *Evidence:* high_confidence — [academy.hackthebox.com](https://academy.hackthebox.com/course/preview/abusing-http-misconfigurations); [portswigger.net](https://portswigger.net/web-security/host-header/exploiting)

## 7. Impact

_What is actually demonstrable, and what to stop claiming._

**When an intermediary routes on the Host header field, an attacker-chosen Host value steers the request to a different backend and yields cross-tenant credential impact.**

Step: send the same request twice with two different Host header values pointing at distinct backends and compare the response body, any absolute URL the server generates from that Host, and which tenant's data comes back. The attacker gains whatever the wrongly selected backend serves, including credentials issued for a host the attacker chose, because a load balancer in front of an identity or session API that makes routing decisions based on the Host header will deliver the request to the attacker's intended backend on the attacker's terms. Note that a user agent normally supplies the Host field itself, so the primitive only exists where a proxy forwards or trusts the client value.

- *Disproof:* If both Host values return responses from the same backend and any generated absolute URL ignores the supplied Host, the routing trust boundary does not exist and there is no host_header impact to report.
- *Evidence:* high_confidence — [googleprojectzero.blogspot.com](https://googleprojectzero.blogspot.com/2020/10/enter-the-vault-auth-issues-hashicorp-vault.html); [httpwg.org](https://httpwg.org/specs/rfc9110.html)

**Password reset poisoning via Host header rewrites reset links.**

If the password reset email URL is built from attacker-influenced Host/header values, the victim receives a reset link pointing to the attacker domain, carrying a valid token.

- *Disproof:* Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html); [portswigger.net](https://portswigger.net/web-security/host-header/exploiting/password-reset-poisoning); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc9110.html)

**Without Host validation, an attacker can dispatch requests to the first (internal) name-based virtual host on the server, gaining access to applications that were not intended to be externally reachable.**

Web servers host multiple applications on one IP address and route them by the Host header. Supplying an arbitrary or unregistered hostname can route the request to the first virtual host on the list, or to a virtual host that is not exposed through the front end. This can reveal internal applications, administrative panels, or content that the attacker's proxy would not normally reach, and it is the prerequisite for many downstream effects such as cache poisoning and password reset poisoning.

- *Disproof:* Refute if an authoritative source shows the server is configured to return an error for unknown hosts (e.g., a catch-all vhost returning 400/444) or otherwise refuses to route requests for unregistered hostnames.
- *Evidence:* high_confidence — [owasp.github.io](https://owasp.github.io/www-project-web-security-testing-guide/v41/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection); [portswigger.net](https://portswigger.net/web-security/host-header/exploiting)

## Coverage gap

These stages have no verified evidence and are therefore absent above: Reconnaissance signals.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
