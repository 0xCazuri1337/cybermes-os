# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 62 (supported 62), FP rules 21, chains 2, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-06 04:19 — 292 diff lines
- items: 1 (supported 1), FP rules 0, chains 0, state researching
- still missing: items, supported_items, fp_rules, chain, skill

```diff
--- ssrf@current
+++ ssrf@new
@@ -15,284 +15,19 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-918 · OWASP A10:2021
-> evidence: 62 items, 62 supported, 21 FP rules, 2 chains
-> maturity: **mature**
+> evidence: 1 items, 1 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, supported_items, fp_rules, chain, skill
 
 The server fetches a URL influenced by the attacker, crossing a trust boundary into networks the attacker cannot reach directly.
 
 **Also called:** ssrf, server side request forgery, blind ssrf, cloud metadata ssrf
 
 
-## Prerequisites (do not start without these)
-
-- A user-registrable callback URL is the precondition that turns any later server-side fetch into an SSRF pivot, so callback and webhook registration fields are the first surface to inventory for blind SSRF.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if a registered callback value is never fetched by the server - it only appears in outbound mail or client-side rendering, or registration is pinned to a fixed allowlisted host.
-  - Sources: <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/ssrf-vulnerable-platforms.md>
-- CWE-918 defines SSRF as a weakness where a web server receives a URL from an upstream component and retrieves its contents without sufficiently ensuring the request is sent to the expected destination.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A claim that SSRF is only a theoretical flaw with no authoritative mapping is refuted by CWE's own Vulnerability Mapping Notes, which explicitly state "Vulnerability Mapping: ALLOWED" and that the Base-level entry "is a preferred level of abstraction for mapping to the root causes of vulnerabilities".
-  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/ssrf>
-- Exploitability of any SSRF is bounded by the vulnerable server's outbound egress: DNS, HTTP, and allowed destinations.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If even DNS resolution of your unique domain never occurs, the parameter never triggers a server-side lookup and the SSRF hypothesis is wrong.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/ssrf/blind>
-
-## Recon signals (where to look)
-
-- A classic SSRF signal is an application that fetches a user-supplied URL and returns its contents; attackers exploit trust relationships so that requests to localhost or internal IPs are granted access the attacker could never reach directly.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A claim that SSRF always requires the attacker to see the back-end response in the HTTP response to the client is refuted by blind SSRF, where the response is not returned to the front end, yet the server still makes the request.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/ssrf>
-- A referrer-analysing service on the target side records the Referer URL the browser sends, so a collaborator-domain URL appearing in a referrer log confirms that outbound traffic to a URL the attacker chose was generated.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A target that strips the Referer on navigation, or a collaborator log showing no hit from the target's address, provides no such confirmation.
-  - Sources: <https://cwe.mitre.org/data/definitions/441.html> · <https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/> · <https://kathan19.gitbook.io/howtohunt/ssrf/blind_ssrf.md>
-- A server-originated HTTP request to a unique domain you control is the definitive signal of blind SSRF.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If no unique token ever appears in inbound logs and no correlated DNS resolution occurs, the field did not trigger a server-side request.
-  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf/blind>
-- An SSRF whose response never returns the fetched content is blind, so the response body alone cannot confirm the server-side fetch and the finding has to rest on out-of-band evidence instead.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A response that returns the fetched content, or a repeatable distinguishable error or timing difference, shows the fetch is directly observable and the endpoint is not blind.
-  - Sources: <https://cwe.mitre.org/data/definitions/441.html> · <https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/> · <https://kathan19.gitbook.io/howtohunt/ssrf/blind_ssrf.md>
-- Errors that depart from the baseline of a well-formed URL - DNS failure, TLS validation error, 401 from a metadata service, scheme-parsing error - are usable as positive proof that a server-side outbound request was issued and reached internal-only destinations.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if the same error class is returned for an empty or syntactically invalid URL that can never produce an outbound request, meaning the errors track input validation rather than a request leaving the host.
-  - Sources: <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/ssrf-vulnerable-platforms.md>
-
 ## Techniques (what to change)
 
-- ** A URL validator that only checks the string before `?` or that rejects `@` inconsistently can be bypassed with `http://expected.example@169.254.169.254/` or `http://allowed@evil/` where the allowlist check sees the wrong host while the HTTP client fetches the host after the last `@`.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If `http://allowed@169.254.169.254/` is rejected (no DNS hit for the metadata IP) and every `@`-containing URL either fails identically at validator and fetcher or resolves strictly to the left-of-`@` host that the validator approved, there is no `@` differential.
-  - Sources: <http://allowed@169.254.169.254/`> · <http://allowed@evil/`> · <http://expected.example@169.254.169.254/`>
-- ** A filter that blocks only IPv4 private ranges (`127.0.0.1`, `169.254.169.254`, `10.0.0.0/8`) but lets `[::1]` or `[::ffff:169.254.169.254]` through is bypassable by re-pointing the SSRF URL at the IPv6 loopback or the IPv4-mapped-IPv6 form of the cloud metadata address.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If both `[::1]` and `[::ffff:169.254.169.254]` are rejected at the same layer as their IPv4 equivalents (connection never attempted, same error) and only genuinely public IPv6 literals resolve, there is no IPv6 bypass on that host.
-  - Sources: <https://github.com/sickn33/agentic-awesome-skills/blob/main/skills/hunt-ssrf/references/details.md> · <https://cybersecpentesting.com/blog/ssrf-cloud-metadata-exploitation.html>
-- ** An endpoint that renders attacker-supplied HTML/CSS in a headless browser (wkhtmltopdf, Puppeteer/Playwright, Prince, PhantomJS) allows the renderer to fetch attacker-chosen internal URLs via `<link>`, `@import`, `<img>`, or `<script src>` even when the application’s own URL fetcher would block them — classic “HTML→PDF SSRF” / LFI via `file://`.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If the same HTML embedded in a render job never triggers an outbound request to an attacker-controlled collaborator token (no DNS/HTTP hit) and `file:///etc/passwd` renders as an error and not as page content / extracted text, the renderer is sandboxed from attacker markup.
-  - Sources: <https://github.com/uphiago/recon-skills/blob/main/redteam/hunt-file-upload/SKILL.md> · <https://dev.to/ironsoftware/puppeteer-security-risks-running-headless-chrome-on-production-servers-542p> · <https://www.masaaki.tech/blog/cybersec/ethical-hacking/ssrf-attacks/>
-- A TLS ClientHello whose SNI carries the tester's target host steers the server-side connection, so a user-controlled SNI echoed verbatim from input is a probe for server-side request forgery.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if changing the SNI value does not change the host the server connects to - behaviour is identical for an attacker SNI, a bogus SNI and no SNI at all.
-  - Sources: <https://datatracker.ietf.org/doc/html/rfc9110> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/README.md>
-- A server-side request forgery is confirmed when a URL supplied by the client is fetched by the server and its response body is reflected back to the client.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the server performs the fetch but returns no attacker-observable signal (status, timing, or body difference), in which case no request forgery is provable.
-  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf> · <https://raw.githubusercontent.com/zweilosec/htb-writeups/master/linux-machines/hard/oouch-write-up.md>
-- Allowlist validators and the back-end HTTP client parse URLs differently, so a URL the validator accepts can still resolve elsewhere.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If every one of these variants is rejected identically by both validator and fetcher, no parser differential exists on this endpoint.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc3986.html> · <https://portswigger.net/web-security/ssrf>
-- Blind SSRF escalates to exfiltration without ever seeing the raw HTTP body by pointing the URL at a benign text endpoint and then looking for that fetched text reproduced inside the downstream artifact the tester can actually read.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if the final artifact is byte-identical whether the callback URL is tester-controlled or replaced with an unreachable one, or the fetched body is never stored or re-rendered anywhere visible.
-  - Sources: <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/ssrf-vulnerable-platforms.md>
-- Blind SSRF is reliably detected using out-of-band (OAST) techniques: trigger an HTTP request to a domain the attacker controls and monitor for any inbound request from the target.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A claim that a DNS lookup for the collaborator domain is itself conclusive evidence of SSRF is refuted by PortSwigger's note: it is common to observe a DNS look-up for the supplied Collaborator domain without a subsequent HTTP request, because the HTTP request may be blocked by network-level filtering.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/ssrf/blind>
-- CVE-2021-21311 is a server-side request forgery in Adminer 4.0.0 through 4.7.8; the bundled single-file adminer.php can make the server request an attacker-chosen URL, and the issue is fixed in 4.7.9.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The finding fails when Adminer is 4.7.9 or later, the vulnerable driver is not bundled, or the request path does not let the attacker choose the outbound URL.
-  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-21311>
-- Chain: incorrect validation of intended decimal-based IP address format ( CWE-1286 ) enables parsing of octal or hexadecimal formats ( CWE-1389 ), allowing bypass of an SSRF protection mechanism ( CWE-918 ).  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Chain: incorrect validation of intended decimal-based IP address format ( CWE-12”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
-- Cloud instance metadata services are reachable at 169.254.169.254 and by vendor DNS name, unauthenticated by default, making them the primary SSRF target.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the metadata IP and DNS name both fail to connect or the metadata service rejects unauthenticated GETs, there is no metadata exposure via SSRF.
-  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html>
-- Enumerate the whole parameter surface with an automated sweep rather than by hand, because a single enumeration script bundles SSRF detection together with dispatcher-bypass attempts, making untrusted-origin reachability the first property to establish on the target.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the automated sweep reports no SSRF yet a manual request to the same bypassed URL with an attacker-controlled host does produce an outbound callback, which shows the tool missed a live sink.
-  - Sources: <https://datatracker.ietf.org/doc/html/rfc9110> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/network-services-pentesting/pentesting-web/aem-adobe-experience-cloud.md>
-- In serious cases, attackers can commit a server-side request forgery , which lets them impersonate a server on their target’s network and may enable them to execute code remotely.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when external entity declarations are disabled or rejected so the parser does not fetch the attacker-supplied URL or impersonate the server. Settle it by submitting an XXE payload that references an internal URL and checking whether the server makes the request; if no outbound request occurs and no file is returned, the SSRF via XXE does not occur.
-  - Sources: <https://www.w3.org/TR/2008/REC-xml-20081126/> · <https://snyk.io/blog/find-and-fix-xml-entity-vulnerabilities/>
-- Newlines smuggled through a filename field can inject extra headers into the outbound request, which is how a cloud metadata service that demands specific headers is reached from a server-side request.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if a filename containing encoded newlines adds no headers to the outbound request because the request line is percent-encoded, or if the metadata endpoint answers identically regardless of the injected headers.
-  - Sources: <https://datatracker.ietf.org/doc/html/rfc9110> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/README.md>
-- SSRF impact is highest when the server is trusted by its own front-end controls, bypassing access control on loopback or private back-ends.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If loopback and private-range requests are refused at the network layer with no connection at all, the trust-escalation path is unavailable in this deployment.
-  - Sources: <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://portswigger.net/web-security/ssrf>
-- SSRF in LLM application development framework because the URL retriever allows connections to local addresses.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“SSRF in LLM application development framework because the URL retriever allows c”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
-- The attacker action in an SSRF is supplying or modifying the URL that server-side code dereferences, which makes any parameter that changes the fetch destination the entry point to hunt for.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the destination URL is fixed or restricted to a server-side allowlist such that user input cannot change the host fetched, there is no entry point.
-  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/> · <https://kathan19.gitbook.io/howtohunt/ssrf/ssrf.md>
-- The given PHP code is vulnerable to Server-Side Request Forgery (SSRF) because it directly accepts a user-supplied URL from the $_GET['url'] parameter and fetches its content using file_get_contents(), without any validation or restrictions.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The given PHP code is vulnerable to Server-Side Request Forgery (SSRF) because i”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
-- When a VM has several user-assigned managed identities and no system-assigned one, the metadata service errors out instead of issuing a token, so identity enumeration has to pivot to the platform configuration endpoint to learn which identities exist.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if requesting a token from the metadata endpoint without naming an identity succeeds and returns a token for the intended user-assigned identity, or if the platform configuration endpoint lists no identities at all.
-  - Sources: <https://cwe.mitre.org/data/definitions/441.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/cloud-ssrf.md>
-
-## Tests
-
-- An SSRF test is proven when a request to the admin URL from the local machine bypasses normal access controls, because the server-side request is treated as local and the admin content is returned to the attacker.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the server-side fetch returns the same denial as the direct baseline and matches the public control, so SSRF did not reach the admin URL. The distinguishing check is the fetched admin content versus the baseline denial.
-  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
-- SSRF to cloud metadata is proved by supplying a metadata IP URL to a URL-fetching parameter and observing metadata service data in the response.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the metadata URL request returns a 403 or timeout and a legitimate external URL still fetches normally, so internal SSRF is blocked.
-  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery>
-- To decide this case, observe: A 4xx, a validation error, or a silent drop with no collaborator traffic is the expected outcome of working filtering.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ssrf.fp_rule.rejected_payload_without_egress) states the full boundary.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/ssrf>
-- To decide this case, observe: A payload rejected by a strict allowlist comparison is not a bypass even if a client would have parsed it differently.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ssrf.validation.identify_which_component_parsed) states the full boundary.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc3986.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html>
... (truncated)
```
