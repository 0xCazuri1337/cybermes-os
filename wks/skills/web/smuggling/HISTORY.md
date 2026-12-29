# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 57 (supported 33), FP rules 11, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-05 21:24 — 20 diff lines
- items: 57 (supported 39), FP rules 11, chains 1, state mature

```diff
--- smuggling@current
+++ smuggling@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 444 · OWASP A04:2021
-> evidence: 57 items, 33 supported, 11 FP rules, 1 chains
+> evidence: 57 items, 39 supported, 11 FP rules, 1 chains
 > maturity: **mature**
 
 Front-end and back-end disagree about where one request ends, so one request becomes two.
@@ -49,6 +49,8 @@
 - ** When a front end treats `Content-Length: 0` (or an early `100 Continue` response) as “body is empty” while the back end still reads `Content-Length` bytes (or vice versa), a 0.CL or CL.0 desync hides a smuggled request even on stacks that correctly reject conflicting `Content-Length`+`Transfer-Encoding` pairs.  _(merged 1 duplicate row(s))_
   - **Disproof:** ** If sending `Expect: 100-continue` with `Content-Length: 0` and a body always yields a clean `100`/`400` and no second response on the connection, and a 0.CL probe produces identical responses to the baseline for the same connection reuse, there is no 0.CL/CL.0 desync at that hop.
   - Sources: <https://i.blackhat.com/BH-USA-25/Presentations/US-25-Kettle-HTTP1-Must-Die-The-Desync-Endgame-wp.pdf> · <https://www.nccgroup.com/research/what-the-13-looks-like-a-case-study/> · <https://www.vulnsy.com/cheat-sheets/http-request-smuggling>
+- :  _(merged 6 duplicate row(s))_
+  - Sources: <https://aws.amazon.com/blogs/networking-and-content-delivery/http-request-smuggling-cloudfront/> · <https://blog.cloudflare.com/http-request-smuggling/> · <https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn>
 - HTTP request smuggling arises where a front-end and back-end disagree on where a request ends, so a smuggled request is prepended to the next legitimate user's request.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when a front end rejects ambiguous framing outright, or when both hops agree on message boundaries for the same request, leaving no request to smuggle.
   - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://raw.githubusercontent.com/zweilosec/htb-writeups/master/linux-machines/hard/quick-write-up.md>
```

## 2026-12-05 21:44 — 190 diff lines
- items: 6 (supported 6), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- smuggling@current
+++ smuggling@new
@@ -15,168 +15,34 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 444 · OWASP A04:2021
-> evidence: 57 items, 39 supported, 11 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 6 items, 6 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
 Front-end and back-end disagree about where one request ends, so one request becomes two.
 
 **Also called:** request smuggling, http desync, cl te, te cl
 
 
-## Prerequisites (do not start without these)
-
-- Because HTTP/2 frames carry explicit lengths there is no framing ambiguity for a classic desync to exploit, so any H2 smuggling attempt has to originate at the downgrade boundary rather than in the H2 layer itself.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if a desync is reproducible entirely within HTTP/2 with no downgrade involved, which would mean frame length is not enforced end to end.
-  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md>
-- HTTP request smuggling is rooted in the HTTP/1 specification providing two competing ways to declare the end of a message body (Content-Length and Transfer-Encoding); when a front-end server and a back-end server parse these headers differently, a single request can be interpreted as two requests, desyncing the connection.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if an authoritative source shows the ambiguity is not present, e.g., an HTTP/2 end-to-end deployment where the HTTP/2 specification mandates a single request-length mechanism and there is no way for an attacker to introduce the required ambiguity.
-  - Sources: <https://portswigger.net/web-security/request-smuggling> · <https://www.w3.org/Protocols/rfc2616/rfc2616-sec4.html>
-
-## Recon signals (where to look)
-
-- Requests to appliance administrative asset paths act as an early reconnaissance fingerprint for exploitation, and the repetition of an otherwise mundane static-path request from changing infrastructure is itself the signal.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the appliance never served that asset path, or the same requests occur steadily from stable client infrastructure with no subsequent exploitation, the traffic is ordinary client behaviour.
-  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-
 ## Techniques (what to change)
 
-- ** A back end that rejects obfuscated `Transfer-Encoding` headers but a front end that normalises chunk extensions (e.g. `Transfer-Encoding: chunked; x=`) differently can still be desynchronised; this survived fixes that block simple TE obfuscations like `Transfer-Encoding :`, tab/space variants, and duplicate TE headers alone.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If refusals are identical for chunk-extension probes and for the classic TE-obfuscation set (same 400, no second response on reused connection), and both hops resolve the same body boundary for chunk-extended messages, there is no chunk-extension differential.
-  - Sources: <https://i.blackhat.com/BH-USA-25/Presentations/US-25-Kettle-HTTP1-Must-Die-The-Desync-Endgame-wp.pdf> · <https://www.vulnsy.com/cheat-sheets/http-request-smuggling>
-- ** An intermediary that accepts an h2c Upgrade request from the client but forwards it downstream as a plain HTTP/1.1 request (stripping or mishandling `Connection`/`Upgrade`/`HTTP2-Settings`) lets an attacker smuggle a second request inside the upgrade body that a strict H2 parser would have rejected.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If every Upgrade request is either rejected or completed downstream as a real HTTP/2 upgrade (backend sees `HTTP2-Settings` / PREFACE and no smuggled body executed), and a downgraded smuggled body produces no poisoned second response on connection reuse, there is no h2c Upgrade smuggling at that hop.
-  - Sources: <https://github.com/blacklanternsecurity/red-run/blob/c8e44973851eb28fbe5ee63dfbfd58ca85a4b669/skills/web/request-smuggling/SKILL.md> · <https://github.com/yaklang/hack-skills/blob/main/skills/request-smuggling/H2_SMUGGLING_VARIANTS.md> · <https://tryhackme.com/room/http2requestsmuggling>
-- ** When a front end treats `Content-Length: 0` (or an early `100 Continue` response) as “body is empty” while the back end still reads `Content-Length` bytes (or vice versa), a 0.CL or CL.0 desync hides a smuggled request even on stacks that correctly reject conflicting `Content-Length`+`Transfer-Encoding` pairs.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If sending `Expect: 100-continue` with `Content-Length: 0` and a body always yields a clean `100`/`400` and no second response on the connection, and a 0.CL probe produces identical responses to the baseline for the same connection reuse, there is no 0.CL/CL.0 desync at that hop.
-  - Sources: <https://i.blackhat.com/BH-USA-25/Presentations/US-25-Kettle-HTTP1-Must-Die-The-Desync-Endgame-wp.pdf> · <https://www.nccgroup.com/research/what-the-13-looks-like-a-case-study/> · <https://www.vulnsy.com/cheat-sheets/http-request-smuggling>
-- :  _(merged 6 duplicate row(s))_
+- CDN/Edge Request Smuggling: Exploit CDN-specific header parsing differences for cache poisoning and request smuggling  _(merged 1 duplicate row(s))_
+  - **Disproof:** Header normalization at CDN, origin validation enforced, cache key hardened
   - Sources: <https://aws.amazon.com/blogs/networking-and-content-delivery/http-request-smuggling-cloudfront/> · <https://blog.cloudflare.com/http-request-smuggling/> · <https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn>
-- HTTP request smuggling arises where a front-end and back-end disagree on where a request ends, so a smuggled request is prepended to the next legitimate user's request.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when a front end rejects ambiguous framing outright, or when both hops agree on message boundaries for the same request, leaving no request to smuggle.
-  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://raw.githubusercontent.com/zweilosec/htb-writeups/master/linux-machines/hard/quick-write-up.md>
-- Modern stacks desynchronise in the response direction too, so the audit has to cover the response translation layer and look for one hop that dechunks or strips Transfer-Encoding while another still trusts Content-Length.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if every hop applies identical dechunking and honours a consistent Content-Length on responses, or if the front end rejects the mismatched response before a second hop can re-frame it.
-  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-response-smuggling-desync.md>
-- The precondition for request smuggling is a front end and back end that read the same bytes under different framing rules, so the test is one request whose Content-Length and Transfer-Encoding disagree, then checking which value the back end uses to find the request boundary.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if both hops resolve the same request boundary for the conflicting message, or if the front end strips the offending header before forwarding so the back end never sees the ambiguity.
-  - Sources: <https://tomcat.apache.org/tomcat-9.0-doc/config/http.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/README.md>
-- The smuggling-relevant boundary at a downgrade is body-length metadata, so the tester confirms the translating hop rewrites Content-Length and Transfer-Encoding rather than copying the attacker's values into the HTTP/1.1 request.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if attacker-chosen Content-Length or Transfer-Encoding values survive verbatim into the downgraded request when observed downstream.
-  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md>
-- The three canonical attack orientations are CL.TE (front-end uses Content-Length, back-end uses Transfer-Encoding), TE.CL (front-end uses Transfer-Encoding, back-end uses Content-Length), and TE.TE (both support Transfer-Encoding but one is induced not to process it).  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if an authoritative source shows the TE.TE orientation cannot be exploited in practice, e.g., a strict parser that rejects every obfuscated Transfer-Encoding variant before it reaches the back-end, eliminating the discrepancy.
-  - Sources: <https://portswigger.net/web-security/request-smuggling> · <https://www.w3.org/Protocols/rfc2616/rfc2616-sec4.html>
-- This component was vulnerable to this request smuggling attack, which could enable modifying request headers and/or URL sent to customer origins.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the Pingora component rejects the smuggled request or does not modify the URL and headers sent to the customer origin. Settle it by sending a smuggled request with an injected header and comparing the origin-bound request; if headers and URL arrive unchanged, the component is not vulnerable to this smuggling path.
-  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
-
-## Tests
-
-- A request smuggling test is proven when an intermediary does not interpret malformed HTTP requests consistently, because the front and back ends desync on the smuggled request.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the malformed request is rejected and the response matches the baseline, so no desync occurred. The distinguishing check is the malformed response versus the baseline.
-  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/request-smuggling>
-- An invalid or duplicated Content-Length with no Transfer-Encoding is an unrecoverable framing error that must yield 400, so a 400 on that probe confirms the endpoint's framing validation and closes off the CL.CL variant there.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It is a real finding if the tier accepts the invalid Content-Length and forwards the message with the value intact, because that is precisely the precondition for the two-Content-Length variant. Note the spec's exception: a value that parses as a comma-separated list where every element is valid and all are identical is processed as that single value, so a probe using a consistent list is not invalid framing and a 400 there means something else - retry with a genuinely conflicting list before concluding.
-  - Sources: <https://portswigger.net/web-security/request-smuggling> · <https://www.rfc-editor.org/rfc/rfc9112.html>
-- HTTP request smuggling CL.TE is proved by sending a request with conflicting Content-Length and Transfer-Encoding headers and observing a second request response in the same connection.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the conflicting headers are rejected with 400 and only one response is returned for the connection.
-  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/request-smuggling>
-- RFC 9113 makes an HTTP/2 message carrying connection-specific headers such as transfer-encoding or upgrade malformed and requires Content-Length to equal the sum of DATA frame payloads, so a downgrade hop that tolerates these is where H2-to-H1 smuggling hides.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if the downgrade path rejects such a message at the first hop exactly as the spec prescribes, since a non-conforming tolerance is the condition being tested for.
-  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md>
-- Request smuggling is confirmed when a subsequent normal request, sent immediately after an attack request that interferes with the next request, receives a response containing the expected interference (e.g., a 404 on an invalid URL), with the attack and normal requests sent over different network connections.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if an authoritative source shows the differential-response test is unreliable, e.g., when the back-end shares a single connection with other users or receives many requests simultaneously, producing false negatives that mask the vulnerability.
-  - Sources: <https://portswigger.net/web-security/request-smuggling/finding> · <https://www.w3.org/Protocols/rfc2616/rfc2616-sec4.html>
-
-## Validation bar (how to prove it)
-
-- Request smuggling is proven only when a request the attacker never sent appears in the back-end access log, because a timing change, an unusual status, or a connection reset is equally consistent with ordinary proxy behaviour.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the back-end log contains exactly one request for that connection, the connection was not desynchronised and no smuggling occurred regardless of the response the attacker received. Equally, if the marker appears because the attacker genuinely sent a second request on a fresh connection, or because a retrying client resent the original, the log evidence is not attributable to the framing conflict and the claim collapses.
-  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/request-smuggling>
-
-## False-positive rules (when to reject it)
-
-- A front-end returning 400 for a request carrying both Transfer-Encoding and Content-Length is behaving exactly as HTTP/1.1 message parsing requires and must be logged as a negative control rather than as an unexploitable smuggling attempt.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It IS a real finding if the front-end accepts the ambiguous request and forwards it while the back-end resolves the conflict the other way - which you demonstrate by smuggling a second request and observing a response the attacker never sent. The disproof is the successful desynchronisation, not the absence of one: a 400 is only a clean negative when the request genuinely never reached the back-end, verifiable by the fact that no second request appears in back-end logs.
-  - Sources: <https://tomcat.apache.org/tomcat-9.0-doc/config/http.html> · <https://www.rfc-editor.org/rfc/rfc9112.html>
-- A roughly 1KB HTML file that downloads an image polyglot and reconstructs an XOR-obfuscated payload in the browser is HTML smuggling, not HTTP request smuggling; smuggling requires two HTTP parsers to disagree on message boundaries.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A replayed pair of requests with conflicting Content-Length and Transfer-Encoding framing makes the back-end serve the second request under the first request's connection, showing two HTTP parsers disagreeing rather than a single client-side reconstruction.
-  - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
-- Concluding that a front-end and back-end disagree because one accepts and one drops a malformed header is a false positive unless the request was actually forwarded, since a dropped header at the edge never reaches the tier whose behaviour you are comparing.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It IS a real disagreement if the header demonstrably reaches the back-end - present in the origin's received headers or honoured as a distinct parameter there - and is simultaneously ignored, dropped, or treated as a duplicate by the front-end. Capture both hops or read both logs; if the header exists in only one, the layers never disagreed, and the header-name variant of this finding should be discarded rather than reported.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc9112.html> · <https://nginx.org/en/docs/http/ngx_http_core_module.html>
-- Request smuggling is prevented by using HTTP/2 end to end and disabling HTTP downgrading if possible; making the front-end server normalize ambiguous requests and the back-end server reject any that remain, closing the TCP connection in the process; and never assuming that requests will not have a body.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if an authoritative source shows that request tunnelling attacks can bypass these controls, e.g., by keeping the front-end and back-end on separate connections so that request smuggling still reaches the back-end despite HTTP/2 end-to-end and connection-reuse disabled.
-  - Sources: <https://portswigger.net/web-security/request-smuggling> · <https://www.w3.org/Protocols/rfc2616/rfc2616-sec4.html>
-
-## Evidence requirements
-
-- A convincing observation for this class is: A server MUST generate a Content-Length field with a value of "0" if no payload body is to be sent in the response.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (open_redirect.auto.t.f25977d9) states the full boundary.
-  - Sources: <https://httpwg.org/specs/rfc7231.html> · <https://www.proofpoint.com/us/blog/cloud-security/microsoft-and-github-oauth-implementation-vulnerabilities-lead-redirection>
-- A convincing observation for this class is: The useful next question is which layer decided, not what the status code was.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (smuggling.fp_rule.a_400_on_a_conflicting_te_cl_request_is_the_spec_mandated_outcome_not_a_failed_attack) states the full boundary.
-  - Sources: <https://portswigger.net/web-security/request-smuggling> · <https://tomcat.apache.org/tomcat-9.0-doc/config/http.html> · <https://www.rfc-editor.org/rfc/rfc9112.html>
-- CWE-444 (Inconsistent Interpretation of HTTP Requests, aka 'HTTP Request/Response Smuggling') is the canonical weakness describing how a malformed or unexpected HTTP message can be interpreted differently by the client/server than by intermediary HTTP agents such as load balancers, reverse proxies, web caching proxies, and application firewalls, letting an adversary smuggle a message to the client/server without the intermediary being aware of it.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if an authoritative source shows that all intermediaries in a chain use a single strict HTTP parsing procedure (e.g., a web server employing a strict HTTP parsing procedure), making interpretation consistent across every agent and preventing the adversary from smuggling a message undetected.
-  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/research/request-smuggling> · <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/07-Injection/16-HTTP_Request_Smuggling/>
-
-## Impact framing
-
-- Request smuggling vulnerabilities are often critical in nature, allowing an attacker to bypass security controls, gain unauthorized access to sensitive data, and directly compromise other application users.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if an authoritative source demonstrates that the impact is confined to the attacker's own connection, e.g., on a server that closes the TCP connection after every request so no request can be smuggled into another user's session.
... (truncated)
```

## 2026-12-06 00:40 — 46 diff lines
- items: 11 (supported 11), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- smuggling@current
+++ smuggling@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 444 · OWASP A04:2021
-> evidence: 6 items, 6 supported, 0 FP rules, 0 chains
+> evidence: 11 items, 11 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: items, fp_rules, chain, skill
 
 Front-end and back-end disagree about where one request ends, so one request becomes two.
@@ -25,12 +25,24 @@
 
 ## Techniques (what to change)
 
+- Browser-powered HTTP Request Smuggling via fetch/XHR and service workers  _(merged 1 duplicate row(s))_
+  - **Disproof:** Frontend/backend timeout alignment, TE/CL headers normalized, HTTP/2 used end-to-end
+  - Sources: <https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP> · <https://developer.mozilla.org/en-US/docs/Web/HTTP/Connection_management_in_HTTP_1.x> · <https://fetch.spec.whatwg.org/>
 - CDN/Edge Request Smuggling: Exploit CDN-specific header parsing differences for cache poisoning and request smuggling  _(merged 1 duplicate row(s))_
   - **Disproof:** Header normalization at CDN, origin validation enforced, cache key hardened
   - Sources: <https://aws.amazon.com/blogs/networking-and-content-delivery/http-request-smuggling-cloudfront/> · <https://blog.cloudflare.com/http-request-smuggling/> · <https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn>
 - Chunked Encoding Bypass: Obfuscate Transfer-Encoding header to bypass frontend parsing while backend processes chunks  _(merged 1 duplicate row(s))_
   - **Disproof:** Strict header parsing enforced, malformed TE headers rejected, normalization before parsing
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Request_Smuggling_Cheat_Sheet.html> · <https://datatracker.ietf.org/doc/html/rfc7230#section-3.2> · <https://github.com/defparam/smuggler>
+- HTTP Request Smuggling via CL:CL desync with duplicate Content-Length headers  _(merged 1 duplicate row(s))_
+  - **Disproof:** Frontend/backend timeout alignment, TE/CL headers normalized, HTTP/2 used end-to-end
+  - Sources: <https://httpd.apache.org/docs/2.4/mod/core.html#limitrequestfields> · <https://learn.microsoft.com/en-us/iis/get-started/whats-new-in-iis-10/iis-10-version-1709> · <https://nodejs.org/api/http.html#http_message_headers>
+- HTTP Request Smuggling via CL:TE desync exploits Content-Length precedence on frontend  _(merged 1 duplicate row(s))_
+  - **Disproof:** Frontend/backend timeout alignment, TE/CL headers normalized, HTTP/2 used end-to-end
+  - Sources: <https://blog.cloudflare.com/http-request-smuggling/> · <https://nginx.org/en/docs/http/ngx_http_core_module.html#client_body_buffer_size> · <https://portswigger.net/web-security/request-smuggling/cl-te>
+- HTTP Request Smuggling via TE:CL desync bypasses frontend/backend parsing differences  _(merged 1 duplicate row(s))_
+  - **Disproof:** Frontend/backend timeout alignment, TE/CL headers normalized, HTTP/2 used end-to-end
+  - Sources: <https://aws.amazon.com/blogs/security/how-to-protect-your-application-load-balancer-from-http-request-smuggling/> · <https://github.com/PortSwigger/http-request-smuggler> · <https://github.com/lucabertin/h2csmuggler>
 - HTTP/2 Cleartext (h2c) Request Smuggling: Exploit h2c upgrade mechanism for request smuggling without TLS  _(merged 1 duplicate row(s))_
   - **Disproof:** h2c disabled on public endpoints, upgrade requests validated, no request body on upgrade
   - Sources: <https://datatracker.ietf.org/doc/html/rfc7540#section-3.2> · <https://github.com/bishopfox/h2csmuggler> · <https://github.com/golang/go/issues/47143>
@@ -40,6 +52,9 @@
 - HTTP/2 Request Smuggling H2.TE: HTTP/2 lacks Transfer-Encoding but backend expects it causing desync  _(merged 1 duplicate row(s))_
   - **Disproof:** Strict HTTP/2 to HTTP/1.1 mapping enforced, downgraded requests validated
   - Sources: <https://datatracker.ietf.org/doc/html/rfc7540#section-4.3> · <https://github.com/bishopfox/h2csmuggler> · <https://portswigger.net/research/http2-request-smuggling>
+- HTTP/2 Request Smuggling via header smuggling and pseudo-header confusion  _(merged 1 duplicate row(s))_
+  - **Disproof:** Frontend/backend timeout alignment, TE/CL headers normalized, HTTP/2 used end-to-end
+  - Sources: <https://github.com/lucabertin/h2csmuggler> · <https://nginx.org/en/docs/http/ngx_http_v2_module.html> · <https://portswigger.net/web-security/request-smuggling/advanced/http2>
 - gRPC-Web Request Smuggling: Exploit gRPC-Web proxy translation layer for request smuggling via trailers and content-type  _(merged 1 duplicate row(s))_
   - **Disproof:** Strict gRPC-Web header validation, trailer sanitization, content-type enforcement
   - Sources: <https://blog.doyensec.com/2023/05/15/grpc-web-smuggling.html> · <https://cheatsheetseries.owasp.org/cheatsheets/gRPC_Security_Cheat_Sheet.html> · <https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-WEB.md>
```

## 2026-12-06 09:51 — 23 diff lines
- items: 12 (supported 12), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- smuggling@current
+++ smuggling@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 444 · OWASP A04:2021
-> evidence: 11 items, 11 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, fp_rules, chain, skill
+> evidence: 12 items, 12 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: fp_rules, chain, skill
 
 Front-end and back-end disagree about where one request ends, so one request becomes two.
 
@@ -55,6 +55,9 @@
 - HTTP/2 Request Smuggling via header smuggling and pseudo-header confusion  _(merged 1 duplicate row(s))_
   - **Disproof:** Frontend/backend timeout alignment, TE/CL headers normalized, HTTP/2 used end-to-end
   - Sources: <https://github.com/lucabertin/h2csmuggler> · <https://nginx.org/en/docs/http/ngx_http_v2_module.html> · <https://portswigger.net/web-security/request-smuggling/advanced/http2>
+- Systematic HTTP Request Smuggling detection methodology: desync probing, differential analysis, automated scanning  _(merged 1 duplicate row(s))_
+  - **Disproof:** Frontend/backend timeout alignment, TE/CL headers normalized, HTTP/2 used end-to-end
+  - Sources: <local://desync-guardian> · <local://differential-analysis> · <local://nuclei-smuggling>
 - gRPC-Web Request Smuggling: Exploit gRPC-Web proxy translation layer for request smuggling via trailers and content-type  _(merged 1 duplicate row(s))_
   - **Disproof:** Strict gRPC-Web header validation, trailer sanitization, content-type enforcement
   - Sources: <https://blog.doyensec.com/2023/05/15/grpc-web-smuggling.html> · <https://cheatsheetseries.owasp.org/cheatsheets/gRPC_Security_Cheat_Sheet.html> · <https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-WEB.md>
```
