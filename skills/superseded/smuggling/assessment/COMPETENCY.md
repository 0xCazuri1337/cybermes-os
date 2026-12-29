# Methodology — Request Smuggling / HTTP Desync

> Derived from 39 verified items. Regenerate with `python -m wks.methodgen --class smuggling --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** Front-end and back-end disagree about where one request ends, so one request becomes two.

**References.** CWE-444 · A04:2021

## 1. Preconditions

_Nothing below is reachable until these hold. Confirm each against the target before spending time on the technique._

**HTTP request smuggling is rooted in the HTTP/1 specification providing two competing ways to declare the end of a message body (Content-Length and Transfer-Encoding); when a front-end server and a back-end server parse these headers differently, a single request can be interpreted as two requests, desyncing the connection.**

Most HTTP request smuggling vulnerabilities arise because the HTTP/1 specification provides two different ways to specify where a request ends: the Content-Length header and the Transfer-Encoding header. The Content-Length header specifies the length of the message body in bytes. The Transfer-Encoding header can specify that the message body uses chunked encoding. As the HTTP/1 specification provides two different methods for specifying the length of HTTP messages, it is possible for a single message to use both methods at once, such that they conflict with each other. If the front-end and back-end servers behave differently in relation to the (possibly obfuscated) Transfer-Encoding header, then they might disagree about the boundaries between successive requests, leading to request smuggling vulnerabilities. Note that websites that use HTTP/2 end-to-end are inherently immune, because the HTTP/2 specification introduces a single, robust mechanism for specifying the length of a request.

- *Disproof:* Refuted if an authoritative source shows the ambiguity is not present, e.g., an HTTP/2 end-to-end deployment where the HTTP/2 specification mandates a single request-length mechanism and there is no way for an attacker to introduce the required ambiguity.
- *Evidence:* high_confidence — [portswigger.net](https://portswigger.net/web-security/request-smuggling); [w3.org](https://www.w3.org/Protocols/rfc2616/rfc2616-sec4.html)

**Because HTTP/2 frames carry explicit lengths there is no framing ambiguity for a classic desync to exploit, so any H2 smuggling attempt has to originate at the downgrade boundary rather than in the H2 layer itself.**

Because HTTP/2 frames carry explicit lengths there is no framing ambiguity for a classic desync to exploit, so any H2 smuggling attempt has to originate at the downgrade boundary rather than in the H2 layer itself.

HackTricks reference: Request Smuggling in HTTP/2 Downgrades (pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md)

- *Disproof:* Refuted if a desync is reproducible entirely within HTTP/2 with no downgrade involved, which would mean frame length is not enforced end to end.
- *Evidence:* high_confidence — [helpnetsecurity.com](https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/); [raw.githubusercontent.com](https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md)

## 2. Reconnaissance signals

_What to look for while mapping the surface, and where each signal tells you the rest of the procedure is worth running._

**Requests to appliance administrative asset paths act as an early reconnaissance fingerprint for exploitation, and the repetition of an otherwise mundane static-path request from changing infrastructure is itself the signal.**

Exploitation of edge appliances commonly begins with a request for a static administrative asset path that a normal client would not fetch. Because the request is a plain GET for a file, filtering and rate limiting rarely treat it as hostile, which is precisely why it survives to the vulnerable handler. Two properties make it useful to a defender: the path is predictable enough to hunt for in logs, and an attacker probing from rotating infrastructure produces a scattered request pattern for one static path, which is anomalous even though each individual request is unremarkable.

- *Disproof:* If the appliance never served that asset path, or the same requests occur steadily from stable client infrastructure with no subsequent exploitation, the traffic is ordinary client behaviour.
- *Evidence:* high_confidence — [blog.trailofbits.com](https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/); [unit42.paloaltonetworks.com](https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/)

## 3. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**This component was vulnerable to this request smuggling attack, which could enable modifying request headers and/or URL sent to customer origins.**

ss HTTP / 1.1 // 
 Host : victim . example . com 
 Thus, the smuggled request could inject headers and its URL into a subsequent valid request sent on the same connection to a Pingora reverse proxy service. CDN request smuggling and hijacking On April 11, 2025, Cloudflare was in the process of rolling out a Pingora proxy component with caching support enabled to a subset of CDN free plan traffic. This component was vulnerable to this request smuggling attack, which could enable modifying request headers and/or URL sent to customer origins. As previously noted, the security researcher reported that they were also able to cause visitors to Cloudflare sites to make subsequent requests to their own malicious origin and observe which site URLs the visitor was originally attempting to access. During our investigation, Cloudflare found that certain origin servers would be susceptible to this secondary attack effect. The smuggled request i

- *Disproof:* Refuted when the Pingora component rejects the smuggled request or does not modify the URL and headers sent to the customer origin. Settle it by sending a smuggled request with an injected header and comparing the origin-bound request; if headers and URL arrive unchanged, the component is not vulnerable to this smuggling path.
- *Evidence:* high_confidence — [blog.cloudflare.com](https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora); [crowdstrike.com](https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/)

**The three canonical attack orientations are CL.TE (front-end uses Content-Length, back-end uses Transfer-Encoding), TE.CL (front-end uses Transfer-Encoding, back-end uses Content-Length), and TE.TE (both support Transfer-Encoding but one is induced not to process it).**

Classic request smuggling attacks involve placing both the Content-Length header and the Transfer-Encoding header into a single HTTP/1 request and manipulating these so that the front-end and back-end servers process the request differently. The exact way in which this is done depends on the behavior of the two servers. CL.TE: the front-end server uses the Content-Length header and the back-end server uses the Transfer-Encoding header. TE.CL: the front-end server uses the Transfer-Encoding header and the back-end server uses the Content-Length header. TE.TE: the front-end and back-end servers both support the Transfer-Encoding header, but one of the servers can be induced not to process it by obfuscating the header in some way.

- *Disproof:* Refuted if an authoritative source shows the TE.TE orientation cannot be exploited in practice, e.g., a strict parser that rejects every obfuscated Transfer-Encoding variant before it reaches the back-end, eliminating the discrepancy.
- *Evidence:* high_confidence — [portswigger.net](https://portswigger.net/web-security/request-smuggling); [w3.org](https://www.w3.org/Protocols/rfc2616/rfc2616-sec4.html)

**The precondition for request smuggling is a front end and back end that read the same bytes under different framing rules, so the test is one request whose Content-Length and Transfer-Encoding disagree, then checking which value the back end uses to find the request boundary.**

The precondition for request smuggling is a front end and back end that read the same bytes under different framing rules, so the test is one request whose Content-Length and Transfer-Encoding disagree, then checking which value the back end uses to find the request boundary.

HackTricks reference: HTTP Request Smuggling / HTTP Desync Attack (pentesting-web/http-request-smuggling/README.md)

- *Disproof:* Refuted if both hops resolve the same request boundary for the conflicting message, or if the front end strips the offending header before forwarding so the back end never sees the ambiguity.
- *Evidence:* high_confidence — [raw.githubusercontent.com](https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/README.md); [tomcat.apache.org](https://tomcat.apache.org/tomcat-9.0-doc/config/http.html)

**The smuggling-relevant boundary at a downgrade is body-length metadata, so the tester confirms the translating hop rewrites Content-Length and Transfer-Encoding rather than copying the attacker's values into the HTTP/1.1 request.**

The smuggling-relevant boundary at a downgrade is body-length metadata, so the tester confirms the translating hop rewrites Content-Length and Transfer-Encoding rather than copying the attacker's values into the HTTP/1.1 request.

HackTricks reference: Request Smuggling in HTTP/2 Downgrades (pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md)

- *Disproof:* Refuted if attacker-chosen Content-Length or Transfer-Encoding values survive verbatim into the downgraded request when observed downstream.
- *Evidence:* high_confidence — [helpnetsecurity.com](https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/); [raw.githubusercontent.com](https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md)

**HTTP request smuggling arises where a front-end and back-end disagree on where a request ends, so a smuggled request is prepended to the next legitimate user's request.**

In practice on HTB this shows up as:  [https://www.cvedetails.com/vulnerability-list/vendor\_id-10410/product\_id-34824/Eclipse-Jetty.html](https://www.cvedetails.com/vulnerability-list/vendor_id-10410/product_id-34824/Eclipse-Jetty.html)
 [https://portswigger.net/web-security/request-smuggling](https://portswigger.net/web-security/request-smuggling)
> Screenshot omitted: the original GitBook asset is not present in this repository.

Write-up provenance: zweilosec/htb-writeups :: linux-machines/hard/quick-write-up.md (7325 words, classified network).

- *Disproof:* Refuted when a front end rejects ambiguous framing outright, or when both hops agree on message boundaries for the same request, leaving no request to smuggle.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/444.html); [raw.githubusercontent.com](https://raw.githubusercontent.com/zweilosec/htb-writeups/master/linux-machines/hard/quick-write-up.md)

**Modern stacks desynchronise in the response direction too, so the audit has to cover the response translation layer and look for one hop that dechunks or strips Transfer-Encoding while another still trusts Content-Length.**

Modern stacks desynchronise in the response direction too, so the audit has to cover the response translation layer and look for one hop that dechunks or strips Transfer-Encoding while another still trusts Content-Length.

HackTricks reference: HTTP Response Smuggling / Desync (pentesting-web/http-response-smuggling-desync.md)

- *Disproof:* Refuted if every hop applies identical dechunking and honours a consistent Content-Length on responses, or if the front end rejects the mismatched response before a second hop can re-frame it.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/444.html); [raw.githubusercontent.com](https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-response-smuggling-desync.md)

**** When a front end treats `Content-Length: 0` (or an early `100 Continue` response) as “body is empty” while the back end still reads `Content-Length` bytes (or vice versa), a 0.CL or CL.0 desync hides a smuggled request even on stacks that correctly reject conflicting `Content-Length`+`Transfer-Encoding` pairs.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: M1 — 0.CL / CL.0 desync via `Expect: 100-continue` (Kettle, Black Hat 2025)

- *Disproof:* ** If sending `Expect: 100-continue` with `Content-Length: 0` and a body always yields a clean `100`/`400` and no second response on the connection, and a 0.CL probe produces identical responses to the baseline for the same connection reuse, there is no 0.CL/CL.0 desync at that hop.
- *Evidence:* high_confidence — [i.blackhat.com](https://i.blackhat.com/BH-USA-25/Presentations/US-25-Kettle-HTTP1-Must-Die-The-Desync-Endgame-wp.pdf); [www.nccgroup.com](https://www.nccgroup.com/research/what-the-13-looks-like-a-case-study/); [www.vulnsy.com](https://www.vulnsy.com/cheat-sheets/http-request-smuggling)

**** An intermediary that accepts an h2c Upgrade request from the client but forwards it downstream as a plain HTTP/1.1 request (stripping or mishandling `Connection`/`Upgrade`/`HTTP2-Settings`) lets an attacker smuggle a second request inside the upgrade body that a strict H2 parser would have rejected.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: M2 — h2c `Upgrade` smuggling (upgrade request smuggled as HTTP/1.1 `Connection: Upgrade` + `Upgrade: h2c`)

- *Disproof:* ** If every Upgrade request is either rejected or completed downstream as a real HTTP/2 upgrade (backend sees `HTTP2-Settings` / PREFACE and no smuggled body executed), and a downgraded smuggled body produces no poisoned second response on connection reuse, there is no h2c Upgrade smuggling at that hop.
- *Evidence:* high_confidence — [github.com](https://github.com/blacklanternsecurity/red-run/blob/c8e44973851eb28fbe5ee63dfbfd58ca85a4b669/skills/web/request-smuggling/SKILL.md); [tryhackme.com](https://tryhackme.com/room/http2requestsmuggling)

**** A back end that rejects obfuscated `Transfer-Encoding` headers but a front end that normalises chunk extensions (e.g. `Transfer-Encoding: chunked; x=`) differently can still be desynchronised; this survived fixes that block simple TE obfuscations like `Transfer-Encoding :`, tab/space variants, and duplicate TE headers alone.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: M3 — Chunk-extension / TE-obfuscation desync (2024–2025 weaponised variants)

- *Disproof:* ** If refusals are identical for chunk-extension probes and for the classic TE-obfuscation set (same 400, no second response on reused connection), and both hops resolve the same body boundary for chunk-extended messages, there is no chunk-extension differential.
- *Evidence:* high_confidence — [i.blackhat.com](https://i.blackhat.com/BH-USA-25/Presentations/US-25-Kettle-HTTP1-Must-Die-The-Desync-Endgame-wp.pdf); [www.vulnsy.com](https://www.vulnsy.com/cheat-sheets/http-request-smuggling)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [akamai.com](https://www.akamai.com/blog/security/http-request-smuggling); [aws.amazon.com](https://aws.amazon.com/blogs/networking-and-content-delivery/http-request-smuggling-cloudfront/); [blog.cloudflare.com](https://blog.cloudflare.com/http-request-smuggling/)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Request_Smuggling_Cheat_Sheet.html); [datatracker.ietf.org](https://datatracker.ietf.org/doc/html/rfc7230#section-3.2); [github.com](https://github.com/reginaldo77/reggie)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [blog.doyensec.com](https://blog.doyensec.com/2023/05/15/grpc-web-smuggling.html); [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/gRPC_Security_Cheat_Sheet.html); [envoyproxy.io](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/grpc_web_filter)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [aws.amazon.com](https://aws.amazon.com/blogs/networking-and-content-delivery/http-2-request-smuggling-protection/); [blog.cloudflare.com](https://blog.cloudflare.com/http-2-request-smuggling/); [datatracker.ietf.org](https://datatracker.ietf.org/doc/html/rfc7540#section-8.1.2.6)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [datatracker.ietf.org](https://datatracker.ietf.org/doc/html/rfc7540#section-4.3); [github.com](https://github.com/bishopfox/h2csmuggler); [haproxy.com](https://www.haproxy.com/blog/http-request-smuggling-haproxy/)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [datatracker.ietf.org](https://datatracker.ietf.org/doc/html/rfc7540#section-3.2); [envoyproxy.io](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_conn_man/h2c_upgrade); [github.com](https://github.com/bishopfox/h2csmuggler)

## 4. Validation

_How to prove the finding rather than infer it. A technique that cannot be validated must not be reported._

**Request smuggling is proven only when a request the attacker never sent appears in the back-end access log, because a timing change, an unusual status, or a connection reset is equally consistent with ordinary proxy behaviour.**

CWE-444 defines the weakness as an intermediary failing to interpret malformed messages consistently with the entities at the ultimate destination - the harm is not in the malformed request, it is in the second, unintended request that the disagreement created. So the evidence has to be that second request: a distinctive path or marker showing up in the origin's access log as belonging to a connection the attacker opened for one request. PortSwigger's consequence list separates the two effects, response queue desynchronisation and stealing other users' responses, and both are downstream of the same proof. In the field this is why a proxy that times out on the probe is not a negative: it is the expected first symptom of a persistent-connection poisoning attempt and should be followed by the log check that decides it.

- *Disproof:* If the back-end log contains exactly one request for that connection, the connection was not desynchronised and no smuggling occurred regardless of the response the attacker received. Equally, if the marker appears because the attacker genuinely sent a second request on a fresh connection, or because a retrying client resent the original, the log evidence is not attributable to the framing conflict and the claim collapses.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/444.html); [portswigger.net](https://portswigger.net/web-security/request-smuggling)

## 5. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**A roughly 1KB HTML file that downloads an image polyglot and reconstructs an XOR-obfuscated payload in the browser is HTML smuggling, not HTTP request smuggling; smuggling requires two HTTP parsers to disagree on message boundaries.**

The observation is a tiny HTML attachment that appears inert to mail and web filters, contains an encoded blob, and reconstructs a payload client-side, which is filed under smuggling because the payload crosses a boundary unseen by the filter. It is a different class. HTML smuggling operates entirely inside one browser and one origin: the sender hid the payload inside image polyglots, called the PNG or GIF files from remote so the HTML stays small, and added dynamic XOR encryption to the payloads hidden inside the image. No intermediary parses two conflicting request framings. HTTP request smuggling is a disagreement between a front-end and back-end HTTP parser over where one request ends and the next begins; a real instance looks like a server whose REST parser incorrectly handles pipelined HTTP requests, which allows successive requests to overwrite the previously parsed HTTP method, URL and body, and is filed as inconsistent interpretation of HTTP requests (CWE-444). The distinguishing test is where the payload boundary is drawn: for HTML smuggling, one request and one response, and the payload materializes in the DOM; for smuggling, two requests where the victim's request is prefixed to or swallowed by the attacker's. Classify on the parser disagreement, not on the payload being hidden.

- *Disproof:* A replayed pair of requests with conflicting Content-Length and Transfer-Encoding framing makes the back-end serve the second request under the first request's connection, showing two HTTP parsers disagreeing rather than a single client-side reconstruction.
- *Evidence:* high_confidence — [helpnetsecurity.com](https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/); [talosintelligence.com](https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577)

**Concluding that a front-end and back-end disagree because one accepts and one drops a malformed header is a false positive unless the request was actually forwarded, since a dropped header at the edge never reaches the tier whose behaviour you are comparing.**

This is the header-name analogue of the CL/TE case and it is the single most over-reported finding in the class. nginx controls whether header fields with invalid names should be ignored, and its underscores handling marks names containing underscores as invalid, making them subject to that directive - so with the default configuration an underscore-bearing header may be dropped or the request rejected at the edge. Tomcat's rejectIllegalHeader default rejects the whole request. In both cases the request stops there. Comparing the front-end's acceptance of a header against a back-end you never reached, or against a log line that shows the header was already stripped, is not evidence of parsing disagreement. Establish forwarding first, then compare.

- *Disproof:* It IS a real disagreement if the header demonstrably reaches the back-end - present in the origin's received headers or honoured as a distinct parameter there - and is simultaneously ignored, dropped, or treated as a duplicate by the front-end. Capture both hops or read both logs; if the header exists in only one, the layers never disagreed, and the header-name variant of this finding should be discarded rather than reported.
- *Evidence:* high_confidence — [nginx.org](https://nginx.org/en/docs/http/ngx_http_core_module.html); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc9112.html)

**A front-end returning 400 for a request carrying both Transfer-Encoding and Content-Length is behaving exactly as HTTP/1.1 message parsing requires and must be logged as a negative control rather than as an unexploitable smuggling attempt.**

RFC 9112 states that when both fields are present the Transfer-Encoding overrides the Content-Length, that such a message might indicate an attempt to perform request smuggling, and that it ought to be handled as an error. 'Ought to be handled as an error' means the rejection is the correct behaviour, so a 400 tells you the front-end normalises or refuses the ambiguity - it does not tell you the front-end and back-end disagree. The hunter's mistake is to file a 400 as a partial success because it feels like the payload reached something. It did not: it was discarded at the framing layer, before any request was forwarded, so no desynchronisation occurred. The useful next question is which layer decided, not what the status code was.

- *Disproof:* It IS a real finding if the front-end accepts the ambiguous request and forwards it while the back-end resolves the conflict the other way - which you demonstrate by smuggling a second request and observing a response the attacker never sent. The disproof is the successful desynchronisation, not the absence of one: a 400 is only a clean negative when the request genuinely never reached the back-end, verifiable by the fact that no second request appears in back-end logs.
- *Evidence:* high_confidence — [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc9112.html); [tomcat.apache.org](https://tomcat.apache.org/tomcat-9.0-doc/config/http.html)

**Request smuggling is prevented by using HTTP/2 end to end and disabling HTTP downgrading if possible; making the front-end server normalize ambiguous requests and the back-end server reject any that remain, closing the TCP connection in the process; and never assuming that requests will not have a body.**

To prevent HTTP request smuggling vulnerabilities, we recommend the following high-level measures: Use HTTP/2 end to end and disable HTTP downgrading if possible. HTTP/2 uses a robust mechanism for determining the length of requests and, when used end to end, is inherently protected against request smuggling. If you can't avoid HTTP downgrading, make sure you validate the rewritten request against the HTTP/1.1 specification. Make the front-end server normalize ambiguous requests and make the back-end server reject any that are still ambiguous, closing the TCP connection in the process. Never assume that requests won't have a body. This is the fundamental cause of both CL.0 and client-side desync vulnerabilities. Default to discarding the connection if server-level exceptions are triggered when handling requests.

- *Disproof:* Refuted if an authoritative source shows that request tunnelling attacks can bypass these controls, e.g., by keeping the front-end and back-end on separate connections so that request smuggling still reaches the back-end despite HTTP/2 end-to-end and connection-reuse disabled.
- *Evidence:* high_confidence — [portswigger.net](https://portswigger.net/web-security/request-smuggling); [w3.org](https://www.w3.org/Protocols/rfc2616/rfc2616-sec4.html)

## 6. Known bypasses

_Filters and controls that have defeated the techniques above. Treat these as the reason a naive test fails, not as proof of safety._

**A Transfer-Encoding whose final coding is not chunked makes the message body length underivable, so a front-end that only special-cases the literal value chunked can be pushed into framing with a different layer than the back-end uses.**

RFC 9112 is explicit about the consequence: if Transfer-Encoding is present in a request and chunked is not the final encoding, the message body length cannot be determined reliably and the server must respond 400 and close. Sending gzip, chunked or an obfuscated variant such as a spaced or otherwise non-canonical spelling of chunked tests whether the front-end's check is a strict comparison against the canonical token or a real parse of the coding list. A front-end that treats an unrecognised coding as 'no transfer encoding' and falls back to Content-Length while the back-end parses the coding list is exactly the CWE-444 pattern. The field probe is small: send one request per coding-list variant and note which status and which framing each tier implies.

- *Disproof:* It is blocked when the front-end and back-end both reject the variant, or when the front-end's parser correctly identifies the coding list and either honours the transfer encoding or rejects the message - a 400 at the edge with no forwarded request. Also note that many modern servers normalise or hard-code the strict behaviour; verify the actual version rather than assuming the classic bypass still applies, and confirm the discrepancy with the log-based proof before reporting.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/444.html); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc9112.html)

## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 7. Impact

_What is actually demonstrable, and what to stop claiming._

**The payoff of a successful smuggle is response control: the attacker makes the shared connection deliver a response computed for their own smuggled request to a different client, which is both the proof of the desync and the theft of the victim's response.**

The payoff of a successful smuggle is response control: the attacker makes the shared connection deliver a response computed for their own smuggled request to a different client, which is both the proof of the desync and the theft of the victim's response.

HackTricks reference: HTTP Response Smuggling / Desync (pentesting-web/http-response-smuggling-desync.md)

- *Disproof:* Refuted if the smuggled request's response always returns on the connection that sent it, or if the desync only ever shows up as connection errors with no cross-client response delivery observed.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/444.html); [raw.githubusercontent.com](https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-response-smuggling-desync.md)

**Request smuggling vulnerabilities are often critical in nature, allowing an attacker to bypass security controls, gain unauthorized access to sensitive data, and directly compromise other application users.**

Request smuggling vulnerabilities are often critical in nature, allowing an attacker to bypass security controls, gain unauthorized access to sensitive data, and directly compromise other application users. This is possible because the attacker can send an ambiguous request that gets interpreted differently by the front-end and back-end servers, causing part of the front-end request to be interpreted by the back-end as the start of the next request, which can interfere with the way the application processes that request.

- *Disproof:* Refuted if an authoritative source demonstrates that the impact is confined to the attacker's own connection, e.g., on a server that closes the TCP connection after every request so no request can be smuggled into another user's session.
- *Evidence:* high_confidence — [portswigger.net](https://portswigger.net/web-security/request-smuggling); [w3.org](https://www.w3.org/Protocols/rfc2616/rfc2616-sec4.html)

## Coverage gap

These stages have no verified evidence and are therefore absent above: Chaining.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
