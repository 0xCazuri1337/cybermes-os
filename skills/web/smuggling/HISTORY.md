# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-27 09:34 — 1 diff lines
- items: 33 (supported 33), FP rules 11, chains 1, state mature

```diff
(initial generation, 2026-12-27)
```

## 2026-12-27 09:47 — 120 diff lines
- items: 33 (supported 33), FP rules 11, chains 1, state mature

```diff
--- smuggling@current
+++ smuggling@new
@@ -196,3 +196,117 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `skills/web/smuggling/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id smuggling`
+
+
+## Purpose & Scope
+
+Hunting skill for **Request Smuggling / HTTP Desync** (class `smuggling`, surface `web`, CWE 444, OWASP A04:2021). Scope: detect and validate this weakness class against in-scope targets only. 33 curated items (33 supported), 11 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+
+
+## Trigger Conditions
+
+- Requests to appliance administrative asset paths act as an early reconnaissance fingerprint for exploitation, and the repetition of an otherwise mundane static-path request from changing infrastructure is itself the signal.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the appliance never served that asset path, or the same requests occur steadily from stable client infrastructure with no subsequent exploitation, the traffic is ordinary client behaviour.
+  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
+
+
+## Prerequisites & Inputs
+
+- Because HTTP/2 frames carry explicit lengths there is no framing ambiguity for a classic desync to exploit, so any H2 smuggling attempt has to originate at the downgrade boundary rather than in the H2 layer itself.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if a desync is reproducible entirely within HTTP/2 with no downgrade involved, which would mean frame length is not enforced end to end.
+  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md>
+- HTTP request smuggling is rooted in the HTTP/1 specification providing two competing ways to declare the end of a message body (Content-Length and Transfer-Encoding); when a front-end server and a back-end server parse these headers differently, a single request can be interpreted as two requests, desyncing the connection.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if an authoritative source shows the ambiguity is not present, e.g., an HTTP/2 end-to-end deployment where the HTTP/2 specification mandates a single request-length mechanism and there is no way for an attacker to introduce the required ambiguity.
+  - Sources: <https://portswigger.net/web-security/request-smuggling> · <https://www.w3.org/Protocols/rfc2616/rfc2616-sec4.html>
+
+
+## Authorization Requirements
+
+Explicit, written authorization for the engagement scope is required before any request leaves the lab. This skill carries `can_authorize: false` and `execution_allowed: false`; it may only be run against targets present in an approved allowlist. Stop immediately if scope or authorization is ambiguous.
+
+
+## Methodology
+
+- ** A back end that rejects obfuscated `Transfer-Encoding` headers but a front end that normalises chunk extensions (e.g. `Transfer-Encoding: chunked; x=`) differently can still be desynchronised; this survived fixes that block simple TE obfuscations like `Transfer-Encoding :`, tab/space variants, and duplicate TE headers alone.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** If refusals are identical for chunk-extension probes and for the classic TE-obfuscation set (same 400, no second response on reused connection), and both hops resolve the same body boundary for chunk-extended messages, there is no chunk-extension differential.
+  - Sources: <https://i.blackhat.com/BH-USA-25/Presentations/US-25-Kettle-HTTP1-Must-Die-The-Desync-Endgame-wp.pdf> · <https://www.vulnsy.com/cheat-sheets/http-request-smuggling>
+- ** An intermediary that accepts an h2c Upgrade request from the client but forwards it downstream as a plain HTTP/1.1 request (stripping or mishandling `Connection`/`Upgrade`/`HTTP2-Settings`) lets an attacker smuggle a second request inside the upgrade body that a strict H2 parser would have rejected.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** If every Upgrade request is either rejected or completed downstream as a real HTTP/2 upgrade (backend sees `HTTP2-Settings` / PREFACE and no smuggled body executed), and a downgraded smuggled body produces no poisoned second response on connection reuse, there is no h2c Upgrade smuggling at that hop.
+  - Sources: <https://github.com/blacklanternsecurity/red-run/blob/c8e44973851eb28fbe5ee63dfbfd58ca85a4b669/skills/web/request-smuggling/SKILL.md> · <https://github.com/yaklang/hack-skills/blob/main/skills/request-smuggling/H2_SMUGGLING_VARIANTS.md> · <https://tryhackme.com/room/http2requestsmuggling>
+- ** When a front end treats `Content-Length: 0` (or an early `100 Continue` response) as “body is empty” while the back end still reads `Content-Length` bytes (or vice versa), a 0.CL or CL.0 desync hides a smuggled request even on stacks that correctly reject conflicting `Content-Length`+`Transfer-Encoding` pairs.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** If sending `Expect: 100-continue` with `Content-Length: 0` and a body always yields a clean `100`/`400` and no second response on the connection, and a 0.CL probe produces identical responses to the baseline for the same connection reuse, there is no 0.CL/CL.0 desync at that hop.
+  - Sources: <https://i.blackhat.com/BH-USA-25/Presentations/US-25-Kettle-HTTP1-Must-Die-The-Desync-Endgame-wp.pdf> · <https://www.nccgroup.com/research/what-the-13-looks-like-a-case-study/> · <https://www.vulnsy.com/cheat-sheets/http-request-smuggling>
+- HTTP request smuggling arises where a front-end and back-end disagree on where a request ends, so a smuggled request is prepended to the next legitimate user's request.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a front end rejects ambiguous framing outright, or when both hops agree on message boundaries for the same request, leaving no request to smuggle.
+  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://raw.githubusercontent.com/zweilosec/htb-writeups/master/linux-machines/hard/quick-write-up.md>
+- Modern stacks desynchronise in the response direction too, so the audit has to cover the response translation layer and look for one hop that dechunks or strips Transfer-Encoding while another still trusts Content-Length.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if every hop applies identical dechunking and honours a consistent Content-Length on responses, or if the front end rejects the mismatched response before a second hop can re-frame it.
+  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-response-smuggling-desync.md>
+- The precondition for request smuggling is a front end and back end that read the same bytes under different framing rules, so the test is one request whose Content-Length and Transfer-Encoding disagree, then checking which value the back end uses to find the request boundary.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if both hops resolve the same request boundary for the conflicting message, or if the front end strips the offending header before forwarding so the back end never sees the ambiguity.
+  - Sources: <https://tomcat.apache.org/tomcat-9.0-doc/config/http.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/README.md>
+- The smuggling-relevant boundary at a downgrade is body-length metadata, so the tester confirms the translating hop rewrites Content-Length and Transfer-Encoding rather than copying the attacker's values into the HTTP/1.1 request.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if attacker-chosen Content-Length or Transfer-Encoding values survive verbatim into the downgraded request when observed downstream.
+  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md>
+- The three canonical attack orientations are CL.TE (front-end uses Content-Length, back-end uses Transfer-Encoding), TE.CL (front-end uses Transfer-Encoding, back-end uses Content-Length), and TE.TE (both support Transfer-Encoding but one is induced not to process it).  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if an authoritative source shows the TE.TE orientation cannot be exploited in practice, e.g., a strict parser that rejects every obfuscated Transfer-Encoding variant before it reaches the back-end, eliminating the discrepancy.
+  - Sources: <https://portswigger.net/web-security/request-smuggling> · <https://www.w3.org/Protocols/rfc2616/rfc2616-sec4.html>
+- This component was vulnerable to this request smuggling attack, which could enable modifying request headers and/or URL sent to customer origins.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the Pingora component rejects the smuggled request or does not modify the URL and headers sent to the customer origin. Settle it by sending a smuggled request with an injected header and comparing the origin-bound request; if headers and URL arrive unchanged, the component is not vulnerable to this smuggling path.
+  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
+
+
+## Tool Requirements
+
+Use the tools named in the technique list (httpx, nuclei, ffuf, burp, curl or equivalents as appropriate). Record the exact tool, version and invocation in the evidence bundle so every result is reproducible.
+
+
+## Evidence Collection
+
+- A convincing observation for this class is: A server MUST generate a Content-Length field with a value of "0" if no payload body is to be sent in the response.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (open_redirect.auto.t.f25977d9) states the full boundary.
+  - Sources: <https://httpwg.org/specs/rfc7231.html> · <https://www.proofpoint.com/us/blog/cloud-security/microsoft-and-github-oauth-implementation-vulnerabilities-lead-redirection>
+- A convincing observation for this class is: The useful next question is which layer decided, not what the status code was.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (smuggling.fp_rule.a_400_on_a_conflicting_te_cl_request_is_the_spec_mandated_outcome_not_a_failed_attack) states the full boundary.
+  - Sources: <https://portswigger.net/web-security/request-smuggling> · <https://tomcat.apache.org/tomcat-9.0-doc/config/http.html> · <https://www.rfc-editor.org/rfc/rfc9112.html>
+- CWE-444 (Inconsistent Interpretation of HTTP Requests, aka 'HTTP Request/Response Smuggling') is the canonical weakness describing how a malformed or unexpected HTTP message can be interpreted differently by the client/server than by intermediary HTTP agents such as load balancers, reverse proxies, web caching proxies, and application firewalls, letting an adversary smuggle a message to the client/server without the intermediary being aware of it.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if an authoritative source shows that all intermediaries in a chain use a single strict HTTP parsing procedure (e.g., a web server employing a strict HTTP parsing procedure), making interpretation consistent across every agent and preventing the adversary from smuggling a message undetected.
+  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/research/request-smuggling> · <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/07-Injection/16-HTTP_Request_Smuggling/>
+
+
+## Validation & False-Positive Rejection
+
+- Request smuggling is proven only when a request the attacker never sent appears in the back-end access log, because a timing change, an unusual status, or a connection reset is equally consistent with ordinary proxy behaviour.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the back-end log contains exactly one request for that connection, the connection was not desynchronised and no smuggling occurred regardless of the response the attacker received. Equally, if the marker appears because the attacker genuinely sent a second request on a fresh connection, or because a retrying client resent the original, the log evidence is not attributable to the framing conflict and the claim collapses.
+  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/request-smuggling>
+
+Reject a candidate unless it survives the validation bar above and none of the false-positive rules below apply. A finding that cannot be reproduced deterministically is not a finding.
+- **A 400 on a request with both Content-Length and Transfer-Encoding proves desync** — killed by: the clean request and the conflicting request each received their own correct response, so the front end rejected the conflict and no second request was queued
+- **A slow response after a malformed header proves front-end/back-end disagreement** — killed by: both completed in the same time and the following response matched its own request, so the delay was ordinary latency and no queue poisoning occurred
+- **Two Transfer-Encoding headers that are both accepted prove TE.TE smuggling** — killed by: the back end executed only the first request in both cases and the second request never appeared in the access log, so no desync occurred
+- **A different status code through a proxy proves the proxy and origin frame differently** — killed by: the direct and proxied responses matched and the subsequent request received its own response, so the layers framed the request identically
+- **Request smuggling is prevented by using HTTP/2 end to end and disabling HTTP downgrading if possible; making the front-end server normalize ambiguous requests and the back-end server reject any that remain, closing the TCP connection in the process; and never assuming that requests will not have a body.** — killed by: Refuted if an authoritative source shows that request tunnelling attacks can bypass these controls, e.g., by keeping the front-end and back-end on separate connections so that request smuggling still reaches the back-end despite HTTP/2 end-to-end and connection-reuse disabled.
+- **Concluding that a front-end and back-end disagree because one accepts and one drops a malformed header is a false positive unless the request was actually forwarded, since a dropped header at the edge never reaches the tier whose behaviour you are comparing.** — killed by: It IS a real disagreement if the header demonstrably reaches the back-end - present in the origin's received headers or honoured as a distinct parameter there - and is simultaneously ignored, dropped, or treated as a duplicate by the front-end. Capture both hops or read both logs; if the header exists in only one, the layers never disagreed, and the header-name variant of this finding should be discarded rather than reported.
+- **A roughly 1KB HTML file that downloads an image polyglot and reconstructs an XOR-obfuscated payload in the browser is HTML smuggling, not HTTP request smuggling; smuggling requires two HTTP parsers to disagree on message boundaries.** — killed by: A replayed pair of requests with conflicting Content-Length and Transfer-Encoding framing makes the back-end serve the second request under the first request's connection, showing two HTTP parsers disagreeing rather than a single client-side reconstruction.
+
+
+## Output Format
+
+Emit a structured finding: title, class_id, target, endpoint, severity, hypothesis, reproduction steps, evidence ids, impact and remediation. Link every claim to the evidence rows that support it.
+
+
+## Failure & Stop Conditions
+
+Stop when the target is out of scope, authorization is ambiguous, the technique is destructive without permission, or the validation bar cannot be met. Record the stop reason in the evidence bundle.
+
+
+## References & Provenance
+
+- CWE: 444
+- OWASP: A04:2021
+- Full class document and provenance: see the digest linked below.
+
+
+## Version History
+
+- 1.0.0: regenerated from the canonical store by wks/skillgen.py; content derived from gated, cited items only.
```
