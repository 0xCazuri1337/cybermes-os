# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-10-02 15:57 — 1 diff lines
- items: 14 (supported 14), FP rules 2, chains 1, state mature

```diff
(initial generation, 2026-10-02)
```

## 2026-10-02 16:07 — 8 diff lines
- items: 14 (supported 14), FP rules 2, chains 1, state mature

```diff
--- crlf@current
+++ crlf@new
@@ -82,4 +82,4 @@
   - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
 
 ---
-Full class document: `domains/web/crlf/EVIDENCE.md` · retrieve more with `python -m wks.cli search "<query>" --class-id crlf`
+Full class document: `domains/web/crlf/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id crlf`
```

## 2026-10-02 19:37 — 94 diff lines
- items: 23 (supported 16), FP rules 4, chains 1, state mature

```diff
--- crlf@current
+++ crlf@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 93 · OWASP A03:2021
-> evidence: 14 items, 14 supported, 2 FP rules, 1 chains
+> evidence: 23 items, 16 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 User input reaches a header or line boundary the protocol treats as a delimiter.
@@ -32,30 +32,48 @@
 
 ## Techniques (what to change)
 
-- This component was vulnerable to this request smuggling attack, which could enable modifying request headers and/or URL sent to customer origins.
+- This component was vulnerable to this request smuggling attack, which could enable modifying request headers and/or URL sent to customer origins. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This component was vulnerable to this request smuggling attack, which could enable modifyi".
   - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
-- The smuggled request in the example above would be sent to the correct origin IP address per customer configuration, but some origin servers would respond to the rewritten attacker Host header with a 301 redirect.
+- The smuggled request in the example above would be sent to the correct origin IP address per customer configuration, but some origin servers would respond to the rewritten attacker Host header with a 301 redirect. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The smuggled request in the example above would be sent to the correct origin IP address p".
   - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
-- When the client browser followed the redirect, it would trigger this attack by sending a request to the attacker hostname, along with a Referrer header indicating which URL was originally visited, making it possible to load a malicious asset and observe what traffic a visitor was trying to access.
+- When the client browser followed the redirect, it would trigger this attack by sending a request to the attacker hostname, along with a Referrer header indicating which URL was originally visited, making it possible to load a malicious asset and observe what traffic a visitor was trying to access. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "When the client browser followed the redirect, it would trigger this attack by sending a r".
   - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
-- When the client browser followed the redirect, it would trigger this attack by sending a request to the attacker hostname, along with a Referrer header indicating which URL was originally visited, making it possible to load a malicious asset and observe what traffic a visitor was trying to access.
+- When the client browser followed the redirect, it would trigger this attack by sending a request to the attacker hostname, along with a Referrer header indicating which URL was originally visited, making it possible to load a malicious asset and observe what traffic a visitor was trying to access. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "When the client browser followed the redirect, it would trigger this attack by sending a r".
   - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
-- This component was vulnerable to this request smuggling attack, which could enable modifying request headers and/or URL sent to customer origins.
+- This component was vulnerable to this request smuggling attack, which could enable modifying request headers and/or URL sent to customer origins. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This component was vulnerable to this request smuggling attack, which could enable modifyi".
   - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
-- The smuggled request in the example above would be sent to the correct origin IP address per customer configuration, but some origin servers would respond to the rewritten attacker Host header with a 301 redirect.
+- The smuggled request in the example above would be sent to the correct origin IP address per customer configuration, but some origin servers would respond to the rewritten attacker Host header with a 301 redirect. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The smuggled request in the example above would be sent to the correct origin IP address p".
   - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
 - Response splitting succeeds when attacker bytes are emitted as a new header line inside a response whose Content-Type and framing still let a second header block or injected header be honoured.
   - **Disproof:** If the raw response contains exactly one header block, ends at a single blank line, contains no injected header, and has a body identical to the control request's body, response splitting did not occur. Repeat for the raw-CRLF, %0d%0a, chunked and gzip variants; if all four come back structurally identical with no injected header, the claim is false for that endpoint.
   - Sources: <https://github.blog/engineering/platform-security/githubs-post-csp-journey/> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
 
+## Tests
+
+- To decide this case, observe: injection: in several mainstream languages setting a Location header automatically produces the redirect status, so the status code is evidence of the redirect and not of an injected header line. How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, befor
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (crlf.fp_rule.a_redirect_status_without_an_extra_header_line_is_not_proof_of_injection) states the full boundary.
+  - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://www.php.net/manual/en/function.header.php>
+- To decide this case, observe: a second response head after the injected blank line — visible in a byte-level or non-normalising client view, not by a 200 status with attacker text in it. How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundar
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (crlf.validation.a_new_response_line_is_proved_by_a_second_header_pair_in_the_raw_response) states the full boundary.
+  - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://nodejs.org/api/http.html>
+- To decide this case, observe: : treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The rule is wrong when the value is passed through a path that bypasses the guarded setter — a raw write to the socket, a C library or framework API that takes a pre-built he _(unverified)_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (crlf.bypass.a_language_level_header_api_that_sanitizes_defeats_the_injection_before_the_wire) states the full boundary.
+  - Sources: <https://nodejs.org/api/http.html> · <https://www.php.net/manual/en/function.header.php>
+- To decide this case, observe: Mechanism: Seeing a %0d%0a payload echoed back in an HTML error page or response body is not CRLF injection: the flaw requires the injected CR and LF to become additional header field lines in the response, which the server's HTTP serializer, not the template engine, controls. How to apply it in the field: treat this as the fp_rul
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (crlf.fp_rule.crlf_payload_reflected_in_a_body_or_error_page_is_not_header_injection) states the full boundary.
+  - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://nodejs.org/api/http.html>
+
 ## Validation bar (how to prove it)
 
+- CRLF injection is proved only by the raw response containing a header block the attacker controls — an extra header line, a truncated earlier header, or a second response head after the injected blank line — visible in a byte-level or non-normalising client view, not by a 200 status with attacker text in it.
+  - **Disproof:** The claim is false if the client used transparently normalises or de-duplicates repeated header fields (many HTTP libraries fold duplicates into a comma list), in which case the injection genuinely occurred but the evidence must come from a raw socket capture or a Wireshark/mitmproxy view rather than the library's parsed headers.
+  - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://nodejs.org/api/http.html>
 - A CRLF finding is validated by showing that a line terminator survives into the emitted response, and that the response's body framing (identity, chunked, gzip) does not neutralise the injected boundary.
   - **Disproof:** Disproof is a raw response in which the line terminator never appears: one header block, one blank line, no injected header, and a body whose decoded content equals the control response's decoded body. If that holds across identity, gzip and chunked framings for both the literal-CRLF and %0d%0a payloads, the CRLF did not survive and the finding is not validated.
   - Sources: <https://github.blog/security/web-application-security/encoding-escaping-untrusted-data-prevent-injection-attacks/> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
@@ -65,12 +83,27 @@
 - This LOOKS like CRLF injection (a %0d%0a payload comes back verbatim in the response) but is actually inert text in an HTML body, separated by the bytes landing after the header/body boundary rather than inside a header value.
   - **Disproof:** Disproof is positional and byte-exact: the injected string occurs only after the single blank line that terminates the header block, the response has exactly one header block, no `Set-Cookie` (or other injected header) appears in the header block, and a cookie jar from a real client run shows no new cookie. If all four hold, the payload was reflected as body text and this is not CRLF injection.
   - Sources: <https://security.googleblog.com/2011/05/website-security-for-webmasters.html> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
+- A 3xx response whose Location value merely contains attacker-chosen text or an encoded newline is not CRLF injection: in several mainstream languages setting a Location header automatically produces the redirect status, so the status code is evidence of the redirect and not of an injected header line.
+  - **Disproof:** The rule is wrong when the Location value reaches the wire with a real CR/LF pair split into an additional header line, or when the redirect is emitted by a different component (a proxy, a CDN edge function, a web-server rewrite rule) than the one whose setter the tester assumed was sanitising the value.
+  - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://www.php.net/manual/en/function.header.php>
 - Reject a crlf finding until it is distinguished from the adjacent behaviour this class also covers. "When the client browser followed the redirect, it would trigger this attack by sending a request to the attacker hostname, along with a Referrer header indicating which URL was originally visited, making it possible to load a malicious..." and "A CRLF finding is validated by showing that a line terminator survives into the emitted response, and that the response's body framing (identity, chunked, gzip) does not neutralise the injected boundary." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A CRLF finding is validated by showing that a line terminator survives" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://github.blog/engineering/platform-security/githubs-post-csp-journey/>
+- Seeing a %0d%0a payload echoed back in an HTML error page or response body is not CRLF injection: the flaw requires the injected CR and LF to become additional header field lines in the response, which the server's HTTP serializer, not the template engine, controls.
+  - **Disproof:** The rule is wrong when the reflected value is later re-emitted through a header-emitting API — for example the payload is stored and replayed by a Location or Set-Cookie header, or a downstream proxy/CDN re-serializes the stored value into a response header — in which case the body reflection is the first observable step of real header injection.
+  - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://nodejs.org/api/http.html>
+
+## Evidence requirements
+
+- The convincing CRLF evidence is a stored value containing a literal carriage-return/line-feed pair that reappears in a replayed header line, which distinguishes a genuine finding from the far more common case of a header value containing only percent-encoded %0d%0a that the server never decoded.
+  - **Disproof:** The claim is false when the application performs a single decode of the stored value immediately before header construction — then a percent-encoded payload in the submitted input still produces literal CRLF on the wire, and the encoded form alone is sufficient evidence provided the decode step is shown.
+  - Sources: <https://nodejs.org/api/http.html> · <https://www.php.net/manual/en/function.header.php>
 
 ## Defence bypasses
 
+- Modern language-level header setters defeat naive CRLF payloads without any application sanitiser, because a value containing CR or LF raises a TypeError instead of being serialised, so a payload that is not percent-decoded twice and not split-and-rejoined before reaching the setter cannot inject a header.
+  - **Disproof:** The rule is wrong when the value is passed through a path that bypasses the guarded setter — a raw write to the socket, a C library or framework API that takes a pre-built header block, a template or config file that emits headers, or a reverse proxy that re-serialises a stored value — because those paths re-introduce the injection the TypeError was meant to prevent.
+  - Sources: <https://nodejs.org/api/http.html> · <https://www.php.net/manual/en/function.header.php>
 - A validator that rejects literal CR/LF but anchors with ^...$ without DOTALL still passes a percent-encoded %0d%0a payload that a downstream decoder turns back into a real line terminator.
   - **Disproof:** Disproof is a uniform rejection: literal CRLF, %0d%0a, %0a, %0d and %250d%250a all produce the same control response - one header block, no injected header, unchanged body. If the endpoint normalizes or rejects after decoding rather than only before, the bypass is closed and this claim is false. Equivalently, if the injected header only appears in a downstream component the attacker cannot reach, the practical bypass does not exist.
   - Sources: <https://security.googleblog.com/2011/05/website-security-for-webmasters.html> · <https://github.blog/security/web-application-security/encoding-escaping-untrusted-data-prevent-injection-attacks/>
```

## 2026-10-03 01:46 — 62 diff lines
- items: 25 (supported 19), FP rules 4, chains 1, state mature

```diff
--- crlf@current
+++ crlf@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 93 · OWASP A03:2021
-> evidence: 23 items, 16 supported, 4 FP rules, 1 chains
+> evidence: 25 items, 19 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 User input reaches a header or line boundary the protocol treats as a delimiter.
@@ -34,13 +34,13 @@
 
 - This component was vulnerable to this request smuggling attack, which could enable modifying request headers and/or URL sent to customer origins. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This component was vulnerable to this request smuggling attack, which could enable modifyi".
-  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
+  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora>
 - The smuggled request in the example above would be sent to the correct origin IP address per customer configuration, but some origin servers would respond to the rewritten attacker Host header with a 301 redirect. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The smuggled request in the example above would be sent to the correct origin IP address p".
-  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
+  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.php.net/manual/en/function.header.php>
 - When the client browser followed the redirect, it would trigger this attack by sending a request to the attacker hostname, along with a Referrer header indicating which URL was originally visited, making it possible to load a malicious asset and observe what traffic a visitor was trying to access. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "When the client browser followed the redirect, it would trigger this attack by sending a r".
-  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
+  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.php.net/manual/en/function.header.php>
 - When the client browser followed the redirect, it would trigger this attack by sending a request to the attacker hostname, along with a Referrer header indicating which URL was originally visited, making it possible to load a malicious asset and observe what traffic a visitor was trying to access. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "When the client browser followed the redirect, it would trigger this attack by sending a r".
   - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
@@ -56,16 +56,16 @@
 
 ## Tests
 
-- To decide this case, observe: injection: in several mainstream languages setting a Location header automatically produces the redirect status, so the status code is evidence of the redirect and not of an injected header line. How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, befor
+- To decide this case, observe: Mechanism: A 3xx response whose Location value merely contains attacker-chosen text or an encoded newline is not CRLF injection: in several mainstream languages setting a Location header automatically produces the redirect status, so the status code is evidence of the redirect and not of an injected header line.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (crlf.fp_rule.a_redirect_status_without_an_extra_header_line_is_not_proof_of_injection) states the full boundary.
   - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://www.php.net/manual/en/function.header.php>
-- To decide this case, observe: a second response head after the injected blank line — visible in a byte-level or non-normalising client view, not by a 200 status with attacker text in it. How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundar
+- To decide this case, observe: Mechanism: CRLF injection is proved only by the raw response containing a header block the attacker controls — an extra header line, a truncated earlier header, or a second response head after the injected blank line — visible in a byte-level or non-normalising client view, not by a 200 status with attacker text in it.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (crlf.validation.a_new_response_line_is_proved_by_a_second_header_pair_in_the_raw_response) states the full boundary.
   - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://nodejs.org/api/http.html>
-- To decide this case, observe: : treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The rule is wrong when the value is passed through a path that bypasses the guarded setter — a raw write to the socket, a C library or framework API that takes a pre-built he _(unverified)_
+- To decide this case, observe: How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (crlf.bypass.a_language_level_header_api_that_sanitizes_defeats_the_injection_before_the_wire) states the full boundary.
   - Sources: <https://nodejs.org/api/http.html> · <https://www.php.net/manual/en/function.header.php>
-- To decide this case, observe: Mechanism: Seeing a %0d%0a payload echoed back in an HTML error page or response body is not CRLF injection: the flaw requires the injected CR and LF to become additional header field lines in the response, which the server's HTTP serializer, not the template engine, controls. How to apply it in the field: treat this as the fp_rul
+- To decide this case, observe: Mechanism: Seeing a %0d%0a payload echoed back in an HTML error page or response body is not CRLF injection: the flaw requires the injected CR and LF to become additional header field lines in the response, which the server's HTTP serializer, not the template engine, controls.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (crlf.fp_rule.crlf_payload_reflected_in_a_body_or_error_page_is_not_header_injection) states the full boundary.
   - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://nodejs.org/api/http.html>
 
@@ -98,6 +98,12 @@
 - The convincing CRLF evidence is a stored value containing a literal carriage-return/line-feed pair that reappears in a replayed header line, which distinguishes a genuine finding from the far more common case of a header value containing only percent-encoded %0d%0a that the server never decoded.
   - **Disproof:** The claim is false when the application performs a single decode of the stored value immediately before header construction — then a percent-encoded payload in the submitted input still produces literal CRLF on the wire, and the encoded form alone is sufficient evidence provided the decode step is shown.
   - Sources: <https://nodejs.org/api/http.html> · <https://www.php.net/manual/en/function.header.php>
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: A CRLF finding is validated by showing that a line terminator survives into the emitted response, and that the response's body framing (identity, chunked, gzip) does not neutralise the injected boundary.
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (crlf.fp_rule.auto.derived) states the full boundary.
+  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://github.blog/engineering/platform-security/githubs-post-csp-journey/>
+- A convincing observation for this class is: The separating observation is WHERE in the response those bytes are.
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (crlf.fp.percent-encoded-crlf-reflected-in-body) states the full boundary.
+  - Sources: <https://security.googleblog.com/2011/05/website-security-for-webmasters.html> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
 
 ## Defence bypasses
 
```

## 2026-10-04 00:43 — 166 diff lines
- items: 25 (supported 19), FP rules 4, chains 1, state mature

```diff
--- crlf@current
+++ crlf@new
@@ -20,105 +20,111 @@
 
 ## Prerequisites (do not start without these)
 
-- CRLF/response-splitting requires an untrusted value to reach a response header value or a response body position where the HTTP serializer emits a line terminator.
+- CRLF/response-splitting requires an untrusted value to reach a response header value or a response body position where the HTTP serializer emits a line terminator.  _(merged 1 duplicate row(s))_
   - **Disproof:** If code review plus observation shows every attacker-influenced value is either (a) never written to a response header, or (b) passed through a CRLF-stripping encoder before the serializer runs, then no attacker byte can reach a line-terminator position and the claim is false. Concretely: a payload of `%0d%0aX-Injected:%20yes` sent to every such parameter returns a response with no `X-Injected` header and no second header block, on every parameter tested.
   - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://github.blog/security/web-application-security/encoding-escaping-untrusted-data-prevent-injection-attacks/>
 
 ## Recon signals (where to look)
 
-- The signal for CRLF is a differential: a raw CR/LF and its percent-encoded %0d%0a form produce different header structure, and only one of them is rejected.
+- The signal for CRLF is a differential: a raw CR/LF and its percent-encoded %0d%0a form produce different header structure, and only one of them is rejected.  _(merged 1 duplicate row(s))_
   - **Disproof:** If raw CRLF, %0d%0a, %0a and %0d all produce byte-identical header structure and identical body framing on every response, there is no differential and therefore no signal. One clean way to disprove: a single request with `%0d%0aX-Injected: yes` returns exactly one header block, no `X-Injected`, and the same body as the control request with `x` in that position.
   - Sources: <https://security.googleblog.com/2011/05/website-security-for-webmasters.html> · <https://github.blog/security/web-application-security/encoding-escaping-untrusted-data-prevent-injection-attacks/>
 
 ## Techniques (what to change)
 
-- This component was vulnerable to this request smuggling attack, which could enable modifying request headers and/or URL sent to customer origins. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This component was vulnerable to this request smuggling attack, which could enable modifyi".
-  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora>
-- The smuggled request in the example above would be sent to the correct origin IP address per customer configuration, but some origin servers would respond to the rewritten attacker Host header with a 301 redirect. _(unverified)_
+- Response splitting succeeds when attacker bytes are emitted as a new header line inside a response whose Content-Type and framing still let a second header block or injected header be honoured.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the raw response contains exactly one header block, ends at a single blank line, contains no injected header, and has a body identical to the control request's body, response splitting did not occur. Repeat for the raw-CRLF, %0d%0a, chunked and gzip variants; if all four come back structurally identical with no injected header, the claim is false for that endpoint.
+  - Sources: <https://github.blog/engineering/platform-security/githubs-post-csp-journey/> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
+- The smuggled request in the example above would be sent to the correct origin IP address per customer configuration, but some origin servers would respond to the rewritten attacker Host header with a 301 redirect.  _(merged 2 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The smuggled request in the example above would be sent to the correct origin IP address p".
-  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.php.net/manual/en/function.header.php>
-- When the client browser followed the redirect, it would trigger this attack by sending a request to the attacker hostname, along with a Referrer header indicating which URL was originally visited, making it possible to load a malicious asset and observe what traffic a visitor was trying to access. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "When the client browser followed the redirect, it would trigger this attack by sending a r".
-  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.php.net/manual/en/function.header.php>
-- When the client browser followed the redirect, it would trigger this attack by sending a request to the attacker hostname, along with a Referrer header indicating which URL was originally visited, making it possible to load a malicious asset and observe what traffic a visitor was trying to access. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "When the client browser followed the redirect, it would trigger this attack by sending a r".
-  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
-- This component was vulnerable to this request smuggling attack, which could enable modifying request headers and/or URL sent to customer origins. _(unverified)_
+  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.php.net/manual/en/function.header.php> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
+- This component was vulnerable to this request smuggling attack, which could enable modifying request headers and/or URL sent to customer origins.  _(merged 2 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This component was vulnerable to this request smuggling attack, which could enable modifyi".
   - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
-- The smuggled request in the example above would be sent to the correct origin IP address per customer configuration, but some origin servers would respond to the rewritten attacker Host header with a 301 redirect. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The smuggled request in the example above would be sent to the correct origin IP address p".
-  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
-- Response splitting succeeds when attacker bytes are emitted as a new header line inside a response whose Content-Type and framing still let a second header block or injected header be honoured.
-  - **Disproof:** If the raw response contains exactly one header block, ends at a single blank line, contains no injected header, and has a body identical to the control request's body, response splitting did not occur. Repeat for the raw-CRLF, %0d%0a, chunked and gzip variants; if all four come back structurally identical with no injected header, the claim is false for that endpoint.
-  - Sources: <https://github.blog/engineering/platform-security/githubs-post-csp-journey/> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
+- When the client browser followed the redirect, it would trigger this attack by sending a request to the attacker hostname, along with a Referrer header indicating which URL was originally visited, making it possible to load a malicious asset and observe what traffic a visitor was trying to access.  _(merged 2 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "When the client browser followed the redirect, it would trigger this attack by sending a r".
+  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.php.net/manual/en/function.header.php> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
 
 ## Tests
 
-- To decide this case, observe: Mechanism: A 3xx response whose Location value merely contains attacker-chosen text or an encoded newline is not CRLF injection: in several mainstream languages setting a Location header automatically produces the redirect status, so the status code is evidence of the redirect and not of an injected header line.
+- To decide this case, observe: How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (crlf.bypass.a_language_level_header_api_that_sanitizes_defeats_the_injection_before_the_wire) states the full boundary.
+  - Sources: <https://nodejs.org/api/http.html> · <https://www.php.net/manual/en/function.header.php>
+- To decide this case, observe: Mechanism: A 3xx response whose Location value merely contains attacker-chosen text or an encoded newline is not CRLF injection: in several mainstream languages setting a Location header automatically produces the redirect status, so the status code is evidence of the redirect and not of an injected header line.  _(merged 1 duplicate row(s))_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (crlf.fp_rule.a_redirect_status_without_an_extra_header_line_is_not_proof_of_injection) states the full boundary.
   - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://www.php.net/manual/en/function.header.php>
-- To decide this case, observe: Mechanism: CRLF injection is proved only by the raw response containing a header block the attacker controls — an extra header line, a truncated earlier header, or a second response head after the injected blank line — visible in a byte-level or non-normalising client view, not by a 200 status with attacker text in it.
+- To decide this case, observe: Mechanism: CRLF injection is proved only by the raw response containing a header block the attacker controls — an extra header line, a truncated earlier header, or a second response head after the injected blank line — visible in a byte-level or non-normalising client view, not by a 200 status with attacker text in it.  _(merged 1 duplicate row(s))_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (crlf.validation.a_new_response_line_is_proved_by_a_second_header_pair_in_the_raw_response) states the full boundary.
   - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://nodejs.org/api/http.html>
-- To decide this case, observe: How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (crlf.bypass.a_language_level_header_api_that_sanitizes_defeats_the_injection_before_the_wire) states the full boundary.
-  - Sources: <https://nodejs.org/api/http.html> · <https://www.php.net/manual/en/function.header.php>
-- To decide this case, observe: Mechanism: Seeing a %0d%0a payload echoed back in an HTML error page or response body is not CRLF injection: the flaw requires the injected CR and LF to become additional header field lines in the response, which the server's HTTP serializer, not the template engine, controls.
+- To decide this case, observe: Mechanism: Seeing a %0d%0a payload echoed back in an HTML error page or response body is not CRLF injection: the flaw requires the injected CR and LF to become additional header field lines in the response, which the server's HTTP serializer, not the template engine, controls.  _(merged 1 duplicate row(s))_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (crlf.fp_rule.crlf_payload_reflected_in_a_body_or_error_page_is_not_header_injection) states the full boundary.
   - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://nodejs.org/api/http.html>
 
 ## Validation bar (how to prove it)
 
-- CRLF injection is proved only by the raw response containing a header block the attacker controls — an extra header line, a truncated earlier header, or a second response head after the injected blank line — visible in a byte-level or non-normalising client view, not by a 200 status with attacker text in it.
+- A CRLF finding is validated by showing that a line terminator survives into the emitted response, and that the response's body framing (identity, chunked, gzip) does not neutralise the injected boundary.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Disproof is a raw response in which the line terminator never appears: one header block, one blank line, no injected header, and a body whose decoded content equals the control response's decoded body. If that holds across identity, gzip and chunked framings for both the literal-CRLF and %0d%0a payloads, the CRLF did not survive and the finding is not validated.
+  - Sources: <https://github.blog/security/web-application-security/encoding-escaping-untrusted-data-prevent-injection-attacks/> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
+- CRLF injection is proved only by the raw response containing a header block the attacker controls — an extra header line, a truncated earlier header, or a second response head after the injected blank line — visible in a byte-level or non-normalising client view, not by a 200 status with attacker text in it.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim is false if the client used transparently normalises or de-duplicates repeated header fields (many HTTP libraries fold duplicates into a comma list), in which case the injection genuinely occurred but the evidence must come from a raw socket capture or a Wireshark/mitmproxy view rather than the library's parsed headers.
   - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://nodejs.org/api/http.html>
-- A CRLF finding is validated by showing that a line terminator survives into the emitted response, and that the response's body framing (identity, chunked, gzip) does not neutralise the injected boundary.
-  - **Disproof:** Disproof is a raw response in which the line terminator never appears: one header block, one blank line, no injected header, and a body whose decoded content equals the control response's decoded body. If that holds across identity, gzip and chunked framings for both the literal-CRLF and %0d%0a payloads, the CRLF did not survive and the finding is not validated.
-  - Sources: <https://github.blog/security/web-application-security/encoding-escaping-untrusted-data-prevent-injection-attacks/> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
 
 ## False-positive rules (when to reject it)
 
-- This LOOKS like CRLF injection (a %0d%0a payload comes back verbatim in the response) but is actually inert text in an HTML body, separated by the bytes landing after the header/body boundary rather than inside a header value.
+- A 3xx response whose Location value merely contains attacker-chosen text or an encoded newline is not CRLF injection: in several mainstream languages setting a Location header automatically produces the redirect status, so the status code is evidence of the redirect and not of an injected header line.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The rule is wrong when the Location value reaches the wire with a real CR/LF pair split into an additional header line, or when the redirect is emitted by a different component (a proxy, a CDN edge function, a web-server rewrite rule) than the one whose setter the tester assumed was sanitising the value.
+  - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://www.php.net/manual/en/function.header.php>
+- Reject a crlf finding until it is distinguished from the adjacent behaviour this class also covers. "When the client browser followed the redirect, it would trigger this attack by sending a request to the attacker hostname, along with a Referrer header indicating which URL was originally visited, making it possible to load a malicious..." and "A CRLF finding is validated by showing that a line terminator survives into the emitted response, and that the response's body framing (identity, chunked, gzip) does not neutralise the injected boundary." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A CRLF finding is validated by showing that a line terminator survives" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://github.blog/engineering/platform-security/githubs-post-csp-journey/>
+- Seeing a %0d%0a payload echoed back in an HTML error page or response body is not CRLF injection: the flaw requires the injected CR and LF to become additional header field lines in the response, which the server's HTTP serializer, not the template engine, controls.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The rule is wrong when the reflected value is later re-emitted through a header-emitting API — for example the payload is stored and replayed by a Location or Set-Cookie header, or a downstream proxy/CDN re-serializes the stored value into a response header — in which case the body reflection is the first observable step of real header injection.
+  - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://nodejs.org/api/http.html>
+- This LOOKS like CRLF injection (a %0d%0a payload comes back verbatim in the response) but is actually inert text in an HTML body, separated by the bytes landing after the header/body boundary rather than inside a header value.  _(merged 1 duplicate row(s))_
   - **Disproof:** Disproof is positional and byte-exact: the injected string occurs only after the single blank line that terminates the header block, the response has exactly one header block, no `Set-Cookie` (or other injected header) appears in the header block, and a cookie jar from a real client run shows no new cookie. If all four hold, the payload was reflected as body text and this is not CRLF injection.
   - Sources: <https://security.googleblog.com/2011/05/website-security-for-webmasters.html> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
-- A 3xx response whose Location value merely contains attacker-chosen text or an encoded newline is not CRLF injection: in several mainstream languages setting a Location header automatically produces the redirect status, so the status code is evidence of the redirect and not of an injected header line.
-  - **Disproof:** The rule is wrong when the Location value reaches the wire with a real CR/LF pair split into an additional header line, or when the redirect is emitted by a different component (a proxy, a CDN edge function, a web-server rewrite rule) than the one whose setter the tester assumed was sanitising the value.
-  - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://www.php.net/manual/en/function.header.php>
-- Reject a crlf finding until it is distinguished from the adjacent behaviour this class also covers. "When the client browser followed the redirect, it would trigger this attack by sending a request to the attacker hostname, along with a Referrer header indicating which URL was originally visited, making it possible to load a malicious..." and "A CRLF finding is validated by showing that a line terminator survives into the emitted response, and that the response's body framing (identity, chunked, gzip) does not neutralise the injected boundary." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
-  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A CRLF finding is validated by showing that a line terminator survives" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
-  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://github.blog/engineering/platform-security/githubs-post-csp-journey/>
-- Seeing a %0d%0a payload echoed back in an HTML error page or response body is not CRLF injection: the flaw requires the injected CR and LF to become additional header field lines in the response, which the server's HTTP serializer, not the template engine, controls.
-  - **Disproof:** The rule is wrong when the reflected value is later re-emitted through a header-emitting API — for example the payload is stored and replayed by a Location or Set-Cookie header, or a downstream proxy/CDN re-serializes the stored value into a response header — in which case the body reflection is the first observable step of real header injection.
-  - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://nodejs.org/api/http.html>
 
 ## Evidence requirements
 
-- The convincing CRLF evidence is a stored value containing a literal carriage-return/line-feed pair that reappears in a replayed header line, which distinguishes a genuine finding from the far more common case of a header value containing only percent-encoded %0d%0a that the server never decoded.
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: A CRLF finding is validated by showing that a line terminator survives into the emitted response, and that the response's body framing (identity, chunked, gzip) does not neutralise the injected boundary.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (crlf.fp_rule.auto.derived) states the full boundary.
+  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://github.blog/engineering/platform-security/githubs-post-csp-journey/>
+- A convincing observation for this class is: The separating observation is WHERE in the response those bytes are.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (crlf.fp.percent-encoded-crlf-reflected-in-body) states the full boundary.
+  - Sources: <https://security.googleblog.com/2011/05/website-security-for-webmasters.html> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
+- The convincing CRLF evidence is a stored value containing a literal carriage-return/line-feed pair that reappears in a replayed header line, which distinguishes a genuine finding from the far more common case of a header value containing only percent-encoded %0d%0a that the server never decoded.  _(merged 1 duplicate row(s))_
... (truncated)
```

## 2026-10-04 19:46 — 9 diff lines
- items: 25 (supported 19), FP rules 4, chains 1, state mature

```diff
--- crlf@current
+++ crlf@new
@@ -128,6 +128,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/web/crlf/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id crlf`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-04 21:29 — 22 diff lines
- items: 25 (supported 21), FP rules 4, chains 1, state mature

```diff
--- crlf@current
+++ crlf@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 93 · OWASP A03:2021
-> evidence: 25 items, 19 supported, 4 FP rules, 1 chains
+> evidence: 25 items, 21 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 User input reaches a header or line boundary the protocol treats as a delimiter.
@@ -41,8 +41,8 @@
 - This component was vulnerable to this request smuggling attack, which could enable modifying request headers and/or URL sent to customer origins.  _(merged 2 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This component was vulnerable to this request smuggling attack, which could enable modifyi".
   - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
-- When the client browser followed the redirect, it would trigger this attack by sending a request to the attacker hostname, along with a Referrer header indicating which URL was originally visited, making it possible to load a malicious asset and observe what traffic a visitor was trying to access.  _(merged 2 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "When the client browser followed the redirect, it would trigger this attack by sending a r".
+- When the client browser followed the redirect, it would trigger this attack by sending a request to the attacker hostname, along with a Referrer header indicating which URL was originally visited, making it possible to load a malicious asset and observe what traffic a visitor was trying to access.  _(merged 2 duplicate row(s))_
+  - **Disproof:** Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“When the client browser followed the redirect, it would trigger this attack by s”) does not occur under a test that isolates that control.
   - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.php.net/manual/en/function.header.php> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
 
 ## Tests
```

## 2026-10-28 14:45 — 38 diff lines
- items: 21 (supported 19), FP rules 4, chains 1, state mature

```diff
--- crlf@current
+++ crlf@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 93 · OWASP A03:2021
-> evidence: 25 items, 21 supported, 4 FP rules, 1 chains
+> evidence: 21 items, 19 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 User input reaches a header or line boundary the protocol treats as a delimiter.
@@ -35,21 +35,18 @@
 - Response splitting succeeds when attacker bytes are emitted as a new header line inside a response whose Content-Type and framing still let a second header block or injected header be honoured.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the raw response contains exactly one header block, ends at a single blank line, contains no injected header, and has a body identical to the control request's body, response splitting did not occur. Repeat for the raw-CRLF, %0d%0a, chunked and gzip variants; if all four come back structurally identical with no injected header, the claim is false for that endpoint.
   - Sources: <https://github.blog/engineering/platform-security/githubs-post-csp-journey/> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
-- The smuggled request in the example above would be sent to the correct origin IP address per customer configuration, but some origin servers would respond to the rewritten attacker Host header with a 301 redirect.  _(merged 2 duplicate row(s))_ _(unverified)_
+- The smuggled request in the example above would be sent to the correct origin IP address per customer configuration, but some origin servers would respond to the rewritten attacker Host header with a 301 redirect.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The smuggled request in the example above would be sent to the correct origin IP address p".
-  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.php.net/manual/en/function.header.php> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
-- This component was vulnerable to this request smuggling attack, which could enable modifying request headers and/or URL sent to customer origins.  _(merged 2 duplicate row(s))_ _(unverified)_
+  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.php.net/manual/en/function.header.php>
+- This component was vulnerable to this request smuggling attack, which could enable modifying request headers and/or URL sent to customer origins.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This component was vulnerable to this request smuggling attack, which could enable modifyi".
   - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
-- When the client browser followed the redirect, it would trigger this attack by sending a request to the attacker hostname, along with a Referrer header indicating which URL was originally visited, making it possible to load a malicious asset and observe what traffic a visitor was trying to access.  _(merged 2 duplicate row(s))_
+- When the client browser followed the redirect, it would trigger this attack by sending a request to the attacker hostname, along with a Referrer header indicating which URL was originally visited, making it possible to load a malicious asset and observe what traffic a visitor was trying to access.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“When the client browser followed the redirect, it would trigger this attack by s”) does not occur under a test that isolates that control.
-  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.php.net/manual/en/function.header.php> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
+  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.php.net/manual/en/function.header.php>
 
 ## Tests
 
-- To decide this case, observe: How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (crlf.bypass.a_language_level_header_api_that_sanitizes_defeats_the_injection_before_the_wire) states the full boundary.
-  - Sources: <https://nodejs.org/api/http.html> · <https://www.php.net/manual/en/function.header.php>
 - To decide this case, observe: Mechanism: A 3xx response whose Location value merely contains attacker-chosen text or an encoded newline is not CRLF injection: in several mainstream languages setting a Location header automatically produces the redirect status, so the status code is evidence of the redirect and not of an injected header line.  _(merged 1 duplicate row(s))_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (crlf.fp_rule.a_redirect_status_without_an_extra_header_line_is_not_proof_of_injection) states the full boundary.
   - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://www.php.net/manual/en/function.header.php>
```

## 2026-10-28 21:00 — 30 diff lines
- items: 23 (supported 21), FP rules 4, chains 1, state mature

```diff
--- crlf@current
+++ crlf@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 93 · OWASP A03:2021
-> evidence: 21 items, 19 supported, 4 FP rules, 1 chains
+> evidence: 23 items, 21 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 User input reaches a header or line boundary the protocol treats as a delimiter.
@@ -35,6 +35,9 @@
 - Response splitting succeeds when attacker bytes are emitted as a new header line inside a response whose Content-Type and framing still let a second header block or injected header be honoured.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the raw response contains exactly one header block, ends at a single blank line, contains no injected header, and has a body identical to the control request's body, response splitting did not occur. Repeat for the raw-CRLF, %0d%0a, chunked and gzip variants; if all four come back structurally identical with no injected header, the claim is false for that endpoint.
   - Sources: <https://github.blog/engineering/platform-security/githubs-post-csp-journey/> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
+- Seeing a %0d%0a payload echoed back in an HTML error page or response body is not CRLF injection: the flaw requires the injected CR and LF to become additional header field lines in the response, which the server's HTTP serializer, not the template engine, controls.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Disproof is positional and byte-exact: the injected string occurs only after the single blank line that terminates the header block, the response has exactly one header block, no Set-Cookie (or other injected header) appears in the header block, and a cookie jar from a real client run shows no new cookie. If all four hold, the payload was reflected as body text and this is not CRLF injection.
+  - Sources: <https://security.googleblog.com/2011/05/website-security-for-webmasters.html> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
 - The smuggled request in the example above would be sent to the correct origin IP address per customer configuration, but some origin servers would respond to the rewritten attacker Host header with a 301 redirect.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The smuggled request in the example above would be sent to the correct origin IP address p".
   - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.php.net/manual/en/function.header.php>
@@ -104,7 +107,7 @@
 
 ## Chaining opportunities
 
-- A CRLF defect in a response emitted onto a REUSED connection chains into injecting headers and a URL into a SUBSEQUENT, unrelated request, so the victim of the injected header is not the attacker.  _(merged 1 duplicate row(s))_
+- A CRLF defect in a response emitted onto a REUSED connection chains into injecting headers and a URL into a SUBSEQUENT, unrelated request, so the victim of the injected header is not the attacker.  _(merged 2 duplicate row(s))_
   - **Disproof:** Disproof is any one of: the connection is not reused (each response carries `Connection: close`, so there is no second request to poison); the injected header does not appear on the subsequent request as observed at the origin; or the framing mismatch is corrected before the response is emitted, so request 2 is parsed cleanly. A pipelined two-request test in which request 2 arrives at the origin with only its own headers and its own URL disproves the chain.
   - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
 
```

## 2026-10-31 06:41 — 73 diff lines
- items: 23 (supported 10), FP rules 0, chains 1, state researching
- still missing: fp_rules

```diff
--- crlf@current
+++ crlf@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 93 · OWASP A03:2021
-> evidence: 23 items, 21 supported, 4 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 23 items, 10 supported, 0 FP rules, 1 chains
+> maturity: **researching** — missing: fp_rules
 
 User input reaches a header or line boundary the protocol treats as a delimiter.
 
@@ -50,13 +50,13 @@
 
 ## Tests
 
-- To decide this case, observe: Mechanism: A 3xx response whose Location value merely contains attacker-chosen text or an encoded newline is not CRLF injection: in several mainstream languages setting a Location header automatically produces the redirect status, so the status code is evidence of the redirect and not of an injected header line.  _(merged 1 duplicate row(s))_
+- To decide this case, observe: Mechanism: A 3xx response whose Location value merely contains attacker-chosen text or an encoded newline is not CRLF injection: in several mainstream languages setting a Location header automatically produces the redirect status, so the status code is evidence of the redirect and not of an injected header line.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (crlf.fp_rule.a_redirect_status_without_an_extra_header_line_is_not_proof_of_injection) states the full boundary.
   - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://www.php.net/manual/en/function.header.php>
-- To decide this case, observe: Mechanism: CRLF injection is proved only by the raw response containing a header block the attacker controls — an extra header line, a truncated earlier header, or a second response head after the injected blank line — visible in a byte-level or non-normalising client view, not by a 200 status with attacker text in it.  _(merged 1 duplicate row(s))_
+- To decide this case, observe: Mechanism: CRLF injection is proved only by the raw response containing a header block the attacker controls — an extra header line, a truncated earlier header, or a second response head after the injected blank line — visible in a byte-level or non-normalising client view, not by a 200 status with attacker text in it.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (crlf.validation.a_new_response_line_is_proved_by_a_second_header_pair_in_the_raw_response) states the full boundary.
   - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://nodejs.org/api/http.html>
-- To decide this case, observe: Mechanism: Seeing a %0d%0a payload echoed back in an HTML error page or response body is not CRLF injection: the flaw requires the injected CR and LF to become additional header field lines in the response, which the server's HTTP serializer, not the template engine, controls.  _(merged 1 duplicate row(s))_
+- To decide this case, observe: Mechanism: Seeing a %0d%0a payload echoed back in an HTML error page or response body is not CRLF injection: the flaw requires the injected CR and LF to become additional header field lines in the response, which the server's HTTP serializer, not the template engine, controls.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (crlf.fp_rule.crlf_payload_reflected_in_a_body_or_error_page_is_not_header_injection) states the full boundary.
   - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://nodejs.org/api/http.html>
 
@@ -65,34 +65,34 @@
 - A CRLF finding is validated by showing that a line terminator survives into the emitted response, and that the response's body framing (identity, chunked, gzip) does not neutralise the injected boundary.  _(merged 1 duplicate row(s))_
   - **Disproof:** Disproof is a raw response in which the line terminator never appears: one header block, one blank line, no injected header, and a body whose decoded content equals the control response's decoded body. If that holds across identity, gzip and chunked framings for both the literal-CRLF and %0d%0a payloads, the CRLF did not survive and the finding is not validated.
   - Sources: <https://github.blog/security/web-application-security/encoding-escaping-untrusted-data-prevent-injection-attacks/> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
-- CRLF injection is proved only by the raw response containing a header block the attacker controls — an extra header line, a truncated earlier header, or a second response head after the injected blank line — visible in a byte-level or non-normalising client view, not by a 200 status with attacker text in it.  _(merged 1 duplicate row(s))_
+- CRLF injection is proved only by the raw response containing a header block the attacker controls — an extra header line, a truncated earlier header, or a second response head after the injected blank line — visible in a byte-level or non-normalising client view, not by a 200 status with attacker text in it.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** The claim is false if the client used transparently normalises or de-duplicates repeated header fields (many HTTP libraries fold duplicates into a comma list), in which case the injection genuinely occurred but the evidence must come from a raw socket capture or a Wireshark/mitmproxy view rather than the library's parsed headers.
   - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://nodejs.org/api/http.html>
 
 ## False-positive rules (when to reject it)
 
-- A 3xx response whose Location value merely contains attacker-chosen text or an encoded newline is not CRLF injection: in several mainstream languages setting a Location header automatically produces the redirect status, so the status code is evidence of the redirect and not of an injected header line.  _(merged 1 duplicate row(s))_
+- A 3xx response whose Location value merely contains attacker-chosen text or an encoded newline is not CRLF injection: in several mainstream languages setting a Location header automatically produces the redirect status, so the status code is evidence of the redirect and not of an injected header line.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** The rule is wrong when the Location value reaches the wire with a real CR/LF pair split into an additional header line, or when the redirect is emitted by a different component (a proxy, a CDN edge function, a web-server rewrite rule) than the one whose setter the tester assumed was sanitising the value.
   - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://www.php.net/manual/en/function.header.php>
-- Reject a crlf finding until it is distinguished from the adjacent behaviour this class also covers. "When the client browser followed the redirect, it would trigger this attack by sending a request to the attacker hostname, along with a Referrer header indicating which URL was originally visited, making it possible to load a malicious..." and "A CRLF finding is validated by showing that a line terminator survives into the emitted response, and that the response's body framing (identity, chunked, gzip) does not neutralise the injected boundary." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+- Reject a crlf finding until it is distinguished from the adjacent behaviour this class also covers. "When the client browser followed the redirect, it would trigger this attack by sending a request to the attacker hostname, along with a Referrer header indicating which URL was originally visited, making it possible to load a malicious..." and "A CRLF finding is validated by showing that a line terminator survives into the emitted response, and that the response's body framing (identity, chunked, gzip) does not neutralise the injected boundary." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A CRLF finding is validated by showing that a line terminator survives" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://github.blog/engineering/platform-security/githubs-post-csp-journey/>
-- Seeing a %0d%0a payload echoed back in an HTML error page or response body is not CRLF injection: the flaw requires the injected CR and LF to become additional header field lines in the response, which the server's HTTP serializer, not the template engine, controls.  _(merged 1 duplicate row(s))_
+- Seeing a %0d%0a payload echoed back in an HTML error page or response body is not CRLF injection: the flaw requires the injected CR and LF to become additional header field lines in the response, which the server's HTTP serializer, not the template engine, controls.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** The rule is wrong when the reflected value is later re-emitted through a header-emitting API — for example the payload is stored and replayed by a Location or Set-Cookie header, or a downstream proxy/CDN re-serializes the stored value into a response header — in which case the body reflection is the first observable step of real header injection.
   - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://nodejs.org/api/http.html>
-- This LOOKS like CRLF injection (a %0d%0a payload comes back verbatim in the response) but is actually inert text in an HTML body, separated by the bytes landing after the header/body boundary rather than inside a header value.  _(merged 1 duplicate row(s))_
+- This LOOKS like CRLF injection (a %0d%0a payload comes back verbatim in the response) but is actually inert text in an HTML body, separated by the bytes landing after the header/body boundary rather than inside a header value.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Disproof is positional and byte-exact: the injected string occurs only after the single blank line that terminates the header block, the response has exactly one header block, no `Set-Cookie` (or other injected header) appears in the header block, and a cookie jar from a real client run shows no new cookie. If all four hold, the payload was reflected as body text and this is not CRLF injection.
   - Sources: <https://security.googleblog.com/2011/05/website-security-for-webmasters.html> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
 
 ## Evidence requirements
 
-- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: A CRLF finding is validated by showing that a line terminator survives into the emitted response, and that the response's body framing (identity, chunked, gzip) does not neutralise the injected boundary.  _(merged 1 duplicate row(s))_
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: A CRLF finding is validated by showing that a line terminator survives into the emitted response, and that the response's body framing (identity, chunked, gzip) does not neutralise the injected boundary.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (crlf.fp_rule.auto.derived) states the full boundary.
   - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://github.blog/engineering/platform-security/githubs-post-csp-journey/>
-- A convincing observation for this class is: The separating observation is WHERE in the response those bytes are.  _(merged 1 duplicate row(s))_
+- A convincing observation for this class is: The separating observation is WHERE in the response those bytes are.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (crlf.fp.percent-encoded-crlf-reflected-in-body) states the full boundary.
   - Sources: <https://security.googleblog.com/2011/05/website-security-for-webmasters.html> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
-- The convincing CRLF evidence is a stored value containing a literal carriage-return/line-feed pair that reappears in a replayed header line, which distinguishes a genuine finding from the far more common case of a header value containing only percent-encoded %0d%0a that the server never decoded.  _(merged 1 duplicate row(s))_
+- The convincing CRLF evidence is a stored value containing a literal carriage-return/line-feed pair that reappears in a replayed header line, which distinguishes a genuine finding from the far more common case of a header value containing only percent-encoded %0d%0a that the server never decoded.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** The claim is false when the application performs a single decode of the stored value immediately before header construction — then a percent-encoded payload in the submitted input still produces literal CRLF on the wire, and the encoded form alone is sufficient evidence provided the decode step is shown.
   - Sources: <https://nodejs.org/api/http.html> · <https://www.php.net/manual/en/function.header.php>
 
```

## 2026-11-02 23:13 — 11 diff lines
- items: 23 (supported 10), FP rules 0, chains 1, state researching
- still missing: fp_rules

```diff
--- crlf@current
+++ crlf@new
@@ -127,7 +127,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/web/crlf/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id crlf`
+Full class document: `skills/web/crlf/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id crlf`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 23 (supported 10), FP rules 0, chains 1, state researching
- still missing: fp_rules

```diff
--- crlf@current
+++ crlf@new
@@ -5,7 +5,8 @@
 
 # CRLF / Header Injection — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 00:46 — 33 diff lines
- items: 23 (supported 10), FP rules 4, chains 1, state mature

```diff
--- crlf@current
+++ crlf@new
@@ -11,13 +11,28 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 93 · OWASP A03:2021
-> evidence: 23 items, 10 supported, 0 FP rules, 1 chains
-> maturity: **researching** — missing: fp_rules
+> evidence: 23 items, 10 supported, 4 FP rules, 1 chains
+> maturity: **mature**
 
 User input reaches a header or line boundary the protocol treats as a delimiter.
 
 **Also called:** crlf injection, header injection, response splitting
 
+
+## Rejected before you report
+
+- **A %0d%0a sequence in a reflected value proves CRLF injection**
+  - Killed by: the response headers were identical and contained no injected header, so the sequence was treated as data and never split into a new header line
+  - Rule: an encoded newline in a reflected value is not CRLF injection; require a new header line in the raw response that the plain control does not produce
+- **A 400 on a newline-bearing input proves the application splits headers**
+  - Killed by: the well-formed input also returned 400 from input validation and neither response contained a split header, so the 400 was validation not header parsing
+  - Rule: a 400 from validation is not header splitting; require an injected header line in the response, not merely a rejection of unusual input
+- **A Set-Cookie value containing a newline proves response splitting**
+  - Killed by: both responses carried a single well-formed Set-Cookie header and the newline-bearing value was rejected or encoded, so no second header was created
+  - Rule: a cookie value with a newline is not response splitting until a second, attacker-chosen header appears in the raw response; compare the full header block
+- **Duplicated response headers prove a CRLF injection succeeded**
+  - Killed by: the duplicate header appeared in both responses with the same framework-generated value, so it came from the application and not from the payload
+  - Rule: duplicate headers alone are not injection; require the attacker-chosen header name or value, which the benign control must not produce, before reporting CRLF
 
 
 ## Hunt procedure
```

## 2026-11-04 03:20 — 59 diff lines
- items: 23 (supported 11), FP rules 4, chains 1, state mature

```diff
--- crlf@current
+++ crlf@new
@@ -11,13 +11,55 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 93 · OWASP A03:2021
-> evidence: 23 items, 10 supported, 4 FP rules, 1 chains
+> evidence: 23 items, 11 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 User input reaches a header or line boundary the protocol treats as a delimiter.
 
 **Also called:** crlf injection, header injection, response splitting
 
+
+## Prerequisites (do not start without these)
+
+- CRLF/response-splitting requires an untrusted value to reach a response header value or a response body position where the HTTP serializer emits a line terminator.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If code review plus observation shows every attacker-influenced value is either (a) never written to a response header, or (b) passed through a CRLF-stripping encoder before the serializer runs, then no attacker byte can reach a line-terminator position and the claim is false. Concretely: a payload of `%0d%0aX-Injected:%20yes` sent to every such parameter returns a response with no `X-Injected` header and no second header block, on every parameter tested.
+  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://github.blog/security/web-application-security/encoding-escaping-untrusted-data-prevent-injection-attacks/>
+
+## Recon signals (where to look)
+
+- The signal for CRLF is a differential: a raw CR/LF and its percent-encoded %0d%0a form produce different header structure, and only one of them is rejected.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If raw CRLF, %0d%0a, %0a and %0d all produce byte-identical header structure and identical body framing on every response, there is no differential and therefore no signal. One clean way to disprove: a single request with `%0d%0aX-Injected: yes` returns exactly one header block, no `X-Injected`, and the same body as the control request with `x` in that position.
+  - Sources: <https://security.googleblog.com/2011/05/website-security-for-webmasters.html> · <https://github.blog/security/web-application-security/encoding-escaping-untrusted-data-prevent-injection-attacks/>
+
+## Techniques (what to change)
+
+- Response splitting succeeds when attacker bytes are emitted as a new header line inside a response whose Content-Type and framing still let a second header block or injected header be honoured.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the raw response contains exactly one header block, ends at a single blank line, contains no injected header, and has a body identical to the control request's body, response splitting did not occur. Repeat for the raw-CRLF, %0d%0a, chunked and gzip variants; if all four come back structurally identical with no injected header, the claim is false for that endpoint.
+  - Sources: <https://github.blog/engineering/platform-security/githubs-post-csp-journey/> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
+- Seeing a %0d%0a payload echoed back in an HTML error page or response body is not CRLF injection: the flaw requires the injected CR and LF to become additional header field lines in the response, which the server's HTTP serializer, not the template engine, controls.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Disproof is positional and byte-exact: the injected string occurs only after the single blank line that terminates the header block, the response has exactly one header block, no Set-Cookie (or other injected header) appears in the header block, and a cookie jar from a real client run shows no new cookie. If all four hold, the payload was reflected as body text and this is not CRLF injection.
+  - Sources: <https://security.googleblog.com/2011/05/website-security-for-webmasters.html> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
+- When the client browser followed the redirect, it would trigger this attack by sending a request to the attacker hostname, along with a Referrer header indicating which URL was originally visited, making it possible to load a malicious asset and observe what traffic a visitor was trying to access.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“When the client browser followed the redirect, it would trigger this attack by s”) does not occur under a test that isolates that control.
+  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.php.net/manual/en/function.header.php>
+
+## Tests
+
+- To decide this case, observe: Mechanism: Seeing a %0d%0a payload echoed back in an HTML error page or response body is not CRLF injection: the flaw requires the injected CR and LF to become additional header field lines in the response, which the server's HTTP serializer, not the template engine, controls.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (crlf.fp_rule.crlf_payload_reflected_in_a_body_or_error_page_is_not_header_injection) states the full boundary.
+  - Sources: <https://cwe.mitre.org/data/definitions/93.html> · <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://nodejs.org/api/http.html>
+
+## Validation bar (how to prove it)
+
+- A CRLF finding is validated by showing that a line terminator survives into the emitted response, and that the response's body framing (identity, chunked, gzip) does not neutralise the injected boundary.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Disproof is a raw response in which the line terminator never appears: one header block, one blank line, no injected header, and a body whose decoded content equals the control response's decoded body. If that holds across identity, gzip and chunked framings for both the literal-CRLF and %0d%0a payloads, the CRLF did not survive and the finding is not validated.
+  - Sources: <https://github.blog/security/web-application-security/encoding-escaping-untrusted-data-prevent-injection-attacks/> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
+
+## Chaining opportunities
+
+- A CRLF defect in a response emitted onto a REUSED connection chains into injecting headers and a URL into a SUBSEQUENT, unrelated request, so the victim of the injected header is not the attacker.  _(merged 2 duplicate row(s))_
+  - **Disproof:** Disproof is any one of: the connection is not reused (each response carries `Connection: close`, so there is no second request to poison); the injected header does not appear on the subsequent request as observed at the origin; or the framing mismatch is corrected before the response is emitted, so request 2 is parsed cleanly. A pipelined two-request test in which request 2 arrives at the origin with only its own headers and its own URL disproves the chain.
+  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
 
 ## Rejected before you report
 
```

## 2026-11-04 03:55 — 52 diff lines
- items: 30 (supported 18), FP rules 4, chains 1, state mature

```diff
--- crlf@current
+++ crlf@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 93 · OWASP A03:2021
-> evidence: 23 items, 11 supported, 4 FP rules, 1 chains
+> evidence: 30 items, 18 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 User input reaches a header or line boundary the protocol treats as a delimiter.
@@ -45,6 +45,12 @@
 
 ## Tests
 
+- CRLF injection through Set-Cookie is proved when a %0d%0a payload in the cookie-name parameter produces an extra attacker-chosen header line in the response Set-Cookie block.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the probe response Set-Cookie header contains the payload only as encoded text with no injected Expires or Content-Type line, and the differential between raw and encoded payloads is absent: the cookie value is reflected, not split.
+  - Sources: <https://portswigger.net/research/crlf-powered-desync-attacks> · <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/07-Injection/15-HTTP_Response_Splitting/>
+- CRLF response splitting is proved by a test request that reflects %0d%0a into the Location response header and yields two distinct HTTP responses parsed by the client or cache.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the probe request raw response shows the injected bytes only inside the Location value with no additional header line, or when the response is byte-identical to the benign baseline except for the reflected value: no second header and no split response means no CRLF injection on that endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/93.html> · <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/07-Injection/15-HTTP_Response_Splitting/>
 - To decide this case, observe: Mechanism: Seeing a %0d%0a payload echoed back in an HTML error page or response body is not CRLF injection: the flaw requires the injected CR and LF to become additional header field lines in the response, which the server's HTTP serializer, not the template engine, controls.  _(merged 1 duplicate row(s))_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (crlf.fp_rule.crlf_payload_reflected_in_a_body_or_error_page_is_not_header_injection) states the full boundary.
   - Sources: <https://cwe.mitre.org/data/definitions/93.html> · <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://nodejs.org/api/http.html>
@@ -54,6 +60,27 @@
 - A CRLF finding is validated by showing that a line terminator survives into the emitted response, and that the response's body framing (identity, chunked, gzip) does not neutralise the injected boundary.  _(merged 1 duplicate row(s))_
   - **Disproof:** Disproof is a raw response in which the line terminator never appears: one header block, one blank line, no injected header, and a body whose decoded content equals the control response's decoded body. If that holds across identity, gzip and chunked framings for both the literal-CRLF and %0d%0a payloads, the CRLF did not survive and the finding is not validated.
   - Sources: <https://github.blog/security/web-application-security/encoding-escaping-untrusted-data-prevent-injection-attacks/> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
+- A CRLF validation is confirmed only when the raw response contains a second header field line whose name and value are attacker-chosen and absent from the baseline response.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when two independent probes produce no attacker-named header field in the raw response, or the only new field is a server-fixed header identical across baseline and probe: without a controllable second header line the response was reflected, not split.
+  - Sources: <https://cwe.mitre.org/data/definitions/93.html> · <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/07-Injection/15-HTTP_Response_Splitting/>
+- CRLF response splitting validates as cache poisoning only when an intermediary cache stores the split response as two responses and serves attacker bytes to a later request.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the follow-up cached response matches the origin baseline with no injected bytes, or the split exists only on the origin and the cache stores a single normalized response: no downstream interpretation means no cache-poisoning validation.
+  - Sources: <https://portswigger.net/research/crlf-powered-desync-attacks> · <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/07-Injection/15-HTTP_Response_Splitting/>
+
+## Variants
+
+- The HTTP/2 downgrade CRLF variant splits a request when a front end rewrites binary HTTP/2 headers containing %0d%0a into HTTP/1 text, turning an in-value sequence into a header delimiter.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the back-end request log shows the injected sequence still inside a single header value with no separate Transfer-Encoding field, or the front end rejects the embedded sequence before translation: no downgrade delimiter means no variant split.
+  - Sources: <https://portswigger.net/research/crlf-powered-desync-attacks> · <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/07-Injection/15-HTTP_Response_Splitting/>
+
+## Defence bypasses
+
+- A server that treats a lone line feed as a header terminator lets a single-%0a payload split the response even when filtering requires a full CRLF pair.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the %0a-only probe yields the same single header block as the benign baseline while the full %0d%0a pair splits: the parser requires the pair, so the lone-newline bypass does not apply to this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/93.html> · <https://portswigger.net/research/crlf-powered-desync-attacks>
+- Filtering literal CRLF characters but allowing alternative encodings is a bypass because an encoded %0d%0a payload still becomes a carriage return and line feed delimiter after downstream decoding.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when every encoding variant returns a single response header block identical to the baseline with the payload left encoded: if the downstream never decodes to a delimiter, the filter is effective for that endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/93.html> · <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/07-Injection/15-HTTP_Response_Splitting/>
 
 ## Chaining opportunities
 
```

## 2026-11-04 16:26 — 11 diff lines
- items: 33 (supported 18), FP rules 4, chains 1, state mature

```diff
--- crlf@current
+++ crlf@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 93 · OWASP A03:2021
-> evidence: 30 items, 18 supported, 4 FP rules, 1 chains
+> evidence: 33 items, 18 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 User input reaches a header or line boundary the protocol treats as a delimiter.
```

## 2026-11-05 00:27 — 21 diff lines
- items: 33 (supported 19), FP rules 4, chains 1, state mature

```diff
--- crlf@current
+++ crlf@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 93 · OWASP A03:2021
-> evidence: 33 items, 18 supported, 4 FP rules, 1 chains
+> evidence: 33 items, 19 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 User input reaches a header or line boundary the protocol treats as a delimiter.
@@ -33,6 +33,9 @@
 
 ## Techniques (what to change)
 
+- .NET `HttpHeaders.TryAddWithoutValidation` validates header *names* but not *values*. RestSharp (`AddHeader`/`AddOrUpdateHeader`/`AddDefaultHeader`) and Refit (`[Header]`/`[Authorize]`) passed attacker-controlled values through it, so `\r\n` in a value appended arbitrary headers or created a second HTTP/1.1 request (PoC captured in Apache logs as `/secret` hits). Microsoft docs warn to reject `\r`, `\n`, `\0`. Library-level CRLF is not in DIGEST (which is app-level response splitting).  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** Pass a value containing `%0d%0aX-Injected: yes` through the patched library method. If the resulting request has no injected header/second request (single header block, value encoded/rejected), the CRLF does not reproduce on the patched version.
+  - Sources: <https://github.blog/security/web-application-security/encoding-escaping-untrusted-data-prevent-injection-attacks/> · <https://mallory.ai/stories/01a01792-2c5a-77c0-9dd0-a3c8784816c6>
 - Response splitting succeeds when attacker bytes are emitted as a new header line inside a response whose Content-Type and framing still let a second header block or injected header be honoured.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the raw response contains exactly one header block, ends at a single blank line, contains no injected header, and has a body identical to the control request's body, response splitting did not occur. Repeat for the raw-CRLF, %0d%0a, chunked and gzip variants; if all four come back structurally identical with no injected header, the claim is false for that endpoint.
   - Sources: <https://github.blog/engineering/platform-security/githubs-post-csp-journey/> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
```

## 2026-11-05 02:06 — 30 diff lines
- items: 31 (supported 15), FP rules 4, chains 1, state mature

```diff
--- crlf@current
+++ crlf@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 93 · OWASP A03:2021
-> evidence: 33 items, 19 supported, 4 FP rules, 1 chains
+> evidence: 31 items, 15 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 User input reaches a header or line boundary the protocol treats as a delimiter.
@@ -39,9 +39,6 @@
 - Response splitting succeeds when attacker bytes are emitted as a new header line inside a response whose Content-Type and framing still let a second header block or injected header be honoured.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the raw response contains exactly one header block, ends at a single blank line, contains no injected header, and has a body identical to the control request's body, response splitting did not occur. Repeat for the raw-CRLF, %0d%0a, chunked and gzip variants; if all four come back structurally identical with no injected header, the claim is false for that endpoint.
   - Sources: <https://github.blog/engineering/platform-security/githubs-post-csp-journey/> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
-- Seeing a %0d%0a payload echoed back in an HTML error page or response body is not CRLF injection: the flaw requires the injected CR and LF to become additional header field lines in the response, which the server's HTTP serializer, not the template engine, controls.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Disproof is positional and byte-exact: the injected string occurs only after the single blank line that terminates the header block, the response has exactly one header block, no Set-Cookie (or other injected header) appears in the header block, and a cookie jar from a real client run shows no new cookie. If all four hold, the payload was reflected as body text and this is not CRLF injection.
-  - Sources: <https://security.googleblog.com/2011/05/website-security-for-webmasters.html> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
 - When the client browser followed the redirect, it would trigger this attack by sending a request to the attacker hostname, along with a Referrer header indicating which URL was originally visited, making it possible to load a malicious asset and observe what traffic a visitor was trying to access.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“When the client browser followed the redirect, it would trigger this attack by s”) does not occur under a test that isolates that control.
   - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.php.net/manual/en/function.header.php>
@@ -87,7 +84,7 @@
 
 ## Chaining opportunities
 
-- A CRLF defect in a response emitted onto a REUSED connection chains into injecting headers and a URL into a SUBSEQUENT, unrelated request, so the victim of the injected header is not the attacker.  _(merged 2 duplicate row(s))_
+- A CRLF defect in a response emitted onto a REUSED connection chains into injecting headers and a URL into a SUBSEQUENT, unrelated request, so the victim of the injected header is not the attacker.  _(merged 1 duplicate row(s))_
   - **Disproof:** Disproof is any one of: the connection is not reused (each response carries `Connection: close`, so there is no second request to poison); the injected header does not appear on the subsequent request as observed at the origin; or the framing mismatch is corrected before the response is emitted, so request 2 is parsed cleanly. A pipelined two-request test in which request 2 arrives at the origin with only its own headers and its own URL disproves the chain.
   - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
 
```

## 2026-11-05 03:51 — 27 diff lines
- items: 31 (supported 17), FP rules 4, chains 1, state mature

```diff
--- crlf@current
+++ crlf@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 93 · OWASP A03:2021
-> evidence: 31 items, 15 supported, 4 FP rules, 1 chains
+> evidence: 31 items, 17 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 User input reaches a header or line boundary the protocol treats as a delimiter.
@@ -78,9 +78,15 @@
 - A server that treats a lone line feed as a header terminator lets a single-%0a payload split the response even when filtering requires a full CRLF pair.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the %0a-only probe yields the same single header block as the benign baseline while the full %0d%0a pair splits: the parser requires the pair, so the lone-newline bypass does not apply to this endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/93.html> · <https://portswigger.net/research/crlf-powered-desync-attacks>
+- A validator that rejects literal CR/LF but anchors with ^...$ without DOTALL still passes a percent-encoded %0d%0a payload that a downstream decoder turns back into a real line terminator.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Disproof is a uniform rejection: literal CRLF, %0d%0a, %0a, %0d and %250d%250a all produce the same control response - one header block, no injected header, unchanged body. If the endpoint normalizes or rejects after decoding rather than only before, the bypass is closed and this claim is false. Equivalently, if the injected header only appears in a downstream component the attacker cannot reach, the practical bypass does not exist.
+  - Sources: <https://security.googleblog.com/2011/05/website-security-for-webmasters.html> · <https://github.blog/security/web-application-security/encoding-escaping-untrusted-data-prevent-injection-attacks/>
 - Filtering literal CRLF characters but allowing alternative encodings is a bypass because an encoded %0d%0a payload still becomes a carriage return and line feed delimiter after downstream decoding.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when every encoding variant returns a single response header block identical to the baseline with the payload left encoded: if the downstream never decodes to a delimiter, the filter is effective for that endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/93.html> · <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/07-Injection/15-HTTP_Response_Splitting/>
+- Modern language-level header setters defeat naive CRLF payloads without any application sanitiser, because a value containing CR or LF raises a TypeError instead of being serialised, so a payload that is not percent-decoded twice and not split-and-rejoined before reaching the setter cannot inject a header.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The rule is wrong when the value is passed through a path that bypasses the guarded setter — a raw write to the socket, a C library or framework API that takes a pre-built header block, a template or config file that emits headers, or a reverse proxy that re-serialises a stored value — because those paths re-introduce the injection the TypeError was meant to prevent.
+  - Sources: <https://nodejs.org/api/http.html> · <https://www.php.net/manual/en/function.header.php>
 
 ## Chaining opportunities
 
```

## 2026-11-05 14:14 — 77 diff lines
- items: 31 (supported 29), FP rules 8, chains 1, state mature

```diff
--- crlf@current
+++ crlf@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 93 · OWASP A03:2021
-> evidence: 31 items, 17 supported, 4 FP rules, 1 chains
+> evidence: 31 items, 29 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 User input reaches a header or line boundary the protocol treats as a delimiter.
@@ -36,6 +36,12 @@
 - .NET `HttpHeaders.TryAddWithoutValidation` validates header *names* but not *values*. RestSharp (`AddHeader`/`AddOrUpdateHeader`/`AddDefaultHeader`) and Refit (`[Header]`/`[Authorize]`) passed attacker-controlled values through it, so `\r\n` in a value appended arbitrary headers or created a second HTTP/1.1 request (PoC captured in Apache logs as `/secret` hits). Microsoft docs warn to reject `\r`, `\n`, `\0`. Library-level CRLF is not in DIGEST (which is app-level response splitting).  _(merged 1 duplicate row(s))_
   - **Disproof:** ** Pass a value containing `%0d%0aX-Injected: yes` through the patched library method. If the resulting request has no injected header/second request (single header block, value encoded/rejected), the CRLF does not reproduce on the patched version.
   - Sources: <https://github.blog/security/web-application-security/encoding-escaping-untrusted-data-prevent-injection-attacks/> · <https://mallory.ai/stories/01a01792-2c5a-77c0-9dd0-a3c8784816c6>
+- CRLF response splitting chained into a same-origin script load that itself performs a second split to emit truncated JavaScript, bypassing strict CSP via `Content-Length`/`Transfer-Encoding` manipulation ("nested response splitting"). This two-stage split→script→split CSP bypass is a 2025 research nomination, distinct from DIGEST's single-split and HTTP/2-downgrade variants.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** Attempt the nested chain: first split to load the same-origin script, second split to emit truncated JS. If CSP blocks the script (no execution, no callback) or CL/TE manipulation is normalised before emission, the nested bypass does not reproduce.
+  - Sources: <https://cwe.mitre.org/data/definitions/113.html> · <https://portswigger.net/research/crlf-powered-desync-attacks> · <https://portswigger.net/research/top-10-web-hacking-techniques-of-2025-nominations-open>
+- Pi-hole only interpreted `%0d%0a` as a line break when the request ended in `.lp`, then allowed arbitrary response-header injection (CSP/X-XSS-Protection removal, `Location` redirect, cache directives, `Content-Type` HTML/JS injection, `Set-Cookie` session fixation) and double-CRLF response splitting. Uvicorn (FastAPI default) similarly does not sanitize CRLF in response headers, enabling CSP bypass / cache poisoning / body injection. Extension/framework-gated CRLF conditions are absent from DIGEST.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** Send the `%0d%0a` payload with and without the `.lp` suffix (Pi-hole) / via the Uvicorn header path. If the raw response has exactly one header block and no injected `Set-Cookie`/`Content-Type`/`Location` in either case, CRLF does not reproduce.
+  - Sources: <https://cwe.mitre.org/data/definitions/113.html> · <https://github.com/ljagiello/ctf-skills/blob/2b396aa3a42aded0167ec3d32bb5d1a09fb01d0b/ctf-web/cves.md> · <https://github.com/pi-hole/web/security/advisories/GHSA-5v79-p56f-x7c4>
 - Response splitting succeeds when attacker bytes are emitted as a new header line inside a response whose Content-Type and framing still let a second header block or injected header be honoured.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the raw response contains exactly one header block, ends at a single blank line, contains no injected header, and has a body identical to the control request's body, response splitting did not occur. Repeat for the raw-CRLF, %0d%0a, chunked and gzip variants; if all four come back structurally identical with no injected header, the claim is false for that endpoint.
   - Sources: <https://github.blog/engineering/platform-security/githubs-post-csp-journey/> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
@@ -51,6 +57,12 @@
 - CRLF response splitting is proved by a test request that reflects %0d%0a into the Location response header and yields two distinct HTTP responses parsed by the client or cache.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the probe request raw response shows the injected bytes only inside the Location value with no additional header line, or when the response is byte-identical to the benign baseline except for the reflected value: no second header and no split response means no CRLF injection on that endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/93.html> · <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/07-Injection/15-HTTP_Response_Splitting/>
+- To decide this case, observe: Mechanism: A 3xx response whose Location value merely contains attacker-chosen text or an encoded newline is not CRLF injection: in several mainstream languages setting a Location header automatically produces the redirect status, so the status code is evidence of the redirect and not of an injected header line.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (crlf.fp_rule.a_redirect_status_without_an_extra_header_line_is_not_proof_of_injection) states the full boundary.
+  - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://www.php.net/manual/en/function.header.php>
+- To decide this case, observe: Mechanism: CRLF injection is proved only by the raw response containing a header block the attacker controls — an extra header line, a truncated earlier header, or a second response head after the injected blank line — visible in a byte-level or non-normalising client view, not by a 200 status with attacker text in it.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (crlf.validation.a_new_response_line_is_proved_by_a_second_header_pair_in_the_raw_response) states the full boundary.
+  - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://nodejs.org/api/http.html>
 - To decide this case, observe: Mechanism: Seeing a %0d%0a payload echoed back in an HTML error page or response body is not CRLF injection: the flaw requires the injected CR and LF to become additional header field lines in the response, which the server's HTTP serializer, not the template engine, controls.  _(merged 1 duplicate row(s))_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (crlf.fp_rule.crlf_payload_reflected_in_a_body_or_error_page_is_not_header_injection) states the full boundary.
   - Sources: <https://cwe.mitre.org/data/definitions/93.html> · <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://nodejs.org/api/http.html>
@@ -63,9 +75,39 @@
 - A CRLF validation is confirmed only when the raw response contains a second header field line whose name and value are attacker-chosen and absent from the baseline response.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when two independent probes produce no attacker-named header field in the raw response, or the only new field is a server-fixed header identical across baseline and probe: without a controllable second header line the response was reflected, not split.
   - Sources: <https://cwe.mitre.org/data/definitions/93.html> · <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/07-Injection/15-HTTP_Response_Splitting/>
+- CRLF injection is proved only by the raw response containing a header block the attacker controls — an extra header line, a truncated earlier header, or a second response head after the injected blank line — visible in a byte-level or non-normalising client view, not by a 200 status with attacker text in it.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The claim is false if the client used transparently normalises or de-duplicates repeated header fields (many HTTP libraries fold duplicates into a comma list), in which case the injection genuinely occurred but the evidence must come from a raw socket capture or a Wireshark/mitmproxy view rather than the library's parsed headers.
+  - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://nodejs.org/api/http.html>
 - CRLF response splitting validates as cache poisoning only when an intermediary cache stores the split response as two responses and serves attacker bytes to a later request.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the follow-up cached response matches the origin baseline with no injected bytes, or the split exists only on the origin and the cache stores a single normalized response: no downstream interpretation means no cache-poisoning validation.
   - Sources: <https://portswigger.net/research/crlf-powered-desync-attacks> · <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/07-Injection/15-HTTP_Response_Splitting/>
+
+## False-positive rules (when to reject it)
+
+- A 3xx response whose Location value merely contains attacker-chosen text or an encoded newline is not CRLF injection: in several mainstream languages setting a Location header automatically produces the redirect status, so the status code is evidence of the redirect and not of an injected header line.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The rule is wrong when the Location value reaches the wire with a real CR/LF pair split into an additional header line, or when the redirect is emitted by a different component (a proxy, a CDN edge function, a web-server rewrite rule) than the one whose setter the tester assumed was sanitising the value.
+  - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://www.php.net/manual/en/function.header.php>
+- Reject a crlf finding until it is distinguished from the adjacent behaviour this class also covers. "When the client browser followed the redirect, it would trigger this attack by sending a request to the attacker hostname, along with a Referrer header indicating which URL was originally visited, making it possible to load a malicious..." and "A CRLF finding is validated by showing that a line terminator survives into the emitted response, and that the response's body framing (identity, chunked, gzip) does not neutralise the injected boundary." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A CRLF finding is validated by showing that a line terminator survives" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://github.blog/engineering/platform-security/githubs-post-csp-journey/>
+- Seeing a %0d%0a payload echoed back in an HTML error page or response body is not CRLF injection: the flaw requires the injected CR and LF to become additional header field lines in the response, which the server's HTTP serializer, not the template engine, controls.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The rule is wrong when the reflected value is later re-emitted through a header-emitting API — for example the payload is stored and replayed by a Location or Set-Cookie header, or a downstream proxy/CDN re-serializes the stored value into a response header — in which case the body reflection is the first observable step of real header injection.
+  - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://nodejs.org/api/http.html>
+- This LOOKS like CRLF injection (a %0d%0a payload comes back verbatim in the response) but is actually inert text in an HTML body, separated by the bytes landing after the header/body boundary rather than inside a header value.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Disproof is positional and byte-exact: the injected string occurs only after the single blank line that terminates the header block, the response has exactly one header block, no `Set-Cookie` (or other injected header) appears in the header block, and a cookie jar from a real client run shows no new cookie. If all four hold, the payload was reflected as body text and this is not CRLF injection.
+  - Sources: <https://security.googleblog.com/2011/05/website-security-for-webmasters.html> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
+
+## Evidence requirements
+
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: A CRLF finding is validated by showing that a line terminator survives into the emitted response, and that the response's body framing (identity, chunked, gzip) does not neutralise the injected boundary.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (crlf.fp_rule.auto.derived) states the full boundary.
+  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://github.blog/engineering/platform-security/githubs-post-csp-journey/>
+- A convincing observation for this class is: The separating observation is WHERE in the response those bytes are.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (crlf.fp.percent-encoded-crlf-reflected-in-body) states the full boundary.
+  - Sources: <https://security.googleblog.com/2011/05/website-security-for-webmasters.html> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
+- The convincing CRLF evidence is a stored value containing a literal carriage-return/line-feed pair that reappears in a replayed header line, which distinguishes a genuine finding from the far more common case of a header value containing only percent-encoded %0d%0a that the server never decoded.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The claim is false when the application performs a single decode of the stored value immediately before header construction — then a percent-encoded payload in the submitted input still produces literal CRLF on the wire, and the encoded form alone is sufficient evidence provided the decode step is shown.
+  - Sources: <https://nodejs.org/api/http.html> · <https://www.php.net/manual/en/function.header.php>
 
 ## Variants
 
```

## 2026-11-05 15:22 — 11 diff lines
- items: 29 (supported 29), FP rules 8, chains 1, state mature

```diff
--- crlf@current
+++ crlf@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 93 · OWASP A03:2021
-> evidence: 31 items, 29 supported, 8 FP rules, 1 chains
+> evidence: 29 items, 29 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 User input reaches a header or line boundary the protocol treats as a delimiter.
```

## 2026-11-29 04:15 — 11 diff lines
- items: 29 (supported 29), FP rules 8, chains 1, state mature

```diff
--- crlf@current
+++ crlf@new
@@ -1,6 +1,8 @@
 ---
 name: crlf-hunting
 description: Use when hunting CRLF / Header Injection in a web target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
