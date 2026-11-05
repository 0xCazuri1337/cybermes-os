<!-- GENERATED from db/wks.db — do not edit -->
# CRLF / Header Injection

> surface: `web` · CWE: 93 · OWASP: A03:2021
> maturity: **mature** — 29 items, 29 supported, 8 FP rules, 1 chains

User input reaches a header or line boundary the protocol treats as a delimiter.

**Aliases:** crlf injection, header injection, response splitting

## Prerequisite

- **CRLF/response-splitting requires an untrusted value to reach a response header value or a response body position where the HTTP serializer emits a line terminator.**  
  `high_confidence` · score 0.984 · disproved by: If code review plus observation shows every attacker-influenced value is either (a) never written to a response header, or (b) passed through a CRLF-stripping encoder before the serializer runs, then no attacker byte can reach a line-terminator position and the claim is false. Concretely: a payload of `%0d%0aX-Injected:%20yes` sent to every such parameter returns a response with no `X-Injected` header and no second header block, on every parameter tested.
  sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://github.blog/security/web-application-security/encoding-escaping-untrusted-data-prevent-injection-attacks/>

## Signal

- **The signal for CRLF is a differential: a raw CR/LF and its percent-encoded %0d%0a form produce different header structure, and only one of them is rejected.**  
  `high_confidence` · score 0.954 · disproved by: If raw CRLF, %0d%0a, %0a and %0d all produce byte-identical header structure and identical body framing on every response, there is no differential and therefore no signal. One clean way to disprove: a single request with `%0d%0aX-Injected: yes` returns exactly one header block, no `X-Injected`, and the same body as the control request with `x` in that position.
  sources: <https://security.googleblog.com/2011/05/website-security-for-webmasters.html> · <https://github.blog/security/web-application-security/encoding-escaping-untrusted-data-prevent-injection-attacks/>

## Technique

- **Response splitting succeeds when attacker bytes are emitted as a new header line inside a response whose Content-Type and framing still let a second header block or injected header be honoured.**  
  `high_confidence` · score 0.929 · disproved by: If the raw response contains exactly one header block, ends at a single blank line, contains no injected header, and has a body identical to the control request's body, response splitting did not occur. Repeat for the raw-CRLF, %0d%0a, chunked and gzip variants; if all four come back structurally identical with no injected header, the claim is false for that endpoint.
  sources: <https://github.blog/engineering/platform-security/githubs-post-csp-journey/> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
- **When the client browser followed the redirect, it would trigger this attack by sending a request to the attacker hostname, along with a Referrer header indicating which URL was originally visited, making it possible to load a malicious asset and observe what traffic a visitor was trying to access.**  
  `high_confidence` · score 0.8845 · disproved by: Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“When the client browser followed the redirect, it would trigger this attack by s”) does not occur under a test that isolates that control.
  sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.php.net/manual/en/function.header.php>
- **Pi-hole only interpreted `%0d%0a` as a line break when the request ended in `.lp`, then allowed arbitrary response-header injection (CSP/X-XSS-Protection removal, `Location` redirect, cache directives, `Content-Type` HTML/JS injection, `Set-Cookie` session fixation) and double-CRLF response splitting. Uvicorn (FastAPI default) similarly does not sanitize CRLF in response headers, enabling CSP bypass / cache poisoning / body injection. Extension/framework-gated CRLF conditions are absent from DIGEST.**  
  `high_confidence` · score 0.861 · disproved by: ** Send the `%0d%0a` payload with and without the `.lp` suffix (Pi-hole) / via the Uvicorn header path. If the raw response has exactly one header block and no injected `Set-Cookie`/`Content-Type`/`Location` in either case, CRLF does not reproduce.
  sources: <https://cwe.mitre.org/data/definitions/113.html> · <https://github.com/ljagiello/ctf-skills/blob/2b396aa3a42aded0167ec3d32bb5d1a09fb01d0b/ctf-web/cves.md> · <https://github.com/pi-hole/web/security/advisories/GHSA-5v79-p56f-x7c4>
- **.NET `HttpHeaders.TryAddWithoutValidation` validates header *names* but not *values*. RestSharp (`AddHeader`/`AddOrUpdateHeader`/`AddDefaultHeader`) and Refit (`[Header]`/`[Authorize]`) passed attacker-controlled values through it, so `\r\n` in a value appended arbitrary headers or created a second HTTP/1.1 request (PoC captured in Apache logs as `/secret` hits). Microsoft docs warn to reject `\r`, `\n`, `\0`. Library-level CRLF is not in DIGEST (which is app-level response splitting).**  
  `high_confidence` · score 0.82 · disproved by: ** Pass a value containing `%0d%0aX-Injected: yes` through the patched library method. If the resulting request has no injected header/second request (single header block, value encoded/rejected), the CRLF does not reproduce on the patched version.
  sources: <https://github.blog/security/web-application-security/encoding-escaping-untrusted-data-prevent-injection-attacks/> · <https://mallory.ai/stories/01a01792-2c5a-77c0-9dd0-a3c8784816c6>
- **CRLF response splitting chained into a same-origin script load that itself performs a second split to emit truncated JavaScript, bypassing strict CSP via `Content-Length`/`Transfer-Encoding` manipulation ("nested response splitting"). This two-stage split→script→split CSP bypass is a 2025 research nomination, distinct from DIGEST's single-split and HTTP/2-downgrade variants.**  
  `high_confidence` · score 0.806 · disproved by: ** Attempt the nested chain: first split to load the same-origin script, second split to emit truncated JS. If CSP blocks the script (no execution, no callback) or CL/TE manipulation is normalised before emission, the nested bypass does not reproduce.
  sources: <https://cwe.mitre.org/data/definitions/113.html> · <https://portswigger.net/research/crlf-powered-desync-attacks> · <https://portswigger.net/research/top-10-web-hacking-techniques-of-2025-nominations-open>

## Test

- **To decide this case, observe: Mechanism: Seeing a %0d%0a payload echoed back in an HTML error page or response body is not CRLF injection: the flaw requires the injected CR and LF to become additional header field lines in the response, which the server's HTTP serializer, not the template engine, controls.**  
  `high_confidence` · score 0.964 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (crlf.fp_rule.crlf_payload_reflected_in_a_body_or_error_page_is_not_header_injection) states the full boundary.
  sources: <https://cwe.mitre.org/data/definitions/93.html> · <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://nodejs.org/api/http.html>
- **CRLF response splitting is proved by a test request that reflects %0d%0a into the Location response header and yields two distinct HTTP responses parsed by the client or cache.**  
  `high_confidence` · score 0.96 · disproved by: Refuted when the probe request raw response shows the injected bytes only inside the Location value with no additional header line, or when the response is byte-identical to the benign baseline except for the reflected value: no second header and no split response means no CRLF injection on that endpoint.
  sources: <https://cwe.mitre.org/data/definitions/93.html> · <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/07-Injection/15-HTTP_Response_Splitting/>
- **CRLF injection through Set-Cookie is proved when a %0d%0a payload in the cookie-name parameter produces an extra attacker-chosen header line in the response Set-Cookie block.**  
  `high_confidence` · score 0.954 · disproved by: Refuted when the probe response Set-Cookie header contains the payload only as encoded text with no injected Expires or Content-Type line, and the differential between raw and encoded payloads is absent: the cookie value is reflected, not split.
  sources: <https://portswigger.net/research/crlf-powered-desync-attacks> · <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/07-Injection/15-HTTP_Response_Splitting/>
- **To decide this case, observe: Mechanism: A 3xx response whose Location value merely contains attacker-chosen text or an encoded newline is not CRLF injection: in several mainstream languages setting a Location header automatically produces the redirect status, so the status code is evidence of the redirect and not of an injected header line.**  
  `high_confidence` · score 0.8655 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (crlf.fp_rule.a_redirect_status_without_an_extra_header_line_is_not_proof_of_injection) states the full boundary.
  sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://www.php.net/manual/en/function.header.php>
- **To decide this case, observe: Mechanism: CRLF injection is proved only by the raw response containing a header block the attacker controls — an extra header line, a truncated earlier header, or a second response head after the injected blank line — visible in a byte-level or non-normalising client view, not by a 200 status with attacker text in it.**  
  `high_confidence` · score 0.8655 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (crlf.validation.a_new_response_line_is_proved_by_a_second_header_pair_in_the_raw_response) states the full boundary.
  sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://nodejs.org/api/http.html>

## Validation

- **A CRLF validation is confirmed only when the raw response contains a second header field line whose name and value are attacker-chosen and absent from the baseline response.**  
  `high_confidence` · score 0.96 · disproved by: Refuted when two independent probes produce no attacker-named header field in the raw response, or the only new field is a server-fixed header identical across baseline and probe: without a controllable second header line the response was reflected, not split.
  sources: <https://cwe.mitre.org/data/definitions/93.html> · <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/07-Injection/15-HTTP_Response_Splitting/>
- **A CRLF finding is validated by showing that a line terminator survives into the emitted response, and that the response's body framing (identity, chunked, gzip) does not neutralise the injected boundary.**  
  `high_confidence` · score 0.929 · disproved by: Disproof is a raw response in which the line terminator never appears: one header block, one blank line, no injected header, and a body whose decoded content equals the control response's decoded body. If that holds across identity, gzip and chunked framings for both the literal-CRLF and %0d%0a payloads, the CRLF did not survive and the finding is not validated.
  sources: <https://github.blog/security/web-application-security/encoding-escaping-untrusted-data-prevent-injection-attacks/> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
- **CRLF response splitting validates as cache poisoning only when an intermediary cache stores the split response as two responses and serves attacker bytes to a later request.**  
  `high_confidence` · score 0.918 · disproved by: Refuted when the follow-up cached response matches the origin baseline with no injected bytes, or the split exists only on the origin and the cache stores a single normalized response: no downstream interpretation means no cache-poisoning validation.
  sources: <https://portswigger.net/research/crlf-powered-desync-attacks> · <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/07-Injection/15-HTTP_Response_Splitting/>
- **CRLF injection is proved only by the raw response containing a header block the attacker controls — an extra header line, a truncated earlier header, or a second response head after the injected blank line — visible in a byte-level or non-normalising client view, not by a 200 status with attacker text in it.**  
  `high_confidence` · score 0.8655 · disproved by: The claim is false if the client used transparently normalises or de-duplicates repeated header fields (many HTTP libraries fold duplicates into a comma list), in which case the injection genuinely occurred but the evidence must come from a raw socket capture or a Wireshark/mitmproxy view rather than the library's parsed headers.
  sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://nodejs.org/api/http.html>

## Fp Rule

- **This LOOKS like CRLF injection (a %0d%0a payload comes back verbatim in the response) but is actually inert text in an HTML body, separated by the bytes landing after the header/body boundary rather than inside a header value.**  
  `high_confidence` · score 0.9265 · disproved by: Disproof is positional and byte-exact: the injected string occurs only after the single blank line that terminates the header block, the response has exactly one header block, no `Set-Cookie` (or other injected header) appears in the header block, and a cookie jar from a real client run shows no new cookie. If all four hold, the payload was reflected as body text and this is not CRLF injection.
  sources: <https://security.googleblog.com/2011/05/website-security-for-webmasters.html> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
- **Reject a crlf finding until it is distinguished from the adjacent behaviour this class also covers. "When the client browser followed the redirect, it would trigger this attack by sending a request to the attacker hostname, along with a Referrer header indicating which URL was originally visited, making it possible to load a malicious..." and "A CRLF finding is validated by showing that a line terminator survives into the emitted response, and that the response's body framing (identity, chunked, gzip) does not neutralise the injected boundary." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**  
  `high_confidence` · score 0.9205 · disproved by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A CRLF finding is validated by showing that a line terminator survives" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
  sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://github.blog/engineering/platform-security/githubs-post-csp-journey/>
- **Seeing a %0d%0a payload echoed back in an HTML error page or response body is not CRLF injection: the flaw requires the injected CR and LF to become additional header field lines in the response, which the server's HTTP serializer, not the template engine, controls.**  
  `high_confidence` · score 0.893 · disproved by: The rule is wrong when the reflected value is later re-emitted through a header-emitting API — for example the payload is stored and replayed by a Location or Set-Cookie header, or a downstream proxy/CDN re-serializes the stored value into a response header — in which case the body reflection is the first observable step of real header injection.
  sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://nodejs.org/api/http.html>
- **A 3xx response whose Location value merely contains attacker-chosen text or an encoded newline is not CRLF injection: in several mainstream languages setting a Location header automatically produces the redirect status, so the status code is evidence of the redirect and not of an injected header line.**  
  `high_confidence` · score 0.8655 · disproved by: The rule is wrong when the Location value reaches the wire with a real CR/LF pair split into an additional header line, or when the redirect is emitted by a different component (a proxy, a CDN edge function, a web-server rewrite rule) than the one whose setter the tester assumed was sanitising the value.
  sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://www.php.net/manual/en/function.header.php>

## Evidence

- **The convincing CRLF evidence is a stored value containing a literal carriage-return/line-feed pair that reappears in a replayed header line, which distinguishes a genuine finding from the far more common case of a header value containing only percent-encoded %0d%0a that the server never decoded.**  
  `high_confidence` · score 0.893 · disproved by: The claim is false when the application performs a single decode of the stored value immediately before header construction — then a percent-encoded payload in the submitted input still produces literal CRLF on the wire, and the encoded form alone is sufficient evidence provided the decode step is shown.
  sources: <https://nodejs.org/api/http.html> · <https://www.php.net/manual/en/function.header.php>
- **A convincing observation for this class is: Adjacent behaviour that produces the same observable result: A CRLF finding is validated by showing that a line terminator survives into the emitted response, and that the response's body framing (identity, chunked, gzip) does not neutralise the injected boundary.**  
  `high_confidence` · score 0.8655 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (crlf.fp_rule.auto.derived) states the full boundary.
  sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://github.blog/engineering/platform-security/githubs-post-csp-journey/>
- **A convincing observation for this class is: The separating observation is WHERE in the response those bytes are.**  
  `high_confidence` · score 0.8355 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (crlf.fp.percent-encoded-crlf-reflected-in-body) states the full boundary.
  sources: <https://security.googleblog.com/2011/05/website-security-for-webmasters.html> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>

## Variant

- **The HTTP/2 downgrade CRLF variant splits a request when a front end rewrites binary HTTP/2 headers containing %0d%0a into HTTP/1 text, turning an in-value sequence into a header delimiter.**  
  `high_confidence` · score 0.918 · disproved by: Refuted when the back-end request log shows the injected sequence still inside a single header value with no separate Transfer-Encoding field, or the front end rejects the embedded sequence before translation: no downgrade delimiter means no variant split.
  sources: <https://portswigger.net/research/crlf-powered-desync-attacks> · <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/07-Injection/15-HTTP_Response_Splitting/>

## Bypass

- **Filtering literal CRLF characters but allowing alternative encodings is a bypass because an encoded %0d%0a payload still becomes a carriage return and line feed delimiter after downstream decoding.**  
  `high_confidence` · score 0.96 · disproved by: Refuted when every encoding variant returns a single response header block identical to the baseline with the payload left encoded: if the downstream never decodes to a delimiter, the filter is effective for that endpoint.
  sources: <https://cwe.mitre.org/data/definitions/93.html> · <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/07-Injection/15-HTTP_Response_Splitting/>
- **A validator that rejects literal CR/LF but anchors with ^...$ without DOTALL still passes a percent-encoded %0d%0a payload that a downstream decoder turns back into a real line terminator.**  
  `high_confidence` · score 0.954 · disproved by: Disproof is a uniform rejection: literal CRLF, %0d%0a, %0a, %0d and %250d%250a all produce the same control response - one header block, no injected header, unchanged body. If the endpoint normalizes or rejects after decoding rather than only before, the bypass is closed and this claim is false. Equivalently, if the injected header only appears in a downstream component the attacker cannot reach, the practical bypass does not exist.
  sources: <https://security.googleblog.com/2011/05/website-security-for-webmasters.html> · <https://github.blog/security/web-application-security/encoding-escaping-untrusted-data-prevent-injection-attacks/>
- **A server that treats a lone line feed as a header terminator lets a single-%0a payload split the response even when filtering requires a full CRLF pair.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when the %0a-only probe yields the same single header block as the benign baseline while the full %0d%0a pair splits: the parser requires the pair, so the lone-newline bypass does not apply to this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/93.html> · <https://portswigger.net/research/crlf-powered-desync-attacks>
- **Modern language-level header setters defeat naive CRLF payloads without any application sanitiser, because a value containing CR or LF raises a TypeError instead of being serialised, so a payload that is not percent-decoded twice and not split-and-rejoined before reaching the setter cannot inject a header.**  
  `high_confidence` · score 0.893 · disproved by: The rule is wrong when the value is passed through a path that bypasses the guarded setter — a raw write to the socket, a C library or framework API that takes a pre-built header block, a template or config file that emits headers, or a reverse proxy that re-serialises a stored value — because those paths re-introduce the injection the TypeError was meant to prevent.
  sources: <https://nodejs.org/api/http.html> · <https://www.php.net/manual/en/function.header.php>

## Chain Link

- **A CRLF defect in a response emitted onto a REUSED connection chains into injecting headers and a URL into a SUBSEQUENT, unrelated request, so the victim of the injected header is not the attacker.**  
  `high_confidence` · score 0.9565 · disproved by: Disproof is any one of: the connection is not reused (each response carries `Connection: close`, so there is no second request to poison); the injected header does not appear on the subsequent request as observed at the origin; or the framing mismatch is corrected before the response is emitted, so request 2 is parsed cleanly. A pipelined two-request test in which request 2 arrives at the origin with only its own headers and its own URL disproves the chain.
  sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>

## False-positive rules

- **Hypothesis:** A %0d%0a sequence in a reflected value proves CRLF injection
  - **Invalidated by:** the response headers were identical and contained no injected header, so the sequence was treated as data and never split into a new header line
  - **Rule:** an encoded newline in a reflected value is not CRLF injection; require a new header line in the raw response that the plain control does not produce

- **Hypothesis:** A 400 on a newline-bearing input proves the application splits headers
  - **Invalidated by:** the well-formed input also returned 400 from input validation and neither response contained a split header, so the 400 was validation not header parsing
  - **Rule:** a 400 from validation is not header splitting; require an injected header line in the response, not merely a rejection of unusual input

- **Hypothesis:** A Set-Cookie value containing a newline proves response splitting
  - **Invalidated by:** both responses carried a single well-formed Set-Cookie header and the newline-bearing value was rejected or encoded, so no second header was created
  - **Rule:** a cookie value with a newline is not response splitting until a second, attacker-chosen header appears in the raw response; compare the full header block

- **Hypothesis:** Duplicated response headers prove a CRLF injection succeeded
  - **Invalidated by:** the duplicate header appeared in both responses with the same framework-generated value, so it came from the application and not from the payload
  - **Rule:** duplicate headers alone are not injection; require the attacker-chosen header name or value, which the benign control must not produce, before reporting CRLF
