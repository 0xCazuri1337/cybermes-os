# Methodology — Request Smuggling / HTTP Desync

> Derived from 12 verified items. Regenerate with `python -m wks.methodgen --class smuggling --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** Front-end and back-end disagree about where one request ends, so one request becomes two.

**References.** CWE-444 · A04:2021

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**HTTP Request Smuggling via CL:CL desync with duplicate Content-Length headers**

CL:CL (Content-Length vs Content-Length) desync: (1) Attacker sends request with two Content-Length headers with different values, (2) Frontend uses first CL, backend uses last CL (or vice versa), (3) Request body length interpreted differently, allowing smuggling. Attack chain: (1) Identify stack where frontend and backend handle duplicate CL differently, (2) Craft request: Content-Length: X, Content-Length: Y, (3) Body length X for frontend, Y for backend, (4) Smuggled request in difference. Tools: smuggler.py, custom dual-CL payloads. Detection: Duplicate Content-Length in logs, backend parse errors, response anomalies. Mitigation: Reject requests with duplicate Content-Length, normalize to single value, strict HTTP parsing.

- *Disproof:* Frontend/backend timeout alignment, TE/CL headers normalized, HTTP/2 used end-to-end
- *Evidence:* high_confidence — [apache-duplicate-cl](local://apache-duplicate-cl); [go-duplicate-cl](local://go-duplicate-cl); [httpd.apache.org](https://httpd.apache.org/docs/2.4/mod/core.html#limitrequestfields)

**HTTP Request Smuggling via CL:TE desync exploits Content-Length precedence on frontend**

CL:TE (Content-Length vs Transfer-Encoding) desync: (1) Attacker sends request with Content-Length and Transfer-Encoding: chunked, (2) Frontend uses Content-Length (ignores TE), (3) Backend uses Transfer-Encoding: chunked (per RFC), (4) Frontend forwards partial request, backend parses chunked body, remaining bytes become next request. Attack chain: (1) Find backend that honors TE over CL (most modern servers), (2) Frontend that uses CL (some load balancers, CDNs), (3) Craft payload: Content-Length: X, Transfer-Encoding: chunked, body with chunked encoding + smuggled request, (4) Exploit: queue poisoning, cache poisoning, bypass security controls. Tools: smuggler.py, HTTP Request Smuggler, custom chunked payloads. Detection: Backend errors on chunked parsing, unexpected responses, queue anomalies. Mitigation: Same as TE:CL - reject dual headers, normalize parsing.

- *Disproof:* Frontend/backend timeout alignment, TE/CL headers normalized, HTTP/2 used end-to-end
- *Evidence:* high_confidence — [blog.cloudflare.com](https://blog.cloudflare.com/http-request-smuggling/); [cloudflare-smuggling](local://cloudflare-smuggling); [haproxy-smuggling](local://haproxy-smuggling)

**HTTP Request Smuggling via TE:CL desync bypasses frontend/backend parsing differences**

HTTP Request Smuggling exploits differences in how frontend (load balancer, reverse proxy, WAF) and backend servers parse HTTP requests. TE:CL (Transfer-Encoding: chunked vs Content-Length) desync: (1) Attacker sends request with both Transfer-Encoding: chunked and Content-Length headers, (2) Frontend parses per RFC 7230: TE takes precedence, uses chunked encoding, (3) Backend parses per legacy behavior: uses Content-Length, (4) Request body interpreted differently, allowing request smuggling. Attack chain: (1) Identify vulnerable stack (Apache, Nginx, IIS, HAProxy, AWS ALB, Cloudflare, Varnish), (2) Craft TE:CL payload with malicious request smuggled in body, (3) Exploit: cache poisoning, session hijacking, bypass auth, SSRF, credential theft. Tools: smuggler.py, HTTP Request Smuggler (Burp), custom scripts, h2csmuggler for HTTP/2. Detection: Response anomalies, timing differences, cache poisoning evidence, duplicate requests in logs. Mitigation: Normalize headers (reject both TE and CL), use HTTP/2 end-to-end, upgrade backend parsing, WAF rules for smuggling patterns, monitor for desync indicators.

- *Disproof:* Frontend/backend timeout alignment, TE/CL headers normalized, HTTP/2 used end-to-end
- *Evidence:* high_confidence — [aws-alb-smuggling](local://aws-alb-smuggling); [aws.amazon.com](https://aws.amazon.com/blogs/security/how-to-protect-your-application-load-balancer-from-http-request-smuggling/); [burp-smuggler](local://burp-smuggler)

**Systematic HTTP Request Smuggling detection methodology: desync probing, differential analysis, automated scanning**

Comprehensive smuggling detection methodology. Phase 1 - Desync Probing: (1) Send probe requests with TE:CL, CL:TE, CL:CL patterns, (2) Observe response timing, status codes, body differences, (3) Use differential analysis: same request to multiple endpoints, compare responses, (4) Identify desync type (TE:CL, CL:TE, CL:CL, HTTP/2). Phase 2 - Exploitation Validation: (5) Craft proof-of-concept: cache poisoning (poison /static/js/app.js), queue poisoning (poison admin panel), auth bypass (smuggle login), SSRF (smuggle internal request), (6) Measure impact: data access, privilege escalation, persistence. Phase 3 - Automated Scanning: (7) Burp Suite HTTP Request Smuggler extension, (8) smuggler.py for CLI scanning, (9) Custom nuclei templates for smuggling, (10) CI/CD integration for regression testing. Phase 4 - Defense Validation: (11) Test WAF rules, (12) Verify header normalization, (13) Confirm HTTP/2 end-to-end, (14) Monitor for desync indicators in logs. Tools: Burp Smuggler, smuggler.py, h2csmuggler, custom nuclei templates, differential response analysis scripts.

- *Disproof:* Frontend/backend timeout alignment, TE/CL headers normalized, HTTP/2 used end-to-end
- *Evidence:* high_confidence — [desync-guardian](local://desync-guardian); [differential-analysis](local://differential-analysis); [nuclei-smuggling](local://nuclei-smuggling)

**HTTP/2 Request Smuggling via header smuggling and pseudo-header confusion**

HTTP/2 Request Smuggling exploits HTTP/2 to HTTP/1.1 translation at frontend/backend boundary. Attack vectors: (1) Header smuggling: HTTP/2 allows headers forbidden in HTTP/1.1 (colon pseudo-headers, duplicate headers), (2) Pseudo-header confusion: :method, :path, :authority, :scheme translation differences, (3) Content-Length in HTTP/2 body vs headers, (4) Request splitting via HEADERS + CONTINUATION frames, (5) h2c (cleartext HTTP/2) smuggling: upgrade request smuggling. Tools: h2csmuggler, HTTP/2 Smuggler (Burp), custom HTTP/2 clients (h2load, nghttp2). Detection: HTTP/2 frame anomalies, translation errors, backend 400 responses, WAF bypass evidence. Mitigation: Strict HTTP/2 to HTTP/1.1 translation, validate pseudo-headers, reject ambiguous requests, use HTTP/2 end-to-end, normalize headers at translation layer.

- *Disproof:* Frontend/backend timeout alignment, TE/CL headers normalized, HTTP/2 used end-to-end
- *Evidence:* high_confidence — [envoy-h2-translation](local://envoy-h2-translation); [envoyproxy.io](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_conn_man/headers); [github.com](https://github.com/lucabertin/h2csmuggler)

**HTTP/2 Cleartext (h2c) Request Smuggling: Exploit h2c upgrade mechanism for request smuggling without TLS**

h2c smuggling chain: (1) Client sends HTTP/1.1 request with Upgrade: h2c header, (2) Server responds 101 Switching Protocols, upgrades to HTTP/2 cleartext, (3) Attacker sends smuggling payload in HTTP/1.1 before upgrade, (4) Server processes HTTP/1.1 request then upgrades, (5) Subsequent HTTP/2 frames may be interpreted as continuation of smuggled request, (6) Variants: Prior knowledge (direct HTTP/2), ALPN negotiation, (7) Tools: h2cSmuggler, custom h2c client, (8) Real-world: Internal services, APIs exposing h2c, (9) Prevention: Disable h2c on public endpoints, validate upgrade requests, no request body on upgrade.

- *Disproof:* h2c disabled on public endpoints, upgrade requests validated, no request body on upgrade
- *Evidence:* high_confidence — [datatracker.ietf.org](https://datatracker.ietf.org/doc/html/rfc7540#section-3.2); [envoyproxy.io](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_conn_man/h2c_upgrade); [github.com](https://github.com/bishopfox/h2csmuggler)

**CDN/Edge Request Smuggling: Exploit CDN-specific header parsing differences for cache poisoning and request smuggling**

CDN edge smuggling chain: (1) CDN (Cloudflare, Akamai, Fastly, CloudFront) sits between client and origin, (2) CDN parses headers differently than origin server, (3) Attacker crafts requests that CDN forwards but origin interprets differently, (4) Variants: Cloudflare CF-Connecting-IP, Fastly Fastly-Client-IP, Akamai True-Client-IP header injection, (5) Cache poisoning via smuggled requests with Host header manipulation, (6) Tools: Custom CDN testing, smuggler with CDN headers, (7) Real-world: Multiple CDN smuggling vulnerabilities disclosed, (8) Prevention: Header normalization at CDN, origin validation, cache key hardening.

- *Disproof:* Header normalization at CDN, origin validation enforced, cache key hardened
- *Evidence:* high_confidence — [akamai.com](https://www.akamai.com/blog/security/http-request-smuggling); [aws.amazon.com](https://aws.amazon.com/blogs/networking-and-content-delivery/http-request-smuggling-cloudfront/); [blog.cloudflare.com](https://blog.cloudflare.com/http-request-smuggling/)

**HTTP/2 Request Smuggling H2.CL: HTTP/2 Content-Length vs HTTP/1.1 Transfer-Encoding desync via downgrade**

H2.CL smuggling chain: (1) Client speaks HTTP/2 to frontend, frontend downgrades to HTTP/1.1 to backend, (2) HTTP/2 request includes Content-Length pseudo-header (:method, :path, :authority + content-length), (3) Frontend maps HTTP/2 pseudo-headers to HTTP/1.1 headers, (4) Backend sees Transfer-Encoding: chunked (added by frontend) but also Content-Length, (5) Frontend uses Content-Length for request length, backend uses chunked parsing, (6) Desync: backend parses chunks, leaves remainder for next request, (7) Attack: request smuggling via HTTP/2 to HTTP/1.1 downgrade, (8) Tools: h2csmuggler, custom HTTP/2 client, (9) Real-world: Cloudflare, AWS ALB, Nginx HTTP/2→HTTP/1.1, (10) Prevention: Reject Content-Length in HTTP/2, strict header mapping validation.

- *Disproof:* Content-Length rejected in HTTP/2, strict header mapping validation enforced
- *Evidence:* high_confidence — [aws.amazon.com](https://aws.amazon.com/blogs/networking-and-content-delivery/http-2-request-smuggling-protection/); [blog.cloudflare.com](https://blog.cloudflare.com/http-2-request-smuggling/); [datatracker.ietf.org](https://datatracker.ietf.org/doc/html/rfc7540#section-8.1.2.6)

**HTTP/2 Request Smuggling H2.TE: HTTP/2 lacks Transfer-Encoding but backend expects it causing desync**

H2.TE smuggling chain: (1) Client speaks HTTP/2 to frontend, frontend downgrades to HTTP/1.1 to backend, (2) HTTP/2 does not use Transfer-Encoding header (chunked encoding is implicit in DATA frames), (3) Frontend adds Transfer-Encoding: chunked when downgrading to HTTP/1.1, (4) Backend expects chunked encoding, parses accordingly, (5) Attacker crafts HTTP/2 request that maps to ambiguous HTTP/1.1, (6) Variants: HEADERS frame with malformed pseudo-headers, DATA frame manipulation, (7) Tools: h2csmuggler, custom HTTP/2 frame manipulation, (8) Real-world: Frontend adds TE, backend parses differently, (9) Prevention: Strict HTTP/2 to HTTP/1.1 mapping, validate downgraded requests.

- *Disproof:* Strict HTTP/2 to HTTP/1.1 mapping enforced, downgraded requests validated
- *Evidence:* high_confidence — [datatracker.ietf.org](https://datatracker.ietf.org/doc/html/rfc7540#section-4.3); [github.com](https://github.com/bishopfox/h2csmuggler); [haproxy.com](https://www.haproxy.com/blog/http-request-smuggling-haproxy/)

**Browser-powered HTTP Request Smuggling via fetch/XHR and service workers**

Browser-powered HTTP Request Smuggling uses browser HTTP stack quirks to smuggle requests. Attack chain: (1) Browser fetch/XHR has different header handling than backend, (2) Service workers can intercept/modify requests, (3) Browser connection pooling causes request queuing, (4) HTTP/2 multiplexing in browser vs HTTP/1.1 backend, (5) Cache poisoning via browser cache. Techniques: (1) Browser desync: fetch with Connection: close vs keep-alive, (2) Service worker request manipulation, (3) Browser cache poisoning via smuggled responses, (4) CORS misconfiguration enabling smuggling. Tools: Browser dev tools, custom service workers, fetch API. Detection: Browser console errors, network tab anomalies, cache poisoning evidence. Mitigation: Same server-side mitigations, plus CSP, secure service worker registration, cache control headers.

- *Disproof:* Frontend/backend timeout alignment, TE/CL headers normalized, HTTP/2 used end-to-end
- *Evidence:* high_confidence — [bh-browser-smuggling](local://bh-browser-smuggling); [browser-connection-pooling](local://browser-connection-pooling); [csp-smuggling](local://csp-smuggling)

**gRPC-Web Request Smuggling: Exploit gRPC-Web proxy translation layer for request smuggling via trailers and content-type**

gRPC-Web smuggling chain: (1) gRPC-Web client sends HTTP/1.1 or HTTP/2 with application/grpc-web content-type, (2) Proxy (Envoy, NGINX) translates to gRPC for backend, (3) Attacker manipulates gRPC-Web specific headers: grpc-timeout, grpc-encoding, trailers, (4) Proxy translation layer parses differently than gRPC backend, (5) Trailer smuggling: inject malicious trailers in HTTP/1.1 that proxy forwards, (6) Content-Type confusion: application/grpc-web vs application/grpc, (7) Tools: Custom gRPC-Web client, grpcurl with web mode, (8) Real-world: gRPC-Web proxies (Envoy, NGINX) translation bugs, (9) Prevention: Strict gRPC-Web header validation, trailer sanitization, content-type enforcement.

- *Disproof:* Strict gRPC-Web header validation, trailer sanitization, content-type enforcement
- *Evidence:* high_confidence — [blog.doyensec.com](https://blog.doyensec.com/2023/05/15/grpc-web-smuggling.html); [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/gRPC_Security_Cheat_Sheet.html); [envoyproxy.io](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/grpc_web_filter)

**Chunked Encoding Bypass: Obfuscate Transfer-Encoding header to bypass frontend parsing while backend processes chunks**

Chunked encoding bypass chain: (1) Frontend and backend both support Transfer-Encoding: chunked, (2) Attacker obfuscates TE header so frontend ignores it: Transfer-Encoding:\r\n chunked, Transfer-Encoding: chunked\n\t, Transfer-Encoding: chunked\x0b, (3) Frontend falls back to Content-Length, backend processes chunks, (4) Creates effective CL.TE desync, (5) Obfuscation variants: whitespace injection, case variation (transfer-encoding), duplicate headers, header folding, (6) Tools: smuggler with obfuscation modes, Reggie for header mutation, (7) Real-world: Different parsers handle whitespace differently, (8) Prevention: Strict header parsing, reject malformed TE headers, normalize before parsing.

- *Disproof:* Strict header parsing enforced, malformed TE headers rejected, normalization before parsing
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Request_Smuggling_Cheat_Sheet.html); [datatracker.ietf.org](https://datatracker.ietf.org/doc/html/rfc7230#section-3.2); [github.com](https://github.com/reginaldo77/reggie)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## False-positive rejection

_No verified fp_rule items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Reconnaissance signals, Validation, False-positive rejection, Known bypasses, Chaining, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
