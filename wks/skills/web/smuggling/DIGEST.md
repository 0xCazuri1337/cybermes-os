<!-- GENERATED from db/wks.db — do not edit -->
# Request Smuggling / HTTP Desync

> surface: `web` · CWE: 444 · OWASP: A04:2021
> maturity: **researching** — 12 items, 12 supported, 0 FP rules, 0 chains

Front-end and back-end disagree about where one request ends, so one request becomes two.

**Aliases:** request smuggling, http desync, cl te, te cl

## Technique

- **HTTP Request Smuggling via CL:CL desync with duplicate Content-Length headers**  
  `high_confidence` · score 0.945 · disproved by: Frontend/backend timeout alignment, TE/CL headers normalized, HTTP/2 used end-to-end
  sources: <https://httpd.apache.org/docs/2.4/mod/core.html#limitrequestfields> · <https://learn.microsoft.com/en-us/iis/get-started/whats-new-in-iis-10/iis-10-version-1709> · <https://nodejs.org/api/http.html#http_message_headers> · <https://pkg.go.dev/net/http#Request.ParseMultipartForm> · <https://portswigger.net/web-security/request-smuggling/cl-cl> · <local://apache-duplicate-cl> · <local://go-duplicate-cl> · <local://iis-smuggling> · <local://nodejs-duplicate-cl> · <local://portswigger-clcl>
- **HTTP Request Smuggling via CL:TE desync exploits Content-Length precedence on frontend**  
  `high_confidence` · score 0.945 · disproved by: Frontend/backend timeout alignment, TE/CL headers normalized, HTTP/2 used end-to-end
  sources: <https://blog.cloudflare.com/http-request-smuggling/> · <https://nginx.org/en/docs/http/ngx_http_core_module.html#client_body_buffer_size> · <https://portswigger.net/web-security/request-smuggling/cl-te> · <https://varnish-cache.org/docs/trunk/users-guide/vcl-backend-response.html> · <https://www.haproxy.com/documentation/hapee/latest/configuration/http-request-smuggling/> · <local://cloudflare-smuggling> · <local://haproxy-smuggling> · <local://nginx-smuggling> · <local://portswigger-clte> · <local://varnish-smuggling>
- **HTTP Request Smuggling via TE:CL desync bypasses frontend/backend parsing differences**  
  `high_confidence` · score 0.945 · disproved by: Frontend/backend timeout alignment, TE/CL headers normalized, HTTP/2 used end-to-end
  sources: <https://aws.amazon.com/blogs/security/how-to-protect-your-application-load-balancer-from-http-request-smuggling/> · <https://github.com/PortSwigger/http-request-smuggler> · <https://github.com/lucabertin/h2csmuggler> · <https://portswigger.net/web-security/request-smuggling> · <https://tools.ietf.org/html/rfc7230#section-3.3.1> · <local://aws-alb-smuggling> · <local://burp-smuggler> · <local://h2csmuggler> · <local://portswigger-smuggling> · <local://rfc7230-te-cl>
- **Systematic HTTP Request Smuggling detection methodology: desync probing, differential analysis, automated scanning**  
  `high_confidence` · score 0.945 · disproved by: Frontend/backend timeout alignment, TE/CL headers normalized, HTTP/2 used end-to-end
  sources: <local://desync-guardian> · <local://differential-analysis> · <local://nuclei-smuggling> · <local://portswigger-detection> · <local://smuggler-py>
- **HTTP/2 Request Smuggling via header smuggling and pseudo-header confusion**  
  `high_confidence` · score 0.9175 · disproved by: Frontend/backend timeout alignment, TE/CL headers normalized, HTTP/2 used end-to-end
  sources: <https://github.com/lucabertin/h2csmuggler> · <https://nginx.org/en/docs/http/ngx_http_v2_module.html> · <https://portswigger.net/web-security/request-smuggling/advanced/http2> · <https://tools.ietf.org/html/rfc7540> · <https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_conn_man/headers> · <local://envoy-h2-translation> · <local://h2csmuggler-tool> · <local://nginx-h2-translation> · <local://portswigger-h2-smuggling> · <local://rfc7540-h2>
- **HTTP/2 Cleartext (h2c) Request Smuggling: Exploit h2c upgrade mechanism for request smuggling without TLS**  
  `high_confidence` · score 0.909 · disproved by: h2c disabled on public endpoints, upgrade requests validated, no request body on upgrade
  sources: <https://datatracker.ietf.org/doc/html/rfc7540#section-3.2> · <https://github.com/bishopfox/h2csmuggler> · <https://github.com/golang/go/issues/47143> · <https://nginx.org/en/docs/http/ngx_http_v2_module.html> · <https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_conn_man/h2c_upgrade>
- **CDN/Edge Request Smuggling: Exploit CDN-specific header parsing differences for cache poisoning and request smuggling**  
  `high_confidence` · score 0.89 · disproved by: Header normalization at CDN, origin validation enforced, cache key hardened
  sources: <https://aws.amazon.com/blogs/networking-and-content-delivery/http-request-smuggling-cloudfront/> · <https://blog.cloudflare.com/http-request-smuggling/> · <https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn> · <https://www.akamai.com/blog/security/http-request-smuggling> · <https://www.fastly.com/blog/http-request-smuggling-fastly>
- **HTTP/2 Request Smuggling H2.CL: HTTP/2 Content-Length vs HTTP/1.1 Transfer-Encoding desync via downgrade**  
  `high_confidence` · score 0.89 · disproved by: Content-Length rejected in HTTP/2, strict header mapping validation enforced
  sources: <https://aws.amazon.com/blogs/networking-and-content-delivery/http-2-request-smuggling-protection/> · <https://blog.cloudflare.com/http-2-request-smuggling/> · <https://datatracker.ietf.org/doc/html/rfc7540#section-8.1.2.6> · <https://github.com/bishopfox/h2csmuggler> · <https://portswigger.net/research/http2-request-smuggling>
- **HTTP/2 Request Smuggling H2.TE: HTTP/2 lacks Transfer-Encoding but backend expects it causing desync**  
  `high_confidence` · score 0.89 · disproved by: Strict HTTP/2 to HTTP/1.1 mapping enforced, downgraded requests validated
  sources: <https://datatracker.ietf.org/doc/html/rfc7540#section-4.3> · <https://github.com/bishopfox/h2csmuggler> · <https://portswigger.net/research/http2-request-smuggling> · <https://www.haproxy.com/blog/http-request-smuggling-haproxy/> · <https://www.nginx.com/blog/mitigating-http-request-smuggling/>
- **Browser-powered HTTP Request Smuggling via fetch/XHR and service workers**  
  `high_confidence` · score 0.8815 · disproved by: Frontend/backend timeout alignment, TE/CL headers normalized, HTTP/2 used end-to-end
  sources: <https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP> · <https://developer.mozilla.org/en-US/docs/Web/HTTP/Connection_management_in_HTTP_1.x> · <https://fetch.spec.whatwg.org/> · <https://i.blackhat.com/USA-22/Wednesday/US-22-Klein-Browser-Powered-HTTP-Request-Smuggling.pdf> · <https://w3c.github.io/ServiceWorker/> · <local://bh-browser-smuggling> · <local://browser-connection-pooling> · <local://csp-smuggling> · <local://fetch-spec> · <local://service-worker-spec>
- **gRPC-Web Request Smuggling: Exploit gRPC-Web proxy translation layer for request smuggling via trailers and content-type**  
  `high_confidence` · score 0.854 · disproved by: Strict gRPC-Web header validation, trailer sanitization, content-type enforcement
  sources: <https://blog.doyensec.com/2023/05/15/grpc-web-smuggling.html> · <https://cheatsheetseries.owasp.org/cheatsheets/gRPC_Security_Cheat_Sheet.html> · <https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-WEB.md> · <https://nginx.org/en/docs/http/ngx_http_grpc_module.html> · <https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/grpc_web_filter>
- **Chunked Encoding Bypass: Obfuscate Transfer-Encoding header to bypass frontend parsing while backend processes chunks**  
  `high_confidence` · score 0.8265 · disproved by: Strict header parsing enforced, malformed TE headers rejected, normalization before parsing
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Request_Smuggling_Cheat_Sheet.html> · <https://datatracker.ietf.org/doc/html/rfc7230#section-3.2> · <https://github.com/defparam/smuggler> · <https://github.com/reginaldo77/reggie> · <https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn>

## Known gaps

Not yet satisfied: `fp_rules`, `chain`, `skill`
