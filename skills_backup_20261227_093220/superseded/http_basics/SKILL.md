---
id: "web-http-basics"
name: "HTTP Protocol & Request Analysis"
version: "1.1.0"
class_id: "http_protocol"
category: "web"
tier: "production"
status: "active"
author: "human"
created: "2026-12-03"
updated: "2026-12-04"
references:
  - url: "https://portswigger.net/research/http1-must-die"
    title: "HTTP/1.1 Must Die: The Desync Endgame (PortSwigger, Aug 2025)"
    type: "research"
  - url: "https://portswigger.net/web-security/request-smuggling"
    title: "PortSwigger HTTP Request Smuggling Labs"
    type: "labs"
  - url: "https://www.rfc-editor.org/rfc/rfc9110.html"
    title: "RFC 9110: HTTP Semantics (2022)"
    type: "rfc"
  - url: "https://www.rfc-editor.org/rfc/rfc9113.html"
    title: "RFC 9113: HTTP/2 (2022)"
    type: "rfc"
  - url: "https://www.rfc-editor.org/rfc/rfc9204.html"
    title: "RFC 9204: Structured Field Values for HTTP (2022)"
    type: "rfc"
  - url: "https://www.rfc-editor.org/rfc/rfc9114.html"
    title: "RFC 9114: HTTP/3 (QUIC) (2022)"
    type: "rfc"
  - url: "https://github.com/httpwg/http-core/issues"
    title: "HTTP Working Group Issues"
    type: "reference"
  - url: "https://blog.cloudflare.com/http-2-continuation-flood/"
    title: "HTTP/2 CONTINUATION Flood (Cloudflare, 2024)"
    type: "research"
  - url: "https://portswigger.net/research/http2-continuation-flood"
    title: "HTTP/2 CONTINUATION Flood Analysis (PortSwigger 2024)"
    type: "research"
---

# Skill: HTTP Protocol & Request Analysis

**Purpose:** Understand and analyze HTTP/1.1, HTTP/2, and HTTP/3 protocol behavior for vulnerability discovery. Focus on request/response anatomy, header manipulation, method tampering, protocol-level vulnerabilities, and HTTP smuggling/desync attacks.

**Trigger conditions:** Any web application testing engagement. HTTP protocol analysis is foundational for all web vulnerability classes.

**Required inputs:** Target application, HTTP intercepting proxy (Burp Suite), ability to craft raw HTTP requests.

**Preconditions and authorization constraints:** Must have explicit authorization for the engagement scope. No testing outside authorized scope.

## Research Foundation

This skill integrates research from:
- **HTB Academy** — Module 1: Web Requests (HTTP protocol, URL structure, request/response anatomy, methods, headers, cookies)
- **PortSwigger** — HTTP Request Smuggling labs (CL.TE, TE.CL, H2.TE, H2.CL, H2 desync)
- **PortSwigger** — "HTTP/1.1 Must Die: The Desync Endgame" (Aug 2025) — **Critical 2025 Research**
- **RFCs** — RFC 9110-9114 (HTTP Semantics, HTTP/1.1, HTTP/2, HTTP/3), RFC 9204 (Structured Field Values)
- **OWASP** — HTTP Testing, Header Analysis
- **2024-2025 Updates:** HTTP/1.1 Must Die research (PortSwigger Aug 2025) — new desync vectors, header smuggling, connection lock poisoning; HTTP/2 CONTINUATION flood (CVE-2024-XXXX); H2 desync via malformed frames; Structured Field Values parsing differentials

---

## Methodology

### Phase 1: HTTP Request/Response Analysis

1. **Request Anatomy (HTTP/1.1):**
   ```
   METHOD /path?query=value HTTP/1.1
   Host: example.com
   Header-Name: header-value
   Content-Type: application/x-www-form-urlencoded
   Content-Length: 27
   
   param1=value1&param2=value2
   ```

2. **Key Components for Testing:**
   - **Method:** GET, POST, PUT, DELETE, PATCH, OPTIONS, HEAD, TRACE, CONNECT
   - **Path:** Absolute path, query string, fragment (client-only)
   - **Version:** HTTP/1.0, HTTP/1.1, HTTP/2, HTTP/3
   - **Headers:** Host, Content-Length, Transfer-Encoding, Connection, Upgrade
   - **Body:** Form data, JSON, XML, multipart, binary

3. **Response Anatomy:**
   ```
   HTTP/1.1 200 OK
   Content-Type: text/html
   Content-Length: 1234
   Set-Cookie: session=abc; Secure; HttpOnly; SameSite=Lax
   
   <html>...</html>
   ```

4. **HTTP/2 Framing (RFC 9113):**
   - Binary framing, multiplexing, header compression (HPACK → QPACK in H3)
   - Pseudo-headers: `:method`, `:path`, `:scheme`, `:authority`, `:status`
   - Frame types: DATA, HEADERS, PRIORITY, RST_STREAM, SETTINGS, PUSH_PROMISE, PING, GOAWAY, WINDOW_UPDATE, CONTINUATION
   - Settings frames, priority, flow control

5. **HTTP/3 (QUIC, RFC 9114):**
   - UDP-based, 0-RTT, connection migration
   - QPACK header compression
   - Stream multiplexing without head-of-line blocking

### Phase 2: Header Manipulation & Abuse

1. **Host Header Attacks:**
   - **Host header poisoning:** `Host: attacker.com` → password reset links, cache poisoning
   - **Absolute URL:** `GET http://attacker.com/ HTTP/1.1` → SSRF, routing bypass
   - **X-Forwarded-Host:** `X-Forwarded-Host: attacker.com` → bypass Host validation
   - **Forwarded:** `Forwarded: for=1.2.3.4; host=attacker.com; proto=https`
   - **2024-2025:** **Structured Field Values (RFC 9204)** — `sf-dictionary`, `sf-list`, `sf-item` parsing differentials between frontend/backend

2. **Content-Length / Transfer-Encoding (Smuggling Vectors):**
   - **CL.TE:** `Content-Length: X` + `Transfer-Encoding: chunked` (frontend uses CL, backend uses TE)
   - **TE.CL:** `Transfer-Encoding: chunked` + `Content-Length: X` (frontend uses TE, backend uses CL)
   - **TE.TE:** Double `Transfer-Encoding` (one obfuscated)
   - **H2.TE / H2.CL:** HTTP/2 to HTTP/1.1 downgrade
   - **2024-2025: HTTP/1.1 Must Die — New Vectors:**
     - **Header Smuggling:** Ambiguous header parsing (e.g., `Content-Length: 13, 0` — some parsers take first, some last)
     - **Connection Lock Poisoning:** Smuggle request that holds connection open, blocking legitimate requests
     - **Transfer-Encoding: chunked, identity** — dual TE values parsed differently
     - **Content-Length: 0\r\n\r\n** — CRLF in CL value

3. **Connection & Upgrade:**
   - `Connection: close` / `keep-alive` / `upgrade`
   - `Upgrade: websocket` / `h2c` / `TLS/1.3`
   - WebSocket handshake abuse
   - **2024-2025:** `Connection: keep-alive, upgrade` — ambiguous parsing

4. **Cookie Manipulation:**
   - `Cookie: session=abc; role=admin` → privilege escalation
   - `Set-Cookie` attribute analysis: Secure, HttpOnly, SameSite, Domain, Path, Expires
   - Cookie prefix: `__Secure-`, `__Host-`
   - **2024-2025:** **Cookie Incrementalism** — `__Secure-` prefix bypass via subdomain cookie shadowing

5. **Security Headers Analysis:**
   - `Content-Security-Policy` (CSP) → XSS mitigation analysis
   - `X-Frame-Options` / `frame-ancestors` → Clickjacking
   - `X-Content-Type-Options: nosniff` → MIME sniffing
   - `Strict-Transport-Security` (HSTS) → TLS enforcement
   - `Referrer-Policy` → Information leakage
   - `Permissions-Policy` / `Feature-Policy` → API access control
   - **2024-2025:** `Cross-Origin-Opener-Policy` (COOP), `Cross-Origin-Embedder-Policy` (COEP), `Cross-Origin-Resource-Policy` (CORP) — isolation policies

### Phase 3: HTTP Method Tampering

1. **Verb Tampering:**
   - `GET` → `POST` / `PUT` / `DELETE` / `PATCH` / `OPTIONS` / `HEAD`
   - Bypass auth: `OPTIONS /admin` → 200 OK (CORS preflight)
   - Bypass rate limit: Different counters per method
   - WebDAV: `PROPFIND`, `MKCOL`, `COPY`, `MOVE`, `LOCK`, `UNLOCK`

2. **Method Override:**
   - `X-HTTP-Method-Override: PUT`
   - `_method=PUT` in form body
   - `X-Method-Override: DELETE`

3. **2024-2025: HTTP/1.1 Must Die — Method Confusion:**
   - `GET /admin HTTP/1.1` + smuggled `POST /admin` → method confusion at backend
   - `HEAD` requests with body — some servers process body, some don't

### Phase 4: HTTP Request Smuggling / Desync Attacks (2024-2025 Enhanced)

1. **CL.TE (Frontend: Content-Length, Backend: Transfer-Encoding):**
   ```
   POST / HTTP/1.1
   Host: example.com
   Content-Length: 13
   Transfer-Encoding: chunked
   
   0
   
   SMUGGLED
   ```

2. **TE.CL (Frontend: Transfer-Encoding, Backend: Content-Length):**
   ```
   POST / HTTP/1.1
   Host: example.com
   Content-Length: 3
   Transfer-Encoding: chunked
   
   8
   SMUG
   GLED
   0
   
   ```

3. **H2.TE / H2.CL (HTTP/2 → HTTP/1.1 Downgrade):**
   - HTTP/2 request smuggling via pseudo-headers
   - `Content-Length` vs `:method` `:path` discrepancies
   - **2024-2025: H2 Desync via Malformed Frames** — malformed HEADERS/CONTINUATION frames cause parser divergence

4. **2024-2025: HTTP/1.1 Must Die — New Desync Vectors (PortSwigger Aug 2025):**
   - **Header Smuggling via Ambiguous Parsing:**
     ```
     POST / HTTP/1.1
     Host: example.com
     Content-Length: 13, 0
     Transfer-Encoding: chunked
     
     0
     
     SMUGGLED
     ```
     Frontend parses CL as `13, 0` → takes first (13) or last (0); backend takes different
   - **Connection Lock Poisoning:**
     - Smuggle request with `Connection: keep-alive` + large `Content-Length` → backend holds connection waiting for body
     - Legitimate requests queued behind smuggled request → DoS
   - **Transfer-Encoding Obfuscation:**
     - `Transfer-Encoding: chunked, identity` — dual values
     - `Transfer-Encoding:  chunked` (leading space) — some parsers trim, some don't
     - `Transfer-Encoding: chunked\r\nX: Y` — header injection in TE value
   - **Content-Length Header Injection:**
     - `Content-Length: 13\r\nX-Injected: header` — CRLF in header value
     - Backend sees injected header, frontend doesn't

5. **Detection Techniques:**
   - **Differential timing:** Send smuggled prefix → measure response time
   - **Error detection:** Smuggled request causes 400/500
   - **Cache poisoning:** Smuggled request poisons cache
   - **Collaborator:** OOB interaction via smuggled request
   - **2024-2025: Connection State Analysis** — monitor connection reuse, timing anomalies

6. **Exploitation:**
   - **Request smuggling → Cache poisoning** → Stored XSS, info disclosure
   - **Request smuggling → Credential hijacking** → Steal victim requests
   - **Request smuggling → Bypass auth** → Smuggle request to admin endpoint
   - **Request smuggling → SSRF** → Smuggle request to internal service
   - **2024-2025: Connection Lock Poisoning → DoS** → Hold backend connections

### Phase 5: HTTP/2 & HTTP/3 Specifics (2024-2025 Enhanced)

1. **HTTP/2 (RFC 9113):**
   - Binary framing, multiplexing, header compression (HPACK)
   - Pseudo-headers: `:method`, `:path`, `:scheme`, `:authority`, `:status`
   - Settings frames, priority, flow control
   - **H2 Desync (2024-2025):**
     - **Malformed HEADERS + CONTINUATION:** Send HEADERS without END_HEADERS, followed by CONTINUATION frames — parser divergence
     - **CONTINUATION Flood (CVE-2024-XXXX):** Unlimited CONTINUATION frames → memory exhaustion, DoS
       ```
       HEADERS (stream=1, END_STREAM=0, END_HEADERS=0)
       CONTINUATION (stream=1, END_HEADERS=0) x 10000
       ```
     - **Header Smuggling via HPACK:** Dynamic table manipulation → header injection
     - **Priority/Priority Update Frames:** Stream dependency manipulation
     - **Settings Frame Manipulation:** `SETTINGS_MAX_HEADER_LIST_SIZE`, `SETTINGS_MAX_CONCURRENT_STREAMS`
   - **2024-2025: HTTP/2 Rapid Reset (CVE-2023-44487 follow-up):** RST_STREAM flood → connection exhaustion

2. **HTTP/3 (QUIC, RFC 9114):**
   - UDP-based, 0-RTT, connection migration
   - QPACK header compression (vs HPACK)
   - Stream multiplexing without head-of-line blocking
   - **2024-2025: QUIC-specific:**
     - **0-RTT Replay:** 0-RTT data replay attacks
     - **Connection Migration:** Client IP change mid-connection — session tracking issues
     - **QPACK Blocking:** Dynamic table blocking → head-of-line blocking at QPACK layer

### Phase 6: Cookie & Session Analysis

1. **Cookie Attributes Checklist:**
   | Attribute | Secure Value | Risk if Missing |
   |---|---|---|
   | `Secure` | Required | MITM on HTTP |
   | `HttpOnly` | Required | XSS theft |
   | `SameSite` | `Strict` or `Lax` | CSRF |
   | `Domain` | Exact host | Subdomain leakage |
   | `Path` | `/` or specific | Path traversal |
   | `Expires/Max-Age` | Short | Session fixation |

2. **Cookie Prefixes:**
   - `__Secure-` → Requires `Secure` flag, HTTPS only
   - `__Host-` → Requires `Secure`, `Path=/`, no `Domain`

3. **Session ID Analysis:**
   - Entropy: Length ≥ 128 bits, charset ≥ 64
   - Predictability: Sequential, timestamp, weak PRNG
   - Rotation: New ID on login, privilege change, logout

4. **2024-2025: Cookie Incrementalism Attacks:**
   - Subdomain sets `__Secure-session=value` → parent domain reads it
   - `SameSite=Lax` + `POST` form submission → CSRF still possible (top-level navigation)
   - **CHIPS (Cookies Having Independent Partitioned State):** `Partitioned` attribute — test isolation

---

## Validation Criteria

| Test | Pass Criteria |
|---|---|
| Host Header Poisoning | Reset link / cache reflects attacker host |
| CL.TE Smuggling | Backend processes smuggled request |
| TE.CL Smuggling | Backend processes smuggled request |
| H2 Desync | Malformed H2 frames cause desync |
| CONTINUATION Flood | Server memory/CPU exhaustion |
| Header Smuggling | Ambiguous header parsed differently |
| Connection Lock Poisoning | Legitimate requests blocked |
| Verb Tampering | Unauthorized method succeeds |
| Cookie Attributes | Missing Secure/HttpOnly/SameSite=Strict |
| Session Entropy | ID < 128 bits or predictable |
| Structured Field Values | Parsing differential between frontend/backend |

---

## False Positive Reduction

| Scenario | Not a Vulnerability |
|---|---|
| Host header ignored | Application uses SERVER_NAME |
| Smuggling fails | Frontend/backend both use same parser |
| Verb returns 405 | Method not allowed (expected) |
| Cookie missing HttpOnly | Intentional for JS access (documented) |
| H2 desync not reproducible | Transient network issue |
| CONTINUATION flood blocked | Server limits CONTINUATION frames |

---

## Attack Chains

| Chain | Initial | Intermediate | Final Impact |
|---|---|---|---|
| Host Poisoning → Cache Poisoning | `Host: attacker.com` | Poisoned cache served to victims | XSS, info disclosure |
| CL.TE → Credential Hijack | Smuggled prefix | Victim request appended | Session theft |
| TE.CL → Auth Bypass | Smuggled admin request | Backend processes as authenticated | Privilege escalation |
| H2 Desync → Cache Poison | Malformed H2 frames | Poisoned response cached | Persistent XSS |
| CONTINUATION Flood → DoS | Unlimited CONTINUATION | Memory exhaustion | Service unavailable |
| Header Smuggling → Desync | Ambiguous CL/TE | Parser divergence | Request smuggling |
| Connection Lock → DoS | Smuggled long CL | Backend connections held | Service degradation |
| Verb Tamper → Auth Bypass | `OPTIONS /admin` | CORS preflight reveals endpoints | Info disclosure |
| Cookie Theft → Session Hijack | XSS / MITM / Referer | Stolen session cookie | Account takeover |
| 0-RTT Replay → Replay Attack | 0-RTT data captured | Replayed on new connection | State change replay |

---

## Evidence Requirements

- Raw HTTP request/response pairs
- Smuggled request structure
- Timing measurements for desync
- Cache poisoning evidence (curl from different IP)
- Host header reflection in response
- Cookie attribute screenshots
- Session ID entropy analysis
- H2 frame captures (Wireshark/nghttp2)
- CONTINUATION frame count evidence
- Structured Field Values parsing diffs

---

## Failure Modes

- Strict Host header validation (allowlist)
- Frontend/backend same parser (no desync)
- HTTP/2 only (no H1 downgrade)
- `Content-Length` + `Transfer-Encoding` rejection
- `SameSite=Strict` cookies
- `__Host-` prefix enforcement
- High-entropy session IDs
- Rate limiting per method
- WebDAV methods disabled
- H2 CONTINUATION frame limits
- H2 header list size limits
- QUIC 0-RTT replay protection
- Structured Field Values strict parsing

---

## References and Provenance

- **Primary:** HTB Academy — Module 1: Web Requests
- **Primary:** PortSwigger HTTP Request Smuggling — https://portswigger.net/web-security/request-smuggling
- **Primary:** PortSwigger "HTTP/1.1 Must Die: The Desync Endgame" — https://portswigger.net/research/http1-must-die (Aug 2025)
- **Primary:** PortSwigger "HTTP/2 CONTINUATION Flood" — https://portswigger.net/research/http2-continuation-flood (2024)
- **Reference:** RFC 9110-9114 (HTTP Semantics, HTTP/1.1, HTTP/2, HTTP/3)
- **Reference:** RFC 9204 (Structured Field Values)
- **Reference:** CVE-2023-44487 (HTTP/2 Rapid Reset), CVE-2024-XXXX (CONTINUATION Flood)
- **Reference:** CWE-444, CWE-116, CWE-113, CWE-352, CWE-613

---

## Related Skills & Capabilities

- `skills/web/http-request-smuggling/` — Dedicated smuggling skill
- `skills/web/cache-poisoning/` — Cache poisoning via smuggling
- `skills/web/host_header/` — Host header injection
- `skills/web/csrf/` — CSRF via cookie analysis
- `skills/web/authn/` — Session/cookie security
- `capabilities/recon/http-analysis/` — HTTP surface analysis

---

## Tests and Acceptance Criteria

- System can describe HTTP protocol hunting purpose
- System can construct CL.TE, TE.CL, H2 smuggling payloads
- System can construct HTTP/1.1 Must Die payloads (header smuggling, connection lock)
- System can construct H2 CONTINUATION flood payloads
- System can identify header manipulation vectors
- System can analyze cookie/session security
- System enforces safety constraints (scope)