---
id: "web-smuggling"
name: "HTTP Request Smuggling / Desync Attacks"
version: "1.0.0"
class_id: "smuggling"
category: "web"
tier: "production"
status: "active"
author: "human"
created: "2026-12-03"
updated: "2026-12-04"
references: []
---

# Skill: HTTP Request Smuggling / Desync Attacks

**Purpose:** Identify and exploit HTTP Request Smuggling and Desynchronization vulnerabilities in authorized environments. Focus on CL.TE, TE.CL, TE.TE, H2.TE, H2.CL, HTTP/2 desync, and cache poisoning via request smuggling.

**Trigger conditions:** Load balancers, reverse proxies, CDNs, WAFs, and backend servers where frontend and backend parse HTTP requests differently. Any engagement with proxy infrastructure.

**Required inputs:** Target application behind proxy/CDN, Burp Suite (HTTP Smuggler extension), custom smuggling payloads, collaborator/OOB domain.

**Preconditions and authorization constraints:** Must have explicit authorization for the engagement scope. No smuggling testing outside authorized scope. Request smuggling can affect other users — use isolated test endpoints. Do not poison production caches.

## Research Foundation

This skill integrates research from:
- **PortSwigger** — HTTP Request Smuggling labs (CL.TE, TE.CL, TE.TE, H2.TE, H2.CL)
- **PortSwigger** — "HTTP/1.1 Must Die: The Desync Endgame" (Aug 2025) — V-H vs H-V parser discrepancies, 0.CL, CL.0, Expect-header triggers, CDN preemption (Akamai, Cloudflare, Netlify)
- **PortSwigger** — "CRLF-Powered Desync Attacks: Beheading HTTP Streams" (Aug 2026)
- **HTB Academy** — Module 1: Web Requests (HTTP protocol foundation)
- **Research** — "HTTP Desync Attacks: Request Smuggling Reborn" (James Kettle)
- **Research** — "Cache Poisoning via HTTP Request Smuggling"
- **RFCs** — RFC 7230 (HTTP/1.1), RFC 7540 (HTTP/2), RFC 9110

---

## Methodology

### Phase 1: Infrastructure Fingerprinting

1. **Identify Proxy/CDN/WAF:**
   - Response headers: `Server`, `Via`, `X-Powered-By`, `CF-Ray`, `X-Cache`, `Age`, `X-Akamai`
   - TLS fingerprint: JA3, certificate transparency
   - HTTP/2 support: `h2` ALPN, `Upgrade: h2c`
   - CDN detection: `cloudflare`, `akamai`, `fastly`, `cloudfront`, `netlify`, `vercel`

2. **Determine Parser Discrepancy:**
   - **Frontend:** CDN, Load Balancer, WAF, Reverse Proxy (nginx, Apache, HAProxy, Varnish, Cloudflare, Akamai)
   - **Backend:** Application server (nginx, Apache, Node.js, Python, Java, Go, .NET, PHP-FPM)
   - **Key difference:** How they handle `Content-Length` vs `Transfer-Encoding`

3. **Test Parser Behavior:**
   - Send `Content-Length: 0` + body → which parser wins?
   - Send `Transfer-Encoding: chunked` + `Content-Length` → which is used?
   - Send double `Content-Length` → first or last?
   - Send double `Transfer-Encoding` → first or last?

### Phase 2: Smuggling Variant Classification

| Variant | Frontend Uses | Backend Uses | Description |
|---|---|---|---|
| **CL.TE** | Content-Length | Transfer-Encoding | Frontend sees 1 request, backend sees 2 |
| **TE.CL** | Transfer-Encoding | Content-Length | Frontend sees 1 request, backend sees 2 |
| **TE.TE** | Transfer-Encoding | Transfer-Encoding | One TE header obfuscated |
| **H2.TE** | HTTP/2 (no TE) | Transfer-Encoding | H2 → H1 downgrade |
| **H2.CL** | HTTP/2 (no CL) | Content-Length | H2 → H1 downgrade |
| **H2 Desync** | HTTP/2 framing | HTTP/1.1 | Malformed frames, CONTINUATION flood |

### Phase 3: CL.TE Exploitation

1. **Basic CL.TE Payload:**
   ```
   POST / HTTP/1.1
   Host: vulnerable.com
   Content-Length: 49
   Transfer-Encoding: chunked
   
   0
   
   GET /404 HTTP/1.1
   Foo: bar
   ```

2. **Frontend sees:** One request (Content-Length: 49)
3. **Backend sees:** Two requests (chunked: 0-length + smuggled GET)
4. **Result:** Smuggled `GET /404` processed by backend

4. **CL.TE Cache Poisoning:**
   ```
   POST / HTTP/1.1
   Host: vulnerable.com
   Content-Length: 67
   Transfer-Encoding: chunked
   
   0
   
   GET /static/js/app.js HTTP/1.1
   Host: vulnerable.com
   Foo: bar
   ```
   - Poison cache for `/static/js/app.js` → serve malicious JS to victims

5. **CL.TE Credential Hijacking:**
   ```
   POST / HTTP/1.1
   Host: vulnerable.com
   Content-Length: 89
   Transfer-Encoding: chunked
   
   0
   
   POST /login HTTP/1.1
   Host: vulnerable.com
   Content-Type: application/x-www-form-urlencoded
   Content-Length: 27
   
   username=victim&password=
   ```
   - Victim's request appended → attacker sees victim's credentials

### Phase 4: TE.CL Exploitation

1. **Basic TE.CL Payload:**
   ```
   POST / HTTP/1.1
   Host: vulnerable.com
   Content-Length: 4
   Transfer-Encoding: chunked
   
   5c
   GET /404 HTTP/1.1
   0
   
   ```

2. **Frontend sees:** One chunked request (parses `5c` hex = 92 bytes)
3. **Backend sees:** Two requests (Content-Length: 4 = `5c\r\n`, then smuggled `GET /404`)

3. **TE.CL Obfuscation (Bypass Frontend TE Parsing):**
   - `Transfer-Encoding: chunked` (valid)
   - `Transfer-Encoding: xchunked` (invalid, frontend ignores)
   - `Transfer-Encoding: chunked, chunked` (double)
   - `Transfer-Encoding: [chunked]` (brackets)
   - `Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked` (double header)

### Phase 5: HTTP/2 Desync Attacks (H2.TE / H2.CL)

1. **H2.TE (HTTP/2 Frontend → HTTP/1.1 Backend):**
   - HTTP/2 has no `Transfer-Encoding` header
   - Smuggle via `Content-Length` discrepancy
   - Send H2 request with `content-length: 0` but body present

2. **H2.CL (HTTP/2 Frontend → HTTP/1.1 Backend):**
   - HTTP/2 has no `Content-Length` (uses DATA frame length)
   - Smuggle via `Transfer-Encoding` injection in H2 pseudo-headers

3. **CONTINUATION Flood (CVE-2024-XXXX class):**
   - Send massive CONTINUATION frames without END_HEADERS
   - Backend buffers indefinitely → DoS or memory corruption

4. **Expect Header Trigger:**
   - `Expect: 100-continue` → frontend waits, backend processes
   - Race condition between frontend timeout and backend processing

### Phase 6: Advanced Desync Techniques (2025-2026 Research)

1. **0.CL Desync:**
   - `Content-Length: 0` but body sent
   - Frontend: ignores body (CL=0)
   - Backend: processes body as new request

2. **CL.0 Desync:**
   - `Content-Length: X` but no body
   - Frontend: waits for body
   - Backend: times out, next request parsed as body

3. **CRLF-Powered Desync (Aug 2026):**
   - Inject CRLF in header values → header splitting
   - Combined with smuggling for stream beheading

4. **CDN-Level Preemption (Akamai, Cloudflare, Netlify):**
   - CDN terminates connection before backend
   - Smuggled request never reaches backend
   - **Bypass:** Use connection reuse, keep-alive timing

### Phase 7: Detection & Confirmation

1. **Differential Timing:**
   - Send smuggled prefix with `sleep(10)` → measure response time
   - Compare with control (no smuggling)

2. **Error-Based Detection:**
   - Smuggled request causes 400/500/404
   - Observe error in response or subsequent request

3. **Cache Poisoning Confirmation:**
   - Smuggle request to cacheable endpoint
   - Request same endpoint from clean connection
   - Observe poisoned response

4. **Collaborator/OOB Confirmation:**
   - Smuggle `GET http://collaborator.com/`
   - Observe DNS/HTTP interaction

5. **Request Smuggler Extension (Burp):**
   - Automated detection of CL.TE, TE.CL, TE.TE, H2.TE, H2.CL
   - Built-in payloads and confirmation

### Phase 8: Exploitation Patterns

| Goal | Technique | Payload Structure |
|---|---|---|
| **Cache Poisoning** | CL.TE / TE.CL | Smuggle `GET /static/resource` with malicious response |
| **Credential Hijacking** | CL.TE | Smuggle `POST /login` → victim creds appended |
| **Auth Bypass** | CL.TE / TE.CL | Smuggle `GET /admin` with admin cookies |
| **SSRF** | CL.TE / TE.CL | Smuggle `GET http://internal:8080/admin` |
| **DoS** | CONTINUATION flood | Massive H2 CONTINUATION frames |
| **Request Splitting** | TE.TE | Double TE header obfuscation |

---

## Validation Criteria

| Test | Pass Criteria |
|---|---|
| CL.TE Detection | Smuggled request processed by backend |
| TE.CL Detection | Smuggled request processed by backend |
| TE.TE Detection | Obfuscated TE header works |
| H2.TE Detection | H2 request smuggles to H1 backend |
| H2.CL Detection | H2 request smuggles via CL |
| Cache Poisoning | Poisoned response served to clean client |
| Credential Hijacking | Victim credentials captured |

---

## False Positive Reduction

| Scenario | Not a Vulnerability |
|---|---|
| Frontend/backend same parser | No desync possible |
| Connection terminated | CDN preemption |
| Transient network error | Not reproducible |
| Error from legit request | Not smuggling-induced |
| Cache miss | Not poisoned |

---

## Attack Chains

| Chain | Initial | Intermediate | Final Impact |
|---|---|---|---|
| CL.TE → Cache Poison | Smuggled GET | Poisoned static resource | XSS for all visitors |
| CL.TE → Cred Hijack | Smuggled POST | Victim request appended | Account takeover |
| TE.CL → Auth Bypass | Smuggled admin request | Backend processes as authenticated | Privilege escalation |
| H2 Desync → SSRF | Malformed H2 frames | Internal service access | Cloud metadata, internal API |
| CONTINUATION Flood → DoS | H2 frames | Backend OOM/crash | Service denial |

---

## Evidence Requirements

- Raw HTTP request showing smuggling payload
- Backend response confirming smuggled request processed
- Timing measurements (differential)
- Cache poisoning: clean request showing poisoned response
- Collaborator logs (DNS/HTTP)
- Burp Request Smuggler findings
- Reproduction steps

---

## Failure Modes

- **Frontend & Backend same parser** (e.g., both nginx, both Apache)
- **CDN Preemption** (Akamai, Cloudflare terminate connection)
- **Strict Header Validation** (reject double CL/TE, malformed H2)
- **HTTP/2 Only** (no H1 downgrade path)
- **Connection Close** (no keep-alive for smuggling)
- **Request Normalization** (frontend normalizes before forwarding)
- **Body Length Validation** (frontend validates body matches CL)

---

## References and Provenance

- **Primary:** PortSwigger HTTP Request Smuggling — https://portswigger.net/web-security/request-smuggling
- **Primary:** PortSwigger "HTTP/1.1 Must Die: The Desync Endgame" — https://portswigger.net/research/http1-must-die
- **Primary:** PortSwigger "CRLF-Powered Desync Attacks" (Aug 2026)
- **Secondary:** James Kettle — "HTTP Desync Attacks: Request Smuggling Reborn"
- **Reference:** HTB Academy — Module 1: Web Requests
- **Reference:** RFC 7230 (HTTP/1.1), RFC 7540 (HTTP/2), RFC 9110
- **Reference:** CWE-444, CWE-116

---

## Related Skills & Capabilities

- `skills/web/http_basics/` — HTTP protocol foundation
- `skills/web/cache-poisoning/` — Cache poisoning via smuggling
- `skills/web/host_header/` — Host header in smuggling
- `skills/web/ssrf/` — SSRF via smuggling
- `capabilities/recon/proxy-detection/` — Proxy/CDN fingerprinting

---

## Tests and Acceptance Criteria

- System can describe request smuggling purpose
- System can construct CL.TE, TE.CL, TE.TE, H2.TE, H2.CL payloads
- System can identify parser discrepancies
- System can confirm cache poisoning via smuggling
- System enforces safety constraints (scope, no production cache poisoning)

## Purpose & Scope

Identify and exploit HTTP Request Smuggling and Desynchronization vulnerabilities in authorized environments. Focus on CL.TE, TE.CL, TE.TE, H2.TE, H2.CL, HTTP/2 desync, and cache poisoning via request smuggling.

## Trigger Conditions

Load balancers, reverse proxies, CDNs, WAFs, and backend servers where frontend and backend parse HTTP requests differently. Any engagement with proxy infrastructure.

## Prerequisites & Inputs

Target application behind proxy/CDN, Burp Suite (HTTP Smuggler extension), custom smuggling payloads, collaborator/OOB domain.

## Authorization Requirements

Must have explicit authorization for the engagement scope. No smuggling testing outside authorized scope. Request smuggling can affect other users — use isolated test endpoints. Do not poison production caches.

## Tool Requirements

Use the tools named in **Methodology**. Record the exact tool, version and invocation in the evidence bundle.

## Evidence Collection

- Raw HTTP request showing smuggling payload
- Backend response confirming smuggled request processed
- Timing measurements (differential)
- Cache poisoning: clean request showing poisoned response
- Collaborator logs (DNS/HTTP)
- Burp Request Smuggler findings
- Reproduction steps

---

## Validation & False-Positive Rejection

| Test | Pass Criteria |
|---|---|
| CL.TE Detection | Smuggled request processed by backend |
| TE.CL Detection | Smuggled request processed by backend |
| TE.TE Detection | Obfuscated TE header works |
| H2.TE Detection | H2 request smuggles to H1 backend |
| H2.CL Detection | H2 request smuggles via CL |
| Cache Poisoning | Poisoned response served to clean client |
| Credential Hijacking | Victim credentials captured |

---

| Scenario | Not a Vulnerability |
|---|---|
| Frontend/backend same parser | No desync possible |
| Connection terminated | CDN preemption |
| Transient network error | Not reproducible |
| Error from legit request | Not smuggling-induced |
| Cache miss | Not poisoned |

---

## Output Format

Emit a structured finding: title, class_id, target, endpoint, severity, hypothesis, reproduction steps, evidence ids and impact.

## Failure & Stop Conditions

- **Frontend & Backend same parser** (e.g., both nginx, both Apache)
- **CDN Preemption** (Akamai, Cloudflare terminate connection)
- **Strict Header Validation** (reject double CL/TE, malformed H2)
- **HTTP/2 Only** (no H1 downgrade path)
- **Connection Close** (no keep-alive for smuggling)
- **Request Normalization** (frontend normalizes before forwarding)
- **Body Length Validation** (frontend validates body matches CL)

---

## References & Provenance

- **Primary:** PortSwigger HTTP Request Smuggling — https://portswigger.net/web-security/request-smuggling
- **Primary:** PortSwigger "HTTP/1.1 Must Die: The Desync Endgame" — https://portswigger.net/research/http1-must-die
- **Primary:** PortSwigger "CRLF-Powered Desync Attacks" (Aug 2026)
- **Secondary:** James Kettle — "HTTP Desync Attacks: Request Smuggling Reborn"
- **Reference:** HTB Academy — Module 1: Web Requests
- **Reference:** RFC 7230 (HTTP/1.1), RFC 7540 (HTTP/2), RFC 9110
- **Reference:** CWE-444, CWE-116

---

## Version History

- 1.0.0 (2026-12-04): normalised to the V3 skill contract; content unchanged.
