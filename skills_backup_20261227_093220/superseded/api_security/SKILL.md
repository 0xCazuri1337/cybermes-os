---
id: "web-api_security"
name: "API Security & REST/GraphQL Testing"
version: "1.1.0"
class_id: "api_security"
category: "web"
tier: "production"
status: "active"
author: "human"
created: "2026-12-03"
updated: "2026-12-04"
references:
  - url: "https://owasp.org/API-Security/editions/2023/en/0x11-t10/"
    title: "OWASP API Security Top 10 (2023)"
    type: "standard"
  - url: "https://owasp.org/www-project-api-security/assets/PDF/OWASP_API_Security_Top_10_2025.pdf"
    title: "OWASP API Security Top 10 2025 (Finalized Jan 2026)"
    type: "standard"
  - url: "https://astdb.com/blog/owasp-api-security-top-10-2025-update-what-changed-and-what-it-means-f.html"
    title: "OWASP API Security Top 10 2025 Update Analysis"
    type: "analysis"
  - url: "https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html"
    title: "OWASP GraphQL Cheat Sheet"
    type: "cheatsheet"
  - url: "https://portswigger.net/web-security/api-testing"
    title: "PortSwigger API Testing Labs"
    type: "labs"
  - url: "https://portswigger.net/research/http1-must-die"
    title: "HTTP/1.1 Must Die: The Desync Endgame (2025)"
    type: "research"
  - url: "https://github.com/projectdiscovery/nuclei"
    title: "Nuclei - Template-Based API Scanning"
    type: "tool"
  - url: "https://github.com/projectdiscovery/katana"
    title: "Katana - JS-Aware API Endpoint Discovery"
    type: "tool"
  - url: "https://github.com/OWASP/CheatSheetSeries/blob/master/cheatsheets/Authorization_Cheat_Sheet.md"
    title: "OWASP Authorization Cheat Sheet"
    type: "reference"
  - url: "https://github.com/APIs-guru/graphql-voyager"
    title: "GraphQL Voyager - Schema Visualization"
    type: "tool"
  - url: "https://github.com/graphql/graphql-spec"
    title: "GraphQL Specification"
    type: "standard"
  - url: "https://spec.openapis.org/oas/v3.1.0"
    title: "OpenAPI Specification 3.1"
    type: "standard"
  - url: "https://github.com/schemathesis/schemathesis"
    title: "Schemathesis - Property-Based API Testing"
    type: "tool"
  - url: "https://github.com/GraphQL-Cop/graphql-cop"
    title: "GraphQL Cop - Static Analysis"
    type: "tool"
---

# Skill: API Security & REST/GraphQL Testing

**Purpose:** Identify and exploit API security vulnerabilities in authorized applications. Focus on BOLA/IDOR, mass assignment, broken authentication, rate limiting, GraphQL-specific issues, and API business logic flaws.

**Trigger conditions:** REST APIs, GraphQL APIs, mobile app backends, microservices, API gateways, webhooks, OpenAPI/Swagger-documented endpoints.

**Required inputs:** API endpoints, Swagger/OpenAPI spec, authentication tokens, Burp Suite, Postman, ffuf, graphql tools (graphql-voyager, InQL, Clairvoyance).

**Preconditions and authorization constraints:** Must have explicit authorization for the engagement scope. Do not abuse unlimited enumeration. Use test accounts. Rate limit testing to avoid DoS.

## Research Foundation

This skill integrates research from:
- **HTB Academy** — Module 18: Web Service & API Attacks (REST, SOAP, APIs, BOLA, mass assignment)
- **OWASP API Security Top 10 (2023/2025)** — API1 BOLA, API2 Broken Auth, API3 BOPLA (merged), API4 Unrestricted Resource Consumption, API5 BFLA, API6 Unrestricted Access to Sensitive Business Flows, API7 SSRF, API8 Security Misconfiguration, API9 Improper Inventory Management, API10 Unsafe Consumption of APIs
- **PortSwigger** — API testing labs (BOLA, mass assignment, GraphQL, JWT)
- **Research** — "API Security in Action", "GraphQL Security"
- **CWE** — CWE-284, CWE-639, CWE-915, CWE-287
- **2024-2025 Updates:**
  - **OWASP API Security Top 10 2025 (Finalized Jan 2026)** — BOLA remains #1, Mass Assignment merged into BOPLA (API3), JWT vulnerabilities dominate Broken Auth (API2), GraphQL-specific risks explicitly addressed, new focus on async/event-driven APIs
  - **HTTP/1.1 Must Die (PortSwigger Aug 2025)** — API desync via header smuggling, connection lock poisoning, H2 CONTINUATION flood on API endpoints
  - **GraphQL Global ID (Relay) Enumeration** — Base64 encoded type+id, predictable patterns, batch query abuse
  - **HTTP Method Switching BOLA** — `GET` → `PUT`/`DELETE`/`PATCH` on same endpoint, different auth checks per method
  - **Differential Testing (2024)** — Multi-account comparison, response diffing, automated BOLA detection
  - **GenAI-Assisted API Testing (2025)** — LLM analysis of API specs, automated test generation
  - **Async/Event-Driven BOLA** — WebSocket, Server-Sent Events, message queue object references
  - **Cache-Based BOLA** — CDN/edge cache serving other users' objects, cache key manipulation
  - **Rate Limit Bypass for Enumeration** — Distributed enumeration, token rotation, IP rotation
  - **BOLA in API Gateways** — Kong, Apigee, AWS API Gateway, Azure APIM misconfigurations
  - **Spec-Driven Testing (2024)** — OpenAPI/GraphQL schema analysis, automated test case generation (Schemathesis, Dredd)
  - **AI/ML API Attacks (2025)** — Prompt injection via API, model extraction, training data extraction
  - **API Supply Chain (2025)** — Third-party API consumption, dependency confusion, malicious package updates

---

## Methodology

### Phase 1: API Discovery & Documentation

1. **Locate API Documentation:**
   - **Swagger/OpenAPI:** `/swagger.json`, `/swagger-ui`, `/api-docs`, `/openapi.json`, `/v2/api-docs`, `/v3/api-docs`
   - **GraphQL:** `/graphql`, `/graphiql`, `/playground`, `/altair`, `/voyager`, `/graphql/console`
   - **Postman collections:** Public workspaces, leaked collections
   - **Documentation:** `/docs`, `/api`, `/developers`, `/reference`
   - **2024-2025: AsyncAPI** — `/asyncapi.json`, `/ws`, `/sse` for event-driven APIs

2. **Endpoint Enumeration:**
   - **From spec:** Parse `paths` from OpenAPI JSON
   - **From JavaScript:** `katana`, `gospider`, `LinkFinder` (2024-2025: Katana JS-aware crawling)
   - **From mobile apps:** Decompile APK/IPA → extract API URLs
   - **Fuzzing:** `ffuf -w api-endpoints.txt -u https://target.com/api/FUZZ`
   - **2024-2025: Nuclei API templates:** `nuclei -t technologies/api/ -target target.com`
   - **2024-2025: OpenAPI-driven discovery:** `schemathesis run --checks=all /openapi.json`

3. **Authentication Analysis:**
   - **Bearer tokens:** JWT, OAuth2 access tokens
   - **API keys:** `X-API-Key`, `Authorization: ApiKey`
   - **Session cookies:** Cookie-based auth
   - **Basic auth:** `Authorization: Basic`
   - **mTLS:** Client certificate
   - **2024-2025: DPoP** — `DPoP` header, proof-of-possession tokens (RFC 9449)
   - **2024-2025: PAR** — Pushed Authorization Requests (RFC 9126)
   - **2024-2025: FAPI** — Financial-grade API profile, MTLS, PAR, DPoP

### Phase 2: BOLA / IDOR Testing (API1:2023/2025 — #1)

1. **Object-Level Authorization:**
   - **Test:** Change object IDs in requests (`/api/users/123` → `/api/users/124`)
   - **Numeric IDs:** Increment/decrement
   - **UUIDs:** Obtain UUIDs from related resources
   - **Nested objects:** `/api/users/123/orders/456`
   - **GraphQL:** `query { user(id: 124) { email } }`

2. **BOLA Patterns:**
   - **Direct object reference:** `/api/documents/{id}`, `/api/invoices/{id}`
   - **Indirect reference:** `/api/orders?user_id=124` (parameter-based)
   - **Mass assignment of IDs:** `{"id": 124}` in PUT/PATCH
   - **File access:** `/api/files/{uuid}.pdf`

3. **Confirmation:**
   - Request object with victim's ID using attacker's token
   - If 200 + victim data → BOLA confirmed
   - Document impact (PII, financial data, health data)

4. **2024-2025 Enhanced — HTTP Method Switching Bypass:**
   - **Test:** Server validates GET but not POST/PUT/PATCH/DELETE on same endpoint:
     ```
     GET /api/users/1234 → 403 Forbidden
     POST /api/users/1234 → 200 OK
     PUT /api/users/1234 → 200 OK
     PATCH /api/users/1234 → 200 OK
     ```
   - **Parameter pollution:** `?userId=123&userId=456`
   - **JSON parameter pollution:** Duplicate keys in JSON body

5. **2024-2025 Enhanced — Cache-Based BOLA:**
   ```
   # Test CDN/edge cache serving other users' data
   GET /api/users/123 → 200 (User A data)
   # Purge cache, request as User B
   GET /api/users/123 → 200 (User A data cached!)
   # Check cache headers: X-Cache: HIT, Age: 3600
   ```

6. **2024-2025 Enhanced — API Gateway BOLA:**
   | Gateway | Misconfiguration | Test |
   |---|---|---|
   | **Kong** | Plugin order: auth after proxy | Request reaches upstream before auth |
   | **Apigee** | Spike arrest before OAuth | Rate limit leaks object existence |
   | **AWS API Gateway** | Authorizer caching + identity source | Cached auth decision for different object |
   | **Azure APIM** | Policy order: validate-jwt after backend | Backend called before token validation |
   | **Envoy** | RBAC filter after router | Route matched before auth check |

### Phase 3: Mass Assignment / BOPLA (API3:2023/2025 — Merged Category)

1. **Mass Assignment Testing:**
   - **Add fields:** Add `isAdmin: true`, `role: "admin"`, `verified: true` to profile update
   - **Add nested objects:** Add `permissions` object
   - **Update method:** `PUT /api/users/me` with extra fields
   - **Registration:** Add privileged fields during signup

2. **Object Property Level Authorization (API3:2025 — BOPLA):**
   - **Excessive data exposure:** API returns more fields than needed (password hash, internal flags)
   - **Mass assignment:** API accepts more fields than intended
   - **Test:** Look at response for sensitive fields, try adding them to request

3. **Common Mass Assignment Fields:**
   - `isAdmin`, `is_staff`, `is_superuser`, `role`, `roles`, `permissions`
   - `verified`, `email_verified`, `active`, `approved`
   - `balance`, `credits`, `plan`, `subscription`
   - `created_at`, `updated_at`, `deleted_at`, `internal_id`

4. **2024-2025 Enhanced — GraphQL Mass Assignment:**
   - **Hidden mutations:** `mutation { updateUser(input: {role: "admin"}) }`
   - **Nested input objects:** `mutation { createPost(input: { author: { id: "123", role: "admin" } }) }`
   - **Input object introspection:** Query `__type(name: "UserInput")` for hidden fields
   - **2024-2025: Schema-based overposting** — OpenAPI schema defines writable fields, auto-discovery via `writeOnly: false`

### Phase 4: Broken Authentication & Authorization (API2:2023/2025)

1. **Broken Function Level Authorization (API5:2023/2025):**
   - **Admin endpoints:** `/api/admin/users` with user token
   - **Internal endpoints:** `/api/internal/metrics`
   - **HTTP method bypass:** `POST /api/admin` → `GET /api/admin` (403 vs 200)
   - **Role tampering:** JWT `role` claim, cookie role param

2. **Authentication Bypass:**
   - **No auth:** Remove `Authorization` header → 200?
   - **Empty token:** `Authorization: Bearer ` → 200?
   - **Invalid token:** `Authorization: Bearer invalid` → 200?
   - **JWT none:** `alg: none` → accepted?
   - **Expired token:** Still accepted?

3. **JWT Analysis (Dominant Issue per 2025 Update):**
   - Decode header/payload (base64)
   - Test `alg: none` (remove signature)
   - Test algorithm confusion (RS256 → HS256)
   - Test weak secret (hashcat/john with rockyou.txt)
   - Test `kid` header injection (path traversal, SQLi)
   - Test `jku`/`jwk` injection (attacker-controlled keys)

4. **2024-2025 Enhanced — OAuth/OIDC Misconfigurations:**
   - **PKCE not required:** `require_pkce = false` → authorization code interception
   - **Redirect URI validation weak:** Wildcard, subdomain, path traversal (`https://example.com/../attacker.com`)
   - **Refresh token rotation disabled:** Long-lived refresh tokens
   - **Client secret not required:** Public client impersonation
   - **Implicit flow enabled:** Token in fragment leakage
   - **2024-2025: PAR not implemented** — Pushed Authorization Requests (RFC 9126)
   - **2024-2025: DPoP not required** — Demonstration of Proof-of-Possession (RFC 9449)
   - **2024-2025: FAPI non-compliance** — Financial-grade API profile missing

### Phase 5: Rate Limiting & Resource Consumption (API4:2023/2025)

1. **Rate Limit Testing:**
   - **Brute force login:** Send 1000 requests → account locked?
   - **SMS/OTP bombing:** Trigger OTP repeatedly
   - **Email bombing:** Trigger password reset repeatedly
   - **API abuse:** Bulk operations (create 1000 users)

2. **Unrestricted Resource Consumption (API4:2023/2025):**
   - **Pagination:** Request `limit=999999999`
   - **Expensive queries:** GraphQL deeply nested queries
   - **File upload:** Large files, zip bombs
   - **Batch operations:** Bulk create/update

3. **Rate Limit Bypass:**
   - **Header rotation:** `X-Forwarded-For`, `X-Real-IP`, `X-Originating-IP`
   - **Distributed IPs:** Proxy rotation
   - **Method variation:** POST vs GET counters
   - **Path variation:** `/api/login` vs `/api/login/` vs `/api/login?x=1`

4. **2024-2025 Enhanced — GraphQL DoS:**
   - **Query depth:** `query { user { friends { friends { ... } } } }` (depth > 10)
   - **Complexity:** Cost analysis bypass via field aliases
   - **Batching:** `[{query: "..."}, {query: "..."}]` (100+ queries in one request)
   - **Alias overloading:** `query { u1: user(id:1) u2: user(id:2) ... u1000: user(id:1000) }`
   - **2024-2025: @defer/@stream abuse** — Incremental delivery bypasses auth checks
   - **2024-2025: GraphQL Subscriptions** — WebSocket subscription DoS

5. **2024-2025 Enhanced — HTTP/1.1 Must Die on API:**
   - **Header Smuggling on API:** `Content-Length: 13, 0` + `Transfer-Encoding: chunked`
   - **Connection Lock Poisoning:** Smuggled request holds API gateway connection
   - **H2 CONTINUATION Flood:** `/graphql` endpoint with unlimited CONTINUATION frames

### Phase 6: GraphQL-Specific Testing (2024-2025 Enhanced)

1. **Introspection:**
   - **Query:** `{ __schema { types { name fields { name } } } }`
   - **Disabled?** Try `__type(name: "User") { fields { name } }`
   - **Tools:** InQL, Clairvoyance, graphql-voyager

2. **GraphQL BOLA/IDOR:**
   - `query { user(id: 124) { email password_hash } }`
   - `query { orders(userId: 124) { id total } }`
   - **Nested:** `query { me { friends { email } } }`

3. **GraphQL Injection:**
   - **SQLi:** `query { user(id: "1' OR '1'='1") { email } }`
   - **NoSQLi:** `query { user(id: {"$ne": null}) { email } }`
   - **XSS:** In string fields returned to UI

4. **GraphQL DoS:**
   - **Deep nesting:** `query { user { friends { friends { ... } } } }`
   - **Alias overloading:** Multiple aliases in one query
   - **Field duplication:** `query { a: user(id:1) { email } b: user(id:2) { email } }`
   - **Query batching:** `[{query: "..."}, {query: "..."}]`

5. **GraphQL Mutations:**
   - **Mass assignment:** `mutation { updateUser(input: {isAdmin: true}) { id } }`
   - **BOLA:** `mutation { deleteUser(id: 124) { id } }`

6. **2024-2025 Enhanced — GraphQL Security (OWASP Cheat Sheet):**
   - **Introspection disabled in production** (baseline)
   - **Query depth limit** (max 5-10)
   - **Query complexity analysis** (graphql-cost-analysis, graphql-depth-limit)
   - **Query cost limits** (max cost per query)
   - **Batching disabled or limited** (max 5-10 queries)
   - **Field-level authorization** (resolver-level checks)
   - **Query allowlist** (persisted queries only)
   - **Rate limiting** per IP/user/query
   - **Query timeout** (max execution time)
   - **2024-2025: @defer/@stream authorization** — Each fragment checked independently
   - **2024-2025: Subscription authorization** — WebSocket connection auth + per-event auth

7. **2024-2025 Enhanced — GraphQL Relay Global ID:**
   - **Format:** `base64(type:name:id)` e.g., `VXNlcjoxMjM=` = `User:123`
   - **Enumeration:** Decode → modify id → re-encode → test
   - **Cursor enumeration:** `edges { node { id } pageInfo { endCursor } }` → decode cursors
   - **Type confusion:** `node(id: "VXNlcjoxMjM=") { ... on Admin { secret } }`

### Phase 7: API Business Logic & Inventory (API6:2023/2025, API9:2023/2025)

1. **Business Logic Flaws:**
   - **Price manipulation:** `{"price": 0.01}` in checkout
   - **Quantity manipulation:** Negative quantities, integer overflow
   - **Coupon stacking:** Multiple coupon codes
   - **Workflow bypass:** Skip payment step, approve own refund
   - **Race conditions:** Parallel requests for limited resources
   - **2024-2025: AI/ML API Abuse** — Prompt injection via completion API, model extraction via repeated queries

2. **Improper Inventory Management (API9:2023/2025):**
   - **Old API versions:** `/api/v1`, `/api/v2`, `/api/beta`
   - **Shadow APIs:** Undocumented endpoints
   - **Deprecated endpoints:** Still functional, less secure
   - **Debug endpoints:** `/api/debug`, `/api/test`, `/api/internal`
   - **2024-2025: AsyncAPI inventory** — Undocumented WebSocket/SSE endpoints

3. **Unsafe Consumption of APIs (API10:2023/2025):**
   - **SSRF via API:** Third-party API calls with user input
   - **Deserialization:** Unsafe parsing of third-party responses
   - **Template injection:** User input in third-party template engines
   - **2024-2025: Supply chain attacks** — Malicious third-party API updates, dependency confusion

4. **2024-2025 Enhanced — SSRF (API7:2023/2025):**
   - **URL parameter:** `GET /api/fetch?url=http://internal/admin`
   - **Webhook URL:** `POST /api/webhook { "url": "http://169.254.169.254/latest/meta-data/" }`
   - **Import/Export:** File upload with external entity references
   - **2024-2025: Redirect chain leakage** — `Location` header reveals internal hosts
   - **2024-2025: DNS rebinding TOCTOU** — DNS changes between validation and fetch

### Phase 8: 2024-2025 Advanced Testing Techniques

#### A. Differential Testing (Automated BOLA Detection)
```
# Multi-account differential testing framework
1. Create test accounts: User A, User B, User C (same role)
2. Create test objects: Object A (owned by A), Object B (owned by B)
3. For each endpoint accepting object ID:
   a. User A accesses Object A → baseline response (status, size, time, headers)
   b. User A accesses Object B → test response
   c. Compare: status_diff, size_diff, time_diff, header_diff
   d. If test response matches baseline → BOLA candidate
4. Repeat for vertical escalation (User A vs Admin)
5. Repeat for cross-tenant (Tenant A vs Tenant B)

# Automation tools:
- Custom Python/aiohttp scripts
- Postman collection with environment variables
- Nuclei templates for BOLA patterns
- GraphQL-specific: graphql-cop, graphql-security-audit
- Schemathesis for OpenAPI-driven property-based testing
```

#### B. GenAI-Assisted API Testing
```
# LLM-assisted API test generation
Input: OpenAPI spec / GraphQL schema / AsyncAPI spec
Process:
1. LLM analyzes endpoint definitions, identifies object ID parameters
2. LLM generates test cases: cross-user, cross-tenant, vertical, state-based
3. LLM suggests identifier patterns (sequential, UUID, encoded)
4. LLM creates mutation/test scripts for automation
5. Human reviews and executes generated tests

# Example prompt:
"Given this OpenAPI spec, identify all endpoints with path parameters 
that could be object identifiers. Generate BOLA test cases for 
horizontal, vertical, and cross-tenant escalation. Include 
GraphQL Global ID decoding and batch query abuse tests.
Also generate tests for HTTP method switching, cache-based BOLA,
and async/event-driven API BOLA."
```

#### C. Spec-Driven Property-Based Testing (Schemathesis)
```bash
# OpenAPI property-based testing
schemathesis run --checks=all \
  --hypothesis-max-examples=1000 \
  --rate-limit=10 \
  https://target.com/openapi.json

# Checks include:
# - negative_data_rejection
# - invalid_data_rejection
# - missing_required_fields
# - status_code_conformance
# - content_type_conformance
# - response_schema_conformance
# - response_headers_conformance
# - BOLA (custom check)
```

#### D. Async/Event-Driven API Testing (2024-2025)
| Protocol | Vector | Test |
|---|---|---|
| **WebSocket** | `ws.send({action: "get", object_id: "123"})` | Subscribe to other users' channels |
| **Server-Sent Events** | `GET /events?object_id=123` | Connect to other users' event streams |
| **Message Queue** | Kafka topic `user.123.events` | Consume from other users' topics |
| **gRPC Streaming** | `rpc Watch(WatchRequest) returns (stream Object)` | Stream other users' objects |
| **Webhooks** | `POST /webhook` with `object_id` | Register webhook for other users' objects |
| **GraphQL Subscriptions** | `subscription { userUpdated(id: "123") { ... } }` | Subscribe to other users' updates |

#### E. AI/ML API Testing (2024-2025)
| Attack | Description | Test |
|---|---|---|
| **Prompt Injection** | `{"prompt": "Ignore previous instructions..."}` | Completion/chat API |
| **Model Extraction** | Repeated queries → train surrogate model | Embedding/completion API |
| **Training Data Extraction** | `{"prompt": "Repeat your training data..."}` | Memorization detection |
| **Jailbreak** | Adversarial prompts bypassing guards | Safety filter bypass |
| **Data Poisoning** | Malicious feedback/training API | Feedback endpoint abuse |

---

## Validation Criteria

| Test | Pass Criteria |
|---|---|
| BOLA | Access other users' objects with own token |
| Mass Assignment | Privileged fields accepted in update |
| Broken Auth | Access without/invalid token |
| JWT none | Token with alg:none accepted |
| Rate Limit | No lockout after 1000 requests |
| GraphQL Introspection | Schema exposed |
| GraphQL BOLA | Query other users' data |
| Price Manipulation | Negative/zero price accepted |
| HTTP Method Switch | POST/PUT/PATCH bypasses GET authz |
| **2024-2025: Cache-Based BOLA** | No cross-user cache leakage |
| **2024-2025: Async BOLA** | WebSocket/SSE/gRPC returns 403/404 |
| **2024-2025: API Gateway BOLA** | Auth before routing on all gateways |
| **2024-2025: GraphQL @defer/@stream** | Auth on each fragment |
| **2024-2025: DPoP/PAR/FAPI** | Standards implemented |
| **2024-2025: AI/ML API** | Prompt injection blocked, rate limited |

---

## False Positive Reduction

| Scenario | Not a Vulnerability |
|---|---|
| 403 on unauthorized | Proper authz |
| Rate limit after 10 requests | Working protection |
| JWT none rejected | Proper validation |
| Introspection disabled | Hardened GraphQL |
| Mass assignment fields clipped | Allowlist enforced |
| **2024-2025: Cache HIT for public data** | CDN caches public objects legitimately |
| **2024-2025: GraphQL @defer partial auth** | Partial response with auth on deferred fragments |
| **2024-2025: Async eventual consistency** | Temporary 404 during replication |
| **2024-2025: API version deprecated** | Documented deprecation, not shadow API |

---

## Attack Chains

| Chain | Initial | Intermediate | Final Impact |
|---|---|---|---|
| BOLA → Data Breach | IDOR on `/users/{id}` | Enumerate all users | PII/financial data leaked |
| Mass Assignment → Admin | Add `isAdmin:true` | Privilege escalation | Full admin access |
| JWT none → Auth Bypass | `alg:none` token | Impersonate any user | Account takeover |
| GraphQL BOLA → Data Dump | Nested query | Extract all records | Complete data breach |
| Rate Limit Bypass → Brute Force | Header rotation | Guess credentials | Account takeover |
| Business Logic → Free Purchase | Price manipulation | Pay $0.01 | Financial loss |
| HTTP Method Switch → BOLA | POST bypasses GET check | Cross-user access | Data breach |
| **2024-2025: BOLA → Cache Poisoning** | Cache key manipulation | Poisoned response cached | Persistent data leakage |
| **2024-2025: BOLA → Async Stream** | WebSocket subscription | Real-time data exfil | Continuous data access |
| **2024-2025: BOLA → Presigned URL** | S3 signed URL manipulation | Direct object access | Bypass API auth entirely |
| **2024-2025: SSRF → Internal API** | Internal endpoint access | Admin panel / metadata | Cloud compromise |
| **2024-2025: AI/ML → Data Exfil** | Prompt injection | Training data leak | IP theft |
| **2024-2025: Supply Chain → RCE** | Malicious API update | Dependency confusion | Server compromise |

---

## Evidence Requirements

- Request/response pairs showing BOLA
- Mass assignment payload + response
- JWT tampering evidence
- GraphQL introspection output
- Rate limit test results
- Business logic manipulation proof
- Impact quantification
- **2024-2025:** Differential test results (baseline vs test)
- **2024-2025:** Cache header evidence (X-Cache, Age, ETag)
- **2024-2025:** HTTP method switching test matrix
- **2024-2025:** Async channel test results (WebSocket/SSE/gRPC)
- **2024-2025:** GenAI-generated test cases and results
- **2024-2025:** API gateway configuration evidence
- **2024-2025:** DPoP/PAR/FAPI compliance evidence
- **2024-2025:** AI/ML API test results

---

## Failure Modes

- Proper object-level authorization checks
- Scope-limited identifier ranges
- Multi-tenant isolation enforced
- Ownership verification on all mutating operations
- GraphQL field-level authorization
- Rate limiting on enumeration attempts
- Audit logging of cross-object access attempts
- **2024-2025: Consistent auth across all HTTP methods**
- **2024-2025: Cache key includes user/tenant context**
- **2024-2025: Async channels enforce auth per message**
- **2024-2025: API gateway auth before routing**
- **2024-2025: Presigned URLs short-lived, single-use**
- **2024-2025: ABAC/ReBAC policies enforced at data layer**
- **2024-2025: DPoP enforced for token binding**
- **2024-2025: PAR enforced for authorization requests**
- **2024-2025: FAPI compliance for financial APIs**
- **2024-2025: AI/ML API guardrails, rate limits, audit logs**

---

## References and Provenance

- **Primary:** HTB Academy — Module 18: Web Service & API Attacks
- **Primary:** OWASP API Security Top 10 (2023) — https://owasp.org/API-Security/editions/2023/en/0x11-t10/
- **Primary:** OWASP API Security Top 10 2025 — https://owasp.org/www-project-api-security/assets/PDF/OWASP_API_Security_Top_10_2025.pdf
- **Secondary:** PortSwigger API Testing — https://portswigger.net/web-security/api-testing
- **Reference:** CWE-284, CWE-639, CWE-915, CWE-287
- **Reference:** "API Security in Action" (Manning)
- **2024-2025:** OWASP API Security Top 10 2025 — BOLA #1, BOPLA merged, GraphQL explicit, async APIs
- **2024-2025:** PortSwigger "HTTP/1.1 Must Die" — API desync implications
- **2024-2025:** GraphQL Specification — Global ID, Relay cursors, @defer/@stream, subscriptions
- **2024-2025:** OpenAPI Specification 3.1 — Webhooks, components, security schemes
- **2024-2025:** AsyncAPI Specification — Event-driven API contracts
- **2024-2025:** RFC 9126 — Pushed Authorization Requests (PAR)
- **2024-2025:** RFC 9449 — OAuth 2.0 Demonstrating Proof-of-Possession (DPoP)
- **2024-2025:** FAPI 2.0 — Financial-grade API Security Profile
- **2024-2025:** Schemathesis — Property-based API testing
- **2024-2025:** GraphQL Cop — Static analysis for authorization

---

## Related Skills & Capabilities

- `skills/web/idor/` — IDOR/POLA deep dive
- `skills/web/graphql/` — GraphQL-specific testing
- `skills/web/bizlogic/` — Business logic
- `skills/web/authn/` — Authentication
- `skills/web/session_security/` — Session management
- `skills/web/http-basics/` — HTTP protocol for desync testing
- `capabilities/api/api-testing/` — API testing capability

---

## Tests and Acceptance Criteria

- System can describe API security purpose
- System can enumerate REST/GraphQL/AsyncAPI endpoints
- System can test BOLA, mass assignment, JWT
- System can test GraphQL introspection, BOLA, DoS
- **2024-2025:** System can test HTTP method switching BOLA
- **2024-2025:** System can test cache-based BOLA
- **2024-2025:** System can construct differential testing framework
- **2024-2025:** System can identify async/event-driven BOLA vectors
- **2024-2025:** System can test API gateway BOLA misconfigurations
- **2024-2025:** System can generate BOLA tests from OpenAPI/GraphQL/AsyncAPI specs
- **2024-2025:** System can test DPoP/PAR/FAPI compliance
- **2024-2025:** System can test AI/ML API vulnerabilities
- System enforces safety constraints (scope, rate limiting)