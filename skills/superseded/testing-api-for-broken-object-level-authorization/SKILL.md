---
id: "api-bola"
name: "Testing API for Broken Object-Level Authorization (BOLA/IDOR)"
version: "1.1.0"
class_id: "bola"
category: "api"
tier: "production"
status: "active"
author: "human"
created: "2026-12-03"
updated: "2026-12-04"
references:
  - url: "https://owasp.org/www-project-api-security/"
    title: "OWASP API Security Top 10 2023"
    type: "standard"
  - url: "https://github.com/OWASP/API-Security"
    title: "OWASP API Security Project"
    type: "reference"
  - url: "https://portswigger.net/web-security/access-control/idor"
    title: "PortSwigger IDOR/BOLA Labs"
    type: "labs"
  - url: "https://book.hacktricks.xyz/pentesting-web/idor"
    title: "HackTricks IDOR Guide"
    type: "reference"
  - url: "https://github.com/graphql/graphql-spec"
    title: "GraphQL Specification"
    type: "standard"
  - url: "https://github.com/APIs-guru/graphql-voyager"
    title: "GraphQL Voyager - Schema Visualization"
    type: "tool"
  - url: "https://www.postman.com/"
    title: "Postman - API Testing"
    type: "tool"
  - url: "https://github.com/httpx/httpx"
    title: "httpx - Fast HTTP Toolkit"
    type: "tool"
  - url: "https://github.com/projectdiscovery/nuclei"
    title: "Nuclei - Template-Based Scanning"
    type: "tool"
  - url: "https://github.com/OWASP/CheatSheetSeries/blob/master/cheatsheets/Authorization_Cheat_Sheet.md"
    title: "OWASP Authorization Cheat Sheet"
    type: "reference"
---

# Skill: Testing API for Broken Object-Level Authorization (BOLA/IDOR)

**Purpose:** Identify and analyze Broken Object-Level Authorization (BOLA) vulnerabilities in authorized APIs. Focus on insecure direct object reference flaws where API endpoints fail to verify user ownership of requested objects.

**Trigger conditions:** API endpoints that accept object identifiers without proper authorization checks.

**Required inputs:** API endpoints, object identifiers, authentication credentials, API request patterns.

**Preconditions and authorization constraints:** Must have explicit authorization for the API engagement scope. No BOLA testing outside authorized scope. Do not access objects beyond scope validation.

## Research Foundation

This skill integrates research from:
- **AgntX-Hunter** — Offensive/Identity/Authorization family skill (Testing API for BOLA)
- **OWASP API Security Top 10** — API1:2023 Broken Object Level Authorization (BOLA)
- **OWASP API Security Top 10** — API4:2023 Unrestricted Resource Consumption
- **Bug Bounty Bootcamp** (Vickie Li) — Ch 10: IDOR/BOLA, Ch 16: Application Logic, Ch 24: API Hacking
- **Real-World Bug Hunting** (Peter Yaworski) — Ch 16: IDOR
- **The Web Application Hacker's Handbook** — Ch 8: Attacking Access Controls
- **PortSwigger** — BOLA/IDOR labs
- **2024-2025 Updates:**
  - **OWASP API Security Top 10 2023** — API1: BOLA remains #1, new focus on GraphQL, gRPC, async APIs
  - **GraphQL Global ID (Relay) Enumeration** — Base64 encoded type+id, predictable patterns, batch query abuse
  - **HTTP Method Switching BOLA** — `GET` → `PUT`/`DELETE`/`PATCH` on same endpoint, different auth checks per method
  - **Differential Testing (2024)** — Multi-account comparison, response diffing, automated BOLA detection
  - **GenAI-Assisted BOLA Detection (2025)** — LLM analysis of API specs, automated test generation
  - **Async/Event-Driven BOLA** — WebSocket, Server-Sent Events, message queue object references
  - **Cache-Based BOLA** — CDN/edge cache serving other users' objects, cache key manipulation
  - **Rate Limit Bypass for Enumeration** — Distributed enumeration, token rotation, IP rotation
  - **BOLA in API Gateways** — Kong, Apigee, AWS API Gateway, Azure APIM misconfigurations
  - **Spec-Driven Testing (2024)** — OpenAPI/GraphQL schema analysis, automated test case generation

---

## Methodology

### Phase 1: Discovery & API Surface Mapping

1. **Enumerate API endpoints accepting object identifiers:**
   - **REST:** `GET /api/users/{id}`, `PUT /api/orders/{orderId}`, `DELETE /api/documents/{docId}`
   - **GraphQL:** `query { user(id: "123") { ... } }`, `mutation { updateOrder(id: "456", ... ) }`
   - **gRPC:** Service methods with object ID parameters
   - **SOAP:** XML elements with object references
   - **WebSocket:** Messages with object IDs
   - **Async/Event-Driven (2024-2025):** Kafka topics, RabbitMQ queues, Redis streams with object IDs
   - **Server-Sent Events (2024-2025):** `/api/events?object_id=123`

2. **Identify object identifier patterns:**
   - **Sequential integers:** `1, 2, 3, 4, 5` (easy enumeration)
   - **UUIDs:** `550e8400-e29b-41d4-a716-446655440000` (harder to guess)
   - **Base64/Encoded:** `eyJpZCI6MTIzfQ==` (decodable)
   - **Composite keys:** `user/123/order/456` (multiple identifiers)
   - **Slugs/Names:** `john-doe`, `project-alpha` (guessable)
   - **Global IDs (GraphQL Relay):** `VXNlcjoxMjM=` (base64 encoded type+id)
   - **Opaque tokens:** Random strings (hardest to guess)
   - **2024-2025: Cursor-based pagination IDs** — `after: "YXJyYXljb25uZWN0aW9uOjE="` (Relay connections)

3. **Map authorization context:**
   - **User roles:** Admin, user, guest, service account
   - **Tenancy:** Multi-tenant isolation, organization boundaries
   - **Ownership:** Creator, collaborator, viewer, public
   - **State:** Active, archived, deleted, draft
   - **2024-2025: Attribute-Based Access Control (ABAC)** — Resource tags, user attributes, environment conditions
   - **2024-2025: Relationship-Based Access Control (ReBAC)** — Graph-based permissions, "user can edit document if user is owner OR user is in document's editors group"

### Phase 2: Systematic Testing Per Endpoint

1. **Baseline establishment:**
   - Authenticate as User A
   - Access own objects: `GET /api/users/{userA_id}` → 200 OK
   - Note response structure, fields, headers

2. **Cross-user access test:**
   - Authenticate as User A
   - Access User B's object: `GET /api/users/{userB_id}` 
   - Expected: 403 Forbidden / 404 Not Found
   - Vulnerable: 200 OK with User B's data

3. **Horizontal privilege escalation (same role):**
   - User A → User B's data (same privilege level)
   - User A → User C's data
   - Test multiple users

4. **Vertical privilege escalation (different role):**
   - Regular user → Admin object
   - Guest → User object
   - Service account → User object

5. **Cross-tenant access (multi-tenant):**
   - Tenant A user → Tenant B object
   - Organization A user → Organization B object

6. **State-based bypass:**
   - Access archived/deleted objects
   - Access draft/unpublished objects
   - Access objects in different workflow states

7. **2024-2025: HTTP Method Switching BOLA:**
   ```
   # Test same endpoint with different methods
   GET    /api/users/123    → 403 (read blocked)
   PUT    /api/users/123    → 200 (write allowed!)
   DELETE /api/users/123    → 200 (delete allowed!)
   PATCH  /api/users/123    → 200 (partial update allowed!)
   
   # Different auth middleware per method
   ```

8. **2024-2025: Cache-Based BOLA:**
   ```
   # Test CDN/edge cache serving other users' data
   GET /api/users/123 → 200 (User A data)
   # Purge cache, request as User B
   GET /api/users/123 → 200 (User A data cached!)
   # Check cache headers: X-Cache: HIT, Age: 3600
   ```

### Phase 3: Advanced BOLA Variants (2024-2025 Enhanced)

#### 1. GraphQL BOLA (2024-2025 Enhanced)

| Technique | Description | 2024-2025 Enhancement |
|---|---|---|
| **Global ID manipulation** | `user(id: "VXNlcjoxMjM=")` → decode → modify → re-encode | **Relay cursor enumeration** — `edges { node { id } }` → decode cursors |
| **`__typename` confusion** | Request different type with same ID | **Interface/Union type confusion** — `node(id: "...") { ... on User { email } ... on Admin { secret } }` |
| **Relay connection bypass** | `edges { node { ... } }` with manipulated cursor | **Pagination bypass** — `first: 10000` + cursor manipulation |
| **Fragment injection** | `... on User { privateField }` on unauthorized type | **Fragment spread abuse** — Inline fragments on restricted types |
| **Alias overloading** | `user1: user(id: "1") { ... } user2: user(id: "2") { ... }` | **Batch query abuse** — 1000+ aliases in single request |
| **Batching abuse** | Multiple queries in single request to bypass rate limits | **HTTP batching** — `POST /graphql` with `[{query:...}, {query:...}]` |
| **2024-2025: @defer/@stream abuse** | Incremental delivery bypasses auth checks | **Streaming response** — Partial auth on stream chunks |
| **2024-2025: GraphQL Subscriptions** | WebSocket subscription with object ID | **Real-time BOLA** — Subscribe to other users' events |

#### 2. Mass Assignment / Overposting (2024-2025 Enhanced)

| Technique | Description | 2024-2025 Enhancement |
|---|---|---|
| **Extra fields in request** | `PUT /api/users/123 { "id": 123, "role": "admin", "email": "..." }` | **Nested object injection** — `{"user": {"id": 456, "role": "admin"}}` |
| **Nested object injection** | `POST /api/orders { "user": { "id": 456, "role": "admin" } }` | **Array pollution** — `{"tags": ["user", "admin"]}` |
| **Array pollution** | `POST /api/users { "tags": ["user", "admin"] }` | **Prototype pollution via API** — `{"__proto__": {"admin": true}}` |
| **Parameter pollution** | `?user[id]=123&user[role]=admin` (HPP) | **JSON parameter pollution** — `{"user[id]": 123, "user[role]": "admin"}` |
| **2024-2025: Schema-based overposting** | OpenAPI schema defines writable fields | **Auto-discovery** — Parse OpenAPI for `writeOnly: false` fields |

#### 3. IDOR in Different Contexts (2024-2025 Enhanced)

| Context | Example | 2024-2025 Enhancement |
|---|---|---|
| **File/Document access** | `GET /api/files/{fileId}/download` | **Presigned URL manipulation** — S3/GCS signed URL object ID tampering |
| **Payment/Order access** | `GET /api/orders/{orderId}/invoice` | **Webhook callback BOLA** — Stripe/PayPal webhook object ID |
| **Message/Chat access** | `GET /api/conversations/{convId}/messages` | **E2E encryption key access** — Key ID enumeration |
| **Admin panel** | `GET /admin/users/{userId}/impersonate` | **Just-in-time access** — Temporary elevation token BOLA |
| **API keys** | `GET /api/keys/{keyId}/reveal` | **Key rotation BOLA** — Old key ID still valid |
| **Webhooks** | `POST /api/webhooks/{webhookId}/test` | **Webhook secret enumeration** — Test endpoint reveals secret |
| **Exports/Reports** | `GET /api/exports/{exportId}/download` | **Async export BOLA** — Poll export status of other users |
| **2024-2025: Feature flags** | `GET /api/flags/{flagId}/evaluate` | **Flag value override** — User-specific flag evaluation |
| **2024-2025: ML model access** | `POST /api/models/{modelId}/predict` | **Model inference BOLA** — Access proprietary models |

#### 4. Blind BOLA / Inference (2024-2025 Enhanced)

| Technique | Description | 2024-2025 Enhancement |
|---|---|---|
| **Error-based** | Different errors for valid vs invalid IDs | **GraphQL error extensions** — `extensions.code: "FORBIDDEN" vs "NOT_FOUND"` |
| **Timing-based** | Response time differences | **Statistical timing** — Multiple requests, t-test for significance |
| **Size-based** | Response size differences | **Compression ratio** — Gzip size difference for similar objects |
| **Header-based** | Different headers (ETag, Last-Modified) | **Cache headers** — `ETag` differs for valid vs invalid |
| **Rate limit** | Different rate limit headers | **X-RateLimit-Remaining** — Different buckets per object |
| **2024-2025: ML-based inference** | Train classifier on response features | **Automated blind BOLA** — Feature extraction + classification |

#### 5. 2024-2025: Differential Testing (Automated BOLA Detection)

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
```

#### 6. 2024-2025: GenAI-Assisted BOLA Detection

```
# LLM-assisted BOLA test generation
Input: OpenAPI spec / GraphQL schema / API documentation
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
GraphQL Global ID decoding and batch query abuse tests."
```

#### 7. 2024-2025: Async/Event-Driven BOLA

| Protocol | Vector | Test |
|---|---|---|
| **WebSocket** | `ws.send({action: "get", object_id: "123"})` | Subscribe to other users' channels |
| **Server-Sent Events** | `GET /events?object_id=123` | Connect to other users' event streams |
| **Message Queue** | Kafka topic `user.123.events` | Consume from other users' topics |
| **gRPC Streaming** | `rpc Watch(WatchRequest) returns (stream Object)` | Stream other users' objects |
| **Webhooks** | `POST /webhook` with `object_id` | Register webhook for other users' objects |

#### 8. 2024-2025: API Gateway BOLA

| Gateway | Misconfiguration | Test |
|---|---|---|
| **Kong** | Plugin order: auth after proxy | Request reaches upstream before auth |
| **Apigee** | Spike arrest before OAuth | Rate limit leaks object existence |
| **AWS API Gateway** | Authorizer caching + identity source | Cached auth decision for different object |
| **Azure APIM** | Policy order: validate-jwt after backend | Backend called before token validation |
| **Envoy** | RBAC filter after router | Route matched before auth check |

### Phase 4: Automation & Scale Testing (2024-2025 Enhanced)

1. **Burp Suite Intruder / Repeater:**
   - Position: Object ID parameter
   - Payloads: Sequential numbers, UUID list, decoded Base64
   - Grep: Response codes, response length, keywords
   - **2024-2025:** Turbo Intruder for high-speed GraphQL batching

2. **Custom scripts:**
   - Parallel requests with `httpx` / `curl` / Python `aiohttp`
   - State tracking (cookies, tokens)
   - Result correlation
   - **2024-2025:** Differential testing framework (multi-account)

3. **GraphQL-specific:**
   - Introspection for schema
   - Automated global ID enumeration
   - Batch query construction
   - **2024-2025:** `graphql-cop` — Static analysis for authorization
   - **2024-2025:** `graphql-security-audit` — Automated BOLA detection

4. **OpenAPI-driven testing (2024-2025):**
   - Parse OpenAPI spec → extract endpoints with path parameters
   - Generate test matrix: users × objects × methods × states
   - Execute with `schemathesis` / `dredd` / custom runner

5. **Nuclei templates (2024-2025):**
   - `nuclei -t bola/ -target api.target.com`
   - Custom BOLA templates for specific patterns
   - Workflow chaining: recon → auth → BOLA test → impact

### Phase 5: Validation & Impact Assessment

1. **Confirm vulnerability:** Reproduce with clean session
2. **Impact assessment:**
   - **Data sensitivity:** PII, financial, health, secrets
   - **Scope:** Single object vs bulk access
   - **Actions:** Read, write, delete, state change
   - **Chaining:** BOLA → IDOR → ATO, BOLA → Data export
3. **Remediation verification:**
   - Test fix with same attack vectors
   - Verify authorization checks added
   - Test edge cases (deleted, archived, cross-tenant)
   - **2024-2025:** Test all HTTP methods, GraphQL operations, async channels

---

## Validation Criteria

| Test | Pass Criteria |
|---|---|
| Cross-user read | 403/404 for other user's objects |
| Cross-user write | 403/404 for modifying other user's objects |
| Cross-tenant read | 403/404 for other tenant's objects |
| Vertical escalation | 403/404 for higher-privilege objects |
| Mass assignment | Extra fields ignored/rejected |
| GraphQL Global ID | Invalid/other-user IDs return 403/404 |
| **2024-2025: HTTP Method Switching** | All methods (GET/PUT/DELETE/PATCH) return 403/404 |
| **2024-2025: Cache-Based BOLA** | Cache headers show no cross-user leakage |
| **2024-2025: Async BOLA** | WebSocket/SSE/gRPC streams return 403/404 |
| **2024-2025: Differential Testing** | Automated test suite passes for all escalation types |

---

## False Positive Reduction

| Scenario | Not a Vulnerability |
|---|---|
| Public objects | Intentionally accessible without auth |
| Shared objects | Explicit sharing/collaboration feature |
| "Not found" for all IDs | No object exists, not authorization failure |
| Parameter format error | Invalid UUID format returns 400 |
| Rate limiting | 429 Too Many Requests, not 200 |
| **2024-2025: Cache HIT for public data** | CDN caches public objects legitimately |
| **2024-2025: GraphQL @defer partial auth** | Partial response with auth on deferred fragments |
| **2024-2025: Async eventual consistency** | Temporary 404 during replication |

---

## Attack Chains

| Chain | Initial | Intermediate | Final Impact |
|---|---|---|---|
| BOLA → ATO | Access user object | Reset password/email | Account takeover |
| BOLA → Data Export | Access export endpoint | Download all data | Mass data breach |
| BOLA → Admin | Access admin object | Modify admin settings | Privilege escalation |
| BOLA → Payment | Access order object | View/modify payment | Financial fraud |
| BOLA → API Key | Access API key object | Reveal secret | Credential theft |
| GraphQL BOLA → Mass | Batch query | Extract multiple objects | Bulk data access |
| **2024-2025: BOLA → Cache Poisoning** | Cache key manipulation | Poisoned response cached | Persistent data leakage |
| **2024-2025: BOLA → Async Stream** | WebSocket subscription | Real-time data exfil | Continuous data access |
| **2024-2025: BOLA → Presigned URL** | S3 signed URL manipulation | Direct object access | Bypass API auth entirely |
| **2024-2025: BOLA → Feature Flag** | Flag evaluation override | Enable premium features | Business logic bypass |

---

## Evidence Requirements

- Request/response pairs showing unauthorized access
- Object IDs tested (own vs other user's)
- Authentication context (user A vs user B)
- Response codes, headers, body
- GraphQL queries and responses
- Reproduction steps
- **2024-2025:** Differential test results (baseline vs test)
- **2024-2025:** Cache header evidence (X-Cache, Age, ETag)
- **2024-2025:** HTTP method switching test matrix
- **2024-2025:** Async channel test results (WebSocket/SSE/gRPC)
- **2024-2025:** GenAI-generated test cases and results
- **2024-2025:** API gateway configuration evidence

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

---

## References and Provenance

- **Primary:** AgntX-Hunter Offensive/Identity/Authorization family skill (Testing API for BOLA)
- **Primary:** OWASP API Security Top 10 2023 — API1: Broken Object Level Authorization
- **Primary:** Bug Bounty Bootcamp (Vickie Li) — Ch 10: IDOR/BOLA, Ch 24: API Hacking
- **Primary:** Real-World Bug Hunting (Peter Yaworski) — Ch 16: IDOR
- **Primary:** The Web Application Hacker's Handbook — Ch 8: Attacking Access Controls
- **Reference:** CWE-639: Authorization Management Errors
- **Reference:** CWE-863: Authority Control Issues
- **Reference:** CWE-548: Information Exposure Through Directory Traversal
- **2024-2025:** OWASP API Security Top 10 2023 — Updated rankings, GraphQL focus
- **2024-2025:** GraphQL Specification — Global ID, Relay cursors, @defer/@stream
- **2024-2025:** PortSwigger Research — HTTP Method Switching, Cache-Based BOLA
- **2024-2025:** Nuclei BOLA Templates — Automated detection
- **2024-2025:** Schemathesis / Dredd — OpenAPI-driven testing
- **2024-2025:** GraphQL Cop / Security Audit — Static analysis tools

---

## Related Skills & Capabilities

- `skills/web/idor/` — IDOR Master Skill
- `skills/web/api_trust/` — API Vulnerability Map
- `skills/offensive/identity/authorization/` — Authorization testing family
- `capabilities/recon/api-surface/` — API surface discovery capability
- `skills/web/graphql/` — GraphQL Security Testing

---

## Tests and Acceptance Criteria

- System can describe BOLA hunting purpose
- System can enumerate BOLA testing methodology
- System can identify GraphQL BOLA variants (Global ID, batching, aliases)
- System can construct mass assignment payloads
- **2024-2025:** System can test HTTP method switching BOLA
- **2024-2025:** System can test cache-based BOLA
- **2024-2025:** System can construct differential testing framework
- **2024-2025:** System can identify async/event-driven BOLA vectors
- **2024-2025:** System can test API gateway BOLA misconfigurations
- **2024-2025:** System can generate BOLA tests from OpenAPI/GraphQL specs
- System enforces safety constraints (scope, no excessive enumeration)