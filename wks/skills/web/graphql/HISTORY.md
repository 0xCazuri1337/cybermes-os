# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 30 (supported 29), FP rules 8, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-06 15:59 — 183 diff lines
- items: 10 (supported 10), FP rules 1, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- graphql@current
+++ graphql@new
@@ -15,148 +15,55 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-1004 · OWASP API8:2023
-> evidence: 30 items, 29 supported, 8 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 10 items, 10 supported, 1 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
 A single flexible endpoint replaces many REST routes, so authorization must hold per resolved object rather than per route.
 
 **Also called:** graphql, graphql introspection, graphql batching, alias overload, graphql injection, deeply nested query dos
 
 
-## Prerequisites (do not start without these)
-
-- An attackable GraphQL surface is a single path (usually /graphql) that accepts a POST body with a JSON {"query": ...} document and serves every operation type.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Every candidate path returns HTML, 404, or a JSON error with no __typename key, meaning no GraphQL service is mounted there.
-  - Sources: <https://portswigger.net/web-security/graphql> · <https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html>
-- Unauthenticated introspection on the production GraphQL endpoint is the precondition that converts one endpoint into a full map of queries, mutations and private fields.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The probe returns "Introspection is disabled" or an authorization error, and no type, query or mutation names appear in the response body.
-  - Sources: <https://portswigger.net/web-security/graphql> · <https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html>
-
 ## Recon signals (where to look)
 
-- A node(id:) or nodes(ids:) field on the root Query type exposes a standard mechanism for asking for an object by its global ID, so the object is reachable by ID rather than only through its parent field.  _(merged 1 duplicate row(s))_
-  - **Disproof:** No node, nodes or __Node interface appears in the schema or in response errors, so objects are only reachable through parent resolvers with their own authorization.
-  - Sources: <https://graphql.org/learn/global-object-identification/> · <https://relay.dev/graphql/objectidentification.htm>
-- A response carrying {"data":{"__typename":"query"}}, or a populated __schema/__type block, confirms a live GraphQL root type rather than a lookalike REST route.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Both primitives return an error such as "query not present" or "Cannot query field __schema" with no data object, indicating no GraphQL schema is exposed there.
-  - Sources: <https://portswigger.net/web-security/graphql> · <https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html>
+- Detection methodology: test introspection, field duplication, alias overloading, batching, authorization, error disclosure; analyze schema for sensitive fields  _(merged 1 duplicate row(s))_
+  - **Disproof:** False positives: introspection enabled but no sensitive fields, batching enabled but rate limited, errors verbose but no sensitive info. Must verify actual impact.
+  - Sources: <local://inql-burp> · <local://owasp-graphql-testing> · <local://portswigger-graphql>
 
 ## Techniques (what to change)
 
-- ** A GraphQL endpoint that serves queries over GET (`/graphql?query=...`) while WAF rules, CSRF checks, or rate limiters only inspect POST JSON bodies is reachable via simple `<img>`/link tag in a victim browser (CSRF) and evades POST-scoped controls, while still accepting the same `query`/`variables` operations.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If GET requests to the same endpoint return an error (only POST is served) or GET is subjected to the same CSRF-token / auth / rate-limit pipeline as POST, there is no GET bypass.
-  - Sources: <https://github.com/dmbs335/the-map/blob/main/01-injection/graphql.md> · <https://graphql.org/learn/performance/> · <https://jovidecroock.com/blog/graphql-myths/>
-- ** A server that accepts `subscription` operations on a long-lived WebSocket/SSE stream without per-connection authentication and without a cap on concurrent streams lets an unauthenticated client hold many expensive resolvers open, exhausting the resolver pool and bypassing per-HTTP-request rate limits.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If unauthenticated `subscription` operations are rejected and the number of concurrently held streams is capped (extra attempts refused) with no growth in resolver/thread usage per unauthenticated hold, there is no subscription abuse.
-  - Sources: <https://graphql.org/learn/security/> · <https://afine.com/graphql-security-from-a-pentesters-perspective> · <https://www.stingrai.io/blog/graphql-api-vulnerabilities-and-common-attacks>
-- ** A server that accepts a persisted-query hash / query ID without re-resolving the operation and re-checking auth lets an attacker replay a previously-allowed high-privilege operation hash (captured from logs, client bundles, or cache) even after the full introspected schema is hidden or the operation is delisted.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If a replayed hash from a different identity or after the operation is removed is rejected or re-authorised per-field and never returns data for the new caller, there is no persisted-query replay.
-  - Sources: <https://afine.com/graphql-security-from-a-pentesters-perspective> · <https://safeguard.sh/resources/blog/graphql-supply-chain-security-considerations> · <https://www.stingrai.io/blog/graphql-api-vulnerabilities-and-common-attacks>
-- A GraphQL API with introspection enabled in production discloses the types and operations the endpoint supports, including operations reserved for high-privilege users, and an undocumented endpoint absent from the gateway route table discloses by existing at all.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If introspection is disabled or restricted to authenticated administrators in production, or the deployment enforces field-level authorisation inside the resolver rather than at the gateway, then the schema reveals no operation the caller could not already reach by name.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html> · <https://securitylabs.datadoghq.com/articles/coordinated-github-api-enumeration/> · <https://checkmarx.com/blog/move-over-verbose-error-messages-graphql-apis-are-here/>
-- A deeply nested query or a huge pagination argument runs unbounded resolver work when no depth or amount limit is configured, exhausting DB connections and CPU.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The server rejects the document with a complexity/depth validation error before executing, or returns within baseline latency with a bounded result set.
-  - Sources: <https://portswigger.net/web-security/graphql> · <https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html>
-- Aliasing one field N times, or posting a JSON array of N operations, multiplies resolver executions past per-request rate limits because limiters count HTTP requests, not operations.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The single amplified request returns a validation error, a 429, or a data object with fewer entries than aliases sent, so no extra resolver work occurred.
-  - Sources: <https://portswigger.net/web-security/graphql> · <https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html>
-
-## Tests
-
-- A GraphQL test is proven when introspection left active lets an attacker query the API to glean schema information, because the introspection feature returns the full schema.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the introspection query returns an error and matches the invalid-query control, so introspection was disabled. The distinguishing check is the introspection response versus the control.
-  - Sources: <https://portswigger.net/web-security/graphql> · <https://graphql.org/learn/serving-over-http/>
-- A depth or complexity denial-of-service is proved when the same operation at increasing nesting depth is accepted and the server-side cost rises measurably with depth - response time, resolver count, or database queries per second on the backend - rather than by the existence of a deep query in a request body.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false if the endpoint rejects the operation at the configured depth with a GraphQL error naming the depth or complexity limit, because then the demand control is present and working - and the fact that such a limit exists is a mitigation to record, not a defect. It is also false if the added depth only increases the size of a static response while the backend query count stays flat, which indicates the extra levels resolve from an already-materialised object rather than from new I/O. Finally it is false if the timing growth is attributable to the client, to a rate limiter that answered with a cached 429 body, or to a shared test account's own data volume rather than to attacker-controlled query shape; re-run with a fresh minimal object and an authenticated baseline before concluding.
-  - Sources: <https://cwe.mitre.org/data/definitions/400.html> · <https://graphql.org/learn/performance/>
-- Alias or batch amplification is proved only when one HTTP request produces N distinct observable side effects - N created rows, N outbound backend calls visible in the response, or N distinct resolver results each carrying a different server-generated value - rather than merely N aliases appearing in the query text.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false whenever the response contains GraphQL errors for the aliased selections, because an errored field contributes no resolver work to the data path and the amplification did not occur. It is also false if the server's only defence was an input-size or alias-count limit that rejected the whole request - a rejected request executed nothing. And it is false if the N values you observed are byte-identical, which indicates field-level response caching or deduplication rather than N executions; re-test with per-alias unique arguments that force distinct cache keys before claiming amplification.
-  - Sources: <https://cwe.mitre.org/data/definitions/770.html> · <https://graphql.org/learn/performance/> · <https://graphql.org/learn/queries/>
-- GraphQL introspection is proved by sending an introspection query and receiving the full schema with types, fields and mutations.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the introspection query returns an error and no schema types are disclosed in the response.
-  - Sources: <https://graphql.org/learn/global-object-identification/> · <https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html>
-- Introspection is only a finding when an unauthenticated request to the production endpoint returns a populated __schema or __type payload naming the server's own types and fields, and an empty or errored response from the same request fails the test.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false when the unauthenticated response contains no application type names, which is the expected outcome of a disabled-introspection deployment or a production-only allowlist. It is also false when the schema detail you recovered came from Did you mean suggestions or validation-error text rather than from a __schema or __type selection, since that is a materially smaller disclosure - the error path does not enumerate the type system. And a schema recovered from a public staging environment, a published SDL file, or a developer GraphiQL instance is evidence about that environment, not about production, so it does not satisfy this test unless the same response shape is reproducible against the production endpoint.
-  - Sources: <https://cwe.mitre.org/data/definitions/200.html> · <https://graphql.org/learn/schema/> · <https://spec.graphql.org/September2025/>
-
-## Validation bar (how to prove it)
-
-- A resource-exhaustion finding in GraphQL needs evidence of backend cost; depth limiting is not the only control, because a shallow operation with many aliases can amplify load in a single HTTP request.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim does not hold when the server enforces a document allowlist or trusted documents, because an operation the attacker cannot author cannot carry a hundred aliases or a deep list nest, and the amplification is structurally unavailable. It also fails where the API enforces field-level pagination with a server-side maximum page size, because the aliased-query cost is then bounded per alias regardless of how many aliases appear. And a finding needs a measured delta - a 200 response to a large document proves only that the document was accepted, not that it cost anything, so a purely qualitative large-query report is not the evidence this rule asks for.
-  - Sources: <https://portswigger.net/web-security/graphql> · <https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html> · <https://graphql.org/learn/security/>
+- Alias overloading (query { a:field b:field c:field ... }) bypasses field duplication checks  _(merged 1 duplicate row(s))_
+  - **Disproof:** Complexity analysis counting unique aliases. Fragment expansion limits. Operation cost analysis.
+  - Sources: <local://graphql-alias-overload> · <local://graphql-cheatsheet> · <local://portswigger-graphql>
+- Batched queries (multiple operations in single HTTP request) enable mass enumeration and DoS  _(merged 1 duplicate row(s))_
+  - **Disproof:** Batch size limits. Disable batching entirely. Rate limiting per operation. Query cost analysis per batched operation.
+  - Sources: <local://apollo-batching> · <local://graphql-batching> · <local://graphql-cheatsheet>
+- Field duplication (query { field field field ... }) causes exponential resolution enabling DoS  _(merged 1 duplicate row(s))_
+  - **Disproof:** Query complexity limits. Field deduplication in validation. Depth limiting. Timeout on resolution.
+  - Sources: <local://graphql-cheatsheet> · <local://graphql-field-dup-dos> · <local://graphql-security>
+- GraphQL introspection enabled in production exposes full schema enabling attack surface mapping  _(merged 1 duplicate row(s))_
+  - **Disproof:** Introspection disabled in production. Schema published separately for consumers. GraphQL Armor, GraphQL Shield for field-level auth.
+  - Sources: <local://graphql-introspection> · <local://owasp-graphql-testing> · <local://portswigger-graphql>
+- Missing field-level authorization allows unauthorized data access via crafted queries  _(merged 1 duplicate row(s))_
+  - **Disproof:** Field-level authorization directives. Resolver-level permission checks. Data loader authorization. GraphQL Shield policy enforcement.
+  - Sources: <local://graphql-authz> · <local://graphql-cheatsheet> · <local://portswigger-graphql>
+- Verbose GraphQL error messages leak stack traces, SQL queries, internal schema details  _(merged 1 duplicate row(s))_
+  - **Disproof:** Production error masking. Custom error formatter. GraphQL Armor. Disable debug/introspection in production.
+  - Sources: <local://graphql-cheatsheet> · <local://graphql-error-disclosure> · <local://graphql-security>
 
 ## False-positive rules (when to reject it)
 
-- A GraphQL response containing both data and errors is a partial success, not a rejection, so a field that returned data alongside a sibling field's error has executed and its authorization decision must be evaluated on that data.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false when the error is a request error rather than a field error, because those abort execution before the field resolvers run and no data key is produced - the finding then rests on the data being absent, not on the errors array being present. It also fails where a Non-Null field bubbles the null upward and erases the whole data key, which is the correct deny and must not be reported as partial success. And a response that omits the data key entirely while returning errors is a rejection under either reading, so the rule is only about reading partial responses properly.
-  - Sources: <https://graphql.org/learn/response/> · <https://neo4j.com/docs/graphql/current/security/authorization/>
-- Alias or batch "success" is a false positive when the response body is GraphQL errors, and DoS impact is a false positive when it only reproduces on dev or staging.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Each alias and each array element returns its own populated data entry or side effect, and the same nested query measurably degrades the production instance.
-  - Sources: <https://api-security.owasp.org/editions/2023/en/0xa8-security-misconfiguration/> · <https://portswigger.net/web-security/graphql> · <https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html>
-- An API that refuses __schema introspection is not thereby protected, and a report that closes on 'introspection is disabled' is reporting the absence of one discovery channel, not the presence of authorization.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false as a statement about a given deployment when the operation surface is genuinely closed to untrusted clients by a control outside GraphQL - an mTLS or sender-constrained client credential, a client-certificate-gated gateway, or a document allowlist that only accepts operations the server itself issued. In that architecture obscurity is a genuine layer rather than the only layer, and an unauthenticated tester genuinely cannot discover the schema. It is also false as a claim that introspection-disabled APIs are always reachable - some servers reject unknown fields entirely with a request error and no partial data, which raises the bar considerably even though it is not a formal control.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html> · <https://graphql.org/learn/security/>
-- Schema detail recovered only from "Did you mean" suggestions or validation errors is a materially smaller finding than live introspection and must be reported separately.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The __schema query returns the full types, fields, and descriptions arrays, so the disclosure is real introspection rather than suggestion text.
-  - Sources: <https://api-security.owasp.org/editions/2023/en/0xa8-security-misconfiguration/> · <https://portswigger.net/web-security/graphql> · <https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html>
-
-## Evidence requirements
-
-- A convincing observation for this class is: Observable side effects such as created rows beat a bare valid:true in the proof.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (graphql.validation.rate_limit_bypass_proof) states the full boundary.
-  - Sources: <https://portswigger.net/web-security/graphql> · <https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html>
... (truncated)
```
