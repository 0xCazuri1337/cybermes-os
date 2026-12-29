# Methodology — GraphQL-Specific Attack Surface

> Derived from 10 verified items. Regenerate with `python -m wks.methodgen --class graphql --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** A single flexible endpoint replaces many REST routes, so authorization must hold per resolved object rather than per route.

**References.** CWE-1004 · API8:2023

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Reconnaissance signals

_What to look for while mapping the surface, and where each signal tells you the rest of the procedure is worth running._

**Detection methodology: test introspection, field duplication, alias overloading, batching, authorization, error disclosure; analyze schema for sensitive fields**

Systematic GraphQL detection: 1) Test introspection: send __schema query, check response. 2) Test field duplication: query with 100+ same field. 3) Test alias overloading: query with 100+ aliases for same field. 4) Test batching: send array of 50 queries. 5) Test authorization: authenticate low-priv, query sensitive fields, query other user IDs. 6) Test errors: malformed query, check error detail. 7) Schema analysis: download schema via introspection or SDL, identify sensitive fields (PII, auth tokens, internal IDs). Tools: InQL (Burp), GraphQL Voyager, Altair, GraphiQL, custom scripts, graphql-cop (schema linter).

- *Disproof:* False positives: introspection enabled but no sensitive fields, batching enabled but rate limited, errors verbose but no sensitive info. Must verify actual impact.
- *Evidence:* high_confidence — [inql-burp](local://inql-burp); [owasp-graphql-testing](local://owasp-graphql-testing); [portswigger-graphql](local://portswigger-graphql)

## 2. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Batched queries (multiple operations in single HTTP request) enable mass enumeration and DoS**

Batch attacks: GraphQL supports batching multiple operations in single request (array of queries). Attacker sends 1000 queries in one request: 1) Mass enumeration (user IDs, emails). 2) DoS via resource exhaustion. 3) Rate limit bypass (single request). Testing: send batch with 100 operations, verify all execute. Mitigation: batch size limits (Apollo: maxBatchSize), disable batching, rate limit per operation not per request.

- *Disproof:* Batch size limits. Disable batching entirely. Rate limiting per operation. Query cost analysis per batched operation.
- *Evidence:* high_confidence — [apollo-batching](local://apollo-batching); [graphql-batching](local://graphql-batching); [graphql-cheatsheet](local://graphql-cheatsheet)

**Missing field-level authorization allows unauthorized data access via crafted queries**

GraphQL authorization bypass: 1) Schema exposes sensitive fields (email, ssn, creditCard) without @auth directive. 2) Resolver doesn't check user permissions. 3) Attacker queries sensitive fields directly. 4) Object-level auth missing: user queries other users' data via ID. Testing: authenticate as low-priv user, query admin fields, query other users' data by ID. Check resolver auth logic. Mitigation: field-level auth directives (@auth, @requiresAuth), resolver-level checks, policy-based auth (GraphQL Shield), data loaders with auth.

- *Disproof:* Field-level authorization directives. Resolver-level permission checks. Data loader authorization. GraphQL Shield policy enforcement.
- *Evidence:* high_confidence — [graphql-authz](local://graphql-authz); [graphql-cheatsheet](local://graphql-cheatsheet); [portswigger-graphql](local://portswigger-graphql)

**Field duplication (query { field field field ... }) causes exponential resolution enabling DoS**

GraphQL field duplication DoS: query { field1 field1 field1 ... (thousands) } forces resolver to execute same field repeatedly. If resolver has side effects (DB query, external API), causes resource exhaustion. Even without side effects, parsing/validation overhead. Testing: send query with 10000 duplicated fields, measure response time/resource usage. Mitigation: query complexity analysis (graphql-query-complexity), depth limiting, field duplication detection, operation cost analysis.

- *Disproof:* Query complexity limits. Field deduplication in validation. Depth limiting. Timeout on resolution.
- *Evidence:* high_confidence — [graphql-cheatsheet](local://graphql-cheatsheet); [graphql-field-dup-dos](local://graphql-field-dup-dos); [graphql-security](local://graphql-security)

**Alias overloading (query { a:field b:field c:field ... }) bypasses field duplication checks**

Alias overloading: attacker uses unique aliases for same field (a:field, b:field, c:field) to bypass simple field duplication detection. Each alias creates separate execution path. Combined with fragments for exponential expansion. Testing: send query with 1000 aliases for same field, check if complexity analysis catches it. Mitigation: complexity analysis counting aliases, fragment expansion limits, operation cost analysis.

- *Disproof:* Complexity analysis counting unique aliases. Fragment expansion limits. Operation cost analysis.
- *Evidence:* high_confidence — [graphql-alias-overload](local://graphql-alias-overload); [graphql-cheatsheet](local://graphql-cheatsheet); [portswigger-graphql](local://portswigger-graphql)

**GraphQL introspection enabled in production exposes full schema enabling attack surface mapping**

Introspection query (__schema, __type) reveals entire GraphQL schema: types, fields, arguments, descriptions, deprecation. Attacker uses introspection to: 1) Map all queries/mutations. 2) Find hidden/admin fields. 3) Identify sensitive data exposure. 4) Craft targeted queries. Testing: send introspection query, check if full schema returned. Tools: GraphQL Voyager, Altair, GraphiQL, InQL (Burp), custom scripts. Mitigation: disable introspection in production (Apollo: introspection: false, GraphQL.js: noIntrospection rule).

- *Disproof:* Introspection disabled in production. Schema published separately for consumers. GraphQL Armor, GraphQL Shield for field-level auth.
- *Evidence:* high_confidence — [graphql-introspection](local://graphql-introspection); [owasp-graphql-testing](local://owasp-graphql-testing); [portswigger-graphql](local://portswigger-graphql)

**Verbose GraphQL error messages leak stack traces, SQL queries, internal schema details**

GraphQL error disclosure: default error responses include: stack traces, resolver paths, SQL queries (if ORM errors), internal field names, validation details. Attacker triggers errors (malformed queries, type mismatches) to extract info. Testing: send malformed query, check error response for stack trace, SQL, internal details. Mitigation: custom error formatting (mask in production), GraphQL Armor error masking, disable debug mode.

- *Disproof:* Production error masking. Custom error formatter. GraphQL Armor. Disable debug/introspection in production.
- *Evidence:* high_confidence — [graphql-cheatsheet](local://graphql-cheatsheet); [graphql-error-disclosure](local://graphql-error-disclosure); [graphql-security](local://graphql-security)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 3. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**False positive: introspection enabled but schema contains no sensitive fields or hidden functionality**

Introspection alone is not a vulnerability if schema is public by design (public API) and contains no hidden admin fields, PII fields without auth, or internal mutations. Verification: analyze full schema for: admin-only mutations, PII fields without @auth, internal/debug fields, excessive data exposure. If schema intentionally public and reviewed, introspection is acceptable.

- *Disproof:* N/A - false positive rule.
- *Evidence:* high_confidence — [graphql-cheatsheet](local://graphql-cheatsheet); [graphql-security](local://graphql-security); [public-graphql-schema](local://public-graphql-schema)

## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 4. Chaining

_How this class escalates when combined with others. Each step is anchored to a promoted item._

**GraphQL authorization bypass chains with IDOR when object-level authorization missing on node queries**

GraphQL -> IDOR chain: 1) Schema has node(id: ID!) or user(id: ID!) query. 2) Resolver doesn't verify user owns requested object. 3) Attacker queries node(id: "victim-id") accessing victim's data. 4) Relay-style global IDs often predictable or enumerable. Testing: authenticate as user A, query user(id: "B"), verify access to B's data. Mitigation: authorization check in resolver, data loader with auth, opaque IDs not enumerable.

- *Disproof:* Object-level authorization in resolvers. Data loaders with ownership check. Non-enumerable IDs (UUID).
- *Evidence:* high_confidence — [graphql-cheatsheet](local://graphql-cheatsheet); [graphql-idor](local://graphql-idor); [portswigger-graphql](local://portswigger-graphql)

**GraphQL DoS vectors (field duplication, alias overloading, batching, deep nesting) chain for amplified resource exhaustion**

GraphQL DoS chain: combine multiple vectors for amplified effect: 1) Deep nesting (query { a { b { c { d ... } } } }) + field duplication. 2) Alias overloading + batching (100 aliases x 100 batched = 10000 executions). 3) Recursive fragments expanding exponentially. 4) Expensive resolvers (DB joins, external APIs) targeted. Impact: single request exhausts CPU/memory/database. Mitigation: query complexity analysis (cost per field), depth limits, batch limits, resolver timeouts, DataLoader caching.

- *Disproof:* Query complexity analysis with field costs. Depth limiting. Batch size limits. Resolver timeouts. DataLoader caching expensive operations.
- *Evidence:* high_confidence — [graphql-cheatsheet](local://graphql-cheatsheet); [graphql-complexity](local://graphql-complexity); [portswigger-graphql](local://portswigger-graphql)

## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Validation, Known bypasses, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
