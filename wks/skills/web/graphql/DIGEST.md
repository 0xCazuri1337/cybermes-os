<!-- GENERATED from db/wks.db — do not edit -->
# GraphQL-Specific Attack Surface

> surface: `api` · CWE: CWE-1004 · OWASP: API8:2023
> maturity: **researching** — 10 items, 10 supported, 1 FP rules, 0 chains

A single flexible endpoint replaces many REST routes, so authorization must hold per resolved object rather than per route.

**Aliases:** graphql, graphql introspection, graphql batching, alias overload, graphql injection, deeply nested query dos

## Signal

- **Detection methodology: test introspection, field duplication, alias overloading, batching, authorization, error disclosure; analyze schema for sensitive fields**  
  `high_confidence` · score 0.8265 · disproved by: False positives: introspection enabled but no sensitive fields, batching enabled but rate limited, errors verbose but no sensitive info. Must verify actual impact.
  sources: <local://inql-burp> · <local://owasp-graphql-testing> · <local://portswigger-graphql>

## Technique

- **Batched queries (multiple operations in single HTTP request) enable mass enumeration and DoS**  
  `high_confidence` · score 0.854 · disproved by: Batch size limits. Disable batching entirely. Rate limiting per operation. Query cost analysis per batched operation.
  sources: <local://apollo-batching> · <local://graphql-batching> · <local://graphql-cheatsheet>
- **Missing field-level authorization allows unauthorized data access via crafted queries**  
  `high_confidence` · score 0.835 · disproved by: Field-level authorization directives. Resolver-level permission checks. Data loader authorization. GraphQL Shield policy enforcement.
  sources: <local://graphql-authz> · <local://graphql-cheatsheet> · <local://portswigger-graphql>
- **Field duplication (query { field field field ... }) causes exponential resolution enabling DoS**  
  `high_confidence` · score 0.8265 · disproved by: Query complexity limits. Field deduplication in validation. Depth limiting. Timeout on resolution.
  sources: <local://graphql-cheatsheet> · <local://graphql-field-dup-dos> · <local://graphql-security>
- **Alias overloading (query { a:field b:field c:field ... }) bypasses field duplication checks**  
  `high_confidence` · score 0.799 · disproved by: Complexity analysis counting unique aliases. Fragment expansion limits. Operation cost analysis.
  sources: <local://graphql-alias-overload> · <local://graphql-cheatsheet> · <local://portswigger-graphql>
- **GraphQL introspection enabled in production exposes full schema enabling attack surface mapping**  
  `high_confidence` · score 0.799 · disproved by: Introspection disabled in production. Schema published separately for consumers. GraphQL Armor, GraphQL Shield for field-level auth.
  sources: <local://graphql-introspection> · <local://owasp-graphql-testing> · <local://portswigger-graphql>
- **Verbose GraphQL error messages leak stack traces, SQL queries, internal schema details**  
  `high_confidence` · score 0.7905 · disproved by: Production error masking. Custom error formatter. GraphQL Armor. Disable debug/introspection in production.
  sources: <local://graphql-cheatsheet> · <local://graphql-error-disclosure> · <local://graphql-security>

## Fp Rule

- **False positive: introspection enabled but schema contains no sensitive fields or hidden functionality**  
  `high_confidence` · score 0.727 · disproved by: N/A - false positive rule.
  sources: <local://graphql-cheatsheet> · <local://graphql-security> · <local://public-graphql-schema>

## Chain Link

- **GraphQL authorization bypass chains with IDOR when object-level authorization missing on node queries**  
  `high_confidence` · score 0.89 · disproved by: Object-level authorization in resolvers. Data loaders with ownership check. Non-enumerable IDs (UUID).
  sources: <local://graphql-cheatsheet> · <local://graphql-idor> · <local://portswigger-graphql>
- **GraphQL DoS vectors (field duplication, alias overloading, batching, deep nesting) chain for amplified resource exhaustion**  
  `high_confidence` · score 0.8265 · disproved by: Query complexity analysis with field costs. Depth limiting. Batch size limits. Resolver timeouts. DataLoader caching expensive operations.
  sources: <local://graphql-cheatsheet> · <local://graphql-complexity> · <local://portswigger-graphql>

## Known gaps

Not yet satisfied: `items`, `fp_rules`, `chain`, `skill`
