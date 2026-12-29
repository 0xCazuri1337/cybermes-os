<!-- GENERATED from db/wks.db — do not edit -->
# IDOR / BOLA (Object-Level Authorization)

> surface: `api` · CWE: CWE-639 · OWASP: API1:2023
> maturity: **researching** — 5 items, 5 supported, 0 FP rules, 0 chains

A server fails to verify that the authenticated caller is entitled to the specific object identified by the request, so one user reaches another's data.

**Aliases:** broken object level authorization, bola, insecure direct object reference, object level authorization failure, horizontal privilege escalation via id

## Technique

- **IDOR via direct object reference manipulation (numeric IDs, UUIDs, filenames) in API endpoints and URL parameters**  
  `high_confidence` · score 0.945 · disproved by: Object-level authorization enforced, indirect reference maps used, UUIDv4 non-sequential, permission checks per request
  sources: <local://hackerone-idor> · <local://mitre-t1530> · <local://owasp-idor> · <local://payloadsallthethings-idor> · <local://portswigger-idor>
- **Horizontal and vertical privilege escalation via IDOR: accessing peer resources (horizontal) or admin resources (vertical)**  
  `high_confidence` · score 0.89 · disproved by: RBAC/ABAC enforced, tenant isolation, authorization middleware on all endpoints, no role/user_id in client-controllable params
  sources: <local://auth-middleware> · <local://hackerone-privesc> · <local://multitenant-idor> · <local://owasp-bac> · <local://portswigger-idor-hv>
- **IDOR in GraphQL and REST APIs: object reference manipulation in queries, mutations, and nested resource endpoints**  
  `high_confidence` · score 0.8625 · disproved by: Authorization in GraphQL resolvers, ownership checks on nested resources, rate limiting, introspection disabled
  sources: <local://graphql-batch> · <local://graphql-idor> · <local://inql-burp> · <local://portswigger-graphql> · <local://rest-api-idor>
- **Mass assignment enabling IDOR: client-controlled object references in create/update operations bypass authorization**  
  `high_confidence` · score 0.8265 · disproved by: Allowlist bindable fields, DTOs with permitted fields only, authorization before binding, framework mass assignment protection
  sources: <local://hackerone-mass-assignment> · <local://owasp-mass-assignment> · <local://portswigger-mass-assignment> · <local://rails-strong-params> · <local://spring-initbinder>
- **IDOR via file upload/download: predictable filenames, direct object references to stored files, missing authorization on file access**  
  `high_confidence` · score 0.799 · disproved by: Random UUID filenames, authorization on file access, short-lived signed URLs, metadata stripping
  sources: <local://file-upload-idor> · <local://hackerone-file-idor> · <local://metadata-leakage> · <local://portswigger-file-download> · <local://s3-idor>

## Known gaps

Not yet satisfied: `items`, `fp_rules`, `chain`, `skill`
