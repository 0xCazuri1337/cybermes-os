# Methodology — IDOR / BOLA (Object-Level Authorization)

> Derived from 5 verified items. Regenerate with `python -m wks.methodgen --class idor --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** A server fails to verify that the authenticated caller is entitled to the specific object identified by the request, so one user reaches another's data.

**References.** CWE-639 · API1:2023

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**IDOR via direct object reference manipulation (numeric IDs, UUIDs, filenames) in API endpoints and URL parameters**

Insecure Direct Object Reference (IDOR) occurs when an application exposes internal object references (database keys, filenames, UUIDs) in URLs or API parameters without verifying authorization. Attack vectors: (1) Numeric ID enumeration: /api/users/123 -> /api/users/124, (2) UUID prediction: if UUIDs are sequential or v1 time-based, (3) Filename manipulation: /download?file=report.pdf -> /download?file=../../etc/passwd, (4) API parameter tampering: ?user_id=123 -> ?user_id=124, (5) GraphQL/REST: query { user(id: 123) } -> query { user(id: 124) }. Detection: Change object reference in requests, check if response contains other users' data. Tools: Burp Suite Autorize, IDOR Hunter, custom scripts. Mitigation: Object-level authorization checks, indirect reference maps (session-bound tokens), UUIDv4 non-sequential, permission validation per request.

- *Disproof:* Object-level authorization enforced, indirect reference maps used, UUIDv4 non-sequential, permission checks per request
- *Evidence:* high_confidence — [hackerone-idor](local://hackerone-idor); [mitre-t1530](local://mitre-t1530); [owasp-idor](local://owasp-idor)

**Horizontal and vertical privilege escalation via IDOR: accessing peer resources (horizontal) or admin resources (vertical)**

IDOR privilege escalation types: (1) Horizontal: User A accesses User B's data (same role) - e.g., /api/profile/123 -> /api/profile/124, order history, messages, files; (2) Vertical: User accesses higher-privilege resources - e.g., regular user accesses /api/admin/users, /api/admin/settings, /api/manager/reports; (3) Cross-tenant: In multi-tenant apps, tenant A accesses tenant B's data via ?tenant_id= parameter; (4) Role confusion: ?role=admin, ?is_admin=true, ?permissions=full. Detection: Test with multiple accounts, enumerate object references across roles/tenants. Tools: Autorize (Burp), custom multi-account scripts. Mitigation: Role-based access control (RBAC), attribute-based access control (ABAC), tenant isolation, authorization middleware on every endpoint.

- *Disproof:* RBAC/ABAC enforced, tenant isolation, authorization middleware on all endpoints, no role/user_id in client-controllable params
- *Evidence:* high_confidence — [auth-middleware](local://auth-middleware); [hackerone-privesc](local://hackerone-privesc); [multitenant-idor](local://multitenant-idor)

**IDOR in GraphQL and REST APIs: object reference manipulation in queries, mutations, and nested resource endpoints**

API-specific IDOR: (1) REST: /api/users/123/posts -> /api/users/124/posts, nested resources without ownership check; (2) GraphQL: query { user(id: 123) { posts { title } } } -> query { user(id: 124) { posts { title } } }, no authorization in resolvers; (3) Batch queries: query { users(ids: [123,124,125]) { email } } mass enumeration; (4) Mutation IDOR: updateUserProfile(input: { userId: 124, email: attacker@x.com }) - changing other users' data; (5) Introspection abuse: __schema reveals all object types and fields for IDOR mapping. Detection: Test object references in queries/mutations, check nested resources, batch enumeration. Tools: GraphQL Voyager, InQL, Burp GraphQL extensions. Mitigation: Authorization in GraphQL resolvers (not just gateway), ownership checks on nested resources, rate limiting, disable introspection in production.

- *Disproof:* Authorization in GraphQL resolvers, ownership checks on nested resources, rate limiting, introspection disabled
- *Evidence:* high_confidence — [graphql-batch](local://graphql-batch); [graphql-idor](local://graphql-idor); [inql-burp](local://inql-burp)

**Mass assignment enabling IDOR: client-controlled object references in create/update operations bypass authorization**

Mass assignment IDOR: (1) Hidden parameters: POST /api/users { name: attacker, user_id: 124, role: admin } - server binds all fields; (2) Nested objects: POST /api/orders { user: { id: 124 }, items: [...] } - creating resources for other users; (3) Bulk operations: PATCH /api/users/bulk { updates: [{ id: 123, email: x }, { id: 124, email: y }] } - mass IDOR; (4) GraphQL input objects: mutation { updateUser(input: { id: 124, email: attacker@x.com }) } - no ownership check. Detection: Fuzz hidden/nested parameters, test bulk operations, check GraphQL input object binding. Tools: Burp Suite, custom mass assignment fuzzers. Mitigation: Allowlist bindable fields (not blocklist), DTOs/ViewModels with only permitted fields, authorization before binding, disable mass assignment in frameworks (Rails strong_params, Spring @InitBinder).

- *Disproof:* Allowlist bindable fields, DTOs with permitted fields only, authorization before binding, framework mass assignment protection
- *Evidence:* high_confidence — [hackerone-mass-assignment](local://hackerone-mass-assignment); [owasp-mass-assignment](local://owasp-mass-assignment); [portswigger-mass-assignment](local://portswigger-mass-assignment)

**IDOR via file upload/download: predictable filenames, direct object references to stored files, missing authorization on file access**

File-based IDOR: (1) Predictable filenames: upload generates /uploads/user123_report.pdf -> attacker guesses /uploads/user124_report.pdf; (2) Direct file references: /download?file_id=123 or /files/abc123.pdf without ownership check; (3) S3/Blob storage: presigned URLs with predictable paths, bucket enumeration; (4) Metadata leakage: EXIF data, document properties revealing other users' files; (5) Chunked uploads: resume upload with another user's session ID. Detection: Upload file, note reference pattern, enumerate other users' files. Tools: S3BucketFinder, custom enumeration scripts. Mitigation: Random UUID filenames, authorization on every file access, signed URLs with short expiry, no direct object references in client, metadata stripping.

- *Disproof:* Random UUID filenames, authorization on file access, short-lived signed URLs, metadata stripping
- *Evidence:* high_confidence — [file-upload-idor](local://file-upload-idor); [hackerone-file-idor](local://hackerone-file-idor); [metadata-leakage](local://metadata-leakage)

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
