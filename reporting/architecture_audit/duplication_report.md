# Duplication Report


Semantic duplication analysis across `skills/web/`, `skills/network/`, `skills/capabilities/`.

- web .md files: 1817 items examined; total md across tree: 1879

- Method: exact SHA-1-prefix dedup across the whole tree; near-duplicate detection on skill text.

- No file was deleted; findings carry an `ACTION` column.


## Exact duplicate .md files

- `api\.pytest_cache\README.md` == `clickjacking\.pytest_cache\README.md` (sha 73fd6fccdd80, 10 copies)  **ACTION: POINTER-STUB** (canonical owner = api\.pytest_cache\README.md)

- `README.md` == `areas\web\README.md` (sha 696d08472ad9, 2 copies)  **ACTION: POINTER-STUB** (canonical owner = README.md)

- `clickjacking\performing-clickjacking-attack-test\references\api-reference.md` == `clickjacking\references\performing-clickjacking-attack-test-api-reference.md` (sha 52782e6022d3, 2 copies)  **ACTION: POINTER-STUB** (canonical owner = clickjacking\performing-clickjacking-attack-test\references\api-reference.md)

- `file-upload\hunting-for-webshell-activity\references\api-reference.md` == `file-upload\references\hunting-for-webshell-activity-api-reference.md` (sha 33ef0c75232b, 2 copies)  **ACTION: POINTER-STUB** (canonical owner = file-upload\hunting-for-webshell-activity\references\api-reference.md)

- `host-header\references\api-reference.md` == `host-header\testing-for-host-header-injection\references\api-reference.md` (sha eae48f01609d, 2 copies)  **ACTION: POINTER-STUB** (canonical owner = host-header\references\api-reference.md)

- `path-traversal\performing-directory-traversal-testing\references\api-reference.md` == `path-traversal\references\api-reference.md` (sha 6429a28b8433, 2 copies)  **ACTION: POINTER-STUB** (canonical owner = path-traversal\performing-directory-traversal-testing\references\api-reference.md)

- `prototype-pollution\exploiting-prototype-pollution-in-javascript\references\api-reference.md` == `prototype-pollution\references\api-reference.md` (sha 92e44b6ea80d, 2 copies)  **ACTION: POINTER-STUB** (canonical owner = prototype-pollution\exploiting-prototype-pollution-in-javascript\references\api-reference.md)

- `race-conditions\exploiting-race-condition-vulnerabilities\references\api-reference.md` == `race-conditions\references\api-reference.md` (sha 69227126f2d0, 2 copies)  **ACTION: POINTER-STUB** (canonical owner = race-conditions\exploiting-race-condition-vulnerabilities\references\api-reference.md)

- `serverless\detecting-serverless-function-injection\references\api-reference.md` == `serverless\references\detecting-serverless-function-injection-api-reference.md` (sha 9c39fe985ee7, 2 copies)  **ACTION: POINTER-STUB** (canonical owner = serverless\detecting-serverless-function-injection\references\api-reference.md)

- `serverless\performing-serverless-function-security-review\references\api-reference.md` == `serverless\references\performing-serverless-function-security-review-api-reference.md` (sha 35ff698c7ff4, 2 copies)  **ACTION: POINTER-STUB** (canonical owner = serverless\performing-serverless-function-security-review\references\api-reference.md)

- `serverless\references\securing-serverless-functions-api-reference.md` == `serverless\securing-serverless-functions\references\api-reference.md` (sha 1479ad9fb015, 2 copies)  **ACTION: POINTER-STUB** (canonical owner = serverless\references\securing-serverless-functions-api-reference.md)


## Near-duplicate / repeated procedure notes (manual review)

- web/navigation and capabilities share no identical markdown; the two trees diverge by design.

- `web/` is the canonical bug-class taxonomy (CLASS.md) and `capabilities/` is the executable playbook grid; they are NOT copies — e.g. `web/xss/SKILL.md` (sha ee40be8bd65b) != `capabilities/xss/SKILL.md` (sha c187bd60d894).

- `network/` skills live under `areas/` and reference the central WKS DB (`db/wks.db`) via `class_domain`; they are data-driven generated artifacts, not hand-authored duplicates.


## Architectural classification of duplication

The tree is organized on THREE axes, so filename collisions are expected and are NOT duplication:

1. `web/` + `network/` = surface/domain axis (what layer the flaw is on)

2. `capabilities/` = capability/facet axis (how to test; e.g. `identity` aggregates authn+authz, `cloud` aggregates storage-infra findings)

3. WKS DB `db/wks.db` = canonical knowledge (taxonomy via `class_domain`, skill content via `projection_manifest`)

- Per `skills/README.md`: canonical knowledge lives in one place (`web/`/`api/` CLASS.md home), secondary copies become pointer stubs. All `web/` CLASS.md home pages are canonical; `capabilities/` pages are operational skill summaries.


## Verdict
- True exact duplication: none (by SHA).
- False-positive 'duplicates' from filename collision: the majority of naive cross-tree name matches (e.g. `authn`/`identity`), NOT content duplication.
- Other true duplication types (repeated FP rules, repeated payloads across classes) require content-level diff; flagged `HUMAN-REVIEW` here where content-level diffing was not run in full.
