# Duplication Analysis — SHA + semantic

## Method
- **SHA**: whole-tree exact-content scan (SHA-256 full hash) over all 6051 files; SHA-1-prefix (first 10 hex) reported where it matches prior findings.
- **Semantic**: manual content review of near-duplicates (same structure, different topic) — classified as canonical-primary vs pointer-stub vs intentional separation.

## SHA-256 result: exact duplicate families
| Family (first 12 hex) | # copies | Content type |
|---|---|---|
| e3b0c44298a… | 39 | empty files |
| ba1ab9706b… | 9 | `runtime/state/run-*.json` (transient state, same template) |
| 55f303cd60… | 6 | `runtime/state/run-*.json` |
| 07aae0e4ad… | 5 | `hk_xwalk3.json`, `hk_xwalk*.json` (run config) |
| 94ffed2074… | 4 | `runtime/loop/dc2/*.txt` (probe output) |
| 4888df171e… | 4 | `runtime/state/run-*.json` |
| 8a0320c753… | 2 | `wstg-index.bak` / `wstg-index.json` |
| ea… (2 copies) | 2 | Sqli/XSS `verify_citations.py` |
| 4b982fa7cd… | 2 | `_dispatch.log`, `rounds/gate-real.txt` |
| 434087c000… | 2 | P2-turn2.md / PROBE-turn2.md |
| 696d08472a… | 2 | `README.md` == `areas/web/README.md` |
| 52782e6022… | 2 | clickjacking reference-mirror pair |
| 33ef0c7523… | 2 | file-upload reference-mirror pair |
| eae48f0160… | 2 | host-header reference-mirror pair |
| 6429a28b84… | 2 | path-traversal reference-mirror pair |
| 92e44b6ea8… | 2 | prototype-pollution reference-mirror pair |
| 69227126f2… | 2 | race-conditions reference-mirror pair |
| 9c39fe985e… | 2 | serverless (detecting-function-injection) reference-mirror pair |
| 35ff698c7f… | 2 | serverless (function-security-review) reference-mirror pair |
| 1479ad9fb0… | 2 | serverless (securing-serverless-functions) reference-mirror pair |
| **Total exact-duplicate families (scan + boilerplate)**: 21 |

(The pytest_cache `README.md` x10 family, sha 73fd6fccdd80, is excluded from the scan by convention.)

## Semantic analysis — the idea-bearing duplicates
All true-value duplicates fall into **three classes**:

1. **Pointer-stub reference mirrors (intentional).** The `references/api-reference.md` pairs under each `capabilities/*` facet are identical reference files duplicated for navigation convenience:
   - `clickjacking/performing-clickjacking-attack-test/references/api-reference.md` == `clickjacking/references/performing-clickjacking-attack-test-api-reference.md`
   - `file-upload/hunting-for-webshell-activity/references/api-reference.md` == `file-upload/references/hunting-for-webshell-activity-api-reference.md`
   - `host-header/references/api-reference.md` == `host-header/testing-for-host-header-injection/references/api-reference.md`
   - `path-traversal/performing-directory-traversal-testing/references/api-reference.md` == `path-traversal/references/api-reference.md`
   - `prototype-pollution/exploiting-prototype-pollution-in-javascript/references/api-reference.md` == `prototype-pollution/references/api-reference.md`
   - `race-conditions/exploiting-race-condition-vulnerabilities/references/api-reference.md` == `race-conditions/references/api-reference.md`
   - `serverless/detecting-serverless-function-injection/references/api-reference.md` == `serverless/references/detecting-serverless-function-injection-api-reference.md`
   - `serverless/performing-serverless-function-security-review/references/api-reference.md` == `serverless/references/performing-serverless-function-security-review-api-reference.md`
   - `serverless/references/securing-serverless-functions-api-reference.md` == `serverless/securing-serverless-functions/references/api-reference.md`
   → Each pair's canonical owner is the facet's primary `references/` file. ACTION: POINTER-STUB.

2. **Canonical-once (intentional separation).** `web/xss/SKILL.md` (sha ee40be8bd65b) != `capabilities/xss/SKILL.md` (sha c187bd60d894). `web/` is the canonical bug-class taxonomy; `capabilities/` is the executable playbook grid. Not duplication.

3. **Transient state (not duplication).** `runtime/state/run-*.json` (9, 6, 4 copies) and probe/seed files are runtime artefacts with the same template — they are state snapshots, not content duplication.

## Verdict
- **True exact duplication (idea-bearing): none beyond the pointer-stub reference mirrors.**
- **Filename collisions (cross-tree same basename, different content): the majority of naive matches** (e.g. `authn`/`identity`), not content duplication.
- **False-positive 'duplicates' from path similarity** are resolved by the three-axis tree (surface / capability / WKS core), not content.
- Factored by hash: 21 exact-duplicate families (39 empty files; 39 transient-state templates; 9 reference-mirror pairs; 1 README pair; 1 pytest_cache boilerplate x10).
- README/areas/web README.md pair (sha 696d08472ad9, 2 copies) is also a pointer stub.
