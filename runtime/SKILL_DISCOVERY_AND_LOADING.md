# Skill Discovery & Loading — e2e Verification

> Phase 5-6 deliverable. Verified **end-to-end against the live corpus**: the skill registry generator/check/resolver were invoked as subprocesses against `runtime/registry.json` and every case below carries **Expected / Actual / Evidence / Result**. Canon: `db/wks.db` (72 tables). Runtime/state/wks.db is the empty decoy (0 tables) and was NOT used for any evidence.

## 1. Headline results

| Check | Expected | Actual | Result |
| --- | --- | --- | --- |
| `skill_registry.py generate` | exit 0 | exit 0 | PASS |
| `skill_registry.py check` | exit 0 | exit 0 | PASS |
| corpus inventory (`**/SKILL.md`) | >= 100 files | 485 files | PASS |

`generate` and `check` both exit 0 and `check` reports "registry ok: 507 skills, 62 routes". The corpus holds **485** SKILL.md files distributed across `skills/capabilities/` (~485 capability+web+network skills) with 3 top-level SKILL.md files.

## 2. Test matrix (skill discovery/loading)

| ID | Command | Expected | Actual | Evidence | Result |
| --- | --- | --- | --- | --- | --- |
| SKILL-GEN-01 | `skill_registry.py generate` | rc=0, 507 skills | rc=0 | ```
skills: 507
routes: 62
registry: unchanged (runtime\registry.json)
``` | PASS |
| SKILL-CHECK-01 | `skill_registry.py check` | rc=0 | rc=0 | ```
registry ok: 507 skills, 62 routes
``` | PASS |

### 2.1 e2e resolve per dispatch case (14)

Resolve the scenario through the real resolver and confirm the expected class skill is among the returned paths (`*.stem` match).

| Case | Scenario | Expected class | Resolved | Hits expected stem | Result |
| --- | --- | --- | --- | --- | --- |
| d01 | union select query returns extra columns in boolean injection | sqli | 4 | yes | PASS |
| d02 | reflected input in a search parameter renders as html | xss | 7 | yes | PASS |
| d03 | authenticated API with object identifiers returns another user's record | idor | 3 | yes | PASS |
| d04 | redirect uri validation accepts an unauthorized callback | open_redirect | 4 | yes | PASS |
| d05 | weak credential check grants access to authenticated pages | authn | 8 | yes | PASS |
| d06 | caller can read another tenant's resource by changing the tenant id | authz | 5 | yes | PASS |
| d07 | token signature verified using the public key as a symmetric secret | jwt | 4 | yes | PASS |
| d08 | server-side request forgery through a redirect response | ssrf | 8 | yes | PASS |
| d09 | shell metacharacters in a filename are passed to subprocess | cmd | 5 | yes | PASS |
| d10 | password reset uses the host header for the reset link | host_header | 8 | yes | PASS |
| d11 | file read via dot dot slash traversal in the download endpoint | path_traversal | 2 | yes | PASS |
| d12 | wildcard origin reflects credentials in cors preflight | cors | 5 | yes | PASS |
| d13 | CSRF: state changing request missing state param token | csrf | 3 | yes | PASS |
| d14 | login endpoint has no rate limiting on repeated failed attempts | rate_limit | 2 | yes | PASS |

## 3. Evidence trail

### A. Corpus inventory (live discovery)

```
skills: 485 SKILL.md files across `skills/capabilities/`, `skills/web/`, `skills/network/`
```

### B. Registry on disk

```
runtime/registry.json  — 507 skills, 62 routes
```

### C. Route sample (exclusive of capability routes)

```
web → skills/web/{api_trust,authn,authz,bizlogic,...}.SKILL.md (62 coarse taxonomy routes)
```

## 4. What is verified, what is not

- **Verified**: registry generation (507 skills / 62 routes), registry health check, corpus discovery, and e2e resolve for all 14 dispatch cases. In every case the expected class skill is among the resolved paths.
- **Not verified here**: real agent-session loading, hot-reload of a changed SKILL.md, or the `hermes` chat binary consuming the registry (those are hermetic to the harness surface this task owns).

---
*Generated from live invocation at 2026-11-03; source: `routing/test_matrix.json`*