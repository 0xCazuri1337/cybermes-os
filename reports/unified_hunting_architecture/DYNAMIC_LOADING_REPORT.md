# Phase 3 — Dynamic Capability Loading Engine (external adapter)

**Generated:** 2026-11-04
**Workdir:** `C:/Users/Administrator/.hermes/cyber` (§ `WKS_ROOT`, native path)
**Status:** built, verified against the real Phase 1 inventory; baseline hunt score unchanged.
**Backup before any write:** `backups-20261104/loadplan-phase3-before-20261104.tar.gz`
(271 KB, sha256 `aaa80f258a4c1e4c697b4301f515340649892d377ee862688290380a4316924f` —
covers `orch/__init__.py`, `orch/cli.py`, `reports/unified_hunting_architecture/`).

## 0. Boundary (what this is and is not)

- **External adapter only.** Code lives in a new package `orch/loadplan/`
  (the work layer, not Hermes Core). It **never edits Core code, skill
  content, or control law**; it reads the three Phase 1 JSON artifacts
  read-only and writes only manifests, telemetry, and this report.
- **It produces manifests + verified load receipts; Hermes loads via its
  native skill surface** (`skill_view` / `skills_list` over
  `config.yaml` `skills.external_dirs` =
  `C:/Users/Administrator/.hermes/cyber/skills` +
  `C:/Users/Administrator/.hermes/cyber/domains`). The adapter has no
  back-door into the loader.
- R42–R49 and all control law: untouched. No model switching (single
  model on the free plan). No GitHub / OMP. Telemetry mandatory (§6).

## 1. Deliverables (exact files)

| File | What it is |
|---|---|
| `orch/loadplan/__init__.py` | package surface: `LoadPlanner`, `telemetry_records` |
| `orch/loadplan/planner.py` | the planner (stdlib only, ~390 lines) |
| `orch/loadplan/cli.py` | CLI: `plan`, `check`, `sample` |
| `orch/loadplan/telemetry_schema.json` | JSON Schema (draft-07) for every telemetry record |
| `reports/unified_hunting_architecture/DYNAMIC_LOADING_REPORT.md` | this report |
| `reports/unified_hunting_architecture/manifests/sample_web_sqli.json` | sample manifest 1 |
| `reports/unified_hunting_architecture/manifests/sample_ad_network.json` | sample manifest 2 |
| `reports/unified_hunting_architecture/manifests/sample_cross_domain_api.json` | sample manifest 3 |
| `reports/unified_hunting_architecture/telemetry/load_telemetry.jsonl` | 782 records from the sample runs (append-only) |

No other file was created or modified. In particular: no skill content,
no `orch/` existing module, no `wks/`, no CONTROL file, no DB write.

## 2. How it works (pipeline)

```
task text + class_ids + keywords
  1. RESOLVE   canonical skill per class from SKILL_ROUTING_MATRIX.json
               (class_id -> canonical_skill + canonical_id)
  2. POOL      routing capability_skills  ∪  inventory items whose
               id/title/classes/purpose match task keywords
               (lazy inventory scan — this is what finds redteam/AD
               capability skills, whose routing capability_skills=[] )
  3. RANK      relevance = 2.0·(#keyword hits, substring-aware)
                           + 1.0·(#class overlaps)
                           + 1.5·(#dep-graph edges to already-selected)
                           − 0.5·(bytes/50000)   [prefer concise]
               stopwords removed (the/for/test/web/…) so generic
               words cannot inflate a score
  4. SELECT    canonicals always; ranked candidates while
               relevance ≥ 2.0 and total ≤ max_skills (default 12).
               Everything else is recorded in `skipped` with a reason.
  5. EXPAND    dependency BFS (depth ≤ 2) over SKILL_DEPENDENCY_GRAPH
               edges (from → to = "from references/depends on to"),
               cycle-safe via the selected-set membership check.
               A dep is only added if it clears the same relevance
               threshold — a hub skill (e.g. `sqli`) never drags its
               whole category in. Cycle detection runs over the
               *selected* subgraph only (a cycle through a skill we
               are not loading cannot block this task).
  6. ORDER     post-order DFS over the selected subgraph:
               dependencies before dependents.
  7. VERIFY    every selected skill: in inventory ∧ file exists ∧
               frontmatter `name:` present ∧ sha256/bytes recorded.
  8. COST      estimated tokens = bytes/4 per skill; summed against
               budget (default 80 000). Over budget ⇒ explicit
               warning + status, never silent truncation.
  9. EMIT      manifest JSON + telemetry JSONL records.
```

**Duplicate-load prevention** is by canonical path (the inventory's
unique key), not by skill id — the inventory has duplicate ids
(`api`, `oauth`, `xss`, …), so id-based dedupe would be wrong.
Repeat requests for an already-selected path are recorded as
`duplicate request suppressed` in that skill's `reasons` and counted
in `duplicate_loads_suppressed`.

**Missing dependencies.** `unresolved_refs_per_skill` on selected
skills becomes `missing_dependencies[]` with an explicit fallback:
if the unresolved token names a routing class, the fallback is that
class's canonical skill; otherwise `fallback: null` and
`fallback_action: "no fallback available — dep unloadable, manifest
degraded, do not proceed as if loaded"`. Any missing dep ⇒ manifest
status `degraded`. An empty selection is also `degraded`, never `ok`.

**Load verification (honest scope).** Two layers, both actually run:
- (a) `check()` for **every** selected skill in all 3 manifests:
  resolvable in the real inventory + file present on disk
  (36/36 PASS, §5). This is exactly what the Hermes `skill_view`
  surface does internally (read `SKILL.md`, parse frontmatter name).
- (b) `skill_view` called live in this session on all 7 canonical
  skills + `hunt-sqli` (8 calls, all `success: true`,
  `readiness_status: available`): `sqli-hunting`,
  `ad_enumeration-hunting`, `ad_ldap-hunting`, `ad_kerberos-hunting`,
  `api_trust-hunting`, `authz-hunting`, `idor-hunting`, `hunt-sqli`.
  The remaining 28 selected skills were verified by layer (a), not by
  28 further full-content `skill_view` calls (each returns the whole
  file into context); the adapter itself cannot call `skill_view` —
  it is a Hermes-side surface, and the manifest says so in `note`.

## 3. Sample manifests (all `max_skills=12`, `budget=80 000`)

### 3.1 `sample_web_sqli` — web SQLi (`sqli`)
Task: *"…login form … parameter fuzzing, sqlmap, second-order/stored"*
Status **`degraded`** (honest: 4 missing deps, §3.1 notes), 12 selected,
271 skipped (252 pruned by `max_skills`, 17 dep-max-skills, 2 dep
low-relevance), 6 duplicate loads suppressed, 43 790 est. tokens
(54.7% of budget), 1 cycle, planning 129.8 ms.

Load order: `sqli-hunting` → `performing-second-order-sql-injection` →
`nosqli` → `exploiting-sql-injection-vulnerabilities` →
`exploiting-sql-injection-with-sqlmap` → `hunt-sqli` → `sqli` →
`exploiting-api-injection-vulnerabilities` →
`performing-web-application-scanning-with-nikto` →
`collecting-open-source-intelligence` →
`performing-http-parameter-pollution-attack` →
`performing-api-fuzzing-with-restler`
(`full paths + per-skill reasons/bytes/sha256 in the JSON`).

- **Cycle detected:** `capabilities/sqli/SKILL.md ↔ capabilities/nosqli/SKILL.md`
  (real mutual reference in the Phase 1 graph; expansion terminated
  via the selected-set check, cycle reported in `cycles_detected`).
- **Missing deps (with fallback):** `sqli`/`nosqli` reference `authz`
  and `idor`, unresolved in the graph ⇒ fallback
  `skills/web/authz/SKILL.md` / `skills/web/idor/SKILL.md`. Manifest is
  `degraded` until a loader either loads those fallbacks or records
  their refusal — not silently complete.

### 3.2 `sample_ad_network` — AD network
(`ad_enumeration`, `ad_ldap`, `ad_kerberos`)
Task: *"…LDAP, Kerberos, SMB, trusts, credential access"*
Status **`ok`**, 12 selected, 207 skipped (all `skipped_max_skills`),
0 duplicates suppressed, 31 532 est. tokens (39.4%), 0 cycles,
0 missing deps, planning 119.8 ms.

Load order: `ad_enumeration-hunting` → `ad_ldap-hunting` →
`ad_kerberos-hunting` → `performing-kerberoasting-attack` →
`detecting-kerberoasting-attacks` → `exploiting-kerberoasting-with-impacket`
→ `performing-active-directory-bloodhound-analysis` →
`moving-laterally-with-netexec` → `exploiting-adcs-with-certipy` →
`performing-active-directory-forest-trust-attack` →
`executing-active-directory-attack-simulation` → `hunting-for-dcsync-attacks`.

This is the lazy-discovery proof: routing gives these AD classes
`capability_skills: []`, so all 9 capability skills came from the
keyword-ranked inventory scan — no category was bulk-loaded
(485 inventory skills, 12 loaded).

### 3.3 `sample_cross_domain_api` — cross-domain API
(`api_trust`, `authz`, `idor`)
Task: *"…IDOR/BOLA, broken object/function authorization, mass assignment"*
Status **`degraded`** (9 missing deps), 12 selected, 255 skipped
(187 max-skills, 61 dep-max-skills, 7 dep-low-relevance),
13 duplicate loads suppressed, 50 645 est. tokens (63.3%),
0 cycles, planning 153.8 ms.

Load order: `hunt-graphql` → `hunt-fintech-graphql` →
`detecting-api-enumeration-attacks` → `hunt-shadow-api` → `api` (×2,
two different paths — duplicate inventory id, distinct files, both
kept and distinguishable by path) → `api_trust-hunting` →
`authz-hunting` → `idor-hunting` →
`testing-api-for-broken-object-level-authorization` →
`detecting-broken-object-property-level-authorization` → `identity`.

- **Missing deps (mostly no fallback — reported, not hidden):**
  `api-hunter`, `accounttakeover-hunter`, `auth-hunter`,
  `authorization-hunter`, `hunt-cache-deception`, `idor-hunter`
  (fallback `null`); `graphql` → `skills/web/graphql/SKILL.md`,
  `otp` → `skills/web/otp/SKILL.md`, `session` →
  `skills/web/session/SKILL.md`. These are Phase 1's 35 unresolved
  refs surfacing exactly where they bite.

## 4. Hard-rule compliance checklist

| Rule | Where enforced | Evidence |
|---|---|---|
| dependency-aware | BFS depth ≤ 2 + selected-subgraph cycle detection | §3.1 cycle; dep chains in every manifest entry |
| lazy | relevance threshold + `max_skills` + dep relevance gate | 12/485 loaded; hub `sqli` did not load its category |
| duplicate-load prevention | dedupe by canonical path, reasons merged | 6 + 0 + 13 suppressed, counted in manifest |
| context-budget awareness | `bytes/4` per skill, budget total, `over_budget` flag | 43 790 / 31 532 / 50 645 of 80 000; edge test at budget 5 000 ⇒ `over_budget: true` |
| missing-dep detection + fallback | `missing_dependencies[]` with class-canonical fallback or explicit null | §3.1 (4, all fallbackable), §3.3 (9, 6 no-fallback) |
| load verification | `check()`: inventory ∧ exists ∧ frontmatter | 36/36 PASS (§5) + 8 live `skill_view` |
| honest reporting | `skipped[]` with status+reason for every non-load; `degraded` status; no silent truncation | 271/207/255 skipped entries, all reasoned |

## 5. Verification outputs (exact)

```
$ python -m orch.loadplan.cli sample        # exit 0
sample_web_sqli          degraded sel 12 skip 271 miss 4 cyc 1 tok 43790 PASS
sample_ad_network        ok       sel 12 skip 207 miss 0 cyc 0 tok 31532 PASS
sample_cross_domain_api  degraded sel 12 skip 255 miss 9 cyc 0 tok 50645 PASS

$ python -m orch.loadplan.cli check --manifest manifests/sample_ad_network.json
sample_ad_network PASS checked 12 passed 12 failed 0
$ … check --manifest manifests/sample_cross_domain_api.json
sample_cross_domain_api PASS checked 12 passed 12 failed 0
$ … check --manifest manifests/sample_web_sqli.json
sample_web_sqli PASS checked 12 passed 12 failed 0

$ python tools/hunt_score.py                # baseline regression check, exit 0
  network    score  96.9 / 100     huntable classes: 30 / 30   blockers: {}
  web        score  98.1 / 100     huntable classes: 40 / 40   blockers: {}
  OVERALL    score  97.6 / 100        ← Phase 1 baseline intact
```

Edge cases exercised (not shipped as samples):
`--budget 5000` ⇒ `over_budget: true`, check still PASS;
`--class no_such_class` ⇒ 0 selected, 1 skipped (`unknown_class`),
status `degraded` (fixed during this phase: empty selection was
initially `ok` — corrected in `planner.py`).

Telemetry validation: all 782 records carry every required schema
field; every `success: false` record has a non-empty `failure_reason`
(0 bad records).

## 6. Telemetry schema (summary; norm: `orch/loadplan/telemetry_schema.json`)

One record per requested / selected / skipped / missing load, JSONL:

`ts, task_id, requested_skill, selected_skill, source_path, dep_chain,
success, failure_reason, duration_ms, estimated_context_tokens,
selection_reason, load_order, manifest_status`

- `success` is true **only** if `check()` verified the skill
  (in inventory ∧ file exists). Skipped/missing records always have
  `success: false` + a `failure_reason` (the skip/missing reason).
- `duration_ms` is honest: it is the whole-plan duration (per-skill
  timing is not separately measured and is not faked).
- `estimated_context_tokens` is 0 for skipped/missing (nothing loaded).

## 7. Usage

```bash
export WKS_ROOT=C:/Users/Administrator/.hermes/cyber
python -m orch.loadplan.cli plan --task-id T1 --task "…" \
    --class sqli --keywords sql injection sqlmap \
    --budget 80000 --out MANIFEST.json
python -m orch.loadplan.cli check  --manifest MANIFEST.json   # exit 0 iff PASS
python -m orch.loadplan.cli sample                            # regenerates §3
```

Hermes then loads `manifest.load_order[].path` in order via
`skill_view(name=<frontmatter name>)`; any skill that fails there
must be recorded against the manifest — the manifest is a plan, the
`skill_view` result is the receipt.

## 8. Known limits (not hidden)

- Edge direction in the Phase 1 graph is "references", treated here
  as dependency. A hub that references its children therefore has
  many outgoing edges; the relevance gate is what keeps this lazy.
  If Phase 4 re-annotates edges with true prerequisite semantics,
  only the expansion gate changes.
- Relevance is heuristic (keywords + shared edges + class overlap).
  It is deterministic and inspectable per skill (`reasons[]`), but
  it is not a learned ranker.
- Estimated tokens use the `bytes/4` heuristic, not a tokenizer.
- `check()` proves file-loadability; runtime `skill_view` receipts
  for non-canonical skills remain the loader's responsibility (§2(b)).
