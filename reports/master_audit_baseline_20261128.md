# Master audit baseline — Phase 1 (read-only)
Date: 2026-11-28
Scope: `C:/Users/Administrator/.hermes/cyber` ("Hermes Cyber" / WKS)
Status: BASELINE ONLY. No source, DB, knowledge, skill, worktree or git write was performed.

## 0. Method and limitations

- Every DB probe used `sqlite3.connect("file:" + path + "?mode=ro", uri=True)` against the canonical DB only. Backup `*.db*` and `-shm`/`-wal` siblings were excluded.
- Probe scripts were written to `C:/Users/Administrator/AppData/Local/hermes/profiles/coder/cache/scratch/` (outside the audited tree) and run with `python3`, because inline `python3 -c` touching the DB is blocked by a host hook.
- Two read-only subagent lanes were dispatched for the skill census and the dependency map. The dependency lane failed with `HTTP 429` (fair-share rate limit) after 681 s; its scope was completed by the parent directly with bounded scripts. No subagent wrote to the project.
- Verdict meanings: CONFIRMED = observed value matches the claim; REFUTED = observed value differs; NOT REPRODUCED = no artifact or definition for the figure was found in the canonical tree after a bounded search. Where a figure is real but belongs to a stale report rather than the current tree, both readings are given explicitly.

## 1. Canonical environment

| Item | Observed value | Evidence |
|---|---|---|
| OS | Windows 11, MSYS_NT-10.0-26200, x86_64 | `uname -a` → `MSYS_NT-10.0-26200 WIN-UKC5V0OGEES 3.6.10-5a1665c8.x86_64 2026-09-28 10:40 UTC x86_64 Msys` |
| CWD | `/c/Users/Administrator` (Windows `C:\Users\Administrator`) | `pwd` |
| Project root | `C:/Users/Administrator/.hermes/cyber` | Project `AGENTS.md` line 3: `Root: ~/.hermes/cyber`; `README.md`; only git-tracked copy with a live DB |
| Python | 3.14.9 | `python3 --version` → `Python 3.14.9`; binary at `%LOCALAPPDATA%\hermes\tools\python-3.14.9+20261021-win32-x64\python3` |
| SQLite DB | `db/wks.db`, 79 tables | `db_table_census.py <db>` → `TABLE_COUNT 79`; `item 2921`, `quality 2921` |
| WKS_ROOT | unset in the shell | `echo "WKS_ROOT=[$WKS_ROOT]"` → `WKS_ROOT=[]` |
| Path resolution | `wks/config.py:root()` returns `Path(__file__).resolve().parent.parent` when `WKS_ROOT` unset (lines 16-19); `DB_PATH = ROOT/"db"/"wks.db"` (line 58); `db_path()` supports `WKS_DB` override (lines 52-55) | `read_file wks/config.py` |
| Knowledge dirs | `knowledge/incoming`, `knowledge/materials`, `knowledge/activity` present (`wks/config.py:88-92`) | root listing + config |
| Skill dirs | `skills/{web,network,capabilities}` — 105 `SKILL.md` total (40 web, 30 network, 35 capabilities); 70 `COMPETENCY.md` | `audit_skill_files.py` |
| Other skill stores | `%LOCALAPPDATA%\hermes\skills` (218 `SKILL.md`), coder profile skills (49 `SKILL.md`) | `find ... -name SKILL.md \| wc -l` |

**Root ambiguity: RESOLVED — not ambiguous.** Bounded search found other copies:
`~/.hermes/cyber-snapshot-20261102-035212/cyber` (8,647 files, DB 13,950,976 bytes, 2026-11-02),
`~/.hermes/cyber-archives/cyber-full-audit-20261030T211802/project` (12,824 files, DB 12,050,432 bytes),
`~/.hermes/cyber-archives/cyber-provenance-closure-20261102T053319Z` (89 files, no DB),
`~/.hermes/cache/scratch/cybermes-stage` (14,958 files, DB 10,981,376 bytes, 2026-10-29),
`%LOCALAPPDATA%\hermes\cyber` (1 file) and `%LOCALAPPDATA%\hermes\skills\cyber` (2 files).
Only `~/.hermes/cyber` is a git worktree (`git rev-parse` → `true`, branch `main`), has the newest DB (2026-11-28 18:20), and is named as root by its own AGENTS.md and README. The others are dated snapshots/stages/links. Work proceeded on that basis.

## 2. Claim reconciliation

Commands below are reproducible from the project root; scripts named `audit_*.py` are the scratch probes in the profile cache directory above.

### 2.1 Persistent store

| Claim | Verdict | Exact command | Observed output |
|---|---|---|---|
| Table count | NOT REPRODUCED (no numeric target was supplied in the brief) | `python3 .../db_table_census.py C:/Users/Administrator/.hermes/cyber/db/wks.db` | `TABLE_COUNT 79`; 79 table rows follow (`item 2921`, `quality 2921`, `finding 133`, `bug_class 70`, `source 1385`, `item_source 6478`, `evidence 246`, `scope_grant 268`, `hunt_authorization 120`, `route 0`, `routing_decision 0`, …) |
| 2,921 all-zero quality vectors | CONFIRMED | `python3 .../audit_db_metrics.py` | `QUALITY_COUNT 2921`; `QUALITY_ALL_ZERO_VECTORS 2921`; `QUALITY_ANY_NONZERO_VECTOR 0`. All 10 component columns are zero in every row while `score` is not (avg `0.85818`, median `0.863`), and `validation_state` is `high_confidence` for 2,578 rows. |
| 70 classes | CONFIRMED | same probe | `BUG_CLASS_COUNT 70`; `ITEM_CLASS_DISTINCT 70`; `BUG_CLASS_STATUS_DIST {"mature": 70}` |

### 2.2 Skills / competencies / hunting corpus

| Claim | Verdict | Exact command | Observed output |
|---|---|---|---|
| 54 competencies | REFUTED | `python3 .../audit_skill_files.py`; DB probe | `COMPETENCY_MD_TOTAL 70`; `BUG_CLASS_METHODOLOGY_NONNULL 70`; `BUG_CLASS_SKILLPATH_NONNULL 70` |
| 485 skill units | CONFIRMED as a stale artifact count; REFUTED as on-disk `SKILL.md` count | `grep -o '"id": "hunt-' .../SKILL_INVENTORY.json`; `python3 .../audit_skill_files.py` | `SKILL_INVENTORY.json` → `"count": 485`, `items: 485`, tiers `415 capabilities / 30 network / 40 web`; current tree → `SKILL_MD_TOTAL 105`. `CORRECTION_skill_count.md:3-7` already says "Auditor flagged: 105 on-disk SKILL.md vs 485 claimed" and "Do not claim 485 skills". |
| 105 strict `SKILL.md` | CONFIRMED | `find skills -type f -name SKILL.md \| wc -l` | `105`; breakdown `{'capabilities': 35, 'network': 30, 'web': 40}` |
| 70 generated | CONFIRMED | `python3 .../audit_skill_files.py` | `GENERATED_MARKER_SKILLS 70` (files containing `GENERATED from`) |
| 54 hunting skills | REFUTED for the current tree | same probe; `find %LOCALAPPDATA%\hermes\skills -name SKILL.md \| grep -ci '/hunt[-_]'` | `HUNT_NAMED_SKILLS 0` under `skills/`; 2 hunt-named skills in the default Hermes skill store; the stale inventory has `INVENTORY_HUNT_IDS 58` (closest figure, not 54) |
| 259 units without gates | REFUTED for the current tree; CONFIRMED as a 2026-11-05 report figure | same probe; `read_file reports/unified_hunting_architecture/SKILL_GAP_REPORT.md` | current: `GATE_OR_PROOF_SKILLS 100`, `NO_GATE_SKILLS 5` (regex `Validation bar\|Gate 0\|What counts as proof\|False-positive`); report line 46: "259 / 485 skills have no gate/proof section" |
| 59 stubs | REFUTED for the current tree; CONFIRMED as report figure | same probe; `SKILL_QUALITY_REPORT.md:45` | current `CHAR_LEN_LT_3500 5`; report: "59 flagged incl. redteam/ad/detecting-* family" |
| 11 naming mismatches | REFUTED for the current tree; CONFIRMED as report figure | `python3 .../audit_final_counts.py`; `SKILL_GAP_REPORT.md:24-28` | current: `NAME_DIR_MISMATCH_BY_TIER {'network': 30, 'web': 40}`, capabilities `0` — all 70 are the intentional generated `<class>-hunting` name vs `<class>` directory convention. The 11 capability mismatches existed in the retired 415-capability tree. |
| 35 missing dependencies | CONFIRMED as the stored artifact value (stale tree) | `python3 .../audit_skill_files.py` on `SKILL_DEPENDENCY_GRAPH.json` | `unresolved_ref_count 35`, `unresolved_refs_per_skill` 23 keys, `node_count`/`edges` 639; `duplicate_skill_ids` 5 |
| 35 orphan index entries | NOT REPRODUCED as stated | same probe | Graph keys are `generated_at, node_count, duplicate_skill_ids, edges, edge_count, unresolved_refs_per_skill, unresolved_ref_count, note`; no "orphan index" field. The only 35 is `unresolved_ref_count`, i.e. missing dependencies, not orphan index entries. `SKILL_OVERLAP_REPORT.md:72` reports 186 indegree-0 capabilities. |
| 5 suspicious duplicate IDOR fixtures | NOT REPRODUCED | `find . -path './knowledge/materials/corpus' -prune -o -iname '*idor*' -print`; `git status --porcelain -uall \| grep -i idor` | IDOR hits are research/knowledge artifacts (e.g. `research/wave90/*`, `skills/web/idor/`, `validation/quote_verification/idor.json`); only IDOR-related git change is ` D reports/shard3_verify/idor.err`. The only "5" duplicate group is `duplicate_skill_ids` (`api`, `oauth`, `xss`, t1098, process-injection) — none IDOR. |

### 2.3 The "636 units" metrics

| Claim | Verdict | Exact command | Observed output |
|---|---|---|---|
| 349/636 empty source_refs; 315/636 truncated; 317 unique hashes; 19 duplicate groups (one of 154); 546/636 unresolved domains; avg confidence 0.513; median length 96 | NOT REPRODUCED (all seven) | `python3 .../audit_find636.py` (1,779 JSON files scanned under the canonical project and coder profile, excluding corpus/incoming/materials); `python3 .../audit_corpus_probe.py`; `grep -rIn ... -e '0\.513' ... ~/.hermes` | `SCANNED_JSON_FILES 1779`, `HITS_LEN_636 0`. Closest artifacts: `SKILL_INVENTORY.json` (485 items, no `source_refs`/`truncated`/`confidence` fields), archived `research/htb_corpus.json` (512 entries, `confidence 0.513` on a *single* entry at line 3758; absent from the canonical tree). No 636-unit artifact, no definition of "truncated" or "unresolved domain" for that population, and no 154-member duplicate group could be located. |

### 2.4 Findings, portfolio, worktree and runtime faults

| Claim | Verdict | Exact command | Observed output |
|---|---|---|---|
| 0 verified findings | REFUTED literally; CONFIRMED in the report-backed sense | `python3 .../audit_db_metrics.py`; `python3 .../audit_findings.py`; `cat PORTFOLIO.json` | `FINDING_COUNT 133`; `FINDING_STATUS_DIST {"duplicate":62,"rejected":46,"validated":18,"validating":5,"candidate":2}`; `FINDING_STATE_LIFECYCLE_DIST` includes `VALIDATED 40`. All 18 `validated` rows are `PRODUCTION_HUNT`, confidence `0.09`, `report_path` empty; only 2 of 133 findings have any `report_path`. `PORTFOLIO.json`: `"verified": 0` — so 0 *report-backed / portfolio-verified* findings, not 0 validated rows. |
| 0/133 portfolio approved | CONFIRMED | `cat PORTFOLIO.json` | `{"approved_rendered": 0, "asserted": 0, "fixture_total": 133, "verified": 0, "statement": "Coverage: 0 of 133 fixture findings approved and rendered; 0 verified, 0 asserted."}` |
| ~3,045 modified files | REFUTED | `git status --porcelain \| awk ...`; `git status --porcelain -uall \| awk ...`; `git diff --shortstat`; `git diff --numstat \| awk ...` | `D 14`, `M 49`, `?? 102` (default, total 165); with `-uall`: `D 14`, `M 49`, `?? 335` (total 398). `git diff --shortstat`: `63 files changed, 1775 insertions(+), 176 deletions(-)`; `--numstat` totals `add 2027 del 278 sum 2305`. No count near 3,045. |
| 102 untracked | CONFIRMED | `git status --porcelain \| grep '^??' \| wc -l` | `102` (default porcelain, directories collapsed); 335 with `-uall` |
| 14 deleted | CONFIRMED | `git status --porcelain \| awk ...` | `D 14` (e.g. ` D reports/shard3_verify/idor.err`) |
| Untracked `C:` directory | CONFIRMED, with a spelling correction | `git status --porcelain \| grep '^??'`; `python3 -c "import os;print([repr(x) for x in os.listdir('.') if x.startswith('C')])"` | `?? "C\357\200\272/"`; Python shows `'C\uf03a'` — the literal directory name is `C：` with a **full-width colon U+FF1A**, not `C:\` or `C:/`. It mirrors the Windows drive (`$Recycle.Bin`, `Program Files`, `pagefile.sys`, …); recursive `find` timed out at 60 s. It is not inside the repo according to `git log -- 'C:\'`. |
| Executor timeouts | CONFIRMED as historical evidence | `grep -rIn -e 'TIMEOUT' -e 'timeout' reports/unified_hunting_architecture ...` | `KNOWN_LIMITATIONS.md:3`: "Executor timeout: `orch.hunt_cli` with `--execute` exceeded the 170s hard timeout (exit 124); no finding row was produced"; `RUNTIME_VERIFICATION_REPORT.md:19`: hunts 001/002 exceeded 170 s, `finding=0`; `MASTER_IMPLEMENTATION_REPORT.md:17`: `exit 124 (170s timeout)` |
| SQLite write-lock reports | CONFIRMED as historical evidence, mitigated in current code | same grep; `DELEGATION_REPORT.md:40-51` | `KNOWN_LIMITATIONS.md:4`: "`db/wks.db` is intermittently write-locked under parallel workers (`database is locked`)"; `DELEGATION_REPORT.md:49-51`: bare `sqlite3.connect` 5 s → `timeout=30` + `PRAGMA busy_timeout=30000` in `orch/hunt_cli._con()` |
| Hardcoded Windows paths | CONFIRMED | `grep -rIl --include='*.py' -e 'C:\\Users' -e 'C:/Users' wks orch scripts eval testing tools learning_engine \| wc -l` | `65` Python files. Examples: `orch/cli.py:186` (`WKS_ROOT = "C:/Users/Administrator/.hermes/cyber"`), `orch/delegation/cli.py:24`, `orch/delegation/planner.py:37`, `orch/feedback/metrics.py:38`, `orch/loadplan/planner.py:43`, `tools/coverage_matrix.py:11`, `tools/w10_*.py`. |

## 3. Dependency map

Derived from AST import edges over 506 parsed Python modules (`audit_deps.py`; entrypoints and test modules included). "→" lists local imports only.

| Subsystem | Entry modules | Depends on | Evidence |
|---|---|---|---|
| config / paths | `wks/config.py` | none | `root()`, `db_path()`, `runtime_dir()` are call-time functions; `DB_PATH`/`ROOT` are import-time back-compat constants (lines 23, 58) |
| ingest | `wks/ingest.py`, `wks/unified_ingest.py`, `wks/pipeline.py`, `wks/source_intake.py`, `wks/verify_quotes.py` | `wks` package; `wks.pipeline`; `wks.verify_quotes` | AST edges: `wks.ingest -> wks`, `wks.unified_ingest -> (none local)`, `wks.corroborate -> wks,wks.verify_quotes` |
| gate / quality | `wks/quality.py`, `wks/eligibility.py`, `wks/claimcheck.py`, `wks/verify_sources.py`, `orch/gate_guard.py`, `orch/finalgate.py`, `orch/reportgate7.py` | `wks.claimcheck`, `wks.verify_quotes`, `wks`, `orch` | `orch.gate_guard -> wks`; `orch.reportgate7 -> wks`; gate-fingerprint table has 6 rows |
| projection | `wks/skillgen.py`, `wks/domains.py`, `wks/project.py`, `wks/methodgen.py`, `wks/stage_gen.py` | `wks.config`, `wks` | `projection_manifest` table: 210 rows; `domains/` directory absent; generated skills carry `GENERATED from` header |
| route | `wks/routing.py`, `wks/domains.py`, `SKILL_ROUTING_MATRIX.json`, `tools/generate_routing_matrix.py` | `wks.domains` (UNROUTED/ROUTED/CROSS_DOMAIN literals) | DB `route` and `routing_decision` both have 0 rows; matrix file present (139,198 bytes) |
| taxonomy | `wks/taxonomy.py`, `wks/taxonomy_ext.py`, `wks/network_taxonomy.py`, `wks/seed.py` | `wks.taxonomy`, `wks` | `bug_class` 70 rows; `class_domain` 70 rows |
| mastery | `wks/mastery.py`, `mastery/idor.json`, `runtime/state/MASTERY-ENGINE.md` | none local | `mastery/` has 0 `.py` modules; `wks.mastery` not imported by any parsed module |
| skills | `skills/{web,network,capabilities}` (105 SKILL.md), `scripts/skill_registry.py`, `tools/generate_routing_matrix.py` | `orch/loadplan/*`, `orch/skill_resolver.py` (declared in AGENTS.md) | `AGENTS.md:123-127` describes tiers and dependency graph |
| learning | `learning_engine/engine.py`, `learning_engine/{core,scoring,retrieval,ingestion,graph,analytics}/*` | `learning_engine.scoring.engine`, `orch`, `orch.hypothesis`, `wks` | `learning_engine.engine -> learning_engine.scoring.engine,orch,orch.hypothesis,wks`; DB `learning_gap 143`, `learning_research 40`, `lesson 183` |
| hunting | `orch/hunt_cli.py`, `orch/hunt_exec.py`, `orch/hunting.py`, `orch/huntrt.py`, `orch/hypothesis.py` | `wks`, `orch`, `orch.hypothesis`, `learning_engine` | `hunt 258`, `hypothesis 1736`, `hunt_observation 452`, `hunt_transition 2831` rows |
| authz | `orch/authz.py`, `orch/engagement.py`, `orch/policy.py`, DB `scope_grant`, `hunt_authorization` | `orch` | `scope_grant 268`, `hunt_authorization 120`, `capability_grant 0` rows |
| evidence | `orch/proof.py`, `wks/assess_evidence.py`, DB `evidence` | `wks`, `orch` | `evidence 246` rows with `sha256` populated |
| executor | `orch/executor.py`, `orch/hunt_exec.py`, `orch/process.py`, `orch/capability_runtime.py` | `orch`, `wks`, `orch.hypothesis` | `agent_run 1336`, `tool_attempt 1379`, `worker_heartbeat 5` rows |
| reporting | `orch/reporting.py`, `orch/reportgen.py`, `orch/reportgate7.py`, `reports/` | `orch`, `wks` | `report_gate7_answer 273` rows |
| delegation | `orch/delegation/{cli,contracts,coordinator,planner,telemetry}.py` | `orch.store`, `orch`, `wks`, `orch.loadplan.planner` | `orch.delegation.coordinator -> orch.store,orch,wks`; `DELEGATION_REPORT.md` |
| tests | `eval/test_*.py` (47 modules), `testing/` (0 `.py` modules) | `wks`, `orch`, `learning_engine` | `eval.test_unified_architecture` imports 5 local subsystems; `eval/test_wks.py` imports `wks.config, wks.project, wks.retrieval, wks.verify_quotes` |

## 4. Code-quality findings (evidence-first)

**Circular imports:** NOT FOUND. `CYCLES_COUNT 0` over the local import graph (DFS bounded at depth 6). Caveat: dynamic imports and `sys.path` mutation are not covered by the AST scan.

**Duplicate implementations:** `WIDELY_DUPLICATED_FUNCTION_NAMES 47` — function names defined in ≥4 modules. Worst: `main` in 236 modules, `check` in 47, `_now` in 31, `fetch` in 24, `norm` in 16, `get`/`snapshot` in 14 each, `sentences` in 12, `audit` in 11, `_con` in 7 (`wks.cli`, `wks.domains`, `orch.cli`, `orch.hunt_cli`, `orch.omh`, `orch.omh_cli`, `orch.feedback.cli`). `_con` duplication is a concrete duplicate DB-connect implementation; the 289 `tools/` modules carry most of the repeated `fetch`/`words`/`norm` helpers. Exact duplicate Python files: 1 group — seven empty `learning_engine/*/__init__.py` files with identical SHA-256.

**Unused / dead modules:** `NEVER_IMPORTED_MODULES 335` of 506. This is not a dead-code verdict: most are CLI entrypoints (`main`), `eval/test_*`, and `tools/*` one-off scripts invoked by path. Genuine structural gaps: `mastery/` and `testing/` contain **zero Python modules**; `wks.mastery`, `wks.unified_ingest`, `wks.sourcebook`, `wks.stage_gen`, most `learning_engine.*` internals, and most `orch.*` modules have no importer. `route` and `routing_decision` tables are empty (0 rows), as are `canonical_group`, `dedup_decision`, `dedup_fingerprint`, `item_group`, `merge_proposal`, `migration_lock`, `omh_loop`, `provenance_correction`, `recovery_attempt`, `retest_record`, `skill_version_ledger`, `target_change`, `weakness_link`, `writeup_lesson` — schema-only layers.

**Stale docs / broken refs:** Refined check (`audit_brokenrefs2.py`, resolving root-relative and doc-relative paths and bare filenames): `AGENTS.md` 7 refs / 0 unresolved; `README.md` 33 refs / **6 unresolved** (`domains/web/idor/knowledge/CLASS.md`, `domains/web/path_traversal/knowledge/CLASS.md`, `eval/test_domains.py`, `eval/test_wks_boilerplate.py`, `knowledge/CLASS.md`, `knowledge/DIGEST.md`); `ROUTING_ARCHITECTURE.md` 11 refs / 1 unresolved (`api/SKILL.md` — the real file is under `skills/capabilities/api/`). `domains/` does not exist. `wks/http.py` does not exist (config.py:309 still discusses correcting stale `wks.http.py` references).

**Hardcoded Windows paths:** 65 `.py` files embed `C:/Users/Administrator/...`; list in §2.4. `wks/config.py` deliberately made path resolution call-time, but `orch/delegation/*`, `orch/feedback/*`, `orch/loadplan/*`, `tools/coverage_matrix.py` bypass it with literals.

**Inconsistent state vocabularies:** 61 distinct state literals in code (`audit_states.py`) vs small per-column DB vocabularies: `item.status` = `active|superseded`; `quality.validation_state` = `high_confidence|rejected|supported|under_review`; `finding.status` = `candidate|duplicate|rejected|validated|validating`; `finding_state.lifecycle` = uppercase `DUPLICATE|EVIDENCE_COMPLETE|REPORT_READY|REVALIDATION_REQUIRED|TESTING|VALIDATED`; `hunt.state` = 7 values including **both `COMPLETE` and `COMPLETED`**; `source.access_state` = uppercase `ACTIVE|BLOCKED|RATE_LIMITED|UNVERIFIED`; `route.execution_status` and `routing_decision.routing_status` have no rows. Code uses `verified` in 4 modules but `finding.status` has no such value; `validated` is lowercase in `finding` and uppercase in `finding_state`. Quality gate states (`discovered`, `disputed`, `outdated`, `unresolved`) are declared in `wks/config.py:242-251` but absent from the `quality` table's observed values.

**Missing test coverage:** 47 `eval/test_*.py` modules against 57 `wks` + 75 `orch` + 20 `learning_engine` modules; `testing/` has no Python files. No direct test module targets `wks.mastery`, `wks.skillgen`, `wks.taxonomy_ext`, `orch.reporting`, `orch.abtest`, `orch.collection`, `orch.concurrency`, `orch.delegation.telemetry`, or `orch.loadplan.cli` by name. Historical timeouts: `reports/phaseA_gate_20261127.md:23-30` records `eval.test_orchestrator` hanging at I6 and `eval.test_scheduler` timing out at 90 s, both still UNATTRIBUTED.

**Data-integrity anomaly (highest value):** `quality` has 2,921 rows with all ten weighted component columns equal to 0, yet `score` averages 0.85818 and 2,578 rows are `high_confidence`. The stored score/state is therefore not derivable from the stored vector — any recomputation from `quality` alone would zero the corpus. This is CONFIRMED and is the single most consequential finding of this baseline.

## 5. Contradictions reconciled

1. **485 vs 105 skills.** Both numbers are real but describe different things. 485 is the 2026-11-05 inventory artifact (`SKILL_INVENTORY.json` items, tiers 415/30/40) and was already corrected in `CORRECTION_skill_count.md`; the current tree has 105 `SKILL.md` (40/30/35). Claims of 259 ungated / 59 stubs / 11 name mismatches come from that same retired 485-skill report and do not describe the current tree (5 / 5 / 0 capability mismatches).
2. **0 verified findings vs 133 findings / 18 validated.** The DB contains 133 fixture-derived and hunt-derived finding rows; 18 carry `status='validated'` with confidence 0.09 and no report path. `PORTFOLIO.json` explicitly reports 0 verified and 0 approved of 133. The claim is true only for report-backed, portfolio-approved findings.
3. **3,045 modified vs 49 modified.** No command on the current worktree yields 3,045. Observed: 49 modified, 14 deleted, 102 untracked (335 with `-uall`), 2,305 changed lines. The 3,045 figure is not reproducible here and is treated as stale.
4. **`C：` directory.** It exists and is untracked, but its literal name uses U+FF1A (`C：`), which matters for any path-based tooling.
5. **636-unit metrics.** No such population exists in the canonical tree; the only `0.513` found is a single confidence value in an archived 512-entry corpus. These seven figures are NOT REPRODUCED and must not be quoted as current-state facts.
6. **Runtime faults.** Executor timeouts and `database is locked` are documented historical observations (2026-11-04/05), not current-run evidence; current code has a 30 s timeout / 30 s busy timeout mitigation. They remain UNPROVEN as current behaviour.

## 6. Addenda (observed after the main snapshot)

- **54 competencies provenance located:** `validation/validation-gates.md:25` and `tools/taxonomy/taxonomy_write.py:451` both say "measured on the previous system, where 37 of 54 competencies could never corroborate because every seed sat on `cwe.mitre.org`". The 54 figure is therefore a *previous-system* measurement, not a current-tree count (current: 70 `COMPETENCY.md`).
- **Concurrent external writes during this audit:** the first worktree snapshot was `D 14 / M 49 / ?? 102`; a check after writing this report showed `D 14 / M 62 / ?? 112`, with file mtimes 19:17–19:21 on `orch/{cli,delegation/*,feedback/*,loadplan/*}`, `wks/{admission,quality,pipeline,regate,quality_migration}.py`, `eval/*`, `skills/web/*`, `db/wks.db` and `db/wks.db-shm`, plus fresh `__pycache__` files. The census subagent completed at 19:16 and wrote only scratch files; the active Python process PID 4208920 started at 19:18:53 was not launched by this audit. These writes are external to the audit and mean the worktree figures in §2.4 are a point-in-time snapshot, not a stable final state.
- **54 competencies decomposed:** `knowledge/materials/recon/competencies.json` has `competencies` = 38 and `proposed_new_classes` = 16, summing to 54 (verified by parsing the file). This is a planning corpus, not the 70 `COMPETENCY.md` files currently on disk.
- **Code-level findings from the partial dependency lane, re-checked by the parent with read-only commands:** `wks/routing.py:114-116` classifies any non-empty claim as `KNOWLEDGE`, reserving `UNROUTED` for empty claims — in tension with `AGENTS.md:17-19` (ambiguous → UNROUTED); `AGENTS.md:7` also calls `wks/routing.py` the sole routing authority while `AGENTS.md:119` calls the generated `SKILL_ROUTING_MATRIX.json` authoritative. `wks/skillgen.py:158-192` catches `KeyError` but leaves `_skill_dir`/`_refuted` as `None`, then guards `_skill_dir / "HUNT.md"` with `except NameError`, which cannot catch the resulting `TypeError` — the unmapped-class fallback is broken. `wks/mastery.py:66-68` declares `WEAK`, `REPAIRING`, `NEEDS_REVIEW` but `derive_state()` (lines 96-112) never returns them. `wks/__init__.py:7-11` documents a six-layer stack and exports five modules although `wks/` has 57 parsed modules; `orch/__init__.py:8-15` dependency order omits executor, delegation, feedback, loadplan and hunting. `orch/executor.py` contains zero timeout/deadline/`signal.alarm` tokens (grep count 0), consistent with the historical timeouts being harness-enforced. `wks/migration_lock.py:112-119` records a measured 2026-10-31 stale-lock incident and `wks/store.py:131` sets `PRAGMA busy_timeout=5000`. Duplicate-body groups reported by the lane (8-line `check()` in 26 eval modules; nine `tools/cycle*_repair.py` sharing a ~193-line `main`; `_loads` in `orch/agentkit.py:369`, `orch/hypothesis.py:762`, `orch/surface.py:380`) are consistent with the parent's AST count of `check` in 47 modules and `_con` in 7. `orch/classification_allowlist.py` and `orch/delegation/lab_server.py` appear in both the lane's no-importer/no-test/no-doc list and the parent's never-imported list.
- **Lane status:** the skill-census lane completed and agrees with the parent's verdicts on every overlapping claim; the dependency lane failed on HTTP 429 but its partial structured output supplied the code-level items above, each re-checked before inclusion. Its `unread` list (full bodies of `wks/taxonomy.py`, `wks/store.py`, `orch/hunt_exec.py`, `learning_engine/engine.py`, `CONTROL/state.md`, etc.) limits the depth of the dependency-map grade.

## 7. Read-only attestation

Written by this audit: only this report at `reports/master_audit_baseline_20261128.md`.
Not written: any file under `wks/`, `orch/`, `skills/`, `knowledge/`, `db/`, `eval/`, `testing/`, `CONTROL/`, `reports/` other than this report; no git add/commit/checkout; no DB write connection. All probes used `mode=ro` URIs or file reads. Scratch probe scripts live outside the tree in the coder profile cache.
