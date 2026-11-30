# Prioritized recommendation report — WKS / C:/Users/Administrator/.hermes/cyber

Date: 2026-11-27. Read-only: no source, schema, or CONTROL file was modified. The only write is this report.

## 1. Evidence base

- Spec: `AppData/Local/hermes/profiles/coder/attachments/─THE WHOLE SYSTEM IN ONE PICTURE.txt` (203 lines, read in full). Six-phase gated recursive campaign model: P0 engagement authorization gate, P1 recon/model with mandatory JS harvest, P2 hypotheses with five sources and written differentials, P3 dispatch with named skill + coverage row + attestation, P4 proof with twin controls, P5 ledger in campaign.db, P6 report/submission with runnable PoC.
- AgntX-Hunter thread (session `local-5e0411d64d4cd500c8d2576e6caab67786b9dc5330a39ab298ce2c624f42acbc`): completed. Final 17,992-char report recovered directly from the coder profile `state.db` because session-history discovery exposed only the thread's opening window. Static inspection of the repo only; the tool was not installed or executed. Key counts: 17 active agents, 25 active skills, 155 playbooks in 13 categories, 21 SQLite tables, ~28 stdlib Python modules / ~3.1k LOC, 9 family specialists, 13 retired agent routes, <=1 req/s/host.
- Capability-map thread (session `local-adbbb15c8625366041ec6b868dcc872f32391d7ce0f7c28996aebcd879069d29`): NOT FINAL at retrieval time (thread still running, five read-only inspectors pending). Its interim literal-artifact grep returned zero hits for all distinctive spec filenames; I re-ran that test independently and reproduced it. Every gap below is therefore grounded in my own file and DB reads, not in that thread's unfinished report.

Direct verification performed:
- Literal-artifact test across `wks/ orch/ CONTROL/ knowledge/ reporting/ validation/ eval/ testing/ workflows/ runtime/`: zero hits for `campaign_controller`, `campaign_tick`, `campaign.db`, `engagement.json`, `allowed_hosts`, `hunter_brief`, `attestation.txt`, `verify_artifacts`, `scope_guard`, `campaign_record`, `campaign_judge`, `routes.jsonl`, `model.json`, `not_applicable`, `needs_follow_up`, `js_harvest`, `PORTFOLIO`, `review_outputs`.
- 79-table census of the canonical `db/wks.db`, and direct reads of `orch/schema.sql`, `orch/authz.py`, `orch/hypothesis.py`, `orch/reportgate7.py`, `README.md`, `reports/unified_hunting_architecture/BASELINE.md`, `reports/unified_hunting_architecture/CORRECTION_skill_count.md`.

## 2. Reframing: this is a build, not a repair

WKS explicitly "performs no active testing against any target" (README.md). The spec describes a live recursive campaign engine. All 18 distinctive spec artifacts are absent from the codebase. The right shape is a NEW orchestration-owned campaign layer, not a retrofit of `wks/`: that boundary is already deliberate — `orch/schema.sql:3-8` states that orchestration owns work, not knowledge, and must be removable without touching the gate.

Crucially, several of the spec's *hard* requirements already exist in WKS under different names, so the report separates "build new" from "wire what is already there":

- Fail-closed authorization: `orch/authz.py` has an `AuthorizationContext` with closed action vocabulary, `NEVER_PERMITTED`, an AMBIGUOUS state, and prohibited-technique substitutes; `scope_grant` (268 rows) and `hunt_authorization` (120 rows) back it (spec P0).
- Evidence with integrity: `evidence` table (246 rows) with `sha256`, provenance, request/response/payload (`orch/schema.sql:103-132`); `finding` (133 rows) with separate severity/confidence/priority and a closed status vocabulary (`orch/schema.sql:134-196`).
- Hypothesis generation: `orch/hypothesis.py` produces falsifiable statements with a mandatory `disproof` and five origins (`surface|knowledge|finding|research|agent`); `hypothesis` has 1,729 rows and `unknown_behaviour` 78 dual-path rows (spec P2).
- Gate discipline: `orch/finalgate.py` L1-L6, `orch/fp_checklist.py` 14 checks, and `orch/reportgate7.py`'s 7-question report gate with 273 stored answers (spec P5/P6).

## 3. Graded capability map (compact)

| Layer / phase | Grade | File/DB evidence |
|---|---|---|
| P0 authorization | PARTIAL (strong substrate) | `orch/authz.py`, `scope_grant` 268, `hunt_authorization` 120, `scope_observation` 55; no `engagement.json`/`allowed_hosts` artifacts or "no engagement.json, no packet" runtime guard |
| P1 model | PARTIAL / near-MISSING | `surface_node` 1,029 but `surface_edge` 0; no `routes.jsonl`, `model.json`, `js_harvest`; 70 `bug_class` rows are corpus classes, not a per-target model |
| P2 hypotheses | PARTIAL (strong analog) | `hypothesis` 1,729, `unknown_behaviour` 78, `orch/hypothesis.py` disproof + 5 origins; no written `differential` column or the spec's five generators |
| P3 dispatch | PARTIAL | `task` 3,014, `task_dep` 964, `agent_run` 1,336, `checkpoint` 288; `route` and `routing_decision` tables have 0 rows; no `hunter_brief`, attestation, or coverage row |
| P4 proof/controls | PARTIAL | `evidence` 246 with sha256, `tool_attempt` 1,379; differential exists only as ad-hoc probes (`orch/policy.py:157` `safe_proof`, `orch/hunt_exec.py:670` `probe_differential`); no twin-control ledger or `not_applicable` outcome |
| P5 ledger | IMPLEMENTED under other names | 79 tables; `finding_transition` 666, `revalidation_queue` 126, `report_gate7_answer` 273; `provenance_correction` 0 (guard defined, unexercised); no `campaign.db` items/coverage/runs/events/meta |
| P6 report/submission | PARTIAL | `orch/reportgate7.py` (7 questions, 273 answers), `reporting/report-structure.md`; no runnable-PoC gate, `verify_artifacts`, `PORTFOLIO`, or submission generator |
| Recursive loop / MUTATE | MISSING | `wks/cycle.py` is a knowledge-improvement cycle, not campaign mutation; no `mutate.py` |

## 4. Ranked recommendations

Each item: type, phase/gate, value, effort (S = hours-to-a-day; M = days; L = multi-week build), concrete first step, and evidence. Ranked by impact.

### Cheap wins (do these first — they harden gates before any live runtime exists)

R1 — Engagement-artifact consistency and a hard "no engagement, no packet" guard. NEW, P0, HIGH value, S. First step: an engagement loader that reads `engagement.json`/`scope.md`/`authorization.txt`, hashes them into `allowed_hosts`, compares the kind against `scope_grant.authorization_ref`, and refuses `probe` when they disagree. Evidence: spec lines 73-78 (the spec's own Paysafe `scope.md` says "pentest" while `engagement.json` says "bugbounty"); `orch/authz.py` closed action vocabulary; `scope_grant` 268 rows.

R2 — Named skill + coverage row + attestation on every dispatch. NEW, P3, HIGH value, S/M. First step: a `hunter_brief` template carrying skill name, skill sha256, CHECKLIST x/y, coverage row, rate/scope limits, and a read-only-vs-mutating block; refuse task completion without an `attestation.txt` whose skill hash matches. Evidence: spec P3 lines 99-106; AgntX's `OFFSEC_TASK_FENCE` lease and evidence-submitted-before-complete rule (`store.py:339-518`); `route`/`routing_decision` 0 rows.

R3 — Twin-control outcome vocabulary. NEW, P4/P5, HIGH value, S/M. First step: add `control_ref` to evidence and an outcome enum with `not_applicable`/`needs_follow_up`/`blocked`/`proved`; make the judge refuse a "clean" verdict when both arms behaved identically, and refuse the report while any row is `needs_follow_up`. Evidence: spec lines 108-122; `evidence` 246, `tool_attempt` 1,379.

R4 — Runnable-PoC gate Q8 plus a `verify_artifacts.py`. IMPROVE, P6, HIGH value, S. First step: append `runnable_poc` to `orch/reportgate7.py` `QUESTIONS` and add a deterministic verifier that exits 0 only when every finding has a reproducible command and an evidence reference. Evidence: spec lines 128-136; `report_gate7_answer` 273 shows the gate is exercised; AgntX `report.py:24-71` reads only approved findings.

R5 — Five-source hypothesis generator with a written differential. IMPROVE, P2, HIGH value, M. First step: extend `orch/hypothesis.py` `SCHEMA` with a `differential` column and add five generators (distinct error codes, dual paths, out-of-order state transitions, bundle/config/prior-report claims, anonymous route with a data class); require the differential before `status` can leave `open`. Evidence: spec lines 88-97; existing `hypothesis` 1,729 rows and mandatory `disproof` make this additive, not a rewrite.

R6 — Surface edges and per-target model artifact. IMPROVE, P1, MEDIUM-HIGH value, S/M. First step: emit relationships into `surface_edge` (0 rows against 1,029 `surface_node` rows) and a `routes.jsonl` with method, path, object, owner field, declared auth, and observed anonymous status. Evidence: spec lines 80-86; DB census.

R7 — Correct stale project documentation. IMPROVE, cross-cutting, LOW value, S. First step: fix AGENTS.md's claim of generated `domains/` projections (no `domains/` directory exists) and stale `wks/http.py` references in `wks/schema.sql` (the module is `transport.py`). Evidence: top-level directory listing; `wks/schema.sql:20`; AGENTS.md.

### Big builds (sequence after R1-R4 are in place)

R8 — Campaign controller with `campaign.db`, one work order per turn, durable queue and mutation loop. NEW, P1-P5 (the central missing runtime), HIGHEST impact, L. First step: define an orch-owned `campaign.db` with items/coverage/runs/events/meta and a `campaign_next` claim-lease loop; keep it a separate file from `wks.db` per the documented ownership boundary. Evidence: zero literal campaign artifacts; `task` 3,014 / `task_dep` 964 / `checkpoint` 288 are the substrate; `orch/schema.sql:5-8` mandates the separation.

R9 — Mandatory JS harvest and target model pipeline. NEW, P1, HIGH value, L. First step: `js_harvest`/`js_analyze` emitters that populate `routes.jsonl` and `model.json` with endpoint literals and source-to-sink candidates; make the P1 gate refuse hypotheses until the model stops growing. Evidence: spec lines 80-86 — the "82 files, 814 endpoint literals, 304 sink hits, 33 source-to-sink candidates" figures are the spec's target system (Paysafe), NOT WKS; WKS has zero `js_harvest` hits.

R10 — Two-tier proof: owned canary vs exact replay, with the anti-triviality differential. NEW, P4/P5, HIGHEST epistemic value, L. First step: add `verification_tier` (`owned_canary` | `exact_replay`) and a control URL; implement a replay baseline that requires the same scheme/host/effective port/path, differing only in query, at least two fenced baseline receipts, and a *required* signature difference; forbid replay from reaching `poc_verified`. Evidence: AgntX `validation.py:28-64`, `122-125`, `211-221`, `230`, `report.py:87`; spec lines 123-126 note that a deterministic judge passed H-27 despite a control that the bytes did not show.

R11 — Attempt-bound gateway receipts and independent verifier identity. IMPROVE, P4, HIGH value, L. First step: persist receipts keyed to the task attempt with `sha256(lease_token)` as claim hash, re-check scope before and after each network call, require 2-10 receipts from the same attempt, and reject a verifier sharing `execution_id`/`performed_by` with the claimant. Evidence: AgntX `store.py:538-616`, `validation.py:180-190`; WKS `provenance_correction` 0 rows (the immutability guard exists but has never been used).

R12 — Deterministic report/submission generator with asserted-vs-verified labels. IMPROVE, P6, MEDIUM-HIGH value, M/L. First step: a model-free renderer that reads only approved findings and prints literal "NOT independently verified" when no tier is recorded, with a coverage statement beside findings and a `PORTFOLIO.md`/`.json` projection. Evidence: spec lines 128-136; AgntX `report.py:74-194`; `orch/reportgate7.py`.

### Sequencing

Phase A (R1-R4, R7): harden P0/P3/P4/P6 gates with no new database and no active traffic. Phase B (R5, R6): build the model and hypothesis substrate on existing populated tables. Phase C (R8, then R9, R10/R11, R12): stand up the campaign runtime only after the gates can refuse bad work.

## 5. Do-not-rebuild list

These look like gaps but are deliberate and should be preserved:
- WKS's "no active testing" principle and stdlib-only design: add the campaign engine under `orch/`, do not turn `wks/` into an active scanner.
- `wks/routing.py` as sole routing authority: do not duplicate route decisions into `campaign.db`; the empty `route` tables should be fed from that authority or left unused, never replaced.
- The separate WKS and orchestration schemas (`orch/schema.sql:3-8`): do not merge them into one file.
- The 105 on-disk `SKILL.md` files (320 scenario-bearing files): surface coverage is already broad. AgntX's 155 playbooks are largely imported content per its `THIRD_PARTY_NOTICE.md`; copying them is not a capability gain.

## 6. Limits

- The capability-map thread had not finalized; I did not wait for it, and its interim zero-hit result was independently reproduced here.
- AgntX-Hunter was inspected statically; the runtime was not installed or executed, so its behavior claims are unverified.
- Row counts are a point-in-time census of the canonical `db/wks.db`. "No rows observed" is reported as such, not as proof a table is unused.
- No code, schema, or control document was changed.
