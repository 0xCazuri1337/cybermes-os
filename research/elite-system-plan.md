# ELITE SYSTEM PLAN — Hermes Cyber hunting system (2026-11-04)

## Goal
Hunt-readiness score **95+** (measured by tools/hunt_score.py + tools/measure_axes.py),
70/70 classes huntable, **proven** by held-out hunts on fresh targets — ready for real
bug-hunting. OpenCode independently rates the result.

## Non-goals
- No fabricated items/quotes/scores. Ever. Held > invented.
- No mutation-generated synthetic variants without a real source.
- No hand-inserted DB rows (ingest path only).
- No score edits. The scorer is the judge, never the contestant.
- No breaking changes to hunt wiring, scope auth, or the DB schema without backup + re-test.

## Assumptions (open)
- A2: Quote uniqueness (CROSS_CLASS_BOILERPLATE) is satisfiable per item with distinct
  normative pages per class. If a class exhausts its pages, it stays below target and is
  reported as the known ceiling.
- A3: RETRIEVAL can be pushed toward 1.0 via code/metadata fixes, not wording hacks.
- A4: OpenCode stays reachable over the WSL A2A link for rating/design calls.

## Current state (measured, my re-runs)
- Overall **78.3** (web 81.2, network 74.4), 70/70 huntable, blockers none.
- Held-out hunt: **4/5** seeded flaws found correctly, 0 FP, IDOR honestly missed
  (single-identity recon cannot observe it).
- Wiring verified end-to-end in DB: findings with recomputed evidence sha256,
  out-of-scope refusals recorded, 0 stuck tasks.

## Acceptance criteria
1. `tools/hunt_score.py` overall ≥ 95 (my independent re-run, not a subagent's).
2. Held-out hunt on a **fresh** seeded target: ≥4/5 correct class, 0 false positives,
   control clean, evidence sha256 recomputed.
3. OpenCode independent rating recorded (score + distrust triggers).
4. CONTROL/OPERATOR.md + rules.md rewritten with the lessons; OpenCode reviewed.
5. Zero fabricated items introduced at any point (quote verifier green).

## Verification shape
- Every wave: measure_axes.py -> hunt_score.py (re-run by me, never trusted from workers).
- Every code change: backup first, hunt CLI end-to-end, DB assertions.
- Any score claim without a held-out hunt = not claimed.

## Phases / to-do

### Phase 0 — running now
- [x] Baseline 53.6 -> fixes (measure_axes crash, dispatch, write-back)
- [x] Wave 1: web+network knowledge (+5.1 -> 58.7)
- [x] Wave 2: variants + FP + network thicken (+9.8 -> 68.5)
- [x] Wave 3: SSTI fix + open-redirect signal + network 96 items (+5.9 -> 74.4)
- [x] Wave 4: info_disclosure finish + network +44 (+1.8 -> 76.2)
- [x] Wave 5: eol_software/cache_poisoning/chains + network (+2.1 -> 78.3)
- [ ] Wave 6 (RUNNING): cheapest-points FP/proof + retrieval probe fix

### Phase 1 — finish the fixes
- [ ] Re-score after wave 6 (my re-run)
- [ ] Held-out re-test after any code change in wave 6
- [ ] OpenCode re-rate with evidence (score, distrust triggers)

### Phase 2 — elite design (with OpenCode)
- [ ] Web research: elite hunting/recon systems, workflow patterns, tooling
- [ ] OpenCode design proposal: workflow + control-file + tooling improvements
- [ ] Discuss: accept/reject each idea with reasons (rejected ideas recorded)
- [ ] Implement accepted safe improvements only; risky ones to user first

### Phase 3 — workflow hardening
- [ ] hunt_id namespacing (stale-state bleed fix)
- [ ] report_ready gate chain: reproduction/independence/duplicate/false_positive/origin
- [ ] Scope-authorization handling (--allow flags)
- [ ] End-to-end CLI evals (not unit-only)

### Phase 4 — control files
- [ ] Rewrite CONTROL/OPERATOR.md + rules.md: unique-quote rule, held-out-before-claim,
      DB-asserted hunts, paraphrase-proof retrieval, anti-circularity
- [ ] OpenCode reviews drafts; user sees final before it becomes law

### Phase 5 — content waves to 95+
- [ ] Top-up waves per decompose until ≥95 or honest ceiling per class
- [ ] Register independent publishers for MARGIN where thin
- [ ] Fresh held-out hunt + OpenCode final rating -> declare ready
- [ ] FINAL DETAILED REPORT (user order): full before/after scores by axis/domain/class,
      waves log, code fixes, R49 results, OpenCode ratings, control-law changes,
      one-tree result, honest ceilings + leftovers. Lives at
      research/elite-system-final-report.md and is delivered to the user.

## Stop conditions
- Score ≥95 with held-out proof + OpenCode rating: DONE, report.
- A class cannot honestly rise (no unique quotable sources): name it, move on.
- Any fix breaks an existing verified behavior: revert, report, redesign.


## One-tree reorg (user order, 2026-11-04)
- Canonical skills tree: `~/.hermes/cyber/skills`. Move every hunting skill into it,
  remove duplicates, improve, and leave NO bug-hunting skills anywhere else
  (cyber/skills is already in Hermes external_dirs, so loading stays native).
- Canonical knowledge tree: `~/.hermes/cyber/knowledge`. Consolidate all knowledge
  entry points there.
- Audit findings so far: cyber/skills 485 SKILL.md (42M); cyber/knowledge 1978 files
  (31M); the old 925-skill bug-bounty corpus no longer exists on this host
  (~/.hermes/skills/bug-bounty and E:/Cyber Security/hermes/skills/bug-bounty both
  absent); check hunting-os / security-library / cyber-archives next. Runs as its
  own OMH-planned wave AFTER the final content/R49 wave (no concurrent writes).

- Audit update 2026-11-04: hunting-os 8 skills (45K), security-library 0 skills
  (108K), cyber-archives 606 SKILL.md in 1.5G (snapshot tarballs + audits —
  archive material, not live skills). The only LIVE skill tree is cyber/skills
  (485). One-tree wave will: audit hunting-os 8 + archives for orphans worth
  merging (by content hash, not filename), dedupe vs cyber/skills, improve,
  and leave cyber/skills as the only live bug-hunting skill tree.

## Unified-architecture mission addenda (OpenCode round 2, 2026-11-04)
- Constraints locked: work ONLY on C:/Users/Administrator/.hermes/cyber; NO GitHub;
  NO OMP (Hermes Desktop is the runtime, OMH is planning-only); backup tarballs.
- R42-R49 defined inline in plan artifacts (mission text references them without defining).
- Fixes adopted: baseline tests BEFORE risky changes; external loading adapter, no Core
  edits; hard gates on delegation/maturation; preflight environment check; feedback
  maturation cannot silently drift the capability set.
- OpenCode adds (ranked): (1) hash-chained local decision ledger replacing Git for
  auditability; (2) checkpoint tarballs + watchdog auto-resume; (3) per-run cost/latency
  budgets with hard stops; (4) single-file HTML observability report from run logs;
  (5) deterministic replay + runbook harness for failed missions.

## User decisions on OpenCode adds (2026-11-04)
1. Hash-chained local decision ledger: YES (no GitHub anywhere in the process).
2. Checkpoint tarballs + watchdog auto-resume: YES.
3. Cost/latency budgets: NO model auto-routing — user is on a free plan with few
   models; keep hard-stop budgets on the current model only, no switching.
4. Single-file HTML observability report: YES.
5. Deterministic replay + runbook harness: YES.

## User picks from the 10 ideas (2026-11-04)
- 3 YES: hunt postcard (one-page summary per completed hunt).
- 4 YES: two-key kill switch (one command stops all hunting immediately).
- 5 YES: scope memory (authorized targets/scopes remembered by name).
- 9 YES: operator quick commands (extend /learn /continue /review with /hunt).
- 1,2,6,7,8,10: NO (not now).
