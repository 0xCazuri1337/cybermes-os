# Continuous Improvement Contract

## Feedback loop
OBSERVE -> DETECT GAP -> RESEARCH -> SOURCE VALIDATION -> WKS KNOWLEDGE UPDATE -> CAPABILITY IMPACT
ANALYSIS -> CAPABILITY UPDATE IF REQUIRED -> TEST -> REGRESSION -> MASTERY -> PROMOTE -> MONITOR.

## Rules
1. A knowledge improvement must NOT automatically become a capability modification unless the
   operational procedure actually changes. (= `knowledge` state -> `promotion_requirement` gate)
2. A capability improvement must NOT silently rewrite canonical WKS knowledge.
   (= canonical `CLASS.md` ownership remains with `web/`; capabilities are operational summaries)
3. Generated artifacts (CLASS.md, SKILL.md, DIGEST.md, chains) are regenerated from db by
   `skillgen`/`taxonomy_write`; manual edits are overwritten and are not the source of truth.
4. Every new class added to `bug_class` must get a `class_domain` row + specialization; otherwise
   `class_rel` raises (and `wks.domains --check` reports `tree check: N problem(s)`).
5. Every new class added to `capabilities/` must be reflected in the skill registry via `skill_registry generate`.
6. `wks/domains.py` vocabulary (`_VOCAB`, `_BRIDGE_PHRASES`, `_NET_PHRASES`, `_AD_PHRASES`, `_INFRA_PHRASES`,
   `_INTERNAL_PHRASES`) is the routing surface; measure coverage (`coverage()`) and add probes for uncovered phrases.
7. `projection_manifest` (sha256 per generated artifact) is the reproducibility contract; `wks.cli selftest`
   asserts idempotent refresh and that refused projections do not write.

## How future drift is detected automatically
- `wks.cli --check` / `domains --check`: tree-vs-db consistency (feeds `0 problem(s)`).
- `routes` / `registry` contract tests: every registered skill is a real file; every route -> registered skill;
  unroutable scenario exits non-zero (R7).
- `duplicate` detection: sha-exact scan + pointer-stub policy (see duplication_report.md).
- `skill_sync --check`: projection drift detection (feeds `skills drift: 0 problem(s)`).
- `test_wks.py` / `test_eligibility.py` / `test_routing.py`: regression gates against real observed failures.
- `wks/quality.py`/`store.py` state machine (`under_review` -> `supported` -> `high_confidence` / `rejected`)
  prevents unsourced stubs from being promoted (1,380-item lesson from 2026-10-04).

## Verification-before-completion
- No completion until: canonical ownership explicit; duplication measured; gaps measured; routing verified;
  capability mappings verified; references resolve; generated artifacts reproducible; provenance preserved;
  tests pass; regression passes; no unexplained behavior changed; architecture documented; future drift
  auto-detectable; continuous-improvement loop defined.
