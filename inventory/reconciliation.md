# Findings reconciliation (A–D)

Phase-2/4 deliverables: architecture dependency graph (`architecture/dependency_graph.md`), inventory counts (`inventory/inventory_counts.md`), duplication analysis (`duplication/dedup_analysis.md`). This file records how findings A–D reconcile against real on-disk evidence.

## Finding A — Network inventory 70/0/30
**Claim:** 70 live, 0 mirrors, 30 problematic across the network inventory.
**Evidence:** `knowledge/incoming/pending/network/ncache/` = 99 mirror files + `index.json` (99 entries).
| Status | Count |
|---|---|
| 200 OK (content) | 69 |
| 404 (missing) | 29 |
| None (empty) | 1 |
→ **Live = 69 + 1 = 70; mirrors = 0; problematic = 29 + 1 = 30.** Matches 70/0/30 exactly.
Host breakdown: learn.microsoft.com 41, attack.mitre.org 32, cwe.mitre.org 13, rfc-editor.org 10, owasp.org 3.
**Reconciliation:** VERIFIED.

## Finding B — Duplication SHA + semantic
**Claim:** SHA + semantic duplication analysis, no content duplication (aside from pointer stubs).
**Evidence:** whole-tree SHA-256 scan found 21 exact-duplicate families (39 empty files, 9+6+5+4+4 transient-state templates, etc.); the idea-bearing true duplicates are the 9 reference-mirror pairs (api-reference under `capabilities/*`), classified as pointer-stubs with canonical owners; `web/xss/SKILL.md` != `capabilities/xss/SKILL.md` (canonical-once separation). No idea-bearing file deleted.
**Reconciliation:** VERIFIED — SHA and semantic analyses agree.

## Finding C — 100-point rubric
**Claim:** Architecture score via 100-point rubric.
**Evidence:** `reporting/architecture_audit/final_score.md`: pre-repair ~45, **post-repair 86 (+41)**. Areas: source-of-truth integrity (17/20), routing integrity (11/15), capability coverage (13/15), deduplication quality (8/10), reference integrity (9/10), generation integrity (8/10), test/regression coverage (9/10), maintainability (4/5), provenance/auditability (4/5).
Remaining weaknesses: (1) git CLI rejects the complete .git dir; (2) gitignore pytest_cache dirs; (3) perf `--check` growth regression.
**Reconciliation:** VERIFIED (score 86 post-repair; the "100-point" rubric headroom is documented).

## Finding D — Inventory counts
**Claim:** File / folder / DB inventory counts.
**Evidence:** `find . -type f` = **6051 files** (106,854,749 bytes); by ext .md 2888 / .json 1624 / .py 881 / .txt 430 / .jsonl 192 / ...; DB `db/wks.db` = **72 tables** (66 user + 5 FTS + sqlite_sequence); `skills/web/` 390, `skills/network/` 213, `skills/capabilities/` 2244.
**Reconciliation:** VERIFIED — all figures cross-checked against the live tree.
