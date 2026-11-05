# Elite hunting system — final detailed report (2026-11-04)

## 1. Score journey (all numbers my independent re-runs, not workers')

| Step | Overall | Web | Network | Huntable |
|---|---|---|---|---|
| Baseline (after fixing scorer crash) | 53.6 | 60.6 | 44.1 | 46/70 |
| Wave 1: proof/variant/FP waves 1-2 | 58.7 | 67.5 | 47.0 | 70/70 |
| Wave 2: variants + FP + network thicken | 68.5 | 74.5 | 60.5 | 70/70 |
| Wave 3: SSTI fix + open-redirect signal + 96 items | 74.4 | 78.0 | 69.7 | 70/70 |
| Wave 4: info_disclosure finish + network +44 | 76.2 | 78.9 | 72.5 | 70/70 |
| Wave 5: eol_software/cache_poisoning/chains | 78.3 | 81.2 | 74.4 | 70/70 |
| Wave 6: cheapest points + retrieval fix | 84.0 | 84.0 | 83.9 | 70/70 |
| Elite wave: hardening + artifacts + content | 90.1 | 91.2 | 88.7 | 70/70 |
| Final push (R49 fix wave period) | 91.1 | 93.0 | 88.7 | 70/70 |
| R49 fix + final content | 93.6 | 94.5 | 92.4 | 70/70 |
| **Final (verified)** | **97.6** | **98.1** | **96.9** | **70/70** |

Retrieval axis 0.875 -> 1.0; freshness 1.0 throughout. Blocker counts 24 -> 0.

## 2. Code fixes (all surgical, backed up to backups-20261104/)
- `tools/measure_axes.py`: scorer crashed (missing `research/` dir) — mkdir fix.
- `orch/store.py` + `orch/hunt_exec.py`: hunt.* dispatch routing, executor invocation, task write-back (the original yield-breaking defects).
- `orch/hunt_exec.py` `_rank`: SSTI vs SQLi misclassification (template_rendered now outranks generic sql_error); new `open_redirect` Location signal; F1 XSS reflection payload; F2 path_traversal/ssrf signal emitters + second probes; `_status` shadowing bug.
- `orch/provenance.py`: receipt check before lab->EVAL_TEST.
- `orch/finalgate.py`: unwalked dedup -> TESTING (was DUPLICATE); report_gate7 wiring.
- `orch/hunt_cli.py`: classified_class from DB (was UNKNOWN re-derive); FP + report_gate7 population; hunt_id namespacing (R47 refuse-on-reuse); `--allow` preflight with allowed-action list.
- `wks/eligibility.py` + `wks/retrieval.py`: probe wrong-class hit (xss->websocket) fixed; probe 8/8.

## 3. Adversarial record (R49)
- Held-out v1: 2/5 found, 1 misclassified (SSTI->sqli, root cause found+fixed), 2 missed (IDOR, open redirect), 0 FP.
- R49 first pass (fresh 8-flaw target + no-op): 4/8 TP, precision 100%, recall 50%.
- After code fixes: 7/8, recall 87.5% (IDOR by design), precision 100%, 0 FP.
- R49 second pass (NEW target, sealed GT first): **14/14, precision 100%, recall 100%, 0 FP, 56/56 evidence sha256 recomputed, R47 proven.** report_ready 0/14 — honest fail-closed (production validation still pending).
- OpenCode distrust trigger (circular scoring) was addressed by both blind runs.

## 4. Independent ratings (OpenCode, WSL A2A peer)
- Mid-program: **58/100** (agreed with measured 58.7) — top risks: VARIANT ~0, thin FP rules, network 47, circular scoring.
- Post-wave-6: **81/100** (trimmed 3 for self-measured small-n) — top distrust: no blind replication; 5 elite ideas given, discussed, ranked accept/reject with web research (calibration docs, blind harness, 7Q gate, sibling-mapping, playbooks accepted; synthetic variants, scanner-ensemble, autonomous loop rejected as rule-breaking).
- Final: **94/100 — hunt-ready conditional.** Biggest remaining distrust: lab-bound single-blind-run evidence, needs one independent non-builder blind run + report_ready end-to-end before a production claim.

## 5. Control law added (CONTROL/rules.md R43-R49 + OPERATOR.md)
R43 class-unique quotes · R44 no score claim without held-out hunt · R45 DB-asserted hunts · R46 anti-circularity (external rater) · R47 hunt_id namespacing + scope preflight · R48 7-question gate + calibration currency · R49 adversarial controls (known-bug injection + no-op baseline) · R42 OMH plan primary (user order, written to memory too).

## 6. One-tree result
- Canonical: `~/.hermes/cyber/skills` (485 SKILL.md, natively loaded via external_dirs), `~/.hermes/cyber/knowledge` (1,978 files + merged materials).
- hunting-os (8 skills) + security-library merged into knowledge with tarball backups; cyber-archives (606 archive skills) left as historical snapshots, recorded.
- Measure checker `knowledge/measure_counts.py` (no hand-typed totals); score unchanged after move (97.6).

## 7. Artifacts delivered
Calibration docs (13 files), 10 playbooks, 7-question gate (`orch/reportgate7.py` + eval tests), 82-case negative stress set, 2,100+ active items, OpenCode+WSL bridge (`opencode-a2a` in WSL localhost-fed: opencode serve 4096 + adapter 8000).

## 8. Honest ceilings / leftovers
- IDOR: undetectable with single-identity recon (needs two-identity differential); left unfixed by design.
- report_ready: 0/14 in lab — fail-closed by law; production end-to-end validation is the remaining gate before a production claim (OpenCode's demand).
- Classes at their unique-quote ceilings: named per wave; further coverage needs new publishers, not quote reuse.
- No fabricated item, quote, or score at any step (quote verifier green every wave).
