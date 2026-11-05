# Campaign Baseline

Campaign: Cyber System Improvement (7.0 -> 8.5)
Date: 2026-11-03
Baseline score (user): 7.0 / 10
Target score: 8.5 / 10

## Dimension baseline (evidence-based)
| Dimension | Baseline | Evidence |
|---|---|---|
| Knowledge Corpus | PARTIAL | 2086 items (1213 HC, 867 under_review, 5 supported, 1 rejected); 70/70 classes have items; 69/70 have HC; 230 publisher hosts; 197 conflicts. |
| Anti-Fabrication | PARTIAL | Selftest T13/T15/T16/T17 PASS; wiring T16 VERIFIED; two known silent-failure modes covered by tests. |
| Provider Reliability | PARTIAL | §44 policy prohibits fallback; retry+backoff+UNAVAILABLE+ledger VERIFIED; no multi-provider failover by design. |
| Hunting Yield | PARTIAL | Single-target proven live (2026-10-04); 3+ diverse targets BLOCKED (no live authorized services). |
| Engineering Reliability | PARTIAL | 2 contract test suites had failures (skill_registry R6, runtime_contract 5); audit_rfc self-test FAIL (stale path); 4 CI eval tests missing. |
| Operational Integration | PARTIAL | Hunt yield proven on 1 target; CLI/agent wiring verified via runtime_contract + skill_registry. |

## Initial measurements
See reporting/improvement_campaign/knowledge_recovery/corpus_baseline.json and stage0_baseline.md.

## Quarantine policy
Selection-C quarantined 1,380 legacy items (0/1380 passed). Quarantine untouched. Recovered claims require fresh evidence + current WKS pipeline. Current corpus already rebuilt to 2086 items.