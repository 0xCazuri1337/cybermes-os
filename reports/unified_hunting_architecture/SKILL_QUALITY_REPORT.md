# Skill Quality Report — maturity indicators

**Method:** Structural metrics computed from file content for all 485 skills (length, sections, steps/payloads/gate/FP/reported-count presence). The `quality_score_0_6` in the inventory run artifacts is a heuristic sum (length + steps + gate + FP + sourced reports), recorded per skill in `.summary2.json: quality`, used here only for ranking — not as a pass/fail gate.

---

## Generated class skills (web 40 + network 30) — uniform maturity

- **Declared maturity: `mature` for all 70** (`skills/web/*/SKILL.md`, `skills/network/*/*/SKILL.md` — `> maturity: **mature**` in every file). The field does not discriminate; rank by the evidence line instead (items / supported / FP rules / chains), e.g. `web/sqli`: 47 items, 37 supported, 13 FP rules, 2 chains; `web/xss`: 114 items, 74 supported, 22 FP rules, 1 chain.
- All 70 have: Prerequisites + Recon/Techniques + Validation bar + False-positive rules (+ Rejected-before-report in most). Every generated skill is a validated-finding skill by construction (`GENERATED from db/wks.db via wks/skillgen.py`).
- The `wks.cli selftest` gate (T1–T23) validates this layer — baseline exit 0.

## Capability skills (415) — length + provenance spread

Length distribution (chars, `SKILL.md` full read):

| p10 | p25 | median | p75 | p90 | max |
|---|---|---|---|---|---|
| 5,683 | 8,635 | 12,521 | 17,542 | 23,627 | 94,067 |

Smallest 10 (all ≤ ~3,200 chars): `performing-ssrf-vulnerability-exploitation` (2,373), `performing-threat-emulation-with-atomic-red-team` (2,543), `hunting-for-anomalous-powershell-execution` (2,552), `detecting-supply-chain-attacks-in-ci-cd` (2,617), `analyzing-threat-actor-ttps-with-mitre-navigator` (2,666), `hunting-for-process-injection-techniques` [short copy] (2,864), `hunting-for-t1098-account-manipulation` [short copy] (2,920), `hunting-credential-stuffing-attacks` (2,926), `detecting-malicious-scheduled-tasks-with-sysmon` (2,962), `hunting-for-cobalt-strike-beacons` (2,969).

Largest 3: `osint-methodology` (95,155 — full methodology), `bb-local-toolkit` (74,808), `web/path_traversal` generated (43,747).

Provenance indicators (frontmatter, where present):

- `report_count` — HackerOne/public-report backing, e.g. `hunt-xss` (`report_count: 174`, "Built from 174 public bug bounty reports"), canonical `xss` (174). `hunt-api-misconfig` has `report_count: 0` ("hackerone_public, owasp_api_top10_2023, public_research") — strongest content but weakest provenance marker; worth verifying in Phase 2.
- `sources` — `github, hackerone_public` (hunt-* family) vs `consolidated` (canonical roots) vs `community` (hunt-dispatch).
- `mitre_attack / nist_csf / d3fend_techniques` — present on the `mahipal` threat-hunting template family (useful for AD/redteam routing; the template stubs still lack gates).
- `license: Apache-2.0` + `author: mahipal` + `version: '1.0'` — template family signature.

Structure indicators:

- **Gate/proof present:** 226 / 485 (all 70 generated + 156 capability). **259 lack any Validation/Gate/FP section** — the quality cliff is between tiers, not within generated skills.
- **Payloads / code blocks:** present in all hunt-* payload skills (Burp/sqlmap patterns, canary `alert(91234)` in hunt-xss); template stubs contain steps but generic payloads.
- **Tools extracted:** inventory lists per-skill `tools` (burp, sqlmap, nmap, bloodhound/sharphound, impacket, etc. by mention in body) — top tier coverage is in `hunt-*` + redteam/ad; bottom tier (template stubs) mentions only generic "SIEM/EDR".
- **Related/Chains section:** present in hand-written hunt skills (e.g. `hunt-sqli` Related → `hunt-rce`/`hunt-idor`), absent in template stubs.

## Quality tiers (Phase 2 candidates)

| Tier | Description | Examples |
|---|---|---|
| **A — substantive** | Long (≥ 15k), steps + payloads + gate, sourced (`report_count` > 0 or generated evidence) | `web/*`, `network/*` (all 70), `hunt-xss`, `osint-methodology`, canonical `api`/`oauth`/`xss` |
| **B — detailed, unsourced or ungated** | Detailed steps/payloads but `report_count: 0` or no gate | `hunt-api-misconfig` (0 reports), template-long redteam skills |
| **C — stub-like** | Short (< 3,500) or boilerplate-only, no gate | 59 flagged incl. `redteam/ad/detecting-*` family, `performing-ssrf-vulnerability-exploitation`, `hunting-for-cobalt-strike-beacons` |

Phase 2 should gate Tier A as the unified router's primary corpus, require gates before Tier B findings are reportable, and either expand or retire Tier C.
