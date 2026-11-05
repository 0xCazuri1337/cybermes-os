# Skill Discovery Report — Phase 1 method + coverage

## Method

1. **Preflight/baseline first** (OpenCode order): `tools/measure_axes.py`, `tools/hunt_score.py` (with `WKS_ROOT=C:/Users/Administrator/.hermes/cyber`), `python3 -m wks.cli selftest`, eval suite — results in `BASELINE.md`.
2. **Full-read discovery:** every `SKILL.md` under `skills/` was read in full (frontmatter + body). No inventory entry was fabricated; every field in `SKILL_INVENTORY.json` is extracted from file content (frontmatter via YAML, generated header lines, section headings, section bullets, tool mentions, Related backticks). Counts below are actual file counts.
3. **Content overlap:** TF-IDF cosine on cleaned token streams (code blocks collapsed, URLs stripped) over all 485 files; top pairs checked by shared-line diff. Duplicates judged by content similarity, never by keyword/topic.
4. **Dependency graph:** strict skill-token matching only (known skill ids/dir names + verb prefixes `hunt-/testing-/exploiting-/performing-/detecting-/conducting-/analyzing-/building-/enumerating-/hunting-/mapping-/executing-/implementing-/auditing-/configuring-/capturing-/post-exploiting-/relaying-/coercing-/extracting-/moving-/operating-/profiling-/simulating-`). A naive backtick scan (1,467 hits, 98% code tokens) is documented but not used as the edge set.
5. **Read-only:** Phase 1 wrote only to `reports/unified_hunting_architecture/`. No skill, code, or CONTROL file was edited; no corpus writes. Backup tarball taken before any write (see `BASELINE.md`).

## Coverage (actual file count)

| Tier | Count | Source |
|---|---|---|
| `skills/web/` | **40** | `find skills/web -name SKILL.md \| wc -l` |
| `skills/network/` | **30** | `find skills/network -name SKILL.md \| wc -l` |
| `skills/capabilities/` | **415** | `find skills/capabilities -name SKILL.md \| wc -l` |
| **Total** | **485** | `find skills -name SKILL.md \| wc -l` |
| Total bytes | 6,829,859 (`wc -c` sorted list; Python `char_len` sum 6,802,586, difference = CRLF normalization on text read) | |

Web 40 exactly match `skills/web/` dir list (api_trust … xxe, alphabetical — see inventory). Network 30: 15 in `active-directory/`, 8 in `infrastructure/`, 7 in `internal-network/`. No `SKILL.md` outside these three tiers (0 other). Additional non-`SKILL.md` files in `skills/` (`README.md`, `master-bugbounty-rules.md`, `learning-engine-integration.md`) are not skills and are out of scope.

## Artifacts produced (in this directory)

| File | Content |
|---|---|
| `BASELINE.md` | Baseline numbers + exit codes + eval failures (reproducible floor) |
| `SKILL_INVENTORY.json` | 485 items: canonical path, id, tier, domain, category, title, purpose, classes, surface/CWE/OWASP, evidence/maturity, sections, prerequisites, dependencies, tools, evidence requirements, authorization constraints, outputs, related skills, loading requirements, bytes, sha |
| `SKILL_DEPENDENCY_GRAPH.json` | 485 nodes, 639 strict edges, duplicate-id groups, per-skill unresolved refs (35) |
| `SKILL_ROUTING_MATRIX.json` | 70 classes (40 web + 30 network) → canonical generated skill + matching capability skills (heuristic; `authn`/`authz` over-match — see note) |
| `SKILL_OVERLAP_REPORT.md` | 5 id collisions, TF-IDF overlap (2 pairs ≥0.70, 93 ≥0.50), indegree-0 orphans (186 caps) |
| `SKILL_GAP_REPORT.md` | 35 missing deps, 11 name mismatches, 1 proven delegation violation, 59 stub-like, 259 without a gate |
| `SKILL_QUALITY_REPORT.md` | Maturity/evidence/provenance/structure tiers (A/B/C) |
| `SKILL_DISCOVERY_REPORT.md` | This file |
| `.summary.json`, `.summary2.json` | Run intermediates (top overlap pairs with shared-line evidence, per-skill quality metrics) |

## Caveats

- **Routing matrix is heuristic.** Capability→class matching used purpose/category keyword overlap; `authn` (61 caps) and `authz` (57 caps) over-match because many descriptions contain "authentication/authorization" as a secondary term. Network classes (AD/infrastructure/internal) correctly show 0–1 caps each (redteam/ad caps map by directory keywords, not class names). Phase 2 must tighten with the unified taxonomy before using this matrix for routing.
- **Generated-skills sibling files** (`DIGEST.md`, `HUNT.md`, `CLASS.md`, `HISTORY.md`, `assessment/`) exist per class and are recorded in the inventory (`loading_requirements.siblings`) but were not read in Phase 1 — only `SKILL.md` was. That work remains for Phase 2.
- **No Phase 2 started.** No routing, dedup, or skill edits were made.
