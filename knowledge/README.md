# Unified Knowledge Directory (one-tree, 2026-11-04 reorg)

Phase 3.5 consolidation root. All durable knowledge lives under `incoming/` · `materials/` · `activity/` below. Code (`wks/`, `orch/`, `learning_engine/`) stays outside. `db/wks.db` is the canonical store (never moved); `materials/playbooks/` and `materials/corpus/` are projections — rebuild, do not hand-edit.

## Start here — measured counts (do not hand-type; re-run `python3 knowledge/measure_counts.py`)

| Area | Path | Files (measured) | Bytes (measured) | SKILL.md |
|---|---|---|---|---|
| skills (canonical, loaded) | skills | 2850 | 36419646 | 485 |
| skills/capabilities | skills/capabilities | 2244 | 19255593 | 415 |
| skills/web | skills/web | 390 | 11531210 | 40 |
| skills/network | skills/network | 213 | 5612326 | 30 |
| knowledge total | knowledge | 2006 | 27595294 | - |
| knowledge/materials | knowledge/materials | 1463 | 17104660 | - |
| knowledge/materials/playbooks | knowledge/materials/playbooks | 10 | 127202 | - |
| knowledge/materials/calibration | knowledge/materials/calibration | 13 | 38478 | - |
| knowledge/materials/corpus | knowledge/materials/corpus | 1316 | 11549543 | - |
| knowledge/materials/hunting-os | knowledge/materials/hunting-os | 25 | 12019 | - |
| knowledge/materials/security-library | knowledge/materials/security-library | 2 | 106883 | - |
| knowledge/activity | knowledge/activity | 91 | 1348572 | - |
| knowledge/incoming | knowledge/incoming | 450 | 9135084 | - |
| hunts (runtime index) | hunts | 1 | 68 | - |
| research artifacts (owned by research/, indexed here) | research | 742 | 34347148 | - |

- `skills SKILL.md total: 485`
- `generated-from-db SKILL.md: 70 / 485 hand-authored(canonical): 415`
- Checker: `knowledge/measure_counts.py`. If a number above disagrees with the checker, the checker wins — re-generate this table.

## Material map (where things live)

| Material | Location | Notes |
|---|---|---|
| Active hunting skills (canonical, loaded via `external_dirs`) | `skills/` (485 SKILL.md: 415 capabilities + 40 web + 30 network) | 70 generated-from-db (header `GENERATED from db/wks.db — do not edit`, regenerate via `wks/skillgen.py`); 415 hand-authored canonical. |
| Calibration sheets | `knowledge/materials/calibration/` (13 files) | Generated 2026-11-04 from `research/hunt_readiness.json`. See its README. Stale copy at `knowledge/materials/hunt_readiness.json` — do not use. |
| Playbooks | `knowledge/materials/playbooks/` (10 files: authz cmd deser idor jwt oauth sqli ssrf ssti xss) | Synthesis from verified items only. Projection — rebuild, not hand-edit. |
| Corpus | `knowledge/materials/corpus/` (1316 files) | HTB/HT mirrors + src.json provenance pairs. Reference only. |
| Recon | `knowledge/materials/recon/` | competencies / coverage matrix / forensics / quarantine_manifest. |
| Relocated hunting-os | `knowledge/materials/hunting-os/verbatim/` (23 files incl. 8 no-frontmatter stub skills) + `README.md` (decision) | ARCHIVE-ONLY as knowledge (see its README). Not live. |
| Relocated security-library index | `knowledge/materials/security-library/INDEX.md` + `README.md` | Historical 925-skill index; stale bug-bounty paths; reference only. |
| Research artifacts (owned by `research/`, indexed here — not moved) | `research/` (742 files incl. elite-system-plan, hunt_readiness.json, wave dirs) | Physical move would break CONTROL/research wiring; entry point is this map. |
| Learning activity | `knowledge/activity/` (91 files) | sessions, gaps, plans, proposals. |
| Pre-gate intake | `knowledge/incoming/` (450 files) | NOT knowledge until routed via `wks/routing.py`. |
| Hunts runtime index | `hunts/index.json` | Session state, not knowledge. |
| Archives (not live, not moved) | `~/.hermes/cyber-archives/` (606 SKILL.md in snapshot tarballs/audits) | See `backups-20261104/one-tree-reorg/DECISIONS.md`. Historical only. |

## What moved 2026-11-04 (one-tree reorg)

- `~/.hermes/hunting-os` → `knowledge/materials/hunting-os/verbatim/` (hash-verified, backup tarball). ARCHIVE-ONLY.
- `~/.hermes/security-library/INDEX.md` → `knowledge/materials/security-library/INDEX.md` (hash-verified, backup tarball). MERGE as knowledge index.
- `~/.hermes/cyber-archives` → left in place. ARCHIVE-ONLY. See DECISIONS.md.
- `~/.hermes/cyber` itself, `db/wks.db`, `CONTROL/`, `orch/`, `backups-20261104/` → untouched per order.

## Generated vs hand-authored

- Generated (do not hand-edit): `skills/**/*.md` bearing `GENERATED from db/wks.db`; `knowledge/materials/playbooks/`; `knowledge/materials/corpus/` mirrors. Regenerate via `wks/skillgen.py` / playbook builder.
- Hand-authored: `skills/capabilities/**`, `knowledge/materials/hunting-os/README.md`, `knowledge/materials/security-library/README.md`, this file, `CONTROL/`.

## Refs

- Dedupe audit: `backups-20261104/one-tree-reorg/dedupe-report.json` (357/606 archive skills byte-identical to `cyber/skills`).
- Decisions + reasons: `backups-20261104/one-tree-reorg/DECISIONS.md`.
- Hunt readiness: `tools/hunt_score.py` → `research/hunt_readiness.json` (overall 97.6 at 2026-11-04 baseline).
