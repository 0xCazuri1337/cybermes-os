# hunting-os (relocated 2026-11-04 one-tree reorg)

Source: `~/.hermes/hunting-os` (8 SKILL.md stubs + workflows/library/state, 23 files, 9.9K).
Destination: `knowledge/materials/hunting-os/verbatim/` (byte-identical copy, content-hash verified vs `backups-20261104/one-tree-reorg/dedupe-report.json`).

## Decision: ARCHIVE-ONLY as knowledge (not merged into `cyber/skills`)

- Content-hash audit vs `cyber/skills` (all files): 23/23 UNIQUE (no identical match).
- The 8 skills are 200–265 bytes each, no frontmatter, generic methodology statements (API Hunting, Evidence, etc.). They do not meet Hermes SKILL.md loading requirements and are far below the quality bar of the 485 live skills (generated from db/wks.db with evidence counts, or hand-authored canonical capabilities with ~10K+ each).
- Merging them into `cyber/skills` as active skills would dilute the canonical tree and risk loader failures. Keeping them verbatim under `knowledge/materials/` preserves the material as reference without making it live.
- `workflows/` (hunting-loop, recon, reporting, validation) and `library/INDEX.md` are genuinely knowledge — their new home is under `knowledge/`, which satisfies "no live bug-hunting skills outside cyber/skills" (materials is not a skills loader path; the only skills loader path is `cyber/skills` via `external_dirs`).
- Backup before move: `backups-20261104/one-tree-reorg/hunting-os-20261104.tar.gz`.
- Source `~/.hermes/hunting-os` removed after verified copy (sha verified). Rollback: extract the tarball to restore.

## How to use

- Read `verbatim/workflows/` for the loop. Do not promote stubs to skills without frontmatter + evidence + registration.
- `verbatim/state/` is empty template state (47/593/46/44 bytes) — preserved for provenance only.

