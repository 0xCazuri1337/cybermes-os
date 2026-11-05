# One-tree reorg decisions (2026-11-04) — content-hash audit vs cyber/skills

Method: SHA-256 of every file in candidate trees vs every file in `cyber/skills` (2850 files). Full lists: `dedupe-report.json` (hunting-os 23 + security 1 + archives 606 SKILL.md).

## Per-tree counts before/after
- cyber/skills: 485 SKILL.md (before and after — no active skills added). After: 485 (2850 files, 36.4M).
- hunting-os: 23 files (8 SKILL.md, 9.9K) → 0 live. New: knowledge/materials/hunting-os/ 25 files (23 verbatim + README + pointer).
- security-library: 1 file (0 skills, 105K) → 0 live. New: knowledge/materials/security-library/ 2 files.
- cyber/knowledge: 1978 files (27.5M) → 2006 files (27.6M) (+28 from moves + checker/README).

## hunting-os — ARCHIVE-ONLY as knowledge (23/23 UNIQUE vs cyber/skills)
- 8 skills are 200-265B stubs without frontmatter; generic statements only. Cannot load as Hermes skills and below the bar of the 485 live skills (70 generated from db/wks.db + 415 canonical). Merging into cyber/skills would dilute the canonical tree.
- Decision: moved verbatim to knowledge/materials/hunting-os/verbatim/ (not a skills loader path). Workflows/library are genuinely knowledge. state/ is empty templates, preserved for provenance.
- Backup: hunting-os-20261104.tar.gz (5.1K). Rollback: extract to ~/.hermes/hunting-os.

## security-library — MERGE as knowledge index (UNIQUE, 0 skills)
- INDEX.md (105,645B) claims 925 skills referencing bug-bounty paths that do not exist on this host. Copying to cyber/skills would fabricate. Preserved verbatim at knowledge/materials/security-library/INDEX.md as a searchable historical routing index.
- Backup: security-library-20261104.tar.gz (18K). Rollback: extract to ~/.hermes/security-library.

## cyber-archives — ARCHIVE-ONLY, left in place (606 SKILL.md: 357 identical, 249 unique)
- 357/606 are byte-identical to cyber/skills (dedupe: discard — canonical already holds them; winners: cyber/skills).
- 249 unique live in frozen snapshots: cyber-full-audit-20261030T211802/project (606), quarantine/pre-domains-refactor-20261002/skills-flat, runtime/backup-domains-20261004-223653, offensive/supporting/reporting legacy layout. All predate the capabilities/ consolidation and the 2026-10-02 domains refactor.
- Decision: leave in archives, do not extract. Extracting would resurrect the superseded flat layout + quarantine (violates canonical-home) and reintroduce hands-off generated copies. 226 archive skill dir-names have no cyber/skills equivalent, but that alone is not a gap claim — many are legacy reporting/supporting skills superseded by knowledge/materials + CONTROL.
- Rollback/manifest: cyber-archives-manifest.json. Archives untouched (no delete before destination verified — destination is "stay").

## What was NOT touched
~/.hermes/cyber, db/wks.db, CONTROL/, orch/ code, backups-20261104/ (excluding the new one-tree-reorg subdir), cyber-snapshot-20261102-* (observed, out of scope).
