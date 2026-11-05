# security-library (relocated 2026-11-04 one-tree reorg)

Source: `~/.hermes/security-library/INDEX.md` (1 file, 105,645 bytes, 0 skills).
Destination: `knowledge/materials/security-library/INDEX.md` (byte-identical copy).

## Decision: MERGE as knowledge index (not as skills)

- Content-hash audit vs `cyber/skills` + `cyber/knowledge`: UNIQUE (sha `c96f093a23f3…`).
- The file is an index claiming 925 skills / 388 offensive / master skills across `web/ identity/ api/ ...` paths referencing the old `~/.hermes/skills/bug-bounty` corpus which does NOT exist on this host. Promoting it to `cyber/skills` would be fabrication (those paths do not resolve).
- Preserved verbatim as a routing/reference index under `knowledge/materials/` so the layering/routing table remains searchable. No live skills result from this move.
- Backup before move: `backups-20261104/one-tree-reorg/security-library-20261104.tar.gz`.
- Source `~/.hermes/security-library` removed after verified copy. Rollback: extract tarball.
- CAUTION: INDEX.md contains stale path refs (`~/.hermes/skills.bak.tar`, `bug-bounty/...`). Treat as historical index, not a live map. The canonical map is `cyber/knowledge/README.md` (Start-here table, measured).
