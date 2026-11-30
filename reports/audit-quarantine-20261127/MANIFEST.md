# Reversible quarantine manifest — cyber-audit-cleanup/cleanup

- Quarantine root: `reports/audit-quarantine-20261127/` (relative to `C:/Users/Administrator/.hermes/cyber`)
- Classification authority: `audit-tree-r1.md` (dag handoff), cross-checked against `audit-code-r1.md`, `audit-data-r1.md`, `baseline-r1.md`
- Git authority: `git status --short` (`?? nul`; `.pytest_cache/` absent = ignored) and `git ls-files -- nul .pytest_cache` (empty output)
- Moved: **6 files, 43,049 bytes** (measured with `wc -c`; the audit handoff's 44,309 B figure for `.pytest_cache/` is an arithmetic slip — the five measured sizes sum to 43,049)
- Nothing was permanently deleted. Every entry is restorable byte-for-byte; post-move SHA-256 equals pre-move SHA-256 for all six files.

## Moved files

| # | Original path | Quarantined path | Bytes | SHA-256 | Git-tracked | Audit class | Reason |
|---:|---|---|---:|---|---|---|---|
| 1 | `nul` | `reports/audit-quarantine-20261127/nul` | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | UNTRACKED (`?? nul`, `git ls-files` empty) | SAFE_MOVE | Zero-byte root artifact. A targeted grep for literal `nul` used as a file path returned no hits; the only mentions are Windows `>nul` device strings and `research/failed_tasks_2026-11-05.md` naming it as junk. Unreferenced, so acceptable under the task's `nul` exception. |
| 2 | `.pytest_cache/.gitignore` | `reports/audit-quarantine-20261127/.pytest_cache/.gitignore` | 37 | `3ed731b65d06150c138e2dadb0be0697550888a6b47eb8c45ecc9adba8b8e9bd` | UNTRACKED (git-ignored by the cache's own `.gitignore`) | SAFE_MOVE | Generated pytest cache. All `.pytest_cache` hits are exclusion/documentation mentions, not dependencies: `inventory/inventory_counts.md:4`, `scripts/inventory_summary.py:6`, `tools/audit_refs.py:56`, `tools/backup_snapshot.py:61`, `reporting/architecture_audit/duplication_report.md:15`, `reporting/legacy-migration-parity.json` (the last two concern nested `skills/capabilities/*/.pytest_cache` copies, not this root cache). pytest regenerates the directory. |
| 3 | `.pytest_cache/CACHEDIR.TAG` | `reports/audit-quarantine-20261127/.pytest_cache/CACHEDIR.TAG` | 191 | `37dc88ef9a0abeddbe81053a6dd8fdfb13afb613045ea1eb4a5c815a74a3bde4` | UNTRACKED (git-ignored) | SAFE_MOVE | Same as #2 — generated, unreferenced cache metadata. |
| 4 | `.pytest_cache/README.md` | `reports/audit-quarantine-20261127/.pytest_cache/README.md` | 302 | `73fd6fccdd802c419a6b2d983d6c3173b7da97558ac4b589edec2dfe443db9ad` | UNTRACKED (git-ignored) | SAFE_MOVE | Same as #2 — generated, unreferenced cache metadata. |
| 5 | `.pytest_cache/v/cache/lastfailed` | `reports/audit-quarantine-20261127/.pytest_cache/v/cache/lastfailed` | 588 | `625da96930af31ca4858b20d1034c2918da041bbedbae73ee5ed13e9fb9efd1a` | UNTRACKED (git-ignored) | SAFE_MOVE | Same as #2 — generated test-result cache; no gate or test reads it. |
| 6 | `.pytest_cache/v/cache/nodeids` | `reports/audit-quarantine-20261127/.pytest_cache/v/cache/nodeids` | 41,931 | `6d079cec8e9e5d24f8e8cb1024559b4f60add3479e59c03cce02bc0d7f998f96` | UNTRACKED (git-ignored) | SAFE_MOVE | Same as #2 — generated test-node cache; no gate or test reads it. |
| | **Total** | | **43,049** | | | | |

## Restore

Byte-for-byte restore is a plain reverse move. From `C:/Users/Administrator/.hermes/cyber`:

```bash
mv reports/audit-quarantine-20261127/nul ./nul
mv reports/audit-quarantine-20261127/.pytest_cache ./.pytest_cache
```

Then verify with `sha256sum` against the table above. No file content was rewritten, so the reverse move restores both bytes and paths exactly.

## Deliberately NOT moved (scope / classification decisions)

- `CYBER-OS-WORKFLOW.html`, `.png`, `.svg` — classified SAFE_MOVE by the audit tree but **outside the assigned SCOPE source allowlist** (`scratch/`, `.pytest_cache/`, `backups-20261104/`, root `nul`, phase stubs). Left untouched; 306,099 bytes of SAFE_MOVE material remain in place for the parent to assign if intended.
- 27 `__pycache__` dirs — classified SAFE_MOVE, but most live inside `wks/`, `orch/`, `eval/`, `tools/`, `skills/`, `knowledge/`, `CONTROL/`, which the task forbids touching; sizes were never measured. Not moved.
- All `scratch/`, `backups-20261104/` and phase6/phase7 stub items — within the SCOPE allowlist but classified INVESTIGATE or KEEP, never SAFE_MOVE. Not moved.
- `db/`, backups archives, `wks/`, `orch/`, `eval/`, `tools/`, `skills/`, `knowledge/`, `CONTROL/` — explicitly forbidden. Not touched.
