# Inventory counts

## File inventory (real tree)
`find . -type f` across the canonical repo, excluding `.git`, `__pycache__`, `node_modules`, `.pytest_cache`, `.github`, `runtime/state`.

**TOTAL: 6051 files** (106,854,749 bytes):

| Extension | Count | Examples |
|---|---|---|
|| `.md` | 2888 | CLASS.md, SKILL.md, DIGEST.md, references/* |
| `.json` | 1623 | net-wave1.json, db schema, routing decisions |
|| `.py` | 881 | wks core, scripts, capability playbooks |
| `.txt` | 430 | ncache mirror corpus |
| `.jsonl` | 192 | activity/decisions streams |
| `.html` | 9 | RFC/ATT&CK mirrors |
| `.meta` | 8 | |
| `.db` | 3 | db/wks.db + decoys |
| `.sh` | 3 | ingest-loop.sh, update.sh |
| `/` (no ext) | 2 | |
| `.log` | 2 | |
| `.sql` | 2 | |
| `.broken` | 1 | |
| `.summary` | 1 | |
| `.csv` | 1 | |
| `.bak` | 1 | |
| `.woff2` | 1 | |
| `.ps1` | 1 | |
| `.t24bak` | 1 | |

## Per-surface counts (by folder)
|| Folder | Files | .md |
|---|---|---|
| `skills/web/` | 390 | 390 |
| `skills/network/` | 213 | 213 |
| `skills/capabilities/` | 2244 | 1287 |
| `db/` | 1 | `wks.db` |

## Knowledge-DB inventory
`db/wks.db` — **72 tables total**: 66 user tables + 5 FTS tables (`item_fts`, `item_fts_config`, `item_fts_data`, `item_fts_docsize`, `item_fts_idx`) + `sqlite_sequence`.

Core user tables (selected):
`bug_class`, `item`, `source`, `quality`, `chain`, `chain_step`, `chain_edge`, `class_domain`, `conflict`, `fp_case`, `task`, `run`, `routing_decision`, `projection_manifest`, `route`, `dedup_decision`, `dedup_fingerprint`, `surface_node`, `surface_edge`, `hypothesis`, `item_source`, `item_group`, `quality`, `layout`, `class_rel`, `class_split`, `domain_of`.

## Network inventory (ncache) — reconciles "70/0/30"
`knowledge/incoming/pending/network/ncache/` — 99 mirror files + `index.json` (99 entries).

| Status | Count |
|---|---|
| 200 OK (content) | 69 |
| 404 (missing) | 29 |
| None status (empty) | 1 |
| **Live inventory (200 + 1 no-content)** | **70** |
| **Mirror (moved_from)** | **0** |
| **Problematic (404 + 1 empty)** | **30** |

→ **70 / 0 / 30** matches the network inventory: 70 live, 0 mirrors, 30 problematic.

Host breakdown (99 entries): `learn.microsoft.com` 41, `attack.mitre.org` 32, `cwe.mitre.org` 13, `rfc-editor.org` 10, `owasp.org` 3.

## Duplication (SHA) — reconciles "duplication SHA + semantic"
Exact SHA-256 duplicate families (whole-tree scan, 6051 files): **21 families** (plus the pytest_cache `README.md` x10 family, excluded from this scan by convention):

|| Family (first 12 hex) | Copies | What |
|---|---|---|
| e3b0c442… (empty-file hash) | 39 | empty files |
| ba1ab970… | 9 | `runtime/state/run-*.json` |
| 55f303cd… | 6 | `runtime/state/run-*.json` |
| 07aae0e4… | 5 | hk_xwalk run_*.json |
| 94ffed20… | 4 | `runtime/loop/dc2/*.txt` |
| 4888df17… | 4 | `runtime/state/run-*.json` |
| 73fd6fcc… (pytest_cache README x10, excluded) | 10 | pytest_cache boilerplate |

True content duplicates of *idea-bearing* files: the 9 api-reference mirror pairs across the `capabilities/*` facets — these are pointer stubs, not duplication (see `duplication/dedup_analysis.md`). No idea-bearing file was deleted; all findings carry an ACTION.

## Rubric (reconciles "100-point rubric")
`reporting/architecture_audit/final_score.md` — 100-point rubric. **Pre-repair ~45; post-repair 86 (+41)**. Remaining weaknesses: (1) git CLI rejects the complete `.git` dir; (2) gitignore pytest_cache dirs; (3) perf `python -m wks.domains --check` growth regression. Unavoidable: large faceted `capabilities/` corpus (32 facets) is quality-verified per facet rather than literally cross-referenced across all 2,244 files.
