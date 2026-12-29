# Missing Skill Classes — Authoring Report

**Date:** 2026-12-04
**Scope:** 43 taxonomy classes that previously had `status='planned'` and no `SKILL.md`.
**Result:** 43 skills authored, registered and contract-validated; taxonomy now 70/70.

---

## 1. What Was Missing

The taxonomy defined 70 classes, but only 27 shipped a skill file. The 43 gaps were:

| Group | Count |
|---|---:|
| Web / API / identity / infra | 13 |
| Active Directory | 15 |
| Network / post-exploitation | 15 |
| **Total** | **43** |

## 2. Source Base

Per-skill references are recorded in `tools/catalog_common.py`, `tools/catalog_web.py`, `tools/catalog_network.py` and `tools/catalog_ad.py`. Hubs used:

- User-provided index in `knowledge/sources/` (Blogs, Playbooks, Repos, Write-ups, Frameworks and agents, PDFs, Notion Blogs).
- HackTricks, PayloadsAllTheThings, PenTest Book, Bug Bounty Hunter.
- OWASP WSTG and Cheat Sheet Series, PortSwigger Web Security Academy.
- MITRE ATT&CK for AD/network technique mapping.
- `can-i-take-over-xyz` for takeover fingerprints.

Every reference URL was fetched on 2026-12-04. Unreachable sources (`endoflife.date`) and any URL that returned 404 were replaced with a verified equivalent and are not cited.

## 3. Method

1. Catalog each class with purpose, triggers, inputs, tools, methodology, evidence, validation, failure conditions and references.
2. Validate the catalog: unique `class_id`, unique path, ≥4 methodology steps, ≥2 HTTPS references, no empty required fields.
3. Render deterministic Markdown with YAML frontmatter and the 12-section contract.
4. Write to `skills/web/<class>/`, `skills/offensive/ad/<class>/` or `skills/offensive/network/<class>/`.
5. Extend `_skill_path_for_class` with a deterministic directory fallback and make `normalize_skills.py` discover paths from `bug_class`.
6. Run `normalize_skills.py --apply` to normalize files and reconcile `bug_class.status` / `skill_path`.
7. Run the full test suite.

Commands:

```text
python tools/author_missing_skills.py            # validate / dry run
python tools/author_missing_skills.py --apply    # write 43 skills
python tools/normalize_skills.py --apply         # frontmatter + 12 sections + DB
python -m pytest tests/ -q
```

## 4. Verification

| Check | Result |
|---|---|
| Catalog entries | 43 (13 web + 15 AD + 15 network) |
| Duplicate class IDs / paths | 0 |
| Skills with frontmatter | 70/70 |
| Skills with all 12 sections | 70/70 |
| `bug_class` mature / planned | 70 / 0 |
| Unreferenced skills moved to `superseded/` | 0 |
| Test suite | 145 passed, 14 subtests passed |
| Skills backup | `skills_backup_20261204_024141` |

## 5. Tiering and Residual Risk

The 43 new skills are `tier: experimental`. Their methodology and references are research-backed, but they have not yet been exercised against a live authorised target. Promotion to `production` requires:

- A live-hunt run with captured evidence.
- Review of false-positive rejection criteria against real responses.
- Confirmation that tool commands match the current tool versions in the Kali image.

Until then, routing can resolve them, but the health score should treat them as coverage rather than proven maturity.
