# Phase 3C.1 Markdown Extraction Specification

**Version:** 1.0
**Date:** 2026-12-02
**Status:** DRAFT — Design Specification
**Scope:** V2 SQLite (`item.body`, `item.disproof`) → V3 Authored Markdown Knowledge Documents

---

## Executive Summary

This specification defines the controlled extraction pipeline to transform V2 Knowledge content stored in SQLite columns (`item.body`, `item.disproof`) into authored Markdown documents under the canonical V3 knowledge architecture.

**Core Problem:** V2 stores Knowledge content entirely in SQLite (2,921 items, body 357–1,592 chars, disproof 131–665 chars). No authored Markdown directory exists. The previous migration engine's Operation 1B scanned a non-existent filesystem directory and processed 0 records.

**Solution:** Implement a SQLite-to-Markdown extraction pipeline that creates one authored Markdown document per meaningful Knowledge unit, preserving original content without semantic rewriting.

---

## 1. Source Data Model (V2 SQLite)

### 1.1 Primary Content Columns
| Column | Type | Count | Char Range | Description |
|--------|------|-------|------------|-------------|
| `item.body` | TEXT | 2,921 | 357–1,592 | Primary authored content (elaboration, methodology, technique detail) |
| `item.disproof` | TEXT | 2,921 | 131–665 | Falsification criteria (what would disprove the claim) |

### 1.2 Identity & Classification Metadata
| Column | Type | Description |
|--------|------|-------------|
| `item.id` | INTEGER | Primary key (V2 internal) |
| `item.item_key` | TEXT | Natural key: `<class>.<slug>` (e.g., `xss.prereq.reflected_detection`) |
| `item.class_id` | TEXT | FK → `bug_class.id` (e.g., `xss`, `sqli`, `idor`) |
| `item.claim` | TEXT | Single falsifiable assertion |
| `item.kind` | TEXT | Content kind (28 V2 values, 11 map to V3) |
| `item.surface` | TEXT | Attack surface (rest, graphql, ws, oauth, jwt, session, sso, mobile, web, infra) |
| `item.severity_hint` | TEXT | critical, high, medium, low, info |
| `item.hunting_value` | INTEGER | 1–5 practical utility |
| `item.status` | TEXT | active, superseded |
| `item.created_at` | TEXT | ISO timestamp |
| `item.updated_at` | TEXT | ISO timestamp |
| `item.dedup_of` | INTEGER | FK → item.id (deduplication target) |
| `item.canonical_id` | INTEGER | FK → item.id (canonical representation) |
| `item.origin` | TEXT | Provenance tag (e.g., `web_improve_2026-11-04`, `audit_wave_2026-11-04`) |
| `item.version` | TEXT | Content version |

### 1.3 Relationships
- `item_source` (6,476 links): item ↔ source with `quote` and `locator`
- `source` (1,385): URL, host, title, publisher, source_type, authority, access_state
- `quality` (2,921): 10 dimension scores + validation_state
- `evidence`: Linked findings with sha256 content hashes

---

## 2. Target Architecture (V3 Knowledge)

### 2.1 Document Identity
**Algorithm:** `document_id = f"{class_id}/{kind}/{item_key}"`
- Example: `xss/prerequisite/xss.prereq.reflected_detection.md`
- Deterministic, collision-resistant, human-readable

### 2.2 Path Structure
```
<v3_knowledge_root>/
├── <class_id>/
│   ├── <kind>/
│   │   ├── <item_key>.md          # Active items
│   │   └── ...
│   └── _archive/
│       ├── <kind>/
│       │   └── <item_key>.md      # Superseded/rejected/outdated
│       └── _quarantine/
│           └── <item_key>.md      # Unmapped enums, failed validation
└── _index/
    ├── class_index.yaml           # Auto-generated class registry
    └── kind_index.yaml            # Auto-generated kind registry
```

### 2.3 Document Types
| Type | Criteria | Path Prefix |
|------|----------|-------------|
| **Active** | status=active, all enums mapped | `<class>/<kind>/` |
| **Archived** | status=superseded/rejected/outdated | `<class>/_archive/<kind>/` |
| **Quarantined** | Any enum UNMAPPED, quality gate fail | `<class>/_quarantine/` |

---

## 3. Frontmatter Schema (YAML)

### 3.1 Required Fields (Descriptive Only)
```yaml
# Identity (preserved from V2)
item_key: "xss.prereq.reflected_detection"
class_id: "xss"
kind: "prerequisite"          # Mapped V3 enum
status: "active"              # Mapped V3 enum

# Content hashing (immutability)
content_hash: "sha256:..."    # SHA256 of body + disproof concatenated
body_hash: "sha256:..."       # SHA256 of body only
disproof_hash: "sha256:..."   # SHA256 of disproof only

# Versioning
version: "v1.0.0"
v2_version: "..."             # Original V2 item.version if present
created_at: "2026-01-15T10:30:00Z"    # From V2 item.created_at
updated_at: "2026-11-04T14:22:00Z"    # From V2 item.updated_at
migrated_at: "2026-12-02T08:00:00Z"   # Migration timestamp

# Source attribution (from item_source + source)
sources:
  - url: "https://example.com/writeup"
    source_type: "writeup"           # Mapped V3 enum
    authority: 2                     # 1=normative..5=unverified
    quote: "Relevant excerpt..."
    locator: "section 3.2"

# Quality (read-only projection from quality table)
quality_score: 0.87                 # Weighted mean from quality.score
quality_dims:
  source_credibility: 0.9
  technical_specificity: 0.85
  evidence_strength: 0.8
  reproducibility: 0.75
  corroboration: 0.9
  practical_usefulness: 0.85
  recency: 0.7
  internal_consistency: 0.9
  real_world_demo: 0.8
  limitations_documented: 0.8

# Provenance (audit trail)
provenance:
  v2_item_id: 79
  v2_item_key: "xss.prereq.reflected_detection"
  v2_kind: "prerequisite"           # Original V2 value
  v2_status: "active"               # Original V2 value
  v2_origin: "web_improve_2026-11-04"
  migration_operation_id: "phase3c1_pilot_001"
  enum_mappings_applied:
    kind: "prerequisite -> prerequisite (HIGH, AUTO)"
    status: "active -> active (HIGH, AUTO)"

# Retrieval eligibility
retrieval_eligible: true
quarantine_reasons: []
```

### 3.2 Forbidden Fields
- No `title` (use `claim` as title)
- No `tags` (use `class_id` + `kind` + `surface`)
- No `summary` (body IS the content)
- No rewritten/derived content

---

## 4. Content Template

### 4.1 Structure
```markdown
---
# Frontmatter (as above)
---

# {{ claim }}

{{ body }}

---

## Falsification Criteria

{{ disproof }}

---

## Sources

{% for source in sources %}
- [{{ source.source_type }}] {{ source.url }} (authority: {{ source.authority }})
  > {{ source.quote }}
{% endfor %}

---

## Quality Metrics

| Dimension | Score |
|-----------|-------|
| Source Credibility | {{ quality_dims.source_credibility }} |
| Technical Specificity | {{ quality_dims.technical_specificity }} |
| Evidence Strength | {{ quality_dims.evidence_strength }} |
| Reproducibility | {{ quality_dims.reproducibility }} |
| Corroboration | {{ quality_dims.corroboration }} |
| Practical Usefulness | {{ quality_dims.practical_usefulness }} |
| Recency | {{ quality_dims.recency }} |
| Internal Consistency | {{ quality_dims.internal_consistency }} |
| Real World Demo | {{ quality_dims.real_world_demo }} |
| Limitations Documented | {{ quality_dims.limitations_documented }} |

**Overall Score:** {{ quality_score }}

---

## Provenance

- **V2 Item ID:** {{ provenance.v2_item_id }}
- **V2 Item Key:** {{ provenance.v2_item_key }}
- **Original Kind:** {{ provenance.v2_kind }}
- **Original Status:** {{ provenance.v2_status }}
- **Origin:** {{ provenance.v2_origin }}
- **Migration Operation:** {{ provenance.migration_operation_id }}
- **Enum Mappings:** {{ provenance.enum_mappings_applied | join(", ") }}
```

### 4.2 Special Cases

**Superseded Items:**
```markdown
---
status: "superseded"
retrieval_eligible: false
superseded_by: "xss.technique.reflected_modern"  # From dedup_of/canonical_id
---
> **ARCHIVED** — This item has been superseded by `xss.technique.reflected_modern`.
> See the active version for current guidance.

# {{ claim }}
...
```

**Quarantined Items:**

```markdown
---
status: "rejected"
kind: "technique"  # V3 CHECK constraint forces this; original kind in provenance
retrieval_eligible: false
quarantine_reasons:
  - "kind_unmapped: vulnerability"
  - "source_type_unmapped: reference"
---
> **QUARANTINED** — This item cannot be activated in retrieval due to:
> - Unmapped enum: kind=vulnerability
> - Unmapped enum: source_type=reference
>
> **Note:** V3 database CHECK constraint forces `kind='technique'` for all items. Original kind preserved in `provenance.v2_kind` frontmatter and `item.provenance` JSON. Database `kind` column will show `technique` for quarantined items.
>
> Original content preserved for audit. Resolve enum mappings to activate.

# {{ claim }}
...
```

---

## 5. Extraction Pipeline

### 5.1 Phase 1: Candidate Selection
```sql
-- Select items for extraction
SELECT i.*, q.score as quality_score, q.validation_state
FROM item i
LEFT JOIN quality q ON q.item_id = i.id
WHERE i.status IN ('active', 'superseded')
  AND LENGTH(i.body) > 100  -- Minimum content threshold
ORDER BY i.class_id, i.kind, i.item_key;
```

### 5.2 Phase 2: Enum Mapping Application
- Apply `source_type` mapping to all linked sources
- Apply `access_state` mapping to all linked sources
- Apply `kind` mapping to item
- Apply `status` mapping to item
- Collect quarantine reasons for UNMAPPED enums

### 5.3 Phase 3: Source Aggregation
```sql
-- For each item, aggregate sources with quotes
SELECT s.url, s.host, s.title, s.publisher, s.source_type, s.authority,
       s.access_state, i_s.quote, i_s.locator
FROM item_source i_s
JOIN source s ON s.id = i_s.source_id
WHERE i_s.item_id = ?
ORDER BY s.authority ASC, s.retrieved_at DESC;
```

### 5.4 Phase 4: Quality Projection
- Pull 10 dimension scores from `quality` table
- Compute weighted mean (existing `quality.score`)
- Map `validation_state` to provenance (not frontmatter enum)

### 5.5 Phase 5: Document Generation
- Render frontmatter + content template
- Compute content hashes (body+disproof, body, disproof)
- Write to deterministic path
- Register in `target_registry` (type: `markdown`)

### 5.6 Phase 6: Idempotency & Change Detection
- On re-run: compare `content_hash` with existing file
- If unchanged: skip (record `gate_results.collision = "skipped_same_content"`)
- If changed: version bump, archive previous, write new
- Track `updated_at` from V2 for change detection

---

## 6. Deduplication Handling

### 6.1 Canonical Items (`canonical_id`)
- If `item.canonical_id` points to another item → single document for canonical
- Non-canonical items → frontmatter `canonical_of: "<canonical_item_key>"`
- Document path uses canonical item's `item_key`

### 6.2 Deduplication Targets (`dedup_of`)
- If `item.dedup_of` points to another item → frontmatter `dedup_of: "<target_item_key>"`
- Document still generated (preserves original content)
- Retrieval uses canonical for active, dedup targets archived

---

## 7. Quarantine Logic

### 7.1 Quarantine Triggers
| Trigger | Field | Action |
|---------|-------|--------|
| Unmapped `kind` | item.kind | Quarantine item, preserve in `_quarantine/` |
| Unmapped `source_type` | source.source_type | Quarantine source links, mark item quarantine_reasons |
| Unmapped `access_state` | source.access_state | Quarantine source links, mark item quarantine_reasons |
| Quality gate FAILED | quality.dims_state | Quarantine item, mark quarantine_reasons |
| Status = rejected/outdated | item.status | Archive (not quarantine) |

### 7.2 Quarantine Document
- Written to `<class>/_quarantine/<kind>/<item_key>.md`
- Frontmatter `status: "quarantined"`, `retrieval_eligible: false`
- `quarantine_reasons` array documents all triggers
- Content preserved verbatim for audit

---

## 8. Idempotency Guarantees

### 8.1 Re-run Safety
1. **Content hash comparison:** `SHA256(body || disproof)` vs existing file
2. **V2 `updated_at` comparison:** If V2 `updated_at` ≤ file `migrated_at`, skip
3. **Registry check:** `target_registry` lookup by `item_key` + `kind`

### 8.2 Duplicate Prevention
- `INSERT OR IGNORE` into `target_registry` on `item_key` + `kind`
- File system: atomic write via `.tmp` → rename
- Database: transaction per item (rollback on failure)

---

## 9. Rollback Procedure

### 9.1 Full Rollback
```sql
-- Delete all markdown files for migration operation
DELETE FROM target_registry WHERE actor = 'migration_engine' 
  AND target_entity_type = 'markdown'
  AND created_at >= '{{ migration_start_time }}';

-- Remove generated files (by migration_operation_id in provenance)
```

### 9.2 Partial Rollback (Single Class)
- Filter by `class_id` in provenance
- Delete matching registry entries and files

---

## 10. Validation Gates

### 10.1 Pre-Extraction
- [ ] V2 database read-only verified
- [ ] All enum mappings resolved or explicitly UNMAPPED
- [ ] Target V3 knowledge directory writable

### 10.2 Post-Extraction (Per Document)
- [ ] Frontmatter validates against schema
- [ ] Content hash matches body+disproof
- [ ] All source links resolve to V3 source records
- [ ] Quality scores match V2 quality table
- [ ] Path follows `<class>/<kind>/<item_key>.md` convention

### 10.3 Post-Extraction (Aggregate)
- [ ] Document count = eligible V2 items (active + superseded)
- [ ] Quarantine count = items with UNMAPPED enums
- [ ] Archive count = superseded items
- [ ] No duplicate `item_key` + `kind` combinations
- [ ] All `target_registry` entries have corresponding files

---

## 11. Implementation Checklist

### 11.1 New Migration Module: `lib/migration/markdown_extraction.py`
- [ ] `extract_item_to_markdown(item_row, sources, quality, config)` → MarkdownMigrationRecord
- [ ] `compute_document_path(item_row, mapped_kind, status)` → Path
- [ ] `render_frontmatter(item_row, sources, quality, mappings)` → dict
- [ ] `render_content(item_row)` → str
- [ ] `run_markdown_extraction(config, v3_con)` → list[MarkdownMigrationRecord]

### 11.2 Integration with Engine
- [ ] Replace `run_markdown_migration` (filesystem scan) with `run_markdown_extraction` (SQLite query)
- [ ] Add `pilot_item_ids` filter to extraction query
- [ ] Enum mapping layer integration
- [ ] Quarantine manager integration

### 11.3 Configuration
- [ ] `config.paths.v3_knowledge_root` (target directory)
- [ ] `config.enable_markdown_extraction` (feature flag)
- [ ] `config.min_body_length` (default 100)

---

## 12. Test Cases

```python
def test_document_identity():
    item = {"class_id": "xss", "kind": "prerequisite", "item_key": "xss.prereq.reflected"}
    path = compute_document_path(item, "prerequisite", "active")
    assert path == Path("xss/prerequisite/xss.prereq.reflected.md")

def test_frontmatter_hashes():
    body = "Test body content"
    disproof = "Test disproof"
    fm = render_frontmatter(item, sources, quality, mappings)
    assert fm["content_hash"] == sha256_text(body + disproof)
    assert fm["body_hash"] == sha256_text(body)
    assert fm["disproof_hash"] == sha256_text(disproof)

def test_quarantine_unmapped_kind():
    item = {"kind": "vulnerability", "status": "active", ...}
    mappings = {"kind": {"v2_value": "vulnerability", "v3_value": None}}
    record = extract_item_to_markdown(item, [], quality, mappings)
    assert record.eligibility_status == "quarantined"
    assert "kind_unmapped" in record.quarantine_reasons

def test_quarantined_kind_forced_to_technique():
    """V3 CHECK constraint forces kind='technique' for quarantined items; original in provenance."""
    item = {"kind": "vulnerability", "status": "active", ...}
    mappings = {"kind": {"v2_value": "vulnerability", "v3_value": None}}
    record = extract_item_to_markdown(item, [], quality, mappings)
    # Frontmatter preserves original kind
    assert record.frontmatter["provenance"]["v2_kind"] == "vulnerability"
    # But DB kind is forced to technique
    assert record.frontmatter["kind"] == "technique"
    assert record.frontmatter["status"] == "rejected"

def test_idempotency():
    # First run
    record1 = run_markdown_extraction(config, v3_con)
    # Second run (no V2 changes)
    record2 = run_markdown_extraction(config, v3_con)
    assert len(record1) == len(record2)
    assert all(r1.content_hash == r2.content_hash for r1, r2 in zip(record1, record2))
    assert all(r1.gate_results.get("collision") == "skipped_same_content" for r2 in record2)
```

---

## 13. Open Questions

1. **Minimum body length threshold:** Current 100 chars? Adjust based on synthetic test?
2. **Surface field in path?** Currently not used. Should path be `<class>/<surface>/<kind>/`?
3. **Origin-based subdirectories?** Items with `origin=web_improve_2026-11-04` vs `audit_wave`?
4. **Large disproof handling:** Some disproofs are 600+ chars. Keep inline or separate section?
5. **Cross-reference links:** Should `see also` links to related items be auto-generated?

---

**End of Specification**

*This design must be implemented and validated against synthetic test data before production migration consideration.*