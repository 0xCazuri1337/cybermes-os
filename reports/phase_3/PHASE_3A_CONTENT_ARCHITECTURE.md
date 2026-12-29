# Phase 3A — Content Architecture

## CyberMes V3

**Date**: 2026-12-01
**Phase**: 3A Architecture & Migration Readiness Assessment

---

## 1. Content Ownership Boundaries

### 1.1 Ownership Rules

| Content Type | Authoritative Owner | Derived/Projection | Write Authority |
|-------------|-------------------|-------------------|-----------------|
| Markdown prose (claims, procedures, body) | **Markdown** | `item.claim`, `item.body` (derived cache) | Human; Autonomous (gated) |
| Structured lifecycle (status, version, timestamps) | **SQLite** | Markdown report | System; Autonomous (gated) |
| Version history | **SQLite** `content_snapshot` | JSON export | System |
| Quality (10 dims + score) | **SQLite** `quality` | JSON/Markdown report | System; Autonomous (gated) |
| Evidence + sha256 | **SQLite** `evidence` | JSON validated | System; Autonomous (gated) |
| Source + access_state | **SQLite** `source` | JSON | System |
| Citation provenance | **SQLite** `evidence` + `audit_log` | JSON/Markdown | System |
| Contradictions | **SQLite** `conflict` | JSON/Markdown | System; NOT auto-resolved |
| Promotion authority | **SQLite** `promotion_request` + `promotion_requirement` | JSON | System (gated); Human escalation |
| Audit history | **SQLite** `audit_log` (hash-linked) | export | System (append-only) |
| Target identity | **SQLite** `target_registry` | JSON | System (gated) |
| Registry ownership | **SQLite** `markdown_registry` | JSON | System; Autonomous (gated) |

### 1.2 Binding Rules

1. **Markdown = knowledge content** (authoritative for prose)
2. **SQLite = authoritative** for all structured lifecycle/version/quality/audit/evidence/registry/target identity
3. **Generated JSON = validated projection only** (never authoritative)
4. `item.claim` and `item.body` are **derived** from Markdown; Markdown prose wins on divergence
5. **YAML = descriptive metadata only** (never status/version/confidence/quality)
6. **JSON = validated structured representation** (not competing source of truth)

---

## 2. Independent Markdown File Criteria

### 2.1 Deserves Independent File

Content should be a standalone Markdown file when:
- It represents a **canonical knowledge article** (bug class, technique, procedure)
- It has **independent provenance** (distinct sources, evidence)
- It is **referenced by multiple other items** (high fan-in)
- It requires **independent versioning** (frequent updates)
- It is a **methodology or procedure** (reusable across contexts)
- It is a **skill definition** (reasoning pattern for a domain)
- It is a **capability definition** (executable workflow)
- Content size exceeds **~2000 words** (too large for inline)

### 2.2 Belongs Inside Existing Article

Content should be embedded when:
- It is a **sub-section** of a larger topic
- It has **no independent provenance** (derives from parent)
- It is **short** (<500 words) and contextual
- It is a **note or annotation** on existing content
- It is **transient** (will be superseded soon)
- It is a **variant** of an existing technique

### 2.3 File Boundaries and Granularity

- **One concept per file**: Each Markdown file covers one coherent topic
- **Maximum file size**: ~5000 words (split larger topics into sub-articles)
- **Minimum file size**: ~200 words (smaller content should be embedded)
- **Naming**: `kebab-case.md` matching the concept (e.g., `idor-object-level-auth.md`)
- **Location**: Category-based directory (e.g., `knowledge/web/idor/`)

---

## 3. Frontmatter/YAML Responsibilities

### 3.1 Allowed Keys (Descriptors Only)

```yaml
title: string          # Human-readable title
tags: string[]         # Searchable tags
canonical_source: string # Pointer to authoritative Markdown path
class_id: string       # Cross-reference to bug_class table
notes: string          # Free text annotations
```

### 3.2 Forbidden Keys (SQLite-Owned)

These keys are **silently ignored** if present (SQLite wins):
- `status`, `version`, `confidence`, `quality`, `approval_status`

### 3.3 YAML Rules

1. YAML carries **descriptors only** — no lifecycle data
2. A frontmatter key duplicating a SQLite-owned field is ignored, not an error
3. Missing frontmatter is allowed (defaults to empty descriptors)
4. Frontmatter must be valid YAML (no code execution, no custom tags)

---

## 4. JSON Record Responsibilities

### 4.1 JSON as Validated Projection

- JSON is a **validated structured representation** of SQLite + Markdown content
- JSON is **never authoritative** — regenerated from SQLite + Markdown only
- JSON carries `$schema` version reference
- `additionalProperties: false` at all levels
- `version` is nullable (matches DB)

### 4.2 JSON Entity Types

| Entity | Schema | Source |
|--------|--------|--------|
| `item` | item schema | SQLite item + Markdown content |
| `source` | source schema | SQLite source |
| `evidence` | evidence schema | SQLite evidence |
| `skill` | skill schema | SQLite + Markdown skill definition |
| `capability` | capability schema | SQLite + Markdown capability definition |
| `markdown` | markdown schema | SQLite markdown_registry + file content |

---

## 5. SQLite Persistence Responsibilities

### 5.1 SQLite Owns

- **Structured lifecycle**: item.status, item.version, timestamps
- **Version history**: content_snapshot (immutable, hash-addressed)
- **Quality**: 10 dimensions + score + gate evaluations
- **Evidence**: hashes, provenance, source independence
- **Sources**: URLs, hosts, publishers, authority, access_state
- **Contradictions**: conflict records (not auto-resolved)
- **Promotion**: promotion_request, promotion_requirement
- **Audit**: hash-linked audit_log (append-only)
- **Target identity**: target_registry (stable references)
- **Registry**: markdown_registry (ownership tracking)

### 5.2 SQLite Does NOT Own

- Knowledge prose (Markdown owns)
- Skill reasoning patterns (Markdown owns)
- Capability execution logic (Code owns)
- Human-readable reports (Generated from SQLite + Markdown)

---

## 6. Relationships: Knowledge → Skills → Capabilities → Campaigns

```
Knowledge (what we know)
    ↓ references
Skill (how we reason about it)
    ↓ uses
Capability (what we can execute)
    ↓ coordinated by
Campaign (authorized hunting engagement)
```

### 6.1 Knowledge → Skill

- Skills reference knowledge articles by `class_id` and `target_registry_id`
- A skill may reference multiple knowledge articles
- Knowledge articles are not aware of which skills reference them

### 6.2 Skill → Capability

- Capabilities implement executable operations for a skill's domain
- A capability may be used by multiple skills
- Capabilities declare their knowledge dependencies

### 6.3 Capability → Campaign

- Campaigns orchestrate capabilities within authorized scope
- A campaign uses multiple capabilities in sequence
- Campaigns enforce scope authorization and evidence collection

---

## 7. Naming Conventions

### 7.1 File Naming

- **Knowledge articles**: `kebab-case.md` (e.g., `idor-object-level-auth.md`)
- **Skills**: `skill-<domain>.md` (e.g., `skill-web-recon.md`)
- **Capabilities**: `cap-<action>.md` (e.g., `cap-port-scan.md`)
- **Reports**: `PHASE_<N>_<TOPIC>.md` (uppercase)

### 7.2 Directory Taxonomy

```
knowledge/
├── web/                    # Web vulnerability classes
├── network/                # Network vulnerability classes
├── identity/               # Authentication/authorization
├── business-logic/         # Business logic flaws
└── methodology/            # Cross-cutting methodologies

skills/
├── web/                    # Web hunting skills
├── network/                # Network hunting skills
└── orchestration/          # Cross-domain orchestration

capabilities/
├── recon/                  # Reconnaissance capabilities
├── exploitation/           # Exploitation capabilities
└── reporting/              # Reporting capabilities
```

### 7.3 Duplicate Prevention

1. **Content hashing**: SHA256 of normalized Markdown body
2. **Registry tracking**: `markdown_registry` records all known files
3. **Canonical group**: `canonical_group` table tracks dedup decisions
4. **Provenance check**: Same source + same content = duplicate

---

## 8. Generated vs Authored Markdown

### 8.1 Authored Markdown

- Human-written or autonomous-gated content
- Lives in `markdown/canonical/`
- Has full provenance (sources, evidence)
- Versioned via content_snapshot
- Quality-gated before promotion

### 8.2 Generated Markdown

- Auto-generated from SQLite data (reports, digests, skills)
- Lives in `markdown/generated/`
- Regenerated on demand (not versioned)
- Never manually edited
- Marked with `generated: true` in frontmatter

### 8.3 Historical Markdown

- Superseded content preserved for audit
- Lives in `markdown/historical/`
- Read-only (never updated)
- Referenced by content_snapshot chain

### 8.4 Quarantined Markdown

- Content that failed quality gates or has unresolved conflicts
- Lives in `markdown/proposals/` (pending) or `markdown/historical/` (rejected)
- Not used in retrieval until resolved

---

*Cross-references: PHASE_2_CONTRACTS.md §1 (field-level ownership), PHASE_2_RUNTIME_DESIGN.md*