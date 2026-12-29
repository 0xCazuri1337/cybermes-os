# Phase 3A — Skills & Capabilities Architecture

## CyberMes V3

**Date**: 2026-12-01
**Phase**: 3A Architecture & Migration Readiness Assessment

---

## 1. Responsibility Definitions

| Component | Responsibility | V2 State | V3 State |
|-----------|---------------|----------|----------|
| **Knowledge** | What the system knows | 2,921 items in SQLite + 2,003 Markdown files | Empty (not populated) |
| **Skill** | How the system reasons and operates within a domain | 1,572 skill files across capabilities/web/network | Empty (not populated) |
| **Capability** | An executable operation or workflow | 25+ capability domains with references/tests | Empty (not implemented) |
| **Campaign** | An authorized, coordinated Hunting engagement | No campaign runtime exists | Not implemented |

---

## 2. File Structure

### 2.1 Skill File Structure

```
skills/
├── <domain>/
│   ├── SKILL.md           # Skill definition (Markdown + frontmatter)
│   ├── references/        # Supporting reference docs
│   └── tests/             # Skill-specific tests
```

### 2.2 Capability File Structure

```
capabilities/
├── <domain>/
│   ├── CAPABILITY.md      # Capability definition
│   ├── impl.py            # Implementation (if executable)
│   ├── references/        # Supporting docs
│   └── tests/             # Capability tests
```

### 2.3 Campaign File Structure

```
campaigns/
├── <engagement>/
│   ├── engagement.json    # Scope, authorization, targets
│   ├── hunter_brief.md    # Hunting objectives
│   ├── state.json         # Runtime state
│   └── evidence/          # Collected evidence
```

---

## 3. Metadata Contracts

### 3.1 Skill Metadata (Frontmatter)

```yaml
title: string
domain: string (web|network|identity|business-logic)
knowledge_refs: string[]   # class_ids referenced
capability_refs: string[]  # capabilities used
version: string            # Semantic version (SQLite-owned, frontmatter is descriptor)
```

### 3.2 Capability Metadata

```yaml
title: string
domain: string
input_schema: object       # JSON Schema for inputs
output_schema: object      # JSON Schema for outputs
knowledge_deps: string[]   # Required knowledge articles
authorization_required: boolean
scope_enforcement: boolean
```

### 3.3 Campaign Metadata

```yaml
title: string
scope: object              # Authorized targets, domains
authorization: string      # Authorization reference
skills: string[]           # Skills loaded
capabilities: string[]     # Capabilities available
state: enum                # planning|active|paused|completed|aborted
```

---

## 4. Knowledge References

- Skills reference knowledge by `class_id` (e.g., `idor`, `xss`)
- Capabilities reference knowledge by `target_registry_id`
- Campaigns reference skills and capabilities by name
- References are **read-only** (knowledge not modified by skill/capability)

---

## 5. Capability Dependencies

- Capabilities declare `knowledge_deps` (required knowledge articles)
- Capabilities declare `capability_deps` (other capabilities needed)
- Circular dependencies are **rejected** at load time
- Missing dependencies cause **load failure** (not silent degradation)

---

## 6. Skill Loading and Routing

### 6.1 Loading Order

1. Parse SKILL.md frontmatter
2. Validate metadata against schema
3. Resolve knowledge_refs → verify existence in SQLite
4. Resolve capability_refs → verify existence
5. Load skill into registry
6. Route based on domain + task type

### 6.2 Routing Rules

- Skills are routed by domain (web, network, identity, etc.)
- Ambiguous routing → UNROUTED (never guess)
- Skill loading failure → skill not available (not partial load)

---

## 7. Execution Contracts

### 7.1 Capability Execution

- Input validated against `input_schema`
- Output validated against `output_schema`
- Authorization checked before execution
- Scope enforced (target must be in authorized scope)
- Evidence collected during execution
- State transitions tracked

### 7.2 Failure Handling

- Invalid input → rejection (no partial execution)
- Authorization failure → rejection + audit log
- Scope violation → rejection + audit log
- Runtime error → failure + audit log + recovery attempt

---

## 8. Authorization and Scope Enforcement

- Every capability execution requires authorization
- Scope is defined per-campaign (engagement.json)
- Out-of-scope targets → immediate rejection + ledger entry
- Authorization is fail-closed (no execution without explicit grant)

---

## 9. Test Requirements

### 9.1 Skill Tests

- Routing accuracy (correct skill for task type)
- Knowledge coverage (all refs resolve)
- Negative tests (invalid input rejected)
- No fabricated evidence

### 9.2 Capability Tests

- Input/output contract validation
- Authorization enforcement (out-of-scope rejected)
- Failure handling (graceful degradation)
- Recovery behavior (state restoration)

### 9.3 Campaign Tests

- Scope validation (out-of-scope rejected)
- State transitions (valid only)
- Evidence collection (sha256 verified)
- Session history (complete audit trail)
- Recovery (interrupted campaign resumable)

---

## 10. Versioning and Lifecycle

- Skills/capabilities versioned via content_snapshot
- Lifecycle: DRAFT → REVIEW → ACTIVE → DEPRECATED → ARCHIVED
- Activation requires quality gates + human approval (for first activation)
- Deprecation requires migration path to replacement
- Archive is read-only (never deleted)

---

## 11. Phase 3A Status

**NOT IMPLEMENTED** — This is an architecture definition only.

V3 has empty `skills/` and `capabilities/` directories. No skill loading, routing, or capability execution exists in V3. These components are deferred to Phase 3D (Hunting OS Construction).

---

*Cross-references: PHASE_3A_BASELINE_REPORT.md §2.3, PHASE_3_EXECUTION_ROADMAP.md §3D*