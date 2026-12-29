# AGENTS.md — Cyber-V3 Agent Conventions

**Project**: WKS (Web & API Knowledge System) — Bug Bounty Hunting & Pentesting Knowledge Base
**Root**: `C:/Users/Administrator/.hermes/cyber-v3`
**Canonical DB**: `db/v3_wks.db` (top-level; SQLite + FTS5). The nested `wks/db/v3_wks.db` is a stale dev copy — ignore it. `WKS_ROOT` must be exported or `wks.cli` silently reads the nested DB.

---

## Agent Types in This Project

| Agent | Entry Point | Purpose |
|-------|-------------|---------|
| **Hunt Agent** | `orch.hunt_cli` | Allowlist-enforced hunting: template, validate, recon, scope-check |
| **Ingest Agent** | `wks.ingest` | Process raw research → quality gate → canonical store |
| **SkillGen Agent** | `wks.skillgen` | Generate executable skills from validated knowledge |
| **Recon Agent** | WSL Kali tools | Subfinder, httpx, nuclei, ffuf, nmap orchestration |
| **Verification Agent** | `wks.verify_quotes` | Quote-level source verification before promotion |

---

## Fork / Subagent Rules

### When to Fork (subagent_type: "fork")
- **Research tasks**: "Find all CVEs for IDOR class", "Survey nuclei templates for SSRF"
- **Parallel scans**: Multiple target enumeration, parallel nuclei runs
- **Exploration**: "Where is X defined?", "Which files reference Y?"
- **One-off analysis**: Schema audit, quality metric review, gap analysis

### When NOT to Fork
- **DB writes**: Ingest, skillgen, reconcile — single-writer invariant
- **Sequential pipeline steps**: Each step depends on prior output
- **Interactive tasks**: Require human approval mid-flight

### Fork Prompt Template
```python
Agent({
  subagent_type: "fork",
  name: "bug-class-research-idor",
  description: "Research IDOR bug class coverage",
  prompt: """
  Context: WKS_ROOT=C:/Users/Administrator/.hermes/cyber-v3
  Task: Audit coverage for class 'idor' (Insecure Direct Object Reference)
  - Query db/v3_wks.db for all items with class_id='idor'
  - Check quality scores, validation_state, evidence count
  - Identify gaps: missing techniques, weak corroboration, stale sources
  - Output: JSON with {class_id, item_count, avg_quality, gaps[]}
  """
})
```

---

## Bug Bounty / Pentesting Agent Patterns

### Recon Agent (WSL Kali)
```bash
# Subdomain enumeration
wsl -d kali-linux subfinder -d target.com -o /mnt/e/bugbounty/target/recon/subdomains.txt

# HTTP probing
wsl -d kali-linux httpx -l subdomains.txt -silent -o live.txt

# Nuclei scanning (use project templates)
wsl -d kali-linux nuclei -l live.txt -t /mnt/e/bugbounty/_templates/ -o nuclei_results.json
```

### Exploit Development Agent
- **Input**: Validated chain from `chain` table + `chain_step` with `action`/`why`
- **Output**: PoC script under `E:/bugbounty/<slug>/poc/`
- **Verification**: Must produce reproducible evidence (quote + locator)

### Reporting Agent
- **Input**: Verified findings from `item` + `quality` tables (`quality.validation_state='high_confidence'`)
- **Output**: Markdown report with CVSS, reproduction steps, impact, remediation
- **Template**: `tools/catalog_web.py` / `catalog_network.py` skill structure

---

## WKS-Specific Conventions

### Path Resolution
```python
# ALWAYS use WKS_ROOT env var, never hardcode.
# The wks package resolves root() from WKS_ROOT, else its own parent dir (wks/),
# so WITHOUT WKS_ROOT it reads the stale nested wks/db/v3_wks.db.
import os
WKS_ROOT = os.environ.get("WKS_ROOT", "C:/Users/Administrator/.hermes/cyber-v3")
DB_PATH = os.path.join(WKS_ROOT, "db", "v3_wks.db")
```

### Quality Gate (10 Dimensions)
Every item passes through `wks/wks/quality.py` gate:
1. `source_credibility` — Authority tier of citing sources
2. `technical_specificity` — Concrete vs generic claims
3. `evidence_strength` — Quote quality, locator precision
4. `reproducibility` — Test steps that cannot fail prove nothing
5. `corroboration` — Independent hosts confirming same claim
6. `practical_usefulness` — Hunting value 1..5
7. `recency` — Source freshness
8. `internal_consistency` — No self-contradiction
9. `real_world_demo` — PoC or in-the-wild evidence
10. `limitations_documented` — Known bypasses, edge cases

**Thresholds** (`config.STATE_THRESHOLDS`): `high_confidence >= 0.72`, `supported >= 0.55`, `under_review >= 0.30`. States: `discovered`, `under_review`, `supported`, `high_confidence`, `rejected`.

### Routing Invariants (`wks/wks/routing.py`)
- **All intake**: `preliminary_route()` → `UNROUTED` if ambiguous (never guess)
- **Post-validation**: `finalize_route()` → `WEB` or `NETWORK` domain
- **Projections**: Generated under `skills/<domain>/<class>/` (`DOMAINS_DIRNAME = "skills"`) — disposable, regenerate via `skillgen.py`

### Source Access States (from `orch/provenance.py`)
| State | Meaning | Retry? |
|-------|---------|--------|
| `ACTIVE` | Fetched, prose returned, quotes verifiable | No |
| `RATE_LIMITED` | 429 after retry budget | Backoff + retry next cycle |
| `BLOCKED` | 401/403/451 | Human help required |
| `PAYWALLED` | Subscription required | Human help required |
| `BROWSER_REQUIRED` | Client-rendered shell, no prose | Browser automation needed |
| `STALE` | Was ACTIVE, now unreachable/changed | Re-verify next cycle |
| `UNVERIFIED` | Never successfully fetched (default) | Normal fetch |

---

## Agent Communication Protocol

### Handoff Format (to another session/agent)
```json
{
  "task_key": "recon-target-example",
  "objective": "Full recon for example.com bug bounty",
  "class_id": "recon",
  "priority": 2,
  "expected_artifact": "E:/bugbounty/example/recon/live.txt + nuclei_results.json",
  "evidence_req": "httpx output, nuclei findings with CVE refs",
  "depends_on": []
}
```

### Result Format (on completion)
```json
{
  "task_key": "recon-target-example",
  "status": "done",
  "result": "Found 47 live hosts, 12 nuclei findings (3 critical: CVE-2024-XXXX, CVE-2024-YYYY, IDOR chain)",
  "follow_up": "Exploit dev for IDOR chain (class: idor, task_key: exploit-idor-example)",
  "artifact_path": "E:/bugbounty/example/recon/"
}
```

---

## Common Commands (Run from WKS_ROOT)

**Export these first** — the `wks` package lives at `wks/wks/`, so `PYTHONPATH` must point at the `wks/` dir, and `WKS_ROOT` must point at the project root or commands read the stale nested DB:

```bash
export WKS_ROOT="C:/Users/Administrator/.hermes/cyber-v3"
export PYTHONPATH="C:/Users/Administrator/.hermes/cyber-v3/wks"

# Self-test (110 assertions on quality gate)
python -m wks.cli selftest

# Verify all seed URLs live, every class >= 2 hosts
python -m wks.cli verify-seeds

# Show weakest classes first (gap analysis)
python -m wks.cli gaps

# 28 quality metrics dashboard
python -m wks.cli metrics

# 8 retrieval relevance probes
python -m wks.cli probe

# Last run summary
python -m wks.cli report

# Register taxonomy (WEB + NETWORK, 70 classes)
python -m wks.cli seed

# Search knowledge base
python -m wks.cli search "coupon redemption"

# Show class detail
python -m wks.cli show idor

# Ingest research (quote verification + quality gate)
python -m wks.ingest knowledge/incoming/idor.json

# Verify quotes in file before ingest
python -m wks.verify_quotes --file knowledge/incoming/idor.json

# Reconcile projections (apply changes)
python -m wks.reconcile --apply

# Allowlist-enforced hunting CLI (requires PYTHONPATH above)
python -m orch.hunt_cli recon --help
python -m orch.hunt_cli check --host example.com
```

---

## Credentials & Targets

- **Targets**: `E:/bugbounty/<slug>/` (Kali: `/mnt/e/bugbounty/<slug>/`)
- **Shared creds**: `E:/bugbounty/_shared/creds.txt` — read file, don't ask
- **Templates**: `E:/bugbounty/_templates/` (nuclei, ffuf wordlists)

---

## Anti-Patterns to Avoid

| Anti-Pattern | Correct Approach |
|--------------|------------------|
| Hand-edit `skills/**/*.md` | Regenerate via `skillgen.py` / taxonomy tooling |
| Promote ungated agent output | All intake → `knowledge/incoming/pending/` → `wks.ingest` |
| Guess destination class | `preliminary_route()` → `UNROUTED` if ambiguous |
| Use `pip` for Python deps | `python3` = 3.14, `pip` = 3.11 mismatch — use `uv` or `python3 -m pip` |
| Name module `http.py` | Shadows stdlib — use `transport.py` |
| MSYS path `/c/Users/...` | Use `C:/Users/...` for native tools |

---

## Memory & Context

- **Project memory**: Stored in `db/v3_wks.db` (canonical), not chat history
- **Task backlog**: `task` table — project state lives here
- **Conflicts**: `conflict` table — surfaced, never silently resolved
- **Runs**: `run` table — every autonomous cycle auditable

---

*Generated for cyber-v3 WKS project. Update when agent patterns evolve.*