# Orchestration.md — OMH (Operational Mission Handler) Architecture

**Project**: WKS (Web & API Knowledge System) — Bug Bounty Hunting & Pentesting
**Module**: `orch/` — Mission orchestration, provenance tracking, contract execution
**Entry Point**: `orch/omh_cli.py` (run with `PYTHONPATH=C:/Users/Administrator/.hermes/cyber-v3`)

---

## OMH Mission Contract Model

Every operation is a **mission contract** — structured, auditable, composable.

```python
# Mission Contract Schema (conceptual)
{
  "mission_id": "recon-target-example-20261204-001",
  "objective": "Full recon for example.com bug bounty program",
  "scope": {
    "domains": ["example.com", "*.example.com"],
    "exclusions": ["api.example.com/v2/admin"],
    "program_rules": "https://bugcrowd.com/example"
  },
  "phases": [
    {"name": "subdomain_enum", "tools": ["subfinder", "amass"], "outputs": ["subdomains.txt"]},
    {"name": "http_probe", "tools": ["httpx"], "inputs": ["subdomains.txt"], "outputs": ["live.txt"]},
    {"name": "vuln_scan", "tools": ["nuclei"], "inputs": ["live.txt"], "outputs": ["findings.json"]},
    {"name": "triage", "tools": ["wks.cli"], "inputs": ["findings.json"], "outputs": ["tasks.json"]}
  ],
  "success_criteria": {
    "min_subdomains": 10,
    "min_live_hosts": 5,
    "critical_findings": 0  # alert if > 0
  },
  "artifacts_dir": "E:/bugbounty/example/recon/",
  "credentials_ref": "E:/bugbounty/_shared/creds.txt",
  "created_at": "2026-12-04T10:00:00Z"
}
```

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                        OMH CLI (omh_cli.py)                     │
│  • Parses mission contracts (YAML/JSON)                         │
│  • Executes phases sequentially with dependency resolution      │
│  • Emits structured events for audit trail                      │
└─────────────────────────────┬───────────────────────────────────┘
                              │
        ┌─────────────────────┼─────────────────────┐
        ▼                     ▼                     ▼
┌───────────────┐     ┌───────────────┐     ┌───────────────┐
│  Recon Phase  │     │  Exploit Phase │     │  Report Phase │
│  (WSL Kali)   │     │  (PoC Gen)    │     │  (Markdown)   │
│               │     │               │     │               │
│ • subfinder   │     │ • Chain lookup│     │ • wks.cli     │
│ • httpx       │     │ • Template    │     │   search      │
│ • nuclei      │     │   rendering   │     │ • Template    │
│ • ffuf        │     │ • Verification│     │   rendering   │
└───────────────┘     └───────────────┘     └───────────────┘
        │                     │                     │
        └─────────────────────┼─────────────────────┘
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                    WKS Canonical Store (db/wks.db)              │
│  • bug_class (taxonomy: 70 classes, WEB + NETWORK domains)     │
│  • item (atomic knowledge: technique, signal, test, chain_link)│
│  • chain (exploit chains: A → enables → B with justification)  │
│  • source (provenance: access_state, authority, quotes)        │
│  • quality (10-dimension gate: score >= 0.65 = promoted)       │
│  • task (backlog: project state, not chat history)             │
└─────────────────────────────────────────────────────────────────┘
```

---

## Provenance Tracking (`orch/provenance.py`)

**Purpose**: Closed vocabulary for `source.access_state` — the reachability classification of every source.

### Access States (7 values, matches SQL CHECK constraint)

| State | Description | HTTP Indicator | Retry Policy |
|-------|-------------|----------------|--------------|
| `ACTIVE` | Fetched, prose returned, quotes verifiable | 200 + content | No |
| `RATE_LIMITED` | 429 after retry budget spent | 429 | Exponential backoff, next cycle |
| `BLOCKED` | 401/403/451 — refused to this client | 4xx (auth/forbidden) | Human intervention |
| `PAYWALLED` | Subscription required | 200 + paywall marker | Human intervention |
| `BROWSER_REQUIRED` | 200 but client-rendered shell, no prose | 200 + JS-rendered | Browser automation |
| `STALE` | Was ACTIVE, now unreachable or content-changed | 404/5xx or hash mismatch | Re-verify next cycle |
| `UNVERIFIED` | Never successfully fetched (honest default) | N/A | Normal fetch |

### Hard-Blocked States (require human help)
```python
HARD_BLOCKED = (BLOCKED, PAYWALLED, BROWSER_REQUIRED)
```

### Usage in Ingestion Pipeline
```python
from orch.provenance import normalise_access_state, is_valid_access_state, HARD_BLOCKED

# On every fetch, transport layer classifies:
access_state = classify_response(response)  # → one of 7 states
normalised = normalise_access_state(access_state)  # coercion to valid enum

# In quality gate: HARD_BLOCKED sources reduce source_credibility dimension
if source.access_state in HARD_BLOCKED:
    quality.dims.source_credibility *= 0.3  # heavy penalty
```

---

## Mission Phases for Bug Bounty / Pentesting

### Phase 1: Reconnaissance (Passive → Active)
```yaml
# Mission contract snippet
phase:
  name: "recon"
  type: "reconnaissance"
  steps:
    - name: "passive_enum"
      tool: "subfinder"
      args: ["-d", "{{target}}", "-o", "{{artifacts}}/subdomains.txt"]
      timeout: 300
    - name: "active_probe"
      tool: "httpx"
      args: ["-l", "{{artifacts}}/subdomains.txt", "-silent", "-o", "{{artifacts}}/live.txt"]
      depends_on: ["passive_enum"]
    - name: "tech_detect"
      tool: "httpx"
      args: ["-l", "{{artifacts}}/live.txt", "-tech-detect", "-status-code", "-title", "-json", "-o", "{{artifacts}}/tech.json"]
      depends_on: ["active_probe"]
```

### Phase 2: Vulnerability Scanning (Nuclei + Custom)
```yaml
phase:
  name: "vuln_scan"
  type: "scanning"
  steps:
    - name: "nuclei_scan"
      tool: "nuclei"
      args: [
        "-l", "{{artifacts}}/live.txt",
        "-t", "/mnt/e/bugbounty/_templates/",
        "-severity", "critical,high,medium",
        "-json", "-o", "{{artifacts}}/nuclei.json"
      ]
      depends_on: ["recon.active_probe"]
    - name: "custom_checks"
      tool: "python"
      args: ["-m", "wks.cli", "search", "{{class_from_nuclei}}"]
      # Maps nuclei findings → WKS bug classes for knowledge retrieval
```

### Phase 3: Exploit Development (Chain-Driven)
```yaml
phase:
  name: "exploit_dev"
  type: "exploitation"
  steps:
    - name: "chain_lookup"
      tool: "python"
      args: ["-m", "wks.cli", "show", "{{vuln_class}}"]
      # Returns: chain steps, prerequisites, PoC templates
    - name: "poc_generation"
      tool: "python"
      script: "tools/generate_poc.py"
      args: ["--chain", "{{chain_id}}", "--target", "{{live_host}}"]
      depends_on: ["chain_lookup"]
    - name: "verification"
      tool: "python"
      script: "tools/verify_poc.py"
      args: ["--poc", "{{poc_path}}", "--evidence", "quote+locator"]
      depends_on: ["poc_generation"]
```

### Phase 4: Reporting & Knowledge Capture
```yaml
phase:
  name: "reporting"
  type: "reporting"
  steps:
    - name: "wks_ingest"
      tool: "python"
      args: ["-m", "wks.ingest", "knowledge/incoming/{{finding}}.json"]
      # Quote verification + quality gate → canonical store
    - name: "markdown_report"
      tool: "python"
      args: ["-m", "tools.catalog_web", "--class", "{{vuln_class}}", "--format", "report"]
      depends_on: ["wks_ingest"]
    - name: "program_submission"
      tool: "manual"
      # Human submits to HackerOne/Bugcrowd/Intigriti
```

---

## WKS Integration Points

### From OMH → WKS (Knowledge Consumption)
```python
# Search for techniques by bug class
python -m wks.cli search "idor"
python -m wks.cli show idor

# Get exploit chain for a class
python -m wks.cli search "chain idor"
# Returns chain_step.action, chain_step.why, chain_step.needs

# Retrieve validated items for PoC templates
python -m wks.cli search "technique idor" --kind technique --state promoted
```

### From OMH → WKS (Knowledge Production)
```python
# Ingest verified finding (after manual verification)
python -m wks.ingest knowledge/incoming/idor_examplecom.json

# Verify quotes before ingest
python -m wks.verify_quotes --file knowledge/incoming/idor_examplecom.json

# Reconcile projections (regenerate domains/ markdown)
python -m wks.reconcile --apply
```

### Quality Gate Enforcement
```python
# Only PROMOTED items (score >= 0.65, all dims COMPUTED) used for:
# - Exploit chain construction
# - PoC template generation
# - Methodology documentation
# - Skill generation

# Check validation_state before use:
SELECT item_key, claim, validation_state, score
FROM item JOIN quality ON item.id = quality.item_id
WHERE class_id = 'idor' AND validation_state = 'promoted';
```

---

## Target & Credential Management

### Directory Structure (Windows)
```
E:/bugbounty/
├── _shared/
│   └── creds.txt          # Test accounts, API keys (read-only)
├── _templates/
│   └── nuclei/            # Custom nuclei templates
├── example-com/
│   ├── recon/
│   │   ├── subdomains.txt
│   │   ├── live.txt
│   │   ├── tech.json
│   │   └── nuclei.json
│   ├── exploit/
│   │   ├── poc_idor.py
│   │   └── chain_idor.json
│   └── report/
│       └── idor_examplecom.md
└── target2/
    └── ...
```

### Kali (WSL) Path Mapping
| Windows | Kali (WSL) |
|---------|------------|
| `E:/bugbounty/` | `/mnt/e/bugbounty/` |
| `C:/Users/Administrator/.hermes/cyber-v3` | `/mnt/c/Users/Administrator/.hermes/cyber-v3` |

### Credentials File Format (`creds.txt`)
```ini
[example.com]
username = hunter@example.com
password = ***REDACTED***
api_key = ***REDACTED***
scope = "*.example.com"

[program:bugcrowd]
platform = bugcrowd
handle = hunter123
api_token = ***REDACTED***
```

---

## Running OMH Missions

### Basic Usage
```bash
# From WKS_ROOT
cd C:/Users/Administrator/.hermes/cyber-v3
PYTHONPATH=. python -m orch.omh_cli brief "recon example.com"

# With mission file
PYTHONPATH=. python -m orch.omh_cli run missions/recon_examplecom.yaml

# List available missions
PYTHONPATH=. python -m orch.omh_cli list

# Show mission status
PYTHONPATH=. python -m orch.omh_cli status recon-target-example-20261204-001
```

### Mission Templates (Create in `missions/`)
```yaml
# missions/recon_examplecom.yaml
mission_id: "recon-examplecom-{{timestamp}}"
objective: "Full recon for example.com bug bounty"
scope:
  domains: ["example.com", "*.example.com"]
  program_url: "https://bugcrowd.com/example"
phases:
  - name: "recon"
    type: "reconnaissance"
    config:
      subfinder_recursive: true
      httpx_ports: "80,443,8080,8443,8000,8888"
      nuclei_templates: "/mnt/e/bugbounty/_templates/"
      nuclei_severity: "critical,high,medium"
  - name: "triage"
    type: "analysis"
    config:
      wks_search: true
      min_quality_score: 0.65
artifacts_dir: "E:/bugbounty/example-com/recon/"
credentials_ref: "E:/bugbounty/_shared/creds.txt"
```

---

## Audit & Observability

### Run Tracking (in `run` table)
```sql
-- Every mission execution creates a run record
INSERT INTO run (run_key, started_at, status, summary_md, metrics_json)
VALUES ('recon-examplecom-20261204-001', datetime('now'), 'running', '', '{}');

-- On completion:
UPDATE run SET finished_at = datetime('now'), status = 'completed',
  summary_md = '# Recon Summary\n- 47 subdomains\n- 12 live hosts\n- 3 critical findings',
  metrics_json = '{"subdomains": 47, "live_hosts": 12, "critical_findings": 3}'
WHERE run_key = 'recon-examplecom-20261204-001';
```

### Provenance Events (structured logging)
```json
{
  "event": "source_fetched",
  "mission_id": "recon-examplecom-20261204-001",
  "phase": "recon",
  "source_url": "https://blog.example.com/api-docs",
  "access_state": "ACTIVE",
  "http_status": 200,
  "content_hash": "a1b2c3d4...",
  "timestamp": "2026-12-04T10:15:23Z"
}
```

### Quality Metrics Dashboard
```bash
# 28 quality metrics
python -m wks.cli metrics

# Gap analysis (weakest classes)
python -m wks.cli gaps

# Retrieval relevance (8 probes)
python -m wks.cli probe
```

---

## Anti-Patterns

| Anti-Pattern | Correct Approach |
|--------------|------------------|
| Hardcoding target paths | Use `artifacts_dir` from mission contract |
| Skipping quality gate | All findings → `wks.ingest` → gate → promoted only |
| Using unpinned nuclei templates | Pin templates in `_templates/`, version control |
| Storing creds in mission files | Reference `credentials_ref` path only |
| Manual report writing | Generate from WKS promoted items + templates |
| Guessing bug class from nuclei output | Map via `wks.cli search` → validated class_id |

---

## Extending OMH

### Custom Phase Types
```python
# In orch/phases/custom.py
class CustomPhase:
    def __init__(self, mission, config):
        self.mission = mission
        self.config = config
    
    def execute(self) -> PhaseResult:
        # Your logic here
        return PhaseResult(success=True, artifacts=["output.json"])
```

### Register in `omh_cli.py`
```python
PHASE_REGISTRY = {
    "reconnaissance": ReconPhase,
    "scanning": ScanPhase,
    "exploitation": ExploitPhase,
    "reporting": ReportPhase,
    "custom": CustomPhase,  # Add your phase
}
```

---

## Quick Reference

| Command | Purpose |
|---------|---------|
| `PYTHONPATH=. python -m orch.omh_cli brief "<objective>"` | Generate mission contract from natural language |
| `PYTHONPATH=. python -m orch.omh_cli run <mission.yaml>` | Execute mission |
| `PYTHONPATH=. python -m orch.omh_cli list` | List missions |
| `PYTHONPATH=. python -m orch.omh_cli status <mission_id>` | Check status |
| `python -m wks.cli search "<query>"` | Search WKS knowledge |
| `python -m wks.cli show <class_id>` | Show class detail + chains |
| `python -m wks.ingest <file.json>` | Ingest verified research |
| `python -m wks.reconcile --apply` | Regenerate projections |

---

*OMH Orchestration for WKS Cyber-V3 — Bug Bounty & Pentesting Operations*