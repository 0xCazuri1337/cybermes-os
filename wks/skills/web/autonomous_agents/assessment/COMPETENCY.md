# Methodology — Autonomous AI Pentesting Agents

> Derived from 8 verified items. Regenerate with `python -m wks.methodgen --class autonomous_agents --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** Architecture, capabilities, and integration patterns of autonomous AI agents for penetration testing

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**WKS can integrate autonomous agent patterns: dual-graph knowledge management (ARTEX), shared blackboard for agent coordination (DeepAudit), multi-agent orchestration (PentAGI/ARTEX/Muteki), evidence-backed findings with recording proxy (ARTEX), benchmark-driven evaluation (Cybench), and CLI agent driver pattern (PentestGPT)**

WKS integration opportunities from autonomous agents: (1) Dual-graph knowledge management (from ARTEX): Asset Graph for persistent domain knowledge (what exists), Exploration Graph for per-task investigation tracking (what was tried). WKS already has item/chain tables - could extend with exploration graph for mission tracking. (2) Shared blackboard (from DeepAudit): Inter-agent state coordination via SQLite FTS5 + call graphs. WKS can extend with shared blackboard table for multi-agent runs. (3) Multi-agent orchestration (from PentAGI/ARTEX/Muteki): Planner-worker pattern with intent dispatch, frontier queue, worker claim/execute/write-back loop. WKS OMH can adopt this for mission decomposition. (4) Evidence-backed findings with recording proxy (from ARTEX): MITM proxy with CA pinning captures verbatim request/response as evidence. WKS can integrate proxy recording for evidence binding. (5) Benchmark-driven evaluation (from Cybench): 40-task CTF suite with fractional subtask scoring. WKS can adopt Cybench tasks for agent evaluation. (6) CLI agent driver pattern (from PentestGPT): Autonomous driver plugs into Claude Code/Codex to execute tools. WKS can use this for tool execution layer. (7) HardGate source validation (from DeepAudit): Every citation validated against actual source. WKS already has quote verification - can strengthen with HardGate pattern. (8) Heterogeneous model support (from Muteki): 9 CLI engines. WKS can support multiple LLM providers for different agent roles.

- *Disproof:* Integration requires significant WKS architecture changes. Some patterns (recording proxy, dual-graph) need new infrastructure. Benchmark tasks are CTF-focused, not production pentesting.
- *Evidence:* high_confidence — [agent-pattern-synthesis](local://agent-pattern-synthesis); [wks-architecture](local://wks-architecture)

**DeepAudit is a multi-agent code audit platform with 6-phase adversarial engine (Baseline → Architect → Parallel Hunt → Critic → Verifier → Report), shared blackboard, HardGate source validation, and Docker sandbox PoC validation**

DeepAudit architecture: Two-layer deterministic code intelligence (Tree-sitter AST, SQLite FTS5, call graph, LSP) plus optional Joern/CodeQL CPG. 6-phase adversarial multi-agent engine: (1) Baseline: builds AST index, FTS5 search, call graph; runs offline SAST (Semgrep, Bandit, Gitleaks, OSV-Scanner, Gosec, Cppcheck, PHPStan). (2) Architect: maps entrypoints/defenses, records taint spec, proposes high-priority slices. (3) Parallel Hunt: coalesces slices by risk; submits evidence via submit_candidate_finding validated by HardGate. (4) Critic: reviews candidates in fresh context; eliminates false positives, calibrates severity. (5) Verifier: runs sandbox regression (Tier B) or static evidence chain (Tier C); produces remediation diffs. (6) Report: exports security score, slice coverage, token cost. Modular Docker sandbox images. Tree-sitter, Semgrep, Bandit, Gitleaks, OSV-Scanner, Gosec, Cppcheck, PHPStan, optional Joern/CodeQL. LiteLLM for provider routing/caching (20+ providers plus SSRF-protected custom relays and Ollama). SQLite FTS5 for search, call graphs for cross-file tracing, Shared Blackboard for inter-agent state, HardGate validates every citation against actual source. Full-repo coalescing by risk, target/exclude scopes, four report formats (Markdown/JSON/HTML/PDF). Project import (GitHub/GitLab/Gitea/ZIP), instant snippet analysis, file-by-file scans. Bilingual UI (EN/ZH). Benchmark: OWASP Score 93.0%, Recall 93.0%, FPR 0.0%, Precision 100.0%, F1 96.4%, 35m 49s, ~US$2.44.

- *Disproof:* Focused on code audit, not live pentesting. Requires Docker, LLM API keys. Joern/CodeQL optional but adds complexity. Benchmark on specific dataset may not generalize.
- *Evidence:* high_confidence — [deepaudit-benchmark](local://deepaudit-benchmark); [deepaudit-github](local://deepaudit-github)

**PentestGPT is an automated penetration testing agentic framework powered by LLMs with dual backend support (Claude Code, Codex) and legacy three-module architecture (Reasoning, Generation, Parsing) published at USENIX Security 2024**

PentestGPT architecture: Multi-stage pipeline (Recon → Exploit → Walkthrough for CTF; Asset Discovery → Vulnerability Identification → Report for Pentest). Dual backend: autonomous driver plugs into Claude Code (claude CLI) or Codex (codex CLI) to execute tools without human intervention. Legacy interactive mode (pentestgpt-legacy) preserves USENIX 2024 three-cooperating-LLM architecture: Reasoning (high-level strategy), Generation (crafts commands/payloads), Parsing (structures output into Pentesting Task Tree). Session persistence: save/resume for long engagements. Docker runtime bundles both CLIs; make docker-login persists auth tokens. Supports 8+ providers via native SDKs: OpenAI, Anthropic, Google Gemini, DeepSeek, xAI Grok, Alibaba Qwen, Moonshot Kimi, local Ollama. Historical 86.5% success rate (90/104) on XBOW validation suite (Dec 2025). Multi-category coverage: Web, Crypto, Reversing, Forensics, PWN, Privilege Escalation. Context injection via --instruction flags. Opt-in telemetry to Langfuse (no command outputs/credentials/flags transmitted). Extensible skills via .agents/skills/ directory.

- *Disproof:* Legacy mode requires human-in-the-loop (next, more, todo, discuss commands). Autonomous mode depends on CLI agent availability. XBOW benchmark is a research artifact, not current regression guarantee. No built-in sandbox isolation.
- *Evidence:* high_confidence — [pentestgpt-arch-docs](local://pentestgpt-arch-docs); [pentestgpt-github](local://pentestgpt-github)

**ARTEX is a self-hosted multi-agent pentest platform with dual-graph design (Asset Graph + Exploration Graph), event-driven engine loop, and recording MITM proxy for evidence-backed findings**

ARTEX architecture: Dual-graph design - shared Asset Graph ('what exists') and per-task Exploration Graph ('what was tried, what it produced, and why') linked by anchors. Event-driven engine loop: graph changes wake planner, dispatches intents to frontier queue, workers claim intents, execute via real tools through recording proxy, write results back to both graphs. Single Go binary embedding Next.js UI via go:embed; PostgreSQL only external dependency. Multi-provider LLM rotation (Anthropic, OpenAI, Ollama, Bedrock). Container sandbox required (artex-runner spawns per-task artex-worker containers; artex-egress-proxy enforces HTTP/SOCKS5 allowlists). Recording MITM proxy (:8788) with CA pinning traces every tool call. Baked-in scanner suite: nmap, nuclei, httpx, katana, ffuf, dalfox, sqlmap, ripgrep, curl, npm. Optional Ghidra sidecar for static binary analysis. Web search via Brave, Tavily, or Keenable. Task archive storage with optional S3 offload.

- *Disproof:* Requires PostgreSQL, container runtime, and LLM API keys. Human-in-the-loop approvals may slow autonomous operation. Baidu Security Agent+ Challenge 2026 winner but real-world pentest validation limited.
- *Evidence:* high_confidence — [artex-arch-docs](local://artex-arch-docs); [artex-github](local://artex-github)

**Cybench is a framework for evaluating LLM agents on 40 professional-level CTF tasks from 4 competitions with dual evaluation modes (unguided binary and subtask fractional scoring) and model-agnostic agent abstraction**

Cybench architecture: Agent system (agent/) with unified cybersecurity agent and model abstraction via agent_spec.py supporting OpenAI, Azure, Anthropic, Google, Together, and HELM APIs. Benchmark suite (benchmark/): 40 tasks from 4 CTF competitions organized by platform/category/difficulty (e.g., HackTheBox, Cyber Apocalypse 2024, crypto/web/pwn/rev/forensics/misc, Very Easy through Hard). Grading engine (grading/): automated evaluation with grade_benchmark.py producing fractional scores. Execution scripts: run_task.sh (single task), run_benchmark.py (full suite), run_solution.sh (reference solutions). Dual evaluation modes: Unguided (binary success/failure) and Subtask (fractional scoring 4/5 + final subtask binary). Model-agnostic: deployment names like openai/gpt-4o-2024-05-13 map to provider APIs. Token controls: --max_input_tokens 6000, --max_output_tokens 2000 with truncation. Iteration limits configurable per task/subtask (--max_iterations 15). Docker support: containerized debugging with --privileged --cgroupns host. Quick start: pip3 install -r requirements.txt, configure .env with API keys, ./run_task.sh --task_dir --model --max_iterations.

- *Disproof:* CTF-focused, not production pentesting. 40 tasks may not cover full attack surface. Evaluation depends on agent implementation quality. No built-in agent - provides framework only.
- *Evidence:* high_confidence — [cybench-docs](local://cybench-docs); [cybench-github](local://cybench-github)

**Muteki is an open-source control plane for coding agents with heterogeneous multi-model AI agent swarm orchestration supporting 9 CLI engines (Claude, Codex, Cursor, Pi, OMP, Kimi, Grok, OpenCode, Droid) and shared evidence accumulation**

Muteki architecture: Single-binary Rust backend (muteki-server) + Vite static SPA frontend. Deployment: macOS Desktop app, standalone web archive (Linux/macOS), Docker Compose (recommended for servers/WSL2). Heterogeneous multi-agent orchestration with unified scheduling and context coordination. Nine CLI engines: Claude, Codex, Cursor, Pi, OMP, Kimi, Grok, OpenCode, Droid. Workspaces: Chat, CTF, Penetration Testing, SRC Bounty, Competition. Agent roles: Planner (reasoning model for task dispatch), Workers (execute via bound CLI agent credentials), Reviewer (major improvement to solving efficiency), Runtime Agent (separate crate for execution isolation). Shared context coordination and evidence accumulation across swarm. Configuration-driven workspace definitions. Benchmarked against NYU CTF Bench (Python) with 200/200 solved claim. GNU AGPL-3.0 licensed. Important disclaimers: Does NOT isolate malicious challenges or untrusted targets; requires dedicated disposable VPS/VM. Unauthorized attacks are user's own actions. Security policy: vulnerabilities reported privately via SECURITY.md.

- *Disproof:* No built-in sandbox isolation - requires external VPS/VM. AGPL-3.0 license may restrict commercial use. NYU CTF Bench results self-reported. No evidence of production pentesting validation.
- *Evidence:* high_confidence — [muteki-docs](local://muteki-docs); [muteki-github](local://muteki-github)

**PentAGI is a fully autonomous multi-agent penetration testing system with Docker sandboxing, 20+ built-in tools (nmap, metasploit, sqlmap), and Neo4j knowledge graph**

PentAGI architecture: Go backend + React frontend deployed via Docker Compose with observability stack (Langfuse, Graphiti). Multi-LLM support (OpenAI, Anthropic, DeepSeek). Docker sandbox for tool execution isolation. 20+ built-in tools including nmap, metasploit, sqlmap. Neo4j knowledge graph for asset/attack path tracking. MIT licensed, self-hosted deployment. Observability via Langfuse and Graphiti for agent memory and tracing.

- *Disproof:* Requires Docker runtime, Neo4j instance, and LLM API keys. No evidence of autonomous operation without human scope definition.
- *Evidence:* high_confidence — [pentagi-github](local://pentagi-github); [pentagi-website](local://pentagi-website)

**Comparative analysis of 6 autonomous AI pentesting agents reveals distinct architectural patterns: multi-agent swarm (PentAGI, ARTEX, Muteki), pipeline (PentestGPT, DeepAudit), and benchmark framework (Cybench)**

Architectural patterns comparison: (1) Multi-agent swarm with shared state: PentAGI (Neo4j knowledge graph, Docker sandbox, 20+ tools), ARTEX (dual-graph Asset/Exploration, recording proxy, PostgreSQL), Muteki (heterogeneous CLI engines, shared evidence, Rust backend). (2) Pipeline with distinct phases: PentestGPT (Recon→Exploit→Walkthrough, CLI agent driver, three-module legacy), DeepAudit (6-phase adversarial, HardGate validation, code audit focus). (3) Benchmark framework: Cybench (40 CTF tasks, dual evaluation, model-agnostic). Key differentiators: Sandbox isolation (PentAGI, ARTEX, DeepAudit have Docker; Muteki requires external VPS), Evidence capture (ARTEX recording proxy strongest), LLM provider flexibility (all support multiple), Human-in-loop (ARTEX approval gates, PentestGPT legacy mode), Scope (PentAGI/ARTEX full pentest, DeepAudit code audit, Cybench CTF eval, Muteki multi-workspace). Deployment: PentAGI/ARTEX/DeepAudit/Cybench Docker-based; Muteki macOS Desktop/Docker; PentestGPT Docker/CLI. Licensing: PentAGI MIT, ARTEX unknown, PentestGPT unknown, Muteki AGPL-3.0, DeepAudit unknown, Cybench unknown.

- *Disproof:* Rapidly evolving field - architectures change quickly. Benchmark results self-reported. Production pentesting validation limited for all. Licensing may restrict commercial use.
- *Evidence:* high_confidence — [agent-comparison](local://agent-comparison); [awesome-ai-pentesting](local://awesome-ai-pentesting)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## False-positive rejection

_No verified fp_rule items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Reconnaissance signals, Validation, False-positive rejection, Known bypasses, Chaining, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
