<!-- GENERATED from db/wks.db — do not edit -->
# Autonomous AI Pentesting Agents

> surface: `web` · CWE: — · OWASP: —
> maturity: **researching** — 8 items, 8 supported, 0 FP rules, 0 chains

Architecture, capabilities, and integration patterns of autonomous AI agents for penetration testing

## Technique

- **WKS can integrate autonomous agent patterns: dual-graph knowledge management (ARTEX), shared blackboard for agent coordination (DeepAudit), multi-agent orchestration (PentAGI/ARTEX/Muteki), evidence-backed findings with recording proxy (ARTEX), benchmark-driven evaluation (Cybench), and CLI agent driver pattern (PentestGPT)**  
  `high_confidence` · score 0.874 · disproved by: Integration requires significant WKS architecture changes. Some patterns (recording proxy, dual-graph) need new infrastructure. Benchmark tasks are CTF-focused, not production pentesting.
  sources: <local://agent-pattern-synthesis> · <local://wks-architecture>
- **DeepAudit is a multi-agent code audit platform with 6-phase adversarial engine (Baseline → Architect → Parallel Hunt → Critic → Verifier → Report), shared blackboard, HardGate source validation, and Docker sandbox PoC validation**  
  `high_confidence` · score 0.8465 · disproved by: Focused on code audit, not live pentesting. Requires Docker, LLM API keys. Joern/CodeQL optional but adds complexity. Benchmark on specific dataset may not generalize.
  sources: <local://deepaudit-benchmark> · <local://deepaudit-github>
- **PentestGPT is an automated penetration testing agentic framework powered by LLMs with dual backend support (Claude Code, Codex) and legacy three-module architecture (Reasoning, Generation, Parsing) published at USENIX Security 2024**  
  `high_confidence` · score 0.8465 · disproved by: Legacy mode requires human-in-the-loop (next, more, todo, discuss commands). Autonomous mode depends on CLI agent availability. XBOW benchmark is a research artifact, not current regression guarantee. No built-in sandbox isolation.
  sources: <local://pentestgpt-arch-docs> · <local://pentestgpt-github>
- **ARTEX is a self-hosted multi-agent pentest platform with dual-graph design (Asset Graph + Exploration Graph), event-driven engine loop, and recording MITM proxy for evidence-backed findings**  
  `high_confidence` · score 0.819 · disproved by: Requires PostgreSQL, container runtime, and LLM API keys. Human-in-the-loop approvals may slow autonomous operation. Baidu Security Agent+ Challenge 2026 winner but real-world pentest validation limited.
  sources: <local://artex-arch-docs> · <local://artex-github>
- **Cybench is a framework for evaluating LLM agents on 40 professional-level CTF tasks from 4 competitions with dual evaluation modes (unguided binary and subtask fractional scoring) and model-agnostic agent abstraction**  
  `high_confidence` · score 0.819 · disproved by: CTF-focused, not production pentesting. 40 tasks may not cover full attack surface. Evaluation depends on agent implementation quality. No built-in agent - provides framework only.
  sources: <local://cybench-docs> · <local://cybench-github>
- **Muteki is an open-source control plane for coding agents with heterogeneous multi-model AI agent swarm orchestration supporting 9 CLI engines (Claude, Codex, Cursor, Pi, OMP, Kimi, Grok, OpenCode, Droid) and shared evidence accumulation**  
  `high_confidence` · score 0.819 · disproved by: No built-in sandbox isolation - requires external VPS/VM. AGPL-3.0 license may restrict commercial use. NYU CTF Bench results self-reported. No evidence of production pentesting validation.
  sources: <local://muteki-docs> · <local://muteki-github>
- **PentAGI is a fully autonomous multi-agent penetration testing system with Docker sandboxing, 20+ built-in tools (nmap, metasploit, sqlmap), and Neo4j knowledge graph**  
  `high_confidence` · score 0.819 · disproved by: Requires Docker runtime, Neo4j instance, and LLM API keys. No evidence of autonomous operation without human scope definition.
  sources: <local://pentagi-github> · <local://pentagi-website>
- **Comparative analysis of 6 autonomous AI pentesting agents reveals distinct architectural patterns: multi-agent swarm (PentAGI, ARTEX, Muteki), pipeline (PentestGPT, DeepAudit), and benchmark framework (Cybench)**  
  `high_confidence` · score 0.783 · disproved by: Rapidly evolving field - architectures change quickly. Benchmark results self-reported. Production pentesting validation limited for all. Licensing may restrict commercial use.
  sources: <local://agent-comparison> · <local://awesome-ai-pentesting>

## Known gaps

Not yet satisfied: `items`, `fp_rules`, `chain`, `skill`
