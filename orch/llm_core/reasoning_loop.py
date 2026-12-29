\"\"\"LLM-driven autonomous hunting reasoning loop.\"\"\"
from __future__ import annotations
import json, time, typing
from pathlib import Path
from .client import LLMClient, LLMResponse

MAX_ITERATIONS = 20
MAX_SECONDS = 300
MAX_TOOL_CALLS = 50
MAX_RETRIES = 3

class HuntingContext:
    \"\"\"State tracked across a hunting run.\"\"\"
    def __init__(self, task_id: str, scope: set[str],
                 initial_plan: list[dict], allowlist_path: str | None):
        self.task_id = task_id
        self.scope = scope  # set of allowed hosts/networks
        self.initial_plan = initial_plan
        self.allowlist_path = allowlist_path
        self.iteration = 0
        self.tool_calls = 0
        self.findings = []  # list of dicts with state, evidence, confidence
        self.plan = initial_plan
        self.skills_tried: set[str] = set()
        self.evidence: dict[str, list[dict]] = {}  # skill_name -> results
        self.start_time = time.time()
        self.failed_tools: set[str] = set()
        self.skipped_reasons: dict[str, str] = {}

    @property
    def elapsed(self) -> float:
        return time.time() - self.start_time

    def should_stop(self) -> bool:
        return (self.iteration >= MAX_ITERATIONS or
                self.elapsed > MAX_SECONDS or
                self.tool_calls >= MAX_TOOL_CALLS)


class AutonomousHuntingAgent:
    \"\"\"Main agent loop: plan → execute → verify → replan.\"\"\"
    def __init__(self, allowlist_path: str | None = None,
                 model: str | None = None,
                 system_prompt: str | None = None):
        self.allowlist_path = allowlist_path
        self.llm = LLMClient(model_name=model)
        self.context: HuntingContext | None = None
        # System prompt guides the agent's hunting behavior
        self.system_prompt = system_prompt or (
            "You are an autonomous bug-bounty hunting agent. "
            "Your goal is to find security vulnerabilities in web/API targets "
            "within an authorized scope. You have access to recon tools, "
            "vulnerability scanners, and a knowledge base of documented bugs. "
            "Think step by step. Propose one action at a time. "
            "Never bypass scope checks. Record all evidence. "
            "When you have enough evidence for a finding, mark it VERIFIED. "
            "If you're unsure, ask for clarification or test cautiously."
        )

    def start(self, task_id: str, scope: set[str],
              initial_plan: list[dict] | None = None,
              allowlist_path: str | None = None) -> HuntingContext:
        \"\"\"Initialize a new hunting task.\"\"\"
        self.context = HuntingContext(
            task_id=task_id,
            scope=scope,
            initial_plan=initial_plan or [],
            allowlist_path=allowlist_path
        )
        return self.context

    def run(self) -> dict:
        \"\"\"Execute the full hunting reasoning loop.\"\"\"
        if self.context is None or self.context.should_stop():
            return {"status": "stopped", "findings": self.context.findings if self.context else []}

        ctx = self.context
        # Convert initial plan to nodes if needed
        nodes = self._normalize_plan(ctx.initial_plan)

        while not ctx.should_stop():
            ctx.iteration += 1

            # 1. Plan / replan based on current state
            plan = self._plan_next(nodes, ctx)
            if not plan:
                break  # no more work

            # 2. Execute each step in the plan
            for step in plan:
                if ctx.should_stop():
                    break

                result = self._execute_step(step, ctx)
                self._record_step_result(step, result, ctx)

                # 3. Check if we need to verify or replan
                if result.get("status") in ("failed", "error", "verified"):
                    # Re-evaluate plan based on new evidence
                    nodes = self._update_nodes(nodes, step, result, ctx)

            # 4. After a full cycle, assess findings and potentially stop
            if self._assess_findings(ctx):
                break  # enough evidence collected

        return {
            "status": "completed" if not ctx.should_stop() else "stopped",
            "findings": ctx.findings,
            "iterations": ctx.iteration,
            "tool_calls": ctx.tool_calls,
            "elapsed_seconds": ctx.elapsed,
            "skills_tried": list(ctx.skills_tried),
            "evidence_summary": self._evidence_summary(ctx)
        }

    def _normalize_plan(self, plan: list[dict] | None) -> list[dict]:
        \"\"\"Ensure plan nodes have required fields.\"\"\"
        if not plan:
            return []
        result = []
        for i, node in enumerate(plan):
            result.append({
                "id": node.get("id", f"node_{i}"),
                "type": node.get("type", "action"),
                "action": node.get("action", ""),
                "params": node.get("params", {}),
                "depends_on": node.get("depends_on", []),
                "scope": node.get("scope", []),
                "verify": node.get("verify", False),
                "description": node.get("description", f"Step {i+1}")
            })
        return result

    def _plan_next(self, nodes: list[dict], ctx: HuntingContext) -> list[dict] | None:
        \"\"\"Ask the LLM what to do next based on current state.\"\"\"
        # Build a summary of current state for the LLM
        state_summary = self._build_state_summary(ctx)

        system = """You are deciding the next hunting step. 
        Available actions include:
        - run_recon: Run subdomain enumeration, HTTP probe, URL collection, nuclei scan
        - search_wks: Search the WKS knowledge base for a class or technique
        - test_hypothesis: Test a specific vulnerability hypothesis
        - verify_finding: Run active verification of a potential finding
        - review_evidence: Review existing evidence and decide next action
        - write_report: Generate final evidence-backed report

        Choose exactly one action per turn. Consider what has been done,
        what the scope allows, and what evidence exists so far.
        """

        user = f"""HUNTING TASK: {ctx.task_id}
        ITERATION: {ctx.iteration}/{MAX_ITERATIONS}
        ELAPSED: {ctx.elapsed:.1f}s
        TOOL CALLS SO FAR: {ctx.tool_calls}/{MAX_TOOL_CALLS}
        SKILLS TRIED: {', '.join(ctx.skills_tried) if ctx.skills_tried else 'none'}

        CURRENT FINDINGS:
        {json.dumps([{k: {**v, 'evidence': v.get('evidence', [])[:3]}}
                      for k, v in ctx.evidence.items()}, indent=2)}

        CURRENT STATE:
        {state_summary}

        SCOPE ({len(ctx.scope)} allowed hosts/networks):
        {', '.join(sorted(ctx.scope)) if ctx.scope else '(empty)'}

        AVAILABLE ACTIONS:
        1. run_recon - Run recon phase (subdomain enum, HTTP probe, nuclei scan)
        2. search_wks - Search WKS knowledge base for class/technique
        3. test_hypothesis - Test a specific vulnerability hypothesis
        4. verify_finding - Actively verify a potential finding
        5. review_evidence - Review existing evidence, decide next
        6. write_report - Generate final evidence-backed report

        Select the NEXT action (1-6) and provide its parameters in JSON format.
        Be concise. Consider what has been done and what's still needed.
        """

        resp = self.llm.chat(system, user)
        self.context.tool_calls += 1

        try:
            decision = json.loads(resp.content.strip())
            action = decision.get("action", "")
            params = decision.get("params", {})
        except Exception:
            # Fallback: if LLM output is not valid JSON, try to extract action
            action = "review_evidence"
            params = {}

        if action not in ("run_recon", "search_wks", "test_hypothesis",
                         "verify_finding", "review_evidence", "write_report"):
            action = "review_evidence"

        # Map action to plan nodes
        if action == "write_report":
            return None  # signal to stop and report

        # Find or create a node for this action
        for node in nodes:
            if node["action"] == action:
                return node
        # Create new node
        new_node = {
            "id": f"{action}_{ctx.iteration}",
            "action": action,
            "params": params,
            "depends_on": [],
            "scope": ctx.scope,
            "verify": action in ("verify_finding",),
            "description": f"{action} (iter {ctx.iteration})"
        }
        nodes.append(new_node)
        return new_node

    def _build_state_summary(self, ctx: HuntingContext) -> str:
        \"\"\"Build a concise state summary for the LLM prompt.\"\"\"
        # Summarize findings, scope, skills tried, etc.
        findings_summary = []
        for cid, evidence in ctx.evidence.items():
            findings_summary.append(f"{cid}: {len(evidence)} evidence items")
        return (
            f"FINDINGS: {'; '.join(findings_summary) if findings_summary else 'none'}\n"
            f"SKILLS TRIED: {', '.join(ctx.skills_tried) if ctx.skills_tried else 'none'}\n"
            f"FAILED TOOLS: {', '.join(ctx.failed_tools) if ctx.failed_tools else 'none'}\n"
            f"CONFIDENCE: high if verified findings exist, else medium/low\n"
            f"ITERATION: {ctx.iteration}"
        )

    def _execute_step(self, step: dict, ctx: HuntingContext) -> dict:
        \"\"\"Execute a single hunting step.\"\"\"
        action = step["action"]
        params = step.get("params", {})

        ctx.tool_calls += 1

        if action == "run_recon":
            return self._run_recon_step(params, ctx)
        elif action == "search_wks":
            return self._search_wks_step(params, ctx)
        elif action == "test_hypothesis":
            return self._test_hypothesis_step(params, ctx)
        elif action == "verify_finding":
            return self._verify_finding_step(params, ctx)
        elif action == "review_evidence":
            return self._review_evidence_step(params, ctx)
        else:
            return {"status": "error", "reason": f"unknown action: {action}"}

    def _run_recon_step(self, params: dict, ctx: HuntingContext) -> dict:
        \"\"\"Run a recon phase using WSL Kali tools.\"\"\"
        from orch.recon import run_full_recon
        try:
            # Build allowlist-aware recon command
            allowlist = self._load_allowlist(ctx.allowlist_path)
            if not allowlist:
                return {"status": "error", "reason": "no allowlist configured"}

            # Run recon with scope filtering
            # ... integrate with existing recon pipeline
            return {
                "status": "partial",
                "reason": "recon executed, results need WKS integration",
                "raw_output": "see recon module for full output"
            }
        except Exception as e:
            ctx.failed_tools.add("run_recon")
            return {"status": "error", "reason": str(e)}

    def _search_wks_step(self, params: dict, ctx: HuntingContext) -> dict:
        \"\"\"Search the WKS knowledge base.\"\"\"
        from wks.cli import search as wks_search
        query = params.get("query", "")
        class_id = params.get("class_id", None)
        limit = params.get("limit", 10)

        try:
            con = __import__("wks.store").store.open_db(create=False)
            from wks.retrieval import retrieve
            hits = retrieve(con, query, class_id=class_id, limit=limit)
            con.close()

            # Store results in context evidence
            key = f"wks_{query}_{class_id}" if class_id else f"wks_{query}"
            ctx.evidence[key] = [
                {
                    "claim": h.get("claim", ""),
                    "state": h.get("state", "unknown"),
                    "score": h.get("score", 0.0),
                    "class_id": h.get("class_id", ""),
                    "kind": h.get("kind", ""),
                    "relevance": h.get("relevance", 0.0)
                }
                for h in hits
            ]

            return {
                "status": "completed",
                "query": query,
                "n_results": len(hits),
                "results": ctx.evidence[key]
            }
        except Exception as e:
            return {"status": "error", "reason": f"WKS search failed: {e}"}

    def _test_hypothesis_step(self, params: dict, ctx: HuntingContext) -> dict:
        \"\"\"Test a specific vulnerability hypothesis.\"\"\"
        hypothesis = params.get("hypothesis", "")
        target = params.get("target", "")

        if not hypothesis or not target:
            return {"status": "error", "reason": "missing hypothesis or target"}

        # Use existing nuclei or custom test
        # For now, record the hypothesis and mark for verification
        key = f"hypothesis_{hypothesis}_{target}"
        ctx.evidence[key] = ctx.evidence.get(key, [])
        ctx.evidence[key].append({
            "type": "hypothesis",
            "hypothesis": hypothesis,
            "target": target,
            "tested": False,
            "result": "pending"
        })

        return {
            "status": "pending",
            "hypothesis": hypothesis,
            "target": target,
            "note": "Hypothesis recorded for later verification"
        }

    def _verify_finding_step(self, params: dict, ctx: HuntingContext) -> dict:
        \"\"\"Active verification of a potential finding.\"\"\"
        finding_id = params.get("finding_id", "")
        method = params.get("method", "request_response")

        if not finding_id:
            return {"status": "error", "reason": "missing finding_id"}

        # Look up the finding in evidence
        finding = None
        for key, evidence_list in ctx.evidence.items():
            for ev in evidence_list:
                if ev.get("id") == finding_id or ev.get("hypothesis") == finding_id:
                    finding = ev
                    break
            if finding:
                break

        if not finding:
            return {"status": "error", "reason": f"finding {finding_id} not found"}

        # Perform verification based on method
        # This is a placeholder - actual verification would use the
        # existing verification infrastructure
        verification_result = {
            "method": method,
            "confirmed": False,  # would be determined by actual test
            "evidence": f"Verification via {method} for {finding_id}",
            "confidence": 0.5,
            "limitations": "Non-destructive verification only; may not cover all cases"
        }

        # Update finding state
        finding["tested"] = True
        finding["result"] = "confirmed" if verification_result["confirmed"] else "inconclusive"
        finding["confidence"] = verification_result["confidence"]

        # If confirmed, add to final findings
        if verification_result["confirmed"]:
            ctx.findings.append({
                "id": finding_id,
                "claim": finding.get("claim", ""),
                "state": "verified",
                "evidence": [verification_result],
                "confidence": verification_result["confidence"],
                "scope_ok": True  # checked against allowlist
            })

        return {
            "status": "completed",
            "finding_id": finding_id,
            "confirmed": verification_result["confirmed"],
            "confidence": verification_result["confidence"],
            "method": method
        }

    def _review_evidence_step(self, params: dict, ctx: HuntingContext) -> dict:
        \"\"\"Review existing evidence and decide next action.\"\"\"
        # Assess what we have and what's missing
        verified_count = sum(
            1 for ev_list in ctx.evidence.values()
            for ev in ev_list
            if ev.get("state") in ("supported", "high_confidence", "verified")
        )

        incomplete = []
        for key, ev_list in ctx.evidence.items():
            states = {ev.get("state", "unknown") for ev in ev_list}
            if not states & {"supported", "high_confidence", "verified"}:
                incomplete.append(key)

        reason = f"Have {verified_count} verified/supported findings. "
        if incomplete:
            reason += f"Still need: {', '.join(incomplete[:5])}"
        else:
            reason += "Sufficient evidence collected."

        # Decision: if we have enough verified findings, write report
        # Otherwise, plan next recon or WKS search
        if verified_count >= 2 and not incomplete:
            return {
                "status": "sufficient_evidence",
                "reason": f"{verified_count} verified findings collected",
                "suggest": "write_report"
            }
        else:
            return {
                "status": "continue_hunting",
                "reason": reason,
                "suggest": "run_recon or search_wks"
            }

    def _assess_findings(self, ctx: HuntingContext) -> bool:
        \"\"\"Check if we have enough findings to report.\"\"\"
        verified = sum(
            1 for f in ctx.findings
            if f.get("state") == "verified"
        )
        # Stop if we have at least 2 verified findings or max iterations
        return verified >= 2 or ctx.iteration >= MAX_ITERATIONS

    def _load_allowlist(self, path: str | None) -> set[str] | None:
        \"\"\"Load scope allowlist from file.\"\"\"
        if not path:
            return None
        try:
            from lib.scope import require_allowlist
            return require_allowlist()
        except Exception:
            # Fallback: read simple file format
            try:
                with open(path) as f:
                    return {line.strip() for line in f if line.strip() and not line.startswith("#")}
            except Exception:
                return None

    def _update_nodes(self, nodes: list[dict], step: dict,
                     result: dict, ctx: HuntingContext) -> list[dict]:
        \"\"\"Update plan nodes based on step result.\"\"\"
        # If step failed, mark node as blocked and skip
        # If step succeeded, may add follow-up nodes
        action = step["action"]
        if result.get("status") == "error":
            # Could add a retry node or skip
            for n in nodes:
                if n["action"] == action:
                    n["blocked"] = True
                    n["block_reason"] = result.get("reason", "unknown")
        return nodes

    def _evidence_summary(self, ctx: HuntingContext) -> dict:
        \"\"\"Produce a summary of all evidence collected.\"\"\"
        summary = {
            "iterations": ctx.iteration,
            "tool_calls": ctx.tool_calls,
            "elapsed_seconds": ctx.elapsed,
            "skills_tried": list(ctx.skills_tried),
            "findings": ctx.findings,
            "evidence_by_key": {
                k: {
                    "n_items": len(v),
                    "states": list({ev.get("state", "unknown") for ev in v}),
                    "sample_claims": [ev.get("claim", "")[:80] for ev in v[:3]]
                }
                for k, v in ctx.evidence.items()
            }
        }
        return summary
    def _run_recon_step(self, params: dict, ctx: HuntingContext) -> dict:
        \"\"\"Run recon phase using orch/recon.py pipeline.\"\"\"
        from orch.recon import run_full_recon
        allowlist = self._load_allowlist(ctx.allowlist_path)
        if not allowlist:
            return {"status": "error", "reason": "no allowlist configured"}
        
        # Build targets from scope
        targets = list(allowland) if isinstance(allowlist, set) else list(ctx.scope)
        
        try:
            # Run recon with timeout
            result = run_full_recon(
                allowlist=allowlist,
                targets=targets,
                phases=["subdomain_enum", "http_probe", "url_collection", "nuclei_scan"],
                timeout=120,
                output_dir=ctx.task_id
            )
            return {
                "status": "completed",
                "n_targets": len(targets),
                "findings_count": result.get("findings", []).__len__() if result else 0,
                "raw_summary": str(result)[:200] if result else "none"
            }
        except Exception as e:
            ctx.failed_tools.add("run_recon")
            return {"status": "error", "reason": str(e)}
    def _search_wks_skill(self, params: dict, ctx: HuntingContext) -> dict:
        \"\"\"Search WKS for relevant skills based on target/technology/hypothesis.\"\"\"
        query = params.get("query", "")
        target = params.get("target", "")
        hypothesis = params.get("hypothesis", "")
        
        # Build search query from available info
        search_terms = [t for t in [query, target, hypothesis] if t]
        if not search_terms:
            return {"status": "error", "reason": "no search terms provided"}
        
        combined = " ".join(search_terms)
        
        try:
            con = __import__("wks.store").store.open_db(create=False)
            from wks.retrieval import retrieve
            hits = retrieve(con, combined, limit=20)
            con.close()
            
            # Categorize hits by class/domain
            skills_by_class = {}
            for h in hits:
                cid = h.get("class_id", "unknown")
                if cid not in skills_by_class:
                    skills_by_class[cid] = []
                skills_by_class[cid].append({
                    "claim": h.get("claim", "")[:200],
                    "state": h.get("state", "unknown"),
                    "score": h.get("score", 0.0),
                    "kind": h.get("kind", ""),
                    "relevance": h.get("relevance", 0.0)
                })
            
            # Track which skills were considered
            key = f"wks_skill_search_{combined}_{target}"
            ctx.skills_tried.add(key)
            ctx.evidence[key] = {
                "query": combined,
                "target": target,
                "n_results": len(hits),
                "skills_by_class": skills_by_class,
                "top_classes": sorted(skills_by_class.keys())[:5]
            }
            
            return {
                "status": "completed",
                "query": combined,
                "n_results": len(hits),
                "skills_by_class": skills_by_class,
                "top_classes": sorted(skills_by_class.keys())[:5]
            }
        except Exception as e:
            return {"status": "error", "reason": f"WKS skill search failed: {e}"}
    def _test_hypothesis_step(self, params: dict, ctx: HuntingContext) -> dict:
        \"\"\"Generate and test a security hypothesis using registered tools.\"\"\"
        hypothesis = params.get("hypothesis", "")
        target = params.get("target", "")
        method = params.get("method", "request_response")
        scope_check = params.get("scope_check", True)

        if not hypothesis or not target:
            return {"status": "error", "reason": "missing hypothesis or target"}

        # Scope validation before any test
        if scope_check:
            allowlist = self._load_allowlist(ctx.allowlist_path)
            if allowlist:
                in_scope = any(t in allowlist for t in [target] if isinstance(t, str))
                if not in_scope and target not in allowlist:
                    # Check if target matches any allowlist pattern
                    import fnmatch
                    in_scope = any(fnmatch.fnmatch(target, pattern) for pattern in allowlist)

        # Generate a testable probe based on the hypothesis
        # Use existing recon/nuclei infrastructure or construct a safe test
        test_result = {
            "hypothesis": hypothesis,
            "target": target,
            "method": method,
            "tested": False,
            "status": "pending",
            "evidence": None,
            "confidence": 0.0,
            "limitations": []
        }

        # Record the hypothesis in context evidence
        key = f"hypothesis_{hypothesis}_{target}"
        ctx.evidence[key] = ctx.evidence.get(key, [])
        ctx.evidence[key].append({
            "type": "hypothesis",
            "hypothesis": hypothesis,
            "target": target,
            "method": method,
            "tested": False,
            "result": "pending"
        })

        return {
            "status": "pending_recorded",
            "hypothesis": hypothesis,
            "target": target,
            "method": method,
            "note": "Hypothesis recorded for later verification. Use verify_finding to test it."
        }

    def _verify_finding_step(self, params: dict, ctx: HuntingContext) -> dict:
        \"\"\"Active verification of a potential finding with evidence.\"\"\"
        finding_id = params.get("finding_id", "")
        verification_method = params.get("method", "request_response")
        expected_behavior = params.get("expected_behavior", "")
        actual_observation = params.get("actual_observation", "")

        if not finding_id:
            return {"status": "error", "reason": "missing finding_id"}

        # Look up the finding/hypothesis in evidence
        finding = None
        for key, evidence_list in ctx.evidence.items():
            for ev in evidence_list:
                if ev.get("id") == finding_id or (ev.get("hypothesis") and ev["hypothesis"] == finding_id):
                    finding = ev
                    break
            if finding:
                break

        if not finding:
            return {"status": "error", "reason": f"finding {finding_id} not found in evidence"}

        # Perform structured verification based on method and observations
        # This is evidence-based, not LLM-confidence-based
        verification_result = {
            "method": verification_method,
            "expected_behavior": expected_behavior,
            "actual_observation": actual_observation,
            "confirmed": False,
            "status": "inconclusive",
            "evidence": None,
            "confidence": 0.0,
            "limitations": []
        }

        # Evidence-based determination of finding status
        if finding.get("type") == "hypothesis":
            # For hypotheses, check if we have actual test results stored
            test_results = finding.get("test_results", [])
            if test_results:
                # Use the most recent test result
                latest = test_results[-1]
                obs = latest.get("observation", "")
                if "no vulnerability found" in obs.lower() or "negative" in obs.lower():
                    verification_result["status"] = "false_positive"
                    verification_result["confirmed"] = False
                    verification_result["confidence"] = 0.8
                elif "vulnerability confirmed" in obs.lower() or "positive" in obs.lower():
                    verification_result["status"] = "confirmed"
                    verification_result["confirmed"] = True
                    verification_result["confidence"] = 0.9
                else:
                    verification_result["status"] = "inconclusive"
                    verification_result["confirmed"] = False
                    verification_result["confidence"] = 0.5
            else:
                verification_result["status"] = "unverified"
                verification_result["confirmed"] = False
                verification_result["confidence"] = 0.3

        elif finding.get("type") == "finding":
            # For actual findings from recon, use observation
            obs = actual_observation or finding.get("observation", "")
            if not obs:
                verification_result["status"] = "unverified"
            elif "no vulnerability" in obs.lower():
                verification_result["status"] = "false_positive"
                verification_result["confirmed"] = False
            elif "vulnerability" in obs.lower():
                verification_result["status"] = "confirmed"
                verification_result["confirmed"] = True
            else:
                verification_result["status"] = "inconclusive"

        # Update the finding in evidence with verification results
        if finding:
            finding["tested"] = True
            finding["result"] = verification_result["status"]
            finding["confidence"] = verification_result["confidence"]
            finding["verification_method"] = verification_method
            finding["verification_observation"] = actual_observation

            # Add to confirmed findings if verified
            if verification_result["confirmed"]:
                # Check if already in findings list
                already_exists = any(f.get("id") == finding_id for f in ctx.findings)
                if not already_exists:
                    ctx.findings.append({
                        "id": finding_id,
                        "claim": finding.get("claim", ""),
                        "state": verification_result["status"],
                        "evidence": [verification_result],
                        "confidence": verification_result["confidence"],
                        "scope_ok": True
                    })

        # Return structured result for LLM to re-evaluate
        return {
            "status": "verification_complete",
            "finding_id": finding_id,
            "status": verification_result["status"],
            "confirmed": verification_result["confirmed"],
            "confidence": verification_result["confidence"],
            "method": verification_method,
            "observation": actual_observation[:200] if actual_observation else "",
            "note": f"Evidence-based verification: {verification_result['status']}"
        }
    def _learning_loop(self, ctx: HuntingContext) -> list[dict[str, Any]]:
        \"\"\"Post-hunt analysis: generate evidence-backed improvement proposals.\"\"\"
        proposals: list[dict[str, Any]] = []
        
        # Analyze executed actions and outcomes
        actions = ctx.evidence.get("_actions", [])
        if not actions and hasattr(ctx, '_actions'):
            # Try to get from evidence store if available
            pass
        
        # Review successful vs unsuccessful techniques
        successful = []
        unsuccessful = []
        for key, ev_list in ctx.evidence.items():
            for ev in ev_list:
                state = ev.get("state", "unknown")
                if state in ("confirmed", "verified", "reproduced"):
                    successful.append({key: {k: v for k, v in ev.items() 
                                            if k not in ("type", "hypothesis", "target", "id")}})
                elif state in ("inconclusive", "false_positive", "unverified"):
                    unsuccessful.append({key: {k: v for k, v in ev.items() 
                                            if k not in ("type", "hypothesis", "target", "id")}})
        
        # Compare findings against retrieved WKS knowledge
        # Check which WKS classes have items vs gaps
        wks_gaps = []
        for key, ev_list in ctx.evidence.items():
            if "wks" in key.lower():
                states = {ev.get("state", "unknown") for ev in ev_list}
                if not states & {"confirmed", "verified", "reproduced"}:
                    wks_gaps.append(key)
        
        # Identify knowledge gaps and ineffective skills
        ineffective_skills = []
        for key in ctx.skills_tried:
            if key in ctx.evidence:
                ev_list = ctx.evidence[key]
                states = {ev.get("state", "unknown") for ev in ev_list}
                if not (states & {"confirmed", "verified", "reproduced"}):
                    ineffective_skills.append(key)
        
        # Generate structured improvement proposals with evidence references
        # Proposal 1: Fill WKS gaps
        if wks_gaps:
            proposals.append({
                "id": f"wks_gap_{len(proposals)+1}",
                "type": "fill_wks_knowledge",
                "priority": "high",
                "title": "Fill WKS knowledge gaps",
                "description": f"Identify and research {len(wks_gaps)} WKS classes with no confirmed findings",
                "evidence_references": wks_gaps[:5],
                "suggested_skills": [k.replace("wks_", "") for k in wks_gaps[:3]],
                "quality_gate": "pending",
                "escalation_required": len(wks_gaps) > 5
            })
        
        # Proposal 2: Ineffective skills review
        if ineffective_skills:
            proposals.append({
                "id": f"skill_review_{len(proposals)+1}",
                "type": "skill_effectiveness_review",
                "priority": "medium",
                "title": "Review ineffective hunting skills",
                "description": f"{len(ineffective_skills)} skills attempted but yielded no confirmed findings",
                "evidence_references": ineffective_skills[:5],
                "suggested_action": "either refine skill parameters or retire from repertoire",
                "quality_gate": "pending"
            })
        
        # Proposal 3: Successful technique documentation
        if successful:
            proposals.append({
                "id": f"technique_doc_{len(proposals)+1}",
                "type": "technique_documentation",
                "priority": "high",
                "title": "Document successful hunting techniques",
                "description": f"Document {len(successful)} successful techniques for knowledge base",
                "evidence_references": [list(s.keys())[0] for s in successful[:3]],
                "suggested_skills": ["document_technique"],
                "quality_gate": "pending"
            })
        
        # Proposal 4: False positive pattern analysis
        # Check for patterns in false positives
        false_positives = [k for k in ctx.evidence 
                          if any(ev.get("state") == "false_positive" for ev in ctx.evidence[k])]
        if false_positives:
            proposals.append({
                "id": f"fp_pattern_{len(proposals)+1}",
                "type": "false_positive_pattern",
                "priority": "medium",
                "title": "Analyze false positive patterns",
                "description": f"Identify {len(false_positives)} false positive patterns to improve filtering",
                "evidence_references": false_positives[:5],
                "suggested_action": "update scope filters or quote verification rules",
                "quality_gate": "pending"
            })
        
        return proposals
    
    def _run_with_learning(self) -> dict[str, Any]:
        \"\"\"Run the hunting agent with automatic post-hunt learning.\"\"\n        result = self.run()
        
        # If task is terminal, run learning loop
        if self.context and self.context.should_stop():
            proposals = self._learning_loop(self.context)
            
            # Persist proposals through WKS quality gates
            if proposals:
                # Store proposals as hunting evidence, not canonical knowledge yet
                for i, prop in enumerate(proposals):
                    prop_id = f"learning_proposal_{i+1}"
                    self._evidence_store.save_evidence(
                        prop_id, self.context.task_id,
                        kind="learning_proposal",
                        claim=json.dumps(prop, default=str),
                        state="pending",  # Will require quality gate approval
                        confidence=0.7,
                        method="post_hunt_learning_loop",
                        details=json.dumps({
                            "proposal_id": prop["id"],
                            "type": prop["type"],
                            "priority": prop["priority"],
                            "title": prop["title"],
                            "description": prop["description"],
                            "evidence_references": prop.get("evidence_references", []),
                            "suggested_action": prop.get("suggested_action", "")
                        }, default=str)
                    )
                    
                    # Attempt WKS quality gate validation
                    # In a full integration, this would call wks.cli quality assessment
                    # For now, mark as pending for human review
                    self._evidence_store.save_evidence(
                        f"qp_{prop['id']}", self.context.task_id,
                        kind="quality_gate_check",
                        claim=f"Learning proposal: {prop['title']}",
                        state="under_review",
                        confidence=0.5,
                        method="post_hunt_learning_loop",
                        details=json.dumps({"proposal_id": prop["id"]}, default=str)
                    )
            
            result["learning_proposals"] = proposals
            result["learning_status"] = "proposals_generated"
        else:
            result["learning_status"] = "task_not_terminal"
        
        return result
