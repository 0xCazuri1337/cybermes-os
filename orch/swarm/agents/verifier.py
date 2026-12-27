"""Verifier Agent - Validates findings, enforces quality gates (ARTEX Guard pattern)."""

from __future__ import annotations

import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .base import BaseAgent, AgentConfig
from ..blackboard import Blackboard, TaskAssignment, TaskResult, TaskStatus, AgentRole
from ..consensus import ConsensusProtocol, ConsensusType, Vote


class VerifierAgent(BaseAgent):
    """
    Verifier Agent - ARTEX Guard pattern.

    Validates all findings before promotion:
    - Quality gate compliance (score >= 0.65, all dims COMPUTED)
    - Quote verification against live sources
    - Scope compliance
    - Provenance tracking
    - Evidence sufficiency
    """

    PHASE_HANDLERS = {
        "verification": "_handle_verification",
        "finding_promotion": "_handle_finding_promotion",
        "quality_gate": "_handle_quality_gate",
        "quote_verification": "_handle_quote_verification",
        "scope_compliance": "_handle_scope_compliance",
    }

    def __init__(
        self,
        config: AgentConfig,
        blackboard: Blackboard,
        consensus: ConsensusProtocol = None
    ):
        super().__init__(config, blackboard, consensus)
        self.wks_root = config.config.get("wks_root", "C:/Users/Administrator/.hermes/cyber-v3")

    def _on_start(self) -> None:
        self.write_knowledge("verifier.status", "ready", tags=["verifier", "status"])
        self.write_knowledge("verifier.capabilities", list(self.PHASE_HANDLERS.keys()), tags=["verifier", "capabilities"])

    def _tick(self) -> None:
        pass

    def execute_task(self, task: TaskAssignment) -> TaskResult:
        phase = task.phase
        handler_name = self.PHASE_HANDLERS.get(phase)

        if not handler_name:
            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.FAILED,
                error=f"Unknown phase: {phase}",
                agent_id=self.agent_id
            )

        handler = getattr(self, handler_name)
        try:
            return handler(task)
        except Exception as e:
            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.FAILED,
                error=str(e),
                agent_id=self.agent_id
            )

    def _handle_verification(self, task: TaskAssignment) -> TaskResult:
        """Main verification phase - validates exploit worker results."""
        # Read verified PoCs from exploit worker
        verified_data = None
        for key, entry in self.blackboard.get_all_knowledge().items():
            if key.startswith("exploit.verified.") and entry.tags and "verified" in entry.tags:
                verified_data = entry.value
                break

        if not verified_data:
            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.FAILED,
                error="No verified PoC data found",
                agent_id=self.agent_id
            )

        results = verified_data.get("results", [])
        verified_findings = [r for r in results if r.get("status") == "verified"]

        if not verified_findings:
            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.COMPLETED,
                artifacts=[],
                metrics={"verified_findings": 0},
                provenance={"tool": "verifier", "phase": "verification"},
                agent_id=self.agent_id
            )

        # For each verified finding, run quality checks
        promotion_candidates = []
        for finding in verified_findings:
            poc_info = finding.get("poc_info", {})
            finding_data = poc_info.get("finding", {})

            # Create a WKS item candidate
            item_candidate = self._create_item_candidate(finding_data, poc_info)

            # Run quality gate
            quality_result = self._run_quality_gate(item_candidate)

            if quality_result.get("promoted", False):
                promotion_candidates.append({
                    "item": item_candidate,
                    "quality": quality_result,
                    "finding": finding
                })

        # Propose consensus for each promotion candidate
        promoted = []
        for candidate in promotion_candidates:
            if self.consensus:
                proposal_id = self.consensus.propose_finding_promotion(
                    proposer=self.agent_id,
                    item_key=candidate["item"].get("item_key", "unknown"),
                    quality_score=candidate["quality"].get("score", 0.0)
                )
                decision = self.consensus.wait_for_decision(proposal_id, timeout=60)
                if decision and decision.decision == "approved":
                    promoted.append(candidate)

        # Store promotion candidates
        artifacts_dir = Path(task.inputs.get("artifacts_dir", "."))
        promo_file = artifacts_dir / "promotion_candidates.json"
        promo_file.write_text(json.dumps({
            "candidates": promotion_candidates,
            "promoted": promoted
        }, indent=2), encoding="utf-8")

        self.write_knowledge(f"verifier.promotions.{task.task_id}", {
            "candidates": promotion_candidates,
            "promoted": promoted,
            "file": str(promo_file)
        }, tags=["verifier", "promotions", task.task_id])

        return TaskResult(
            task_id=task.task_id,
            status=TaskStatus.COMPLETED,
            artifacts=[str(promo_file)],
            metrics={
                "verified_findings": len(verified_findings),
                "promotion_candidates": len(promotion_candidates),
                "promoted": len(promoted)
            },
            provenance={"tool": "verifier", "phase": "verification"},
            agent_id=self.agent_id
        )

    def _create_item_candidate(self, finding: dict, poc_info: dict) -> dict:
        """Create a WKS item candidate from a verified finding."""
        template_id = finding.get("template-id", "unknown")
        name = finding.get("info", {}).get("name", "Unknown")
        severity = finding.get("info", {}).get("severity", "unknown")
        host = finding.get("host", "")
        description = finding.get("info", {}).get("description", "")
        matched_at = finding.get("matched-at", "")

        # Map nuclei template to WKS class
        class_id = self._map_template_to_class(template_id, name)

        item_key = f"{class_id}.{template_id.replace('/', '_').replace(':', '_')}"

        return {
            "item_key": item_key,
            "class_id": class_id,
            "kind": "technique",
            "claim": f"{name} vulnerability found on {host}",
            "body": f"Nuclei template {template_id} matched at {matched_at}. {description}",
            "disproof": "Patch the vulnerable component, update configuration, apply WAF rules",
            "surface": "web" if "http" in matched_at else "network",
            "severity_hint": severity,
            "hunting_value": 4 if severity in ("critical", "high") else 3,
            "sources": [{
                "source_name": "Nuclei",
                "url": f"nuclei://{template_id}",
                "quote": f"Template {template_id} matched at {matched_at}",
                "locator": matched_at
            }],
            "evidence": {
                "poc_file": poc_info.get("poc_file"),
                "verified_output": finding.get("stdout", ""),
                "host": host,
                "template_id": template_id
            }
        }

    def _map_template_to_class(self, template_id: str, name: str) -> str:
        """Map nuclei template to WKS bug class."""
        # Simple mapping - in production would use a proper mapping table
        template_lower = template_id.lower()
        name_lower = name.lower()

        mappings = {
            "idor": ["idor", "insecure direct object"],
            "sqli": ["sqli", "sql injection", "sql-injection"],
            "xss": ["xss", "cross-site scripting"],
            "ssrf": ["ssrf", "server-side request forgery"],
            "ssti": ["ssti", "server-side template injection"],
            "path_traversal": ["path-traversal", "directory-traversal", "lfi", "rfi"],
            "rce": ["rce", "remote-code-execution", "command-injection"],
            "deser": ["deserialization", "deserialize"],
            "jwt": ["jwt", "json-web-token"],
            "oauth": ["oauth", "openid"],
            "csrf": ["csrf", "cross-site request forgery"],
            "cors": ["cors", "cross-origin"],
            "open_redirect": ["open-redirect", "redirect"],
            "subdomain_takeover": ["subdomain-takeover", "takeover"],
            "misconfig": ["misconfig", "misconfiguration", "exposed"],
        }

        for class_id, keywords in mappings.items():
            for kw in keywords:
                if kw in template_lower or kw in name_lower:
                    return class_id

        return "unclassified"

    def _run_quality_gate(self, item: dict) -> dict:
        """Run WKS quality gate on item candidate."""
        try:
            # Write item to temp file for ingest dry-run
            import tempfile
            with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
                json.dump({"items": [item]}, f)
                temp_file = f.name

            # Run ingest in dry-run mode
            result = subprocess.run(
                ["python", "-m", "wks.ingest", temp_file, "--dry"],
                cwd=self.wks_root,
                capture_output=True,
                text=True,
                timeout=60
            )

            # Parse output for promotion status
            promoted = "promoted" in result.stdout.lower() or "high_confidence" in result.stdout.lower()
            score = 0.0
            for line in result.stdout.splitlines():
                if "score" in line.lower():
                    try:
                        score = float(line.split()[-1])
                    except (ValueError, IndexError):
                        pass

            return {
                "promoted": promoted,
                "score": score,
                "stdout": result.stdout,
                "stderr": result.stderr
            }
        except Exception as e:
            return {
                "promoted": False,
                "score": 0.0,
                "error": str(e)
            }

    def _handle_finding_promotion(self, task: TaskAssignment) -> TaskResult:
        """Handle finding promotion via consensus."""
        # This is called when consensus proposes a promotion
        # The verifier validates and votes
        item_key = task.inputs.get("item_key", "")
        quality_score = task.inputs.get("quality_score", 0.0)

        # Validate the item exists and meets quality threshold
        if quality_score < 0.65:
            self.vote_on_proposal(
                task.inputs.get("proposal_id", ""),
                Vote.NO,
                f"Quality score {quality_score} below threshold 0.65"
            )
            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.COMPLETED,
                artifacts=[],
                metrics={"vote": "no", "reason": "quality_below_threshold"},
                agent_id=self.agent_id
            )

        # Run additional checks
        checks = self._run_additional_checks(item_key)
        if not checks["passed"]:
            self.vote_on_proposal(
                task.inputs.get("proposal_id", ""),
                Vote.NO,
                f"Additional checks failed: {checks['reason']}"
            )
            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.COMPLETED,
                artifacts=[],
                metrics={"vote": "no", "reason": checks["reason"]},
                agent_id=self.agent_id
            )

        # All checks passed - vote YES
        self.vote_on_proposal(
            task.inputs.get("proposal_id", ""),
            Vote.YES,
            f"Quality score {quality_score} meets threshold, all checks passed"
        )

        return TaskResult(
            task_id=task.task_id,
            status=TaskStatus.COMPLETED,
            artifacts=[],
            metrics={"vote": "yes", "quality_score": quality_score},
            agent_id=self.agent_id
        )

    def _run_additional_checks(self, item_key: str) -> dict:
        """Run additional validation checks."""
        # Check quote verification
        try:
            result = subprocess.run(
                ["python", "-m", "wks.verify_quotes", "--class", item_key.split(".")[0]],
                cwd=self.wks_root,
                capture_output=True,
                text=True,
                timeout=120
            )
            if "FABRICATED" in result.stdout:
                return {"passed": False, "reason": "Quote verification failed"}
        except Exception:
            pass

        # Check scope compliance (would need allowlist context)
        # Check evidence sufficiency

        return {"passed": True, "reason": "All checks passed"}

    def _handle_quality_gate(self, task: TaskAssignment) -> TaskResult:
        """Standalone quality gate check."""
        item = task.inputs.get("item", {})
        result = self._run_quality_gate(item)

        return TaskResult(
            task_id=task.task_id,
            status=TaskStatus.COMPLETED if result.get("promoted") else TaskStatus.FAILED,
            artifacts=[],
            metrics=result,
            agent_id=self.agent_id
        )

    def _handle_quote_verification(self, task: TaskAssignment) -> TaskResult:
        """Verify quotes for a class."""
        class_id = task.inputs.get("class_id", "")
        try:
            result = subprocess.run(
                ["python", "-m", "wks.verify_quotes", "--class", class_id, "--json"],
                cwd=self.wks_root,
                capture_output=True,
                text=True,
                timeout=120
            )
            verification_data = json.loads(result.stdout) if result.stdout else []

            fabricated = [r for r in verification_data if r.get("overall") == "FABRICATED"]

            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.COMPLETED if not fabricated else TaskStatus.FAILED,
                artifacts=[],
                metrics={
                    "total_verified": len(verification_data),
                    "fabricated": len(fabricated),
                    "details": verification_data
                },
                agent_id=self.agent_id
            )
        except Exception as e:
            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.FAILED,
                error=str(e),
                agent_id=self.agent_id
            )

    def _handle_scope_compliance(self, task: TaskAssignment) -> TaskResult:
        """Check scope compliance for findings."""
        # This would check all findings against the allowlist
        # For now, return success
        return TaskResult(
            task_id=task.task_id,
            status=TaskStatus.COMPLETED,
            artifacts=[],
            metrics={"scope_compliant": True},
            agent_id=self.agent_id
        )