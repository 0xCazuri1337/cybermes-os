"""Reporter Agent - Knowledge capture and report generation."""

from __future__ import annotations

import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .base import BaseAgent, AgentConfig
from ..blackboard import Blackboard, TaskAssignment, TaskResult, TaskStatus, AgentRole


class ReporterAgent(BaseAgent):
    """
    Reporter Agent - Generates reports and ingests findings to WKS.

    Handles:
    - WKS ingestion of verified findings
    - Markdown report generation
    - Program submission preparation
    """

    PHASE_HANDLERS = {
        "wks_ingest": "_handle_wks_ingest",
        "markdown_report": "_handle_markdown_report",
        "program_submission": "_handle_program_submission",
    }

    def __init__(
        self,
        config: AgentConfig,
        blackboard: Blackboard,
        consensus=None
    ):
        super().__init__(config, blackboard, consensus)
        self.wks_root = config.config.get("wks_root", "C:/Users/Administrator/.hermes/cyber-v3")

    def _on_start(self) -> None:
        self.write_knowledge("reporter.status", "ready", tags=["reporter", "status"])
        self.write_knowledge("reporter.capabilities", list(self.PHASE_HANDLERS.keys()), tags=["reporter", "capabilities"])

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

    def _handle_wks_ingest(self, task: TaskAssignment) -> TaskResult:
        """Ingest verified findings into WKS."""
        # Read promotion candidates from verifier
        promo_data = None
        for key, entry in self.blackboard.get_all_knowledge().items():
            if key.startswith("verifier.promotions.") and entry.tags and "promotions" in entry.tags:
                promo_data = entry.value
                break

        if not promo_data:
            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.FAILED,
                error="No promotion candidates found",
                agent_id=self.agent_id
            )

        promoted = promo_data.get("promoted", [])
        if not promoted:
            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.COMPLETED,
                artifacts=[],
                metrics={"ingested": 0},
                agent_id=self.agent_id
            )

        artifacts_dir = Path(task.inputs.get("artifacts_dir", "."))
        ingest_dir = artifacts_dir / "ingest"
        ingest_dir.mkdir(parents=True, exist_ok=True)

        ingested_items = []
        for candidate in promoted:
            item = candidate.get("item", {})
            # Write item to file for ingest
            item_file = ingest_dir / f"{item.get('item_key', 'unknown')}.json"
            item_file.write_text(json.dumps({"items": [item]}, indent=2), encoding="utf-8")

            # Run ingest
            try:
                result = subprocess.run(
                    ["python", "-m", "wks.ingest", str(item_file)],
                    cwd=self.wks_root,
                    capture_output=True,
                    text=True,
                    timeout=60
                )

                success = "promoted" in result.stdout.lower() or "high_confidence" in result.stdout.lower()
                ingested_items.append({
                    "item_key": item.get("item_key"),
                    "file": str(item_file),
                    "success": success,
                    "output": result.stdout
                })
            except Exception as e:
                ingested_items.append({
                    "item_key": item.get("item_key"),
                    "file": str(item_file),
                    "success": False,
                    "error": str(e)
                })

        # Run reconcile to update projections
        try:
            subprocess.run(
                ["python", "-m", "wks.reconcile", "--apply"],
                cwd=self.wks_root,
                capture_output=True,
                text=True,
                timeout=60
            )
        except Exception:
            pass

        ingest_file = artifacts_dir / "ingest_results.json"
        ingest_file.write_text(json.dumps(ingested_items, indent=2), encoding="utf-8")

        self.write_knowledge(f"reporter.ingest.{task.task_id}", {
            "results": ingested_items,
            "file": str(ingest_file)
        }, tags=["reporter", "ingest", task.task_id])

        return TaskResult(
            task_id=task.task_id,
            status=TaskStatus.COMPLETED,
            artifacts=[str(ingest_file)] + [i["file"] for i in ingested_items],
            metrics={"ingested": len([i for i in ingested_items if i.get("success")])},
            provenance={"tool": "wks.ingest", "phase": "wks_ingest"},
            agent_id=self.agent_id
        )

    def _handle_markdown_report(self, task: TaskAssignment) -> TaskResult:
        """Generate markdown report from mission results."""
        artifacts_dir = Path(task.inputs.get("artifacts_dir", "."))
        mission_id = task.inputs.get("mission_id", "unknown")

        # Gather all mission data
        report_sections = []

        # Mission info
        report_sections.append(f"# Mission Report: {mission_id}\n")
        report_sections.append(f"**Objective**: {task.inputs.get('objective', 'N/A')}\n")
        report_sections.append(f"**Generated**: {datetime.now(timezone.utc).isoformat()}\n")

        # Recon results
        recon_data = {}
        for key, entry in self.blackboard.get_all_knowledge().items():
            if key.startswith("recon.") and entry.tags:
                phase = entry.tags[1] if len(entry.tags) > 1 else "unknown"
                recon_data[phase] = entry.value

        if recon_data:
            report_sections.append("## Reconnaissance Results\n")
            for phase, data in recon_data.items():
                report_sections.append(f"### {phase}\n")
                if "total_found" in data:
                    report_sections.append(f"- Total found: {data['total_found']}\n")
                if "in_scope" in data:
                    report_sections.append(f"- In scope: {data['in_scope']}\n")
                if "metrics" in data:
                    for k, v in data["metrics"].items():
                        report_sections.append(f"- {k}: {v}\n")
                report_sections.append("\n")

        # Exploit results
        exploit_data = {}
        for key, entry in self.blackboard.get_all_knowledge().items():
            if key.startswith("exploit.") and entry.tags:
                phase = entry.tags[1] if len(entry.tags) > 1 else "unknown"
                exploit_data[phase] = entry.value

        if exploit_data:
            report_sections.append("## Exploitation Results\n")
            for phase, data in exploit_data.items():
                report_sections.append(f"### {phase}\n")
                if "metrics" in data:
                    for k, v in data["metrics"].items():
                        report_sections.append(f"- {k}: {v}\n")
                report_sections.append("\n")

        # Verification results
        verif_data = {}
        for key, entry in self.blackboard.get_all_knowledge().items():
            if key.startswith("verifier.") and entry.tags:
                phase = entry.tags[1] if len(entry.tags) > 1 else "unknown"
                verif_data[phase] = entry.value

        if verif_data:
            report_sections.append("## Verification Results\n")
            for phase, data in verif_data.items():
                report_sections.append(f"### {phase}\n")
                if "metrics" in data:
                    for k, v in data["metrics"].items():
                        report_sections.append(f"- {k}: {v}\n")
                report_sections.append("\n")

        # Ingest results
        ingest_data = {}
        for key, entry in self.blackboard.get_all_knowledge().items():
            if key.startswith("reporter.ingest.") and entry.tags:
                ingest_data = entry.value
                break

        if ingest_data:
            report_sections.append("## Knowledge Base Ingestion\n")
            results = ingest_data.get("results", [])
            report_sections.append(f"- Items ingested: {len([r for r in results if r.get('success')])}/{len(results)}\n\n")

        # Write report
        report_file = artifacts_dir / f"report_{mission_id}.md"
        report_file.write_text("".join(report_sections), encoding="utf-8")

        self.write_knowledge(f"reporter.report.{task.task_id}", {
            "file": str(report_file),
            "mission_id": mission_id
        }, tags=["reporter", "report", task.task_id])

        return TaskResult(
            task_id=task.task_id,
            status=TaskStatus.COMPLETED,
            artifacts=[str(report_file)],
            metrics={"report_generated": True},
            provenance={"tool": "reporter", "phase": "markdown_report"},
            agent_id=self.agent_id
        )

    def _handle_program_submission(self, task: TaskAssignment) -> TaskResult:
        """Prepare program submission package (placeholder)."""
        # This would prepare HackerOne/Bugcrowd/Intigriti submission
        # For now, just create a submission template

        artifacts_dir = Path(task.inputs.get("artifacts_dir", "."))
        mission_id = task.inputs.get("mission_id", "unknown")

        # Read the report
        report_file = artifacts_dir / f"report_{mission_id}.md"
        if not report_file.exists():
            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.FAILED,
                error="Report not found",
                agent_id=self.agent_id
            )

        # Create submission template
        submission = {
            "mission_id": mission_id,
            "report_file": str(report_file),
            "platform": task.inputs.get("platform", "unknown"),
            "program": task.inputs.get("program", "unknown"),
            "title": f"Vulnerability Report - {mission_id}",
            "severity": "high",  # Would be determined from findings
            "description": report_file.read_text(encoding="utf-8")[:5000],
            "impact": "To be filled by human",
            "reproduction_steps": "See report",
            "remediation": "See report",
            "attachments": [],
            "status": "draft"
        }

        submission_file = artifacts_dir / f"submission_{mission_id}.json"
        submission_file.write_text(json.dumps(submission, indent=2), encoding="utf-8")

        self.write_knowledge(f"reporter.submission.{task.task_id}", {
            "file": str(submission_file),
            "submission": submission
        }, tags=["reporter", "submission", task.task_id])

        return TaskResult(
            task_id=task.task_id,
            status=TaskStatus.COMPLETED,
            artifacts=[str(submission_file)],
            metrics={"submission_prepared": True},
            provenance={"tool": "reporter", "phase": "program_submission"},
            agent_id=self.agent_id
        )