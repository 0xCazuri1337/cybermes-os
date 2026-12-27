"""Planner Agent - Mission decomposition and task orchestration (ARTEX/PentAGI style)."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional
from pathlib import Path

from .base import BaseAgent, AgentConfig, AgentState
from ..blackboard import Blackboard, TaskAssignment, TaskResult, TaskStatus, AgentRole
from ..consensus import ConsensusProtocol, ConsensusType


# Mission phase definitions (matching OMH orchestration.md)
MISSION_PHASES = {
    "reconnaissance": {
        "name": "reconnaissance",
        "description": "Passive and active reconnaissance",
        "sub_phases": ["subdomain_enum", "http_probe", "url_collection", "tech_detect"],
        "tools": ["subfinder", "httpx", "katana", "gau"],
        "outputs": ["subdomains.txt", "live.txt", "urls.txt", "tech.json"],
        "estimated_time": 300,
        "dependencies": []
    },
    "vulnerability_scanning": {
        "name": "vulnerability_scanning",
        "description": "Automated vulnerability scanning",
        "sub_phases": ["nuclei_scan", "custom_checks"],
        "tools": ["nuclei"],
        "outputs": ["nuclei.json"],
        "estimated_time": 600,
        "dependencies": ["reconnaissance"]
    },
    "exploitation": {
        "name": "exploitation",
        "description": "Exploit development and verification",
        "sub_phases": ["chain_lookup", "poc_generation", "verification"],
        "tools": ["wks.cli", "custom_poc"],
        "outputs": ["poc.py", "chain.json", "evidence.json"],
        "estimated_time": 900,
        "dependencies": ["vulnerability_scanning"]
    },
    "post_exploitation": {
        "name": "post_exploitation",
        "description": "Lateral movement, privilege escalation, persistence",
        "sub_phases": ["lateral_movement", "priv_esc", "persistence", "data_exfil"],
        "tools": ["impacket", "bloodhound", "custom"],
        "outputs": ["loot.json", "paths.json"],
        "estimated_time": 1200,
        "dependencies": ["exploitation"]
    },
    "sandbox_verification": {
        "name": "sandbox_verification",
        "description": "Secure PoC execution and verification in sandbox",
        "sub_phases": ["poc_execution", "poc_verification", "artifact_collection"],
        "tools": ["sandbox"],
        "outputs": ["sandbox_executions.json", "verification_results.json", "artifact_manifest.json"],
        "estimated_time": 300,
        "dependencies": ["exploitation"]
    },
    "graph_analysis": {
        "name": "graph_analysis",
        "description": "Attack path mapping and knowledge graph operations",
        "sub_phases": ["graph_sync", "attack_path_discovery", "exploit_chain_mapping", "credential_mapping", "technique_mapping"],
        "tools": ["neo4j"],
        "outputs": ["attack_paths.json", "graph_stats.json"],
        "estimated_time": 300,
        "dependencies": ["exploitation"]
    },
    "reporting": {
        "name": "reporting",
        "description": "Knowledge capture and report generation",
        "sub_phases": ["wks_ingest", "markdown_report", "program_submission"],
        "tools": ["wks.ingest", "wks.reconcile", "catalog_web"],
        "outputs": ["report.md", "wks_items.json"],
        "estimated_time": 300,
        "dependencies": ["exploitation"]
    }
}


@dataclass
class MissionPlan:
    """Complete mission plan with phase DAG."""
    mission_id: str
    objective: str
    scope: dict[str, Any]
    phases: list[dict] = field(default_factory=list)
    artifacts_dir: str = ""
    credentials_ref: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    status: str = "planned"  # planned, executing, completed, failed
    current_phase: str = ""


class PlannerAgent(BaseAgent):
    """
    Planner Agent - Decomposes objectives into executable phase DAG.

    ARTEX-style planner: Takes a mission objective and creates a structured
    plan with phases, dependencies, success criteria, and task assignments.
    """

    def __init__(
        self,
        config: AgentConfig,
        blackboard: Blackboard,
        consensus: ConsensusProtocol = None
    ):
        super().__init__(config, blackboard, consensus)
        self.wks_root = config.config.get("wks_root", "C:/Users/Administrator/.hermes/cyber-v3")
        self._active_mission: Optional[MissionPlan] = None
        self._phase_templates = MISSION_PHASES

    def _on_start(self) -> None:
        """Initialize planner."""
        self.write_knowledge("planner.status", "ready", tags=["planner", "status"])
        self.write_knowledge("planner.phases_available", list(self._phase_templates.keys()), tags=["planner", "phases"])

    def _tick(self) -> None:
        """Periodic planner work - check for new missions, monitor progress."""
        # Check for mission requests in knowledge base
        mission_request = self.read_knowledge("mission.request")
        if mission_request and mission_request.value.get("status") == "pending":
            self._create_mission_plan(mission_request.value)
            mission_request.value["status"] = "planned"
            self.write_knowledge("mission.request", mission_request.value, tags=["mission", "request"])

        # Monitor active mission progress
        if self._active_mission:
            self._monitor_mission_progress()

    def _create_mission_plan(self, request: dict) -> MissionPlan:
        """Create a mission plan from a natural language request."""
        objective = request.get("objective", "")
        scope = request.get("scope", {})
        artifacts_dir = request.get("artifacts_dir", "")
        credentials_ref = request.get("credentials_ref", "")

        # Generate mission ID
        mission_id = f"mission_{uuid.uuid4().hex[:12]}"

        # Determine phases based on objective
        phases = self._select_phases(objective)

        # Build phase DAG with tasks
        phase_tasks = []
        for phase_name in phases:
            phase_template = self._phase_templates.get(phase_name, {})
            phase_tasks.append({
                "name": phase_name,
                "template": phase_template,
                "status": "pending",
                "tasks": self._decompose_phase(phase_name, phase_template, scope, artifacts_dir)
            })

        plan = MissionPlan(
            mission_id=mission_id,
            objective=objective,
            scope=scope,
            phases=phase_tasks,
            artifacts_dir=artifacts_dir,
            credentials_ref=credentials_ref
        )

        self._active_mission = plan

        # Store plan in knowledge base
        self.write_knowledge(f"mission.{mission_id}.plan", plan.__dict__, tags=["mission", "plan", mission_id])
        self.write_knowledge("mission.active", mission_id, tags=["mission", "active"])

        # Post initial tasks to blackboard
        self._post_phase_tasks(plan, phase_tasks[0]["name"] if phase_tasks else None)

        return plan

    def _select_phases(self, objective: str) -> list[str]:
        """Select relevant phases based on objective."""
        objective_lower = objective.lower()
        phases = []

        # Always start with reconnaissance
        if any(kw in objective_lower for kw in ["recon", "enumerate", "discover", "scan", "find"]):
            phases.append("reconnaissance")

        # Vulnerability scanning
        if any(kw in objective_lower for kw in ["vuln", "vulnerability", "scan", "nuclei", "exploit", "attack"]):
            if "reconnaissance" not in phases:
                phases.append("reconnaissance")
            phases.append("vulnerability_scanning")

        # Exploitation
        if any(kw in objective_lower for kw in ["exploit", "poc", "proof", "chain", "weaponize"]):
            if "vulnerability_scanning" not in phases:
                phases.append("vulnerability_scanning")
            phases.append("exploitation")

        # Post-exploitation
        if any(kw in objective_lower for kw in ["lateral", "privilege", "escalation", "persist", "post"]):
            if "exploitation" not in phases:
                phases.append("exploitation")
            phases.append("post_exploitation")

        # Reporting (always at the end)
        if any(kw in objective_lower for kw in ["report", "document", "ingest", "submit"]):
            phases.append("reporting")

        # Default: full cycle
        if not phases:
            phases = ["reconnaissance", "vulnerability_scanning", "exploitation", "reporting"]

        return phases

    def _decompose_phase(
        self,
        phase_name: str,
        template: dict,
        scope: dict,
        artifacts_dir: str
    ) -> list[dict]:
        """Decompose a phase into individual tasks."""
        tasks = []
        sub_phases = template.get("sub_phases", [phase_name])

        for i, sub_phase in enumerate(sub_phases):
            task_id = f"{phase_name}_{sub_phase}_{uuid.uuid4().hex[:8]}"
            dependencies = []

            # Add dependency on previous sub-phase
            if i > 0:
                dependencies.append(f"{phase_name}_{sub_phases[i-1]}_{uuid.uuid4().hex[:8]}")

            # Add dependency on parent phase dependencies
            for dep_phase in template.get("dependencies", []):
                # This would need the actual task IDs from the dependency phase
                pass

            task = {
                "task_id": task_id,
                "phase": sub_phase,
                "role": self._get_role_for_phase(sub_phase),
                "inputs": {
                    "scope": scope,
                    "artifacts_dir": artifacts_dir,
                    "phase": sub_phase,
                    "parent_phase": phase_name
                },
                "success_criteria": self._get_success_criteria(sub_phase),
                "dependencies": dependencies,
                "timeout": template.get("estimated_time", 300),
                "priority": 10 - i  # Earlier sub-phases higher priority
            }
            tasks.append(task)

        return tasks

    def _get_role_for_phase(self, phase: str) -> AgentRole:
        """Map phase to agent role."""
        phase_roles = {
            "subdomain_enum": AgentRole.RECON_WORKER,
            "http_probe": AgentRole.RECON_WORKER,
            "url_collection": AgentRole.RECON_WORKER,
            "tech_detect": AgentRole.RECON_WORKER,
            "nuclei_scan": AgentRole.RECON_WORKER,
            "custom_checks": AgentRole.RECON_WORKER,
            "chain_lookup": AgentRole.EXPLOIT_WORKER,
            "poc_generation": AgentRole.EXPLOIT_WORKER,
            "verification": AgentRole.VERIFIER,
            "lateral_movement": AgentRole.EXPLOIT_WORKER,
            "priv_esc": AgentRole.EXPLOIT_WORKER,
            "persistence": AgentRole.EXPLOIT_WORKER,
            "data_exfil": AgentRole.EXPLOIT_WORKER,
            "poc_execution": AgentRole.SANDBOX_WORKER,
            "poc_verification": AgentRole.SANDBOX_WORKER,
            "artifact_collection": AgentRole.SANDBOX_WORKER,
            "graph_sync": AgentRole.GRAPH_WORKER,
            "attack_path_discovery": AgentRole.GRAPH_WORKER,
            "exploit_chain_mapping": AgentRole.GRAPH_WORKER,
            "credential_mapping": AgentRole.GRAPH_WORKER,
            "technique_mapping": AgentRole.GRAPH_WORKER,
            "wks_ingest": AgentRole.REPORTER,
            "markdown_report": AgentRole.REPORTER,
            "program_submission": AgentRole.REPORTER
        }
        return phase_roles.get(phase, AgentRole.RECON_WORKER)

    def _get_success_criteria(self, phase: str) -> dict:
        """Get success criteria for a phase."""
        criteria = {
            "subdomain_enum": {"min_subdomains": 1},
            "http_probe": {"min_live_hosts": 1},
            "url_collection": {"min_urls": 10},
            "tech_detect": {"min_technologies": 1},
            "nuclei_scan": {"min_findings": 0},
            "chain_lookup": {"chains_found": 1},
            "poc_generation": {"poc_created": True},
            "verification": {"verified": True},
            "poc_execution": {"executed": True},
            "poc_verification": {"verified": True},
            "artifact_collection": {"artifacts_collected": 1},
            "graph_sync": {"synced": True},
            "attack_path_discovery": {"paths_found": 0},
            "exploit_chain_mapping": {"chains_mapped": 1},
            "credential_mapping": {"credentials_mapped": 0},
            "technique_mapping": {"techniques_created": 10},
            "wks_ingest": {"items_promoted": 1},
            "markdown_report": {"report_generated": True}
        }
        return criteria.get(phase, {"completed": True})

    def _post_phase_tasks(self, plan: MissionPlan, phase_name: str = None) -> None:
        """Post tasks for a specific phase (or next pending phase)."""
        if not plan:
            return

        if phase_name is None:
            # Find next pending phase
            for phase in plan.phases:
                if phase["status"] == "pending":
                    phase_name = phase["name"]
                    break

        if not phase_name:
            return

        # Find the phase
        phase_data = next((p for p in plan.phases if p["name"] == phase_name), None)
        if not phase_data:
            return

        # Post each task
        for task_data in phase_data["tasks"]:
            assignment = TaskAssignment(
                task_id=task_data["task_id"],
                phase=task_data["phase"],
                role=task_data["role"],
                inputs=task_data["inputs"],
                success_criteria=task_data["success_criteria"],
                dependencies=task_data["dependencies"],
                timeout=task_data["timeout"],
                priority=task_data["priority"]
            )
            self.blackboard.post_task(assignment)

        # Update phase status
        phase_data["status"] = "in_progress"
        plan.current_phase = phase_name
        self.write_knowledge(f"mission.{plan.mission_id}.plan", plan.__dict__, tags=["mission", "plan", plan.mission_id])

    def _monitor_mission_progress(self) -> None:
        """Monitor active mission and advance phases."""
        if not self._active_mission:
            return

        plan = self._active_mission
        current_phase_data = next((p for p in plan.phases if p["name"] == plan.current_phase), None)

        if not current_phase_data:
            return

        # Check if all tasks in current phase are complete
        all_complete = True
        any_failed = False

        for task_data in current_phase_data["tasks"]:
            result = self.blackboard.get_result(task_data["task_id"])
            if not result:
                all_complete = False
                break
            if result.status == TaskStatus.FAILED:
                any_failed = True
            if result.status != TaskStatus.COMPLETED:
                all_complete = False

        if any_failed:
            current_phase_data["status"] = "failed"
            plan.status = "failed"
            self.write_knowledge(f"mission.{plan.mission_id}.plan", plan.__dict__, tags=["mission", "plan", plan.mission_id])
            return

        if all_complete:
            current_phase_data["status"] = "completed"

            # Find next phase
            current_idx = next((i for i, p in enumerate(plan.phases) if p["name"] == plan.current_phase), -1)
            if current_idx + 1 < len(plan.phases):
                next_phase = plan.phases[current_idx + 1]
                self._post_phase_tasks(plan, next_phase["name"])
            else:
                # Mission complete
                plan.status = "completed"
                self.write_knowledge(f"mission.{plan.mission_id}.plan", plan.__dict__, tags=["mission", "plan", plan.mission_id])
                self.write_knowledge("mission.active", "", tags=["mission", "active"])

    def execute_task(self, task: TaskAssignment) -> TaskResult:
        """Planner doesn't execute tasks directly - it creates them."""
        # This shouldn't be called for planner tasks
        return TaskResult(
            task_id=task.task_id,
            status=TaskStatus.FAILED,
            error="Planner does not execute tasks",
            agent_id=self.agent_id
        )

    # --- Public API ---

    def create_mission(self, objective: str, scope: dict, artifacts_dir: str = "", credentials_ref: str = "") -> str:
        """Create a new mission from structured input."""
        request = {
            "objective": objective,
            "scope": scope,
            "artifacts_dir": artifacts_dir,
            "credentials_ref": credentials_ref,
            "status": "pending"
        }
        self.write_knowledge("mission.request", request, tags=["mission", "request"])
        return "mission.request"

    def get_active_mission(self) -> Optional[MissionPlan]:
        return self._active_mission

    def get_mission_status(self, mission_id: str) -> dict:
        plan_data = self.read_knowledge(f"mission.{mission_id}.plan")
        if plan_data:
            return plan_data.value
        return {"error": "Mission not found"}

    def abort_mission(self, mission_id: str, reason: str = "") -> bool:
        """Abort an active mission."""
        if self._active_mission and self._active_mission.mission_id == mission_id:
            self._active_mission.status = "aborted"
            self.write_knowledge(f"mission.{mission_id}.plan", self._active_mission.__dict__, tags=["mission", "plan", mission_id])
            return True
        return False