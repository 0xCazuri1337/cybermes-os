"""Swarm Coordinator - Main orchestration for multi-agent swarm."""

from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Callable

from .blackboard import Blackboard, TaskAssignment, TaskResult, TaskStatus, AgentRole, KnowledgeEntry
from .consensus import ConsensusProtocol, ConsensusType, ConsensusDecision, Vote
from .agents.planner import PlannerAgent, AgentConfig as PlannerAgentConfig
from .agents.recon_worker import ReconWorker
from .agents.exploit_worker import ExploitWorker
from .agents.verifier import VerifierAgent
from .agents.reporter import ReporterAgent
from .agents.graph_worker import GraphWorker
from .agents.sandbox_worker import SandboxWorker
from .agents.base import BaseAgent, AgentConfig


@dataclass
class SwarmConfig:
    """Configuration for the swarm coordinator."""
    wks_root: str = "C:/Users/Administrator/.hermes/cyber-v3"
    persist_dir: str = ""
    max_agents_per_role: int = 2
    default_timeout: int = 300
    enable_consensus: bool = True
    auto_start_agents: bool = True


class SwarmCoordinator:
    """
    Main swarm coordinator - manages agent lifecycle, mission execution,
    and inter-agent coordination.
    """

    def __init__(self, config: SwarmConfig = None):
        self.config = config or SwarmConfig()

        # Core components
        persist_path = None
        if self.config.persist_dir:
            persist_path = Path(self.config.persist_dir) / "blackboard.json"

        self.blackboard = Blackboard(persist_path=persist_path)
        self.consensus = ConsensusProtocol(blackboard=self.blackboard) if self.config.enable_consensus else None

        # Agent registry
        self._agents: dict[str, BaseAgent] = {}
        self._agent_configs: dict[str, AgentConfig] = {}
        self._lock = threading.RLock()
        self._running = False
        self._main_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

        # Mission state
        self._active_mission_id: Optional[str] = None

        # Callbacks
        self._callbacks: dict[str, list[Callable]] = {}

        # Stats
        self._stats = {
            "missions_started": 0,
            "missions_completed": 0,
            "missions_failed": 0,
            "tasks_posted": 0,
            "tasks_completed": 0,
            "consensus_proposals": 0,
            "start_time": datetime.now(timezone.utc).isoformat()
        }

    def start(self) -> None:
        """Start the swarm coordinator and all agents."""
        with self._lock:
            if self._running:
                return

            self._running = True
            self._stop_event.clear()

            # Create and start agents
            if self.config.auto_start_agents:
                self._create_default_agents()
                self._start_all_agents()

            # Start main coordination loop
            self._main_thread = threading.Thread(target=self._coordination_loop, daemon=True)
            self._main_thread.start()

            self._emit("started", {})

    def stop(self, timeout: float = 60.0) -> bool:
        """Stop the swarm coordinator and all agents."""
        with self._lock:
            if not self._running:
                return True

            self._running = False
            self._stop_event.set()

        # Stop all agents
        for agent in self._agents.values():
            agent.stop(timeout=timeout / max(len(self._agents), 1))

        # Wait for main thread
        if self._main_thread:
            self._main_thread.join(timeout=10)

        # Persist blackboard
        self.blackboard.persist()

        self._emit("stopped", {})
        return True

    def _create_default_agents(self) -> None:
        """Create default agent instances for each role."""
        agent_defs = [
            ("planner-001", AgentRole.PLANNER, PlannerAgent, {
                "capabilities": ["mission_planning", "task_decomposition", "phase_orchestration"],
                "wks_root": self.config.wks_root
            }),
            ("recon-worker-001", AgentRole.RECON_WORKER, ReconWorker, {
                "capabilities": ["subdomain_enum", "http_probe", "url_collection", "tech_detect", "nuclei_scan"],
                "wks_root": self.config.wks_root
            }),
            ("exploit-worker-001", AgentRole.EXPLOIT_WORKER, ExploitWorker, {
                "capabilities": ["chain_lookup", "poc_generation", "verification", "lateral_movement"],
                "wks_root": self.config.wks_root
            }),
            ("verifier-001", AgentRole.VERIFIER, VerifierAgent, {
                "capabilities": ["quality_gate", "quote_verification", "scope_compliance", "finding_promotion"],
                "wks_root": self.config.wks_root
            }),
            ("reporter-001", AgentRole.REPORTER, ReporterAgent, {
                "capabilities": ["wks_ingest", "markdown_report", "program_submission"],
                "wks_root": self.config.wks_root
            }),
            ("graph-worker-001", AgentRole.GRAPH_WORKER, GraphWorker, {
                "capabilities": ["graph_sync", "attack_path_discovery", "exploit_chain_mapping", "credential_mapping", "technique_mapping"],
                "wks_root": self.config.wks_root,
                "graph_config": {
                    "uri": "bolt://localhost:7687",
                    "username": "neo4j",
                    "password": "password",
                    "database": "neo4j"
                }
            }),
            ("sandbox-worker-001", AgentRole.SANDBOX_WORKER, SandboxWorker, {
                "capabilities": ["poc_execution", "poc_verification", "artifact_collection"],
                "wks_root": self.config.wks_root,
                "sandbox_config": {
                    "sandbox_type": "process",
                    "docker_image": "python:3.14-slim",
                    "timeout": 60,
                    "memory_limit": "512m"
                }
            }),
        ]

        for agent_id, role, agent_class, extra_config in agent_defs:
            config = AgentConfig(
                agent_id=agent_id,
                role=role,
                capabilities=extra_config.get("capabilities", []),
                poll_interval=1.0,
                heartbeat_interval=10.0,
                max_concurrent_tasks=1,
                config={k: v for k, v in extra_config.items() if k != "capabilities"}
            )
            self._agent_configs[agent_id] = config

            # Create agent instance - pass extra config via AgentConfig.config
            agent = agent_class(config, self.blackboard, self.consensus)
            self._agents[agent_id] = agent

    def _start_all_agents(self) -> None:
        """Start all registered agents."""
        for agent in self._agents.values():
            agent.start()

    def _coordination_loop(self) -> None:
        """Main coordination loop - monitors mission progress, handles events."""
        while not self._stop_event.is_set():
            try:
                # Check agent health
                self._check_agent_health()

                # Monitor active mission
                if self._active_mission_id:
                    self._monitor_mission()

                # Process consensus timeouts
                if self.consensus:
                    self._process_consensus_timeouts()

            except Exception as e:
                self._emit("error", {"error": str(e)})

            time.sleep(5)  # Coordination loop interval

    def _check_agent_health(self) -> None:
        """Check health of all agents, restart if needed."""
        active_agents = self.blackboard.get_active_agents(max_age_seconds=60)

        for agent_id, agent in self._agents.items():
            if agent_id not in active_agents:
                # Agent hasn't sent heartbeat - might be stuck
                if agent.state.value in ("error", "stopped"):
                    # Try to restart
                    self._emit("agent_unhealthy", {"agent_id": agent_id, "state": agent.state.value})
                    # In production, would restart agent here

    def _monitor_mission(self) -> None:
        """Monitor active mission progress."""
        if not self._active_mission_id:
            return

        # Check mission status from planner
        planner = self._get_agent_by_role(AgentRole.PLANNER)
        if planner and hasattr(planner, 'get_mission_status'):
            status = planner.get_mission_status(self._active_mission_id)
            if status.get("status") in ("completed", "failed", "aborted"):
                self._on_mission_complete(self._active_mission_id, status.get("status", "unknown"))
                self._active_mission_id = None

    def _process_consensus_timeouts(self) -> None:
        """Process expired consensus proposals."""
        # The consensus protocol handles timeouts internally
        pass

    def _on_mission_complete(self, mission_id: str, status: str) -> None:
        """Handle mission completion."""
        self._stats["missions_completed" if status == "completed" else "missions_failed"] += 1
        self._emit("mission_complete", {"mission_id": mission_id, "status": status})

    # --- Public API ---

    def create_mission(
        self,
        objective: str,
        scope: dict,
        artifacts_dir: str = "",
        credentials_ref: str = ""
    ) -> str:
        """Create and start a new mission."""
        planner = self._get_agent_by_role(AgentRole.PLANNER)
        if not planner:
            raise RuntimeError("No planner agent available")

        mission_ref = planner.create_mission(objective, scope, artifacts_dir, credentials_ref)

        # Extract mission ID from the knowledge key
        # The planner stores it as mission.request, then creates mission.{id}.plan
        # We'll track the active mission
        self._stats["missions_started"] += 1
        self._emit("mission_created", {"objective": objective, "scope": scope})

        return mission_ref

    def get_mission_status(self, mission_id: str = None) -> dict:
        """Get status of a mission."""
        mid = mission_id or self._active_mission_id
        if not mid:
            return {"error": "No active mission"}

        planner = self._get_agent_by_role(AgentRole.PLANNER)
        if planner and hasattr(planner, 'get_mission_status'):
            return planner.get_mission_status(mid)

        # Fallback: read from blackboard
        plan_data = self.blackboard.read_knowledge(f"mission.{mid}.plan")
        if plan_data:
            return plan_data.value
        return {"error": "Mission not found"}

    def abort_mission(self, mission_id: str = None, reason: str = "") -> bool:
        """Abort a mission."""
        mid = mission_id or self._active_mission_id
        if not mid:
            return False

        planner = self._get_agent_by_role(AgentRole.PLANNER)
        if planner and hasattr(planner, 'abort_mission'):
            result = planner.abort_mission(mid, reason)
            if result:
                self._active_mission_id = None
            return result

        return False

    def get_swarm_stats(self) -> dict:
        """Get overall swarm statistics."""
        with self._lock:
            agent_stats = {}
            for agent_id, agent in self._agents.items():
                agent_stats[agent_id] = agent.get_stats()

            return {
                **self._stats,
                "running": self._running,
                "active_mission": self._active_mission_id,
                "agents": agent_stats,
                "blackboard": self.blackboard.stats(),
                "uptime_seconds": (datetime.now(timezone.utc) - datetime.fromisoformat(
                    self._stats["start_time"].replace("Z", "+00:00")
                )).total_seconds()
            }

    def register_callback(self, event: str, callback: Callable) -> None:
        """Register callback for coordinator events."""
        if event not in self._callbacks:
            self._callbacks[event] = []
        self._callbacks[event].append(callback)

    def _emit(self, event: str, data: Any) -> None:
        for cb in self._callbacks.get(event, []):
            try:
                cb(data)
            except Exception:
                pass

    def _get_agent_by_role(self, role: AgentRole) -> Optional[BaseAgent]:
        """Get first agent with given role."""
        for agent in self._agents.values():
            if agent.role == role:
                return agent
        return None

    def get_agent(self, agent_id: str) -> Optional[BaseAgent]:
        """Get agent by ID."""
        return self._agents.get(agent_id)

    def list_agents(self) -> list[dict]:
        """List all agents with their status."""
        return [
            {
                "agent_id": agent_id,
                "role": agent.role.value,
                "state": agent.state.value,
                "stats": agent.get_stats()
            }
            for agent_id, agent in self._agents.items()
        ]


# Convenience function for quick mission execution
def run_mission(
    objective: str,
    scope: dict,
    artifacts_dir: str = "",
    credentials_ref: str = "",
    wks_root: str = "C:/Users/Administrator/.hermes/cyber-v3",
    wait: bool = True,
    timeout: float = 3600
) -> dict:
    """
    Run a complete mission with the swarm.

    Args:
        objective: Natural language mission objective
        scope: Scope dictionary with domains, exclusions, etc.
        artifacts_dir: Directory for artifacts
        credentials_ref: Path to credentials file
        wks_root: WKS root directory
        wait: Whether to wait for completion
        timeout: Maximum time to wait (seconds)

    Returns:
        Mission result dictionary
    """
    config = SwarmConfig(wks_root=wks_root)
    coordinator = SwarmCoordinator(config)

    result = {"mission_id": None, "status": "failed", "error": None}

    def on_mission_complete(data):
        result["mission_id"] = data.get("mission_id")
        result["status"] = data.get("status")

    coordinator.register_callback("mission_complete", on_mission_complete)

    try:
        coordinator.start()

        mission_ref = coordinator.create_mission(objective, scope, artifacts_dir, credentials_ref)
        result["mission_ref"] = mission_ref

        if wait:
            start_time = time.time()
            while result["status"] == "failed" and (time.time() - start_time) < timeout:
                time.sleep(10)
                # Check status
                status = coordinator.get_mission_status()
                if status.get("status") in ("completed", "failed", "aborted"):
                    result["status"] = status.get("status")
                    break

    finally:
        coordinator.stop()

    return result


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python -m orch.swarm.coordinator <objective> [scope.json]")
        sys.exit(1)

    objective = sys.argv[1]
    scope = {"domains": ["example.com", "*.example.com"]}
    if len(sys.argv) > 2:
        import json
        scope = json.loads(sys.argv[2])

    print(f"Starting mission: {objective}")
    print(f"Scope: {scope}")

    result = run_mission(objective, scope)
    print(f"Result: {result}")