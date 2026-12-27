"""Base Agent Class - Foundation for all swarm agents."""

from __future__ import annotations

import logging
import threading
import time
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional, Callable
from pathlib import Path

from ..blackboard import Blackboard, TaskAssignment, TaskResult, TaskStatus, AgentRole, KnowledgeEntry
from ..consensus import ConsensusProtocol, ConsensusType, Vote


class AgentState(Enum):
    STARTING = "starting"
    RUNNING = "running"
    IDLE = "idle"
    BUSY = "busy"
    STOPPING = "stopping"
    STOPPED = "stopped"
    ERROR = "error"


@dataclass
class AgentConfig:
    """Configuration for an agent."""
    agent_id: str
    role: AgentRole
    capabilities: list[str] = field(default_factory=list)
    poll_interval: float = 1.0
    heartbeat_interval: float = 10.0
    max_concurrent_tasks: int = 1
    config: dict[str, Any] = field(default_factory=dict)


class BaseAgent(ABC):
    """
    Base class for all swarm agents.

    Provides:
    - Blackboard integration for task coordination
    - Consensus participation
    - Heartbeat and lifecycle management
    - Knowledge sharing
    - Event callbacks
    """

    def __init__(
        self,
        config: AgentConfig,
        blackboard: Blackboard,
        consensus: ConsensusProtocol = None
    ):
        self.config = config
        self.blackboard = blackboard
        self.consensus = consensus
        self._state = AgentState.STARTING
        self._lock = threading.RLock()
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._current_task: Optional[TaskAssignment] = None
        self._callbacks: dict[str, list[Callable]] = {}
        self._stats = {
            "tasks_completed": 0,
            "tasks_failed": 0,
            "tasks_escalated": 0,
            "consensus_votes": 0,
            "knowledge_written": 0,
            "start_time": datetime.now(timezone.utc).isoformat()
        }
        self.logger = logging.getLogger(f"swarm.agent.{config.agent_id}")

    @property
    def state(self) -> AgentState:
        with self._lock:
            return self._state

    @property
    def agent_id(self) -> str:
        return self.config.agent_id

    @property
    def role(self) -> AgentRole:
        return self.config.role

    # --- Lifecycle ---

    def start(self) -> None:
        """Start the agent main loop."""
        with self._lock:
            if self._state != AgentState.STARTING:
                return
            self._state = AgentState.RUNNING
            self._stop_event.clear()
            self._thread = threading.Thread(target=self._main_loop, daemon=True)
            self._thread.start()
            self._register_with_blackboard()
            self._on_start()

    def stop(self, timeout: float = 30.0) -> bool:
        """Stop the agent gracefully."""
        with self._lock:
            if self._state in (AgentState.STOPPING, AgentState.STOPPED):
                return True
            self._state = AgentState.STOPPING
            self._stop_event.set()

        if self._thread:
            self._thread.join(timeout=timeout)

        with self._lock:
            self._state = AgentState.STOPPED
            self._on_stop()
            return self._state == AgentState.STOPPED

    def _register_with_blackboard(self) -> None:
        """Register this agent with the blackboard."""
        self.blackboard.register_agent(
            self.agent_id,
            self.role,
            self.config.capabilities
        )

    def _main_loop(self) -> None:
        """Main agent loop - polls for tasks and executes them."""
        last_heartbeat = time.time()

        while not self._stop_event.is_set():
            try:
                # Heartbeat
                if time.time() - last_heartbeat >= self.config.heartbeat_interval:
                    self.blackboard.heartbeat(self.agent_id)
                    last_heartbeat = time.time()

                # Check for assigned tasks
                self._process_tasks()

                # Agent-specific work
                self._tick()

            except Exception as e:
                self._handle_error(e)

            # Sleep
            time.sleep(self.config.poll_interval)

    def _process_tasks(self) -> None:
        """Check for and process assigned tasks."""
        with self._lock:
            if self._current_task:
                return  # Already working on a task

            # Find ready tasks for our role
            ready_tasks = self.blackboard.get_ready_tasks(self.role)
            if not ready_tasks:
                self._state = AgentState.IDLE
                return

            # Take the highest priority task
            task = ready_tasks[0]
            if not self.blackboard.assign_task(task.task_id, self.agent_id):
                return  # Someone else got it

            self._current_task = task
            self._state = AgentState.BUSY

        # Start the task
        self.blackboard.start_task(task.task_id, self.agent_id)
        self._execute_task(task)

    def _execute_task(self, task: TaskAssignment) -> None:
        """Execute a task and record result."""
        try:
            result = self.execute_task(task)

            if result.status == TaskStatus.COMPLETED:
                self._stats["tasks_completed"] += 1
            elif result.status == TaskStatus.FAILED:
                self._stats["tasks_failed"] += 1
            elif result.status == TaskStatus.ESCALATED:
                self._stats["tasks_escalated"] += 1

            self.blackboard.complete_task(result)

        except Exception as e:
            error_result = TaskResult(
                task_id=task.task_id,
                status=TaskStatus.FAILED,
                error=str(e),
                agent_id=self.agent_id
            )
            self.blackboard.complete_task(error_result)
            self._stats["tasks_failed"] += 1
            self._handle_error(e)

        finally:
            with self._lock:
                self._current_task = None
                self._state = AgentState.IDLE if not self._stop_event.is_set() else AgentState.STOPPING

    @abstractmethod
    def execute_task(self, task: TaskAssignment) -> TaskResult:
        """Execute a specific task. Must be implemented by subclasses."""
        pass

    @abstractmethod
    def _tick(self) -> None:
        """Periodic work for the agent. Override for agent-specific behavior."""
        pass

    def _on_start(self) -> None:
        """Called when agent starts. Override for initialization."""
        pass

    def _on_stop(self) -> None:
        """Called when agent stops. Override for cleanup."""
        pass

    def _handle_error(self, error: Exception) -> None:
        """Handle an error. Override for custom error handling."""
        with self._lock:
            self._state = AgentState.ERROR
        # Log error
        self.blackboard.write_knowledge(KnowledgeEntry(
            key=f"error.{self.agent_id}.{datetime.now(timezone.utc).isoformat()}",
            value={"error": str(error), "agent": self.agent_id, "role": self.role.value},
            source_agent=self.agent_id,
            tags=["error", self.role.value]
        ))

    # --- Knowledge Sharing ---

    def write_knowledge(self, key: str, value: Any, tags: list[str] = None, confidence: float = 1.0) -> None:
        """Write to shared knowledge base."""
        entry = KnowledgeEntry(
            key=key,
            value=value,
            source_agent=self.agent_id,
            confidence=confidence,
            tags=tags or []
        )
        self.blackboard.write_knowledge(entry)
        self._stats["knowledge_written"] += 1

    def read_knowledge(self, key: str) -> Optional[KnowledgeEntry]:
        """Read from shared knowledge base."""
        return self.blackboard.read_knowledge(key)

    def read_knowledge_by_tag(self, tag: str) -> list[KnowledgeEntry]:
        """Read all knowledge with a specific tag."""
        return self.blackboard.read_knowledge_by_tag(tag)

    # --- Consensus Participation ---

    def vote_on_proposal(self, proposal_id: str, vote: Vote, rationale: str = "") -> bool:
        """Vote on a consensus proposal."""
        if not self.consensus:
            return False
        success = self.consensus.vote(proposal_id, self.agent_id, self.role.value, vote, rationale)
        if success:
            self._stats["consensus_votes"] += 1
        return success

    def propose_consensus(
        self,
        consensus_type: ConsensusType,
        title: str,
        description: str,
        data: dict = None,
        required_votes: int = 2,
        required_roles: list[str] = None,
        timeout_seconds: int = 60
    ) -> str:
        """Propose a consensus decision."""
        if not self.consensus:
            return ""
        return self.consensus.propose(
            consensus_type=consensus_type,
            title=title,
            description=description,
            proposer=self.agent_id,
            data=data,
            required_votes=required_votes,
            required_roles=required_roles,
            timeout_seconds=timeout_seconds
        )

    def wait_for_consensus(self, proposal_id: str, timeout: float = None):
        """Wait for consensus decision."""
        if not self.consensus:
            return None
        return self.consensus.wait_for_decision(proposal_id, timeout)

    # --- Callbacks ---

    def register_callback(self, event: str, callback: Callable) -> None:
        """Register callback for agent events."""
        if event not in self._callbacks:
            self._callbacks[event] = []
        self._callbacks[event].append(callback)

    def _emit(self, event: str, data: Any) -> None:
        for cb in self._callbacks.get(event, []):
            try:
                cb(data)
            except Exception:
                pass

    # --- Stats ---

    def get_stats(self) -> dict:
        with self._lock:
            return {
                **self._stats,
                "agent_id": self.agent_id,
                "role": self.role.value,
                "state": self._state.value,
                "current_task": self._current_task.task_id if self._current_task else None,
                "uptime_seconds": (datetime.now(timezone.utc) - datetime.fromisoformat(
                    self._stats["start_time"].replace("Z", "+00:00")
                )).total_seconds()
            }