"""Shared Knowledge Blackboard - Muteki-style inter-agent communication."""

from __future__ import annotations

import json
import threading
import time
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Optional
from collections import defaultdict


class TaskStatus(Enum):
    PENDING = "pending"
    ASSIGNED = "assigned"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"
    ESCALATED = "escalated"


class AgentRole(Enum):
    PLANNER = "planner"
    RECON_WORKER = "recon_worker"
    EXPLOIT_WORKER = "exploit_worker"
    VERIFIER = "verifier"
    REPORTER = "reporter"
    GUARD = "guard"
    GRAPH_WORKER = "graph_worker"
    SANDBOX_WORKER = "sandbox_worker"


@dataclass
class TaskAssignment:
    """Task assigned to a worker agent."""
    task_id: str
    phase: str
    role: AgentRole
    inputs: dict[str, Any]
    success_criteria: dict[str, Any]
    dependencies: list[str] = field(default_factory=list)
    timeout: int = 300
    priority: int = 1
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    assigned_at: str = ""
    started_at: str = ""
    status: TaskStatus = TaskStatus.PENDING
    assigned_agent: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["role"] = self.role.value
        d["status"] = self.status.value
        return d

    @classmethod
    def from_dict(cls, data: dict) -> "TaskAssignment":
        data = data.copy()
        data["role"] = AgentRole(data["role"])
        data["status"] = TaskStatus(data["status"])
        return cls(**data)


@dataclass
class TaskResult:
    """Result from a completed task."""
    task_id: str
    status: TaskStatus
    artifacts: list[str] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)
    provenance: dict[str, Any] = field(default_factory=dict)
    evidence: list[dict] = field(default_factory=list)
    error: str = ""
    completed_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    agent_id: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["status"] = self.status.value
        return d

    @classmethod
    def from_dict(cls, data: dict) -> "TaskResult":
        data = data.copy()
        data["status"] = TaskStatus(data["status"])
        return cls(**data)


@dataclass
class KnowledgeEntry:
    """Entry in the shared knowledge base."""
    key: str
    value: Any
    source_agent: str
    confidence: float = 1.0
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    tags: list[str] = field(default_factory=list)
    expires_at: str = ""

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "KnowledgeEntry":
        return cls(**data)


class Blackboard:
    """
    Thread-safe shared knowledge blackboard for multi-agent coordination.

    Inspired by Muteki's shared blackboard pattern - agents read/write
    structured knowledge entries to coordinate without direct coupling.
    """

    def __init__(self, persist_path: Optional[Path] = None):
        self._lock = threading.RLock()
        self._tasks: dict[str, TaskAssignment] = {}
        self._results: dict[str, TaskResult] = {}
        self._knowledge: dict[str, KnowledgeEntry] = {}
        self._agent_registry: dict[str, dict] = {}
        self._event_log: list[dict] = []
        self._persist_path = persist_path
        self._subscribers: dict[str, list[callable]] = defaultdict(list)

    # --- Task Management ---

    def post_task(self, task: TaskAssignment) -> str:
        """Post a new task to the blackboard."""
        with self._lock:
            if not task.task_id:
                task.task_id = f"task_{uuid.uuid4().hex[:12]}"
            self._tasks[task.task_id] = task
            self._log_event("task_posted", {"task_id": task.task_id, "phase": task.phase})
            self._notify_subscribers("task_posted", task.task_id)
            return task.task_id

    def assign_task(self, task_id: str, agent_id: str) -> bool:
        """Mark task as assigned to an agent."""
        with self._lock:
            task = self._tasks.get(task_id)
            if not task or task.status != TaskStatus.PENDING:
                return False
            task.status = TaskStatus.ASSIGNED
            task.assigned_agent = agent_id
            task.assigned_at = datetime.now(timezone.utc).isoformat()
            self._log_event("task_assigned", {"task_id": task_id, "agent_id": agent_id})
            self._notify_subscribers("task_assigned", task_id)
            return True

    def start_task(self, task_id: str, agent_id: str) -> bool:
        """Mark task as started by an agent."""
        with self._lock:
            task = self._tasks.get(task_id)
            if not task or task.status != TaskStatus.ASSIGNED or task.assigned_agent != agent_id:
                return False
            task.status = TaskStatus.IN_PROGRESS
            task.started_at = datetime.now(timezone.utc).isoformat()
            self._log_event("task_started", {"task_id": task_id, "agent_id": agent_id})
            self._notify_subscribers("task_started", task_id)
            return True

    def complete_task(self, result: TaskResult) -> bool:
        """Record task completion with result."""
        with self._lock:
            task = self._tasks.get(result.task_id)
            if not task:
                return False
            task.status = result.status
            self._results[result.task_id] = result
            self._log_event("task_completed", {
                "task_id": result.task_id,
                "status": result.status.value,
                "artifacts": len(result.artifacts)
            })
            self._notify_subscribers("task_completed", result.task_id)
            return True

    def get_task(self, task_id: str) -> Optional[TaskAssignment]:
        with self._lock:
            return self._tasks.get(task_id)

    def get_result(self, task_id: str) -> Optional[TaskResult]:
        with self._lock:
            return self._results.get(task_id)

    def get_pending_tasks(self, role: Optional[AgentRole] = None) -> list[TaskAssignment]:
        with self._lock:
            tasks = [t for t in self._tasks.values() if t.status == TaskStatus.PENDING]
            if role:
                tasks = [t for t in tasks if t.role == role]
            # Sort by priority (high first), then creation time
            return sorted(tasks, key=lambda t: (-t.priority, t.created_at))

    def get_tasks_by_status(self, status: TaskStatus) -> list[TaskAssignment]:
        with self._lock:
            return [t for t in self._tasks.values() if t.status == status]

    def get_ready_tasks(self, role: AgentRole) -> list[TaskAssignment]:
        """Get tasks ready for execution (dependencies satisfied)."""
        with self._lock:
            ready = []
            for task in self._tasks.values():
                if task.status != TaskStatus.PENDING or task.role != role:
                    continue
                deps_met = all(
                    self._results.get(dep_id, TaskResult(task_id=dep_id, status=TaskStatus.PENDING)).status
                    == TaskStatus.COMPLETED
                    for dep_id in task.dependencies
                )
                if deps_met:
                    ready.append(task)
            return sorted(ready, key=lambda t: (-t.priority, t.created_at))

    # --- Knowledge Base ---

    def write_knowledge(self, entry: KnowledgeEntry) -> None:
        """Write knowledge entry (overwrites existing key)."""
        with self._lock:
            self._knowledge[entry.key] = entry
            self._log_event("knowledge_written", {"key": entry.key, "agent": entry.source_agent})
            self._notify_subscribers("knowledge_written", entry.key)

    def read_knowledge(self, key: str) -> Optional[KnowledgeEntry]:
        with self._lock:
            return self._knowledge.get(key)

    def read_knowledge_by_tag(self, tag: str) -> list[KnowledgeEntry]:
        with self._lock:
            return [e for e in self._knowledge.values() if tag in e.tags]

    def delete_knowledge(self, key: str) -> bool:
        with self._lock:
            if key in self._knowledge:
                del self._knowledge[key]
                self._log_event("knowledge_deleted", {"key": key})
                return True
            return False

    def get_all_knowledge(self) -> dict[str, KnowledgeEntry]:
        with self._lock:
            return dict(self._knowledge)

    # --- Agent Registry ---

    def register_agent(self, agent_id: str, role: AgentRole, capabilities: list[str] = None) -> None:
        with self._lock:
            self._agent_registry[agent_id] = {
                "role": role.value,
                "capabilities": capabilities or [],
                "registered_at": datetime.now(timezone.utc).isoformat(),
                "last_heartbeat": datetime.now(timezone.utc).isoformat(),
                "status": "active"
            }
            self._log_event("agent_registered", {"agent_id": agent_id, "role": role.value})

    def heartbeat(self, agent_id: str) -> bool:
        with self._lock:
            if agent_id in self._agent_registry:
                self._agent_registry[agent_id]["last_heartbeat"] = datetime.now(timezone.utc).isoformat()
                return True
            return False

    def get_agents(self, role: Optional[AgentRole] = None) -> dict[str, dict]:
        with self._lock:
            agents = dict(self._agent_registry)
            if role:
                agents = {k: v for k, v in agents.items() if v["role"] == role.value}
            return agents

    def get_active_agents(self, role: Optional[AgentRole] = None, max_age_seconds: int = 60) -> dict[str, dict]:
        with self._lock:
            now = datetime.now(timezone.utc)
            active = {}
            for k, v in self._agent_registry.items():
                last = datetime.fromisoformat(v["last_heartbeat"].replace("Z", "+00:00"))
                if (now - last).total_seconds() <= max_age_seconds:
                    if not role or v["role"] == role.value:
                        active[k] = v
            return active

    # --- Event Log & Persistence ---

    def _log_event(self, event_type: str, data: dict) -> None:
        event = {
            "type": event_type,
            "data": data,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        self._event_log.append(event)
        if len(self._event_log) > 10000:
            self._event_log = self._event_log[-5000:]

    def get_events(self, event_type: Optional[str] = None, since: Optional[str] = None) -> list[dict]:
        with self._lock:
            events = self._event_log
            if event_type:
                events = [e for e in events if e["type"] == event_type]
            if since:
                events = [e for e in events if e["timestamp"] >= since]
            return events

    def subscribe(self, event_type: str, callback: callable) -> None:
        with self._lock:
            self._subscribers[event_type].append(callback)

    def _notify_subscribers(self, event_type: str, data: Any) -> None:
        for callback in self._subscribers.get(event_type, []):
            try:
                callback(data)
            except Exception:
                pass  # Don't let subscriber errors break the blackboard

    def persist(self) -> bool:
        """Persist blackboard state to disk."""
        if not self._persist_path:
            return False
        try:
            with self._lock:
                state = {
                    "tasks": {k: v.to_dict() for k, v in self._tasks.items()},
                    "results": {k: v.to_dict() for k, v in self._results.items()},
                    "knowledge": {k: v.to_dict() for k, v in self._knowledge.items()},
                    "agents": self._agent_registry,
                    "events": self._event_log[-1000:],  # Keep last 1000 events
                    "saved_at": datetime.now(timezone.utc).isoformat()
                }
            self._persist_path.write_text(json.dumps(state, indent=2), encoding="utf-8")
            return True
        except Exception:
            return False

    def load(self) -> bool:
        """Load blackboard state from disk."""
        if not self._persist_path or not self._persist_path.exists():
            return False
        try:
            data = json.loads(self._persist_path.read_text(encoding="utf-8"))
            with self._lock:
                self._tasks = {k: TaskAssignment.from_dict(v) for k, v in data.get("tasks", {}).items()}
                self._results = {k: TaskResult.from_dict(v) for k, v in data.get("results", {}).items()}
                self._knowledge = {k: KnowledgeEntry.from_dict(v) for k, v in data.get("knowledge", {}).items()}
                self._agent_registry = data.get("agents", {})
                self._event_log = data.get("events", [])
            return True
        except Exception:
            return False

    def stats(self) -> dict:
        with self._lock:
            return {
                "tasks_total": len(self._tasks),
                "tasks_pending": len([t for t in self._tasks.values() if t.status == TaskStatus.PENDING]),
                "tasks_in_progress": len([t for t in self._tasks.values() if t.status == TaskStatus.IN_PROGRESS]),
                "tasks_completed": len([t for t in self._tasks.values() if t.status == TaskStatus.COMPLETED]),
                "tasks_failed": len([t for t in self._tasks.values() if t.status == TaskStatus.FAILED]),
                "results": len(self._results),
                "knowledge_entries": len(self._knowledge),
                "agents_registered": len(self._agent_registry),
                "agents_active": len(self.get_active_agents()),
                "events_logged": len(self._event_log)
            }