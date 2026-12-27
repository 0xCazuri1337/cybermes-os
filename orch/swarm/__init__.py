"""WKS Multi-Agent Swarm Package."""

from .blackboard import Blackboard, TaskAssignment, TaskResult, TaskStatus, AgentRole, KnowledgeEntry
from .consensus import ConsensusProtocol, ConsensusType, ConsensusProposal, ConsensusVote, ConsensusDecision, Vote
from .coordinator import SwarmCoordinator, SwarmConfig, run_mission
from .agents.base import BaseAgent, AgentConfig
from .agents.planner import PlannerAgent
from .agents.recon_worker import ReconWorker
from .agents.exploit_worker import ExploitWorker
from .agents.verifier import VerifierAgent
from .agents.reporter import ReporterAgent

__all__ = [
    "Blackboard",
    "TaskAssignment",
    "TaskResult",
    "TaskStatus",
    "AgentRole",
    "KnowledgeEntry",
    "ConsensusProtocol",
    "ConsensusType",
    "ConsensusProposal",
    "ConsensusVote",
    "ConsensusDecision",
    "Vote",
    "SwarmCoordinator",
    "SwarmConfig",
    "run_mission",
    "BaseAgent",
    "AgentConfig",
    "PlannerAgent",
    "ReconWorker",
    "ExploitWorker",
    "VerifierAgent",
    "ReporterAgent",
]