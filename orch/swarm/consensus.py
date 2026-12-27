"""Consensus Protocol - Multi-agent agreement for critical decisions."""

from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional, Callable
from collections import defaultdict


class ConsensusType(Enum):
    """Types of decisions requiring consensus."""
    SCOPE_VALIDATION = "scope_validation"        # Is target in scope?
    EXPLOIT_VALIDITY = "exploit_validity"        # Is PoC valid?
    FINDING_PROMOTION = "finding_promotion"      # Promote finding to WKS?
    MISSION_ABORT = "mission_abort"              # Abort mission?
    TOOL_EXECUTION = "tool_execution"            # Execute potentially dangerous tool?
    CREDENTIAL_USE = "credential_use"            # Use credentials for access?


class Vote(Enum):
    YES = "yes"
    NO = "no"
    ABSTAIN = "abstain"


@dataclass
class ConsensusProposal:
    """A proposal requiring consensus."""
    proposal_id: str
    consensus_type: ConsensusType
    title: str
    description: str
    proposer: str
    data: dict[str, Any] = field(default_factory=dict)
    required_votes: int = 2  # Minimum votes needed
    required_roles: list[str] = field(default_factory=list)  # Roles that must vote
    timeout_seconds: int = 60
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    expires_at: str = ""
    status: str = "pending"  # pending, decided, expired, cancelled

    def __post_init__(self):
        if not self.expires_at:
            from datetime import timedelta
            exp = datetime.fromisoformat(self.created_at.replace("Z", "+00:00")) + timedelta(seconds=self.timeout_seconds)
            self.expires_at = exp.isoformat()


@dataclass
class ConsensusVote:
    """A vote on a proposal."""
    proposal_id: str
    voter_id: str
    voter_role: str
    vote: Vote
    rationale: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class ConsensusDecision:
    """Result of a consensus process."""
    proposal_id: str
    decision: str  # "approved", "rejected", "expired", "cancelled"
    yes_votes: int
    no_votes: int
    abstain_votes: int
    total_voters: int
    required_votes: int
    decided_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    details: dict[str, Any] = field(default_factory=dict)


class ConsensusProtocol:
    """
    Consensus protocol for multi-agent critical decisions.

    Implements a flexible voting system where proposals require:
    - Minimum number of YES votes
    - Specific roles to participate (e.g., Guard must vote on scope)
    - Timeout for decision
    """

    def __init__(self, blackboard=None):
        self._lock = threading.RLock()
        self._proposals: dict[str, ConsensusProposal] = {}
        self._votes: dict[str, list[ConsensusVote]] = defaultdict(list)
        self._decisions: dict[str, ConsensusDecision] = {}
        self._blackboard = blackboard
        self._callbacks: dict[str, list[Callable]] = defaultdict(list)

    def propose(
        self,
        consensus_type: ConsensusType,
        title: str,
        description: str,
        proposer: str,
        data: dict[str, Any] = None,
        required_votes: int = 2,
        required_roles: list[str] = None,
        timeout_seconds: int = 60
    ) -> str:
        """Create a new consensus proposal."""
        proposal_id = f"consensus_{consensus_type.value}_{uuid.uuid4().hex[:8]}"
        proposal = ConsensusProposal(
            proposal_id=proposal_id,
            consensus_type=consensus_type,
            title=title,
            description=description,
            proposer=proposer,
            data=data or {},
            required_votes=required_votes,
            required_roles=required_roles or [],
            timeout_seconds=timeout_seconds
        )
        with self._lock:
            self._proposals[proposal_id] = proposal
            self._votes[proposal_id] = []
        self._notify_callbacks("proposed", proposal_id)
        return proposal_id

    def vote(self, proposal_id: str, voter_id: str, voter_role: str, vote: Vote, rationale: str = "") -> bool:
        """Cast a vote on a proposal."""
        with self._lock:
            proposal = self._proposals.get(proposal_id)
            if not proposal or proposal.status != "pending":
                return False

            # Check if voter already voted
            for v in self._votes[proposal_id]:
                if v.voter_id == voter_id:
                    return False  # Already voted

            # Check if voter role is required/allowed
            if proposal.required_roles and voter_role not in proposal.required_roles:
                # Allow non-required roles to vote but they don't count toward required_roles
                pass

            new_vote = ConsensusVote(
                proposal_id=proposal_id,
                voter_id=voter_id,
                voter_role=voter_role,
                vote=vote,
                rationale=rationale
            )
            self._votes[proposal_id].append(new_vote)
            self._notify_callbacks("vote_cast", proposal_id)

            # Check if decision can be made
            self._check_decision(proposal_id)
            return True

    def _check_decision(self, proposal_id: str) -> Optional[ConsensusDecision]:
        """Check if consensus is reached."""
        proposal = self._proposals.get(proposal_id)
        votes = self._votes.get(proposal_id, [])

        if not proposal:
            return None

        # Count votes
        yes_votes = sum(1 for v in votes if v.vote == Vote.YES)
        no_votes = sum(1 for v in votes if v.vote == Vote.NO)
        abstain_votes = sum(1 for v in votes if v.vote == Vote.ABSTAIN)

        # Check required roles participation
        required_roles_met = True
        if proposal.required_roles:
            voted_roles = {v.voter_role for v in votes}
            required_roles_met = all(r in voted_roles for r in proposal.required_roles)

        # Check expiration
        now = datetime.now(timezone.utc)
        expires = datetime.fromisoformat(proposal.expires_at.replace("Z", "+00:00"))
        expired = now >= expires

        decision = None
        if yes_votes >= proposal.required_votes and required_roles_met:
            decision = "approved"
        elif no_votes > 0 and (yes_votes < proposal.required_votes or not required_roles_met):
            # If any NO vote and we can't reach approval, reject
            # Actually, let's be more nuanced: reject only if it's impossible to reach approval
            remaining_possible = len(set(v.voter_role for v in votes))  # Simplified
            if yes_votes + (proposal.required_votes - yes_votes) < proposal.required_votes:
                decision = "rejected"
        elif expired:
            if yes_votes >= proposal.required_votes and required_roles_met:
                decision = "approved"
            else:
                decision = "expired"

        if decision:
            proposal.status = "decided" if decision in ("approved", "rejected") else decision
            decision_obj = ConsensusDecision(
                proposal_id=proposal_id,
                decision=decision,
                yes_votes=yes_votes,
                no_votes=no_votes,
                abstain_votes=abstain_votes,
                total_voters=len(votes),
                required_votes=proposal.required_votes,
                details={
                    "required_roles_met": required_roles_met,
                    "votes": [{"voter": v.voter_id, "role": v.voter_role, "vote": v.vote.value, "rationale": v.rationale} for v in votes]
                }
            )
            self._decisions[proposal_id] = decision_obj
            self._notify_callbacks("decided", proposal_id)
            return decision_obj

        return None

    def get_proposal(self, proposal_id: str) -> Optional[ConsensusProposal]:
        with self._lock:
            return self._proposals.get(proposal_id)

    def get_decision(self, proposal_id: str) -> Optional[ConsensusDecision]:
        with self._lock:
            return self._decisions.get(proposal_id)

    def get_votes(self, proposal_id: str) -> list[ConsensusVote]:
        with self._lock:
            return list(self._votes.get(proposal_id, []))

    def wait_for_decision(self, proposal_id: str, timeout: float = None) -> Optional[ConsensusDecision]:
        """Block until decision is made or timeout."""
        start = time.time()
        while True:
            decision = self.get_decision(proposal_id)
            if decision:
                return decision
            if timeout and (time.time() - start) >= timeout:
                return None
            time.sleep(0.1)

    def cancel_proposal(self, proposal_id: str, reason: str = "") -> bool:
        """Cancel a pending proposal."""
        with self._lock:
            proposal = self._proposals.get(proposal_id)
            if not proposal or proposal.status != "pending":
                return False
            proposal.status = "cancelled"
            decision = ConsensusDecision(
                proposal_id=proposal_id,
                decision="cancelled",
                yes_votes=0,
                no_votes=0,
                abstain_votes=0,
                total_voters=0,
                required_votes=proposal.required_votes,
                details={"reason": reason}
            )
            self._decisions[proposal_id] = decision
            self._notify_callbacks("cancelled", proposal_id)
            return True

    def register_callback(self, event: str, callback: Callable) -> None:
        """Register callback for consensus events."""
        self._callbacks[event].append(callback)

    def _notify_callbacks(self, event: str, proposal_id: str) -> None:
        for cb in self._callbacks.get(event, []):
            try:
                cb(proposal_id)
            except Exception:
                pass

    # --- Predefined Consensus Helpers ---

    def propose_scope_check(self, proposer: str, target: str, allowlist_data: dict) -> str:
        """Propose a scope validation decision (requires Guard role)."""
        return self.propose(
            consensus_type=ConsensusType.SCOPE_VALIDATION,
            title=f"Scope validation for {target}",
            description=f"Validate that target {target} is within allowed scope",
            proposer=proposer,
            data={"target": target, "allowlist": allowlist_data},
            required_votes=1,
            required_roles=["guard"],
            timeout_seconds=30
        )

    def propose_exploit_validation(self, proposer: str, poc_path: str, evidence: dict) -> str:
        """Propose exploit validity decision (requires Verifier role)."""
        return self.propose(
            consensus_type=ConsensusType.EXPLOIT_VALIDITY,
            title=f"Exploit validation: {poc_path}",
            description=f"Verify PoC at {poc_path} produces valid evidence",
            proposer=proposer,
            data={"poc_path": poc_path, "evidence": evidence},
            required_votes=1,
            required_roles=["verifier"],
            timeout_seconds=120
        )

    def propose_finding_promotion(self, proposer: str, item_key: str, quality_score: float) -> str:
        """Propose finding promotion to WKS (requires Verifier + Guard)."""
        return self.propose(
            consensus_type=ConsensusType.FINDING_PROMOTION,
            title=f"Promote finding {item_key}",
            description=f"Promote {item_key} to WKS with quality score {quality_score}",
            proposer=proposer,
            data={"item_key": item_key, "quality_score": quality_score},
            required_votes=2,
            required_roles=["verifier", "guard"],
            timeout_seconds=60
        )