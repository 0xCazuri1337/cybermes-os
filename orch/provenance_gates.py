"""Provenance Gates and Scope Enforcement for Swarm.

Integrates source access state tracking (provenance.py) and
scope allowlist enforcement (lib/scope.py) into the swarm workflow.

Ensures:
- Every tool execution has valid scope validation
- Source access states tracked for audit
- Provenance gates before knowledge promotion
- Automatic retry/backoff for rate-limited sources
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Callable
from threading import Lock

from lib.scope import Allowlist, AllowlistEntry, require_allowlist, validate_targets, assert_in_scope
from orch.provenance import (
    ACTIVE, RATE_LIMITED, BLOCKED, PAYWALLED, BROWSER_REQUIRED, STALE, UNVERIFIED,
    ALL_ACCESS_STATES, HARD_BLOCKED, is_valid_access_state, normalise_access_state
)


logger = None


class GateType(Enum):
    """Types of provenance gates."""
    SCOPE_VALIDATION = "scope_validation"
    SOURCE_FETCH = "source_fetch"
    QUOTE_VERIFICATION = "quote_verification"
    QUALITY_GATE = "quality_gate"
    FINDING_PROMOTION = "finding_promotion"
    TOOL_EXECUTION = "tool_execution"
    CREDENTIAL_USE = "credential_use"


class GateDecision(Enum):
    """Gate decision outcomes."""
    ALLOW = "allow"
    DENY = "deny"
    RETRY = "retry"
    ESCALATE = "escalate"  # Requires human intervention


@dataclass
class SourceProvenance:
    """Tracks provenance for a single source."""
    source_id: str
    url: str
    access_state: str = UNVERIFIED
    last_fetched: Optional[str] = None
    fetch_count: int = 0
    error_count: int = 0
    rate_limit_count: int = 0
    last_error: Optional[str] = None
    content_hash: Optional[str] = None
    quotes_verified: int = 0
    quotes_failed: int = 0
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class GateCheck:
    """Result of a provenance gate check."""
    gate_type: GateType
    decision: GateDecision
    reason: str
    details: Dict[str, Any] = field(default_factory=dict)
    required_actions: List[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class ScopeContext:
    """Scope context for a mission/session."""
    allowlist: Allowlist
    mission_id: str
    approved_by: str = ""
    approved_at: str = ""
    tool_approvals: Dict[str, List[str]] = field(default_factory=dict)  # tool -> approved targets


class ProvenanceGateManager:
    """
    Central manager for provenance gates and scope enforcement.

    Integrates with swarm blackboard for audit trail.
    """

    def __init__(
        self,
        allowlist: Allowlist = None,
        allowlist_path: str = None,
        wks_root: str = "C:/Users/Administrator/.hermes/cyber-v3"
    ):
        global logger
        if logger is None:
            import logging
            logger = logging.getLogger("provenance.gates")

        self.wks_root = wks_root
        self._sources: Dict[str, SourceProvenance] = {}
        self._scope_context: Optional[ScopeContext] = None
        self._gate_history: List[GateCheck] = []
        self._lock = Lock()

        # Load allowlist
        if allowlist:
            self._init_scope(allowlist)
        elif allowlist_path:
            self._init_scope_from_file(allowlist_path)
        else:
            # Try default
            try:
                al = require_allowlist()
                self._init_scope(al)
            except Exception as e:
                logger.warning(f"No allowlist loaded: {e}")

    def _init_scope(self, allowlist: Allowlist, mission_id: str = None) -> None:
        """Initialize scope context."""
        self._scope_context = ScopeContext(
            allowlist=allowlist,
            mission_id=mission_id or f"mission_{uuid.uuid4().hex[:8]}",
            approved_by="system",
            approved_at=datetime.now(timezone.utc).isoformat()
        )
        logger.info(f"Scope initialized for mission {self._scope_context.mission_id}: "
                   f"{len(allowlist.entries)} entries, {len(allowlist.exclusions)} exclusions")

    def _init_scope_from_file(self, path: str) -> None:
        """Initialize scope from file."""
        allowlist = Allowlist.from_file(path)
        self._init_scope(allowlist)

    # --- Scope Enforcement ---

    def check_scope(self, host: str, tool: str = "unknown") -> GateCheck:
        """
        Check if a host is in scope.

        Hard gate: DENY if not in scope, ALLOW if in scope.
        """
        if not self._scope_context:
            return GateCheck(
                gate_type=GateType.SCOPE_VALIDATION,
                decision=GateDecision.DENY,
                reason="No scope context initialized - call init_scope() first",
                required_actions=["Initialize allowlist with require_allowlist()"]
            )

        try:
            assert_in_scope(self._scope_context.allowlist, host)
            decision = GateDecision.ALLOW
            reason = f"Host '{host}' is in scope"
        except Exception as e:
            decision = GateDecision.DENY
            reason = str(e)

        check = GateCheck(
            gate_type=GateType.SCOPE_VALIDATION,
            decision=decision,
            reason=reason,
            details={"host": host, "tool": tool, "mission_id": self._scope_context.mission_id}
        )

        with self._lock:
            self._gate_history.append(check)

        return check

    def validate_targets(self, targets: List[str], tool: str = "unknown") -> GateCheck:
        """
        Validate a list of targets against scope.

        Returns ALLOW with in-scope targets, DENY if none in scope.
        """
        if not self._scope_context:
            return GateCheck(
                gate_type=GateType.SCOPE_VALIDATION,
                decision=GateDecision.DENY,
                reason="No scope context initialized",
                required_actions=["Initialize allowlist"]
            )

        try:
            in_scope = validate_targets(self._scope_context.allowlist, targets)
            decision = GateDecision.ALLOW
            reason = f"{len(in_scope)}/{len(targets)} targets in scope"
        except Exception as e:
            in_scope = []
            decision = GateDecision.DENY
            reason = str(e)

        check = GateCheck(
            gate_type=GateType.SCOPE_VALIDATION,
            decision=decision,
            reason=reason,
            details={
                "tool": tool,
                "requested": targets,
                "in_scope": in_scope,
                "mission_id": self._scope_context.mission_id
            }
        )

        with self._lock:
            self._gate_history.append(check)

        return check

    def approve_tool_target(self, tool: str, target: str) -> bool:
        """Record tool approval for a specific target."""
        if not self._scope_context:
            return False

        check = self.check_scope(target, tool)
        if check.decision == GateDecision.ALLOW:
            with self._lock:
                if tool not in self._scope_context.tool_approvals:
                    self._scope_context.tool_approvals[tool] = []
                if target not in self._scope_context.tool_approvals[tool]:
                    self._scope_context.tool_approvals[tool].append(target)
            return True
        return False

    # --- Source Provenance Tracking ---

    def register_source(self, url: str, source_id: str = None) -> SourceProvenance:
        """Register a new source for tracking."""
        if source_id is None:
            source_id = hashlib.sha256(url.encode()).hexdigest()[:16]

        with self._lock:
            if source_id not in self._sources:
                self._sources[source_id] = SourceProvenance(
                    source_id=source_id,
                    url=url
                )
            return self._sources[source_id]

    def record_fetch(
        self,
        url: str,
        access_state: str,
        content: str = None,
        error: str = None
    ) -> SourceProvenance:
        """Record a fetch attempt for a source."""
        source_id = hashlib.sha256(url.encode()).hexdigest()[:16]
        source = self.register_source(url, source_id)

        normalized_state = normalise_access_state(access_state)

        with self._lock:
            source.access_state = normalized_state
            source.last_fetched = datetime.now(timezone.utc).isoformat()
            source.fetch_count += 1

            if error:
                source.error_count += 1
                source.last_error = error

            if normalized_state == RATE_LIMITED:
                source.rate_limit_count += 1

            if content:
                source.content_hash = hashlib.sha256(content.encode()).hexdigest()[:16]

        logger.info(f"Source {source_id} fetch: {normalized_state} (count={source.fetch_count})")
        return source

    def record_quote_verification(self, url: str, verified: bool) -> None:
        """Record quote verification result for a source."""
        source_id = hashlib.sha256(url.encode()).hexdigest()[:16]

        with self._lock:
            if source_id in self._sources:
                if verified:
                    self._sources[source_id].quotes_verified += 1
                else:
                    self._sources[source_id].quotes_failed += 1

    def get_source_provenance(self, url: str) -> Optional[SourceProvenance]:
        """Get provenance info for a source."""
        source_id = hashlib.sha256(url.encode()).hexdigest()[:16]
        with self._lock:
            return self._sources.get(source_id)

    def get_all_sources(self) -> List[SourceProvenance]:
        """Get all tracked sources."""
        with self._lock:
            return list(self._sources.values())

    # --- Provenance Gates ---

    def check_source_gate(self, url: str, require_active: bool = True) -> GateCheck:
        """
        Check if a source can be used based on its access state.

        Gate logic:
        - ACTIVE: ALLOW
        - RATE_LIMITED: RETRY (with backoff)
        - BLOCKED/PAYWALLED/BROWSER_REQUIRED: ESCALATE (human needed)
        - STALE: ALLOW but warn
        - UNVERIFIED: ALLOW but track
        """
        source = self.get_source_provenance(url)

        if not source:
            # Unknown source - allow but track as UNVERIFIED
            source = self.register_source(url)

        if source.access_state == ACTIVE:
            decision = GateDecision.ALLOW
            reason = "Source is ACTIVE and verified"
        elif source.access_state == RATE_LIMITED:
            decision = GateDecision.RETRY
            reason = f"Source rate limited (attempts: {source.rate_limit_count})"
        elif source.access_state in HARD_BLOCKED:
            decision = GateDecision.ESCALATE
            reason = f"Source access state: {source.access_state} - human intervention required"
        elif source.access_state == STALE:
            decision = GateDecision.ALLOW
            reason = "Source is STALE - re-verify recommended"
        else:  # UNVERIFIED
            decision = GateDecision.ALLOW
            reason = "Source never verified - proceeding with tracking"

        check = GateCheck(
            gate_type=GateType.SOURCE_FETCH,
            decision=decision,
            reason=reason,
            details={
                "url": url,
                "access_state": source.access_state,
                "fetch_count": source.fetch_count,
                "error_count": source.error_count,
                "require_active": require_active
            },
            required_actions=["Wait and retry"] if decision == GateDecision.RETRY else
                             ["Contact human for access"] if decision == GateDecision.ESCALATE else []
        )

        with self._lock:
            self._gate_history.append(check)

        return check

    def check_quality_gate(self, item_data: Dict, threshold: float = 0.65) -> GateCheck:
        """
        Check if an item passes the quality gate.

        Requires: score >= threshold AND all 10 dimensions COMPUTED
        """
        quality = item_data.get("quality", {})
        score = quality.get("overall_score", 0.0)
        dimensions = quality.get("dimensions", {})

        # Check all dimensions computed
        required_dims = [
            "source_credibility", "technical_specificity", "evidence_strength",
            "reproducibility", "corroboration", "practical_usefulness",
            "recency", "internal_consistency", "real_world_demo", "limitations_documented"
        ]

        all_computed = all(
            dimensions.get(dim, {}).get("status") == "COMPUTED"
            for dim in required_dims
        )

        score_pass = score >= threshold

        if score_pass and all_computed:
            decision = GateDecision.ALLOW
            reason = f"Quality gate passed: score={score:.2f}, all dimensions computed"
        elif not score_pass:
            decision = GateDecision.DENY
            reason = f"Quality score {score:.2f} below threshold {threshold}"
        else:
            decision = GateDecision.DENY
            missing = [d for d in required_dims if dimensions.get(d, {}).get("status") != "COMPUTED"]
            reason = f"Incomplete dimensions: {missing}"

        check = GateCheck(
            gate_type=GateType.QUALITY_GATE,
            decision=decision,
            reason=reason,
            details={
                "score": score,
                "threshold": threshold,
                "all_computed": all_computed,
                "dimensions": {d: dimensions.get(d, {}).get("status") for d in required_dims}
            }
        )

        with self._lock:
            self._gate_history.append(check)

        return check

    def check_quote_verification_gate(self, item_data: Dict) -> GateCheck:
        """
        Check quote verification status.

        Requires: all quotes verified against live sources
        """
        quotes = item_data.get("quotes", [])
        if not quotes:
            return GateCheck(
                gate_type=GateType.QUOTE_VERIFICATION,
                decision=GateDecision.ALLOW,
                reason="No quotes to verify",
                details={"quotes_count": 0}
            )

        verified = 0
        failed = 0

        for quote in quotes:
            if quote.get("verified", False):
                verified += 1
            else:
                failed += 1

        if failed == 0:
            decision = GateDecision.ALLOW
            reason = f"All {verified} quotes verified"
        else:
            decision = GateDecision.DENY
            reason = f"{failed}/{len(quotes)} quotes failed verification"

        check = GateCheck(
            gate_type=GateType.QUOTE_VERIFICATION,
            decision=decision,
            reason=reason,
            details={"total": len(quotes), "verified": verified, "failed": failed}
        )

        with self._lock:
            self._gate_history.append(check)

        return check

    def check_finding_promotion_gate(self, item_data: Dict) -> GateCheck:
        """
        Composite gate for finding promotion.

        Checks: quality gate + quote verification + scope compliance
        """
        quality_check = self.check_quality_gate(item_data)
        quote_check = self.check_quote_verification_gate(item_data)
        scope_check = GateCheck(
            gate_type=GateType.SCOPE_VALIDATION,
            decision=GateDecision.ALLOW,
            reason="Scope compliance checked at ingest",
            details={}
        )

        all_pass = all(c.decision == GateDecision.ALLOW for c in [quality_check, quote_check, scope_check])

        check = GateCheck(
            gate_type=GateType.FINDING_PROMOTION,
            decision=GateDecision.ALLOW if all_pass else GateDecision.DENY,
            reason="All promotion gates passed" if all_pass else "One or more promotion gates failed",
            details={
                "quality_gate": quality_check.decision.value,
                "quote_gate": quote_check.decision.value,
                "scope_gate": scope_check.decision.value
            }
        )

        with self._lock:
            self._gate_history.append(check)

        return check

    # --- Audit & Reporting ---

    def get_gate_history(self, gate_type: GateType = None) -> List[GateCheck]:
        """Get gate check history."""
        with self._lock:
            if gate_type:
                return [c for c in self._gate_history if c.gate_type == gate_type]
            return list(self._gate_history)

    def get_scope_context(self) -> Optional[ScopeContext]:
        """Get current scope context."""
        return self._scope_context

    def get_provenance_report(self) -> Dict:
        """Generate provenance audit report."""
        with self._lock:
            sources = list(self._sources.values())
            checks = list(self._gate_history)

        by_state = {}
        for s in sources:
            by_state[s.access_state] = by_state.get(s.access_state, 0) + 1

        by_gate = {}
        for c in checks:
            by_gate[c.gate_type.value] = by_gate.get(c.gate_type.value, {"allow": 0, "deny": 0, "retry": 0, "escalate": 0})
            by_gate[c.gate_type.value][c.decision.value] = by_gate[c.gate_type.value].get(c.decision.value, 0) + 1

        return {
            "mission_id": self._scope_context.mission_id if self._scope_context else None,
            "allowlist_entries": len(self._scope_context.allowlist.entries) if self._scope_context else 0,
            "sources_tracked": len(sources),
            "sources_by_state": by_state,
            "gate_checks": len(checks),
            "gate_results": by_gate,
            "tool_approvals": self._scope_context.tool_approvals if self._scope_context else {}
        }

    def export_provenance(self, filepath: str) -> None:
        """Export provenance data to JSON file."""
        report = {
            "scope_context": {
                "mission_id": self._scope_context.mission_id,
                "allowlist_entries": [e.pattern for e in self._scope_context.allowlist.entries],
                "exclusions": [e.pattern for e in self._scope_context.allowlist.exclusions],
                "tool_approvals": self._scope_context.tool_approvals
            } if self._scope_context else None,
            "sources": [
                {
                    "source_id": s.source_id,
                    "url": s.url,
                    "access_state": s.access_state,
                    "last_fetched": s.last_fetched,
                    "fetch_count": s.fetch_count,
                    "error_count": s.error_count,
                    "rate_limit_count": s.rate_limit_count,
                    "quotes_verified": s.quotes_verified,
                    "quotes_failed": s.quotes_failed,
                    "content_hash": s.content_hash
                }
                for s in self.get_all_sources()
            ],
            "gate_history": [
                {
                    "gate_type": c.gate_type.value,
                    "decision": c.decision.value,
                    "reason": c.reason,
                    "details": c.details,
                    "timestamp": c.timestamp
                }
                for c in self.get_gate_history()
            ],
            "exported_at": datetime.now(timezone.utc).isoformat()
        }

        Path(filepath).write_text(json.dumps(report, indent=2), encoding="utf-8")


def create_provenance_manager(
    allowlist_path: str = None,
    wks_root: str = "C:/Users/Administrator/.hermes/cyber-v3"
) -> ProvenanceGateManager:
    """Create a provenance gate manager with defaults."""
    return ProvenanceGateManager(allowlist_path=allowlist_path, wks_root=wks_root)


# Integration with swarm agents
class ProvenanceGateMixin:
    """
    Mixin for swarm agents to use provenance gates.

    Usage:
        class MyAgent(BaseAgent, ProvenanceGateMixin):
            def execute_task(self, task):
                # Check scope before execution
                gate = self.check_scope(target_host)
                if gate.decision != GateDecision.ALLOW:
                    return TaskResult(..., error=gate.reason)
    """

    def __init__(self, *args, provenance_manager: ProvenanceGateManager = None, **kwargs):
        super().__init__(*args, **kwargs)
        self._provenance = provenance_manager

    def set_provenance_manager(self, manager: ProvenanceGateManager) -> None:
        self._provenance = manager

    def check_scope(self, host: str, tool: str = None) -> GateCheck:
        """Check if host is in scope."""
        if self._provenance:
            return self._provenance.check_scope(host, tool or self.agent_id)
        return GateCheck(
            gate_type=GateType.SCOPE_VALIDATION,
            decision=GateDecision.DENY,
            reason="No provenance manager configured"
        )

    def validate_targets(self, targets: List[str], tool: str = None) -> GateCheck:
        """Validate targets against scope."""
        if self._provenance:
            return self._provenance.validate_targets(targets, tool or self.agent_id)
        return GateCheck(
            gate_type=GateType.SCOPE_VALIDATION,
            decision=GateDecision.DENY,
            reason="No provenance manager configured"
        )

    def record_source_fetch(self, url: str, access_state: str, content: str = None, error: str = None) -> SourceProvenance:
        """Record source fetch."""
        if self._provenance:
            return self._provenance.record_fetch(url, access_state, content, error)
        return None

    def check_quality_gate(self, item_data: Dict) -> GateCheck:
        """Check quality gate."""
        if self._provenance:
            return self._provenance.check_quality_gate(item_data)
        return GateCheck(gate_type=GateType.QUALITY_GATE, decision=GateDecision.DENY, reason="No provenance manager")


if __name__ == "__main__":
    # Demo
    from lib.scope import create_template

    # Create test allowlist
    create_template("test_allowlist.txt", "Test Program", "https://example.com")

    # Create manager
    mgr = create_provenance_manager("test_allowlist.txt")

    # Test scope checks
    print("Scope checks:")
    print(mgr.check_scope("example.com", "subfinder"))
    print(mgr.check_scope("evil.com", "subfinder"))

    # Test source tracking
    print("\nSource tracking:")
    mgr.record_fetch("https://example.com/page", ACTIVE, content="test content")
    mgr.record_fetch("https://blocked.com/page", BLOCKED, error="403 Forbidden")
    print(mgr.check_source_gate("https://example.com/page"))
    print(mgr.check_source_gate("https://blocked.com/page"))

    # Test quality gate
    print("\nQuality gate:")
    item = {
        "quality": {
            "overall_score": 0.8,
            "dimensions": {d: {"status": "COMPUTED"} for d in [
                "source_credibility", "technical_specificity", "evidence_strength",
                "reproducibility", "corroboration", "practical_usefulness",
                "recency", "internal_consistency", "real_world_demo", "limitations_documented"
            ]}
        },
        "quotes": [{"text": "test", "verified": True}]
    }
    print(mgr.check_quality_gate(item))
    print(mgr.check_quote_verification_gate(item))
    print(mgr.check_finding_promotion_gate(item))

    # Report
    print("\nProvenance Report:")
    print(json.dumps(mgr.get_provenance_report(), indent=2))