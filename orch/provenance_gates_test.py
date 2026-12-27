"""Tests for Provenance Gates and Scope Enforcement."""

from __future__ import annotations

import json
import tempfile
import os
from pathlib import Path

import pytest

from orch.provenance_gates import (
    ProvenanceGateManager,
    SourceProvenance,
    GateCheck,
    GateType,
    GateDecision,
    ScopeContext,
    ProvenanceGateMixin,
    create_provenance_manager,
)
from orch.provenance import (
    ACTIVE, RATE_LIMITED, BLOCKED, PAYWALLED, BROWSER_REQUIRED, STALE, UNVERIFIED,
    HARD_BLOCKED
)
from lib.scope import Allowlist, AllowlistEntry, create_template


class TestProvenanceGateManager:
    """Tests for ProvenanceGateManager."""

    def setup_method(self):
        """Create temp allowlist for each test."""
        self.temp_dir = tempfile.mkdtemp()
        self.allowlist_path = Path(self.temp_dir) / "allowlist.txt"
        create_template(str(self.allowlist_path), "Test Program", "https://example.com")

    def teardown_method(self):
        """Cleanup temp files."""
        import shutil
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_manager_creation(self):
        """Test manager creation with allowlist."""
        mgr = create_provenance_manager(str(self.allowlist_path))
        assert mgr is not None
        assert mgr._scope_context is not None
        assert mgr._scope_context.mission_id.startswith("mission_")

    def test_scope_check_allow(self):
        """Test scope check for in-scope host."""
        mgr = create_provenance_manager(str(self.allowlist_path))
        check = mgr.check_scope("example.com", "subfinder")
        assert check.decision == GateDecision.ALLOW
        assert "in scope" in check.reason.lower()

    def test_scope_check_deny(self):
        """Test scope check for out-of-scope host."""
        mgr = create_provenance_manager(str(self.allowlist_path))
        check = mgr.check_scope("evil.com", "subfinder")
        assert check.decision == GateDecision.DENY
        assert "not in scope" in check.reason.lower()

    def test_scope_check_wildcard(self):
        """Test scope check with wildcard allowlist."""
        mgr = create_provenance_manager(str(self.allowlist_path))
        check = mgr.check_scope("api.example.com", "subfinder")
        assert check.decision == GateDecision.ALLOW

    def test_validate_targets(self):
        """Test target list validation."""
        mgr = create_provenance_manager(str(self.allowlist_path))
        check = mgr.validate_targets(["example.com", "api.example.com", "evil.com"], "httpx")
        assert check.decision == GateDecision.ALLOW
        assert len(check.details["in_scope"]) == 2
        assert "example.com" in check.details["in_scope"]
        assert "api.example.com" in check.details["in_scope"]

    def test_validate_targets_all_denied(self):
        """Test target list with none in scope."""
        mgr = create_provenance_manager(str(self.allowlist_path))
        check = mgr.validate_targets(["evil.com", "bad.com"], "httpx")
        assert check.decision == GateDecision.DENY
        assert len(check.details["in_scope"]) == 0

    def test_source_registration(self):
        """Test source registration and tracking."""
        mgr = create_provenance_manager(str(self.allowlist_path))
        source = mgr.register_source("https://example.com/page")
        assert source.source_id is not None
        assert source.url == "https://example.com/page"
        assert source.access_state == UNVERIFIED

    def test_record_fetch_active(self):
        """Test recording ACTIVE fetch."""
        mgr = create_provenance_manager(str(self.allowlist_path))
        source = mgr.record_fetch("https://example.com/page", ACTIVE, content="test content")
        assert source.access_state == ACTIVE
        assert source.fetch_count == 1
        assert source.content_hash is not None

    def test_record_fetch_blocked(self):
        """Test recording BLOCKED fetch."""
        mgr = create_provenance_manager(str(self.allowlist_path))
        source = mgr.record_fetch("https://blocked.com/page", BLOCKED, error="403 Forbidden")
        assert source.access_state == BLOCKED
        assert source.error_count == 1
        assert source.last_error == "403 Forbidden"

    def test_record_fetch_rate_limited(self):
        """Test recording RATE_LIMITED fetch."""
        mgr = create_provenance_manager(str(self.allowlist_path))
        source = mgr.record_fetch("https://limited.com/page", RATE_LIMITED)
        assert source.access_state == RATE_LIMITED
        assert source.rate_limit_count == 1

    def test_check_source_gate_active(self):
        """Test source gate for ACTIVE source."""
        mgr = create_provenance_manager(str(self.allowlist_path))
        mgr.record_fetch("https://example.com/page", ACTIVE)
        check = mgr.check_source_gate("https://example.com/page")
        assert check.decision == GateDecision.ALLOW

    def test_check_source_gate_rate_limited(self):
        """Test source gate for RATE_LIMITED source."""
        mgr = create_provenance_manager(str(self.allowlist_path))
        mgr.record_fetch("https://limited.com/page", RATE_LIMITED)
        check = mgr.check_source_gate("https://limited.com/page")
        assert check.decision == GateDecision.RETRY

    def test_check_source_gate_hard_blocked(self):
        """Test source gate for hard blocked states."""
        mgr = create_provenance_manager(str(self.allowlist_path))
        for state in HARD_BLOCKED:
            mgr.record_fetch(f"https://{state.lower()}.com/page", state)
            check = mgr.check_source_gate(f"https://{state.lower()}.com/page")
            assert check.decision == GateDecision.ESCALATE, f"Failed for {state}"

    def test_check_source_gate_stale(self):
        """Test source gate for STALE source."""
        mgr = create_provenance_manager(str(self.allowlist_path))
        mgr.record_fetch("https://stale.com/page", STALE)
        check = mgr.check_source_gate("https://stale.com/page")
        assert check.decision == GateDecision.ALLOW
        assert "STALE" in check.reason

    def test_check_source_gate_unverified(self):
        """Test source gate for UNVERIFIED source."""
        mgr = create_provenance_manager(str(self.allowlist_path))
        check = mgr.check_source_gate("https://unknown.com/page")
        assert check.decision == GateDecision.ALLOW
        assert "never verified" in check.reason.lower()

    def test_quality_gate_pass(self):
        """Test quality gate with passing score and all dimensions."""
        mgr = create_provenance_manager(str(self.allowlist_path))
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
        check = mgr.check_quality_gate(item)
        assert check.decision == GateDecision.ALLOW
        assert "passed" in check.reason.lower()

    def test_quality_gate_fail_score(self):
        """Test quality gate with failing score."""
        mgr = create_provenance_manager(str(self.allowlist_path))
        item = {
            "quality": {
                "overall_score": 0.5,  # Below 0.65 threshold
                "dimensions": {d: {"status": "COMPUTED"} for d in [
                    "source_credibility", "technical_specificity", "evidence_strength",
                    "reproducibility", "corroboration", "practical_usefulness",
                    "recency", "internal_consistency", "real_world_demo", "limitations_documented"
                ]}
            },
            "quotes": [{"text": "test", "verified": True}]
        }
        check = mgr.check_quality_gate(item)
        assert check.decision == GateDecision.DENY
        assert "below threshold" in check.reason.lower()

    def test_quality_gate_fail_incomplete(self):
        """Test quality gate with incomplete dimensions."""
        mgr = create_provenance_manager(str(self.allowlist_path))
        item = {
            "quality": {
                "overall_score": 0.8,
                "dimensions": {
                    "source_credibility": {"status": "COMPUTED"},
                    # Missing other dimensions
                }
            },
            "quotes": [{"text": "test", "verified": True}]
        }
        check = mgr.check_quality_gate(item)
        assert check.decision == GateDecision.DENY
        assert "incomplete" in check.reason.lower()

    def test_quote_verification_gate(self):
        """Test quote verification gate."""
        mgr = create_provenance_manager(str(self.allowlist_path))

        # All verified
        item = {"quotes": [{"text": "q1", "verified": True}, {"text": "q2", "verified": True}]}
        check = mgr.check_quote_verification_gate(item)
        assert check.decision == GateDecision.ALLOW

        # Some failed
        item = {"quotes": [{"text": "q1", "verified": True}, {"text": "q2", "verified": False}]}
        check = mgr.check_quote_verification_gate(item)
        assert check.decision == GateDecision.DENY

        # No quotes
        item = {"quotes": []}
        check = mgr.check_quote_verification_gate(item)
        assert check.decision == GateDecision.ALLOW

    def test_finding_promotion_gate(self):
        """Test composite finding promotion gate."""
        mgr = create_provenance_manager(str(self.allowlist_path))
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
        check = mgr.check_finding_promotion_gate(item)
        assert check.decision == GateDecision.ALLOW
        assert "passed" in check.reason.lower()

    def test_provenance_report(self):
        """Test provenance audit report generation."""
        mgr = create_provenance_manager(str(self.allowlist_path))
        mgr.record_fetch("https://active.com", ACTIVE)
        mgr.record_fetch("https://blocked.com", BLOCKED)
        mgr.check_scope("example.com", "subfinder")
        mgr.check_quality_gate({
            "quality": {"overall_score": 0.8, "dimensions": {}},
            "quotes": []
        })

        report = mgr.get_provenance_report()
        assert report["mission_id"] is not None
        assert report["allowlist_entries"] == 2
        assert report["sources_tracked"] == 2
        assert report["sources_by_state"]["ACTIVE"] == 1
        assert report["sources_by_state"]["BLOCKED"] == 1
        assert report["gate_checks"] > 0

    def test_export_provenance(self):
        """Test provenance export to JSON."""
        mgr = create_provenance_manager(str(self.allowlist_path))
        mgr.record_fetch("https://example.com", ACTIVE)

        export_path = Path(self.temp_dir) / "provenance_export.json"
        mgr.export_provenance(str(export_path))

        assert export_path.exists()
        with open(export_path) as f:
            data = json.load(f)
        assert "sources" in data
        assert "gate_history" in data
        assert len(data["sources"]) == 1

    def test_tool_approval_tracking(self):
        """Test tool approval tracking."""
        mgr = create_provenance_manager(str(self.allowlist_path))
        approved = mgr.approve_tool_target("subfinder", "example.com")
        assert approved is True

        approved = mgr.approve_tool_target("subfinder", "evil.com")
        assert approved is False  # Out of scope

        context = mgr.get_scope_context()
        assert "subfinder" in context.tool_approvals
        assert "example.com" in context.tool_approvals["subfinder"]


class TestProvenanceGateMixin:
    """Tests for ProvenanceGateMixin integration."""

    def test_mixin_scope_check(self):
        """Test mixin scope checking."""
        from orch.swarm.agents.base import BaseAgent, AgentConfig
        from orch.swarm.blackboard import Blackboard, AgentRole

        class TestAgent(BaseAgent, ProvenanceGateMixin):
            def execute_task(self, task):
                return None

            def _tick(self):
                pass

        # Create temp allowlist
        temp_dir = tempfile.mkdtemp()
        allowlist_path = Path(temp_dir) / "allowlist.txt"
        create_template(str(allowlist_path), "Test", "https://example.com")

        try:
            mgr = create_provenance_manager(str(allowlist_path))
            config = AgentConfig(agent_id="test-001", role=AgentRole.RECON_WORKER)
            blackboard = Blackboard()
            agent = TestAgent(config, blackboard)
            agent.set_provenance_manager(mgr)

            check = agent.check_scope("example.com")
            assert check.decision == GateDecision.ALLOW

            check = agent.check_scope("evil.com")
            assert check.decision == GateDecision.DENY
        finally:
            import shutil
            shutil.rmtree(temp_dir, ignore_errors=True)


class TestScopeIntegration:
    """Tests for scope integration with missions."""

    def test_allowlist_from_mission(self):
        """Test creating allowlist from mission contract."""
        from lib.scope import allowlist_from_mission

        mission = {
            "objective": "Test recon for example.com",
            "scope": {
                "domains": ["example.com", "*.example.com"],
                "exclusions": ["admin.example.com"],
                "program_url": "https://bugcrowd.com/example"
            }
        }

        allowlist = allowlist_from_mission(mission)
        assert len(allowlist.entries) == 2
        assert len(allowlist.exclusions) == 1
        assert allowlist.program_name == "Test recon for example.com"
        assert allowlist.program_url == "https://bugcrowd.com/example"
        assert allowlist.matches("example.com")
        assert allowlist.matches("api.example.com")
        assert not allowlist.matches("admin.example.com")
        assert not allowlist.matches("evil.com")


if __name__ == "__main__":
    pytest.main([__file__, "-v"])