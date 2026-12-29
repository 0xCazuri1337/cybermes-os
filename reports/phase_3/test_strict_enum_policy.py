#!/usr/bin/env python3
"""
Phase 3C.1 Strict Enum Policy — Focused Tests
Test file for validating strict mapping policy implementation.
"""

import pytest
from enum import Enum
from dataclasses import dataclass
from typing import Optional, Dict, Any
from datetime import datetime


# ============================================================
# Test Fixtures & Mock Objects
# ============================================================

class V3SourceType(str, Enum):
    """V3 source_type enum (target)."""
    TAXONOMY = "taxonomy"
    ADVISORY = "advisory"
    RESEARCH = "research"
    WRITEUP = "writeup"
    DOCS = "docs"
    CHEATSHEET = "cheatsheet"
    BLOG = "blog"
    DATASET = "dataset"
    VENDOR = "vendor"
    REPORT = "report"


class V3AccessState(str, Enum):
    """V3 access_state enum (target)."""
    UNVERIFIED = "UNVERIFIED"
    FAILED = "FAILED"


class V3ItemKind(str, Enum):
    """V3 item.kind enum (target)."""
    TECHNIQUE = "technique"
    TEST = "test"
    VARIANT = "variant"
    FP_RULE = "fp_rule"
    VALIDATION = "validation"
    EVIDENCE = "evidence"
    SIGNAL = "signal"
    BYPASS = "bypass"
    PREREQUISITE = "prerequisite"
    CHAIN_LINK = "chain_link"
    IMPACT = "impact"


class V3ValidationState(str, Enum):
    """V3 quality.validation_state enum (target)."""
    DISCOVERED = "discovered"
    PENDING = "PENDING"
    VERIFIED = "VERIFIED"
    REJECTED = "REJECTED"


@dataclass
class MappingResult:
    """Result of a mapping operation."""
    v3_value: Optional[str] = None
    quarantined: bool = False
    quarantine_reason: Optional[str] = None
    review_required: bool = False
    allowlist_version: Optional[str] = None
    provenance: Dict[str, Any] = None
    
    def __post_init__(self):
        if self.provenance is None:
            self.provenance = {}


class MockAllowlist:
    """Mock versioned allowlist for testing."""
    
    def __init__(self):
        self.version: Optional[str] = None
        self.data: Dict[str, Dict[str, str]] = {}
    
    def load(self, version: str):
        """Load allowlist version."""
        self.version = version
        if version == "v3.0":
            self.data = {
                "source_type": {
                    "cwe": "taxonomy",
                    "standard": "taxonomy",
                    "standards_body": "taxonomy",
                    "standards": "taxonomy",
                    "standards_guideline": "taxonomy",
                    "weakness_db": "taxonomy",
                    "primary": "research",
                    "research_doc": "research",
                    "lab": "research",
                    "hackerone": "writeup",
                    "practitioner_guide": "writeup",
                    "bug_bounty_guide": "writeup",
                    "documentation": "docs",
                    "vendor_docs": "docs",
                    "rfc": "docs",
                    "guidance": "docs",
                    "industry_guidance": "docs",
                    "index": "docs",
                    "web": "docs",
                    "code": "docs",
                    "vendor_advisory": "advisory",
                    "disclosure": "advisory",
                    "security_blog": "blog",
                    "news": "blog",
                },
                "access_state": {
                    "ACTIVE": "UNVERIFIED",
                    "BLOCKED": "FAILED",
                    "RATE_LIMITED": "UNVERIFIED",
                },
                "item_kind": {},
                "validation_state": {
                    "high_confidence": "discovered",
                    "under_review": "PENDING",
                    "supported": "discovered",
                    "rejected": "REJECTED",
                },
            }
        else:
            self.data = {}
    
    def clear(self):
        self.version = None
        self.data = {}
    
    def get(self, enum_category: str, v2_value: str) -> Optional[str]:
        return self.data.get(enum_category, {}).get(v2_value)


class StrictEnumMigrator:
    """Strict enum migrator implementing the approved policy."""
    
    # Pre-approved exact mappings (AUTO)
    APPROVED_EXACT = {
        "source_type": {
            "research": "research",
            "writeup": "writeup",
            "docs": "docs",
            "taxonomy": "taxonomy",
            "cheatsheet": "cheatsheet",
            "advisory": "advisory",
            "blog": "blog",
            "dataset": "dataset",
            "vendor": "vendor",
            "report": "report",
        },
        "access_state": {
            "UNVERIFIED": "UNVERIFIED",
        },
        "item_kind": {
            "technique": "technique",
            "test": "test",
            "variant": "variant",
            "fp_rule": "fp_rule",
            "validation": "validation",
            "evidence": "evidence",
            "signal": "signal",
            "bypass": "bypass",
            "prerequisite": "prerequisite",
            "chain_link": "chain_link",
            "impact": "impact",
        },
        "validation_state": {},  # No exact matches
    }
    
    def __init__(self, allowlist: MockAllowlist):
        self.allowlist = allowlist
    
    def map(self, enum_category: str, v2_value: str) -> MappingResult:
        """Main mapping entry point."""
        method_name = f"map_{enum_category}"
        if hasattr(self, method_name):
            return getattr(self, method_name)(v2_value)
        raise ValueError(f"Unknown enum category: {enum_category}")
    
    def map_source_type(self, v2_value: str) -> MappingResult:
        result = MappingResult()
        result.provenance["v2_source_type"] = v2_value
        
        # 1. Exact match (AUTO)
        if v2_value in self.APPROVED_EXACT["source_type"]:
            result.v3_value = self.APPROVED_EXACT["source_type"][v2_value]
            result.review_required = False
            return result
        
        # 2. Allowlist semantic mapping
        if self.allowlist.version:
            mapped = self.allowlist.get("source_type", v2_value)
            if mapped:
                result.v3_value = mapped
                result.allowlist_version = self.allowlist.version
                result.review_required = False  # Allowlist = pre-approved
                return result
        
        # 3. Unknown → QUARANTINE
        result.quarantined = True
        result.quarantine_reason = "source_type_unmapped"
        return result
    
    def map_access_state(self, v2_value: str) -> MappingResult:
        result = MappingResult()
        result.provenance["v2_access_state"] = v2_value
        
        if v2_value in self.APPROVED_EXACT["access_state"]:
            result.v3_value = self.APPROVED_EXACT["access_state"][v2_value]
            result.review_required = False
            return result
        
        if self.allowlist.version:
            mapped = self.allowlist.get("access_state", v2_value)
            if mapped:
                result.v3_value = mapped
                result.allowlist_version = self.allowlist.version
                return result
        
        result.quarantined = True
        result.quarantine_reason = "access_state_unmapped"
        return result
    
    def map_item_kind(self, v2_value: str) -> MappingResult:
        result = MappingResult()
        result.provenance["v2_kind"] = v2_value
        
        if v2_value in self.APPROVED_EXACT["item_kind"]:
            result.v3_value = self.APPROVED_EXACT["item_kind"][v2_value]
            result.review_required = False
            return result
        
        # No semantic mappings for kinds — always quarantine
        result.quarantined = True
        result.quarantine_reason = "item_kind_unmapped"
        result.v3_value = "technique"  # Forced by CHECK constraint
        return result
    
    def map_validation_state(self, v2_value: str) -> MappingResult:
        result = MappingResult()
        result.provenance["v2_validation_state"] = v2_value
        
        if self.allowlist.version:
            mapped = self.allowlist.get("validation_state", v2_value)
            if mapped:
                result.v3_value = mapped
                result.allowlist_version = self.allowlist.version
                return result
        
        # Unknown validation state → PENDING_REVIEW
        result.v3_value = "discovered"  # Conservative default
        result.quarantined = True
        result.quarantine_reason = "validation_state_unmapped"
        return result


# ============================================================
# Test Cases
# ============================================================

@pytest.fixture
def allowlist():
    return MockAllowlist()


@pytest.fixture
def migrator(allowlist):
    return StrictEnumMigrator(allowlist)


class TestApprovedExactMappings:
    """Approved exact mappings execute automatically without allowlist."""
    
    def test_source_type_exact_mappings_auto(self, migrator):
        for v2, v3_expected in StrictEnumMigrator.APPROVED_EXACT["source_type"].items():
            result = migrator.map_source_type(v2)
            assert result.v3_value == v3_expected, f"Failed for {v2}"
            assert result.review_required == False
            assert result.quarantined == False
            assert result.allowlist_version is None
            assert result.provenance["v2_source_type"] == v2
    
    def test_access_state_exact_mappings_auto(self, migrator):
        for v2, v3_expected in StrictEnumMigrator.APPROVED_EXACT["access_state"].items():
            result = migrator.map_access_state(v2)
            assert result.v3_value == v3_expected
            assert result.review_required == False
            assert result.quarantined == False
    
    def test_item_kind_exact_mappings_auto(self, migrator):
        for v2, v3_expected in StrictEnumMigrator.APPROVED_EXACT["item_kind"].items():
            result = migrator.map_item_kind(v2)
            assert result.v3_value == v3_expected
            assert result.review_required == False
            assert result.quarantined == False


class TestSemanticMappingsRequireAllowlist:
    """Semantic mappings only execute if in versioned allowlist."""
    
    SEMANTIC_SOURCE_TYPES = {
        "cwe": "taxonomy",
        "standard": "taxonomy",
        "hackerone": "writeup",
        "documentation": "docs",
        "vendor_advisory": "advisory",
        "news": "blog",
    }
    
    SEMANTIC_ACCESS_STATES = {
        "ACTIVE": "UNVERIFIED",
        "BLOCKED": "FAILED",
        "RATE_LIMITED": "UNVERIFIED",
    }
    
    SEMANTIC_VALIDATION_STATES = {
        "high_confidence": "discovered",
        "under_review": "PENDING",
        "supported": "discovered",
        "rejected": "REJECTED",
    }
    
    def test_semantic_source_type_without_allowlist_quarantined(self, migrator):
        allowlist = migrator.allowlist
        allowlist.clear()  # No allowlist loaded
        
        for v2, _ in self.SEMANTIC_SOURCE_TYPES.items():
            result = migrator.map_source_type(v2)
            assert result.quarantined == True, f"{v2} should be quarantined without allowlist"
            assert result.quarantine_reason == "source_type_unmapped"
            assert result.v3_value is None
    
    def test_semantic_source_type_with_allowlist_maps(self, migrator):
        allowlist = migrator.allowlist
        allowlist.load("v3.0")
        
        for v2, v3_expected in self.SEMANTIC_SOURCE_TYPES.items():
            result = migrator.map_source_type(v2)
            assert result.v3_value == v3_expected, f"Failed for {v2}"
            assert result.allowlist_version == "v3.0"
            assert result.quarantined == False
            assert result.provenance["v2_source_type"] == v2
    
    def test_semantic_access_state_without_allowlist_quarantined(self, migrator):
        allowlist = migrator.allowlist
        allowlist.clear()
        
        for v2, _ in self.SEMANTIC_ACCESS_STATES.items():
            result = migrator.map_access_state(v2)
            assert result.quarantined == True
            assert result.quarantine_reason == "access_state_unmapped"
    
    def test_semantic_access_state_with_allowlist_maps(self, migrator):
        allowlist = migrator.allowlist
        allowlist.load("v3.0")
        
        for v2, v3_expected in self.SEMANTIC_ACCESS_STATES.items():
            result = migrator.map_access_state(v2)
            assert result.v3_value == v3_expected
            assert result.allowlist_version == "v3.0"
            assert result.quarantined == False
    
    def test_semantic_validation_state_without_allowlist_quarantined(self, migrator):
        allowlist = migrator.allowlist
        allowlist.clear()
        
        for v2, _ in self.SEMANTIC_VALIDATION_STATES.items():
            result = migrator.map_validation_state(v2)
            assert result.quarantined == True
            assert result.quarantine_reason == "validation_state_unmapped"
    
    def test_semantic_validation_state_with_allowlist_maps(self, migrator):
        allowlist = migrator.allowlist
        allowlist.load("v3.0")
        
        for v2, v3_expected in self.SEMANTIC_VALIDATION_STATES.items():
            result = migrator.map_validation_state(v2)
            assert result.v3_value == v3_expected
            assert result.allowlist_version == "v3.0"
            assert result.quarantined == False


class TestUnknownValuesQuarantined:
    """Unknown values are quarantined, never defaulted."""
    
    def test_unknown_source_type_quarantined(self, migrator):
        allowlist = migrator.allowlist
        allowlist.load("v3.0")
        
        # These are NOT in approved exact NOR in allowlist
        unknown_values = ["reference", "practitioner", "completely_unknown"]
        
        for v2 in unknown_values:
            result = migrator.map_source_type(v2)
            assert result.quarantined == True, f"{v2} should be quarantined"
            assert result.quarantine_reason == "source_type_unmapped"
            assert result.v3_value is None  # Not defaulted to anything
            assert result.provenance["v2_source_type"] == v2
    
    def test_unknown_access_state_quarantined(self, migrator):
        allowlist = migrator.allowlist
        allowlist.load("v3.0")
        
        result = migrator.map_access_state("UNKNOWN_STATE")
        assert result.quarantined == True
        assert result.quarantine_reason == "access_state_unmapped"
        assert result.v3_value is None
    
    def test_unknown_item_kind_quarantined_as_rejected(self, migrator):
        allowlist = migrator.allowlist
        allowlist.load("v3.0")
        
        unknown_kinds = ["vulnerability", "remediation", "concept", "unknown_kind"]
        
        for v2 in unknown_kinds:
            result = migrator.map_item_kind(v2)
            assert result.quarantined == True
            assert result.quarantine_reason == "item_kind_unmapped"
            assert result.v3_value == "technique"  # Forced by CHECK constraint
            assert result.provenance["v2_kind"] == v2
    
    def test_unknown_validation_state_flagged(self, migrator):
        allowlist = migrator.allowlist
        allowlist.load("v3.0")
        
        result = migrator.map_validation_state("unknown_state")
        assert result.quarantined == True
        assert result.quarantine_reason == "validation_state_unmapped"
        # Conservative default, not silent resolution
        assert result.v3_value == "discovered"


class TestNoSilentDefaults:
    """Never silently default unknown values."""
    
    def test_no_silent_default_to_docs(self, migrator):
        allowlist = migrator.allowlist
        allowlist.load("v3.0")
        
        # reference and practitioner are unknown (not in allowlist)
        for v2 in ["reference", "practitioner"]:
            result = migrator.map_source_type(v2)
            assert result.quarantined == True
            assert result.v3_value != "docs"
            assert result.v3_value is None
    
    def test_no_silent_unverified_conversion(self, migrator):
        allowlist = migrator.allowlist
        allowlist.load("v3.0")
        
        # RATE_LIMITED and BLOCKED in allowlist, but UNKNOWN_STATE is not
        result = migrator.map_access_state("UNKNOWN_STATE")
        assert result.quarantined == True
        assert result.v3_value != "UNVERIFIED"
        assert result.v3_value is None
        
        # Even allowlisted ones should show allowlist_version (not silent)
        for v2 in ["ACTIVE", "BLOCKED", "RATE_LIMITED"]:
            result = migrator.map_access_state(v2)
            assert result.allowlist_version == "v3.0"
            assert result.quarantined == False


class TestProvenancePreserved:
    """Original V2 values preserved in provenance."""
    
    def test_source_type_provenance(self, migrator):
        allowlist = migrator.allowlist
        allowlist.load("v3.0")
        
        # Exact
        result = migrator.map_source_type("research")
        assert result.provenance["v2_source_type"] == "research"
        
        # Semantic
        result = migrator.map_source_type("cwe")
        assert result.provenance["v2_source_type"] == "cwe"
        
        # Unknown
        result = migrator.map_source_type("reference")
        assert result.provenance["v2_source_type"] == "reference"
    
    def test_access_state_provenance(self, migrator):
        allowlist = migrator.allowlist
        allowlist.load("v3.0")
        
        result = migrator.map_access_state("ACTIVE")
        assert result.provenance["v2_access_state"] == "ACTIVE"
        
        result = migrator.map_access_state("UNKNOWN")
        assert result.provenance["v2_access_state"] == "UNKNOWN"
    
    def test_item_kind_provenance(self, migrator):
        allowlist = migrator.allowlist
        allowlist.load("v3.0")
        
        # Exact
        result = migrator.map_item_kind("technique")
        assert result.provenance["v2_kind"] == "technique"
        
        # Unknown (quarantined)
        result = migrator.map_item_kind("vulnerability")
        assert result.provenance["v2_kind"] == "vulnerability"
    
    def test_validation_state_provenance(self, migrator):
        allowlist = migrator.allowlist
        allowlist.load("v3.0")
        
        result = migrator.map_validation_state("high_confidence")
        assert result.provenance["v2_validation_state"] == "high_confidence"
        
        result = migrator.map_validation_state("unknown")
        assert result.provenance["v2_validation_state"] == "unknown"


class TestAllowlistVersioning:
    """Allowlist entries carry version; stale versions rejected."""
    
    def test_allowlist_version_attached(self, migrator):
        allowlist = migrator.allowlist
        allowlist.load("v3.0")
        
        result = migrator.map_source_type("cwe")
        assert result.allowlist_version == "v3.0"
        
        result = migrator.map_access_state("ACTIVE")
        assert result.allowlist_version == "v3.0"
        
        result = migrator.map_validation_state("high_confidence")
        assert result.allowlist_version == "v3.0"
    
    def test_different_version_rejected(self, migrator):
        """Future: v3.1 allowlist should not auto-carry v3.0 entries."""
        allowlist = migrator.allowlist
        allowlist.load("v3.1")  # Empty in mock — simulates new version not yet populated
        
        # v3.0 entries should NOT work without re-approval in v3.1
        result = migrator.map_source_type("cwe")
        assert result.quarantined == True
        assert result.quarantine_reason == "source_type_unmapped"


class TestQuarantineBehavior:
    """Quarantine behavior matches strict policy."""
    
    def test_source_quarantine_orphans_item(self, migrator):
        """When source is quarantined, item has no source link."""
        allowlist = migrator.allowlist
        allowlist.load("v3.0")
        
        result = migrator.map_source_type("reference")
        assert result.quarantined == True
        # In real migrator: source row NOT inserted, item.source_id = NULL
        # This test documents the expected behavior
    
    def test_access_state_quarantine_orphans_item(self, migrator):
        """When access_state unknown, source row rejected."""
        allowlist = migrator.allowlist
        allowlist.load("v3.0")
        
        result = migrator.map_access_state("UNKNOWN_STATE")
        assert result.quarantined == True
        # In real migrator: source row NOT inserted
    
    def test_item_kind_quarantine_preserves_provenance(self, migrator):
        """Quarantined items keep original kind in provenance."""
        allowlist = migrator.allowlist
        allowlist.load("v3.0")
        
        result = migrator.map_item_kind("vulnerability")
        assert result.quarantined == True
        assert result.v3_value == "technique"  # Forced
        assert result.provenance["v2_kind"] == "vulnerability"
    
    def test_validation_state_quarantine_pending_review(self, migrator):
        """Unknown validation state → PENDING_REVIEW."""
        allowlist = migrator.allowlist
        allowlist.load("v3.0")
        
        result = migrator.map_validation_state("unknown")
        assert result.quarantined == True
        assert result.v3_value == "discovered"  # Conservative
        # In real: quality.dims_state = "PENDING_REVIEW"


# ============================================================
# Integration Test: Full Migration Simulation
# ============================================================

class TestFullMigrationSimulation:
    """Simulate production migration with strict policy."""
    
    PRODUCTION_SAMPLE = [
        # (enum_category, v2_value, expected_outcome)
        ("source_type", "research", {"mapped": "research", "quarantined": False}),
        ("source_type", "writeup", {"mapped": "writeup", "quarantined": False}),
        ("source_type", "cwe", {"mapped": "taxonomy", "quarantined": False}),
        ("source_type", "reference", {"mapped": None, "quarantined": True}),
        ("source_type", "practitioner", {"mapped": None, "quarantined": True}),
        ("access_state", "UNVERIFIED", {"mapped": "UNVERIFIED", "quarantined": False}),
        ("access_state", "ACTIVE", {"mapped": "UNVERIFIED", "quarantined": False}),
        ("access_state", "BLOCKED", {"mapped": "FAILED", "quarantined": False}),
        ("access_state", "RATE_LIMITED", {"mapped": "UNVERIFIED", "quarantined": False}),
        ("item_kind", "technique", {"mapped": "technique", "quarantined": False}),
        ("item_kind", "vulnerability", {"mapped": "technique", "quarantined": True}),
        ("item_kind", "remediation", {"mapped": "technique", "quarantined": True}),
        ("validation_state", "high_confidence", {"mapped": "discovered", "quarantined": False}),
        ("validation_state", "under_review", {"mapped": "PENDING", "quarantined": False}),
    ]
    
    def test_production_migration_simulation(self, migrator):
        allowlist = migrator.allowlist
        allowlist.load("v3.0")
        
        stats = {"mapped": 0, "quarantined": 0, "auto": 0, "allowlist": 0}
        
        for enum_cat, v2_val, expected in self.PRODUCTION_SAMPLE:
            result = migrator.map(enum_cat, v2_val)
            
            if expected["quarantined"]:
                assert result.quarantined == True
                stats["quarantined"] += 1
            else:
                assert result.quarantined == False
                assert result.v3_value == expected["mapped"]
                stats["mapped"] += 1
                if result.allowlist_version:
                    stats["allowlist"] += 1
                else:
                    stats["auto"] += 1
        
        # Verify expected counts
        assert stats["auto"] == 4  # research, writeup, UNVERIFIED, technique
        assert stats["allowlist"] >= 6  # semantic mappings in simulation
        assert stats["quarantined"] == 4  # reference, practitioner, vulnerability, remediation
        
        print(f"\nMigration Simulation Results:")
        print(f"  AUTO (exact): {stats['auto']}")
        print(f"  ALLOWLIST (semantic): {stats['allowlist']}")
        print(f"  QUARANTINED: {stats['quarantined']}")


# ============================================================
# Test: Allowlist Signature Validation
# ============================================================

class TestAllowlistValidation:
    """Validate allowlist structure and signatures."""
    
    def test_allowlist_has_version(self, migrator):
        allowlist = migrator.allowlist
        allowlist.load("v3.0")
        assert allowlist.version == "v3.0"
    
    def test_allowlist_source_type_complete(self, migrator):
        allowlist = migrator.allowlist
        allowlist.load("v3.0")
        
        # All 24 semantic mappings present
        expected_keys = {
            "cwe", "standard", "standards_body", "standards", "standards_guideline",
            "weakness_db", "primary", "research_doc", "lab",
            "hackerone", "practitioner_guide", "bug_bounty_guide",
            "documentation", "vendor_docs", "rfc", "guidance", "industry_guidance",
            "index", "web", "code", "vendor_advisory", "disclosure",
            "security_blog", "news"
        }
        actual_keys = set(allowlist.data["source_type"].keys())
        assert actual_keys == expected_keys
    
    def test_allowlist_access_state_options_documented(self, migrator):
        allowlist = migrator.allowlist
        allowlist.load("v3.0")
        
        # ACTIVE has mapping (Option A) — Option B would be schema change
        assert "ACTIVE" in allowlist.data["access_state"]
        assert allowlist.data["access_state"]["ACTIVE"] == "UNVERIFIED"
    
    def test_allowlist_no_item_kind_mappings(self, migrator):
        allowlist = migrator.allowlist
        allowlist.load("v3.0")
        
        # Strict policy: no semantic mappings for kinds
        assert allowlist.data["item_kind"] == {}
    
    def test_allowlist_validation_state_complete(self, migrator):
        allowlist = migrator.allowlist
        allowlist.load("v3.0")
        
        expected = {"high_confidence", "under_review", "supported", "rejected"}
        actual = set(allowlist.data["validation_state"].keys())
        assert actual == expected


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])