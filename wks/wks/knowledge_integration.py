"""Knowledge Integration — integrates findings with the existing WKS architecture.

Respects the existing separation between:
- Raw sources
- Extracted evidence
- Research findings
- Validated techniques
- Canonical knowledge
- Skills and executable capabilities

All proposed knowledge changes pass through the project's existing validation
and governance mechanisms (wks.quality, wks.routing, wks.ingest).
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .analysis_engine import AnalysisResult, TechniqueFinding
from .ingestion_tracking import IngestionTracker
from . import config, store, quality, routing, pipeline


@dataclass
class IntegrationResult:
    """Result of integrating findings into knowledge."""
    source_id: int
    findings_processed: int
    findings_stored: int
    findings_rejected: int
    findings_pending_review: int
    errors: list[str] = None
    integration_status: str = "COMPLETE"
    
    def __post_init__(self):
        if self.errors is None:
            self.errors = []


class KnowledgeIntegrator:
    """Integrates validated findings with the existing WKS architecture."""
    
    def __init__(self, db_path: Path | None = None):
        self.db_path = db_path or config.db_path()
        self.tracker = IngestionTracker(db_path)
    
    def _connect(self) -> sqlite3.Connection:
        return store.connect(self.db_path)
    
    def integrate(self, source_id: int, analysis: AnalysisResult,
                  acquisition_url: str) -> IntegrationResult:
        """Integrate analysis findings into the WKS knowledge store."""
        con = self._connect()
        result = IntegrationResult(
            source_id=source_id,
            findings_processed=len(analysis.techniques_found),
            findings_stored=0,
            findings_rejected=0,
            findings_pending_review=0,
        )
        
        try:
            # Process each finding through the quality gate
            for finding in analysis.techniques_found:
                try:
                    # Check if class exists in taxonomy
                    class_id = finding.vulnerability_category
                    if class_id == "unknown" or store.get_class(con, class_id) is None:
                        # Map to a valid class or skip
                        result.findings_rejected += 1
                        result.errors.append(f"Unknown class: {class_id}")
                        continue
                    
                    # Create a research intake file entry
                    # Use the existing ingest_claim pipeline
                    verdict = self._ingest_finding(con, finding, acquisition_url)
                    
                    state = verdict.get("state", "")
                    if state in ("supported", "validated", "under_review"):
                        result.findings_stored += 1
                    elif state == "rejected":
                        result.findings_rejected += 1
                    else:
                        result.findings_pending_review += 1
                        
                except Exception as e:
                    result.findings_rejected += 1
                    result.errors.append(f"Error processing finding {finding.finding_id}: {e}")
            
            con.commit()
            
            # Update tracking status
            self._update_tracking(source_id, result)
            
        except Exception as e:
            result.integration_status = "FAILED"
            result.errors.append(str(e))
        finally:
            con.close()
        
        return result
    
    def _ingest_finding(self, con: sqlite3.Connection, finding: TechniqueFinding,
                        acquisition_url: str) -> dict[str, Any]:
        """Ingest a single finding through the WKS quality gate."""
        # Prepare sources for ingest_claim
        sources = [{
            "url": acquisition_url,
            "source_type": "writeup",  # Default
            "title": finding.technique_name,
            "quote": finding.description[:500],  # Truncated quote
            "locator": finding.exact_location,
        }]
        
        # Determine kind based on novelty
        kind_map = {
            "new": "technique",
            "enrichment": "evidence",
            "variant": "variant",
            "contradiction": "evidence",
            "duplicate": "no_change",
        }
        kind = kind_map.get(finding.novelty_type, "technique")
        
        try:
            verdict = pipeline.ingest_claim(
                con,
                item_key=f"ingest_{finding.finding_id}",
                class_id=finding.vulnerability_category,
                claim=finding.technique_name,
                kind=kind,
                sources=sources,
                body=finding.description,
                disproof=finding.limitations[0] if finding.limitations else None,
                surface=None,
                severity_hint=None,
                hunting_value=3,
                origin="autonomous_ingestion",
            )
            return verdict
        except Exception as e:
            return {"passed": False, "status": "ERROR", "error": str(e)}
    
    def _update_tracking(self, source_id: int, result: IntegrationResult) -> None:
        """Update ingestion tracking with integration results."""
        # Update source tracking status
        from .ingestion_tracking import StorageStatus, ValidationStatus
        
        con = self._connect()
        try:
            cur = con.cursor()
            
            if result.findings_stored > 0:
                storage_status = StorageStatus.STORED
            elif result.findings_pending_review > 0:
                storage_status = StorageStatus.PARTIALLY_STORED
            elif result.findings_processed > 0 and result.findings_rejected == result.findings_processed:
                storage_status = StorageStatus.NO_NEW_KNOWLEDGE
            else:
                storage_status = StorageStatus.PARTIALLY_STORED
            
            # Determine validation status based on integration results
            if result.findings_stored > 0 and result.findings_rejected == 0:
                validation_status = ValidationStatus.VERIFIED_COMPLETE
            elif result.findings_stored > 0 and result.findings_rejected > 0:
                validation_status = ValidationStatus.VERIFIED_PARTIAL
            elif result.findings_processed > 0 and result.findings_rejected == result.findings_processed:
                validation_status = ValidationStatus.NO_NEW_KNOWLEDGE
            else:
                validation_status = ValidationStatus.PENDING
            
            cur.execute("""
                UPDATE source SET
                    storage_status = ?,
                    validation_status = ?,
                    unique_knowledge_findings_count = ?,
                    technique_extraction_count = ?,
                    last_processing_timestamp = ?
                WHERE id = ?
            """, (
                storage_status.value,
                validation_status.value,
                result.findings_stored,
                result.findings_processed,
                datetime.now(timezone.utc).isoformat(timespec="seconds"),
                source_id,
            ))
            con.commit()
        finally:
            con.close()


def create_integrator(db_path: Path | None = None) -> KnowledgeIntegrator:
    """Factory function."""
    return KnowledgeIntegrator(db_path)