"""Ingestion Tracking — autonomous status state machine for source processing.

This module manages the complete ingestion lifecycle for every registered source,
tracking progress through DISCOVER → ACQUIRE → EXTRACT → ENUMERATE → ANALYZE →
EXTRACT TECHNIQUES → LINK EVIDENCE → VALIDATE → STORE → VERIFY → REPORT.

Status distinctions are enforced at each stage; a source never collapses
multiple independent stages into a single ambiguous status.
"""

from __future__ import annotations

import sqlite3
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from dataclasses import dataclass, field
from enum import Enum

from . import config, store


class DiscoveryStatus(str, Enum):
    DISCOVERED = "DISCOVERED"
    DUPLICATE = "DUPLICATE"
    INVALID = "INVALID"
    BLOCKED = "BLOCKED"


class AcquisitionStatus(str, Enum):
    PENDING = "PENDING"
    DOWNLOADED = "DOWNLOADED"
    CLONED = "CLONED"
    ACQUISITION_FAILED = "ACQUISITION_FAILED"


class ExtractionStatus(str, Enum):
    PENDING = "PENDING"
    IN_PROGRESS = "IN_PROGRESS"
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    EXTRACTION_FAILED = "EXTRACTION_FAILED"


class AnalysisStatus(str, Enum):
    PENDING = "PENDING"
    IN_PROGRESS = "IN_PROGRESS"
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    ANALYSIS_FAILED = "ANALYSIS_FAILED"


class StorageStatus(str, Enum):
    PENDING = "PENDING"
    STORED = "STORED"
    PARTIALLY_STORED = "PARTIALLY_STORED"
    STORAGE_FAILED = "STORAGE_FAILED"
    NO_NEW_KNOWLEDGE = "NO_NEW_KNOWLEDGE"


class ValidationStatus(str, Enum):
    VERIFIED_COMPLETE = "VERIFIED_COMPLETE"
    VERIFIED_PARTIAL = "VERIFIED_PARTIAL"
    FAILED = "FAILED"
    NEEDS_REVIEW = "NEEDS_REVIEW"
    PENDING = "PENDING"


@dataclass
class SourceRecord:
    """Complete tracking record for a source."""
    source_id: int
    url: str
    host: str
    title: str | None
    publisher: str | None
    source_type: str
    catalog_name: str
    repository_identifier: str | None
    
    # Status fields
    discovery_status: DiscoveryStatus
    acquisition_status: AcquisitionStatus
    extraction_status: ExtractionStatus
    analysis_status: AnalysisStatus
    storage_status: StorageStatus
    validation_status: ValidationStatus
    
    # Counters
    reading_completeness: float = 0.0
    technique_extraction_count: int = 0
    unique_knowledge_findings_count: int = 0
    duplicate_findings_count: int = 0
    contradictory_findings_count: int = 0
    retry_count: int = 0
    
    # Metadata (stored as semicolon-delimited strings in DB)
    error_details: str | None = None
    last_processing_timestamp: str | None = None
    evidence_references: str = ""
    processing_run_ids: str = ""
    
    @property
    def evidence_refs_list(self) -> list[str]:
        return [r for r in self.evidence_references.split(";") if r]
    
    @property
    def run_ids_list(self) -> list[str]:
        return [r for r in self.processing_run_ids.split(";") if r]
    
    # Timestamps
    discovery_timestamp: str | None = None
    last_modification_timestamp: str | None = None
    
    @property
    def is_terminal(self) -> bool:
        """True if source has reached a final documented state."""
        return self.validation_status in (
            ValidationStatus.VERIFIED_COMPLETE,
            ValidationStatus.VERIFIED_PARTIAL,
            ValidationStatus.FAILED,
            ValidationStatus.NEEDS_REVIEW,
        )
    
    @property
    def current_stage(self) -> str:
        """Human-readable current processing stage."""
        if self.discovery_status != DiscoveryStatus.DISCOVERED:
            return f"discovery:{self.discovery_status.value}"
        if self.acquisition_status != AcquisitionStatus.PENDING:
            return f"acquisition:{self.acquisition_status.value}"
        if self.extraction_status != ExtractionStatus.PENDING:
            return f"extraction:{self.extraction_status.value}"
        if self.analysis_status != AnalysisStatus.PENDING:
            return f"analysis:{self.analysis_status.value}"
        if self.storage_status != StorageStatus.PENDING:
            return f"storage:{self.storage_status.value}"
        return f"validation:{self.validation_status.value}"


class IngestionTracker:
    """Manages the persistent ingestion tracking state machine."""
    
    def __init__(self, db_path: Path | None = None):
        self.db_path = db_path or config.db_path()
    
    def _connect(self) -> sqlite3.Connection:
        return store.connect(self.db_path)
    
    def _now(self) -> str:
        return datetime.now(timezone.utc).isoformat(timespec="seconds")
    
    # ── Status transitions ────────────────────────────────────────────
    
    def mark_discovery(self, source_id: int, status: DiscoveryStatus, 
                       error: str | None = None) -> None:
        """Update discovery status."""
        con = self._connect()
        try:
            cur = con.cursor()
            cur.execute("""
                UPDATE source SET
                    discovery_status = ?,
                    error_details = COALESCE(?, error_details),
                    last_processing_timestamp = ?,
                    retry_count = retry_count + 1
                WHERE id = ?
            """, (status.value, error, self._now(), source_id))
            con.commit()
        finally:
            con.close()
    
    def mark_acquisition(self, source_id: int, status: AcquisitionStatus,
                         error: str | None = None) -> None:
        """Update acquisition status."""
        con = self._connect()
        try:
            cur = con.cursor()
            cur.execute("""
                UPDATE source SET
                    acquisition_status = ?,
                    error_details = COALESCE(?, error_details),
                    last_processing_timestamp = ?,
                    retry_count = retry_count + 1
                WHERE id = ?
            """, (status.value, error, self._now(), source_id))
            con.commit()
        finally:
            con.close()
    
    def mark_extraction(self, source_id: int, status: ExtractionStatus,
                        completeness: float | None = None,
                        error: str | None = None) -> None:
        """Update extraction status with optional completeness."""
        con = self._connect()
        try:
            cur = con.cursor()
            fields = ["extraction_status = ?", "last_processing_timestamp = ?", 
                     "retry_count = retry_count + 1"]
            vals = [status.value, self._now()]
            
            if completeness is not None:
                fields.append("reading_completeness = ?")
                vals.append(completeness)
            if error:
                fields.append("error_details = ?")
                vals.append(error)
            
            vals.append(source_id)
            cur.execute(f"UPDATE source SET {', '.join(fields)} WHERE id = ?", vals)
            con.commit()
        finally:
            con.close()
    
    def mark_analysis(self, source_id: int, status: AnalysisStatus,
                      technique_count: int | None = None,
                      unique_findings: int | None = None,
                      duplicate_findings: int | None = None,
                      contradictory_findings: int | None = None,
                      error: str | None = None) -> None:
        """Update analysis status with extraction counts."""
        con = self._connect()
        try:
            cur = con.cursor()
            fields = ["analysis_status = ?", "last_processing_timestamp = ?",
                     "retry_count = retry_count + 1"]
            vals = [status.value, self._now()]
            
            if technique_count is not None:
                fields.append("technique_extraction_count = ?")
                vals.append(technique_count)
            if unique_findings is not None:
                fields.append("unique_knowledge_findings_count = ?")
                vals.append(unique_findings)
            if duplicate_findings is not None:
                fields.append("duplicate_findings_count = ?")
                vals.append(duplicate_findings)
            if contradictory_findings is not None:
                fields.append("contradictory_findings_count = ?")
                vals.append(contradictory_findings)
            if error:
                fields.append("error_details = ?")
                vals.append(error)
            
            vals.append(source_id)
            cur.execute(f"UPDATE source SET {', '.join(fields)} WHERE id = ?", vals)
            con.commit()
        finally:
            con.close()
    
    def mark_storage(self, source_id: int, status: StorageStatus,
                     error: str | None = None) -> None:
        """Update storage status."""
        con = self._connect()
        try:
            cur = con.cursor()
            cur.execute("""
                UPDATE source SET
                    storage_status = ?,
                    error_details = COALESCE(?, error_details),
                    last_processing_timestamp = ?,
                    retry_count = retry_count + 1
                WHERE id = ?
            """, (status.value, error, self._now(), source_id))
            con.commit()
        finally:
            con.close()
    
    def mark_validation(self, source_id: int, status: ValidationStatus,
                        error: str | None = None) -> None:
        """Update final validation status."""
        con = self._connect()
        try:
            cur = con.cursor()
            cur.execute("""
                UPDATE source SET
                    validation_status = ?,
                    error_details = COALESCE(?, error_details),
                    last_processing_timestamp = ?,
                    retry_count = retry_count + 1
                WHERE id = ?
            """, (status.value, error, self._now(), source_id))
            con.commit()
        finally:
            con.close()
    
    def add_evidence_ref(self, source_id: int, evidence_ref: str) -> None:
        """Append an evidence reference."""
        con = self._connect()
        try:
            cur = con.cursor()
            cur.execute("""
                UPDATE source SET
                    evidence_references = COALESCE(evidence_references, '') || ? || ';'
                WHERE id = ?
            """, (evidence_ref, source_id))
            con.commit()
        finally:
            con.close()
    
    def add_run_id(self, source_id: int, run_id: str) -> None:
        """Append a processing run ID."""
        con = self._connect()
        try:
            cur = con.cursor()
            cur.execute("""
                UPDATE source SET
                    processing_run_ids = COALESCE(processing_run_ids, '') || ? || ';'
                WHERE id = ?
            """, (run_id, source_id))
            con.commit()
        finally:
            con.close()
    
    # ── Query methods ─────────────────────────────────────────────────
    
    def get_source(self, source_id: int) -> SourceRecord | None:
        """Load a source tracking record."""
        con = self._connect()
        try:
            cur = con.cursor()
            cur.execute("""
                SELECT id, url, host, title, publisher, source_type,
                       catalog_name, repository_identifier,
                       discovery_status, acquisition_status, extraction_status,
                       analysis_status, storage_status, validation_status,
                       reading_completeness, technique_extraction_count,
                       unique_knowledge_findings_count, duplicate_findings_count,
                       contradictory_findings_count, retry_count,
                       error_details, last_processing_timestamp
                FROM source WHERE id = ?
            """, (source_id,))
            row = cur.fetchone()
            if not row:
                return None
            
            return SourceRecord(
                source_id=row[0],
                url=row[1],
                host=row[2],
                title=row[3],
                publisher=row[4],
                source_type=row[5],
                catalog_name=row[6],
                repository_identifier=row[7],
                discovery_status=DiscoveryStatus(row[8]) if row[8] else DiscoveryStatus.DISCOVERED,
                acquisition_status=AcquisitionStatus(row[9]) if row[9] else AcquisitionStatus.PENDING,
                extraction_status=ExtractionStatus(row[10]) if row[10] else ExtractionStatus.PENDING,
                analysis_status=AnalysisStatus(row[11]) if row[11] else AnalysisStatus.PENDING,
                storage_status=StorageStatus(row[12]) if row[12] else StorageStatus.PENDING,
                validation_status=ValidationStatus(row[13]) if row[13] else ValidationStatus.NEEDS_REVIEW,
                reading_completeness=row[14] or 0.0,
                technique_extraction_count=row[15] or 0,
                unique_knowledge_findings_count=row[16] or 0,
                duplicate_findings_count=row[17] or 0,
                contradictory_findings_count=row[18] or 0,
                retry_count=row[19] or 0,
                error_details=row[20],
                last_processing_timestamp=row[21],
            )
        finally:
            con.close()
    
    def get_sources_by_status(self, discovery: DiscoveryStatus | None = None,
                               acquisition: AcquisitionStatus | None = None,
                               extraction: ExtractionStatus | None = None,
                               analysis: AnalysisStatus | None = None,
                               storage: StorageStatus | None = None,
                               validation: ValidationStatus | None = None,
                               catalog: str | None = None,
                               limit: int = 1000,
                               exclude_terminal: bool = True) -> list[SourceRecord]:
        """Query sources by status combination.

        Args:
            exclude_terminal: If True and validation=None, exclude sources with
                terminal validation statuses (VERIFIED_COMPLETE, VERIFIED_PARTIAL,
                FAILED, NEEDS_REVIEW). This is the desired behavior for finding
                sources that still need processing.
        """
        con = self._connect()
        try:
            cur = con.cursor()
            conditions = []
            vals = []

            if discovery:
                conditions.append("discovery_status = ?")
                vals.append(discovery.value)
            if acquisition:
                conditions.append("acquisition_status = ?")
                vals.append(acquisition.value)
            if extraction:
                conditions.append("extraction_status = ?")
                vals.append(extraction.value)
            if analysis:
                conditions.append("analysis_status = ?")
                vals.append(analysis.value)
            if storage:
                conditions.append("storage_status = ?")
                vals.append(storage.value)
            if validation:
                conditions.append("validation_status = ?")
                vals.append(validation.value)
            elif exclude_terminal:
                # Exclude terminal validation statuses when validation filter not specified
                terminal_statuses = tuple(s.value for s in (
                    ValidationStatus.VERIFIED_COMPLETE,
                    ValidationStatus.VERIFIED_PARTIAL,
                    ValidationStatus.FAILED,
                    ValidationStatus.NEEDS_REVIEW,
                ))
                placeholders = ",".join(["?"] * len(terminal_statuses))
                conditions.append(f"validation_status NOT IN ({placeholders})")
                vals.extend(terminal_statuses)
            if catalog:
                conditions.append("catalog_name = ?")
                vals.append(catalog)

            where = " WHERE " + " AND ".join(conditions) if conditions else ""
            vals.append(limit)

            cur.execute(f"""
                SELECT id, url, host, title, publisher, source_type,
                       catalog_name, repository_identifier,
                       discovery_status, acquisition_status, extraction_status,
                       analysis_status, storage_status, validation_status,
                       reading_completeness, technique_extraction_count,
                       unique_knowledge_findings_count, duplicate_findings_count,
                       contradictory_findings_count, retry_count,
                       error_details, last_processing_timestamp
                FROM source{where}
                ORDER BY last_processing_timestamp IS NULL, last_processing_timestamp
                LIMIT ?
            """, vals)
            
            results = []
            for row in cur.fetchall():
                results.append(SourceRecord(
                    source_id=row[0],
                    url=row[1],
                    host=row[2],
                    title=row[3],
                    publisher=row[4],
                    source_type=row[5],
                    catalog_name=row[6],
                    repository_identifier=row[7],
                    discovery_status=DiscoveryStatus(row[8]) if row[8] else DiscoveryStatus.DISCOVERED,
                    acquisition_status=AcquisitionStatus(row[9]) if row[9] else AcquisitionStatus.PENDING,
                    extraction_status=ExtractionStatus(row[10]) if row[10] else ExtractionStatus.PENDING,
                    analysis_status=AnalysisStatus(row[11]) if row[11] else AnalysisStatus.PENDING,
                    storage_status=StorageStatus(row[12]) if row[12] else StorageStatus.PENDING,
                    validation_status=ValidationStatus(row[13]) if row[13] else ValidationStatus.NEEDS_REVIEW,
                    reading_completeness=row[14] or 0.0,
                    technique_extraction_count=row[15] or 0,
                    unique_knowledge_findings_count=row[16] or 0,
                    duplicate_findings_count=row[17] or 0,
                    contradictory_findings_count=row[18] or 0,
                    retry_count=row[19] or 0,
                    error_details=row[20],
                    last_processing_timestamp=row[21],
                ))
            return results
        finally:
            con.close()
    
    def get_pending_sources(self, catalog: str | None = None,
                             limit: int = 100) -> list[SourceRecord]:
        """Get sources that haven't reached terminal state, ordered by priority."""
        # Get more sources than needed since we filter out terminal ones
        all_candidates = self.get_sources_by_status(
            validation=None,
            catalog=catalog,
            limit=limit * 5,  # Get extra to account for terminal filtering
        )
        # Filter out terminal sources
        pending = [s for s in all_candidates if not s.is_terminal]
        return pending[:limit]
    
    def get_blocked_sources(self, limit: int = 100) -> list[SourceRecord]:
        """Get sources in BLOCKED or NEEDS_REVIEW state."""
        con = self._connect()
        try:
            cur = con.cursor()
            cur.execute("""
                SELECT id, url, host, title, publisher, source_type,
                       catalog_name, repository_identifier,
                       discovery_status, acquisition_status, extraction_status,
                       analysis_status, storage_status, validation_status,
                       reading_completeness, technique_extraction_count,
                       unique_knowledge_findings_count, duplicate_findings_count,
                       contradictory_findings_count, retry_count,
                       error_details, last_processing_timestamp
                FROM source
                WHERE discovery_status = ? 
                   OR validation_status = ?
                ORDER BY retry_count DESC
                LIMIT ?
            """, (DiscoveryStatus.BLOCKED.value, ValidationStatus.NEEDS_REVIEW.value, limit))
            
            results = []
            for row in cur.fetchall():
                results.append(SourceRecord(
                    source_id=row[0],
                    url=row[1],
                    host=row[2],
                    title=row[3],
                    publisher=row[4],
                    source_type=row[5],
                    catalog_name=row[6],
                    repository_identifier=row[7],
                    discovery_status=DiscoveryStatus(row[8]),
                    acquisition_status=AcquisitionStatus(row[9]),
                    extraction_status=ExtractionStatus(row[10]),
                    analysis_status=AnalysisStatus(row[11]),
                    storage_status=StorageStatus(row[12]),
                    validation_status=ValidationStatus(row[13]),
                    reading_completeness=row[14] or 0.0,
                    technique_extraction_count=row[15] or 0,
                    unique_knowledge_findings_count=row[16] or 0,
                    duplicate_findings_count=row[17] or 0,
                    contradictory_findings_count=row[18] or 0,
                    retry_count=row[19] or 0,
                    error_details=row[20],
                    last_processing_timestamp=row[21],
                ))
            return results
        finally:
            con.close()
    
    # ── Statistics and reporting ──────────────────────────────────────
    
    def get_global_stats(self) -> dict[str, Any]:
        """Generate global ingestion dashboard statistics."""
        con = self._connect()
        try:
            cur = con.cursor()
            
            # Total catalog entries
            cur.execute("SELECT COUNT(*) FROM source")
            total_catalog = cur.fetchone()[0]
            
            # Discovery stats
            cur.execute("""
                SELECT discovery_status, COUNT(*) 
                FROM source 
                GROUP BY discovery_status
            """)
            discovery_stats = dict(cur.fetchall())
            
            # Acquisition stats
            cur.execute("""
                SELECT acquisition_status, COUNT(*) 
                FROM source 
                GROUP BY acquisition_status
            """)
            acquisition_stats = dict(cur.fetchall())
            
            # Extraction stats
            cur.execute("""
                SELECT extraction_status, COUNT(*) 
                FROM source 
                GROUP BY extraction_status
            """)
            extraction_stats = dict(cur.fetchall())
            
            # Analysis stats
            cur.execute("""
                SELECT analysis_status, COUNT(*) 
                FROM source 
                GROUP BY analysis_status
            """)
            analysis_stats = dict(cur.fetchall())
            
            # Storage stats
            cur.execute("""
                SELECT storage_status, COUNT(*) 
                FROM source 
                GROUP BY storage_status
            """)
            storage_stats = dict(cur.fetchall())
            
            # Validation stats
            cur.execute("""
                SELECT validation_status, COUNT(*) 
                FROM source 
                GROUP BY validation_status
            """)
            validation_stats = dict(cur.fetchall())
            
            # Use a fresh cursor for the aggregate query to avoid cursor state issues
            # after multiple GROUP BY queries on the same cursor
            agg_cur = con.cursor()
            agg_cur.execute("""
                SELECT 
                    SUM(technique_extraction_count) as total_techniques,
                    SUM(unique_knowledge_findings_count) as unique_techniques,
                    SUM(duplicate_findings_count) as duplicate_findings,
                    SUM(contradictory_findings_count) as contradictory_findings,
                    COUNT(DISTINCT CASE WHEN validation_status IN (?, ?) THEN id END) as stored_findings
                FROM source
            """, (ValidationStatus.VERIFIED_COMPLETE.value, ValidationStatus.VERIFIED_PARTIAL.value))
            agg = agg_cur.fetchone()
            
            # Source-by-source table data
            cur.execute("""
                SELECT 
                    id, url, source_type, catalog_name,
                    acquisition_status, extraction_status, analysis_status,
                    storage_status, validation_status,
                    reading_completeness,
                    technique_extraction_count,
                    validation_status
                FROM source
                ORDER BY catalog_name, url
            """)
            source_rows = []
            for row in cur.fetchall():
                source_rows.append({
                    "id": row[0],
                    "url": row[1][:80],
                    "type": row[2],
                    "catalog": row[3],
                    "acquisition": row[4],
                    "extraction": row[5],
                    "analysis": row[6],
                    "storage": row[7],
                    "validation": row[8],
                    "coverage": round(row[9] or 0, 2),
                    "techniques": row[10] or 0,
                    "final_status": row[11],
                })
            
            return {
                "total_catalog_entries": total_catalog,
                "unique_discovered_sources": total_catalog - discovery_stats.get(DiscoveryStatus.DUPLICATE.value, 0),
                "duplicate_entries": discovery_stats.get(DiscoveryStatus.DUPLICATE.value, 0),
                "invalid_sources": discovery_stats.get(DiscoveryStatus.INVALID.value, 0),
                "blocked_sources": discovery_stats.get(DiscoveryStatus.BLOCKED.value, 0),
                "discovery_stats": discovery_stats,
                "acquisition_stats": acquisition_stats,
                "extraction_stats": extraction_stats,
                "analysis_stats": analysis_stats,
                "storage_stats": storage_stats,
                "validation_stats": validation_stats,
                "total_techniques_extracted": agg[0] or 0,
                "unique_techniques_identified": agg[1] or 0,
                "existing_techniques_enriched": 0,  # TODO: compute from evidence links
                "contradictions_discovered": agg[3] or 0,
                "findings_successfully_stored": agg[4] or 0,
                "findings_awaiting_validation": validation_stats.get(ValidationStatus.NEEDS_REVIEW.value, 0),
                "source_table": source_rows,
            }
        finally:
            con.close()
    
    def export_dashboard(self, output_path: Path | None = None) -> Path:
        """Export the global dashboard as JSON."""
        stats = self.get_global_stats()
        output_path = output_path or config.root() / "research" / "ingestion_dashboard.json"
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(stats, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        return output_path
    
    # ── Batch processing helpers ──────────────────────────────────────
    
    def create_batch(self, sources: list[SourceRecord], 
                     batch_name: str | None = None) -> str:
        """Create a named processing batch with a unique run ID."""
        run_id = batch_name or f"batch_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:8]}"
        for src in sources:
            self.add_run_id(src.source_id, run_id)
        return run_id
    
    def get_sources_for_batch(self, catalog: str | None = None, 
                               max_sources: int = 50,
                               max_retries: int = 3) -> list[SourceRecord]:
        """Get next batch of sources ready for processing."""
        pending = self.get_pending_sources(catalog=catalog, limit=max_sources * 2)
        # Filter by retry count and non-terminal
        ready = [s for s in pending if s.retry_count < max_retries and not s.is_terminal]
        return ready[:max_sources]


def create_tracker(db_path: Path | None = None) -> IngestionTracker:
    """Factory function for creating an ingestion tracker."""
    return IngestionTracker(db_path)