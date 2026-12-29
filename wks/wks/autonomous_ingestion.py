"""Autonomous Ingestion Pipeline — orchestrates the full ingestion loop.

DISCOVER → NORMALIZE → CLASSIFY → DEDUPLICATE → QUEUE → ACQUIRE →
EXTRACT → ENUMERATE → ANALYZE → EXTRACT TECHNIQUES → LINK EVIDENCE →
VALIDATE → STORE → VERIFY → REPORT

Processes every registered source through all stages with persistent tracking,
checkpointing, retry, and resumability.
"""

from __future__ import annotations

import json
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .acquisition_engine import create_acquisition_engine, AcquisitionResult
from .extraction_engine import create_extraction_engine, ExtractionResult
from .analysis_engine import create_analysis_engine, AnalysisResult
from .knowledge_integration import create_integrator, IntegrationResult
from .ingestion_tracking import create_tracker, IngestionTracker
from . import config, store


class AutonomousIngestionPipeline:
    """Orchestrates the full autonomous ingestion loop."""
    
    def __init__(self, db_path: Path | None = None):
        self.db_path = db_path or config.db_path()
        self.tracker = create_tracker(db_path)
        self.acquisition = create_acquisition_engine()
        self.extraction = create_extraction_engine()
        self.analysis = create_analysis_engine()
        self.integration = create_integrator(db_path)
        self.stats = {
            "sources_processed": 0,
            "sources_acquired": 0,
            "sources_extracted": 0,
            "sources_analyzed": 0,
            "sources_integrated": 0,
            "sources_failed": 0,
            "total_chunks": 0,
            "total_techniques": 0,
        }
    
    def _now(self) -> str:
        return datetime.now(timezone.utc).isoformat(timespec="seconds")
    
    def process_source(self, source_id: int, url: str, source_type: str) -> dict[str, Any]:
        """Process a single source through all stages."""
        from .ingestion_tracking import (
            DiscoveryStatus, AcquisitionStatus, ExtractionStatus,
            AnalysisStatus, StorageStatus, ValidationStatus,
        )
        
        result = {
            "source_id": source_id,
            "url": url,
            "status": "PENDING",
            "stages": {},
        }
        
        # Stage 1: Discovery (already done during inventory)
        self.tracker.mark_discovery(source_id, DiscoveryStatus.DISCOVERED)
        result["stages"]["discovery"] = "DISCOVERED"
        
        # Stage 2: Acquisition
        try:
            acq_result = self.acquisition.acquire(source_id, url, source_type)
            if not acq_result.success:
                self.tracker.mark_acquisition(source_id, AcquisitionStatus.ACQUISITION_FAILED, acq_result.error)
                self.tracker.mark_validation(source_id, ValidationStatus.FAILED, acq_result.error)
                result["status"] = "ACQUISITION_FAILED"
                result["stages"]["acquisition"] = acq_result.error
                return result
            
            self.tracker.mark_acquisition(
                source_id, 
                AcquisitionStatus.DOWNLOADED if "github" not in acq_result.content_type else AcquisitionStatus.CLONED,
            )
            result["stages"]["acquisition"] = "SUCCESS"
            self.stats["sources_acquired"] += 1
            
        except Exception as e:
            self.tracker.mark_acquisition(source_id, AcquisitionStatus.ACQUISITION_FAILED, str(e))
            self.tracker.mark_validation(source_id, ValidationStatus.FAILED, str(e))
            result["status"] = "ACQUISITION_ERROR"
            result["stages"]["acquisition"] = str(e)
            return result
        
        # Stage 3: Extraction
        try:
            ext_result = self.extraction.extract(acq_result)
            if ext_result.extraction_status != "COMPLETE":
                self.tracker.mark_extraction(source_id, ExtractionStatus.EXTRACTION_FAILED, error=ext_result.error)
                self.tracker.mark_validation(source_id, ValidationStatus.FAILED, ext_result.error)
                result["status"] = "EXTRACTION_FAILED"
                result["stages"]["extraction"] = ext_result.error
                return result
            
            self.tracker.mark_extraction(source_id, ExtractionStatus.COMPLETE, 
                                       completeness=1.0)
            result["stages"]["extraction"] = f"{ext_result.total_chunks} chunks"
            self.stats["sources_extracted"] += 1
            self.stats["total_chunks"] += ext_result.total_chunks
            
        except Exception as e:
            self.tracker.mark_extraction(source_id, ExtractionStatus.EXTRACTION_FAILED, error=str(e))
            self.tracker.mark_validation(source_id, ValidationStatus.FAILED, str(e))
            result["status"] = "EXTRACTION_ERROR"
            result["stages"]["extraction"] = str(e)
            return result
        
        # Stage 4: Analysis
        try:
            ana_result = self.analysis.analyze(ext_result)
            if ana_result.analysis_status != "COMPLETE":
                self.tracker.mark_analysis(source_id, AnalysisStatus.ANALYSIS_FAILED, error=ana_result.error)
                self.tracker.mark_validation(source_id, ValidationStatus.FAILED, ana_result.error)
                result["status"] = "ANALYSIS_FAILED"
                result["stages"]["analysis"] = ana_result.error
                return result
            
            # Filter out unknown category findings
            valid_findings = [f for f in ana_result.techniques_found 
                            if f.vulnerability_category != "unknown"]
            
            self.tracker.mark_analysis(
                source_id, AnalysisStatus.COMPLETE,
                technique_count=len(ana_result.techniques_found),
                unique_findings=len(valid_findings),
                duplicate_findings=ana_result.duplicates,
                contradictory_findings=ana_result.contradictions,
            )
            result["stages"]["analysis"] = f"{len(ana_result.techniques_found)} findings ({len(valid_findings)} valid)"
            self.stats["sources_analyzed"] += 1
            self.stats["total_techniques"] += len(valid_findings)
            
        except Exception as e:
            self.tracker.mark_analysis(source_id, AnalysisStatus.ANALYSIS_FAILED, error=str(e))
            self.tracker.mark_validation(source_id, ValidationStatus.FAILED, str(e))
            result["status"] = "ANALYSIS_ERROR"
            result["stages"]["analysis"] = str(e)
            return result
        
        # Stage 5: Integration
        try:
            if valid_findings:
                # Create filtered analysis result
                filtered_analysis = AnalysisResult(
                    source_id=ana_result.source_id,
                    chunks_analyzed=ana_result.chunks_analyzed,
                    techniques_found=valid_findings,
                    new_techniques=sum(1 for f in valid_findings if f.novelty_type == "new"),
                    enriched_techniques=sum(1 for f in valid_findings if f.novelty_type == "enrichment"),
                    variant_techniques=sum(1 for f in valid_findings if f.novelty_type == "variant"),
                    contradictions=sum(1 for f in valid_findings if f.novelty_type == "contradiction"),
                    duplicates=sum(1 for f in valid_findings if f.novelty_type == "duplicate"),
                    analysis_status="COMPLETE",
                )
                
                int_result = self.integration.integrate(source_id, filtered_analysis, acq_result.url)
                
                if int_result.integration_status == "COMPLETE":
                    self.tracker.mark_storage(source_id, StorageStatus.STORED)
                    self.tracker.mark_validation(source_id, ValidationStatus.VERIFIED_COMPLETE)
                    result["status"] = "VERIFIED_COMPLETE"
                    self.stats["sources_integrated"] += 1
                else:
                    self.tracker.mark_storage(source_id, StorageStatus.PARTIALLY_STORED)
                    self.tracker.mark_validation(source_id, ValidationStatus.VERIFIED_PARTIAL)
                    result["status"] = "VERIFIED_PARTIAL"
                
                result["stages"]["integration"] = f"stored={int_result.findings_stored}, rejected={int_result.findings_rejected}"
            else:
                self.tracker.mark_storage(source_id, StorageStatus.NO_NEW_KNOWLEDGE)
                self.tracker.mark_validation(source_id, ValidationStatus.VERIFIED_COMPLETE)
                result["status"] = "VERIFIED_COMPLETE"
                result["stages"]["integration"] = "no valid findings"
                self.stats["sources_integrated"] += 1
            
        except Exception as e:
            self.tracker.mark_storage(source_id, StorageStatus.STORAGE_FAILED, error=str(e))
            self.tracker.mark_validation(source_id, ValidationStatus.FAILED, str(e))
            result["status"] = "INTEGRATION_ERROR"
            result["stages"]["integration"] = str(e)
            return result
        
        self.stats["sources_processed"] += 1
        return result
    
    def process_batch(self, sources: list[tuple[int, str, str]], 
                      batch_name: str | None = None) -> list[dict[str, Any]]:
        """Process a batch of sources."""
        results = []
        for source_id, url, source_type in sources:
            result = self.process_source(source_id, url, source_type)
            results.append(result)
        return results
    
    def run(self, catalog: str | None = None, max_sources: int = 100,
            max_retries: int = 3) -> dict[str, Any]:
        """Run the autonomous ingestion loop."""
        print(f"Starting autonomous ingestion pipeline...")
        print(f"Catalog filter: {catalog or 'ALL'}")
        print(f"Max sources: {max_sources}")
        
        # Get pending sources
        pending = self.tracker.get_sources_for_batch(catalog=catalog, max_sources=max_sources, max_retries=max_retries)
        print(f"Found {len(pending)} pending sources to process")
        
        if not pending:
            print("No pending sources found.")
            return self.stats
        
        # Process sources
        for i, source in enumerate(pending):
            print(f"\n[{i+1}/{len(pending)}] Processing source {source.source_id}: {source.url[:80]}")
            result = self.process_source(source.source_id, source.url, source.source_type)
            print(f"  Result: {result['status']}")
            for stage, status in result.get("stages", {}).items():
                print(f"    {stage}: {status}")
            
            # Update dashboard after each source
            self.tracker.export_dashboard()
        
        # Final report
        print("\n" + "="*60)
        print("INGESTION PIPELINE COMPLETE")
        print("="*60)
        print(f"Sources processed: {self.stats['sources_processed']}")
        print(f"Sources acquired: {self.stats['sources_acquired']}")
        print(f"Sources extracted: {self.stats['sources_extracted']}")
        print(f"Sources analyzed: {self.stats['sources_analyzed']}")
        print(f"Sources integrated: {self.stats['sources_integrated']}")
        print(f"Sources failed: {self.stats['sources_failed']}")
        print(f"Total chunks: {self.stats['total_chunks']}")
        print(f"Total techniques: {self.stats['total_techniques']}")
        
        # Final dashboard
        dashboard_path = self.tracker.export_dashboard()
        print(f"\nDashboard exported to: {dashboard_path}")
        
        return self.stats


def create_pipeline(db_path: Path | None = None) -> AutonomousIngestionPipeline:
    """Factory function."""
    return AutonomousIngestionPipeline(db_path)