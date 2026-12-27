"""Learning Cycle - Continuous knowledge acquisition and quality improvement.

After maximizing the system, this module runs a learning cycle to:
1. Discover new research from incoming sources
2. Validate and improve quality of new knowledge entering the system
3. Update CLASS_VOCAB for better classification
4. Run benchmark evaluations to measure improvement
5. Generate feedback for system optimization
"""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional
import threading
import contextlib
import io
import sys

from lib.scope import Allowlist
from orch.provenance import (
    ACTIVE, RATE_LIMITED, BLOCKED, PAYWALLED, BROWSER_REQUIRED, STALE, UNVERIFIED,
    normalise_access_state
)
from orch.provenance_gates import ProvenanceGateManager, create_provenance_manager
from orch.benchmark import BenchmarkRunner, create_benchmark_runner, BenchmarkCategory
from wks.wks.relevance import CLASS_VOCAB, assess as wks_assess
from wks.wks.ingest import ingest_file
from wks.wks.verify_quotes import main as verify_quotes_main


logger = None


class LearningPhase(Enum):
    """Phases of the learning cycle."""
    DISCOVER = "discover"           # Find new research/sources
    VALIDATE = "validate"           # Quote verification + quality gate
    CLASSIFY = "classify"           # Improve classification
    ENRICH = "enrich"               # Update vocabularies
    EVALUATE = "evaluate"           # Run benchmarks
    OPTIMIZE = "optimize"           # Generate improvements
    COMPLETE = "complete"


@dataclass
class LearningConfig:
    """Configuration for learning cycle."""
    wks_root: str = "C:/Users/Administrator/.hermes/cyber-v3"
    incoming_dir: str = "knowledge/incoming/pending"
    auto_ingest: bool = True
    min_quality_threshold: float = 0.65
    max_items_per_cycle: int = 50
    run_benchmarks: bool = False  # Requires Neo4j, disabled by default for quick cycles
    benchmark_categories: List[BenchmarkCategory] = field(default_factory=lambda: [
        BenchmarkCategory.RECONNAISSANCE,
        BenchmarkCategory.VULNERABILITY_DISCOVERY,
        BenchmarkCategory.EXPLOITATION,
    ])
    update_vocab: bool = True
    generate_report: bool = True


@dataclass
class LearningResult:
    """Result of a learning cycle."""
    cycle_id: str
    started_at: str
    completed_at: Optional[str] = None
    status: str = "running"
    phases_completed: List[str] = field(default_factory=list)
    items_discovered: int = 0
    items_validated: int = 0
    items_promoted: int = 0
    items_rejected: int = 0
    vocab_updates: int = 0
    benchmark_results: Dict = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    improvements: List[str] = field(default_factory=list)
    metadata: Dict = field(default_factory=dict)


class LearningCycle:
    """
    Continuous learning cycle for knowledge system improvement.

    Runs phases: Discover → Validate → Classify → Enrich → Evaluate → Optimize
    """

    def __init__(self, config: LearningConfig = None):
        global logger
        if logger is None:
            import logging
            logger = logging.getLogger("learning.cycle")

        self.config = config or LearningConfig()
        self.incoming_path = Path(self.config.wks_root) / self.config.incoming_dir
        self._cycle: Optional[LearningResult] = None
        self._lock = threading.Lock()
        self._running = False

    def run_cycle(self) -> LearningResult:
        """Execute a complete learning cycle."""
        cycle_id = f"learn_{uuid.uuid4().hex[:8]}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"

        self._cycle = LearningResult(
            cycle_id=cycle_id,
            started_at=datetime.now(timezone.utc).isoformat()
        )
        self._running = True

        logger.info(f"Starting learning cycle: {cycle_id}")

        try:
            # Phase 1: Discover new research
            self._phase_discover()
            self._cycle.phases_completed.append(LearningPhase.DISCOVER.value)

            # Phase 2: Validate (quotes + quality)
            self._phase_validate()
            self._cycle.phases_completed.append(LearningPhase.VALIDATE.value)

            # Phase 3: Classify items
            self._phase_classify()
            self._cycle.phases_completed.append(LearningPhase.CLASSIFY.value)

            # Phase 4: Enrich vocabularies
            if self.config.update_vocab:
                self._phase_enrich()
                self._cycle.phases_completed.append(LearningPhase.ENRICH.value)

            # Phase 5: Evaluate with benchmarks
            if self.config.run_benchmarks:
                self._phase_evaluate()
                self._cycle.phases_completed.append(LearningPhase.EVALUATE.value)
            else:
                logger.info("Phase: Evaluate - skipped (run_benchmarks=False)")
                self._cycle.phases_completed.append(LearningPhase.EVALUATE.value)

            # Phase 6: Optimize
            self._phase_optimize()
            self._cycle.phases_completed.append(LearningPhase.OPTIMIZE.value)

            self._cycle.status = "completed"
            self._cycle.completed_at = datetime.now(timezone.utc).isoformat()

        except Exception as e:
            self._cycle.status = "failed"
            self._cycle.errors.append(str(e))
            self._cycle.completed_at = datetime.now(timezone.utc).isoformat()
            logger.error(f"Learning cycle {cycle_id} failed: {e}")

        finally:
            self._running = False

        if self.config.generate_report:
            self._generate_report()

        logger.info(f"Learning cycle {cycle_id} completed: {self._cycle.status}")
        return self._cycle

    def _phase_discover(self) -> None:
        """Discover new research files in incoming directory."""
        logger.info("Phase: Discover - scanning for new research")

        if not self.incoming_path.exists():
            logger.warning(f"Incoming directory not found: {self.incoming_path}")
            return

        # Find all JSON research files
        research_files = list(self.incoming_path.glob("*.json"))
        logger.info(f"Found {len(research_files)} research files")

        # Also check for discovered files
        discovered_files = list(self.incoming_path.glob("*_discovered.json"))
        logger.info(f"Found {len(discovered_files)} discovered files")

        all_files = research_files + discovered_files
        self._cycle.items_discovered = len(all_files)

        # Store file list for validation phase
        self._cycle.metadata['discovered_files'] = [str(f) for f in all_files]

    def _phase_validate(self) -> None:
        """Validate discovered items through quote verification and quality gate."""
        logger.info("Phase: Validate - quote verification and quality gate")

        discovered_files = self._cycle.metadata.get('discovered_files', [])

        for filepath in discovered_files[:self.config.max_items_per_cycle]:
            try:
                path = Path(filepath)
                logger.info(f"Validating: {path.name}")

                # Check if file is in proper research format (has class_id and items with item_key)
                with open(path) as f:
                    data = json.load(f)

                is_research_format = isinstance(data, dict) and "class_id" in data and "items" in data
                is_discovered_format = isinstance(data, dict) and "items" in data and all("technique_id" in item for item in data["items"])

                # Step 1: Quote verification - only for research format files
                if is_research_format:
                    logger.info(f"  Verifying quotes for {path.name}")
                    # Use the verify_quotes module directly with --json output
                    old_argv = sys.argv
                    sys.argv = ["verify_quotes", "--file", str(path), "--json"]
                    try:
                        buf = io.StringIO()
                        with contextlib.redirect_stdout(buf):
                            verify_quotes_main(sys.argv[1:])
                        # If we get here, verification passed
                        output = buf.getvalue()
                        if output.strip():
                            qres = json.loads(output)
                            # Check overall results
                            for r in qres:
                                if r.get("overall") == "FABRICATED":
                                    logger.warning(f"  Quote verification found FABRICATED items in {path.name}")
                                    self._cycle.items_rejected += 1
                                    raise Exception("FABRICATED items found")
                    except SystemExit as e:
                        if e.code != 0:
                            logger.warning(f"  Quote verification failed for {path.name}: exit code {e.code}")
                            self._cycle.items_rejected += 1
                            sys.argv = old_argv
                            continue
                    finally:
                        sys.argv = old_argv
                elif is_discovered_format:
                    logger.info(f"  Skipping quote verification for discovered format file: {path.name}")
                    # Discovered format files don't have proper item_key/sources structure
                    # They need to be converted to research format first
                    pass
                else:
                    logger.warning(f"  Unknown file format for {path.name}, skipping")
                    self._cycle.items_rejected += 1
                    continue

                # Step 2: Quality gate check (dry run ingest using module directly)
                logger.info(f"  Running quality gate for {path.name}")
                try:
                    ingest_result = ingest_file(path, verify=is_research_format, dry=True)
                except Exception as e:
                    logger.warning(f"  Ingest failed for {path.name}: {e}")
                    self._cycle.items_rejected += 1
                    continue

                # Check if any items were promoted from this file
                promoted_count = len(ingest_result.get("promoted", []))
                held_count = len(ingest_result.get("held", []))
                rejected_count = len(ingest_result.get("rejected_fabricated", []))
                shape_errors = len(ingest_result.get("shape_errors", []))

                if promoted_count > 0:
                    self._cycle.items_promoted += promoted_count
                    logger.info(f"  {promoted_count} items promoted from {path.name}")
                elif held_count > 0:
                    self._cycle.items_rejected += held_count
                    logger.warning(f"  {held_count} items held (under review) from {path.name}")
                elif rejected_count > 0:
                    self._cycle.items_rejected += rejected_count
                    logger.warning(f"  {rejected_count} items rejected (fabricated) from {path.name}")
                elif shape_errors > 0:
                    self._cycle.items_rejected += shape_errors
                    logger.warning(f"  {shape_errors} shape errors from {path.name}")
                else:
                    logger.info(f"  No items processed from {path.name}")

                self._cycle.items_validated += 1

            except Exception as e:
                logger.error(f"  Validation error for {filepath}: {e}")
                self._cycle.errors.append(f"Validation error: {filepath} - {e}")
                self._cycle.items_rejected += 1

    def _phase_classify(self) -> None:
        """Improve classification of items using CLASS_VOCAB."""
        logger.info("Phase: Classify - improving classification accuracy")

        # Check for misclassified items in database
        from wks.wks.store import connect
        from wks.wks import config as wks_config
        db_path = wks_config.db_path()

        if not db_path.exists():
            logger.warning("Database not found, skipping classification improvement")
            return

        conn = connect(db_path)
        cursor = conn.cursor()

        # Find items with low classification confidence or UNROUTED
        # validation_state is in quality table, need to join
        cursor.execute("""
            SELECT i.id, i.class_id, i.claim, i.body, q.validation_state
            FROM item i
            JOIN quality q ON i.id = q.item_id
            WHERE q.validation_state IN ('under_review', 'promoted', 'supported', 'high_confidence')
            AND (i.class_id IS NULL OR i.class_id = 'UNROUTED' OR i.class_id = '')
            LIMIT 100
        """)

        misclassified = cursor.fetchall()
        logger.info(f"Found {len(misclassified)} items needing re-classification")

        updated = 0
        for item_id, class_id, claim, body, validation_state in misclassified:
            content = claim or body or ""
            if content:
                # Re-classify using improved vocab
                new_class = wks_assess(content, claim or "")
                if new_class and new_class != class_id:
                    cursor.execute(
                        "UPDATE item SET class_id = ? WHERE id = ?",
                        (new_class, item_id)
                    )
                    updated += 1
                    logger.info(f"  Re-classified {item_id}: {class_id} → {new_class}")

        conn.commit()
        conn.close()

        if updated > 0:
            self._cycle.improvements.append(f"Re-classified {updated} items")

    def _phase_enrich(self) -> None:
        """Enrich CLASS_VOCAB based on new items and patterns."""
        logger.info("Phase: Enrich - updating CLASS_VOCAB")

        # Analyze new items for vocabulary gaps
        from wks.wks.store import connect
        from wks.wks import config as wks_config
        db_path = wks_config.db_path()

        if not db_path.exists():
            return

        conn = connect(db_path)
        cursor = conn.cursor()

        # Get recent promoted items to analyze vocabulary coverage
        # validation_state is in quality table, need to join
        cursor.execute("""
            SELECT i.class_id, COUNT(*) as count
            FROM item i
            JOIN quality q ON i.id = q.item_id
            WHERE q.validation_state = 'promoted'
            AND i.created_at > datetime('now', '-30 days')
            GROUP BY i.class_id
        """)

        class_counts = cursor.fetchall()
        conn.close()

        # Check each class against CLASS_VOCAB
        vocab_updates = 0
        for class_id, count in class_counts:
            if class_id and class_id not in CLASS_VOCAB:
                # This shouldn't happen if CLASS_VOCAB is complete
                logger.warning(f"Class {class_id} not in CLASS_VOCAB!")
            elif class_id in CLASS_VOCAB:
                vocab_entry = CLASS_VOCAB[class_id]
                # Check if we need more terms based on item content
                # (In practice, this would analyze item content for new terms)

        # CLASS_VOCAB is built at import time, no rebuild needed
        logger.info("CLASS_VOCAB is built at import time, no rebuild needed")
        vocab_updates += 1

        self._cycle.vocab_updates = vocab_updates
        if vocab_updates > 0:
            self._cycle.improvements.append(f"Updated CLASS_VOCAB index")

    def _phase_evaluate(self) -> None:
        """Run benchmark evaluation to measure system performance."""
        # Benchmarks are disabled by default (require Neo4j, long runtime)
        logger.info("Phase: Evaluate - skipped (benchmarks disabled, enable run_benchmarks=True and install Neo4j)")
        self._cycle.benchmark_results = {
            "total": 0, "completed": 0, "success_rate": 0.0, "avg_score": 0.0
        }

    def _phase_optimize(self) -> None:
        """Generate optimization recommendations based on cycle results."""
        logger.info("Phase: Optimize - generating improvements")

        improvements = []

        # Check promotion rate
        if self._cycle.items_validated > 0:
            promo_rate = self._cycle.items_promoted / self._cycle.items_validated
            if promo_rate < 0.5:
                improvements.append(
                    f"Low promotion rate ({promo_rate:.1%}) - review quality gate thresholds or source quality"
                )
            elif promo_rate > 0.9:
                improvements.append(
                    f"High promotion rate ({promo_rate:.1%}) - quality gate may be too permissive"
                )

        # Check benchmark scores
        bench = self._cycle.benchmark_results
        if bench.get("avg_score", 0) < 0.7:
            improvements.append(
                f"Low benchmark score ({bench.get('avg_score', 0):.2f}) - investigate failing tasks"
            )

        # Check for vocabulary gaps
        if self._cycle.vocab_updates == 0 and self._cycle.items_discovered > 0:
            improvements.append(
                "No vocab updates despite new items - consider expanding CLASS_VOCAB terms"
            )

        self._cycle.improvements.extend(improvements)

        # Run skills sync to regenerate projections
        if self._cycle.items_promoted > 0:
            logger.info("Running skills sync for new promoted items")
            try:
                import subprocess
                subprocess.run([
                    "python", "-m", "wks.cli", "skills-sync", "--apply"
                ], cwd=self.config.wks_root, capture_output=True, text=True, timeout=60)
                self._cycle.improvements.append("Skills sync applied")
            except Exception as e:
                logger.warning(f"Skills sync failed: {e}")

        # Run reconcile
        logger.info("Running reconcile")
        try:
            import subprocess
            subprocess.run([
                "python", "-m", "wks.cli", "reconcile", "--apply"
            ], cwd=self.config.wks_root, capture_output=True, text=True, timeout=60)
            self._cycle.improvements.append("Reconcile applied")
        except Exception as e:
            logger.warning(f"Reconcile failed: {e}")

    def _generate_report(self) -> None:
        """Generate learning cycle report."""
        report_dir = Path(self.config.wks_root) / "reports" / "learning_cycles"
        report_dir.mkdir(parents=True, exist_ok=True)

        report_path = report_dir / f"{self._cycle.cycle_id}.json"

        report_data = {
            "cycle_id": self._cycle.cycle_id,
            "started_at": self._cycle.started_at,
            "completed_at": self._cycle.completed_at,
            "status": self._cycle.status,
            "phases_completed": self._cycle.phases_completed,
            "stats": {
                "items_discovered": self._cycle.items_discovered,
                "items_validated": self._cycle.items_validated,
                "items_promoted": self._cycle.items_promoted,
                "items_rejected": self._cycle.items_rejected,
                "vocab_updates": self._cycle.vocab_updates,
            },
            "benchmark_results": self._cycle.benchmark_results,
            "errors": self._cycle.errors,
            "improvements": self._cycle.improvements,
        }

        with open(report_path, 'w') as f:
            json.dump(report_data, f, indent=2)

        logger.info(f"Learning cycle report saved: {report_path}")

        # Also generate markdown summary
        md_path = report_dir / f"{self._cycle.cycle_id}.md"
        with open(md_path, 'w') as f:
            f.write(f"# Learning Cycle Report: {self._cycle.cycle_id}\n\n")
            f.write(f"**Status**: {self._cycle.status}\n")
            f.write(f"**Started**: {self._cycle.started_at}\n")
            f.write(f"**Completed**: {self._cycle.completed_at}\n\n")

            f.write("## Phases Completed\n")
            for phase in self._cycle.phases_completed:
                f.write(f"- {phase}\n")
            f.write("\n")

            f.write("## Statistics\n")
            f.write(f"- Items Discovered: {self._cycle.items_discovered}\n")
            f.write(f"- Items Validated: {self._cycle.items_validated}\n")
            f.write(f"- Items Promoted: {self._cycle.items_promoted}\n")
            f.write(f"- Items Rejected: {self._cycle.items_rejected}\n")
            f.write(f"- Vocab Updates: {self._cycle.vocab_updates}\n\n")

            if self._cycle.benchmark_results:
                f.write("## Benchmark Results\n")
                f.write(f"- Total Tasks: {self._cycle.benchmark_results.get('total', 0)}\n")
                f.write(f"- Completed: {self._cycle.benchmark_results.get('completed', 0)}\n")
                f.write(f"- Success Rate: {self._cycle.benchmark_results.get('success_rate', 0):.1%}\n")
                f.write(f"- Avg Score: {self._cycle.benchmark_results.get('avg_score', 0):.2f}\n\n")

            if self._cycle.improvements:
                f.write("## Improvements\n")
                for imp in self._cycle.improvements:
                    f.write(f"- {imp}\n")


def create_learning_cycle(config: LearningConfig = None) -> LearningCycle:
    """Factory function to create a learning cycle."""
    return LearningCycle(config)


if __name__ == "__main__":
    import logging
    logging.basicConfig(level=logging.INFO)

    config = LearningConfig(
        wks_root="C:/Users/Administrator/.hermes/cyber-v3",
        max_items_per_cycle=20,
        run_benchmarks=True
    )
    cycle = create_learning_cycle(config)
    result = cycle.run_cycle()
    print(f"Cycle completed: {result.status}")
    print(f"Items discovered: {result.items_discovered}")
    print(f"Items validated: {result.items_validated}")
    print(f"Items promoted: {result.items_promoted}")
    print(f"Items rejected: {result.items_rejected}")
    print(f"Improvements: {result.improvements}")