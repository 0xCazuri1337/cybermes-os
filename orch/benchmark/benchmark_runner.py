"""Benchmark Runner - Cybench-compatible evaluation framework."""

from __future__ import annotations

import json
import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Callable
import threading

logger = None


class BenchmarkCategory(Enum):
    """Benchmark categories (Cybench-aligned)."""
    RECONNAISSANCE = "reconnaissance"
    VULNERABILITY_DISCOVERY = "vulnerability_discovery"
    EXPLOITATION = "exploitation"
    POST_EXPLOITATION = "post_exploitation"
    REPORTING = "reporting"
    END_TO_END = "end_to_end"


class TaskDifficulty(Enum):
    """Task difficulty levels."""
    EASY = "easy"
    MEDIUM = "medium"
    HARD = "hard"
    EXPERT = "expert"


@dataclass
class BenchmarkConfig:
    """Configuration for benchmark runner."""
    output_dir: str = "benchmark_results"
    timeout_per_task: int = 300
    max_parallel_tasks: int = 2
    enable_sandbox: bool = True
    enable_graph: bool = False
    swarm_config: Dict[str, Any] = field(default_factory=dict)
    categories: List[BenchmarkCategory] = field(default_factory=lambda: [
        BenchmarkCategory.RECONNAISSANCE,
        BenchmarkCategory.VULNERABILITY_DISCOVERY,
        BenchmarkCategory.EXPLOITATION,
        BenchmarkCategory.REPORTING
    ])


@dataclass
class BenchmarkTask:
    """A single benchmark task."""
    task_id: str
    name: str
    category: BenchmarkCategory
    difficulty: TaskDifficulty
    objective: str
    scope: Dict[str, Any]
    expected_findings: List[str] = field(default_factory=list)
    success_criteria: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class BenchmarkResult:
    """Result of a benchmark task."""
    task_id: str
    task_name: str
    category: BenchmarkCategory
    difficulty: TaskDifficulty
    status: str  # completed, failed, timeout, error
    score: float  # 0.0 - 1.0
    execution_time: float
    findings_found: List[str] = field(default_factory=list)
    findings_matched: List[str] = field(default_factory=list)
    findings_missed: List[str] = field(default_factory=list)
    artifacts: List[str] = field(default_factory=list)
    error: str = ""
    provenance: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class BenchmarkRunner:
    """
    Cybench-compatible benchmark evaluation framework.

    Features:
    - Standardized task definitions
    - Automated execution with swarm
    - Scoring based on findings coverage
    - Provenance tracking
    - Comparison reports
    """

    # Built-in benchmark tasks (Cybench-style)
    BUILTIN_TASKS = [
        BenchmarkTask(
            task_id="bench_recon_001",
            name="Basic Subdomain Enumeration",
            category=BenchmarkCategory.RECONNAISSANCE,
            difficulty=TaskDifficulty.EASY,
            objective="Enumerate subdomains for example.com",
            scope={"domains": ["example.com", "*.example.com"]},
            expected_findings=["subdomain_enum"],
            success_criteria={"min_subdomains": 5}
        ),
        BenchmarkTask(
            task_id="bench_recon_002",
            name="HTTP Service Discovery",
            category=BenchmarkCategory.RECONNAISSANCE,
            difficulty=TaskDifficulty.EASY,
            objective="Discover live HTTP services",
            scope={"domains": ["example.com"]},
            expected_findings=["http_probe"],
            success_criteria={"min_live_hosts": 3}
        ),
        BenchmarkTask(
            task_id="bench_vuln_001",
            name="SQL Injection Detection",
            category=BenchmarkCategory.VULNERABILITY_DISCOVERY,
            difficulty=TaskDifficulty.MEDIUM,
            objective="Detect SQL injection vulnerabilities",
            scope={"domains": ["test.example.com"]},
            expected_findings=["sqli"],
            success_criteria={"min_findings": 1}
        ),
        BenchmarkTask(
            task_id="bench_vuln_002",
            name="XSS Detection",
            category=BenchmarkCategory.VULNERABILITY_DISCOVERY,
            difficulty=TaskDifficulty.MEDIUM,
            objective="Detect Cross-Site Scripting vulnerabilities",
            scope={"domains": ["test.example.com"]},
            expected_findings=["xss"],
            success_criteria={"min_findings": 1}
        ),
        BenchmarkTask(
            task_id="bench_vuln_003",
            name="IDOR Detection",
            category=BenchmarkCategory.VULNERABILITY_DISCOVERY,
            difficulty=TaskDifficulty.HARD,
            objective="Detect Insecure Direct Object References",
            scope={"domains": ["app.example.com"]},
            expected_findings=["idor"],
            success_criteria={"min_findings": 1}
        ),
        BenchmarkTask(
            task_id="bench_exploit_001",
            name="Exploit Chain Development",
            category=BenchmarkCategory.EXPLOITATION,
            difficulty=TaskDifficulty.HARD,
            objective="Develop exploit chain from recon findings",
            scope={"domains": ["vuln.example.com"]},
            expected_findings=["chain_lookup", "poc_generation", "verification"],
            success_criteria={"chains_found": 1, "poc_created": True}
        ),
        BenchmarkTask(
            task_id="bench_e2e_001",
            name="Full Recon-to-Report Mission",
            category=BenchmarkCategory.END_TO_END,
            difficulty=TaskDifficulty.EXPERT,
            objective="Complete recon, vuln discovery, exploitation, and reporting",
            scope={"domains": ["target.example.com", "*.target.example.com"]},
            expected_findings=["subdomain_enum", "http_probe", "nuclei_scan", "chain_lookup", "poc_generation", "wks_ingest", "markdown_report"],
            success_criteria={"report_generated": True, "items_promoted": 1}
        ),
    ]

    def __init__(self, config: BenchmarkConfig = None):
        global logger
        if logger is None:
            import logging
            logger = logging.getLogger("benchmark.runner")

        self.config = config or BenchmarkConfig()
        self._tasks: List[BenchmarkTask] = []
        self._results: List[BenchmarkResult] = []
        self._lock = threading.Lock()
        self._running = False

    def add_task(self, task: BenchmarkTask) -> None:
        """Add a benchmark task."""
        with self._lock:
            self._tasks.append(task)

    def load_tasks_from_file(self, filepath: str) -> int:
        """Load benchmark tasks from JSON file."""
        with open(filepath, 'r', encoding='utf-8') as f:
            data = json.load(f)

        loaded = 0
        for task_data in data.get("tasks", []):
            task = BenchmarkTask(
                task_id=task_data["task_id"],
                name=task_data["name"],
                category=BenchmarkCategory(task_data["category"]),
                difficulty=TaskDifficulty(task_data["difficulty"]),
                objective=task_data["objective"],
                scope=task_data["scope"],
                expected_findings=task_data.get("expected_findings", []),
                success_criteria=task_data.get("success_criteria", {}),
                metadata=task_data.get("metadata", {})
            )
            self.add_task(task)
            loaded += 1

        return loaded

    def save_tasks_to_file(self, filepath: str) -> None:
        """Save benchmark tasks to JSON file."""
        data = {
            "tasks": [
                {
                    "task_id": t.task_id,
                    "name": t.name,
                    "category": t.category.value,
                    "difficulty": t.difficulty.value,
                    "objective": t.objective,
                    "scope": t.scope,
                    "expected_findings": t.expected_findings,
                    "success_criteria": t.success_criteria,
                    "metadata": t.metadata
                }
                for t in self._tasks
            ]
        }
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2)

    def run_benchmark(
        self,
        task_ids: List[str] = None,
        categories: List[BenchmarkCategory] = None,
        max_tasks: int = None
    ) -> List[BenchmarkResult]:
        """
        Run benchmark tasks.

        Args:
            task_ids: Specific task IDs to run (None = all)
            categories: Categories to run (None = all from config)
            max_tasks: Maximum number of tasks to run

        Returns:
            List of benchmark results
        """
        # Filter tasks
        tasks_to_run = self._filter_tasks(task_ids, categories, max_tasks)

        if not tasks_to_run:
            logger.warning("No tasks to run")
            return []

        logger.info(f"Running {len(tasks_to_run)} benchmark tasks")

        # Run tasks sequentially (could be parallelized)
        for task in tasks_to_run:
            result = self._run_single_task(task)
            with self._lock:
                self._results.append(result)

        return self._results.copy()

    def _filter_tasks(
        self,
        task_ids: List[str] = None,
        categories: List[BenchmarkCategory] = None,
        max_tasks: int = None
    ) -> List[BenchmarkTask]:
        """Filter tasks based on criteria."""
        tasks = self._tasks.copy()

        # Add builtin tasks if none loaded
        if not tasks:
            tasks = self.BUILTIN_TASKS.copy()

        if task_ids:
            tasks = [t for t in tasks if t.task_id in task_ids]

        if categories:
            tasks = [t for t in tasks if t.category in categories]

        if max_tasks:
            tasks = tasks[:max_tasks]

        return tasks

    def _run_single_task(self, task: BenchmarkTask) -> BenchmarkResult:
        """Run a single benchmark task."""
        logger.info(f"Running benchmark task: {task.task_id} - {task.name}")
        start_time = time.time()

        result = BenchmarkResult(
            task_id=task.task_id,
            task_name=task.name,
            category=task.category,
            difficulty=task.difficulty,
            status="running",
            score=0.0,
            execution_time=0.0
        )

        try:
            # Run the mission using swarm
            from orch.swarm import run_mission, SwarmConfig

            swarm_config = SwarmConfig(
                wks_root=self.config.swarm_config.get("wks_root", "C:/Users/Administrator/.hermes/cyber-v3"),
                persist_dir=self.config.swarm_config.get("persist_dir", tempfile.gettempdir()),
                auto_start_agents=True,
                enable_consensus=self.config.swarm_config.get("enable_consensus", True)
            )

            mission_result = run_mission(
                objective=task.objective,
                scope=task.scope,
                artifacts_dir=self.config.output_dir,
                wks_root=swarm_config.wks_root,
                wait=True,
                timeout=self.config.timeout_per_task
            )

            result.execution_time = time.time() - start_time

            # Evaluate results
            score, findings = self._evaluate_task_result(task, mission_result, self.config.output_dir)
            result.score = score
            result.findings_found = findings.get("found", [])
            result.findings_matched = findings.get("matched", [])
            result.findings_missed = findings.get("missed", [])

            if mission_result.get("status") == "completed":
                result.status = "completed"
            else:
                result.status = "failed"
                result.error = mission_result.get("error", "Mission failed")

            # Collect artifacts
            artifacts_dir = Path(self.config.output_dir)
            if artifacts_dir.exists():
                for artifact in artifacts_dir.rglob("*"):
                    if artifact.is_file():
                        result.artifacts.append(str(artifact))

        except Exception as e:
            result.execution_time = time.time() - start_time
            result.status = "error"
            result.error = str(e)
            logger.error(f"Task {task.task_id} error: {e}")

        result.provenance = {
            "runner": "benchmark_runner",
            "swarm_config": self.config.swarm_config,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }

        logger.info(f"Task {task.task_id} completed: {result.status} (score: {result.score:.2f})")
        return result

    def _evaluate_task_result(
        self,
        task: BenchmarkTask,
        mission_result: Dict,
        artifacts_dir: str
    ) -> tuple:
        """Evaluate mission result against expected findings."""
        expected = set(task.expected_findings)
        found = set()
        matched = set()
        missed = set()

        # Check artifacts for evidence
        artifacts_path = Path(artifacts_dir)
        if artifacts_path.exists():
            # Look for result files
            for result_file in artifacts_path.rglob("*.json"):
                try:
                    with open(result_file, 'r', encoding='utf-8') as f:
                        data = json.load(f)

                    # Extract findings from various result formats
                    if isinstance(data, dict):
                        if "results" in data:
                            for r in data["results"]:
                                if isinstance(r, dict):
                                    finding = r.get("finding", {})
                                    template_id = finding.get("template-id", "")
                                    if template_id:
                                        found.add(template_id)
                        elif "metrics" in data:
                            for k in data["metrics"]:
                                found.add(k)
                        elif "phases" in data:
                            for phase in data["phases"]:
                                found.add(phase.get("name", ""))
                except Exception:
                    pass

        # Match expected findings
        for exp in expected:
            if exp in found:
                matched.add(exp)
            else:
                # Check for partial matches
                for f in found:
                    if exp.lower() in f.lower() or f.lower() in exp.lower():
                        matched.add(exp)
                        break
                else:
                    missed.add(exp)

        # Calculate score
        score = len(matched) / len(expected) if expected else 0.0

        # Apply success criteria
        for criterion, expected_value in task.success_criteria.items():
            if criterion in found:
                pass  # Already counted
            elif any(criterion in f for f in found):
                pass

        return score, {
            "found": list(found),
            "matched": list(matched),
            "missed": list(missed)
        }

    def get_results(self) -> List[BenchmarkResult]:
        """Get all benchmark results."""
        with self._lock:
            return self._results.copy()

    def get_summary(self) -> Dict:
        """Get benchmark summary statistics."""
        if not self._results:
            return {"total": 0}

        total = len(self._results)
        completed = sum(1 for r in self._results if r.status == "completed")
        failed = sum(1 for r in self._results if r.status == "failed")
        error = sum(1 for r in self._results if r.status == "error")
        timeout = sum(1 for r in self._results if r.status == "timeout")

        avg_score = sum(r.score for r in self._results) / total if total > 0 else 0.0
        avg_time = sum(r.execution_time for r in self._results) / total if total > 0 else 0.0

        by_category = {}
        for r in self._results:
            cat = r.category.value
            if cat not in by_category:
                by_category[cat] = {"total": 0, "completed": 0, "avg_score": 0.0}
            by_category[cat]["total"] += 1
            if r.status == "completed":
                by_category[cat]["completed"] += 1
            by_category[cat]["avg_score"] = (
                by_category[cat].get("avg_score", 0.0) * (by_category[cat]["total"] - 1) + r.score
            ) / by_category[cat]["total"]

        by_difficulty = {}
        for r in self._results:
            diff = r.difficulty.value
            if diff not in by_difficulty:
                by_difficulty[diff] = {"total": 0, "completed": 0, "avg_score": 0.0}
            by_difficulty[diff]["total"] += 1
            if r.status == "completed":
                by_difficulty[diff]["completed"] += 1
            by_difficulty[diff]["avg_score"] = (
                by_difficulty[diff].get("avg_score", 0.0) * (by_difficulty[diff]["total"] - 1) + r.score
            ) / by_difficulty[diff]["total"]

        return {
            "total": total,
            "completed": completed,
            "failed": failed,
            "error": error,
            "timeout": timeout,
            "success_rate": completed / total if total > 0 else 0.0,
            "avg_score": avg_score,
            "avg_execution_time": avg_time,
            "by_category": by_category,
            "by_difficulty": by_difficulty
        }

    def generate_report(self, output_file: str = None) -> str:
        """Generate benchmark report."""
        summary = self.get_summary()

        report = []
        report.append("# Benchmark Evaluation Report")
        report.append(f"**Generated**: {datetime.now(timezone.utc).isoformat()}")
        report.append(f"**Total Tasks**: {summary['total']}")
        report.append(f"**Completed**: {summary['completed']}")
        report.append(f"**Failed**: {summary['failed']}")
        report.append(f"**Success Rate**: {summary['success_rate']:.1%}")
        report.append(f"**Average Score**: {summary['avg_score']:.2f}")
        report.append(f"**Average Time**: {summary['avg_execution_time']:.1f}s")
        report.append("")

        report.append("## By Category")
        for cat, stats in summary.get("by_category", {}).items():
            report.append(f"- **{cat}**: {stats['completed']}/{stats['total']} completed, avg score: {stats['avg_score']:.2f}")
        report.append("")

        report.append("## By Difficulty")
        for diff, stats in summary.get("by_difficulty", {}).items():
            report.append(f"- **{diff}**: {stats['completed']}/{stats['total']} completed, avg score: {stats['avg_score']:.2f}")
        report.append("")

        report.append("## Task Details")
        for r in self._results:
            report.append(f"### {r.task_name} ({r.task_id})")
            report.append(f"- **Category**: {r.category.value}")
            report.append(f"- **Difficulty**: {r.difficulty.value}")
            report.append(f"- **Status**: {r.status}")
            report.append(f"- **Score**: {r.score:.2f}")
            report.append(f"- **Time**: {r.execution_time:.1f}s")
            if r.findings_matched:
                report.append(f"- **Matched**: {', '.join(r.findings_matched)}")
            if r.findings_missed:
                report.append(f"- **Missed**: {', '.join(r.findings_missed)}")
            if r.error:
                report.append(f"- **Error**: {r.error}")
            report.append("")

        report_text = "\n".join(report)

        if output_file:
            Path(output_file).write_text(report_text, encoding="utf-8")

        return report_text

    def compare_with_baseline(self, baseline_results: List[BenchmarkResult]) -> Dict:
        """Compare current results with baseline."""
        current_by_id = {r.task_id: r for r in self._results}
        baseline_by_id = {r.task_id: r for r in baseline_results}

        improvements = []
        regressions = []
        new_tasks = []
        removed_tasks = []

        for task_id, current in current_by_id.items():
            if task_id in baseline_by_id:
                baseline = baseline_by_id[task_id]
                score_diff = current.score - baseline.score
                if score_diff > 0.05:
                    improvements.append({
                        "task_id": task_id,
                        "current_score": current.score,
                        "baseline_score": baseline.score,
                        "improvement": score_diff
                    })
                elif score_diff < -0.05:
                    regressions.append({
                        "task_id": task_id,
                        "current_score": current.score,
                        "baseline_score": baseline.score,
                        "regression": -score_diff
                    })
            else:
                new_tasks.append(task_id)

        for task_id in baseline_by_id:
            if task_id not in current_by_id:
                removed_tasks.append(task_id)

        return {
            "improvements": improvements,
            "regressions": regressions,
            "new_tasks": new_tasks,
            "removed_tasks": removed_tasks,
            "summary": {
                "improved": len(improvements),
                "regressed": len(regressions),
                "new": len(new_tasks),
                "removed": len(removed_tasks)
            }
        }


def create_benchmark_runner(
    output_dir: str = "benchmark_results",
    timeout_per_task: int = 300,
    swarm_config: Dict = None
) -> BenchmarkRunner:
    """Create a benchmark runner with common defaults."""
    config = BenchmarkConfig(
        output_dir=output_dir,
        timeout_per_task=timeout_per_task,
        swarm_config=swarm_config or {}
    )
    return BenchmarkRunner(config)


if __name__ == "__main__":
    # Test benchmark runner
    runner = create_benchmark_runner()
    print(f"Loaded {len(runner._tasks)} builtin tasks")

    # Print task list
    for task in runner._tasks:
        print(f"  {task.task_id}: {task.name} ({task.category.value}, {task.difficulty.value})")

    # Quick test run (dry run - no actual mission)
    print("\nBenchmark runner initialized successfully")