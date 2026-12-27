"""Tests for the benchmark runner."""

from __future__ import annotations

import json
import tempfile
import os
from pathlib import Path

import pytest

from orch.benchmark.benchmark_runner import (
    BenchmarkRunner,
    BenchmarkConfig,
    BenchmarkTask,
    BenchmarkResult,
    BenchmarkCategory,
    TaskDifficulty,
    create_benchmark_runner,
)


class TestBenchmarkConfig:
    """Tests for BenchmarkConfig."""

    def test_default_config(self):
        config = BenchmarkConfig()
        assert config.output_dir == "benchmark_results"
        assert config.timeout_per_task == 300
        assert config.max_parallel_tasks == 2
        assert config.enable_sandbox is True
        assert config.enable_graph is False
        assert BenchmarkCategory.RECONNAISSANCE in config.categories

    def test_custom_config(self):
        config = BenchmarkConfig(
            output_dir="/tmp/bench",
            timeout_per_task=600,
            max_parallel_tasks=4,
            enable_sandbox=False,
            enable_graph=True,
        )
        assert config.output_dir == "/tmp/bench"
        assert config.timeout_per_task == 600
        assert config.max_parallel_tasks == 4
        assert config.enable_sandbox is False
        assert config.enable_graph is True


class TestBenchmarkTask:
    """Tests for BenchmarkTask."""

    def test_task_creation(self):
        task = BenchmarkTask(
            task_id="test_001",
            name="Test Task",
            category=BenchmarkCategory.RECONNAISSANCE,
            difficulty=TaskDifficulty.EASY,
            objective="Test objective",
            scope={"domains": ["example.com"]},
            expected_findings=["subdomain_enum"],
            success_criteria={"min_subdomains": 5},
            metadata={"author": "test"}
        )
        assert task.task_id == "test_001"
        assert task.name == "Test Task"
        assert task.category == BenchmarkCategory.RECONNAISSANCE
        assert task.difficulty == TaskDifficulty.EASY
        assert task.objective == "Test objective"
        assert task.scope == {"domains": ["example.com"]}
        assert task.expected_findings == ["subdomain_enum"]
        assert task.success_criteria == {"min_subdomains": 5}
        assert task.metadata == {"author": "test"}


class TestBenchmarkResult:
    """Tests for BenchmarkResult."""

    def test_result_creation(self):
        result = BenchmarkResult(
            task_id="test_001",
            task_name="Test Task",
            category=BenchmarkCategory.RECONNAISSANCE,
            difficulty=TaskDifficulty.EASY,
            status="completed",
            score=0.85,
            execution_time=120.5,
            findings_found=["subdomain_enum", "http_probe"],
            findings_matched=["subdomain_enum"],
            findings_missed=[],
            artifacts=["/tmp/result.json"],
            error="",
            provenance={"runner": "test"}
        )
        assert result.task_id == "test_001"
        assert result.status == "completed"
        assert result.score == 0.85
        assert result.execution_time == 120.5
        assert result.findings_found == ["subdomain_enum", "http_probe"]
        assert result.findings_matched == ["subdomain_enum"]
        assert result.findings_missed == []
        assert result.artifacts == ["/tmp/result.json"]


class TestBenchmarkRunner:
    """Tests for BenchmarkRunner."""

    def test_runner_creation(self):
        runner = BenchmarkRunner()
        assert runner is not None
        assert runner.config is not None

    def test_builtin_tasks_exist(self):
        runner = BenchmarkRunner()
        tasks = runner._filter_tasks()
        assert len(tasks) == 7

        task_ids = [t.task_id for t in tasks]
        assert "bench_recon_001" in task_ids
        assert "bench_recon_002" in task_ids
        assert "bench_vuln_001" in task_ids
        assert "bench_vuln_002" in task_ids
        assert "bench_vuln_003" in task_ids
        assert "bench_exploit_001" in task_ids
        assert "bench_e2e_001" in task_ids

    def test_add_custom_task(self):
        runner = BenchmarkRunner()
        custom_task = BenchmarkTask(
            task_id="custom_001",
            name="Custom Task",
            category=BenchmarkCategory.RECONNAISSANCE,
            difficulty=TaskDifficulty.MEDIUM,
            objective="Custom objective",
            scope={"domains": ["custom.com"]},
        )
        runner.add_task(custom_task)

        # When custom tasks are added, _filter_tasks returns only _tasks (not builtin)
        tasks = runner._filter_tasks()
        assert len(tasks) == 1  # Only the custom task
        assert tasks[0].task_id == "custom_001"

        # Builtin tasks still accessible via BUILTIN_TASKS
        assert len(BenchmarkRunner.BUILTIN_TASKS) == 7

    def test_filter_by_task_ids(self):
        runner = BenchmarkRunner()
        tasks = runner._filter_tasks(task_ids=["bench_recon_001", "bench_vuln_001"])
        assert len(tasks) == 2
        task_ids = [t.task_id for t in tasks]
        assert "bench_recon_001" in task_ids
        assert "bench_vuln_001" in task_ids

    def test_filter_by_category(self):
        runner = BenchmarkRunner()
        tasks = runner._filter_tasks(categories=[BenchmarkCategory.RECONNAISSANCE])
        assert len(tasks) == 2
        for t in tasks:
            assert t.category == BenchmarkCategory.RECONNAISSANCE

    def test_filter_by_difficulty(self):
        runner = BenchmarkRunner()
        tasks = runner._filter_tasks(task_ids=None, categories=None, max_tasks=3)
        assert len(tasks) == 3

    def test_load_tasks_from_file(self):
        runner = BenchmarkRunner()

        # Create temp file with tasks
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump({
                "tasks": [{
                    "task_id": "file_task_001",
                    "name": "File Task",
                    "category": "reconnaissance",
                    "difficulty": "easy",
                    "objective": "From file",
                    "scope": {"domains": ["file.com"]},
                    "expected_findings": ["subdomain_enum"],
                    "success_criteria": {"min_subdomains": 1},
                    "metadata": {}
                }]
            }, f)
            temp_path = f.name

        try:
            loaded = runner.load_tasks_from_file(temp_path)
            assert loaded == 1

            tasks = runner._filter_tasks()
            file_tasks = [t for t in tasks if t.task_id == "file_task_001"]
            assert len(file_tasks) == 1
            assert file_tasks[0].name == "File Task"
        finally:
            os.unlink(temp_path)

    def test_save_tasks_to_file(self):
        runner = BenchmarkRunner()
        custom_task = BenchmarkTask(
            task_id="save_test_001",
            name="Save Test",
            category=BenchmarkCategory.EXPLOITATION,
            difficulty=TaskDifficulty.HARD,
            objective="Save test",
            scope={"domains": ["save.com"]},
        )
        runner.add_task(custom_task)

        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            temp_path = f.name

        try:
            runner.save_tasks_to_file(temp_path)

            with open(temp_path, 'r') as f:
                data = json.load(f)

            assert "tasks" in data
            task_ids = [t["task_id"] for t in data["tasks"]]
            assert "save_test_001" in task_ids
        finally:
            os.unlink(temp_path)

    def test_get_summary_empty(self):
        runner = BenchmarkRunner()
        summary = runner.get_summary()
        assert summary["total"] == 0

    def test_create_benchmark_runner(self):
        runner = create_benchmark_runner(
            output_dir="/tmp/test_bench",
            timeout_per_task=600,
            swarm_config={"wks_root": "/test/path"}
        )
        assert runner.config.output_dir == "/tmp/test_bench"
        assert runner.config.timeout_per_task == 600
        assert runner.config.swarm_config["wks_root"] == "/test/path"


class TestBenchmarkEvaluation:
    """Tests for evaluation logic (without running actual missions)."""

    def test_evaluate_task_result_basic(self):
        runner = BenchmarkRunner()

        task = BenchmarkTask(
            task_id="eval_test_001",
            name="Eval Test",
            category=BenchmarkCategory.RECONNAISSANCE,
            difficulty=TaskDifficulty.EASY,
            objective="Test eval",
            scope={"domains": ["example.com"]},
            expected_findings=["subdomain_enum", "http_probe"],
            success_criteria={"min_subdomains": 5}
        )

        # Mock mission result
        mission_result = {"status": "completed"}

        with tempfile.TemporaryDirectory() as tmpdir:
            # Create mock artifact
            result_file = Path(tmpdir) / "result.json"
            result_file.write_text(json.dumps({
                "results": [
                    {"finding": {"template-id": "subdomain_enum"}},
                    {"finding": {"template-id": "http_probe"}}
                ]
            }))

            score, findings = runner._evaluate_task_result(task, mission_result, tmpdir)

            assert score == 1.0  # Both expected findings found
            assert "subdomain_enum" in findings["matched"]
            assert "http_probe" in findings["matched"]
            assert len(findings["missed"]) == 0

    def test_evaluate_partial_match(self):
        runner = BenchmarkRunner()

        task = BenchmarkTask(
            task_id="eval_test_002",
            name="Partial Eval Test",
            category=BenchmarkCategory.VULNERABILITY_DISCOVERY,
            difficulty=TaskDifficulty.MEDIUM,
            objective="Test partial",
            scope={"domains": ["example.com"]},
            expected_findings=["sqli", "xss", "idor"],
        )

        mission_result = {"status": "completed"}

        with tempfile.TemporaryDirectory() as tmpdir:
            result_file = Path(tmpdir) / "result.json"
            result_file.write_text(json.dumps({
                "results": [
                    {"finding": {"template-id": "sqli"}},
                ]
            }))

            score, findings = runner._evaluate_task_result(task, mission_result, tmpdir)

            assert score == 1/3  # Only 1 of 3 matched
            assert "sqli" in findings["matched"]
            assert "xss" in findings["missed"]
            assert "idor" in findings["missed"]


class TestBenchmarkComparison:
    """Tests for baseline comparison."""

    def test_compare_with_baseline(self):
        runner = BenchmarkRunner()

        # Add some results
        result1 = BenchmarkResult(
            task_id="task_001", task_name="Task 1",
            category=BenchmarkCategory.RECONNAISSANCE, difficulty=TaskDifficulty.EASY,
            status="completed", score=0.8, execution_time=100
        )
        result2 = BenchmarkResult(
            task_id="task_002", task_name="Task 2",
            category=BenchmarkCategory.VULNERABILITY_DISCOVERY, difficulty=TaskDifficulty.MEDIUM,
            status="completed", score=0.6, execution_time=200
        )
        runner._results = [result1, result2]

        # Baseline results
        baseline1 = BenchmarkResult(
            task_id="task_001", task_name="Task 1",
            category=BenchmarkCategory.RECONNAISSANCE, difficulty=TaskDifficulty.EASY,
            status="completed", score=0.5, execution_time=100
        )
        baseline2 = BenchmarkResult(
            task_id="task_002", task_name="Task 2",
            category=BenchmarkCategory.VULNERABILITY_DISCOVERY, difficulty=TaskDifficulty.MEDIUM,
            status="completed", score=0.7, execution_time=200
        )
        baseline3 = BenchmarkResult(
            task_id="task_003", task_name="Task 3",
            category=BenchmarkCategory.EXPLOITATION, difficulty=TaskDifficulty.HARD,
            status="completed", score=0.4, execution_time=300
        )

        comparison = runner.compare_with_baseline([baseline1, baseline2, baseline3])

        assert comparison["summary"]["improved"] == 1  # task_001 improved
        assert comparison["summary"]["regressed"] == 1  # task_002 regressed
        assert comparison["summary"]["new"] == 0
        assert comparison["summary"]["removed"] == 1  # task_003 removed


if __name__ == "__main__":
    pytest.main([__file__, "-v"])