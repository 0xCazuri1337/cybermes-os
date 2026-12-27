"""Sandbox Worker Agent - Secure PoC execution and verification (DeepAudit style)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .base import BaseAgent, AgentConfig
from ..blackboard import Blackboard, TaskAssignment, TaskResult, TaskStatus, AgentRole


class SandboxWorker(BaseAgent):
    """
    Sandbox Worker - Executes and verifies PoCs in secure sandbox (DeepAudit style).

    Handles:
    - Secure PoC execution in Docker/process sandbox
    - Verification checks
    - Artifact collection
    - Execution provenance tracking
    """

    PHASE_HANDLERS = {
        "poc_execution": "_handle_poc_execution",
        "poc_verification": "_handle_poc_verification",
        "artifact_collection": "_handle_artifact_collection",
    }

    def __init__(
        self,
        config: AgentConfig,
        blackboard: Blackboard,
        consensus=None
    ):
        super().__init__(config, blackboard, consensus)
        self.wks_root = config.config.get("wks_root", "C:/Users/Administrator/.hermes/cyber-v3")
        self.sandbox_config = config.config.get("sandbox_config", {})
        self._sandbox_manager = None

    def _get_sandbox_manager(self):
        """Lazy-load sandbox manager."""
        if self._sandbox_manager is None:
            try:
                from orch.sandbox import create_sandbox_manager, SandboxType
                sandbox_type = SandboxType(self.sandbox_config.get("sandbox_type", "process"))
                self._sandbox_manager = create_sandbox_manager(
                    sandbox_type=sandbox_type,
                    docker_image=self.sandbox_config.get("docker_image", "python:3.14-slim"),
                    timeout=self.sandbox_config.get("timeout", 60),
                    memory_limit=self.sandbox_config.get("memory_limit", "512m")
                )
            except Exception as e:
                self.logger.error(f"Failed to create sandbox manager: {e}")
                return None
        return self._sandbox_manager

    def _on_start(self) -> None:
        self.write_knowledge("sandbox_worker.status", "ready", tags=["sandbox", "status"])
        self.write_knowledge("sandbox_worker.capabilities", list(self.PHASE_HANDLERS.keys()), tags=["sandbox", "capabilities"])

        # Check sandbox availability
        manager = self._get_sandbox_manager()
        if manager:
            self.write_knowledge("sandbox_worker.docker_available", manager.is_docker_available(), tags=["sandbox", "status"])
            self.logger.info(f"Sandbox worker started (Docker: {manager.is_docker_available()})")
        else:
            self.write_knowledge("sandbox_worker.docker_available", False, tags=["sandbox", "status"])
            self.logger.warning("Sandbox manager not available")

    def _tick(self) -> None:
        pass

    def execute_task(self, task: TaskAssignment) -> TaskResult:
        phase = task.phase
        handler_name = self.PHASE_HANDLERS.get(phase)

        if not handler_name:
            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.FAILED,
                error=f"Unknown phase: {phase}",
                agent_id=self.agent_id
            )

        handler = getattr(self, handler_name)
        try:
            return handler(task)
        except Exception as e:
            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.FAILED,
                error=str(e),
                agent_id=self.agent_id
            )

    def _handle_poc_execution(self, task: TaskAssignment) -> TaskResult:
        """Execute PoCs from exploit worker in sandbox."""
        manager = self._get_sandbox_manager()
        if not manager:
            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.FAILED,
                error="Sandbox manager not available",
                agent_id=self.agent_id
            )

        # Read PoCs from exploit worker
        pocs_data = None
        for key, entry in self.blackboard.get_all_knowledge().items():
            if key.startswith("exploit.pocs.") and entry.tags and "pocs" in entry.tags:
                pocs_data = entry.value
                break

        if not pocs_data:
            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.FAILED,
                error="No PoC data found from exploit worker",
                agent_id=self.agent_id
            )

        pocs = pocs_data.get("pocs", [])
        artifacts_dir = Path(task.inputs.get("artifacts_dir", "."))
        exec_dir = artifacts_dir / "sandbox_executions"
        exec_dir.mkdir(parents=True, exist_ok=True)

        execution_results = []

        for poc_info in pocs:
            if poc_info.get("status") != "generated":
                continue

            poc_file = poc_info.get("poc_file")
            host = poc_info.get("host", "")
            template_id = poc_info.get("template_id", "")

            if not poc_file or not Path(poc_file).exists():
                execution_results.append({
                    "poc_info": poc_info,
                    "status": "error",
                    "error": "PoC file not found"
                })
                continue

            # Read PoC code
            try:
                poc_code = Path(poc_file).read_text(encoding="utf-8")
            except Exception as e:
                execution_results.append({
                    "poc_info": poc_info,
                    "status": "error",
                    "error": f"Failed to read PoC file: {e}"
                })
                continue

            # Execute in sandbox
            result = manager.execute_poc(
                poc_code=poc_code,
                target=host,
                args=["--check-only"],
                artifacts_dir=str(exec_dir)
            )

            execution_results.append({
                "poc_info": poc_info,
                "execution_id": result.execution_id,
                "status": result.status.value,
                "stdout": result.stdout,
                "stderr": result.stderr,
                "return_code": result.return_code,
                "execution_time": result.execution_time,
                "artifacts": result.artifacts,
                "vulnerable": result.metadata.get("vulnerable", False)
            })

        # Save execution results
        exec_file = artifacts_dir / "sandbox_executions.json"
        exec_file.write_text(json.dumps({
            "executions": execution_results,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }, indent=2), encoding="utf-8")

        self.write_knowledge(f"sandbox.executions.{task.task_id}", {
            "executions": execution_results,
            "file": str(exec_file)
        }, tags=["sandbox", "executions", task.task_id])

        vulnerable_count = sum(1 for r in execution_results if r.get("vulnerable", False))

        return TaskResult(
            task_id=task.task_id,
            status=TaskStatus.COMPLETED,
            artifacts=[str(exec_file)],
            metrics={
                "total_executed": len(execution_results),
                "vulnerable_found": vulnerable_count,
                "successful_executions": sum(1 for r in execution_results if r.get("status") == "completed")
            },
            provenance={"tool": "sandbox_manager", "phase": "poc_execution"},
            agent_id=self.agent_id
        )

    def _handle_poc_verification(self, task: TaskAssignment) -> TaskResult:
        """Run verification checks on executed PoCs."""
        manager = self._get_sandbox_manager()
        if not manager:
            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.FAILED,
                error="Sandbox manager not available",
                agent_id=self.agent_id
            )

        # Read execution results
        exec_data = None
        for key, entry in self.blackboard.get_all_knowledge().items():
            if key.startswith("sandbox.executions.") and entry.tags and "executions" in entry.tags:
                exec_data = entry.value
                break

        if not exec_data:
            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.FAILED,
                error="No execution data found",
                agent_id=self.agent_id
            )

        executions = exec_data.get("executions", [])
        artifacts_dir = Path(task.inputs.get("artifacts_dir", "."))
        verification_dir = artifacts_dir / "verification"
        verification_dir.mkdir(parents=True, exist_ok=True)

        verification_results = []

        for exec_result in executions:
            if exec_result.get("status") != "completed" or exec_result.get("return_code") != 0:
                verification_results.append({
                    "execution_id": exec_result.get("execution_id"),
                    "status": "skipped",
                    "reason": "PoC execution failed or returned non-zero"
                })
                continue

            poc_info = exec_result.get("poc_info", {})
            host = poc_info.get("host", "")
            template_id = poc_info.get("template_id", "")

            # Run additional verification checks
            verification_checks = [
                {
                    "name": "basic_connectivity",
                    "command": f"python -c \"import requests; r=requests.get('{host}', timeout=5); print('Connected:', r.status_code)\""
                },
                {
                    "name": "vulnerability_confirmed",
                    "command": f"python -c \"import sys; sys.path.insert(0, '.'); exec(open('{poc_info.get('poc_file', '')}').read()); print('Check done')\""
                }
            ]

            for check in verification_checks:
                check_result = manager.execute_poc(
                    poc_code=f"# Verification: {check['name']}\n{check['command']}",
                    target=host,
                    args=[]
                )

                verification_results.append({
                    "execution_id": exec_result.get("execution_id"),
                    "check": check["name"],
                    "passed": check_result.return_code == 0,
                    "stdout": check_result.stdout,
                    "stderr": check_result.stderr
                })

        # Save verification results
        verify_file = artifacts_dir / "verification_results.json"
        verify_file.write_text(json.dumps({
            "verifications": verification_results,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }, indent=2), encoding="utf-8")

        self.write_knowledge(f"sandbox.verification.{task.task_id}", {
            "verifications": verification_results,
            "file": str(verify_file)
        }, tags=["sandbox", "verification", task.task_id])

        passed = sum(1 for r in verification_results if r.get("passed", False))

        return TaskResult(
            task_id=task.task_id,
            status=TaskStatus.COMPLETED,
            artifacts=[str(verify_file)],
            metrics={
                "total_checks": len(verification_results),
                "passed": passed,
                "failed": len(verification_results) - passed
            },
            provenance={"tool": "sandbox_manager", "phase": "poc_verification"},
            agent_id=self.agent_id
        )

    def _handle_artifact_collection(self, task: TaskAssignment) -> TaskResult:
        """Collect and organize artifacts from sandbox executions."""
        artifacts_dir = Path(task.inputs.get("artifacts_dir", "."))

        # Find all artifact files
        artifact_files = []
        for pattern in ["sandbox_executions.json", "verification_results.json", "*.log", "*.txt", "*.json"]:
            artifact_files.extend(artifacts_dir.rglob(pattern))

        # Create artifact manifest
        manifest = []
        for af in artifact_files:
            if af.is_file():
                stat = af.stat()
                manifest.append({
                    "path": str(af),
                    "name": af.name,
                    "size": stat.st_size,
                    "modified": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat()
                })

        manifest_file = artifacts_dir / "artifact_manifest.json"
        manifest_file.write_text(json.dumps({
            "artifacts": manifest,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }, indent=2), encoding="utf-8")

        self.write_knowledge(f"sandbox.artifacts.{task.task_id}", {
            "manifest": manifest,
            "file": str(manifest_file)
        }, tags=["sandbox", "artifacts", task.task_id])

        return TaskResult(
            task_id=task.task_id,
            status=TaskStatus.COMPLETED,
            artifacts=[str(manifest_file)] + [a["path"] for a in manifest],
            metrics={"artifacts_collected": len(manifest)},
            provenance={"tool": "sandbox_manager", "phase": "artifact_collection"},
            agent_id=self.agent_id
        )


if __name__ == "__main__":
    # Quick test
    from ..blackboard import Blackboard, AgentConfig, AgentRole
    import tempfile

    config = AgentConfig(
        agent_id="sandbox-worker-test",
        role=AgentRole.RECON_WORKER,  # Will add SANDBOX_WORKER later
        config={"wks_root": "C:/Users/Administrator/.hermes/cyber-v3"}
    )

    bb = Blackboard(persist_dir=tempfile.gettempdir())
    agent = SandboxWorker(config, bb)

    print("SandboxWorker initialized")
    print(f"PHASE_HANDLERS: {list(agent.PHASE_HANDLERS.keys())}")