"""Sandbox Manager - Secure Docker-based PoC execution (DeepAudit style)."""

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
from typing import Any, Optional, Dict, List
import threading

logger = None


class SandboxType(Enum):
    """Type of sandbox environment."""
    DOCKER = "docker"
    PROCESS = "process"  # Fallback for systems without Docker


class ExecutionStatus(Enum):
    """Status of sandbox execution."""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMEOUT = "timeout"
    ERROR = "error"


@dataclass
class SandboxConfig:
    """Configuration for sandbox execution."""
    sandbox_type: SandboxType = SandboxType.DOCKER
    docker_image: str = "python:3.14-slim"
    memory_limit: str = "512m"
    cpu_limit: str = "1.0"
    network_mode: str = "none"  # No network by default for security
    timeout: int = 60
    work_dir: str = "/workspace"
    read_only_rootfs: bool = True
    drop_capabilities: List[str] = field(default_factory=lambda: ["ALL"])
    security_opt: List[str] = field(default_factory=lambda: ["no-new-privileges:true"])
    tmpfs: Dict[str, str] = field(default_factory=lambda: {"/tmp": "size=100m"})


@dataclass
class SandboxResult:
    """Result from sandbox execution."""
    execution_id: str
    status: ExecutionStatus
    stdout: str = ""
    stderr: str = ""
    return_code: int = -1
    execution_time: float = 0.0
    artifacts: List[str] = field(default_factory=list)
    error: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)


class SandboxManager:
    """
    Secure sandbox for PoC execution (DeepAudit style).

    Features:
    - Docker-based isolation (default)
    - Process-based fallback (when Docker unavailable)
    - Resource limits (memory, CPU, time)
    - Network isolation by default
    - No privilege escalation
    - Artifact collection
    - Execution provenance tracking
    """

    def __init__(self, config: SandboxConfig = None):
        global logger
        if logger is None:
            import logging
            logger = logging.getLogger("sandbox.manager")

        self.config = config or SandboxConfig()
        self._docker_available = self._check_docker()
        self._lock = threading.Lock()
        self._execution_history: List[SandboxResult] = []

    def _check_docker(self) -> bool:
        """Check if Docker is available."""
        try:
            result = subprocess.run(
                ["docker", "version"],
                capture_output=True,
                timeout=10
            )
            return result.returncode == 0
        except Exception:
            return False

    def execute_poc(
        self,
        poc_code: str,
        target: str = "",
        args: List[str] = None,
        artifacts_dir: str = "",
        env: Dict[str, str] = None
    ) -> SandboxResult:
        """
        Execute a PoC script in the sandbox.

        Args:
            poc_code: Python code to execute
            target: Target host/URL for the PoC
            args: Additional command line arguments
            artifacts_dir: Directory to collect artifacts from
            env: Environment variables to pass

        Returns:
            SandboxResult with execution details
        """
        execution_id = f"exec_{uuid.uuid4().hex[:12]}"
        start_time = time.time()

        if self.config.sandbox_type == SandboxType.DOCKER and self._docker_available:
            return self._execute_docker(execution_id, poc_code, target, args, artifacts_dir, env, start_time)
        else:
            return self._execute_process(execution_id, poc_code, target, args, artifacts_dir, env, start_time)

    def _execute_docker(
        self,
        execution_id: str,
        poc_code: str,
        target: str,
        args: List[str],
        artifacts_dir: str,
        env: Dict[str, str],
        start_time: float
    ) -> SandboxResult:
        """Execute PoC in Docker container."""

        # Create temporary directory for PoC and artifacts
        with tempfile.TemporaryDirectory(prefix=f"sandbox_{execution_id}_") as tmpdir:
            tmp_path = Path(tmpdir)

            # Write PoC script
            poc_file = tmp_path / "poc.py"
            poc_file.write_text(poc_code, encoding="utf-8")

            # Create artifacts directory
            artifacts_path = tmp_path / "artifacts"
            artifacts_path.mkdir(exist_ok=True)

            # Build Docker command
            docker_cmd = [
                "docker", "run", "--rm",
                "--name", f"wks-sandbox-{execution_id}",
                "--memory", self.config.memory_limit,
                "--cpus", self.config.cpu_limit,
                "--network", self.config.network_mode,
                "--read-only" if self.config.read_only_rootfs else "",
                "--security-opt", "no-new-privileges:true",
            ]

            # Add capability drops
            for cap in self.config.drop_capabilities:
                docker_cmd.extend(["--cap-drop", cap])

            # Add tmpfs
            for path, size in self.config.tmpfs.items():
                docker_cmd.extend(["--tmpfs", f"{path}:{size}"])

            # Add volume mounts
            docker_cmd.extend([
                "-v", f"{tmp_path}:{self.config.work_dir}",
                "-w", self.config.work_dir,
            ])

            # Add environment variables
            env = env or {}
            if target:
                env["TARGET_HOST"] = target
            for key, value in env.items():
                docker_cmd.extend(["-e", f"{key}={value}"])

            # Add image and command
            docker_cmd.append(self.config.docker_image)

            # Build the command to run inside container
            run_args = args or ["--check-only"]
            if target:
                run_args.extend(["--target", target])

            docker_cmd.extend(["python", "poc.py"] + run_args)

            # Filter out empty strings
            docker_cmd = [c for c in docker_cmd if c]

            logger.info(f"Executing in Docker: {execution_id}")
            logger.debug(f"Docker command: {' '.join(docker_cmd)}")

            result = SandboxResult(
                execution_id=execution_id,
                status=ExecutionStatus.RUNNING
            )

            try:
                proc = subprocess.run(
                    docker_cmd,
                    capture_output=True,
                    text=True,
                    timeout=self.config.timeout
                )

                result.execution_time = time.time() - start_time
                result.stdout = proc.stdout
                result.stderr = proc.stderr
                result.return_code = proc.returncode

                if proc.returncode == 0:
                    result.status = ExecutionStatus.COMPLETED
                else:
                    result.status = ExecutionStatus.FAILED

                # Collect artifacts
                if artifacts_path.exists():
                    for artifact in artifacts_path.iterdir():
                        if artifact.is_file():
                            result.artifacts.append(str(artifact))

            except subprocess.TimeoutExpired:
                result.execution_time = time.time() - start_time
                result.status = ExecutionStatus.TIMEOUT
                result.error = f"Execution timed out after {self.config.timeout}s"
            except Exception as e:
                result.execution_time = time.time() - start_time
                result.status = ExecutionStatus.ERROR
                result.error = str(e)

            self._execution_history.append(result)
            return result

    def _execute_process(
        self,
        execution_id: str,
        poc_code: str,
        target: str,
        args: List[str],
        artifacts_dir: str,
        env: Dict[str, str],
        start_time: float
    ) -> SandboxResult:
        """Execute PoC as subprocess (fallback when Docker unavailable)."""

        with tempfile.TemporaryDirectory(prefix=f"sandbox_{execution_id}_") as tmpdir:
            tmp_path = Path(tmpdir)

            # Write PoC script
            poc_file = tmp_path / "poc.py"
            poc_file.write_text(poc_code, encoding="utf-8")

            # Prepare environment
            run_env = env or {}
            if target:
                run_env["TARGET_HOST"] = target

            # Build command
            cmd = ["python", "-I", str(poc_file)]
            if args:
                cmd.extend(args)
            elif target:
                cmd.extend(["--target", target, "--check-only"])

            logger.info(f"Executing in process sandbox: {execution_id}")

            result = SandboxResult(
                execution_id=execution_id,
                status=ExecutionStatus.RUNNING
            )

            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=self.config.timeout,
                    env={**dict(subprocess.os.environ), **run_env},
                    cwd=str(tmp_path)
                )

                result.execution_time = time.time() - start_time
                result.stdout = proc.stdout
                result.stderr = proc.stderr
                result.return_code = proc.returncode

                if proc.returncode == 0:
                    result.status = ExecutionStatus.COMPLETED
                else:
                    result.status = ExecutionStatus.FAILED

            except subprocess.TimeoutExpired:
                result.execution_time = time.time() - start_time
                result.status = ExecutionStatus.TIMEOUT
                result.error = f"Execution timed out after {self.config.timeout}s"
            except Exception as e:
                result.execution_time = time.time() - start_time
                result.status = ExecutionStatus.ERROR
                result.error = str(e)

            self._execution_history.append(result)
            return result

    def execute_with_verification(
        self,
        poc_code: str,
        target: str,
        verification_checks: List[Dict] = None
    ) -> SandboxResult:
        """
        Execute PoC and run verification checks.

        Args:
            poc_code: PoC script code
            target: Target to test against
            verification_checks: List of verification checks to run

        Returns:
            SandboxResult with verification results
        """
        # First run the PoC
        result = self.execute_poc(poc_code, target, args=["--check-only"])

        # Add verification metadata
        if result.status == ExecutionStatus.COMPLETED and result.return_code == 0:
            result.metadata["vulnerable"] = True
        else:
            result.metadata["vulnerable"] = False

        # Run additional verification checks if provided
        if verification_checks and result.status == ExecutionStatus.COMPLETED:
            for check in verification_checks:
                check_name = check.get("name", "unknown")
                check_cmd = check.get("command", "")
                if check_cmd:
                    check_result = self.execute_poc(
                        f"# Verification check: {check_name}\n{check_cmd}",
                        target,
                        args=[]
                    )
                    result.metadata[f"check_{check_name}"] = {
                        "passed": check_result.return_code == 0,
                        "stdout": check_result.stdout,
                        "stderr": check_result.stderr
                    }

        return result

    def get_execution_history(self) -> List[SandboxResult]:
        """Get execution history."""
        return self._execution_history.copy()

    def clear_history(self) -> None:
        """Clear execution history."""
        self._execution_history.clear()

    def is_docker_available(self) -> bool:
        """Check if Docker is available."""
        return self._docker_available

    def get_stats(self) -> Dict:
        """Get sandbox statistics."""
        total = len(self._execution_history)
        completed = sum(1 for r in self._execution_history if r.status == ExecutionStatus.COMPLETED)
        failed = sum(1 for r in self._execution_history if r.status == ExecutionStatus.FAILED)
        timeout = sum(1 for r in self._execution_history if r.status == ExecutionStatus.TIMEOUT)
        error = sum(1 for r in self._execution_history if r.status == ExecutionStatus.ERROR)

        avg_time = 0.0
        if total > 0:
            avg_time = sum(r.execution_time for r in self._execution_history) / total

        return {
            "total_executions": total,
            "completed": completed,
            "failed": failed,
            "timeout": timeout,
            "error": error,
            "success_rate": completed / total if total > 0 else 0.0,
            "avg_execution_time": avg_time,
            "docker_available": self._docker_available
        }


# Convenience function
def create_sandbox_manager(
    sandbox_type: SandboxType = SandboxType.DOCKER,
    docker_image: str = "python:3.14-slim",
    timeout: int = 60,
    memory_limit: str = "512m"
) -> SandboxManager:
    """Create a sandbox manager with common defaults."""
    config = SandboxConfig(
        sandbox_type=sandbox_type,
        docker_image=docker_image,
        timeout=timeout,
        memory_limit=memory_limit
    )
    return SandboxManager(config)


if __name__ == "__main__":
    # Test sandbox
    import sys

    print("Testing Sandbox Manager")
    print(f"Docker available: {create_sandbox_manager().is_docker_available()}")

    # Simple test PoC
    test_poc = '''
import sys
import os

def check_vulnerability(base_url: str, timeout: int = 10) -> dict:
    return {
        "vulnerable": False,
        "evidence": {},
        "error": "Test PoC - not implemented"
    }

if __name__ == "__main__":
    print("Test PoC executed successfully")
    sys.exit(0)
'''

    sandbox = create_sandbox_manager(sandbox_type=SandboxType.PROCESS)
    result = sandbox.execute_poc(test_poc)
    print(f"Execution result: {result.status.value}")
    print(f"Stdout: {result.stdout}")
    print(f"Stderr: {result.stderr}")
    print(f"Return code: {result.return_code}")
    print(f"Time: {result.execution_time:.3f}s")