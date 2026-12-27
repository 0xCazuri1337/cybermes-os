"""Skill Runner for V3 — executes skill steps against discovered surfaces.

This module PARSES SKILL.md files into ordered steps and EXECUTES them,
producing immutable evidence rows. It bridges the gap between skill_resolver
(which loads skills) and the hunting engine (which needs evidence).
"""

from __future__ import annotations

import json
import re
import sqlite3
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import load_paths
from .utils import utcnow_iso, sha256_text
from .store import add_evidence


@dataclass
class SkillStep:
    """A single executable step from a SKILL.md file."""
    action: str                          # e.g., "nuclei", "httpx", "curl", "python", "sqlmap"
    params: dict[str, Any]               # parameters for the action
    expects: dict[str, Any] | None = None   # success criteria
    evidence_kind: str = "tool_output"   # kind for evidence table
    description: str = ""
    timeout: int = 300                   # seconds
    continue_on_fail: bool = False


@dataclass
class SkillExecutionResult:
    """Result of executing a skill against a surface."""
    skill_path: str
    skill_name: str
    class_id: str
    surface_node: str
    steps_executed: int
    steps_passed: int
    steps_failed: int
    evidence_ids: list[int]
    findings_created: list[str]
    error: str | None = None


class SkillRunner:
    """Executes a skill's steps against a specific surface node."""

    # Tool command templates - maps action name to command template
    TOOL_TEMPLATES = {
        "nuclei": "wsl -d kali-linux nuclei -u {url} -t {template} -json -silent {extra}",
        "httpx": "wsl -d kali-linux httpx -u {url} -json -silent {extra}",
        "curl": "curl -s -k -X {method} {url} -H '{headers}' -d '{data}' {extra}",
        "subfinder": "wsl -d kali-linux subfinder -d {domain} -json -silent {extra}",
        "ffuf": "wsl -d kali-linux ffuf -u {url} -w {wordlist} -json {extra}",
        "sqlmap": "wsl -d kali-linux sqlmap -u {url} --batch --json-output={output} {extra}",
        "python": "python3 {script} {args}",
        "nmap": "wsl -d kali-linux nmap -p {ports} {target} -oJ {output} {extra}",
    }

    def __init__(self, con: sqlite3.Connection, hunt_id: str, surface_node: dict[str, Any], skill_data: dict[str, Any]):
        self.con = con
        self.hunt_id = hunt_id
        self.surface = surface_node
        self.skill_data = skill_data
        self.steps = self._parse_skill(skill_data.get("content", ""))
        self.evidence_ids: list[int] = []
        self.findings_created: list[str] = []
        self.step_results: list[dict[str, Any]] = []

    def _parse_skill(self, content: str) -> list[SkillStep]:
        """Parse SKILL.md content into ordered executable steps.

        SKILL.md format expected:
        ---
        name: "SQL Injection"
        class_id: "sqli"
        surface: "endpoint"
        steps:
          - action: nuclei
            params:
              template: "sqli"
            expects:
              status: "vulnerable"
            evidence_kind: "nuclei_finding"
        ---
        """
        steps: list[SkillStep] = []

        # Extract YAML frontmatter
        meta = {}
        if content.startswith("---"):
            try:
                import yaml
                parts = content.split("---", 2)
                if len(parts) >= 3:
                    meta = yaml.safe_load(parts[1]) or {}
                    content = parts[2] if len(parts) > 2 else ""
            except Exception:
                pass

        # Parse steps from frontmatter
        skill_steps = meta.get("steps", [])
        if not skill_steps:
            # Fallback: parse from markdown code blocks or structured text
            skill_steps = self._parse_steps_from_markdown(content)

        for i, step_def in enumerate(skill_steps):
            if not isinstance(step_def, dict):
                continue
            action = step_def.get("action", "")
            if not action:
                continue

            # Bind surface attributes to step parameters
            bound_params = self._bind_params(step_def.get("params", {}), self.surface)

            step = SkillStep(
                action=action,
                params=bound_params,
                expects=step_def.get("expects"),
                evidence_kind=step_def.get("evidence_kind", "tool_output"),
                description=step_def.get("description", f"Step {i+1}: {action}"),
                timeout=step_def.get("timeout", 300),
                continue_on_fail=step_def.get("continue_on_fail", False),
            )
            steps.append(step)

        return steps

    def _parse_steps_from_markdown(self, content: str) -> list[dict[str, Any]]:
        """Fallback: extract steps from markdown content."""
        steps = []
        # Look for code blocks with tool commands
        code_blocks = re.findall(r'```(?:bash|sh)?\n(.*?)\n```', content, re.DOTALL)
        for block in code_blocks:
            lines = [l.strip() for l in block.split('\n') if l.strip() and not l.startswith('#')]
            for line in lines:
                # Try to identify tool from command
                for tool in self.TOOL_TEMPLATES:
                    if line.startswith(tool + " ") or f" {tool} " in line:
                        steps.append({"action": tool, "params": {"raw_cmd": line}})
                        break
        return steps

    def _bind_params(self, params: dict[str, Any], surface: dict[str, Any]) -> dict[str, Any]:
        """Bind surface attributes to step parameters.

        Replaces placeholders like {url}, {endpoint}, {param}, {host} with actual values.
        """
        attrs = surface.get("attributes", {})
        if isinstance(attrs, str):
            try:
                attrs = json.loads(attrs)
            except json.JSONDecodeError:
                attrs = {}

        # Build binding context
        bindings = {
            "url": self._build_url(surface, attrs),
            "endpoint": surface.get("name", ""),
            "host": attrs.get("host", ""),
            "port": attrs.get("port", ""),
            "scheme": attrs.get("scheme", "https"),
            "method": attrs.get("method", "GET"),
            "param": attrs.get("params", [None])[0] if attrs.get("params") else "",
            "params": json.dumps(attrs.get("params", [])),
            "headers": json.dumps(attrs.get("headers", {})),
            "body": attrs.get("body", ""),
            "content_type": attrs.get("content_type", "application/json"),
            "template": attrs.get("class_id", ""),  # for nuclei template selection
            "domain": attrs.get("host", "").split(":")[0] if attrs.get("host") else "",
            "wordlist": "/mnt/e/bugbounty/_templates/wordlists/common.txt",
            "ports": "80,443,8080,8443",
            "target": attrs.get("host", ""),
            "output": "/tmp/skill_output.json",
        }

        # Recursively replace placeholders in params
        def replace_placeholders(obj):
            if isinstance(obj, str):
                for key, value in bindings.items():
                    obj = obj.replace(f"{{{key}}}", str(value))
                return obj
            elif isinstance(obj, dict):
                return {k: replace_placeholders(v) for k, v in obj.items()}
            elif isinstance(obj, list):
                return [replace_placeholders(v) for v in obj]
            return obj

        return replace_placeholders(params)

    def _build_url(self, surface: dict[str, Any], attrs: dict[str, Any]) -> str:
        """Build a full URL from surface attributes."""
        scheme = attrs.get("scheme", "https")
        host = attrs.get("host", "")
        port = attrs.get("port", "")
        path = attrs.get("path", "/")

        if not host:
            # Try to extract from surface name
            name = surface.get("name", "")
            if name.startswith(("http://", "https://")):
                return name
            host = name

        if port and port not in ("80", "443"):
            return f"{scheme}://{host}:{port}{path}"
        return f"{scheme}://{host}{path}"

    def run(self, task_key: str | None = None, finding_id: int | None = None) -> SkillExecutionResult:
        """Execute all skill steps, capturing evidence for each."""
        steps_executed = 0
        steps_passed = 0
        steps_failed = 0

        for step in self.steps:
            steps_executed += 1
            result = self._execute_step(step, task_key, finding_id)
            self.step_results.append(result)

            if result.get("success"):
                steps_passed += 1
            else:
                steps_failed += 1
                if not step.continue_on_fail:
                    break  # Stop on first failure unless continue_on_fail

        return SkillExecutionResult(
            skill_path=self.skill_data.get("path", ""),
            skill_name=self.skill_data.get("name", ""),
            class_id=self.skill_data.get("class_id", ""),
            surface_node=self.surface.get("node_key", ""),
            steps_executed=steps_executed,
            steps_passed=steps_passed,
            steps_failed=steps_failed,
            evidence_ids=self.evidence_ids,
            findings_created=self.findings_created,
            error=None if steps_failed == 0 else f"{steps_failed} step(s) failed",
        )

    def _execute_step(self, step: SkillStep, task_key: str | None, finding_id: int | None) -> dict[str, Any]:
        """Execute a single skill step."""
        action = step.action
        params = step.params

        # Build command
        if action in self.TOOL_TEMPLATES:
            template = self.TOOL_TEMPLATES[action]
            # Extract extra params not in template
            extra_parts = []
            for k, v in params.items():
                if f"{{{k}}}" not in template:
                    extra_parts.append(f"--{k} {v}" if not isinstance(v, bool) else f"--{k}")
            extra = " ".join(extra_parts)
            cmd = template.format(extra=extra, **params)
        elif "raw_cmd" in params:
            cmd = params["raw_cmd"]
        else:
            return {"success": False, "error": f"unknown action: {action}", "step": step.description}

        # Execute
        try:
            result = subprocess.run(
                cmd, shell=True, capture_output=True, text=True, timeout=step.timeout
            )
            stdout = result.stdout
            stderr = result.stderr
            returncode = result.returncode
        except subprocess.TimeoutExpired:
            return {"success": False, "error": f"timeout after {step.timeout}s", "step": step.description}
        except Exception as e:
            return {"success": False, "error": str(e), "step": step.description}

        # Determine success
        success = returncode == 0
        if step.expects:
            success = self._check_expectations(step.expects, stdout, stderr, returncode)

        # Capture evidence
        evidence_id = add_evidence(
            self.con,
            kind=step.evidence_kind,
            finding_id=finding_id or 0,
            target=self.surface.get("attributes", {}).get("host", "") if isinstance(self.surface.get("attributes"), dict) else "",
            endpoint=self.surface.get("name", ""),
            request_raw=cmd,
            response_raw=stdout + ("\n[STDERR]\n" + stderr if stderr else ""),
            payload=json.dumps(params),
            provenance=f"skill.{self.skill_data.get('class_id', 'unknown')}",
            task_key=task_key,
            asset=self.surface.get("attributes", {}).get("host", "") if isinstance(self.surface.get("attributes"), dict) else "",
            class_id=self.skill_data.get("class_id"),
            item_id=None,
            exam_id=None,
        )
        self.evidence_ids.append(evidence_id)

        # Check for findings in output
        if success and stdout:
            self._extract_findings(stdout, step.evidence_kind)

        return {
            "success": success,
            "step": step.description,
            "action": action,
            "cmd": cmd,
            "stdout": stdout[:5000],  # Truncate for storage
            "stderr": stderr[:2000],
            "returncode": returncode,
            "evidence_id": evidence_id,
        }

    def _check_expectations(self, expects: dict[str, Any], stdout: str, stderr: str, returncode: int) -> bool:
        """Check if step output matches expected criteria."""
        if "status" in expects:
            # Check for nuclei-style JSON output with status
            try:
                for line in stdout.split('\n'):
                    if line.strip():
                        data = json.loads(line)
                        if data.get("info", {}).get("severity") == expects["status"]:
                            return True
                        if data.get("matcher-status") == expects["status"]:
                            return True
            except json.JSONDecodeError:
                pass

        if "contains" in expects:
            for term in expects["contains"]:
                if term not in stdout:
                    return False
            return True

        if "not_contains" in expects:
            for term in expects["not_contains"]:
                if term in stdout:
                    return False
            return True

        if "regex" in expects:
            import re
            for pattern in expects["regex"]:
                if not re.search(pattern, stdout):
                    return False
            return True

        return returncode == 0

    def _extract_findings(self, output: str, evidence_kind: str):
        """Extract findings from tool output (nuclei JSON, etc.)."""
        for line in output.split('\n'):
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                # Nuclei finding format
                if "template-id" in data or "info" in data:
                    finding_key = f"finding_{self.hunt_id}_{data.get('template-id', 'unknown')}_{len(self.findings_created)}"
                    self.findings_created.append(finding_key)
            except json.JSONDecodeError:
                pass


def execute_skill_for_surface(
    con: sqlite3.Connection,
    hunt_id: str,
    surface_node: dict[str, Any],
    skill_data: dict[str, Any],
    task_key: str | None = None,
    finding_id: int | None = None,
) -> SkillExecutionResult:
    """Convenience function to execute a skill for a surface."""
    runner = SkillRunner(con, hunt_id, surface_node, skill_data)
    return runner.run(task_key, finding_id)


def execute_skills_for_hunt(
    con: sqlite3.Connection,
    hunt_id: str,
    skill_resolutions: list[dict[str, Any]],
) -> list[SkillExecutionResult]:
    """Execute all resolved skills for a hunt."""
    from .skill_resolver import recorded_for
    from .surface import Surface

    surface = Surface(con, hunt_id)
    nodes = {n["node_key"]: n for n in surface.nodes()}

    results = []
    for resolution in skill_resolutions:
        node_key = resolution.get("surface_node")
        if not node_key or node_key not in nodes:
            continue
        node = nodes[node_key]
        skill_data = {
            "path": resolution.get("skill_path", ""),
            "name": resolution.get("skill_name", ""),
            "class_id": resolution.get("class_id", ""),
            "content": "",  # Would need to reload or pass content
        }
        # Load skill content
        root = load_paths().root
        skill_path = root / resolution["skill_path"]
        if skill_path.exists():
            skill_data["content"] = skill_path.read_text(encoding="utf-8")
            result = execute_skill_for_surface(con, hunt_id, node, skill_data)
            results.append(result)

    return results