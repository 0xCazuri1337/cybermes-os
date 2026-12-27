"""Recon Worker Agent - Executes reconnaissance phases (subdomain_enum, http_probe, etc.)."""

from __future__ import annotations

import json
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .base import BaseAgent, AgentConfig
from ..blackboard import Blackboard, TaskAssignment, TaskResult, TaskStatus, AgentRole
from lib.scope import Allowlist, validate_targets, AllowlistEntry
from lib.config import load_paths


class ReconWorker(BaseAgent):
    """
    Recon Worker - Executes reconnaissance phases with mandatory allowlist enforcement.

    Wraps the existing orch.recon functionality for swarm execution.
    """

    PHASE_HANDLERS = {
        "subdomain_enum": "_handle_subdomain_enum",
        "http_probe": "_handle_http_probe",
        "url_collection": "_handle_url_collection",
        "tech_detect": "_handle_tech_detect",
        "nuclei_scan": "_handle_nuclei_scan",
        "custom_checks": "_handle_custom_checks",
    }

    def __init__(
        self,
        config: AgentConfig,
        blackboard: Blackboard,
        consensus=None
    ):
        super().__init__(config, blackboard, consensus)
        self.wks_root = config.config.get("wks_root", "C:/Users/Administrator/.hermes/cyber-v3")
        self._allowlist: Optional[Allowlist] = None
        self._artifacts_dir: Optional[Path] = None

    def _on_start(self) -> None:
        """Initialize recon worker."""
        self.write_knowledge("recon_worker.status", "ready", tags=["recon", "status"])
        self.write_knowledge("recon_worker.capabilities", list(self.PHASE_HANDLERS.keys()), tags=["recon", "capabilities"])

    def _tick(self) -> None:
        """Periodic work - nothing continuous for recon worker."""
        pass

    def execute_task(self, task: TaskAssignment) -> TaskResult:
        """Execute a reconnaissance task."""
        phase = task.phase
        handler_name = self.PHASE_HANDLERS.get(phase)

        if not handler_name:
            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.FAILED,
                error=f"Unknown phase: {phase}",
                agent_id=self.agent_id
            )

        # Load allowlist and artifacts_dir from task inputs
        self._load_context(task)

        if not self._allowlist:
            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.FAILED,
                error="No allowlist configured",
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

    def _load_context(self, task: TaskAssignment) -> None:
        """Load allowlist and artifacts directory from task inputs."""
        inputs = task.inputs

        # Load allowlist
        if "scope" in inputs:
            scope = inputs["scope"]
            entries = []
            for d in scope.get("domains", []):
                entries.append(AllowlistEntry(
                    pattern=d,
                    is_wildcard=d.startswith("*."),
                    is_exact=not d.startswith("*.") and "*" not in d
                ))
            excl_entries = []
            for e in scope.get("exclusions", []):
                excl_entries.append(AllowlistEntry(
                    pattern=e,
                    is_wildcard=e.startswith("*."),
                    is_exact=not e.startswith("*.") and "*" not in e
                ))
            self._allowlist = Allowlist(
                entries=tuple(entries),
                exclusions=tuple(excl_entries),
                program_name=scope.get("program_name", "Unknown"),
                program_url=scope.get("program_url", "")
            )

        # Load artifacts directory
        if "artifacts_dir" in inputs:
            self._artifacts_dir = Path(inputs["artifacts_dir"])
        elif "artifacts_dir" in task.inputs.get("parent_phase", {}):
            self._artifacts_dir = Path(task.inputs["parent_phase"]["artifacts_dir"])

        if self._artifacts_dir:
            self._artifacts_dir.mkdir(parents=True, exist_ok=True)

    def _handle_subdomain_enum(self, task: TaskAssignment) -> TaskResult:
        """Phase 1: Subdomain enumeration via subfinder."""
        if not self._artifacts_dir:
            return TaskResult(task_id=task.task_id, status=TaskStatus.FAILED, error="No artifacts_dir", agent_id=self.agent_id)

        # Extract root domains from allowlist
        root_domains = []
        for entry in self._allowlist.entries:
            if entry.is_wildcard:
                root_domains.append(entry.pattern.lstrip("*."))
            elif entry.is_exact:
                root_domains.append(entry.pattern)

        if not root_domains:
            return TaskResult(task_id=task.task_id, status=TaskStatus.FAILED, error="No root domains in allowlist", agent_id=self.agent_id)

        output_file = self._artifacts_dir / "subdomains.txt"
        all_subdomains = set()

        for domain in root_domains:
            cmd = ["wsl", "-d", "kali-linux", "subfinder", "-d", domain, "-silent"]
            if task.inputs.get("recursive", True):
                cmd.append("-recursive")

            try:
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=task.timeout)
                if result.returncode != 0:
                    continue
                for line in result.stdout.splitlines():
                    line = line.strip()
                    if line:
                        all_subdomains.add(line)
            except subprocess.TimeoutExpired:
                return TaskResult(task_id=task.task_id, status=TaskStatus.FAILED, error=f"Timeout on {domain}", agent_id=self.agent_id)
            except Exception as e:
                return TaskResult(task_id=task.task_id, status=TaskStatus.FAILED, error=str(e), agent_id=self.agent_id)

        # Filter to allowlist
        in_scope = validate_targets(self._allowlist, list(all_subdomains))
        output_file.write_text("\n".join(sorted(in_scope)), encoding="utf-8")

        # Write raw output too
        raw_file = self._artifacts_dir / "subdomains_raw.txt"
        raw_file.write_text("\n".join(sorted(all_subdomains)), encoding="utf-8")

        # Store knowledge for next phases
        self.write_knowledge(f"recon.subdomains.{task.task_id}", {
            "domains": root_domains,
            "total_found": len(all_subdomains),
            "in_scope": len(in_scope),
            "file": str(output_file),
            "raw_file": str(raw_file)
        }, tags=["recon", "subdomains", task.task_id])

        return TaskResult(
            task_id=task.task_id,
            status=TaskStatus.COMPLETED,
            artifacts=[str(output_file), str(raw_file)],
            metrics={"total_found": len(all_subdomains), "in_scope": len(in_scope)},
            provenance={"tool": "subfinder", "phase": "subdomain_enum"},
            agent_id=self.agent_id
        )

    def _handle_http_probe(self, task: TaskAssignment) -> TaskResult:
        """Phase 2: HTTP probing via httpx."""
        if not self._artifacts_dir:
            return TaskResult(task_id=task.task_id, status=TaskStatus.FAILED, error="No artifacts_dir", agent_id=self.agent_id)

        input_file = self._artifacts_dir / "subdomains.txt"
        if not input_file.exists():
            input_file = self._artifacts_dir / "subdomains_raw.txt"
        if not input_file.exists():
            return TaskResult(task_id=task.task_id, status=TaskStatus.FAILED, error="No subdomains file found", agent_id=self.agent_id)

        hosts = [line.strip() for line in input_file.read_text().splitlines() if line.strip()]
        in_scope_hosts = validate_targets(self._allowlist, hosts)

        # Write filtered hosts to temp file
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("\n".join(in_scope_hosts))
            filtered_input = Path(f.name)

        try:
            output_file = self._artifacts_dir / "live.txt"
            json_output = self._artifacts_dir / "httpx.json"

            ports = task.inputs.get("ports", "80,443,8080,8443,8000,8888")
            cmd = [
                "wsl", "-d", "kali-linux", "httpx",
                "-l", str(filtered_input).replace("\\", "/"),
                "-ports", ports,
                "-silent",
                "-status-code",
                "-title",
                "-tech-detect",
                "-json",
                "-o", str(json_output).replace("\\", "/")
            ]

            result = subprocess.run(cmd, capture_output=True, text=True, timeout=task.timeout)
            if result.returncode != 0:
                return TaskResult(task_id=task.task_id, status=TaskStatus.FAILED, error=result.stderr, agent_id=self.agent_id)

            # Extract live hosts from JSON output
            live_hosts = []
            if json_output.exists():
                for line in json_output.read_text().splitlines():
                    try:
                        data = json.loads(line)
                        if data.get("status_code", 0) < 400:
                            host = data.get("url", "").replace("https://", "").replace("http://", "").split("/")[0]
                            if host:
                                live_hosts.append(host)
                    except json.JSONDecodeError:
                        pass

            # Filter live hosts to allowlist
            live_in_scope = validate_targets(self._allowlist, live_hosts)
            output_file.write_text("\n".join(sorted(set(live_in_scope))), encoding="utf-8")

            # Store knowledge
            self.write_knowledge(f"recon.live_hosts.{task.task_id}", {
                "hosts": live_in_scope,
                "file": str(output_file),
                "json_file": str(json_output)
            }, tags=["recon", "live_hosts", task.task_id])

            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.COMPLETED,
                artifacts=[str(output_file), str(json_output)],
                metrics={"total_probed": len(hosts), "live_found": len(live_hosts), "in_scope": len(live_in_scope)},
                provenance={"tool": "httpx", "phase": "http_probe"},
                agent_id=self.agent_id
            )
        finally:
            filtered_input.unlink(missing_ok=True)

    def _handle_url_collection(self, task: TaskAssignment) -> TaskResult:
        """Phase 3: URL collection via katana/gau."""
        if not self._artifacts_dir:
            return TaskResult(task_id=task.task_id, status=TaskStatus.FAILED, error="No artifacts_dir", agent_id=self.agent_id)

        input_file = self._artifacts_dir / "live.txt"
        if not input_file.exists():
            return TaskResult(task_id=task.task_id, status=TaskStatus.FAILED, error="No live hosts file", agent_id=self.agent_id)

        hosts = [line.strip() for line in input_file.read_text().splitlines() if line.strip()]
        in_scope_hosts = validate_targets(self._allowlist, hosts)

        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("\n".join(in_scope_hosts))
            filtered_input = Path(f.name)

        try:
            urls_file = self._artifacts_dir / "urls.txt"
            all_urls = set()

            # Try katana first
            try:
                cmd = [
                    "wsl", "-d", "kali-linux", "katana",
                    "-list", str(filtered_input).replace("\\", "/"),
                    "-silent",
                    "-o", str(urls_file).replace("\\", "/")
                ]
                subprocess.run(cmd, capture_output=True, text=True, timeout=task.timeout)
                if urls_file.exists():
                    for line in urls_file.read_text().splitlines():
                        all_urls.add(line.strip())
            except (subprocess.TimeoutExpired, Exception):
                pass

            # Fallback to gau
            if not all_urls:
                gau_output = self._artifacts_dir / "gau.txt"
                cmd = [
                    "wsl", "-d", "kali-linux", "gau",
                    "-i", str(filtered_input).replace("\\", "/"),
                    "-o", str(gau_output).replace("\\", "/")
                ]
                try:
                    subprocess.run(cmd, capture_output=True, text=True, timeout=task.timeout)
                    if gau_output.exists():
                        for line in gau_output.read_text().splitlines():
                            all_urls.add(line.strip())
                        gau_output.unlink(missing_ok=True)
                except (subprocess.TimeoutExpired, Exception):
                    pass

            # Filter URLs to allowlist hosts
            in_scope_urls = []
            for url in all_urls:
                try:
                    host = url.split("/")[2]
                    if self._allowlist.matches(host):
                        in_scope_urls.append(url)
                except IndexError:
                    pass

            urls_file.write_text("\n".join(sorted(in_scope_urls)), encoding="utf-8")

            self.write_knowledge(f"recon.urls.{task.task_id}", {
                "urls": in_scope_urls,
                "file": str(urls_file)
            }, tags=["recon", "urls", task.task_id])

            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.COMPLETED,
                artifacts=[str(urls_file)],
                metrics={"total_collected": len(all_urls), "in_scope": len(in_scope_urls)},
                provenance={"tool": "katana/gau", "phase": "url_collection"},
                agent_id=self.agent_id
            )
        finally:
            filtered_input.unlink(missing_ok=True)

    def _handle_tech_detect(self, task: TaskAssignment) -> TaskResult:
        """Phase: Technology detection (part of httpx output)."""
        # Tech detection is already done in http_probe via -tech-detect
        # Just read the httpx.json and extract tech info
        json_file = self._artifacts_dir / "httpx.json"
        if not json_file.exists():
            return TaskResult(task_id=task.task_id, status=TaskStatus.FAILED, error="No httpx.json found", agent_id=self.agent_id)

        technologies = {}
        for line in json_file.read_text().splitlines():
            try:
                data = json.loads(line)
                host = data.get("url", "").replace("https://", "").replace("http://", "").split("/")[0]
                tech = data.get("tech", [])
                if host and tech:
                    technologies[host] = tech
            except json.JSONDecodeError:
                pass

        tech_file = self._artifacts_dir / "tech.json"
        tech_file.write_text(json.dumps(technologies, indent=2), encoding="utf-8")

        self.write_knowledge(f"recon.tech.{task.task_id}", {
            "technologies": technologies,
            "file": str(tech_file)
        }, tags=["recon", "tech", task.task_id])

        return TaskResult(
            task_id=task.task_id,
            status=TaskStatus.COMPLETED,
            artifacts=[str(tech_file)],
            metrics={"hosts_with_tech": len(technologies)},
            provenance={"tool": "httpx", "phase": "tech_detect"},
            agent_id=self.agent_id
        )

    def _handle_nuclei_scan(self, task: TaskAssignment) -> TaskResult:
        """Phase 4: Nuclei vulnerability scanning."""
        if not self._artifacts_dir:
            return TaskResult(task_id=task.task_id, status=TaskStatus.FAILED, error="No artifacts_dir", agent_id=self.agent_id)

        input_file = self._artifacts_dir / "live.txt"
        if not input_file.exists():
            return TaskResult(task_id=task.task_id, status=TaskStatus.FAILED, error="No live hosts file", agent_id=self.agent_id)

        hosts = [line.strip() for line in input_file.read_text().splitlines() if line.strip()]
        in_scope_hosts = validate_targets(self._allowlist, hosts)

        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("\n".join(in_scope_hosts))
            filtered_input = Path(f.name)

        try:
            output_file = self._artifacts_dir / "nuclei.json"
            templates_dir = task.inputs.get("templates_dir", "/mnt/e/bugbounty/_templates/")
            severity = task.inputs.get("severity", "critical,high,medium")

            cmd = [
                "wsl", "-d", "kali-linux", "nuclei",
                "-l", str(filtered_input).replace("\\", "/"),
                "-t", templates_dir,
                "-severity", severity,
                "-json",
                "-o", str(output_file).replace("\\", "/")
            ]

            result = subprocess.run(cmd, capture_output=True, text=True, timeout=task.timeout)
            if result.returncode != 0 and not output_file.exists():
                return TaskResult(task_id=task.task_id, status=TaskStatus.FAILED, error=result.stderr, agent_id=self.agent_id)

            findings = []
            if output_file.exists():
                for line in output_file.read_text().splitlines():
                    try:
                        findings.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass

            # Double-check all findings are in scope
            scoped_findings = []
            for finding in findings:
                host = finding.get("host", "")
                if host and self._allowlist.matches(host):
                    scoped_findings.append(finding)

            # Rewrite with only in-scope findings
            output_file.write_text("\n".join(json.dumps(f) for f in scoped_findings), encoding="utf-8")

            self.write_knowledge(f"recon.nuclei.{task.task_id}", {
                "findings": scoped_findings,
                "file": str(output_file)
            }, tags=["recon", "nuclei", task.task_id])

            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.COMPLETED,
                artifacts=[str(output_file)],
                metrics={"total_findings": len(findings), "in_scope": len(scoped_findings)},
                provenance={"tool": "nuclei", "phase": "nuclei_scan", "templates": templates_dir, "severity": severity},
                agent_id=self.agent_id
            )
        finally:
            filtered_input.unlink(missing_ok=True)

    def _handle_custom_checks(self, task: TaskAssignment) -> TaskResult:
        """Phase: Custom WKS-based checks for nuclei findings."""
        # Map nuclei findings to WKS bug classes
        nuclei_file = self._artifacts_dir / "nuclei.json"
        if not nuclei_file.exists():
            return TaskResult(task_id=task.task_id, status=TaskStatus.FAILED, error="No nuclei.json found", agent_id=self.agent_id)

        findings = []
        for line in nuclei_file.read_text().splitlines():
            try:
                findings.append(json.loads(line))
            except json.JSONDecodeError:
                pass

        # Filter to in-scope
        scoped_findings = []
        for f in findings:
            host = f.get("host", "")
            if host and self._allowlist.matches(host):
                scoped_findings.append(f)

        triage_results = []
        for finding in scoped_findings:
            template_id = finding.get("template-id", "")
            name = finding.get("info", {}).get("name", "")
            severity = finding.get("info", {}).get("severity", "unknown")

            # Search WKS for relevant techniques
            try:
                result = subprocess.run(
                    ["python", "-m", "wks.cli", "search", name],
                    cwd=self.wks_root if hasattr(self, 'wks_root') else "C:/Users/Administrator/.hermes/cyber-v3",
                    capture_output=True,
                    text=True,
                    timeout=30
                )
                wks_matches = result.stdout.strip()
            except Exception:
                wks_matches = ""

            triage_results.append({
                "finding": finding,
                "wks_matches": wks_matches,
                "triage_status": "needs_review"
            })

        triage_file = self._artifacts_dir / "triage.json"
        triage_file.write_text(json.dumps(triage_results, indent=2), encoding="utf-8")

        self.write_knowledge(f"recon.triage.{task.task_id}", {
            "results": triage_results,
            "file": str(triage_file)
        }, tags=["recon", "triage", task.task_id])

        return TaskResult(
            task_id=task.task_id,
            status=TaskStatus.COMPLETED,
            artifacts=[str(triage_file)],
            metrics={"findings_triaged": len(triage_results)},
            provenance={"tool": "wks.cli", "phase": "custom_checks"},
            agent_id=self.agent_id
        )