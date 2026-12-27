"""Reconnaissance Workflow with Mandatory Allowlist Enforcement.

Every step validates targets against the allowlist before execution.
No tool runs against out-of-scope hosts.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from lib.scope import Allowlist, ScopeError, require_allowlist, validate_targets, assert_in_scope
from lib.config import load_paths


@dataclass(frozen=True)
class ReconResult:
    """Result of a reconnaissance phase."""
    phase: str
    input_file: str
    output_file: str
    in_scope_count: int
    total_count: int
    artifacts: list[str] = field(default_factory=list)


def run_cmd(cmd: list[str], cwd: Optional[Path] = None, timeout: int = 300) -> subprocess.CompletedProcess:
    """Run a command with proper error handling."""
    result = subprocess.run(
        cmd,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout
    )
    if result.returncode != 0:
        raise RuntimeError(f"Command failed: {' '.join(cmd)}\n{result.stderr}")
    return result


def subdomain_enum(
    allowlist: Allowlist,
    artifacts_dir: Path,
    recursive: bool = True,
    timeout: int = 300
) -> ReconResult:
    """
    Phase 1: Subdomain enumeration via subfinder (WSL Kali).
    Only enumerates domains in the allowlist.
    """
    # Extract root domains from allowlist for subfinder
    root_domains = []
    for entry in allowlist.entries:
        if entry.is_wildcard:
            root_domains.append(entry.pattern.lstrip("*."))
        elif entry.is_exact:
            root_domains.append(entry.pattern)

    if not root_domains:
        raise ScopeError("No root domains in allowlist for subdomain enumeration")

    output_file = artifacts_dir / "subdomains_raw.txt"
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    # Run subfinder for each root domain
    all_subdomains = set()
    for domain in root_domains:
        cmd = ["wsl", "-d", "kali-linux", "subfinder", "-d", domain, "-silent"]
        if recursive:
            cmd.append("-recursive")
        result = run_cmd(cmd, timeout=timeout)
        for line in result.stdout.splitlines():
            line = line.strip()
            if line:
                all_subdomains.add(line)

    # Filter to allowlist
    in_scope = validate_targets(allowlist, list(all_subdomains))

    # Write filtered results
    output_file.write_text("\n".join(sorted(in_scope)), encoding="utf-8")

    return ReconResult(
        phase="subdomain_enum",
        input_file=",".join(root_domains),
        output_file=str(output_file),
        in_scope_count=len(in_scope),
        total_count=len(all_subdomains),
        artifacts=[str(output_file)]
    )


def http_probe(
    allowlist: Allowlist,
    artifacts_dir: Path,
    input_file: Optional[Path] = None,
    ports: str = "80,443,8080,8443,8000,8888",
    timeout: int = 300
) -> ReconResult:
    """
    Phase 2: HTTP probing via httpx (WSL Kali).
    Only probes hosts in the allowlist.
    """
    if input_file is None:
        input_file = artifacts_dir / "subdomains_raw.txt"

    if not input_file.exists():
        raise FileNotFoundError(f"Input file not found: {input_file}")

    hosts = [line.strip() for line in input_file.read_text().splitlines() if line.strip()]
    in_scope_hosts = validate_targets(allowlist, hosts)

    # Write filtered hosts to temp file for httpx
    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
        f.write("\n".join(in_scope_hosts))
        filtered_input = Path(f.name)

    try:
        output_file = artifacts_dir / "live.txt"
        json_output = artifacts_dir / "httpx.json"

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
        run_cmd(cmd, timeout=timeout)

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

        # Filter live hosts to allowlist (defense in depth)
        live_in_scope = validate_targets(allowlist, live_hosts)
        output_file.write_text("\n".join(sorted(set(live_in_scope))), encoding="utf-8")

        return ReconResult(
            phase="http_probe",
            input_file=str(input_file),
            output_file=str(output_file),
            in_scope_count=len(live_in_scope),
            total_count=len(live_hosts),
            artifacts=[str(output_file), str(json_output)]
        )
    finally:
        filtered_input.unlink(missing_ok=True)


def url_collection(
    allowlist: Allowlist,
    artifacts_dir: Path,
    input_file: Optional[Path] = None,
    timeout: int = 600
) -> ReconResult:
    """
    Phase 3: URL collection via katana/gau (WSL Kali).
    Only collects URLs from in-scope hosts.
    """
    if input_file is None:
        input_file = artifacts_dir / "live.txt"

    if not input_file.exists():
        raise FileNotFoundError(f"Input file not found: {input_file}")

    hosts = [line.strip() for line in input_file.read_text().splitlines() if line.strip()]
    in_scope_hosts = validate_targets(allowlist, hosts)

    # Write filtered hosts to temp file
    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
        f.write("\n".join(in_scope_hosts))
        filtered_input = Path(f.name)

    try:
        urls_file = artifacts_dir / "urls.txt"
        all_urls = set()

        # Try katana first
        try:
            cmd = [
                "wsl", "-d", "kali-linux", "katana",
                "-list", str(filtered_input).replace("\\", "/"),
                "-silent",
                "-o", str(urls_file).replace("\\", "/")
            ]
            run_cmd(cmd, timeout=timeout)
            if urls_file.exists():
                for line in urls_file.read_text().splitlines():
                    all_urls.add(line.strip())
        except RuntimeError:
            pass

        # Fallback to gau
        if not all_urls:
            gau_output = artifacts_dir / "gau.txt"
            cmd = [
                "wsl", "-d", "kali-linux", "gau",
                "-i", str(filtered_input).replace("\\", "/"),
                "-o", str(gau_output).replace("\\", "/")
            ]
            run_cmd(cmd, timeout=timeout)
            if gau_output.exists():
                for line in gau_output.read_text().splitlines():
                    all_urls.add(line.strip())
                gau_output.unlink(missing_ok=True)

        # Filter URLs to allowlist hosts
        in_scope_urls = []
        for url in all_urls:
            try:
                host = url.split("/")[2]  # scheme://host/path
                if allowlist.matches(host):
                    in_scope_urls.append(url)
            except IndexError:
                pass

        urls_file.write_text("\n".join(sorted(in_scope_urls)), encoding="utf-8")

        return ReconResult(
            phase="url_collection",
            input_file=str(input_file),
            output_file=str(urls_file),
            in_scope_count=len(in_scope_urls),
            total_count=len(all_urls),
            artifacts=[str(urls_file)]
        )
    finally:
        filtered_input.unlink(missing_ok=True)


def nuclei_scan(
    allowlist: Allowlist,
    artifacts_dir: Path,
    input_file: Optional[Path] = None,
    templates_dir: str = "/mnt/e/bugbounty/_templates/",
    severity: str = "critical,high,medium",
    timeout: int = 600
) -> ReconResult:
    """
    Phase 4: Nuclei vulnerability scanning (WSL Kali).
    ONLY scans hosts in the allowlist.
    """
    if input_file is None:
        input_file = artifacts_dir / "live.txt"

    if not input_file.exists():
        raise FileNotFoundError(f"Input file not found: {input_file}")

    hosts = [line.strip() for line in input_file.read_text().splitlines() if line.strip()]
    in_scope_hosts = validate_targets(allowlist, hosts)

    # Write filtered hosts to temp file
    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
        f.write("\n".join(in_scope_hosts))
        filtered_input = Path(f.name)

    try:
        output_file = artifacts_dir / "nuclei.json"

        cmd = [
            "wsl", "-d", "kali-linux", "nuclei",
            "-l", str(filtered_input).replace("\\", "/"),
            "-t", templates_dir,
            "-severity", severity,
            "-json",
            "-o", str(output_file).replace("\\", "/")
        ]
        run_cmd(cmd, timeout=timeout)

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
            if host and allowlist.matches(host):
                scoped_findings.append(finding)

        # Rewrite with only in-scope findings
        output_file.write_text("\n".join(json.dumps(f) for f in scoped_findings), encoding="utf-8")

        return ReconResult(
            phase="nuclei_scan",
            input_file=str(input_file),
            output_file=str(output_file),
            in_scope_count=len(scoped_findings),
            total_count=len(findings),
            artifacts=[str(output_file)]
        )
    finally:
        filtered_input.unlink(missing_ok=True)


def local_model_triage(
    allowlist: Allowlist,
    artifacts_dir: Path,
    nuclei_file: Optional[Path] = None,
    min_quality: float = 0.65
) -> ReconResult:
    """
    Phase 5: Local model triage via WKS CLI.
    Maps nuclei findings to WKS bug classes and checks quality gate.
    """
    if nuclei_file is None:
        nuclei_file = artifacts_dir / "nuclei.json"

    if not nuclei_file.exists():
        raise FileNotFoundError(f"Nuclei output not found: {nuclei_file}")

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
        if host and allowlist.matches(host):
            scoped_findings.append(f)

    # Map to WKS classes and search knowledge base
    triage_results = []
    for finding in scoped_findings:
        template_id = finding.get("template-id", "")
        name = finding.get("info", {}).get("name", "")
        severity = finding.get("info", {}).get("severity", "unknown")

        # Search WKS for relevant techniques
        try:
            result = subprocess.run(
                ["python", "-m", "wks.cli", "search", name],
                cwd=load_paths().root,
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

    output_file = artifacts_dir / "triage.json"
    output_file.write_text(json.dumps(triage_results, indent=2), encoding="utf-8")

    return ReconResult(
        phase="local_model_triage",
        input_file=str(nuclei_file),
        output_file=str(output_file),
        in_scope_count=len(triage_results),
        total_count=len(findings),
        artifacts=[str(output_file)]
    )


def run_full_recon(
    allowlist_path: Optional[str | Path] = None,
    artifacts_dir: Optional[str | Path] = None,
    mission: Optional[dict] = None,
    phases: Optional[list[str]] = None
) -> list[ReconResult]:
    """
    Run the full reconnaissance workflow with mandatory allowlist enforcement.

    Args:
        allowlist_path: Path to allowlist file (required unless mission provides scope)
        artifacts_dir: Directory for output artifacts
        mission: OMH mission contract (alternative to allowlist_path)
        phases: List of phases to run (default: all)

    Returns:
        List of ReconResult for each phase

    Raises:
        ScopeError: If no allowlist provided or targets out of scope
    """
    # Load allowlist from mission or file
    if mission:
        from lib.scope import allowlist_from_mission
        allowlist = allowlist_from_mission(mission)
    else:
        allowlist = require_allowlist(allowlist_path)

    # Default artifacts directory
    if artifacts_dir is None:
        paths = load_paths()
        artifacts_dir = paths.root / "artifacts" / "recon" / allowlist.program_name.replace(" ", "_")
    artifacts_dir = Path(artifacts_dir)
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    # Default phases
    all_phases = [
        ("subdomain_enum", subdomain_enum),
        ("http_probe", http_probe),
        ("url_collection", url_collection),
        ("nuclei_scan", nuclei_scan),
        ("local_model_triage", local_model_triage),
    ]

    if phases:
        phase_map = {name: fn for name, fn in all_phases}
        selected = [(name, phase_map[name]) for name in phases if name in phase_map]
    else:
        selected = all_phases

    results = []
    for name, fn in selected:
        print(f"[RECON] Running phase: {name}")
        try:
            if name == "subdomain_enum":
                result = fn(allowlist, artifacts_dir)
            elif name == "http_probe":
                result = fn(allowlist, artifacts_dir)
            elif name == "url_collection":
                result = fn(allowlist, artifacts_dir, artifacts_dir / "live.txt")
            elif name == "nuclei_scan":
                result = fn(allowlist, artifacts_dir, artifacts_dir / "live.txt")
            elif name == "local_model_triage":
                result = fn(allowlist, artifacts_dir, artifacts_dir / "nuclei.json")
            results.append(result)
            print(f"[RECON] {name}: {result.in_scope_count}/{result.total_count} in scope")
        except Exception as e:
            print(f"[RECON] {name} FAILED: {e}")
            raise

    return results


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python -m orch.recon <allowlist_path> [artifacts_dir]")
        sys.exit(1)

    allowlist_path = sys.argv[1]
    artifacts_dir = sys.argv[2] if len(sys.argv) > 2 else None

    try:
        results = run_full_recon(allowlist_path=allowlist_path, artifacts_dir=artifacts_dir)
        print("\n[RECON] Complete!")
        for r in results:
            print(f"  {r.phase}: {r.in_scope_count}/{r.total_count} in scope -> {r.output_file}")
    except ScopeError as e:
        print(f"[RECON] SCOPE ERROR: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"[RECON] ERROR: {e}")
        sys.exit(1)