"""Graph Worker Agent - Neo4j knowledge graph operations for attack path mapping."""

from __future__ import annotations

import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .base import BaseAgent, AgentConfig
from ..blackboard import Blackboard, TaskAssignment, TaskResult, TaskStatus, AgentRole


class GraphWorker(BaseAgent):
    """
    Graph Worker - Manages Neo4j knowledge graph for attack path mapping.

    Handles:
    - Syncing findings from WKS to Neo4j
    - Finding attack paths between hosts
    - Exploit chain visualization
    - Credential/access path tracking
    - MITRE ATT&CK technique mapping
    """

    PHASE_HANDLERS = {
        "graph_sync": "_handle_graph_sync",
        "attack_path_discovery": "_handle_attack_path_discovery",
        "exploit_chain_mapping": "_handle_exploit_chain_mapping",
        "credential_mapping": "_handle_credential_mapping",
        "technique_mapping": "_handle_technique_mapping",
    }

    def __init__(
        self,
        config: AgentConfig,
        blackboard: Blackboard,
        consensus=None
    ):
        super().__init__(config, blackboard, consensus)
        self.wks_root = config.config.get("wks_root", "C:/Users/Administrator/.hermes/cyber-v3")
        self.graph_config = config.config.get("graph_config", {})
        self._graph_client = None

    def _get_graph_client(self):
        """Lazy-load Neo4j client."""
        if self._graph_client is None:
            try:
                from orch.graph import create_neo4j_client
                self._graph_client = create_neo4j_client(
                    uri=self.graph_config.get("uri"),
                    username=self.graph_config.get("username"),
                    password=self.graph_config.get("password"),
                    database=self.graph_config.get("database")
                )
            except Exception as e:
                self.logger.error(f"Failed to create Neo4j client: {e}")
                return None
        return self._graph_client

    def _on_start(self) -> None:
        self.write_knowledge("graph_worker.status", "ready", tags=["graph", "status"])
        self.write_knowledge("graph_worker.capabilities", list(self.PHASE_HANDLERS.keys()), tags=["graph", "capabilities"])

        # Try to connect to Neo4j
        client = self._get_graph_client()
        if client and client.is_connected():
            client.create_schema()
            self.write_knowledge("graph_worker.neo4j_connected", True, tags=["graph", "status"])
            self.logger.info("Connected to Neo4j and schema created")
        else:
            self.write_knowledge("graph_worker.neo4j_connected", False, tags=["graph", "status"])
            self.logger.warning("Neo4j not connected - graph operations will be skipped")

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

    def _handle_graph_sync(self, task: TaskAssignment) -> TaskResult:
        """Sync findings from WKS database to Neo4j."""
        client = self._get_graph_client()
        if not client or not client.is_connected():
            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.FAILED,
                error="Neo4j not connected",
                agent_id=self.agent_id
            )

        # Run sync
        counts = client.sync_from_wks(self.wks_root)

        artifacts_dir = Path(task.inputs.get("artifacts_dir", "."))
        sync_file = artifacts_dir / "graph_sync.json"
        sync_file.write_text(json.dumps({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "counts": counts,
            "wks_root": self.wks_root
        }, indent=2), encoding="utf-8")

        self.write_knowledge(f"graph.sync.{task.task_id}", {
            "counts": counts,
            "file": str(sync_file)
        }, tags=["graph", "sync", task.task_id])

        return TaskResult(
            task_id=task.task_id,
            status=TaskStatus.COMPLETED,
            artifacts=[str(sync_file)],
            metrics=counts,
            provenance={"tool": "neo4j_client", "phase": "graph_sync"},
            agent_id=self.agent_id
        )

    def _handle_attack_path_discovery(self, task: TaskAssignment) -> TaskResult:
        """Discover attack paths from recon findings."""
        client = self._get_graph_client()
        if not client or not client.is_connected():
            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.FAILED,
                error="Neo4j not connected",
                agent_id=self.agent_id
            )

        # Get start host from recon results
        start_host = task.inputs.get("start_host", "")
        if not start_host:
            # Try to get from recon data
            for key, entry in self.blackboard.get_all_knowledge().items():
                if key.startswith("recon.") and entry.tags:
                    for tag in entry.tags:
                        if tag.endswith(".com") or tag.endswith(".net") or tag.endswith(".org"):
                            start_host = tag
                            break
                    if start_host:
                        break

        if not start_host:
            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.FAILED,
                error="No start host specified or found in recon data",
                agent_id=self.agent_id
            )

        max_depth = task.inputs.get("max_depth", 5)
        min_score = task.inputs.get("min_score", 0.0)
        end_host = task.inputs.get("end_host")

        paths = client.find_attack_paths(
            start_host=start_host,
            end_host=end_host,
            max_depth=max_depth,
            min_score=min_score
        )

        artifacts_dir = Path(task.inputs.get("artifacts_dir", "."))
        paths_file = artifacts_dir / "attack_paths.json"

        paths_data = []
        for path in paths:
            paths_data.append({
                "path_id": path.path_id,
                "nodes": path.nodes,
                "edges": path.edges,
                "score": path.score,
                "description": path.description,
                "mitre_techniques": path.mitre_techniques
            })

        paths_file.write_text(json.dumps({
            "start_host": start_host,
            "end_host": end_host,
            "max_depth": max_depth,
            "paths_found": len(paths_data),
            "paths": paths_data
        }, indent=2), encoding="utf-8")

        self.write_knowledge(f"graph.attack_paths.{task.task_id}", {
            "start_host": start_host,
            "paths": paths_data,
            "file": str(paths_file)
        }, tags=["graph", "attack_paths", task.task_id])

        return TaskResult(
            task_id=task.task_id,
            status=TaskStatus.COMPLETED,
            artifacts=[str(paths_file)],
            metrics={"paths_found": len(paths_data), "start_host": start_host},
            provenance={"tool": "neo4j_client", "phase": "attack_path_discovery"},
            agent_id=self.agent_id
        )

    def _handle_exploit_chain_mapping(self, task: TaskAssignment) -> TaskResult:
        """Map exploit chains from verified findings."""
        client = self._get_graph_client()
        if not client or not client.is_connected():
            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.FAILED,
                error="Neo4j not connected",
                agent_id=self.agent_id
            )

        # Read verified findings from exploit worker
        verified_data = None
        for key, entry in self.blackboard.get_all_knowledge().items():
            if key.startswith("exploit.verified.") and entry.tags and "verified" in entry.tags:
                verified_data = entry.value
                break

        if not verified_data:
            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.FAILED,
                error="No verified exploit data found",
                agent_id=self.agent_id
            )

        results = verified_data.get("results", [])
        verified_findings = [r for r in results if r.get("status") == "verified"]

        chains_mapped = 0
        for finding in verified_findings:
            poc_info = finding.get("poc_info", {})
            finding_data = poc_info.get("finding", {})

            host = finding_data.get("host", "")
            template_id = finding_data.get("template-id", "")
            name = finding_data.get("info", {}).get("name", "")

            if host:
                # Create finding node
                from orch.graph import FindingNode
                finding_node = FindingNode(
                    node_id=f"poc_{template_id.replace('/', '_').replace(':', '_')}",
                    finding_key=f"poc_{template_id.replace('/', '_').replace(':', '_')}",
                    class_id="exploit",
                    name=name,
                    severity=finding_data.get("info", {}).get("severity", "medium"),
                    host=host,
                    url=poc_info.get("poc_file", ""),
                    cvss_score=0.0,
                    exploited=True,
                    promoted=False
                )
                client.create_finding_node(finding_node)
                client.create_host_node(host)
                client.link_finding_to_host(finding_node.node_id, host)
                chains_mapped += 1

        artifacts_dir = Path(task.inputs.get("artifacts_dir", "."))
        chains_file = artifacts_dir / "exploit_chains_mapped.json"
        chains_file.write_text(json.dumps({
            "mapped_count": chains_mapped,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }, indent=2), encoding="utf-8")

        self.write_knowledge(f"graph.exploit_chains.{task.task_id}", {
            "mapped": chains_mapped,
            "file": str(chains_file)
        }, tags=["graph", "exploit_chains", task.task_id])

        return TaskResult(
            task_id=task.task_id,
            status=TaskStatus.COMPLETED,
            artifacts=[str(chains_file)],
            metrics={"chains_mapped": chains_mapped},
            provenance={"tool": "neo4j_client", "phase": "exploit_chain_mapping"},
            agent_id=self.agent_id
        )

    def _handle_credential_mapping(self, task: TaskAssignment) -> TaskResult:
        """Map credential/access paths between hosts."""
        client = self._get_graph_client()
        if not client or not client.is_connected():
            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.FAILED,
                error="Neo4j not connected",
                agent_id=self.agent_id
            )

        # This would map credentials found during post-exploitation
        # For now, return placeholder
        credentials = task.inputs.get("credentials", [])

        mapped = 0
        for cred in credentials:
            from_host = cred.get("from_host")
            to_host = cred.get("to_host")
            cred_id = cred.get("cred_id", f"cred_{mapped}")
            access_type = cred.get("access_type", "unknown")

            if from_host and to_host:
                client.create_credential_access(cred_id, from_host, to_host, access_type)
                client.create_host_node(from_host)
                client.create_host_node(to_host)
                mapped += 1

        artifacts_dir = Path(task.inputs.get("artifacts_dir", "."))
        cred_file = artifacts_dir / "credential_map.json"
        cred_file.write_text(json.dumps({
            "mapped": mapped,
            "credentials": credentials,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }, indent=2), encoding="utf-8")

        self.write_knowledge(f"graph.credentials.{task.task_id}", {
            "mapped": mapped,
            "file": str(cred_file)
        }, tags=["graph", "credentials", task.task_id])

        return TaskResult(
            task_id=task.task_id,
            status=TaskStatus.COMPLETED,
            artifacts=[str(cred_file)],
            metrics={"credentials_mapped": mapped},
            provenance={"tool": "neo4j_client", "phase": "credential_mapping"},
            agent_id=self.agent_id
        )

    def _handle_technique_mapping(self, task: TaskAssignment) -> TaskResult:
        """Map findings to MITRE ATT&CK techniques."""
        client = self._get_graph_client()
        if not client or not client.is_connected():
            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.FAILED,
                error="Neo4j not connected",
                agent_id=self.agent_id
            )

        # MITRE ATT&CK techniques mapping (subset for web/appsec)
        techniques = [
            ("T1190", "Exploit Public-Facing Application", "Initial Access"),
            ("T1133", "External Remote Services", "Initial Access"),
            ("T1590.005", "Active Directory Reconnaissance", "Reconnaissance"),
            ("T1590.001", "Active Scanning", "Reconnaissance"),
            ("T1592.002", "Software", "Resource Development"),
            ("T1588.002", "Tool", "Resource Development"),
            ("T1068", "Exploitation for Privilege Escalation", "Privilege Escalation"),
            ("T1505.003", "Web Shell", "Persistence"),
            ("T1021.004", "Pass the Hash", "Lateral Movement"),
            ("T1021.001", "Remote Services", "Lateral Movement"),
            ("T1041", "Exfiltration Over C2 Channel", "Exfiltration"),
            ("T1567", "Exfiltration Over Web Service", "Exfiltration"),
        ]

        mapped = 0
        for tech_id, name, tactic in techniques:
            client.create_technique_node(tech_id, name, tactic)
            mapped += 1

        # Map findings to techniques (simplified)
        for key, entry in self.blackboard.get_all_knowledge().items():
            if key.startswith("exploit.verified.") and entry.tags:
                results = entry.value.get("results", [])
                for r in results:
                    if r.get("status") == "verified":
                        finding = r.get("poc_info", {}).get("finding", {})
                        template_id = finding.get("template-id", "")
                        # Map template to technique
                        tech_id = self._map_template_to_technique(template_id)
                        if tech_id:
                            finding_key = f"poc_{template_id.replace('/', '_').replace(':', '_')}"
                            client.link_finding_to_technique(finding_key, tech_id)

        artifacts_dir = Path(task.inputs.get("artifacts_dir", "."))
        tech_file = artifacts_dir / "technique_mapping.json"
        tech_file.write_text(json.dumps({
            "techniques_created": mapped,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }, indent=2), encoding="utf-8")

        self.write_knowledge(f"graph.techniques.{task.task_id}", {
            "mapped": mapped,
            "file": str(tech_file)
        }, tags=["graph", "techniques", task.task_id])

        return TaskResult(
            task_id=task.task_id,
            status=TaskStatus.COMPLETED,
            artifacts=[str(tech_file)],
            metrics={"techniques_created": mapped},
            provenance={"tool": "neo4j_client", "phase": "technique_mapping"},
            agent_id=self.agent_id
        )

    def _map_template_to_technique(self, template_id: str) -> str:
        """Map nuclei template to MITRE ATT&CK technique."""
        template_lower = template_id.lower()

        if "idor" in template_lower or "insecure-direct-object" in template_lower:
            return "T1190"  # Exploit Public-Facing Application
        elif "sqli" in template_lower or "sql-injection" in template_lower:
            return "T1190"
        elif "xss" in template_lower or "cross-site-scripting" in template_lower:
            return "T1190"
        elif "ssrf" in template_lower or "server-side-request-forgery" in template_lower:
            return "T1190"
        elif "rce" in template_lower or "remote-code-execution" in template_lower or "command-injection" in template_lower:
            return "T1190"
        elif "deserialization" in template_lower:
            return "T1190"
        elif "path-traversal" in template_lower or "directory-traversal" in template_lower:
            return "T1190"
        elif "subdomain-takeover" in template_lower:
            return "T1133"  # External Remote Services
        elif "jwt" in template_lower or "json-web-token" in template_lower:
            return "T1068"  # Exploitation for Privilege Escalation
        elif "oauth" in template_lower or "openid" in template_lower:
            return "T1133"

        return "T1190"  # Default


if __name__ == "__main__":
    # Quick test
    from ..blackboard import Blackboard, AgentConfig, AgentRole
    import tempfile

    config = AgentConfig(
        agent_id="graph-worker-test",
        role=AgentRole.GRAPH_WORKER,
        config={"wks_root": "C:/Users/Administrator/.hermes/cyber-v3"}
    )

    bb = Blackboard(persist_dir=tempfile.gettempdir())
    agent = GraphWorker(config, bb)

    print("GraphWorker initialized")
    print(f"PHASE_HANDLERS: {list(agent.PHASE_HANDLERS.keys())}")