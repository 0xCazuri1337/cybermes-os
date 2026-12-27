"""Neo4j Client - Knowledge graph for attack path mapping."""

from __future__ import annotations

import os
import logging
from datetime import datetime, timezone
from typing import Any, Optional, List, Dict
from dataclasses import dataclass, field
from pathlib import Path

# Try to import neo4j driver
try:
    from neo4j import GraphDatabase, Driver, Session, Result
    NEO4J_AVAILABLE = True
except ImportError:
    NEO4J_AVAILABLE = False
    GraphDatabase = None
    Driver = None
    Session = None
    Result = None

logger = logging.getLogger(__name__)


@dataclass
class GraphConfig:
    """Configuration for Neo4j connection."""
    uri: str = "bolt://localhost:7687"
    username: str = "neo4j"
    password: str = "password"
    database: str = "neo4j"
    max_connection_lifetime: int = 3600
    max_connection_pool_size: int = 50
    connection_acquisition_timeout: int = 60


@dataclass
class AttackPath:
    """Represents an attack path in the graph."""
    path_id: str
    nodes: List[Dict[str, Any]]
    edges: List[Dict[str, Any]]
    score: float
    description: str
    mitre_techniques: List[str] = field(default_factory=list)


@dataclass
class FindingNode:
    """Node representing a finding/vulnerability."""
    node_id: str
    finding_key: str
    class_id: str
    name: str
    severity: str
    host: str
    url: str
    cvss_score: float = 0.0
    cve_ids: List[str] = field(default_factory=list)
    exploited: bool = False
    promoted: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)


class Neo4jClient:
    """
    Neo4j client for WKS knowledge graph.

    Provides:
    - Finding/vulnerability nodes with relationships
    - Attack path discovery and scoring
    - MITRE ATT&CK technique mapping
    - Exploit chain visualization
    - Credential/access path tracking
    """

    def __init__(self, config: GraphConfig = None):
        if not NEO4J_AVAILABLE:
            raise RuntimeError("neo4j driver not installed. Install with: pip install neo4j")

        self.config = config or GraphConfig()
        self._driver: Optional[Driver] = None
        self._connected = False

    def connect(self) -> bool:
        """Establish connection to Neo4j."""
        try:
            self._driver = GraphDatabase.driver(
                self.config.uri,
                auth=(self.config.username, self.config.password),
                max_connection_lifetime=self.config.max_connection_lifetime,
                max_connection_pool_size=self.config.max_connection_pool_size,
                connection_acquisition_timeout=self.config.connection_acquisition_timeout
            )
            # Verify connectivity
            with self._driver.session(database=self.config.database) as session:
                session.run("RETURN 1")
            self._connected = True
            logger.info(f"Connected to Neo4j at {self.config.uri}")
            return True
        except Exception as e:
            logger.error(f"Failed to connect to Neo4j: {e}")
            self._connected = False
            return False

    def disconnect(self) -> None:
        """Close Neo4j connection."""
        if self._driver:
            self._driver.close()
            self._driver = None
        self._connected = False

    def is_connected(self) -> bool:
        return self._connected and self._driver is not None

    def _session(self) -> Session:
        """Get a new session."""
        if not self._driver:
            raise RuntimeError("Not connected to Neo4j")
        return self._driver.session(database=self.config.database)

    # --- Schema Management ---

    def create_schema(self) -> None:
        """Create graph schema (constraints, indexes)."""
        statements = [
            # Constraints
            "CREATE CONSTRAINT finding_key_unique IF NOT EXISTS FOR (f:Finding) REQUIRE f.finding_key IS UNIQUE",
            "CREATE CONSTRAINT host_unique IF NOT EXISTS FOR (h:Host) REQUIRE h.host IS UNIQUE",
            "CREATE CONSTRAINT class_unique IF NOT EXISTS FOR (c:Class) REQUIRE c.class_id IS UNIQUE",
            "CREATE CONSTRAINT technique_unique IF NOT EXISTS FOR (t:Technique) REQUIRE t.technique_id IS UNIQUE",
            "CREATE CONSTRAINT cve_unique IF NOT EXISTS FOR (c:CVE) REQUIRE c.cve_id IS UNIQUE",
            "CREATE CONSTRAINT credential_unique IF NOT EXISTS FOR (c:Credential) REQUIRE c.cred_id IS UNIQUE",
            "CREATE CONSTRAINT attack_path_unique IF NOT EXISTS FOR (p:AttackPath) REQUIRE p.path_id IS UNIQUE",

            # Indexes
            "CREATE INDEX finding_severity IF NOT EXISTS FOR (f:Finding) ON (f.severity)",
            "CREATE INDEX finding_class IF NOT EXISTS FOR (f:Finding) ON (f.class_id)",
            "CREATE INDEX finding_host IF NOT EXISTS FOR (f:Finding) ON (f.host)",
            "CREATE INDEX finding_promoted IF NOT EXISTS FOR (f:Finding) ON (f.promoted)",
            "CREATE INDEX host_ip IF NOT EXISTS FOR (h:Host) ON (h.ip)",
            "CREATE INDEX technique_tactic IF NOT EXISTS FOR (t:Technique) ON (t.tactic)",
        ]

        with self._session() as session:
            for stmt in statements:
                try:
                    session.run(stmt)
                except Exception as e:
                    logger.warning(f"Schema statement failed (may already exist): {stmt} - {e}")

    def drop_schema(self) -> None:
        """Drop all constraints and indexes (for testing)."""
        # Get and drop constraints
        with self._session() as session:
            result = session.run("SHOW CONSTRAINTS")
            for record in result:
                try:
                    session.run(f"DROP CONSTRAINT {record['name']} IF EXISTS")
                except Exception:
                    pass

            result = session.run("SHOW INDEXES")
            for record in result:
                try:
                    session.run(f"DROP INDEX {record['name']} IF EXISTS")
                except Exception:
                    pass

    # --- Node Operations ---

    def create_finding_node(self, finding: FindingNode) -> bool:
        """Create or update a finding node."""
        query = """
        MERGE (f:Finding {finding_key: $finding_key})
        SET f.class_id = $class_id,
            f.name = $name,
            f.severity = $severity,
            f.host = $host,
            f.url = $url,
            f.cvss_score = $cvss_score,
            f.cve_ids = $cve_ids,
            f.exploited = $exploited,
            f.promoted = $promoted,
            f.metadata = $metadata,
            f.updated_at = $updated_at
        RETURN f
        """

        params = {
            "finding_key": finding.node_id,
            "class_id": finding.class_id,
            "name": finding.name,
            "severity": finding.severity,
            "host": finding.host,
            "url": finding.url,
            "cvss_score": finding.cvss_score,
            "cve_ids": finding.cve_ids,
            "exploited": finding.exploited,
            "promoted": finding.promoted,
            "metadata": finding.metadata,
            "updated_at": datetime.now(timezone.utc).isoformat()
        }

        try:
            with self._session() as session:
                session.run(query, params)
            return True
        except Exception as e:
            logger.error(f"Failed to create finding node: {e}")
            return False

    def create_host_node(self, host: str, ip: str = "", technologies: List[str] = None, metadata: Dict = None) -> bool:
        """Create or update a host node."""
        query = """
        MERGE (h:Host {host: $host})
        SET h.ip = $ip,
            h.technologies = $technologies,
            h.metadata = $metadata,
            h.updated_at = $updated_at
        RETURN h
        """

        params = {
            "host": host,
            "ip": ip,
            "technologies": technologies or [],
            "metadata": metadata or {},
            "updated_at": datetime.now(timezone.utc).isoformat()
        }

        try:
            with self._session() as session:
                session.run(query, params)
            return True
        except Exception as e:
            logger.error(f"Failed to create host node: {e}")
            return False

    def create_class_node(self, class_id: str, name: str, description: str = "", category: str = "") -> bool:
        """Create or update a bug class node."""
        query = """
        MERGE (c:Class {class_id: $class_id})
        SET c.name = $name,
            c.description = $description,
            c.category = $category,
            c.updated_at = $updated_at
        RETURN c
        """

        params = {
            "class_id": class_id,
            "name": name,
            "description": description,
            "category": category,
            "updated_at": datetime.now(timezone.utc).isoformat()
        }

        try:
            with self._session() as session:
                session.run(query, params)
            return True
        except Exception as e:
            logger.error(f"Failed to create class node: {e}")
            return False

    def create_technique_node(self, technique_id: str, name: str, tactic: str, description: str = "") -> bool:
        """Create or update a MITRE ATT&CK technique node."""
        query = """
        MERGE (t:Technique {technique_id: $technique_id})
        SET t.name = $name,
            t.tactic = $tactic,
            t.description = $description,
            t.updated_at = $updated_at
        RETURN t
        """

        params = {
            "technique_id": technique_id,
            "name": name,
            "tactic": tactic,
            "description": description,
            "updated_at": datetime.now(timezone.utc).isoformat()
        }

        try:
            with self._session() as session:
                session.run(query, params)
            return True
        except Exception as e:
            logger.error(f"Failed to create technique node: {e}")
            return False

    def create_cve_node(self, cve_id: str, description: str = "", cvss: float = 0.0) -> bool:
        """Create or update a CVE node."""
        query = """
        MERGE (c:CVE {cve_id: $cve_id})
        SET c.description = $description,
            c.cvss = $cvss,
            c.updated_at = $updated_at
        RETURN c
        """

        params = {
            "cve_id": cve_id,
            "description": description,
            "cvss": cvss,
            "updated_at": datetime.now(timezone.utc).isoformat()
        }

        try:
            with self._session() as session:
                session.run(query, params)
            return True
        except Exception as e:
            logger.error(f"Failed to create CVE node: {e}")
            return False

    # --- Relationship Operations ---

    def link_finding_to_host(self, finding_key: str, host: str, relationship: str = "FOUND_ON") -> bool:
        """Link a finding to a host."""
        query = f"""
        MATCH (f:Finding {{finding_key: $finding_key}})
        MATCH (h:Host {{host: $host}})
        MERGE (f)-[r:{relationship}]->(h)
        SET r.created_at = $created_at
        RETURN r
        """

        params = {
            "finding_key": finding_key,
            "host": host,
            "created_at": datetime.now(timezone.utc).isoformat()
        }

        try:
            with self._session() as session:
                session.run(query, params)
            return True
        except Exception as e:
            logger.error(f"Failed to link finding to host: {e}")
            return False

    def link_finding_to_class(self, finding_key: str, class_id: str) -> bool:
        """Link a finding to its bug class."""
        query = """
        MATCH (f:Finding {finding_key: $finding_key})
        MATCH (c:Class {class_id: $class_id})
        MERGE (f)-[r:BELONGS_TO]->(c)
        SET r.created_at = $created_at
        RETURN r
        """

        params = {
            "finding_key": finding_key,
            "class_id": class_id,
            "created_at": datetime.now(timezone.utc).isoformat()
        }

        try:
            with self._session() as session:
                session.run(query, params)
            return True
        except Exception as e:
            logger.error(f"Failed to link finding to class: {e}")
            return False

    def link_finding_to_cve(self, finding_key: str, cve_id: str) -> bool:
        """Link a finding to a CVE."""
        query = """
        MATCH (f:Finding {finding_key: $finding_key})
        MATCH (c:CVE {cve_id: $cve_id})
        MERGE (f)-[r:HAS_CVE]->(c)
        SET r.created_at = $created_at
        RETURN r
        """

        params = {
            "finding_key": finding_key,
            "cve_id": cve_id,
            "created_at": datetime.now(timezone.utc).isoformat()
        }

        try:
            with self._session() as session:
                session.run(query, params)
            return True
        except Exception as e:
            logger.error(f"Failed to link finding to CVE: {e}")
            return False

    def link_finding_to_technique(self, finding_key: str, technique_id: str) -> bool:
        """Link a finding to a MITRE technique."""
        query = """
        MATCH (f:Finding {finding_key: $finding_key})
        MATCH (t:Technique {technique_id: $technique_id})
        MERGE (f)-[r:USES_TECHNIQUE]->(t)
        SET r.created_at = $created_at
        RETURN r
        """

        params = {
            "finding_key": finding_key,
            "technique_id": technique_id,
            "created_at": datetime.now(timezone.utc).isoformat()
        }

        try:
            with self._session() as session:
                session.run(query, params)
            return True
        except Exception as e:
            logger.error(f"Failed to link finding to technique: {e}")
            return False

    def create_exploit_chain(self, chain_id: str, steps: List[Dict]) -> bool:
        """Create an exploit chain relationship between findings."""
        query = """
        UNWIND $steps AS step
        MATCH (f1:Finding {finding_key: step.from_finding})
        MATCH (f2:Finding {finding_key: step.to_finding})
        MERGE (f1)-[r:LEADS_TO {chain_id: $chain_id, step: step.step}]->(f2)
        SET r.description = step.description,
            r.created_at = $created_at
        RETURN r
        """

        params = {
            "chain_id": chain_id,
            "steps": steps,
            "created_at": datetime.now(timezone.utc).isoformat()
        }

        try:
            with self._session() as session:
                session.run(query, params)
            return True
        except Exception as e:
            logger.error(f"Failed to create exploit chain: {e}")
            return False

    def create_credential_access(self, cred_id: str, from_host: str, to_host: str, access_type: str) -> bool:
        """Create credential/access relationship between hosts."""
        query = """
        MERGE (c:Credential {cred_id: $cred_id})
        SET c.access_type = $access_type,
            c.created_at = $created_at
        WITH c
        MATCH (h1:Host {host: $from_host})
        MATCH (h2:Host {host: $to_host})
        MERGE (h1)-[r:ACCESSES {cred_id: $cred_id}]->(h2)
        SET r.access_type = $access_type,
            r.created_at = $created_at
        RETURN r
        """

        params = {
            "cred_id": cred_id,
            "from_host": from_host,
            "to_host": to_host,
            "access_type": access_type,
            "created_at": datetime.now(timezone.utc).isoformat()
        }

        try:
            with self._session() as session:
                session.run(query, params)
            return True
        except Exception as e:
            logger.error(f"Failed to create credential access: {e}")
            return False

    # --- Query Operations ---

    def find_attack_paths(
        self,
        start_host: str,
        end_host: str = None,
        max_depth: int = 5,
        min_score: float = 0.0
    ) -> List[AttackPath]:
        """Find attack paths from start host to end host (or any critical host)."""
        if end_host:
            query = """
            MATCH path = (start:Host {host: $start_host})-[:LEADS_TO*1..$max_depth]->(end:Host {host: $end_host})
            WHERE ALL(r IN relationships(path) WHERE r.chain_id IS NOT NULL)
            RETURN path, length(path) as length
            """
        else:
            query = """
            MATCH path = (start:Host {host: $start_host})-[:LEADS_TO*1..$max_depth]->(end:Host)
            WHERE end.critical = true OR end.high_value = true
            RETURN path, length(path) as length
            """

        params = {"start_host": start_host, "max_depth": max_depth}
        if end_host:
            params["end_host"] = end_host

        paths = []
        try:
            with self._session() as session:
                result = session.run(query, params)
                for record in result:
                    path = record["path"]
                    length = record["length"]

                    # Extract nodes and edges
                    nodes = []
                    edges = []
                    for node in path.nodes:
                        nodes.append(dict(node))
                    for rel in path.relationships:
                        edges.append({
                            "type": rel.type,
                            "start": rel.start_node["host"] if "host" in rel.start_node else rel.start_node.get("finding_key", ""),
                            "end": rel.end_node["host"] if "host" in rel.end_node else rel.end_node.get("finding_key", ""),
                            "properties": dict(rel)
                        })

                    # Calculate path score based on severities
                    score = self._calculate_path_score(nodes, edges)

                    if score >= min_score:
                        paths.append(AttackPath(
                            path_id=f"path_{start_host}_{len(paths)}",
                            nodes=nodes,
                            edges=edges,
                            score=score,
                            description=f"Attack path of length {length} from {start_host}",
                            mitre_techniques=self._extract_techniques(nodes)
                        ))
        except Exception as e:
            logger.error(f"Failed to find attack paths: {e}")

        # Sort by score descending
        paths.sort(key=lambda p: p.score, reverse=True)
        return paths

    def _calculate_path_score(self, nodes: List[Dict], edges: List[Dict]) -> float:
        """Calculate attack path score based on node severities and edge types."""
        severity_weights = {
            "critical": 10.0,
            "high": 7.0,
            "medium": 4.0,
            "low": 1.0,
            "info": 0.5
        }
        score = 0.0
        for node in nodes:
            sev = node.get("severity", "info").lower()
            score += severity_weights.get(sev, 0.5)
        return score / max(len(nodes), 1) if nodes else 0.0

    def _extract_techniques(self, nodes: List[Dict]) -> List[str]:
        """Extract MITRE techniques from path nodes."""
        techniques = []
        for node in nodes:
            if "technique_id" in node:
                techniques.append(node["technique_id"])
        return list(set(techniques))

    def get_exploit_chains(self, finding_key: str = None) -> List[Dict]:
        """Get exploit chains, optionally starting from a specific finding."""
        if finding_key:
            query = """
            MATCH (f:Finding {finding_key: $finding_key})-[r:LEADS_TO*]->(target:Finding)
            RETURN f, r, target
            """
            params = {"finding_key": finding_key}
        else:
            query = """
            MATCH (f:Finding)-[r:LEADS_TO]->(target:Finding)
            RETURN f, r, target
            """
            params = {}

        chains = []
        try:
            with self._session() as session:
                result = session.run(query, params)
                for record in result:
                    chains.append({
                        "from": dict(record["f"]),
                        "to": dict(record["target"]),
                        "chain_id": record["r"].get("chain_id"),
                        "step": record["r"].get("step"),
                        "description": record["r"].get("description")
                    })
        except Exception as e:
            logger.error(f"Failed to get exploit chains: {e}")

        return chains

    def get_findings_by_host(self, host: str) -> List[Dict]:
        """Get all findings for a specific host."""
        query = """
        MATCH (f:Finding)-[:FOUND_ON]->(h:Host {host: $host})
        RETURN f
        ORDER BY f.severity DESC, f.cvss_score DESC
        """

        params = {"host": host}
        findings = []

        try:
            with self._session() as session:
                result = session.run(query, params)
                for record in result:
                    findings.append(dict(record["f"]))
        except Exception as e:
            logger.error(f"Failed to get findings by host: {e}")

        return findings

    def get_findings_by_class(self, class_id: str) -> List[Dict]:
        """Get all findings for a specific bug class."""
        query = """
        MATCH (f:Finding)-[:BELONGS_TO]->(c:Class {class_id: $class_id})
        RETURN f
        ORDER BY f.severity DESC, f.cvss_score DESC
        """

        params = {"class_id": class_id}
        findings = []

        try:
            with self._session() as session:
                result = session.run(query, params)
                for record in result:
                    findings.append(dict(record["f"]))
        except Exception as e:
            logger.error(f"Failed to get findings by class: {e}")

        return findings

    def get_critical_hosts(self) -> List[Dict]:
        """Get hosts with critical findings."""
        query = """
        MATCH (h:Host)<-[:FOUND_ON]-(f:Finding)
        WHERE f.severity = 'critical'
        RETURN h, count(f) as critical_count, collect(f.finding_key) as findings
        ORDER BY critical_count DESC
        """

        hosts = []
        try:
            with self._session() as session:
                result = session.run(query)
                for record in result:
                    hosts.append({
                        "host": dict(record["h"]),
                        "critical_count": record["critical_count"],
                        "findings": record["findings"]
                    })
        except Exception as e:
            logger.error(f"Failed to get critical hosts: {e}")

        return hosts

    def get_credential_paths(self, start_host: str = None) -> List[Dict]:
        """Get credential/access paths between hosts."""
        if start_host:
            query = """
            MATCH path = (start:Host {host: $start_host})-[:ACCESSES*1..5]->(target:Host)
            RETURN path
            """
            params = {"start_host": start_host}
        else:
            query = """
            MATCH path = (h1:Host)-[:ACCESSES*1..5]->(h2:Host)
            RETURN path
            """
            params = {}

        paths = []
        try:
            with self._session() as session:
                result = session.run(query, params)
                for record in result:
                    path = record["path"]
                    path_data = {
                        "nodes": [dict(n) for n in path.nodes],
                        "edges": [{"type": r.type, "properties": dict(r)} for r in path.relationships]
                    }
                    paths.append(path_data)
        except Exception as e:
            logger.error(f"Failed to get credential paths: {e}")

        return paths

    # --- Sync from WKS ---

    def sync_from_wks(self, wks_root: str) -> Dict[str, int]:
        """Sync findings from WKS database to Neo4j."""
        import sqlite3
        db_path = Path(wks_root) / "db" / "wks.db"
        if not db_path.exists():
            logger.error(f"WKS database not found: {db_path}")
            return {"synced": 0, "errors": 1}

        counts = {"findings": 0, "hosts": 0, "classes": 0, "chains": 0, "errors": 0}

        try:
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            # Sync classes
            cursor.execute("SELECT class_id, name, description, category FROM class WHERE class_id IS NOT NULL")
            for row in cursor.fetchall():
                if self.create_class_node(row["class_id"], row["name"], row["description"] or "", row["category"] or ""):
                    counts["classes"] += 1
                else:
                    counts["errors"] += 1

            # Sync promoted findings
            cursor.execute("""
                SELECT item_key, class_id, kind, claim, surface, severity_hint, hunting_value,
                       json_extract(evidence, '$.host') as host,
                       json_extract(evidence, '$.poc_file') as poc_file,
                       json_extract(evidence, '$.template_id') as template_id
                FROM item WHERE validation_state = 'promoted'
            """)
            for row in cursor.fetchall():
                finding = FindingNode(
                    node_id=row["item_key"],
                    finding_key=row["item_key"],
                    class_id=row["class_id"],
                    name=row["claim"][:100] if row["claim"] else "Unknown",
                    severity=row["severity_hint"] or "medium",
                    host=row["host"] or "unknown",
                    url=row["poc_file"] or "",
                    cvss_score=0.0,
                    promoted=True
                )
                if self.create_finding_node(finding):
                    counts["findings"] += 1
                    if finding.host:
                        self.create_host_node(finding.host)
                        counts["hosts"] += 1
                        self.link_finding_to_host(finding.node_id, finding.host)
                    self.link_finding_to_class(finding.node_id, finding.class_id)
                else:
                    counts["errors"] += 1

            # Sync exploit chains
            cursor.execute("SELECT chain_id, name, steps_json FROM chain")
            for row in cursor.fetchall():
                try:
                    import json
                    steps = json.loads(row["steps_json"])
                    chain_steps = []
                    for i, step in enumerate(steps):
                        chain_steps.append({
                            "from_finding": step.get("from_finding", ""),
                            "to_finding": step.get("to_finding", ""),
                            "step": i + 1,
                            "description": step.get("description", "")
                        })
                    if chain_steps:
                        if self.create_exploit_chain(row["chain_id"], chain_steps):
                            counts["chains"] += 1
                        else:
                            counts["errors"] += 1
                except Exception as e:
                    logger.error(f"Failed to sync chain {row['chain_id']}: {e}")
                    counts["errors"] += 1

            conn.close()
        except Exception as e:
            logger.error(f"Failed to sync from WKS: {e}")
            counts["errors"] += 1

        logger.info(f"Synced from WKS: {counts}")
        return counts

    def get_stats(self) -> Dict:
        """Get graph statistics."""
        stats = {}
        queries = {
            "findings": "MATCH (f:Finding) RETURN count(f) as count",
            "hosts": "MATCH (h:Host) RETURN count(h) as count",
            "classes": "MATCH (c:Class) RETURN count(c) as count",
            "techniques": "MATCH (t:Technique) RETURN count(t) as count",
            "cves": "MATCH (c:CVE) RETURN count(c) as count",
            "credentials": "MATCH (c:Credential) RETURN count(c) as count",
            "chains": "MATCH ()-[r:LEADS_TO]->() RETURN count(r) as count",
            "access_paths": "MATCH ()-[r:ACCESSES]->() RETURN count(r) as count",
        }

        try:
            with self._session() as session:
                for key, query in queries.items():
                    result = session.run(query)
                    stats[key] = result.single()["count"]
        except Exception as e:
            logger.error(f"Failed to get stats: {e}")

        return stats


# Convenience function
def create_neo4j_client(
    uri: str = None,
    username: str = None,
    password: str = None,
    database: str = None
) -> Neo4jClient:
    """Create and connect a Neo4j client."""
    config = GraphConfig(
        uri=uri or os.environ.get("NEO4J_URI", "bolt://localhost:7687"),
        username=username or os.environ.get("NEO4J_USER", "neo4j"),
        password=password or os.environ.get("NEO4J_PASSWORD", "password"),
        database=database or os.environ.get("NEO4J_DATABASE", "neo4j")
    )
    client = Neo4jClient(config)
    client.connect()
    return client


if __name__ == "__main__":
    import sys

    # Test connection
    client = create_neo4j_client()
    if client.is_connected():
        print("Connected to Neo4j")
        client.create_schema()
        print("Schema created")
        stats = client.get_stats()
        print(f"Stats: {stats}")
        client.disconnect()
    else:
        print("Failed to connect to Neo4j")
        sys.exit(1)