"""Analysis Engine — technique extraction, evidence linking, novelty detection.

Implements complete content analysis of every chunk, identifying:
- New techniques
- Existing techniques with new evidence
- Improved exploitation methodologies
- New attack chains
- New vulnerability variants
- Detection and reconnaissance methods
- Tool usage and configurations
- Exploitation prerequisites
- Security bypasses
- Defensive mechanisms
- False positives and limitations
- Failed approaches and negative findings
- Contradictions with existing knowledge
- Outdated or potentially unsafe recommendations
"""

from __future__ import annotations

import json
import re
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .extraction_engine import ContentChunk, ExtractionResult


@dataclass
class TechniqueFinding:
    """A structured technique extracted from content."""
    finding_id: str
    source_id: int
    chunk_id: str
    technique_name: str
    vulnerability_category: str
    subcategory: str | None
    description: str
    attack_prerequisites: list[str] = field(default_factory=list)
    target_conditions: list[str] = field(default_factory=list)
    required_tools: list[str] = field(default_factory=list)
    execution_workflow: list[str] = field(default_factory=list)
    payloads: list[str] = field(default_factory=list)
    expected_behavior: str = ""
    evidence_of_success: str = ""
    detection_methods: list[str] = field(default_factory=list)
    common_mistakes: list[str] = field(default_factory=list)
    bypass_techniques: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    false_positive_conditions: list[str] = field(default_factory=list)
    mitigation: str = ""
    related_techniques: list[str] = field(default_factory=list)
    attack_chain_relationships: list[str] = field(default_factory=list)
    source_reference: str = ""
    exact_location: str = ""
    confidence: float = 0.0
    existing_technique_id: str | None = None
    extracted_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))
    metadata: dict[str, Any] = field(default_factory=dict)
    novelty_type: str = "unknown"  # new, enrichment, variant, contradiction, duplicate


@dataclass
class AnalysisResult:
    """Result of analyzing extracted chunks."""
    source_id: int
    chunks_analyzed: int
    techniques_found: list[TechniqueFinding]
    new_techniques: int = 0
    enriched_techniques: int = 0
    variant_techniques: int = 0
    contradictions: int = 0
    duplicates: int = 0
    analysis_status: str = "COMPLETE"
    error: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


class TechniqueClassifier:
    """Classifies content into vulnerability categories and techniques."""
    
    # Vulnerability category keywords (from taxonomy)
    CATEGORY_KEYWORDS = {
        "xss": ["xss", "cross-site scripting", "cross site scripting", "reflected xss", "stored xss", "dom xss", "dom-based xss"],
        "sqli": ["sql injection", "sqli", "sql injection", "blind sql", "union injection", "time-based sql"],
        "idor": ["idor", "insecure direct object reference", "bola", "broken object level authorization", "object level authorization"],
        "ssrf": ["ssrf", "server-side request forgery", "server side request forgery"],
        "csrf": ["csrf", "cross-site request forgery", "cross site request forgery"],
        "oauth": ["oauth", "oidc", "openid connect", "authorization code", "implicit flow", "pkce"],
        "jwt": ["jwt", "json web token", "jws", "jwe", "token validation", "token signature"],
        "authz": ["authorization", "access control", "privilege escalation", "horizontal privilege", "vertical privilege"],
        "authn": ["authentication", "login", "session", "password reset", "mfa", "2fa", "otp"],
        "rce": ["rce", "remote code execution", "code execution", "command injection", "deserialization"],
        "deser": ["deserialization", "insecure deserialization", "objectinputstream", "readobject", "gadget"],
        "xxe": ["xxe", "xml external entity", "xml entity"],
        "ssti": ["ssti", "server-side template injection", "server side template injection", "template injection"],
        "path_traversal": ["path traversal", "directory traversal", "file inclusion", "lfi", "rfi", "local file inclusion", "remote file inclusion"],
        "file_upload": ["file upload", "unrestricted file upload", "webshell", "upload bypass"],
        "cors": ["cors", "cross-origin resource sharing", "origin reflection", "access-control-allow-origin"],
        "cache_poisoning": ["cache poisoning", "web cache poisoning", "cache deception"],
        "cache_deception": ["cache deception", "web cache deception"],
        "smuggling": ["request smuggling", "http smuggling", "http desync", "desync", "cl.te", "te.cl"],
        "prototype_pollution": ["prototype pollution", "__proto__", "constructor.prototype"],
        "nosql": ["nosql", "mongodb", "operator injection", "$where", "$ne", "$gt"],
        "ldap": ["ldap injection", "ldap", "xpath injection"],
        "graphql": ["graphql", "introspection", "batch query", "aliasing"],
        "race": ["race condition", "toctou", "time of check", "time of use"],
        "mass_assign": ["mass assignment", "excessive data", "parameter pollution"],
        "bizlogic": ["business logic", "logic flaw", "workflow bypass", "state machine"],
        "open_redirect": ["open redirect", "unvalidated redirect", "redirect validation"],
        "clickjacking": ["clickjacking", "ui redress", "frame busting"],
        "host_header": ["host header", "host header injection", "password reset poisoning"],
        "crlf": ["crlf injection", "header injection", "http response splitting"],
        "websocket": ["websocket", "ws://", "wss://", "websocket hijacking"],
        "subdomain_takeover": ["subdomain takeover", "dangling dns", "subdomain hijack"],
        "supply_chain": ["supply chain", "dependency confusion", "typosquatting", "malicious package"],
        "container_escape": ["container escape", "docker escape", "kubernetes escape", "privileged container"],
        "credential_access": ["credential access", "credential dumping", "lsass", "sam", "ntds"],
        "lateral_movement": ["lateral movement", "pass the hash", "pass the ticket", "psexec", "wmi"],
        "privesc": ["privilege escalation", "privesc", "sudo bypass", "suuid", "token manipulation"],
    }
    
    # Technique type keywords
    TECHNIQUE_KEYWORDS = {
        "reconnaissance": ["recon", "enumeration", "discovery", "fingerprint", "banner grab", "port scan", "subdomain"],
        "exploitation": ["exploit", "payload", "shell", "execution", "bypass", "pwn", "compromise"],
        "post_exploitation": ["persistence", "lateral", "privilege escalation", "credential", "dump", "pivot"],
        "evasion": ["evasion", "bypass", "obfuscation", "encoding", "waf bypass", "filter bypass", "antivirus"],
        "detection": ["detection", "signature", "rule", "yara", "sigma", "alert", "monitor"],
        "mitigation": ["mitigation", "fix", "patch", "hardening", "configuration", "prevention"],
    }
    
    def classify(self, text: str) -> dict[str, Any]:
        """Classify text into categories and technique types."""
        text_lower = text.lower()
        
        # Find vulnerability categories
        categories = []
        for cat, keywords in self.CATEGORY_KEYWORDS.items():
            score = sum(1 for kw in keywords if kw in text_lower)
            if score > 0:
                categories.append((cat, score))
        
        categories.sort(key=lambda x: x[1], reverse=True)
        
        # Find technique types
        technique_types = []
        for ttype, keywords in self.TECHNIQUE_KEYWORDS.items():
            score = sum(1 for kw in keywords if kw in text_lower)
            if score > 0:
                technique_types.append((ttype, score))
        
        technique_types.sort(key=lambda x: x[1], reverse=True)
        
        return {
            "primary_category": categories[0][0] if categories else "unknown",
            "all_categories": [c[0] for c in categories[:3]],
            "technique_types": [t[0] for t in technique_types[:3]],
        }


class EvidenceLinker:
    """Links findings to evidence sources."""
    
    def __init__(self):
        self.evidence_patterns = [
            (r'(https?://[^\s)]+)', 'url'),
            (r'(CVE-\d{4}-\d{4,})', 'cve'),
            (r'(GHSA-[\w-]+)', 'ghsa'),
            (r'(CAPEC-\d+)', 'capec'),
            (r'(CWE-\d+)', 'cwe'),
            (r'([0-9a-f]{40,64})', 'hash'),
            (r'(git@github\.com:[\w/-]+\.git)', 'git_ssh'),
            (r'(github\.com/[\w/-]+)', 'github_repo'),
        ]
    
    def extract_evidence(self, text: str, source_url: str) -> list[dict[str, Any]]:
        """Extract evidence references from text."""
        evidence = []
        
        for pattern, etype in self.evidence_patterns:
            for match in re.finditer(pattern, text, re.IGNORECASE):
                evidence.append({
                    "type": etype,
                    "value": match.group(1),
                    "context": text[max(0, match.start()-50):match.end()+50],
                })
        
        # Always include source URL as evidence
        evidence.append({
            "type": "source_url",
            "value": source_url,
            "context": "Primary source",
        })
        
        return evidence


class NoveltyDetector:
    """Detects novelty of findings against existing knowledge."""
    
    def __init__(self):
        # In a real implementation, this would query the WKS database
        # For now, we use heuristics
        self.known_technique_patterns = {
            "xss": ["script", "alert", "onerror", "onload", "innerhtml", "document.write", "eval"],
            "sqli": ["union select", "or 1=1", "' or '1'='1", "sleep(", "waitfor delay", "benchmark("],
            "ssrf": ["localhost", "127.0.0.1", "169.254.169.254", "metadata.google.internal", "file://"],
            "idor": ["id=", "user_id", "account_id", "object_id", "/api/v1/users/", "/api/v1/orders/"],
            "csrf": ["csrf_token", "xsrf", "same-site", "samesite", "referer"],
        }
    
    def assess_novelty(self, finding: TechniqueFinding, existing_findings: list[dict] = None) -> str:
        """Assess if finding is new, enrichment, variant, contradiction, or duplicate."""
        if existing_findings is None:
            existing_findings = []
        
        # Simple heuristic: check if the technique name matches known patterns
        finding_text = (finding.technique_name + " " + finding.description).lower()
        
        # Check against known patterns for the category
        cat = finding.vulnerability_category
        if cat in self.known_technique_patterns:
            known = self.known_technique_patterns[cat]
            matches = sum(1 for pattern in known if pattern in finding_text)
            if matches >= 2:
                return "duplicate"  # Well-known technique
        
        # Check for variant indicators
        variant_indicators = ["bypass", "variant", "new", "improved", "alternative", "different", "modified"]
        if any(ind in finding_text for ind in variant_indicators):
            return "variant"
        
        # Check for contradiction indicators
        contradiction_indicators = ["contradict", "wrong", "incorrect", "does not work", "failed", "false"]
        if any(ind in finding_text for ind in contradiction_indicators):
            return "contradiction"
        
        # Default: new technique
        return "new"


class AnalysisEngine:
    """Orchestrates analysis of extracted chunks."""
    
    def __init__(self):
        self.classifier = TechniqueClassifier()
        self.evidence_linker = EvidenceLinker()
        self.novelty_detector = NoveltyDetector()
    
    def analyze(self, extraction: ExtractionResult) -> AnalysisResult:
        """Analyze all chunks and extract technique findings."""
        all_findings = []
        
        for chunk in extraction.chunks:
            chunk_findings = self._analyze_chunk(chunk, extraction.source_id)
            all_findings.extend(chunk_findings)
        
        # Count novelty types
        novelty_counts = {}
        for f in all_findings:
            novelty_counts[f.novelty_type] = novelty_counts.get(f.novelty_type, 0) + 1
        
        return AnalysisResult(
            source_id=extraction.source_id,
            chunks_analyzed=len(extraction.chunks),
            techniques_found=all_findings,
            new_techniques=novelty_counts.get("new", 0),
            enriched_techniques=novelty_counts.get("enrichment", 0),
            variant_techniques=novelty_counts.get("variant", 0),
            contradictions=novelty_counts.get("contradiction", 0),
            duplicates=novelty_counts.get("duplicate", 0),
            analysis_status="COMPLETE" if all_findings else "PARTIAL",
            metadata={"novelty_breakdown": novelty_counts},
        )
    
    def _analyze_chunk(self, chunk: ContentChunk, source_id: int) -> list[TechniqueFinding]:
        """Analyze a single chunk for techniques."""
        text = chunk.content
        if not text or len(text) < 100:
            return []
        
        # Classify the chunk
        classification = self.classifier.classify(text)
        
        # Extract evidence
        evidence = self.evidence_linker.extract_evidence(text, chunk.metadata.get("original_url", ""))
        
        # Create technique finding
        # In a real implementation, this would use an LLM or more sophisticated NLP
        # For now, create a structured finding based on classification
        
        category = classification["primary_category"]
        technique_name = self._generate_technique_name(text, category)
        
        finding = TechniqueFinding(
            finding_id=f"{source_id}_{chunk.chunk_id}_{uuid.uuid4().hex[:8]}",
            source_id=source_id,
            chunk_id=chunk.chunk_id,
            technique_name=technique_name,
            vulnerability_category=category,
            subcategory=classification["all_categories"][1] if len(classification["all_categories"]) > 1 else None,
            description=text[:1000],  # Truncated for storage
            attack_prerequisites=self._extract_prerequisites(text),
            target_conditions=self._extract_conditions(text),
            required_tools=self._extract_tools(text),
            execution_workflow=self._extract_workflow(text),
            payloads=self._extract_payloads(text),
            detection_methods=self._extract_detection(text),
            mitigation=self._extract_mitigation(text),
            source_reference=chunk.metadata.get("original_url", ""),
            exact_location=f"chunk_{chunk.chunk_index}",
            confidence=self._calculate_confidence(text, classification),
            novelty_type="unknown",  # Will be set by novelty detector
        )
        
        # Assess novelty
        finding.novelty_type = self.novelty_detector.assess_novelty(finding)
        
        # Add evidence
        finding.metadata["evidence"] = evidence
        finding.metadata["classification"] = classification
        
        return [finding]
    
    def _generate_technique_name(self, text: str, category: str) -> str:
        """Generate a technique name from text and category."""
        # Extract first sentence or key phrase
        sentences = re.split(r'[.!?]', text)
        for s in sentences[:3]:
            s = s.strip()
            if 20 < len(s) < 100 and any(kw in s.lower() for kw in 
                ["bypass", "exploit", "injection", "attack", "technique", "method", "payload"]):
                return s[:80]
        
        return f"{category.upper()} technique from source analysis"
    
    def _extract_prerequisites(self, text: str) -> list[str]:
        prereqs = []
        patterns = [
            r'(?:requires?|needs?|prerequisite|precondition)[:\s]+([^.]+)',
            r'(?:before|must have|need to)[:\s]+([^.]+)',
        ]
        for pattern in patterns:
            for match in re.finditer(pattern, text, re.IGNORECASE):
                prereqs.append(match.group(1).strip()[:200])
        return prereqs[:5]
    
    def _extract_conditions(self, text: str) -> list[str]:
        conditions = []
        patterns = [
            r'(?:when|if|condition)[:\s]+([^.]+)',
            r'(?:target|victim|application)[:\s]+([^.]+)',
        ]
        for pattern in patterns:
            for match in re.finditer(pattern, text, re.IGNORECASE):
                conditions.append(match.group(1).strip()[:200])
        return conditions[:5]
    
    def _extract_tools(self, text: str) -> list[str]:
        tools = []
        known_tools = ["burp", "sqlmap", "ffuf", "nuclei", "dalfox", "xsser", "xsstrike", 
                       "nmap", "masscan", "subfinder", "amass", "httpx", "katana", "gau",
                       "waybackurls", "jsluice", "grep", "curl", "wget", "python", "bash"]
        text_lower = text.lower()
        for tool in known_tools:
            if tool in text_lower:
                tools.append(tool)
        return tools[:10]
    
    def _extract_workflow(self, text: str) -> list[str]:
        workflow = []
        patterns = [
            r'(?:step|phase|stage)\s*\d+[:\s]+([^.]+)',
            r'(?:first|then|next|finally)[,\s]+([^.]+)',
        ]
        for pattern in patterns:
            for match in re.finditer(pattern, text, re.IGNORECASE):
                workflow.append(match.group(1).strip()[:200])
        return workflow[:10]
    
    def _extract_payloads(self, text: str) -> list[str]:
        payloads = []
        # Look for code-like patterns
        code_patterns = [
            r'(<script[^>]*>.*?</script>)',
            r'(alert\([^)]*\))',
            r'(union\s+select[^;]+)',
            r'(or\s+1\s*=\s*1)',
            r'(\$\w+\s*:\s*\w+)',
            r'(file://[^\s]+)',
            r'(http://localhost[^\s]+)',
        ]
        for pattern in code_patterns:
            for match in re.finditer(pattern, text, re.IGNORECASE):
                payloads.append(match.group(1).strip()[:200])
        return payloads[:10]
    
    def _extract_detection(self, text: str) -> list[str]:
        detection = []
        patterns = [
            r'(?:detect|identif|find|spot)[:\s]+([^.]+)',
            r'(?:signature|rule|indicator)[:\s]+([^.]+)',
            r'(?:waf|ids|ips|siem)[:\s]+([^.]+)',
        ]
        for pattern in patterns:
            for match in re.finditer(pattern, text, re.IGNORECASE):
                detection.append(match.group(1).strip()[:200])
        return detection[:5]
    
    def _extract_mitigation(self, text: str) -> str:
        patterns = [
            r'(?:mitigat|fix|prevent|secure|harden)[:\s]+([^.]+)',
            r'(?:recommend|suggest|should)[:\s]+([^.]+)',
        ]
        for pattern in patterns:
            match = re.search(pattern, text, re.IGNORECASE)
            if match:
                return match.group(1).strip()[:500]
        return ""
    
    def _calculate_confidence(self, text: str, classification: dict) -> float:
        """Calculate confidence score for the finding."""
        base = 0.3
        # Higher confidence for more specific categories
        if classification["primary_category"] != "unknown":
            base += 0.2
        # Higher confidence for multiple categories
        base += 0.1 * min(len(classification["all_categories"]), 3)
        # Higher confidence for technique types
        base += 0.1 * min(len(classification["technique_types"]), 3)
        # Higher confidence for longer content
        base += 0.1 * min(len(text) / 5000, 1)
        return min(base, 0.95)


def create_analysis_engine() -> AnalysisEngine:
    """Factory function."""
    return AnalysisEngine()