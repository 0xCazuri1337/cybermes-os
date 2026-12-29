"""Acquisition Engine — source-specific acquisition adapters.

Implements adapters for websites, PDFs, GitHub repositories, and local documents.
Each adapter returns normalized content with metadata for downstream extraction.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import config
from .pipeline import fetch as pipeline_fetch, extract_text as pipeline_extract_text


@dataclass
class AcquisitionResult:
    """Result of acquiring a source."""
    success: bool
    source_id: int
    url: str
    content: str = ""
    content_hash: str | None = None
    content_type: str = ""
    http_status: int | None = None
    file_path: Path | None = None
    repo_path: Path | None = None
    repo_commit: str | None = None
    repo_branch: str | None = None
    file_count: int = 0
    total_pages: int = 0
    error: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    acquired_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))
    
    @property
    def size_bytes(self) -> int:
        return len(self.content.encode("utf-8")) if self.content else 0


class AcquisitionAdapter(ABC):
    """Base class for source acquisition adapters."""
    
    @abstractmethod
    def can_handle(self, url: str, source_type: str) -> bool:
        """Check if this adapter can handle the given source."""
        pass
    
    @abstractmethod
    def acquire(self, source_id: int, url: str, source_type: str, 
                metadata: dict[str, Any] | None = None) -> AcquisitionResult:
        """Acquire the source content."""
        pass


class WebAdapter(AcquisitionAdapter):
    """Acquires content from web URLs using the existing pipeline fetch."""
    
    def can_handle(self, url: str, source_type: str) -> bool:
        parsed = urlparse(url)
        return parsed.scheme in ("http", "https")
    
    def acquire(self, source_id: int, url: str, source_type: str,
                metadata: dict[str, Any] | None = None) -> AcquisitionResult:
        """Fetch web content using the pipeline's fetch with quote verification."""
        try:
            # Use the pipeline's fetch which handles mirrors, JS shells, etc.
            result = pipeline_fetch(url, resolve_moved=True)
            
            if not result.get("ok"):
                return AcquisitionResult(
                    success=False,
                    source_id=source_id,
                    url=url,
                    http_status=result.get("status"),
                    error=f"Fetch failed: {result.get('access_state', 'UNKNOWN')}",
                    content_type=result.get("content_type", ""),
                )
            
            text = result.get("text", "")
            content_hash = result.get("content_hash")
            
            if not text or len(text) < 200:
                return AcquisitionResult(
                    success=False,
                    source_id=source_id,
                    url=url,
                    http_status=result.get("status"),
                    content_hash=content_hash,
                    error=f"Content too small: {len(text)} chars",
                    content_type=result.get("content_type", ""),
                )
            
            return AcquisitionResult(
                success=True,
                source_id=source_id,
                url=url,
                content=text,
                content_hash=content_hash,
                content_type=result.get("content_type", ""),
                http_status=result.get("status"),
                metadata={
                    "mirror": result.get("mirror"),
                    "moved_from": result.get("moved_from"),
                    "access_state": result.get("access_state"),
                    "cited_access_state": result.get("cited_access_state"),
                },
            )
        except Exception as e:
            return AcquisitionResult(
                success=False,
                source_id=source_id,
                url=url,
                error=f"Acquisition error: {type(e).__name__}: {e}",
            )


class PDFAdapter(AcquisitionAdapter):
    """Acquires and extracts text from PDF documents."""
    
    def can_handle(self, url: str, source_type: str) -> bool:
        parsed = urlparse(url)
        if parsed.scheme in ("http", "https"):
            return url.lower().endswith(".pdf") or "application/pdf" in source_type.lower()
        return url.lower().endswith(".pdf")
    
    def acquire(self, source_id: int, url: str, source_type: str,
                metadata: dict[str, Any] | None = None) -> AcquisitionResult:
        """Download and extract PDF content."""
        try:
            parsed = urlparse(url)
            
            if parsed.scheme in ("http", "https"):
                # Download PDF
                req = urllib.request.Request(url, headers={
                    "User-Agent": "WKS-Acquisition/1.0",
                    "Accept": "application/pdf,*/*",
                })
                with urllib.request.urlopen(req, timeout=60) as resp:
                    raw = resp.read()
                    content_type = resp.headers.get_content_type() or "application/pdf"
                    http_status = resp.status
            else:
                # Local file
                path = Path(url)
                raw = path.read_bytes()
                content_type = "application/pdf"
                http_status = 200
            
            # Extract text using pipeline's PDF extraction
            text = pipeline_extract_text(raw, content_type)
            
            if not text or len(text) < 200:
                return AcquisitionResult(
                    success=False,
                    source_id=source_id,
                    url=url,
                    http_status=http_status,
                    error=f"PDF extraction yielded insufficient content: {len(text)} chars",
                    content_type=content_type,
                )
            
            content_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()[:32]
            
            # Count pages roughly
            page_count = max(1, len(text) // 3000)
            
            return AcquisitionResult(
                success=True,
                source_id=source_id,
                url=url,
                content=text,
                content_hash=content_hash,
                content_type=content_type,
                http_status=http_status,
                total_pages=page_count,
                metadata={"extraction_method": "pypdf"},
            )
        except Exception as e:
            return AcquisitionResult(
                success=False,
                source_id=source_id,
                url=url,
                error=f"PDF acquisition error: {type(e).__name__}: {e}",
            )


class GitHubAdapter(AcquisitionAdapter):
    """Clones and acquires GitHub repositories."""
    
    def __init__(self, clone_base: Path | None = None):
        self.clone_base = clone_base or (config.root() / "acquisition" / "repos")
        self.clone_base.mkdir(parents=True, exist_ok=True)
    
    def can_handle(self, url: str, source_type: str) -> bool:
        parsed = urlparse(url)
        return parsed.netloc in ("github.com", "www.github.com") and parsed.scheme in ("http", "https")
    
    def acquire(self, source_id: int, url: str, source_type: str,
                metadata: dict[str, Any] | None = None) -> AcquisitionResult:
        """Clone repository and return file inventory."""
        try:
            # Normalize URL
            repo_url = url.rstrip("/").removesuffix(".git")
            if not repo_url.endswith(".git"):
                repo_url += ".git"
            
            # Extract owner/repo
            parsed = urlparse(repo_url)
            path_parts = parsed.path.strip("/").split("/")
            if len(path_parts) < 2:
                return AcquisitionResult(
                    success=False,
                    source_id=source_id,
                    url=url,
                    error="Invalid GitHub URL format",
                )
            owner, repo = path_parts[0], path_parts[1].removesuffix(".git")
            
            # Clone directory
            clone_dir = self.clone_base / owner / repo
            
            # Clone or update
            if clone_dir.exists():
                # Fetch latest
                subprocess.run(["git", "-C", str(clone_dir), "fetch", "--all"], 
                              capture_output=True, timeout=60, check=False)
                subprocess.run(["git", "-C", str(clone_dir), "reset", "--hard", "origin/HEAD"],
                              capture_output=True, timeout=60, check=False)
            else:
                # Shallow clone for speed
                result = subprocess.run(
                    ["git", "clone", "--depth", "1", repo_url, str(clone_dir)],
                    capture_output=True, timeout=120, check=False
                )
                if result.returncode != 0:
                    return AcquisitionResult(
                        success=False,
                        source_id=source_id,
                        url=url,
                        error=f"Git clone failed: {result.stderr.decode()[:500]}",
                    )
            
            # Get commit hash and branch
            commit_result = subprocess.run(
                ["git", "-C", str(clone_dir), "rev-parse", "HEAD"],
                capture_output=True, text=True, timeout=10
            )
            commit_hash = commit_result.stdout.strip() if commit_result.returncode == 0 else None
            
            branch_result = subprocess.run(
                ["git", "-C", str(clone_dir), "branch", "--show-current"],
                capture_output=True, text=True, timeout=10
            )
            branch = branch_result.stdout.strip() if branch_result.returncode == 0 else None
            
            # Count relevant files
            relevant_extensions = {".py", ".js", ".ts", ".go", ".rs", ".java", ".c", ".cpp", 
                                  ".h", ".hpp", ".cs", ".php", ".rb", ".sh", ".yaml", ".yml",
                                  ".json", ".md", ".txt", ".toml", ".cfg", ".conf", ".ini",
                                  ".dockerfile", ".tf", ".sql", ".xml", ".html", ".css"}
            exclude_dirs = {".git", "__pycache__", "node_modules", "vendor", "dist", "build",
                           "target", "bin", "obj", ".venv", "venv", "env", ".idea", ".vscode"}
            
            file_count = 0
            relevant_files = []
            for ext in relevant_extensions:
                for f in clone_dir.rglob(f"*{ext}"):
                    if not any(ex in f.parts for ex in exclude_dirs):
                        file_count += 1
                        relevant_files.append(str(f.relative_to(clone_dir)))
                        if file_count > 10000:  # Cap for sanity
                            break
            
            # Create summary content for extraction
            summary = f"GitHub Repository: {owner}/{repo}\n"
            summary += f"URL: {url}\n"
            summary += f"Commit: {commit_hash}\n"
            summary += f"Branch: {branch}\n"
            summary += f"Relevant files: {file_count}\n\n"
            summary += "File listing:\n" + "\n".join(relevant_files[:500])
            if len(relevant_files) > 500:
                summary += f"\n... and {len(relevant_files) - 500} more files"
            
            content_hash = hashlib.sha256(summary.encode("utf-8")).hexdigest()[:32]
            
            return AcquisitionResult(
                success=True,
                source_id=source_id,
                url=url,
                content=summary,
                content_hash=content_hash,
                content_type="application/x-git-repo",
                repo_path=clone_dir,
                repo_commit=commit_hash,
                repo_branch=branch,
                file_count=file_count,
                metadata={
                    "owner": owner,
                    "repo": repo,
                    "commit": commit_hash,
                    "branch": branch,
                    "relevant_files": relevant_files[:100],
                },
            )
        except Exception as e:
            return AcquisitionResult(
                success=False,
                source_id=source_id,
                url=url,
                error=f"GitHub acquisition error: {type(e).__name__}: {e}",
            )


class LocalFileAdapter(AcquisitionAdapter):
    """Acquires content from local files."""
    
    def can_handle(self, url: str, source_type: str) -> bool:
        parsed = urlparse(url)
        # Handle Windows paths (drive letter as scheme) and file:// URLs
        return parsed.scheme in ("", "file") or not parsed.scheme or len(parsed.scheme) == 1
    
    def acquire(self, source_id: int, url: str, source_type: str,
                metadata: dict[str, Any] | None = None) -> AcquisitionResult:
        """Read local file content."""
        try:
            # Handle file:// URLs and Windows paths
            parsed = urlparse(url)
            if parsed.scheme == "file":
                path = Path(parsed.path)
            elif len(parsed.scheme) == 1 and parsed.scheme.isalpha():
                # Windows drive letter path (e.g., C:\Users\...)
                path = Path(url)
            else:
                path = Path(url)
            
            if not path.exists():
                return AcquisitionResult(
                    success=False,
                    source_id=source_id,
                    url=url,
                    error=f"File not found: {path}",
                )
            
            # Read based on extension
            suffix = path.suffix.lower()
            
            if suffix == ".pdf":
                raw = path.read_bytes()
                content = pipeline_extract_text(raw, "application/pdf")
                content_type = "application/pdf"
            else:
                content = path.read_text(encoding="utf-8", errors="replace")
                content_type = "text/plain"
            
            if not content or len(content) < 50:
                return AcquisitionResult(
                    success=False,
                    source_id=source_id,
                    url=url,
                    error=f"File content too small: {len(content)} chars",
                    content_type=content_type,
                )
            
            content_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()[:32]
            
            return AcquisitionResult(
                success=True,
                source_id=source_id,
                url=url,
                content=content,
                content_hash=content_hash,
                content_type=content_type,
                file_path=path,
                metadata={"file_size": path.stat().st_size, "extension": suffix},
            )
        except Exception as e:
            return AcquisitionResult(
                success=False,
                source_id=source_id,
                url=url,
                error=f"Local file acquisition error: {type(e).__name__}: {e}",
            )


class AcquisitionEngine:
    """Orchestrates acquisition across all adapters."""
    
    def __init__(self):
        self.adapters: list[AcquisitionAdapter] = [
            GitHubAdapter(),
            PDFAdapter(),
            WebAdapter(),
            LocalFileAdapter(),
        ]
    
    def acquire(self, source_id: int, url: str, source_type: str,
                metadata: dict[str, Any] | None = None) -> AcquisitionResult:
        """Acquire a source using the appropriate adapter."""
        for adapter in self.adapters:
            if adapter.can_handle(url, source_type):
                return adapter.acquire(source_id, url, source_type, metadata)
        
        return AcquisitionResult(
            success=False,
            source_id=source_id,
            url=url,
            error=f"No adapter found for URL: {url} (type: {source_type})",
        )
    
    def acquire_batch(self, sources: list[tuple[int, str, str]]) -> list[AcquisitionResult]:
        """Acquire multiple sources."""
        results = []
        for source_id, url, source_type in sources:
            result = self.acquire(source_id, url, source_type)
            results.append(result)
        return results


def create_acquisition_engine() -> AcquisitionEngine:
    """Factory function."""
    return AcquisitionEngine()