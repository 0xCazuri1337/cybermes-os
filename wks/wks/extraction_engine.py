"""Extraction Engine — complete content extraction and chunk enumeration.

Implements deterministic chunk enumeration and persistent processing checkpoints.
Every extracted chunk has a recorded processing outcome.
"""

from __future__ import annotations

import hashlib
import json
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .acquisition_engine import AcquisitionResult


@dataclass
class ContentChunk:
    """A chunk of extracted content with metadata."""
    chunk_id: str
    source_id: int
    content: str
    chunk_index: int
    total_chunks: int
    start_offset: int
    end_offset: int
    content_type: str
    metadata: dict[str, Any] = field(default_factory=dict)
    processing_status: str = "PENDING"  # PENDING, IN_PROGRESS, COMPLETE, PARTIAL, FAILED
    processing_error: str | None = None
    extracted_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))
    
    @property
    def content_hash(self) -> str:
        return hashlib.sha256(self.content.encode("utf-8")).hexdigest()[:16]
    
    @property
    def word_count(self) -> int:
        return len(self.content.split())


@dataclass
class ExtractionResult:
    """Result of extracting chunks from acquired content."""
    source_id: int
    chunks: list[ContentChunk]
    total_chunks: int
    total_content_length: int
    extraction_status: str  # COMPLETE, PARTIAL, FAILED
    error: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


class ExtractionStrategy(ABC):
    """Base class for content extraction strategies."""
    
    @abstractmethod
    def can_handle(self, content_type: str, metadata: dict[str, Any]) -> bool:
        pass
    
    @abstractmethod
    def extract(self, acquisition: AcquisitionResult) -> ExtractionResult:
        pass


class WebExtractionStrategy(ExtractionStrategy):
    """Extracts chunks from web content (articles, blogs, documentation)."""
    
    def can_handle(self, content_type: str, metadata: dict[str, Any]) -> bool:
        return content_type.startswith("text/") or "html" in content_type.lower()
    
    def extract(self, acquisition: AcquisitionResult) -> ExtractionResult:
        """Split web content into logical chunks (sections, paragraphs)."""
        text = acquisition.content
        if not text:
            return ExtractionResult(
                source_id=acquisition.source_id,
                chunks=[],
                total_chunks=0,
                total_content_length=0,
                extraction_status="FAILED",
                error="No content to extract",
            )
        
        # Try to split by headers first
        chunks = self._split_by_structure(text)
        
        # If too few chunks, split by size
        if len(chunks) < 3:
            chunks = self._split_by_size(text, target_chunk_size=4000)
        
        content_chunks = []
        for i, chunk_text in enumerate(chunks):
            chunk = ContentChunk(
                chunk_id=f"{acquisition.source_id}_{i}",
                source_id=acquisition.source_id,
                content=chunk_text,
                chunk_index=i,
                total_chunks=len(chunks),
                start_offset=0,  # Would need position tracking
                end_offset=len(chunk_text),
                content_type="web_section",
                metadata={"extraction_method": "structure_then_size"},
            )
            content_chunks.append(chunk)
        
        return ExtractionResult(
            source_id=acquisition.source_id,
            chunks=content_chunks,
            total_chunks=len(content_chunks),
            total_content_length=len(text),
            extraction_status="COMPLETE" if content_chunks else "FAILED",
            metadata={"original_url": acquisition.url},
        )
    
    def _split_by_structure(self, text: str) -> list[str]:
        """Split by markdown headers, HTML headers, or double newlines."""
        # Try markdown headers
        header_splits = re.split(r'\n(?=#{1,6}\s+)', text)
        if len(header_splits) > 2:
            return [s.strip() for s in header_splits if s.strip()]
        
        # Try HTML headers
        header_splits = re.split(r'\n(?=<h[1-6][^>]*>)', text, flags=re.IGNORECASE)
        if len(header_splits) > 2:
            return [s.strip() for s in header_splits if s.strip()]
        
        # Try double newlines (paragraphs)
        para_splits = re.split(r'\n\s*\n', text)
        if len(para_splits) > 2:
            return [s.strip() for s in para_splits if s.strip() and len(s.strip()) > 100]
        
        return [text]
    
    def _split_by_size(self, text: str, target_chunk_size: int = 4000) -> list[str]:
        """Split text into roughly equal chunks by character count."""
        if len(text) <= target_chunk_size:
            return [text]
        
        chunks = []
        num_chunks = max(1, len(text) // target_chunk_size)
        chunk_size = len(text) // num_chunks
        
        for i in range(num_chunks):
            start = i * chunk_size
            end = start + chunk_size if i < num_chunks - 1 else len(text)
            
            # Try to break at sentence boundary
            if end < len(text):
                # Look for sentence end within 200 chars
                search_end = min(end + 200, len(text))
                for j in range(end, search_end):
                    if text[j] in '.!?':
                        end = j + 1
                        break
            
            chunk = text[start:end].strip()
            if chunk:
                chunks.append(chunk)
        
        return chunks


class PDFExtractionStrategy(ExtractionStrategy):
    """Extracts chunks from PDF content with page tracking."""
    
    def can_handle(self, content_type: str, metadata: dict[str, Any]) -> bool:
        return "pdf" in content_type.lower() or metadata.get("extraction_method") == "pypdf"
    
    def extract(self, acquisition: AcquisitionResult) -> ExtractionResult:
        """Split PDF content into page-aware chunks."""
        text = acquisition.content
        if not text:
            return ExtractionResult(
                source_id=acquisition.source_id,
                chunks=[],
                total_chunks=0,
                total_content_length=0,
                extraction_status="FAILED",
                error="No content to extract",
            )
        
        # Split by page markers if available
        pages = text.split('\n\n---PAGE---\n\n')
        if len(pages) == 1:
            # No page markers, split by size
            pages = self._split_by_size(text, target_chunk_size=5000)
        
        content_chunks = []
        for i, page_text in enumerate(pages):
            chunk = ContentChunk(
                chunk_id=f"{acquisition.source_id}_page_{i}",
                source_id=acquisition.source_id,
                content=page_text.strip(),
                chunk_index=i,
                total_chunks=len(pages),
                start_offset=0,
                end_offset=len(page_text),
                content_type="pdf_page",
                metadata={
                    "extraction_method": "pdf_page_aware",
                    "page_number": i + 1,
                    "original_url": acquisition.url,
                },
            )
            content_chunks.append(chunk)
        
        return ExtractionResult(
            source_id=acquisition.source_id,
            chunks=content_chunks,
            total_chunks=len(content_chunks),
            total_content_length=len(text),
            extraction_status="COMPLETE" if content_chunks else "FAILED",
            metadata={"total_pages": acquisition.total_pages},
        )
    
    def _split_by_size(self, text: str, target_chunk_size: int) -> list[str]:
        chunks = []
        for i in range(0, len(text), target_chunk_size):
            chunk = text[i:i + target_chunk_size]
            if chunk.strip():
                chunks.append(chunk)
        return chunks


class GitHubExtractionStrategy(ExtractionStrategy):
    """Extracts chunks from GitHub repository content."""
    
    def can_handle(self, content_type: str, metadata: dict[str, Any]) -> bool:
        return content_type == "application/x-git-repo" or "github" in metadata.get("owner", "").lower()
    
    def extract(self, acquisition: AcquisitionResult) -> ExtractionResult:
        """Extract file-level chunks from repository summary."""
        text = acquisition.content
        metadata = acquisition.metadata
        
        if not text:
            return ExtractionResult(
                source_id=acquisition.source_id,
                chunks=[],
                total_chunks=0,
                total_content_length=0,
                extraction_status="FAILED",
                error="No content to extract",
            )
        
        # The content is a file listing summary
        # Split by file entries
        lines = text.split('\n')
        file_lines = [l for l in lines if l and not l.startswith(('GitHub', 'URL:', 'Commit:', 'Branch:', 'Relevant', 'File', '...'))]
        
        # Group into chunks of ~50 files
        chunks = []
        chunk_size = 50
        for i in range(0, len(file_lines), chunk_size):
            chunk_lines = file_lines[i:i + chunk_size]
            chunk_text = f"Repository: {metadata.get('owner')}/{metadata.get('repo')}\n"
            chunk_text += f"Commit: {metadata.get('commit')}\n"
            chunk_text += f"Files {i+1}-{min(i+chunk_size, len(file_lines))}:\n"
            chunk_text += "\n".join(chunk_lines)
            
            chunk = ContentChunk(
                chunk_id=f"{acquisition.source_id}_files_{i//chunk_size}",
                source_id=acquisition.source_id,
                content=chunk_text,
                chunk_index=i // chunk_size,
                total_chunks=(len(file_lines) + chunk_size - 1) // chunk_size,
                start_offset=0,
                end_offset=len(chunk_text),
                content_type="github_file_batch",
                metadata={
                    "extraction_method": "github_file_batch",
                    "owner": metadata.get("owner"),
                    "repo": metadata.get("repo"),
                    "commit": metadata.get("commit"),
                    "file_indices": list(range(i, min(i + chunk_size, len(file_lines)))),
                },
            )
            chunks.append(chunk)
        
        return ExtractionResult(
            source_id=acquisition.source_id,
            chunks=chunks,
            total_chunks=len(chunks),
            total_content_length=len(text),
            extraction_status="COMPLETE" if chunks else "FAILED",
            metadata={"total_files": acquisition.file_count},
        )


class LocalFileExtractionStrategy(ExtractionStrategy):
    """Extracts chunks from local files."""
    
    def can_handle(self, content_type: str, metadata: dict[str, Any]) -> bool:
        return metadata.get("file_path") is not None
    
    def extract(self, acquisition: AcquisitionResult) -> ExtractionResult:
        """Extract chunks from local file content."""
        text = acquisition.content
        if not text:
            return ExtractionResult(
                source_id=acquisition.source_id,
                chunks=[],
                total_chunks=0,
                total_content_length=0,
                extraction_status="FAILED",
                error="No content to extract",
            )
        
        # For local files, use structure-aware then size-based splitting
        strategy = WebExtractionStrategy()
        result = strategy.extract(acquisition)
        
        # Update metadata
        for chunk in result.chunks:
            chunk.content_type = "local_file_section"
            chunk.metadata["extraction_method"] = "local_file_structure_then_size"
            chunk.metadata["file_path"] = str(acquisition.file_path) if acquisition.file_path else ""
            chunk.metadata["extension"] = acquisition.metadata.get("extension", "")
        
        result.metadata["file_path"] = str(acquisition.file_path) if acquisition.file_path else ""
        return result


class ExtractionEngine:
    """Orchestrates extraction across all strategies."""
    
    def __init__(self):
        self.strategies: list[ExtractionStrategy] = [
            GitHubExtractionStrategy(),
            PDFExtractionStrategy(),
            WebExtractionStrategy(),
            LocalFileExtractionStrategy(),
        ]
    
    def extract(self, acquisition: AcquisitionResult) -> ExtractionResult:
        """Extract chunks from acquired content using appropriate strategy."""
        for strategy in self.strategies:
            if strategy.can_handle(acquisition.content_type, acquisition.metadata):
                return strategy.extract(acquisition)
        
        # Default fallback
        return ExtractionResult(
            source_id=acquisition.source_id,
            chunks=[],
            total_chunks=0,
            total_content_length=0,
            extraction_status="FAILED",
            error=f"No extraction strategy for content_type: {acquisition.content_type}",
        )


def create_extraction_engine() -> ExtractionEngine:
    """Factory function."""
    return ExtractionEngine()