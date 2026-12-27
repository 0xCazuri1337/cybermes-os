"""Shared helpers: hashing, canonical paths, time, atomic writes, versions."""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Optional, TypeVar

T = TypeVar("T")

#: ``vM.m.p-<sha8>`` — the only legal content version shape (Contracts §5.3).
VERSION_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)-([a-f0-9]{8})$")

SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
SHA8_RE = re.compile(r"^[a-f0-9]{8}$")


class CyberMesError(RuntimeError):
    """Base error for the V3 runtime."""


class PathValidationError(CyberMesError):
    """A canonical relative path was absolute, escaping, or malformed."""


class VersionError(CyberMesError):
    """A content version string was malformed or inconsistent."""


# --------------------------------------------------------------------------
# time
# --------------------------------------------------------------------------


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def utcnow_iso() -> str:
    """ISO-8601 UTC timestamp with second precision and ``+00:00`` suffix."""
    return utcnow().replace(microsecond=0).isoformat()


# --------------------------------------------------------------------------
# hashing
# --------------------------------------------------------------------------


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def sha256_text(text: str) -> str:
    """Hash text as UTF-8. Callers must pass ``str`` (never bytes)."""
    if not isinstance(text, str):
        raise TypeError(f"sha256_text expects str, got {type(text).__name__}")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_file(path: str | os.PathLike, chunk: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            block = handle.read(chunk)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def short_hash(sha256_hex: str, length: int = 8) -> str:
    if not SHA256_RE.match(sha256_hex or ""):
        raise VersionError(f"not a sha256 hex digest: {sha256_hex!r}")
    return sha256_hex[:length]


# --------------------------------------------------------------------------
# canonical paths (R3-01 normalization)
# --------------------------------------------------------------------------


def canonical_rel_path(candidate: str | os.PathLike) -> str:
    """Return the canonical *relative* path form used by the registry.

    ``os.path.normpath`` then ``os.path.normcase``; no leading separator, no
    drive letter, no ``..`` segment. Absolute or escaping inputs are rejected.
    """
    if candidate is None:
        raise PathValidationError("path is required")
    raw = str(candidate).strip().replace("\\", "/")
    if not raw:
        raise PathValidationError("path is empty")
    if re.match(r"^[A-Za-z]:", raw) or raw.startswith("/"):
        raise PathValidationError(f"path must be relative, got {candidate!r}")
    segments = [seg for seg in raw.split("/") if seg not in ("", ".")]
    if any(seg == ".." for seg in segments):
        raise PathValidationError(f"path may not traverse upwards: {candidate!r}")
    normalized = os.path.normpath(os.sep.join(segments)) if segments else ""
    if not normalized or normalized in (".", os.sep):
        raise PathValidationError(f"path normalizes to nothing: {candidate!r}")
    return os.path.normcase(normalized)


def same_path(a: str | os.PathLike, b: str | os.PathLike) -> bool:
    return os.path.normcase(os.path.normpath(str(a))) == os.path.normcase(
        os.path.normpath(str(b))
    )


# --------------------------------------------------------------------------
# canonical serialization (audit payload determinism, R3-07)
# --------------------------------------------------------------------------


def canonical_json(payload: Any) -> str:
    """Deterministic JSON: sorted keys, no ASCII escaping, tight separators."""
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def canonical_json_bytes(payload: Any) -> bytes:
    return canonical_json(payload).encode("utf-8")


def load_json(text: Optional[str], default: Any = None) -> Any:
    if text is None or text == "":
        return default
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return default


# --------------------------------------------------------------------------
# atomic file writes
# --------------------------------------------------------------------------


def atomic_write_text(path: str | os.PathLike, text: str) -> str:
    """Write ``text`` to ``path`` atomically; return the sha256 of the bytes.

    A sibling temp file is written and fsynced, then ``os.replace`` swaps it in,
    so a reader never observes a partial file (R3-03 ``txn-F``).
    """
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    payload = text.encode("utf-8")
    with open(tmp, "wb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, target)
    return sha256_bytes(payload)


def read_text(path: str | os.PathLike) -> str:
    with open(path, "r", encoding="utf-8", newline="") as handle:
        return handle.read()


# --------------------------------------------------------------------------
# content versions (R2-05 / Contracts §5.3)
# --------------------------------------------------------------------------


def make_version(major: int, minor: int, patch: int, content_sha256: str) -> str:
    """``vM.m.p-<sha8>`` where sha8 is the prefix of the stored content hash."""
    for name, value in (("major", major), ("minor", minor), ("patch", patch)):
        if not isinstance(value, int) or value < 0:
            raise VersionError(f"{name} must be a non-negative int, got {value!r}")
    return f"v{major}.{minor}.{patch}-{short_hash(content_sha256)}"


def parse_version(version: str) -> tuple[int, int, int, str]:
    match = VERSION_RE.match(version or "")
    if not match:
        raise VersionError(f"malformed version: {version!r}")
    return int(match.group(1)), int(match.group(2)), int(match.group(3)), match.group(4)


def version_matches_content(version: str, content_sha256: str) -> bool:
    """True when the ``-<sha8>`` suffix is the prefix of the content digest."""
    try:
        _, _, _, suffix = parse_version(version)
    except VersionError:
        return False
    return content_sha256.startswith(suffix)


def bump_version(
    previous: Optional[str],
    content_sha256: str,
    level: str = "patch",
) -> str:
    """Increment a version. ``level`` is major | minor | patch.

    A missing/invalid previous version starts at ``v0.1.0`` for patch/minor and
    ``v1.0.0`` for major — never a fabricated hash (R2-05: version is NULL until
    a real post-snapshot exists).
    """
    if level not in ("major", "minor", "patch"):
        raise VersionError(f"unknown bump level: {level!r}")
    try:
        major, minor, patch, _ = parse_version(previous or "")
    except VersionError:
        base = (1, 0, 0) if level == "major" else (0, 1, 0)
        return make_version(base[0], base[1], base[2], content_sha256)
    if level == "major":
        major, minor, patch = major + 1, 0, 0
    elif level == "minor":
        minor, patch = minor + 1, 0
    else:
        patch += 1
    return make_version(major, minor, patch, content_sha256)


# --------------------------------------------------------------------------
# retry
# --------------------------------------------------------------------------


def retry(
    func: Callable[[], T],
    attempts: int = 3,
    delay: float = 0.05,
    backoff: float = 2.0,
    retry_on: tuple[type[BaseException], ...] = (Exception,),
    predicate: Optional[Callable[[BaseException], bool]] = None,
) -> T:
    """Run ``func`` with bounded exponential retries (max 3 per Contracts §11)."""
    attempts = max(1, min(int(attempts), 3))
    last: Optional[BaseException] = None
    pause = delay
    for attempt in range(1, attempts + 1):
        try:
            return func()
        except retry_on as exc:  # noqa: PERF203 - retry loop is intentional
            if predicate is not None and not predicate(exc):
                raise
            last = exc
            if attempt == attempts:
                break
            time.sleep(pause)
            pause *= backoff
    assert last is not None
    raise last


def chunked(iterable: Iterable[T], size: int) -> Iterable[list[T]]:
    batch: list[T] = []
    for value in iterable:
        batch.append(value)
        if len(batch) >= size:
            yield batch
            batch = []
    if batch:
        yield batch
