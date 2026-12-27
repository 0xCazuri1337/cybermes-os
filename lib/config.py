"""Configuration and path resolution for the CyberMes V3 runtime.

Owns: V3 root discovery, canonical paths, and the V2/V3 isolation guard.

Rules enforced here (Stage C §2):
  * every runtime path must resolve inside the V3 root;
  * the V2 root is read-only and is never a valid write target;
  * no path may escape its root via ``..`` or an absolute reference.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

#: Fixed V2 (read-only) root. Never written by V3 code.
V2_ROOT = Path(r"C:/Users/Administrator/.hermes/cyber").resolve()

#: Default V3 root; overridable with the CYBERMES_V3_ROOT environment variable.
DEFAULT_V3_ROOT = Path(r"C:/Users/Administrator/.hermes/cyber-v3").resolve()

_ENV_ROOT = "CYBERMES_V3_ROOT"
_ENV_DB = "CYBERMES_V3_DB"


class ConfigError(RuntimeError):
    """Raised when configuration or path isolation rules are violated."""


def _norm(path: Path) -> str:
    return os.path.normcase(os.path.normpath(str(path)))


def resolve_root(root: Optional[os.PathLike | str] = None) -> Path:
    """Resolve the V3 root, refusing anything that is (or contains) V2."""
    candidate = root or os.environ.get(_ENV_ROOT) or DEFAULT_V3_ROOT
    resolved = Path(candidate).expanduser().resolve()

    if _norm(resolved) == _norm(V2_ROOT):
        raise ConfigError(f"refusing V2 root as V3 root: {resolved}")
    if _norm(V2_ROOT).startswith(_norm(resolved) + os.sep):
        raise ConfigError(
            f"V3 root {resolved} contains the V2 root {V2_ROOT}; choose an isolated root"
        )
    return resolved


@dataclass(frozen=True)
class Paths:
    """Canonical V3 paths. Instances are cheap and immutable."""

    root: Path
    db: Path
    lib: Path
    tests: Path
    reports: Path
    knowledge: Path
    skills: Path
    governance: Path
    markdown: Path
    orch: Path

    @property
    def db_dir(self) -> Path:
        return self.db.parent

    def ensure(self) -> "Paths":
        """Create the writable directories (database parent included)."""
        for directory in (
            self.root,
            self.lib,
            self.tests,
            self.reports,
            self.knowledge,
            self.skills,
            self.governance,
            self.markdown,
            self.orch,
            self.db_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)
        return self

    def resolve_inside(self, candidate: str | os.PathLike) -> Path:
        """Resolve ``candidate`` relative to the V3 root, refusing escapes."""
        return assert_inside(self.root, candidate)


def load_paths(
    root: Optional[os.PathLike | str] = None,
    db_path: Optional[os.PathLike | str] = None,
) -> Paths:
    """Build the canonical ``Paths`` for a V3 root."""
    v3 = resolve_root(root)
    if db_path:
        db = Path(db_path).expanduser().resolve()
    else:
        env_db = os.environ.get(_ENV_DB)
        db = Path(env_db).expanduser().resolve() if env_db else v3 / "db" / "v3_wks.db"

    if _norm(db) == _norm(V2_ROOT / "db" / "wks.db"):
        raise ConfigError("refusing the V2 database as a V3 database")

    paths = Paths(
        root=v3,
        db=db,
        lib=v3 / "lib",
        tests=v3 / "tests",
        reports=v3 / "reports",
        knowledge=v3 / "knowledge",
        skills=v3 / "skills",
        governance=v3 / "governance",
        markdown=v3 / "markdown",
        orch=v3 / "orch",
    )
    return paths


def assert_inside(root: os.PathLike | str, candidate: os.PathLike | str) -> Path:
    """Return ``candidate`` resolved under ``root``; raise if it escapes."""
    root_p = Path(root).resolve()
    cand = Path(candidate)
    if not cand.is_absolute():
        cand = root_p / cand
    resolved = cand.expanduser().resolve()
    if _norm(resolved) != _norm(root_p) and not _norm(resolved).startswith(_norm(root_p) + os.sep):
        raise ConfigError(f"path escapes root: {resolved} is not inside {root_p}")
    if _norm(resolved) == _norm(V2_ROOT) or _norm(resolved).startswith(_norm(V2_ROOT) + os.sep):
        raise ConfigError(f"path resolves into the read-only V2 tree: {resolved}")
    return resolved


def assert_not_v2(path: os.PathLike | str) -> Path:
    """Raise if ``path`` is inside the read-only V2 tree."""
    resolved = Path(path).expanduser().resolve()
    if _norm(resolved) == _norm(V2_ROOT) or _norm(resolved).startswith(_norm(V2_ROOT) + os.sep):
        raise ConfigError(f"refusing to write inside V2: {resolved}")
    return resolved


#: Entity types allowed in ``target_registry.target_entity_type`` (DDL CHECK).
TARGET_ENTITY_TYPES = ("item", "source", "finding", "skill", "capability", "markdown")

#: Apply-protocol actor names used across modules.
ACTOR_SYSTEM = "system"
ACTOR_AUTONOMOUS = "autonomous"
ACTOR_HUMAN = "human"
