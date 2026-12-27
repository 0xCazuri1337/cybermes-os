"""Scope/Allowlist Enforcement for CyberMes V3.

Hard requirement: Every hunting session MUST have an allowlist and pass validation before starting.
No tool runs against any target without written scope + explicit approval.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .config import ConfigError, assert_inside, load_paths


class ScopeError(ConfigError):
    """Raised when scope validation fails."""
    pass


@dataclass(frozen=True)
class AllowlistEntry:
    """A single allowlist entry (domain, wildcard, or exact host)."""
    pattern: str
    is_wildcard: bool = False
    is_exact: bool = False

    def matches(self, host: str) -> bool:
        host = host.lower().strip()
        pattern = self.pattern.lower().strip()

        if self.is_exact:
            return host == pattern
        if self.is_wildcard:
            # *.example.com matches sub.example.com, example.com
            suffix = pattern.lstrip('*.')
            return host == suffix or host.endswith('.' + suffix)
        # Exact match by default
        return host == pattern


@dataclass(frozen=True)
class Allowlist:
    """Immutable allowlist with validation rules."""
    entries: tuple[AllowlistEntry, ...]
    exclusions: tuple[AllowlistEntry, ...] = field(default_factory=tuple)
    program_name: str = ""
    program_url: str = ""
    approved_by: str = ""
    approved_at: str = ""

    def matches(self, host: str) -> bool:
        """Check if host is in scope (matches allowlist AND not excluded)."""
        # Must match at least one allowlist entry
        allowed = any(entry.matches(host) for entry in self.entries)
        if not allowed:
            return False
        # Must not match any exclusion
        excluded = any(entry.matches(host) for entry in self.exclusions)
        return not excluded

    def filter_hosts(self, hosts: list[str]) -> list[str]:
        """Filter a list of hosts to only in-scope ones."""
        return [h for h in hosts if self.matches(h)]

    def validate_host(self, host: str) -> None:
        """Raise ScopeError if host is not in scope."""
        if not self.matches(host):
            raise ScopeError(
                f"Host '{host}' is NOT in scope for program '{self.program_name}'. "
                f"Allowlist: {[e.pattern for e in self.entries]}, "
                f"Exclusions: {[e.pattern for e in self.exclusions]}"
            )

    @classmethod
    def from_file(cls, path: str | Path) -> "Allowlist":
        """Load allowlist from a text file (one pattern per line, # comments)."""
        path = Path(path)
        if not path.exists():
            raise ScopeError(f"Allowlist file not found: {path}")

        entries = []
        exclusions = []
        program_name = ""
        program_url = ""
        approved_by = ""
        approved_at = ""
        section = "allow"

        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                # Parse metadata comments
                if line.startswith("# program:"):
                    program_name = line.split(":", 1)[1].strip()
                elif line.startswith("# url:"):
                    program_url = line.split(":", 1)[1].strip()
                elif line.startswith("# approved-by:"):
                    approved_by = line.split(":", 1)[1].strip()
                elif line.startswith("# approved-at:"):
                    approved_at = line.split(":", 1)[1].strip()
                elif line.startswith("# exclusions"):
                    section = "exclusions"
                continue

            entry = AllowlistEntry(
                pattern=line,
                is_wildcard=line.startswith("*."),
                is_exact=not line.startswith("*.") and "*" not in line
            )
            if section == "exclusions":
                exclusions.append(entry)
            else:
                entries.append(entry)

        if not entries:
            raise ScopeError("Allowlist must have at least one entry")

        return cls(
            entries=tuple(entries),
            exclusions=tuple(exclusions),
            program_name=program_name,
            program_url=program_url,
            approved_by=approved_by,
            approved_at=approved_at,
        )

    def to_file(self, path: str | Path) -> None:
        """Write allowlist to file with metadata."""
        path = Path(path)
        lines = []
        if self.program_name:
            lines.append(f"# program: {self.program_name}")
        if self.program_url:
            lines.append(f"# url: {self.program_url}")
        if self.approved_by:
            lines.append(f"# approved-by: {self.approved_by}")
        if self.approved_at:
            lines.append(f"# approved-at: {self.approved_at}")
        lines.append("")
        for entry in self.entries:
            lines.append(entry.pattern)
        if self.exclusions:
            lines.append("")
            lines.append("# exclusions")
            for entry in self.exclusions:
                lines.append(entry.pattern)
        path.write_text("\n".join(lines), encoding="utf-8")


# Default allowlist path (V3 root / scope / allowlist.txt)
def default_allowlist_path(paths=None) -> Path:
    if paths is None:
        paths = load_paths()
    return paths.root / "scope" / "allowlist.txt"


def require_allowlist(
    allowlist_path: Optional[str | Path] = None,
    paths=None
) -> Allowlist:
    """
    Load and validate allowlist. Raises ScopeError if missing or invalid.
    EVERY hunting session must call this before running any tools.
    """
    if allowlist_path is None:
        allowlist_path = default_allowlist_path(paths)

    allowlist_path = Path(allowlist_path)
    if not allowlist_path.exists():
        raise ScopeError(
            f"REQUIRED: Allowlist not found at {allowlist_path}\n"
            f"Create it with your program's written scope (one domain per line).\n"
            f"Example:\n"
            f"  # program: Example Bug Bounty\n"
            f"  # url: https://bugcrowd.com/example\n"
            f"  # approved-by: hunter123\n"
            f"  # approved-at: 2026-12-05T10:00:00Z\n"
            f"  example.com\n"
            f"  *.example.com\n"
            f"  # exclusions\n"
            f"  api.example.com/v2/admin"
        )

    return Allowlist.from_file(allowlist_path)


def validate_targets(allowlist: Allowlist, targets: list[str]) -> list[str]:
    """
    Validate a list of targets against the allowlist.
    Returns only in-scope targets.
    Raises ScopeError if NO targets are in scope.
    """
    in_scope = allowlist.filter_hosts(targets)
    if not in_scope:
        raise ScopeError(
            f"None of {len(targets)} targets are in scope for '{allowlist.program_name}'.\n"
            f"Allowlist: {[e.pattern for e in allowlist.entries]}"
        )
    return in_scope


def assert_in_scope(allowlist: Allowlist, host: str) -> None:
    """Hard guard: raise if host is not in scope. Use before EVERY tool call."""
    allowlist.validate_host(host)


# Integration with OMH mission contracts
def allowlist_from_mission(mission: dict) -> Allowlist:
    """Extract allowlist from OMH mission contract scope section."""
    scope = mission.get("scope", {})
    domains = scope.get("domains", [])
    exclusions = scope.get("exclusions", [])
    program_name = mission.get("objective", "Unknown Program")
    program_url = scope.get("program_url", "")

    entries = []
    for d in domains:
        entries.append(AllowlistEntry(
            pattern=d,
            is_wildcard=d.startswith("*."),
            is_exact=not d.startswith("*.") and "*" not in d
        ))

    excl_entries = []
    for e in exclusions:
        excl_entries.append(AllowlistEntry(
            pattern=e,
            is_wildcard=e.startswith("*."),
            is_exact=not e.startswith("*.") and "*" not in e
        ))

    return Allowlist(
        entries=tuple(entries),
        exclusions=tuple(excl_entries),
        program_name=program_name,
        program_url=program_url,
    )


# Convenience: create a starter allowlist template
def create_template(path: str | Path, program_name: str = "", program_url: str = "") -> None:
    """Create a starter allowlist template at path."""
    path = Path(path)
    template = Allowlist(
        entries=(AllowlistEntry(pattern="example.com"), AllowlistEntry(pattern="*.example.com")),
        exclusions=(),
        program_name=program_name,
        program_url=program_url,
    )
    template.to_file(path)
    print(f"Created allowlist template at {path}")
    print("Edit it with your program's actual scope before running any hunting session.")


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "template":
        create_template(
            sys.argv[2] if len(sys.argv) > 2 else "scope/allowlist.txt",
            sys.argv[3] if len(sys.argv) > 3 else "",
            sys.argv[4] if len(sys.argv) > 4 else "",
        )
    else:
        # Test: try to load default allowlist
        try:
            al = require_allowlist()
            print(f"Loaded allowlist for '{al.program_name}': {len(al.entries)} entries")
            print(f"Entries: {[e.pattern for e in al.entries]}")
            if al.exclusions:
                print(f"Exclusions: {[e.pattern for e in al.exclusions]}")
        except ScopeError as e:
            print(f"ScopeError: {e}")
            sys.exit(1)