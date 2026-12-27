"""Safe YAML loading/dumping plus the frontmatter descriptor contract.

Frontmatter carries *descriptors only* (Contracts §3.2). Keys that duplicate
SQLite-owned fields (status, version, confidence, quality, approval_status) are
ignored — SQLite wins — and reported as warnings rather than raised as errors.
"""

from __future__ import annotations

import re
from typing import Any

try:  # pragma: no cover - exercised by whichever branch is installed
    import yaml as _pyyaml  # type: ignore
except Exception:  # pragma: no cover
    _pyyaml = None

#: Descriptor keys the frontmatter may carry.
ALLOWED_KEYS = ("title", "tags", "canonical_source", "class_id", "notes")

#: Keys whose truth lives in SQLite; silently ignored when present.
FORBIDDEN_KEYS = ("status", "version", "confidence", "quality", "approval_status")

_SCALAR_RE = re.compile(r"^([A-Za-z0-9_.\-]+)\s*:\s*(.*)$")


class YamlError(ValueError):
    """YAML could not be loaded or dumped safely."""


def load_safe(text: str) -> Any:
    """Parse YAML without constructing arbitrary objects."""
    if text is None:
        return None
    if _pyyaml is not None:
        try:
            return _pyyaml.safe_load(text)
        except Exception as exc:  # noqa: BLE001 - normalize to YamlError
            raise YamlError(f"invalid YAML: {exc}") from exc
    return _fallback_load(text)


def dump_safe(data: Any) -> str:
    """Serialize to YAML with no custom tags."""
    if _pyyaml is not None:
        try:
            return _pyyaml.safe_dump(data, sort_keys=False, allow_unicode=True)
        except Exception as exc:  # noqa: BLE001
            raise YamlError(f"cannot serialize YAML: {exc}") from exc
    return _fallback_dump(data)


# --------------------------------------------------------------------------
# frontmatter contract
# --------------------------------------------------------------------------


def validate_frontmatter(data: dict) -> tuple[dict, list[str]]:
    """Return ``(clean_descriptors, warnings)``.

    Forbidden keys are dropped with a warning (SQLite is authoritative).
    Unknown keys are dropped with a warning (frontmatter is a closed contract).
    Type mismatches are dropped with a warning.
    """
    if not isinstance(data, dict):
        raise YamlError("frontmatter must be a mapping")

    clean: dict = {}
    warnings: list[str] = []

    for key, value in data.items():
        name = str(key)
        if name in FORBIDDEN_KEYS:
            warnings.append(f"frontmatter key {name!r} duplicates SQLite state; ignored")
            continue
        if name not in ALLOWED_KEYS:
            warnings.append(f"frontmatter key {name!r} is not a known descriptor; ignored")
            continue
        if name == "tags":
            if isinstance(value, (list, tuple)):
                clean["tags"] = [str(item) for item in value]
            elif isinstance(value, str):
                clean["tags"] = [part.strip() for part in value.split(",") if part.strip()]
            elif value is None:
                clean["tags"] = []
            else:
                warnings.append("frontmatter 'tags' must be a list of strings; ignored")
            continue
        if name in ("title", "canonical_source", "class_id", "notes"):
            if value is None or isinstance(value, str):
                clean[name] = "" if value is None else value
            else:
                warnings.append(f"frontmatter {name!r} must be a string; ignored")
            continue
    return clean, warnings


def build_frontmatter(
    title: str,
    tags: list[str] | None = None,
    canonical_source: str | None = None,
    class_id: str | None = None,
    notes: str | None = None,
) -> str:
    """Render a frontmatter block (descriptors only, no SQLite state)."""
    payload: dict = {"title": title}
    if tags:
        payload["tags"] = list(tags)
    if canonical_source:
        payload["canonical_source"] = canonical_source
    if class_id:
        payload["class_id"] = class_id
    if notes:
        payload["notes"] = notes
    return "---\n" + dump_safe(payload) + "---\n"


# --------------------------------------------------------------------------
# minimal fallback parser (used only when PyYAML is unavailable)
# --------------------------------------------------------------------------


def _unquote(value: str) -> Any:
    value = value.strip()
    if value == "" or value in ("~", "null", "NULL", "None"):
        return None
    if value.lower() in ("true", "yes", "on"):
        return True
    if value.lower() in ("false", "no", "off"):
        return False
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [_unquote(part) for part in inner.split(",")]
    if re.fullmatch(r"-?\d+", value):
        return int(value)
    if re.fullmatch(r"-?\d+\.\d+", value):
        return float(value)
    return value


def _fallback_load(text: str) -> Any:
    result: dict = {}
    current_list_key: str | None = None
    for raw_line in text.split("\n"):
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        if raw_line.startswith((" ", "\t")) and current_list_key:
            item = raw_line.strip()
            if item.startswith("- "):
                result[current_list_key].append(_unquote(item[2:]))
            continue
        match = _SCALAR_RE.match(raw_line.strip())
        if not match:
            raise YamlError(f"unsupported YAML line: {raw_line!r}")
        key, raw_value = match.group(1), match.group(2)
        if raw_value.strip() == "":
            result[key] = []
            current_list_key = key
        else:
            result[key] = _unquote(raw_value)
            current_list_key = None
    return result


def _fallback_dump(data: Any) -> str:
    if not isinstance(data, dict):
        raise YamlError("only mappings are supported by the fallback dumper")
    lines: list[str] = []
    for key, value in data.items():
        if isinstance(value, (list, tuple)):
            lines.append(f"{key}:")
            for item in value:
                lines.append(f"  - {item}")
        else:
            lines.append(f"{key}: {value}")
    return "\n".join(lines) + "\n"


def backend() -> str:
    """Which YAML implementation is active (``pyyaml`` or ``fallback``)."""
    return "pyyaml" if _pyyaml is not None else "fallback"
