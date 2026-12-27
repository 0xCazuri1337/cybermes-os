"""JSON Schema (2020-12) validation for V3 records.

Policy (R3-06 / Contracts §2.2, §14):
  * ``additionalProperties: false`` at every object level;
  * ``version`` is nullable;
  * schema fields map 1:1 to the DDL — no invented fields;
  * ``format`` (``uri``, ``date-time``) is only enforced when the caller passes
    ``check_formats=True``, mirroring ``jsonschema.FormatChecker``.

The authoritative validator is ``jsonschema`` when installed. A deterministic
subset validator is bundled so the runtime still works standard-library-only;
it implements exactly the keywords the V3 schemas use and refuses any keyword it
does not understand rather than silently ignoring it.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

try:  # pragma: no cover - depends on the interpreter
    import jsonschema as _jsonschema  # type: ignore
    from jsonschema import FormatChecker as _FormatChecker  # type: ignore
except Exception:  # pragma: no cover
    _jsonschema = None
    _FormatChecker = None

SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"


class SchemaValidationError(ValueError):
    """An instance failed validation against its schema."""

    def __init__(self, message: str, errors: Iterable[str] | None = None):
        self.errors = list(errors or [])
        super().__init__(message + (f": {'; '.join(self.errors)}" if self.errors else ""))


# --------------------------------------------------------------------------
# entity schemas (Contracts §2.2) — additionalProperties:false everywhere
# --------------------------------------------------------------------------

_SHA256 = {"type": "string", "pattern": "^[a-f0-9]{64}$"}
_VERSION = {
    "anyOf": [
        {"type": "string", "pattern": r"^v\d+\.\d+\.\d+-[a-f0-9]{8}$"},
        {"type": "null"},
    ]
}

ITEM_SCHEMA: dict = {
    "$schema": SCHEMA_DIALECT,
    "$id": "https://cybermes.os/schemas/knowledge-item-v1.json",
    "type": "object",
    "additionalProperties": False,
    "required": ["id", "item_key", "class_id", "claim", "status", "quality", "sources", "updated_at"],
    "properties": {
        "id": {"type": "integer"},
        "item_key": {"type": "string", "minLength": 1},
        "class_id": {"type": "string", "minLength": 1},
        "claim": {"type": "string", "minLength": 1},
        "status": {"type": "string", "minLength": 1},
        "body": {"type": "string"},
        "version": _VERSION,
        "quality": {"type": "object"},
        "sources": {"type": "array"},
        "updated_at": {"type": "string", "format": "date-time"},
    },
}

SOURCE_SCHEMA: dict = {
    "$schema": SCHEMA_DIALECT,
    "$id": "https://cybermes.os/schemas/source-v1.json",
    "type": "object",
    "additionalProperties": False,
    "required": ["id", "url", "host", "source_type", "authority", "access_state"],
    "properties": {
        "id": {"type": "integer"},
        "url": {"type": "string", "format": "uri"},
        "host": {"type": "string", "minLength": 1},
        "publisher": {"type": ["string", "null"]},
        "source_type": {"type": "string", "minLength": 1},
        "authority": {"type": "integer", "minimum": 1, "maximum": 5},
        "content_hash": {"type": ["string", "null"]},
        "access_state": {"type": "string", "enum": ["ACTIVE", "RATE_LIMITED", "BLOCKED", "PAYWALLED", "BROWSER_REQUIRED", "STALE", "UNVERIFIED"]},
        "access_checked_at": {"type": ["string", "null"], "format": "date-time"},
        "access_detail": {"type": ["string", "null"]},
    },
}

EVIDENCE_SCHEMA: dict = {
    "$schema": SCHEMA_DIALECT,
    "$id": "https://cybermes.os/schemas/evidence-v1.json",
    "type": "object",
    "additionalProperties": False,
    "required": ["id", "kind", "sha256", "provenance", "captured_at"],
    "properties": {
        "id": {"type": "integer"},
        "finding_id": {"type": ["integer", "null"]},
        "kind": {"type": "string", "minLength": 1},
        "sha256": _SHA256,
        "provenance": {"type": "string", "minLength": 1},
        "captured_at": {"type": "string", "format": "date-time"},
        "class_id": {"type": ["string", "null"]},
        "item_id": {"type": ["integer", "null"]},
    },
}

SKILL_SCHEMA: dict = {
    "$schema": SCHEMA_DIALECT,
    "$id": "https://cybermes.os/schemas/skill-v1.json",
    "type": "object",
    "additionalProperties": False,
    "required": ["id", "target_registry_id", "class_id", "status", "content_sha256", "path"],
    "properties": {
        "id": {"type": "integer"},
        "target_registry_id": {"type": "string", "minLength": 1},
        "class_id": {"type": "string", "minLength": 1},
        "status": {"type": "string", "minLength": 1},
        "content_sha256": _SHA256,
        "path": {"type": "string", "minLength": 1},
        "version": _VERSION,
    },
}

CAPABILITY_SCHEMA: dict = {
    "$schema": SCHEMA_DIALECT,
    "$id": "https://cybermes.os/schemas/capability-v1.json",
    "type": "object",
    "additionalProperties": False,
    "required": ["id", "target_registry_id", "class_id", "status", "content_sha256", "path"],
    "properties": {
        "id": {"type": "integer"},
        "target_registry_id": {"type": "string", "minLength": 1},
        "class_id": {"type": "string", "minLength": 1},
        "status": {"type": "string", "minLength": 1},
        "content_sha256": _SHA256,
        "path": {"type": "string", "minLength": 1},
    },
}

MARKDOWN_SCHEMA: dict = {
    "$schema": SCHEMA_DIALECT,
    "$id": "https://cybermes.os/schemas/markdown-v1.json",
    "type": "object",
    "additionalProperties": False,
    "required": ["target_registry_id", "path", "content_sha256", "content"],
    "properties": {
        "target_registry_id": {"type": "string", "minLength": 1},
        "path": {"type": "string", "minLength": 1},
        "content_sha256": _SHA256,
        "content": {"type": "string"},
    },
}

#: JSON shape of ``improvement_proposal.proposed_change``.
PROPOSED_CHANGE_SCHEMA: dict = {
    "$schema": SCHEMA_DIALECT,
    "$id": "https://cybermes.os/schemas/proposed-change-v1.json",
    "type": "object",
    "additionalProperties": False,
    "required": ["entity_type", "operation", "fields"],
    "properties": {
        "entity_type": {"type": "string", "enum": ["item", "source", "finding", "skill", "capability", "markdown"]},
        "operation": {"type": "string", "enum": ["update", "create"]},
        "fields": {"type": "object"},
        "content": {"type": ["string", "null"]},
    },
}

SCHEMAS: dict[str, dict] = {
    "item": ITEM_SCHEMA,
    "source": SOURCE_SCHEMA,
    "evidence": EVIDENCE_SCHEMA,
    "skill": SKILL_SCHEMA,
    "capability": CAPABILITY_SCHEMA,
    "markdown": MARKDOWN_SCHEMA,
    "proposed_change": PROPOSED_CHANGE_SCHEMA,
}

_SUPPORTED = {
    "type", "required", "properties", "additionalProperties", "items", "enum",
    "pattern", "minLength", "maximum", "minimum", "anyOf", "format", "$schema",
    "$id", "$defs", "definitions", "description", "title", "default",
    "const", "maxLength", "uniqueItems", "propertyNames", "allOf", "oneOf",
}

_DATE_TIME = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:?\d{2})?$"
)
_URI = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*:[^\s]+$")

_TYPE_MAP = {
    "object": dict,
    "array": list,
    "string": str,
    "integer": int,
    "number": (int, float),
    "boolean": bool,
    "null": type(None),
}


def validate(instance: Any, schema: dict, check_formats: bool = False) -> None:
    """Validate ``instance``; raise ``SchemaValidationError`` listing every error."""
    if not isinstance(schema, dict):
        raise SchemaValidationError("schema must be a mapping")

    if _jsonschema is not None:
        checker = _FormatChecker() if check_formats else None
        validator_cls = _jsonschema.validators.validator_for(schema)
        validator = validator_cls(schema, format_checker=checker)
        errors = sorted(validator.iter_errors(instance), key=lambda e: list(e.absolute_path))
        if errors:
            raise SchemaValidationError(
                "schema validation failed",
                [
                    f"{'/'.join(str(p) for p in err.absolute_path) or '<root>'}: {err.message}"
                    for err in errors
                ],
            )
        return

    errors = list(_iter_errors(instance, schema, "$", check_formats))
    if errors:
        raise SchemaValidationError("schema validation failed", errors)


def is_valid(instance: Any, schema: dict, check_formats: bool = False) -> bool:
    try:
        validate(instance, schema, check_formats=check_formats)
        return True
    except SchemaValidationError:
        return False


def validate_entity(kind: str, instance: Any, check_formats: bool = False) -> None:
    if kind not in SCHEMAS:
        raise SchemaValidationError(f"unknown entity schema: {kind!r}")
    validate(instance, SCHEMAS[kind], check_formats=check_formats)


# --------------------------------------------------------------------------
# subset validator
# --------------------------------------------------------------------------


def _type_ok(value: Any, expected: str) -> bool:
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    py_type = _TYPE_MAP.get(expected)
    if py_type is None:
        raise SchemaValidationError(f"unsupported schema type: {expected!r}")
    if expected == "object":
        return isinstance(value, dict)
    return isinstance(value, py_type) and not (expected == "string" and isinstance(value, bool))


def _iter_errors(value, schema, path, check_formats):
    if not isinstance(schema, dict):
        yield f"{path}: schema node must be a mapping"
        return

    for keyword in schema:
        if keyword not in _SUPPORTED:
            yield f"{path}: unsupported schema keyword {keyword!r} (refused, not ignored)"
            return

    expected = schema.get("type")
    if expected is not None:
        options = expected if isinstance(expected, list) else [expected]
        if not any(_type_ok(value, opt) for opt in options):
            yield f"{path}: expected type {options}, got {type(value).__name__}"
            return

    if "const" in schema and value != schema["const"]:
        yield f"{path}: expected const {schema['const']!r}"

    if "enum" in schema and value not in schema["enum"]:
        yield f"{path}: {value!r} is not one of {schema['enum']!r}"

    if isinstance(value, str):
        minimum = schema.get("minLength")
        if minimum is not None and len(value) < minimum:
            yield f"{path}: shorter than minLength {minimum}"
        maximum = schema.get("maxLength")
        if maximum is not None and len(value) > maximum:
            yield f"{path}: longer than maxLength {maximum}"
        pattern = schema.get("pattern")
        if pattern is not None and not re.search(pattern, value):
            yield f"{path}: does not match pattern {pattern!r}"
        fmt = schema.get("format")
        if fmt and check_formats:
            if fmt == "date-time" and not _DATE_TIME.match(value):
                yield f"{path}: not a date-time"
            elif fmt == "uri" and not _URI.match(value):
                yield f"{path}: not a URI"

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        minimum = schema.get("minimum")
        if minimum is not None and value < minimum:
            yield f"{path}: below minimum {minimum}"
        maximum = schema.get("maximum")
        if maximum is not None and value > maximum:
            yield f"{path}: above maximum {maximum}"

    if isinstance(value, dict):
        for key in schema.get("required", []):
            if key not in value:
                yield f"{path}: missing required property {key!r}"
        properties = schema.get("properties", {})
        additional = schema.get("additionalProperties", True)
        for key, item in value.items():
            if key in properties:
                yield from _iter_errors(item, properties[key], f"{path}.{key}", check_formats)
            elif additional is False:
                yield f"{path}: additional property {key!r} is not allowed"
            elif isinstance(additional, dict):
                yield from _iter_errors(item, additional, f"{path}.{key}", check_formats)

    if isinstance(value, list):
        items = schema.get("items")
        if isinstance(items, dict):
            for index, item in enumerate(value):
                yield from _iter_errors(item, items, f"{path}[{index}]", check_formats)
        if schema.get("uniqueItems"):
            seen = [repr(item) for item in value]
            if len(seen) != len(set(seen)):
                yield f"{path}: items are not unique"

    if "anyOf" in schema:
        branch_errors = []
        for branch in schema["anyOf"]:
            branch_list = list(_iter_errors(value, branch, path, check_formats))
            if not branch_list:
                break
            branch_errors.append(branch_list)
        else:
            yield f"{path}: matches none of anyOf ({len(branch_errors)} branches)"

    if "allOf" in schema:
        for branch in schema["allOf"]:
            yield from _iter_errors(value, branch, path, check_formats)

    if "oneOf" in schema:
        matched = sum(
            1 for branch in schema["oneOf"] if not list(_iter_errors(value, branch, path, check_formats))
        )
        if matched != 1:
            yield f"{path}: matched {matched} oneOf branches, expected exactly 1"


def validator_backend() -> str:
    """``jsonschema`` when installed, else ``builtin``."""
    return "jsonschema" if _jsonschema is not None else "builtin"
