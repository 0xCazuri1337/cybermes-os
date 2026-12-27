"""CyberMes OS V3 runtime library (Stage C).

Stdlib-first package. Modules:

    config            V3 root resolution, paths, isolation guards
    utils             hashing, canonical paths, time, atomic writes
    logging_config    operational logging setup
    md_parser         Markdown + YAML frontmatter parsing
    yaml_utils        safe YAML load/dump + frontmatter validation
    json_schema       JSON Schema 2020-12 validation (contract subset)
    sqlite_store      connection/pragma/transaction/migration layer
    registry          target_registry + markdown_registry CRUD
    knowledge         item/source/quality/chain records
    evidence          evidence hash + provenance + source independence
    quality           ten-dimension assessment + SG001..SG010 gates
    versioning        immutable content_snapshot create/restore
    audit             hash-linked append-only audit chain
    autonomous        proposal lifecycle, eligibility, apply, rollback
    orchestration     lifecycle integration for callers
"""

__version__ = "3.0.0-stage-c"
__all__ = [
    "config",
    "utils",
    "logging_config",
    "md_parser",
    "yaml_utils",
    "json_schema",
    "sqlite_store",
    "registry",
    "knowledge",
    "evidence",
    "quality",
    "versioning",
    "audit",
    "autonomous",
    "orchestration",
]
