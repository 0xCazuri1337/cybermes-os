"""Skill-aware delegation (Phase 4 external adapter).

planner     — sequential vs parallel vs hybrid decision from loadplan
              manifests (independence, shared state, conflict risk,
              single-model cost, benefit)
contracts   — per-sub-agent contracts, always carrying R45/R47/R48 +
              no-fabrication constraints
coordinator — target locks, dedupe registry, dependency scheduling,
              timeout/retry, reconciliation, parent finalgate validation
telemetry   — delegation telemetry (append-only JSONL + JSON schema)
lab_server  — deliberately vulnerable loopback app for live exercises
cli         — plan / run / verify
"""
from .contracts import build_contract, build_contracts
from .coordinator import (Coordinator, DedupeRegistry, TargetLock, reconcile, execute_contract,
                          create_fixture_db)
from .planner import DelegationPlanner, topo_levels

__all__ = ["DelegationPlanner", "topo_levels", "build_contract",
           "build_contracts", "Coordinator", "DedupeRegistry", "TargetLock",
           "reconcile", "execute_contract", "create_fixture_db"]
