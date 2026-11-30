"""Dynamic capability loading planner (Phase 3 external adapter).

Public surface: :class:`LoadPlanner` in ``planner.py``.
CLI: ``python -m orch.loadplan.cli {plan,check,sample} ...``
"""
from .planner import LoadPlanner, telemetry_records, default_root

__all__ = ["LoadPlanner", "telemetry_records", "default_root"]
