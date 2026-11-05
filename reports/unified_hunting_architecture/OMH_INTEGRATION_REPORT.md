# OMH Integration Report

Date: 2026-11-04

- Entry point: `python -m orch.omh_cli` (brief/lanes/authz/gap/research/unknown/refuted/loop/qa/report) + adapter `orch/omh.py`. Cyber remains authority; every OMH result is a CLAIM through Cyber's gate.
- Runtime probe (`orch.feedback.cli probe`): `omh_importable=true, omh_cli_importable=true, omh_todo_available=false`, workflow map = ulw-context/plan/research/work/loop/qa. `omh_todo` is a Hermes TUI tool, not a Python module — the cyber-side file/DB todo enforces the same exactly-one-active invariant.
- Live plan for this phase's hunt: `PLAN-runtime-p68-20261104-002-e6f5f4b796e8`, `plan_source=omh`, 8-step todo, execution order from the loadplan manifest (`skills/web/sqli/SKILL.md` first).
- Fallback: `OMH_UNAVAILABLE=1` → `plan_source=fallback` with explicit `fallback_reason`; completion verification still passes all Cyber gates (test_16). Fallback never pretends to be OMH.
- UNPROVEN: a live Desktop chat turn executing `omh_todo` in the TUI. What would prove it: a Desktop session transcript showing the todo created/advanced by the TUI tool itself.
