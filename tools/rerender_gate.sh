#!/usr/bin/env bash
# rerender_gate.sh — atomic projection gate. Run after EVERY DB-changing cycle.
# No cycle may exit non-zero without these three green.
set -euo pipefail
cd "$(dirname "$0")/.."
export WKS_ROOT="C:/Users/Administrator/.hermes/cyber"
python3 -m wks.cli skills-sync --apply
python3 tools/taxonomy/taxonomy_write.py
python3 tools/audit_architecture.py | head -1 | grep -q "ARCHITECTURE OK" || { echo "AUDIT FAILED"; exit 1; }
python3 -m wks.cli skills-sync --check | grep -q "0 problem" || { echo "SYNC DRIFT"; exit 1; }
python3 -m wks.domains --check | grep -q "0 problem" || { echo "TAXONOMY DRIFT"; exit 1; }
echo "RERENDER GATE: ALL GREEN"
