#!/usr/bin/env python3
"""Measured counts for the one-tree knowledge index. Run: python3 knowledge/measure_counts.py
Prints a markdown Start-here table with live counts. Never hand-type totals: re-run this checker."""
import pathlib
CYBER = pathlib.Path(__file__).resolve().parent.parent
def cnt(p):
    files=[f for f in p.rglob("*") if f.is_file()] if p.exists() else []
    return {"files":len(files),"bytes":sum(f.stat().st_size for f in files)}
def skills(p):
    return sum(1 for f in p.rglob("SKILL.md")) if p.exists() else 0
for label, rel in [("skills (canonical, loaded)","skills"),("skills/capabilities","skills/capabilities"),("skills/web","skills/web"),("skills/network","skills/network"),("knowledge total","knowledge"),("knowledge/materials","knowledge/materials"),("knowledge/materials/playbooks","knowledge/materials/playbooks"),("knowledge/materials/calibration","knowledge/materials/calibration"),("knowledge/materials/corpus","knowledge/materials/corpus"),("knowledge/materials/hunting-os","knowledge/materials/hunting-os"),("knowledge/materials/security-library","knowledge/materials/security-library"),("knowledge/activity","knowledge/activity"),("knowledge/incoming","knowledge/incoming"),("hunts (runtime index)","hunts"),("research artifacts (owned by research/, indexed here)","research")]:
    d=cnt(CYBER/rel)
    sk=skills(CYBER/rel) if rel=="skills" or rel.startswith("skills/") else "-"
    print("|" + " " + label + " | " + rel + " | " + str(d["files"]) + " | " + str(d["bytes"]) + " | " + str(sk) + " |")
print("skills SKILL.md total: " + str(skills(CYBER / "skills")))
gen=0; tot=0
for f in (CYBER/"skills").rglob("SKILL.md"):
    tot+=1
    if b"GENERATED from db/wks.db" in f.read_bytes(): gen+=1
print(f"generated-from-db SKILL.md: {gen} / {tot} hand-authored(canonical): {tot-gen}")
