# Calibration index — Hermes Cyber (Wave 1)

Generated 2026-11-04 from `research/hunt_readiness.json` (overall 83.98/100; web 84.05; network 83.89).
NOTE: `knowledge/materials/hunt_readiness.json` is STALE (57.68) — do not use it for calibration.

Files: `web.md`, `network.md` (domain sheets) + 10 per-class datasheets (sqli, xss, idor, ssrf, authz, cmd, ssti, jwt, oauth, deser).
Each datasheet states coverage, known misses, FP causes (from `fp_case` rules), confidence, version + changelog.
Precision/recall are NOT measured anywhere in this corpus (no labelled target set with ground truth) — see per-file "What is NOT verified".
Every claim traces to a readiness row, a verified item (supported/high_confidence + item_source quote), or an `fp_case` rule. No new severity claims.
