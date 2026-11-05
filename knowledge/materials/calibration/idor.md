# Class datasheet — idor  (v2026-11-04)
Domain: web / surface: api / huntable: True / readiness score: 82.25/100

## Coverage (measured, research/hunt_readiness.json)
items=33 high_confidence=21 proof=3 variant=3 orgs=7 fp_cases=4 chains=1
Verified-item kinds in DB (supported/high_confidence + quote): {'bypass': 1, 'chain_link': 1, 'evidence': 1, 'fp_rule': 1, 'impact': 1, 'prerequisite': 3, 'signal': 1, 'technique': 7, 'test': 1, 'validation': 2, 'variant': 2}

## Known misses
- Thin proof coverage (3 proof items) — most proof steps are single-sourced.
- Only 1 verified chain(s) (['idor-to-account-takeover', 'jwt-weak-verification-to-impersonation']) — variants outside it are uncovered; do not generalize.
- Invisible to single-identity recon: governing cross-context requirement (orch/fp_checklist.py CROSS_CONTEXT) means one account cannot produce proof; recon alone yields at most a lead.
- Few variant items (3) — variant coverage is narrow.

## FP causes (from fp_case rules — first 8 of 4)
- `idor.fp.cheap-idor-sequential-ids` — Sequential object IDs returning 200 prove an IDOR -> reject: a sequential ID with a 200 is not cross-tenant access; require the same ID to resolve differently for a second identity before reporting IDOR
- `idor.fp.cheap-idor-uuid-guessable` — A UUID appearing in a response proves the next ID is guessable -> reject: a UUID in a body is not a guessable ID; require a neighbouring identifier to actually resolve a different tenant object before reporting IDOR
- `idor.fp.fp_rule.public_by_design_and_own_tenant_objects` — Reject the finding when the object is intentionally public/shared, or when the returned record actua -> reject: Reject the finding when the object is intentionally public/shared, or when the returned record actually belongs to the reporter's own tenant or account.
- `idor.fp.get-api-invoice-id-returns-another-user` — GET /api/invoice/{id} returns another user's invoice data -> reject: A 200 with data is not a finding until the same identifier is shown to resolve differently for a second identity; compare bodies, not status codes

## Confidence
Readiness 82.25 is a corpus-depth score, NOT detection confidence. No labelled-target precision/recall exists.

## What is NOT verified
- Precision/recall on real targets; severity calibration; coverage of variants outside the 1 verified chain(s); any mitigation claim not in a quoted source.

## Version / changelog
- v2026-11-04: initial Wave 1 datasheet from research/hunt_readiness.json + wks.db verified items/fp_cases.
