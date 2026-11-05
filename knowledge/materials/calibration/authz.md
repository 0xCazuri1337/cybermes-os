# Class datasheet — authz  (v2026-11-04)
Domain: web / surface: api / huntable: True / readiness score: 90.58/100

## Coverage (measured, research/hunt_readiness.json)
items=29 high_confidence=21 proof=4 variant=6 orgs=12 fp_cases=4 chains=1
Verified-item kinds in DB (supported/high_confidence + quote): {'fp_rule': 2, 'impact': 1, 'technique': 8, 'test': 2, 'validation': 2, 'variant': 6}

## Known misses
- Only 1 verified chain(s) (['chain.authz.auto.01']) — variants outside it are uncovered; do not generalize.
- Invisible to single-identity recon: governing cross-context requirement (orch/fp_checklist.py CROSS_CONTEXT) means one account cannot produce proof; recon alone yields at most a lead.

## FP causes (from fp_case rules — first 8 of 4)
- `authz.fp.a-user-identifier-in-the-url-can-be-chan` — A user identifier in the URL can be changed to another user's identifier -> reject: a changeable ID in the URL is not a finding until the same ID returns different private data for two identities
- `authz.fp.fp_rule.a_permissive_catch_all_match_erases_every_earlier_rule` — A URL-pattern authorization list whose first rule is permitAll is not a partial protection that 'mos -> reject: A URL-pattern authorization list whose first rule is permitAll is not a partial protection that 'mostly works' - the first match wins, so every later rule is de
- `authz.fp.fp_rule.authorization_written_per_resolver_is_not_the_same_as_authorization_written_once` — A field-level check implemented inside one resolver does not evidence an access-control control, bec -> reject: A field-level check implemented inside one resolver does not evidence an access-control control, because the same rule duplicated across every entry point drift
- `authz.fp.the-admin-panel-url-is-linked-in-the-pag` — The admin panel URL is linked in the page source, so any user can open it -> reject: a disclosed admin URL is not a finding until a low-privilege request for that URL succeeds

## Confidence
Readiness 90.58 is a corpus-depth score, NOT detection confidence. No labelled-target precision/recall exists.

## What is NOT verified
- Precision/recall on real targets; severity calibration; coverage of variants outside the 1 verified chain(s); any mitigation claim not in a quoted source.

## Version / changelog
- v2026-11-04: initial Wave 1 datasheet from research/hunt_readiness.json + wks.db verified items/fp_cases.
