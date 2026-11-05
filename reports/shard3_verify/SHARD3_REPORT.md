# Shard 3 — under_review curation (2026-11-05)

Backup: db/wks.db.pre-shard3-20261105T024055Z.db (sha256 6dd0fe6dbfd449aac921eb704940ef2b15a138c8212bf1e01aa067b89ecd1bcc, integrity ok)

## Before (backup snapshot, 2026-11-05T02:40:55Z)
- Global: active under_review 502, superseded under_review 352, total rows 854
- Named five (total incl. superseded): pass_the_hash 21, exposed_rmm 20, tunneling_pivoting 18, ad_ldap 18, ad_acl_abuse 18 (sum 95)
- Named five active under_review: 9 + 2 + 6 + 6 + 5 = 28
- Note: at session start global active UR was 528; concurrent shards 1/2 were actively gating other classes (authn/xss/exposed_services dropped sharply during this session). Named-five counts were stable throughout.

## Verify (fresh, per-class, read-only: python -m wks.verify_quotes --class <c> --json)
See verify_summary.json + per-class JSON in this directory. 14 classes fresh-verified:
pass_the_hash 24 VERIFIED; exposed_rmm 6 VERIFIED / 11 UNVERIFIED (cisa.gov 403 BLOCKED);
tunneling_pivoting 23 / 7 UNVERIFIED (cisa.gov 403) / 1 FABRICATED; ad_ldap 23 / 2 UNVERIFIED (tryhackme 429, retryable);
ad_acl_abuse 21 / 4 UNVERIFIED (learn.microsoft 404) / 2 FABRICATED; idor 36 / 3 UNQUOTED;
container_escape 28; eol_software 11 / 14 UNVERIFIED / 1 UNQUOTED; linux_privesc 31 / 3 FABRICATED;
otp 22 / 1 FABRICATED / 2 UNQUOTED / 1 UNVERIFIED; rate_limit 21 / 8 FABRICATED / 3 UNQUOTED;
windows_privesc_hijack 24 / 2 FABRICATED; windows_privesc_service 25; windows_privesc_token 33 / 2 FABRICATED.

FABRICATED triage (qlines2 spot-checks, per vuln-validate):
- tunneling_pivoting.auto.t.bc833899: matcher artefact — verbatim on page, broken only by inline <a>443</a> tag. NOT a fabrication.
- ad_acl_abuse.writeowner_takeover / genericall_group (github table quotes): table-row transcription (arrow "then" vs "→", non-adjacent cells) + one paraphrased Microsoft quote (Domain Admins vs Administrators). Quote-fidelity defect, not invented evidence.
- rate_limit (8), linux_privesc, otp, windows_privesc_*: paraphrase-as-quote citations (stored sentence absent, concepts present). Mostly high_confidence items outside under_review scope; live FABRICATED does not auto-reject existing items in this system (rejected precedent is FABRICATED_REFS only). No item was rejected/superseded on live verify alone. These need per-citation quote repair, reported to parent.

## Regate (per-class, authorized gate only: wks.quality.assess + store.set_state, then retrieval.rebuild_index)
Classes regated in DB: pass_the_hash, exposed_rmm, tunneling_pivoting, ad_ldap, ad_acl_abuse, idor.
- Promoted: 1 — idor.auto.t.945ac2e3 under_review -> high_confidence (0.8055, VERIFIED live, PortSwigger+OWASP). Idor active UR 12 -> 11.
- Named five: 0 promoted, 0 state changes. Their 28 active UR items remain held for: CROSS_CLASS_BOILERPLATE / OFF_CLASS_TOPIC / BOILERPLATE_DISPROOF / INSUFFICIENT_SOURCES+HOSTS (see named5_blockers.json). Promoting them needs class-specific second-publisher evidence or disproof repair — research, not a gate rerun. No fabricated/duplicate supersessions in named five: superseded UR rows there are pre-existing dedup_of canonicalisations (assess_all/gate only touches active rows, so they stay superseded/under_review by roster).

## After (direct RO snapshot 2026-11-05T02:49:59Z; concurrent shards still writing)
- Global: active under_review 504, superseded under_review 352, total 856 (movement vs before is other shards' work, not shard 3's)
- Named five total: 21 / 20 / 18 / 18 / 18 (unchanged); active: 9 / 2 / 6 / 6 / 5 (unchanged)
- Shard-3 attributable delta: promoted 1 (idor), superseded 0, rejected 0

## Selftest
python -m wks.cli selftest: ALL WKS GATE TESTS PASS (run after regate)
Integrity: PRAGMA integrity_check = ok (before and after)
