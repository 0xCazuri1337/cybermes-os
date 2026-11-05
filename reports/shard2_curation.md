# Shard 2 curation — 2026-11-05

Classes: `prototype_pollution`, `xxe`, `service_enumeration_detail`,
`ad_ntlm`, `ad_enumeration`.

Process: `python -m wks.verify_quotes --class <c> --record --json` per class
(pre- and post-repair), quote-level triage of every NOT_FOUND against the live
page, repair/unlink/supersede via `wks.store` (`link_source` /
`unlink_source`), full re-gate (`quality.assess` over all active items +
`retrieval.rebuild_index`), `skills-sync --apply` for the 5 classes,
`skills-sync --check`, `selftest`.

Backup (taken after a `--record` smoke run for service_enumeration_detail,
before any repair write): `scratch/shard2/wks.db.pre-shard2.bak`.
Repair script (dry-run default, `--apply` used):
`scratch/shard2/repair_shard2.py`. Verify JSON:
`scratch/shard2/<class>.json` (pre) and `scratch/shard2/<class>_post.json` (post).

Note on brief counts: the brief listed PP 27 / XXE 25 / SED 24 / ad_ntlm 23 /
ad_enumeration 23. Active items in `db/wks.db` at start were 36 / 51 / 26 /
31 / 28 respectively; deltas below are against those measured baselines.

## Pre-repair verification (active items)

| class | n | VERIFIED | FABRICATED | UNQUOTED | UNVERIFIED(FETCH_FAILED) |
|---|---|---|---|---|---|
| prototype_pollution | 36 | 25 | 10 | 1 | 0 |
| xxe | 51 | 44 | 6 | 1 | 0 |
| service_enumeration_detail | 26 | 26 | 0 | 0 | 0 |
| ad_ntlm | 31 | 30 | 1 | 0 | 0 |
| ad_enumeration | 28 | 28 | 0 | 0 | 0 |

## Triage of NOT_FOUND quotes

Every NOT_FOUND quote was compared with the freshly fetched page before any
write. Four distinct shapes, handled differently — a blanket supersede would
have deleted genuine evidence:

1. **Near-verbatim transcription errors (9 items, quote repaired).**
   The quote is real page text with a 1–2 token error: missing `()` in
   `JSON.parse()` (pp.002), a stray period after a URL (pp.004), markdown
   link syntax `[DOM XSS]` / `[Exploiting blind XXE…](url)` (pp.006, xxe.4_3),
   a list number `1. ` (pp.008), word-order paraphrase (xxe.7 CWE-611/918,
   pp_1 USENIX), and agent-summary quotes where the page states the same fact
   in different words (xxe.2 lab page, xxe.6 OWASP — replaced with the
   verbatim OWASP sentence "Disable document type definitions (DTDs)
   whenever possible."). Each replacement was checked with
   `find_quote` against the live page (all True) before writing.
2. **Provably off-topic/fabricated extra citations (7 links unlinked).**
   Sourcegraph SAST-triage and SQLi/XSS-checklist filler quotes on 5 PP
   items, an OWASP paraphrase on xxe.1, and a BlackHat PDF quote on
   ad_ntlm.ntlmv1_weakness (PDF text not extractable by the fetcher —
   unverifiable — and the quote asserts the false equivalence
   "NTLMv1 (also known as MS-CHAPv2)"). Links removed with
   `unlink_source`; source rows kept for audit. Each item retained at
   least one verified quoted source.
3. **Promoted items with no verified quoted evidence left (2 superseded,
   rows preserved, status='superseded').**
   - `xxe.webimprove2026.4_1_phpspreadsheet_xmlscanner_bypass_via` —
     GitLab quote NOT_FOUND beyond the list-page snippet (partially
     fabricated elaboration); remaining 3 links all NO_QUOTE.
   - `xxe.webimprove2026.4_2_pre_auth_xxe_in_non_obvious_endpoint` —
     all 3 links NO_QUOTE; no quoted evidence for the SysAid claim at all.
   Both were `high_confidence` on bare links alone.
4. **UNQUOTED (bare link, no quote) — left active, documented.**
   These are not fabricated; the quoted source on each verifies:
   - `prototype_pollution.webimprove2026.pp_1_…` (ACM DOI link bare, USENIX repaired; already under_review/OFF_CLASS_TOPIC)
   - `prototype_pollution.webimprove2026.pp_2_…` (Semantic Scholar bare, Springer verified; supported)
   - `xxe.webimprove2026.4_3_…` (CWE + appsec.fyi bare, PortSwigger repaired)
   Their bare links remain `access_state=UNVERIFIED` in the DB
   (`verify_quotes --record` only records states for quoted sources) and
   are the only UNVERIFIED sources left in the shard:
   PP 2, XXE 1, others 0.

## Post-repair verification (`--record`, active items)

| class | n | VERIFIED | FABRICATED | UNQUOTED | FETCH_FAILED |
|---|---|---|---|---|---|
| prototype_pollution | 36 | 34 | 0 | 2 | 0 |
| xxe | 49 | 48 | 0 | 1 | 0 |
| service_enumeration_detail | 26 | 26 | 0 | 0 | 0 |
| ad_ntlm | 31 | 31 | 0 | 0 | 0 |
| ad_enumeration | 28 | 28 | 0 | 0 | 0 |

`--record` persisted `access_state=ACTIVE` for every quoted source
(PP 73, XXE 99, SED 52, ad_ntlm 62, ad_enumeration 59 links).

## Per-class deltas (active: high_confidence / supported / under_review)

| class | before | after | Δ supported | notes |
|---|---|---|---|---|
| prototype_pollution | 23 / 1 / 12 (24 sup.) | 23 / 1 / 12 (24 sup.) | 0 | 4 quotes repaired; 5 Sourcegraph links unlinked (items already held, or still corroborated) |
| xxe | 28 / 0 / 23 (28 sup.) | 25 / 0 / 24 (25 sup.) | −3 | 2 promoted items superseded (4_1, 4_2); xxe.1 demoted HC→UR after OWASP unlink (single source left); 5 quotes repaired |
| service_enumeration_detail | 18 / 0 / 8 | 18 / 0 / 8 | 0 | all verified, no repair needed |
| ad_ntlm | 25 / 0 / 6 (25 sup.) | 24 / 0 / 7 (24 sup.) | −1 | ntlmv1_weakness demoted HC→UR after BlackHat unlink (single verified source left) |
| ad_enumeration | 19 / 0 / 9 | 19 / 0 / 9 | 0 | all verified, no repair needed |

All 5 classes remain `mature`, priority 0, missing [].

## Re-render + selftest

- `skills-sync --apply` for the 5 classes: prototype_pollution, xxe and
  ad_ntlm changed (assessment/skill/knowledge); service_enumeration_detail
  and ad_enumeration unchanged (no DB delta).
- `skills-sync --check`: no stale artifacts for any of the 5 classes
  (the 9 reported stale artifacts are cache_poisoning/crlf/idor — other shards).
- `python -m wks.cli gate`: clean (global: high_confidence 1817,
  supported 16, under_review 504, rejected 1 — includes other shards' live work).
- `python -m wks.cli selftest`: **ALL WKS GATE TESTS PASS**.

## Files changed

- `db/wks.db` — 9 item_source quotes corrected, 8 citation links removed,
  2 items superseded, all active items re-gated, retrieval index rebuilt.
- Generated projections for prototype_pollution, xxe, ad_ntlm
  (via `skills-sync --apply`; not hand-edited).
- `scratch/shard2/repair_shard2.py`, `scratch/shard2/*.json` (verify output),
  `scratch/shard2/wks.db.pre-shard2.bak`, this report.
