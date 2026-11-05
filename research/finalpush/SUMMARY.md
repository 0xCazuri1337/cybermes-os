# FINAL PUSH WAVE 2026-11-04 (cross 95)

## Before / after (tools/measure_axes.py + tools/hunt_score.py)
- overall: 93.6 -> 97.6 (+4.0); network: 92.4 -> 96.9 (+4.5); web: 94.5 -> 98.1 (+3.6)
- RETRIEVAL 1.0 and FRESHNESS 1.0 unchanged (measured, 140/140 alive, total_urls 919 -> 942)
- 80 items ingested via wks.cli ingest, all high_confidence, live quote-verified; 0 rejected on final runs (dry-run holds for single-org pairs were fixed by re-pairing to a genuinely distinct org before real ingest)

## Per-axis movement
- PROOF: every class now >=6 (was short in 7 network + several web)
- VARIANT: every class now >=5 (was short in 15 network + several web)
- MARGIN (orgs): every class now >=5 (was short in 5)
- FP >=4 and CHAIN >=1 in all classes (unchanged, already met)
- COVERAGE: the only remaining deficit in every class (items <40); 682 more items would be needed for 100, worth +2.4 overall max. Lowest classes are coverage-only: dns_enum 95.0 (20 items), lateral_movement 95.0 (20), ldap_enum 95.2 (21)

## Classes moved (80 finalpush items, DB-verified per class)
- Network proof/variant: ad_ldap (proof 4->6, var 3->5), service_enumeration_detail (var 2->5, proof 5->6), internal_recon (var 2->5), segmentation_analysis (proof 5->6, var 3->5), ad_acl_abuse (5->6/4->5), ad_delegation (5->6), lateral_movement (5->6), dns_enum (var 4->5), ldap_enum (var 4->5), exposed_services (var 3->5), ad_enumeration (var 3->5), ad_trust_abuse (var 3->5), windows_privesc_hijack (var 3->5), service_enumeration (5->6), pass_the_hash (var 4->5)
- Web proof/variant: cors (proof 3->6), ssrf (4->6), eol_software (4->6), websocket (4->6), race (4->6), graphql (5->6/4->5), ssti (var 3->5), oauth (var 3->5), ldap (var 3->5), file_upload (5->6/4->5), prototype_pollution (5->6/4->5), mass_assign (5->6), clickjacking (5->6), idor (5->6), nosql (5->6), cache_deception (5->6), smuggling (5->6), open_redirect (5->6), path_traversal (5->6), xxe (5->6), authn (var 3->5), sqli (var 3->5), api_trust (var 4->5), credential_access (var 4->5), cmd (var 4->5), host_header (var 4->5), supply_chain (var 4->5), deser (var 4->5)

## Publishers added (new cited orgs, all genuine fetchable pages)
- windows_privesc_token orgs 3 -> 5: elastic.co (Introduction to Windows tokens for security practitioners), tenable.com (CIS audit: Impersonate a client after authentication) — breaks the previously reported 3-org ceiling
- otp orgs 4 -> 5: rfc-editor.org (RFC 6238 TOTP)
- linux_privesc orgs 4 -> 5: manpages.ubuntu.com (capabilities.7)
- ad_group_policy orgs 4 -> 5: elastic.co (Group Policy Abuse for Privilege Addition)
- windows_privesc_service orgs 4 -> 5: elastic.co (Unquoted Service Path prebuilt rule)
- winrm orgs 4 -> 5: elastic.co (Incoming Execution via WinRM Remote Shell) + pentestlab.blog (Lateral Movement - WinRM)

## Honest ceilings
- No class is pinned at a unique-source ceiling on proof/variant/margin: all are maxed. The only remaining headroom is COVERAGE item count (0.25 class points per item), which is an item-volume bound, not a source bound.
- windows_privesc_token's old 3-org ceiling was wrong: elastic.co and tenable.com publish fetchable, quote-verifiable token pages.

## Verification
- python -m wks.cli selftest: ALL WKS GATE TESTS PASS
- Final re-score after last ingest: measure_axes + hunt_score re-run (97.6 / 96.9 / 98.1)

## Files
- research/finalpush/{harvest.py,harvest2.py,build_*.py,candidates/*.json,items/*.json,SUMMARY.md}
- research/hunt_readiness.json + knowledge/materials/measured_axes.json (re-scored)
