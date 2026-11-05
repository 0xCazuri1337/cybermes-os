# NET REMAINDER WAVE 2026-11-04

## Results (tools/hunt_score.py, after measure_axes)
- network: 60.48 -> 69.71 (+9.2); overall 68.48 -> 74.44; web 74.5 -> 78.0 (side-effect of corpus-wide fp promotion)
- Every network class now has proof>=1, variant>=1 except credential_access (var 0) and lateral_movement (var 0, already 70.1)

## Items added (89, all high_confidence via wks.cli ingest, quote-verified live)
- linux_privesc: 12 -> 28 items (48.8 -> 75.2; proof 1->5, variant 0->3)
- ad_trust_abuse: 15 -> 25 (48.8 -> 74.8; proof 1->4, fp_case via promotion 0->2)
- ad_delegation: 12 -> 20 (52.6 -> 71.8; proof 1->3, var 0->1)
- segmentation_analysis: 12 -> 20 (52.6 -> 71.8; proof 1->3, var 0->1)
- ad_enumeration: 14 -> 22 (53.1 -> 68.5; proof 1->3, var 0->1)
- ad_group_policy: 21 -> 29 (53.8 -> 72.9; proof 3->5, var 2->3)
- service_enumeration_detail: 18 -> 26 (54.1 -> 69.5; proof 1->3, var 0->1, orgs 5->6 via nmap.org)
- ad_acl_abuse: 12 -> 20 (56.3 -> 71.8; proof 1->3, var 0->1)
- exposed_services: 13 -> 20 (56.6 -> 71.8; proof 1->3, var 0->1)
- windows_privesc_hijack: 12 -> 20 (59.2 -> 78.4; proof 3->5, var 0->1)
- internal_recon: 12 -> 19 (59.3 -> 74.5; proof 1->3, var 1->2)

## New publishers (cited orgs, via ingest source upsert)
man7.org (sudo/sudoers/passwd/cron/capabilities/setcap/systemd.service/ldconfig), gtfobins.github.io (find/sudo/cp), raw.githubusercontent.com HackTricks linux PE README, nmap.org/docs, attack.mitre.org sub-techniques T1484.002/T1133/T1548.001 etc., cwe.mitre.org CWE-276, rfc-editor.org RFC1122/RFC6335, learn.microsoft.com (constrained delegation, GPO overview, access control, LoadLibraryExA, security groups).

## source_intake
- 36 candidates (32 URLs + class_id) submitted via source_intake: accepted 0.
- Lead mode refusals: "no class vocabulary on the page" for man7/nmap/raw/HackTricks (intake vocabulary derives from taxonomy_ext.CATALOG, which lacks the network classes); gtfobins.github.io refused as builder/UGC host; Microsoft/RFC/MITRE pages refused as org already cited corpus-wide (normative mode) or vocab.
- Consequence: registry (db/discovered_sources.json) did not grow; MARGIN in hunt_score is measured from CITED orgs in items, which did lift legitimately (e.g. service_enumeration_detail 5->6 orgs, windows_privesc_hijack stays 5, segmentation 13->14). Registry registration for network classes needs upstream vocab fix - flagged, not worked around.

## fp_case
- tools/promote_fp_rules.py run (PYTHONPATH=.): 123 promotions corpus-wide, including 11 new network fp_rule items -> fp_case. FP axis rose for most network classes (e.g. ad_acl 3->6, ad_delegation 2->5).

## Classes NOT honestly raised this wave
- windows_privesc_token 59.5 (19 items, orgs 3, fp 2): not in this wave's lowest-11 set; needs new technique pages (token impersonation), 5th org still missing.
- credential_access 59.8: variant still 0; no fetched variant pages this wave.
- container_escape 62.0 (orgs 4), ad_ntlm 63.1 (proof 1), tunneling_pivoting 63.1 (proof 1), pass_the_hash 63.3 (proof 1), adcs_abuse 65.8 (proof 1), dns_enum 66.2, ad_ldap 66.8 (fp still 2 - no gated fp_rule item to promote), ldap_enum, exposed_rmm: not in lowest-11; each needs its own wave.
- lateral_movement 70.1 variant 0 but already highest items coverage-adjusted; untouched.
- ad_group_policy chains still 0 (no chain items; chain builder is separate from item ingest).
- linux_privesc orgs stay 4/5: ubuntu.com CVE page fetch failed in this environment and CISA AA23-144A is off-topic, so no honest 5th org was cited; MARGIN 0.75 this wave.

## Verification
- All 89 items passed wks.cli ingest dry + real with 0 held/0 rejected after fix rounds; quotes re-verified live by ingest (pipeline.fetch + verify_quotes).
- wks.cli selftest: ALL WKS GATE TESTS PASS.
- Files: research/net_remainder_2026-11-04/{items/*.json,pages/*.txt,build_items.py,fix2.py,fix3.py,candidates.json,before.txt,after_items.txt,after_all.txt,SUMMARY.md}
