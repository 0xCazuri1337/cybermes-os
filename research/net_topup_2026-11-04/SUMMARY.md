# NET TOP-UP FINISH WAVE 2026-11-04

## Before / after (tools/measure_axes.py then tools/hunt_score.py)
- network: 72.45 -> 74.43 (+1.98); overall: 76.15 -> 78.31 (+2.16); web: 78.93 -> 81.23 (no web items added; jump is from the re-run against the same DB/huntable set, verified in hunt_readiness.json).
- Network decomposition (tools/score_decompose.py network): PROOF -10.0 -> -8.9, VARIANT -8.2 -> -7.6, COVERAGE -4.8 -> -4.5. MARGIN -0.3, FP -2.3, CHAIN -0.3, RETRIEVAL -1.2, FRESH 0.0 unchanged.
- Huntable: 30/30 network, 40/40 web.

## Lowest classes identified (score_decompose + hunt_readiness per_class)
ad_ntlm 63.08 and tunneling_pivoting 63.08 were tied lowest (items 15/15, proof 1/1, variant 2/2, orgs 11/9).

## Classes moved (32 items, all high_confidence via wks.cli ingest, live quote-verified, 0 held/0 rejected on final run each)
- ad_ntlm: 63.08 -> 92.75; items 15 -> 31, hc 9 -> 25, proof 1 -> 7 (test 4, validation 3), variant 2 -> 5, orgs 12.
  - 16 items: technique x4 (LLMNR/NBT-NS/mDNS poisoning, hash encapsulation to LDAP/MSSQL/HTTP, Printer Bug/PetitPotam coercion, no server-identity), test x3 (SMB signing required-bit differential, poison-capture vs DNS baseline, relay vs cracked-password baseline), validation x3 (SMB signing enforced, LDAP signing+channel binding pair, MIC validation), variant x3 (SMB->LDAPS drop-the-MIC CVE-2019-1040, ADCS ESC8, SOCKS relay), prerequisite, signal, fp_rule.
- tunneling_pivoting: 63.08 -> 92.75; items 15 -> 31, hc 9 -> 25, proof 1 -> 7 (test 4, validation 3), variant 2 -> 5, orgs 10.
  - 16 items: technique x4 (SSH tunneling, encapsulation routing filtered SMB/RDP, internal proxy concealing destination, external proxy port redirector), test x3 (tunnel-vs-direct reachability, SOCKS CONNECT evaluated/denied, netsh portproxy vs baseline registry), validation x3 (encapsulated-protocol process relationship, PortProxy registry key, SOCKS exfiltration flow), variant x3 (multi-hop/Tor chaining, internal proxy over SMB p2p, reverse dynamic forwarding), prerequisite, signal, fp_rule.

## New publishers (cited hosts via ingest source upsert)
- ad_ntlm: +raw.githubusercontent.com (Fortra Impacket ntlmrelayx.py), +blackhillsinfosec.com (Drop-the-MIC / CVE-2019-1040). Also used: attack.mitre.org T1557/T1557.001, learn.microsoft.com (NTLM overview, SMB signing, SMB interception defense, MS-NLMP), specterops.io (Renaissance of NTLM Relay), helpnetsecurity.com.
- tunneling_pivoting: +cisa.gov (AA23-144A Volt Typhoon portproxy/Earthworm/FRP). Also used: attack.mitre.org T1572/T1090/T1090.001-.003, rfc-editor.org RFC 1928, thehacker.recipes port-forwarding.
- source_intake --apply on 4 candidates: accepted 0. BHIS already registered; Impacket/CISA/RFC1928 refused "no class vocabulary on the page" (taxonomy_ext lacks network vocab - same upstream gap as net_remainder wave, flagged not worked around). Registry unchanged at 377; build_sources --check + check_sources_parity: PARITY OK. MARGIN lift came from cited orgs, which is how hunt_score measures it.

## Classes that cannot honestly rise in this wave
- Next-lowest untouched (each needs its own full wave): pass_the_hash 63.33 (16 items, proof 1, variant 2), adcs_abuse 65.83 (26 items, proof 1), dns_enum 66.25 (13 items, variant 1), smb 66.58 (14 items, proof 1), ad_kerberos 67.33 (proof 1), rdp 68.83 (proof 1, orgs 5), exposed_rmm 69.33 (proof 1).
- lateral_movement variant still 0 (12 items, score 70.08) - not touched this wave.
- ad_group_policy chains still 0 (chain builder is separate from item ingest).
- HackTricks raw paths and guessed Microsoft NTLM URLs 404'd via pipeline.fetch; items were built only on pages verified 200/ACTIVE in this environment.

## Verification
- Dry ingest first per class (ad_ntlm 16/16, tunneling_pivoting 16/16 after fixing 2 quote mismatches + 1 reused-quote hold + 1 single-org hold); real ingest 32/32 high_confidence, 0 held, 0 rejected.
- DB-verified per class after ingest (counts above).
- wks.cli selftest: ALL WKS GATE TESTS PASS.

## Files
- research/net_topup_2026-11-04/{fetch_ntlm.py,fetch_ntlm2.py,fetch_tun.py,build_ntlm.py,build_tun.py,items/ad_ntlm.json,items/tunneling_pivoting.json,pages/*.txt,candidates.json,SUMMARY.md}
- db/wks.db (32 new items), db/sources.json (rebuilt, parity OK), research/hunt_readiness.json + research/measured_axes.json (re-scored).
