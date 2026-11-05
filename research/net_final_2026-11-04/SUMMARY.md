# NET FINAL PUSH 2026-11-04

## Before / after (tools/measure_axes.py + tools/hunt_score.py)
- network: 69.7 -> 72.5 (+2.8); web: 78.0 -> 78.9 (fp-promotion side effect); overall: 74.4 -> 76.2 (+1.8); huntable 30/30 network, 40/40 web.
- Network decomposition (tools/score_decompose.py network): PROOF -11.0 -> -10.0, VARIANT -9.2 -> -8.2, COVERAGE -5.1 -> -4.8, FP -2.5 -> -2.3. MARGIN (decompose counts hosts, huntscore counts orgs) and RETRIEVAL/FRESH unchanged.
- linux_privesc verified no longer the floor: 75.2 (28 items, proof 5, variant 3), mid-pack after wave 3.

## Classes moved (44 items, all high_confidence via wks.cli ingest, live quote-verified, 0 held/0 rejected on final run)
- windows_privesc_token: 59.5 -> 85.7; items 19 -> 33, proof 3 -> 8, variant 2 -> 5, fp 2 -> 3; orgs stay 3 (microsoft.com, mitre.org, github.com).
- credential_access: 59.8 -> 85.7; items 14 -> 30, proof 3 -> 8, variant 0 -> 4; orgs 9.
- container_escape: 62.0 -> 92.0; items 14 -> 28, proof 3 -> 8, variant 2 -> 5, orgs 4 -> 5 (new: microsoft.com Windows-containers pages); fp 2 -> 3.

## Publishers added
- Cited-org gain: container_escape +microsoft.com (learn.microsoft.com Windows container security / Hyper-V isolation pages).
- Registry (source_intake --apply, lead): container-security page + MITRE T1003/001 accepted into db/discovered_sources.json; sources 375 -> 377. build_sources --check and check_sources_parity: PARITY OK. measure_new_sources: coverage 97.2%.
- Other source pages used: attack.mitre.org T1134.001/.002/.003, T1003.001-.005, T1555, T1611; learn.microsoft.com token/impersonation/GetTokenInformation/CreateRestrictedToken/privilege-constants/client-impersonation, credentials-processes, LSA protection, MS security blog LSASS; raw.githubusercontent.com HackTricks token + access-tokens + container-security READMEs.

## Classes that cannot honestly rise in this wave
- windows_privesc_token orgs stuck at 3: only microsoft.com, mitre.org and HackTricks (github.com) publish fetchable, quote-verifiable token-specific pages found; no honest 4th/5th org without inventing citations. MARGIN remains its ceiling.
- Next-lowest proof=1 classes not touched (each needs its own full wave): ad_ntlm 63.1, tunneling_pivoting 63.1, pass_the_hash 63.3, adcs_abuse 65.8, smb 66.6, ad_kerberos 67.3, rdp 68.8, exposed_rmm 69.3, dns_enum 66.2, ad_ldap 66.8.
- Docker/Kubernetes docs (docs.docker.com, kubernetes.io) are JS shells via pipeline.fetch — their prose does not verify, so container_escape items were built on MITRE + HackTricks + Microsoft instead; existing docker-cited items were not re-verified this wave.
- ad_group_policy chains still 0 (chain builder is separate from item ingest).

## Verification
- wks.cli selftest: ALL WKS GATE TESTS PASS.
- Dry ingest first: 37/44 promoted; fixed 1 fabricated-quote reject (GetTokenInformation quote was on access-tokens page, not the API page), 3 CROSS_CLASS_BOILERPLATE (reused quotes within the same file), 3 single-org holds (both sources one org). Final dry and real ingest: 44/44 high_confidence, 0 held, 0 rejected.

## Files
- research/net_final_2026-11-04/{build_items.py,fetch.py,items/*.json,pages/*.txt,candidates.json,SUMMARY.md}
- db/discovered_sources.json (source_intake --apply), db/sources.json (rebuilt), research/hunt_readiness.json + research/measured_axes.json (re-scored).
