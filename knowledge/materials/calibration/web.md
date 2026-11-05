# Domain calibration — web  (v2026-11-04)
Score (research/hunt_readiness.json): 84.05/100. Huntable classes: 40. Items: 1300, high-confidence: 903.
Blocked classes in domain: [].

## What this score IS and IS NOT
- IS: corpus depth (items, high-confidence, proof/variant counts, orgs, fp rules, chains) per readiness rubric.
- IS NOT: detection precision/recall on real targets (never measured), severity accuracy, or time-to-find.

## Per-class measured table
| class | items | hc | proof | variant | orgs | fp | chains | score |
|---|---|---|---|---|---|---|---|---|
| idor | 33 | 21 | 3 | 3 | 7 | 4 | 1 | 82.2 |
| sqli | 45 | 34 | 6 | 2 | 9 | 11 | 1 | 91.0 |
| ssrf | 52 | 41 | 3 | 3 | 14 | 15 | 1 | 84.0 |
| xss | 114 | 74 | 15 | 6 | 16 | 15 | 1 | 100.0 |
| authz | 29 | 21 | 4 | 6 | 12 | 4 | 1 | 90.6 |
| jwt | 38 | 26 | 4 | 7 | 7 | 14 | 1 | 92.8 |
| oauth | 29 | 26 | 6 | 2 | 9 | 4 | 3 | 88.2 |
| race | 25 | 23 | 2 | 3 | 7 | 4 | 2 | 76.9 |
| csrf | 43 | 36 | 5 | 8 | 18 | 6 | 1 | 96.7 |
| graphql | 24 | 18 | 4 | 2 | 8 | 4 | 1 | 80.3 |
| mass_assign | 18 | 18 | 3 | 5 | 8 | 6 | 1 | 84.5 |
| bizlogic | 33 | 21 | 4 | 5 | 5 | 4 | 1 | 91.6 |
| ssti | 26 | 20 | 4 | 3 | 10 | 6 | 1 | 83.8 |
| path_traversal | 66 | 47 | 3 | 5 | 18 | 4 | 1 | 90.0 |
| deser | 38 | 33 | 6 | 4 | 17 | 4 | 1 | 96.5 |
| nosql | 33 | 18 | 1 | 4 | 11 | 6 | 1 | 78.6 |
| cmd | 30 | 17 | 2 | 4 | 11 | 5 | 1 | 81.2 |
| xxe | 45 | 19 | 2 | 4 | 10 | 4 | 1 | 83.7 |
| ldap | 31 | 21 | 3 | 3 | 13 | 10 | 1 | 81.8 |
| file_upload | 31 | 24 | 2 | 3 | 14 | 4 | 1 | 78.4 |
| smuggling | 26 | 23 | 4 | 5 | 12 | 7 | 1 | 89.8 |
| cors | 39 | 33 | 1 | 7 | 13 | 7 | 1 | 83.1 |
| host_header | 26 | 17 | 1 | 3 | 17 | 7 | 1 | 73.8 |
| open_redirect | 37 | 29 | 5 | 5 | 21 | 6 | 1 | 95.9 |
| crlf | 23 | 10 | 1 | 2 | 7 | 4 | 1 | 70.1 |
| cache_poisoning | 30 | 22 | 6 | 5 | 10 | 7 | 1 | 97.5 |
| cache_deception | 26 | 18 | 3 | 6 | 13 | 4 | 1 | 86.5 |
| clickjacking | 18 | 13 | 3 | 3 | 10 | 5 | 1 | 78.5 |
| prototype_pollution | 29 | 17 | 1 | 3 | 8 | 5 | 1 | 74.6 |
| authn | 39 | 11 | 2 | 2 | 14 | 4 | 1 | 77.4 |
| session | 16 | 12 | 1 | 2 | 7 | 8 | 1 | 68.3 |
| websocket | 25 | 13 | 2 | 2 | 15 | 7 | 1 | 73.9 |
| api_trust | 22 | 13 | 5 | 5 | 8 | 4 | 1 | 92.2 |
| info_disclosure | 33 | 22 | 6 | 5 | 13 | 5 | 1 | 98.2 |
| misconfig | 19 | 11 | 2 | 2 | 13 | 6 | 1 | 72.4 |
| supply_chain | 29 | 18 | 4 | 2 | 11 | 4 | 1 | 81.6 |
| subdomain_takeover | 18 | 12 | 1 | 2 | 13 | 5 | 1 | 68.8 |
| eol_software | 21 | 18 | 6 | 5 | 9 | 5 | 1 | 95.2 |
| rate_limit | 21 | 17 | 1 | 2 | 12 | 4 | 1 | 69.6 |
| otp | 20 | 16 | 6 | 3 | 3 | 4 | 1 | 81.5 |

## Known systematic misses (grounded)
- Classes with proof<=3 (idor=3, ssrf=3) have thin proof coverage: playbook proof steps rest on few items — treat proof claims skeptically.
- Classes with chains=1 have a single verified chain; sibling variants outside that chain are NOT covered (speculative siblings = fabrication).
- IDOR/authz require cross-identity testing (fp_checklist CROSS_CONTEXT) — single-identity recon is structurally blind to them.

## Version / changelog
- v2026-11-04: initial Wave 1 sheet. Source: research/hunt_readiness.json overall 83.98.
