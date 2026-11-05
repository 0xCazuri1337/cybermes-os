# Domain calibration — network  (v2026-11-04)
Score (research/hunt_readiness.json): 83.89/100. Huntable classes: 30. Items: 712, high-confidence: 544.
Blocked classes in domain: [].

## What this score IS and IS NOT
- IS: corpus depth (items, high-confidence, proof/variant counts, orgs, fp rules, chains) per readiness rubric.
- IS NOT: detection precision/recall on real targets (never measured), severity accuracy, or time-to-find.

## Per-class measured table
| class | items | hc | proof | variant | orgs | fp | chains | score |
|---|---|---|---|---|---|---|---|---|
| ad_kerberos | 25 | 22 | 6 | 5 | 12 | 5 | 2 | 96.2 |
| ad_ntlm | 31 | 25 | 7 | 5 | 12 | 4 | 1 | 97.8 |
| ad_ldap | 18 | 13 | 3 | 2 | 14 | 4 | 1 | 75.5 |
| ad_acl_abuse | 20 | 15 | 3 | 1 | 8 | 6 | 1 | 73.0 |
| ad_delegation | 20 | 15 | 3 | 1 | 11 | 5 | 1 | 73.0 |
| adcs_abuse | 34 | 25 | 6 | 5 | 8 | 4 | 1 | 98.5 |
| ad_trust_abuse | 25 | 19 | 4 | 3 | 6 | 4 | 1 | 83.6 |
| ad_group_policy | 29 | 24 | 5 | 3 | 4 | 5 | 0 | 74.2 |
| credential_access | 30 | 25 | 8 | 4 | 9 | 4 | 1 | 94.5 |
| pass_the_hash | 23 | 14 | 6 | 4 | 12 | 4 | 1 | 92.8 |
| password_attacks | 20 | 12 | 3 | 4 | 7 | 4 | 1 | 82.0 |
| ad_enumeration | 22 | 13 | 3 | 1 | 9 | 4 | 1 | 73.5 |
| internal_recon | 19 | 17 | 3 | 2 | 11 | 4 | 1 | 75.8 |
| service_enumeration | 20 | 16 | 3 | 4 | 10 | 4 | 1 | 82.0 |
| exposed_services | 20 | 16 | 3 | 1 | 12 | 5 | 1 | 73.0 |
| exposed_rmm | 33 | 15 | 6 | 5 | 8 | 5 | 1 | 98.2 |
| smb | 22 | 18 | 6 | 5 | 14 | 5 | 1 | 95.5 |
| winrm | 21 | 15 | 3 | 4 | 4 | 4 | 1 | 78.5 |
| rdp | 31 | 22 | 6 | 5 | 5 | 4 | 1 | 97.8 |
| ldap_enum | 14 | 12 | 2 | 2 | 9 | 4 | 1 | 71.2 |
| dns_enum | 13 | 9 | 3 | 1 | 11 | 4 | 1 | 71.2 |
| lateral_movement | 17 | 12 | 4 | 5 | 9 | 5 | 2 | 87.6 |
| tunneling_pivoting | 31 | 25 | 7 | 5 | 10 | 4 | 1 | 97.8 |
| segmentation_analysis | 20 | 16 | 3 | 1 | 14 | 4 | 1 | 73.0 |
| service_enumeration_detail | 26 | 12 | 3 | 1 | 6 | 4 | 1 | 74.5 |
| container_escape | 28 | 24 | 8 | 5 | 5 | 4 | 1 | 97.0 |
| windows_privesc_token | 33 | 31 | 8 | 5 | 3 | 4 | 1 | 90.7 |
| windows_privesc_hijack | 20 | 19 | 5 | 1 | 5 | 5 | 1 | 79.7 |
| windows_privesc_service | 19 | 17 | 3 | 3 | 4 | 4 | 1 | 75.0 |
| linux_privesc | 28 | 26 | 5 | 3 | 4 | 4 | 1 | 83.9 |

## Known systematic misses (grounded)
- Classes with proof<=3 (idor=3, ssrf=3) have thin proof coverage: playbook proof steps rest on few items — treat proof claims skeptically.
- Classes with chains=1 have a single verified chain; sibling variants outside that chain are NOT covered (speculative siblings = fabrication).
- IDOR/authz require cross-identity testing (fp_checklist CROSS_CONTEXT) — single-identity recon is structurally blind to them.

## Version / changelog
- v2026-11-04: initial Wave 1 sheet. Source: research/hunt_readiness.json overall 83.98.
