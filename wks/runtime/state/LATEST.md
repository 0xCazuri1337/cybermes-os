# WKS cycle run-20261206T142325352576Z

## Inspected
- classes: 71, items: 405
- weakest: `cache_deception` (priority 235, missing methodology, items, supported_items, fp_rules, chain, skill)

## Selected task
- `seed.ad_group_policy.research` — Research and gate the first evidence-backed items for ad_group_policy
  - expected artifact: >=5 items with >=2 publisher hosts each
  - evidence required: None

## Open conflicts (unresolved, surfaced)
- `open_redirect` fabricated-evidence: A: Open Redirect bypass techniques include whitelist validation / B: cited quote not present on page: ['https://portswigger.net/w
- `authn` fabricated-evidence: A: Credential Stuffing at Scale / B: cited quote not present on page: ['https://owasp.org/www-com
- `authn` fabricated-evidence: A: Password Spraying Against Active Directory / B: cited quote not present on page: ['https://posts.specterops.
- `authn` fabricated-evidence: A: MFA Bypass via TOTP Phishing (Evilginx2, Modlishka) / B: cited quote not present on page: ['https://github.com/kgretz
- `authn` fabricated-evidence: A: Session Fixation - Pre-set Session Identifier / B: cited quote not present on page: ['https://owasp.org/www-com

## Projection gates FAILED (drift)
- skills problems: 93
- taxonomy rc: 2

## Quality metrics
- items: 405 | promoted: 391 (96.54%)
- unsupported-claim rate: 3.46%
- duplicate rate: 1.23% | stale rate: 0.0%
- items with a disproof clause: 100.0%
- blocked on single host: 0
- classes mature: 0/71 (0.0%)
- FP rules: 0 | chains: 0 | open conflicts: 10
- retrieval probe hit rate: 100.0% (5/8)

## Changed this cycle
- re-gated corpus: 391 promoted, 0 rejected
- regenerated methodology: 26 file(s)
- generated 10 follow-up tasks

## Remaining gaps
- not mature: cache_deception, cache_poisoning, clickjacking, container_escape, cors, credential_access, crlf, csrf, eol_software, graphql, host_header, info_disclosure, ldap, ldap_enum, linux_privesc, nosql, otp, race, rate_limit, rdp, smb, supply_chain, websocket, windows_privesc_hijack, windows_privesc_service