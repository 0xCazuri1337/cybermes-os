# Class datasheet — jwt  (v2026-11-04)
Domain: web / surface: identity / huntable: True / readiness score: 92.83/100

## Coverage (measured, research/hunt_readiness.json)
items=38 high_confidence=26 proof=4 variant=7 orgs=7 fp_cases=14 chains=1
Verified-item kinds in DB (supported/high_confidence + quote): {'chain_link': 1, 'fp_rule': 4, 'impact': 2, 'prerequisite': 2, 'signal': 3, 'technique': 3, 'test': 2, 'validation': 2, 'variant': 7}

## Known misses
- Only 1 verified chain(s) (['jwt-weak-verification-to-impersonation', 'jwt.none-alg-to-account-takeover']) — variants outside it are uncovered; do not generalize.

## FP causes (from fp_case rules — first 8 of 14)
- `forged-alg-none-or-hs256-token-rejected-is-no-confusion` — A forged token with alg:none or an RS256-to-HS256 substitution is accepted, therefore the applicatio -> reject: Algorithm confusion requires a forged token to be ACCEPTED as a valid identity. Send alg:none and the RS256-as-HS256 variant against a user endpoint and require
- `jwt.fp.Role claim tampering grants admin because a user-role token with role admin is honoured` — Role claim tampering grants admin because a user-role token with role admin is honoured -> reject: Role tampering is proven by privileged DATA or an action, not by an admin-shaped page; a shell that renders identically for every role is a routing artefact
- `jwt.fp.Signature verification is broken because a token signed with an attacker key is accepted` — Signature verification is broken because a token signed with an attacker key is accepted -> reject: Forged-token acceptance needs a negative control: if a malformed, a wrongly-keyed and a token-less request all return the same 200, the endpoint never verified 
- `jwt.fp.The API accepts tokens signed with the HS256 algorithm using the RSA public key as the HMAC secret` — The API accepts tokens signed with the HS256 algorithm using the RSA public key as the HMAC secret -> reject: Algorithm-confusion proof needs a protected endpoint that rejects the forged token; acceptance on a route that is permissive for everyone is not a finding
- `jwt.fp.The jwk x5u header is exploitable because a token referencing an attacker-hosted key is accepted` — The jwk x5u header is exploitable because a token referencing an attacker-hosted key is accepted -> reject: A remote-key header is only proven fetched when changing the hosted key changes the validation outcome; unchanged behaviour proves a cache or a hardcoded key
- `jwt.fp.The kid header is injectable because a path traversal value caused a different error` — The kid header is injectable because a path traversal value caused a different error -> reject: A traversal claim needs a control where only the path characters differ; an identical error for a plain missing filename is a missing-file error, not traversal
- `jwt.fp.The server accepts unsigned tokens because a token with alg set to none is honoured` — The server accepts unsigned tokens because a token with alg set to none is honoured -> reject: A 200 on a modified token is only a JWT finding if the same 200 does not occur with no token at all; always capture the no-credential baseline for the endpoint 
- `jwt.fp.The server ignores the exp claim because an expired token is still accepted` — The server ignores the exp claim because an expired token is still accepted -> reject: Expired-token acceptance must be proven by a reissued session or a protected resource, not by a 200 on a route that returns the same body without any token

## Confidence
Readiness 92.83 is a corpus-depth score, NOT detection confidence. No labelled-target precision/recall exists.

## What is NOT verified
- Precision/recall on real targets; severity calibration; coverage of variants outside the 1 verified chain(s); any mitigation claim not in a quoted source.

## Version / changelog
- v2026-11-04: initial Wave 1 datasheet from research/hunt_readiness.json + wks.db verified items/fp_cases.
