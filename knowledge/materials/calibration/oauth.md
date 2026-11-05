# Class datasheet — oauth  (v2026-11-04)
Domain: web / surface: identity / huntable: True / readiness score: 88.25/100

## Coverage (measured, research/hunt_readiness.json)
items=29 high_confidence=26 proof=6 variant=2 orgs=9 fp_cases=4 chains=3
Verified-item kinds in DB (supported/high_confidence + quote): {'bypass': 2, 'chain_link': 2, 'fp_rule': 3, 'impact': 2, 'prerequisite': 2, 'signal': 5, 'technique': 4, 'test': 4, 'validation': 2}

## Known misses
- Few variant items (2) — variant coverage is narrow.

## FP causes (from fp_case rules — first 8 of 4)
- `oauth.fp.fp.redirect_host_exact_match` — A redirect_uri allowlist entry must match the host EXACTLY: example.com does not permit evil-example -> reject: A redirect_uri allowlist entry must match the host EXACTLY: example.com does not permit evil-example.com, example.com.evil.tld, or example.com@evil.tld.
- `oauth.fp.fp.session_and_localstorage_noise` — A 'successful' takeover that only reproduces because your own session was already logged in, or toke -> reject: A 'successful' takeover that only reproduces because your own session was already logged in, or tokens in localStorage without demonstrable XSS, is not a findin
- `oauth.fp.fp_rule.a_wildcard_redirect_uri_pattern_is_not_the_same_as_a_bypass` — Registering a wildcard redirection URI pattern is a configuration weakness worth reporting once, but -> reject: Registering a wildcard redirection URI pattern is a configuration weakness worth reporting once, but it is not proof of account takeover - the pattern has to ac
- `oauth.fp.tokens-stored-in-localstorage-are-readab` — Tokens stored in localStorage are readable by any script, therefore account takeover -> reject: Token storage location is only a finding when a script-execution primitive is separately demonstrable; localStorage alone is a hardening gap, not account takeov

## Confidence
Readiness 88.25 is a corpus-depth score, NOT detection confidence. No labelled-target precision/recall exists.

## What is NOT verified
- Precision/recall on real targets; severity calibration; coverage of variants outside the 3 verified chain(s); any mitigation claim not in a quoted source.

## Version / changelog
- v2026-11-04: initial Wave 1 datasheet from research/hunt_readiness.json + wks.db verified items/fp_cases.
