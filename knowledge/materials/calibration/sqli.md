# Class datasheet — sqli  (v2026-11-04)
Domain: web / surface: web / huntable: True / readiness score: 91.00/100

## Coverage (measured, research/hunt_readiness.json)
items=45 high_confidence=34 proof=6 variant=2 orgs=9 fp_cases=11 chains=1
Verified-item kinds in DB (supported/high_confidence + quote): {'bypass': 1, 'chain_link': 2, 'fp_rule': 2, 'impact': 1, 'prerequisite': 3, 'signal': 2, 'technique': 16, 'test': 3, 'validation': 3, 'variant': 1}

## Known misses
- Only 1 verified chain(s) (['sqli-boolean-oracle-to-row-count-enumeration', 'sqli.verbose-error-to-rce']) — variants outside it are uncovered; do not generalize.
- Few variant items (2) — variant coverage is narrow.

## FP causes (from fp_case rules — first 8 of 11)
- `sqli.fp.A UNION SELECT payload is accepted because the response returns a different column count` — A UNION SELECT payload is accepted because the response returns a different column count -> reject: Before claiming UNION injection, grep the baseline response for the literal values you injected; a value already present in the template proves the response dif
- `sqli.fp.An error-based payload exfiltrated database version information` — An error-based payload exfiltrated database version information -> reject: Before calling a value 'extracted by injection', grep other responses for it; a value the server already emits is information disclosure, a different finding wi
- `sqli.fp.The WAF is bypassable because the payload with a comment marker returned HTTP 200` — The WAF is bypassable because the payload with a comment marker returned HTTP 200 -> reject: A filter bypass requires the bypassed request to return attacker-chosen data consistently; a status code that alternates across identical requests is filter noi
- `sqli.fp.The comment-terminated payload proves the input is concatenated rather than parameterised` — The comment-terminated payload proves the input is concatenated rather than parameterised -> reject: A comment marker only demonstrates concatenation if its effect differs from an empty value; identical results mean the marker is ordinary input, not a comment
- `sqli.fp.The endpoint is blind-injectable because a sleep payload measurably delays the response` — The endpoint is blind-injectable because a sleep payload measurably delays the response -> reject: Timing-based injection requires repeated alternating samples showing the delay tracks the payload; one slow response against a network you have not baselined is
- `sqli.fp.The id parameter is injectable because numeric ids return different data than string ids` — The id parameter is injectable because numeric ids return different data than string ids -> reject: A validation error that is byte-identical for any invalid value indicates a type check, not a parser; a parser-specific error must name the construct that faile
- `sqli.fp.The ordering of results changes when a CASE expression is appended to the sort parameter` — The ordering of results changes when a CASE expression is appended to the sort parameter -> reject: Ordering is only a valid injection signal when a repeated identical baseline request is byte-identical; unstable ordering means the parameter is not demonstrabl
- `sqli.fp.The search parameter is injectable because a single quote produces a database syntax error` — The search parameter is injectable because a single quote produces a database syntax error -> reject: A 500 on a metacharacter proves nothing until the same request without the metacharacter returns 200; always capture an unquoted control response before attribu

## Confidence
Readiness 91.00 is a corpus-depth score, NOT detection confidence. No labelled-target precision/recall exists.

## What is NOT verified
- Precision/recall on real targets; severity calibration; coverage of variants outside the 1 verified chain(s); any mitigation claim not in a quoted source.

## Version / changelog
- v2026-11-04: initial Wave 1 datasheet from research/hunt_readiness.json + wks.db verified items/fp_cases.
