# Class datasheet — cmd  (v2026-11-04)
Domain: web / surface: web / huntable: True / readiness score: 81.17/100

## Coverage (measured, research/hunt_readiness.json)
items=30 high_confidence=17 proof=2 variant=4 orgs=11 fp_cases=5 chains=1
Verified-item kinds in DB (supported/high_confidence + quote): {'bypass': 1, 'bypass_and_tips': 1, 'fp_rule': 3, 'impact': 1, 'injection_techniques': 1, 'prerequisite': 1, 'prevention': 1, 'technique': 1, 'test': 1, 'validation': 1, 'variant': 3, 'vulnerability': 1, 'vulnerability_definition': 1}

## Known misses
- Thin proof coverage (2 proof items) — most proof steps are single-sourced.
- Only 1 verified chain(s) (['chain.cmd.auto.01']) — variants outside it are uncovered; do not generalize.

## FP causes (from fp_case rules — first 8 of 5)
- `cmd.fp.a-parameter-value-containing-a-semicolon` — A parameter value containing a semicolon means the shell will execute the trailing text -> reject: a semicolon in a parameter is not a finding until an injected echo marker appears in the response
- `cmd.fp.a-slow-response-to-a-file-request-means` — A slow response to a file request means an injected sleep command executed -> reject: a slow endpoint is not a finding until a sleep probe is slower than both the baseline and a zero-count control
- `cmd.fp.fp_rule.a_404_on_the_injected_path_is_not_evidence_the_endpoint_is_safe` — A 4xx response to an injected payload is not a defence, because many shells still execute the inject -> reject: A 4xx response to an injected payload is not a defence, because many shells still execute the injected portion and the process status is then swallowed by the a
- `cmd.fp.fp_rule.argv_passing_is_not_injection_even_when_the_argument_contains_shell_metacharacters` — Concatenating user input into an argument vector without invoking a shell is not command injection,  -> reject: Concatenating user input into an argument vector without invoking a shell is not command injection, because the process never parses the argument as shell synta
- `cmd.fp.fp_rule.escapeshellcmd_is_not_a_substitute_for_argument_escaping` — Applying a whole-command metacharacter escaper and calling the argument safe is the classic false ne -> reject: Applying a whole-command metacharacter escaper and calling the argument safe is the classic false negative, because that function is meant for sanitising a comm

## Confidence
Readiness 81.17 is a corpus-depth score, NOT detection confidence. No labelled-target precision/recall exists.

## What is NOT verified
- Precision/recall on real targets; severity calibration; coverage of variants outside the 1 verified chain(s); any mitigation claim not in a quoted source.

## Version / changelog
- v2026-11-04: initial Wave 1 datasheet from research/hunt_readiness.json + wks.db verified items/fp_cases.
