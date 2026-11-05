# Class datasheet — ssti  (v2026-11-04)
Domain: web / surface: web / huntable: True / readiness score: 83.83/100

## Coverage (measured, research/hunt_readiness.json)
items=26 high_confidence=20 proof=4 variant=3 orgs=10 fp_cases=6 chains=1
Verified-item kinds in DB (supported/high_confidence + quote): {'bypass': 1, 'fp_rule': 4, 'impact': 1, 'prerequisite': 1, 'signal': 1, 'technique': 6, 'test': 3, 'validation': 1, 'variant': 2}

## Known misses
- Only 1 verified chain(s) (['chain.ssti.auto.01']) — variants outside it are uncovered; do not generalize.
- Few variant items (3) — variant coverage is narrow.

## FP causes (from fp_case rules — first 8 of 6)
- `ssti.fp.a-500-error-page-on-a-parameter-means-th` — A 500 error page on a parameter means the template engine is exposed -> reject: a 500 error is not a finding until template syntax in the parameter is shown to be evaluated
- `ssti.fp.a-parameter-reflecting-template-like-bra` — A parameter reflecting template-like braces means the template engine evaluates the input -> reject: reflected braces are not a finding until a math expression is shown to be evaluated in the response
- `ssti.fp.fp_rule.a_sandbox_is_not_a_proof_that_the_template_is_safe` — A sandboxed template environment is not a security proof, since the documentation states the sandbox -> reject: A sandboxed template environment is not a security proof, since the documentation states the sandbox alone is not a solution for perfect security and that resou
- `ssti.fp.fp_rule.arithmetic_evaluation_is_evaluation_not_just_reflection` — A template injection finding is only proved when the response shows the engine evaluating template s -> reject: A template injection finding is only proved when the response shows the engine evaluating template syntax, not when it shows the payload reflected literally, be
- `ssti.fp.fp_rule.template_error_messages_alone_do_not_prove_ssti` — A template engine error message that names the injected payload does not prove the payload was evalu -> reject: A template engine error message that names the injected payload does not prove the payload was evaluated; a compiler or render error can equally be triggered by
- `ssti.fp.fprule.arithmetic_probe_reflected_not_evaluated` — A template expression like {{7*7}} echoed back literally in the response is a false SSTI; the report -> reject: A template expression like {{7*7}} echoed back literally in the response is a false SSTI; the report needs the value 49 to appear where the expression was.

## Confidence
Readiness 83.83 is a corpus-depth score, NOT detection confidence. No labelled-target precision/recall exists.

## What is NOT verified
- Precision/recall on real targets; severity calibration; coverage of variants outside the 1 verified chain(s); any mitigation claim not in a quoted source.

## Version / changelog
- v2026-11-04: initial Wave 1 datasheet from research/hunt_readiness.json + wks.db verified items/fp_cases.
