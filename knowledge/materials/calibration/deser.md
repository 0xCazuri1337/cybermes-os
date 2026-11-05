# Class datasheet — deser  (v2026-11-04)
Domain: web / surface: web / huntable: True / readiness score: 96.50/100

## Coverage (measured, research/hunt_readiness.json)
items=38 high_confidence=33 proof=6 variant=4 orgs=17 fp_cases=4 chains=1
Verified-item kinds in DB (supported/high_confidence + quote): {'evidence': 3, 'fp_rule': 1, 'impact': 1, 'prerequisite': 5, 'signal': 3, 'technique': 10, 'test': 3, 'validation': 3, 'variant': 4}

## Known misses
- Only 1 verified chain(s) (['chain.deser.auto.01']) — variants outside it are uncovered; do not generalize.

## FP causes (from fp_case rules — first 8 of 4)
- `deser.fp.a-deserialization-gadget-list-for-the-fr` — A deserialization gadget list for the framework version means the app is exploitable -> reject: a gadget list for the framework is not a finding until a probe through the real sink shows chained execution
- `deser.fp.a-serialized-object-in-a-request-paramet` — A serialized object in a request parameter that the app accepts means untrusted deserialization -> reject: an accepted serialized blob is not a finding until an unexpected-class object is shown to be instantiated
- `deser.fp.cheap-deser-villain-server-pingback` — A deserialization error page proves unsafe deserialization is exploitable -> reject: a framework error is not reachability; require the attacker payload to actually be decoded before reporting deserialization
- `deser.fp.fp_rule.serialization_endpoint_without_a_gadget_chain_is_not_rce` — An endpoint that accepts a serialised payload is not an insecure-deserialization RCE finding until a -> reject: An endpoint that accepts a serialised payload is not an insecure-deserialization RCE finding until a gadget chain reachable in the target's own classpath is pro

## Confidence
Readiness 96.50 is a corpus-depth score, NOT detection confidence. No labelled-target precision/recall exists.

## What is NOT verified
- Precision/recall on real targets; severity calibration; coverage of variants outside the 1 verified chain(s); any mitigation claim not in a quoted source.

## Version / changelog
- v2026-11-04: initial Wave 1 datasheet from research/hunt_readiness.json + wks.db verified items/fp_cases.
