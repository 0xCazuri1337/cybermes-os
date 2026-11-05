# Class datasheet — ssrf  (v2026-11-04)
Domain: web / surface: web / huntable: True / readiness score: 84.00/100

## Coverage (measured, research/hunt_readiness.json)
items=52 high_confidence=41 proof=3 variant=3 orgs=14 fp_cases=15 chains=1
Verified-item kinds in DB (supported/high_confidence + quote): {'bypass': 1, 'chain_link': 2, 'evidence': 5, 'fp_rule': 4, 'impact': 5, 'prerequisite': 2, 'signal': 4, 'technique': 13, 'test': 1, 'validation': 2, 'variant': 2}

## Known misses
- Thin proof coverage (3 proof items) — most proof steps are single-sourced.
- Only 1 verified chain(s) (['ssrf-to-cloud-metadata-credential-theft', 'ssrf.internal-fetch-to-credential-theft']) — variants outside it are uncovered; do not generalize.
- Few variant items (3) — variant coverage is narrow.

## FP causes (from fp_case rules — first 8 of 15)
- `ssrf-parameter-present-but-not-consumed-unauthenticated` — The client bundle references URL-accepting parameters for import, webhook and avatar features, there -> reject: A URL parameter proves SSRF only when the SERVER acts on it. Probe it unauthenticated and look for a DNS or HTTP effect attributable to your input; an ignored p
- `ssrf.fp.A file:// scheme in the URL parameter reads local files, proving SSRF` — A file:// scheme in the URL parameter reads local files, proving SSRF -> reject: A file:// read is LFI, not SSRF; classify the primitive before reporting, because the two have different root causes, owners and fixes
- `ssrf.fp.A hostname allowlist is bypassed because a public hostname resolving to an internal address was fetched` — A hostname allowlist is bypassed because a public hostname resolving to an internal address was fetc -> reject: Internal content behind a public hostname may be split-horizon DNS rather than a filter bypass; resolve the name from both networks before attributing it to val
- `ssrf.fp.The URL is fetched by the server because the resulting image renders in the page` — The URL is fetched by the server because the resulting image renders in the page -> reject: A URL in an img src is a client-side fetch by definition; SSRF requires evidence the SERVER retrieved it, not that a browser did
- `ssrf.fp.The URL is validated against an allowlist but internal hosts are reachable through DNS rebinding` — The URL is validated against an allowlist but internal hosts are reachable through DNS rebinding -> reject: A rebind that resolves to the attacker's own loopback proves nothing; the rebound address must be inside the victim network for impact to exist
- `ssrf.fp.The endpoint is blind SSRF because a slow internal host produces a measurable delay` — The endpoint is blind SSRF because a slow internal host produces a measurable delay -> reject: A blind SSRF claim from timing needs the delay to track the payload across many samples; a uniformly slow network produces the same symptom with no vulnerabilit
- `ssrf.fp.The image-fetch endpoint is vulnerable to SSRF because it returns HTTP 200 for an internal URL` — The image-fetch endpoint is vulnerable to SSRF because it returns HTTP 200 for an internal URL -> reject: A fetch endpoint that returns 200 for unresolvable and malformed URLs is not proving SSRF; the body must contain content that could only come from the target yo
- `ssrf.fp.The server follows redirects, so an allowed host redirecting to a blocked internal address proves SSRF` — The server follows redirects, so an allowed host redirecting to a blocked internal address proves SS -> reject: Redirect-based SSRF requires the internal content in the SERVER's fetch result; a 302 handed back to your own client is the server refusing to follow, not a byp

## Confidence
Readiness 84.00 is a corpus-depth score, NOT detection confidence. No labelled-target precision/recall exists.

## What is NOT verified
- Precision/recall on real targets; severity calibration; coverage of variants outside the 1 verified chain(s); any mitigation claim not in a quoted source.

## Version / changelog
- v2026-11-04: initial Wave 1 datasheet from research/hunt_readiness.json + wks.db verified items/fp_cases.
