# Class datasheet — xss  (v2026-11-04)
Domain: web / surface: client / huntable: True / readiness score: 100.00/100

## Coverage (measured, research/hunt_readiness.json)
items=114 high_confidence=74 proof=15 variant=6 orgs=16 fp_cases=15 chains=1
Verified-item kinds in DB (supported/high_confidence + quote): {'bypass': 3, 'chain_link': 5, 'evidence': 9, 'fp_rule': 9, 'impact': 4, 'prerequisite': 6, 'signal': 3, 'technique': 17, 'test': 11, 'validation': 4, 'variant': 3}

## Known misses
- Only 1 verified chain(s) (['xss-reflected-to-privileged-action']) — variants outside it are uncovered; do not generalize.

## FP causes (from fp_case rules — first 8 of 15)
- `xss.fp.cookie-theft-via-reflected-xss-on-an-aut` — Cookie theft via reflected XSS on an authenticated settings page -> reject: Never price XSS as cookie theft until you read the cookie flags; with HttpOnly the finding is in-origin privileged action, which is usually higher impact anyway
- `xss.fp.fp_rule.cookie_impact.httponly_cookie_defeats_exfiltration_chain` — Reject a report's 'steals session cookies' impact claim when the session cookie carries the HttpOnly -> reject: Reject a report's 'steals session cookies' impact claim when the session cookie carries the HttpOnly attribute, and restate the impact as in-origin action on be
- `xss.fp.fp_rule.csp.live_nonce_or_hash_policy_blocks_payload` — Reject a DOM or reflected XSS candidate when the live page ships a CSP whose script-src carries a no -> reject: Reject a DOM or reflected XSS candidate when the live page ships a CSP whose script-src carries a nonce or hash source without unsafe-inline and without strict-
- `xss.fp.fp_rule.dom_clobbering.property_read_into_safe_sink` — Reject a DOM clobbering or prototype-pollution XSS candidate when the clobbered or polluted property -> reject: Reject a DOM clobbering or prototype-pollution XSS candidate when the clobbered or polluted property is only read as a string into textContent, an attribute or 
- `xss.fp.fp_rule.html_encoding.entity_encoded_reflection_cannot_break_context` — Reject a reflected XSS candidate when the reflected value appears in the response only as HTML entit -> reject: Reject a reflected XSS candidate when the reflected value appears in the response only as HTML entities or percent/unicode escapes that the browser decodes back
- `xss.fp.fp_rule.json_api.content_type_json_is_not_html_execution` — Reject a JSON API endpoint reported as XSS when the response Content-Type is application/json and no -> reject: Reject a JSON API endpoint reported as XSS when the response Content-Type is application/json and no client-side code path inserts the reflected value into an H
- `xss.fp.fp_rule.prototype_pollution.property_write_is_not_html_injection` — Reject a prototype-pollution finding reported as XSS unless the polluted property value is read back -> reject: Reject a prototype-pollution finding reported as XSS unless the polluted property value is read back and written into an HTML-executing sink, because polluting 
- `xss.fp.fp_rule.readonly_brochureware_page_does_not_clear_xss` — A reflected XSS on an anonymous, read-only page is not automatically informational; it still execute -> reject: A reflected XSS on an anonymous, read-only page is not automatically informational; it still executes script in every visitor's origin.

## Confidence
Readiness 100.00 is a corpus-depth score, NOT detection confidence. No labelled-target precision/recall exists.

## What is NOT verified
- Precision/recall on real targets; severity calibration; coverage of variants outside the 1 verified chain(s); any mitigation claim not in a quoted source.

## Version / changelog
- v2026-11-04: initial Wave 1 datasheet from research/hunt_readiness.json + wks.db verified items/fp_cases.
