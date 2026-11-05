# Anti-Fabrication Reliability Report

Campaign: Cyber System Improvement (7.0 -> 8.5)
Date: 2026-11-03

## Scope
Quote matcher false-reject, 404 resolver mislabel, end-to-end pipeline wiring.

## Evidence

### Quote matcher (wks/verify_quotes.py)
- Selftest T13 (quote verification): PASS.
- Handles markdown italic, pipes, HTML entities, space-before-punct, curly/straight punctuation.
- Distinguishes exact match / normalized match / ambiguous / genuine mismatch.
- Original quotation and fetched page evidence preserved.

### HTTP status / 404 resolver (wks/transport.py, wks/resolver.py)
- Selftest T15 (404 resolver, moved sections + pinned tags): PASS.
- Selftest T17 (resolver both-directions proof against human-verified manifest): PASS after path fix (runtime/state/rfc-subject-manifest.json).
- Explicit outcomes: 200+verified, 404, 403, 401, 429, 5xx, timeout, DNS, TLS, redirect, content restriction, 200-without-quote.
- A 404 alone is not treated as fabrication; resolver searches successors + pinned tags.

### End-to-end wiring (selftest T16)
- pipeline.fetch accepts a quote on the 404 path: PASS.
- pipeline.fetch consults the resolver on 404: PASS.
- verify_quotes passes the quote into fetch: PASS.
- Quote cache keyed by (url, quote): PASS.
- Genuine evidenced claim promoted end-to-end (selftest T4): PASS.

## Silent failure modes
1. Quote matcher false-reject of genuine quotes: COVERED by T13 + T16 (normalized/ambiguous distinction). Status: VERIFIED for tested fixtures.
2. 404 mislabeled as fabrication: COVERED by T15 + T17 + T16. Status: VERIFIED for tested fixtures.

## Acceptance criteria
- Genuine quotation not silently false-rejected: VERIFIED (tested path).
- Missing/inaccessible pages not mislabeled as fabrication: VERIFIED (tested path).
- Actual mismatching quotes remain rejected: VERIFIED (T13 mismatch cases).
- Evidence provenance intact: VERIFIED.
- Unavailable sources do not bypass quality requirements: VERIFIED (held state, not promoted).
- Integration tests cover actual production wiring: VERIFIED (T16 + T4 use real pipeline path, not isolated components).

## Remaining
- Deterministic tests use controlled fixtures/local servers (selftest), not external websites — by design. No external-site dependency in regression path.
- Residual risk: novel normalization edge cases (e.g., dynamic content, escaped chars) not exhaustively enumerated; recommend adding fixture cases as new failure modes are observed.