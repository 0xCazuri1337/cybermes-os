# Skill Research Queue — CyberMes V3

**Generated:** 2026-12-03
**Mission:** §12 — Research Queue and Prioritization

---

## Queue Structure

| ID | Vulnerability Class | Gap Description | Affected Skill | Impact | Priority | Sources Needed | Evidence Status | Implementation Status | Validation Status | Maturity Blocker | Next Action |
|---|---|---|---|---|---|---|---|---|---|---|---|
| RQ-001 | SQL Injection | No technique variants, bypasses, ORM leaks | sqli | Critical | 1 | PortSwigger (18 labs), HackerOne, HTB | **IN_PROGRESS** (PortSwigger 18 labs done) | **DRAFTING** | Untested | No techniques | Complete methodology, tests |
| RQ-002 | XSS | No CSP bypass, DOM sinks, polyglots | xss | Critical | 1 | PortSwigger (30 labs), HackerOne, HTB | **IN_PROGRESS** (PortSwigger 30 labs done) | **DRAFTING** | Untested | No techniques | Complete methodology, tests |
| RQ-003 | SSRF | No DNS rebinding, protocol handlers | ssrf | Critical | 1 | PortSwigger (7 labs), HackerOne, HTB | **IN_PROGRESS** (PortSwigger 7 labs done) | **DRAFTING** | Untested | No techniques | Complete methodology, tests |
| RQ-004 | IDOR/BOLA | Template-only, no GraphQL/REST variants | idor, bola-testing | Critical | 1 | HackerOne, Bugcrowd, PortSwigger | NOT_STARTED | Researching | Untested | No techniques | Merge skills, research variants |
| RQ-005 | XSS (Advanced) | No CSP bypass, mutation XSS, DOM sinks | xss | High | 2 | PortSwigger (30 labs), HackerOne | **IN_PROGRESS** (included in RQ-002) | **DRAFTING** | Untested | No bypasses | Included in RQ-002 |
| RQ-006 | SSRF (Advanced) | No DNS rebinding, protocol handlers | ssrf | High | 2 | PortSwigger, HackerOne | **IN_PROGRESS** (included in RQ-003) | **DRAFTING** | Untested | No bypasses | Included in RQ-003 |
| RQ-007 | Command Injection | No skill exists | Missing | Critical | 1 | PortSwigger, HackerOne | NOT_STARTED | Missing | — | No skill | Create skill with variants |
| RQ-008 | XXE | No skill exists | Missing | Critical | 1 | PortSwigger (9 labs), HackerOne | NOT_STARTED | Missing | — | No skill | Create skill |
| RQ-009 | LFI/RFI | No skill exists | Missing | Critical | 1 | PortSwigger, HackerOne | NOT_STARTED | Missing | — | No skill | Create skill |
| RQ-010 | HTTP Request Smuggling | No skill exists | Missing | High | 2 | PortSwigger, HackerOne | NOT_STARTED | Missing | — | No skill | Create skill |
| RQ-011 | Cache Poisoning | No skill exists | Missing | High | 2 | PortSwigger, HackerOne | NOT_STARTED | Missing | — | No skill | Create skill |
| RQ-012 | CORS | No skill exists | Missing | High | 2 | PortSwigger, HackerOne | NOT_STARTED | Missing | — | No skill | Create skill |
| RQ-013 | JWT/OAuth/OIDC | No skill exists | Missing | Critical | 1 | HackerOne, Bugcrowd, RFC 7519 | NOT_STARTED | Missing | — | No skill | Create skill |
| RQ-014 | Business Logic | Template only | bizlogic | High | 2 | HackerOne, Bugcrowd | NOT_STARTED | Researching | Untested | No techniques | Research coupon/race/state |
| RQ-015 | GraphQL | Template only | graphql | High | 2 | PortSwigger, HackerOne | NOT_STARTED | Researching | Untested | No techniques | Research introspection, batching |
| RQ-016 | Deserialization | Template only | deser | High | 2 | PortSwigger, HackerOne | NOT_STARTED | Researching | Untested | No gadget chains | Research gadget chains |
| RQ-017 | SSTI | Template only | ssti | High | 2 | PortSwigger, HackerOne | NOT_STARTED | Researching | Untested | No sandbox escape | Research polyglot, escape |
| RQ-018 | Path Traversal | Template only | path_traversal | Medium | 3 | PortSwigger, HackerOne | NOT_STARTED | Researching | Untested | No encoding tricks | Research encoding, wrappers |
| RQ-019 | File Upload | Template only | file_upload | Medium | 3 | PortSwigger, HackerOne | NOT_STARTED | Researching | Untested | No bypasses | Research bypasses, polyglots |
| RQ-020 | Open Redirect | Template only | open_redirect | Medium | 3 | PortSwigger, HackerOne | NOT_STARTED | Researching | Untested | No chains | Research OAuth chains |
| RQ-021 | Host Header | Template only | host_header | Medium | 3 | PortSwigger, HackerOne | NOT_STARTED | Researching | Untested | No cache poisoning | Research poisoning |
| RQ-022 | API Trust | Template only | api_trust | Medium | 3 | HackerOne, Bugcrowd | NOT_STARTED | Researching | Untested | No mass assignment | Research mass assignment |
| RQ-023 | AuthN | Template only | authn | High | 2 | HackerOne, Bugcrowd | NOT_STARTED | Researching | Untested | No 2FA bypass | Research 2FA/OTP bypass |
| RQ-024 | AuthZ/PrivEsc | Template only | authz | High | 2 | HackerOne, Bugcrowd | NOT_STARTED | Researching | Untested | No RBAC bypass | Research RBAC bypass |
| RQ-025 | BOLA/IDOR Merge | Overlap + missing variants | idor, bola-testing | Critical | 1 | HackerOne, Bugcrowd, PortSwigger | NOT_STARTED | Researching | Untested | Duplicate + gaps | Merge + research |

---

## Priority Scoring

| Priority | Criteria |
|---|---|
| 1 — Critical | Security impact + real-world prevalence + exploitability + existing coverage weakness |
| 2 — High | Security impact + relevance to bug bounty + evidence availability |
| 3 — Medium | Coverage completeness + reusability |

---

## Current Active Research

| Queue ID | Status | Assigned | Started | Evidence Collected |
|---|---|---|---|---|
| RQ-001 | **IN_PROGRESS** | Researcher | 2026-12-03 | 18 PortSwigger labs |
| RQ-002 | **IN_PROGRESS** | Researcher | 2026-12-03 | 30 PortSwigger labs |
| RQ-003 | **IN_PROGRESS** | Researcher | 2026-12-03 | 7 PortSwigger labs |
| RQ-004 | NOT_STARTED | — | — | 0 |
| RQ-007 | NOT_STARTED | — | — | 0 |
| RQ-008 | NOT_STARTED | — | — | 0 |
| RQ-009 | NOT_STARTED | — | — | 0 |

---

## Blockers

| Queue ID | Blocker | Resolution |
|---|---|---|
| RQ-001/002/003 | Need methodology docs, tests, agent tests | Create methodology.md, test suites, schedule agent tests |
| RQ-004 | Duplicate skills (idor + bola-testing) | Merge into unified skill |
| All | No reference directories | Created 2026-12-03 |
| All | No evidence records in DB | Create evidence records |
| All | No test suites | Create test framework |

---

## Next Actions

1. Complete methodology docs for SQLi, XSS, SSRF (by 2026-12-10)
2. Create test suites for 3 skills (by 2026-12-10)
3. Schedule agent usability tests (by 2026-12-10)
4. Merge IDOR + BOLA skills (by 2026-12-10)
5. Create missing critical skills (Command Injection, XXE, LFI/RFI) (by 2026-12-17)
6. Begin HackerOne/Bugcrowd research (by 2026-12-10)

---

## Completed

| Queue ID | Completed | Deliverable |
|---|---|---|
| RQ-001 | PortSwigger SQLi research | `references/portswigger-sqli-research.md` |
| RQ-002 | PortSwigger XSS research | `references/portswigger-xss-research.md` |
| RQ-003 | PortSwigger SSRF research | `references/portswigger-ssrf-research.md` |
| — | Baseline assessment | `SKILLS_BASELINE_ASSESSMENT.md` |
| — | Source register | `RESEARCH_SOURCE_REGISTER.md` |
| — | PDF manifest | `PDF_RESEARCH_PROCESSING_MANIFEST.md` |
| — | Research queue | `SKILL_RESEARCH_QUEUE.md` (this file) |
| — | Maturity tracker | `SKILL_MATURITY_TRACKER.md` |
| — | Research log | `RESEARCH_AND_LEARNING_LOG.md` |
| — | Coverage matrix | `SKILLS_COVERAGE_MATRIX.md` |
| — | Changelog | `SKILL_CHANGELOG.md` |

---

**Queue Status:** 3/25 Critical items in progress, 22 pending. Next milestone: Complete methodology and tests for 3 core skills by 2026-12-10.

