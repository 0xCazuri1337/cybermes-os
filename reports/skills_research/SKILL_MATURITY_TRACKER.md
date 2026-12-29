# Skill Maturity Tracker — CyberMes V3

**Generated:** 2026-12-03
**Mission:** §16.6 — Skill Maturity Tracker

---

## Maturity States

| State | Definition | Criteria |
|---|---|---|
| **Missing** | Skill does not exist | No SKILL.md, no references, no tests |
| **Researching** | Gap identified, research in progress | Research sources identified, extraction in progress |
| **Drafting** | Research complete, skill being written | Research complete, skill structure created |
| **Testing** | Skill written, validation in progress | Skill loads, tests pass, agent usability verified |
| **Mature** | Skill meets all maturity requirements | All 10 quality dimensions pass, tests pass, agent usable |
| **Blocked** | Cannot progress | Missing authority, dependency, or evidence |

---

## Current Skill States (20 Skills)

| Skill | Vulnerability Family | Current State | Previous Assessment | Current Assessment | Evidence Quality | Tests | Last Updated | Blockers |
|---|---|---|---|---|---|---|---|---|
| sqli | SQL Injection | Researching → **Drafting** | Template-only | Enhanced with PortSwigger 18 labs | PRIMARY (18 labs) | 0/5 | 2026-12-03 | Need methodology, tests, agent test |
| xss | Cross-Site Scripting | Researching → **Drafting** | Template-only | Enhanced with PortSwigger 30 labs | PRIMARY (30 labs) | 0/5 | 2026-12-03 | Need methodology, tests, agent test |
| ssrf | SSRF | Researching → **Drafting** | Template-only | Enhanced with PortSwigger 7 labs | PRIMARY (7 labs) | 0/5 | 2026-12-03 | Need methodology, tests, agent test |
| idor | IDOR/BOLA | Researching | Template-only | Template-only | None | 0 | — | Duplicate with BOLA |
| bola-testing | BOLA/API | Researching | Template-only | Template-only | None | 0 | — | Duplicate with IDOR |
| authz | AuthZ/PrivEsc | Researching | Template-only | Template-only | None | 0 | — | — |
| authn | Authentication | Researching | Template-only | Template-only | None | 0 | — | — |
| bizlogic | Business Logic | Researching | Template-only | Template-only | None | 0 | — | — |
| deser | Deserialization | Researching | Template-only | Template-only | None | 0 | — | — |
| ssti | SSTI | Researching | Template-only | Template-only | None | 0 | — | — |
| path_traversal | Path Traversal | Researching | Template-only | Template-only | None | 0 | — | — |
| file_upload | File Upload | Researching | Template-only | Template-only | None | 0 | — | — |
| graphql | GraphQL | Researching | Template-only | Template-only | None | 0 | — | — |
| host_header | Host Header | Researching | Template-only | Template-only | None | 0 | — | — |
| open_redirect | Open Redirect | Researching | Template-only | Template-only | None | 0 | — | — |
| api_trust | API Trust | Researching | Template-only | Template-only | None | 0 | — | — |
| deser | Deserialization | Researching | Template-only | Template-only | None | 0 | — | — |
| cloud-iam-deep | Cloud IAM | Researching | Template-only | Template-only | None | 0 | — | — |
| okta-attack | AD/Okta | Researching | Template-only | Template-only | None | 0 | — | — |
| ios-redteam-pipeline | iOS RedTeam | Researching | Template-only | Template-only | None | 0 | — | — |
| supply-chain-attack-recon | Supply Chain | Researching | Template-only | Template-only | None | 0 | — | — |

---

## Maturity Assessment Details

### SQL Injection (sqli) — Drafting
| Dimension | Score | Evidence | Gap |
|---|---|---|---|
| Technical Correctness | 8/10 | PortSwigger 18 labs | Need methodology doc |
| Coverage | 7/10 | 18 labs covered | Missing 2nd-order, ORM, NoSQL |
| Detection | 6/10 | Basic methodology | Need detailed fingerprinting |
| Exploitation | 8/10 | All 6 techniques | Need step-by-step for each |
| Validation | 7/10 | Criteria defined | Need test cases |
| Evidence | 9/10 | 18 labs primary | — |
| Chaining | 7/10 | 5 chains documented | Need more chains |
| Operational Usability | 5/10 | Skill loads | Need agent test |
| Regression Safety | 5/10 | No tests | Need test suite |
| Maintenance | 8/10 | Sources recorded | — |
| **Overall** | **7.2/10** | | |

### XSS — Drafting
| Dimension | Score | Evidence | Gap |
|---|---|---|---|
| Technical Correctness | 9/10 | 30 labs primary | — |
| Coverage | 8/10 | 30 labs, 3 types | Missing mXSS, XS-Leaks |
| Detection | 7/10 | Context analysis | Need automated detection |
| Exploitation | 9/10 | All contexts + chains | — |
| Validation | 8/10 | Criteria + chains | Need test cases |
| Evidence | 9/10 | 30 labs primary | — |
| Chaining | 9/10 | 4 chains documented | — |
| Operational Usability | 5/10 | Skill loads | Need agent test |
| Regression Safety | 5/10 | No tests | Need test suite |
| Maintenance | 8/10 | Sources recorded | — |
| **Overall** | **7.7/10** | | |

### SSRF — Drafting
| Dimension | Score | Evidence | Gap |
|---|---|---|---|
| Technical Correctness | 8/10 | 7 labs primary | Need more bypass detail |
| Coverage | 7/10 | 7 labs | Missing blind time, DNS rebinding |
| Detection | 7/10 | Filter analysis | Need automated |
| Exploitation | 8/10 | All techniques | Need protocol smuggling detail |
| Validation | 7/10 | Criteria defined | Need test cases |
| Evidence | 8/10 | 7 labs primary | — |
| Chaining | 9/10 | 8 chains documented | — |
| Operational Usability | 5/10 | Skill loads | Need agent test |
| Regression Safety | 5/10 | No tests | Need test suite |
| Maintenance | 8/10 | Sources recorded | — |
| **Overall** | **7.3/10** | | |

---

## Remaining Skills — Researching (Template Only)

All other 17 skills are in **Researching** state with template-only content:
- No research references
- No evidence records
- No methodology documents
- No test files
- No payload collections
- No chain documentation
- No agent usability testing

**Priority for next research cycle:** Command Injection, XXE, LFI/RFI, HTTP Request Smuggling, Cache Poisoning, CORS, JWT/OAuth, Business Logic

---

## Test Coverage

| Skill | Unit Tests | Integration Tests | Agent Tests | Regression Tests |
|---|---|---|---|---|
| sqli | 0 | 0 | 0 | 0 |
| xss | 0 | 0 | 0 | 0 |
| ssrf | 0 | 0 | 0 | 0 |
| All others | 0 | 0 | 0 | 0 |

**Test Infrastructure:** `tests/` contains framework tests only (quality engine, orchestration, persistence), no skill-specific tests.

---

## Next Actions

| Skill | Next Action | Target Date |
|---|---|---|
| sqli | Write methodology.md, create tests, agent usability test | 2026-12-10 |
| xss | Write methodology.md, create tests, agent usability test | 2026-12-10 |
| ssrf | Write methodology.md, create tests, agent usability test | 2026-12-10 |
| idor + bola | Merge skills, research variants | 2026-12-15 |
| cmd-inj | Create skill from scratch | 2026-12-15 |
| xxe | Create skill from scratch | 2026-12-15 |
| lfi/rfi | Create skill from scratch | 2026-12-15 |

---

## Blocker Tracking

| Skill | Blocker | Severity | Resolution Plan |
|---|---|---|---|
| All drafted skills | No agent usability testing | High | Schedule agent test runs |
| All drafted skills | No regression test suite | High | Create test framework |
| idor/bola | Duplicate skills | Medium | Merge into unified skill |
| Missing skills | No research started | Medium | Begin PortSwigger research |
| All skills | No evidence records in DB | High | Create evidence records |

---

## Maturity Timeline

| Milestone | Target | Status |
|---|---|---|
| 3 core skills (sqli, xss, ssrf) → Drafting | 2026-12-03 | ✅ Complete |
| 3 core skills → Testing | 2026-12-10 | 🔄 In Progress |
| 3 core skills → Mature | 2026-12-17 | ⏳ Pending |
| Merge idor+bola | 2026-12-15 | ⏳ Pending |
| 5 missing core skills created | 2026-12-20 | ⏳ Pending |
| All 20+ skills assessed | 2026-12-24 | ⏳ Pending |
| Regression test suite | 2026-12-24 | ⏳ Pending |
| Agent usability verified | 2026-12-24 | ⏳ Pending |

---

**Tracker Status:** Active — 3 skills in Drafting, 17 in Researching, 0 Mature
**Next Review:** 2026-12-10 (after methodology docs and test creation)
