# Skills Coverage Matrix — CyberMes V3

**Generated:** 2026-12-03
**Mission:** §16.2 — Skills Coverage Matrix

---

## Coverage Overview

| Metric | Value |
|---|---|
| Total Skills | 20 |
| Skills with Research | 3 (15%) |
| Skills with Methodology | 3 (15%) |
| Skills with Tests | 0 (0%) |
| Skills with Evidence | 3 (15%) |
| Skills with Chains | 3 (15%) |
| Skills Mature | 0 (0%) |

---

## Web Application Security Coverage

| Vulnerability Family | Mission Taxonomy | Skill Exists | Research Status | Evidence | Methodology | Tests | Maturity | Gap |
|---|---|---|---|---|---|---|---|---|
| SQL Injection | ✅ | ✅ sqli | ✅ Complete (18 labs) | PRIMARY | ✅ Complete | ❌ | Drafting | 2nd-order, ORM, NoSQL |
| XSS | ✅ | ✅ xss | ✅ Complete (30 labs) | PRIMARY | ✅ Complete | ❌ | Drafting | mXSS, XS-Leaks, WebSocket |
| SSRF | ✅ | ✅ ssrf | ✅ Complete (7 labs) | PRIMARY | ✅ Complete | ❌ | Drafting | Blind time, DNS rebinding, PDF/SVG |
| NoSQL Injection | ✅ | ❌ | — | — | — | — | Missing | Create skill |
| Command Injection | ✅ | ❌ | — | — | — | — | Missing | Create skill |
| XXE | ✅ | ❌ | — | — | — | — | Missing | Create skill |
| SSTI | ✅ | ✅ ssti | Template only | — | — | — | Researching | All techniques |
| File Upload | ✅ | ✅ file_upload | Template only | — | — | — | Researching | All techniques |
| Path Traversal | ✅ | ✅ path_traversal | Template only | — | — | — | Researching | All techniques |
| LFI/RFI | ✅ | ❌ | — | — | — | — | Missing | Create skill |
| Open Redirect | ✅ | ✅ open_redirect | Template only | — | — | — | Researching | All techniques |
| HTTP Request Smuggling | ✅ | ❌ | — | — | — | — | Missing | Create skill |
| Cache Poisoning | ✅ | ❌ | — | — | — | — | Missing | Create skill |
| Cache Deception | ✅ | ❌ | — | — | — | — | Missing | Create skill |
| Host Header | ✅ | ✅ host_header | Template only | — | — | — | Researching | All techniques |
| CORS | ✅ | ❌ | — | — | — | — | Missing | Create skill |
| Clickjacking | ✅ | ❌ | — | — | — | — | Missing | Create skill |
| Race Conditions | ✅ | ❌ | — | — | — | — | Missing | Create skill |
| Business Logic | ✅ | ✅ bizlogic | Template only | — | — | — | Researching | All techniques |
| IDOR/BOLA | ✅ | ✅ idor, bola-testing | Template only | — | — | — | Researching | Merge + variants |
| AuthZ/PrivEsc | ✅ | ✅ authz | Template only | — | — | — | Researching | All techniques |
| AuthN/Session | ✅ | ✅ authn | Template only | — | — | — | Researching | All techniques |
| ATO | ✅ | ❌ | — | — | — | — | Missing | Create skill |
| Password Reset | ✅ | ❌ | — | — | — | — | Missing | Create skill |
| OAuth/OIDC | ✅ | ❌ | — | — | — | — | Missing | Create skill |
| JWT | ✅ | ❌ | — | — | — | — | Missing | Create skill |
| SAML | ✅ | ❌ | — | — | — | — | Missing | Create skill |
| WebSocket | ✅ | ❌ | — | — | — | — | Missing | Create skill |
| GraphQL | ✅ | ✅ graphql | Template only | — | — | — | Researching | All techniques |
| Prototype Pollution | ✅ | ❌ | — | — | — | — | Missing | Create skill |
| DOM Clobbering | ✅ | ❌ | — | — | — | — | Missing | Create skill |
| Client-Side Security | ✅ | ❌ | — | — | — | — | Missing | Create skill |
| PostMessage | ✅ | ❌ | — | — | — | — | Missing | Create skill |
| Web Cache | ✅ | ❌ | — | — | — | — | Missing | Create skill |
| Info Disclosure | ✅ | ❌ | — | — | — | — | Missing | Create skill |
| Misconfiguration | ✅ | ❌ | — | — | — | — | Missing | Create skill |
| Subdomain Takeover | ✅ | ❌ | — | — | — | — | Missing | Create skill |

**Web Coverage: 13/35 families have skills (37%), 3 with research (9%)**

---

## API Security Coverage

| Vulnerability Family | Mission Taxonomy | Skill Exists | Research Status | Maturity | Gap |
|---|---|---|---|---|---|
| REST API Security | ✅ | ❌ | — | Missing | Create skill |
| GraphQL Security | ✅ | ✅ graphql | Template only | Researching | All techniques |
| SOAP/XML Security | ✅ | ❌ | — | Missing | Create skill |
| API AuthN | ✅ | ❌ | — | Missing | Create skill |
| API AuthZ | ✅ | ❌ | — | Missing | Create skill |
| BOLA | ✅ | ✅ bola-testing | Template only | Researching | Merge with IDOR |
| BFLA | ✅ | ❌ | — | Missing | Create skill |
| BOPLA | ✅ | ❌ | — | Missing | Create skill |
| Mass Assignment | ✅ | ❌ | — | Missing | Create skill |
| Excessive Data Exposure | ✅ | ❌ | — | Missing | Create skill |
| Rate Limiting | ✅ | ❌ | — | Missing | Create skill |
| Resource Consumption | ✅ | ❌ | — | Missing | Create skill |
| API Versioning | ✅ | ❌ | — | Missing | Create skill |
| API Business Logic | ✅ | ❌ | — | Missing | Create skill |
| API Chaining | ✅ | ❌ | — | Missing | Create skill |
| Improper Inventory | ✅ | ❌ | — | Missing | Create skill |
| Webhook Security | ✅ | ❌ | — | Missing | Create skill |
| API Key Exposure | ✅ | ❌ | — | Missing | Create skill |
| OAuth API Vulns | ✅ | ❌ | — | Missing | Create skill |

**API Coverage: 1/19 families have skills (5%)**

---

## Advanced Testing Coverage

| Area | Mission Taxonomy | Skill Exists | Research Status | Maturity | Gap |
|---|---|---|---|---|---|
| Multi-step Chains | ✅ | ⚠️ Partial (3 skills) | Documented for 3 skills | Drafting | Need for all skills |
| Auth→AuthZ Chains | ✅ | ⚠️ Partial | Documented for SQLi, XSS, SSRF | Drafting | Need for all |
| Client→Server Chains | ✅ | ⚠️ Partial | XSS→Server, SQLi→SSRF | Drafting | Need for all |
| SSRF→Internal Impact | ✅ | ✅ SSRF | 8 chains documented | Drafting | — |
| InfoDisclosure→ATO | ✅ | ❌ | — | Missing | Create chain |
| Race Condition Chains | ✅ | ❌ | — | Missing | Create skill |
| Cross-tenant Isolation | ✅ | ❌ | — | Missing | Create skill |
| Multi-user Business Logic | ✅ | ❌ | — | Missing | Create skill |
| Cloud/Storage Exposure | ✅ | ❌ | — | Missing | Create skill |
| CI/CD Security | ✅ | ❌ | — | Missing | Create skill |
| Infra Misconfiguration | ✅ | ❌ | — | Missing | Create skill |
| DNS/Asset Vulns | ✅ | ❌ | — | Missing | Create skill |
| Mobile API | ✅ | ❌ | — | Missing | Create skill |

**Advanced Coverage: ~10%**

---

## Offensive/RedTeam Coverage

| Family | Mission Taxonomy | Skill Exists | Research Status | Maturity | Gap |
|---|---|---|---|---|---|
| Cloud IAM | ✅ | ✅ cloud-iam-deep | Template only | Researching | All techniques |
| AD/Okta Attack | ✅ | ✅ okta-attack | Template only | Researching | All techniques |
| iOS RedTeam | ✅ | ✅ ios-redteam-pipeline | Template only | Researching | All techniques |
| Supply Chain Recon | ✅ | ✅ supply-chain-attack-recon | Template only | Researching | All techniques |

**RedTeam Coverage: 4/4 skills exist but all template-only**

---

## Coverage by Skill State

| State | Count | Skills |
|---|---|---|
| Missing | 19 | NoSQL, CMDi, XXE, LFI/RFI, Open Redirect (has), Smuggling, Cache Poisoning, Cache Deception, CORS, Clickjacking, Race, ATO, Password Reset, OAuth, JWT, SAML, WebSocket, Prototype Pollution, DOM Clobbering, Client-Side, PostMessage, Web Cache, Info Disclosure, Misconfig, Subdomain Takeover, REST API, GraphQL (has), SOAP, API AuthN/Z, BFLA, BOPLA, Mass Assignment, Data Exposure, Rate Limiting, Resource Consumption, API Versioning, API BizLogic, API Chaining, Inventory, Webhook, API Key, OAuth API, Chains, Auth→AuthZ, Client→Server, SSRF→Internal (has), InfoDisc→ATO, Race Chains, Cross-tenant, Multi-user, Cloud/Storage, CI/CD, Infra, DNS/Asset, Mobile API |
| Researching | 17 | All existing 20 skills (3 with research, 14 template-only) |
| Drafting | 3 | sqli, xss, ssrf |
| Testing | 0 | — |
| Mature | 0 | — |
| Blocked | 0 | — |

**Note:** "Missing" count includes families in mission taxonomy without any skill. Some "Researching" skills are the same as "Missing" families that have placeholder skills.

---

## Priority Gap Analysis

### Critical (Must Have for Bug Bounty)
| Gap | Priority | Reason |
|---|---|---|
| Command Injection | 1 | High impact, common |
| XXE | 1 | High impact, file read/SSRF |
| LFI/RFI | 1 | High impact, common |
| HTTP Request Smuggling | 1 | High impact, protocol-level |
| Cache Poisoning/Deception | 1 | High impact, protocol-level |
| CORS | 1 | Common, client-side impact |
| Race Conditions | 1 | High impact, business logic |
| ATO | 1 | Highest impact, direct money |
| OAuth/OIDC/JWT/SAML | 1 | Modern auth, high value |
| API Security Suite | 1 | Modern apps, high value |

### High (Important for Coverage)
| Gap | Priority | Reason |
|---|---|---|
| HTTP Request Smuggling | 2 | Protocol-level, growing |
| WebSocket | 2 | Modern apps |
| GraphQL (enhance) | 2 | Growing adoption |
| Business Logic (enhance) | 2 | High value, low automation |
| IDOR/BOLA merge | 2 | Duplicate, missing variants |
| AuthZ/AuthN enhance | 2 | Core auth |

### Medium (Completeness)
| Gap | Priority | Reason |
|---|---|---|
| Clickjacking | 3 | Lower impact |
| Race Conditions | 3 | Niche |
| Subdomain Takeover | 3 | Recon-adjacent |
| Mobile API | 3 | Niche |
| CI/CD Security | 3 | Infra-focused |

---

## Coverage Improvement Plan

### Phase 1 (Week 1-2): Core Web Skills
- [ ] Enhance sqli, xss, ssrf to Mature
- [ ] Merge idor + bola-testing
- [ ] Create methodology docs for 3 skills
- [ ] Create test suites for 3 skills

### Phase 2 (Week 2-3): Missing Critical Skills
- [ ] Create Command Injection skill
- [ ] Create XXE skill
- [ ] Create LFI/RFI skill
- [ ] Create HTTP Request Smuggling skill
- [ ] Create Cache Poisoning/Deception skill

### Phase 3 (Week 3-4): API & Auth Suite
- [ ] Create REST API Security skill
- [ ] Create GraphQL Security skill (enhance existing)
- [ ] Create ATO skill
- [ ] Create OAuth/OIDC/JWT/SAML skills
- [ ] Create API AuthZ/BOLA/BFLA skills

### Phase 4 (Week 4+): Advanced & Chains
- [ ] Create HTTP Request Smuggling skill
- [ ] Create Cache Poisoning/Deception skill
- [ ] Create Race Conditions skill
- [ ] Document chains for all skills
- [ ] Build test suite for all skills
- [ ] Agent usability testing for all skills

---

## Coverage Metrics Target

| Metric | Current | Target (Week 4) |
|---|---|---|
| Mission Taxonomy Coverage | ~25% | >80% |
| Skills with Research | 15% | 100% |
| Skills with Methodology | 15% | 100% |
| Skills with Tests | 0% | >80% |
| Skills with Evidence | 15% | 100% |
| Skills with Chains | 15% | 100% |
| Skills Mature | 0% | >50% |
| Critical Gaps Resolved | 0% | 100% |

---

**Matrix Status:** Baseline established. Next update after Phase 1 completion.
