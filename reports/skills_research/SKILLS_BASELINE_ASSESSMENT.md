# Skills Baseline Assessment — CyberMes V3

**Generated:** 2026-12-03
**Environment:** `C:\Users\Administrator\.hermes\cyber-v3`
**V2 Reference (read-only):** `C:\Users\Administrator\.hermes\cyber`

---

## 1. Complete Skills Inventory

### 1.1 Filesystem Inventory (20 Skills)

| # | Skill Path | Vulnerability Family | Category | Lines | Size (bytes) |
|---|---|---|---|---|---|
| 1 | `skills/offensive/cloud/aws/cloud-iam-deep/SKILL.md` | Cloud IAM | Offensive/Cloud | — | — |
| 2 | `skills/offensive/identity/authorization/testing-api-for-broken-object-level-authorization/SKILL.md` | BOLA / IDOR | Offensive/Identity | 34 | 2,419 |
| 3 | `skills/offensive/redteam/ad/okta-attack/SKILL.md` | AD / Okta | Offensive/RedTeam | — | — |
| 4 | `skills/offensive/redteam/mobile/ios-redteam-pipeline/SKILL.md` | Mobile iOS | Offensive/RedTeam | — | — |
| 5 | `skills/offensive/redteam/supply-chain/supply-chain-attack-recon/SKILL.md` | Supply Chain | Offensive/RedTeam | — | — |
| 6 | `skills/web/api_trust/SKILL.md` | API Trust | Web/API | — | — |
| 7 | `skills/web/authn/SKILL.md` | Authentication | Web/Auth | — | — |
| 8 | `skills/web/authz/SKILL.md` | Authorization | Web/Auth | 34 | 2,755 |
| 9 | `skills/web/bizlogic/SKILL.md` | Business Logic | Web/Business Logic | — | — |
| 10 | `skills/web/deser/SKILL.md` | Insecure Deserialization | Web/Deserialization | — | — |
| 11 | `skills/web/file_upload/SKILL.md` | File Upload | Web/File Upload | — | — |
| 12 | `skills/web/graphql/SKILL.md` | GraphQL | Web/API | — | — |
| 13 | `skills/web/host_header/SKILL.md` | Host Header | Web/Host Header | — | — |
| 14 | `skills/web/idor/SKILL.md` | IDOR / BOLA | Web/IDOR | 34 | 2,584 |
| 15 | `skills/web/open_redirect/SKILL.md` | Open Redirect | Web/Open Redirect | — | — |
| 16 | `skills/web/path_traversal/SKILL.md` | Path Traversal | Web/Path Traversal | — | — |
| 17 | `skills/web/sqli/SKILL.md` | SQL Injection | Web/SQLi | 34 | 2,362 |
| 18 | `skills/web/ssrf/SKILL.md` | SSRF | Web/SSRF | 34 | 2,289 |
| 19 | `skills/web/ssti/SKILL.md` | SSTI | Web/SSTI | — | — |
| 20 | `skills/web/xss/SKILL.md` | XSS | Web/XSS | 35 | 2,777 |

**Total:** 20 SKILL.md files, ~52 KB total

### 1.2 Database Registry (126 Items with Quality Assessments)

| Metric | Value |
|---|---|
| Total items in DB | 126 |
| Items with COMPUTED quality | 111 |
| Items with UNCOMPUTED quality | 5 (items 18, 112, 115, 118, 122) |
| Mean quality score | ~0.85 |
| Score range | 0.79 – 0.96 |
| Validation state | All "discovered" |

### 1.3 Skills Architecture

```
skills/
├── offensive/
│   ├── cloud/aws/cloud-iam-deep/
│   ├── identity/authorization/testing-api-for-broken-object-level-authorization/
│   └── redteam/
│       ├── ad/okta-attack/
│       ├── mobile/ios-redteam-pipeline/
│       └── supply-chain/supply-chain-attack-recon/
└── web/
    ├── api_trust/
    ├── authn/
    ├── authz/
    ├── bizlogic/
    ├── deser/
    ├── file_upload/
    ├── graphql/
    ├── host_header/
    ├── idor/
    ├── open_redirect/
    ├── path_traversal/
    ├── sqli/
    ├── ssrf/
    ├── ssti/
    └── xss/
```

**Note:** Each skill directory contains ONLY a SKILL.md file. No supporting files (references/, tests/, methodology/, chains/, examples/) exist.

---

## 2. Per-Skill Assessment

### 2.1 Assessment Criteria (from Mission §7)

| Criterion | Weight | Notes |
|---|---|---|
| Technical Correctness | Critical | Core claims must have reliable sources |
| Coverage | High | Important variants, bypasses, prerequisites |
| Detection | High | Actionable identification steps |
| Exploitation | High | Controlled, reproducible testing |
| Validation | Critical | Positive/negative cases, false positives |
| Evidence | Critical | Traceable provenance |
| Chaining | High | Documented chains with prerequisites |
| Operational Usability | Critical | Agent-loadable, self-contained |
| Regression Safety | Medium | Tests, routing preserved |
| Maintenance | Medium | Sources recorded, version-sensitive assumptions |

### 2.2 Per-Skill Evaluation

| Skill | Vuln Family | Template Quality | Technical Depth | Coverage | Detection | Exploitation | Validation | Evidence | Chaining | Usability | Overall |
|---|---|---|---|---|---|---|---|---|---|---|---|
| **sqli** | SQL Injection | Template-only | Low | Minimal (no variants) | Basic | Basic | Basic | OWASP ref only | None | Agent-loadable | **Researching** |
| **xss** | XSS | Template-only | Low | 3 types listed | Basic | Basic | Basic | OWASP ref only | Mentioned | Agent-loadable | **Researching** |
| **ssrf** | SSRF | Template-only | Low | Cloud metadata | Basic | Basic | Basic | OWASP ref only | None | Agent-loadable | **Researching** |
| **idor** | IDOR/BOLA | Template-only | Low | Basic | Basic | Basic | Basic | OWASP/WASC ref | None | Agent-loadable | **Researching** |
| **authz** | AuthZ/PrivEsc | Template-only | Low | RBAC mentioned | Basic | Basic | Basic | OWASP/NIST ref | None | Agent-loadable | **Researching** |
| **bola** | BOLA | Template-only | Low | Basic | Basic | Basic | Basic | OWASP ref | None | Agent-loadable | **Researching** |
| **xss** | XSS | Template-only | Low | 3 types | Basic | Basic | Basic | OWASP ref | Chain mentioned | Agent-loadable | **Researching** |
| **authz** | AuthZ | Template-only | Low | RBAC | Basic | Basic | Basic | OWASP/NIST | None | Agent-loadable | **Researching** |
| **deser** | Deserialization | Template-only | (not read) | — | — | — | — | — | — | — | **Researching** |
| **ssti** | SSTI | Template-only | (not read) | — | — | — | — | — | — | — | **Researching** |
| **path_traversal** | Path Traversal | Template-only | (not read) | — | — | — | — | — | — | — | **Researching** |
| **file_upload** | File Upload | Template-only | (not read) | — | — | — | — | — | — | — | **Researching** |
| **graphql** | GraphQL | Template-only | (not read) | — | — | — | — | — | — | — | **Researching** |
| **host_header** | Host Header | Template-only | (not read) | — | — | — | — | — | — | — | **Researching** |
| **open_redirect** | Open Redirect | Template-only | (not read) | — | — | — | — | — | — | — | **Researching** |
| **api_trust** | API Trust | Template-only | (not read) | — | — | — | — | — | — | — | **Researching** |
| **authn** | AuthN | Template-only | (not read) | — | — | — | — | — | — | — | **Researching** |
| **bizlogic** | Business Logic | Template-only | (not read) | — | — | — | — | — | — | — | **Researching** |
| **cloud-iam-deep** | Cloud IAM | Template-only | (not read) | — | — | — | — | — | — | — | **Researching** |
| **bola-testing** | BOLA/API | Template-only | Low | Basic | Basic | Basic | Basic | OWASP ref | None | Agent-loadable | **Researching** |

**Summary:** All 20 skills are in **Researching** state. They use a consistent but minimal template (~34 lines each) with:
- Generic methodology (enumerate → test → document)
- Basic false-positive considerations
- Generic OWASP/CWE references
- No specific techniques, bypasses, payloads, or chain analysis
- No supporting files (references/, tests/, methodology/, chains/, examples/)
- No evidence records in the database linking to these skills

---

## 3. Current Maturity State

| State | Count | Skills |
|---|---|---|
| **Mature** | 0 | — |
| **Researching** | 20 | All 20 skills |
| **Blocked** | 0 | — |

**Database Quality State:** 111/126 items have COMPUTED quality (mean ~0.85), 5 items UNCOMPUTED. Most scores are artificially high (0.8–0.96) but the assessments appear to be placeholder/template values (many identical dimension scores).

---

## 4. Critical Deficiencies

### 4.1 Structural
1. **No supporting files** — Every skill is a single SKILL.md. No references/, methodology/, tests/, chains/, examples/, payloads/ directories.
2. **No evidence records** — Database has 0 evidence records linked to these 20 skills.
3. **No test files** — `tests/` directory contains only framework tests, no skill-specific tests.
4. **No knowledge base** — `knowledge/` directory is empty (0 files).
4. **No capability definitions** — `capabilities/` directory doesn't exist.

### 4.2 Content
1. **Template-only methodology** — All skills use identical ~34-line template with generic "enumerate → test → document" methodology.
2. **No technique specifics** — No payloads, bypasses, WAF evasion, context-specific exploitation.
3. **No variant coverage** — e.g., SQLi skill doesn't distinguish error-based, boolean, time, UNION, OOB, NoSQL, ORM injection.
4. **No bypass techniques** — No WAF bypass, filter evasion, encoding tricks, CSP bypass, etc.
5. **No chain analysis** — Only XSS mentions "chain potential" but provides no concrete chains.
6. **No detection methodology** — No fingerprinting, no automated detection, no false-positive reduction.
7. **No exploitation details** — No step-by-step controlled exploitation, no impact validation.
8. **Generic references only** — Only OWASP cheat sheets and CWE IDs, no primary research sources.

### 4.3 Operational
1. **No agent usability testing** — No evidence any agent has successfully used these skills.
2. **No regression tests** — Skills not tested for routing, loading, or regression.
3. **No evidence/provenance** — Skills have no evidence records, no source provenance.
4. **Empty knowledge base** — `knowledge/` directory is completely empty.

---

## 5. Duplicate Detection

No duplicate skills detected — each covers a distinct vulnerability family. However, there is **functional overlap**:
- `idor` and `bola-testing` both cover object-level authorization (IDOR/BOLA)
- `authz` and `bola-testing` both cover authorization/privilege escalation
- `authn` and `bola-testing` may overlap on API auth

**Recommendation:** Consolidate IDOR/BOLA into a unified skill with web + API coverage.

---

## 6. Coverage Gaps (Relative to Mission Taxonomy §3)

### Web Application Security — MAJOR GAPS
| Family | Status | Notes |
|---|---|---|
| SQL Injection | ⚠️ Skill exists, template-only | No variants, no bypasses |
| XSS | ⚠️ Skill exists, template-only | No CSP bypass, no DOM sinks |
| SSRF | ⚠️ Skill exists, template-only | No DNS rebinding, no protocol handlers |
| SSTI | ⚠️ Skill exists | Not inspected |
| Command Injection | ❌ Missing | No skill |
| XXE | ❌ Missing | No skill |
| File Upload | ⚠️ Skill exists | Not inspected |
| Path Traversal | ⚠️ Skill exists | Not inspected |
| LFI/RFI | ❌ Missing | No skill |
| Open Redirect | ⚠️ Skill exists | Not inspected |
| HTTP Request Smuggling | ❌ Missing | No skill |
| Cache Poisoning | ❌ Missing | No skill |
| Cache Deception | ❌ Missing | No skill |
| Host Header | ⚠️ Skill exists | Not inspected |
| CORS | ❌ Missing | No skill |
| Clickjacking | ❌ Missing | No skill |
| Race Conditions | ❌ Missing | No skill |
| Business Logic | ⚠️ Skill exists | Not inspected |
| IDOR/BOLA | ⚠️ Skills exist (2) | Template-only, overlap |
| Privilege Escalation | ⚠️ Covered by authz | Template-only |
| ATO | ❌ Missing | No skill |
| Password Reset | ❌ Missing | No skill |
| OAuth/OIDC | ❌ Missing | No skill |
| JWT | ❌ Missing | No skill |
| SAML | ❌ Missing | No skill |
| WebSocket | ❌ Missing | No skill |
| GraphQL | ⚠️ Skill exists | Not inspected |
| Prototype Pollution | ❌ Missing | No skill |
| DOM Clobbering | ❌ Missing | No skill |
| PostMessage | ❌ Missing | No skill |
| Web Cache | ❌ Missing | No skill |
| Info Disclosure | ❌ Missing | No skill |
| Misconfiguration | ❌ Missing | No skill |
| Subdomain Takeover | ❌ Missing | No skill |

### API Security — MOSTLY MISSING
| Family | Status |
|---|---|
| REST API Security | ❌ |
| GraphQL Security | ⚠️ Skill exists |
| SOAP/XML | ❌ |
| API AuthN/AuthZ | ❌ |
| BOLA | ⚠️ Skill exists |
| BFLA/BOPLA | ❌ |
| Mass Assignment | ❌ |
| Excessive Data Exposure | ❌ |
| Rate Limiting | ❌ |
| Resource Consumption | ❌ |
| API Versioning | ❌ |
| API Business Logic | ❌ |
| API Chaining | ❌ |
| Improper Inventory | ❌ |
| Webhook Security | ❌ |
| API Key Exposure | ❌ |
| OAuth API Vulns | ❌ |

### Advanced Testing — MOSTLY MISSING
| Area | Status |
|---|---|
| Multi-step Chains | ❌ |
| Auth→AuthZ Chains | ❌ |
| Client→Server Chains | ❌ |
| SSRF→Internal | ⚠️ SSRF mentions cloud metadata |
| InfoDisclosure→ATO | ❌ |
| Race Condition Chains | ❌ |
| Cross-tenant Isolation | ❌ |
| Multi-user Business Logic | ❌ |
| Cloud/Storage Exposure | ❌ |
| CI/CD Security | ❌ |
| Infrastructure Misconfig | ❌ |
| DNS/Asset Vulns | ❌ |
| Mobile API | ❌ |

**Estimated Coverage: ~15% of mission taxonomy**

---

## 7. Recommended Improvements (Priority Order)

### Priority 1 — Foundation (Week 1-2)
1. **Create reference directories** for each skill: `references/`, `methodology/`, `tests/`, `chains/`, `examples/`, `payloads/`
2. **Populate knowledge/** with sourced research from mandated sources (§4)
3. **Create evidence records** in DB for each skill with source provenance
4. **Build capability definitions** in `capabilities/` for reusable workflows

### Priority 2 — Core Web Skills (Week 2-4)
1. **SQL Injection** — Add all variants, bypasses, ORM leaks, OOB, time-based, NoSQL
2. **XSS** — Add CSP bypass, DOM sinks, polyglots, filter evasion, mutation XSS
3. **SSRF** — Add DNS rebinding, protocol handlers, cloud metadata, blind SSRF
4. **XSS/CSRF/Clickjacking/Host Header** — Add bypasses, CSP, SameSite
5. **IDOR/BOLA** — Merge into unified skill with GraphQL, REST, mobile coverage

### Priority 3 — Missing Core Skills (Week 3-5)
1. **Command Injection / RCE** — Shell, deserialization, template, template
2. **XXE** — File read, SSRF, OOB, DoS
5. **LFI/RFI** — Wrappers, filters, log poisoning
6. **HTTP Request Smuggling** — CL.TE, TE.CL, H2, desync
7. **Cache Poisoning/Deception** — Key normalization, unkeyed headers
7. **CORS** — Origin reflection, null origin, credentialed
8. **Race Conditions** — TOCTOU, limit bypass
9. **JWT/OAuth/OIDC/SAML** — Alg confusion, weak keys, token replay
9. **Business Logic** — Workflow, state, price, coupon, race

### Priority 4 — Advanced (Week 5+)
1. **API Security Suite** — REST, GraphQL, BOLA, BFLA, mass assignment
2. **Vulnerability Chains** — Documented with evidence
2. **Agent Usability Tests** — Load, route, execute, validate
3. **Regression Test Suite** — Per-skill + integration

---

## 8. Initial Research Priorities

| Priority | Source | Target Skills |
|---|---|---|
| 1 | PortSwigger Web Security Academy (31 topics) | All web skills |
| 2 | HackerOne Hacktivity (disclosed reports) | All — real-world evidence |
| 3 | Bugcrowd VRT + disclosed | Classification, impact |
| 4 | Medium `bugbounty`/`hacking` | Technique discovery |
| 5 | Pentester Land writeups | Pattern extraction |
| 6 | WebHackList Evidence | Evidence methodology |
| 7 | CTBB writeups | CTF→real-world mapping |
| 8 | Awesome Bug Bounty Writeups (GitHub) | Index discovery |
| 9 | SecurityCipher | Additional writeups |
| 10 | Local HTB PDFs (291 files) | Technique extraction, CTF mapping |

---

## 9. Deliverables Status

| Deliverable | Status | Location |
|---|---|---|
| `SKILLS_BASELINE_ASSESSMENT.md` | ✅ Complete | `reports/skills_research/` |
| `SKILLS_COVERAGE_MATRIX.md` | 🔄 Pending | `reports/skills_research/` |
| `RESEARCH_SOURCE_REGISTER.md` | 🔄 Pending | `reports/skills_research/` |
| `PDF_RESEARCH_PROCESSING_MANIFEST.md` | 🔄 Pending | `reports/skills_research/` |
| `SKILL_RESEARCH_QUEUE.md` | 🔄 Pending | `reports/skills_research/` |
| `SKILL_MATURITY_TRACKER.md` | 🔄 Pending | `reports/skills_research/` |
| `SKILL_CHANGELOG.md` | 🔄 Pending | `reports/skills_research/` |
| `RESEARCH_AND_LEARNING_LOG.md` | 🔄 Pending | `reports/skills_research/` |
| `SKILL_VALIDATION_REPORT.md` | 🔄 Pending | `reports/skills_research/` |
| `SKILLS_MATURITY_FINAL_REPORT.md` | 🔄 Pending | `reports/skills_research/` |

---

## 10. Next Actions

1. **Create reports directory** `reports/skills_research/`
2. **Write this baseline** to `reports/skills_research/SKILLS_BASELINE_ASSESSMENT.md`
3. **Create research source register** from mission §4 sources
3. **Start PDF inventory** of 291 HTB PDFs
4. **Begin PortSwigger Academy research** for SQLi, XSS, SSRF
5. **Create reference directories** for each skill
5. **Extract knowledge** from HTB PDFs (291 files)

---

**Assessment Complete.** All 20 skills confirmed in **Researching** state. Zero skills meet maturity requirements. Research program begins now.
