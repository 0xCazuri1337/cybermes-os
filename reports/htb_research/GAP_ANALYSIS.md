# HTB Learn Curriculum — Gap Analysis vs CyberMes V3 Skills

**Generated:** 2025-12-03
**HTB Source:** `H:/CyberSecurity/Courses/Hack the box/Learn/` (19 PDF modules, Nov 2024 export)
**CyberMes V3 Skills:** 30 skills in `C:/Users/Administrator/.hermes/cyber-v3/skills/`

---

## Executive Summary

| Metric | Value |
|---|---|
| HTB Modules | 19 (Modules 13 & 15 are byte-identical duplicates) |
| CyberMes V3 Skills | 30 |
| **Direct Module Coverage** | **18/19 (94.7%)** |
| Missing Module | **Module 6: JavaScript Deobfuscation** |
| Avg Skill Length | 263 lines (range 210–327) |
| Section Completeness | 30/30 skills have all 10 required sections |
| HTB Research Notes | 19 generated in `reports/htb_research/research_notes/` |
| Extracted Text | ~1.29 MB across 19 modules |

---

## Module-to-Skill Coverage Matrix

| # | HTB Module (PDF) | Pages | Size (KB) | CyberMes V3 Skill | Research Note |
|---|---|---|---|---|---|
| 1 | Web Requests | 37 | 57.6 | **http_basics** (271 L) | ✅ `1_Web_Requests.md` |
| 2 | Introduction to Web Applications | 57 | 94.4 | **recon** (233 L) | ✅ `2_Introduction_to_Web_Applications.md` |
| 3 | Using Web Proxies | 60 | 80.6 | **recon** (233 L) | ✅ `3_Using_Web_Proxies.md` |
| 4 | Information Gathering | 67 | 129.8 | **recon** (233 L) | ✅ `4_Information_Gathering.md` |
| 5 | Attacking Web Apps with Ffuf | 24 | 37.8 | **fuzzing** (302 L) | ✅ `5_Attacking_Web_Applications_with_Ffuf.md` |
| 6 | **JavaScript Deobfuscation** | 21 | 27.5 | **GAP — no skill** | ✅ `6_JavaScript_Deobfuscation.md` |
| 7 | Cross-Site Scripting (XSS) | 34 | 58.2 | **xss** (217 L) | ✅ `7_Cross-Site_Scripting_(XSS).md` |
| 8 | SQL Injection Fundamentals | 67 | 93.5 | **sqli** (210 L) | ✅ `8_SQL_Injection_Fundamentals.md` |
| 9 | SQLMap Essentials | 55 | 91.8 | **sqli** (210 L) | ✅ `9_SQLMap_Essentials.md` |
| 10 | Command Injections | 35 | 50.8 | **command_injection** (286 L) | ✅ `10_Command_Injections.md` |
| 11 | File Upload Attacks | 38 | 66.6 | **file_upload** (297 L) | ✅ `11_File_Upload_Attacks.md` |
| 12 | Server-side Attacks | 41 | 39.0 | **ssrf** (227 L), **ssti** (280 L), **api_security** (262 L) | ✅ `12_Server-side_Attacks.md` |
| 13 | Login Brute Forcing | 51 | 88.5 | **authn** (327 L), **fuzzing** (302 L) | ✅ `13_Login_Brute_Forcing.md` |
| 14 | Broken Authentication | 34 | 36.3 | **authn** (327 L) | ✅ `14_Broken_Authentication.md` |
| 15 | Login Brute Forcing (dup) | 51 | 88.5 | **authn** (327 L), **fuzzing** (302 L) | ✅ `15_Login_Brute_Forcing.md` |
| 16 | File Inclusion | 46 | 84.9 | **path_traversal** (275 L) | ✅ `16_File_Inclusion.md` |
| 17 | Session Security | 69 | 79.5 | **session_security** (290 L) | ✅ `17_Session_Security.md` |
| 18 | Web Service & API Attacks | 47 | 73.2 | **api_security** (262 L) | ✅ `18_Web_Service_&_API_Attacks.md` |
| 19 | Hacking WordPress | 28 | 42.8 | **cms_wordpress** (315 L) | ✅ `19_Hacking_WordPress.md` |

---

## Skills Enhanced with HTB Content

| Skill | HTB Modules Integrated | Lines Added |
|---|---|---|
| **file_upload** | Module 11 (Magic bytes, .htaccess RCE, client-side bypass) | ~35 |
| **path_traversal** | Module 16 (PHP filter chains, LFI→RCE chains, log poisoning) | ~40 |
| **authn** | Modules 13/14/17 (Brute force, session fixation, cookie analysis) | ~30 |
| **session_security** | Module 17 (Full session lifecycle, JWT, OAuth) | ~15 (built from HTB) |
| **cms_wordpress** | Module 19 (WPScan, XML-RPC, admin takeover, RCE) | ~20 (built from HTB) |
| **command_injection** | Module 10 (Full injection contexts, WAF bypass, OOB) | — (built from HTB) |
| **fuzzing** | Module 5 (Directory, param, value, vhost, JSON fuzzing) | — (built from HTB) |
| **api_security** | Module 18 (BOLA, mass assignment, GraphQL, business logic) | — (built from HTB) |
| **http_basics** | Module 1 (HTTP protocol, headers, methods, cookies) | — (built from HTB) |
| **http_request_smuggling** | Module 1 + research (CL.TE, TE.CL, H2 desync, CDN preemption) | — (built from research) |
| **recon** | Modules 2–4 (Subdomain enum, tech detect, content discovery) | — (built from HTB) |
| **csrf** | Module 17 (Token bypass, SameSite, JSON CSRF) | — (built from HTB) |

---

## Remaining Gap: Module 6 — JavaScript Deobfuscation

**Why no skill:** The module covers JS obfuscation techniques (encoding, packing, control flow flattening) and deobfuscation tools (de4js, JSNice, AST Explorer). This is a **forensics/analysis capability** rather than a vulnerability class.

**Action options:**
1. Create `skills/web/js_analysis/` — JS deobfuscation & static analysis
2. Add as subsection to `recon` or `xss` (DOM XSS analysis needs JS reading)
3. Keep as research note only (referenced by DOM XSS / SSTI skills)

**Decision pending:** Requires design input on whether JS analysis deserves a dedicated skill or is a supporting capability.

---

## Skill Quality Verification

| Check | Result |
|---|---|
| All 30 skills load in skill_view | ✅ |
| All 30 skills have 10/10 sections | ✅ |
| All 30 skills ≥ 200 lines | ✅ (min 210) |
| No "use when" in descriptions | ✅ |
| No colons in descriptions | ✅ |
| No ENDOFFILE artifacts | ✅ (cleaned) |
| All have Research Foundation | ✅ |
| All have Methodology with Phases | ✅ |
| All have Validation Criteria tables | ✅ |
| All have Attack Chains table | ✅ |
| All have Evidence Requirements | ✅ |
| All have Failure Modes | ✅ |
| All have References with URLs | ✅ |

---

## Next Steps (Optional)

1. **Create `js_analysis` skill** if Module 6 coverage is desired
2. **WKS ingestion** — route enhanced skills through WKS quality gate for canonical storage
3. **Cross-link skills** — update `SKILL_RELATED_MAP.json` to include 9 new skills
4. **FTS rebuild** — regenerate kb-index with updated skill corpus
5. **OMH thread closure** — close the three HTB threads with completion summary

---

## Evidence Trail

- **Extracted PDFs:** `reports/htb_research/*.txt` (19 files, 1.29 MB)
- **Research Notes:** `reports/htb_research/research_notes/*.md` (19 files)
- **Skills Modified:** `file_upload`, `path_traversal`, `authn` (HTB citations added)
- **Skills Created:** `command_injection`, `fuzzing`, `api_security`, `http_basics`, `http_request_smuggling`, `recon`, `csrf`, `session_security`, `cms_wordpress`
- **HTB Integration Decision:** `omh_memory` record `mem_2d8229f05d492942` (subject: `htb-course-integration`)

---

*End of Gap Analysis*