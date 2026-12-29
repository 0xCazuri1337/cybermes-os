# Research and Learning Log — CyberMes V3

**Generated:** 2026-12-03
**Mission:** §16.8 — Research and Learning Log

---

## Research Activity Log

| Date | Research ID | Source | Vulnerability Class | Findings | Evidence Status | Confidence |
|---|---|---|---|---|---|---|
| 2026-12-03 | RSR-001 | PortSwigger WSA — SQLi | SQL Injection | 18 labs documented: Classic, UNION, Blind (Boolean/Time/OOB), DB Enum, Error-based, WAF bypass, Second-order | VERIFIED (primary) | HIGH |
| 2026-12-03 | RSR-002 | PortSwigger WSA — XSS | Cross-Site Scripting | 30 labs: Reflected (7), Stored (3), DOM (10), Filter bypass (12), CSP bypass (3), AngularJS (3), Impact chains (4) | VERIFIED (primary) | HIGH |
| 2026-12-03 | RSR-003 | PortSwigger WSA — SSRF | SSRF | 7 labs: Basic (2), Filter bypass (2), Blind OOB (1), Shellshock (1), Whitelist bypass (1) + learning path | VERIFIED (primary) | HIGH |
| 2026-12-03 | RSR-004 | HackerOne Hacktivity | All | Disclosed reports for SQLi, XSS, SSRF, IDOR, BOLA, Auth bypass | PENDING | — |
| 2026-12-03 | RSR-005 | Bugcrowd VRT | All | Vulnerability classification, severity guidelines | PENDING | — |
| 2026-12-03 | RSR-006 | Pentester Land | All | Writeup patterns, bypass techniques, impact chains | PENDING | — |
| 2026-12-03 | RSR-007 | WebHackList Evidence | All | Browser-based evidence collection methodology | PENDING | — |
| 2026-12-03 | RSR-008 | CTBB Writeups | All | CTF→real-world mapping | PENDING | — |
| 2026-12-03 | RSR-009 | Awesome Bug Bounty Writeups | All | Discovery index | PENDING | — |
| 2026-12-03 | RSR-010 | SecurityCipher | All | Additional writeups | PENDING | — |
| 2026-12-03 | RSR-011 | HTB PDFs (291) | All | Technique extraction, CTF mapping | PENDING | — |
| 2026-12-04 | RSR-012 | User sources + OWASP/MITRE/HackTricks | Web/API/identity/infra (13) | 13 skill classes authored with verified references; classes include cache deception, CRLF, XXE, NoSQL, WebSocket, mass assignment, OTP, rate limit, EOL software, subdomain takeover | VERIFIED (references HTTP <400) | HIGH |
| 2026-12-04 | RSR-013 | User sources + MITRE/HackTricks | Active Directory (15) | 15 AD classes authored: enumeration, Kerberos, NTLM, delegation, ACL abuse, ADCS, GPO, trust abuse, credential access, pass-the-hash, password attacks, Windows privesc (token/service/hijack) | VERIFIED (references HTTP <400) | HIGH |
| 2026-12-04 | RSR-014 | User sources + MITRE/HackTricks | Network/post-exploitation (15) | 15 network classes authored: DNS, service enumeration, SMB, RDP, WinRM, LDAP, internal recon, lateral movement, pivoting, segmentation, Linux privesc, container escape, exposed services/RMM | VERIFIED (references HTTP <400) | HIGH |

---

## Key Findings Summary

### SQL Injection (RSR-001)
- **18 labs** covering: Classic In-Band (2), UNION (4), DB Enum (4), Blind Boolean (2), Blind Time (2), OOB (2), WAF Bypass (1), Error-Based (1), Second-order (0)
- **Gap:** Second-order SQLi, ORM Injection, NoSQL Injection not covered
- **Key Techniques:** UNION column enumeration, DB fingerprinting, Blind extraction (Boolean/Time/OOB), XML encoding WAF bypass, Error-based extraction

### XSS (RSR-002)
- **30 labs** covering: Reflected (7), Stored (3), DOM (10), Filter bypass (12), CSP bypass (3), AngularJS (3), Impact chains (4)
- **Gap:** Mutation XSS (mXSS), XS-Leaks, WebSocket XSS, PostMessage XSS
- **Key Techniques:** Context-specific payloads, 12+ filter bypasses, 3 CSP bypasses, AngularJS sandbox escapes, 4 impact chains (cookie theft, credential capture, CSRF bypass, CSP bypass)

### SSRF (RSR-003)
- **7 labs** + learning path: Basic (2), Filter bypass blacklist (1), Filter bypass whitelist (1), Blind OOB (1), Shellshock (1), Whitelist bypass (1)
- **Gap:** Blind time-based, DNS rebinding detail, PDF/SSRF, SVG/SSRF, XXE→SSRF
- **Key Techniques:** Alt IPs/hostnames for blacklist, credential injection/DNS rebinding for whitelist, gopher/dict for Redis/Memcached RCE, Shellshock via Referer, cloud metadata (AWS/GCP/Azure), protocol smuggling (gopher/dict)

---

## Negative Findings / Failed Techniques

| Technique | Context | Why It Failed | Lesson |
|---|---|---|---|
| Second-order SQLi | PortSwigger labs | No labs covering this | Need separate research from HackerOne/Bugcrowd |
| ORM Injection | PortSwigger labs | Not covered | Separate research needed |
| NoSQL Injection | PortSwigger labs | Not covered | Separate skill needed |
| Blind Time-based SSRF | PortSwigger labs | No labs covering time-based blind | Need research from other sources |
| DNS Rebinding | PortSwigger | Only mentioned, no lab | Need detailed setup from other sources |
| PDF/SSRF | PortSwigger | Not covered | Need research from other sources |
| SVG/SSRF | PortSwigger | Not covered | Need research from other sources |

---

## Decisions Made

| Decision | Rationale | Date |
|---|---|---|
| Prioritize SQLi, XSS, SSRF first | Highest impact, most labs, critical for bug bounty | 2026-12-03 |
| Merge IDOR + BOLA skills | Functional overlap, same root cause | 2026-12-03 |
| Use PortSwigger as primary source | Reproducible labs, authoritative, structured | 2026-12-03 |
| Defer HackerOne/Bugcrowd | Need authentication, rate limits | 2026-12-03 |
| Classify HTB PDFs as CTF-specific first | Avoid false generalization | 2026-12-03 |

---

## Open Questions

1. How many HTB PDFs contain REAL_WORLD_GENERALIZABLE techniques vs CTF-specific?
2. What is the optimal merge strategy for IDOR + BOLA skills?
3. Which HackerOne reports have the highest technical detail for SQLi/XSS/SSRF?
4. What is the current state of the `capabilities/` directory — are there existing recon capabilities to leverage?
5. How to handle rate limits on HackerOne/Bugcrowd APIs?

---

## Next Research Actions

1. **Immediate (Week 1):** Complete PortSwigger research for SQLi, XSS, SSRF → DONE
2. **Week 1-2:** Create reference directories, methodology files, payload collections for SQLi, XSS, SSRF
3. **Week 2:** Begin HackerOne Hacktivity scraping (with rate limiting)
4. **Week 2-3:** Process HTB PDFs (pilot 10 PDFs first)
4. **Week 3:** Research missing skills (Command Injection, XXE, LFI/RFI, HTTP Smuggling)
5. **Week 3-4:** Build vulnerability chains documentation

---

## Source Quality Tracking

| Source | Classification | Access Verified | Extraction Complete | Notes |
|---|---|---|---|---|
| PortSwigger SQLi | PRIMARY | ✅ | ✅ | 18 labs |
| PortSwigger XSS | PRIMARY | ✅ | ✅ | 30 labs |
| PortSwigger SSRF | PRIMARY | ✅ | ✅ | 7 labs |
| HackerOne | PRIMARY | ✅ | ⏳ | Rate limited |
| Bugcrowd | PRIMARY | ✅ | ⏳ | VRT + disclosures |
| Medium | SECONDARY | ✅ | ⏳ | Tag search |
| Pentester Land | STRONG_SECONDARY | ✅ | ⏳ | Writeups |
| WebHackList | PRIMARY | ⚠️ Browser | ⏳ | Needs browser tool |
| CTBB | SECONDARY | ✅ | ⏳ | CTF mapping needed |
| Awesome BB Writeups | SECONDARY | ✅ | ⏳ | Index only |
| SecurityCipher | SECONDARY | ✅ | ⏳ | Writeups |
| HTB PDFs (291) | MIXED | ✅ | ⏳ | Manifest created |

---

## Methodology Validation

Each research output follows the extraction framework from Mission §6:
1. Technical concept ✅
2. Vulnerability class ✅
3. Root cause ✅
4. Attack prerequisites ✅
5. Affected components ✅
6. Discovery indicators ✅
7. Testing methodology ✅
8. Exploitation conditions ✅
9. Validation method ✅
10. Security impact ✅
11. Common false positives ✅
12. Bypass and variant techniques ✅
13. Limitations ✅
14. Remediation context ✅
15. Related vulnerabilities ✅
16. Potential attack chains ✅
17. Supporting evidence ✅
18. Source provenance ✅
19. Confidence and verification status ✅

---

**Log Status:** Active — Research in progress for Phase C (Research)
**Next Update:** After HackerOne/Bugcrowd initial extraction and HTB PDF pilot processing
