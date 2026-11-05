# Skill Overlap Report — duplicates / overlapping / orphaned / unreachable

**Method:** Every `SKILL.md` was read in full (485 files, 6,829,859 bytes via `wc -c`). Duplicates were judged by **content** (TF-IDF cosine on cleaned token streams + shared-line diff of top pairs + SHA-256 exact-hash check), **never by keyword or shared topic**. No exact-duplicate files exist (SHA-256 checked for all 485). Thresholds: cosine ≥ 0.70 = near-duplicate candidates (2 pairs), 0.50–0.70 = strong overlap cluster (93 pairs), 0.35–0.50 = same-domain topical overlap (403 pairs).

---

## 1. Same-skill-id collisions (true duplicates — same frontmatter `name`, different files)

These 5 ids resolve ambiguously by name. File evidence:

### 1a. `api` — canonical capability vs `api-hunter` (name bug)

- `skills/capabilities/api/SKILL.md` — `name: api`, "Canonical API security capability… Consolidates 35 sub-skills."
- `skills/capabilities/api/rest/api-hunter/SKILL.md` — `name: api` (**directory is `api-hunter`**), "Advanced API hunting…"

Two skills claim the same id; the `api-hunter` file's frontmatter is wrong (its directory says `api-hunter`).

### 1b. `oauth` — canonical capability vs `oauth-hunter` (name bug)

- `skills/capabilities/oauth/SKILL.md` — `name: oauth`, canonical (14 consolidated sub-skills listed in backticks).
- `skills/capabilities/oauth/oauth-hunter/SKILL.md` — `name: oauth` (**directory is `oauth-hunter`**), "OAuth 2.0 and OpenID Connect hunting…"

### 1c. `xss` — canonical capability vs `xss-hunter` (name bug)

- `skills/capabilities/xss/SKILL.md` — `name: xss`, canonical (CWE-79, OWASP A03:2021, report_count 174).
- `skills/capabilities/xss/xss-hunter/SKILL.md` — `name: xss` (**directory is `xss-hunter`**), "DOM-based, stored, and reflected patterns…"

### 1d. `hunting-for-t1098-account-manipulation` — same id, divergent content (2.9 KB vs 28.1 KB)

- `skills/capabilities/redteam/ad/hunting-for-t1098-account-manipulation/SKILL.md` — 2,920 chars: short threat-hunting template (Overview / When to Use / Steps / Expected Output).
- `skills/capabilities/business-logic/hunting-for-t1098-account-manipulation/SKILL.md` — 28,102 chars: full playbook.

Same MITRE technique, same id, ~10× size difference. The two must be merged or one retired in Phase 2; as-is a resolver returning either file produces very different hunts.

### 1e. `hunting-for-process-injection-techniques` — same id, divergent content (2.8 KB vs 26.5 KB)

- `skills/capabilities/redteam/ad/hunting-for-process-injection-techniques/SKILL.md` — 2,864 chars: short template.
- `skills/capabilities/redteam/process-inject/detection/hunting-for-process-injection-techniques/SKILL.md` — 26,490 chars: full detection playbook.

Same pattern as 1d.

## 2. Content overlap (TF-IDF cosine) — template boilerplate vs true intent duplicates

### 2a. Template-boilerplate cluster (cosine 0.62–0.75) — shared boilerplate, NOT interchangeable

The 2 highest pairs:

| cosine | A | B |
|---|---|---|
| 0.7509 | `detecting-mimikatz-execution-patterns` | `detecting-pass-the-hash-attacks` |
| 0.7063 | `detecting-kerberoasting-attacks` | `detecting-mimikatz-execution-patterns` |

File evidence (shared lines, both files ~3.6 KB chars): 25 identical lines — all generic "When to Use" bullets ("After threat intelligence indicates active campaigns using these techniques", "During incident response to scope compromise…", "During periodic security assessments and purple team exercises"). The detection-specific content differs (T1003 Mimikatz command-line/LSASS patterns vs T1550.002 NTLM Type-3 logon analysis). The same 25-line boilerplate is shared across the whole `detecting-*` / `hunting-for-*` redteam/ad template family (e.g. `hunting-for-scheduled-task-persistence` × `hunting-for-webshell-activity`, cosine 0.6886, same shared lines). **Verdict: generated-template siblings, not duplicates** — Phase 2 should dedupe the boilerplate into a shared template rather than merge these skills.

### 2b. Genuine intent-overlap clusters (same hunting intent, multiple skills)

Judged by content (purpose + body), not keywords:

- **Mass assignment (3 skills):** `exploiting-mass-assignment-in-rest-apis`, `testing-api-for-mass-assignment-vulnerability`, `hunt-api-misconfig` (mass-assignment section). All teach injecting `role/isAdmin` into profile/update endpoints. Overlapping intent; `hunt-api-misconfig` additionally covers prototype pollution + HTTP verb tampering.
- **JWT (3 skills):** `testing-for-json-web-token-vulnerabilities` × `testing-jwt-token-security` (cosine 0.6424 — highest non-template pair; two generic JWT-test skills with shared structure) + `exploiting-jwt-algorithm-confusion-attack` (cosine 0.6311 vs the first).
- **SQLi technique (4 skills):** `hunt-sqli`, `exploiting-sql-injection-vulnerabilities`, `exploiting-sql-injection-with-sqlmap`, `performing-second-order-sql-injection` (+ generated `web/sqli`). sqlmap variants overlap heavily (tool-driven vs technique-driven views of the same class).
- **BloodHound (2 skills, cosine 0.6844):** `conducting-internal-reconnaissance-with-bloodhound-ce` × `exploiting-active-directory-with-bloodhound` — shared MITRE T1016/T1033/T1069.002 lines; one is recon, one is exploitation — complementary, but the BloodHound collection step is duplicated.
- **iOS assessment (2 skills, cosine 0.6482):** `analyzing-ios-app-security-with-objection` × `performing-ios-app-security-assessment` — tool-specific vs general views of the same assessment.
- **LOLBins (2 skills, cosine 0.6706):** `hunting-for-living-off-the-land-binaries` × `hunting-for-lolbins-execution-in-endpoint-logs` — near-siblings (hunt vs log-detection framing).

Histogram: 2 pairs ≥ 0.70, 93 pairs 0.50–0.70, 403 pairs 0.35–0.50. Full pair list and shared-line evidence are in the inventory run artifacts (`.summary.json` / `.summary2.json`, top-14 pairs with shared-line counts).

## 3. Orphaned / unreachable

Reference graph: 639 strict edges; indegree counts which skills another skill names in a Related/consolidation backtick list.

- **186 capability skills have indegree 0** (no other skill names them). This does **not** mean unreachable: the dispatch model is (a) generated class skills load via `python -m wks.cli search --class-id <class>`, and (b) capability skills load by description trigger ("Use when hunting X…"). Indegree-0 is a *discoverability* gap — these skills are invisible to Related-chains and consolidation indexes, so a router following cross-references will never reach them.
- **Canonical roots** (`skills/capabilities/api/SKILL.md`, `oauth/SKILL.md`, `xss/SKILL.md`, and category roots like `business-logic/`, `identity/`) are intentional entry points (they `Consolidates N sub-skills` and preserve `references/` for rollback) and are reachable by category, not by reference.
- **hunt-dispatch** (`skills/capabilities/recon/attack-surface/hunt-dispatch/SKILL.md`) is the `/hunt` orchestrator loader (404-baseline → fingerprint → platform-skill routing). It is the intended entry point for redteam/WAPT skill sets, not a hunt skill itself.

## 4. Summary

| Finding | Count | Type |
|---|---|---|
| Same frontmatter id, 2+ files | 5 ids (`api`, `oauth`, `xss`, t1098, process-injection) | True duplicates / name bugs |
| Exact file duplicates (SHA-256) | 0 | None |
| TF-IDF pairs ≥ 0.70 | 2 | Template boilerplate (+ t1098/process-injection size-divergent pair handled above) |
| TF-IDF pairs 0.50–0.70 | 93 | Template family + intent clusters (§2b) |
| Caps with indegree 0 | 186 / 415 | Discoverability orphans (see above) |
