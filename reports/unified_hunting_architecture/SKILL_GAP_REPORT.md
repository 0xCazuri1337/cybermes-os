# Skill Gap Report — missing deps, wrong classifications, non-executable

**Scope:** Gaps found by reading all 485 `SKILL.md` files in full. "Missing dep" = strict skill-token reference with no matching `SKILL.md` (see dependency graph). "Wrong classification" = frontmatter/dir/body evidence contradicting the directory category or the owning skill. "Non-executable" = skill with no actionable steps/payload/gate (stub or template boilerplate only).

---

## 1. Missing dependencies (35 references, strict match)

A strict backtick/`owned by` skill-token scan was used (639 edges resolved; 35 unresolved). A naive backtick scan returns 1,467 hits, but ~98% are code tokens (`__proto__`, `role`, config keys, payload fragments) — not skill references. The 35 below are the actionable set:

| Referenced (missing) | Referenced from (example) | Type |
|---|---|---|
| `api-hunter` | `skills/capabilities/api/SKILL.md` | Name bug — file exists but frontmatter `name: api`, so `api-hunter` never resolves |
| `oauth-hunter` | `skills/capabilities/oauth/SKILL.md` | Name bug — file exists with `name: oauth` |
| `businesslogic-hunter`, `webcache-hunter`, `auth-hunter`, `authorization-hunter`, `idor-hunter`, `infodisclosure-hunter`, `accounttakeover-hunter` | category roots (`business-logic/SKILL.md`, `cache-poisoning/SKILL.md`, `identity/SKILL.md`, `info-disclosure/SKILL.md`) | Same name bug (11 mismatches total, §2) — consolidation lists cite the directory name, resolver must use frontmatter name |
| `hunt-subdomain-takeover` | `hunt-auth-bypass` | Renamed? Real file is `hunt-subdomain` (dir `skills/capabilities/recon/subdomains/hunt-subdomain`) — reference is stale |
| `hunt-zoho` | `redteam-mindset` | No such skill anywhere in tree — phantom reference |
| `hunt-cache-deception`, `hunt-authz`, `otp`, `session`, `graphql`, `authz`, `idor`, `spreet-*` | canonical roots (`identity`, `jwt`, `nosqli`, `sqli`, `cors`, `account-takeover`) | Short/alias names — no `SKILL.md` with that frontmatter id; canonical consolidation lists use shorthand that does not resolve |

Full per-skill unresolved map: `SKILL_DEPENDENCY_GRAPH.json` (`unresolved_refs_per_skill`).

## 2. Wrong classifications / name mismatches

### 2a. Frontmatter `name` ≠ directory (11 files) — resolver ambiguity

`skills/capabilities/api/rest/api-hunter` (`name: api`), `business-logic/businesslogic-hunter` (`name: businesslogic`), `cache-poisoning/webcache-hunter` (`name: webcache`), `identity/account-takeover/accounttakeover-hunter` (`name: accounttakeover`), `identity/account-takeover/Steal Web Session Cookie/` (`name: steal-web-session-cookie` — directory contains **spaces**), `identity/authentication/auth-hunter` (`name: auth`), `identity/authorization/authorization-hunter` (`name: authorization`), `identity/authorization/idor-hunter` (`name: idor-master`), `info-disclosure/infodisclosure-hunter` (`name: infodisclosure`), `oauth/oauth-hunter` (`name: oauth`), `xss/xss-hunter` (`name: xss`).

Effect: 3 of these create same-id collisions with canonical roots (`api`, `oauth`, `xss` — Overlap Report §1). The `Steal Web Session Cookie` directory with spaces will break any path-based loader that does not quote.

### 2b. Explicit delegation violated by scope creep

- **`hunt-api-misconfig`** (`skills/capabilities/api/api-authorization/hunt-api-misconfig/SKILL.md`) — frontmatter says JWT signature/crypto forging is *"owned by hunt-jwt-crypto"* and CORS misconfiguration is *"owned by hunt-cors"*, yet the file contains full JWT `alg:none` / RS256→HS256 confusion exploit sections and a CORS exploitation section. Delegation is declared but not honored — a router loading `hunt-api-misconfig` gets JWT+crypto+CORS content that belongs to `hunt-jwt-crypto` / `hunt-cors`, and those owning skills may be double-loaded.
- Similar self-declared boundaries elsewhere (`hunt-sqli` defers NoSQLi to `hunt-nosqli`; `hunt-rag-vector` defers to `hunt-llm-ai`; `hunt-cloud-misconfig` defers k8s to `hunt-k8s`) are respected in description but should be verified in body during Phase 2.

### 2c. Category placement

- `hunting-for-t1098-account-manipulation` filed under both `business-logic/` (28 KB playbook) and `redteam/ad/` (2.9 KB template) — same MITRE T1098, two categories (see Overlap §1d). The `business-logic` copy is the substantive one; `redteam/ad` is the template stub but carries the AD categorization. Neither placement is "wrong" alone; the duplication is the defect.
- `hunting-for-webshell-activity` (file-upload) appears in the highest-overlap cluster with AD detection templates — its body is a threat-hunting template, not a webshell-hunting playbook (only shared boilerplate is identical; technique content is webshell-specific). Flagged for Phase 2 content review, not a misclassification proven in Phase 1.

## 3. Non-executable / stub skills

**59 skills flagged stub-like** (full list in `.summary2.json: stub_like`): char_len < 3,500, OR template-boilerplate-only with no gate/proof section.

- Short files cluster in `redteam/ad/` and `redteam/supply-chain/` (2,373–3,500 chars): e.g. `performing-ssrf-vulnerability-exploitation` (2,373 chars — has payloads/steps but no gate), `performing-threat-emulation-with-atomic-red-team` (2,543), `hunting-for-anomalous-powershell-execution` (2,552), `detecting-supply-chain-attacks-in-ci-cd` (2,617), `hunting-credential-stuffing-attacks` (2,926), `detecting-malicious-scheduled-tasks-with-sysmon` (2,962), `hunting-for-cobalt-strike-beacons` (2,969).
- Template-boilerplate-flagged (no gate/proof): e.g. `detecting-kerberoasting-attacks`, `detecting-mimikatz-execution-patterns`, `detecting-pass-the-hash-attacks`, `conducting-domain-persistence-with-dcsync`, `conducting-internal-reconnaissance-with-bloodhound-ce` — all carry the shared "When to Use" boilerplate and no Validation/Gate/FP section.
- **259 / 485 skills have no gate/proof section at all** (no "Validation bar / Gate 0 / What counts as proof / False-positive" heading). All 70 generated web/network skills satisfy this (they all have Validation bar + False-positive sections), so the 259 are capability skills. A skill without a gate is executable as a *hunt procedure* but not as a *validated finding* — Phase 2 must decide whether the gate lives in the skill or in a shared reporting library.

## 4. Summary

| Gap class | Count | Worst examples |
|---|---|---|
| Missing deps (strict) | 35 refs | `hunt-zoho` (phantom), `hunt-subdomain-takeover` (stale name), 11 name-mismatch refs |
| Name ≠ directory | 11 files | `oauth-hunter`→`oauth`, `xss-hunter`→`xss`, `api-hunter`→`api` (collisions) |
| Delegation violated | 1 proven (`hunt-api-misconfig`), 3+ to verify | JWT/crypto + CORS sections inside `hunt-api-misconfig` |
| Stub-like (short/template, no gate) | 59 | `redteam/ad/*` template family |
| No gate/proof section | 259 / 485 | All capability skills without Validation/Gate/FP |
