# XSS Reference Case — Before/After Ownership Map

## Files compared
- `skills/web/xss/SKILL.md` (sha ee40be8bd65b)  vs  `skills/capabilities/xss/SKILL.md` (sha c187bd60d894)
- `skills/web/xss/CLASS.md` (sha 752e7420f970), `HUNT.md`, `topics/`, `assessment/`
- `capabilities/` has NO CLASS.md — only the executable playbook.
- Shared `xss/references/`: blind.md, csp-interactions.md, dom-clobbering-postmessage-sw-css.md,
  evidence-and-fp-rules.md, filter-bypass.md, dom.md, mutation-mxss.md, reflected.md, stored.md

## Ownership

| Concern | Owner |
|---|---|
| Canonical WKS / domain taxonomy (`CLASS.md`) | `skills/web/xss/CLASS.md` (sha 752e7420f970) |
| Executable capability playbook (`SKILL.md`) | `skills/capabilities/xss/SKILL.md` |
| Hunt procedure (`HUNT.md`) | `skills/web/xss/HUNT.md` |
| Specialized references (FP rules, CSP, DOM clobbering, evidence) | `skills/web/xss/references/*` |
| Generated evidence / FP rule corpus | `db/wks.db` (fp_case 88 rows) + `xss/references/evidence-and-fp-rules.md` |
| Operational workflow | `skills/web/xss/` (SKILL.md + HUNT.md + methodology) |

## Duplication found
- `skills/web/xss/` and `skills/capabilities/xss/SKILL.md` are DIFFERENT files
  (different shas) — intentional split, NOT duplication.
- Shared reference files (`blind.md`, `csp-interactions.md`, `dom-clobbering-...`,
  `evidence-and-fp-rules.md`, `filter-bypass.md`, `dom.md`, `mutation-mxss.md`,
  `reflected.md`, `stored.md`) exist under `skills/web/xss/references/` AND are
  re-linked/copied into `skills/web/testing-for-xss-vulnerabilities/.../references/`
  and `...-with-burpsuite/.../references/` and `xss/hunt-dom`, `xss/hunt-xss`,
  `xss/xss-hunter`. These are shared-library copies (same content), not independent
  knowledge — canonical owner is `skills/web/xss/references/`; the others are
  pointer/second copies.
- `xss/references/` files are also consumed by `xss/testing-for-xss-vulnerabilities-with-burpsuite`,
  `xss/hunt-xss`, `xss/xss-hunter` — the FP-rules + evidence+requirements corpus is
  the shared operational core of the XSS class.

## Rule generalized to every class/capability pair
- `web/<class>/CLASS.md` = canonical WKS knowledge (one owner).
- `capabilities/<class>/SKILL.md` = executable capability (how to use it).
- `web/<class>/references/` = specialized shared references (single owner).
- Never delete; convert secondary copies into pointers or keep as shared library.
- Do not merge `web/`, `network/`, `capabilities/` wholesale (different axes).
