<!-- GENERATED from db/wks.db — do not edit -->
# XML External Entity Injection

> surface: `web` · CWE: 611 · OWASP: A05:2021
> maturity: **researching** — 1 items, 1 supported, 0 FP rules, 0 chains

An XML parser resolves external or entity-expanded content the attacker controls.

**Aliases:** xxe, xml external entity, blxxe

## Technique

- **XXE to RCE: XML External Entity injection for file read, SSRF, and RCE via expect:// or PHP filter**  
  `high_confidence` · score 0.8625 · disproved by: Disable external entities, disable DTDs, use safe parsers, input validation, restrict network access
  sources: <local://blind-xxe> · <local://owasp-xxe> · <local://portswigger-xxe> · <local://xxe-rce-expect> · <local://xxeinjector-tool>

## Known gaps

Not yet satisfied: `items`, `supported_items`, `fp_rules`, `chain`, `skill`
