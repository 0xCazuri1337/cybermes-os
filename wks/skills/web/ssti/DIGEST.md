<!-- GENERATED from db/wks.db — do not edit -->
# Server-Side Template Injection

> surface: `web` · CWE: CWE-1336 · OWASP: A03:2021
> maturity: **researching** — 1 items, 1 supported, 0 FP rules, 0 chains

Untrusted input is compiled by the template engine rather than treated as data, so the engine's expression language executes.

**Aliases:** ssti, server side template injection, template injection, jinja2 ssti, twig template injection

## Technique

- **Server-Side Template Injection (SSTI): user input in template rendering leads to RCE (Jinja2, Twig, Freemarker, Velocity, Smarty, ERB)**  
  `high_confidence` · score 0.8625 · disproved by: Sandbox template engines, no user input in templates, use logic-less templates, disable dangerous functions
  sources: <local://jinja2-ssti> · <local://owasp-ssti> · <local://portswigger-ssti> · <local://tplmap-tool> · <local://twig-ssti>

## Known gaps

Not yet satisfied: `items`, `supported_items`, `fp_rules`, `chain`, `skill`
