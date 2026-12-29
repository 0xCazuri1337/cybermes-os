<!-- GENERATED from db/wks.db — do not edit -->
# Unrestricted File Upload

> surface: `web` · CWE: 434 · OWASP: A04:2021
> maturity: **researching** — 1 items, 1 supported, 0 FP rules, 0 chains

The server accepts an upload without constraining type, name, location or interpretation.

**Aliases:** file upload, unrestricted upload, web shell upload

## Technique

- **File upload to RCE: bypass extension/MIME checks, upload webshell, execute via path traversal or direct access**  
  `high_confidence` · score 0.835 · disproved by: Validate file content, store outside webroot, randomize filenames, disable execute on upload dir, scan for malicious patterns
  sources: <local://apache-double-ext> · <local://owasp-file-upload> · <local://polyglot-files> · <local://portswigger-file-upload> · <local://zip-slip-upload>

## Known gaps

Not yet satisfied: `items`, `supported_items`, `fp_rules`, `chain`, `skill`
