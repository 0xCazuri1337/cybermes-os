# Methodology — Unrestricted File Upload

> Derived from 1 verified items. Regenerate with `python -m wks.methodgen --class file_upload --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** The server accepts an upload without constraining type, name, location or interpretation.

**References.** CWE-434 · A04:2021

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**File upload to RCE: bypass extension/MIME checks, upload webshell, execute via path traversal or direct access**

File upload RCE chain: (1) Extension bypass: shell.php.jpg, shell.php%00.jpg, shell.php., shell.php5, shell.phtml, shell.phar; (2) MIME type bypass: Content-Type: image/jpeg with PHP content; (3) Magic bytes bypass: GIF89a<?php system($_GET[cmd]); ?>; (4) Path traversal in filename: ../../var/www/shell.php; (5) Archive upload + Zip Slip: zip with ../shell.php; (6) SVG upload: <script> in SVG executed in browser context; (7) Polyglot files: valid image + valid script; (8) Double extension: shell.php.jpg.php on misconfigured Apache (AddHandler). Execution: direct access /uploads/shell.php, LFI include, log poisoning include, scheduled task execution. Detection: test extension/MIME/magic byte bypasses, test path traversal in filename, test polyglot files. Tools: upload scanner nuclei templates, custom upload testers. Mitigation: Validate file content (not just extension/MIME), store outside webroot, randomize filenames, disable execute on upload dir, scan content for malicious patterns.

- *Disproof:* Validate file content, store outside webroot, randomize filenames, disable execute on upload dir, scan for malicious patterns
- *Evidence:* high_confidence — [apache-double-ext](local://apache-double-ext); [owasp-file-upload](local://owasp-file-upload); [polyglot-files](local://polyglot-files)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## False-positive rejection

_No verified fp_rule items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Reconnaissance signals, Validation, False-positive rejection, Known bypasses, Chaining, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
