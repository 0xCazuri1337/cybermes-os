# Methodology — XML External Entity Injection

> Derived from 1 verified items. Regenerate with `python -m wks.methodgen --class xxe --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** An XML parser resolves external or entity-expanded content the attacker controls.

**References.** CWE-611 · A05:2021

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**XXE to RCE: XML External Entity injection for file read, SSRF, and RCE via expect:// or PHP filter**

XXE (XML External Entity) injection enables file read, SSRF, and RCE. Attack vectors: (1) File read: <!ENTITY xxe SYSTEM "file:///etc/passwd">; (2) SSRF: <!ENTITY xxe SYSTEM "http://internal/admin">; (3) RCE via expect:// (PHP): <!ENTITY xxe SYSTEM "expect://id">; (4) RCE via php://filter: <!ENTITY xxe SYSTEM "php://filter/convert.base64-encode/resource=/etc/passwd">; (5) Blind XXE: out-of-band via DNS/HTTP exfiltration; (6) XInclude: <xi:include href="file:///etc/passwd" parse="text"/>; (7) SVG XXE: SVG files processed as XML; (8) DOCX/ODT XXE: Office documents are ZIP+XML. Detection: test external entity resolution, test expect:// wrapper, test blind XXE with DNS callbacks. Tools: XXEinjector, xxe nuclei templates, custom XXE payloads. Mitigation: Disable external entities (XMLParser.setFeature), disable DTDs, use safe parsers, input validation, restrict network access.

- *Disproof:* Disable external entities, disable DTDs, use safe parsers, input validation, restrict network access
- *Evidence:* high_confidence — [blind-xxe](local://blind-xxe); [owasp-xxe](local://owasp-xxe); [portswigger-xxe](local://portswigger-xxe)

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
