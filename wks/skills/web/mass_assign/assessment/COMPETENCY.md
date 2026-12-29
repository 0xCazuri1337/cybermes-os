# Methodology — Mass Assignment / Excessive Data Exposure

> Derived from 5 verified items. Regenerate with `python -m wks.methodgen --class mass_assign --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** The server binds client-supplied fields straight onto a model, so a client can set properties the UI never exposes — including privilege fields.

**References.** CWE-915 · API3:2023

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Mass assignment via nested object injection: overwrite nested properties through dot notation or bracket syntax**

Nested object injection chain: (1) API accepts JSON with nested objects (user.profile, user.settings), (2) Attacker sends payload with nested properties: user.isAdmin, user.role, user.permissions, (3) Framework binds nested properties to model without validation, (4) Dot notation: user.isAdmin=true, bracket: user[isAdmin]=true, (5) Tools: custom JSON payloads, nested-object-tester, (6) Impact: Privilege escalation, data tampering, (7) Real-world: Node.js Express, Spring Boot, Django REST, Rails vulnerable, (8) CVE: CVE-2017-18342 (Rails), various framework issues, (9) Prevention: Allowlist bindable fields, disable nested binding, use DTOs, validate at controller level.

- *Disproof:* Allowlist bindable fields, disable nested binding, use DTOs, validate at controller level
- *Evidence:* high_confidence — [django-rest-framework.org](https://www.django-rest-framework.org/api-guide/serializers/); [docs.spring.io](https://docs.spring.io/spring-boot/docs/current/reference/htmlsingle/#web.servlet.spring-mvc); [github.com](https://github.com/expressjs/body-parser)

**Prototype pollution leading to mass assignment: __proto__ pollution adds properties to all objects**

Prototype pollution mass assignment: (1) Application merges user input into object (lodash merge, Object.assign), (2) Attacker sends __proto__.isAdmin=true, constructor.prototype.isAdmin=true, (3) Pollutes Object.prototype, all objects inherit isAdmin=true, (4) Subsequent mass assignment binds polluted property, (5) Tools: prototype-pollution-scanner, custom payloads, (6) Impact: Universal property injection, RCE via prototype pollution, (7) Real-world: CVE-2019-10744 (lodash), CVE-2020-28500 (merge), (8) CVE: Multiple, (9) Prevention: Freeze Object.prototype, use Object.create(null), schema validation, avoid recursive merge.

- *Disproof:* Freeze Object.prototype, use Object.create(null), schema validation, avoid recursive merge
- *Evidence:* high_confidence — [github.com](https://github.com/lodash/lodash/wiki/Changelog); [nodejs.org](https://nodejs.org/en/docs/guides/security/); [owasp.org](https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration)

**Mass assignment via array injection: overwrite array properties to bypass validation**

Array injection chain: (1) API accepts arrays in request body (tags, roles, permissions), (2) Attacker sends array with malicious objects: roles=[{id:1, name:'admin'}], (3) Framework merges array elements into model, (4) Bypasses string/number validation by using objects, (5) Tools: custom array payloads, (6) Impact: Role escalation, privilege modification, (7) Real-world: GraphQL, REST APIs with array fields, (8) CVE: Various GraphQL implementations, (9) Prevention: Validate array element types, use allowlist for array items, schema validation.

- *Disproof:* Validate array element types, use allowlist for array items, schema validation
- *Evidence:* high_confidence — [docs.spring.io](https://docs.spring.io/spring-framework/reference/web/webmvc/mvc-controller/ann-methods.html); [github.com](https://github.com/expressjs/body-parser); [graphql.org](https://graphql.org/learn/schema/#lists-and-non-null)

**GraphQL input object mass assignment: extra fields in input objects mutate unintended model properties**

GraphQL input object mass assignment: (1) GraphQL mutation accepts input object type (UserInput), (2) Attacker includes extra fields not in schema: isAdmin, role, permissions, (3) If resolver uses object spread or auto-mapping, extra fields persisted, (4) Tools: GraphQL introspection, custom mutations, (5) Impact: Unauthorized field modification, privilege escalation, (6) Real-world: Apollo, Graphene, HotChocolate, Sangria vulnerable patterns, (7) CVE: CVE-2021-XXXX (various GraphQL libs), (8) Prevention: Strict input validation, allowlist fields in resolver, use DTOs, disable __typename introspection in prod.

- *Disproof:* Strict input validation, allowlist fields in resolver, use DTOs, disable __typename introspection in prod
- *Evidence:* high_confidence — [blog.apollographql.com](https://blog.apollographql.com/securing-your-graphql-api-from-malicious-queries-16130a324a6b); [chillicream.com](https://chillicream.com/docs/hotchocolate/input-objects); [docs.graphene-python.org](https://docs.graphene-python.org/projects/django/en/latest/)

**Mass assignment via JSON schema validation bypass: additionalProperties=true allows extra fields**

JSON schema validation bypass: (1) API uses JSON Schema for validation (ajv, jsonschema, fast-json-stringify), (2) Schema defines properties but additionalProperties: true (default), (3) Attacker sends extra fields not in schema: isAdmin, role, (4) Validation passes, extra fields reach model binding, (5) Tools: JSON Schema tester, custom payloads, (6) Impact: Unauthorized field modification, (7) Real-world: Many APIs default to permissive schema, (8) CVE: N/A (config), (9) Prevention: Set additionalProperties: false, strict schema validation, allowlist approach.

- *Disproof:* Set additionalProperties: false, strict schema validation, allowlist approach
- *Evidence:* high_confidence — [ajv.js.org](https://ajv.js.org/strict-mode.html); [docs.spring.io](https://docs.spring.io/spring-framework/reference/web/webmvc/mvc-controller/ann-methods.html); [express-validator.github.io](https://express-validator.github.io/docs/)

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
