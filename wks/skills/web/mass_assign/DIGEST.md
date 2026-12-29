<!-- GENERATED from db/wks.db — do not edit -->
# Mass Assignment / Excessive Data Exposure

> surface: `api` · CWE: CWE-915 · OWASP: API3:2023
> maturity: **researching** — 5 items, 5 supported, 0 FP rules, 0 chains

The server binds client-supplied fields straight onto a model, so a client can set properties the UI never exposes — including privilege fields.

**Aliases:** mass assignment, excessive data exposure, over posting, unintended json properties, graphql over fetch

## Technique

- **Mass assignment via nested object injection: overwrite nested properties through dot notation or bracket syntax**  
  `high_confidence` · score 0.8625 · disproved by: Allowlist bindable fields, disable nested binding, use DTOs, validate at controller level
  sources: <https://docs.spring.io/spring-boot/docs/current/reference/htmlsingle/#web.servlet.spring-mvc> · <https://github.com/expressjs/body-parser> · <https://guides.rubyonrails.org/action_controller_overview.html#strong-parameters> · <https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration> · <https://www.django-rest-framework.org/api-guide/serializers/>
- **Prototype pollution leading to mass assignment: __proto__ pollution adds properties to all objects**  
  `high_confidence` · score 0.8625 · disproved by: Freeze Object.prototype, use Object.create(null), schema validation, avoid recursive merge
  sources: <https://github.com/lodash/lodash/wiki/Changelog> · <https://github.com/yeoman/merge> · <https://nodejs.org/en/docs/guides/security/> · <https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration> · <https://portswigger.net/web-security/prototype-pollution>
- **Mass assignment via array injection: overwrite array properties to bypass validation**  
  `high_confidence` · score 0.854 · disproved by: Validate array element types, use allowlist for array items, schema validation
  sources: <https://docs.spring.io/spring-framework/reference/web/webmvc/mvc-controller/ann-methods.html> · <https://github.com/expressjs/body-parser> · <https://graphql.org/learn/schema/#lists-and-non-null> · <https://json-schema.org/understanding-json-schema/reference/array.html> · <https://owasp.org/www-project-api-security/>
- **GraphQL input object mass assignment: extra fields in input objects mutate unintended model properties**  
  `high_confidence` · score 0.835 · disproved by: Strict input validation, allowlist fields in resolver, use DTOs, disable __typename introspection in prod
  sources: <https://blog.apollographql.com/securing-your-graphql-api-from-malicious-queries-16130a324a6b> · <https://chillicream.com/docs/hotchocolate/input-objects> · <https://docs.graphene-python.org/projects/django/en/latest/> · <https://graphql.org/security/> · <https://sangria-graphql.github.io/learn/#input-objects>
- **Mass assignment via JSON schema validation bypass: additionalProperties=true allows extra fields**  
  `high_confidence` · score 0.8265 · disproved by: Set additionalProperties: false, strict schema validation, allowlist approach
  sources: <https://ajv.js.org/strict-mode.html> · <https://docs.spring.io/spring-framework/reference/web/webmvc/mvc-controller/ann-methods.html> · <https://express-validator.github.io/docs/> · <https://fastify.dev/docs/latest/Reference/Validation-and-Serialization/> · <https://json-schema.org/understanding-json-schema/reference/object.html#additional-properties>

## Known gaps

Not yet satisfied: `items`, `fp_rules`, `chain`, `skill`
