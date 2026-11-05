<!-- GENERATED from db/wks.db — do not edit -->
# Mass Assignment / Excessive Data Exposure

> surface: `api` · CWE: CWE-915 · OWASP: API3:2023
> maturity: **mature** — 25 items, 25 supported, 10 FP rules, 1 chains

The server binds client-supplied fields straight onto a model, so a client can set properties the UI never exposes — including privilege fields.

**Aliases:** mass assignment, excessive data exposure, over posting, unintended json properties, graphql over fetch

## Signal

- **A registration or update POST whose body is bound wholesale to the model is exploitable the moment the body carries an extra role or flag field.**  
  `high_confidence` · score 0.929 · disproved by: If the added field is silently dropped on write and never appears in any later authenticated read of the record, the endpoint filters the input and mass assignment is not present.
  sources: <https://bishopfox.com/blog/design-considerations-for-secure-graphql-apis> · <https://snyk.io/blog/avoiding-mass-assignment-node-js/>

## Technique

- **** A POST route with an allowlist added for mass assignment still binds a `PATCH` or `PATCH` with JSON Merge Patch semantics where `{"role": null}` or a sparse patch partially overwrites protected fields without ever appearing as an explicit flat `role` value in POST testing.**  
  `high_confidence` · score 0.7785 · disproved by: ** If `PATCH` on the same resource returns 405 or applies the same allowlist as POST (protected field unchanged after patch + readback) and `null` patch values do not delete/clear protected fields, there is no PATCH-merge gap.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html> · <https://breachvex.com/learn/mass-assignment> · <https://dl.acm.org/doi/fullHtml/10.1145/3661167.3661204>
- **"Mass assignment" is the name of a feature in Ruby on Rails that allows simultaneous modification of multiple object attributes.**  
  `high_confidence` · score 0.77 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“"Mass assignment" is the name of a feature in Ruby on Rails that allows simultan”) does not occur under a test that isolates that control.
  sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
- **Source version control product allows modification of trusted key using mass assignment.**  
  `high_confidence` · score 0.77 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Source version control product allows modification of trusted key using mass ass”) does not occur under a test that isolates that control.
  sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
- **Mass assignment allows modification of arbitrary attributes using modified URL.**  
  `high_confidence` · score 0.77 · disproved by: Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Mass assignment allows modification of arbitrary attributes using modified URL.”) does not occur under a test that isolates that control.
  sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
- **Application for using LLMs allows modification of a sensitive variable using mass assignment.**  
  `high_confidence` · score 0.77 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Application for using LLMs allows modification of a sensitive variable using mas”) does not occur under a test that isolates that control.
  sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
- **** A route that forwards `req.body` (or a partially filtered body) to a Prisma `update`/`create` call lets `{"author": {"update": {"role": "ADMIN"}}}` or `{"comments": {"create": {...}}}` reach a nested write operator the API never documented, escalating roles or creating linked records even when top-level `role` is allowlisted.**  
  `high_confidence` · score 0.7285 · disproved by: ** If bodies containing nested `update`/`create`/`connect` operators are rejected or ignored and the committed object does not change its nested `role` (verified via follow-up read), there is no Prisma nested-write mass assignment on that route.
  sources: <https://breachvex.com/learn/mass-assignment> · <https://safeweave.dev/blog/why-cursor-lets-any-user-make-themselves-admin-cwe-915> · <https://www.assumed-breach.com/blog/mass-assignment>
- **** An API that exposes an OData-like update surface and forwards `$set` / `$merge` objects into the ORM lets an attacker assign protected fields via `{"$set": {"role": "admin"}}` even when the plain flat JSON allowlist looks correct to a reviewer.**  
  `high_confidence` · score 0.7285 · disproved by: ** If `$set`/`$merge` keys are stripped or rejected before the ORM call and the protected field is unchanged on readback while `$set` on an innocuous field works, there is no OData-operator mass assignment.
  sources: <https://breachvex.com/learn/mass-assignment> · <https://dl.acm.org/doi/fullHtml/10.1145/3661167.3661204> · <https://www.assumed-breach.com/blog/mass-assignment>

## Test

- **Mass assignment fields that can be guessed without source access let an attacker set writable attributes, because the binder accepts discovered field names from the request.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when a guessed privileged field is ignored and the state matches the baseline, so binder did not accept it. The distinguishing check is the object state with the guessed field versus the baseline.
  sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
- **A mass assignment test is proven when extra fields in a form are bound to the domain object, because the binder sets properties the user should not edit.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the extra field is ignored and the property matches the baseline, so binding did not set it. The distinguishing check is the property value versus the baseline.
  sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
- **Mass assignment of role is proved by adding a role field to a profile update request and observing the account role change in the response.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the role parameter is ignored and the account role in the response and in a follow-up profile read remains unchanged.
  sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
- **A mass assignment flaw is proven when adding an unintended isAdmin parameter to a profile update request causes the created or updated object to carry administrative privilege.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the additional isAdmin parameter is ignored and the resulting object matches the baseline without administrative privilege, so binding is allowlisted The distinguishing check is the resulting object state after the over-posted request versus the baseline object state from the intended fields only If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
- **A mass assignment variant is proven when a nested object in the request body binds fields the caller is not authorized to set, such as a nested role or account object.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the nested privileged field is ignored or rejected and the object state matches the baseline, so nested binding is restricted The distinguishing check is the nested object state after the nested payload versus the baseline object state after the flat payload If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>

## Validation

- **A convincing mass-assignment proof is a successful response paired with a readback showing the privileged field changed — a follow-up GET, or the object returned by the same request echoing the new value — because a 2xx on its own does not show the attribute reached the database.**  
  `high_confidence` · score 0.8655 · disproved by: The claim is false when the endpoint has no read path available to the tester and the response body never echoes model state; there the evidence must come from an out-of-band channel (a second account observing the change, an email or webhook triggered by the field, or a database log), and without one the finding is unproven rather than disproven.
  sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>

## Fp Rule

- **Sending a privileged field and seeing it unchanged is a false mass assignment: the request schema whitelist dropped the field before the handler ran.**  
  `high_confidence` · score 0.929 · disproved by: If the response echoes your submitted privileged value while the database column is untouched, the 200 you saw is your own input reflected, not confirmation of assignment, and the report must be re-run against committed state before it counts.
  sources: <https://httpwg.org/specs/rfc9110.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught>
- **An API that accepts a body containing fields it does not know is not automatically vulnerable: the finding only exists once a submitted field maps to a server-side attribute the caller must not control, typically an ownership, role, price or verification flag.**  
  `high_confidence` · score 0.8655 · disproved by: The rule is wrong when the ignored field is not simply inert — for example it feeds a logging/audit sink, a cache key, a search index, a downstream webhook payload, or a denormalised duplicate used for authorisation — in which case the same unexpected field is already attacker-controlled and produces an effect even without touching the protected column.
  sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
- **A submitted field that the framework silently discards — because it is absent from the model's fillable list — is not a mass-assignment finding; the mass-assignment defect requires the unexpected field to actually change persisted state or a privilege-bearing attribute.**  
  `high_confidence` · score 0.838 · disproved by: The rule is wrong when the discarded-attribute behaviour is a development-only diagnostic that is switched off in production, or when the framework logs and then applies the attribute on a different code path (a fillable check that is bypassed for nested JSON keys, or a direct column write outside the mass-assignment call), in which case the same request that looks discarded in one flow mutates state in another.
  sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
- **Filtering a known list of role field names such as isAdmin, admin or role is not a mass-assignment fix; an allowlist must be enforced server-side.**  
  `high_confidence` · score 0.783 · disproved by: If every alternate field name is rejected by strict schema validation that errors on unknown keys, and only allowlisted fields ever reach the model, the blocklist concern is moot.
  sources: <https://bishopfox.com/blog/design-considerations-for-secure-graphql-apis> · <https://snyk.io/blog/avoiding-mass-assignment-node-js/>

## Evidence

- **A model marked unguarded, or a controller that hand-builds the array passed to the ORM's create/update call from the raw request, is a far stronger mass-assignment signal than a generic `role` key in a request body, because it identifies the specific code path with no allowlist at all.**  
  `high_confidence` · score 0.838 · disproved by: The claim is false when the unguarded model is a value object or DTO that never persists a privilege-bearing column, or when every value in the hand-built array is read from a server-side constant and merged with a validated subset of the request; the marker is then present but the sink is not attacker-reachable.
  sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>

## Variant

- **A mass assignment variant binds a sensitive isAdmin property from the request body, so adding isAdmin true to an otherwise ordinary profile update parameter set promotes the caller's account to administrator.**  
  `high_confidence` · score 0.96 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the added isAdmin parameter is ignored and the account's privileges match the baseline, showing only allow-listed properties are bound.
  sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
- **Mass assignment of isAdmin is a variant where adding isAdmin to a registration or update payload creates an administrator account.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when isAdmin in the payload is ignored and the created account has the default non-admin role in a follow-up check.
  sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
- **A mass assignment variant binds a nested object in the request payload, so a parameter that the API never documents reaches an internal object and modifies a sensitive nested field.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the nested object is rejected or unchanged and matches the baseline, showing nested binding is not exposed.
  sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
- **A mass assignment variant uses constructor binding to set a privileged field at object creation time, so a resource created through the endpoint is born with privileges the caller should not be able to grant.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the privileged field supplied at creation is ignored and both created objects match except for the intended fields, so creation-time binding is restricted The distinguishing check is the field-by-field comparison of the two created objects and the privileges each one carries If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
- **A mass assignment variant supplies a role field during account registration, so the newly created account is provisioned with a more privileged role than the registration flow allows.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the supplied role parameter is ignored and the second account carries the same default role as the baseline account, so registration binding is restricted The distinguishing check is the role and accessible functions of the account registered with the extra parameter versus the baseline account If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>

## Bypass

- **A fillable/guarded allowlist is only a defence as strong as its contents: because the allowlist is an explicit enumeration of attribute names, a single over-broad entry (a whole table of columns, a prefix pattern, or a nested JSON path that includes a privileged sub-key) re-opens mass assignment without weakening the mechanism itself.**  
  `high_confidence` · score 0.838 · disproved by: The rule is false when the privileged field is stored in a different model or table from the allowlisted one, or when the ORM writes it through a dedicated setter that the mass-assignment path never reaches, so the over-broad entry still cannot set it.
  sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>

## False-positive rules

- **Hypothesis:** Adding an extra parameter to a request changed the response, so extra fields are bound to the object
  - **Invalidated by:** the extra field was echoed but never stored and the privileges were unchanged, so it was reflected and not bound
  - **Rule:** an echoed extra field is not a finding until the stored object or its privileges are shown to change

- **Hypothesis:** A JSON body with a role field set to admin created the account, so the role is mass-assignable
  - **Invalidated by:** both accounts received the default role and identical functions, so the role field was ignored during registration binding
  - **Rule:** an accepted role field is not a finding until the created account is shown to carry the supplied role

- **Hypothesis:** A submitted field that the framework silently discards — because it is absent from the model's fillable list — is not a mass-assignment finding; the mass-assignment defect requires the unexpected field to actually change persisted state or a privilege-bearing attribute.
  - **Invalidated by:** The rule is wrong when the discarded-attribute behaviour is a development-only diagnostic that is switched off in production, or when the framework logs and then applies the attribute on a different code path (a fillable check that is bypassed for nested JSON keys, or a direct column write outside the mass-assignment call), in which case the same request that looks discarded in one flow mutates state in another.
  - **Rule:** A submitted field that the framework silently discards — because it is absent from the model's fillable list — is not a mass-assignment finding; the mass-assignment defect requires the unexpected field to actually change persisted state or a privilege-bearing attribute.

- **Hypothesis:** Filtering a known list of role field names such as isAdmin, admin or role is not a mass-assignment fix; an allowlist must be enforced server-side.
  - **Invalidated by:** If every alternate field name is rejected by strict schema validation that errors on unknown keys, and only allowlisted fields ever reach the model, the blocklist concern is moot.
  - **Rule:** Filtering a known list of role field names such as isAdmin, admin or role is not a mass-assignment fix; an allowlist must be enforced server-side.

- **Hypothesis:** An API that accepts a body containing fields it does not know is not automatically vulnerable: the finding only exists once a submitted field maps to a server-side attribute the caller must not control, typically an ownership, role, price or verification flag.
  - **Invalidated by:** The rule is wrong when the ignored field is not simply inert — for example it feeds a logging/audit sink, a cache key, a search index, a downstream webhook payload, or a denormalised duplicate used for authorisation — in which case the same unexpected field is already attacker-controlled and produces an effect even without touching the protected column.
  - **Rule:** An API that accepts a body containing fields it does not know is not automatically vulnerable: the finding only exists once a submitted field maps to a server-side attribute the caller must not control, typically an ownership, role, price or verification flag.

- **Hypothesis:** Sending a privileged field and seeing it unchanged is a false mass assignment: the request schema whitelist dropped the field before the handler ran.
  - **Invalidated by:** If the response echoes your submitted privileged value while the database column is untouched, the 200 you saw is your own input reflected, not confirmation of assignment, and the report must be re-run against committed state before it counts.
  - **Rule:** Sending a privileged field and seeing it unchanged is a false mass assignment: the request schema whitelist dropped the field before the handler ran.
