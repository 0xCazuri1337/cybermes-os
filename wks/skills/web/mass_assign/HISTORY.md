# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 41 (supported 25), FP rules 10, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-05 21:50 — 157 diff lines
- items: 5 (supported 5), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- mass_assign@current
+++ mass_assign@new
@@ -14,134 +14,32 @@
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
-> surface `api` · CWE CWE-915 · OWASP API3:2023
-> evidence: 41 items, 25 supported, 10 FP rules, 1 chains
-> maturity: **mature**
+> surface `api` · CWE 915 · OWASP API1:2023
+> evidence: 5 items, 5 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
-The server binds client-supplied fields straight onto a model, so a client can set properties the UI never exposes — including privilege fields.
+The write or read surface covers fields the caller should not control or see.
 
-**Also called:** mass assignment, excessive data exposure, over posting, unintended json properties, graphql over fetch
+**Also called:** mass assignment, property level authorization, excessive data exposure, over-posting
 
-
-## Recon signals (where to look)
-
-- A registration or update POST whose body is bound wholesale to the model is exploitable the moment the body carries an extra role or flag field.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the added field is silently dropped on write and never appears in any later authenticated read of the record, the endpoint filters the input and mass assignment is not present.
-  - Sources: <https://bishopfox.com/blog/design-considerations-for-secure-graphql-apis> · <https://snyk.io/blog/avoiding-mass-assignment-node-js/>
 
 ## Techniques (what to change)
 
-- "Mass assignment" is the name of a feature in Ruby on Rails that allows simultaneous modification of multiple object attributes.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“"Mass assignment" is the name of a feature in Ruby on Rails that allows simultan”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- ** A POST route with an allowlist added for mass assignment still binds a `PATCH` or `PATCH` with JSON Merge Patch semantics where `{"role": null}` or a sparse patch partially overwrites protected fields without ever appearing as an explicit flat `role` value in POST testing.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If `PATCH` on the same resource returns 405 or applies the same allowlist as POST (protected field unchanged after patch + readback) and `null` patch values do not delete/clear protected fields, there is no PATCH-merge gap.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html> · <https://breachvex.com/learn/mass-assignment> · <https://dl.acm.org/doi/fullHtml/10.1145/3661167.3661204>
-- ** A route that forwards `req.body` (or a partially filtered body) to a Prisma `update`/`create` call lets `{"author": {"update": {"role": "ADMIN"}}}` or `{"comments": {"create": {...}}}` reach a nested write operator the API never documented, escalating roles or creating linked records even when top-level `role` is allowlisted.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If bodies containing nested `update`/`create`/`connect` operators are rejected or ignored and the committed object does not change its nested `role` (verified via follow-up read), there is no Prisma nested-write mass assignment on that route.
-  - Sources: <https://breachvex.com/learn/mass-assignment> · <https://safeweave.dev/blog/why-cursor-lets-any-user-make-themselves-admin-cwe-915> · <https://www.assumed-breach.com/blog/mass-assignment>
-- ** An API that exposes an OData-like update surface and forwards `$set` / `$merge` objects into the ORM lets an attacker assign protected fields via `{"$set": {"role": "admin"}}` even when the plain flat JSON allowlist looks correct to a reviewer.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If `$set`/`$merge` keys are stripped or rejected before the ORM call and the protected field is unchanged on readback while `$set` on an innocuous field works, there is no OData-operator mass assignment.
-  - Sources: <https://breachvex.com/learn/mass-assignment> · <https://dl.acm.org/doi/fullHtml/10.1145/3661167.3661204> · <https://www.assumed-breach.com/blog/mass-assignment>
-- Application for using LLMs allows modification of a sensitive variable using mass assignment.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Application for using LLMs allows modification of a sensitive variable using mas”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Mass assignment allows modification of arbitrary attributes using modified URL.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Mass assignment allows modification of arbitrary attributes using modified URL.”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Source version control product allows modification of trusted key using mass assignment.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Source version control product allows modification of trusted key using mass ass”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-
-## Tests
-
-- A mass assignment flaw is proven when adding an unintended isAdmin parameter to a profile update request causes the created or updated object to carry administrative privilege.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the additional isAdmin parameter is ignored and the resulting object matches the baseline without administrative privilege, so binding is allowlisted The distinguishing check is the resulting object state after the over-posted request versus the baseline object state from the intended fields only If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
-- A mass assignment test is proven when extra fields in a form are bound to the domain object, because the binder sets properties the user should not edit.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the extra field is ignored and the property matches the baseline, so binding did not set it. The distinguishing check is the property value versus the baseline.
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
-- A mass assignment variant is proven when a nested object in the request body binds fields the caller is not authorized to set, such as a nested role or account object.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the nested privileged field is ignored or rejected and the object state matches the baseline, so nested binding is restricted The distinguishing check is the nested object state after the nested payload versus the baseline object state after the flat payload If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
-- Mass assignment fields that can be guessed without source access let an attacker set writable attributes, because the binder accepts discovered field names from the request.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when a guessed privileged field is ignored and the state matches the baseline, so binder did not accept it. The distinguishing check is the object state with the guessed field versus the baseline.
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
-- Mass assignment of role is proved by adding a role field to a profile update request and observing the account role change in the response.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the role parameter is ignored and the account role in the response and in a follow-up profile read remains unchanged.
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
-
-## Validation bar (how to prove it)
-
-- A convincing mass-assignment proof is a successful response paired with a readback showing the privileged field changed — a follow-up GET, or the object returned by the same request echoing the new value — because a 2xx on its own does not show the attribute reached the database.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false when the endpoint has no read path available to the tester and the response body never echoes model state; there the evidence must come from an out-of-band channel (a second account observing the change, an email or webhook triggered by the field, or a database log), and without one the finding is unproven rather than disproven.
-  - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
-
-## False-positive rules (when to reject it)
-
-- A submitted field that the framework silently discards — because it is absent from the model's fillable list — is not a mass-assignment finding; the mass-assignment defect requires the unexpected field to actually change persisted state or a privilege-bearing attribute.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The rule is wrong when the discarded-attribute behaviour is a development-only diagnostic that is switched off in production, or when the framework logs and then applies the attribute on a different code path (a fillable check that is bypassed for nested JSON keys, or a direct column write outside the mass-assignment call), in which case the same request that looks discarded in one flow mutates state in another.
-  - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
-- An API that accepts a body containing fields it does not know is not automatically vulnerable: the finding only exists once a submitted field maps to a server-side attribute the caller must not control, typically an ownership, role, price or verification flag.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The rule is wrong when the ignored field is not simply inert — for example it feeds a logging/audit sink, a cache key, a search index, a downstream webhook payload, or a denormalised duplicate used for authorisation — in which case the same unexpected field is already attacker-controlled and produces an effect even without touching the protected column.
-  - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
-- Filtering a known list of role field names such as isAdmin, admin or role is not a mass-assignment fix; an allowlist must be enforced server-side.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If every alternate field name is rejected by strict schema validation that errors on unknown keys, and only allowlisted fields ever reach the model, the blocklist concern is moot.
-  - Sources: <https://bishopfox.com/blog/design-considerations-for-secure-graphql-apis> · <https://snyk.io/blog/avoiding-mass-assignment-node-js/>
-- Sending a privileged field and seeing it unchanged is a false mass assignment: the request schema whitelist dropped the field before the handler ran.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the response echoes your submitted privileged value while the database column is untouched, the 200 you saw is your own input reflected, not confirmation of assignment, and the report must be re-run against committed state before it counts.
-  - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught>
-
-## Evidence requirements
-
-- A model marked unguarded, or a controller that hand-builds the array passed to the ORM's create/update call from the raw request, is a far stronger mass-assignment signal than a generic `role` key in a request body, because it identifies the specific code path with no allowlist at all.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false when the unguarded model is a value object or DTO that never persists a privilege-bearing column, or when every value in the hand-built array is read from a server-side constant and merged with a validated subset of the request; the marker is then present but the sink is not attacker-reachable.
-  - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
-
-## Variants
-
-- A mass assignment variant binds a nested object in the request payload, so a parameter that the API never documents reaches an internal object and modifies a sensitive nested field.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the nested object is rejected or unchanged and matches the baseline, showing nested binding is not exposed.
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
-- A mass assignment variant binds a sensitive isAdmin property from the request body, so adding isAdmin true to an otherwise ordinary profile update parameter set promotes the caller's account to administrator.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the added isAdmin parameter is ignored and the account's privileges match the baseline, showing only allow-listed properties are bound.
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
-- A mass assignment variant supplies a role field during account registration, so the newly created account is provisioned with a more privileged role than the registration flow allows.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the supplied role parameter is ignored and the second account carries the same default role as the baseline account, so registration binding is restricted The distinguishing check is the role and accessible functions of the account registered with the extra parameter versus the baseline account If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
-- A mass assignment variant uses constructor binding to set a privileged field at object creation time, so a resource created through the endpoint is born with privileges the caller should not be able to grant.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the privileged field supplied at creation is ignored and both created objects match except for the intended fields, so creation-time binding is restricted The distinguishing check is the field-by-field comparison of the two created objects and the privileges each one carries If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
-- Mass assignment of isAdmin is a variant where adding isAdmin to a registration or update payload creates an administrator account.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when isAdmin in the payload is ignored and the created account has the default non-admin role in a follow-up check.
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
-
-## Defence bypasses
-
-- A fillable/guarded allowlist is only a defence as strong as its contents: because the allowlist is an explicit enumeration of attribute names, a single over-broad entry (a whole table of columns, a prefix pattern, or a nested JSON path that includes a privileged sub-key) re-opens mass assignment without weakening the mechanism itself.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The rule is false when the privileged field is stored in a different model or table from the allowlisted one, or when the ORM writes it through a dedicated setter that the mass-assignment path never reaches, so the over-broad entry still cannot set it.
-  - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
-
-## Rejected before you report
... (truncated)
```

## 2026-12-06 09:42 — 19 diff lines
- items: 5 (supported 5), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- mass_assign@current
+++ mass_assign@new
@@ -14,13 +14,13 @@
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
-> surface `api` · CWE 915 · OWASP API1:2023
+> surface `api` · CWE CWE-915 · OWASP API3:2023
 > evidence: 5 items, 5 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: items, fp_rules, chain, skill
 
-The write or read surface covers fields the caller should not control or see.
+The server binds client-supplied fields straight onto a model, so a client can set properties the UI never exposes — including privilege fields.
 
-**Also called:** mass assignment, property level authorization, excessive data exposure, over-posting
+**Also called:** mass assignment, excessive data exposure, over posting, unintended json properties, graphql over fetch
 
 
 ## Techniques (what to change)
```
