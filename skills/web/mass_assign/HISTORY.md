# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-10-02 15:57 — 1 diff lines
- items: 14 (supported 14), FP rules 2, chains 1, state mature

```diff
(initial generation, 2026-10-02)
```

## 2026-10-02 16:07 — 8 diff lines
- items: 14 (supported 14), FP rules 2, chains 1, state mature

```diff
--- mass_assign@current
+++ mass_assign@new
@@ -70,4 +70,4 @@
   - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught>
 
 ---
-Full class document: `domains/web/mass_assign/EVIDENCE.md` · retrieve more with `python -m wks.cli search "<query>" --class-id mass_assign`
+Full class document: `domains/web/mass_assign/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id mass_assign`
```

## 2026-10-02 19:37 — 110 diff lines
- items: 23 (supported 8), FP rules 4, chains 1, state mature

```diff
--- mass_assign@current
+++ mass_assign@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-915 · OWASP API3:2023
-> evidence: 14 items, 14 supported, 2 FP rules, 1 chains
+> evidence: 23 items, 8 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 The server binds client-supplied fields straight onto a model, so a client can set properties the UI never exposes — including privilege fields.
@@ -26,48 +26,87 @@
 
 ## Techniques (what to change)
 
-- "Mass assignment" is the name of a feature in Ruby on Rails that allows simultaneous modification of multiple object attributes.
+- "Mass assignment" is the name of a feature in Ruby on Rails that allows simultaneous modification of multiple object attributes. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: ""Mass assignment" is the name of a feature in Ruby on Rails that allows simultaneous modif".
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Ruby on Rails allows deserialization of untrusted YAML to execute arbitrary code.
+- Ruby on Rails allows deserialization of untrusted YAML to execute arbitrary code. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Ruby on Rails allows deserialization of untrusted YAML to execute arbitrary code.".
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Incorrect deserialization in web browser allows escaping the sandbox.
+- Incorrect deserialization in web browser allows escaping the sandbox. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Incorrect deserialization in web browser allows escaping the sandbox.".
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Python script allows remote attackers to execute arbitrary code using pickled objects.
+- Python script allows remote attackers to execute arbitrary code using pickled objects. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Python script allows remote attackers to execute arbitrary code using pickled objects.".
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Spring framework allows deserialization of objects from untrusted sources to execute arbitrary code.
+- Spring framework allows deserialization of objects from untrusted sources to execute arbitrary code. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Spring framework allows deserialization of objects from untrusted sources to execute arbit".
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Source version control product allows modification of trusted key using mass assignment.
+- Source version control product allows modification of trusted key using mass assignment. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Source version control product allows modification of trusted key using mass assignment.".
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Media library allows deserialization of objects by untrusted Java applets, leading to arbitrary code execution.
+- Media library allows deserialization of objects by untrusted Java applets, leading to arbitrary code execution. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Media library allows deserialization of objects by untrusted Java applets, leading to arbi".
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Mass assignment allows modification of arbitrary attributes using modified URL.
+- Mass assignment allows modification of arbitrary attributes using modified URL. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Mass assignment allows modification of arbitrary attributes using modified URL.".
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Application for using LLMs allows modification of a sensitive variable using mass assignment.
+- Application for using LLMs allows modification of a sensitive variable using mass assignment. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Application for using LLMs allows modification of a sensitive variable using mass assignme".
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Use of PHP unserialize function on untrusted input allows attacker to modify application configuration.
+- Use of PHP unserialize function on untrusted input allows attacker to modify application configuration. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Use of PHP unserialize function on untrusted input allows attacker to modify application c".
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- "Mass assignment" is the name of a feature in Ruby on Rails that allows simultaneous modification of multiple object attributes.
+- "Mass assignment" is the name of a feature in Ruby on Rails that allows simultaneous modification of multiple object attributes. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: ""Mass assignment" is the name of a feature in Ruby on Rails that allows simultaneous modif".
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
 
+## Tests
+
+- To decide this case, observe: eat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The claim is false when the endpoint has no read path available to the tester and the response body never echoes model state; there the evidence must come from an out-of-band _(unverified)_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (mass_assign.validation.proof_is_a_readback_of_the_persisted_privilege_field_not_a_2xx_response) states the full boundary.
+  - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
+- To decide this case, observe: : treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The rule is false when the privileged field is stored in a different model or table from the allowlisted one, or when the ORM writes it through a dedicated setter that the ma _(unverified)_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (mass_assign.bypass.a_fillable_allowlist_still_admits_a_dangerous_key_if_it_is_listed_explicitly) states the full boundary.
+  - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
+- To decide this case, observe: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The rule is wrong when the discarded-attribute behaviour is a development-only diagnostic that is switched off in production, or when the framework logs and then applies the _(unverified)_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (mass_assign.fp_rule.a_silently_discarded_extra_field_is_not_mass_assignment) states the full boundary.
+  - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
+- To decide this case, observe: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The rule is wrong when the ignored field is not simply inert — for example it feeds a logging/audit sink, a cache key, a search index, a downstream webhook payload, or a deno _(unverified)_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (mass_assign.fp_rule.ignoring_an_unknown_field_is_a_design_choice_until_a_privilege_field_is_actually_written) states the full boundary.
+  - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
+
+## Validation bar (how to prove it)
+
+- A convincing mass-assignment proof is a successful response paired with a readback showing the privileged field changed — a follow-up GET, or the object returned by the same request echoing the new value — because a 2xx on its own does not show the attribute reached the database.
+  - **Disproof:** The claim is false when the endpoint has no read path available to the tester and the response body never echoes model state; there the evidence must come from an out-of-band channel (a second account observing the change, an email or webhook triggered by the field, or a database log), and without one the finding is unproven rather than disproven.
+  - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
+
 ## False-positive rules (when to reject it)
 
+- A submitted field that the framework silently discards — because it is absent from the model's fillable list — is not a mass-assignment finding; the mass-assignment defect requires the unexpected field to actually change persisted state or a privilege-bearing attribute.
+  - **Disproof:** The rule is wrong when the discarded-attribute behaviour is a development-only diagnostic that is switched off in production, or when the framework logs and then applies the attribute on a different code path (a fillable check that is bypassed for nested JSON keys, or a direct column write outside the mass-assignment call), in which case the same request that looks discarded in one flow mutates state in another.
+  - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
 - Filtering a known list of role field names such as isAdmin, admin or role is not a mass-assignment fix; an allowlist must be enforced server-side.
   - **Disproof:** If every alternate field name is rejected by strict schema validation that errors on unknown keys, and only allowlisted fields ever reach the model, the blocklist concern is moot.
   - Sources: <https://bishopfox.com/blog/design-considerations-for-secure-graphql-apis> · <https://snyk.io/blog/avoiding-mass-assignment-node-js/>
+- An API that accepts a body containing fields it does not know is not automatically vulnerable: the finding only exists once a submitted field maps to a server-side attribute the caller must not control, typically an ownership, role, price or verification flag.
+  - **Disproof:** The rule is wrong when the ignored field is not simply inert — for example it feeds a logging/audit sink, a cache key, a search index, a downstream webhook payload, or a denormalised duplicate used for authorisation — in which case the same unexpected field is already attacker-controlled and produces an effect even without touching the protected column.
+  - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
 - Sending a privileged field and seeing it unchanged is a false mass assignment: the request schema whitelist dropped the field before the handler ran.
   - **Disproof:** If the response echoes your submitted privileged value while the database column is untouched, the 200 you saw is your own input reflected, not confirmation of assignment, and the report must be re-run against committed state before it counts.
   - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught>
 
+## Evidence requirements
+
+- A model marked unguarded, or a controller that hand-builds the array passed to the ORM's create/update call from the raw request, is a far stronger mass-assignment signal than a generic `role` key in a request body, because it identifies the specific code path with no allowlist at all.
+  - **Disproof:** The claim is false when the unguarded model is a value object or DTO that never persists a privilege-bearing column, or when every value in the hand-built array is read from a server-side constant and merged with a validated subset of the request; the marker is then present but the sink is not attacker-reachable.
+  - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
+
+## Defence bypasses
+
+- A fillable/guarded allowlist is only a defence as strong as its contents: because the allowlist is an explicit enumeration of attribute names, a single over-broad entry (a whole table of columns, a prefix pattern, or a nested JSON path that includes a privileged sub-key) re-opens mass assignment without weakening the mechanism itself.
+  - **Disproof:** The rule is false when the privileged field is stored in a different model or table from the allowlisted one, or when the ORM writes it through a dedicated setter that the mass-assignment path never reaches, so the over-broad entry still cannot set it.
+  - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
+
 ---
 Full class document: `domains/web/mass_assign/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id mass_assign`
```

## 2026-10-03 01:46 — 32 diff lines
- items: 23 (supported 12), FP rules 4, chains 1, state mature

```diff
--- mass_assign@current
+++ mass_assign@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-915 · OWASP API3:2023
-> evidence: 23 items, 8 supported, 4 FP rules, 1 chains
+> evidence: 23 items, 12 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 The server binds client-supplied fields straight onto a model, so a client can set properties the UI never exposes — including privilege fields.
@@ -62,16 +62,16 @@
 
 ## Tests
 
-- To decide this case, observe: eat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The claim is false when the endpoint has no read path available to the tester and the response body never echoes model state; there the evidence must come from an out-of-band _(unverified)_
+- To decide this case, observe: How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (mass_assign.validation.proof_is_a_readback_of_the_persisted_privilege_field_not_a_2xx_response) states the full boundary.
   - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
-- To decide this case, observe: : treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The rule is false when the privileged field is stored in a different model or table from the allowlisted one, or when the ORM writes it through a dedicated setter that the ma _(unverified)_
+- To decide this case, observe: How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (mass_assign.bypass.a_fillable_allowlist_still_admits_a_dangerous_key_if_it_is_listed_explicitly) states the full boundary.
   - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
-- To decide this case, observe: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The rule is wrong when the discarded-attribute behaviour is a development-only diagnostic that is switched off in production, or when the framework logs and then applies the _(unverified)_
+- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (mass_assign.fp_rule.a_silently_discarded_extra_field_is_not_mass_assignment) states the full boundary.
   - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
-- To decide this case, observe: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The rule is wrong when the ignored field is not simply inert — for example it feeds a logging/audit sink, a cache key, a search index, a downstream webhook payload, or a deno _(unverified)_
+- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (mass_assign.fp_rule.ignoring_an_unknown_field_is_a_design_choice_until_a_privilege_field_is_actually_written) states the full boundary.
   - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
 
```

## 2026-10-04 00:43 — 147 diff lines
- items: 23 (supported 12), FP rules 4, chains 1, state mature

```diff
--- mass_assign@current
+++ mass_assign@new
@@ -20,93 +20,102 @@
 
 ## Recon signals (where to look)
 
-- A registration or update POST whose body is bound wholesale to the model is exploitable the moment the body carries an extra role or flag field.
+- A registration or update POST whose body is bound wholesale to the model is exploitable the moment the body carries an extra role or flag field.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the added field is silently dropped on write and never appears in any later authenticated read of the record, the endpoint filters the input and mass assignment is not present.
   - Sources: <https://bishopfox.com/blog/design-considerations-for-secure-graphql-apis> · <https://snyk.io/blog/avoiding-mass-assignment-node-js/>
 
 ## Techniques (what to change)
 
-- "Mass assignment" is the name of a feature in Ruby on Rails that allows simultaneous modification of multiple object attributes. _(unverified)_
+- "Mass assignment" is the name of a feature in Ruby on Rails that allows simultaneous modification of multiple object attributes.  _(merged 2 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: ""Mass assignment" is the name of a feature in Ruby on Rails that allows simultaneous modif".
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Ruby on Rails allows deserialization of untrusted YAML to execute arbitrary code. _(unverified)_
+- Application for using LLMs allows modification of a sensitive variable using mass assignment.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Application for using LLMs allows modification of a sensitive variable using mass assignme".
+  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
+- Incorrect deserialization in web browser allows escaping the sandbox.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Incorrect deserialization in web browser allows escaping the sandbox.".
+  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
+- Mass assignment allows modification of arbitrary attributes using modified URL.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Mass assignment allows modification of arbitrary attributes using modified URL.".
+  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
+- Media library allows deserialization of objects by untrusted Java applets, leading to arbitrary code execution.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Media library allows deserialization of objects by untrusted Java applets, leading to arbi".
+  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
+- Python script allows remote attackers to execute arbitrary code using pickled objects.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Python script allows remote attackers to execute arbitrary code using pickled objects.".
+  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
+- Ruby on Rails allows deserialization of untrusted YAML to execute arbitrary code.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Ruby on Rails allows deserialization of untrusted YAML to execute arbitrary code.".
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Incorrect deserialization in web browser allows escaping the sandbox. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Incorrect deserialization in web browser allows escaping the sandbox.".
+- Source version control product allows modification of trusted key using mass assignment.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Source version control product allows modification of trusted key using mass assignment.".
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Python script allows remote attackers to execute arbitrary code using pickled objects. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Python script allows remote attackers to execute arbitrary code using pickled objects.".
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Spring framework allows deserialization of objects from untrusted sources to execute arbitrary code. _(unverified)_
+- Spring framework allows deserialization of objects from untrusted sources to execute arbitrary code.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Spring framework allows deserialization of objects from untrusted sources to execute arbit".
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Source version control product allows modification of trusted key using mass assignment. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Source version control product allows modification of trusted key using mass assignment.".
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Media library allows deserialization of objects by untrusted Java applets, leading to arbitrary code execution. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Media library allows deserialization of objects by untrusted Java applets, leading to arbi".
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Mass assignment allows modification of arbitrary attributes using modified URL. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Mass assignment allows modification of arbitrary attributes using modified URL.".
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Application for using LLMs allows modification of a sensitive variable using mass assignment. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Application for using LLMs allows modification of a sensitive variable using mass assignme".
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Use of PHP unserialize function on untrusted input allows attacker to modify application configuration. _(unverified)_
+- Use of PHP unserialize function on untrusted input allows attacker to modify application configuration.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Use of PHP unserialize function on untrusted input allows attacker to modify application c".
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- "Mass assignment" is the name of a feature in Ruby on Rails that allows simultaneous modification of multiple object attributes. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: ""Mass assignment" is the name of a feature in Ruby on Rails that allows simultaneous modif".
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
 
 ## Tests
 
-- To decide this case, observe: How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (mass_assign.validation.proof_is_a_readback_of_the_persisted_privilege_field_not_a_2xx_response) states the full boundary.
-  - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
-- To decide this case, observe: How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
+- To decide this case, observe: How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 1 duplicate row(s))_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (mass_assign.bypass.a_fillable_allowlist_still_admits_a_dangerous_key_if_it_is_listed_explicitly) states the full boundary.
   - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
-- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (mass_assign.fp_rule.a_silently_discarded_extra_field_is_not_mass_assignment) states the full boundary.
+- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 2 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (mass_assign.fp_rule.ignoring_an_unknown_field_is_a_design_choice_until_a_privilege_field_is_actually_written) states the full boundary.
   - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
-- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (mass_assign.fp_rule.ignoring_an_unknown_field_is_a_design_choice_until_a_privilege_field_is_actually_written) states the full boundary.
+- To decide this case, observe: How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (mass_assign.validation.proof_is_a_readback_of_the_persisted_privilege_field_not_a_2xx_response) states the full boundary.
   - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
 
 ## Validation bar (how to prove it)
 
-- A convincing mass-assignment proof is a successful response paired with a readback showing the privileged field changed — a follow-up GET, or the object returned by the same request echoing the new value — because a 2xx on its own does not show the attribute reached the database.
+- A convincing mass-assignment proof is a successful response paired with a readback showing the privileged field changed — a follow-up GET, or the object returned by the same request echoing the new value — because a 2xx on its own does not show the attribute reached the database.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim is false when the endpoint has no read path available to the tester and the response body never echoes model state; there the evidence must come from an out-of-band channel (a second account observing the change, an email or webhook triggered by the field, or a database log), and without one the finding is unproven rather than disproven.
   - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
 
 ## False-positive rules (when to reject it)
 
-- A submitted field that the framework silently discards — because it is absent from the model's fillable list — is not a mass-assignment finding; the mass-assignment defect requires the unexpected field to actually change persisted state or a privilege-bearing attribute.
+- A submitted field that the framework silently discards — because it is absent from the model's fillable list — is not a mass-assignment finding; the mass-assignment defect requires the unexpected field to actually change persisted state or a privilege-bearing attribute.  _(merged 1 duplicate row(s))_
   - **Disproof:** The rule is wrong when the discarded-attribute behaviour is a development-only diagnostic that is switched off in production, or when the framework logs and then applies the attribute on a different code path (a fillable check that is bypassed for nested JSON keys, or a direct column write outside the mass-assignment call), in which case the same request that looks discarded in one flow mutates state in another.
   - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
-- Filtering a known list of role field names such as isAdmin, admin or role is not a mass-assignment fix; an allowlist must be enforced server-side.
+- An API that accepts a body containing fields it does not know is not automatically vulnerable: the finding only exists once a submitted field maps to a server-side attribute the caller must not control, typically an ownership, role, price or verification flag.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The rule is wrong when the ignored field is not simply inert — for example it feeds a logging/audit sink, a cache key, a search index, a downstream webhook payload, or a denormalised duplicate used for authorisation — in which case the same unexpected field is already attacker-controlled and produces an effect even without touching the protected column.
+  - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
+- Filtering a known list of role field names such as isAdmin, admin or role is not a mass-assignment fix; an allowlist must be enforced server-side.  _(merged 1 duplicate row(s))_
   - **Disproof:** If every alternate field name is rejected by strict schema validation that errors on unknown keys, and only allowlisted fields ever reach the model, the blocklist concern is moot.
   - Sources: <https://bishopfox.com/blog/design-considerations-for-secure-graphql-apis> · <https://snyk.io/blog/avoiding-mass-assignment-node-js/>
-- An API that accepts a body containing fields it does not know is not automatically vulnerable: the finding only exists once a submitted field maps to a server-side attribute the caller must not control, typically an ownership, role, price or verification flag.
-  - **Disproof:** The rule is wrong when the ignored field is not simply inert — for example it feeds a logging/audit sink, a cache key, a search index, a downstream webhook payload, or a denormalised duplicate used for authorisation — in which case the same unexpected field is already attacker-controlled and produces an effect even without touching the protected column.
-  - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
-- Sending a privileged field and seeing it unchanged is a false mass assignment: the request schema whitelist dropped the field before the handler ran.
+- Sending a privileged field and seeing it unchanged is a false mass assignment: the request schema whitelist dropped the field before the handler ran.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the response echoes your submitted privileged value while the database column is untouched, the 200 you saw is your own input reflected, not confirmation of assignment, and the report must be re-run against committed state before it counts.
   - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught>
 
 ## Evidence requirements
 
-- A model marked unguarded, or a controller that hand-builds the array passed to the ORM's create/update call from the raw request, is a far stronger mass-assignment signal than a generic `role` key in a request body, because it identifies the specific code path with no allowlist at all.
+- A model marked unguarded, or a controller that hand-builds the array passed to the ORM's create/update call from the raw request, is a far stronger mass-assignment signal than a generic `role` key in a request body, because it identifies the specific code path with no allowlist at all.  _(merged 1 duplicate row(s))_
... (truncated)
```

## 2026-10-04 00:50 — 15 diff lines
- items: 23 (supported 12), FP rules 4, chains 1, state mature

```diff
--- mass_assign@current
+++ mass_assign@new
@@ -105,10 +105,8 @@
 
 ## Hunt procedure
 
-1. Enumerate the surface before probing: collect every endpoint, parameter and object id the class could plausibly sit on.
-2. Establish a CONTROLLED BASELINE first — one unauthenticated and one authenticated low-privilege request per candidate — and diff against the probe. A difference with no baseline proves nothing.
-3. Change exactly ONE variable per probe. Two changes produce a difference you cannot attribute.
-4. Record raw request and response pairs verbatim, including headers, before you interpret anything.
+1. Add a privilege or ownership field the UI never sends (role, is_admin, user_id, price) to an otherwise valid update and observe the effect.
+2. Confirm the change by READING the object back in a second session, not from the response of the mutating request.
 
 ### What counts as proof
 
```

## 2026-10-04 13:20 — 21 diff lines
- items: 24 (supported 12), FP rules 4, chains 1, state mature

```diff
--- mass_assign@current
+++ mass_assign@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-915 · OWASP API3:2023
-> evidence: 23 items, 12 supported, 4 FP rules, 1 chains
+> evidence: 24 items, 12 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 The server binds client-supplied fields straight onto a model, so a client can set properties the UI never exposes — including privilege fields.
@@ -41,6 +41,9 @@
 - Media library allows deserialization of objects by untrusted Java applets, leading to arbitrary code execution.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Media library allows deserialization of objects by untrusted Java applets, leading to arbi".
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
+- Public writeup evidence for mass_assign: AI agent trust boundary.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** Refuted if the fetched page no longer contains this exact span, or if the described behaviour is corrected or withdrawn by the publisher.
+  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://www.varonis.com/blog/rogue-agent-dialogflow-attack>
 - Python script allows remote attackers to execute arbitrary code using pickled objects.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Python script allows remote attackers to execute arbitrary code using pickled objects.".
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
```

## 2026-10-04 19:46 — 9 diff lines
- items: 24 (supported 12), FP rules 4, chains 1, state mature

```diff
--- mass_assign@current
+++ mass_assign@new
@@ -120,6 +120,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/web/mass_assign/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id mass_assign`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-04 21:29 — 70 diff lines
- items: 24 (supported 23), FP rules 4, chains 1, state mature

```diff
--- mass_assign@current
+++ mass_assign@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-915 · OWASP API3:2023
-> evidence: 24 items, 12 supported, 4 FP rules, 1 chains
+> evidence: 24 items, 23 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 The server binds client-supplied fields straight onto a model, so a client can set properties the UI never exposes — including privilege fields.
@@ -26,38 +26,38 @@
 
 ## Techniques (what to change)
 
-- "Mass assignment" is the name of a feature in Ruby on Rails that allows simultaneous modification of multiple object attributes.  _(merged 2 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: ""Mass assignment" is the name of a feature in Ruby on Rails that allows simultaneous modif".
+- "Mass assignment" is the name of a feature in Ruby on Rails that allows simultaneous modification of multiple object attributes.  _(merged 2 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“"Mass assignment" is the name of a feature in Ruby on Rails that allows simultan”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Application for using LLMs allows modification of a sensitive variable using mass assignment.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Application for using LLMs allows modification of a sensitive variable using mass assignme".
+- Application for using LLMs allows modification of a sensitive variable using mass assignment.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Application for using LLMs allows modification of a sensitive variable using mas”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Incorrect deserialization in web browser allows escaping the sandbox.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Incorrect deserialization in web browser allows escaping the sandbox.".
+- Incorrect deserialization in web browser allows escaping the sandbox.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Incorrect deserialization in web browser allows escaping the sandbox.”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Mass assignment allows modification of arbitrary attributes using modified URL.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Mass assignment allows modification of arbitrary attributes using modified URL.".
+- Mass assignment allows modification of arbitrary attributes using modified URL.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Mass assignment allows modification of arbitrary attributes using modified URL.”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Media library allows deserialization of objects by untrusted Java applets, leading to arbitrary code execution.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Media library allows deserialization of objects by untrusted Java applets, leading to arbi".
+- Media library allows deserialization of objects by untrusted Java applets, leading to arbitrary code execution.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Media library allows deserialization of objects by untrusted Java applets, leadi”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
 - Public writeup evidence for mass_assign: AI agent trust boundary.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Refuted if the fetched page no longer contains this exact span, or if the described behaviour is corrected or withdrawn by the publisher.
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://www.varonis.com/blog/rogue-agent-dialogflow-attack>
-- Python script allows remote attackers to execute arbitrary code using pickled objects.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Python script allows remote attackers to execute arbitrary code using pickled objects.".
+- Python script allows remote attackers to execute arbitrary code using pickled objects.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Python script allows remote attackers to execute arbitrary code using pickled ob”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Ruby on Rails allows deserialization of untrusted YAML to execute arbitrary code.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Ruby on Rails allows deserialization of untrusted YAML to execute arbitrary code.".
+- Ruby on Rails allows deserialization of untrusted YAML to execute arbitrary code.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Ruby on Rails allows deserialization of untrusted YAML to execute arbitrary code”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Source version control product allows modification of trusted key using mass assignment.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Source version control product allows modification of trusted key using mass assignment.".
+- Source version control product allows modification of trusted key using mass assignment.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Source version control product allows modification of trusted key using mass ass”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Spring framework allows deserialization of objects from untrusted sources to execute arbitrary code.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Spring framework allows deserialization of objects from untrusted sources to execute arbit".
+- Spring framework allows deserialization of objects from untrusted sources to execute arbitrary code.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Spring framework allows deserialization of objects from untrusted sources to exe”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Use of PHP unserialize function on untrusted input allows attacker to modify application configuration.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Use of PHP unserialize function on untrusted input allows attacker to modify application c".
+- Use of PHP unserialize function on untrusted input allows attacker to modify application configuration.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Use of PHP unserialize function on untrusted input allows attacker to modify app”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
 
 ## Tests
```

## 2026-10-28 14:45 — 49 diff lines
- items: 18 (supported 18), FP rules 4, chains 1, state mature

```diff
--- mass_assign@current
+++ mass_assign@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-915 · OWASP API3:2023
-> evidence: 24 items, 23 supported, 4 FP rules, 1 chains
+> evidence: 18 items, 18 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 The server binds client-supplied fields straight onto a model, so a client can set properties the UI never exposes — including privilege fields.
@@ -26,7 +26,7 @@
 
 ## Techniques (what to change)
 
-- "Mass assignment" is the name of a feature in Ruby on Rails that allows simultaneous modification of multiple object attributes.  _(merged 2 duplicate row(s))_
+- "Mass assignment" is the name of a feature in Ruby on Rails that allows simultaneous modification of multiple object attributes.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“"Mass assignment" is the name of a feature in Ruby on Rails that allows simultan”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
 - Application for using LLMs allows modification of a sensitive variable using mass assignment.  _(merged 1 duplicate row(s))_
@@ -41,9 +41,6 @@
 - Media library allows deserialization of objects by untrusted Java applets, leading to arbitrary code execution.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Media library allows deserialization of objects by untrusted Java applets, leadi”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Public writeup evidence for mass_assign: AI agent trust boundary.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** Refuted if the fetched page no longer contains this exact span, or if the described behaviour is corrected or withdrawn by the publisher.
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://www.varonis.com/blog/rogue-agent-dialogflow-attack>
 - Python script allows remote attackers to execute arbitrary code using pickled objects.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Python script allows remote attackers to execute arbitrary code using pickled ob”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
@@ -59,18 +56,6 @@
 - Use of PHP unserialize function on untrusted input allows attacker to modify application configuration.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Use of PHP unserialize function on untrusted input allows attacker to modify app”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-
-## Tests
-
-- To decide this case, observe: How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (mass_assign.bypass.a_fillable_allowlist_still_admits_a_dangerous_key_if_it_is_listed_explicitly) states the full boundary.
-  - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
-- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 2 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (mass_assign.fp_rule.ignoring_an_unknown_field_is_a_design_choice_until_a_privilege_field_is_actually_written) states the full boundary.
-  - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
-- To decide this case, observe: How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (mass_assign.validation.proof_is_a_readback_of_the_persisted_privilege_field_not_a_2xx_response) states the full boundary.
-  - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
 
 ## Validation bar (how to prove it)
 
```

## 2026-10-28 17:55 — 41 diff lines
- items: 12 (supported 12), FP rules 4, chains 1, state mature

```diff
--- mass_assign@current
+++ mass_assign@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-915 · OWASP API3:2023
-> evidence: 18 items, 18 supported, 4 FP rules, 1 chains
+> evidence: 12 items, 12 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 The server binds client-supplied fields straight onto a model, so a client can set properties the UI never exposes — including privilege fields.
@@ -32,29 +32,11 @@
 - Application for using LLMs allows modification of a sensitive variable using mass assignment.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Application for using LLMs allows modification of a sensitive variable using mas”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Incorrect deserialization in web browser allows escaping the sandbox.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Incorrect deserialization in web browser allows escaping the sandbox.”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
 - Mass assignment allows modification of arbitrary attributes using modified URL.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Mass assignment allows modification of arbitrary attributes using modified URL.”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Media library allows deserialization of objects by untrusted Java applets, leading to arbitrary code execution.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Media library allows deserialization of objects by untrusted Java applets, leadi”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Python script allows remote attackers to execute arbitrary code using pickled objects.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Python script allows remote attackers to execute arbitrary code using pickled ob”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Ruby on Rails allows deserialization of untrusted YAML to execute arbitrary code.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Ruby on Rails allows deserialization of untrusted YAML to execute arbitrary code”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
 - Source version control product allows modification of trusted key using mass assignment.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Source version control product allows modification of trusted key using mass ass”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Spring framework allows deserialization of objects from untrusted sources to execute arbitrary code.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Spring framework allows deserialization of objects from untrusted sources to exe”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
-- Use of PHP unserialize function on untrusted input allows attacker to modify application configuration.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Use of PHP unserialize function on untrusted input allows attacker to modify app”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
 
 ## Validation bar (how to prove it)
```

## 2026-11-02 23:13 — 11 diff lines
- items: 12 (supported 12), FP rules 4, chains 1, state mature

```diff
--- mass_assign@current
+++ mass_assign@new
@@ -86,7 +86,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/web/mass_assign/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id mass_assign`
+Full class document: `skills/web/mass_assign/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id mass_assign`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 12 (supported 12), FP rules 4, chains 1, state mature

```diff
--- mass_assign@current
+++ mass_assign@new
@@ -5,7 +5,8 @@
 
 # Mass Assignment / Excessive Data Exposure — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 00:36 — 43 diff lines
- items: 16 (supported 16), FP rules 4, chains 1, state mature

```diff
--- mass_assign@current
+++ mass_assign@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-915 · OWASP API3:2023
-> evidence: 12 items, 12 supported, 4 FP rules, 1 chains
+> evidence: 16 items, 16 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 The server binds client-supplied fields straight onto a model, so a client can set properties the UI never exposes — including privilege fields.
@@ -40,6 +40,15 @@
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Source version control product allows modification of trusted key using mass ass”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
 
+## Tests
+
+- A mass assignment flaw is proven when adding an unintended isAdmin parameter to a profile update request causes the created or updated object to carry administrative privilege.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the additional isAdmin parameter is ignored and the resulting object matches the baseline without administrative privilege, so binding is allowlisted The distinguishing check is the resulting object state after the over-posted request versus the baseline object state from the intended fields only If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
+- A mass assignment variant is proven when a nested object in the request body binds fields the caller is not authorized to set, such as a nested role or account object.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the nested privileged field is ignored or rejected and the object state matches the baseline, so nested binding is restricted The distinguishing check is the nested object state after the nested payload versus the baseline object state after the flat payload If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
+
 ## Validation bar (how to prove it)
 
 - A convincing mass-assignment proof is a successful response paired with a readback showing the privileged field changed — a follow-up GET, or the object returned by the same request echoing the new value — because a 2xx on its own does not show the attribute reached the database.  _(merged 1 duplicate row(s))_
@@ -67,6 +76,15 @@
   - **Disproof:** The claim is false when the unguarded model is a value object or DTO that never persists a privilege-bearing column, or when every value in the hand-built array is read from a server-side constant and merged with a validated subset of the request; the marker is then present but the sink is not attacker-reachable.
   - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
 
+## Variants
+
+- A mass assignment variant supplies a role field during account registration, so the newly created account is provisioned with a more privileged role than the registration flow allows.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the supplied role parameter is ignored and the second account carries the same default role as the baseline account, so registration binding is restricted The distinguishing check is the role and accessible functions of the account registered with the extra parameter versus the baseline account If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
+- A mass assignment variant uses constructor binding to set a privileged field at object creation time, so a resource created through the endpoint is born with privileges the caller should not be able to grant.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the privileged field supplied at creation is ignored and both created objects match except for the intended fields, so creation-time binding is restricted The distinguishing check is the field-by-field comparison of the two created objects and the privileges each one carries If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
+
 ## Defence bypasses
 
 - A fillable/guarded allowlist is only a defence as strong as its contents: because the allowlist is an explicit enumeration of attribute names, a single over-broad entry (a whole table of columns, a prefix pattern, or a nested JSON path that includes a privileged sub-key) re-opens mass assignment without weakening the mechanism itself.  _(merged 1 duplicate row(s))_
```

## 2026-11-04 00:37 — 24 diff lines
- items: 16 (supported 16), FP rules 5, chains 1, state mature

```diff
--- mass_assign@current
+++ mass_assign@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-915 · OWASP API3:2023
-> evidence: 16 items, 16 supported, 4 FP rules, 1 chains
+> evidence: 16 items, 16 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 The server binds client-supplied fields straight onto a model, so a client can set properties the UI never exposes — including privilege fields.
@@ -91,6 +91,12 @@
   - **Disproof:** The rule is false when the privileged field is stored in a different model or table from the allowlisted one, or when the ORM writes it through a dedicated setter that the mass-assignment path never reaches, so the over-broad entry still cannot set it.
   - Sources: <https://laravel.com/docs/eloquent> · <https://symfony.com/doc/current/forms.html>
 
+## Rejected before you report
+
+- **Adding an extra parameter to a request changed the response, so extra fields are bound to the object**
+  - Killed by: the extra field was echoed but never stored and the privileges were unchanged, so it was reflected and not bound
+  - Rule: an echoed extra field is not a finding until the stored object or its privileges are shown to change
+
 
 ## Hunt procedure
 
```

## 2026-11-04 00:37 — 21 diff lines
- items: 16 (supported 16), FP rules 6, chains 1, state mature

```diff
--- mass_assign@current
+++ mass_assign@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-915 · OWASP API3:2023
-> evidence: 16 items, 16 supported, 5 FP rules, 1 chains
+> evidence: 16 items, 16 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 The server binds client-supplied fields straight onto a model, so a client can set properties the UI never exposes — including privilege fields.
@@ -96,6 +96,9 @@
 - **Adding an extra parameter to a request changed the response, so extra fields are bound to the object**
   - Killed by: the extra field was echoed but never stored and the privileges were unchanged, so it was reflected and not bound
   - Rule: an echoed extra field is not a finding until the stored object or its privileges are shown to change
+- **A JSON body with a role field set to admin created the account, so the role is mass-assignable**
+  - Killed by: both accounts received the default role and identical functions, so the role field was ignored during registration binding
+  - Rule: an accepted role field is not a finding until the created account is shown to carry the supplied role
 
 
 ## Hunt procedure
```

## 2026-11-04 00:53 — 24 diff lines
- items: 18 (supported 18), FP rules 6, chains 1, state mature

```diff
--- mass_assign@current
+++ mass_assign@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-915 · OWASP API3:2023
-> evidence: 16 items, 16 supported, 6 FP rules, 1 chains
+> evidence: 18 items, 18 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 The server binds client-supplied fields straight onto a model, so a client can set properties the UI never exposes — including privilege fields.
@@ -78,6 +78,12 @@
 
 ## Variants
 
+- A mass assignment variant binds a nested object in the request payload, so a parameter that the API never documents reaches an internal object and modifies a sensitive nested field.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the nested object is rejected or unchanged and matches the baseline, showing nested binding is not exposed.
+  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
+- A mass assignment variant binds a sensitive isAdmin property from the request body, so adding isAdmin true to an otherwise ordinary profile update parameter set promotes the caller's account to administrator.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the added isAdmin parameter is ignored and the account's privileges match the baseline, showing only allow-listed properties are bound.
+  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
 - A mass assignment variant supplies a role field during account registration, so the newly created account is provisioned with a more privileged role than the registration flow allows.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the supplied role parameter is ignored and the second account carries the same default role as the baseline account, so registration binding is restricted The distinguishing check is the role and accessible functions of the account registered with the extra parameter versus the baseline account If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
```

## 2026-11-04 03:38 — 50 diff lines
- items: 20 (supported 20), FP rules 10, chains 1, state mature

```diff
--- mass_assign@current
+++ mass_assign@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-915 · OWASP API3:2023
-> evidence: 18 items, 18 supported, 6 FP rules, 1 chains
+> evidence: 20 items, 20 supported, 10 FP rules, 1 chains
 > maturity: **mature**
 
 The server binds client-supplied fields straight onto a model, so a client can set properties the UI never exposes — including privilege fields.
@@ -47,6 +47,9 @@
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
 - A mass assignment variant is proven when a nested object in the request body binds fields the caller is not authorized to set, such as a nested role or account object.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the nested privileged field is ignored or rejected and the object state matches the baseline, so nested binding is restricted The distinguishing check is the nested object state after the nested payload versus the baseline object state after the flat payload If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
+- Mass assignment of role is proved by adding a role field to a profile update request and observing the account role change in the response.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the role parameter is ignored and the account role in the response and in a follow-up profile read remains unchanged.
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
 
 ## Validation bar (how to prove it)
@@ -90,6 +93,9 @@
 - A mass assignment variant uses constructor binding to set a privileged field at object creation time, so a resource created through the endpoint is born with privileges the caller should not be able to grant.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the privileged field supplied at creation is ignored and both created objects match except for the intended fields, so creation-time binding is restricted The distinguishing check is the field-by-field comparison of the two created objects and the privileges each one carries If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
+- Mass assignment of isAdmin is a variant where adding isAdmin to a registration or update payload creates an administrator account.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when isAdmin in the payload is ignored and the created account has the default non-admin role in a follow-up check.
+  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
 
 ## Defence bypasses
 
@@ -105,6 +111,18 @@
 - **A JSON body with a role field set to admin created the account, so the role is mass-assignable**
   - Killed by: both accounts received the default role and identical functions, so the role field was ignored during registration binding
   - Rule: an accepted role field is not a finding until the created account is shown to carry the supplied role
+- **A submitted field that the framework silently discards — because it is absent from the model's fillable list — is not a mass-assignment finding; the mass-assignment defect requires the unexpected field to actually change persisted state or a privilege-bearing attribute.**
+  - Killed by: The rule is wrong when the discarded-attribute behaviour is a development-only diagnostic that is switched off in production, or when the framework logs and then applies the attribute on a different code path (a fillable check that is bypassed for nested JSON keys, or a direct column write outside the mass-assignment call), in which case the same request that looks discarded in one flow mutates state in another.
+  - Rule: A submitted field that the framework silently discards — because it is absent from the model's fillable list — is not a mass-assignment finding; the mass-assignment defect requires the unexpected field to actually change persisted state or a privilege-bearing attribute.
+- **Filtering a known list of role field names such as isAdmin, admin or role is not a mass-assignment fix; an allowlist must be enforced server-side.**
+  - Killed by: If every alternate field name is rejected by strict schema validation that errors on unknown keys, and only allowlisted fields ever reach the model, the blocklist concern is moot.
+  - Rule: Filtering a known list of role field names such as isAdmin, admin or role is not a mass-assignment fix; an allowlist must be enforced server-side.
+- **An API that accepts a body containing fields it does not know is not automatically vulnerable: the finding only exists once a submitted field maps to a server-side attribute the caller must not control, typically an ownership, role, price or verification flag.**
+  - Killed by: The rule is wrong when the ignored field is not simply inert — for example it feeds a logging/audit sink, a cache key, a search index, a downstream webhook payload, or a denormalised duplicate used for authorisation — in which case the same unexpected field is already attacker-controlled and produces an effect even without touching the protected column.
+  - Rule: An API that accepts a body containing fields it does not know is not automatically vulnerable: the finding only exists once a submitted field maps to a server-side attribute the caller must not control, typically an ownership, role, price or verification flag.
+- **Sending a privileged field and seeing it unchanged is a false mass assignment: the request schema whitelist dropped the field before the handler ran.**
+  - Killed by: If the response echoes your submitted privileged value while the database column is untouched, the 200 you saw is your own input reflected, not confirmation of assignment, and the report must be re-run against committed state before it counts.
+  - Rule: Sending a privileged field and seeing it unchanged is a false mass assignment: the request schema whitelist dropped the field before the handler ran.
 
 
 ## Hunt procedure
```

## 2026-11-04 04:52 — 21 diff lines
- items: 21 (supported 21), FP rules 10, chains 1, state mature

```diff
--- mass_assign@current
+++ mass_assign@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-915 · OWASP API3:2023
-> evidence: 20 items, 20 supported, 10 FP rules, 1 chains
+> evidence: 21 items, 21 supported, 10 FP rules, 1 chains
 > maturity: **mature**
 
 The server binds client-supplied fields straight onto a model, so a client can set properties the UI never exposes — including privilege fields.
@@ -47,6 +47,9 @@
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
 - A mass assignment variant is proven when a nested object in the request body binds fields the caller is not authorized to set, such as a nested role or account object.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the nested privileged field is ignored or rejected and the object state matches the baseline, so nested binding is restricted The distinguishing check is the nested object state after the nested payload versus the baseline object state after the flat payload If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
+- Mass assignment fields that can be guessed without source access let an attacker set writable attributes, because the binder accepts discovered field names from the request.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a guessed privileged field is ignored and the state matches the baseline, so binder did not accept it. The distinguishing check is the object state with the guessed field versus the baseline.
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
 - Mass assignment of role is proved by adding a role field to a profile update request and observing the account role change in the response.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the role parameter is ignored and the account role in the response and in a follow-up profile read remains unchanged.
```

## 2026-11-04 05:10 — 21 diff lines
- items: 22 (supported 22), FP rules 10, chains 1, state mature

```diff
--- mass_assign@current
+++ mass_assign@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-915 · OWASP API3:2023
-> evidence: 21 items, 21 supported, 10 FP rules, 1 chains
+> evidence: 22 items, 22 supported, 10 FP rules, 1 chains
 > maturity: **mature**
 
 The server binds client-supplied fields straight onto a model, so a client can set properties the UI never exposes — including privilege fields.
@@ -44,6 +44,9 @@
 
 - A mass assignment flaw is proven when adding an unintended isAdmin parameter to a profile update request causes the created or updated object to carry administrative privilege.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the additional isAdmin parameter is ignored and the resulting object matches the baseline without administrative privilege, so binding is allowlisted The distinguishing check is the resulting object state after the over-posted request versus the baseline object state from the intended fields only If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
+- A mass assignment test is proven when extra fields in a form are bound to the domain object, because the binder sets properties the user should not edit.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the extra field is ignored and the property matches the baseline, so binding did not set it. The distinguishing check is the property value versus the baseline.
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html>
 - A mass assignment variant is proven when a nested object in the request body binds fields the caller is not authorized to set, such as a nested role or account object.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the nested privileged field is ignored or rejected and the object state matches the baseline, so nested binding is restricted The distinguishing check is the nested object state after the nested payload versus the baseline object state after the flat payload If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
```

## 2026-11-04 16:26 — 11 diff lines
- items: 25 (supported 22), FP rules 10, chains 1, state mature

```diff
--- mass_assign@current
+++ mass_assign@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-915 · OWASP API3:2023
-> evidence: 22 items, 22 supported, 10 FP rules, 1 chains
+> evidence: 25 items, 22 supported, 10 FP rules, 1 chains
 > maturity: **mature**
 
 The server binds client-supplied fields straight onto a model, so a client can set properties the UI never exposes — including privilege fields.
```

## 2026-11-05 00:27 — 27 diff lines
- items: 25 (supported 25), FP rules 10, chains 1, state mature

```diff
--- mass_assign@current
+++ mass_assign@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-915 · OWASP API3:2023
-> evidence: 25 items, 22 supported, 10 FP rules, 1 chains
+> evidence: 25 items, 25 supported, 10 FP rules, 1 chains
 > maturity: **mature**
 
 The server binds client-supplied fields straight onto a model, so a client can set properties the UI never exposes — including privilege fields.
@@ -30,6 +30,15 @@
 - "Mass assignment" is the name of a feature in Ruby on Rails that allows simultaneous modification of multiple object attributes.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“"Mass assignment" is the name of a feature in Ruby on Rails that allows simultan”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
+- ** A POST route with an allowlist added for mass assignment still binds a `PATCH` or `PATCH` with JSON Merge Patch semantics where `{"role": null}` or a sparse patch partially overwrites protected fields without ever appearing as an explicit flat `role` value in POST testing.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** If `PATCH` on the same resource returns 405 or applies the same allowlist as POST (protected field unchanged after patch + readback) and `null` patch values do not delete/clear protected fields, there is no PATCH-merge gap.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html> · <https://breachvex.com/learn/mass-assignment> · <https://dl.acm.org/doi/fullHtml/10.1145/3661167.3661204>
+- ** A route that forwards `req.body` (or a partially filtered body) to a Prisma `update`/`create` call lets `{"author": {"update": {"role": "ADMIN"}}}` or `{"comments": {"create": {...}}}` reach a nested write operator the API never documented, escalating roles or creating linked records even when top-level `role` is allowlisted.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** If bodies containing nested `update`/`create`/`connect` operators are rejected or ignored and the committed object does not change its nested `role` (verified via follow-up read), there is no Prisma nested-write mass assignment on that route.
+  - Sources: <https://breachvex.com/learn/mass-assignment> · <https://safeweave.dev/blog/why-cursor-lets-any-user-make-themselves-admin-cwe-915> · <https://www.assumed-breach.com/blog/mass-assignment>
+- ** An API that exposes an OData-like update surface and forwards `$set` / `$merge` objects into the ORM lets an attacker assign protected fields via `{"$set": {"role": "admin"}}` even when the plain flat JSON allowlist looks correct to a reviewer.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** If `$set`/`$merge` keys are stripped or rejected before the ORM call and the protected field is unchanged on readback while `$set` on an innocuous field works, there is no OData-operator mass assignment.
+  - Sources: <https://breachvex.com/learn/mass-assignment> · <https://dl.acm.org/doi/fullHtml/10.1145/3661167.3661204> · <https://www.assumed-breach.com/blog/mass-assignment>
 - Application for using LLMs allows modification of a sensitive variable using mass assignment.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Application for using LLMs allows modification of a sensitive variable using mas”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/915.html> · <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/>
```

## 2026-11-29 04:15 — 11 diff lines
- items: 25 (supported 25), FP rules 10, chains 1, state mature

```diff
--- mass_assign@current
+++ mass_assign@new
@@ -1,6 +1,8 @@
 ---
 name: mass_assign-hunting
 description: Use when hunting Mass Assignment / Excessive Data Exposure in a api target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
