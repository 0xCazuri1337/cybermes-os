<!-- GENERATED from db/wks.db — do not edit -->
# NoSQL / Operator Injection

> surface: `web` · CWE: 943 · OWASP: A03:2021
> maturity: **mature** — 36 items, 36 supported, 12 FP rules, 1 chains

A document query is built from a parsed structure so type and operator semantics become attacker-controlled.

**Aliases:** nosql injection, mongo injection, operator injection

## Signal

- **A JSON request field documented as a string that returns a structurally different response when sent as an object ({$ne:null}, {$exists:true}) is a NoSQL injection signal, because the value type changed the query's behaviour rather than being rejected.**  
  `high_confidence` · score 0.954 · disproved by: If the object, integer and boolean forms of the field all return the same 400/422 validation error and only the documented string form reaches the handler, the field is type-guarded and there is no injection signal on that endpoint.
  sources: <https://blog.sonarsource.com/nosql-injections-in-rocket-chat/> · <https://sourcegraph.com/blog/code-review-checklist>

## Technique

- **Sending {"$ne":1} or {"$ne":null} as a credential or token field in a JSON login body bypasses the equality check, because the field is compared as an always-true query operator rather than as a literal string.**  
  `high_confidence` · score 0.954 · disproved by: If {"password":{"$ne":1}} returns the same 401 and body as the wrong-password baseline while a correct password still returns 200, the credential is not compared through a query operator and the operator-injection auth bypass does not exist on that endpoint.
  sources: <https://blog.sonarsource.com/nosql-injections-in-rocket-chat/> · <https://firebase.google.com/docs/firestore/security/rules-query>
- **A $regex operator object in a lookup field turns the response into a boolean oracle, letting an attacker recover a secret token one character at a time by repeated prefix guesses against an unauthenticated endpoint.**  
  `high_confidence` · score 0.954 · disproved by: If {"token":{"$regex":"^A"}} and {"token":{"$regex":"^ZZZZ"}} produce byte-identical responses, and the same for every prefix tried, there is no observable difference to build an oracle from and the blind character-leak technique does not work against this endpoint.
  sources: <https://blog.sonarsource.com/nosql-injections-in-rocket-chat/> · <https://firebase.google.com/docs/firestore/security/rules-query>
- **An `application/x-www-form-urlencoded` body such as `password[$ne]=null` is parsed by `qs`/Express-style parsers into `{password:{$ne:null}}` before reaching Mongoose, converting a scalar equality check into an always-true operator even though no JSON body was sent.**  
  `high_confidence` · score 0.8085 · disproved by: ** If the bracket-encoded form returns the same 401/body as a wrong-password scalar control while a JSON `{"$ne":null}` form also fails, and the application type-checks the field to a string before querying, the parser never produced an operator object on that endpoint.
  sources: <https://cwe.mitre.org/data/definitions/943.html> · <https://portswigger.net/web-security/nosql-injection> · <https://safeguard.sh/resources/blog/nosql-injection-prevention-mongodb>
- **These can allow attackers to escalate their privileges, to execute arbitrary system commands on the host server, and to steal confidential user data and chat messages.**  
  `high_confidence` · score 0.802 · disproved by: Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“These can allow attackers to escalate their privileges, to execute arbitrary sys”) does not occur under a test that isolates that control.
  sources: <https://cwe.mitre.org/data/definitions/943.html> · <https://blog.sonarsource.com/nosql-injections-in-rocket-chat/>
- **Operators such as `$expr` (aggregation expression evaluation) and `$jsonSchema` (schema-validation query operator, e.g. CVE-2026-13064 resource-exhaustion via deeply nested `$jsonSchema`) widen or DoS a query in ways `$ne`/`$gt` payloads never test, so a filter that blocks comparison operators can still be reached via these operators.**  
  `high_confidence` · score 0.781 · disproved by: ** If `$expr`/`$jsonSchema`-bearing filters are rejected with a validation error or return the literal-match control while `$ne` succeeds, those operators are not accepted in that query context and the distinct surface does not apply.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/NoSQL_Injection_Prevention_Cheat_Sheet.html> · <https://www.mongodb.com/docs/manual/reference/operator/query/> · <https://www.mongodb.com/alerts/rss>
- **"abstract": "Sonar's research uncovered NoSQL injection vulnerabilities in Rocket.Chat that allow attackers to bypass authentication or extract data by injecting MongoDB query operators into user-controlled input fields.**  
  `high_confidence` · score 0.772 · disproved by: Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“"abstract": "Sonar's research uncovered NoSQL injection vulnerabilities in Rocke”) does not occur under a test that isolates that control.
  sources: <https://blog.sonarsource.com/nosql-injections-in-rocket-chat/> · <https://portswigger.net/web-security/nosql-injection>
- **Applications forwarding attacker-controlled objects into Mongoose `populate({ match: ... })` can be injected with `$where` that executes as JavaScript on the Node application server via the in-process `sift` library (CVE-2024-53900, bypassed as CVE-2025-23061 via nested `$where` under `$or`), even where MongoDB server-side JS is disabled.**  
  `high_confidence` · score 0.7535 · disproved by: ** If a `$where`-bearing `match` object is rejected or treated as a literal filter on a patched Mongoose (>=8.9.5) and produces no JS side effect (no error, delay, or callback) while a top-level `$where` control also fails, the `sift` execution path is not reachable.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/NoSQL_Injection_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/nosql-injection> · <https://www.invicti.com/blog/web-security/nosql-injection-cheat-sheet> · <https://safeguard.sh/resources/blog/nosql-injection-prevention-mongodb>

## Test

- **A NoSQL injection test is proven when injection bypasses authentication, because the injected query condition returns a matching user without valid credentials.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when the injection condition fails to log in and matches the wrong-password control, so authentication was not bypassed. The distinguishing check is the injection login result versus the baseline.
  sources: <https://cwe.mitre.org/data/definitions/943.html> · <https://portswigger.net/web-security/nosql-injection>
- **NoSQL boolean injection is proved by adding a boolean operator to a query parameter and observing the response change from no results to many results.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when the boolean operator is treated as a literal string and the response is identical to the baseline query.
  sources: <https://cwe.mitre.org/data/definitions/943.html> · <https://portswigger.net/web-security/nosql-injection>
- **To decide this case, observe: This LOOKS like a NoSQL injection because the response body contains every document including fields the app normally treats as sensitive, which reads exactly like a $ne-null bypass.**  
  `high_confidence` · score 0.9065 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (nosql.fp_rule.public_list_endpoint_returning_everything_is_not_injection) states the full boundary.
  sources: <https://blog.sonarsource.com/nosql-injections-in-rocket-chat/> · <https://www.hackprosec.com/penetration-testing.html> · <https://portswigger.net/web-security/nosql-injection>
- **To decide this case, observe: Mechanism: Returning more documents than the caller should see is by itself an access-control or pagination bug, not NoSQL injection; it becomes injection only when the widening was produced by an operator the caller supplied.**  
  `high_confidence` · score 0.854 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (nosql.fp_rule.an_unauthorized_document_returned_because_the_query_matched_more_is_still_injection_only_if_the_operator_was_attacker_controlled) states the full boundary.
  sources: <https://firebase.google.com/docs/firestore/security/rules-query> · <https://portswigger.net/web-security/nosql-injection> · <https://www.mongodb.com/docs/manual/reference/operator/query/>

## Validation

- **A NoSQL endpoint counts as validated-guarded only when a field-level operator object, a top-level operator such as $where, and a non-allowlisted field name are each rejected, because any one of the three passing leaves an injection path.**  
  `high_confidence` · score 0.9265 · disproved by: If {"field":{"$ne":null}} is rejected with a 400 while {"$where":"1"} still changes the result set, the field blocklist is bypassable and the endpoint is NOT guarded; the validation only passes when both the field-level and the top-level operator probes are rejected.
  sources: <https://blog.sonarsource.com/nosql-injections-in-rocket-chat/> · <https://portswigger.net/web-security/nosql-injection>
- **The convincing NoSQL-injection observation is a response whose document set or status code changes between two otherwise identical requests that differ only in the type of the submitted field (a scalar string versus a JSON object or array such as {"$ne": null}), because a normal filter cannot produce that difference.**  
  `high_confidence` · score 0.909 · disproved by: The claim is false when the endpoint legitimately accepts a structured filter and applies the same type coercion to every caller, so the operator-shaped value is treated as a literal and the result set difference comes from the intended filter semantics; in that case the difference is documented behaviour and needs a second probe (a negative operator such as $where or $regex with a measurable side effect) to show attacker control.
  sources: <https://firebase.google.com/docs/firestore/security/rules-query> · <https://portswigger.net/web-security/nosql-injection> · <https://www.mongodb.com/docs/manual/reference/operator/query/>

## Fp Rule

- **A JSON list endpoint that returns every record to an anonymous caller because it is a public list is NOT NoSQL injection; the separating observation is whether an operator object changes the result set relative to a documented-field request.**  
  `high_confidence` · score 0.954 · disproved by: If {"status":{"$ne":"deleted"}} returns a different or larger document set than {"status":"active"} on the same endpoint and credential, the operator changed the query and the finding is genuine NoSQL injection, not a public list.
  sources: <https://blog.sonarsource.com/nosql-injections-in-rocket-chat/> · <https://www.hackprosec.com/penetration-testing.html>
- **Sending the operator payload as a plain string and getting a normal 'no results' response proves only that the value stayed a string, not that the endpoint is safe, because operator injection requires the parameter to arrive as a parsed object.**  
  `high_confidence` · score 0.893 · disproved by: It IS a real negative result if the application type-checks the parameter before it reaches the store - OWASP lists type conversion with strict exception handling as a validation technique - so that the structured payload is coerced or rejected and the query runs with a scalar value. Prove it by showing the value arrives at the query builder as a string or is rejected with a type error; that makes the flat-string test sufficient and this fp_rule not applicable to that endpoint.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html> · <https://www.mongodb.com/docs/manual/reference/operator/query/>
- **Reject a nosql finding until it is distinguished from the adjacent behaviour this class also covers. "An endpoint that blocklists disallowed MongoDB field names but leaves top-level operators enabled is bypassed with {"$where":"..."}, which executes a JavaScript expression per document, is not covered by a field blocklist, and turns a..." and "A JSON request field documented as a string that returns a structurally different response when sent as an object ({$ne:null}, {$exists:true}) is a NoSQL injection signal, because the value type changed the query's behaviour rather than..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**  
  `high_confidence` · score 0.8905 · disproved by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A JSON request field documented as a string that returns a structurall" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
  sources: <https://blog.sonarsource.com/nosql-injections-in-rocket-chat/> · <https://portswigger.net/web-security/nosql-injection>
- **Returning more documents than the caller should see is by itself an access-control or pagination bug, not NoSQL injection; it becomes injection only when the widening was produced by an operator the caller supplied.**  
  `high_confidence` · score 0.8655 · disproved by: The rule is wrong when the widening traces to a server-side query construction that merges the whole request body into the filter — even without an explicit `$`-prefixed payload, a body that legitimately carries an `owner` or `role` field is attacker-controlled and drives the operator-equivalent behaviour, so the two findings collapse into one injection with a non-`$` payload.
  sources: <https://firebase.google.com/docs/firestore/security/rules-query> · <https://www.mongodb.com/docs/manual/reference/operator/query/>
- **String concatenation of user input into a JSON document handed to a MongoDB driver is a code smell but not, by itself, NoSQL injection, because the driver serialises the value as data and operator injection requires the attacker to control the structure of the parsed document.**  
  `high_confidence` · score 0.838 · disproved by: It IS injection if the untrusted value becomes a key - a field name, an operator name, or a nested path segment - because a key cannot be escaped by value serialisation. It is also injection where a framework's parameter parser turns bracket syntax into nested objects before the application sees them, or where the application calls something like eval or JSON.parse on attacker input to build the filter. Show the attacker-controlled key or the parse step and the finding stands.
  sources: <https://cwe.mitre.org/data/definitions/943.html> · <https://www.mongodb.com/docs/manual/reference/operator/query/>
- **A NoSQL injection finding requires the attacker-supplied operator object to reach the query and change which documents match; an application that coerces the request body to a typed or validated model, or that strips keys beginning with `$`, produces a 400 or an unchanged result set and is not vulnerable.**  
  `high_confidence` · score 0.838 · disproved by: The rule is wrong when the operator reaches a secondary sink the coercion does not cover — a count, aggregation, sort, or projection stage, or a second query built from a value taken out of the same body — because the primary query can be fully validated while the derived one still honours the injected operator.
  sources: <https://firebase.google.com/docs/firestore/security/rules-query> · <https://www.mongodb.com/docs/manual/reference/operator/query/>

## Evidence

- **Reaching `$where` means a JavaScript expression is evaluated server-side, which is strictly stronger than reaching `$regex`, and MongoDB implements regex pattern matching with PCRE2, so a successful pattern probe is evidence of a ReDoS-capable sink rather than of arbitrary server-side code execution.**  
  `high_confidence` · score 0.8815 · disproved by: The claim is false on a deployment that disables `$where` (server-side JS execution is off by default in several managed configurations) while leaving `$regex` enabled, in which case only the pattern-level injection is reachable and the two must not be conflated; equally, a server that has disabled both operators shows neither.
  sources: <https://firebase.google.com/docs/firestore/security/rules-fields> · <https://www.mongodb.com/docs/manual/reference/operator/query/> · <https://www.mongodb.com/docs/manual/reference/operator/query/regex/>
- **A convincing observation for this class is: Adjacent behaviour that produces the same observable result: A JSON request field documented as a string that returns a structurally different response when sent as an object ({$ne:null}, {$exists:true}) is a NoSQL injection signal, because the value type changed the query's behaviour rather than...**  
  `high_confidence` · score 0.879 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (nosql.fp_rule.auto.derived) states the full boundary.
  sources: <https://blog.sonarsource.com/nosql-injections-in-rocket-chat/> · <https://blog.orange.tw/posts/2023-08-2023-webconf-the-evolution-of-web-security/> · <https://firebase.google.com/docs/firestore/security/rules-query>
- **A convincing observation for this class is: This LOOKS like a NoSQL injection because the response body contains every document including fields the app normally treats as sensitive, which reads exactly like a $ne-null bypass.**  
  `high_confidence` · score 0.863 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (nosql.fp_rule.public_list_endpoint_returning_everything_is_not_injection) states the full boundary.
  sources: <https://blog.sonarsource.com/nosql-injections-in-rocket-chat/> · <https://www.hackprosec.com/penetration-testing.html>
- **A convincing observation for this class is: An endpoint that returns a byte-identical response for matching and non-matching prefixes has no oracle.**  
  `high_confidence` · score 0.863 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (nosql.technique.regex_oracle_character_by_character_leak) states the full boundary.
  sources: <https://blog.sonarsource.com/nosql-injections-in-rocket-chat/> · <https://www.hackprosec.com/penetration-testing.html>
- **Any claim that a NoSQL injection yields server-side JavaScript execution must first show the query used $where or mapReduce, because the ordinary comparison operators return data and never evaluate attacker-supplied code.**  
  `high_confidence` · score 0.783 · disproved by: The access-control claim survives regardless of $where - if $ne widened the result set, records were disclosed whether or not any code ran. And $where being available is not by itself reachable injection: it must be in the query the attacker can influence. Show the query text and the widened result set separately and label each for the impact it actually supports.
  sources: <https://portswigger.net/web-security/nosql-injection> · <https://www.mongodb.com/docs/manual/reference/operator/query/where/>

## Impact

- **A single blind NoSQL injection that leaks a password reset token escalates to full account takeover of an administrator, because the leaked token authorises a password reset and the admin session then exposes far more attack surface.**  
  `high_confidence` · score 0.9265 · disproved by: If the recovered token is rejected by the reset endpoint (invalid/expired), or the resulting session is denied every privileged route, then the leak does not convert into account takeover and the impact claim reduces to a single blind token disclosure.
  sources: <https://blog.sonarsource.com/nosql-injections-in-rocket-chat/> · <https://www.hackprosec.com/penetration-testing.html>
- **NoSQL injection impact extends beyond authentication bypass: it can yield unauthorized data disclosure, data modification, privilege escalation at the application layer, and in the worst case remote code execution on the database server, exposing the entire backend data store.**  
  `high_confidence` · score 0.854 · disproved by: If all inputs are type-validated to scalars and the query engine rejects operator keys, impact is limited to reflected content only; if the database has dropped JS execution capability, OS-level compromise is not achievable.
  sources: <https://cwe.mitre.org/data/definitions/943.html> · <https://cheatsheetseries.owasp.org/cheatsheets/NoSQL_Injection_Prevention_Cheat_Sheet.html> · <https://github.com/cr0hn/vulnerable-node-mongo> · <https://owasp.org/Top10/A03_2021-Injection/> · <https://portswigger.net/web-security/nosql-injection>

## Variant

- **NoSQL operator injection is a variant where a $ne or $gt operator in a JSON parameter changes the query to match any document.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when the operator is rejected as invalid JSON or treated as a literal value and the query returns only the expected document.
  sources: <https://cwe.mitre.org/data/definitions/943.html> · <https://portswigger.net/web-security/nosql-injection>

## Bypass

- **An endpoint that blocklists disallowed MongoDB field names but leaves top-level operators enabled is bypassed with {"$where":"..."}, which executes a JavaScript expression per document, is not covered by a field blocklist, and turns a stripped result set into an error-based exfiltration channel.**  
  `high_confidence` · score 0.9265 · disproved by: If {"$where":"1==1"}, {"$expr":true} and a throwing expression inside $where are all rejected with a validation error before the query runs, and $where never appears to change the result set, then top-level operators are denied and the field blocklist is not bypassable this way.
  sources: <https://blog.sonarsource.com/nosql-injections-in-rocket-chat/> · <https://blog.orange.tw/posts/2023-08-2023-webconf-the-evolution-of-web-security/>
- **Authentication can be bypassed in a NoSQL login by supplying a query operator that always matches (e.g., {"$ne": null} or {"$gt": ""}) in the password or credential field, so the query returns the target user's document and the application logs the attacker in without a valid password.**  
  `high_confidence` · score 0.854 · disproved by: If the application uses parameterized queries / a query builder that escapes or type-coerces input (e.g., passing input as a string value), $ne/$gt are never evaluated as operators and the bypass fails.
  sources: <https://cwe.mitre.org/data/definitions/943.html> · <https://cheatsheetseries.owasp.org/cheatsheets/NoSQL_Injection_Prevention_Cheat_Sheet.html> · <https://github.com/cr0hn/vulnerable-node-mongo> · <https://portswigger.net/web-security/nosql-injection> · <https://www.mongodb.com/docs/manual/core/query-operators/>
- **Adding a server-side filter clause such as `owner: session.user` to a query does not stop NoSQL injection if the request body is merged into the same filter object afterwards, because a duplicate key in the merged object replaces the server's clause rather than intersecting with it.**  
  `high_confidence` · score 0.838 · disproved by: The rule is false when the merge is implemented so the server clause cannot be overwritten — the filter is built with the trusted key last, the body is projected through an allowlist of permitted fields, or the store applies the trusted clause separately from the user predicate — in which case the injected duplicate is dropped and the query is not widened.
  sources: <https://firebase.google.com/docs/firestore/security/rules-query> · <https://www.mongodb.com/docs/manual/reference/operator/query/>
- **A filter that only ever compares one scalar against one submitted value is bypassable with array-valued and negated operators such as $nin and $ne, which change the comparison's shape rather than its content.**  
  `high_confidence` · score 0.8105 · disproved by: It is blocked if the application coerces the parameter to a scalar of declared type before building the filter, or allowlists the exact set of accepted operators for a queryable field, or uses a driver API that accepts only typed values. It also fails as a bypass if the store is not MongoDB or a compatible document database and does not implement the operator - check the actual backend before assuming operator semantics.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html> · <https://www.mongodb.com/docs/manual/reference/operator/query/>

## Chain Link

- **NoSQL operator injection in a search or filter endpoint, when combined with broken object-level authorization (BOLA/IDOR, CWE-639), allows an attacker to escalate a query from one user's view to a broader dataset, and eventually to full data exposure of the collection.**  
  `high_confidence` · score 0.9175 · disproved by: If the query is anchored to a fixed user ID (e.g., {"user_id": ObjectId(session_user)}) and input cannot alter that subfield, the operator injection cannot change the scoping; if the application enforces per-object ownership checks after the query, the BOLA step fails.
  sources: <https://cwe.mitre.org/data/definitions/943.html> · <https://cheatsheetseries.owasp.org/cheatsheets/NoSQL_Injection_Prevention_Cheat_Sheet.html> · <https://github.com/cr0hn/vulnerable-node-mongo> · <https://owasp.org/Top10/A03_2021-Injection/> · <https://portswigger.net/web-security/nosql-injection>

## Vulnerability

- **NoSQL injection lets an attacker inject query operators (e.g., $ne, $gt, $regex, $where) into loosely typed inputs, bypassing authentication or extracting data from a NoSQL database.**  
  `high_confidence` · score 0.945 · disproved by: If all query inputs are type-validated and the application rejects non-string values where strings are expected, or if no query operators are accepted, injection is neutralized. A login attempt that fails even when sending operator objects disproves exploitation.
  sources: <https://cwe.mitre.org/data/definitions/943.html> · <https://portswigger.net/web-security/nosql-injection> · <https://www.invicti.com/blog/web-security/nosql-injection-cheat-sheet>

## Injection

- **NoSQL frameworks exposing aggregation stages ($function, $accumulator), map-reduce, or JS evaluation in the query layer allow injection of arbitrary JavaScript, leading to remote code execution on the database server rather than just query manipulation.**  
  `high_confidence` · score 0.89 · disproved by: If user input never reaches a JavaScript execution path (validation rejects non-literal input, or the framework only supports safe operators), code execution is not possible.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/NoSQL_Injection_Prevention_Cheat_Sheet.html> · <https://github.com/cr0hn/vulnerable-node-mongo> · <https://portswigger.net/web-security/nosql-injection> · <https://www.mongodb.com/docs/manual/core/query-operators/> · <https://www.mongodb.com/docs/manual/reference/operator/aggregation/function/>
- **User-supplied input is concatenated directly into a NoSQL query (e.g., MongoDB $and/$or selectors), allowing an attacker to inject query operators such as $gt, $ne, $regex, $where, or $expr and alter query logic beyond the application's intent.**  
  `high_confidence` · score 0.854 · disproved by: If the input is strictly validated to a primitive type (e.g., a string email or a numeric ID), operator keys like $gt are rejected; if the driver/ORM wraps user input in a BSON/literal and never merges it as a selector, injection is not possible.
  sources: <https://cwe.mitre.org/data/definitions/943.html> · <https://cheatsheetseries.owasp.org/cheatsheets/NoSQL_Injection_Prevention_Cheat_Sheet.html> · <https://github.com/cr0hn/vulnerable-node-mongo> · <https://portswigger.net/web-security/nosql-injection> · <https://www.mongodb.com/docs/manual/core/query-operators/>

## False-positive rules

- **Hypothesis:** A MongoDB operator payload in a query field proves NoSQL injection
  - **Invalidated by:** both requests returned the same single document and the operator payload was treated as a literal string value, not as a query operator
  - **Rule:** an operator-shaped string is not a NoSQL finding until the operator changes the query semantics, so compare the document set against a literal-string control before reporting

- **Hypothesis:** A 500 error on a JSON body proves operator injection
  - **Invalidated by:** the well-formed body failed with the same 500 and a stack trace naming the JSON parser, so the error came from parsing not from query construction
  - **Rule:** a parser 500 is not NoSQL injection; require a differential between operator and literal forms on a request the parser accepts

- **Hypothesis:** Finding a MongoDB instance on a port proves the application is injectable
  - **Invalidated by:** the application endpoint rejected the payload as a type error and returned no document, and the database port was not reachable from the application path
  - **Rule:** database reachability is not application injection; only a field the application forwards into a query can be a NoSQL sink, so prove the forwarding first

- **Hypothesis:** A $ne payload that logs in as the first user proves auth bypass
  - **Invalidated by:** both requests were rejected with the same invalid-credentials response and no session was issued, so the operator was bound as a value not an operator
  - **Rule:** an auth-shaped NoSQL payload is not a bypass until a session is issued that the literal control does not get; a uniform rejection is a negative test

- **Hypothesis:** String concatenation of user input into a JSON document handed to a MongoDB driver is a code smell but not, by itself, NoSQL injection, because the driver serialises the value as data and operator injection requires the attacker to control the structure of the parsed document.
  - **Invalidated by:** It IS injection if the untrusted value becomes a key - a field name, an operator name, or a nested path segment - because a key cannot be escaped by value serialisation. It is also injection where a framework's parameter parser turns bracket syntax into nested objects before the application sees them, or where the application calls something like eval or JSON.parse on attacker input to build the filter. Show the attacker-controlled key or the parse step and the finding stands.
  - **Rule:** String concatenation of user input into a JSON document handed to a MongoDB driver is a code smell but not, by itself, NoSQL injection, because the driver serialises the value as data and operator injection requires the attacker to control the structure of the parsed document.

- **Hypothesis:** Sending the operator payload as a plain string and getting a normal 'no results' response proves only that the value stayed a string, not that the endpoint is safe, because operator injection requires the parameter to arrive as a parsed object.
  - **Invalidated by:** It IS a real negative result if the application type-checks the parameter before it reaches the store - OWASP lists type conversion with strict exception handling as a validation technique - so that the structured payload is coerced or rejected and the query runs with a scalar value. Prove it by showing the value arrives at the query builder as a string or is rejected with a type error; that makes the flat-string test sufficient and this fp_rule not applicable to that endpoint.
  - **Rule:** Sending the operator payload as a plain string and getting a normal 'no results' response proves only that the value stayed a string, not that the endpoint is safe, because operator injection requires the parameter to arrive as a parsed object.
