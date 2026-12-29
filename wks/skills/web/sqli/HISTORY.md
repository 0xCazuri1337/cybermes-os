# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 55 (supported 53), FP rules 15, chains 2, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-05 21:24 — 31 diff lines
- items: 60 (supported 55), FP rules 15, chains 2, state mature

```diff
--- sqli@current
+++ sqli@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-89 · OWASP A03:2021
-> evidence: 55 items, 53 supported, 15 FP rules, 2 chains
+> evidence: 60 items, 55 supported, 15 FP rules, 2 chains
 > maturity: **mature**
 
 Attacker-controlled input is concatenated into a SQL statement, so the query structure becomes attacker-controlled.
@@ -37,6 +37,9 @@
 
 ## Recon signals (where to look)
 
+- A numeric id parameter returning HTTP 200 with different bodies for `id=1 AND 1=1` versus `id=1 AND 1=2` indicates boolean-based blind SQLi in the clause that consumes it  _(merged 1 duplicate row(s))_
+  - **Disproof:** If both responses are byte-identical including length, the input is parameterised or the field is not interpolated.
+  - Sources: <https://owasp.org/sqli> · <https://portswigger.net/sqli>
 - A single quote or a paired OR 1=1 / OR 1=2 pair producing a repeatable response difference is the primary first-order SQLi signal.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the quote and both boolean twins produce byte-identical responses, the field shows no first-order SQLi signal.
   - Sources: <https://raw.githubusercontent.com/OWASP/wstg/master/document/4-Web_Application_Security_Testing/07-Injection/05-SQL_Injection.md> · <https://portswigger.net/web-security/sql-injection>
@@ -115,6 +118,9 @@
 - While this code is careful to avoid SQL Injection, the function does not confirm the user sending the query is authorized to do so.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the function checks the calling user's identity against the requested employee record before returning it, or when an unauthorized caller receives an empty or denied result. Settle it by calling the function as a different authenticated user for the same EmployeeName and comparing the result; if the record is withheld, the missing-authorization flaw is not present.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
+- coupon redemption applies a discount to a cart total  _(merged 1 duplicate row(s))_
+  - **Disproof:** no discount in the response body
+  - Sources: <https://example.com/coupon>
 
 ## Tests
 
```

## 2026-12-06 05:34 — 274 diff lines
- items: 6 (supported 6), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- sqli@current
+++ sqli@new
@@ -15,251 +15,34 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-89 · OWASP A03:2021
-> evidence: 60 items, 55 supported, 15 FP rules, 2 chains
-> maturity: **mature**
+> evidence: 6 items, 6 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
 Attacker-controlled input is concatenated into a SQL statement, so the query structure becomes attacker-controlled.
 
 **Also called:** sql injection, sqli, second order sql injection, nosql injection operator
 
 
-## Prerequisites (do not start without these)
-
-- Any request-controllable value that reaches a SQL query is a candidate injection point, including JSON/XML bodies, cookies and headers, not just GET parameters.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If a field's value is provably never used in any query (e.g. purely client-side sorting or CSRF tokens), it cannot be an injection point.
-  - Sources: <https://raw.githubusercontent.com/OWASP/wstg/master/document/4-Web_Application_Security_Testing/07-Injection/05-SQL_Injection.md> · <https://portswigger.net/web-security/sql-injection>
-- Extraction on MS Access is gated on naming a real column such as username, so the guess-and-check step on column names comes before any value can be pulled out of the database through the injection.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Reading a value out of MS Access with no valid column name in the injected query, or a fabricated column name returning data, refutes this ordering.
-  - Sources: <https://sqlite.org/lang_expr.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/sql-injection/ms-access-sql-injection.md>
-- Prepared/parameterized statements force the DB to separate code from data, so bind-variable queries are the baseline you must establish before treating quote errors as SQLi.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the query string is built by concatenation at runtime even when a parameterized API exists elsewhere, the endpoint is not parameterized.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html> · <https://cwe.mitre.org/data/definitions/89.html>
-
-## Recon signals (where to look)
-
-- A numeric id parameter returning HTTP 200 with different bodies for `id=1 AND 1=1` versus `id=1 AND 1=2` indicates boolean-based blind SQLi in the clause that consumes it  _(merged 1 duplicate row(s))_
-  - **Disproof:** If both responses are byte-identical including length, the input is parameterised or the field is not interpolated.
-  - Sources: <https://owasp.org/sqli> · <https://portswigger.net/sqli>
-- A single quote or a paired OR 1=1 / OR 1=2 pair producing a repeatable response difference is the primary first-order SQLi signal.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the quote and both boolean twins produce byte-identical responses, the field shows no first-order SQLi signal.
-  - Sources: <https://raw.githubusercontent.com/OWASP/wstg/master/document/4-Web_Application_Security_Testing/07-Injection/05-SQL_Injection.md> · <https://portswigger.net/web-security/sql-injection>
-- If the app neither returns query results nor error differences nor timing changes, the query may run asynchronously; absence of in-band signal does not mean absence of SQLi.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If an OAST payload produces no collaborator/DNS callback and conditional time delays stay within baseline jitter, the parameter is very likely not injectable.
-  - Sources: <https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection.html> · <https://raw.githubusercontent.com/OWASP/wstg/v4.2/document/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection.md> · <https://portswigger.net/web-security/sql-injection/blind>
-
 ## Techniques (what to change)
 
-- A UNION-based SQL injection is confirmed by matching the number of columns in the injected result set against the original query using successive NULL placeholders, then selecting data from other tables.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false when the original query always returns a fixed number of columns unrelated to the injection point, when the database does not expose the metadata used (a closed source or heavily restricted RDBMS), or when the response is identical across every NULL-count probe, which proves no UNION result set reached the output.
-  - Sources: <https://portswigger.net/web-security/sql-injection/union-based> · <https://www.w3schools.com/sql/sql_union.asp>
-- A UNION-based SQL injection is confirmed by matching the result-set column count through successively longer runs of NULL placeholders, and NULL is used as the filler because it type-checks in any column position and so maximises the chance the payload succeeds.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If no NULL-counted payload ever produces the extra result set or alters the response, the column count was never matched and the UNION injection is not demonstrated.
-  - Sources: <https://cwe.mitre.org/data/definitions/89.html> · <https://docs.djangoproject.com/en/5.0/topics/db/sql/> · <https://kathan19.gitbook.io/howtohunt/sqli/sql_injection.md>
-- A boolean-based blind SQL injection is confirmed when the application's response changes based on a injected condition that is true versus one that is false, with no error or data returned.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false when the same request produces no behavioural change when the query is rewritten so the value is bound rather than concatenated, because then the condition was never evaluated by the database. It also fails if the observed difference is reproducible with the payload removed or with a syntactically identical but semantically neutral value, which points at response timing, caching, or application logic rather than injection.
-  - Sources: <https://cwe.mitre.org/data/definitions/89.html> · <https://owasp.org/www-community/attacks/SQL_Injection> · <https://portswigger.net/web-security/sql-injection/blind>
-- A time-based blind SQL injection is confirmed when the response delay produced by injecting a SLEEP() predicate is measurable and reproducible, and stops when the condition is made false or when the value is bound.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false when the observed delay is identical regardless of the condition, which means the database never evaluated the predicate, or when the delay is caused by the endpoint's own behaviour (slow query, saturation, upstream dependency) rather than by the injected predicate. It also fails when the payload is bound, since the function then receives a literal string and never sleeps.
-  - Sources: <https://owasp.org/www-community/attacks/SQL_Injection> · <https://portswigger.net/web-security/sql-injection> · <https://portswigger.net/web-security/sql-injection/blind>
-- An MSSQL injection point doubles as a privilege-reach probe: calling fn_my_permissions against the database and filtering on a named permission tells the tester which database-level grants the injected session actually holds before they plan any escalation.  _(merged 1 duplicate row(s))_
-  - **Disproof:** fn_my_permissions returning no rows, or an empty grant set, for a login that demonstrably holds the named database permission refutes it as a reach check.
-  - Sources: <https://portswigger.net/web-security/sql-injection> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/sql-injection/mssql-injection.md>
-- Before UNION/blind extraction, querying DBMS-specific version/metadata syntax (e.g. Oracle `SELECT * FROM v$version`, MySQL `@@version`, MSSQL `@@VERSION`) both fingerprints the database type and selects the correct extraction dialect, so a method that works proves the DBMS.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If a version-query payload returns the same error or empty result as a nonsense-table control while a generic boolean probe already confirms injection, the fingerprinting syntax added no information and the DBMS inference is unsupported.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/sql-injection/cheat-sheet> · <https://portswigger.net/web-security/sql-injection/examining-the-database/lab-querying-database-version-mysql-microsoft>
-- Blind boolean injection extracts arbitrary values one character at a time by making the app's visible behaviour depend on a single condition.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the application's behaviour is identical whether the condition is true or false, boolean extraction is impossible and time-based or OAST is required.
-  - Sources: <https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection.html> · <https://raw.githubusercontent.com/OWASP/wstg/v4.2/document/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection.md> · <https://portswigger.net/web-security/sql-injection/blind>
-- Error-based SQL injection extracts data by triggering database error messages that echo the injected value or the attacked metadata, and is confirmed when an error response reveals a table, column, or value that was not present in the baseline.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false when the error message only reports a syntax or constraint violation with no embedded target value, or when the same error appears before any injection is attempted, which means the message is a framework default rather than a data channel. If the value only ever appears in the application's own echoed input and never in a database error, the finding is verbose errors, not error-based injection.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/sql-injection/blind>
-- For example, consider using persistence layers such as Hibernate or Enterprise Java Beans, which can provide significant protection against SQL injection if used properly.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“For example, consider using persistence layers such as Hibernate or Enterprise J”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/89.html> · <https://owasp.org/www-community/attacks/SQL_Injection>
-- If authorization information is held in a SQL database, it may be possible to change this information through the successful exploitation of a SQL injection vulnerability.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“If authorization information is held in a SQL database, it may be possible to ch”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/89.html> · <https://owasp.org/www-community/attacks/SQL_Injection>
-- Incrementing ORDER BY <n> until a response change appears infers the column count of the original query even when errors are suppressed.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If every index from 1 upward yields an identical response, ORDER BY cannot be used for column counting and you must rely on UNION NULL probing.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/sql-injection/union-attacks>
-- Indeed, depending on the implementation, the processing time can be significantly different according to the case (success vs failure) allowing an attacker to mount a time-based attack (delta of some seconds for example).  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when success and failure paths take the same time within measurement noise so no time delta distinguishes them. Settle it by timing repeated valid and invalid requests and comparing distributions; if the processing times overlap and no consistent delta of seconds appears, the timing oracle is absent.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
-- Input validation will not always prevent SQL injection, especially if you are required to support free-form text fields that could contain arbitrary characters.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Input validation will not always prevent SQL injection, especially if you are re”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/89.html> · <https://owasp.org/www-community/attacks/SQL_Injection>
-- Inside an injected MS Access query, TOP and LAST act as row selectors, so the tester can cap or reverse the result set and page out a table's records instead of dumping it whole.  _(merged 1 duplicate row(s))_
-  - **Disproof:** TOP or LAST modifiers rejected as syntax by the same injection point, or accepted but leaving the returned rows unchanged, refute their use as row-selection controls.
-  - Sources: <https://sqlite.org/lang_expr.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/sql-injection/ms-access-sql-injection.md>
-- MySQL schema and table names come out of a UNION SELECT with GROUP_CONCAT over information_schema, and the alternating letter case of the quoted keywords is the point: the enumeration has to be sent in mixed case so a filter matching keywords in one fixed case does not stop it.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A filter that blocks the mixed-case spelling while letting the all-lowercase form through, or a UNION SELECT that returns no schema rows despite a working injection point, refutes this enumeration route.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/sql-injection/mysql-injection/README.md>
-- Naming a target table turns the same UNION SELECT pattern into a column dictionary, so the tester moves from which tables exist to exactly which attributes the injected query can reference.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The column enumeration coming back empty for a table that the same injection point can already read rows from refutes this metadata route.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/sql-injection/mysql-injection/README.md>
-- On MSSQL a single injected UNION SELECT over information_schema.columns hands back the schema, table and column names of the current database at once, and on error-based vectors every selected expression has to carry an alias or the query will not come back.  _(merged 1 duplicate row(s))_
-  - **Disproof:** An error-based injected select that errors purely because an expression lacks an alias, or a schema enumeration that returns no rows despite a working injection point, refutes these requirements.
-  - Sources: <https://portswigger.net/web-security/sql-injection> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/sql-injection/mssql-injection.md>
-- Once a UNION SELECT column count is aligned, the tester can read a chosen position out of a table with a wildcard select and never has to know the column's name, which is how data leaves the database once the injection point is confirmed.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A wildcard select that returns nothing from a table known to be readable, or one that fails purely on a column-count mismatch, refutes the positional-access claim.
-  - Sources: <https://cwe.mitre.org/data/definitions/89.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/sql-injection/README.md>
-- SQL injection is confirmed by a boolean differential: a condition that is always true returns the normal row count while the same condition forced false returns a different one.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the application returns an identical response for true and false conditions, which indicates the value is escaped, parameterised, or never reaches a SQL parser.
-  - Sources: <https://owasp.org/www-community/attacks/SQL_Injection> · <https://portswigger.net/web-security/sql-injection> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/05.%20Web%20Exploitation/25.%20SQL%20Injection%20Fundamentals/SQL%20Injection%20Fundamentals.md>
-- UNION SELECT NULL with increasing NULL counts finds the column count, then a string marker in each position finds a column type that can carry exfiltrated data.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the response is identical for wrong and correct NULL counts, the UNION column-count method is ineffective and you must use boolean or error-based inference.
-  - Sources: <https://raw.githubusercontent.com/OWASP/wstg/master/document/4-Web_Application_Security_Testing/07-Injection/05-SQL_Injection.md> · <https://portswigger.net/web-security/sql-injection/union-attacks>
-- When a SQLi sink consumes an XML body, encoding SQL metacharacters as XML entities (dec_entities/hex_entities) evades a WAF that pattern-matches the raw body but not the parser-decoded value, while the application still executes the decoded SQL.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If the same XML-entity-encoded payload and its plain-text twin are both blocked, or the encoded form returns a parse error / literal-match control identical to baseline, the WAF normalises XML entities before inspection and the bypass does not exist on that target.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/sql-injection> · <https://portswigger.net/web-security/sql-injection/lab-sql-injection-with-filter-bypass-via-xml-encoding>
-- Where one server-side script dispatches on the presence of a parameter, deleting the parameter name selects a different branch, so an attacker reaches code paths the UI never exposes.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Every branch is selected by an explicit, validated parameter value rather than by parameter presence, and omitting a mandatory field is rejected with a validation error before any state is read or written.
-  - Sources: <https://portswigger.net/web-security/logic-flaws/examples> · <https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/10-Business_Logic_Testing/02-Test_Ability_to_Forge_Requests>
-- While this code is careful to avoid SQL Injection, the function does not confirm the user sending the query is authorized to do so.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the function checks the calling user's identity against the requested employee record before returning it, or when an unauthorized caller receives an empty or denied result. Settle it by calling the function as a different authenticated user for the same EmployeeName and comparing the result; if the record is withheld, the missing-authorization flaw is not present.
-  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- coupon redemption applies a discount to a cart total  _(merged 1 duplicate row(s))_
-  - **Disproof:** no discount in the response body
-  - Sources: <https://example.com/coupon>
-
-## Tests
-
-- Authorization applied only where the frontend happens to select the field is bypassed when the same field, requested directly in a hand-built operation with no frontend involvement, returns the value the UI suppresses - a populated object rather than null or an error.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false when the resolver enforces the authorization itself, because a resolver-level check runs regardless of what the selection set asks for - which is exactly why returning null with no error, rather than a value, is the observable that separates the two. It is also false if the field is exposed through a separate root mutation or query the low-privilege account is denied at the operation level, since a different root field is a different authorization surface and belongs to a different finding. And a null value that the schema marks nullable is not evidence of enforcement: re-test against the non-null variant or with a field whose resolver would have to raise an error to deny access, and treat a silent null as inconclusive rather than as a pass.
-  - Sources: <https://cwe.mitre.org/data/definitions/1220.html> · <https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/> · <https://spec.graphql.org/September2025/>
... (truncated)
```
