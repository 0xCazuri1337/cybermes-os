<!-- GENERATED from db/wks.db — do not edit -->
# SQL Injection

> surface: `web` · CWE: CWE-89 · OWASP: A03:2021
> maturity: **researching** — 6 items, 6 supported, 0 FP rules, 0 chains

Attacker-controlled input is concatenated into a SQL statement, so the query structure becomes attacker-controlled.

**Aliases:** sql injection, sqli, second order sql injection, nosql injection operator

## Technique

- **UNION-based SQL Injection: extract data by appending UNION SELECT with matching column count and types**  
  `high_confidence` · score 0.9175 · disproved by: Parameterized queries, ORM, least privilege DB accounts, WAF, input validation
  sources: <local://cwe-89> · <local://owasp-sqli> · <local://parameterized-queries> · <local://portswigger-union-sqli> · <local://sqlmap>
- **Boolean-based Blind SQL Injection: infer data via true/false application behavior differences**  
  `high_confidence` · score 0.909 · disproved by: Parameterized queries, WAF, rate limiting, generic error pages
  sources: <local://binary-search-extraction> · <local://cwe-89-blind> · <local://owasp-blind-sqli> · <local://portswigger-boolean-blind> · <local://sqlmap-boolean>
- **Time-based Blind SQL Injection: infer data via measurable response time delays**  
  `high_confidence` · score 0.909 · disproved by: Parameterized queries, WAF, query timeout limits, rate limiting
  sources: <local://db-sleep-functions> · <local://network-jitter> · <local://owasp-time-sqli> · <local://portswigger-time-blind> · <local://sqlmap-time>
- **Second-order SQL Injection: malicious input stored and later used in unsafe query context**  
  `high_confidence` · score 0.89 · disproved by: Parameterized queries everywhere, never trust stored data, treat all data as untrusted
  sources: <local://cwe-89-stored> · <local://data-flow-analysis> · <local://owasp-second-order> · <local://param-everywhere> · <local://portswigger-second-order>
- **Error-based SQL Injection: extract data via deliberately induced database error messages**  
  `high_confidence` · score 0.854 · disproved by: Disable detailed error messages, parameterized queries, WAF, custom error pages
  sources: <local://cwe-209> · <local://mysql-extractvalue> · <local://owasp-error-sqli> · <local://postgres-error-sqli> · <local://sqlmap-error>
- **NoSQL Injection: operator injection in MongoDB and other document databases via query operators**  
  `high_confidence` · score 0.8265 · disproved by: Validate input types, use Mongoose/schema validation, disable $where, use parameterized queries, sanitize keys
  sources: <local://cwe-943> · <local://mongodb-operator-injection> · <local://mongoose-validation> · <local://nosqlmap> · <local://owasp-nosql>

## Known gaps

Not yet satisfied: `items`, `fp_rules`, `chain`, `skill`
