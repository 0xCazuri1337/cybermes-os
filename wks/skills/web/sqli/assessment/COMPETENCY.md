# Methodology — SQL Injection

> Derived from 6 verified items. Regenerate with `python -m wks.methodgen --class sqli --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** Attacker-controlled input is concatenated into a SQL statement, so the query structure becomes attacker-controlled.

**References.** CWE-89 · A03:2021

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**UNION-based SQL Injection: extract data by appending UNION SELECT with matching column count and types**

UNION-based SQLi combines attacker-controlled SELECT with original query to return arbitrary data. Prerequisites: (1) Injection point in SELECT query; (2) Known column count (ORDER BY, UNION SELECT NULL); (3) Compatible data types per column; (4) Visible output in response. Attack flow: determine column count → identify injectable columns → extract schema (information_schema, sys.tables) → extract data. Payloads: ' UNION SELECT NULL,NULL,NULL--, ' UNION SELECT 1,version(),database()--, ' UNION SELECT table_name,column_name,null FROM information_schema.columns--. Bypass: comments (--, #, /*), encoding, case variation, whitespace manipulation, stacked queries. Tools: SQLMap, NoSQLMap, custom scripts. Detection: WAF logs, error monitoring, input validation testing. Mitigation: parameterized queries (prepared statements), ORM, least privilege DB accounts, WAF, input validation.

- *Disproof:* Parameterized queries, ORM, least privilege DB accounts, WAF, input validation
- *Evidence:* high_confidence — [cwe-89](local://cwe-89); [owasp-sqli](local://owasp-sqli); [parameterized-queries](local://parameterized-queries)

**Boolean-based Blind SQL Injection: infer data via true/false application behavior differences**

Boolean-based blind SQLi extracts data bit-by-bit by observing application behavior changes. Technique: inject conditional payloads that change page content based on boolean result. Payloads: ' AND (SELECT SUBSTRING(version(),1,1))='5'-- (true: normal page), ' AND (SELECT SUBSTRING(version(),1,1))='6'-- (false: different page). Binary search per character: ASCII range 32-126. Optimizations: time-based for faster extraction, concurrent requests. Tools: SQLMap (--technique=B), custom binary search scripts. Detection: monitor for high-volume similar requests with slight variations, response length analysis. Mitigation: parameterized queries, WAF, rate limiting, generic error pages.

- *Disproof:* Parameterized queries, WAF, rate limiting, generic error pages
- *Evidence:* high_confidence — [binary-search-extraction](local://binary-search-extraction); [cwe-89-blind](local://cwe-89-blind); [owasp-blind-sqli](local://owasp-blind-sqli)

**Time-based Blind SQL Injection: infer data via measurable response time delays**

Time-based blind SQLi uses database sleep functions to create measurable delays. Payloads: MySQL: ' AND (SELECT SLEEP(5) FROM dual WHERE SUBSTRING(version(),1,1)='5')--; PostgreSQL: ' AND (SELECT pg_sleep(5) WHERE SUBSTRING(version(),1,1)='5')--; SQL Server: ' AND (SELECT CASE WHEN SUBSTRING(@@version,1,1)='5' THEN WAITFOR DELAY '0:0:5' END)--; Oracle: ' AND (SELECT CASE WHEN SUBSTR((SELECT banner FROM v$version),1,1)='5' THEN DBMS_PIPE.RECEIVE_MESSAGE('a',5) END FROM dual)--. Threshold: typically 3-5 second delay indicates true. Network jitter considerations: multiple samples, statistical analysis. Tools: SQLMap (--technique=T), custom timing scripts. Detection: monitor for requests with consistent delays, high response time variance. Mitigation: parameterized queries, WAF, query timeout limits, rate limiting.

- *Disproof:* Parameterized queries, WAF, query timeout limits, rate limiting
- *Evidence:* high_confidence — [db-sleep-functions](local://db-sleep-functions); [network-jitter](local://network-jitter); [owasp-time-sqli](local://owasp-time-sqli)

**Second-order SQL Injection: malicious input stored and later used in unsafe query context**

Second-order SQLi stores payload that executes in a different function/context. Flow: (1) Attacker submits payload in stored field (username, profile, address); (2) Application stores payload safely (parameterized); (3) Later function retrieves stored value and uses it unsafely in dynamic query. Example: registration stores 'admin'--' as username; password reset builds query: "SELECT * FROM users WHERE username='" + stored_username + "'". Payload executes in reset function. Detection: test all stored inputs in all downstream functions, trace data flow. Tools: custom multi-step testing, taint analysis. Mitigation: parameterized queries everywhere, never trust stored data, treat all data as untrusted.

- *Disproof:* Parameterized queries everywhere, never trust stored data, treat all data as untrusted
- *Evidence:* high_confidence — [cwe-89-stored](local://cwe-89-stored); [data-flow-analysis](local://data-flow-analysis); [owasp-second-order](local://owasp-second-order)

**Error-based SQL Injection: extract data via deliberately induced database error messages**

Error-based SQLi leverages database error messages to exfiltrate data. Techniques: (1) Type conversion: CAST((SELECT version()) AS INT); (2) ExtractValue/UpdateXML (MySQL): ExtractValue(1, CONCAT(0x3a, (SELECT version()))); (3) Polygon/Geometry (PostGIS): ST_GeomFromText('POINT('||version()||')'); (4) Division by zero: 1/(SELECT 1 FROM dual WHERE version() LIKE '%%'); (5) Subquery errors: AND (SELECT 1 FROM (SELECT COUNT(*),CONCAT(version(),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a). Payloads work when errors are displayed to user. Bypass: error suppression, custom error pages. Tools: SQLMap (--technique=E), custom payloads. Mitigation: disable detailed error messages in production, parameterized queries, WAF.

- *Disproof:* Disable detailed error messages, parameterized queries, WAF, custom error pages
- *Evidence:* high_confidence — [cwe-209](local://cwe-209); [mysql-extractvalue](local://mysql-extractvalue); [owasp-error-sqli](local://owasp-error-sqli)

**NoSQL Injection: operator injection in MongoDB and other document databases via query operators**

NoSQL injection exploits flexible query structures in document databases. MongoDB operators: $ne, $gt, $lt, $regex, $where, $exists, $nin. Attack vectors: (1) Operator injection: {"username": {"$ne": null}, "password": {"$ne": null}} bypasses auth; (2) $where JavaScript: {"$where": "this.credits == this.debits"}; (3) $regex: {"username": {"$regex": "^adm"}}; (4) Query injection via JSON: {"username": "admin", "password": {"$gt": ""}}; (5) PHP: $_GET['user'] passed directly to find(). Tools: NoSQLMap, custom scripts. Detection: monitor for operator keys in input, $where usage. Mitigation: validate input types, use Mongoose/schema validation, disable $where, use parameterized queries (MongoDB driver), sanitize keys.

- *Disproof:* Validate input types, use Mongoose/schema validation, disable $where, use parameterized queries, sanitize keys
- *Evidence:* high_confidence — [cwe-943](local://cwe-943); [mongodb-operator-injection](local://mongodb-operator-injection); [mongoose-validation](local://mongoose-validation)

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
