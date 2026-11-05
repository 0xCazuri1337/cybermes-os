# SQL injection verbose error confirmation to file-write remote code execution

## Objective

Goal: **remote_code_execution**.

A verbose database error first proves the injection point, then the chain uses the injection to write a file and execute it as code.

## Preconditions

Not yet researched.

## Initial Weakness

**Step 1.** Confirm the injection point from a verbose database error that echoes the constructed query and independently confirms the context.

- Why: The echoed query is the only end-to-end proof that attacker input reached the query verbatim; without it the later file-write step has no confirmed starting point.

## Chain Steps

**1. `sqli` — Confirm the injection point from a verbose database error that echoes the constructed query and independently confirms the context.**

- Why: The echoed query is the only end-to-end proof that attacker input reached the query verbatim; without it the later file-write step has no confirmed starting point.

**2. `sqli` — Chain the confirmed injection to a file write and execution when the database permits file operations, escalating the query to remote code execution.**

- Why: The sqli-to-rce item describes the file-write follow-on as the escalation from injection to code execution; that follow-on only matters once injection is confirmed.

## Required Conditions

Not yet researched.

## Impact

Confirmed injection plus file-write converts data disclosure into remote code execution in the database or web tier.

## Detection Strategy

Not yet researched.

## Validation

Not yet researched.

## Real-World Examples

Not yet researched.

## Related Bug Classes

- `sqli` — canonical: [`skills/web/sqli/CLASS.md`]

## References

- **cwe.mitre.org** — <https://cwe.mitre.org/data/definitions/89.html>
- **owasp.org** — <https://owasp.org/www-community/attacks/SQL_Injection>
- **portswigger.net** — <https://portswigger.net/web-security/sql-injection/blind>
- **portswigger.net** — <https://portswigger.net/web-security/sql-injection/os-command-injection>
