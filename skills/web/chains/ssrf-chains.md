# SSRF internal fetch to cloud metadata credential theft

## Objective

Goal: **account_compromise**.

An SSRF that returns internal content first proves the server fetches attacker-chosen addresses, then the same fetch aimed at the metadata service yields live instance credentials.

## Preconditions

Not yet researched.

## Initial Weakness

**Step 1.** Prove SSRF by returning in the response body content that only the server could have fetched from an internal address.

- Why: The internal body is the observable that the server fetched an attacker-chosen URL; without it the metadata request is just a guessed URL.

## Chain Steps

**1. `ssrf` — Prove SSRF by returning in the response body content that only the server could have fetched from an internal address.**

- Why: The internal body is the observable that the server fetched an attacker-chosen URL; without it the metadata request is just a guessed URL.

**2. `ssrf` — Aim the proven fetch at the instance metadata endpoint and spend the returned temporary credentials with the application authority.**

- Why: The metadata credential theft chain describes reusing the server fetch to harvest instance credentials; that reuse is the escalation from reachability to account compromise.

## Required Conditions

Not yet researched.

## Impact

Internal fetch proves reachability; metadata credentials convert reachability into account compromise with the instance role.

## Detection Strategy

Not yet researched.

## Validation

Not yet researched.

## Real-World Examples

Not yet researched.

## Related Bug Classes

- `ssrf` — canonical: [`skills/web/ssrf/CLASS.md`]

## References

- **cwe.mitre.org** — <https://cwe.mitre.org/data/definitions/918.html>
- **httpd.apache.org** — <https://httpd.apache.org/docs/2.4/mod/mod_proxy.html>
- **owasp.org** — <https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/>
- **unit42.paloaltonetworks.com** — <https://unit42.paloaltonetworks.com/threat-brief-owassrf/>
- **wiz.io** — <https://www.wiz.io/blog/red-agent-pov-ssrf>
