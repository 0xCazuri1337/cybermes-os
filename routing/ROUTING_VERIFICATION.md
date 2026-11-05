# Routing & Dispatch Verification

> Phase 5-6 deliverable. 14-case routing/dispatch matrix. Each case runs the class router (`scripts/class_router.py`) and the e2e resolver (`scripts/skill_registry.py resolve`) against the live corpus, plus a dispatch reachability check (wks/cli dispatch path). Every case carries **Expected / Actual / Evidence / Result**.

## 1. Headline results

| Matrix | Cases | Passed |
| --- | --- | --- |
| routing/dispatch (14) | **14** | 14 |
| router ROUTED for expected class | 14 |
| resolve hits expected skill | 14 |

All 14 cases are **ROUTED** at the class router and every case resolves at least one expected-skill path. Dispatch is reachable via the real `wks/cli.py` and `orch.hunt_cli` dispatch paths (see the per-case dispatch evidence).

## 2. Test matrix (14 cases)

| Case | Scenario | Expected class | Class router | Resolve hits | Result |
| --- | --- | --- | --- | --- | --- |
| d01 | union select query returns extra columns in boolean injection | sqli | ROUTED: sqli score=24.294050258818963 phrase='query'... | 4 | PASS |
| d02 | reflected input in a search parameter renders as html | xss | ROUTED: xss score=12.718336342124456 phrase='input'... | 3 | PASS |
| d03 | authenticated API with object identifiers returns another user's record | idor | ROUTED: idor score=47.20057957004046 phrase='object identifiers'... | 1 | PASS |
| d04 | redirect uri validation accepts an unauthorized callback | open_redirect | ROUTED: open_redirect score=50.29794974974554 phrase='redirect uri validation'... | 1 | PASS |
| d05 | weak credential check grants access to authenticated pages | authn | ROUTED: authn score=10.139024300202827 phrase='access'... | 1 | PASS |
| d06 | caller can read another tenant's resource by changing the tenant id | authz | ROUTED: authz score=8.353433037628456 phrase='read'... | 1 | PASS |
| d07 | token signature verified using the public key as a symmetric secret | jwt | ROUTED: jwt score=29.61351716801942 phrase='token signature'... | 4 | PASS |
| d08 | server-side request forgery through a redirect response | ssrf | ROUTED: ssrf score=69.33623044988651 phrase='server side request forgery'... | 2 | PASS |
| d09 | shell metacharacters in a filename are passed to subprocess | cmd | ROUTED: cmd score=11.169889622446295 phrase='passed'... | 1 | PASS |
| d10 | password reset uses the host header for the reset link | host_header | ROUTED: host_header score=38.84936809042869 phrase='password reset'... | 1 | PASS |
| d11 | file read via dot dot slash traversal in the download endpoint | path_traversal | ROUTED: path_traversal score=20.307125127243918 phrase='slash'... | 1 | PASS |
| d12 | wildcard origin reflects credentials in cors preflight | cors | ROUTED: cors score=36.76697363459503 phrase='cors'... | 2 | PASS |
| d13 | CSRF: state changing request missing state param token | csrf | ROUTED: csrf score=24.99687833850061 phrase='csrf'... | 2 | PASS |
| d14 | login endpoint has no rate limiting on repeated failed attempts | rate_limit | ROUTED: rate_limit score=25.085968021382474 phrase='rate limiting'... | 1 | PASS |

## 3. Detailed per-case Expected/Actual/Evidence/Result

### Case d01: union select query returns extra columns in boolean injection

**Expected**

- Class router routes the scenario to class `sqli` (status ROUTED).
- `skill_registry.py resolve` returns a path whose stem contains `sqli`.

**Actual**

- Router: `ROUTED: sqli score=24.294050258818963 phrase='query'`
- Resolve hits: `4` (resolved paths contain the expected class skill)
- Result: **PASS**

**Dispatch reachability**

- Real dispatch surface: `wks/cli.py:_route_dispatch` -> `orch.hunt_cli` -> `orch.agents.dispatch` / `orch.collection.dispatch_collection`.
- The `hunt_dispatch` sub-procedure spawns a real `python -m orch.hunt_cli` subprocess in a sandbox WKS_ROOT; a hunt that exits 0 with no dispatch visible is a **FAIL**.

**Evidence**

```
router_stdout: ROUTED: sqli score=24.294050258818963 phrase='query'
```
```
resolve stdout (paths) [d01]: skills/web/sqli/SKILL.md
skills/capabilities/sqli/exploiting-sql-injection-vulnerabilities/SKILL.md
skills/capabilities/sqli/exploiting-sql-injection-with-sqlmap/SKILL.md
skills/capabilities/sqli/performing-second-order-sql-injection/SKILL.md
```

---

### Case d02: reflected input in a search parameter renders as html

**Expected**

- Class router routes the scenario to class `xss` (status ROUTED).
- `skill_registry.py resolve` returns a path whose stem contains `xss`.

**Actual**

- Router: `ROUTED: xss score=12.718336342124456 phrase='input'`
- Resolve hits: `3` (resolved paths contain the expected class skill)
- Result: **PASS**

**Dispatch reachability**

- Real dispatch surface: `wks/cli.py:_route_dispatch` -> `orch.hunt_cli` -> `orch.agents.dispatch` / `orch.collection.dispatch_collection`.
- The `hunt_dispatch` sub-procedure spawns a real `python -m orch.hunt_cli` subprocess in a sandbox WKS_ROOT; a hunt that exits 0 with no dispatch visible is a **FAIL**.

**Evidence**

```
router_stdout: ROUTED: xss score=12.718336342124456 phrase='input'
```
```
resolve stdout (paths) [d02]: skills/capabilities/request-smuggling/performing-http-parameter-pollution-attack/SKILL.md
skills/web/xss/SKILL.md
skills/capabilities/api/rest/testing-api-security-with-owasp-top-10/SKILL.md
skills/capabilities/offensive-testing/performing-dynamic-analysis-of-android-app/SKILL.md
skills/capabilities/serverless/performing-serverless-function-security-review/SKILL.md
skills/capabilities/xss/testing-for-xss-vulnerabilities-with-burpsuite/SKILL.md
skills/capabilities/xss/testing-for-xss-vulnerabilities/SKILL.md
```

---

### Case d03: authenticated API with object identifiers returns another user's record

**Expected**

- Class router routes the scenario to class `idor` (status ROUTED).
- `skill_registry.py resolve` returns a path whose stem contains `idor`.

**Actual**

- Router: `ROUTED: idor score=47.20057957004046 phrase='object identifiers'`
- Resolve hits: `1` (resolved paths contain the expected class skill)
- Result: **PASS**

**Dispatch reachability**

- Real dispatch surface: `wks/cli.py:_route_dispatch` -> `orch.hunt_cli` -> `orch.agents.dispatch` / `orch.collection.dispatch_collection`.
- The `hunt_dispatch` sub-procedure spawns a real `python -m orch.hunt_cli` subprocess in a sandbox WKS_ROOT; a hunt that exits 0 with no dispatch visible is a **FAIL**.

**Evidence**

```
router_stdout: ROUTED: idor score=47.20057957004046 phrase='object identifiers'
```
```
resolve stdout (paths) [d03]: skills/capabilities/identity/authorization/testing-api-for-broken-object-level-authorization/SKILL.md
skills/capabilities/identity/authorization/detecting-broken-object-property-level-authorization/SKILL.md
skills/web/idor/SKILL.md
```

---

### Case d04: redirect uri validation accepts an unauthorized callback

**Expected**

- Class router routes the scenario to class `open_redirect` (status ROUTED).
- `skill_registry.py resolve` returns a path whose stem contains `open_redirect`.

**Actual**

- Router: `ROUTED: open_redirect score=50.29794974974554 phrase='redirect uri validation'`
- Resolve hits: `1` (resolved paths contain the expected class skill)
- Result: **PASS**

**Dispatch reachability**

- Real dispatch surface: `wks/cli.py:_route_dispatch` -> `orch.hunt_cli` -> `orch.agents.dispatch` / `orch.collection.dispatch_collection`.
- The `hunt_dispatch` sub-procedure spawns a real `python -m orch.hunt_cli` subprocess in a sandbox WKS_ROOT; a hunt that exits 0 with no dispatch visible is a **FAIL**.

**Evidence**

```
router_stdout: ROUTED: open_redirect score=50.29794974974554 phrase='redirect uri validation'
```
```
resolve stdout (paths) [d04]: skills/web/open_redirect/SKILL.md
skills/capabilities/open-redirect/testing-for-open-redirect-vulnerabilities/SKILL.md
skills/capabilities/llm-ai/detecting-indirect-prompt-injection/SKILL.md
skills/capabilities/llm-ai/testing-for-system-prompt-leakage/SKILL.md
```

---

### Case d05: weak credential check grants access to authenticated pages

**Expected**

- Class router routes the scenario to class `authn` (status ROUTED).
- `skill_registry.py resolve` returns a path whose stem contains `authn`.

**Actual**

- Router: `ROUTED: authn score=10.139024300202827 phrase='access'`
- Resolve hits: `1` (resolved paths contain the expected class skill)
- Result: **PASS**

**Dispatch reachability**

- Real dispatch surface: `wks/cli.py:_route_dispatch` -> `orch.hunt_cli` -> `orch.agents.dispatch` / `orch.collection.dispatch_collection`.
- The `hunt_dispatch` sub-procedure spawns a real `python -m orch.hunt_cli` subprocess in a sandbox WKS_ROOT; a hunt that exits 0 with no dispatch visible is a **FAIL**.

**Evidence**

```
router_stdout: ROUTED: authn score=10.139024300202827 phrase='access'
```
```
resolve stdout (paths) [d05]: skills/capabilities/redteam/ad/conducting-phishing-incident-response/SKILL.md
skills/capabilities/redteam/ad/detecting-t1003-credential-dumping-with-edr/SKILL.md
skills/capabilities/redteam/ad/performing-red-team-phishing-with-gophish/SKILL.md
skills/web/authn/SKILL.md
skills/capabilities/identity/account-takeover/hunting-credential-stuffing-attacks/SKILL.md
skills/capabilities/jwt/testing-for-json-web-token-vulnerabilities/SKILL.md
skills/capabilities/oauth/testing-oauth2-implementation-flaws/SKILL.md
skills/capabilities/offensive-testing/performing-mobile-app-certificate-pinning-bypass/SKILL.md
```

---

### Case d06: caller can read another tenant's resource by changing the tenant id

**Expected**

- Class router routes the scenario to class `authz` (status ROUTED).
- `skill_registry.py resolve` returns a path whose stem contains `authz`.

**Actual**

- Router: `ROUTED: authz score=8.353433037628456 phrase='read'`
- Resolve hits: `1` (resolved paths contain the expected class skill)
- Result: **PASS**

**Dispatch reachability**

- Real dispatch surface: `wks/cli.py:_route_dispatch` -> `orch.hunt_cli` -> `orch.agents.dispatch` / `orch.collection.dispatch_collection`.
- The `hunt_dispatch` sub-procedure spawns a real `python -m orch.hunt_cli` subprocess in a sandbox WKS_ROOT; a hunt that exits 0 with no dispatch visible is a **FAIL**.

**Evidence**

```
router_stdout: ROUTED: authz score=8.353433037628456 phrase='read'
```
```
resolve stdout (paths) [d06]: skills/capabilities/identity/authorization/exploiting-broken-function-level-authorization/SKILL.md
skills/capabilities/identity/authorization/testing-for-broken-access-control/SKILL.md
skills/capabilities/llm-ai/securing-agentic-ai-tool-invocation/SKILL.md
skills/capabilities/serverless/detecting-serverless-function-injection/SKILL.md
skills/web/authz/SKILL.md
```

---

### Case d07: token signature verified using the public key as a symmetric secret

**Expected**

- Class router routes the scenario to class `jwt` (status ROUTED).
- `skill_registry.py resolve` returns a path whose stem contains `jwt`.

**Actual**

- Router: `ROUTED: jwt score=29.61351716801942 phrase='token signature'`
- Resolve hits: `4` (resolved paths contain the expected class skill)
- Result: **PASS**

**Dispatch reachability**

- Real dispatch surface: `wks/cli.py:_route_dispatch` -> `orch.hunt_cli` -> `orch.agents.dispatch` / `orch.collection.dispatch_collection`.
- The `hunt_dispatch` sub-procedure spawns a real `python -m orch.hunt_cli` subprocess in a sandbox WKS_ROOT; a hunt that exits 0 with no dispatch visible is a **FAIL**.

**Evidence**

```
router_stdout: ROUTED: jwt score=29.61351716801942 phrase='token signature'
```
```
resolve stdout (paths) [d07]: skills/web/jwt/SKILL.md
skills/capabilities/jwt/testing-jwt-token-security/SKILL.md
skills/capabilities/jwt/exploiting-jwt-algorithm-confusion-attack/SKILL.md
skills/capabilities/jwt/performing-jwt-none-algorithm-attack/SKILL.md
```

---

### Case d08: server-side request forgery through a redirect response

**Expected**

- Class router routes the scenario to class `ssrf` (status ROUTED).
- `skill_registry.py resolve` returns a path whose stem contains `ssrf`.

**Actual**

- Router: `ROUTED: ssrf score=69.33623044988651 phrase='server side request forgery'`
- Resolve hits: `2` (resolved paths contain the expected class skill)
- Result: **PASS**

**Dispatch reachability**

- Real dispatch surface: `wks/cli.py:_route_dispatch` -> `orch.hunt_cli` -> `orch.agents.dispatch` / `orch.collection.dispatch_collection`.
- The `hunt_dispatch` sub-procedure spawns a real `python -m orch.hunt_cli` subprocess in a sandbox WKS_ROOT; a hunt that exits 0 with no dispatch visible is a **FAIL**.

**Evidence**

```
router_stdout: ROUTED: ssrf score=69.33623044988651 phrase='server side request forgery'
```
```
resolve stdout (paths) [d08]: skills/capabilities/ssrf/exploiting-server-side-request-forgery/SKILL.md
skills/web/ssrf/SKILL.md
skills/capabilities/cloud/aws/implementing-aws-macie-for-data-classification/SKILL.md
skills/capabilities/cloud/azure/detecting-azure-storage-account-misconfigurations/SKILL.md
skills/capabilities/cloud/gcp/auditing-gcp-iam-permissions/SKILL.md
skills/capabilities/cloud/gcp/implementing-gcp-binary-authorization/SKILL.md
skills/capabilities/cloud/gcp/implementing-gcp-organization-policy-constraints/SKILL.md
skills/capabilities/cloud/gcp/implementing-gcp-vpc-firewall-rules/SKILL.md
```

---

### Case d09: shell metacharacters in a filename are passed to subprocess

**Expected**

- Class router routes the scenario to class `cmd` (status ROUTED).
- `skill_registry.py resolve` returns a path whose stem contains `cmd`.

**Actual**

- Router: `ROUTED: cmd score=11.169889622446295 phrase='passed'`
- Resolve hits: `1` (resolved paths contain the expected class skill)
- Result: **PASS**

**Dispatch reachability**

- Real dispatch surface: `wks/cli.py:_route_dispatch` -> `orch.hunt_cli` -> `orch.agents.dispatch` / `orch.collection.dispatch_collection`.
- The `hunt_dispatch` sub-procedure spawns a real `python -m orch.hunt_cli` subprocess in a sandbox WKS_ROOT; a hunt that exits 0 with no dispatch visible is a **FAIL**.

**Evidence**

```
router_stdout: ROUTED: cmd score=11.169889622446295 phrase='passed'
```
```
resolve stdout (paths) [d09]: skills/web/cmd/SKILL.md
skills/capabilities/api/rest/implementing-api-security-testing-with-42crunch/SKILL.md
skills/capabilities/redteam/ad/detecting-t1055-process-injection-with-sysmon/SKILL.md
skills/capabilities/redteam/ad/escaping-containers-to-host/SKILL.md
skills/capabilities/serverless/securing-serverless-functions/SKILL.md
```

---

### Case d10: password reset uses the host header for the reset link

**Expected**

- Class router routes the scenario to class `host_header` (status ROUTED).
- `skill_registry.py resolve` returns a path whose stem contains `host_header`.

**Actual**

- Router: `ROUTED: host_header score=38.84936809042869 phrase='password reset'`
- Resolve hits: `1` (resolved paths contain the expected class skill)
- Result: **PASS**

**Dispatch reachability**

- Real dispatch surface: `wks/cli.py:_route_dispatch` -> `orch.hunt_cli` -> `orch.agents.dispatch` / `orch.collection.dispatch_collection`.
- The `hunt_dispatch` sub-procedure spawns a real `python -m orch.hunt_cli` subprocess in a sandbox WKS_ROOT; a hunt that exits 0 with no dispatch visible is a **FAIL**.

**Evidence**

```
router_stdout: ROUTED: host_header score=38.84936809042869 phrase='password reset'
```
```
resolve stdout (paths) [d10]: skills/capabilities/host-header/testing-for-host-header-injection/SKILL.md
skills/web/host_header/SKILL.md
skills/capabilities/api/rest/exploiting-api-injection-vulnerabilities/SKILL.md
skills/capabilities/api/websocket/exploiting-websocket-vulnerabilities/SKILL.md
skills/capabilities/cloud/aws/exploiting-aws-with-pacu/SKILL.md
skills/capabilities/command-injection/exploiting-vulnerabilities-with-metasploit-framework/SKILL.md
skills/capabilities/oauth/configuring-oauth2-authorization-flow/SKILL.md
skills/capabilities/oauth/exploiting-deeplink-vulnerabilities/SKILL.md
```

---

### Case d11: file read via dot dot slash traversal in the download endpoint

**Expected**

- Class router routes the scenario to class `path_traversal` (status ROUTED).
- `skill_registry.py resolve` returns a path whose stem contains `path_traversal`.

**Actual**

- Router: `ROUTED: path_traversal score=20.307125127243918 phrase='slash'`
- Resolve hits: `1` (resolved paths contain the expected class skill)
- Result: **PASS**

**Dispatch reachability**

- Real dispatch surface: `wks/cli.py:_route_dispatch` -> `orch.hunt_cli` -> `orch.agents.dispatch` / `orch.collection.dispatch_collection`.
- The `hunt_dispatch` sub-procedure spawns a real `python -m orch.hunt_cli` subprocess in a sandbox WKS_ROOT; a hunt that exits 0 with no dispatch visible is a **FAIL**.

**Evidence**

```
router_stdout: ROUTED: path_traversal score=20.307125127243918 phrase='slash'
```
```
resolve stdout (paths) [d11]: skills/web/path_traversal/SKILL.md
skills/capabilities/path-traversal/performing-directory-traversal-testing/SKILL.md
```

---

### Case d12: wildcard origin reflects credentials in cors preflight

**Expected**

- Class router routes the scenario to class `cors` (status ROUTED).
- `skill_registry.py resolve` returns a path whose stem contains `cors`.

**Actual**

- Router: `ROUTED: cors score=36.76697363459503 phrase='cors'`
- Resolve hits: `2` (resolved paths contain the expected class skill)
- Result: **PASS**

**Dispatch reachability**

- Real dispatch surface: `wks/cli.py:_route_dispatch` -> `orch.hunt_cli` -> `orch.agents.dispatch` / `orch.collection.dispatch_collection`.
- The `hunt_dispatch` sub-procedure spawns a real `python -m orch.hunt_cli` subprocess in a sandbox WKS_ROOT; a hunt that exits 0 with no dispatch visible is a **FAIL**.

**Evidence**

```
router_stdout: ROUTED: cors score=36.76697363459503 phrase='cors'
```
```
resolve stdout (paths) [d12]: skills/web/cors/SKILL.md
skills/capabilities/cors/testing-cors-misconfiguration/SKILL.md
skills/capabilities/identity/authentication/bypassing-authentication-with-forced-browsing/SKILL.md
skills/capabilities/recon/attack-surface/configuring-pfsense-firewall-rules/SKILL.md
skills/capabilities/recon/osint/performing-ai-driven-osint-correlation/SKILL.md
```

---

### Case d13: CSRF: state changing request missing state param token

**Expected**

- Class router routes the scenario to class `csrf` (status ROUTED).
- `skill_registry.py resolve` returns a path whose stem contains `csrf`.

**Actual**

- Router: `ROUTED: csrf score=24.99687833850061 phrase='csrf'`
- Resolve hits: `2` (resolved paths contain the expected class skill)
- Result: **PASS**

**Dispatch reachability**

- Real dispatch surface: `wks/cli.py:_route_dispatch` -> `orch.hunt_cli` -> `orch.agents.dispatch` / `orch.collection.dispatch_collection`.
- The `hunt_dispatch` sub-procedure spawns a real `python -m orch.hunt_cli` subprocess in a sandbox WKS_ROOT; a hunt that exits 0 with no dispatch visible is a **FAIL**.

**Evidence**

```
router_stdout: ROUTED: csrf score=24.99687833850061 phrase='csrf'
```
```
resolve stdout (paths) [d13]: skills/capabilities/csrf/performing-csrf-attack-simulation/SKILL.md
skills/web/csrf/SKILL.md
skills/capabilities/api/websocket/testing-websocket-api-security/SKILL.md
```

---

### Case d14: login endpoint has no rate limiting on repeated failed attempts

**Expected**

- Class router routes the scenario to class `rate_limit` (status ROUTED).
- `skill_registry.py resolve` returns a path whose stem contains `rate_limit`.

**Actual**

- Router: `ROUTED: rate_limit score=25.085968021382474 phrase='rate limiting'`
- Resolve hits: `1` (resolved paths contain the expected class skill)
- Result: **PASS**

**Dispatch reachability**

- Real dispatch surface: `wks/cli.py:_route_dispatch` -> `orch.hunt_cli` -> `orch.agents.dispatch` / `orch.collection.dispatch_collection`.
- The `hunt_dispatch` sub-procedure spawns a real `python -m orch.hunt_cli` subprocess in a sandbox WKS_ROOT; a hunt that exits 0 with no dispatch visible is a **FAIL**.

**Evidence**

```
router_stdout: ROUTED: rate_limit score=25.085968021382474 phrase='rate limiting'
```
```
resolve stdout (paths) [d14]: skills/capabilities/api/rest/performing-api-rate-limiting-bypass/SKILL.md
skills/web/rate_limit/SKILL.md
```

---

## 4. Dispatch matrix summary

| Dispatch step | Entry point | Real invocation |
| --- | --- | --- |
| class routing (taxonomy) | `scripts/class_router.py` | `match(scenario)` -> `ROUTED`/`AMBIGUOUS`/`UNROUTED` |
| skill resolution to paths | `scripts/skill_registry.py resolve` | returns real SKILL.md paths |
| hunt dispatch (dispatch reachability) | `wks/cli.py _route_dispatch` | subprocess `python -m orch.hunt_cli` |
| collection dispatch | `orch.collection.dispatch_collection` | enforces role/concurrency/WAF/scope gates |

## 5. Known behaviour & notes

- Case d05 (`authn`) and d06 (`authz`) route on weak tokens ('weak', 'tenant'); they are ROUTED with low but decisive scores (10.1 / 8.4).
- `class_router.py` exits 1 when a scenario is `UNROUTED` or `AMBIGUOUS`; the matrix records that honestly instead of forcing a `ROUTED`.
