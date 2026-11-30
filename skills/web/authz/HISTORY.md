# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-10-02 15:57 — 1 diff lines
- items: 18 (supported 18), FP rules 2, chains 1, state mature

```diff
(initial generation, 2026-10-02)
```

## 2026-10-02 16:07 — 8 diff lines
- items: 18 (supported 18), FP rules 2, chains 1, state mature

```diff
--- authz@current
+++ authz@new
@@ -85,4 +85,4 @@
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://learn.microsoft.com/en-us/aspnet/core/security/authorization> · <https://www.microsoft.com/en-us/security/blog/2026/09/09/threat-matrix-mapping-threats-across-cloud-web-applications/>
 
 ---
-Full class document: `domains/web/authz/EVIDENCE.md` · retrieve more with `python -m wks.cli search "<query>" --class-id authz`
+Full class document: `domains/web/authz/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id authz`
```

## 2026-10-02 19:37 — 87 diff lines
- items: 17 (supported 4), FP rules 2, chains 1, state mature

```diff
--- authz@current
+++ authz@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-862 · OWASP API5:2023
-> evidence: 18 items, 18 supported, 2 FP rules, 1 chains
+> evidence: 17 items, 4 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 An endpoint checks that a caller is authenticated but not that they hold the role or permission the operation requires.
@@ -20,48 +20,48 @@
 
 ## Techniques (what to change)
 
-- The product does not perform an authorization check when an actor attempts to access a resource or perform an action.
+- The product does not perform an authorization check when an actor attempts to access a resource or perform an action. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The product does not perform an authorization check when an actor attempts to access a res".
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/>
-- An attacker could read sensitive data, either by reading the data directly from a data store that is not restricted, or by accessing insufficiently-protected, privileged functionality to read the data.
+- An attacker could read sensitive data, either by reading the data directly from a data store that is not restricted, or by accessing insufficiently-protected, privileged functionality to read the data. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "An attacker could read sensitive data, either by reading the data directly from a data sto".
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/>
-- While the program properly exits if authentication fails, it does not ensure that the message is addressed to the user.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "While the program properly exits if authentication fails, it does not ensure that the mess".
-  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- Chain: reliance on client-side security ( CWE-602 ) allows attackers to bypass authorization using a custom client.
+- Chain: reliance on client-side security ( CWE-602 ) allows attackers to bypass authorization using a custom client. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Chain: reliance on client-side security ( CWE-602 ) allows attackers to bypass authorizati".
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- The product does not perform an authorization check when an actor attempts to access a resource or perform an action.
+- The product does not perform an authorization check when an actor attempts to access a resource or perform an action. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The product does not perform an authorization check when an actor attempts to access a res".
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/> · <https://portswigger.net/web-security/access-control>
-- ACL-based protection mechanism treats negative access rights as if they are positive, allowing bypass of intended restrictions.
+- ACL-based protection mechanism treats negative access rights as if they are positive, allowing bypass of intended restrictions. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "ACL-based protection mechanism treats negative access rights as if they are positive, allo".
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- System monitoring software allows users to bypass authorization by creating custom forms.
+- System monitoring software allows users to bypass authorization by creating custom forms. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "System monitoring software allows users to bypass authorization by creating custom forms.".
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- Chain: product does not properly handle wildcards in an authorization policy list, allowing unintended access.
+- Chain: product does not properly handle wildcards in an authorization policy list, allowing unintended access. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Chain: product does not properly handle wildcards in an authorization policy list, allowin".
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- An attacker could read sensitive data, either by reading the data directly from a data store that is not restricted, or by accessing insufficiently-protected, privileged functionality to read the data.
+- An attacker could read sensitive data, either by reading the data directly from a data store that is not restricted, or by accessing insufficiently-protected, privileged functionality to read the data. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "An attacker could read sensitive data, either by reading the data directly from a data sto".
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/> · <https://portswigger.net/web-security/access-control>
-- While this code is careful to avoid SQL Injection, the function does not confirm the user sending the query is authorized to do so.
+- While this code is careful to avoid SQL Injection, the function does not confirm the user sending the query is authorized to do so. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "While this code is careful to avoid SQL Injection, the function does not confirm the user ".
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- An attacker could modify sensitive data, either by writing the data directly to a data store that is not restricted, or by accessing insufficiently-protected, privileged functionality to write the data.
+- An attacker could modify sensitive data, either by writing the data directly to a data store that is not restricted, or by accessing insufficiently-protected, privileged functionality to write the data. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "An attacker could modify sensitive data, either by writing the data directly to a data sto".
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- Chain: product does not properly check the result of a reverse DNS lookup because of operator precedence ( CWE-783 ), allowing bypass of DNS-based access restrictions.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Chain: product does not properly check the result of a reverse DNS lookup because of opera".
-  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- Terminal server does not check authorization for guest access.
+- Terminal server does not check authorization for guest access. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Terminal server does not check authorization for guest access.".
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- Product does not check the ACL of a page accessed using an "include" directive, allowing attackers to read unauthorized files.
+- Product does not check the ACL of a page accessed using an "include" directive, allowing attackers to read unauthorized files. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Product does not check the ACL of a page accessed using an "include" directive, allowing a".
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
+
+## Tests
+
+- To decide this case, observe: page, while the authenticated call returns the same resource you could already read as that user. The finding survives only when the authenticated response contains object data the same user was never entitled to, or when the status flips because the endpoint skipped its ownership predicate entirely.
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (authz.fprule.differs_only_by_auth_state_is_enumeration_not_bypass) states the full boundary.
+  - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://blog.qualys.com/vulnerabilities-threat-research/2023/11/15/atlassian-confluence-broken-access-control-vulnerability-cve-2023-22515>
 
 ## False-positive rules (when to reject it)
 
@@ -80,7 +80,7 @@
 
 ## Chaining opportunities
 
-- Compromise of an internet-facing web application hands the next link whatever cloud scope that application's own identity carries, because application-held credentials and workload identity tokens are authorized independently of the user who reached the application.
+- Compromise of an internet-facing web application hands the next link whatever cloud scope that application's own identity carries, because application-held credentials and workload identity tokens are authorized independently of the user who reached the application. _(unverified)_
   - **Disproof:** If the application's identity is scoped to nothing outside its own resource, or the identity endpoint is unreachable from the compromised context, or the token is rejected for the target resource, then authentication alone did not grant broader authorization and the chain stops inside the application.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://learn.microsoft.com/en-us/aspnet/core/security/authorization> · <https://www.microsoft.com/en-us/security/blog/2026/09/09/threat-matrix-mapping-threats-across-cloud-web-applications/>
 
```

## 2026-10-03 01:46 — 61 diff lines
- items: 22 (supported 9), FP rules 4, chains 1, state mature

```diff
--- authz@current
+++ authz@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-862 · OWASP API5:2023
-> evidence: 17 items, 4 supported, 2 FP rules, 1 chains
+> evidence: 22 items, 9 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 An endpoint checks that a caller is authenticated but not that they hold the role or permission the operation requires.
@@ -59,12 +59,24 @@
 
 ## Tests
 
-- To decide this case, observe: page, while the authenticated call returns the same resource you could already read as that user. The finding survives only when the authenticated response contains object data the same user was never entitled to, or when the status flips because the endpoint skipped its ownership predicate entirely.
+- To decide this case, observe: Discard the finding when the differential is confined to the shell: an anonymous call returns a login redirect, a 401, or an empty shell page, while the authenticated call returns the same resource you could already read as that user.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (authz.fprule.differs_only_by_auth_state_is_enumeration_not_bypass) states the full boundary.
   - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://blog.qualys.com/vulnerabilities-threat-research/2023/11/15/atlassian-confluence-broken-access-control-vulnerability-cve-2023-22515>
 
+## Validation bar (how to prove it)
+
+- A 401 on an endpoint proves authentication is enforced and says nothing about authorization; the authorization question can only be answered by two accounts with different privileges and the same request.
+  - **Disproof:** The rule does not apply when the endpoint is unauthenticated by design - a genuinely public resource returns the same thing to everyone, and there is no authorization boundary to cross, so a single account suffices. It also weakens if the privilege difference is carried in something other than the identity, such as a per-request role header or a tenant selected by a parameter, in which case varying that value is the equivalent of varying the account. And if the two accounts happen to share a role but differ in ownership, that is a valid two-account test for object-level authorization even though it proves nothing about role-based authorization - the report must say which one it demonstrated.
+  - Sources: <https://docs.spring.io/spring-security/reference/servlet/authorization/authorize-http-requests.html> · <https://graphql.org/learn/authorization/>
+
 ## False-positive rules (when to reject it)
 
+- A URL-pattern authorization list whose first rule is permitAll is not a partial protection that 'mostly works' - the first match wins, so every later rule is dead code and the whole prefix is public.
+  - **Disproof:** The claim is false when the framework composes rules conjunctively rather than first-match - Spring's authorizeHttpRequests is explicitly first-match-wins, but other frameworks intersect a global role requirement with per-route permissions, and several stacks have an authenticated() default that ANDs with the specific rule rather than replacing it. It is also false when the permissive pattern does not actually cover the endpoint: a pattern with a trailing-segment wildcard like /api/* may not match /api/admin/users, and path-parameter normalisation differences between the matcher and the servlet container routinely produce a rule that looks like it matches and does not. And a genuinely enforced control exists if the endpoint is additionally covered by a method-level annotation or a database policy, in which case the HTTP rule is not the only gate.
+  - Sources: <https://docs.spring.io/spring-security/reference/servlet/authorization/authorize-http-requests.html> · <https://graphql.org/learn/authorization/>
+- A field-level check implemented inside one resolver does not evidence an access-control control, because the same rule duplicated across every entry point drifts and leaves one entry unguarded.
+  - **Disproof:** The claim is false when the check is centralised rather than repeated: a single repository or service method that owns the predicate, a database row-level policy, or a framework directive that is applied by an automated rule to every field of the type. In those cases the duplication problem does not arise and the green check on one resolver is genuinely representative. It is also false as a description of a defect in the schema: a directive present on one field of a type is not, on its own, a vulnerability - the finding needs a concrete field or operation that reaches the data without the check.
+  - Sources: <https://portswigger.net/web-security/access-control> · <https://graphql.org/learn/authorization/>
 - A response that differs between anonymous and authenticated callers but returns the same object body is a session-gate artefact, not an authorization bypass.
   - **Disproof:** If the anonymous body contains any record beyond the public fields, or if swapping only the session cookie between two accounts of equal role yields the other account's object, the gate was not an auth gate and the report is real.
   - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://blog.qualys.com/vulnerabilities-threat-research/2023/11/15/atlassian-confluence-broken-access-control-vulnerability-cve-2023-22515>
@@ -72,11 +84,23 @@
   - **Disproof:** If the same frozen session that was denied on a cross-branch target is also denied on a same-branch control target, the finding is an artefact of your setup (session, cache, or fixture) rather than a missing scope check.
   - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught>
 
+## Evidence requirements
+
+- A convincing observation for this class is: The observable is the annotation plus a call site that never passes the proxy.
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (authz.bypass.a_secured_method_is_only_enforced_when_it_is_reached_through_the_proxy) states the full boundary.
+  - Sources: <https://docs.djangoproject.com/en/5.0/topics/auth/default/> · <https://docs.spring.io/spring-security/reference/servlet/authorization/method-security.html>
+
 ## Impact framing
 
 - An unauthenticated injection point that can write application-database records gains administrative authority over the application, because privilege lives in the data layer.
   - **Disproof:** If the injected write cannot alter a role, ownership, or password field, or if the application re-derives privilege from a signed token the write cannot reach, then administrative authority is not gained.
   - Sources: <https://bishopfox.com/blog/critical-sql-injection-in-metabase-via-password-reset-cve-2026-72898> · <https://blog.qualys.com/vulnerabilities-threat-research/2015/10/28/obtain-admin-rights-on-joomla-with-sql-injection>
+
+## Defence bypasses
+
+- Method-level authorization annotations are enforced by an interceptor around the bean, so an internal call path that reaches the annotated method without going through that bean - a self-invocation, a direct construction, a scheduled task, a deserialiser, or a second bean holding a reference - executes it completely unchecked.
+  - **Disproof:** The claim is false when the method is final or private, since Spring AOP proxies cannot intercept those, and that cuts both ways - it means such a method is never checked regardless of the annotation, but also means the annotation there is inert by construction rather than by bypass. It is also false when method security is backed by AspectJ load-time or compile-time weaving rather than Spring AOP, since weaving instruments the bytecode and self-invocation is then enforced. And the bypass is not remotely reachable on its own: it needs an HTTP-reachable entry that takes the unchecked path, which is the separate condition the report must establish.
+  - Sources: <https://docs.djangoproject.com/en/5.0/topics/auth/default/> · <https://docs.spring.io/spring-security/reference/servlet/authorization/method-security.html>
 
 ## Chaining opportunities
 
```

## 2026-10-03 02:41 — 21 diff lines
- items: 23 (supported 10), FP rules 4, chains 1, state mature

```diff
--- authz@current
+++ authz@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-862 · OWASP API5:2023
-> evidence: 22 items, 9 supported, 4 FP rules, 1 chains
+> evidence: 23 items, 10 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 An endpoint checks that a caller is authenticated but not that they hold the role or permission the operation requires.
@@ -62,6 +62,9 @@
 - To decide this case, observe: Discard the finding when the differential is confined to the shell: an anonymous call returns a login redirect, a 401, or an empty shell page, while the authenticated call returns the same resource you could already read as that user.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (authz.fprule.differs_only_by_auth_state_is_enumeration_not_bypass) states the full boundary.
   - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://blog.qualys.com/vulnerabilities-threat-research/2023/11/15/atlassian-confluence-broken-access-control-vulnerability-cve-2023-22515>
+- A broken access control finding is only real when a request issued as an identity that holds no permission for the resource or action still succeeds, so identity substitution on an otherwise-valid request is the test that separates the finding from normal behaviour.
+  - **Disproof:** If the same request replayed as a lower-privileged or unauthenticated identity is rejected or returns only the caller's own authorized data, the permission check is present and the access control claim fails.
+  - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught> · <https://oreobiscuit.gitbook.io/introduction/bug-bounty-reports-and-articles/broken-access-control-and-broken-authentication.md>
 
 ## Validation bar (how to prove it)
 
```

## 2026-10-04 00:43 — 152 diff lines
- items: 23 (supported 10), FP rules 4, chains 1, state mature

```diff
--- authz@current
+++ authz@new
@@ -20,96 +20,105 @@
 
 ## Techniques (what to change)
 
-- The product does not perform an authorization check when an actor attempts to access a resource or perform an action. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The product does not perform an authorization check when an actor attempts to access a res".
-  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/>
-- An attacker could read sensitive data, either by reading the data directly from a data store that is not restricted, or by accessing insufficiently-protected, privileged functionality to read the data. _(unverified)_
+- ACL-based protection mechanism treats negative access rights as if they are positive, allowing bypass of intended restrictions.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "ACL-based protection mechanism treats negative access rights as if they are positive, allo".
+  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
+- An attacker could modify sensitive data, either by writing the data directly to a data store that is not restricted, or by accessing insufficiently-protected, privileged functionality to write the data.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "An attacker could modify sensitive data, either by writing the data directly to a data sto".
+  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
+- An attacker could read sensitive data, either by reading the data directly from a data store that is not restricted, or by accessing insufficiently-protected, privileged functionality to read the data.  _(merged 2 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "An attacker could read sensitive data, either by reading the data directly from a data sto".
-  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/>
-- Chain: reliance on client-side security ( CWE-602 ) allows attackers to bypass authorization using a custom client. _(unverified)_
+  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/> · <https://portswigger.net/web-security/access-control>
+- Chain: product does not properly handle wildcards in an authorization policy list, allowing unintended access.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Chain: product does not properly handle wildcards in an authorization policy list, allowin".
+  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
+- Chain: reliance on client-side security ( CWE-602 ) allows attackers to bypass authorization using a custom client.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Chain: reliance on client-side security ( CWE-602 ) allows attackers to bypass authorizati".
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- The product does not perform an authorization check when an actor attempts to access a resource or perform an action. _(unverified)_
+- Product does not check the ACL of a page accessed using an "include" directive, allowing attackers to read unauthorized files.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Product does not check the ACL of a page accessed using an "include" directive, allowing a".
+  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
+- System monitoring software allows users to bypass authorization by creating custom forms.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "System monitoring software allows users to bypass authorization by creating custom forms.".
+  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
+- Terminal server does not check authorization for guest access.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Terminal server does not check authorization for guest access.".
+  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
+- The product does not perform an authorization check when an actor attempts to access a resource or perform an action.  _(merged 2 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The product does not perform an authorization check when an actor attempts to access a res".
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/> · <https://portswigger.net/web-security/access-control>
-- ACL-based protection mechanism treats negative access rights as if they are positive, allowing bypass of intended restrictions. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "ACL-based protection mechanism treats negative access rights as if they are positive, allo".
-  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- System monitoring software allows users to bypass authorization by creating custom forms. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "System monitoring software allows users to bypass authorization by creating custom forms.".
-  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- Chain: product does not properly handle wildcards in an authorization policy list, allowing unintended access. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Chain: product does not properly handle wildcards in an authorization policy list, allowin".
-  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- An attacker could read sensitive data, either by reading the data directly from a data store that is not restricted, or by accessing insufficiently-protected, privileged functionality to read the data. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "An attacker could read sensitive data, either by reading the data directly from a data sto".
-  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/> · <https://portswigger.net/web-security/access-control>
-- While this code is careful to avoid SQL Injection, the function does not confirm the user sending the query is authorized to do so. _(unverified)_
+- While this code is careful to avoid SQL Injection, the function does not confirm the user sending the query is authorized to do so.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "While this code is careful to avoid SQL Injection, the function does not confirm the user ".
-  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- An attacker could modify sensitive data, either by writing the data directly to a data store that is not restricted, or by accessing insufficiently-protected, privileged functionality to write the data. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "An attacker could modify sensitive data, either by writing the data directly to a data sto".
-  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- Terminal server does not check authorization for guest access. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Terminal server does not check authorization for guest access.".
-  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- Product does not check the ACL of a page accessed using an "include" directive, allowing attackers to read unauthorized files. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Product does not check the ACL of a page accessed using an "include" directive, allowing a".
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
 
 ## Tests
 
-- To decide this case, observe: Discard the finding when the differential is confined to the shell: an anonymous call returns a login redirect, a 401, or an empty shell page, while the authenticated call returns the same resource you could already read as that user.
+- A broken access control finding is only real when a request issued as an identity that holds no permission for the resource or action still succeeds, so identity substitution on an otherwise-valid request is the test that separates the finding from normal behaviour.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the same request replayed as a lower-privileged or unauthenticated identity is rejected or returns only the caller's own authorized data, the permission check is present and the access control claim fails.
+  - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught> · <https://oreobiscuit.gitbook.io/introduction/bug-bounty-reports-and-articles/broken-access-control-and-broken-authentication.md>
+- To decide this case, observe: Discard the finding when the differential is confined to the shell: an anonymous call returns a login redirect, a 401, or an empty shell page, while the authenticated call returns the same resource you could already read as that user.  _(merged 1 duplicate row(s))_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (authz.fprule.differs_only_by_auth_state_is_enumeration_not_bypass) states the full boundary.
   - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://blog.qualys.com/vulnerabilities-threat-research/2023/11/15/atlassian-confluence-broken-access-control-vulnerability-cve-2023-22515>
-- A broken access control finding is only real when a request issued as an identity that holds no permission for the resource or action still succeeds, so identity substitution on an otherwise-valid request is the test that separates the finding from normal behaviour.
-  - **Disproof:** If the same request replayed as a lower-privileged or unauthenticated identity is rejected or returns only the caller's own authorized data, the permission check is present and the access control claim fails.
-  - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught> · <https://oreobiscuit.gitbook.io/introduction/bug-bounty-reports-and-articles/broken-access-control-and-broken-authentication.md>
 
 ## Validation bar (how to prove it)
 
-- A 401 on an endpoint proves authentication is enforced and says nothing about authorization; the authorization question can only be answered by two accounts with different privileges and the same request.
+- A 401 on an endpoint proves authentication is enforced and says nothing about authorization; the authorization question can only be answered by two accounts with different privileges and the same request.  _(merged 1 duplicate row(s))_
   - **Disproof:** The rule does not apply when the endpoint is unauthenticated by design - a genuinely public resource returns the same thing to everyone, and there is no authorization boundary to cross, so a single account suffices. It also weakens if the privilege difference is carried in something other than the identity, such as a per-request role header or a tenant selected by a parameter, in which case varying that value is the equivalent of varying the account. And if the two accounts happen to share a role but differ in ownership, that is a valid two-account test for object-level authorization even though it proves nothing about role-based authorization - the report must say which one it demonstrated.
   - Sources: <https://docs.spring.io/spring-security/reference/servlet/authorization/authorize-http-requests.html> · <https://graphql.org/learn/authorization/>
 
 ## False-positive rules (when to reject it)
 
-- A URL-pattern authorization list whose first rule is permitAll is not a partial protection that 'mostly works' - the first match wins, so every later rule is dead code and the whole prefix is public.
+- A URL-pattern authorization list whose first rule is permitAll is not a partial protection that 'mostly works' - the first match wins, so every later rule is dead code and the whole prefix is public.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim is false when the framework composes rules conjunctively rather than first-match - Spring's authorizeHttpRequests is explicitly first-match-wins, but other frameworks intersect a global role requirement with per-route permissions, and several stacks have an authenticated() default that ANDs with the specific rule rather than replacing it. It is also false when the permissive pattern does not actually cover the endpoint: a pattern with a trailing-segment wildcard like /api/* may not match /api/admin/users, and path-parameter normalisation differences between the matcher and the servlet container routinely produce a rule that looks like it matches and does not. And a genuinely enforced control exists if the endpoint is additionally covered by a method-level annotation or a database policy, in which case the HTTP rule is not the only gate.
   - Sources: <https://docs.spring.io/spring-security/reference/servlet/authorization/authorize-http-requests.html> · <https://graphql.org/learn/authorization/>
-- A field-level check implemented inside one resolver does not evidence an access-control control, because the same rule duplicated across every entry point drifts and leaves one entry unguarded.
+- A cross-tenant action that succeeded because the endpoint checked role but never checked tenant scope is a real authorization bug, not a false positive.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the same frozen session that was denied on a cross-branch target is also denied on a same-branch control target, the finding is an artefact of your setup (session, cache, or fixture) rather than a missing scope check.
+  - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught>
+- A field-level check implemented inside one resolver does not evidence an access-control control, because the same rule duplicated across every entry point drifts and leaves one entry unguarded.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim is false when the check is centralised rather than repeated: a single repository or service method that owns the predicate, a database row-level policy, or a framework directive that is applied by an automated rule to every field of the type. In those cases the duplication problem does not arise and the green check on one resolver is genuinely representative. It is also false as a description of a defect in the schema: a directive present on one field of a type is not, on its own, a vulnerability - the finding needs a concrete field or operation that reaches the data without the check.
   - Sources: <https://portswigger.net/web-security/access-control> · <https://graphql.org/learn/authorization/>
-- A response that differs between anonymous and authenticated callers but returns the same object body is a session-gate artefact, not an authorization bypass.
+- A response that differs between anonymous and authenticated callers but returns the same object body is a session-gate artefact, not an authorization bypass.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the anonymous body contains any record beyond the public fields, or if swapping only the session cookie between two accounts of equal role yields the other account's object, the gate was not an auth gate and the report is real.
   - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://blog.qualys.com/vulnerabilities-threat-research/2023/11/15/atlassian-confluence-broken-access-control-vulnerability-cve-2023-22515>
-- A cross-tenant action that succeeded because the endpoint checked role but never checked tenant scope is a real authorization bug, not a false positive.
-  - **Disproof:** If the same frozen session that was denied on a cross-branch target is also denied on a same-branch control target, the finding is an artefact of your setup (session, cache, or fixture) rather than a missing scope check.
-  - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught>
 
 ## Evidence requirements
 
-- A convincing observation for this class is: The observable is the annotation plus a call site that never passes the proxy.
+- A convincing observation for this class is: The observable is the annotation plus a call site that never passes the proxy.  _(merged 1 duplicate row(s))_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (authz.bypass.a_secured_method_is_only_enforced_when_it_is_reached_through_the_proxy) states the full boundary.
   - Sources: <https://docs.djangoproject.com/en/5.0/topics/auth/default/> · <https://docs.spring.io/spring-security/reference/servlet/authorization/method-security.html>
 
 ## Impact framing
 
-- An unauthenticated injection point that can write application-database records gains administrative authority over the application, because privilege lives in the data layer.
+- An unauthenticated injection point that can write application-database records gains administrative authority over the application, because privilege lives in the data layer.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the injected write cannot alter a role, ownership, or password field, or if the application re-derives privilege from a signed token the write cannot reach, then administrative authority is not gained.
   - Sources: <https://bishopfox.com/blog/critical-sql-injection-in-metabase-via-password-reset-cve-2026-72898> · <https://blog.qualys.com/vulnerabilities-threat-research/2015/10/28/obtain-admin-rights-on-joomla-with-sql-injection>
... (truncated)
```

## 2026-10-04 13:16 — 21 diff lines
- items: 24 (supported 11), FP rules 4, chains 1, state mature

```diff
--- authz@current
+++ authz@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-862 · OWASP API5:2023
-> evidence: 23 items, 10 supported, 4 FP rules, 1 chains
+> evidence: 24 items, 11 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 An endpoint checks that a caller is authenticated but not that they hold the role or permission the operation requires.
@@ -38,6 +38,9 @@
 - Product does not check the ACL of a page accessed using an "include" directive, allowing attackers to read unauthorized files.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Product does not check the ACL of a page accessed using an "include" directive, allowing a".
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
+- Public writeup evidence for authz: self-registration onto a data platform.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if the fetched page no longer contains this exact span, or if the described behaviour is corrected or withdrawn by the publisher.
+  - Sources: <https://portswigger.net/web-security/access-control> · <https://bobdahacker.com/blog/fifa-hack>
 - System monitoring software allows users to bypass authorization by creating custom forms.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "System monitoring software allows users to bypass authorization by creating custom forms.".
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
```

## 2026-10-04 19:46 — 9 diff lines
- items: 24 (supported 11), FP rules 4, chains 1, state mature

```diff
--- authz@current
+++ authz@new
@@ -125,6 +125,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/web/authz/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id authz`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-04 21:29 — 60 diff lines
- items: 24 (supported 21), FP rules 4, chains 1, state mature

```diff
--- authz@current
+++ authz@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-862 · OWASP API5:2023
-> evidence: 24 items, 11 supported, 4 FP rules, 1 chains
+> evidence: 24 items, 21 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 An endpoint checks that a caller is authenticated but not that they hold the role or permission the operation requires.
@@ -23,32 +23,32 @@
 - ACL-based protection mechanism treats negative access rights as if they are positive, allowing bypass of intended restrictions.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "ACL-based protection mechanism treats negative access rights as if they are positive, allo".
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- An attacker could modify sensitive data, either by writing the data directly to a data store that is not restricted, or by accessing insufficiently-protected, privileged functionality to write the data.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "An attacker could modify sensitive data, either by writing the data directly to a data sto".
+- An attacker could modify sensitive data, either by writing the data directly to a data store that is not restricted, or by accessing insufficiently-protected, privileged functionality to write the data.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“An attacker could modify sensitive data, either by writing the data directly to ”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- An attacker could read sensitive data, either by reading the data directly from a data store that is not restricted, or by accessing insufficiently-protected, privileged functionality to read the data.  _(merged 2 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "An attacker could read sensitive data, either by reading the data directly from a data sto".
+- An attacker could read sensitive data, either by reading the data directly from a data store that is not restricted, or by accessing insufficiently-protected, privileged functionality to read the data.  _(merged 2 duplicate row(s))_
+  - **Disproof:** Refuted when: the response is byte-identical to the baseline when the same request is made without the crafted input. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“An attacker could read sensitive data, either by reading the data directly from ”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/> · <https://portswigger.net/web-security/access-control>
-- Chain: product does not properly handle wildcards in an authorization policy list, allowing unintended access.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Chain: product does not properly handle wildcards in an authorization policy list, allowin".
+- Chain: product does not properly handle wildcards in an authorization policy list, allowing unintended access.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Chain: product does not properly handle wildcards in an authorization policy lis”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- Chain: reliance on client-side security ( CWE-602 ) allows attackers to bypass authorization using a custom client.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Chain: reliance on client-side security ( CWE-602 ) allows attackers to bypass authorizati".
+- Chain: reliance on client-side security ( CWE-602 ) allows attackers to bypass authorization using a custom client.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Chain: reliance on client-side security ( CWE-602 ) allows attackers to bypass a”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- Product does not check the ACL of a page accessed using an "include" directive, allowing attackers to read unauthorized files.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Product does not check the ACL of a page accessed using an "include" directive, allowing a".
+- Product does not check the ACL of a page accessed using an "include" directive, allowing attackers to read unauthorized files.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the response is byte-identical to the baseline when the same request is made without the crafted input. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Product does not check the ACL of a page accessed using an "include" directive, ”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
 - Public writeup evidence for authz: self-registration onto a data platform.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the fetched page no longer contains this exact span, or if the described behaviour is corrected or withdrawn by the publisher.
   - Sources: <https://portswigger.net/web-security/access-control> · <https://bobdahacker.com/blog/fifa-hack>
-- System monitoring software allows users to bypass authorization by creating custom forms.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "System monitoring software allows users to bypass authorization by creating custom forms.".
+- System monitoring software allows users to bypass authorization by creating custom forms.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“System monitoring software allows users to bypass authorization by creating cust”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- Terminal server does not check authorization for guest access.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Terminal server does not check authorization for guest access.".
+- Terminal server does not check authorization for guest access.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Terminal server does not check authorization for guest access.”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- The product does not perform an authorization check when an actor attempts to access a resource or perform an action.  _(merged 2 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The product does not perform an authorization check when an actor attempts to access a res".
+- The product does not perform an authorization check when an actor attempts to access a resource or perform an action.  _(merged 2 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The product does not perform an authorization check when an actor attempts to ac”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/> · <https://portswigger.net/web-security/access-control>
 - While this code is careful to avoid SQL Injection, the function does not confirm the user sending the query is authorized to do so.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "While this code is careful to avoid SQL Injection, the function does not confirm the user ".
```

## 2026-10-04 21:50 — 20 diff lines
- items: 24 (supported 21), FP rules 4, chains 1, state mature

```diff
--- authz@current
+++ authz@new
@@ -27,7 +27,7 @@
   - **Disproof:** Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“An attacker could modify sensitive data, either by writing the data directly to ”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
 - An attacker could read sensitive data, either by reading the data directly from a data store that is not restricted, or by accessing insufficiently-protected, privileged functionality to read the data.  _(merged 2 duplicate row(s))_
-  - **Disproof:** Refuted when: the response is byte-identical to the baseline when the same request is made without the crafted input. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“An attacker could read sensitive data, either by reading the data directly from ”) does not occur under a test that isolates that control.
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“An attacker could read sensitive data, either by reading the data directly from ”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/> · <https://portswigger.net/web-security/access-control>
 - Chain: product does not properly handle wildcards in an authorization policy list, allowing unintended access.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Chain: product does not properly handle wildcards in an authorization policy lis”) does not occur under a test that isolates that control.
@@ -36,7 +36,7 @@
   - **Disproof:** Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Chain: reliance on client-side security ( CWE-602 ) allows attackers to bypass a”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
 - Product does not check the ACL of a page accessed using an "include" directive, allowing attackers to read unauthorized files.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the response is byte-identical to the baseline when the same request is made without the crafted input. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Product does not check the ACL of a page accessed using an "include" directive, ”) does not occur under a test that isolates that control.
+  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Product does not check the ACL of a page accessed using an "include" directive, ”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
 - Public writeup evidence for authz: self-registration onto a data platform.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the fetched page no longer contains this exact span, or if the described behaviour is corrected or withdrawn by the publisher.
```

## 2026-10-28 14:45 — 38 diff lines
- items: 21 (supported 18), FP rules 4, chains 1, state mature

```diff
--- authz@current
+++ authz@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-862 · OWASP API5:2023
-> evidence: 24 items, 21 supported, 4 FP rules, 1 chains
+> evidence: 21 items, 18 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 An endpoint checks that a caller is authenticated but not that they hold the role or permission the operation requires.
@@ -26,7 +26,7 @@
 - An attacker could modify sensitive data, either by writing the data directly to a data store that is not restricted, or by accessing insufficiently-protected, privileged functionality to write the data.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“An attacker could modify sensitive data, either by writing the data directly to ”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- An attacker could read sensitive data, either by reading the data directly from a data store that is not restricted, or by accessing insufficiently-protected, privileged functionality to read the data.  _(merged 2 duplicate row(s))_
+- An attacker could read sensitive data, either by reading the data directly from a data store that is not restricted, or by accessing insufficiently-protected, privileged functionality to read the data.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“An attacker could read sensitive data, either by reading the data directly from ”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/> · <https://portswigger.net/web-security/access-control>
 - Chain: product does not properly handle wildcards in an authorization policy list, allowing unintended access.  _(merged 1 duplicate row(s))_
@@ -38,16 +38,13 @@
 - Product does not check the ACL of a page accessed using an "include" directive, allowing attackers to read unauthorized files.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Product does not check the ACL of a page accessed using an "include" directive, ”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- Public writeup evidence for authz: self-registration onto a data platform.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if the fetched page no longer contains this exact span, or if the described behaviour is corrected or withdrawn by the publisher.
-  - Sources: <https://portswigger.net/web-security/access-control> · <https://bobdahacker.com/blog/fifa-hack>
 - System monitoring software allows users to bypass authorization by creating custom forms.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“System monitoring software allows users to bypass authorization by creating cust”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
 - Terminal server does not check authorization for guest access.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Terminal server does not check authorization for guest access.”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- The product does not perform an authorization check when an actor attempts to access a resource or perform an action.  _(merged 2 duplicate row(s))_
+- The product does not perform an authorization check when an actor attempts to access a resource or perform an action.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The product does not perform an authorization check when an actor attempts to ac”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/> · <https://portswigger.net/web-security/access-control>
 - While this code is careful to avoid SQL Injection, the function does not confirm the user sending the query is authorized to do so.  _(merged 1 duplicate row(s))_ _(unverified)_
```

## 2026-10-31 06:41 — 52 diff lines
- items: 21 (supported 13), FP rules 2, chains 1, state mature

```diff
--- authz@current
+++ authz@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-862 · OWASP API5:2023
-> evidence: 21 items, 18 supported, 4 FP rules, 1 chains
+> evidence: 21 items, 13 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 An endpoint checks that a caller is authenticated but not that they hold the role or permission the operation requires.
@@ -56,7 +56,7 @@
 - A broken access control finding is only real when a request issued as an identity that holds no permission for the resource or action still succeeds, so identity substitution on an otherwise-valid request is the test that separates the finding from normal behaviour.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the same request replayed as a lower-privileged or unauthenticated identity is rejected or returns only the caller's own authorized data, the permission check is present and the access control claim fails.
   - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught> · <https://oreobiscuit.gitbook.io/introduction/bug-bounty-reports-and-articles/broken-access-control-and-broken-authentication.md>
-- To decide this case, observe: Discard the finding when the differential is confined to the shell: an anonymous call returns a login redirect, a 401, or an empty shell page, while the authenticated call returns the same resource you could already read as that user.  _(merged 1 duplicate row(s))_
+- To decide this case, observe: Discard the finding when the differential is confined to the shell: an anonymous call returns a login redirect, a 401, or an empty shell page, while the authenticated call returns the same resource you could already read as that user.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (authz.fprule.differs_only_by_auth_state_is_enumeration_not_bypass) states the full boundary.
   - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://blog.qualys.com/vulnerabilities-threat-research/2023/11/15/atlassian-confluence-broken-access-control-vulnerability-cve-2023-22515>
 
@@ -71,19 +71,19 @@
 - A URL-pattern authorization list whose first rule is permitAll is not a partial protection that 'mostly works' - the first match wins, so every later rule is dead code and the whole prefix is public.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim is false when the framework composes rules conjunctively rather than first-match - Spring's authorizeHttpRequests is explicitly first-match-wins, but other frameworks intersect a global role requirement with per-route permissions, and several stacks have an authenticated() default that ANDs with the specific rule rather than replacing it. It is also false when the permissive pattern does not actually cover the endpoint: a pattern with a trailing-segment wildcard like /api/* may not match /api/admin/users, and path-parameter normalisation differences between the matcher and the servlet container routinely produce a rule that looks like it matches and does not. And a genuinely enforced control exists if the endpoint is additionally covered by a method-level annotation or a database policy, in which case the HTTP rule is not the only gate.
   - Sources: <https://docs.spring.io/spring-security/reference/servlet/authorization/authorize-http-requests.html> · <https://graphql.org/learn/authorization/>
-- A cross-tenant action that succeeded because the endpoint checked role but never checked tenant scope is a real authorization bug, not a false positive.  _(merged 1 duplicate row(s))_
+- A cross-tenant action that succeeded because the endpoint checked role but never checked tenant scope is a real authorization bug, not a false positive.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** If the same frozen session that was denied on a cross-branch target is also denied on a same-branch control target, the finding is an artefact of your setup (session, cache, or fixture) rather than a missing scope check.
   - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught>
 - A field-level check implemented inside one resolver does not evidence an access-control control, because the same rule duplicated across every entry point drifts and leaves one entry unguarded.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim is false when the check is centralised rather than repeated: a single repository or service method that owns the predicate, a database row-level policy, or a framework directive that is applied by an automated rule to every field of the type. In those cases the duplication problem does not arise and the green check on one resolver is genuinely representative. It is also false as a description of a defect in the schema: a directive present on one field of a type is not, on its own, a vulnerability - the finding needs a concrete field or operation that reaches the data without the check.
   - Sources: <https://portswigger.net/web-security/access-control> · <https://graphql.org/learn/authorization/>
-- A response that differs between anonymous and authenticated callers but returns the same object body is a session-gate artefact, not an authorization bypass.  _(merged 1 duplicate row(s))_
+- A response that differs between anonymous and authenticated callers but returns the same object body is a session-gate artefact, not an authorization bypass.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** If the anonymous body contains any record beyond the public fields, or if swapping only the session cookie between two accounts of equal role yields the other account's object, the gate was not an auth gate and the report is real.
   - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://blog.qualys.com/vulnerabilities-threat-research/2023/11/15/atlassian-confluence-broken-access-control-vulnerability-cve-2023-22515>
 
 ## Evidence requirements
 
-- A convincing observation for this class is: The observable is the annotation plus a call site that never passes the proxy.  _(merged 1 duplicate row(s))_
+- A convincing observation for this class is: The observable is the annotation plus a call site that never passes the proxy.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (authz.bypass.a_secured_method_is_only_enforced_when_it_is_reached_through_the_proxy) states the full boundary.
   - Sources: <https://docs.djangoproject.com/en/5.0/topics/auth/default/> · <https://docs.spring.io/spring-security/reference/servlet/authorization/method-security.html>
 
@@ -95,7 +95,7 @@
 
 ## Defence bypasses
 
-- Method-level authorization annotations are enforced by an interceptor around the bean, so an internal call path that reaches the annotated method without going through that bean - a self-invocation, a direct construction, a scheduled task, a deserialiser, or a second bean holding a reference - executes it completely unchecked.  _(merged 1 duplicate row(s))_
+- Method-level authorization annotations are enforced by an interceptor around the bean, so an internal call path that reaches the annotated method without going through that bean - a self-invocation, a direct construction, a scheduled task, a deserialiser, or a second bean holding a reference - executes it completely unchecked.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** The claim is false when the method is final or private, since Spring AOP proxies cannot intercept those, and that cuts both ways - it means such a method is never checked regardless of the annotation, but also means the annotation there is inert by construction rather than by bypass. It is also false when method security is backed by AspectJ load-time or compile-time weaving rather than Spring AOP, since weaving instruments the bytecode and self-invocation is then enforced. And the bypass is not remotely reachable on its own: it needs an HTTP-reachable entry that takes the unchecked path, which is the separate condition the report must establish.
   - Sources: <https://docs.djangoproject.com/en/5.0/topics/auth/default/> · <https://docs.spring.io/spring-security/reference/servlet/authorization/method-security.html>
 
```

## 2026-11-02 23:13 — 11 diff lines
- items: 21 (supported 13), FP rules 2, chains 1, state mature

```diff
--- authz@current
+++ authz@new
@@ -121,7 +121,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/web/authz/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id authz`
+Full class document: `skills/web/authz/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id authz`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 21 (supported 13), FP rules 2, chains 1, state mature

```diff
--- authz@current
+++ authz@new
@@ -5,7 +5,8 @@
 
 # Missing Function-Level Authorization — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 00:36 — 49 diff lines
- items: 26 (supported 18), FP rules 2, chains 1, state mature

```diff
--- authz@current
+++ authz@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-862 · OWASP API5:2023
-> evidence: 21 items, 13 supported, 2 FP rules, 1 chains
+> evidence: 26 items, 18 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 An endpoint checks that a caller is authenticated but not that they hold the role or permission the operation requires.
@@ -51,12 +51,18 @@
 - A broken access control finding is only real when a request issued as an identity that holds no permission for the resource or action still succeeds, so identity substitution on an otherwise-valid request is the test that separates the finding from normal behaviour.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the same request replayed as a lower-privileged or unauthenticated identity is rejected or returns only the caller's own authorized data, the permission check is present and the access control claim fails.
   - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught> · <https://oreobiscuit.gitbook.io/introduction/bug-bounty-reports-and-articles/broken-access-control-and-broken-authentication.md>
+- A vertical authorization failure is proven when a low-privilege authenticated user receives a successful response for an administrative function URL that is only linked from the administrator interface.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the low-privilege request is denied with 401 or 403 while the administrator request succeeds, so the function is protected server-side The distinguishing check is the response status for the identical administrative URL under the low-privilege session versus the administrator session If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
 
 ## Validation bar (how to prove it)
 
 - A 401 on an endpoint proves authentication is enforced and says nothing about authorization; the authorization question can only be answered by two accounts with different privileges and the same request.  _(merged 1 duplicate row(s))_
   - **Disproof:** The rule does not apply when the endpoint is unauthenticated by design - a genuinely public resource returns the same thing to everyone, and there is no authorization boundary to cross, so a single account suffices. It also weakens if the privilege difference is carried in something other than the identity, such as a per-request role header or a tenant selected by a parameter, in which case varying that value is the equivalent of varying the account. And if the two accounts happen to share a role but differ in ownership, that is a valid two-account test for object-level authorization even though it proves nothing about role-based authorization - the report must say which one it demonstrated.
   - Sources: <https://docs.spring.io/spring-security/reference/servlet/authorization/authorize-http-requests.html> · <https://graphql.org/learn/authorization/>
+- An authorization check that trusts a user-controllable parameter such as a role flag in the request is bypassable by changing that parameter value to an administrative one.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the tampered parameter value is ignored or rejected and the response matches the low-privilege baseline, so the decision is made server-side from the session The distinguishing check is the response for the tampered role parameter versus the response for the original role parameter under the same session If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
 
 ## False-positive rules (when to reject it)
 
@@ -72,6 +78,18 @@
 - An unauthenticated injection point that can write application-database records gains administrative authority over the application, because privilege lives in the data layer.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the injected write cannot alter a role, ownership, or password field, or if the application re-derives privilege from a signed token the write cannot reach, then administrative authority is not gained.
   - Sources: <https://bishopfox.com/blog/critical-sql-injection-in-metabase-via-password-reset-cve-2026-72898> · <https://blog.qualys.com/vulnerabilities-threat-research/2015/10/28/obtain-admin-rights-on-joomla-with-sql-injection>
+
+## Variants
+
+- An authorization variant exploits URL-matching discrepancies such as case differences or a trailing slash, where the access control treats two spellings as different endpoints but the application maps them to the same one.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the case-changed and trailing-slash spellings are denied exactly like the canonical spelling, so the control and the router normalize identically The distinguishing check is the response status for the altered-spelling requests under the low-privilege session versus the canonical-spelling request If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
+- An authorization variant overrides the requested URL through a non-standard header such as X-Original-URL, bypassing front-end controls that restrict access by URL.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the override header is ignored and the response matches the permitted-URL baseline, so the back-end routes on the actual request URL The distinguishing check is the response to the header-override request versus the response to a direct request for the restricted path If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
+- An authorization variant substitutes a different HTTP method on a restricted URL, bypassing platform-layer controls that only restrict the method they were configured for.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the substituted method is rejected or performs no action and the response matches the blocked-method baseline, so the control covers every accepted method The distinguishing check is the response and the resulting state change for the substituted-method request versus the configured-method request If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
 
 
 ## Hunt procedure
```

## 2026-11-04 00:37 — 24 diff lines
- items: 26 (supported 18), FP rules 3, chains 1, state mature

```diff
--- authz@current
+++ authz@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-862 · OWASP API5:2023
-> evidence: 26 items, 18 supported, 2 FP rules, 1 chains
+> evidence: 26 items, 18 supported, 3 FP rules, 1 chains
 > maturity: **mature**
 
 An endpoint checks that a caller is authenticated but not that they hold the role or permission the operation requires.
@@ -91,6 +91,12 @@
   - **Disproof:** Refuted when the substituted method is rejected or performs no action and the response matches the blocked-method baseline, so the control covers every accepted method The distinguishing check is the response and the resulting state change for the substituted-method request versus the configured-method request If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
 
+## Rejected before you report
+
+- **The admin panel URL is linked in the page source, so any user can open it**
+  - Killed by: the low-privilege request was denied with 403 while the admin request succeeded, so the URL is disclosed but the function is protected
+  - Rule: a disclosed admin URL is not a finding until a low-privilege request for that URL succeeds
+
 
 ## Hunt procedure
 
```

## 2026-11-04 00:37 — 21 diff lines
- items: 26 (supported 18), FP rules 4, chains 1, state mature

```diff
--- authz@current
+++ authz@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-862 · OWASP API5:2023
-> evidence: 26 items, 18 supported, 3 FP rules, 1 chains
+> evidence: 26 items, 18 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 An endpoint checks that a caller is authenticated but not that they hold the role or permission the operation requires.
@@ -96,6 +96,9 @@
 - **The admin panel URL is linked in the page source, so any user can open it**
   - Killed by: the low-privilege request was denied with 403 while the admin request succeeded, so the URL is disclosed but the function is protected
   - Rule: a disclosed admin URL is not a finding until a low-privilege request for that URL succeeds
+- **A user identifier in the URL can be changed to another user's identifier**
+  - Killed by: both accounts received the same shared profile object, so the ID selects a public resource and not a private one
+  - Rule: a changeable ID in the URL is not a finding until the same ID returns different private data for two identities
 
 
 ## Hunt procedure
```

## 2026-11-04 00:53 — 33 diff lines
- items: 29 (supported 21), FP rules 4, chains 1, state mature

```diff
--- authz@current
+++ authz@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-862 · OWASP API5:2023
-> evidence: 26 items, 18 supported, 4 FP rules, 1 chains
+> evidence: 29 items, 21 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 An endpoint checks that a caller is authenticated but not that they hold the role or permission the operation requires.
@@ -81,12 +81,21 @@
 
 ## Variants
 
+- An authorization bypass variant overrides the URL with an X-Original-URL header, so the front-end access control checks the benign path while the application executes the administrative endpoint carried in the header.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the header form returns the benign path's response and no administrative function, showing the override header is ignored.
+  - Sources: <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/> · <https://portswigger.net/web-security/access-control>
+- An authorization bypass variant varies the path's capitalization or suffix, so a request to /ADMIN/DELETEUSER or /admin/deleteUser.anything matches the administrative endpoint while evading a front-end rule written for the canonical path.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so every variant spelling returns a denial or a 404 and only the canonical path reaches the function, showing normalization is consistent.
+  - Sources: <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/> · <https://portswigger.net/web-security/access-control>
 - An authorization variant exploits URL-matching discrepancies such as case differences or a trailing slash, where the access control treats two spellings as different endpoints but the application maps them to the same one.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the case-changed and trailing-slash spellings are denied exactly like the canonical spelling, so the control and the router normalize identically The distinguishing check is the response status for the altered-spelling requests under the low-privilege session versus the canonical-spelling request If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
 - An authorization variant overrides the requested URL through a non-standard header such as X-Original-URL, bypassing front-end controls that restrict access by URL.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the override header is ignored and the response matches the permitted-URL baseline, so the back-end routes on the actual request URL The distinguishing check is the response to the header-override request versus the response to a direct request for the restricted path If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
+- An authorization variant reaches administrative functionality with no protection at all, so a low-privilege request to the admin endpoint succeeds because the application never enforces a check for sensitive functions.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the low-privilege request is denied and only the admin session reaches the function, showing a check is enforced.
+  - Sources: <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/> · <https://portswigger.net/web-security/access-control>
 - An authorization variant substitutes a different HTTP method on a restricted URL, bypassing platform-layer controls that only restrict the method they were configured for.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the substituted method is rejected or performs no action and the response matches the blocked-method baseline, so the control covers every accepted method The distinguishing check is the response and the resulting state change for the substituted-method request versus the configured-method request If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
```

## 2026-11-04 03:20 — 34 diff lines
- items: 29 (supported 22), FP rules 6, chains 1, state mature

```diff
--- authz@current
+++ authz@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-862 · OWASP API5:2023
-> evidence: 29 items, 21 supported, 4 FP rules, 1 chains
+> evidence: 29 items, 22 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 An endpoint checks that a caller is authenticated but not that they hold the role or permission the operation requires.
@@ -54,6 +54,9 @@
 - A vertical authorization failure is proven when a low-privilege authenticated user receives a successful response for an administrative function URL that is only linked from the administrator interface.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the low-privilege request is denied with 401 or 403 while the administrator request succeeds, so the function is protected server-side The distinguishing check is the response status for the identical administrative URL under the low-privilege session versus the administrator session If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
+- To decide this case, observe: Discard the finding when the differential is confined to the shell: an anonymous call returns a login redirect, a 401, or an empty shell page, while the authenticated call returns the same resource you could already read as that user.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (authz.fprule.differs_only_by_auth_state_is_enumeration_not_bypass) states the full boundary.
+  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://httpwg.org/specs/rfc9110.html> · <https://blog.qualys.com/vulnerabilities-threat-research/2023/11/15/atlassian-confluence-broken-access-control-vulnerability-cve-2023-22515>
 
 ## Validation bar (how to prove it)
 
@@ -108,6 +111,12 @@
 - **A user identifier in the URL can be changed to another user's identifier**
   - Killed by: both accounts received the same shared profile object, so the ID selects a public resource and not a private one
   - Rule: a changeable ID in the URL is not a finding until the same ID returns different private data for two identities
+- **A URL-pattern authorization list whose first rule is permitAll is not a partial protection that 'mostly works' - the first match wins, so every later rule is dead code and the whole prefix is public.**
+  - Killed by: The claim is false when the framework composes rules conjunctively rather than first-match - Spring's authorizeHttpRequests is explicitly first-match-wins, but other frameworks intersect a global role requirement with per-route permissions, and several stacks have an authenticated() default that ANDs with the specific rule rather than replacing it. It is also false when the permissive pattern does not actually cover the endpoint: a pattern with a trailing-segment wildcard like /api/* may not match /api/admin/users, and path-parameter normalisation differences between the matcher and the servlet container routinely produce a rule that looks like it matches and does not. And a genuinely enforced control exists if the endpoint is additionally covered by a method-level annotation or a database policy, in which case the HTTP rule is not the only gate.
+  - Rule: A URL-pattern authorization list whose first rule is permitAll is not a partial protection that 'mostly works' - the first match wins, so every later rule is dead code and the whole prefix is public.
+- **A field-level check implemented inside one resolver does not evidence an access-control control, because the same rule duplicated across every entry point drifts and leaves one entry unguarded.**
+  - Killed by: The claim is false when the check is centralised rather than repeated: a single repository or service method that owns the predicate, a database row-level policy, or a framework directive that is applied by an automated rule to every field of the type. In those cases the duplication problem does not arise and the green check on one resolver is genuinely representative. It is also false as a description of a defect in the schema: a directive present on one field of a type is not, on its own, a vulnerability - the finding needs a concrete field or operation that reaches the data without the check.
+  - Rule: A field-level check implemented inside one resolver does not evidence an access-control control, because the same rule duplicated across every entry point drifts and leaves one entry unguarded.
 
 
 ## Hunt procedure
```

## 2026-11-04 03:43 — 31 diff lines
- items: 31 (supported 24), FP rules 6, chains 1, state mature

```diff
--- authz@current
+++ authz@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-862 · OWASP API5:2023
-> evidence: 29 items, 22 supported, 6 FP rules, 1 chains
+> evidence: 31 items, 24 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 An endpoint checks that a caller is authenticated but not that they hold the role or permission the operation requires.
@@ -57,6 +57,9 @@
 - To decide this case, observe: Discard the finding when the differential is confined to the shell: an anonymous call returns a login redirect, a 401, or an empty shell page, while the authenticated call returns the same resource you could already read as that user.  _(merged 1 duplicate row(s))_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (authz.fprule.differs_only_by_auth_state_is_enumeration_not_bypass) states the full boundary.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://httpwg.org/specs/rfc9110.html> · <https://blog.qualys.com/vulnerabilities-threat-research/2023/11/15/atlassian-confluence-broken-access-control-vulnerability-cve-2023-22515>
+- Vertical privilege escalation is proved by a low-privilege user accessing an admin function and receiving admin data or success.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a low-privilege user receives 403 for the admin function and no admin data is returned.
+  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/>
 
 ## Validation bar (how to prove it)
 
@@ -102,6 +105,9 @@
 - An authorization variant substitutes a different HTTP method on a restricted URL, bypassing platform-layer controls that only restrict the method they were configured for.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the substituted method is rejected or performs no action and the response matches the blocked-method baseline, so the control covers every accepted method The distinguishing check is the response and the resulting state change for the substituted-method request versus the configured-method request If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
+- Broken function level authorization is a variant where an admin API endpoint that should check role returns data to a regular user.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a regular user calling the admin endpoint receives 403 and the function is not executed.
+  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/>
 
 ## Rejected before you report
 
```

## 2026-11-04 16:26 — 11 diff lines
- items: 33 (supported 24), FP rules 6, chains 1, state mature

```diff
--- authz@current
+++ authz@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-862 · OWASP API5:2023
-> evidence: 31 items, 24 supported, 6 FP rules, 1 chains
+> evidence: 33 items, 24 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 An endpoint checks that a caller is authenticated but not that they hold the role or permission the operation requires.
```

## 2026-11-05 00:27 — 21 diff lines
- items: 33 (supported 25), FP rules 6, chains 1, state mature

```diff
--- authz@current
+++ authz@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-862 · OWASP API5:2023
-> evidence: 33 items, 24 supported, 6 FP rules, 1 chains
+> evidence: 33 items, 25 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 An endpoint checks that a caller is authenticated but not that they hold the role or permission the operation requires.
@@ -33,6 +33,9 @@
 - Chain: reliance on client-side security ( CWE-602 ) allows attackers to bypass authorization using a custom client.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Chain: reliance on client-side security ( CWE-602 ) allows attackers to bypass a”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
+- Low-priv session gets admin data via v1 URL duplicating v2 function.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Both versions return identical 403 for low-priv; v1 retired.
+  - Sources: <https://arxiv.org/html/2507.15984v1> · <https://breachvex.com/learn/idor> · <https://chs.us/guides/api-security/>
 - Product does not check the ACL of a page accessed using an "include" directive, allowing attackers to read unauthorized files.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Product does not check the ACL of a page accessed using an "include" directive, ”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
```

## 2026-11-05 14:14 — 46 diff lines
- items: 33 (supported 29), FP rules 8, chains 1, state mature

```diff
--- authz@current
+++ authz@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-862 · OWASP API5:2023
-> evidence: 33 items, 25 supported, 6 FP rules, 1 chains
+> evidence: 33 items, 29 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 An endpoint checks that a caller is authenticated but not that they hold the role or permission the operation requires.
@@ -78,9 +78,21 @@
 - A URL-pattern authorization list whose first rule is permitAll is not a partial protection that 'mostly works' - the first match wins, so every later rule is dead code and the whole prefix is public.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim is false when the framework composes rules conjunctively rather than first-match - Spring's authorizeHttpRequests is explicitly first-match-wins, but other frameworks intersect a global role requirement with per-route permissions, and several stacks have an authenticated() default that ANDs with the specific rule rather than replacing it. It is also false when the permissive pattern does not actually cover the endpoint: a pattern with a trailing-segment wildcard like /api/* may not match /api/admin/users, and path-parameter normalisation differences between the matcher and the servlet container routinely produce a rule that looks like it matches and does not. And a genuinely enforced control exists if the endpoint is additionally covered by a method-level annotation or a database policy, in which case the HTTP rule is not the only gate.
   - Sources: <https://docs.spring.io/spring-security/reference/servlet/authorization/authorize-http-requests.html> · <https://graphql.org/learn/authorization/>
+- A cross-tenant action that succeeded because the endpoint checked role but never checked tenant scope is a real authorization bug, not a false positive.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the same frozen session that was denied on a cross-branch target is also denied on a same-branch control target, the finding is an artefact of your setup (session, cache, or fixture) rather than a missing scope check.
+  - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught>
 - A field-level check implemented inside one resolver does not evidence an access-control control, because the same rule duplicated across every entry point drifts and leaves one entry unguarded.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim is false when the check is centralised rather than repeated: a single repository or service method that owns the predicate, a database row-level policy, or a framework directive that is applied by an automated rule to every field of the type. In those cases the duplication problem does not arise and the green check on one resolver is genuinely representative. It is also false as a description of a defect in the schema: a directive present on one field of a type is not, on its own, a vulnerability - the finding needs a concrete field or operation that reaches the data without the check.
   - Sources: <https://portswigger.net/web-security/access-control> · <https://graphql.org/learn/authorization/>
+- A response that differs between anonymous and authenticated callers but returns the same object body is a session-gate artefact, not an authorization bypass.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the anonymous body contains any record beyond the public fields, or if swapping only the session cookie between two accounts of equal role yields the other account's object, the gate was not an auth gate and the report is real.
+  - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://blog.qualys.com/vulnerabilities-threat-research/2023/11/15/atlassian-confluence-broken-access-control-vulnerability-cve-2023-22515>
+
+## Evidence requirements
+
+- A convincing observation for this class is: The observable is the annotation plus a call site that never passes the proxy.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (authz.bypass.a_secured_method_is_only_enforced_when_it_is_reached_through_the_proxy) states the full boundary.
+  - Sources: <https://docs.spring.io/spring-security/reference/servlet/authorization/method-security.html> · <https://docs.djangoproject.com/en/5.0/topics/auth/default/>
 
 ## Impact framing
 
@@ -111,6 +123,12 @@
 - Broken function level authorization is a variant where an admin API endpoint that should check role returns data to a regular user.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when a regular user calling the admin endpoint receives 403 and the function is not executed.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/>
+
+## Defence bypasses
+
+- Method-level authorization annotations are enforced by an interceptor around the bean, so an internal call path that reaches the annotated method without going through that bean - a self-invocation, a direct construction, a scheduled task, a deserialiser, or a second bean holding a reference - executes it completely unchecked.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The claim is false when the method is final or private, since Spring AOP proxies cannot intercept those, and that cuts both ways - it means such a method is never checked regardless of the annotation, but also means the annotation there is inert by construction rather than by bypass. It is also false when method security is backed by AspectJ load-time or compile-time weaving rather than Spring AOP, since weaving instruments the bytecode and self-invocation is then enforced. And the bypass is not remotely reachable on its own: it needs an HTTP-reachable entry that takes the unchecked path, which is the separate condition the report must establish.
+  - Sources: <https://docs.spring.io/spring-security/reference/servlet/authorization/method-security.html> · <https://docs.djangoproject.com/en/5.0/topics/auth/default/>
 
 ## Rejected before you report
 
```

## 2026-11-05 14:27 — 21 diff lines
- items: 34 (supported 30), FP rules 8, chains 1, state mature

```diff
--- authz@current
+++ authz@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-862 · OWASP API5:2023
-> evidence: 33 items, 29 supported, 8 FP rules, 1 chains
+> evidence: 34 items, 30 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 An endpoint checks that a caller is authenticated but not that they hold the role or permission the operation requires.
@@ -72,6 +72,9 @@
 - An authorization check that trusts a user-controllable parameter such as a role flag in the request is bypassable by changing that parameter value to an administrative one.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the tampered parameter value is ignored or rejected and the response matches the low-privilege baseline, so the decision is made server-side from the session The distinguishing check is the response for the tampered role parameter versus the response for the original role parameter under the same session If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
+- Two accounts with different authorization scopes where A's query returns B's object data proves the resolver performs no object-level authorization.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The cross-account query returns null, an empty object, or a 403/unauthorized GraphQL error identical to the response for a nonexistent id.
+  - Sources: <https://portswigger.net/web-security/graphql> · <https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html>
 
 ## False-positive rules (when to reject it)
 
```

## 2026-11-05 15:22 — 21 diff lines
- items: 31 (supported 31), FP rules 9, chains 1, state mature

```diff
--- authz@current
+++ authz@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `api` · CWE CWE-862 · OWASP API5:2023
-> evidence: 34 items, 30 supported, 8 FP rules, 1 chains
+> evidence: 31 items, 31 supported, 9 FP rules, 1 chains
 > maturity: **mature**
 
 An endpoint checks that a caller is authenticated but not that they hold the role or permission the operation requires.
@@ -90,6 +90,9 @@
 - A response that differs between anonymous and authenticated callers but returns the same object body is a session-gate artefact, not an authorization bypass.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the anonymous body contains any record beyond the public fields, or if swapping only the session cookie between two accounts of equal role yields the other account's object, the gate was not an auth gate and the report is real.
   - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://blog.qualys.com/vulnerabilities-threat-research/2023/11/15/atlassian-confluence-broken-access-control-vulnerability-cve-2023-22515>
+- A view that passes a model-level permission check is not thereby protected per object: in Django the core framework stores no object-level permissions at all, so an object check that is not explicitly implemented returns empty and the row is served anyway.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The claim is wrong when the object gate exists somewhere on the path, even if it is not in the permission framework: a queryset filtered by owner, a get_object_or_404 scoped to request.user, a policy-enforced table, or a framework decorator that raises on a failed object check. It is also wrong if you have already demonstrated the negative - an endpoint that returns another user's row when you ask for it, with a valid session and a valid role, is an IDOR regardless of what the permission framework claims to support. And it is wrong as a description of a database-enforced control: PostgreSQL row-level security with a policy on the table means the object gate is enforced by the engine, so the application-level absence of an object check is not an IDOR.
+  - Sources: <https://www.postgresql.org/docs/current/ddl-rowsecurity.html> · <https://docs.djangoproject.com/en/5.0/topics/auth/customizing/>
 
 ## Evidence requirements
 
```

## 2026-11-29 04:15 — 11 diff lines
- items: 31 (supported 31), FP rules 9, chains 1, state mature

```diff
--- authz@current
+++ authz@new
@@ -1,6 +1,8 @@
 ---
 name: authz-hunting
 description: Use when hunting Missing Function-Level Authorization in a api target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
