<!-- GENERATED from db/wks.db — do not edit -->
# Missing Function-Level Authorization

> surface: `api` · CWE: CWE-862 · OWASP: API5:2023
> maturity: **mature** — 31 items, 31 supported, 9 FP rules, 1 chains

An endpoint checks that a caller is authenticated but not that they hold the role or permission the operation requires.

**Aliases:** missing function level authorization, bfla, admin endpoint exposure, unauthorized access to administrative function

## Technique

- **System monitoring software allows users to bypass authorization by creating custom forms.**  
  `high_confidence` · score 0.7975 · disproved by: Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“System monitoring software allows users to bypass authorization by creating cust”) does not occur under a test that isolates that control.
  sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
- **Terminal server does not check authorization for guest access.**  
  `high_confidence` · score 0.7975 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Terminal server does not check authorization for guest access.”) does not occur under a test that isolates that control.
  sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
- **The product does not perform an authorization check when an actor attempts to access a resource or perform an action.**  
  `high_confidence` · score 0.786 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The product does not perform an authorization check when an actor attempts to ac”) does not occur under a test that isolates that control.
  sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/> · <https://portswigger.net/web-security/access-control>
- **An attacker could read sensitive data, either by reading the data directly from a data store that is not restricted, or by accessing insufficiently-protected, privileged functionality to read the data.**  
  `high_confidence` · score 0.786 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“An attacker could read sensitive data, either by reading the data directly from ”) does not occur under a test that isolates that control.
  sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/> · <https://portswigger.net/web-security/access-control>
- **Chain: reliance on client-side security ( CWE-602 ) allows attackers to bypass authorization using a custom client.**  
  `high_confidence` · score 0.77 · disproved by: Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Chain: reliance on client-side security ( CWE-602 ) allows attackers to bypass a”) does not occur under a test that isolates that control.
  sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
- **Chain: product does not properly handle wildcards in an authorization policy list, allowing unintended access.**  
  `high_confidence` · score 0.77 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Chain: product does not properly handle wildcards in an authorization policy lis”) does not occur under a test that isolates that control.
  sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
- **An attacker could modify sensitive data, either by writing the data directly to a data store that is not restricted, or by accessing insufficiently-protected, privileged functionality to write the data.**  
  `high_confidence` · score 0.77 · disproved by: Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“An attacker could modify sensitive data, either by writing the data directly to ”) does not occur under a test that isolates that control.
  sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
- **Product does not check the ACL of a page accessed using an "include" directive, allowing attackers to read unauthorized files.**  
  `high_confidence` · score 0.77 · disproved by: Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Product does not check the ACL of a page accessed using an "include" directive, ”) does not occur under a test that isolates that control.
  sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
- **Low-priv session gets admin data via v1 URL duplicating v2 function.**  
  `high_confidence` · score 0.7285 · disproved by: Both versions return identical 403 for low-priv; v1 retired.
  sources: <https://arxiv.org/html/2507.15984v1> · <https://breachvex.com/learn/idor> · <https://chs.us/guides/api-security/>

## Test

- **To decide this case, observe: Discard the finding when the differential is confined to the shell: an anonymous call returns a login redirect, a 401, or an empty shell page, while the authenticated call returns the same resource you could already read as that user.**  
  `high_confidence` · score 0.9365 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (authz.fprule.differs_only_by_auth_state_is_enumeration_not_bypass) states the full boundary.
  sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://httpwg.org/specs/rfc9110.html> · <https://blog.qualys.com/vulnerabilities-threat-research/2023/11/15/atlassian-confluence-broken-access-control-vulnerability-cve-2023-22515>
- **Vertical privilege escalation is proved by a low-privilege user accessing an admin function and receiving admin data or success.**  
  `high_confidence` · score 0.916 · disproved by: Refuted when a low-privilege user receives 403 for the admin function and no admin data is returned.
  sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/>
- **A vertical authorization failure is proven when a low-privilege authenticated user receives a successful response for an administrative function URL that is only linked from the administrator interface.**  
  `high_confidence` · score 0.916 · disproved by: Refuted when the low-privilege request is denied with 401 or 403 while the administrator request succeeds, so the function is protected server-side The distinguishing check is the response status for the identical administrative URL under the low-privilege session versus the administrator session If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
- **A broken access control finding is only real when a request issued as an identity that holds no permission for the resource or action still succeeds, so identity substitution on an otherwise-valid request is the test that separates the finding from normal behaviour.**  
  `high_confidence` · score 0.8815 · disproved by: If the same request replayed as a lower-privileged or unauthenticated identity is rejected or returns only the caller's own authorized data, the permission check is present and the access control claim fails.
  sources: <https://httpwg.org/specs/rfc9110.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught> · <https://oreobiscuit.gitbook.io/introduction/bug-bounty-reports-and-articles/broken-access-control-and-broken-authentication.md>

## Validation

- **An authorization check that trusts a user-controllable parameter such as a role flag in the request is bypassable by changing that parameter value to an administrative one.**  
  `high_confidence` · score 0.916 · disproved by: Refuted when the tampered parameter value is ignored or rejected and the response matches the low-privilege baseline, so the decision is made server-side from the session The distinguishing check is the response for the tampered role parameter versus the response for the original role parameter under the same session If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
- **Two accounts with different authorization scopes where A's query returns B's object data proves the resolver performs no object-level authorization.**  
  `high_confidence` · score 0.8575 · disproved by: The cross-account query returns null, an empty object, or a 403/unauthorized GraphQL error identical to the response for a nonexistent id.
  sources: <https://portswigger.net/web-security/graphql> · <https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html>
- **A 401 on an endpoint proves authentication is enforced and says nothing about authorization; the authorization question can only be answered by two accounts with different privileges and the same request.**  
  `high_confidence` · score 0.838 · disproved by: The rule does not apply when the endpoint is unauthenticated by design - a genuinely public resource returns the same thing to everyone, and there is no authorization boundary to cross, so a single account suffices. It also weakens if the privilege difference is carried in something other than the identity, such as a per-request role header or a tenant selected by a parameter, in which case varying that value is the equivalent of varying the account. And if the two accounts happen to share a role but differ in ownership, that is a valid two-account test for object-level authorization even though it proves nothing about role-based authorization - the report must say which one it demonstrated.
  sources: <https://docs.spring.io/spring-security/reference/servlet/authorization/authorize-http-requests.html> · <https://graphql.org/learn/authorization/>

## Fp Rule

- **A response that differs between anonymous and authenticated callers but returns the same object body is a session-gate artefact, not an authorization bypass.**  
  `high_confidence` · score 0.9565 · disproved by: If the anonymous body contains any record beyond the public fields, or if swapping only the session cookie between two accounts of equal role yields the other account's object, the gate was not an auth gate and the report is real.
  sources: <https://httpwg.org/specs/rfc9110.html> · <https://blog.qualys.com/vulnerabilities-threat-research/2023/11/15/atlassian-confluence-broken-access-control-vulnerability-cve-2023-22515>
- **A cross-tenant action that succeeded because the endpoint checked role but never checked tenant scope is a real authorization bug, not a false positive.**  
  `high_confidence` · score 0.9565 · disproved by: If the same frozen session that was denied on a cross-branch target is also denied on a same-branch control target, the finding is an artefact of your setup (session, cache, or fixture) rather than a missing scope check.
  sources: <https://httpwg.org/specs/rfc9110.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught>
- **A field-level check implemented inside one resolver does not evidence an access-control control, because the same rule duplicated across every entry point drifts and leaves one entry unguarded.**  
  `high_confidence` · score 0.8655 · disproved by: The claim is false when the check is centralised rather than repeated: a single repository or service method that owns the predicate, a database row-level policy, or a framework directive that is applied by an automated rule to every field of the type. In those cases the duplication problem does not arise and the green check on one resolver is genuinely representative. It is also false as a description of a defect in the schema: a directive present on one field of a type is not, on its own, a vulnerability - the finding needs a concrete field or operation that reaches the data without the check.
  sources: <https://portswigger.net/web-security/access-control> · <https://graphql.org/learn/authorization/>
- **A view that passes a model-level permission check is not thereby protected per object: in Django the core framework stores no object-level permissions at all, so an object check that is not explicitly implemented returns empty and the row is served anyway.**  
  `high_confidence` · score 0.8355 · disproved by: The claim is wrong when the object gate exists somewhere on the path, even if it is not in the permission framework: a queryset filtered by owner, a get_object_or_404 scoped to request.user, a policy-enforced table, or a framework decorator that raises on a failed object check. It is also wrong if you have already demonstrated the negative - an endpoint that returns another user's row when you ask for it, with a valid session and a valid role, is an IDOR regardless of what the permission framework claims to support. And it is wrong as a description of a database-enforced control: PostgreSQL row-level security with a policy on the table means the object gate is enforced by the engine, so the application-level absence of an object check is not an IDOR.
  sources: <https://www.postgresql.org/docs/current/ddl-rowsecurity.html> · <https://docs.djangoproject.com/en/5.0/topics/auth/customizing/>
- **A URL-pattern authorization list whose first rule is permitAll is not a partial protection that 'mostly works' - the first match wins, so every later rule is dead code and the whole prefix is public.**  
  `high_confidence` · score 0.8105 · disproved by: The claim is false when the framework composes rules conjunctively rather than first-match - Spring's authorizeHttpRequests is explicitly first-match-wins, but other frameworks intersect a global role requirement with per-route permissions, and several stacks have an authenticated() default that ANDs with the specific rule rather than replacing it. It is also false when the permissive pattern does not actually cover the endpoint: a pattern with a trailing-segment wildcard like /api/* may not match /api/admin/users, and path-parameter normalisation differences between the matcher and the servlet container routinely produce a rule that looks like it matches and does not. And a genuinely enforced control exists if the endpoint is additionally covered by a method-level annotation or a database policy, in which case the HTTP rule is not the only gate.
  sources: <https://docs.spring.io/spring-security/reference/servlet/authorization/authorize-http-requests.html> · <https://graphql.org/learn/authorization/>

## Evidence

- **A convincing observation for this class is: The observable is the annotation plus a call site that never passes the proxy.**  
  `high_confidence` · score 0.808 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (authz.bypass.a_secured_method_is_only_enforced_when_it_is_reached_through_the_proxy) states the full boundary.
  sources: <https://docs.spring.io/spring-security/reference/servlet/authorization/method-security.html> · <https://docs.djangoproject.com/en/5.0/topics/auth/default/>

## Impact

- **An unauthenticated injection point that can write application-database records gains administrative authority over the application, because privilege lives in the data layer.**  
  `high_confidence` · score 0.9015 · disproved by: If the injected write cannot alter a role, ownership, or password field, or if the application re-derives privilege from a signed token the write cannot reach, then administrative authority is not gained.
  sources: <https://bishopfox.com/blog/critical-sql-injection-in-metabase-via-password-reset-cve-2026-72898> · <https://blog.qualys.com/vulnerabilities-threat-research/2015/10/28/obtain-admin-rights-on-joomla-with-sql-injection>

## Variant

- **An authorization bypass variant overrides the URL with an X-Original-URL header, so the front-end access control checks the benign path while the application executes the administrative endpoint carried in the header.**  
  `high_confidence` · score 0.952 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the header form returns the benign path's response and no administrative function, showing the override header is ignored.
  sources: <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/> · <https://portswigger.net/web-security/access-control>
- **An authorization variant reaches administrative functionality with no protection at all, so a low-privilege request to the admin endpoint succeeds because the application never enforces a check for sensitive functions.**  
  `high_confidence` · score 0.952 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the low-privilege request is denied and only the admin session reaches the function, showing a check is enforced.
  sources: <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/> · <https://portswigger.net/web-security/access-control>
- **An authorization bypass variant varies the path's capitalization or suffix, so a request to /ADMIN/DELETEUSER or /admin/deleteUser.anything matches the administrative endpoint while evading a front-end rule written for the canonical path.**  
  `high_confidence` · score 0.916 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so every variant spelling returns a denial or a 404 and only the canonical path reaches the function, showing normalization is consistent.
  sources: <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/> · <https://portswigger.net/web-security/access-control>
- **Broken function level authorization is a variant where an admin API endpoint that should check role returns data to a regular user.**  
  `high_confidence` · score 0.916 · disproved by: Refuted when a regular user calling the admin endpoint receives 403 and the function is not executed.
  sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/>
- **An authorization variant substitutes a different HTTP method on a restricted URL, bypassing platform-layer controls that only restrict the method they were configured for.**  
  `high_confidence` · score 0.916 · disproved by: Refuted when the substituted method is rejected or performs no action and the response matches the blocked-method baseline, so the control covers every accepted method The distinguishing check is the response and the resulting state change for the substituted-method request versus the configured-method request If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
- **An authorization variant exploits URL-matching discrepancies such as case differences or a trailing slash, where the access control treats two spellings as different endpoints but the application maps them to the same one.**  
  `high_confidence` · score 0.916 · disproved by: Refuted when the case-changed and trailing-slash spellings are denied exactly like the canonical spelling, so the control and the router normalize identically The distinguishing check is the response status for the altered-spelling requests under the low-privilege session versus the canonical-spelling request If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
- **An authorization variant overrides the requested URL through a non-standard header such as X-Original-URL, bypassing front-end controls that restrict access by URL.**  
  `high_confidence` · score 0.916 · disproved by: Refuted when the override header is ignored and the response matches the permitted-URL baseline, so the back-end routes on the actual request URL The distinguishing check is the response to the header-override request versus the response to a direct request for the restricted path If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>

## Bypass

- **Method-level authorization annotations are enforced by an interceptor around the bean, so an internal call path that reaches the annotated method without going through that bean - a self-invocation, a direct construction, a scheduled task, a deserialiser, or a second bean holding a reference - executes it completely unchecked.**  
  `high_confidence` · score 0.808 · disproved by: The claim is false when the method is final or private, since Spring AOP proxies cannot intercept those, and that cuts both ways - it means such a method is never checked regardless of the annotation, but also means the annotation there is inert by construction rather than by bypass. It is also false when method security is backed by AspectJ load-time or compile-time weaving rather than Spring AOP, since weaving instruments the bytecode and self-invocation is then enforced. And the bypass is not remotely reachable on its own: it needs an HTTP-reachable entry that takes the unchecked path, which is the separate condition the report must establish.
  sources: <https://docs.spring.io/spring-security/reference/servlet/authorization/method-security.html> · <https://docs.djangoproject.com/en/5.0/topics/auth/default/>

## False-positive rules

- **Hypothesis:** The admin panel URL is linked in the page source, so any user can open it
  - **Invalidated by:** the low-privilege request was denied with 403 while the admin request succeeded, so the URL is disclosed but the function is protected
  - **Rule:** a disclosed admin URL is not a finding until a low-privilege request for that URL succeeds

- **Hypothesis:** A user identifier in the URL can be changed to another user's identifier
  - **Invalidated by:** both accounts received the same shared profile object, so the ID selects a public resource and not a private one
  - **Rule:** a changeable ID in the URL is not a finding until the same ID returns different private data for two identities

- **Hypothesis:** A URL-pattern authorization list whose first rule is permitAll is not a partial protection that 'mostly works' - the first match wins, so every later rule is dead code and the whole prefix is public.
  - **Invalidated by:** The claim is false when the framework composes rules conjunctively rather than first-match - Spring's authorizeHttpRequests is explicitly first-match-wins, but other frameworks intersect a global role requirement with per-route permissions, and several stacks have an authenticated() default that ANDs with the specific rule rather than replacing it. It is also false when the permissive pattern does not actually cover the endpoint: a pattern with a trailing-segment wildcard like /api/* may not match /api/admin/users, and path-parameter normalisation differences between the matcher and the servlet container routinely produce a rule that looks like it matches and does not. And a genuinely enforced control exists if the endpoint is additionally covered by a method-level annotation or a database policy, in which case the HTTP rule is not the only gate.
  - **Rule:** A URL-pattern authorization list whose first rule is permitAll is not a partial protection that 'mostly works' - the first match wins, so every later rule is dead code and the whole prefix is public.

- **Hypothesis:** A field-level check implemented inside one resolver does not evidence an access-control control, because the same rule duplicated across every entry point drifts and leaves one entry unguarded.
  - **Invalidated by:** The claim is false when the check is centralised rather than repeated: a single repository or service method that owns the predicate, a database row-level policy, or a framework directive that is applied by an automated rule to every field of the type. In those cases the duplication problem does not arise and the green check on one resolver is genuinely representative. It is also false as a description of a defect in the schema: a directive present on one field of a type is not, on its own, a vulnerability - the finding needs a concrete field or operation that reaches the data without the check.
  - **Rule:** A field-level check implemented inside one resolver does not evidence an access-control control, because the same rule duplicated across every entry point drifts and leaves one entry unguarded.
