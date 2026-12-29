# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 32 (supported 32), FP rules 11, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-06 04:19 — 168 diff lines
- items: 1 (supported 1), FP rules 0, chains 0, state researching
- still missing: items, supported_items, fp_rules, chain, skill

```diff
--- ssti@current
+++ ssti@new
@@ -15,160 +15,19 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-1336 · OWASP A03:2021
-> evidence: 32 items, 32 supported, 11 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 1 items, 1 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, supported_items, fp_rules, chain, skill
 
 Untrusted input is compiled by the template engine rather than treated as data, so the engine's expression language executes.
 
 **Also called:** ssti, server side template injection, template injection, jinja2 ssti, twig template injection
 
 
-## Prerequisites (do not start without these)
-
-- Thymeleaf SpEL injection needs request data to reach the expression engine or a dynamically built view name, not merely the data model.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Sending arithmetic or expression metacharacters through the parameter and getting the input back as inert data (no evaluation, no error, no type coercion) shows the value never reaches the expression engine.
-  - Sources: <https://snyk.io/blog/thymeleaf-injection/> · <https://www.nccgroup.com/research/technical-advisory-pulse-connect-secure-rce-via-template-injection-cve-2020-8243/>
-
-## Recon signals (where to look)
-
-- An ordinary profile field such as a name parameter is the signal worth chasing, not an exotic input: any value that the server-side template engine renders back is a candidate injection point because the engine will interpret whatever the user put there.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A name parameter whose template metacharacters are stripped or escaped before rendering and come back as literal text, refutes it as an injection point.
-  - Sources: <https://jinja.palletsprojects.com/en/stable/sandbox/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssti-server-side-template-injection/README.md>
-
 ## Techniques (what to change)
 
-- A Twig sanitiser that strips dangerous directives with a single-pass regex can be bypassed by nesting `evaluate_twig()` calls so the inner directive is only revealed after the outer one is evaluated (Grav CMS CVE-2024-28116 sandbox bypass; CVE-2025-66294 regex bypass).  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If a nested `evaluate_twig()` payload is rejected or rendered as literal text with no evaluation of the inner directive, while a direct directive is also blocked, the sanitiser is not single-pass vulnerable on that version.
-  - Sources: <https://cwe.mitre.org/data/definitions/1336.html> · <https://portswigger.net/web-security/server-side-template-injection> · <https://github.com/dmbs335/the-map/blob/main/01-injection/ssti.md>
-- A template sandbox that pre-checks a dangerous keyword followed by a single space is bypassed by sending a tab in place of that space.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the tab variant is rejected by the same pre-check as the space variant, or is rejected by the downstream type blocklist, the filter is not the weak separator described here.
-  - Sources: <https://snyk.io/blog/thymeleaf-injection/> · <https://www.nccgroup.com/research/technical-advisory-pulse-connect-secure-rce-via-template-injection-cve-2020-8243/>
-- Blind SSTI can be extracted without any computed value in the response by forcing a runtime type/name error whose message incorporates the secret (e.g. concatenating a secret variable with an incompatible type), or by boolean error-based differentials — techniques published in 2025 and integrated into SSTImap, rated a top PortSwigger web-hacking technique of 2025.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If deliberately error-triggering expressions (valid syntax, invalid type operation on the target variable) return a generic identical error with no secret-derived text and no boolean error differential versus a control variable, error-based extraction is not available on that engine/configuration.
-  - Sources: <https://cwe.mitre.org/data/definitions/1336.html> · <https://portswigger.net/web-security/server-side-template-injection> · <https://github.com/vladko312/Research_Successful_Errors>
-- Client-side template injection executes when the framework scans rendered content for template expressions and evaluates any it finds.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This is wrong if user input never reaches a template render path, if the framework escapes the value before interpolation, or if the value is inserted as a plain data attribute the engine never evaluates.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/cross-site-scripting/contexts/client-side-template-injection>
-- Engine-specific 2024-2025 escapes — Twig sandbox bypass via runtime config modification whitelisting `system()` (CVE-2024-28116), FreeMarker template injection (CVE-2024-41667, OpenAM), and EJS `outputFunctionName` injection via prototype pollution (CVE-2024-33883) — each reach RCE through a different engine primitive than Jinja/Thymeleaf sandbox traversal.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If the engine-specific primitive (e.g. Twig `system` call, FreeMarker `?api`/`new()` built-in, EJS `outputFunctionName` override) renders as literal text or is rejected while a generic `{{7*7}}` arithmetic probe evaluates, that engine-specific escape is not present on the target.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Template_Injection_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/server-side-template-injection> · <https://github.com/dmbs335/the-map/blob/main/01-injection/ssti.md>
-- For example, in some template languages, an attacker could inject the expression "{{7*7}}" and determine if the output returns "49" instead.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“For example, in some template languages, an attacker could inject the expression”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/1336.html> · <https://portswigger.net/web-security/server-side-template-injection>
-- If an attacker can influence input into a template before it is processed, then the attacker can invoke arbitrary expressions, i.e. perform injection attacks.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“If an attacker can influence input into a template before it is processed, then ”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/1336.html> · <https://portswigger.net/web-security/server-side-template-injection>
-- Server-side template injection is proven by sending an arithmetic expression such as {{7*7}}; evaluating to 49 shows the template engine evaluated attacker input.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the expression is returned verbatim as literal text rather than evaluated, which shows the input is not reaching a template engine.
-  - Sources: <https://portswigger.net/web-security/server-side-template-injection> · <https://raw.githubusercontent.com/Ch4os1/WriteUps-HTB/main/Medium/Unix/Gobox/writeup.md> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/05.%20Web%20Exploitation/31d.%20Server-side%20Attacks/Server-side%20Attacks.md>
-- Template engines can be used on the server or client, so both "sides" could be affected by injection.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Template engines can be used on the server or client, so both "sides" could be a”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/1336.html> · <https://portswigger.net/web-security/server-side-template-injection>
-- The programmer might not use engine's built-in sandboxes or other capabilities to escape or otherwise prevent template injection from untrusted input.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The programmer might not use engine's built-in sandboxes or other capabilities t”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/1336.html> · <https://portswigger.net/web-security/server-side-template-injection>
-
-## Tests
-
-- A server-side template injection is proven when a mathematical expression in a parameter is evaluated by the template engine and the computed result appears in the response.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the expression appears verbatim in the response and no computed result is returned, so the parameter is passed as data rather than evaluated as template syntax The distinguishing check is the presence of the computed numeric result in the probe response versus the verbatim expression in the baseline response If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cwe.mitre.org/data/definitions/1336.html> · <https://portswigger.net/web-security/server-side-template-injection>
-- The same template payloads used to prove server-side template injection are the right probe for the client-side case, because the client interpreter also expects a template and executes whatever it is handed; a field that renders template syntax as literal text is a clean negative.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Template payloads that render as inert literal text in the client interpreter, or a server-side payload whose result differs from the client-side one on identical input, refutes the equivalence.
-  - Sources: <https://snyk.io/blog/thymeleaf-injection/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/client-side-template-injection-csti.md>
-- The whole defence for server-side template injection sits at one boundary, the insertion of user input into the template, so that is the only place worth verifying rather than trusting escaping applied somewhere else in the flow.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Template syntax surviving insertion into the template and being evaluated by the engine refutes sanitization and validation happening at that insertion point.
-  - Sources: <https://jinja.palletsprojects.com/en/stable/sandbox/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssti-server-side-template-injection/README.md>
-- To decide this case, observe: Discard the SSTI report when the only signal is a bare DNS resolution for your OAST domain, because recursive resolvers, prefetchers, mail scanners, and your own tooling generate ordinary lookups that land on the same listener.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ssti.fprule.generic_oob_dns_callback_is_not_evidence) states the full boundary.
-  - Sources: <https://portswigger.net/web-security/server-side-template-injection> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught> · <https://projectdiscovery.io/blog/crafting-dast-nuclei-templates-for-oob-template-engines-injection-a-practical-guide>
-- To decide this case, observe: Mechanism: The convincing validation pair sends a template expression whose result is a computed value, and the finding stands only when that computed value appears in the response, because a reflected expression could be produced by any endpoint that echoes input.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ssti.validation.prove_evaluation_with_arithmetic_that_the_response_could_not_have_produced) states the full boundary.
-  - Sources: <https://cwe.mitre.org/data/definitions/1336.html> · <https://jinja.palletsprojects.com/en/stable/sandbox/> · <https://twig.symfony.com/doc/templates.html>
-
-## Validation bar (how to prove it)
-
-- A server-side template injection is supported when fuzzing a parameter with template syntax characters raises an application exception, showing the input reaches the template engine as syntax.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the syntax fuzzing produces the same response as the baseline with no exception, so the parameter does not reach the template engine as syntax The distinguishing check is the response status and error content for the syntax-fuzzed parameter versus the baseline request If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cwe.mitre.org/data/definitions/1336.html> · <https://portswigger.net/web-security/server-side-template-injection>
-- The convincing validation pair sends a template expression whose result is a computed value, and the finding stands only when that computed value appears in the response, because a reflected expression could be produced by any endpoint that echoes input.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the response shows the expression text unchanged or a fixed error mentioning the marker without evaluating it, the proof fails; the pair is convincing only when the returned value is something the server could not have known to echo literally, which is what distinguishes evaluation from reflection.
-  - Sources: <https://cwe.mitre.org/data/definitions/1336.html> · <https://jinja.palletsprojects.com/en/stable/sandbox/> · <https://twig.symfony.com/doc/templates.html>
-
-## False-positive rules (when to reject it)
-
-- A DNS callback received after an SSTI payload is not proof of server-side template evaluation unless the callback type is one your payload alone could have triggered.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If a plain baseline request with no template payload produces the same callback type and rate against your listener, the listener is the signal and not the target, so the SSTI claim has no surviving evidence.
-  - Sources: <https://portswigger.net/web-security/server-side-template-injection> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught> · <https://blog.qualys.com/vulnerabilities-threat-research/2016/08/31/thwarting-sql-injection-defense-in-depth>
-- A sandboxed template environment is not a security proof, since the documentation states the sandbox alone is not a solution for perfect security and that resource-exhaustion and side-effecting objects remain outside what it prevents.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It IS effective for the specific primitive it blocks when attribute and method access are genuinely intercepted, which is why a private-attribute probe is rejected; it is NOT sufficient on its own when the attacker reaches resource exhaustion, a passed-in object with side effects, or an output context the template does not understand, and the report must name which of those was actually shown.
-  - Sources: <https://jinja.palletsprojects.com/en/stable/sandbox/> · <https://twig.symfony.com/doc/api.html>
-- A template engine error message that names the injected payload does not prove the payload was evaluated; a compiler or render error can equally be triggered by malformed template syntax, so error text alone is ambiguous evidence.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It becomes proof when the error is specific to evaluation rather than to parsing, for example a division or type error raised by a syntactically valid expression, which shows the engine executed past parsing; a generic parse error on malformed braces indicates only that the string reached the parser, which is weaker but still real evidence that the template boundary was crossed.
-  - Sources: <https://jinja.palletsprojects.com/en/stable/sandbox/> · <https://twig.symfony.com/doc/templates.html>
-- A template expression like {{7*7}} echoed back literally in the response is a false SSTI; the report needs the value 49 to appear where the expression was.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the literal echo only appears in a field the application later renders client-side through a JavaScript template engine, the server did not evaluate it and the report belongs to the client-side class, not to server-side template injection.
-  - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught> · <https://projectdiscovery.io/blog/crafting-dast-nuclei-templates-for-oob-template-engines-injection-a-practical-guide>
-- A template injection finding is only proved when the response shows the engine evaluating template syntax, not when it shows the payload reflected literally, because a reflection result is explained by ordinary output encoding and proves nothing about the engine.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It IS template injection when a sentinel expression is computed and the computed result appears in the response rather than the expression text; it is NOT when the response contains the payload unchanged, in which case the correct finding is reflected content or XSS at most, and the SSTI claim must be withdrawn.
-  - Sources: <https://jinja.palletsprojects.com/en/stable/sandbox/> · <https://twig.symfony.com/doc/templates.html>
-
-## Evidence requirements
-
-- A convincing observation for this class is: The finding survives only when the callback is a record type your template expression would have caused, such as an SRV query from an nslookup call embedded in the expression, or when the resolved payload string appears in the response body so you can attribute the lookup to template evaluation.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ssti.fprule.generic_oob_dns_callback_is_not_evidence) states the full boundary.
-  - Sources: <https://portswigger.net/web-security/server-side-template-injection> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught> · <https://projectdiscovery.io/blog/crafting-dast-nuclei-templates-for-oob-template-engines-injection-a-practical-guide>
-- Client-side template injection in an AngularJS page executes when the framework's expression evaluator parses the attacker's text, so an injected expression that overwrites String.prototype.charAt defeats the sandbox's own identifier check and hands $eval straight to the attacker.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is wrong on AngularJS 1.6 and later, where the sandbox was removed entirely because it was never a real security boundary, so the charAt overwrite is unnecessary but the payload still works - which does not make the claim false, it makes it outdated as a description of necessity. It is genuinely wrong if the application never passes untrusted data into an AngularJS template expression or filter, because then no evaluation happens at all and the payload is inert text. It is also wrong if a CSP is enforced in a mode that blocks inline script and the expression cannot reach a DOM event AngularJS itself defines, since the CSP path then refuses the execution.
-  - Sources: <https://cwe.mitre.org/data/definitions/79.html> · <https://portswigger.net/web-security/cross-site-scripting/contexts/client-side-template-injection>
-
-## Impact framing
-
-- With Jinja as the engine, it is the Jinja directives inside the injected template that turn template injection into code execution and control of the engine itself, so identifying the engine decides what the finding is worth.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Jinja syntax injected into a template that renders as literal text with no directive evaluated and no code execution, refutes this mechanism.
-  - Sources: <https://jinja.palletsprojects.com/en/stable/sandbox/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssti-server-side-template-injection/README.md>
... (truncated)
```
